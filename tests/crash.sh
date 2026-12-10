#!/usr/bin/env bash
# Crash-injection smoke test. Run on Linux with a built s3lite binary and AWS CLI.
set -euo pipefail

bin=$(realpath "${1:-target/debug/s3lite}")
work=$(mktemp -d)
port=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
server_pid=""
upload_pid=""

cleanup() {
  if [ -n "$upload_pid" ]; then kill "$upload_pid" 2>/dev/null || true; fi
  if [ -n "$server_pid" ]; then kill -9 "$server_pid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

start_server() {
  S3LITE_LISTEN="127.0.0.1:$port" "$bin" >"$work/server.log" 2>&1 &
  server_pid=$!
  for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:$port/-/health" >/dev/null 2>&1; then
      return
    fi
    sleep 0.05
  done
  echo "server failed to start" >&2
  cat "$work/server.log" >&2
  exit 1
}

stop_server() {
  kill -9 "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
}

cd "$work"
"$bin" init --data data --env-file s3lite.env --keys-file keys.json --name crash-test >/dev/null
set -a
# shellcheck disable=SC1091
source ./s3lite.env
set +a
export AWS_ACCESS_KEY_ID="$S3LITE_ACCESS_KEY_ID"
export AWS_SECRET_ACCESS_KEY="$S3LITE_SECRET_ACCESS_KEY"
export AWS_DEFAULT_REGION=us-east-1
export AWS_MAX_ATTEMPTS=1
endpoint="http://127.0.0.1:$port"

start_server
aws --endpoint-url "$endpoint" s3 mb s3://crash-bucket >/dev/null

# Interrupt a large upload while the request body is being written.
dd if=/dev/zero of="$work/large.bin" bs=1M count=256 status=none
aws --endpoint-url "$endpoint" s3 cp "$work/large.bin" s3://crash-bucket/interrupted.bin \
  >"$work/upload.log" 2>&1 &
upload_pid=$!
sleep 0.2
stop_server
kill "$upload_pid" 2>/dev/null || true
wait "$upload_pid" 2>/dev/null || true
upload_pid=""

# Startup plus fsck must recover or remove only unpublished files.
start_server
"$bin" fsck --data data --fix --json >"$work/fsck.json"
python3 - "$work/fsck.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert not report["missing_data"], report
assert not report["size_mismatch"], report
assert not report["checksum_mismatch"], report
assert not report["invalid_metadata"], report
PY

# A completed object must survive an immediate SIGKILL and restart.
printf 'durable-object\n' >"$work/known.txt"
aws --endpoint-url "$endpoint" s3 cp "$work/known.txt" s3://crash-bucket/known.txt >/dev/null
stop_server
start_server
aws --endpoint-url "$endpoint" s3 cp s3://crash-bucket/known.txt "$work/known.out" >/dev/null
cmp "$work/known.txt" "$work/known.out"
"$bin" fsck --data data --deep --json >"$work/fsck-final.json"

echo "Crash recovery: ok"
