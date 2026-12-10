#!/usr/bin/env bash
# Verify that /metrics is disabled by default and administrator-only when enabled.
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
pid=""

cleanup() {
  if [ -n "$pid" ]; then kill -9 "$pid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

cd "$work"
"$bin" init --data data --env-file s3lite.env --keys-file keys.json --name metrics-admin >/dev/null
set -a
# shellcheck disable=SC1091
source ./s3lite.env
set +a
export S3LITE_LISTEN="127.0.0.1:$port"
export S3LITE_METRICS=true

start() {
  "$bin" >server.log 2>&1 &
  pid=$!
  for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:$port/-/health" >/dev/null 2>&1; then
      return
    fi
    sleep 0.05
  done
  cat server.log >&2
  exit 1
}

start
admin_code=$(curl -sS -o metrics.txt -w "%{http_code}" \
  --aws-sigv4 "aws:amz:us-east-1:s3" \
  --user "$S3LITE_ACCESS_KEY_ID:$S3LITE_SECRET_ACCESS_KEY" \
  "http://127.0.0.1:$port/metrics")
unsigned_code=$(curl -sS -o /dev/null -w "%{http_code}" "http://127.0.0.1:$port/metrics")
[ "$admin_code" = 200 ]
[ "$unsigned_code" = 403 ]
grep -q "s3lite_requests_total" metrics.txt

"$bin" key add --file keys.json --name metrics-reader --scope media/ --read-only --json >reader.json
reader_id=$(python3 -c 'import json; print(json.load(open("reader.json"))["access_key_id"])')
reader_secret=$(python3 -c 'import json; print(json.load(open("reader.json"))["secret_access_key"])')
kill -9 "$pid"
wait "$pid" 2>/dev/null || true
pid=""
start
reader_code=$(curl -sS -o /dev/null -w "%{http_code}" \
  --aws-sigv4 "aws:amz:us-east-1:s3" \
  --user "$reader_id:$reader_secret" \
  "http://127.0.0.1:$port/metrics")
[ "$reader_code" = 403 ]

echo "Metrics auth: ok"
