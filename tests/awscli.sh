#!/usr/bin/env bash
# Compatibility check with the AWS CLI v2 (default checksum and chunked-upload behaviour).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
bin="${S3LITE_BIN:-$here/target/debug/s3lite}"
work="$(mktemp -d)"
port="${S3LITE_TEST_PORT:-19400}"
cleanup() { status=$?; [[ -n "${pid:-}" ]] && kill "$pid" 2>/dev/null || true; if [[ $status -ne 0 ]]; then echo "--- server log"; tail -n 40 "$work/server.log"; fi; rm -rf "$work"; }
trap cleanup EXIT

export AWS_ACCESS_KEY_ID=cli-test AWS_SECRET_ACCESS_KEY=cli-test-secret-0123456789 AWS_DEFAULT_REGION=us-east-1
export AWS_EC2_METADATA_DISABLED=true AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
S3LITE_DATA="$work/data" S3LITE_LISTEN="127.0.0.1:$port" S3LITE_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID" \
  S3LITE_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY" S3LITE_LOG="${S3LITE_LOG:-warn}" "$bin" >"$work/server.log" 2>&1 &
pid=$!
for _ in $(seq 100); do curl -fsS "http://127.0.0.1:$port/-/health" >/dev/null 2>&1 && break; sleep 0.05; done

s3() { aws --endpoint-url "http://127.0.0.1:$port" "$@"; }
s3 s3 mb s3://cli-bucket >/dev/null
printf 'hello s3lite' >"$work/small.txt"
head -c $((21 * 1024 * 1024 + 17)) /dev/urandom >"$work/large.bin"
s3 s3 cp "$work/small.txt" "s3://cli-bucket/docs/small file.txt" --content-type text/plain >/dev/null
s3 s3 cp "$work/large.bin" s3://cli-bucket/blobs/large.bin >/dev/null
s3 s3 cp "s3://cli-bucket/docs/small file.txt" "$work/small.out" >/dev/null
s3 s3 cp s3://cli-bucket/blobs/large.bin "$work/large.out" >/dev/null
cmp "$work/small.txt" "$work/small.out"
cmp "$work/large.bin" "$work/large.out"
etag="$(s3 s3api head-object --bucket cli-bucket --key blobs/large.bin --query ETag --output text)"
[[ "$etag" == *-* ]] || { echo "expected multipart ETag, got $etag"; exit 1; }
listing="$(s3 s3 ls --recursive s3://cli-bucket/)"
grep -q "docs/small file.txt" <<<"$listing"
grep -q "blobs/large.bin" <<<"$listing"
count="$(s3 s3api list-objects-v2 --bucket cli-bucket --prefix docs/ --no-paginate --query KeyCount --output text)"
[[ "$count" == 1 ]]
url="$(s3 s3 presign "s3://cli-bucket/docs/small file.txt" --expires-in 120)"
[[ "$(curl -fsS "$url")" == "hello s3lite" ]]
code="$(curl -s -o /dev/null -w '%{http_code}' "${url/small%20file/other}")"
[[ "$code" == 403 ]]
s3 s3 rm --recursive s3://cli-bucket/ >/dev/null
[[ -z "$(s3 s3 ls --recursive s3://cli-bucket/)" ]]
s3 s3 rb s3://cli-bucket >/dev/null
echo "AWS CLI compatibility: ok ($(aws --version 2>&1 | cut -d' ' -f1))"
