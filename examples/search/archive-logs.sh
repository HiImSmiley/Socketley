#!/usr/bin/env bash
# Daily log indexes (Fluent Bit, Vector) kept two weeks on this disk and for good in a bucket: a search naming an
# older day reads it back.  The bucket here is a storage runtime of the same daemon.
set -euo pipefail

AK=$(head -c 12 /dev/urandom | base64 | tr -d '/+=')
SK=$(head -c 30 /dev/urandom | base64 | tr -d '/+=')
socketley create storage cold -p 9000 --access-key "$AK" --secret-key "$SK" -s
curl -s --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" -X PUT localhost:9000/logs-archive

install -m 600 /dev/null /etc/socketley/search.s3
printf 'access_key = %s\nsecret_key = %s\n' "$AK" "$SK" > /etc/socketley/search.s3
socketley create search logs -p 9200 --apis elasticsearch --keys /etc/socketley/logs.keys \
  --keep 14d --archive http://localhost:9000/logs-archive/search --archive-credentials /etc/socketley/search.s3 \
  --scrub 30d -s

# A day older than two weeks answers 503 once while it is read back, then as before.
curl -s -u admin:"$(awk '{print $2}' /etc/socketley/logs.keys)" 'localhost:9200/logs-2026.10.01/_search?q=error'
socketley stats logs | grep -E '^(archive|scrub)_'
