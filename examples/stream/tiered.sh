#!/usr/bin/env bash
# A topic kept for a year with only a week on the disk: older segments in a bucket (KIP-405), read back on demand.
#
#   bash tiered.sh
set -euo pipefail

# A storage runtime and a bucket on this machine; any S3 bucket works the same (--storage https://s3.example/stream).
SECRET=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
socketley create storage files -p 9000 --dir /var/lib/socketley/files --access-key AKIASTREAM --secret-key "$SECRET" -s
AWS_ACCESS_KEY_ID=AKIASTREAM AWS_SECRET_ACCESS_KEY=$SECRET aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://stream
# The bucket's credentials for the stream: the storage runtime's ACCESS_KEY:SECRET.
printf 'AKIASTREAM:%s\n' "$SECRET" > /etc/socketley/stream.creds
chmod 600 /etc/socketley/stream.creds

# The stream: sealed segments of tiered topics to files/stream, 10 GB of what is read back kept on the disk.
socketley create stream events -p 9092 --anonymous --storage files/stream --credentials /etc/socketley/stream.creds \
    --cache 10G -s
socketley events topic create clicks --partitions 6 --keep 1y \
    --config remote.storage.enable=true --config local.retention.ms=604800000

cat <<'TELL'
What is in the bucket and what waits for it:
  socketley events tier status
A consumer from the beginning reads the year, the old part from the bucket:
  kcat -b localhost:9092 -t clicks -C -o beginning -e | wc -l
On a new machine with the same bucket, the topics again (they begin where the bucket ends):
  socketley events tier restore
TELL
