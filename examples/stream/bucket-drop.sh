#!/usr/bin/env bash
# A topic fed by files dropped into a bucket: each new object under in/ read in key order, an NDJSON line a record
# (as `export` writes them, or any JSON line as the value), any other object one record keyed by its name.
#
#   bash bucket-drop.sh
set -euo pipefail

SECRET=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
export AWS_ACCESS_KEY_ID=AKIADROP AWS_SECRET_ACCESS_KEY=$SECRET
socketley create storage files -p 9000 --dir /var/lib/socketley/files --access-key AKIADROP --secret-key "$SECRET" -s
aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://drop
# The stream asks the storage runtime by its name over the daemon's request channel: no key needed.
socketley create stream events -p 9092 --anonymous -s
socketley events topic create imports --partitions 3 --config source=storage://files/drop/in/

# Drop a file (any S3 client: aws s3 cp, rclone, mc); within five seconds its lines are records.
printf '{"key":"a","value":{"n":1}}\n{"key":"b","value":{"n":2},"headers":{"from":"crm"}}\n' > /tmp/batch-0001.ndjson
aws --endpoint-url http://127.0.0.1:9000 s3 cp /tmp/batch-0001.ndjson s3://drop/in/batch-0001.ndjson
rm -f /tmp/batch-0001.ndjson
socketley events topic show imports      # source state: following, 1 objects, 2 records, after in/batch-0001.ndjson
kcat -b localhost:9092 -t imports -C -o beginning -e -f '%k %s\n'
