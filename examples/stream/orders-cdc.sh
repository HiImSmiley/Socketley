#!/usr/bin/env bash
# A db's orders as a Kafka topic of Debezium's envelopes, for any consumer that already reads Debezium.
#
#   bash orders-cdc.sh      makes the db, the stream and the topic following the db's orders
set -euo pipefail

KEYS=/etc/socketley/shop.keys
KEY=/etc/socketley/shop-cdc.key

# The db: a backend key the stream signs in with, kept in a file of its own for the topic to name.
printf 'orders private\n' > /etc/socketley/shop.schema
secret=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf 'cdc %s\n' "$secret" > "$KEYS"
printf '%s\n' "$secret" > "$KEY"
chmod 600 "$KEYS" "$KEY"
socketley create db shop -p 8100 --schema /etc/socketley/shop.schema --keys "$KEYS" -s

# The stream, and a topic following the db's orders: a snapshot of what is there, then every change.
socketley create stream events -p 9092 --anonymous -s
socketley events topic create shop.orders --partitions 3 --compact \
    --config source=http://127.0.0.1:8100 --config source.collection=orders --config source.key="$KEY"

cat <<'TELL'
Each change of an order, keyed {"id":"<order>"}, op r, c, u or d, a tombstone after a delete:
  kcat -b localhost:9092 -t shop.orders -C -f '%k %s\n'
The topic compacts, so it keeps each order's newest envelope and lets a deleted order go.
TELL
