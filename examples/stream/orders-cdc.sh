#!/usr/bin/env bash
# A db's orders as a Kafka topic of Debezium's envelopes, for any consumer that already reads Debezium.
#
#   bash orders-cdc.sh      makes the db, the stream and the topic following the db's orders
set -euo pipefail

KEYS=/etc/socketley/shop.keys

# The db, with a key for the shop's own backend; the stream needs none, as it names the db.
printf 'orders private\n' > /etc/socketley/shop.schema
printf 'backend %s\n' "$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" > "$KEYS"
chmod 600 "$KEYS"
socketley create db shop -p 8100 --schema /etc/socketley/shop.schema --keys "$KEYS" -s

# The stream, and a topic following the db's orders by its name: a snapshot of what is there, then every change.
socketley create stream events -p 9092 --anonymous -s
socketley events topic create shop.orders --partitions 3 --compact --config source=db://shop/orders

# A db on another host is followed by its address and one of its keys instead:
#   --config source=https://db.example.com --config source.collection=orders --config source.key=/etc/socketley/db.key

cat <<'TELL'
Each change of an order, keyed {"id":"<order>"}, op r, c, u or d, a tombstone after a delete:
  kcat -b localhost:9092 -t shop.orders -C -f '%k %s\n'
Where the topic stands:
  socketley events topic show shop.orders
The topic compacts, so it keeps each order's newest envelope and lets a deleted order go.
TELL
