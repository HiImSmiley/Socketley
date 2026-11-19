#!/usr/bin/env bash
# A shop's "order paid" events kept a year, read by every service at its own pace, with any Kafka client.
#
#   bash shop.sh            makes the accounts, the stream and its topics
set -euo pipefail

USERS=/etc/socketley/stream.users
ACL=/etc/socketley/stream.acl

# Accounts: the same file mqtt and mail read; each line carries the SCRAM credentials of its password.
for u in shop billing warehouse; do
    echo "password for $u:" >&2
    socketley mqtt-passwd "$USERS" "$u"
done

cat > "$ACL" <<'RULES'
# The shop writes orders; billing and the warehouse each read them in a group of their own.
allow  User:shop        write   topic:orders
allow  User:billing     read    topic:orders
allow  User:billing     read    group:billing
allow  User:warehouse   read    topic:orders
allow  User:warehouse   read    group:warehouse
RULES

socketley create stream events -p 9092 --users "$USERS" --acl "$ACL" --keep 30d -s
socketley events topic create orders --partitions 6 --keep 1y

cat <<'TELL'
Produce, keyed by the order so every event of one order stays in order:
  echo '{"order":4711,"paid":true}' | kcat -b localhost:9092 -X security.protocol=SASL_PLAINTEXT \
      -X sasl.mechanism=SCRAM-SHA-256 -X sasl.username=shop -X sasl.password=... -t orders -k 4711 -P
Read as billing, from where the group stopped:
  kcat -b localhost:9092 -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-256 \
      -X sasl.username=billing -X sasl.password=... -G billing orders
How far each group is behind:
  socketley events groups
  socketley events group show billing
TELL
