#!/usr/bin/env bash
# NATS and JetStream on the stream's log: a NATS client publishes, a Kafka consumer reads, and the other way round.
#
#   bash nats.sh       (needs the nats CLI: https://github.com/nats-io/natscli)
set -euo pipefail

socketley create stream events -p 9092 --nats 4222 --anonymous -s

# Core NATS: subjects, wildcards, queue groups, request and reply.
nats -s nats://127.0.0.1:4222 sub 'orders.>' &
nats -s nats://127.0.0.1:4222 pub orders.new '{"id":1}'

# JetStream: the stream ORDERS is the topic nats.ORDERS, a message's subject its key.
nats -s nats://127.0.0.1:4222 stream add ORDERS --subjects 'orders.>' --storage file --retention limits \
    --max-age 7d --defaults
nats -s nats://127.0.0.1:4222 pub orders.paid '{"id":1}'
nats -s nats://127.0.0.1:4222 consumer add ORDERS mailer --pull --deliver all --ack explicit --defaults
nats -s nats://127.0.0.1:4222 consumer next ORDERS mailer

# The same messages through Kafka:
kcat -b localhost:9092 -t nats.ORDERS -C -o beginning -e -f '%k %s\n'
kill %1
