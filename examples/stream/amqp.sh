#!/usr/bin/env bash
# A stream that speaks AMQP beside Kafka: a work queue for Celery or pika, read by a Kafka client as a topic.
#
#   pip install pika
#   python3 - <<'PY'
#   import pika
#   c = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", 5672,
#       credentials=pika.PlainCredentials("ops", "a-key-of-sixteen-or-more")))
#   ch = c.channel(); ch.confirm_delivery()
#   ch.queue_declare("tasks", durable=True, arguments={"x-dead-letter-exchange": "failed"})
#   ch.basic_publish("", "tasks", b"resize photo 17")
#   PY
#   kcat -C -b 127.0.0.1:9092 -t amqp._2f.tasks -X security.protocol=SASL_PLAINTEXT \
#        -X sasl.mechanism=PLAIN -X sasl.username=ops -X sasl.password=a-key-of-sixteen-or-more -e
set -euo pipefail
keys=/etc/socketley/mq.keys
[ -f "$keys" ] || { printf 'ops a-key-of-sixteen-or-more admin\n' > "$keys"; chmod 600 "$keys"; }
socketley create stream mq -p 9092 --amqp 5672 --keys "$keys" --web 8085 --nats 4222 -s
socketley mq stats | tr ',' '\n' | grep amqp_
