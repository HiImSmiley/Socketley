#!/usr/bin/env python3
"""Exactly once from `orders` to `orders.priced`: each batch read, priced and written in one transaction with the
consumer's offsets, so a crash anywhere repeats nothing and loses nothing (confluent-kafka 2.x; a Java 4.x client
does the same with KIP-890's second part, which the stream serves).

    pip install confluent-kafka
    socketley create stream events -p 9092 --anonymous -s
    python3 exactly-once.py
"""
import json

from confluent_kafka import Consumer, Producer, KafkaException, TopicPartition

BOOT = "localhost:9092"
consumer = Consumer({"bootstrap.servers": BOOT, "group.id": "pricer", "enable.auto.commit": False,
                     "isolation.level": "read_committed", "auto.offset.reset": "earliest"})
producer = Producer({"bootstrap.servers": BOOT, "transactional.id": "pricer-1"})
producer.init_transactions()
consumer.subscribe(["orders"])

while True:
    batch = consumer.consume(num_messages=500, timeout=1.0)
    if not batch:
        continue
    producer.begin_transaction()
    try:
        for m in batch:
            if m.error():
                continue
            order = json.loads(m.value())
            order["total"] = sum(i["price"] * i["qty"] for i in order.get("items", []))
            producer.produce("orders.priced", key=m.key(), value=json.dumps(order))
        # The offsets after the batch, committed with what it wrote.
        offsets = [TopicPartition(m.topic(), m.partition(), m.offset() + 1) for m in batch if not m.error()]
        producer.send_offsets_to_transaction(offsets, consumer.consumer_group_metadata())
        producer.commit_transaction()
    except KafkaException:
        producer.abort_transaction()
        # Read again from what was committed last.
        for tp in consumer.assignment():
            committed = consumer.committed([tp])[0]
            consumer.seek(TopicPartition(tp.topic, tp.partition, max(committed.offset, 0)))
