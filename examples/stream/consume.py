#!/usr/bin/env python3
"""A consumer group with kafka-python against a stream, unchanged from what it would be against Kafka.

    pip install kafka-python
    python3 consume.py localhost:9092 billing orders
"""
import sys

from kafka import KafkaConsumer

bootstrap, group, topic = sys.argv[1], sys.argv[2], sys.argv[3]
consumer = KafkaConsumer(topic, bootstrap_servers=bootstrap, group_id=group, auto_offset_reset="earliest",
                         enable_auto_commit=True)
for message in consumer:
    print(message.partition, message.offset, message.key, message.value)
