#!/usr/bin/env python3
"""A KIP-848 consumer group with confluent-kafka against a stream: the broker assigns the partitions, so a member
joining or leaving moves only the partitions that have to move, and the others keep reading.

    pip install confluent-kafka        # librdkafka 2.4 or later
    python3 consume-kip848.py localhost:9092 billing '^orders.*'   # a topic, or a regex starting with ^
    python3 consume-kip848.py localhost:9092 billing orders range  # the range assignor instead of uniform
"""
import sys

import confluent_kafka

bootstrap, group, topic = sys.argv[1], sys.argv[2], sys.argv[3]
conf = {"bootstrap.servers": bootstrap, "group.id": group, "group.protocol": "consumer",
        "auto.offset.reset": "earliest"}
if len(sys.argv) > 4:
    conf["group.remote.assignor"] = sys.argv[4]
consumer = confluent_kafka.Consumer(conf)
consumer.subscribe([topic], on_assign=lambda c, ps: print("assigned", [(p.topic, p.partition) for p in ps]),
                   on_revoke=lambda c, ps: print("revoked", [(p.topic, p.partition) for p in ps]))
try:
    while True:
        m = consumer.poll(1.0)
        if m is not None and not m.error():
            print(m.topic(), m.partition(), m.offset(), m.key(), m.value())
finally:
    consumer.close()
