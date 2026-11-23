#!/usr/bin/env bash
# Three nodes of one stream, then a fourth added, one drained and removed, and the bytes spread again.
#
#   bash cluster.sh     on node a, after cluster.nodes was copied to every node (each with its own `self`)
set -euo pipefail

# On each node: the same command, its own copy of the file.
socketley create stream events -p 9092 --nodes /etc/socketley/cluster.nodes --replicas 3 --anonymous -s
socketley events nodes            # each node, its rack, voter or learner, link, which leads the controller

# A fourth node: its line appended to every node's file (`node d 10.0.0.4:9092 10.0.0.4:9192 rack=r1`), d started
# with the same file, then every node reads its file again. The controller makes d a learner and sends it the
# metadata; with `voters a b d` instead, d votes once it has caught up and c stops.
socketley events nodes reload

# c drained: nothing new placed there, its replicas moved to the others four partitions at a time under a 50 MB/s
# replication throttle, lifted when they are done; then c is no longer one of the cluster's.
socketley events nodes drain c --throttle 52428800
socketley events nodes            # c: draining, until it holds nothing
socketley events partitions --under-replicated
socketley events nodes remove c

# The replicas spread by bytes and write rate: first what it would move, then the moves.
socketley events nodes balance --dry-run
socketley events nodes balance
