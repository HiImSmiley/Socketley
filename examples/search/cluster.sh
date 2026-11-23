#!/usr/bin/env bash
# Three search nodes as one cluster: every write goes through one Raft log, so a task that succeeded survives the
# loss of any one node.  Run on each machine with its own name: bash cluster.sh a|b|c
set -euo pipefail

me=${1:?usage: $0 a|b|c}
cat > /etc/socketley/search.nodes <<NODES
self  $me
node  a  http://10.0.0.1:7700
node  b  http://10.0.0.2:7700
node  c  http://10.0.0.3:7700
key   $(cat /etc/socketley/search.cluster-secret)
NODES
chmod 600 /etc/socketley/search.nodes
# The same --keys on every node, so a client's key works wherever it lands.
socketley create search find -p 7700 --keys /etc/socketley/find.keys --nodes /etc/socketley/search.nodes -s
socketley stats find | grep '^cluster_'
# A client may write to any node: a follower answers 307 to the leader (curl -L --location-trusted).
