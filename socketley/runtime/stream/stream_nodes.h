#pragma once
// A stream's cluster (--nodes, P2): the nodes file of shared/cluster/nodes_file.h, whose `voters` vote for the
// controller and whose client address is where clients reach a node's Kafka port (its shards on the ports after).
// A node's shards are brokers 1000 × number + shard.
#include <cstdint>

#include "../../shared/cluster/nodes_file.h"

namespace socketley::stream
{

using socketley::cluster::cluster_node;
using socketley::cluster::load_nodes;
using socketley::cluster::nodes_config;
using socketley::cluster::parse_nodes;

// A broker's id: 1000 × node + shard, so a node of up to 1000 shards has ids of its own.
inline int32_t broker_of(uint32_t node, uint32_t shard) { return static_cast<int32_t>(node * 1000 + shard); }
inline uint32_t node_of_broker(int32_t broker) { return static_cast<uint32_t>(broker) / 1000; }
inline uint32_t shard_of_broker(int32_t broker) { return static_cast<uint32_t>(broker) % 1000; }

}   // namespace socketley::stream
