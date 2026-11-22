#pragma once
// A stream's cluster (--nodes, P2): its nodes, which of them vote for the controller, and the key their greetings are
// signed with. The lines have the form of a storage cluster's file (runtime/storage/cluster.h), with two addresses a
// node and `voters`:
//   self <name>                                         the node this runtime is
//   node <name> <client host:port> <node host:port> [rack=<r>] [ca=<file>]
//                                                       every node, this one included: the address clients reach its
//                                                       Kafka port at (its shards on the ports after), and the port the
//                                                       controller and the replication speak on
//   voters <name> ...                                   the controller's voters; unless given the first 1, 3 or 5
//   key <name> <secret>                                 what the nodes prove themselves with, the same in every file
// A node's number is its place in the file, from 0; its shards are brokers 1000 × number + shard.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::stream
{

struct cluster_node
{
    std::string name;
    std::string client_host;
    uint16_t client_port{0};
    std::string node_host;
    uint16_t node_port{0};
    std::string rack;
    std::string ca;
    uint32_t number{0};
};

struct nodes_config
{
    std::string self;
    std::vector<cluster_node> nodes;
    std::vector<std::string> voters;
    std::string key_name, secret;

    const cluster_node* find(std::string_view name) const
    {
        for (const auto& n : nodes)
            if (n.name == name)
                return &n;
        return nullptr;
    }
    const cluster_node* self_node() const { return find(self); }
    bool is_voter(std::string_view name) const
    {
        for (const auto& v : voters)
            if (v == name)
                return true;
        return false;
    }
};

// A broker's id: 1000 × node + shard, so a node of up to 1000 shards has ids of its own.
inline int32_t broker_of(uint32_t node, uint32_t shard) { return static_cast<int32_t>(node * 1000 + shard); }
inline uint32_t node_of_broker(int32_t broker) { return static_cast<uint32_t>(broker) / 1000; }
inline uint32_t shard_of_broker(int32_t broker) { return static_cast<uint32_t>(broker) % 1000; }

// False with `why` (naming the line) for a file that names no `self` among its nodes, a node twice, an address that
// is none, a voter that is no node, or no key. The key is never in `why`.
bool parse_nodes(std::string_view text, nodes_config& out, std::string& why);
bool load_nodes(const std::string& path, nodes_config& out, std::string& why);

}   // namespace socketley::stream
