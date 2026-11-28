#pragma once
// A write of a search cluster (--nodes) as an entry of its Raft log: the leader writes a task as it is enqueued, or the
// API keys after a change, and every node reads the entry back once it commits.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "../../shared/cluster/raft.h"

namespace socketley::search
{

// The uid a leader gives its next task, nothing on a node that does not lead: `next`, as its applied entries leave it,
// raised past every task the entries before its term's no-op name and its host has not applied (`applied`), and past
// the snapshot's last task where those are compacted, since all of them commit before anything it proposes.
std::optional<uint64_t> leader_next_uid(const raft::node& n, raft::index_t applied, uint64_t next);

struct cluster_entry
{
    std::optional<std::string> keys;   // keys.json as the leader holds it; an entry of its own, no task
    std::optional<std::string> meta;   // search_run::meta_json() as the leader holds it; an entry of its own, no task
    uint64_t uid{0};
    std::string type, index_uid;
    std::optional<std::string> primary_key;
    uint64_t received{0};
    std::string details;   // a JSON object, empty for none
    std::string body;
};

// The entry's bytes; `details` must be a JSON object or empty.
std::string cluster_entry_json(const cluster_entry& e);
// The entry `data` holds; false where it is not one, which a node then skips.
bool read_cluster_entry(std::string_view data, cluster_entry& out);

}   // namespace socketley::search
