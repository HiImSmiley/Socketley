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

// Whether a node may give a task its uid now: a follower never, a leader once its host has applied through its term's
// no-op, since the uids of what the last leader appended are known only from those entries.
inline bool leader_names_tasks(const raft::node& n, raft::index_t applied)
{
    return n.current_role() == raft::role::leader && applied >= n.term_start();
}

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
