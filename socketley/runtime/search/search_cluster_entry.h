#pragma once
// A write of a search cluster (--nodes) as an entry of its Raft log: the leader writes a task as it is enqueued, or the
// API keys after a change, and every node reads the entry back once it commits.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace socketley::search
{

struct cluster_entry
{
    std::optional<std::string> keys;   // keys.json as the leader holds it; an entry of its own, no task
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
