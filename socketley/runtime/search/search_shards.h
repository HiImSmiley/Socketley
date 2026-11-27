#pragma once
// What a search runtime's shards say to each other, after search::shard_marker in byte_codec form.  Shard 0 keeps the
// tasks, the keys and the indexes' list: another shard hands it every request that is not a search, whole (forward);
// it runs each task and gives every partition its share to the shard that writes it (apply); once a task is done it
// tells every shard to read the index's partitions again and what the index now is (refresh), and answers the task
// only after all have.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/ipc/call_markers.h"

namespace socketley::search
{

enum class shard_kind : uint8_t
{
    forward = 1,
    apply   = 2,
    refresh = 3,
    // A task that ended on shard 0, for the task streams the others hold.
    task_event = 4,
    // Live fields' values set (x-socketley-live), for every shard's copy of the index's partitions.
    live = 5,
};

// The kind a sibling's request is, false for none.
bool shard_kind_of(std::string_view payload, shard_kind& out);

// A request another shard took, for shard 0 to answer as if it had taken it.
struct forwarded
{
    std::string method, path, query, body, content_type, authorization, origin, peer;
    bool include_metadata{false};
    // A Typesense client's X-TYPESENSE-API-KEY, which shard 0 answers it by.
    bool has_typesense_key{false};
    std::string typesense_key;
    // What the shard that took the request knows of its connection and shard 0 cannot: whether it came from this
    // machine or the entrance (ES Basic), and the media type an ES client is answered in.
    bool local{false};
    std::string accept;
};
std::string encode_forward(const forwarded& f);
bool decode_forward(std::string_view in, forwarded& out);
std::string encode_answer(int status, std::string_view extra, std::string_view body);
// A task event as shard 0 numbered it: its sequence number, its name (the task's status), the task's JSON.
std::string encode_task_event(uint64_t seq, std::string_view name, std::string_view json);
bool decode_task_event(std::string_view in, uint64_t& seq, std::string& name, std::string& json);
bool decode_answer(std::string_view in, int& status, std::string& extra, std::string& body);

// One change to a partition, as shard 0 made it: its kind as write_op::kind numbers it, and a document's JSON, a key,
// or a filter's JSON.
struct part_op
{
    uint8_t kind{0};
    bool only_existing{false};
    std::string text;
};

// A task's share for the partitions `parts` of an index that one shard writes.
struct part_apply
{
    std::string uid;
    uint32_t partitions{1};
    std::vector<uint32_t> parts;
    std::string pk;   // empty: none yet
    bool force_pk{false};
    std::string settings;   // the whole settings object after the task, or empty where it changes none
    std::vector<part_op> ops;
};
std::string encode_apply(const part_apply& a);
bool decode_apply(std::string_view in, part_apply& out);
// Empty `code` where every partition took it; `deleted` documents it took away.
std::string encode_applied(std::string_view code, std::string_view error, uint64_t deleted);
bool decode_applied(std::string_view in, std::string& code, std::string& error, uint64_t& deleted);

// Live values for index `uid`: each a key, a field and a value, `has` false for none.
struct live_set
{
    std::string uid;
    struct one
    {
        std::string key, field, value;
        bool has{false};
    };
    std::vector<one> changes;
};
std::string encode_live(const live_set& l);
bool decode_live(std::string_view in, live_set& out);

// An index as shard 0 has it after a task, or gone.
struct part_refresh
{
    std::string uid;
    bool gone{false};
    // Its partitions are other files now (a repartition), so each shard opens them anew.
    bool reopen{false};
    uint32_t partitions{1};
    int64_t created_ns{0}, updated_ns{0};
    std::string settings;
    std::string features;   // the experimental features, as a JSON object
};
std::string encode_refresh(const part_refresh& r);
bool decode_refresh(std::string_view in, part_refresh& out);

}   // namespace socketley::search
