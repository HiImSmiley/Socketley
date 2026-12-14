#pragma once
// A sharded db: shard 0 writes the one log and every shard reads it, so N cores answer reads and one stream of syncs
// takes every write. The others take what they read from the same files as shard 0 makes them durable, and send it
// the writes, in the frames here.
#include <cstdint>
#include <string>
#include <string_view>

#include "db_store.h"
#include "../../shared/ipc/call_markers.h"

namespace socketley::db
{

// A single document's write the reading shard shaped as shard 0 would (store::shape, store::patched), so shard 0 only
// judges it against what it holds: the document's text, and for a patch the record and version it was made of.
struct shaped_write
{
    write_op::kind_t kind{write_op::put};
    uint64_t base_v{0};
    uint64_t base_seq{0};
    bool owner_set{false};
    std::string_view owner;
    std::string_view json;
};

struct crossing
{
    principal who;
    std::string_view method;
    std::string_view path;
    // A shaped put's or insert's is empty; a shaped patch's changes, made again when the document moved on.
    std::string_view body;
    std::string_view if_match;
    std::string_view if_none_match;
    bool shaped{false};
    shaped_write shape{};
};

std::string encode_crossing(const crossing& c);
// False when it is not one; the views are into `in`.
bool decode_crossing(std::string_view in, crossing& out);

std::string encode_crossing_reply(int status, uint64_t version, std::string_view body);
bool decode_crossing_reply(std::string_view in, int& status, uint64_t& version, std::string_view& body);

}   // namespace socketley::db
