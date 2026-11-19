#pragma once
// The words the daemon, a sibling shard and other runtimes send a stream's worker over the request channel: a frame
// opening with command_prefix, a verb byte, then its fields as socketley::bytes writes them.
#include <cstdint>
#include <string>
#include <string_view>

#include "../../shared/util/byte_codec.h"

namespace socketley::stream
{

inline constexpr std::string_view command_prefix = "\x02skl-stream\n";

enum class verb : uint8_t
{
    topics = 1,          // -> a line per topic
    topic_create = 2,    // name, partitions, "k=v" lines -> "ok" or "error: ..."
    topic_delete = 3,    // name
    topic_show = 4,      // name -> its partitions and settings
    where = 5,           // topic, partition (or all ones for "pick by key"), key -> "<partition> <shard>"
    produce = 6,         // topic, partition, key, key null, value, "k=v" header lines -> "<partition> <offset>"
    consume = 7,         // topic, partition, from (as text), count -> records
    groups = 8,          // -> a line per group
    group_show = 9,      // name -> members and offsets with lag
    topics_changed = 10, // shard 0 to a sibling: read the topics file again
    kafka = 11,          // a sibling to shard 0: a Kafka request only it answers, as bytes -> the answer's bytes
};

inline std::string command(verb v)
{
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(v));
    return w.take();
}

}   // namespace socketley::stream
