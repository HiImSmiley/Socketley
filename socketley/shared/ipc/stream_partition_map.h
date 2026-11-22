#pragma once
// Which shard of a stream leads each partition, as the stream writes it to `<state>/stream/<name>/partitions`, and the
// partition a keyed record goes to, as the Java client's default partitioner picks it: so a process of another
// runtime (Lua, a bridge, a route) chooses the partition and the shard itself and sends to `<name>#<shard>`, as a
// cluster client of the cache picks its shard (cache_shard_map.h).
//
// The file, replaced whole:
//   shards <n>
//   topic <name> <shard of partition 0> <shard of partition 1> …
// a topic a line; a Kafka topic name holds no space.
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../persist/watched_file.h"

namespace socketley::stream
{

// murmur2 as org.apache.kafka.common.utils.Utils.murmur2, seed 0x9747b28c.
inline int32_t murmur2(std::string_view data)
{
    const uint32_t m = 0x5bd1e995u;
    const auto length = static_cast<uint32_t>(data.size());
    uint32_t h = 0x9747b28cu ^ length;
    const auto* p = reinterpret_cast<const unsigned char*>(data.data());
    const uint32_t blocks = length / 4;
    for (uint32_t i = 0; i < blocks; ++i)
    {
        uint32_t k = static_cast<uint32_t>(p[i * 4]) | static_cast<uint32_t>(p[i * 4 + 1]) << 8 |
                     static_cast<uint32_t>(p[i * 4 + 2]) << 16 | static_cast<uint32_t>(p[i * 4 + 3]) << 24;
        k *= m;
        k ^= k >> 24;
        k *= m;
        h *= m;
        h ^= k;
    }
    const uint32_t tail = length & ~3u;
    switch (length % 4)
    {
        case 3: h ^= static_cast<uint32_t>(p[tail + 2]) << 16; [[fallthrough]];
        case 2: h ^= static_cast<uint32_t>(p[tail + 1]) << 8; [[fallthrough]];
        case 1:
            h ^= static_cast<uint32_t>(p[tail]);
            h *= m;
            break;
        default:
            break;
    }
    h ^= h >> 13;
    h *= m;
    h ^= h >> 15;
    return static_cast<int32_t>(h);
}

// The Java default partitioner's choice for a keyed record: murmur2, sign bit cleared, modulo the partitions.
inline uint32_t partition_for_key(std::string_view key, uint32_t partitions)
{
    return partitions ? (static_cast<uint32_t>(murmur2(key)) & 0x7fffffffu) % partitions : 0;
}

struct partition_map
{
    struct topic
    {
        std::string name;
        std::vector<uint32_t> shards;   // one a partition
    };
    uint32_t shard_count{1};
    std::vector<topic> topics;

    const topic* find(std::string_view name) const
    {
        for (const auto& t : topics)
            if (t.name == name)
                return &t;
        return nullptr;
    }

    // The shard that leads `partition` of `name`; false for a topic or partition the map does not have.
    bool shard_of(std::string_view name, uint32_t partition, uint32_t& shard) const
    {
        const topic* t = find(name);
        if (!t || partition >= t->shards.size())
            return false;
        shard = t->shards[partition];
        return true;
    }

    // Where a record with `key` goes: its partition by murmur2 and that partition's shard.
    bool place(std::string_view name, std::string_view key, uint32_t& partition, uint32_t& shard) const
    {
        const topic* t = find(name);
        if (!t || t->shards.empty())
            return false;
        partition = partition_for_key(key, static_cast<uint32_t>(t->shards.size()));
        shard = t->shards[partition];
        return true;
    }

    std::string text() const
    {
        std::string out = "shards " + std::to_string(shard_count) + "\n";
        for (const auto& t : topics)
        {
            out += "topic ";
            out += t.name;
            for (const uint32_t s : t.shards)
                out += ' ' + std::to_string(s);
            out += '\n';
        }
        return out;
    }
};

// The map in `text`; false with `why` for a line it is not, or a shard at or past the count.
inline bool parse_partition_map(std::string_view text, partition_map& out, std::string& why)
{
    partition_map m;
    bool had_count = false;
    size_t line_no = 0;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        ++line_no;
        std::vector<std::string_view> w;
        for (size_t at = 0; at < line.size();)
        {
            const size_t start = line.find_first_not_of(" \t\r", at);
            if (start == std::string_view::npos)
                break;
            const size_t end = line.find_first_of(" \t\r", start);
            w.push_back(line.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
            at = end == std::string_view::npos ? line.size() : end;
        }
        if (w.empty())
            continue;
        const auto number = [](std::string_view s, uint32_t& v) {
            const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
            return r.ec == std::errc{} && r.ptr == s.data() + s.size();
        };
        const std::string at = "line " + std::to_string(line_no) + ": ";
        if (w[0] == "shards" && w.size() == 2 && !had_count)
        {
            if (!number(w[1], m.shard_count) || m.shard_count == 0)
                return why = at + "a shard count is a number from 1", false;
            had_count = true;
        }
        else if (w[0] == "topic" && w.size() >= 2 && had_count)
        {
            if (m.find(w[1]))
                return why = at + "the topic " + std::string(w[1]) + " a second time", false;
            partition_map::topic t{std::string(w[1]), {}};
            for (size_t i = 2; i < w.size(); ++i)
            {
                uint32_t s = 0;
                if (!number(w[i], s) || s >= m.shard_count)
                    return why = at + "a partition's shard is a number below " + std::to_string(m.shard_count), false;
                t.shards.push_back(s);
            }
            m.topics.push_back(std::move(t));
        }
        else
            return why = at + "neither `shards <n>` first nor `topic <name> <shard>…`", false;
    }
    if (!had_count)
        return why = "no `shards <n>` line", false;
    out = std::move(m);
    return true;
}

// The file a stream's state directory holds the map in.
inline std::string partition_map_path(const std::string& stream_state_dir)
{
    return stream_state_dir + "/partitions";
}

// A stream's map read again whenever the stream replaced it; refresh() at each look, value() for the last good one.
class partition_map_watch
{
public:
    void watch(const std::string& stream_state_dir) { m_file.set_path(partition_map_path(stream_state_dir)); }
    bool refresh(std::string& why)
    {
        return m_file.refresh([](partition_map& out, std::string_view text, std::string& w) {
            return parse_partition_map(text, out, w);
        }, why);
    }
    const partition_map& value() const { return m_file.value(); }

private:
    socketley::watched<partition_map> m_file;
};

}   // namespace socketley::stream
