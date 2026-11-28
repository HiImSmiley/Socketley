#pragma once
// The two notes a relay and its sibling shards, and the relays of one region, send each other: 'H' what one holds
// (its nodes' links by id and its DERP clients by key, beside the shard it is), and 'P' a packet for a node or a DERP
// client with whom it is from. One reader and one writer for both senders, so neither reads past what came.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/util/byte_codec.h"

namespace socketley::mesh::relay_note
{

inline constexpr size_t key_bytes = 32;

struct holdings
{
    uint32_t shard{0};
    std::vector<uint32_t> links;
    std::vector<std::string> derp;
};

struct packet
{
    uint32_t to_id{0}, from_id{0};
    std::string_view to_key, from_key;
    std::string_view bytes;
};

inline std::string write(const holdings& h)
{
    std::string out = "H";
    bytes::append32(out, h.shard);
    bytes::append32(out, static_cast<uint32_t>(h.links.size()));
    for (const uint32_t id : h.links)
        bytes::append32(out, id);
    bytes::append32(out, static_cast<uint32_t>(h.derp.size()));
    for (const std::string& key : h.derp)
        out += key.size() == key_bytes ? key : std::string(key_bytes, '\0');
    return out;
}

// A packet's note; a key that is none goes as 32 zero bytes.
inline std::string write(uint32_t to_id, std::string_view to_key, uint32_t from_id, std::string_view from_key,
                         std::string_view payload)
{
    std::string out = "P";
    bytes::append32(out, to_id);
    out += to_key.size() == key_bytes ? std::string(to_key) : std::string(key_bytes, '\0');
    bytes::append32(out, from_id);
    out += from_key.size() == key_bytes ? std::string(from_key) : std::string(key_bytes, '\0');
    out += payload;
    return out;
}

namespace detail
{
inline bool u32(std::string_view& s, uint32_t& v)
{
    if (s.size() < 4)
        return false;
    v = bytes::load32(s.data());
    s.remove_prefix(4);
    return true;
}
}   // namespace detail

// What an 'H' note says, as far as it came: the ids and keys that are whole, a count past them read as what there is;
// false for another note or one cut before its shard and count.
inline bool read(std::string_view note, holdings& out)
{
    out = holdings{};
    if (note.empty() || note[0] != 'H')
        return false;
    std::string_view r = note.substr(1);
    uint32_t links = 0, keys = 0;
    if (!detail::u32(r, out.shard) || !detail::u32(r, links))
        return false;
    for (uint32_t i = 0, id = 0; i < links && detail::u32(r, id); ++i)
        out.links.push_back(id);
    if (detail::u32(r, keys))
        for (uint32_t i = 0; i < keys && r.size() >= key_bytes; ++i, r.remove_prefix(key_bytes))
            out.derp.emplace_back(r.substr(0, key_bytes));
    return true;
}

// What a 'P' note says: its two ids and keys, the packet the rest; false for another note or one cut short of them.
inline bool read(std::string_view note, packet& out)
{
    out = packet{};
    if (note.empty() || note[0] != 'P')
        return false;
    std::string_view r = note.substr(1);
    if (!detail::u32(r, out.to_id) || r.size() < key_bytes)
        return false;
    out.to_key = r.substr(0, key_bytes);
    r.remove_prefix(key_bytes);
    if (!detail::u32(r, out.from_id) || r.size() < key_bytes)
        return false;
    out.from_key = r.substr(0, key_bytes);
    r.remove_prefix(key_bytes);
    out.bytes = r;
    return true;
}

}   // namespace socketley::mesh::relay_note
