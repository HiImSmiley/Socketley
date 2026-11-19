#pragma once
// Protocol Buffers on the wire, without generated code: tags and wire types read as a view over the bytes, every
// length checked against what is left, and fields written with the varints of byte_codec.h. Prometheus' remote write
// reads and writes with it, and so may LiveKit's and Nakama's frames and Kafka's client metrics (KIP-714).
#include <bit>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include "byte_codec.h"

namespace socketley::protobuf
{

enum wire : uint32_t { wire_varint = 0, wire_fixed64 = 1, wire_bytes = 2, wire_fixed32 = 5 };

struct reader
{
    const uint8_t* p;
    const uint8_t* end;

    bool done() const { return p == end; }

    // At most ten bytes, the tenth holding the 64th bit and nothing above it.
    bool varint(uint64_t& v)
    {
        size_t pos = 0;
        const size_t left = static_cast<size_t>(end - p);
        if (!socketley::bytes::load_uvarint(p, left, pos, v, 10))
            return false;
        p += pos;
        return true;
    }

    bool tag(uint32_t& field, uint32_t& type)
    {
        uint64_t t;
        if (!varint(t) || t > 0xffffffffu)
            return false;
        field = static_cast<uint32_t>(t >> 3);
        type = static_cast<uint32_t>(t & 7);
        return field != 0;
    }

    // A length-delimited field as a view into the bytes; false when its length runs past them.
    bool bytes(std::string_view& out)
    {
        uint64_t n;
        if (!varint(n) || n > static_cast<uint64_t>(end - p))
            return false;
        out = {reinterpret_cast<const char*>(p), static_cast<size_t>(n)};
        p += n;
        return true;
    }

    bool fixed64(uint64_t& v)
    {
        if (end - p < 8)
            return false;
        std::memcpy(&v, p, 8);
        if constexpr (std::endian::native == std::endian::big)
            v = std::byteswap(v);
        p += 8;
        return true;
    }

    bool fixed32(uint32_t& v)
    {
        if (end - p < 4)
            return false;
        std::memcpy(&v, p, 4);
        if constexpr (std::endian::native == std::endian::big)
            v = std::byteswap(v);
        p += 4;
        return true;
    }

    // A field this reader does not take, passed over as its wire type says; groups are refused.
    bool skip(uint32_t type)
    {
        uint64_t v;
        uint32_t w;
        std::string_view s;
        switch (type)
        {
            case wire_varint: return varint(v);
            case wire_fixed64: return fixed64(v);
            case wire_bytes: return bytes(s);
            case wire_fixed32: return fixed32(w);
            default: return false;
        }
    }
};

inline reader sub(std::string_view s)
{
    const auto* b = reinterpret_cast<const uint8_t*>(s.data());
    return {b, b + s.size()};
}

inline size_t varint_size(uint64_t v) { return socketley::bytes::uvarint_size(v); }
inline void put_varint(std::string& out, uint64_t v) { socketley::bytes::append_uvarint(out, v); }

inline void put_tag(std::string& out, uint32_t field, wire type)
{
    put_varint(out, (static_cast<uint64_t>(field) << 3) | type);
}

inline void put_bytes(std::string& out, uint32_t field, std::string_view s)
{
    put_tag(out, field, wire_bytes);
    put_varint(out, s.size());
    out += s;
}

}   // namespace socketley::protobuf
