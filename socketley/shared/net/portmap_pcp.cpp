#include "portmap_pcp.h"

#include <cstring>

namespace socketley::portmap::pcp
{

namespace
{

constexpr uint8_t opcode_map = 1;
constexpr uint8_t answer_bit = 0x80;

void put16(uint8_t* p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

void put32(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

uint16_t get16(const uint8_t* p)
{
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

uint32_t get32(const uint8_t* p)
{
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) | (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

}   // namespace

address mapped_v4(const uint8_t v4[4])
{
    address a{};
    a[10] = a[11] = 0xff;
    std::memcpy(a.data() + 12, v4, 4);
    return a;
}

bool is_v4(const address& a, uint8_t v4[4])
{
    static constexpr uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (std::memcmp(a.data(), prefix, sizeof prefix) != 0)
        return false;
    std::memcpy(v4, a.data() + 12, 4);
    return true;
}

size_t write_map(uint8_t* out, size_t cap, const address& client, const nonce& n, uint8_t proto, uint16_t internal,
                 uint16_t wish_port, const address& wish, uint32_t lifetime)
{
    if (cap < map_len)
        return 0;
    std::memset(out, 0, map_len);
    out[0] = version;
    out[1] = opcode_map;
    put32(out + 4, lifetime);
    std::memcpy(out + 8, client.data(), client.size());
    std::memcpy(out + 24, n.data(), n.size());
    out[36] = proto;
    put16(out + 40, internal);
    put16(out + 42, wish_port);
    std::memcpy(out + 44, wish.data(), wish.size());
    return map_len;
}

bool parse(std::span<const uint8_t> b, answer& out)
{
    out = answer{};
    // A multiple of four of at least the MAP's sixty, at most what PCP lets a message be.
    if (b.size() < map_len || b.size() > 1100 || b.size() % 4 != 0 || b[0] != version || b[1] != (answer_bit | opcode_map))
        return false;
    out.result = b[3];
    out.lifetime = get32(b.data() + 4);
    out.epoch = get32(b.data() + 8);
    std::memcpy(out.n.data(), b.data() + 24, out.n.size());
    out.proto = b[36];
    out.internal = get16(b.data() + 40);
    out.external = get16(b.data() + 42);
    std::memcpy(out.addr.data(), b.data() + 44, out.addr.size());
    return true;
}

bool unsupported_version(std::span<const uint8_t> b)
{
    // A NAT-PMP router's answer to a version it does not speak: version 0, result 1; a PCP one's: result 1 too.
    if (b.size() >= 8 && b[0] == 0 && b[1] >= 128)
        return get16(b.data() + 2) == 1;
    return b.size() >= 24 && (b[1] & answer_bit) && b[3] == 1;
}

}   // namespace socketley::portmap::pcp
