#include "portmap_natpmp.h"

#include <cstring>

namespace socketley::portmap::natpmp
{

namespace
{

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

size_t write_address_request(uint8_t* out, size_t cap)
{
    if (cap < address_request_len)
        return 0;
    out[0] = 0;
    out[1] = 0;
    return address_request_len;
}

size_t write_map_request(uint8_t* out, size_t cap, bool udp, uint16_t internal, uint16_t external, uint32_t lifetime)
{
    if (cap < map_request_len)
        return 0;
    out[0] = 0;
    out[1] = udp ? 1 : 2;
    out[2] = out[3] = 0;
    put16(out + 4, internal);
    put16(out + 6, external);
    put32(out + 8, lifetime);
    return map_request_len;
}

bool parse(std::span<const uint8_t> b, answer& out)
{
    out = answer{};
    // Version 0, and an opcode with the answer's bit set.
    if (b.size() < 8 || b[0] != 0 || b[1] < 128 || b[1] > 130)
        return false;
    out.op = static_cast<uint8_t>(b[1] - 128);
    out.result = get16(b.data() + 2);
    out.epoch = get32(b.data() + 4);
    if (out.op == 0)
    {
        if (b.size() != 12)
            return false;
        std::memcpy(&out.external, b.data() + 8, 4);
        return true;
    }
    if (b.size() != 16)
        return false;
    out.internal = get16(b.data() + 8);
    out.mapped = get16(b.data() + 10);
    out.lifetime = get32(b.data() + 12);
    return true;
}

}   // namespace socketley::portmap::natpmp
