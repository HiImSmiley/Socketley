#include "stun_codec.h"

#include <cstring>

#include <netinet/in.h>

#include "../util/crc.h"

namespace socketley::stun
{

namespace
{

constexpr uint16_t attr_mapped = 0x0001;
constexpr uint16_t attr_xor_mapped = 0x0020;
// What some servers from before RFC 5389 sent XOR-MAPPED-ADDRESS as.
constexpr uint16_t attr_xor_mapped_old = 0x8020;
constexpr uint16_t attr_fingerprint = 0x8028;
constexpr uint32_t fingerprint_xor = 0x5354554e;

uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>(p[0] << 8 | p[1]); }
uint32_t be32(const uint8_t* p) { return uint32_t{p[0]} << 24 | uint32_t{p[1]} << 16 | uint32_t{p[2]} << 8 | p[3]; }
void put16(uint8_t* p, uint16_t v) { p[0] = static_cast<uint8_t>(v >> 8); p[1] = static_cast<uint8_t>(v); }
void put32(uint8_t* p, uint32_t v)
{
    put16(p, static_cast<uint16_t>(v >> 16));
    put16(p + 2, static_cast<uint16_t>(v));
}

// The header with the 16 bytes after the length as given, and the length of what follows.
void header(uint8_t* out, uint16_t type, uint16_t length, const uint8_t* id16)
{
    put16(out, type);
    put16(out + 2, length);
    std::memcpy(out + 4, id16, 16);
}

void cookie_and(const txid& id, uint8_t* id16)
{
    put32(id16, magic_cookie);
    std::memcpy(id16 + 4, id.b, 12);
}

// FINGERPRINT at `at`, the header's length already counting it.
void seal(uint8_t* out, size_t at)
{
    put16(out + at, attr_fingerprint);
    put16(out + at + 2, 4);
    put32(out + at + 4, crc::crc32(out, at) ^ fingerprint_xor);
}

// An address attribute at `out`: XOR'd with the cookie and transaction id (`id16`) or plain; its length, 0 when
// `seen` is neither family.
size_t address_attr(uint8_t* out, uint16_t type, const sockaddr_storage& seen, const uint8_t* id16, bool xored)
{
    uint8_t addr[16];
    size_t n;
    uint16_t port;
    uint8_t family;
    if (seen.ss_family == AF_INET)
    {
        const auto& in = reinterpret_cast<const sockaddr_in&>(seen);
        std::memcpy(addr, &in.sin_addr, 4);
        port = ntohs(in.sin_port);
        n = 4;
        family = 1;
    }
    else if (seen.ss_family == AF_INET6)
    {
        const auto& in6 = reinterpret_cast<const sockaddr_in6&>(seen);
        std::memcpy(addr, &in6.sin6_addr, 16);
        port = ntohs(in6.sin6_port);
        n = 16;
        family = 2;
    }
    else
        return 0;
    if (xored)
    {
        port ^= static_cast<uint16_t>(magic_cookie >> 16);
        for (size_t i = 0; i < n; ++i)
            addr[i] ^= id16[i];
    }
    put16(out, type);
    put16(out + 2, static_cast<uint16_t>(4 + n));
    out[4] = 0;
    out[5] = family;
    put16(out + 6, port);
    std::memcpy(out + 8, addr, n);
    return 8 + n;
}

bool read_address(const uint8_t* v, size_t len, const uint8_t* id16, bool xored, sockaddr_storage& out)
{
    if (len < 8)
        return false;
    uint16_t port = be16(v + 2);
    if (xored)
        port ^= static_cast<uint16_t>(magic_cookie >> 16);
    out = sockaddr_storage{};
    if (v[1] == 1 && len == 8)
    {
        auto& in = reinterpret_cast<sockaddr_in&>(out);
        in.sin_family = AF_INET;
        in.sin_port = htons(port);
        uint8_t a[4];
        for (size_t i = 0; i < 4; ++i)
            a[i] = static_cast<uint8_t>(v[4 + i] ^ (xored ? id16[i] : 0));
        std::memcpy(&in.sin_addr, a, 4);
        return true;
    }
    if (v[1] == 2 && len == 20)
    {
        auto& in6 = reinterpret_cast<sockaddr_in6&>(out);
        in6.sin6_family = AF_INET6;
        in6.sin6_port = htons(port);
        uint8_t a[16];
        for (size_t i = 0; i < 16; ++i)
            a[i] = static_cast<uint8_t>(v[4 + i] ^ (xored ? id16[i] : 0));
        std::memcpy(&in6.sin6_addr, a, 16);
        return true;
    }
    return false;
}

}   // namespace

size_t write_binding_request(uint8_t* out, size_t cap, const txid& id, bool fingerprint)
{
    const size_t n = header_size + (fingerprint ? 8 : 0);
    if (cap < n)
        return 0;
    uint8_t id16[16];
    cookie_and(id, id16);
    header(out, binding_request, static_cast<uint16_t>(n - header_size), id16);
    if (fingerprint)
        seal(out, header_size);
    return n;
}

size_t write_binding_success(uint8_t* out, size_t cap, const txid& id, const sockaddr_storage& seen, bool fingerprint)
{
    if (cap < 52)
        return 0;
    uint8_t id16[16];
    cookie_and(id, id16);
    const size_t a = address_attr(out + header_size, attr_xor_mapped, seen, id16, true);
    if (a == 0)
        return 0;
    const size_t n = header_size + a + (fingerprint ? 8 : 0);
    header(out, binding_success, static_cast<uint16_t>(n - header_size), id16);
    if (fingerprint)
        seal(out, header_size + a);
    return n;
}

size_t write_binding_answer(uint8_t* out, size_t cap, const message_view& request, const sockaddr_storage& seen)
{
    if (!request.classic)
        return write_binding_success(out, cap, request.id, seen, request.fingerprint);
    if (cap < 52)
        return 0;
    const size_t a = address_attr(out + header_size, attr_mapped, seen, request.id16, false);
    if (a == 0)
        return 0;
    header(out, binding_success, static_cast<uint16_t>(a), request.id16);
    return header_size + a;
}

parse read(std::span<const uint8_t> in, message_view& out)
{
    if (in.size() < header_size)
        return parse::short_input;
    const uint8_t* p = in.data();
    const uint16_t length = be16(p + 2);
    if ((p[0] & 0xC0) != 0 || length % 4 != 0)
        return parse::not_stun;
    if (in.size() < header_size + length)
        return parse::short_input;
    if (in.size() > header_size + length)
        return parse::not_stun;
    message_view m;
    m.type = be16(p);
    m.classic = be32(p + 4) != magic_cookie;
    m.id16 = p + 4;
    std::memcpy(m.id.b, p + 8, 12);
    m.attributes = in.subspan(header_size, length);
    size_t at = 0;
    while (at < length)
    {
        if (length - at < 4)
            return parse::bad_attr;
        const uint16_t type = be16(m.attributes.data() + at);
        const size_t len = be16(m.attributes.data() + at + 2);
        const size_t padded = (len + 3) & ~size_t{3};
        if (length - at - 4 < padded)
            return parse::bad_attr;
        if (m.fingerprint)
            // Nothing follows FINGERPRINT.
            return parse::bad_attr;
        if (type == attr_fingerprint)
        {
            if (len != 4)
                return parse::bad_attr;
            const size_t before = header_size + at;
            if ((crc::crc32(p, before) ^ fingerprint_xor) != be32(p + before + 4))
                return parse::bad_fingerprint;
            m.fingerprint = true;
        }
        at += 4 + padded;
    }
    out = m;
    return parse::ok;
}

bool mapped_address(const message_view& m, sockaddr_storage& out)
{
    const uint8_t* plain = nullptr;
    size_t plain_len = 0;
    for (size_t at = 0; at + 4 <= m.attributes.size();)
    {
        const uint8_t* a = m.attributes.data() + at;
        const uint16_t type = be16(a);
        const size_t len = be16(a + 2);
        if ((type == attr_xor_mapped || type == attr_xor_mapped_old) && !m.classic)
            return read_address(a + 4, len, m.id16, true, out);
        if (type == attr_mapped && !plain)
        {
            plain = a + 4;
            plain_len = len;
        }
        at += 4 + ((len + 3) & ~size_t{3});
    }
    return plain && read_address(plain, plain_len, m.id16, false, out);
}

bool looks_like_stun(std::span<const uint8_t> in)
{
    return in.size() >= header_size && (in[0] & 0xC0) == 0 && be32(in.data() + 4) == magic_cookie;
}

}   // namespace socketley::stun
