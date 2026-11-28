#pragma once
// The Internet checksum (RFC 1071): the ones' complement sum of 16-bit words, folded and complemented, as IPv4, TCP and
// UDP carry it; the pseudo-header the transport's is taken over; and the incremental update when one word of a
// summed header changes (RFC 1624), so a field rewritten in place keeps a valid checksum without a second pass.
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace socketley::net::inet_checksum
{

// The sum of `data` added to `acc`, not folded: big-endian 16-bit words, an odd last byte as its high half. Summed
// eight bytes a load in the machine's order and swapped once at the end, which the ones' complement sum allows
// (RFC 1071 2(B)): the byte loop it replaces cost half a core at a million packets a second.
inline uint32_t sum(const uint8_t* data, size_t n, uint32_t acc = 0)
{
    static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "the native sum below is swapped as little-endian");
    uint64_t s = 0;
    while (n >= 8)
    {
        uint64_t v;
        std::memcpy(&v, data, 8);
        s += (v & 0xffffffff) + (v >> 32);
        data += 8;
        n -= 8;
    }
    if (n >= 4)
    {
        uint32_t v;
        std::memcpy(&v, data, 4);
        s += v;
        data += 4;
        n -= 4;
    }
    if (n >= 2)
    {
        uint16_t v;
        std::memcpy(&v, data, 2);
        s += v;
        data += 2;
        n -= 2;
    }
    if (n)
        s += *data;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    const uint32_t be = static_cast<uint32_t>(((s & 0xff) << 8) | (s >> 8));
    uint64_t t = uint64_t{acc} + be;
    while (t >> 32)
        t = (t & 0xffffffff) + (t >> 32);
    return static_cast<uint32_t>(t);
}

// `acc` folded to 16 bits, not complemented: what a field holds for a checksum the kernel finishes (CHECKSUM_PARTIAL).
inline uint16_t fold_only(uint32_t acc)
{
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    return static_cast<uint16_t>(acc);
}

// `acc` folded and complemented: the checksum itself.
inline uint16_t fold(uint32_t acc)
{
    return static_cast<uint16_t>(~fold_only(acc));
}

// The pseudo-header's sum for a transport of protocol `proto` and `len` bytes in the IPv4 or IPv6 packet at `ip`.
inline uint32_t pseudo(const uint8_t* ip, bool v6, uint8_t proto, size_t len)
{
    uint64_t s = v6 ? sum(ip + 8, 32) : sum(ip + 12, 8);
    s += proto + (len & 0xffff) + (len >> 16);
    while (s >> 32)
        s = (s & 0xffffffff) + (s >> 32);
    return static_cast<uint32_t>(s);
}

// The checksum `check` once a 16-bit word it covers changed from `old_word` to `new_word` (RFC 1624 eqn. 3).
inline uint16_t update(uint16_t check, uint16_t old_word, uint16_t new_word)
{
    uint32_t s = static_cast<uint16_t>(~check);
    s += static_cast<uint16_t>(~old_word);
    s += new_word;
    return fold(s);
}

}   // namespace socketley::net::inet_checksum
