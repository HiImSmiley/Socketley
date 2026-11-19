#pragma once
// MD4 (RFC 1320), which NTLM's password hash is made with and OpenSSL 3 keeps only in its legacy provider. It is
// broken as a hash; here it is what turns a password into the NT hash a Windows client proves it knows.
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace socketley::crypto
{

inline std::array<uint8_t, 16> md4(std::string_view msg)
{
    uint32_t h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    const auto rol = [](uint32_t v, int s) { return (v << s) | (v >> (32 - s)); };
    const auto block = [&h, &rol](const uint8_t* p)
    {
        uint32_t x[16];
        for (int i = 0; i < 16; ++i)
            x[i] = static_cast<uint32_t>(p[4 * i]) | static_cast<uint32_t>(p[4 * i + 1]) << 8 |
                   static_cast<uint32_t>(p[4 * i + 2]) << 16 | static_cast<uint32_t>(p[4 * i + 3]) << 24;
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        static constexpr int s1[4] = {3, 7, 11, 19}, s2[4] = {3, 5, 9, 13}, s3[4] = {3, 9, 11, 15};
        static constexpr int o3[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
        for (int i = 0; i < 16; ++i)
        {
            const uint32_t f = (b & c) | (~b & d);
            const uint32_t t = rol(a + f + x[i], s1[i % 4]);
            a = d; d = c; c = b; b = t;
        }
        for (int i = 0; i < 16; ++i)
        {
            const uint32_t g = (b & c) | (b & d) | (c & d);
            const uint32_t t = rol(a + g + x[(i % 4) * 4 + i / 4] + 0x5a827999u, s2[i % 4]);
            a = d; d = c; c = b; b = t;
        }
        for (int i = 0; i < 16; ++i)
        {
            const uint32_t t = rol(a + (b ^ c ^ d) + x[o3[i]] + 0x6ed9eba1u, s3[i % 4]);
            a = d; d = c; c = b; b = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    };
    size_t at = 0;
    for (; at + 64 <= msg.size(); at += 64)
        block(reinterpret_cast<const uint8_t*>(msg.data()) + at);
    // The rest, a one bit, zeros to 56 bytes of a block, and the length in bits.
    uint8_t tail[128] = {};
    const size_t rest = msg.size() - at;
    std::memcpy(tail, msg.data() + at, rest);
    tail[rest] = 0x80;
    const size_t n = rest < 56 ? 64 : 128;
    const uint64_t bits = static_cast<uint64_t>(msg.size()) * 8;
    for (int i = 0; i < 8; ++i)
        tail[n - 8 + i] = static_cast<uint8_t>(bits >> (8 * i));
    block(tail);
    if (n == 128)
        block(tail + 64);
    std::array<uint8_t, 16> out{};
    for (int i = 0; i < 4; ++i)
        for (int k = 0; k < 4; ++k)
            out[4 * i + k] = static_cast<uint8_t>(h[i] >> (8 * k));
    return out;
}

}   // namespace socketley::crypto
