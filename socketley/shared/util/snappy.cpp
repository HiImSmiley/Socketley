#include "snappy.h"

#include <algorithm>
#include <cstring>

namespace socketley::snappy
{

namespace
{

// A copy never reaches back past the 64 KiB block it is in, so a 2-byte offset holds every one this writes.
constexpr size_t block_size = 1u << 16;
constexpr int hash_bits = 14;
// Below this a block is one literal: there is too little to find a match in.
constexpr size_t min_matchable = 15;

uint32_t load32(const uint8_t* p)
{
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

uint32_t hash32(uint32_t v)
{
    return (v * 0x1e35a7bdu) >> (32 - hash_bits);
}

uint8_t* put_varint(uint8_t* op, uint64_t v)
{
    while (v >= 0x80)
    {
        *op++ = static_cast<uint8_t>(v | 0x80);
        v >>= 7;
    }
    *op++ = static_cast<uint8_t>(v);
    return op;
}

uint8_t* put_literal(uint8_t* op, const uint8_t* p, size_t len)
{
    if (len == 0)
        return op;
    const size_t n = len - 1;
    if (n < 60)
        *op++ = static_cast<uint8_t>(n << 2);
    else
    {
        const int bytes = n < (1u << 8) ? 1 : n < (1u << 16) ? 2 : n < (1u << 24) ? 3 : 4;
        *op++ = static_cast<uint8_t>((59 + bytes) << 2);
        for (int i = 0; i < bytes; ++i)
            *op++ = static_cast<uint8_t>(n >> (8 * i));
    }
    std::memcpy(op, p, len);
    return op + len;
}

// One copy of 4 to 64 bytes, in the 1-byte-offset form where it fits.
uint8_t* put_copy_upto64(uint8_t* op, size_t offset, size_t len)
{
    if (len < 12 && offset < 2048)
    {
        *op++ = static_cast<uint8_t>(1 | ((len - 4) << 2) | ((offset >> 8) << 5));
        *op++ = static_cast<uint8_t>(offset);
    }
    else
    {
        *op++ = static_cast<uint8_t>(2 | ((len - 1) << 2));
        *op++ = static_cast<uint8_t>(offset);
        *op++ = static_cast<uint8_t>(offset >> 8);
    }
    return op;
}

// A match of any length at least 4, cut so that no piece is shorter than 4.
uint8_t* put_copy(uint8_t* op, size_t offset, size_t len)
{
    while (len >= 68)
    {
        op = put_copy_upto64(op, offset, 64);
        len -= 64;
    }
    if (len > 64)
    {
        op = put_copy_upto64(op, offset, 60);
        len -= 60;
    }
    return put_copy_upto64(op, offset, len);
}

uint8_t* compress_block(const uint8_t* b, size_t len, uint8_t* op, uint16_t* table)
{
    if (len < min_matchable)
        return put_literal(op, b, len);
    std::memset(table, 0, sizeof(uint16_t) << hash_bits);
    size_t lit = 0;
    size_t ip = 1;
    while (ip + 4 <= len)
    {
        const uint32_t now = load32(b + ip);
        uint16_t& slot = table[hash32(now)];
        const size_t cand = slot;
        slot = static_cast<uint16_t>(ip);
        if (load32(b + cand) != now)
        {
            // Further between probes the longer nothing matched, so incompressible bytes pass quickly.
            ip += 1 + ((ip - lit) >> 5);
            continue;
        }
        size_t m = 4;
        while (ip + m < len && b[cand + m] == b[ip + m])
            ++m;
        op = put_literal(op, b + lit, ip - lit);
        op = put_copy(op, ip - cand, m);
        ip += m;
        lit = ip;
        if (ip >= 2 && ip + 2 <= len)
            table[hash32(load32(b + ip - 2))] = static_cast<uint16_t>(ip - 2);
    }
    return put_literal(op, b + lit, len - lit);
}

uint32_t load_be32(const char* p)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(p[0])) << 24 | static_cast<uint32_t>(static_cast<uint8_t>(p[1])) << 16 |
           static_cast<uint32_t>(static_cast<uint8_t>(p[2])) << 8 | static_cast<uint32_t>(static_cast<uint8_t>(p[3]));
}

// One block appended to `out`, whose opened length counts against `left`.
bool append_block(std::string_view in, std::string& out, size_t& left)
{
    const auto* b = reinterpret_cast<const uint8_t*>(in.data());
    size_t len = 0;
    if (!length(b, in.size(), len) || len > left)
        return false;
    const size_t at = out.size();
    out.resize(at + len);
    if (decompress(b, in.size(), reinterpret_cast<uint8_t*>(out.data() + at), len) != static_cast<long>(len))
        return false;
    left -= len;
    return true;
}

}   // namespace

bool length(const uint8_t* in, size_t n, size_t& length)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 5; ++i)
    {
        if (i == n)
            return false;
        v |= static_cast<uint64_t>(in[i] & 0x7f) << (7 * i);
        if (!(in[i] & 0x80))
        {
            if (v > 0xffffffffu)
                return false;
            length = static_cast<size_t>(v);
            return true;
        }
    }
    return false;
}

size_t compress(const uint8_t* in, size_t n, uint8_t* out)
{
    uint16_t table[1u << hash_bits];
    uint8_t* op = put_varint(out, n);
    for (size_t pos = 0; pos < n; pos += block_size)
        op = compress_block(in + pos, std::min(block_size, n - pos), op, table);
    return static_cast<size_t>(op - out);
}

long decompress(const uint8_t* in, size_t n, uint8_t* out, size_t cap)
{
    size_t len = 0;
    if (!length(in, n, len) || len > cap)
        return -1;
    size_t ip = 0;
    while (in[ip++] & 0x80) {}
    size_t op = 0;
    while (ip < n)
    {
        const uint8_t tag = in[ip++];
        size_t length = 0;
        size_t offset = 0;
        switch (tag & 3)
        {
            case 0:
            {
                length = tag >> 2;
                if (length >= 60)
                {
                    const size_t bytes = length - 59;
                    if (n - ip < bytes)
                        return -1;
                    length = 0;
                    for (size_t i = 0; i < bytes; ++i)
                        length |= static_cast<size_t>(in[ip + i]) << (8 * i);
                    ip += bytes;
                }
                ++length;
                if (length > n - ip || length > len - op)
                    return -1;
                std::memcpy(out + op, in + ip, length);
                ip += length;
                op += length;
                continue;
            }
            case 1:
                if (n - ip < 1)
                    return -1;
                length = 4 + ((tag >> 2) & 7);
                offset = (static_cast<size_t>(tag >> 5) << 8) | in[ip];
                ip += 1;
                break;
            case 2:
                if (n - ip < 2)
                    return -1;
                length = (tag >> 2) + 1u;
                offset = in[ip] | (static_cast<size_t>(in[ip + 1]) << 8);
                ip += 2;
                break;
            default:
                if (n - ip < 4)
                    return -1;
                length = (tag >> 2) + 1u;
                offset = in[ip] | (static_cast<size_t>(in[ip + 1]) << 8) | (static_cast<size_t>(in[ip + 2]) << 16) |
                         (static_cast<size_t>(in[ip + 3]) << 24);
                ip += 4;
                break;
        }
        if (offset == 0 || offset > op || length > len - op)
            return -1;
        // Byte by byte where the copy overlaps what it writes, which is how a run of one byte is said.
        if (offset >= length)
            std::memcpy(out + op, out + op - offset, length);
        else
            for (size_t i = 0; i < length; ++i)
                out[op + i] = out[op - offset + i];
        op += length;
    }
    return op == len ? static_cast<long>(op) : -1;
}

void compress(std::string_view in, std::string& out)
{
    out.resize(bound(in.size()));
    const size_t n = compress(reinterpret_cast<const uint8_t*>(in.data()), in.size(),
                                     reinterpret_cast<uint8_t*>(out.data()));
    out.resize(n);
}

bool decompress(std::string_view in, std::string& out, size_t limit)
{
    const auto* b = reinterpret_cast<const uint8_t*>(in.data());
    size_t len = 0;
    if (!length(b, in.size(), len) || len > limit)
        return false;
    out.resize(len);
    return decompress(b, in.size(), reinterpret_cast<uint8_t*>(out.data()), len) == static_cast<long>(len);
}

bool decompress_java(std::string_view in, std::string& out, size_t limit)
{
    size_t left = limit;
    if (!in.starts_with(java_magic))
        return append_block(in, out, left);
    // The magic, then a version and the oldest version that reads it, each a big-endian int32.
    if (in.size() < 16)
        return false;
    size_t at = 16;
    while (at < in.size())
    {
        if (in.size() - at < 4)
            return false;
        const uint32_t n = load_be32(in.data() + at);
        at += 4;
        if (n > in.size() - at || !append_block(in.substr(at, n), out, left))
            return false;
        at += n;
    }
    return true;
}

void compress_java(std::string_view in, std::string& out)
{
    auto be32 = [&](uint32_t v) {
        for (int k = 3; k >= 0; --k)
            out.push_back(static_cast<char>(v >> (8 * k)));
    };
    out.append(java_magic);
    be32(1);   // version
    be32(1);   // the oldest version that reads it
    constexpr size_t block_max = 32u << 10;
    std::string block(bound(block_max), '\0');
    for (size_t at = 0; at < in.size(); at += block_max)
    {
        const size_t n = std::min(block_max, in.size() - at);
        const size_t c = compress(reinterpret_cast<const uint8_t*>(in.data() + at), n, reinterpret_cast<uint8_t*>(block.data()));
        be32(static_cast<uint32_t>(c));
        out.append(block.data(), c);
    }
}

}   // namespace socketley::snappy
