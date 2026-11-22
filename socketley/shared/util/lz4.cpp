#include "lz4.h"

#include <algorithm>
#include <cstring>

#include "thread_buffer.h"
#include "xxhash.h"

namespace socketley::lz4
{

namespace
{

constexpr size_t min_match   = 4;
// The block's last five bytes are literals, and its last match begins at least twelve bytes before its end.
constexpr size_t last_literals = 5;
constexpr size_t match_limit   = 12;
constexpr int    hash_log      = 14;

uint32_t read32(const uint8_t* p)
{
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

uint32_t hash4(uint32_t v)
{
    return (v * 2654435761u) >> (32 - hash_log);
}

// A length past the token's fifteen, as runs of 255 and a last byte below it.
uint8_t* put_length(uint8_t* op, size_t len)
{
    while (len >= 255)
    {
        *op++ = 255;
        len -= 255;
    }
    *op++ = static_cast<uint8_t>(len);
    return op;
}

uint8_t* put_sequence(uint8_t* op, const uint8_t* lit, size_t lit_len, size_t offset, size_t match_len, bool last)
{
    uint8_t* token = op++;
    const size_t ml = last ? 0 : match_len - min_match;
    *token = static_cast<uint8_t>((lit_len >= 15 ? 15 : lit_len) << 4 | (last ? 0 : (ml >= 15 ? 15 : ml)));
    if (lit_len >= 15)
        op = put_length(op, lit_len - 15);
    std::memcpy(op, lit, lit_len);
    op += lit_len;
    if (last)
        return op;
    *op++ = static_cast<uint8_t>(offset);
    *op++ = static_cast<uint8_t>(offset >> 8);
    if (ml >= 15)
        op = put_length(op, ml - 15);
    return op;
}

struct match_table_site;

}   // namespace

size_t compress(const uint8_t* in, size_t n, uint8_t* out)
{
    uint8_t* op = out;
    const uint8_t* anchor = in;
    if (n > match_limit)
    {
        uint32_t* const table = thread_buffer<uint32_t, (1u << hash_log), match_table_site>();
        std::memset(table, 0, sizeof(uint32_t) << hash_log);
        const uint8_t* const end   = in + n;
        const uint8_t* const limit = end - match_limit;
        const uint8_t* ip = in + 1;
        while (ip < limit)
        {
            const uint32_t seq  = read32(ip);
            const uint32_t h    = hash4(seq);
            // The table holds a position plus one, so zero is a slot nothing was put in.
            const uint32_t prev = table[h];
            table[h] = static_cast<uint32_t>(ip - in) + 1;
            const uint8_t* ref = in + (prev ? prev - 1 : 0);
            if (prev == 0 || ip - ref > 65535 || read32(ref) != seq)
            {
                ++ip;
                continue;
            }
            // Extend backwards over equal bytes, then forwards up to where the last literals begin.
            while (ip > anchor && ref > in && ip[-1] == ref[-1])
            {
                --ip;
                --ref;
            }
            const uint8_t* m = ip + min_match;
            const uint8_t* r = ref + min_match;
            const uint8_t* const match_end_limit = end - last_literals;
            while (m < match_end_limit && *m == *r)
            {
                ++m;
                ++r;
            }
            op = put_sequence(op, anchor, static_cast<size_t>(ip - anchor), static_cast<size_t>(ip - ref),
                              static_cast<size_t>(m - ip), false);
            ip = anchor = m;
        }
    }
    return static_cast<size_t>(put_sequence(op, anchor, static_cast<size_t>(in + n - anchor), 0, 0, true) - out);
}

long decompress(const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t history)
{
    const uint8_t* ip = in;
    const uint8_t* const iend = in + n;
    uint8_t* op = out;
    uint8_t* const oend = out + cap;
    const auto length = [&](size_t len) -> long
    {
        if (len != 15)
            return static_cast<long>(len);
        for (;;)
        {
            if (ip >= iend)
                return -1;
            const uint8_t b = *ip++;
            len += b;
            if (b != 255)
                return static_cast<long>(len);
        }
    };
    while (ip < iend)
    {
        const uint8_t token = *ip++;
        const long lit = length(token >> 4);
        if (lit < 0 || static_cast<size_t>(iend - ip) < static_cast<size_t>(lit) ||
            static_cast<size_t>(oend - op) < static_cast<size_t>(lit))
            return -1;
        std::memcpy(op, ip, static_cast<size_t>(lit));
        op += lit;
        ip += lit;
        // The last sequence ends with its literals.
        if (ip == iend)
            break;
        if (iend - ip < 2)
            return -1;
        const size_t offset = static_cast<size_t>(ip[0]) | static_cast<size_t>(ip[1]) << 8;
        ip += 2;
        const long ml = length(token & 15);
        if (ml < 0 || offset == 0 || static_cast<size_t>(op - out) + history < offset)
            return -1;
        const size_t match = static_cast<size_t>(ml) + min_match;
        if (static_cast<size_t>(oend - op) < match)
            return -1;
        // A match may overlap what it writes, so it is copied a byte at a time when it is close.
        const uint8_t* from = op - offset;
        if (offset >= match)
            std::memcpy(op, from, match);
        else
            for (size_t i = 0; i < match; ++i)
                op[i] = from[i];
        op += match;
    }
    return static_cast<long>(op - out);
}

namespace
{

uint32_t le32(const char* p)
{
    return xxhash::detail::le32(reinterpret_cast<const unsigned char*>(p));
}

}   // namespace

bool decompress_frame(std::string_view in, std::string& out, size_t limit, std::string_view& rest)
{
    const size_t start = out.size();
    // Magic, FLG, BD, then the content size and dictionary id where FLG says, and the descriptor's checksum.
    if (in.size() < 7 || le32(in.data()) != frame_magic)
        return false;
    const auto flg = static_cast<uint8_t>(in[4]), bd = static_cast<uint8_t>(in[5]);
    if ((flg >> 6) != 1 || (flg & 0x02) || (bd & 0x8f))
        return false;
    const bool independent = flg & 0x20, block_sum = flg & 0x10, has_size = flg & 0x08, content_sum = flg & 0x04;
    // A dictionary is something no Kafka client sends, and this cannot open without it.
    if (flg & 0x01)
        return false;
    const unsigned size_id = (bd >> 4) & 7;
    if (size_id < 4)
        return false;
    const size_t block_max = size_t{1} << (8 + 2 * size_id);
    size_t at = 6;
    uint64_t content_size = 0;
    if (has_size)
    {
        if (in.size() < at + 9)
            return false;
        content_size = uint64_t(le32(in.data() + at)) | uint64_t(le32(in.data() + at + 4)) << 32;
        at += 8;
    }
    if (in.size() < at + 1 || static_cast<uint8_t>(in[at]) != ((xxhash::xxh32(in.data() + 4, at - 4) >> 8) & 0xff))
        return false;
    ++at;
    for (;;)
    {
        if (in.size() - at < 4)
            return false;
        const uint32_t word = le32(in.data() + at);
        at += 4;
        if (word == 0)
            break;
        const bool raw = word & 0x80000000u;
        const size_t len = word & 0x7fffffffu;
        if (len > block_max || len > in.size() - at || (block_sum && in.size() - at - len < 4))
            return false;
        const char* block = in.data() + at;
        if (block_sum && xxhash::xxh32(block, len) != le32(block + len))
            return false;
        const size_t made = out.size() - start;
        if (made > limit)
            return false;
        const size_t room = std::min(block_max, limit - made);
        const size_t here = out.size();
        if (raw)
        {
            if (len > room)
                return false;
            out.append(block, len);
        }
        else
        {
            out.resize(here + room);
            const long n = decompress(reinterpret_cast<const uint8_t*>(block), len,
                                      reinterpret_cast<uint8_t*>(out.data() + here), room,
                                      independent ? 0 : here - start);
            if (n < 0)
                return false;
            out.resize(here + static_cast<size_t>(n));
        }
        at += len + (block_sum ? 4 : 0);
    }
    if (content_sum)
    {
        if (in.size() - at < 4 || xxhash::xxh32(out.data() + start, out.size() - start) != le32(in.data() + at))
            return false;
        at += 4;
    }
    if (has_size && content_size != out.size() - start)
        return false;
    rest = in.substr(at);
    return true;
}

bool decompress_frames(std::string_view in, std::string& out, size_t limit)
{
    const size_t start = out.size();
    while (!in.empty())
    {
        // A skippable frame (magic 0x184D2A50 to 0x184D2A5F) is its length and that many bytes no one reads.
        if (in.size() >= 8 && (le32(in.data()) & 0xfffffff0u) == 0x184d2a50u)
        {
            const uint32_t n = le32(in.data() + 4);
            if (n > in.size() - 8)
                return false;
            in.remove_prefix(8 + n);
            continue;
        }
        std::string_view rest;
        if (out.size() - start > limit || !decompress_frame(in, out, limit - (out.size() - start), rest))
            return false;
        in = rest;
    }
    return true;
}

void compress_frame(std::string_view in, std::string& out)
{
    auto le32 = [&](uint32_t v) {
        for (int k = 0; k < 4; ++k)
            out.push_back(static_cast<char>(v >> (8 * k)));
    };
    constexpr size_t block_max = 64u << 10;
    le32(frame_magic);
    // FLG: version 01, independent blocks; BD: 64 KiB blocks. The header's checksum is XXH32's second byte over them.
    const size_t head = out.size();
    out.push_back(static_cast<char>(0x60));
    out.push_back(static_cast<char>(0x40));
    out.push_back(static_cast<char>((xxhash::xxh32(out.data() + head, 2) >> 8) & 0xff));
    std::string block(bound(block_max), '\0');
    for (size_t at = 0; at < in.size(); at += block_max)
    {
        const size_t n = std::min(block_max, in.size() - at);
        const auto* src = reinterpret_cast<const uint8_t*>(in.data() + at);
        const size_t c = compress(src, n, reinterpret_cast<uint8_t*>(block.data()));
        if (c > 0 && c < n)
        {
            le32(static_cast<uint32_t>(c));
            out.append(block.data(), c);
        }
        else
        {
            // Stored: the size with its high bit set, then the bytes as they are.
            le32(static_cast<uint32_t>(n) | 0x80000000u);
            out.append(in.data() + at, n);
        }
    }
    le32(0);
}

}   // namespace socketley::lz4
