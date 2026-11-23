#include "xpress.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace socketley::xpress
{

namespace
{

constexpr size_t npos = static_cast<size_t>(-1);

uint16_t read16(const uint8_t* p)
{
    return static_cast<uint16_t>(p[0] | p[1] << 8);
}

uint32_t read32(const uint8_t* p)
{
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

void write16(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void write32(uint8_t* p, uint32_t v)
{
    write16(p, v);
    write16(p + 2, v >> 16);
}

// The `len` bytes `off` back copied to `dst`, which they may overlap: a run repeats its period, doubled each pass.
void copy_match(uint8_t* dst, size_t off, size_t len)
{
    if (off >= len)
    {
        std::memcpy(dst, dst - off, len);
        return;
    }
    size_t period = off;
    while (len > 0)
    {
        const size_t k = std::min(period, len);
        std::memcpy(dst, dst - period, k);
        dst += k;
        len -= k;
        period += k;
    }
}

uint32_t hash3(const uint8_t* p, int bits)
{
    const uint32_t v = static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16;
    return (v * 2654435761u) >> (32 - bits);
}

size_t match_length(const uint8_t* a, const uint8_t* b, size_t limit)
{
    size_t n = 0;
    while (n + 8 <= limit)
    {
        uint64_t x, y;
        std::memcpy(&x, a + n, 8);
        std::memcpy(&y, b + n, 8);
        if (x != y)
            return n + static_cast<size_t>(__builtin_ctzll(x ^ y) >> 3);
        n += 8;
    }
    while (n < limit && a[n] == b[n])
        ++n;
    return n;
}

// [MS-XCA] 2.4.4: a flag word for 32 tokens, a set bit a match of two bytes whose long lengths borrow a half byte,
// then a byte, then two or four.
bool lz77_open(const uint8_t* in, size_t n, uint8_t* out, size_t size)
{
    size_t ip = 0, op = 0, nibble = npos;
    uint32_t flags = 0;
    int left = 0;
    for (;;)
    {
        if (left == 0)
        {
            if (ip == n)
                return op == size;
            if (n - ip < 4)
                return false;
            flags = read32(in + ip);
            ip += 4;
            left = 32;
        }
        --left;
        if (!(flags >> left & 1))
        {
            if (ip == n)
                return op == size;
            if (op == size)
                return false;
            out[op++] = in[ip++];
            continue;
        }
        if (ip == n)
            return op == size;
        if (n - ip < 2)
            return false;
        const uint16_t v = read16(in + ip);
        ip += 2;
        size_t len = v & 7;
        const size_t off = (v >> 3) + 1u;
        if (len == 7)
        {
            if (nibble == npos)
            {
                if (ip == n)
                    return false;
                len = in[ip] & 15;
                nibble = ip++;
            }
            else
            {
                len = in[nibble] >> 4;
                nibble = npos;
            }
            if (len == 15)
            {
                if (ip == n)
                    return false;
                len = in[ip++];
                if (len == 255)
                {
                    if (n - ip < 2)
                        return false;
                    len = read16(in + ip);
                    ip += 2;
                    if (len == 0)
                    {
                        if (n - ip < 4)
                            return false;
                        len = read32(in + ip);
                        ip += 4;
                    }
                    if (len < 15 + 7)
                        return false;
                    len -= 15 + 7;
                }
                len += 15;
            }
            len += 7;
        }
        len += 3;
        if (off > op || len > size - op)
            return false;
        copy_match(out + op, off, len);
        op += len;
    }
}

// [MS-XCA] 2.5: chunks of at most 4 KiB behind a two-byte header, a flag byte before each eight tokens, and a copy
// token whose split between distance and length moves with the position in the chunk.
bool lznt1_open(const uint8_t* in, size_t n, uint8_t* out, size_t size)
{
    constexpr size_t chunk = 4096;
    size_t ip = 0, op = 0;
    while (ip < n)
    {
        if (n - ip < 2)
            return false;
        const uint16_t head = read16(in + ip);
        ip += 2;
        if (head == 0)
            break;
        const size_t csize = (head & 0xFFFu) + 1u;
        if (csize > n - ip)
            return false;
        const uint8_t* c = in + ip;
        ip += csize;
        if (!(head & 0x8000))
        {
            if (csize > size - op)
                return false;
            std::memcpy(out + op, c, csize);
            op += csize;
            continue;
        }
        const size_t start = op;
        size_t cp = 0;
        while (cp < csize)
        {
            unsigned f = c[cp++];
            for (int b = 0; b < 8 && cp < csize; ++b, f >>= 1)
            {
                const size_t pos = op - start;
                if (!(f & 1))
                {
                    if (op == size || pos == chunk)
                        return false;
                    out[op++] = c[cp++];
                    continue;
                }
                if (csize - cp < 2 || pos == 0)
                    return false;
                const uint16_t t = read16(c + cp);
                cp += 2;
                unsigned lg = 0;
                for (size_t i = pos - 1; i >= 0x10; i >>= 1)
                    ++lg;
                const size_t off = (t >> (12 - lg)) + 1u;
                const size_t len = (t & (0xFFFu >> lg)) + 3u;
                if (off > pos || len > size - op || pos + len > chunk)
                    return false;
                copy_match(out + op, off, len);
                op += len;
            }
        }
    }
    return op == size;
}

// A canonical code of 512 symbols, lengths in half bytes (even symbols low), looked up by its next 15 bits:
// symbol | length << 9, 0 for bits no code begins with.
bool huffman_table(const uint8_t* lengths, uint16_t* table)
{
    uint16_t count[16]{};
    for (unsigned i = 0; i < 256; ++i)
    {
        ++count[lengths[i] & 15];
        ++count[lengths[i] >> 4];
    }
    uint32_t room = 0;
    for (unsigned l = 1; l < 16; ++l)
        room += static_cast<uint32_t>(count[l]) << (15 - l);
    if (room == 0 || room > (1u << 15))
        return false;
    if (room < (1u << 15))
        std::memset(table, 0, sizeof(uint16_t) << 15);
    uint32_t code = 0;
    for (unsigned l = 1; l < 16; ++l)
    {
        if (count[l] == 0)
            continue;
        const uint32_t span = 1u << (15 - l);
        for (unsigned s = 0; s < 512; ++s)
        {
            const unsigned sl = s & 1 ? lengths[s >> 1] >> 4 : lengths[s >> 1] & 15;
            if (sl != l)
                continue;
            std::fill_n(table + code, span, static_cast<uint16_t>(s | l << 9));
            code += span;
        }
    }
    return true;
}

// [MS-XCA] 2.2.4: blocks of 64 KiB of output, each a table and a stream of 16-bit words read high bit first, with
// the bytes of long match lengths between the words where the reader stands when it needs them.
bool huffman_open(const uint8_t* in, size_t n, uint8_t* out, size_t size)
{
    thread_local std::vector<uint16_t> table(1u << 15);
    size_t ip = 0, op = 0;
    while (op < size)
    {
        if (n - ip < 256 + 4 || !huffman_table(in + ip, table.data()))
            return false;
        ip += 256;
        uint32_t bits = static_cast<uint32_t>(read16(in + ip)) << 16 | read16(in + ip + 2);
        ip += 4;
        int extra = 16;
        // The word after the bits in hand; one the stream does not have is a stream cut short.
        auto take = [&](unsigned k) {
            bits = k == 32 ? 0 : bits << k;
            extra -= static_cast<int>(k);
            if (extra >= 0)
                return true;
            if (n - ip < 2)
                return false;
            bits |= static_cast<uint32_t>(read16(in + ip)) << -extra;
            ip += 2;
            extra += 16;
            return true;
        };
        const size_t end = op + std::min<size_t>(65536, size - op);
        while (op < end)
        {
            const uint16_t e = table[bits >> 17];
            if (e == 0 || !take(e >> 9))
                return false;
            const unsigned sym = e & 511u;
            if (sym < 256)
            {
                out[op++] = static_cast<uint8_t>(sym);
                continue;
            }
            size_t len = sym & 15u;
            const unsigned obits = (sym >> 4) & 15u;
            if (len == 15)
            {
                if (ip == n)
                    return false;
                len = in[ip++];
                if (len == 255)
                {
                    if (n - ip < 2)
                        return false;
                    len = read16(in + ip);
                    ip += 2;
                    if (len == 0)
                    {
                        if (n - ip < 4)
                            return false;
                        len = read32(in + ip);
                        ip += 4;
                    }
                    if (len < 15)
                        return false;
                    len -= 15;
                }
                len += 15;
            }
            len += 3;
            size_t off = size_t{1} << obits;
            if (obits)
            {
                off += bits >> (32 - obits);
                if (!take(obits))
                    return false;
            }
            if (off > op || len > size - op)
                return false;
            copy_match(out + op, off, len);
            op += len;
        }
    }
    return true;
}

}   // namespace

bool decompress(algorithm a, const uint8_t* in, size_t n, uint8_t* out, size_t size)
{
    switch (a)
    {
        case algorithm::none:
            if (n != size)
                return false;
            if (n)
                std::memcpy(out, in, n);
            return true;
        case algorithm::lznt1: return lznt1_open(in, n, out, size);
        case algorithm::lz77: return lz77_open(in, n, out, size);
        case algorithm::lz77_huffman: return huffman_open(in, n, out, size);
        case algorithm::pattern_v1:
            if (n != 8 || read32(in + 4) != size)
                return false;
            std::memset(out, in[0], size);
            return true;
    }
    return false;
}

size_t lz77_compress(const uint8_t* in, size_t n, uint8_t* out)
{
    constexpr int    hash_bits = 13;
    constexpr size_t window    = 8192;
    uint32_t head[1u << hash_bits]{};
    size_t op = 4, flag_at = 0, nibble = npos;
    uint32_t flags = 0;
    unsigned used = 0;
    auto flag = [&](uint32_t bit) {
        flags = flags << 1 | bit;
        if (++used == 32)
        {
            write32(out + flag_at, flags);
            flag_at = op;
            op += 4;
            used = 0;
            flags = 0;
        }
    };
    size_t i = 0;
    while (i < n)
    {
        size_t len = 0, off = 0;
        if (n - i >= 3)
        {
            const uint32_t h = hash3(in + i, hash_bits);
            const size_t cand = head[h];
            head[h] = static_cast<uint32_t>(i + 1);
            if (cand && i - (cand - 1) <= window)
            {
                off = i - (cand - 1);
                len = match_length(in + i, in + i - off, n - i);
            }
        }
        if (len < 3)
        {
            out[op++] = in[i++];
            flag(0);
            continue;
        }
        size_t l = len - 3;
        const uint32_t o = static_cast<uint32_t>(off - 1) << 3;
        if (l < 7)
        {
            write16(out + op, o | static_cast<uint32_t>(l));
            op += 2;
        }
        else
        {
            write16(out + op, o | 7u);
            op += 2;
            l -= 7;
            const uint8_t half = static_cast<uint8_t>(std::min<size_t>(l, 15));
            if (nibble == npos)
            {
                nibble = op;
                out[op++] = half;
            }
            else
            {
                out[nibble] = static_cast<uint8_t>(out[nibble] | half << 4);
                nibble = npos;
            }
            if (l >= 15)
            {
                l -= 15;
                if (l < 255)
                    out[op++] = static_cast<uint8_t>(l);
                else
                {
                    out[op++] = 255;
                    l += 15 + 7;
                    if (l < 65536)
                    {
                        write16(out + op, static_cast<uint32_t>(l));
                        op += 2;
                    }
                    else
                    {
                        write16(out + op, 0);
                        write32(out + op + 2, static_cast<uint32_t>(l));
                        op += 6;
                    }
                }
            }
        }
        flag(1);
        const size_t stop = i + len;
        for (++i; i < stop && n - i >= 3; ++i)
            head[hash3(in + i, hash_bits)] = static_cast<uint32_t>(i + 1);
        i = stop;
    }
    const uint32_t pad = used == 0 ? 0xFFFFFFFFu : (flags << (32 - used)) | ((1u << (32 - used)) - 1u);
    write32(out + flag_at, pad);
    return op;
}

namespace
{

struct token
{
    uint16_t sym;
    uint16_t off;   // a match's distance
    uint32_t len;   // a match's length less three
};

// Code lengths of at most 15 bits for `freq`, as a Huffman tree gives them; a tree too deep is built again from
// counts halved, which flattens it.
void code_lengths(const uint32_t* freq, uint8_t* len)
{
    std::vector<uint32_t> f(freq, freq + 512);
    for (;;)
    {
        struct node
        {
            uint64_t weight;
            int      left, right;
        };
        std::vector<node> nodes;
        std::vector<int>  heap;
        for (int s = 0; s < 512; ++s)
            if (f[s])
            {
                nodes.push_back({f[s], -1, s});
                heap.push_back(static_cast<int>(nodes.size()) - 1);
            }
        auto heavier = [&](int a, int b) { return nodes[a].weight > nodes[b].weight; };
        std::make_heap(heap.begin(), heap.end(), heavier);
        while (heap.size() > 1)
        {
            std::pop_heap(heap.begin(), heap.end(), heavier);
            const int a = heap.back();
            heap.pop_back();
            std::pop_heap(heap.begin(), heap.end(), heavier);
            const int b = heap.back();
            heap.pop_back();
            nodes.push_back({nodes[a].weight + nodes[b].weight, a, b});
            heap.push_back(static_cast<int>(nodes.size()) - 1);
            std::push_heap(heap.begin(), heap.end(), heavier);
        }
        std::memset(len, 0, 512);
        unsigned deepest = 0;
        std::vector<std::pair<int, unsigned>> walk{{heap.front(), 0u}};
        while (!walk.empty())
        {
            const auto [at, depth] = walk.back();
            walk.pop_back();
            if (nodes[at].left < 0)
            {
                len[nodes[at].right] = static_cast<uint8_t>(std::max(depth, 1u));
                deepest = std::max(deepest, depth);
                continue;
            }
            walk.push_back({nodes[at].left, depth + 1});
            walk.push_back({nodes[at].right, depth + 1});
        }
        if (deepest <= 15)
            return;
        for (auto& w : f)
            if (w)
                w = (w >> 1) | 1u;
    }
}

// The bit stream of one block: words at `next`, then `pending`; the bytes of long lengths at `head`, past both.
struct bit_writer
{
    uint8_t* d;
    size_t   next{0}, pending{2}, head{4};
    uint32_t bits{0};
    unsigned held{0};

    void put(uint32_t code, unsigned n)
    {
        if (n == 0)
            return;
        bits = bits << n | code;
        held += n;
        if (held > 16)
        {
            held -= 16;
            write16(d + next, (bits >> held) & 0xFFFFu);
            next = pending;
            pending = head;
            head += 2;
        }
    }
};

unsigned bit_length(uint32_t v)
{
    return 31u - static_cast<unsigned>(__builtin_clz(v));
}

}   // namespace

size_t huffman_compress(const uint8_t* in, size_t n, uint8_t* out, size_t cap)
{
    constexpr int    hash_bits = 15;
    constexpr size_t window    = 65535;
    constexpr size_t block     = 65536;
    std::vector<uint32_t> head(size_t{1} << hash_bits);
    std::vector<token> toks;
    size_t op = 0, i = 0;
    do
    {
        const size_t end = std::min(n, i + block);
        const bool last = end == n;
        toks.clear();
        uint32_t freq[512]{};
        while (i < end)
        {
            size_t len = 0, off = 0;
            if (n - i >= 3)
            {
                const uint32_t h = hash3(in + i, hash_bits);
                const size_t cand = head[h];
                head[h] = static_cast<uint32_t>(i + 1);
                if (cand && i - (cand - 1) <= window)
                {
                    off = i - (cand - 1);
                    len = match_length(in + i, in + i - off, end - i);
                }
            }
            if (len < 3)
            {
                toks.push_back({in[i], 0, 0});
                ++freq[in[i]];
                ++i;
                continue;
            }
            const uint32_t l = static_cast<uint32_t>(len - 3);
            const uint16_t sym = static_cast<uint16_t>(256 | bit_length(static_cast<uint32_t>(off)) << 4 | std::min<uint32_t>(l, 15));
            toks.push_back({sym, static_cast<uint16_t>(off), l});
            ++freq[sym];
            const size_t stop = i + len;
            for (++i; i < stop && n - i >= 3; ++i)
                head[hash3(in + i, hash_bits)] = static_cast<uint32_t>(i + 1);
            i = stop;
        }
        if (last)
            ++freq[256];
        if (std::count_if(freq, freq + 512, [](uint32_t f) { return f != 0; }) < 2)
            ++freq[freq[0] ? 1 : 0];
        uint8_t len[512];
        code_lengths(freq, len);
        uint16_t code[512]{};
        uint32_t next = 0;
        for (unsigned l = 1; l < 16; ++l)
        {
            for (unsigned s = 0; s < 512; ++s)
                if (len[s] == l)
                    code[s] = static_cast<uint16_t>(next++);
            next <<= 1;
        }
        if (cap - op < 256 + 8)
            return 0;
        for (unsigned b = 0; b < 256; ++b)
            out[op + b] = static_cast<uint8_t>(len[2 * b] | len[2 * b + 1] << 4);
        op += 256;
        bit_writer w{out + op};
        const size_t room = cap - op;
        for (const auto& t : toks)
        {
            // A token takes at most 15 + 15 bits and seven bytes, and the end three more words.
            if (w.head + 16 > room)
                return 0;
            w.put(code[t.sym], len[t.sym]);
            if (t.sym < 256)
                continue;
            if (t.len >= 15)
            {
                if (t.len - 15 < 255)
                    w.d[w.head++] = static_cast<uint8_t>(t.len - 15);
                else if (t.len < 65536)
                {
                    w.d[w.head] = 255;
                    write16(w.d + w.head + 1, t.len);
                    w.head += 3;
                }
                else
                {
                    w.d[w.head] = 255;
                    write16(w.d + w.head + 1, 0);
                    write32(w.d + w.head + 3, t.len);
                    w.head += 7;
                }
            }
            const unsigned ob = (t.sym >> 4) & 15u;
            w.put(t.off - (1u << ob), ob);
        }
        if (last)
            w.put(code[256], len[256]);
        if (w.head + 8 > room)
            return 0;
        const size_t used = w.head;
        w.put(0, 16 - w.held);
        w.put(0, 16);
        w.put(0, 16);
        op += used;
    } while (i < n);
    return op;
}

size_t leading_run(const uint8_t* p, size_t n)
{
    size_t k = n ? 1 : 0;
    while (k < n && p[k] == p[0])
        ++k;
    return k;
}

size_t trailing_run(const uint8_t* p, size_t n)
{
    size_t k = n ? 1 : 0;
    while (k < n && p[n - 1 - k] == p[n - 1])
        ++k;
    return k;
}

void pattern_payload(uint8_t byte, uint32_t count, uint8_t out[8])
{
    out[0] = byte;
    out[1] = 0;
    write16(out + 2, 0);
    write32(out + 4, count);
}

}   // namespace socketley::xpress
