#include "zstd.h"

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <vector>

#include "xxhash.h"

namespace socketley::zstd
{

namespace
{

constexpr uint32_t frame_magic = 0xFD2FB528u;
constexpr size_t block_max = 128 * 1024;
constexpr unsigned huf_max_bits = 11;

uint32_t le32(const uint8_t* p)
{
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}

unsigned high_bit(uint32_t v)
{
    return 31u - static_cast<unsigned>(std::countl_zero(v));
}

// Bits read forward, least significant first in each byte: the table descriptions.
struct forward_bits
{
    const uint8_t* p;
    size_t n;
    size_t bit{0};

    bool read(unsigned k, uint32_t& v)
    {
        if (k > 32 || bit + k > n * 8)
            return false;
        v = 0;
        for (unsigned i = 0; i < k;)
        {
            const size_t at = bit + i;
            const unsigned sh = at & 7, take = std::min(8 - sh, k - i);
            v |= static_cast<uint32_t>((p[at >> 3] >> sh) & ((1u << take) - 1)) << i;
            i += take;
        }
        bit += k;
        return true;
    }
    size_t bytes() const { return (bit + 7) >> 3; }
};

// Bits read backward from the stream's end, past its marking 1 bit, as Huffman and FSE streams are written: a read
// below the start gives zeros, and the caller judges by where the position ended.
struct backward_bits
{
    const uint8_t* p{nullptr};
    int64_t at{0};

    bool init(const uint8_t* data, size_t n)
    {
        if (n == 0 || data[n - 1] == 0)
            return false;
        p = data;
        at = static_cast<int64_t>(n - 1) * 8 + high_bit(data[n - 1]);
        return true;
    }

    uint32_t read(unsigned k)
    {
        if (k == 0)
            return 0;
        at -= k;
        int64_t from = at;
        int64_t bits = k;
        if (from < 0)
        {
            bits += from;
            from = 0;
        }
        uint32_t v = 0;
        for (int64_t i = 0; i < bits;)
        {
            const int64_t pos = from + i;
            const unsigned sh = static_cast<unsigned>(pos & 7);
            const unsigned take = static_cast<unsigned>(std::min<int64_t>(8 - sh, bits - i));
            v |= static_cast<uint32_t>((p[pos >> 3] >> sh) & ((1u << take) - 1)) << i;
            i += take;
        }
        if (at < 0)
            v <<= -at;
        return v;
    }
};

// ── FSE ─────────────────────────────────────────────────────────────────────

struct fse_table
{
    unsigned log{0};
    bool set{false};
    std::array<uint8_t, 512> symbol{};
    std::array<uint8_t, 512> bits{};
    std::array<uint16_t, 512> base{};
};

bool fse_build(fse_table& t, const int16_t* norm, unsigned count, unsigned log)
{
    const unsigned size = 1u << log;
    uint16_t next[256];
    unsigned high = size;
    for (unsigned s = 0; s < count; ++s)
        if (norm[s] == -1)
        {
            if (high == 0)
                return false;
            t.symbol[--high] = static_cast<uint8_t>(s);
            next[s] = 1;
        }
    const unsigned step = (size >> 1) + (size >> 3) + 3, mask = size - 1;
    unsigned pos = 0;
    for (unsigned s = 0; s < count; ++s)
    {
        if (norm[s] <= 0)
            continue;
        next[s] = static_cast<uint16_t>(norm[s]);
        for (int i = 0; i < norm[s]; ++i)
        {
            t.symbol[pos] = static_cast<uint8_t>(s);
            do
                pos = (pos + step) & mask;
            while (pos >= high);
        }
    }
    if (pos != 0)
        return false;
    for (unsigned i = 0; i < size; ++i)
    {
        const uint16_t d = next[t.symbol[i]]++;
        t.bits[i] = static_cast<uint8_t>(log - high_bit(d));
        t.base[i] = static_cast<uint16_t>((d << t.bits[i]) - size);
    }
    t.log = log;
    t.set = true;
    return true;
}

void fse_rle(fse_table& t, uint8_t s)
{
    t.log = 0;
    t.symbol[0] = s;
    t.bits[0] = 0;
    t.base[0] = 0;
    t.set = true;
}

// A table description, its normalized counts as RFC 8878 4.1.1 writes them; `max_symbols` symbols at most.
bool fse_read(forward_bits& in, fse_table& t, unsigned max_log, unsigned max_symbols)
{
    uint32_t v = 0;
    if (!in.read(4, v))
        return false;
    const unsigned log = 5 + v;
    if (log > max_log)
        return false;
    int32_t remaining = 1 << log;
    int16_t norm[256];
    unsigned s = 0;
    while (remaining > 0 && s < max_symbols)
    {
        const unsigned bits = high_bit(static_cast<uint32_t>(remaining + 1)) + 1;
        if (!in.read(bits, v))
            return false;
        const uint32_t lower = (1u << (bits - 1)) - 1;
        const uint32_t threshold = (1u << bits) - 1 - static_cast<uint32_t>(remaining + 1);
        if ((v & lower) < threshold)
        {
            --in.bit;
            v &= lower;
        }
        else if (v > lower)
            v -= threshold;
        const int proba = static_cast<int>(v) - 1;
        remaining -= proba < 0 ? -proba : proba;
        norm[s++] = static_cast<int16_t>(proba);
        if (proba == 0)
        {
            uint32_t repeat = 0;
            if (!in.read(2, repeat))
                return false;
            for (;;)
            {
                for (uint32_t i = 0; i < repeat; ++i)
                {
                    if (s >= max_symbols)
                        return false;
                    norm[s++] = 0;
                }
                if (repeat != 3)
                    break;
                if (!in.read(2, repeat))
                    return false;
            }
        }
    }
    if (remaining != 0)
        return false;
    in.bit = in.bytes() * 8;
    return fse_build(t, norm, s, log);
}

uint8_t fse_decode(const fse_table& t, uint32_t& state, backward_bits& b)
{
    const uint8_t s = t.symbol[state];
    state = t.base[state] + b.read(t.bits[state]);
    return s;
}

// ── Huffman ─────────────────────────────────────────────────────────────────

struct huffman
{
    unsigned max_bits{0};
    bool set{false};
    std::array<uint8_t, 1u << huf_max_bits> symbol{};
    std::array<uint8_t, 1u << huf_max_bits> bits{};
};

bool huffman_from_weights(huffman& h, const uint8_t* w, unsigned count)
{
    uint32_t total = 0;
    for (unsigned i = 0; i < count; ++i)
    {
        if (w[i] > huf_max_bits)
            return false;
        if (w[i])
            total += 1u << (w[i] - 1);
    }
    if (total == 0)
        return false;
    const unsigned max_bits = high_bit(total) + 1;
    if (max_bits > huf_max_bits)
        return false;
    // The last symbol's weight is the one that makes the total a power of two.
    const uint32_t left = (1u << max_bits) - total;
    if (left == 0 || (left & (left - 1)))
        return false;
    uint8_t weights[256];
    std::memcpy(weights, w, count);
    weights[count] = static_cast<uint8_t>(high_bit(left) + 1);
    const unsigned symbols = count + 1;
    uint8_t nbits[256];
    uint16_t rank_count[huf_max_bits + 2]{};
    for (unsigned i = 0; i < symbols; ++i)
    {
        nbits[i] = weights[i] ? static_cast<uint8_t>(max_bits + 1 - weights[i]) : 0;
        ++rank_count[nbits[i]];
    }
    uint32_t rank_at[huf_max_bits + 2]{};
    rank_at[max_bits] = 0;
    for (unsigned i = max_bits; i >= 1; --i)
    {
        rank_at[i - 1] = rank_at[i] + rank_count[i] * (1u << (max_bits - i));
        if (rank_at[i - 1] > (1u << max_bits))
            return false;
        std::memset(&h.bits[rank_at[i]], static_cast<int>(i), rank_at[i - 1] - rank_at[i]);
    }
    for (unsigned i = 0; i < symbols; ++i)
        if (nbits[i])
        {
            const uint32_t len = 1u << (max_bits - nbits[i]);
            std::memset(&h.symbol[rank_at[nbits[i]]], static_cast<int>(i), len);
            rank_at[nbits[i]] += len;
        }
    h.max_bits = max_bits;
    h.set = true;
    return true;
}

// A Huffman tree description at `p`: its weights directly or FSE-compressed. `used` is its length.
bool huffman_read(const uint8_t* p, size_t n, huffman& h, size_t& used)
{
    if (n == 0)
        return false;
    uint8_t w[256];
    unsigned count = 0;
    const uint8_t head = p[0];
    if (head >= 128)
    {
        count = head - 127u;
        const size_t bytes = (count + 1) / 2;
        if (1 + bytes > n)
            return false;
        for (unsigned i = 0; i < count; ++i)
            w[i] = i & 1 ? p[1 + i / 2] & 15 : p[1 + i / 2] >> 4;
        used = 1 + bytes;
    }
    else
    {
        if (head == 0 || 1u + head > n)
            return false;
        forward_bits in{p + 1, head};
        fse_table t;
        if (!fse_read(in, t, 6, 256))
            return false;
        const size_t at = in.bytes();
        backward_bits b;
        if (at >= head || !b.init(p + 1 + at, head - at))
            return false;
        uint32_t s1 = b.read(t.log), s2 = b.read(t.log);
        // Two states taking turns, until the stream is spent: the one not read last still holds a symbol.
        for (;;)
        {
            if (count >= 255)
                return false;
            w[count++] = fse_decode(t, s1, b);
            if (b.at < 0)
            {
                w[count++] = t.symbol[s2];
                break;
            }
            if (count >= 255)
                return false;
            w[count++] = fse_decode(t, s2, b);
            if (b.at < 0)
            {
                if (count >= 255)
                    return false;
                w[count++] = t.symbol[s1];
                break;
            }
        }
        used = 1 + head;
    }
    return huffman_from_weights(h, w, count);
}

bool huffman_stream(const huffman& h, const uint8_t* p, size_t n, uint8_t* out, size_t count)
{
    backward_bits b;
    if (!b.init(p, n))
        return false;
    const uint32_t mask = (1u << h.max_bits) - 1;
    uint32_t state = b.read(h.max_bits);
    for (size_t i = 0; i < count; ++i)
    {
        out[i] = h.symbol[state];
        const unsigned k = h.bits[state];
        state = ((state << k) + b.read(k)) & mask;
        if (b.at < -static_cast<int64_t>(h.max_bits))
            return false;
    }
    return b.at == -static_cast<int64_t>(h.max_bits);
}

// ── sequences ───────────────────────────────────────────────────────────────

constexpr int16_t ll_default[36] = {4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2,
                                    2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1};
constexpr int16_t ml_default[53] = {1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1};
constexpr int16_t of_default[29] = {1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1,
                                    1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1};

constexpr uint32_t ll_base[36] = {0,  1,  2,  3,  4,  5,  6,  7,   8,   9,   10,  11,   12,   13,   14,    15,    16,    18,
                                  20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536};
constexpr uint8_t ll_bits[36] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  0,  1,  1,
                                 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
constexpr uint32_t ml_base[53] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  12,  13,  14,   15,   16,   17,   18,    19,    20,
                                  21, 22, 23, 24, 25, 26, 27, 28, 29,  30,  31,  32,   33,   34,   35,   37,    39,    41,
                                  43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539};
constexpr uint8_t ml_bits[53] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  0,  0,  0,  0,  0, 0,
                                 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

struct frame_state
{
    huffman huf;
    fse_table ll, of, ml;
    uint32_t rep[3]{1, 4, 8};
};

// One table of a block: predefined, a single symbol, described here, or the one the last block used.
bool sequence_table(unsigned mode, fse_table& t, const int16_t* defaults, unsigned default_count, unsigned default_log,
                    unsigned max_log, unsigned max_symbols, const uint8_t*& p, const uint8_t* end)
{
    switch (mode)
    {
        case 0: return fse_build(t, defaults, default_count, default_log);
        case 1:
            if (p >= end || *p >= max_symbols)
                return false;
            fse_rle(t, *p++);
            return true;
        case 2:
        {
            forward_bits in{p, static_cast<size_t>(end - p)};
            if (!fse_read(in, t, max_log, max_symbols))
                return false;
            p += in.bytes();
            return true;
        }
        default: return t.set;
    }
}

// The literals section at `p`: into `lit`, and its length in `used`.
bool literals(const uint8_t* p, size_t n, frame_state& f, std::vector<uint8_t>& lit, size_t& used)
{
    if (n == 0)
        return false;
    const unsigned type = p[0] & 3, form = (p[0] >> 2) & 3;
    if (type <= 1)
    {
        size_t size = 0, head = 0;
        if ((form & 1) == 0)
        {
            size = p[0] >> 3;
            head = 1;
        }
        else if (form == 1)
        {
            if (n < 2)
                return false;
            size = (p[0] >> 4) | static_cast<size_t>(p[1]) << 4;
            head = 2;
        }
        else
        {
            if (n < 3)
                return false;
            size = (p[0] >> 4) | static_cast<size_t>(p[1]) << 4 | static_cast<size_t>(p[2]) << 12;
            head = 3;
        }
        if (size > block_max)
            return false;
        if (type == 0)
        {
            if (n - head < size)
                return false;
            lit.assign(p + head, p + head + size);
            used = head + size;
        }
        else
        {
            if (n - head < 1)
                return false;
            lit.assign(size, p[head]);
            used = head + 1;
        }
        return true;
    }
    size_t regen = 0, comp = 0, head = 0;
    bool four = form != 0;
    if (form <= 1)
    {
        if (n < 3)
            return false;
        const uint32_t h = p[0] | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16;
        regen = (h >> 4) & 0x3ff;
        comp = (h >> 14) & 0x3ff;
        head = 3;
    }
    else if (form == 2)
    {
        if (n < 4)
            return false;
        const uint32_t h = le32(p);
        regen = (h >> 4) & 0x3fff;
        comp = (h >> 18) & 0x3fff;
        head = 4;
    }
    else
    {
        if (n < 5)
            return false;
        const uint64_t h = le32(p) | uint64_t(p[4]) << 32;
        regen = (h >> 4) & 0x3ffff;
        comp = (h >> 22) & 0x3ffff;
        head = 5;
    }
    if (regen > block_max || comp > n - head)
        return false;
    const uint8_t* s = p + head;
    size_t left = comp;
    if (type == 2)
    {
        size_t tree = 0;
        if (!huffman_read(s, left, f.huf, tree))
            return false;
        s += tree;
        left -= tree;
    }
    else if (!f.huf.set)
        return false;
    lit.resize(regen);
    if (!four)
    {
        if (!huffman_stream(f.huf, s, left, lit.data(), regen))
            return false;
    }
    else
    {
        if (left < 6)
            return false;
        const size_t l1 = s[0] | size_t(s[1]) << 8, l2 = s[2] | size_t(s[3]) << 8, l3 = s[4] | size_t(s[5]) << 8;
        if (l1 + l2 + l3 > left - 6)
            return false;
        const size_t l4 = left - 6 - l1 - l2 - l3;
        const size_t seg = (regen + 3) / 4;
        if (3 * seg > regen)
            return false;
        const uint8_t* q = s + 6;
        const size_t lens[4] = {l1, l2, l3, l4};
        size_t out_at = 0;
        for (int i = 0; i < 4; ++i)
        {
            const size_t count = i < 3 ? seg : regen - 3 * seg;
            if (!huffman_stream(f.huf, q, lens[i], lit.data() + out_at, count))
                return false;
            q += lens[i];
            out_at += count;
        }
    }
    used = head + comp;
    return true;
}

bool compressed_block(const uint8_t* p, size_t n, frame_state& f, std::string& out, size_t frame_start, size_t room)
{
    std::vector<uint8_t> lit;
    size_t used = 0;
    if (!literals(p, n, f, lit, used))
        return false;
    const uint8_t* q = p + used;
    const uint8_t* const end = p + n;
    if (q >= end)
        return false;
    uint32_t count = *q++;
    if (count >= 128)
    {
        if (q >= end)
            return false;
        if (count == 255)
        {
            if (end - q < 2)
                return false;
            count = q[0] + (uint32_t(q[1]) << 8) + 0x7f00;
            q += 2;
        }
        else
            count = ((count - 128) << 8) + *q++;
    }
    size_t lit_at = 0;
    const auto put = [&](const uint8_t* src, size_t len) {
        if (len > room)
            return false;
        out.append(reinterpret_cast<const char*>(src), len);
        room -= len;
        return true;
    };
    if (count > 0)
    {
        if (q >= end)
            return false;
        const uint8_t modes = *q++;
        if (modes & 3)
            return false;
        if (!sequence_table(modes >> 6, f.ll, ll_default, 36, 6, 9, 36, q, end) ||
            !sequence_table((modes >> 4) & 3, f.of, of_default, 29, 5, 8, 32, q, end) ||
            !sequence_table((modes >> 2) & 3, f.ml, ml_default, 53, 6, 9, 53, q, end))
            return false;
        backward_bits b;
        if (!b.init(q, static_cast<size_t>(end - q)))
            return false;
        uint32_t ls = b.read(f.ll.log), os = b.read(f.of.log), ms = b.read(f.ml.log);
        for (uint32_t i = 0; i < count; ++i)
        {
            const uint8_t oc = f.of.symbol[os], lc = f.ll.symbol[ls], mc = f.ml.symbol[ms];
            if (oc > 31 || lc > 35 || mc > 52)
                return false;
            const uint32_t ofv = (1u << oc) + b.read(oc);
            const uint32_t ml = ml_base[mc] + b.read(ml_bits[mc]);
            const uint32_t ll = ll_base[lc] + b.read(ll_bits[lc]);
            if (i + 1 < count)
            {
                ls = f.ll.base[ls] + b.read(f.ll.bits[ls]);
                ms = f.ml.base[ms] + b.read(f.ml.bits[ms]);
                os = f.of.base[os] + b.read(f.of.bits[os]);
            }
            if (b.at < 0)
                return false;
            uint32_t offset = 0;
            if (ofv > 3)
            {
                offset = ofv - 3;
                f.rep[2] = f.rep[1];
                f.rep[1] = f.rep[0];
                f.rep[0] = offset;
            }
            else
            {
                const uint32_t idx = ofv - 1 + (ll == 0 ? 1 : 0);
                if (idx == 0)
                    offset = f.rep[0];
                else
                {
                    offset = idx == 3 ? f.rep[0] - 1 : f.rep[idx];
                    if (idx != 1)
                        f.rep[2] = f.rep[1];
                    f.rep[1] = f.rep[0];
                    f.rep[0] = offset;
                }
            }
            if (ll > lit.size() - lit_at || !put(lit.data() + lit_at, ll))
                return false;
            lit_at += ll;
            const size_t have = out.size() - frame_start;
            if (offset == 0 || offset > have || ml > room)
                return false;
            const size_t from = out.size() - offset;
            out.resize(out.size() + ml);
            char* dst = out.data() + out.size() - ml;
            const char* src = out.data() + from;
            if (offset >= ml)
                std::memcpy(dst, src, ml);
            else
                for (uint32_t k = 0; k < ml; ++k)
                    dst[k] = src[k];
            room -= ml;
        }
        if (b.at != 0)
            return false;
    }
    else if (q != end)
        return false;
    return put(lit.data() + lit_at, lit.size() - lit_at);
}

bool one_frame(const uint8_t* p, size_t n, std::string& out, size_t limit, size_t& used)
{
    const size_t start = out.size();
    if (n < 6 || le32(p) != frame_magic)
        return false;
    const uint8_t fhd = p[4];
    const unsigned fcs_flag = fhd >> 6, dict_flag = fhd & 3;
    const bool single = fhd & 0x20, sum = fhd & 0x04;
    if (fhd & 0x08)
        return false;
    size_t at = 5;
    if (!single)
        ++at;
    static constexpr unsigned dict_bytes[4] = {0, 1, 2, 4};
    for (unsigned i = 0; i < dict_bytes[dict_flag]; ++i)
    {
        if (at >= n)
            return false;
        // A dictionary id of 0 says no dictionary; any other names one this cannot have.
        if (p[at++] != 0)
            return false;
    }
    static constexpr unsigned fcs_bytes[4] = {0, 2, 4, 8};
    const unsigned fb = fcs_flag == 0 && single ? 1 : fcs_bytes[fcs_flag];
    uint64_t content = 0;
    if (n - at < fb)
        return false;
    for (unsigned i = 0; i < fb; ++i)
        content |= uint64_t(p[at + i]) << (8 * i);
    if (fb == 2)
        content += 256;
    at += fb;
    frame_state f;
    for (;;)
    {
        if (n - at < 3)
            return false;
        const uint32_t bh = p[at] | uint32_t(p[at + 1]) << 8 | uint32_t(p[at + 2]) << 16;
        at += 3;
        const bool last = bh & 1;
        const unsigned type = (bh >> 1) & 3;
        const size_t size = bh >> 3;
        const size_t room = limit - (out.size() - start);
        if (type == 3 || size > block_max)
            return false;
        if (type == 1)
        {
            if (n - at < 1 || size > room)
                return false;
            out.append(size, static_cast<char>(p[at]));
            at += 1;
        }
        else
        {
            if (n - at < size)
                return false;
            if (type == 0)
            {
                if (size > room)
                    return false;
                out.append(reinterpret_cast<const char*>(p + at), size);
            }
            else
            {
                const size_t before = out.size();
                if (!compressed_block(p + at, size, f, out, start, std::min(room, block_max)) ||
                    out.size() - before > block_max)
                    return false;
            }
            at += size;
        }
        if (last)
            break;
    }
    if (fb && content != out.size() - start)
        return false;
    if (sum)
    {
        if (n - at < 4)
            return false;
        const uint64_t h = xxhash::xxh64(out.data() + start, out.size() - start);
        if (static_cast<uint32_t>(h) != le32(p + at))
            return false;
        at += 4;
    }
    used = at;
    return true;
}

}   // namespace

bool decompress(std::string_view in, std::string& out, size_t limit)
{
    const size_t start = out.size();
    const auto* p = reinterpret_cast<const uint8_t*>(in.data());
    size_t n = in.size();
    if (n == 0)
        return false;
    while (n > 0)
    {
        if (n >= 8 && (le32(p) & 0xfffffff0u) == 0x184d2a50u)
        {
            const uint32_t skip = le32(p + 4);
            if (skip > n - 8)
                return false;
            p += 8 + skip;
            n -= 8 + skip;
            continue;
        }
        size_t used = 0;
        if (!one_frame(p, n, out, limit - (out.size() - start), used))
            return false;
        p += used;
        n -= used;
    }
    return true;
}

}   // namespace socketley::zstd
