#include "brotli.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "base64.h"
#include "inflate.h"

namespace socketley::brotli
{

namespace
{

#include "brotli_tables.inc"

// RFC 7932's dictionary, opened once from the copy brotli_tables.inc keeps; empty if that copy did not open whole.
const std::string& dictionary()
{
    static const std::string d = [] {
        std::string packed, out;
        if (!base64::decode(dictionary_deflated, packed))
            return std::string();
        inflater z;
        z.feed(reinterpret_cast<const uint8_t*>(packed.data()), packed.size());
        z.end();
        // One byte more than it holds is asked for, so a whole dictionary ends as done, not as output_full.
        if (z.run(out, dictionary_size + 1) != inflater::result::done || out.size() != dictionary_size)
            return std::string();
        return out;
    }();
    return d;
}

// The input's bits, the first of each byte its lowest.  Past the input it reads zeros, and says so.
class bit_reader
{
public:
    explicit bit_reader(std::string_view in) : m_p(reinterpret_cast<const uint8_t*>(in.data())), m_n(in.size()) {}

    // The next `k` bits (at most 32), the first read the lowest.
    uint32_t get(unsigned k)
    {
        if (k == 0)
            return 0;
        fill();
        const uint32_t v = static_cast<uint32_t>(m_buf & ((uint64_t{1} << k) - 1));
        m_buf >>= k;
        m_have -= k;
        m_used += k;
        return v;
    }
    uint32_t peek(unsigned k)
    {
        fill();
        return static_cast<uint32_t>(m_buf & ((uint64_t{1} << k) - 1));
    }
    void skip(unsigned k)
    {
        fill();
        m_buf >>= k;
        m_have -= k;
        m_used += k;
    }
    // Whether more was read than the input holds.
    bool past() const { return m_used > uint64_t{m_n} * 8; }
    uint64_t used() const { return m_used; }
    // To the next byte; false where a bit skipped on the way is set.
    bool align() { return get(static_cast<unsigned>((8 - m_used % 8) % 8)) == 0; }
    // After align(): the byte reading is at, and a jump to another.
    size_t byte_at() const { return static_cast<size_t>(m_used / 8); }
    void seek(size_t byte)
    {
        m_next = byte;
        m_buf = 0;
        m_have = 0;
        m_used = uint64_t{byte} * 8;
    }

private:
    void fill()
    {
        while (m_have <= 56)
        {
            m_buf |= uint64_t{m_next < m_n ? m_p[m_next] : uint8_t{0}} << m_have;
            ++m_next;
            m_have += 8;
        }
    }

    const uint8_t* m_p;
    size_t m_n;
    uint64_t m_buf{0};
    unsigned m_have{0};
    size_t m_next{0};
    uint64_t m_used{0};
};

// A canonical prefix code (RFC 7932 3.2): codes of up to `fast_bits` found in one look, longer ones walked a bit at
// a time over the counts; a code of one symbol reads no bits.
struct prefix_code
{
    static constexpr unsigned fast_bits = 8;
    uint16_t count[16]{};
    std::vector<uint16_t> symbol;
    std::array<uint16_t, 1u << fast_bits> fast{};   // (symbol << 4) | length, 0 for a longer code
    int single{-1};

    bool build(const uint8_t* lengths, unsigned n)
    {
        std::fill(std::begin(count), std::end(count), uint16_t{0});
        fast.fill(0);
        single = -1;
        unsigned used = 0;
        for (unsigned i = 0; i < n; ++i)
        {
            if (lengths[i] > 15)
                return false;
            if (lengths[i])
            {
                ++count[lengths[i]];
                ++used;
                single = static_cast<int>(i);
            }
        }
        if (used == 0)
            return false;
        if (used == 1)
            return true;
        single = -1;
        uint16_t offset[16]{};
        for (unsigned len = 1; len < 15; ++len)
            offset[len + 1] = static_cast<uint16_t>(offset[len] + count[len]);
        symbol.assign(used, 0);
        for (unsigned i = 0; i < n; ++i)
            if (lengths[i])
                symbol[offset[lengths[i]]++] = static_cast<uint16_t>(i);
        // The canonical codes, each read first bit first: its bits reversed index the fast table.
        uint32_t code = 0;
        size_t at = 0;
        for (unsigned len = 1; len <= 15; ++len)
        {
            for (unsigned k = 0; k < count[len]; ++k, ++code, ++at)
            {
                if (len > fast_bits)
                    continue;
                uint32_t rev = 0;
                for (unsigned b = 0; b < len; ++b)
                    rev |= ((code >> b) & 1u) << (len - 1 - b);
                for (uint32_t idx = rev; idx < (1u << fast_bits); idx += 1u << len)
                    fast[idx] = static_cast<uint16_t>((symbol[at] << 4) | len);
            }
            code <<= 1;
        }
        return true;
    }

    bool read(bit_reader& br, unsigned& sym) const
    {
        if (single >= 0)
        {
            sym = static_cast<unsigned>(single);
            return true;
        }
        if (const uint16_t e = fast[br.peek(fast_bits)])
        {
            br.skip(e & 15u);
            sym = e >> 4;
            return true;
        }
        int code = 0, first = 0, index = 0;
        for (unsigned len = 1; len <= 15; ++len)
        {
            code |= static_cast<int>(br.get(1));
            const int c = count[len];
            if (code - first < c)
            {
                sym = symbol[static_cast<size_t>(index + code - first)];
                return true;
            }
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        return false;
    }
};

// A prefix code as RFC 7932 3.4 and 3.5 write one: simple (up to four symbols) or complex (code lengths, themselves
// by a prefix code, with runs).
bool read_code(bit_reader& br, unsigned alphabet, prefix_code& out)
{
    std::vector<uint8_t> lengths(alphabet, 0);
    const unsigned hskip = br.get(2);
    if (hskip == 1)
    {
        unsigned width = 0;
        while ((alphabet - 1) >> width)
            ++width;
        const unsigned nsym = br.get(2) + 1;
        unsigned s[4]{};
        for (unsigned i = 0; i < nsym; ++i)
        {
            s[i] = br.get(width);
            if (s[i] >= alphabet)
                return false;
            for (unsigned j = 0; j < i; ++j)
                if (s[j] == s[i])
                    return false;
        }
        static constexpr uint8_t shapes[5][4] = {{1, 0, 0, 0}, {1, 1, 0, 0}, {1, 2, 2, 0}, {2, 2, 2, 2}, {1, 2, 3, 3}};
        const unsigned shape = nsym == 4 && br.get(1) ? 4 : nsym - 1;
        for (unsigned i = 0; i < nsym; ++i)
            lengths[s[i]] = shapes[shape][i];
        return !br.past() && out.build(lengths.data(), alphabet);
    }
    static constexpr uint8_t order[18] = {1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    // The code lengths' own lengths, by a fixed code read in four bits at most.
    static constexpr uint8_t fixed_len[16] = {2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4};
    static constexpr uint8_t fixed_val[16] = {0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5};
    uint8_t cl[18]{};
    int space = 32;
    unsigned nonzero = 0;
    for (unsigned i = hskip; i < 18; ++i)
    {
        const uint32_t p = br.peek(4);
        br.skip(fixed_len[p]);
        const uint8_t v = fixed_val[p];
        cl[order[i]] = v;
        if (v)
        {
            space -= 32 >> v;
            ++nonzero;
            if (space <= 0)
                break;
        }
    }
    if (!(nonzero == 1 || space == 0))
        return false;
    prefix_code lens;
    if (!lens.build(cl, 18))
        return false;
    unsigned sym = 0, prev = 8, repeat = 0, repeat_len = 0;
    int left = 32768;
    while (sym < alphabet && left > 0)
    {
        unsigned c = 0;
        if (!lens.read(br, c) || br.past())
            return false;
        if (c < 16)
        {
            repeat = 0;
            lengths[sym++] = static_cast<uint8_t>(c);
            if (c)
            {
                prev = c;
                left -= 32768 >> c;
            }
            continue;
        }
        const unsigned extra = c == 16 ? 2 : 3;
        const unsigned len = c == 16 ? prev : 0;
        if (repeat_len != len)
        {
            repeat = 0;
            repeat_len = len;
        }
        const unsigned before = repeat;
        if (repeat > 0)
            repeat = (repeat - 2) << extra;
        repeat += br.get(extra) + 3;
        const unsigned delta = repeat - before;
        if (delta > alphabet - sym)
            return false;
        for (unsigned k = 0; k < delta; ++k)
            lengths[sym++] = static_cast<uint8_t>(repeat_len);
        if (repeat_len)
            left -= static_cast<int>(delta << (15 - repeat_len));
    }
    return left == 0 && !br.past() && out.build(lengths.data(), alphabet);
}

unsigned var_uint8(bit_reader& br)
{
    if (!br.get(1))
        return 0;
    const unsigned n = br.get(3);
    return n == 0 ? 1 : (1u << n) + br.get(n);
}

constexpr uint16_t block_base[26] = {1,   5,   9,   13,  17,  25,   33,   41,   49,   65,   81,   97,   113,
                                     145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625};
constexpr uint8_t block_extra[26] = {2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24};

bool block_length(bit_reader& br, const prefix_code& code, uint32_t& out)
{
    unsigned s = 0;
    if (!code.read(br, s) || s >= 26)
        return false;
    out = block_base[s] + br.get(block_extra[s]);
    return true;
}

// One of the three kinds of block (literals, commands, distances), as its meta-block header sets it.
struct blocks
{
    unsigned types{1};
    prefix_code type_code, length_code;
    uint32_t left{UINT32_MAX};
    unsigned last[2]{1, 0};   // the type before, the type now

    bool read_header(bit_reader& br)
    {
        types = var_uint8(br) + 1;
        if (types < 2)
            return true;
        return read_code(br, types + 2, type_code) && read_code(br, 26, length_code) &&
               block_length(br, length_code, left);
    }
    unsigned now() const { return last[1]; }
    // The block of one more symbol: switched to the next type where this one ran out.
    bool take(bit_reader& br)
    {
        if (types >= 2 && left == 0)
        {
            unsigned t = 0;
            uint32_t len = 0;
            if (!type_code.read(br, t) || !block_length(br, length_code, len))
                return false;
            t = t == 1 ? last[1] + 1 : t == 0 ? last[0] : t - 2;
            if (t >= types)
                t -= types;
            last[0] = last[1];
            last[1] = t;
            left = len;
        }
        --left;
        return true;
    }
};

bool read_context_map(bit_reader& br, unsigned trees, std::vector<uint8_t>& map)
{
    unsigned rle = 0;
    if (br.get(1))
        rle = br.get(4) + 1;
    prefix_code code;
    if (!read_code(br, trees + rle, code))
        return false;
    for (size_t i = 0; i < map.size();)
    {
        unsigned c = 0;
        if (!code.read(br, c) || br.past())
            return false;
        if (c == 0)
            map[i++] = 0;
        else if (c <= rle)
        {
            const size_t run = (size_t{1} << c) + br.get(c);
            if (run > map.size() - i)
                return false;
            std::fill(map.begin() + static_cast<std::ptrdiff_t>(i), map.begin() + static_cast<std::ptrdiff_t>(i + run), uint8_t{0});
            i += run;
        }
        else
            map[i++] = static_cast<uint8_t>(c - rle);
    }
    if (br.get(1))
    {
        // The inverse move-to-front transform.
        uint8_t mtf[256];
        for (unsigned i = 0; i < 256; ++i)
            mtf[i] = static_cast<uint8_t>(i);
        for (uint8_t& v : map)
        {
            const uint8_t at = v, value = mtf[at];
            v = value;
            for (unsigned k = at; k > 0; --k)
                mtf[k] = mtf[k - 1];
            mtf[0] = value;
        }
    }
    return true;
}

int to_upper(uint8_t* p)
{
    if (p[0] < 0xc0)
    {
        if (p[0] >= 'a' && p[0] <= 'z')
            p[0] ^= 32;
        return 1;
    }
    if (p[0] < 0xe0)
    {
        p[1] ^= 32;
        return 2;
    }
    p[2] ^= 5;
    return 3;
}

// A dictionary word through transform `t` (RFC 7932 Appendix B) into `dst`, which has room for it and three bytes
// more; its length.
int transform(uint8_t* dst, const uint8_t* word, int len, unsigned t)
{
    const uint8_t* prefix = prefix_suffix + prefix_suffix_map[transform_triplets[3 * t]];
    const unsigned type = transform_triplets[3 * t + 1];
    const uint8_t* suffix = prefix_suffix + prefix_suffix_map[transform_triplets[3 * t + 2]];
    int at = 0;
    for (int k = *prefix++; k > 0; --k)
        dst[at++] = *prefix++;
    if (type <= 9)
        len -= static_cast<int>(type);
    else if (type >= 12 && type <= 20)
    {
        const int skip = static_cast<int>(type) - 11;
        word += skip;
        len -= skip;
    }
    for (int i = 0; i < len; ++i)
        dst[at++] = word[i];
    if (type == 10 && len > 0)
        to_upper(dst + at - len);
    else if (type == 11)
        for (uint8_t* u = dst + at - len; len > 0;)
        {
            const int step = to_upper(u);
            u += step;
            len -= step;
        }
    for (int k = *suffix++; k > 0; --k)
        dst[at++] = *suffix++;
    return at;
}

constexpr uint32_t insert_base[24] = {0,  1,  2,  3,   4,   5,   6,   8,   10,   14,   18,   26,
                                      34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594};
constexpr uint8_t insert_extra[24] = {0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24};
constexpr uint32_t copy_base[24] = {2,  3,  4,  5,  6,   7,   8,   9,   10,  12,   14,   18,
                                    22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118};
constexpr uint8_t copy_extra[24] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24};
// By a command's cell (its symbol >> 6): the first insert and copy length codes it covers.
constexpr uint8_t insert_cell[11] = {0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16};
constexpr uint8_t copy_cell[11] = {0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16};

struct stream
{
    bit_reader br;
    std::string& out;
    size_t start;
    size_t limit;
    uint64_t window;
    const std::string& dict;
    uint64_t ring[4]{16, 15, 11, 4};
    unsigned ring_at{0};
    bool too_large{false};

    size_t pos() const { return out.size() - start; }
    bool room(uint64_t n)
    {
        if (pos() + n > limit)
        {
            too_large = true;
            return false;
        }
        return true;
    }

    // A compressed meta-block of `mlen` bytes (RFC 7932 9.2 and 9.3).
    bool meta_block(uint32_t mlen)
    {
        blocks kinds[3];   // literals, commands, distances
        for (blocks& k : kinds)
            if (!k.read_header(br))
                return false;
        const unsigned postfix = br.get(2);
        const unsigned direct = br.get(4) << postfix;
        std::vector<uint8_t> modes(kinds[0].types);
        for (uint8_t& m : modes)
            m = static_cast<uint8_t>(br.get(2));
        const unsigned lit_trees = var_uint8(br) + 1;
        std::vector<uint8_t> lit_map(size_t{64} * kinds[0].types, 0);
        if (lit_trees >= 2 && !read_context_map(br, lit_trees, lit_map))
            return false;
        const unsigned dist_trees = var_uint8(br) + 1;
        std::vector<uint8_t> dist_map(size_t{4} * kinds[2].types, 0);
        if (dist_trees >= 2 && !read_context_map(br, dist_trees, dist_map))
            return false;
        if (br.past())
            return false;
        std::vector<prefix_code> lit(lit_trees), cmd(kinds[1].types), dist(dist_trees);
        for (prefix_code& c : lit)
            if (!read_code(br, 256, c))
                return false;
        for (prefix_code& c : cmd)
            if (!read_code(br, 704, c))
                return false;
        for (prefix_code& c : dist)
            if (!read_code(br, 16 + direct + (48u << postfix), c))
                return false;
        uint32_t left = mlen;
        while (left > 0)
        {
            if (br.past())
                return false;
            const uint64_t bits_before = br.used();
            const uint32_t left_before = left;
            unsigned sym = 0;
            if (!kinds[1].take(br) || !cmd[kinds[1].now()].read(br, sym))
                return false;
            const unsigned cell = sym >> 6;
            const unsigned ic = insert_cell[cell] + ((sym >> 3) & 7), cc = copy_cell[cell] + (sym & 7);
            const uint32_t insert = insert_base[ic] + br.get(insert_extra[ic]);
            const uint32_t copy = copy_base[cc] + br.get(copy_extra[cc]);
            if (insert > left)
                return false;
            if (!room(insert))
                return false;
            for (uint32_t k = 0; k < insert; ++k)
            {
                if (!kinds[0].take(br))
                    return false;
                const size_t p = pos();
                const uint8_t p1 = p >= 1 ? static_cast<uint8_t>(out[out.size() - 1]) : 0;
                const uint8_t p2 = p >= 2 ? static_cast<uint8_t>(out[out.size() - 2]) : 0;
                const unsigned t = kinds[0].now();
                const uint8_t* lut = context_lut + 512 * modes[t];
                const uint8_t tree = lit_map[64 * t + (lut[p1] | lut[256 + p2])];
                unsigned c = 0;
                if (tree >= lit.size() || !lit[tree].read(br, c))
                    return false;
                out.push_back(static_cast<char>(c));
            }
            left -= insert;
            if (br.past())
                return false;
            // A meta-block may end after a command's literals; its copy is then not made.
            if (left == 0)
                break;
            unsigned code = 0;
            if (cell >= 2)
            {
                const unsigned ctx = copy > 4 ? 3 : copy - 2;
                if (!kinds[2].take(br))
                    return false;
                const uint8_t tree = dist_map[4 * kinds[2].now() + ctx];
                if (tree >= dist.size() || !dist[tree].read(br, code))
                    return false;
            }
            uint64_t distance = 0;
            if (code < 16)
            {
                static constexpr int delta[6] = {-1, 1, -2, 2, -3, 3};
                int64_t d = 0;
                if (code < 4)
                    d = static_cast<int64_t>(ring[(ring_at + 3 - code) & 3]);
                else if (code < 10)
                    d = static_cast<int64_t>(ring[(ring_at + 3) & 3]) + delta[code - 4];
                else
                    d = static_cast<int64_t>(ring[(ring_at + 2) & 3]) + delta[code - 10];
                if (d <= 0)
                    return false;
                distance = static_cast<uint64_t>(d);
            }
            else if (code < 16 + direct)
                distance = code - 15;
            else
            {
                const unsigned d = code - direct - 16;
                const unsigned nbits = 1 + (d >> (postfix + 1));
                const unsigned hcode = d >> postfix, lcode = d & ((1u << postfix) - 1);
                const uint64_t offset = ((uint64_t{2} + (hcode & 1)) << nbits) - 4;
                distance = ((offset + br.get(nbits)) << postfix) + lcode + direct + 1;
            }
            const uint64_t max_distance = std::min<uint64_t>(window, pos());
            if (distance > max_distance)
            {
                // A word of the static dictionary, through one of its transforms; the last distances stay.
                if (copy < 4 || copy > 24)
                    return false;
                const unsigned shift = size_bits_by_length[copy];
                const uint64_t address = distance - max_distance - 1;
                const uint64_t word = address & ((uint64_t{1} << shift) - 1), t = address >> shift;
                if (shift == 0 || t >= 121)
                    return false;
                uint8_t buf[64]{};
                const int n = transform(buf, reinterpret_cast<const uint8_t*>(dict.data()) + offsets_by_length[copy] + word * copy,
                                        static_cast<int>(copy), static_cast<unsigned>(t));
                if (static_cast<uint32_t>(n) > left)
                    return false;
                if (!room(static_cast<uint64_t>(n)))
                    return false;
                out.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
                left -= static_cast<uint32_t>(n);
            }
            else
            {
                if (copy > left)
                    return false;
                if (!room(copy))
                    return false;
                const size_t from = out.size() - distance;
                for (uint32_t k = 0; k < copy; ++k)
                    out.push_back(out[from + k]);
                left -= copy;
                if (code != 0)
                {
                    ring[ring_at & 3] = distance;
                    ++ring_at;
                }
            }
            // A command of no bits and no bytes would be read again for ever.
            if (left == left_before && br.used() == bits_before)
                return false;
        }
        return !br.past();
    }
};

}   // namespace

status decompress(std::string_view in, std::string& out, size_t limit)
{
    const std::string& dict = dictionary();
    if (dict.empty())
        return status::bad;
    bit_reader br(in);
    unsigned wbits = 16;
    if (br.get(1))
    {
        if (const unsigned n = br.get(3))
            wbits = 17 + n;
        else
        {
            const unsigned m = br.get(3);
            if (m == 1)
                return status::bad;   // the large window of RFC 7932's successor, not RFC 7932's
            wbits = m ? 8 + m : 17;
        }
    }
    stream s{br, out, out.size(), limit, (uint64_t{1} << wbits) - 16, dict};
    for (bool last = false; !last;)
    {
        last = s.br.get(1);
        if (last && s.br.get(1))
            break;   // ISLASTEMPTY
        const unsigned nibbles = s.br.get(2);
        if (nibbles == 3)
        {
            // Metadata, skipped.
            if (last || s.br.get(1))
                return status::bad;
            const unsigned bytes = s.br.get(2);
            uint32_t skip = 0;
            for (unsigned i = 0; i < bytes; ++i)
            {
                const uint32_t b = s.br.get(8);
                if (i + 1 == bytes && bytes > 1 && b == 0)
                    return status::bad;
                skip |= b << (8 * i);
            }
            if (bytes)
                ++skip;
            if (!s.br.align() || s.br.past() || s.br.byte_at() + skip > in.size())
                return status::bad;
            s.br.seek(s.br.byte_at() + skip);
            continue;
        }
        uint32_t mlen = 0;
        for (unsigned i = 0; i < nibbles + 4; ++i)
        {
            const uint32_t v = s.br.get(4);
            if (i + 1 == nibbles + 4 && nibbles > 0 && v == 0)
                return status::bad;
            mlen |= v << (4 * i);
        }
        ++mlen;
        if (s.br.past())
            return status::bad;
        if (!last && s.br.get(1))
        {
            // Uncompressed: the bytes as they are, from the next whole byte.
            if (!s.br.align() || s.br.past() || s.br.byte_at() + mlen > in.size())
                return status::bad;
            if (!s.room(mlen))
                return status::too_large;
            out.append(in.data() + s.br.byte_at(), mlen);
            s.br.seek(s.br.byte_at() + mlen);
            continue;
        }
        if (!s.meta_block(mlen))
            return s.too_large ? status::too_large : status::bad;
    }
    // The stream ends in its last byte, its padding bits zero; nothing may follow it.
    if (!s.br.align() || s.br.past() || s.br.byte_at() != in.size())
        return status::bad;
    return status::ok;
}

}   // namespace socketley::brotli
