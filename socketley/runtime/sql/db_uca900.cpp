#include "db_uca900.h"

#include <algorithm>
#include <array>
#include <cstdint>

#include "../../shared/util/unicode.h"

namespace socketley::sql::db
{

namespace
{

// A range of code points: kind 0 a run whose weights are value, value + 1, ...; kind 1 one code point with `count`
// weights from uca900_pool[value]; kind 2 code points that weigh nothing.
struct uca_range
{
    uint32_t first;
    uint16_t count;
    uint16_t value;
    uint8_t kind;
};

// A sequence of two or three code points that weighs as one: `len` weights from uca900_pool[off].
struct uca_contraction
{
    uint32_t cp[3];
    uint8_t n;
    uint16_t off;
    uint8_t len;
};

#include "db_uca900.inc"

// The weights of ASCII, read once from the ranges: 0 for a control character that weighs nothing.
constexpr std::array<uint16_t, 128> ascii_weights()
{
    std::array<uint16_t, 128> w{};
    for (const uca_range& r : uca900_ranges)
        for (uint32_t c = r.first; c < 128 && c < r.first + r.count && r.kind != 1; ++c)
            w[c] = r.kind == 0 ? static_cast<uint16_t>(r.value + (c - r.first)) : 0;
    return w;
}
constexpr std::array<uint16_t, 128> ascii = ascii_weights();

constexpr uint32_t hangul_first = 0xAC00, hangul_last = 0xD7A3;

// UCA 9.0's implicit weights (section 10.1.3) for a code point DUCET does not list.
void implicit(uint32_t cp, uint16_t* out)
{
    uint32_t base = 0xFBC0;
    if (cp >= 0x17000 && cp <= 0x18AFF)
    {
        out[0] = 0xFB00;
        out[1] = static_cast<uint16_t>(((cp - 0x17000) & 0x7FFF) | 0x8000);
        return;
    }
    static constexpr uint32_t core_compat[] = {0xFA0E, 0xFA0F, 0xFA11, 0xFA13, 0xFA14, 0xFA1F,
                                               0xFA21, 0xFA23, 0xFA24, 0xFA27, 0xFA28, 0xFA29};
    if ((cp >= 0x4E00 && cp <= 0x9FD5) || std::find(std::begin(core_compat), std::end(core_compat), cp) != std::end(core_compat))
        base = 0xFB40;
    else if ((cp >= 0x3400 && cp <= 0x4DB5) || (cp >= 0x20000 && cp <= 0x2A6D6) || (cp >= 0x2A700 && cp <= 0x2B734) ||
             (cp >= 0x2B740 && cp <= 0x2B81D) || (cp >= 0x2B820 && cp <= 0x2CEA1))
        base = 0xFB80;
    out[0] = static_cast<uint16_t>(base + (cp >> 15));
    out[1] = static_cast<uint16_t>((cp & 0x7FFF) | 0x8000);
}

// The weights of one code point DUCET lists alone, else its implicit ones.
uint8_t lookup(uint32_t cp, uint16_t* out)
{
    const auto it = std::upper_bound(std::begin(uca900_ranges), std::end(uca900_ranges), cp,
                                     [](uint32_t c, const uca_range& r) { return c < r.first; });
    if (it != std::begin(uca900_ranges))
    {
        const uca_range& r = *(it - 1);
        if (r.kind == 1 ? cp == r.first : cp < r.first + r.count)
        {
            if (r.kind == 0)
                return out[0] = static_cast<uint16_t>(r.value + (cp - r.first)), 1;
            if (r.kind == 2)
                return 0;
            std::copy_n(uca900_pool + r.value, r.count, out);
            return static_cast<uint8_t>(r.count);
        }
    }
    implicit(cp, out);
    return 2;
}

bool starts_contraction(uint32_t cp)
{
    const auto it = std::lower_bound(std::begin(uca900_contractions), std::end(uca900_contractions), cp,
                                     [](const uca_contraction& c, uint32_t v) { return c.cp[0] < v; });
    return it != std::end(uca900_contractions) && it->cp[0] == cp;
}

// The weights of a string one code point (or contraction) at a time.
class weights
{
public:
    explicit weights(std::string_view s) : m_s(s) {}

    // The next weight, 0 past the end.
    uint16_t next()
    {
        while (m_at == m_n)
        {
            if (m_pos >= m_s.size())
                return 0;
            fill();
        }
        return m_buf[m_at++];
    }

private:
    void fill()
    {
        m_at = m_n = 0;
        const auto b = static_cast<unsigned char>(m_s[m_pos]);
        // l and L begin DUCET's only Latin contractions (with U+00B7 and U+0387), both non-ASCII after them.
        if (b < 0x80 && ((b | 0x20) != 'l' || m_pos + 1 >= m_s.size() || static_cast<unsigned char>(m_s[m_pos + 1]) < 0x80))
        {
            ++m_pos;
            if (const uint16_t w = ascii[b])
                m_buf[m_n++] = w;
            return;
        }
        size_t p = m_pos;
        uint32_t cp = unicode::decode(m_s, p);
        if (cp == unicode::invalid)
            cp = 0x110000 + b;   // a stray byte: a weight past every code point's, one per byte value
        else if (starts_contraction(cp) && contraction(cp, p))
            return;
        m_pos = p;
        if (cp >= hangul_first && cp <= hangul_last)
        {
            // A syllable weighs as its jamo: leading, vowel, and the trailing one where it has one.
            const uint32_t s = cp - hangul_first;
            const uint32_t jamo[3] = {0x1100 + s / 588, 0x1161 + (s % 588) / 28, 0x11A7 + s % 28};
            for (int k = 0; k < (jamo[2] == 0x11A7 ? 2 : 3); ++k)
                m_n = static_cast<uint8_t>(m_n + lookup(jamo[k], m_buf + m_n));
            return;
        }
        m_n = lookup(cp, m_buf);
    }

    // The longest contraction beginning with `cp` at m_pos (its next code point at `p`); false for none.
    bool contraction(uint32_t cp, size_t p)
    {
        uint32_t next[2] = {unicode::invalid, unicode::invalid};
        size_t after[2] = {p, p};
        size_t q = p;
        for (int k = 0; k < 2 && q < m_s.size(); ++k)
        {
            next[k] = unicode::decode(m_s, q);
            after[k] = q;
        }
        const uca_contraction* best = nullptr;
        for (auto it = std::lower_bound(std::begin(uca900_contractions), std::end(uca900_contractions), cp,
                                        [](const uca_contraction& c, uint32_t v) { return c.cp[0] < v; });
             it != std::end(uca900_contractions) && it->cp[0] == cp; ++it)
            if (it->cp[1] == next[0] && (it->n == 2 || it->cp[2] == next[1]) && (!best || it->n > best->n))
                best = &*it;
        if (!best)
            return false;
        std::copy_n(uca900_pool + best->off, best->len, m_buf);
        m_n = best->len;
        m_pos = after[best->n - 2];
        return true;
    }

    std::string_view m_s;
    size_t m_pos{0};
    uint16_t m_buf[32];
    uint8_t m_n{0}, m_at{0};
};

}   // namespace

void uca900_key(std::string_view s, std::string& out)
{
    weights w(s);
    while (const uint16_t x = w.next())
    {
        out += static_cast<char>(x >> 8);
        out += static_cast<char>(x & 0xFF);
    }
}

int uca900_compare(std::string_view a, std::string_view b)
{
    weights x(a), y(b);
    for (;;)
    {
        const uint16_t p = x.next(), q = y.next();
        if (p != q)
            return p < q ? -1 : 1;
        if (!p)
            return 0;
    }
}

bool uca900_upper(std::string_view prefix, std::string& out)
{
    size_t at = prefix.size();
    while (at > 0 && (static_cast<unsigned char>(prefix[at - 1]) & 0xC0) == 0x80)
        --at;
    if (at == 0)
        return false;
    --at;
    std::string all, head;
    uca900_key(prefix, all);
    uca900_key(prefix.substr(0, at), head);
    if (all.size() != head.size() + 2 || all.compare(0, head.size(), head) != 0)
        return false;
    const uint32_t w = (static_cast<uint32_t>(static_cast<unsigned char>(all[head.size()])) << 8) |
                       static_cast<unsigned char>(all[head.size() + 1]);
    // The code point of the least single weight above w.
    uint32_t best = 0x10000, cp = 0;
    for (const uca_range& r : uca900_ranges)
    {
        if (r.kind != 0 || r.value + r.count - 1u <= w)
            continue;
        const uint32_t v = std::max<uint32_t>(r.value, w + 1);
        if (v < best)
            best = v, cp = r.first + (v - r.value);
    }
    if (best > 0xFFFF)
        return false;
    out.assign(prefix.substr(0, at));
    unicode::append(out, cp);
    std::string check;
    uca900_key(out, check);
    head += static_cast<char>(best >> 8);
    head += static_cast<char>(best & 0xFF);
    return check == head;
}

}   // namespace socketley::sql::db
