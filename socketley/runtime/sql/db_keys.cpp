#include "db_keys.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <vector>

namespace socketley::sql::db::keys
{

namespace
{

// numeric's own tags, after the column's: -Infinity, negatives, zero, positives, +Infinity, NaN.
constexpr uint8_t num_neg_inf = 0x10, num_neg = 0x11, num_zero = 0x20, num_pos = 0x30, num_pos_inf = 0x3e,
                  num_nan = 0x3f;

void put_u8(std::string& out, uint8_t b, bool desc)
{
    out.push_back(static_cast<char>(desc ? static_cast<uint8_t>(~b) : b));
}

void put_be(std::string& out, uint64_t v, int bytes, bool desc)
{
    for (int i = bytes - 1; i >= 0; --i)
        put_u8(out, static_cast<uint8_t>(v >> (8 * i)), desc);
}

uint8_t byte_at(std::string_view s, size_t i, bool desc)
{
    const auto b = static_cast<uint8_t>(s[i]);
    return desc ? static_cast<uint8_t>(~b) : b;
}

// A numeric's digits in base 10000 and the weight of the first group (Postgres' own form), from its text.
struct decimal
{
    enum class kind : uint8_t { finite, pos_inf, neg_inf, nan } k{kind::finite};
    bool negative{false};
    int32_t weight{0};
    std::vector<uint16_t> groups;   // empty for zero; the first and the last are not 0
};

bool lower_eq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if ((a[i] | 0x20) != (b[i] | 0x20))
            return false;
    return true;
}

bool parse_decimal(std::string_view t, decimal& out)
{
    while (!t.empty() && (t.front() == ' ' || t.front() == '\t'))
        t.remove_prefix(1);
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
        t.remove_suffix(1);
    bool neg = false;
    if (!t.empty() && (t.front() == '+' || t.front() == '-'))
    {
        neg = t.front() == '-';
        t.remove_prefix(1);
    }
    if (lower_eq(t, "nan") && !neg)
        return out.k = decimal::kind::nan, true;
    if (lower_eq(t, "infinity") || lower_eq(t, "inf"))
        return out.k = neg ? decimal::kind::neg_inf : decimal::kind::pos_inf, true;
    // The digits without the point, and how many of them stand before it.
    std::string d;
    int64_t point = -1;
    size_t i = 0;
    for (; i < t.size(); ++i)
    {
        const char c = t[i];
        if (c >= '0' && c <= '9')
            d.push_back(c);
        else if (c == '.' && point < 0)
            point = static_cast<int64_t>(d.size());
        else
            break;
    }
    if (d.empty())
        return false;
    if (point < 0)
        point = static_cast<int64_t>(d.size());
    if (i < t.size())
    {
        if (t[i] != 'e' && t[i] != 'E')
            return false;
        ++i;
        bool eneg = false;
        if (i < t.size() && (t[i] == '+' || t[i] == '-'))
            eneg = t[i++] == '-';
        if (i >= t.size())
            return false;
        int64_t e = 0;
        for (; i < t.size(); ++i)
        {
            if (t[i] < '0' || t[i] > '9' || e > 100000)
                return false;
            e = e * 10 + (t[i] - '0');
        }
        point += eneg ? -e : e;
    }
    // Leading zeros move the point; trailing ones go.
    size_t lead = 0;
    while (lead < d.size() && d[lead] == '0')
        ++lead;
    d.erase(0, lead);
    point -= static_cast<int64_t>(lead);
    while (!d.empty() && d.back() == '0')
        d.pop_back();
    out.k = decimal::kind::finite;
    out.negative = neg && !d.empty();
    out.groups.clear();
    if (d.empty())
        return out.weight = 0, true;
    // Align the point to a group boundary: pad on the left until the digits before it are a multiple of four.
    const int64_t pad = ((point % 4) + 4) % 4 == 0 ? 0 : 4 - ((point % 4) + 4) % 4;
    d.insert(0, static_cast<size_t>(pad), '0');
    point += pad;
    while (d.size() % 4)
        d.push_back('0');
    out.weight = static_cast<int32_t>(point / 4 - 1);
    for (size_t g = 0; g < d.size(); g += 4)
        out.groups.push_back(static_cast<uint16_t>((d[g] - '0') * 1000 + (d[g + 1] - '0') * 100 + (d[g + 2] - '0') * 10 +
                                                   (d[g + 3] - '0')));
    while (!out.groups.empty() && out.groups.back() == 0)
        out.groups.pop_back();
    return true;
}

std::string decimal_text(const decimal& v)
{
    if (v.groups.empty())
        return "0";
    std::string s = v.negative ? "-" : "";
    const auto four = [](uint16_t g) {
        const char b[4] = {static_cast<char>('0' + g / 1000), static_cast<char>('0' + g / 100 % 10),
                           static_cast<char>('0' + g / 10 % 10), static_cast<char>('0' + g % 10)};
        return std::string(b, 4);
    };
    const int32_t n = static_cast<int32_t>(v.groups.size());
    std::string whole, frac;
    for (int32_t i = 0; i <= v.weight; ++i)
        whole += i < n ? four(v.groups[static_cast<size_t>(i)]) : "0000";
    for (int32_t i = std::max(v.weight + 1, 0); i < n; ++i)
        frac += four(v.groups[static_cast<size_t>(i)]);
    // Groups before the first one stand for zeros after the point.
    if (v.weight < -1)
        frac.insert(0, static_cast<size_t>(4 * (-1 - v.weight)), '0');
    const size_t nz = whole.find_first_not_of('0');
    whole = nz == std::string::npos ? "0" : whole.substr(nz);
    while (!frac.empty() && frac.back() == '0')
        frac.pop_back();
    return s + whole + (frac.empty() ? "" : "." + frac);
}

}   // namespace

void put_null(std::string& out, bool desc)
{
    put_u8(out, tag_null, desc);
}

void put_bool(std::string& out, bool v, bool desc)
{
    put_u8(out, tag_value, desc);
    put_u8(out, v ? 1 : 0, desc);
}

void put_int(std::string& out, int64_t v, bool desc)
{
    put_u8(out, tag_value, desc);
    put_be(out, static_cast<uint64_t>(v) ^ (uint64_t(1) << 63), 8, desc);
}

void put_float(std::string& out, double v, bool desc)
{
    put_u8(out, tag_value, desc);
    uint64_t bits;
    if (std::isnan(v))
        bits = 0x7ff8000000000000ull;   // one NaN, positive, after +Infinity
    else
        bits = std::bit_cast<uint64_t>(v == 0.0 ? 0.0 : v);
    bits = (bits >> 63) ? ~bits : bits ^ (uint64_t(1) << 63);
    put_be(out, bits, 8, desc);
}

void put_bytes(std::string& out, std::string_view v, bool desc)
{
    put_u8(out, tag_value, desc);
    for (const char c : v)
    {
        put_u8(out, static_cast<uint8_t>(c), desc);
        if (c == '\0')
            put_u8(out, 0xff, desc);
    }
    put_u8(out, 0x00, desc);
    put_u8(out, 0x01, desc);
}

bool put_numeric(std::string& out, std::string_view text, bool desc)
{
    decimal d;
    if (!parse_decimal(text, d))
        return false;
    put_u8(out, tag_value, desc);
    switch (d.k)
    {
    case decimal::kind::nan:     return put_u8(out, num_nan, desc), true;
    case decimal::kind::pos_inf: return put_u8(out, num_pos_inf, desc), true;
    case decimal::kind::neg_inf: return put_u8(out, num_neg_inf, desc), true;
    case decimal::kind::finite:  break;
    }
    if (d.groups.empty())
        return put_u8(out, num_zero, desc), true;
    // A negative's magnitude goes inverted, so a larger one sorts first.
    const bool inv = desc != d.negative;
    put_u8(out, d.negative ? num_neg : num_pos, desc);
    put_be(out, static_cast<uint16_t>(d.weight) ^ 0x8000u, 2, inv);
    for (const uint16_t g : d.groups)
        put_be(out, static_cast<uint64_t>(g) + 1, 2, inv);
    put_be(out, 0, 2, inv);
    return true;
}

void put_uuid(std::string& out, const uint8_t (&v)[16], bool desc)
{
    put_u8(out, tag_value, desc);
    for (const uint8_t b : v)
        put_u8(out, b, desc);
}

void put_interval(std::string& out, int64_t micros, int32_t days, int32_t months, bool desc)
{
    put_u8(out, tag_value, desc);
    constexpr __int128 day = __int128(86400) * 1000000;
    const __int128 total = __int128(micros) + __int128(days) * day + __int128(months) * 30 * day;
    const auto u = static_cast<unsigned __int128>(total) ^ (static_cast<unsigned __int128>(1) << 127);
    put_be(out, static_cast<uint64_t>(u >> 64), 8, desc);
    put_be(out, static_cast<uint64_t>(u), 8, desc);
}

// ── reading ─────────────────────────────────────────────────────────────────

bool reader::null_next(bool desc) const
{
    return m_at < m_key.size() && byte_at(m_key, m_at, desc) == tag_null;
}

bool reader::skip_null(bool desc)
{
    if (!null_next(desc))
        return false;
    ++m_at;
    return true;
}

bool reader::tag(bool desc)
{
    if (m_at >= m_key.size() || byte_at(m_key, m_at, desc) != tag_value)
        return false;
    ++m_at;
    return true;
}

namespace
{

bool be_at(std::string_view k, size_t at, int bytes, bool desc, uint64_t& v)
{
    if (k.size() - at < static_cast<size_t>(bytes) || at > k.size())
        return false;
    v = 0;
    for (int i = 0; i < bytes; ++i)
        v = (v << 8) | byte_at(k, at + static_cast<size_t>(i), desc);
    return true;
}

}   // namespace

bool reader::take_bool(bool& v, bool desc)
{
    const size_t at = m_at;
    uint64_t b;
    if (!tag(desc) || !be_at(m_key, m_at, 1, desc, b) || b > 1)
        return m_at = at, false;
    v = b == 1;
    m_at += 1;
    return true;
}

bool reader::take_int(int64_t& v, bool desc)
{
    const size_t at = m_at;
    uint64_t u;
    if (!tag(desc) || !be_at(m_key, m_at, 8, desc, u))
        return m_at = at, false;
    v = static_cast<int64_t>(u ^ (uint64_t(1) << 63));
    m_at += 8;
    return true;
}

bool reader::take_float(double& v, bool desc)
{
    const size_t at = m_at;
    uint64_t u;
    if (!tag(desc) || !be_at(m_key, m_at, 8, desc, u))
        return m_at = at, false;
    u = (u >> 63) ? u ^ (uint64_t(1) << 63) : ~u;
    v = std::bit_cast<double>(u);
    m_at += 8;
    return true;
}

bool reader::take_bytes(std::string& v, bool desc)
{
    const size_t at = m_at;
    if (!tag(desc))
        return false;
    std::string out;
    for (;;)
    {
        if (m_at >= m_key.size())
            return m_at = at, false;
        const uint8_t b = byte_at(m_key, m_at, desc);
        if (b != 0)
        {
            out.push_back(static_cast<char>(b));
            ++m_at;
            continue;
        }
        if (m_at + 1 >= m_key.size())
            return m_at = at, false;
        const uint8_t next = byte_at(m_key, m_at + 1, desc);
        m_at += 2;
        if (next == 0x01)
            break;
        if (next != 0xff)
            return m_at = at, false;
        out.push_back('\0');
    }
    v = std::move(out);
    return true;
}

bool reader::take_numeric(std::string& text, bool desc)
{
    const size_t at = m_at;
    uint64_t t;
    if (!tag(desc) || !be_at(m_key, m_at, 1, desc, t))
        return m_at = at, false;
    ++m_at;
    switch (t)
    {
    case num_nan:     return text = "NaN", true;
    case num_pos_inf: return text = "Infinity", true;
    case num_neg_inf: return text = "-Infinity", true;
    case num_zero:    return text = "0", true;
    case num_pos:
    case num_neg:     break;
    default:          return m_at = at, false;
    }
    decimal d;
    d.negative = t == num_neg;
    const bool inv = desc != d.negative;
    uint64_t w;
    if (!be_at(m_key, m_at, 2, inv, w))
        return m_at = at, false;
    m_at += 2;
    d.weight = static_cast<int16_t>(static_cast<uint16_t>(w ^ 0x8000u));
    for (;;)
    {
        uint64_t g;
        if (!be_at(m_key, m_at, 2, inv, g))
            return m_at = at, false;
        m_at += 2;
        if (g == 0)
            break;
        if (g > 10000)
            return m_at = at, false;
        d.groups.push_back(static_cast<uint16_t>(g - 1));
    }
    if (d.groups.empty() || d.groups.front() == 0 || d.groups.back() == 0)
        return m_at = at, false;
    text = decimal_text(d);
    return true;
}

bool reader::take_uuid(uint8_t (&v)[16], bool desc)
{
    const size_t at = m_at;
    if (!tag(desc) || m_key.size() - m_at < 16)
        return m_at = at, false;
    for (size_t i = 0; i < 16; ++i)
        v[i] = byte_at(m_key, m_at + i, desc);
    m_at += 16;
    return true;
}

bool reader::take_interval_total(int64_t& high, uint64_t& low, bool desc)
{
    const size_t at = m_at;
    uint64_t h, l;
    if (!tag(desc) || !be_at(m_key, m_at, 8, desc, h) || !be_at(m_key, m_at + 8, 8, desc, l))
        return m_at = at, false;
    high = static_cast<int64_t>(h ^ (uint64_t(1) << 63));
    low = l;
    m_at += 16;
    return true;
}

std::string prefix_end(std::string_view prefix)
{
    std::string s(prefix);
    while (!s.empty() && static_cast<uint8_t>(s.back()) == 0xff)
        s.pop_back();
    if (!s.empty())
        s.back() = static_cast<char>(static_cast<uint8_t>(s.back()) + 1);
    return s;
}

}   // namespace socketley::sql::db::keys
