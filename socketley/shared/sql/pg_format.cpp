#include "pg_format.h"

#include <atomic>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

#include "../util/byte_codec.h"
#include "../util/civil_time.h"
#include "pg_inet.h"
#include "../search/vectors.h"

namespace socketley::sql::pg
{

namespace
{

namespace bc = socketley::bytes;

constexpr int64_t us_per_day = 86400LL * 1000000;
// Postgres's timestamp range in microseconds from 2000-01-01: 4714-11-24 BC up to, not including, 294277-01-01.
constexpr int64_t ts_min = -211813488000000000LL;
constexpr int64_t ts_end = 9223371331200000000LL;
// Days from 1970-01-01 to 2000-01-01, Postgres' epoch.
constexpr int64_t pg_epoch_days = 10957;

bool lower_eq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        const char c = a[i] >= 'A' && a[i] <= 'Z' ? static_cast<char>(a[i] - 'A' + 'a') : a[i];
        if (c != b[i])
            return false;
    }
    return true;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\n' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\n' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

template <class T>
bool parse_int(std::string_view s, T& v)
{
    s = trim(s);
    if (!s.empty() && s[0] == '+')
        s.remove_prefix(1);
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc() && p == s.data() + s.size() && !s.empty();
}

void append_int(std::string& out, int64_t v)
{
    char b[24];
    const auto r = std::to_chars(b, b + sizeof b, v);
    out.append(b, r.ptr);
}

void two(std::string& out, unsigned v)
{
    out += static_cast<char>('0' + v / 10 % 10);
    out += static_cast<char>('0' + v % 10);
}

// ".ffffff" without its trailing zeros, nothing for a whole second.
void fraction(std::string& out, int64_t us)
{
    if (us == 0)
        return;
    char f[7];
    for (int i = 5; i >= 0; --i)
    {
        f[i] = static_cast<char>('0' + us % 10);
        us /= 10;
    }
    int n = 6;
    while (n > 0 && f[n - 1] == '0')
        --n;
    out += '.';
    out.append(f, static_cast<size_t>(n));
}

// HH:MM:SS[.ffffff] at the start of `s`: microseconds into the day, and how many characters it took.
bool parse_clock(std::string_view s, int64_t& us, size_t& used, bool allow_24 = true)
{
    uint64_t h = 0, m = 0, sec = 0;
    size_t i = 0;
    const auto digits = [&](uint64_t& v, size_t max) {
        size_t n = 0;
        v = 0;
        while (i < s.size() && n < max && s[i] >= '0' && s[i] <= '9')
        {
            v = v * 10 + static_cast<unsigned>(s[i] - '0');
            ++i;
            ++n;
        }
        return n > 0;
    };
    // An interval's hours run to 2562047788, the most an int64 of microseconds holds, as Postgres reads them.
    if (!digits(h, 10) || i >= s.size() || s[i] != ':')
        return false;
    ++i;
    if (!digits(m, 2) || m > 59)
        return false;
    int64_t frac = 0;
    if (i < s.size() && s[i] == ':')
    {
        ++i;
        if (!digits(sec, 2) || sec > 60)
            return false;
        if (i < s.size() && s[i] == '.')
        {
            ++i;
            int64_t scale = 100000;
            size_t n = 0;
            while (i < s.size() && s[i] >= '0' && s[i] <= '9')
            {
                if (scale)
                {
                    frac += (s[i] - '0') * scale;
                    scale /= 10;
                }
                ++i;
                ++n;
            }
            if (n == 0)
                return false;
        }
    }
    if (!allow_24 && h > 23)
        return false;
    if (__builtin_mul_overflow(static_cast<int64_t>(h), int64_t{3600000000}, &us) ||
        __builtin_add_overflow(us, static_cast<int64_t>(m * 60 + sec) * 1000000 + frac, &us))
        return false;
    used = i;
    return true;
}

void put_clock(std::string& out, uint64_t us)
{
    const uint64_t secs = us / 1000000;
    // An interval's hours run past 99, every digit written as Postgres writes them.
    if (secs / 3600 >= 100)
        out += std::to_string(secs / 3600);
    else
        two(out, static_cast<unsigned>(secs / 3600));
    out += ':';
    two(out, static_cast<unsigned>(secs / 60 % 60));
    out += ':';
    two(out, static_cast<unsigned>(secs % 60));
    fraction(out, static_cast<int64_t>(us % 1000000));
}

// YYYY-MM-DD[ BC] at the start of `s`: days from 2000-01-01, and how many characters it took.
bool parse_day(std::string_view s, int64_t& days, size_t& used)
{
    size_t i = 0;
    int64_t y = 0;
    size_t n = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9' && n < 7)
    {
        y = y * 10 + (s[i] - '0');
        ++i;
        ++n;
    }
    if (n < 1 || i >= s.size() || s[i] != '-')
        return false;
    ++i;
    unsigned m = 0, d = 0;
    if (i + 2 > s.size() || s[i] < '0' || s[i] > '9' || s[i + 1] < '0' || s[i + 1] > '9')
        return false;
    m = static_cast<unsigned>((s[i] - '0') * 10 + (s[i + 1] - '0'));
    i += 2;
    if (i >= s.size() || s[i] != '-')
        return false;
    ++i;
    if (i + 2 > s.size() || s[i] < '0' || s[i] > '9' || s[i + 1] < '0' || s[i + 1] > '9')
        return false;
    d = static_cast<unsigned>((s[i] - '0') * 10 + (s[i + 1] - '0'));
    i += 2;
    static constexpr unsigned month_days[] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12 || d < 1 || d > month_days[m - 1])
        return false;
    // Year 1 BC is year 0 to the arithmetic.
    std::string_view rest = s.substr(i);
    if (rest.size() >= 3 && lower_eq(rest.substr(rest.size() - 3), " bc"))
    {
        y = 1 - y;
    }
    if (m == 2 && d == 29 && !((y % 4 == 0 && y % 100 != 0) || y % 400 == 0))
        return false;
    days = socketley::civil::days_from_civil(y, m, d) - pg_epoch_days;
    used = i;
    return true;
}

void put_day(std::string& out, int64_t days, bool& bc)
{
    const auto f = socketley::civil::utc_of((days + pg_epoch_days) * 86400000LL);
    int64_t y = f.year;
    bc = y <= 0;
    if (bc)
        y = 1 - y;
    char b[24];
    const auto r = std::to_chars(b, b + sizeof b, y);
    for (ptrdiff_t k = r.ptr - b; k < 4; ++k)
        out += '0';
    out.append(b, r.ptr);
    out += '-';
    two(out, f.month);
    out += '-';
    two(out, f.day);
}

// A zone offset: Z, +HH, +HH:MM, +HHMM, -..., in seconds east of UTC; `used` characters.
bool parse_zone(std::string_view s, int32_t& east, size_t& used)
{
    if (s.empty())
        return false;
    if (s[0] == 'Z' || s[0] == 'z')
    {
        east = 0;
        used = 1;
        return true;
    }
    if (s[0] != '+' && s[0] != '-')
        return false;
    const int sign = s[0] == '-' ? -1 : 1;
    size_t i = 1;
    int v[3] = {0, 0, 0};
    for (int part = 0; part < 3; ++part)
    {
        if (part > 0 && i < s.size() && s[i] == ':')
            ++i;
        if (i + 2 > s.size() || s[i] < '0' || s[i] > '9' || s[i + 1] < '0' || s[i + 1] > '9')
        {
            if (part == 0)
                return false;
            break;
        }
        v[part] = (s[i] - '0') * 10 + (s[i + 1] - '0');
        i += 2;
    }
    if (v[0] > 15 || v[1] > 59 || v[2] > 59)
        return false;
    east = sign * (v[0] * 3600 + v[1] * 60 + v[2]);
    used = i;
    return true;
}

// ── numeric ──

bool numeric_to_binary(std::string_view text, std::string& out)
{
    text = trim(text);
    if (lower_eq(text, "nan") || lower_eq(text, "infinity") || lower_eq(text, "+infinity") || lower_eq(text, "-infinity"))
    {
        const uint16_t sign = lower_eq(text, "nan") ? 0xC000 : text[0] == '-' ? 0xF000 : 0xD000;
        bc::append_be16(out, 0);
        bc::append_be16(out, 0);
        bc::append_be16(out, sign);
        bc::append_be16(out, 0);
        return true;
    }
    bool neg = false;
    size_t i = 0;
    if (i < text.size() && (text[i] == '+' || text[i] == '-'))
        neg = text[i++] == '-';
    std::string ip, fp;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9')
        ip += text[i++];
    if (i < text.size() && text[i] == '.')
    {
        ++i;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9')
            fp += text[i++];
    }
    if (ip.empty() && fp.empty())
        return false;
    int64_t exp = 0;
    if (i < text.size() && (text[i] == 'e' || text[i] == 'E'))
    {
        ++i;
        if (!parse_int(text.substr(i), exp) || exp > 1000 || exp < -1000)
            return false;
        i = text.size();
    }
    if (i != text.size())
        return false;
    // The exponent moves the point.
    while (exp > 0)
    {
        ip += fp.empty() ? '0' : fp[0];
        if (!fp.empty())
            fp.erase(0, 1);
        --exp;
    }
    while (exp < 0)
    {
        fp.insert(fp.begin(), ip.empty() ? '0' : ip.back());
        if (!ip.empty())
            ip.pop_back();
        ++exp;
    }
    const size_t dscale = fp.size();
    size_t lead = 0;
    while (lead < ip.size() && ip[lead] == '0')
        ++lead;
    ip.erase(0, lead);
    // Groups of four decimal digits: the integer part from the point leftwards, the fraction rightwards.
    while (ip.size() % 4)
        ip.insert(ip.begin(), '0');
    while (fp.size() % 4)
        fp += '0';
    std::vector<int16_t> digits;
    for (size_t k = 0; k < ip.size(); k += 4)
        digits.push_back(static_cast<int16_t>(std::stoi(ip.substr(k, 4))));
    for (size_t k = 0; k < fp.size(); k += 4)
        digits.push_back(static_cast<int16_t>(std::stoi(fp.substr(k, 4))));
    int weight = static_cast<int>(ip.size() / 4) - 1;
    size_t first = 0;
    while (first < digits.size() && digits[first] == 0)
    {
        ++first;
        --weight;
    }
    size_t last = digits.size();
    while (last > first && digits[last - 1] == 0)
        --last;
    if (first == last)
    {
        weight = 0;
        neg = false;
    }
    bc::append_be16(out, static_cast<uint16_t>(last - first));
    bc::append_be16(out, static_cast<uint16_t>(static_cast<int16_t>(weight)));
    bc::append_be16(out, neg ? 0x4000 : 0);
    bc::append_be16(out, static_cast<uint16_t>(dscale));
    for (size_t k = first; k < last; ++k)
        bc::append_be16(out, static_cast<uint16_t>(digits[k]));
    return true;
}

bool numeric_to_text(std::string_view b, std::string& out)
{
    if (b.size() < 8)
        return false;
    const uint16_t n = bc::load_be16(b.data());
    const auto weight = static_cast<int16_t>(bc::load_be16(b.data() + 2));
    const uint16_t sign = bc::load_be16(b.data() + 4);
    const uint16_t dscale = bc::load_be16(b.data() + 6);
    if (b.size() != 8 + 2 * size_t(n) || dscale > 16383)
        return false;
    if (sign == 0xC000)
        return out = "NaN", true;
    if (sign == 0xD000)
        return out = "Infinity", true;
    if (sign == 0xF000)
        return out = "-Infinity", true;
    if (sign != 0 && sign != 0x4000)
        return false;
    std::vector<int> d(n);
    for (uint16_t k = 0; k < n; ++k)
    {
        d[k] = static_cast<int16_t>(bc::load_be16(b.data() + 8 + 2 * k));
        if (d[k] < 0 || d[k] > 9999)
            return false;
    }
    out.clear();
    if (sign == 0x4000 && n > 0)
        out += '-';
    // The integer part: groups 0..weight.
    if (weight < 0)
        out += '0';
    else
        for (int g = 0; g <= weight; ++g)
        {
            const int v = g < n ? d[g] : 0;
            char buf[5];
            std::snprintf(buf, sizeof buf, g == 0 ? "%d" : "%04d", v);
            out += buf;
        }
    if (dscale > 0)
    {
        out += '.';
        std::string frac;
        for (int g = weight + 1; static_cast<int>(frac.size()) < dscale; ++g)
        {
            const int v = g >= 0 && g < n ? d[g] : 0;
            char buf[5];
            std::snprintf(buf, sizeof buf, "%04d", v);
            frac += buf;
        }
        frac.resize(dscale);
        out += frac;
    }
    return true;
}

// ── interval ──

bool interval_to_binary(std::string_view text, std::string& out)
{
    text = trim(text);
    int64_t us = 0;
    int64_t days = 0, months = 0;
    bool any = false;
    // An amount added, refused when it or the sum leaves int64, where Postgres says the interval is out of range.
    const auto add = [](int64_t& to, double x) {
        return x > -9.2e18 && x < 9.2e18 && !__builtin_add_overflow(to, static_cast<int64_t>(x), &to);
    };
    while (!text.empty())
    {
        text = trim(text);
        if (text.empty())
            break;
        // A clock part, its sign on it.
        size_t used = 0;
        int64_t clock = 0;
        const bool neg = text[0] == '-';
        const std::string_view c = text[0] == '-' || text[0] == '+' ? text.substr(1) : text;
        if (parse_clock(c, clock, used))
        {
            if (__builtin_add_overflow(us, neg ? -clock : clock, &us))
                return false;
            text = c.substr(used);
            any = true;
            continue;
        }
        size_t sp = text.find(' ');
        if (sp == std::string_view::npos)
            return false;
        double v = 0;
        const std::string_view num = text.substr(0, sp);
        const auto [p, ec] = std::from_chars(num.data(), num.data() + num.size(), v);
        if (ec != std::errc() || p != num.data() + num.size())
            return false;
        text = trim(text.substr(sp));
        sp = text.find(' ');
        const std::string_view unit = text.substr(0, sp);
        text = sp == std::string_view::npos ? std::string_view{} : text.substr(sp);
        const auto is = [&](std::initializer_list<std::string_view> names) {
            for (auto n : names)
                if (lower_eq(unit, n))
                    return true;
            return false;
        };
        bool fits = true;
        if (is({"year", "years", "y"}))
            fits = add(months, v * 12);
        else if (is({"mon", "mons", "month", "months"}))
            fits = add(months, v);
        else if (is({"week", "weeks", "w"}))
            fits = add(days, v * 7);
        else if (is({"day", "days", "d"}))
            fits = add(days, v);
        else if (is({"hour", "hours", "h"}))
            fits = add(us, std::round(v * 3600e6));
        else if (is({"min", "mins", "minute", "minutes", "m"}))
            fits = add(us, std::round(v * 60e6));
        else if (is({"sec", "secs", "second", "seconds", "s"}))
            fits = add(us, std::round(v * 1e6));
        else
            return false;
        if (!fits)
            return false;
        any = true;
    }
    if (!any || months > std::numeric_limits<int32_t>::max() || months < std::numeric_limits<int32_t>::min() ||
        days > std::numeric_limits<int32_t>::max() || days < std::numeric_limits<int32_t>::min())
        return false;
    bc::append_be64(out, static_cast<uint64_t>(us));
    bc::append_be32(out, static_cast<uint32_t>(static_cast<int32_t>(days)));
    bc::append_be32(out, static_cast<uint32_t>(static_cast<int32_t>(months)));
    return true;
}

bool interval_to_text(std::string_view b, std::string& out)
{
    if (b.size() != 16)
        return false;
    const auto us = static_cast<int64_t>(bc::load_be64(b.data()));
    const auto days = static_cast<int32_t>(bc::load_be32(b.data() + 8));
    const auto months = static_cast<int32_t>(bc::load_be32(b.data() + 12));
    out.clear();
    const auto part = [&](int64_t v, const char* one, const char* many) {
        if (v == 0)
            return;
        if (!out.empty())
            out += ' ';
        append_int(out, v);
        out += ' ';
        out += v == 1 ? one : many;
    };
    part(months / 12, "year", "years");
    part(months % 12, "mon", "mons");
    part(days, "day", "days");
    if (us != 0 || out.empty())
    {
        if (!out.empty())
            out += ' ';
        if (us < 0)
            out += '-';
        put_clock(out, us < 0 ? 0 - static_cast<uint64_t>(us) : static_cast<uint64_t>(us));
    }
    return true;
}

// ── arrays ──

struct array_text
{
    std::vector<int32_t> dims;
    std::vector<std::string> values;
    std::vector<bool> nulls;
};

bool parse_array(std::string_view s, size_t& i, int depth, array_text& a, std::vector<int32_t>& counts, char delim = ',')
{
    if (depth > 6 || i >= s.size() || s[i] != '{')
        return false;
    ++i;
    if (static_cast<int>(counts.size()) <= depth)
        counts.push_back(0);
    int32_t n = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
        ++i;
    if (i < s.size() && s[i] == '}')
    {
        ++i;
        counts[depth] = 0;
        return true;
    }
    for (;;)
    {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
            ++i;
        if (i >= s.size())
            return false;
        if (s[i] == '{')
        {
            if (!parse_array(s, i, depth + 1, a, counts, delim))
                return false;
        }
        else if (s[i] == '"')
        {
            ++i;
            std::string v;
            while (i < s.size() && s[i] != '"')
            {
                if (s[i] == '\\' && i + 1 < s.size())
                    ++i;
                v += s[i++];
            }
            if (i >= s.size())
                return false;
            ++i;
            a.values.push_back(std::move(v));
            a.nulls.push_back(false);
        }
        else
        {
            std::string v;
            while (i < s.size() && s[i] != delim && s[i] != '}')
            {
                if (s[i] == '\\' && i + 1 < s.size())
                    ++i;
                v += s[i++];
            }
            while (!v.empty() && (v.back() == ' ' || v.back() == '\t'))
                v.pop_back();
            const bool null = lower_eq(v, "null");
            a.values.push_back(null ? std::string() : std::move(v));
            a.nulls.push_back(null);
        }
        ++n;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
            ++i;
        if (i >= s.size())
            return false;
        if (s[i] == delim)
        {
            ++i;
            continue;
        }
        if (s[i] == '}')
        {
            ++i;
            break;
        }
        return false;
    }
    // Every sub-array of one level is as long as the first.
    if (counts[depth] == 0)
        counts[depth] = n;
    else if (counts[depth] != n)
        return false;
    return true;
}

bool array_to_binary(uint32_t elem, std::string_view text, std::string& out, bool as_text = false)
{
    text = trim(text);
    // Explicit bounds, [lb:ub] or [ub] per dimension and then =, as array_in reads them.
    std::vector<int32_t> lbs;
    std::vector<int64_t> lens;
    while (!text.empty() && text[0] == '[')
    {
        const size_t end = text.find(']');
        if (end == std::string_view::npos || lbs.size() >= 6)
            return false;
        const std::string_view b = text.substr(1, end - 1);
        const size_t colon = b.find(':');
        int64_t lo = 1, hi = 0;
        const auto num = [](std::string_view t, int64_t& v) {
            t = trim(t);
            const char* e = t.data() + t.size();
            const auto r = std::from_chars(t.data() + (!t.empty() && t[0] == '+'), e, v);
            return !t.empty() && r.ec == std::errc{} && r.ptr == e && v >= std::numeric_limits<int32_t>::min() &&
                   v <= std::numeric_limits<int32_t>::max();
        };
        if ((colon != std::string_view::npos && !num(b.substr(0, colon), lo)) ||
            !num(colon == std::string_view::npos ? b : b.substr(colon + 1), hi) || hi < lo - 1)
            return false;
        lbs.push_back(static_cast<int32_t>(lo));
        lens.push_back(hi - lo + 1);
        text = trim(text.substr(end + 1));
    }
    if (!lbs.empty())
    {
        if (text.empty() || text[0] != '=')
            return false;
        text = trim(text.substr(1));
    }
    array_text a;
    std::vector<int32_t> counts;
    size_t i = 0;
    if (!parse_array(text, i, 0, a, counts, elem == 603 ? ';' : ',') || i != text.size())
        return false;
    int64_t total = 1;
    for (const int32_t c : counts)
        total *= c;
    if (counts.size() == 1 && counts[0] == 0)
        counts.clear();
    if (!counts.empty() && total != static_cast<int64_t>(a.values.size()))
        return false;
    // Given bounds must match what the braces hold, and an empty array has none.
    if (!lbs.empty() && (counts.size() != lbs.size() || !std::equal(counts.begin(), counts.end(), lens.begin())))
        return false;
    bool has_null = false;
    for (const bool b : a.nulls)
        has_null = has_null || b;
    bc::append_be32(out, static_cast<uint32_t>(counts.size()));
    bc::append_be32(out, has_null ? 1 : 0);
    bc::append_be32(out, elem);
    for (size_t k = 0; k < counts.size(); ++k)
    {
        bc::append_be32(out, static_cast<uint32_t>(counts[k]));
        bc::append_be32(out, static_cast<uint32_t>(lbs.empty() ? 1 : lbs[k]));
    }
    for (size_t k = 0; k < a.values.size(); ++k)
    {
        if (a.nulls[k])
        {
            bc::append_be32(out, 0xffffffffu);
            continue;
        }
        const size_t at = out.size();
        out.append(4, '\0');
        if (as_text)
            out.append(a.values[k]);
        else if (!text_to_binary(elem, a.values[k], out))
            return false;
        bc::store_be32(out.data() + at, static_cast<uint32_t>(out.size() - at - 4));
    }
    return true;
}

void quote_element(std::string& out, std::string_view v, char delim = ',')
{
    bool quote = v.empty() || lower_eq(v, "null");
    for (const char c : v)
        if (c == '{' || c == '}' || c == delim || c == '"' || c == '\\' || c == ' ' || c == '\t' || c == '\n')
            quote = true;
    if (!quote)
        return void(out.append(v));
    out += '"';
    for (const char c : v)
    {
        if (c == '"' || c == '\\')
            out += '\\';
        out += c;
    }
    out += '"';
}

bool array_to_text(std::string_view b, std::string& out, uint32_t as_text = 0)
{
    uint32_t ndim = 0, flags = 0, elem = 0;
    if (!bc::load_be32(b, 0, ndim) || !bc::load_be32(b, 4, flags) || !bc::load_be32(b, 8, elem) || ndim > 6 || flags > 1)
        return false;
    size_t at = 12;
    std::vector<int32_t> dims, lbs;
    int64_t total = ndim ? 1 : 0;
    for (uint32_t k = 0; k < ndim; ++k)
    {
        uint32_t n = 0, lb = 0;
        if (!bc::load_be32(b, at, n) || !bc::load_be32(b, at + 4, lb) || n > 1u << 24)
            return false;
        // An upper bound past int32, which array_recv refuses.
        if (n > 0 && static_cast<int64_t>(static_cast<int32_t>(lb)) + n - 1 > std::numeric_limits<int32_t>::max())
            return false;
        at += 8;
        dims.push_back(static_cast<int32_t>(n));
        lbs.push_back(static_cast<int32_t>(lb));
        total *= n;
        if (total > (1 << 24))
            return false;
    }
    std::vector<std::string> values;
    std::vector<bool> nulls;
    for (int64_t k = 0; k < total; ++k)
    {
        uint32_t len = 0;
        if (!bc::load_be32(b, at, len))
            return false;
        at += 4;
        if (len == 0xffffffffu)
        {
            values.emplace_back();
            nulls.push_back(true);
            continue;
        }
        if (len > b.size() - at)
            return false;
        std::string t;
        if (elem == as_text && as_text)
            t = b.substr(at, len);
        else if (!binary_to_text(elem, b.substr(at, len), t))
            return false;
        values.push_back(std::move(t));
        nulls.push_back(false);
        at += len;
    }
    if (at != b.size())
        return false;
    out.clear();
    // A dimension of length 0 holds no element, which array_recv also reads as the empty array.
    if (ndim == 0 || total == 0)
        return out = "{}", true;
    // Bounds other than 1 are written in front, as array_out writes them.
    if (std::any_of(lbs.begin(), lbs.end(), [](int32_t lb) { return lb != 1; }))
    {
        for (size_t d = 0; d < ndim; ++d)
            out += '[' + std::to_string(lbs[d]) + ':' + std::to_string(int64_t{lbs[d]} + dims[d] - 1) + ']';
        out += '=';
    }
    // Braces opened and closed by the element's position in each dimension.
    std::vector<int32_t> idx(ndim, 0);
    for (int64_t k = 0; k < total; ++k)
    {
        size_t opened = 0;
        for (size_t d = ndim; d-- > 0;)
        {
            if (idx[d] != 0)
                break;
            ++opened;
        }
        // box's elements are apart by ';', its typdelim.
        if (k > 0)
            out += elem == 603 ? ';' : ',';
        out.append(opened, '{');
        if (nulls[k])
            out += "NULL";
        else
            quote_element(out, values[k], elem == 603 ? ';' : ',');
        // Advance the index and close what ended.
        for (size_t d = ndim; d-- > 0;)
        {
            if (++idx[d] < dims[d])
                break;
            idx[d] = 0;
            out += '}';
        }
    }
    return true;
}

struct array_pair
{
    uint32_t array, element;
};
constexpr array_pair arrays[] = {
    {1000, 16},   {1001, 17},   {1003, 19},   {1005, 21},   {1007, 23},   {1009, 25},   {1028, 26},
    {1014, 1042}, {1015, 1043}, {1016, 20},   {1021, 700},  {1022, 701},  {1231, 1700}, {1182, 1082},
    {1183, 1083}, {1270, 1266}, {1115, 1114}, {1185, 1184}, {1187, 1186}, {2951, 2950}, {199, 114},
    {3807, 3802}, {1041, 869},  {651, 650},   {791, 790},   {1040, 829},  {775, 774},   {1561, 1560},
    {1563, 1562}, {3221, 3220}, {4073, 4072}, {3905, 3904}, {3907, 3906}, {3909, 3908}, {3911, 3910},
    {3913, 3912}, {3927, 3926}, {6150, 4451}, {6151, 4532}, {6152, 4533}, {6153, 4534}, {6155, 4535},
    {6157, 4536}, {1017, 600},  {1020, 603},
};

std::atomic<range_lookup> user_ranges{nullptr};

// The subtype of a built-in range or multirange type, or of one the engine's lookup knows; 0 for another type.
uint32_t range_subtype_of(uint32_t t)
{
    switch (t)
    {
    case 3904: case 4451: return 23;
    case 3906: case 4532: return 1700;
    case 3908: case 4533: return 1114;
    case 3910: case 4534: return 1184;
    case 3912: case 4535: return 1082;
    case 3926: case 4536: return 20;
    default:
    {
        bool multi = false;
        const range_lookup f = user_ranges.load(std::memory_order_acquire);
        return t >= 16384 && f ? f(t, multi) : 0;
    }
    }
}

bool is_multirange_oid(uint32_t t)
{
    if (t == 4451 || (t >= 4532 && t <= 4536))
        return true;
    bool multi = false;
    const range_lookup f = user_ranges.load(std::memory_order_acquire);
    return t >= 16384 && f && f(t, multi) && multi;
}

// range_send from a range's text: the flags byte, then each finite bound's length and binary form.
bool range_text_to_binary(uint32_t sub, std::string_view text, std::string& out)
{
    size_t at = 0;
    const auto blanks = [&] {
        while (at < text.size() && std::isspace(static_cast<unsigned char>(text[at])))
            ++at;
    };
    blanks();
    if (text.size() - at >= 5 && lower_eq(text.substr(at, 5), "empty"))
    {
        out += '\x01';
        return true;
    }
    if (at >= text.size() || (text[at] != '[' && text[at] != '('))
        return false;
    uint8_t flags = text[at++] == '[' ? 0x02 : 0;
    std::string bounds[2];
    bool inf[2] = {false, false};
    for (int k = 0; k < 2; ++k)
    {
        if (at < text.size() && (text[at] == ',' || text[at] == ')' || text[at] == ']'))
            inf[k] = true;
        bool quoted = false;
        while (!inf[k] && (quoted || !(text[at] == ',' || text[at] == ')' || text[at] == ']')))
        {
            const char c = text[at++];
            if (c == '\\' && at < text.size())
                bounds[k] += text[at++];
            else if (c == '"')
            {
                if (quoted && at < text.size() && text[at] == '"')
                    bounds[k] += text[at++];
                else
                    quoted = !quoted;
            }
            else
                bounds[k] += c;
            if (at >= text.size())
                return false;
        }
        if (k == 0 && (at >= text.size() || text[at++] != ','))
            return false;
    }
    if (at >= text.size())
        return false;
    if (text[at] == ']')
        flags |= 0x04;
    else if (text[at] != ')')
        return false;
    flags |= (inf[0] ? 0x08 : 0) | (inf[1] ? 0x10 : 0);
    if (inf[0])
        flags &= static_cast<uint8_t>(~0x02);
    if (inf[1])
        flags &= static_cast<uint8_t>(~0x04);
    out += static_cast<char>(flags);
    for (int k = 0; k < 2; ++k)
    {
        if (inf[k])
            continue;
        const size_t len_at = out.size();
        out.append(4, '\0');
        if (!text_to_binary(sub, bounds[k], out))
            return false;
        bc::store_be32(out.data() + len_at, static_cast<uint32_t>(out.size() - len_at - 4));
    }
    return true;
}

void escape_range_bound(std::string_view v, std::string& out)
{
    bool quote = v.empty();
    for (const char c : v)
        if (c == '"' || c == '\\' || c == '(' || c == ')' || c == '[' || c == ']' || c == ',' ||
            std::isspace(static_cast<unsigned char>(c)))
            quote = true;
    if (quote)
        out += '"';
    for (const char c : v)
    {
        if (c == '"' || c == '\\')
            out += c;
        out += c;
    }
    if (quote)
        out += '"';
}

// range_recv into the text range_out writes.
bool range_binary_to_text(uint32_t sub, std::string_view b, std::string& out)
{
    if (b.empty())
        return false;
    const auto flags = static_cast<uint8_t>(b[0]);
    if (flags & 0x01)
    {
        out += "empty";
        return b.size() == 1;
    }
    size_t at = 1;
    out += flags & 0x02 ? '[' : '(';
    for (int k = 0; k < 2; ++k)
    {
        if (k)
            out += ',';
        if (flags & (k ? 0x10 : 0x08))
            continue;
        if (b.size() - at < 4)
            return false;
        const uint32_t n = bc::load_be32(b.data() + at);
        at += 4;
        if (b.size() - at < n)
            return false;
        std::string v;
        if (!binary_to_text(sub, b.substr(at, n), v))
            return false;
        at += n;
        escape_range_bound(v, out);
    }
    out += flags & 0x04 ? ']' : ')';
    return at == b.size();
}

// pgvector's vector (9814), halfvec (9816) and sparsevec (9818) at the OIDs the sql runtime gives them: their send
// form from their text, and a text their input reads back from their recv form.
bool vector_text_to_binary(uint32_t type, std::string_view text, std::string& out)
{
    std::string t(text);
    const char* p = t.c_str();
    char* end = nullptr;
    const auto skip = [&] {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            ++p;
    };
    if (type == 9818)
    {
        std::vector<std::pair<uint32_t, float>> el;
        skip();
        if (*p++ != '{')
            return false;
        skip();
        while (*p != '}')
        {
            const long i = std::strtol(p, &end, 10);
            if (end == p || *end != ':' || i < 1)
                return false;
            p = end + 1;
            const float v = std::strtof(p, &end);
            if (end == p)
                return false;
            el.emplace_back(static_cast<uint32_t>(i - 1), v);
            p = end;
            skip();
            if (*p == ',')
                ++p;
            else if (*p != '}')
                return false;
            skip();
        }
        ++p;
        skip();
        if (*p++ != '/')
            return false;
        const long dim = std::strtol(p, &end, 10);
        if (end == p)
            return false;
        bc::append_be32(out, static_cast<uint32_t>(dim));
        bc::append_be32(out, static_cast<uint32_t>(el.size()));
        bc::append_be32(out, 0);
        for (const auto& e : el)
            bc::append_be32(out, e.first);
        for (const auto& e : el)
        {
            uint32_t bits;
            std::memcpy(&bits, &e.second, 4);
            bc::append_be32(out, bits);
        }
        return true;
    }
    std::vector<float> x;
    skip();
    if (*p++ != '[')
        return false;
    for (;;)
    {
        const float v = std::strtof(p, &end);
        if (end == p)
            return false;
        x.push_back(v);
        p = end;
        skip();
        if (*p == ']')
            break;
        if (*p++ != ',')
            return false;
    }
    if (x.size() > 0x7fff)
        return false;
    out += static_cast<char>(x.size() >> 8);
    out += static_cast<char>(x.size() & 0xff);
    out.append(2, '\0');
    for (const float f : x)
        if (type == 9816)
        {
            const uint16_t h = socketley::search::to_f16(f);
            out += static_cast<char>(h >> 8);
            out += static_cast<char>(h & 0xff);
        }
        else
        {
            uint32_t bits;
            std::memcpy(&bits, &f, 4);
            bc::append_be32(out, bits);
        }
    return true;
}

void put_shortest(std::string& out, float f)
{
    char buf[32];
    const auto r = std::to_chars(buf, buf + sizeof buf, f);
    out.append(buf, r.ptr);
}

bool vector_binary_to_text(uint32_t type, std::string_view b, std::string& out)
{
    if (type == 9818)
    {
        if (b.size() < 12)
            return false;
        const uint32_t dim = bc::load_be32(b.data()), nnz = bc::load_be32(b.data() + 4);
        if (b.size() != 12 + static_cast<size_t>(nnz) * 8)
            return false;
        out = "{";
        for (uint32_t i = 0; i < nnz; ++i)
        {
            const uint32_t bits = bc::load_be32(b.data() + 12 + static_cast<size_t>(nnz) * 4 + i * 4);
            float f;
            std::memcpy(&f, &bits, 4);
            out += (i ? "," : "") + std::to_string(static_cast<uint64_t>(bc::load_be32(b.data() + 12 + i * 4)) + 1) + ":";
            put_shortest(out, f);
        }
        out += "}/" + std::to_string(static_cast<int32_t>(dim));
        return true;
    }
    if (b.size() < 4)
        return false;
    const auto dim = static_cast<uint16_t>(static_cast<uint8_t>(b[0]) << 8 | static_cast<uint8_t>(b[1]));
    const size_t w = type == 9816 ? 2 : 4;
    if (b[2] || b[3] || b.size() != 4 + dim * w)
        return false;
    out = "[";
    for (size_t i = 0; i < dim; ++i)
    {
        const char* q = b.data() + 4 + i * w;
        float f;
        if (w == 2)
            f = socketley::search::from_f16(static_cast<uint16_t>(static_cast<uint8_t>(q[0]) << 8 | static_cast<uint8_t>(q[1])));
        else
        {
            const uint32_t bits = bc::load_be32(q);
            std::memcpy(&f, &bits, 4);
        }
        if (i)
            out += ',';
        put_shortest(out, f);
    }
    out += ']';
    return true;
}

}   // namespace

uint32_t array_element(uint32_t array_oid)
{
    for (const auto& p : arrays)
        if (p.array == array_oid)
            return p.element;
    return 0;
}

uint32_t array_of(uint32_t element_oid)
{
    for (const auto& p : arrays)
        if (p.element == element_oid)
            return p.array;
    return 0;
}

bool text_to_binary(uint32_t type, std::string_view text, std::string& out)
{
    const size_t mark = out.size();
    const auto fail = [&] {
        out.resize(mark);
        return false;
    };
    if (const uint32_t sub = range_subtype_of(type))
    {
        if (!is_multirange_oid(type))
            return range_text_to_binary(sub, text, out) || fail();
        // multirange_send: the count, then each range's length and range_send form.
        const size_t count_at = out.size();
        out.append(4, '\0');
        uint32_t count = 0;
        size_t at = text.find('{');
        if (at == std::string_view::npos)
            return fail();
        ++at;
        while (at < text.size())
        {
            while (at < text.size() && (text[at] == ',' || std::isspace(static_cast<unsigned char>(text[at]))))
                ++at;
            if (at >= text.size() || text[at] == '}')
                break;
            // One range literal: to its closing bracket outside quotes.
            const size_t from = at;
            bool quoted = false;
            for (; at < text.size(); ++at)
            {
                const char c = text[at];
                if (c == '\\')
                    ++at;
                else if (c == '"')
                    quoted = !quoted;
                else if (!quoted && (c == ']' || c == ')'))
                    break;
            }
            if (at >= text.size())
                return fail();
            ++at;
            const size_t len_at = out.size();
            out.append(4, '\0');
            if (!range_text_to_binary(sub, text.substr(from, at - from), out))
                return fail();
            bc::store_be32(out.data() + len_at, static_cast<uint32_t>(out.size() - len_at - 4));
            ++count;
        }
        bc::store_be32(out.data() + count_at, count);
        return true;
    }
    switch (type)
    {
    case 9814:
    case 9816:
    case 9818: return vector_text_to_binary(type, text, out) || fail();
    case 16:   // bool
    {
        const std::string_view t = trim(text);
        if (lower_eq(t, "t") || lower_eq(t, "true") || lower_eq(t, "yes") || lower_eq(t, "on") || t == "1" ||
            lower_eq(t, "y"))
            out += '\1';
        else if (lower_eq(t, "f") || lower_eq(t, "false") || lower_eq(t, "no") || lower_eq(t, "off") || t == "0" ||
                 lower_eq(t, "n"))
            out += '\0';
        else
            return fail();
        return true;
    }
    case 21:
    {
        int16_t v = 0;
        if (!parse_int(text, v))
            return fail();
        bc::append_be16(out, static_cast<uint16_t>(v));
        return true;
    }
    case 23:
    {
        int32_t v = 0;
        if (!parse_int(text, v))
            return fail();
        bc::append_be32(out, static_cast<uint32_t>(v));
        return true;
    }
    case 26:
    {
        uint32_t v = 0;
        if (!parse_int(text, v))
            return fail();
        bc::append_be32(out, v);
        return true;
    }
    case 20:
    {
        int64_t v = 0;
        if (!parse_int(text, v))
            return fail();
        bc::append_be64(out, static_cast<uint64_t>(v));
        return true;
    }
    case 3220:   // pg_lsn
    {
        uint64_t v = 0;
        if (!parse_pg_lsn(text, v))
            return fail();
        bc::append_be64(out, v);
        return true;
    }
    case 700:
    case 701:
    {
        const std::string_view t = trim(text);
        double v = 0;
        if (lower_eq(t, "nan"))
            v = std::numeric_limits<double>::quiet_NaN();
        else if (lower_eq(t, "infinity") || lower_eq(t, "+infinity") || lower_eq(t, "inf"))
            v = std::numeric_limits<double>::infinity();
        else if (lower_eq(t, "-infinity") || lower_eq(t, "-inf"))
            v = -std::numeric_limits<double>::infinity();
        else
        {
            const std::string_view u = !t.empty() && t[0] == '+' ? t.substr(1) : t;
            const auto [p, ec] = std::from_chars(u.data(), u.data() + u.size(), v);
            if (ec != std::errc() || p != u.data() + u.size() || u.empty())
                return fail();
        }
        if (type == 700)
        {
            const float f = static_cast<float>(v);
            uint32_t bits;
            std::memcpy(&bits, &f, 4);
            bc::append_be32(out, bits);
        }
        else
        {
            uint64_t bits;
            std::memcpy(&bits, &v, 8);
            bc::append_be64(out, bits);
        }
        return true;
    }
    case 1700:
        return numeric_to_binary(text, out) || fail();
    case 25:
    case 1043:
    case 1042:
    case 19:
    case 705:
    case 114:
        out.append(text);
        return true;
    case 3802:
    case 4072:
        out += '\1';
        out.append(text);
        return true;
    case 17:   // bytea, hex form
    {
        const std::string_view t = text;
        if (t.size() < 2 || t[0] != '\\' || (t[1] != 'x' && t[1] != 'X'))
        {
            // The escape form: printable bytes as they are, \\ and \nnn octal.
            for (size_t i = 0; i < t.size(); ++i)
            {
                if (t[i] != '\\')
                {
                    out += t[i];
                    continue;
                }
                if (i + 1 < t.size() && t[i + 1] == '\\')
                {
                    out += '\\';
                    ++i;
                    continue;
                }
                if (i + 3 < t.size() + 0 && t[i + 1] >= '0' && t[i + 1] <= '3' && t[i + 2] >= '0' && t[i + 2] <= '7' &&
                    t[i + 3] >= '0' && t[i + 3] <= '7')
                {
                    out += static_cast<char>((t[i + 1] - '0') * 64 + (t[i + 2] - '0') * 8 + (t[i + 3] - '0'));
                    i += 3;
                    continue;
                }
                return fail();
            }
            return true;
        }
        const auto hex = [](char c) {
            return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        };
        for (size_t i = 2; i < t.size();)
        {
            if (t[i] == ' ' || t[i] == '\n' || t[i] == '\t')
            {
                ++i;
                continue;
            }
            if (i + 1 >= t.size() || hex(t[i]) < 0 || hex(t[i + 1]) < 0)
                return fail();
            out += static_cast<char>(hex(t[i]) * 16 + hex(t[i + 1]));
            i += 2;
        }
        return true;
    }
    case 2950:   // uuid
    {
        std::string_view t = trim(text);
        if (t.size() >= 2 && t.front() == '{' && t.back() == '}')
            t = t.substr(1, t.size() - 2);
        std::string hexd;
        for (const char c : t)
            if (c != '-')
                hexd += c;
        if (hexd.size() != 32)
            return fail();
        for (size_t i = 0; i < 32; i += 2)
        {
            unsigned v = 0;
            const auto [p, ec] = std::from_chars(hexd.data() + i, hexd.data() + i + 2, v, 16);
            if (ec != std::errc() || p != hexd.data() + i + 2)
                return fail();
            out += static_cast<char>(v);
        }
        return true;
    }
    case 1082:   // date
    {
        const std::string_view t = trim(text);
        if (lower_eq(t, "infinity"))
            return bc::append_be32(out, 0x7fffffff), true;
        if (lower_eq(t, "-infinity"))
            return bc::append_be32(out, 0x80000000u), true;
        int64_t days = 0;
        size_t used = 0;
        if (!parse_day(t, days, used))
            return fail();
        const std::string_view rest = trim(t.substr(used));
        if (!rest.empty() && !lower_eq(rest, "bc"))
            return fail();
        bc::append_be32(out, static_cast<uint32_t>(static_cast<int32_t>(days)));
        return true;
    }
    case 1083:   // time
    case 1266:   // timetz
    {
        const std::string_view t = trim(text);
        int64_t us = 0;
        size_t used = 0;
        if (!parse_clock(t, us, used) || us > us_per_day)
            return fail();
        bc::append_be64(out, static_cast<uint64_t>(us));
        if (type == 1266)
        {
            int32_t east = 0;
            size_t zu = 0;
            if (!parse_zone(trim(t.substr(used)), east, zu))
                return fail();
            // Postgres keeps the zone as seconds west of UTC.
            bc::append_be32(out, static_cast<uint32_t>(-east));
        }
        else if (!trim(t.substr(used)).empty())
            return fail();
        return true;
    }
    case 1114:   // timestamp
    case 1184:   // timestamptz
    {
        const std::string_view t = trim(text);
        if (lower_eq(t, "infinity"))
            return bc::append_be64(out, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())), true;
        if (lower_eq(t, "-infinity"))
            return bc::append_be64(out, static_cast<uint64_t>(std::numeric_limits<int64_t>::min())), true;
        int64_t days = 0;
        size_t used = 0;
        if (!parse_day(t, days, used))
            return fail();
        std::string_view rest = t.substr(used);
        // parse_day has already taken the era from the text's end.
        if (rest.size() >= 3 && lower_eq(rest.substr(rest.size() - 3), " bc"))
            rest = rest.substr(0, rest.size() - 3);
        int64_t clock = 0;
        if (!rest.empty() && (rest[0] == ' ' || rest[0] == 'T' || rest[0] == 't'))
        {
            size_t cu = 0;
            if (!parse_clock(rest.substr(1), clock, cu) || clock > us_per_day)
                return fail();
            rest = rest.substr(1 + cu);
        }
        int32_t east = 0;
        rest = trim(rest);
        if (!rest.empty())
        {
            size_t zu = 0;
            if (type != 1184 || !parse_zone(rest, east, zu) || !trim(rest.substr(zu)).empty())
                return fail();
        }
        if (days < ts_min / us_per_day || days > ts_end / us_per_day)
            return fail();
        const int64_t v = days * us_per_day + clock - static_cast<int64_t>(east) * 1000000;
        if (v < ts_min || v >= ts_end)
            return fail();
        bc::append_be64(out, static_cast<uint64_t>(v));
        return true;
    }
    case 1186:
        return interval_to_binary(text, out) || fail();
    case 790:   // money: cents, from cash_out's text
    {
        const std::string_view t = trim(text);
        int64_t v = 0;
        bool neg = false, dot = false;
        int dec = 0;
        for (const char c : t)
        {
            if (c == '-' || c == '(')
                neg = true;
            else if (c == '.')
                dot = true;
            else if (c >= '0' && c <= '9' && (!dot || dec < 2))
            {
                v = v * 10 + (c - '0');
                dec += dot;
            }
            else if (c != '$' && c != ',' && c != ')' && c != ' ')
                return fail();
        }
        for (; dec < 2; ++dec)
            v *= 10;
        bc::append_be64(out, static_cast<uint64_t>(neg ? -v : v));
        return true;
    }
    case 829:   // macaddr and macaddr8: their bytes
    case 774:
    {
        std::string_view t = trim(text);
        std::string bytes;
        for (size_t i = 0; i < t.size();)
        {
            const auto hex = [](char c) {
                return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            };
            if (t[i] == ':')
            {
                ++i;
                continue;
            }
            if (i + 1 >= t.size() || hex(t[i]) < 0 || hex(t[i + 1]) < 0)
                return fail();
            bytes += static_cast<char>(hex(t[i]) * 16 + hex(t[i + 1]));
            i += 2;
        }
        if (bytes.size() != (type == 829 ? 6u : 8u))
            return fail();
        out += bytes;
        return true;
    }
    case 1560:   // bit and varbit: the bit count, then the bits packed from the high one
    case 1562:
    {
        const std::string_view t = trim(text);
        bc::append_be32(out, static_cast<uint32_t>(t.size()));
        for (size_t i = 0; i < t.size(); ++i)
        {
            if (t[i] != '0' && t[i] != '1')
                return fail();
            if (i % 8 == 0)
                out += '\0';
            if (t[i] == '1')
                out.back() = static_cast<char>(out.back() | (0x80 >> (i % 8)));
        }
        return true;
    }
    case 600:   // point
    case 603:   // box
    {
        // point_send and box_send: each coordinate of point_out's or box_out's text as float8send writes it.
        size_t got = 0;
        for (size_t i = 0; i < text.size();)
        {
            if (text[i] == '(' || text[i] == ')' || text[i] == ',' || text[i] == ' ')
            {
                ++i;
                continue;
            }
            size_t j = i;
            while (j < text.size() && text[j] != ',' && text[j] != ')')
                ++j;
            if (!text_to_binary(701, text.substr(i, j - i), out))
                return fail();
            ++got;
            i = j;
        }
        return got == (type == 600 ? 2u : 4u) || fail();
    }
    case 869:   // inet
    case 650:   // cidr
    {
        inet_value v;
        if (parse_inet(text, type == 650, v) != inet_parse::ok)
            return fail();
        inet_to_binary(v, type == 650, out);
        return true;
    }
    default:
        break;
    }
    if (const uint32_t elem = array_element(type))
        return array_to_binary(elem, text, out) || fail();
    return fail();
}

bool binary_to_text(uint32_t type, std::string_view b, std::string& out)
{
    out.clear();
    if (const uint32_t sub = range_subtype_of(type))
    {
        if (!is_multirange_oid(type))
            return range_binary_to_text(sub, b, out);
        if (b.size() < 4)
            return false;
        const uint32_t count = bc::load_be32(b.data());
        size_t at = 4;
        out += '{';
        for (uint32_t i = 0; i < count; ++i)
        {
            if (b.size() - at < 4)
                return false;
            const uint32_t n = bc::load_be32(b.data() + at);
            at += 4;
            if (b.size() - at < n)
                return false;
            if (i)
                out += ',';
            std::string r;
            if (!range_binary_to_text(sub, b.substr(at, n), r))
                return false;
            out += r;
            at += n;
        }
        out += '}';
        return at == b.size();
    }
    switch (type)
    {
    case 600:   // point
    case 603:   // box
    {
        // point_recv and box_recv: the coordinates as point_in and box_in read them, which sorts a box's corners.
        const size_t n = type == 600 ? 2 : 4;
        if (b.size() != n * 8)
            return false;
        std::string x;
        for (size_t i = 0; i < n; ++i)
        {
            if (!binary_to_text(701, b.substr(i * 8, 8), x))
                return false;
            out += i % 2 == 0 ? (i ? ",(" : "(") : ",";
            out += x;
            if (i % 2 == 1)
                out += ')';
        }
        return true;
    }
    case 9814:
    case 9816:
    case 9818: return vector_binary_to_text(type, b, out);
    case 790:
    {
        if (b.size() != 8)
            return false;
        const auto v = static_cast<int64_t>(bc::load_be64(b.data()));
        const uint64_t a = v < 0 ? 0 - static_cast<uint64_t>(v) : static_cast<uint64_t>(v);
        const std::string digits = std::to_string(a / 100);
        out = v < 0 ? "-$" : "$";
        for (size_t i = 0; i < digits.size(); ++i)
        {
            if (i && (digits.size() - i) % 3 == 0)
                out += ',';
            out += digits[i];
        }
        out += '.';
        two(out, static_cast<unsigned>(a % 100));
        return true;
    }
    case 829:
    case 774:
    {
        if (b.size() != (type == 829 ? 6u : 8u))
            return false;
        static constexpr char hexc[] = "0123456789abcdef";
        for (size_t i = 0; i < b.size(); ++i)
        {
            if (i)
                out += ':';
            out += hexc[static_cast<uint8_t>(b[i]) >> 4];
            out += hexc[static_cast<uint8_t>(b[i]) & 15];
        }
        return true;
    }
    case 1560:
    case 1562:
    {
        if (b.size() < 4)
            return false;
        const uint32_t bits = bc::load_be32(b.data());
        if (b.size() != 4 + (static_cast<size_t>(bits) + 7) / 8)
            return false;
        for (uint32_t i = 0; i < bits; ++i)
            out += (static_cast<uint8_t>(b[4 + i / 8]) >> (7 - i % 8)) & 1 ? '1' : '0';
        return true;
    }
    case 869:
    case 650:
    {
        inet_value v;
        if (!inet_from_binary(b, v) || (type == 650 && inet_host_bits_set(v)))
            return false;
        out = format_inet(v, type == 650);
        return true;
    }
    case 16:
        if (b.size() != 1 || static_cast<uint8_t>(b[0]) > 1)
            return false;
        out = b[0] ? "t" : "f";
        return true;
    case 21:
        if (b.size() != 2)
            return false;
        append_int(out, static_cast<int16_t>(bc::load_be16(b.data())));
        return true;
    case 23:
        if (b.size() != 4)
            return false;
        append_int(out, static_cast<int32_t>(bc::load_be32(b.data())));
        return true;
    case 26:
        if (b.size() != 4)
            return false;
        append_int(out, bc::load_be32(b.data()));
        return true;
    case 20:
        if (b.size() != 8)
            return false;
        append_int(out, static_cast<int64_t>(bc::load_be64(b.data())));
        return true;
    case 3220:
        if (b.size() != 8)
            return false;
        out = pg_lsn_text(bc::load_be64(b.data()));
        return true;
    case 700:
    case 701:
    {
        double v = 0;
        if (type == 700)
        {
            if (b.size() != 4)
                return false;
            const uint32_t bits = bc::load_be32(b.data());
            float f;
            std::memcpy(&f, &bits, 4);
            if (std::isnan(f))
                return out = "NaN", true;
            if (std::isinf(f))
                return out = f > 0 ? "Infinity" : "-Infinity", true;
            char buf[32];
            const auto r = std::to_chars(buf, buf + sizeof buf, f);
            out.assign(buf, r.ptr);
            return true;
        }
        if (b.size() != 8)
            return false;
        const uint64_t bits = bc::load_be64(b.data());
        std::memcpy(&v, &bits, 8);
        if (std::isnan(v))
            return out = "NaN", true;
        if (std::isinf(v))
            return out = v > 0 ? "Infinity" : "-Infinity", true;
        char buf[32];
        const auto r = std::to_chars(buf, buf + sizeof buf, v);
        out.assign(buf, r.ptr);
        return true;
    }
    case 1700:
        return numeric_to_text(b, out);
    case 25:
    case 1043:
    case 1042:
    case 19:
    case 705:
    case 114:
        out.assign(b);
        return true;
    case 3802:
    case 4072:
        if (b.empty() || b[0] != 1)
            return false;
        out.assign(b.substr(1));
        return true;
    case 17:
    {
        static constexpr char hex[] = "0123456789abcdef";
        out = "\\x";
        for (const char c : b)
        {
            out += hex[static_cast<uint8_t>(c) >> 4];
            out += hex[static_cast<uint8_t>(c) & 15];
        }
        return true;
    }
    case 2950:
    {
        if (b.size() != 16)
            return false;
        static constexpr char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < 16; ++i)
        {
            if (i == 4 || i == 6 || i == 8 || i == 10)
                out += '-';
            out += hex[static_cast<uint8_t>(b[i]) >> 4];
            out += hex[static_cast<uint8_t>(b[i]) & 15];
        }
        return true;
    }
    case 1082:
    {
        if (b.size() != 4)
            return false;
        const auto days = static_cast<int32_t>(bc::load_be32(b.data()));
        if (days == std::numeric_limits<int32_t>::max())
            return out = "infinity", true;
        if (days == std::numeric_limits<int32_t>::min())
            return out = "-infinity", true;
        bool bc_era = false;
        put_day(out, days, bc_era);
        if (bc_era)
            out += " BC";
        return true;
    }
    case 1083:
    case 1266:
    {
        if (b.size() != (type == 1083 ? 8u : 12u))
            return false;
        const auto us = static_cast<int64_t>(bc::load_be64(b.data()));
        if (us < 0 || us > us_per_day)
            return false;
        put_clock(out, static_cast<uint64_t>(us));
        if (type == 1266)
        {
            const auto west = static_cast<int32_t>(bc::load_be32(b.data() + 8));
            // A displacement of 16 hours or more, which timetz_recv refuses.
            if (west <= -16 * 3600 || west >= 16 * 3600)
                return false;
            const int32_t east = -west;
            out += east < 0 ? '-' : '+';
            const int32_t a = east < 0 ? -east : east;
            two(out, static_cast<unsigned>(a / 3600));
            if (a % 3600)
            {
                out += ':';
                two(out, static_cast<unsigned>(a / 60 % 60));
            }
            if (a % 60)
            {
                out += ':';
                two(out, static_cast<unsigned>(a % 60));
            }
        }
        return true;
    }
    case 1114:
    case 1184:
    {
        if (b.size() != 8)
            return false;
        const auto v = static_cast<int64_t>(bc::load_be64(b.data()));
        if (v == std::numeric_limits<int64_t>::max())
            return out = "infinity", true;
        if (v == std::numeric_limits<int64_t>::min())
            return out = "-infinity", true;
        if (v < ts_min || v >= ts_end)
            return false;
        int64_t days = v / us_per_day, clock = v % us_per_day;
        if (clock < 0)
        {
            clock += us_per_day;
            --days;
        }
        bool bc_era = false;
        put_day(out, days, bc_era);
        out += ' ';
        put_clock(out, static_cast<uint64_t>(clock));
        if (type == 1184)
            out += "+00";
        if (bc_era)
            out += " BC";
        return true;
    }
    case 1186:
        return interval_to_text(b, out);
    default:
        break;
    }
    // An array whose header names another element type, which array_recv refuses as a datatype mismatch.
    if (const uint32_t want = array_element(type))
    {
        uint32_t elem = 0;
        return bc::load_be32(b, 8, elem) && elem == want && array_to_text(b, out);
    }
    return false;
}

bool text_type_to_binary(uint32_t element, std::string_view text, std::string& out)
{
    if (!element)
    {
        out.append(text);
        return true;
    }
    const size_t mark = out.size();
    if (array_to_binary(element, text, out, true))
        return true;
    out.resize(mark);
    return false;
}

bool text_type_to_text(uint32_t element, std::string_view bytes, std::string& out)
{
    if (!element)
    {
        out.assign(bytes);
        return true;
    }
    out.clear();
    return array_to_text(bytes, out, element);
}

void set_range_lookup(range_lookup f) { user_ranges.store(f, std::memory_order_release); }

}   // namespace socketley::sql::pg
