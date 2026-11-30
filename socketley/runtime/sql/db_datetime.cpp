#include "db_datetime.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>

#include "../../shared/util/civil_time.h"
#include "db_numeric.h"
#include "db_txn.h"

namespace socketley::sql::db::dt
{

namespace
{

constexpr int64_t epoch_days_1970 = 10957;   // 2000-01-01 counted from 1970-01-01
constexpr int64_t secs_per_day = 86400;
// Postgres' range: 4713-11-24 BC (Julian day 0) up to 5874897-12-31 for dates, 294276-12-31 for timestamps.
constexpr int64_t min_date_days = -2451545;
constexpr int64_t max_date_days = 2147483494LL;
constexpr int64_t min_ts_us = -211813488000000000LL;
constexpr int64_t max_ts_us = 9223371331200000000LL;

db_error err(std::string state, std::string msg) { return db_error{std::move(state), std::move(msg)}; }

int64_t floor_div(int64_t a, int64_t b)
{
    const int64_t q = a / b;
    return (a % b != 0 && ((a < 0) != (b < 0))) ? q - 1 : q;
}

int month_days(int64_t y, int m)
{
    static constexpr int d[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return m == 2 && leap ? 29 : d[m - 1];
}

bool lower_eq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != b[i])
            return false;
    return true;
}

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

// ── tzdata ──────────────────────────────────────────────────────────────────

uint32_t be32(const unsigned char* p) { return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3]; }

int64_t be64(const unsigned char* p) { return static_cast<int64_t>((uint64_t{be32(p)} << 32) | be32(p + 4)); }

// [+-]hh[:mm[:ss]] at `s`, advanced past it; POSIX's sign (west positive) is the caller's to turn.
bool posix_offset(std::string_view s, size_t& i, int32_t& secs)
{
    int sign = 1;
    if (i < s.size() && (s[i] == '+' || s[i] == '-'))
        sign = s[i++] == '-' ? -1 : 1;
    int part[3] = {0, 0, 0};
    for (int k = 0; k < 3; ++k)
    {
        if (k > 0)
        {
            if (i >= s.size() || s[i] != ':')
                break;
            ++i;
        }
        if (i >= s.size() || !std::isdigit(static_cast<unsigned char>(s[i])))
            return false;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
            part[k] = part[k] * 10 + (s[i++] - '0');
    }
    secs = sign * (part[0] * 3600 + part[1] * 60 + part[2]);
    return true;
}

bool posix_name(std::string_view s, size_t& i, std::string& name)
{
    if (i < s.size() && s[i] == '<')
    {
        const size_t e = s.find('>', i);
        if (e == std::string_view::npos)
            return false;
        name.assign(s.substr(i + 1, e - i - 1));
        i = e + 1;
        return true;
    }
    const size_t from = i;
    while (i < s.size() && std::isalpha(static_cast<unsigned char>(s[i])))
        ++i;
    name.assign(s.substr(from, i - from));
    return i - from >= 3;
}

bool posix_rule(std::string_view s, size_t& i, tz_rules::posix::rule& r)
{
    if (i >= s.size())
        return false;
    if (s[i] == 'M')
    {
        r.kind = 'M';
        ++i;
        int v[3] = {0, 0, 0};
        for (int k = 0; k < 3; ++k)
        {
            if (k > 0 && (i >= s.size() || s[i++] != '.'))
                return false;
            while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
                v[k] = v[k] * 10 + (s[i++] - '0');
        }
        r.month = v[0];
        r.week = v[1];
        r.day = v[2];
    }
    else
    {
        r.kind = s[i] == 'J' ? 'J' : 'D';
        if (s[i] == 'J')
            ++i;
        r.day = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
            r.day = r.day * 10 + (s[i++] - '0');
    }
    r.time = 7200;
    if (i < s.size() && s[i] == '/')
    {
        ++i;
        if (!posix_offset(s, i, r.time))
            return false;
    }
    return true;
}

bool parse_posix(std::string_view s, tz_rules::posix& p)
{
    size_t i = 0;
    int32_t off = 0;
    if (!posix_name(s, i, p.std.abbr) || !posix_offset(s, i, off))
        return false;
    p.std.offset = -off;
    p.std.dst = false;
    p.present = true;
    if (i >= s.size())
        return true;
    if (!posix_name(s, i, p.dst.abbr))
        return false;
    p.has_dst = true;
    p.dst.dst = true;
    p.dst.offset = p.std.offset + 3600;
    if (i < s.size() && s[i] != ',')
    {
        if (!posix_offset(s, i, off))
            return false;
        p.dst.offset = -off;
    }
    if (i >= s.size() || s[i] != ',')
    {
        // No rule given: the USA's, as POSIX defaults it.
        p.start = {'M', 3, 2, 0, 7200};
        p.end = {'M', 11, 1, 0, 7200};
        return true;
    }
    ++i;
    if (!posix_rule(s, i, p.start) || i >= s.size() || s[i++] != ',' || !posix_rule(s, i, p.end))
        return false;
    return true;
}

// The local second (since 1970) a rule's day and time fall on in year `y`.
int64_t rule_local(const tz_rules::posix::rule& r, int64_t y)
{
    int64_t day = 0;
    if (r.kind == 'M')
    {
        const int64_t first = civil::days_from_civil(y, static_cast<unsigned>(r.month), 1);
        const int wd = static_cast<int>(((first % 7) + 11) % 7);   // 0 Sunday, as days since 1970 count (1970-01-01 Thursday)
        int d = 1 + (r.day - wd + 7) % 7 + (r.week - 1) * 7;
        while (d > month_days(y, r.month))
            d -= 7;
        day = first + d - 1;
    }
    else if (r.kind == 'J')
    {
        int n = r.day;   // 1..365, February 29 never counted
        const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        if (leap && n >= 60)
            ++n;
        day = civil::days_from_civil(y, 1, 1) + n - 1;
    }
    else
        day = civil::days_from_civil(y, 1, 1) + r.day;
    return day * secs_per_day + r.time;
}

const tz_rules::type& tail_type(const tz_rules::posix& p, int64_t t)
{
    if (!p.has_dst)
        return p.std;
    const int64_t y = civil::utc_of((t + p.std.offset) * 1000).year;
    const int64_t start = rule_local(p.start, y) - p.std.offset;
    const int64_t end = rule_local(p.end, y) - p.dst.offset;
    const bool in = start < end ? (t >= start && t < end) : !(t >= end && t < start);
    return in ? p.dst : p.std;
}

bool read_tzif(const std::string& bytes, tz_rules& r)
{
    const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
    const size_t n = bytes.size();
    if (n < 44 || std::memcmp(p, "TZif", 4) != 0)
        return false;
    const char version = static_cast<char>(p[4]);
    auto counts = [&](size_t at, uint32_t c[6]) {
        for (int k = 0; k < 6; ++k)
            c[k] = be32(p + at + 20 + 4 * k);
    };
    uint32_t c[6];   // isut, isstd, leap, time, type, char
    counts(0, c);
    size_t at = 44;
    int tsize = 4;
    if (version >= '2')
    {
        // Past the 32-bit block to the 64-bit one.
        at += c[3] * 4 + c[3] + c[4] * 6 + c[5] + c[2] * 8 + c[1] + c[0];
        if (at + 44 > n || std::memcmp(p + at, "TZif", 4) != 0)
            return false;
        counts(at, c);
        at += 44;
        tsize = 8;
    }
    const size_t need = c[3] * tsize + c[3] + c[4] * 6 + c[5] + c[2] * (tsize + 4) + c[1] + c[0];
    if (at + need > n || c[4] == 0)
        return false;
    for (uint32_t k = 0; k < c[3]; ++k)
        r.at.push_back(tsize == 8 ? be64(p + at + 8 * k) : static_cast<int32_t>(be32(p + at + 4 * k)));
    at += c[3] * tsize;
    for (uint32_t k = 0; k < c[3]; ++k)
        r.to.push_back(p[at + k]);
    at += c[3];
    const size_t types_at = at, chars_at = at + c[4] * 6;
    for (uint32_t k = 0; k < c[4]; ++k)
    {
        const unsigned char* t = p + types_at + 6 * k;
        tz_rules::type ty;
        ty.offset = static_cast<int32_t>(be32(t));
        ty.dst = t[4] != 0;
        const size_t ai = chars_at + t[5];
        if (ai < chars_at + c[5])
            ty.abbr.assign(reinterpret_cast<const char*>(p + ai));
        r.types.push_back(std::move(ty));
    }
    for (const uint8_t idx : r.to)
        if (idx >= r.types.size())
            return false;
    at = chars_at + c[5] + c[2] * (tsize + 4) + c[1] + c[0];
    if (version >= '2' && at < n && p[at] == '\n')
    {
        const size_t e = bytes.find('\n', at + 1);
        if (e != std::string::npos && e > at + 1)
            parse_posix(std::string_view(bytes).substr(at + 1, e - at - 1), r.tail);
    }
    return true;
}

std::mutex g_zones_mutex;
std::map<std::string, std::shared_ptr<const tz_rules>> g_zones;

std::shared_ptr<const tz_rules> system_zone(const std::string& name)
{
    // A name of the tzdata tree only: no path out of it.
    if (name.empty() || name[0] == '/' || name.find("..") != std::string::npos)
        return nullptr;
    for (const char c : name)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '/' || c == '_' || c == '-' || c == '+'))
            return nullptr;
    std::lock_guard<std::mutex> g(g_zones_mutex);
    const auto it = g_zones.find(name);
    if (it != g_zones.end())
        return it->second;
    std::ifstream f("/usr/share/zoneinfo/" + name, std::ios::binary);
    if (!f)
    {
        g_zones[name] = nullptr;
        return nullptr;
    }
    std::stringstream ss;
    ss << f.rdbuf();
    auto r = std::make_shared<tz_rules>();
    if (!read_tzif(ss.str(), *r))
        r = nullptr;
    g_zones[name] = r;
    return r;
}

}   // namespace

// ── calendar ────────────────────────────────────────────────────────────────

int64_t days_of(int64_t y, int m, int d)
{
    return civil::days_from_civil(y, static_cast<unsigned>(m), static_cast<unsigned>(d)) - epoch_days_1970;
}

ymd ymd_of(int64_t days)
{
    const int64_t z = days + epoch_days_1970 + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const auto doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    ymd r;
    r.d = static_cast<int>(doy - (153 * mp + 2) / 5 + 1);
    r.m = static_cast<int>(mp < 10 ? mp + 3 : mp - 9);
    r.y = static_cast<int64_t>(yoe) + era * 400 + (r.m <= 2);
    return r;
}

bool valid_date(int64_t y, int m, int d) { return m >= 1 && m <= 12 && d >= 1 && d <= month_days(y, m); }

// ── zones ───────────────────────────────────────────────────────────────────

namespace
{

// An offset of digits alone: hh, hhmm or hhmmss after the sign.
bool compact_offset(std::string_view s, int32_t& secs)
{
    if (s.size() < 2 || (s[0] != '+' && s[0] != '-'))
        return false;
    const std::string_view d = s.substr(1);
    for (const char c : d)
        if (!std::isdigit(static_cast<unsigned char>(c)))
            return false;
    int h = 0, m = 0, sec = 0;
    if (d.size() <= 2)
        h = std::atoi(std::string(d).c_str());
    else if (d.size() == 4)
        h = std::atoi(std::string(d.substr(0, 2)).c_str()), m = std::atoi(std::string(d.substr(2)).c_str());
    else if (d.size() == 6)
        h = std::atoi(std::string(d.substr(0, 2)).c_str()), m = std::atoi(std::string(d.substr(2, 2)).c_str()),
        sec = std::atoi(std::string(d.substr(4)).c_str());
    else
        return false;
    secs = (s[0] == '-' ? -1 : 1) * (h * 3600 + m * 60 + sec);
    return true;
}

}   // namespace

bool load_zone(std::string_view name, zone& out) { return load_zone(name, out, true); }

bool load_zone(std::string_view name, zone& out, bool posix_sign)
{
    out = zone{};
    out.name.assign(name);
    const std::string l = lower(name);
    if (l == "utc" || l == "gmt" || l == "z" || l == "zulu" || l == "etc/utc" || l == "etc/gmt" || l == "universal")
    {
        out.name = l == "gmt" ? "GMT" : "UTC";
        return true;
    }
    // +05:30, -03 and +0930: in a value east of UTC; as a TimeZone setting POSIX reads them west of it, as
    // Postgres does (SET timezone = '+05:30' is UTC-05:30).
    if (!name.empty() && (name[0] == '+' || name[0] == '-' || std::isdigit(static_cast<unsigned char>(name[0]))))
    {
        size_t i = 0;
        int32_t secs = 0;
        const bool colon = name.find(':') != std::string_view::npos;
        if ((!colon && compact_offset(name, secs)) || (posix_offset(name, i, secs) && i == name.size()))
        {
            if (std::abs(secs) > 15 * 3600 + 59 * 60)
                return false;
            out.fixed_offset = posix_sign ? -secs : secs;
            return true;
        }
    }
    if (auto r = system_zone(std::string(name)))
    {
        out.rules = std::move(r);
        return true;
    }
    // A POSIX zone such as UTC+2 or EST5EDT, with POSIX's west-positive sign.
    tz_rules::posix p;
    if (parse_posix(name, p))
    {
        auto r = std::make_shared<tz_rules>();
        r->tail = p;
        r->types.push_back(p.std);
        out.rules = std::move(r);
        return true;
    }
    return false;
}

int32_t utc_offset(const zone& z, int64_t t, std::string* abbr, bool* dst)
{
    const auto give = [&](const tz_rules::type& ty) {
        if (abbr)
            *abbr = ty.abbr;
        if (dst)
            *dst = ty.dst;
        return ty.offset;
    };
    if (!z.rules)
    {
        if (abbr)
            *abbr = z.fixed_offset == 0 ? z.name : std::string();
        if (dst)
            *dst = false;
        return z.fixed_offset;
    }
    const tz_rules& r = *z.rules;
    if (r.at.empty() || t >= r.at.back())
    {
        if (r.tail.present)
            return give(tail_type(r.tail, t));
        if (!r.to.empty())
            return give(r.types[r.to.back()]);
        return give(r.types[0]);
    }
    if (t < r.at.front())
    {
        for (const auto& ty : r.types)
            if (!ty.dst)
                return give(ty);
        return give(r.types[0]);
    }
    const size_t i = static_cast<size_t>(std::upper_bound(r.at.begin(), r.at.end(), t) - r.at.begin()) - 1;
    return give(r.types[r.to[i]]);
}

int64_t local_to_utc(const zone& z, int64_t local)
{
    if (!z.rules)
        return local - z.fixed_offset;
    // The offsets a transition within a day either way could give; the ones that agree with themselves are the
    // readings of this local time.
    const int32_t before = utc_offset(z, local - secs_per_day), at = utc_offset(z, local),
                  after = utc_offset(z, local + secs_per_day);
    int64_t found[3];
    int n = 0;
    for (const int32_t o : {before, at, after})
    {
        const int64_t t = local - o;
        if (utc_offset(z, t) == o && std::find(found, found + n, t) == found + n)
            found[n++] = t;
    }
    if (n == 0)
        return local - before;   // a spring-forward gap: read with the offset before the jump
    return *std::max_element(found, found + n);   // a fall-back overlap: the later instant
}

// ── input ───────────────────────────────────────────────────────────────────

namespace
{

const char* type_word(what w)
{
    switch (w)
    {
    case what::date: return "date";
    case what::time: return "time";
    case what::timestamp: return "timestamp";
    case what::timestamptz: return "timestamp with time zone";
    }
    return "date";
}

int month_of(std::string_view w)
{
    static constexpr std::string_view names[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                                  "jul", "aug", "sep", "oct", "nov", "dec"};
    static constexpr std::string_view full[] = {"january", "february", "march", "april", "may", "june", "july",
                                                "august", "september", "october", "november", "december"};
    const std::string l = lower(w);
    for (int i = 0; i < 12; ++i)
        if (l == names[i] || l == full[i] || (i == 8 && l == "sept"))
            return i + 1;
    return 0;
}

bool is_weekday(std::string_view w)
{
    static constexpr std::string_view names[] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat", "sunday", "monday",
                                                 "tuesday", "wednesday", "thursday", "friday", "saturday", "tues",
                                                 "wednes", "thur", "thurs"};
    const std::string l = lower(w);
    return std::find(std::begin(names), std::end(names), l) != std::end(names);
}

struct fields
{
    int64_t y = 0;
    int m = 0, d = 0;
    bool have_date = false, bc = false;
    int64_t h = 0, mi = 0, s = 0, us = 0;
    bool have_time = false;
    int ampm = 0;   // 1 AM, 2 PM
    bool have_zone = false;
    zone tz;
    std::string special;   // epoch, infinity, -infinity, now, today, tomorrow, yesterday, allballs
};

bool all_digits(std::string_view s)
{
    if (s.empty())
        return false;
    for (const char c : s)
        if (!std::isdigit(static_cast<unsigned char>(c)))
            return false;
    return true;
}

// A time as h:m[:s[.f]], into `f`; false when it is no such text.
bool read_time(std::string_view t, fields& f)
{
    int64_t part[3] = {0, 0, 0};
    int k = 0;
    size_t i = 0;
    while (k < 3)
    {
        const size_t from = i;
        while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i])))
            part[k] = part[k] * 10 + (t[i++] - '0');
        if (i == from || i - from > 9)
            return false;
        ++k;
        if (i < t.size() && t[i] == ':')
            ++i;
        else
            break;
    }
    if (k < 2)
        return false;
    int64_t us = 0;
    if (i < t.size() && t[i] == '.')
    {
        ++i;
        double frac = 0, scale = 0.1;
        const size_t from = i;
        while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i])))
        {
            frac += (t[i++] - '0') * scale;
            scale /= 10;
        }
        if (i == from)
            return false;
        us = static_cast<int64_t>(std::rint(frac * 1e6));
    }
    if (i != t.size())
        return false;
    f.h = part[0];
    f.mi = part[1];
    f.s = part[2];
    f.us = us;
    f.have_time = true;
    return true;
}

// A date of digits and separators: Y-M-D when the first part has four digits, else M-D-Y (DateStyle MDY).
bool read_date(std::string_view t, fields& f, bool& bad_range)
{
    std::vector<std::string> parts;
    std::string cur;
    char sep = 0;
    for (const char c : t)
    {
        if (c == '-' || c == '/' || c == '.')
        {
            if (sep && c != sep)
                return false;
            sep = c;
            parts.push_back(cur);
            cur.clear();
        }
        else
            cur += c;
    }
    parts.push_back(cur);
    if (parts.size() != 3)
        return false;
    int64_t v[3];
    int month_word = -1;
    for (int k = 0; k < 3; ++k)
    {
        if (all_digits(parts[k]))
            v[k] = std::stoll(parts[k].substr(0, 10));
        else if (int mo = month_of(parts[k]))
        {
            v[k] = mo;
            month_word = k;
        }
        else
            return false;
    }
    if (month_word == 1 || parts[0].size() >= 3)
    {
        // YYYY-MM-DD, or YYYY-Mon-DD
        f.y = v[0];
        f.m = static_cast<int>(v[1]);
        f.d = static_cast<int>(v[2]);
    }
    else if (month_word == 0)
    {
        f.m = static_cast<int>(v[0]);
        f.d = static_cast<int>(v[1]);
        f.y = v[2];
    }
    else
    {
        f.m = static_cast<int>(v[0]);
        f.d = static_cast<int>(v[1]);
        f.y = v[2];
    }
    // Two digits of a year are this century's or the last, as Postgres reads them.
    const std::string& ys = month_word == 1 || parts[0].size() >= 3 ? parts[0] : parts[2];
    if (ys.size() <= 2)
        f.y += f.y < 70 ? 2000 : 1900;
    f.have_date = true;
    bad_range = !valid_date(f.y, f.m, f.d);
    return true;
}

}   // namespace

int64_t round_precision(int64_t us, int32_t precision)
{
    if (precision < 0 || precision >= 6)
        return us;
    static constexpr int64_t scale[] = {1000000, 100000, 10000, 1000, 100, 10};
    const int64_t s = scale[precision];
    const int64_t half = s / 2;
    if (us >= 0)
        return (us + half) / s * s;
    return -((-us + half) / s * s);
}

bool parse(std::string_view input, what w, const zone* tz, int64_t now_us, int32_t precision, int64_t& out, db_error& e)
{
    const std::string quoted = "\"" + std::string(input) + "\"";
    const auto syntax = [&] {
        e = err("22007", std::string("invalid input syntax for type ") + type_word(w) + ": " + quoted);
        return false;
    };
    const auto range = [&] {
        e = err("22008", "date/time field value out of range: " + quoted);
        return false;
    };
    // Tokens: runs of digits and their separators, words, signed offsets after a time.
    fields f;
    std::vector<std::string> toks;
    {
        size_t i = 0;
        const std::string_view s = input;
        while (i < s.size())
        {
            const char c = s[i];
            if (std::isspace(static_cast<unsigned char>(c)) || c == ',')
            {
                ++i;
                continue;
            }
            size_t j = i;
            if (std::isdigit(static_cast<unsigned char>(c)))
            {
                while (j < s.size() && (std::isalnum(static_cast<unsigned char>(s[j])) || s[j] == '-' || s[j] == '/' ||
                                        s[j] == '.' || s[j] == ':'))
                {
                    // Letters belong to a date's month name (2020-Jan-02), not after a time (10:00Z).
                    if (std::isalpha(static_cast<unsigned char>(s[j])) &&
                        !(s[j - 1] == '-' || s[j - 1] == '/' || std::isalpha(static_cast<unsigned char>(s[j - 1]))))
                        break;
                    // 2020-01-02T10:00: the T begins the time.
                    if ((s[j] == 'T' || s[j] == 't') && j + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[j + 1])))
                        break;
                    // A '-' after a time begins its offset.
                    if (s[j] == '-' && s.substr(i, j - i).find(':') != std::string_view::npos)
                        break;
                    ++j;
                }
            }
            else if (c == '+' || c == '-')
            {
                ++j;
                while (j < s.size() && (std::isalnum(static_cast<unsigned char>(s[j])) || s[j] == ':' || s[j] == '.'))
                    ++j;
            }
            else if (std::isalpha(static_cast<unsigned char>(c)))
            {
                while (j < s.size() && (std::isalnum(static_cast<unsigned char>(s[j])) || s[j] == '/' || s[j] == '_' ||
                                        s[j] == '-' || s[j] == '+' || s[j] == '.'))
                {
                    if ((s[j] == '-' || s[j] == '+') && j + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[j + 1])) &&
                        lower_eq(s.substr(i, j - i), "utc") == false && lower_eq(s.substr(i, j - i), "gmt") == false)
                        break;
                    ++j;
                }
                // "T10:00": the T alone.
                if ((c == 'T' || c == 't') && j > i + 1 && std::isdigit(static_cast<unsigned char>(s[i + 1])))
                    j = i + 1;
            }
            else
                return syntax();
            toks.emplace_back(s.substr(i, j - i));
            i = j;
        }
    }
    if (toks.empty())
        return syntax();
    std::vector<int64_t> numbers;
    std::vector<size_t> number_digits;
    bool bad_range = false;
    for (size_t k = 0; k < toks.size(); ++k)
    {
        const std::string& t = toks[k];
        const std::string l = lower(t);
        if (std::isdigit(static_cast<unsigned char>(t[0])))
        {
            if (t.find(':') != std::string::npos)
            {
                if (f.have_time || !read_time(t, f))
                    return syntax();
            }
            else if (t.find_first_of("-/") != std::string::npos ||
                     (std::count(t.begin(), t.end(), '.') == 2 && !f.have_date))
            {
                if (f.have_date || !read_date(t, f, bad_range))
                    return syntax();
            }
            else if (all_digits(t) && t.size() == 8 && !f.have_date)
            {
                f.y = std::stoll(t.substr(0, 4));
                f.m = std::stoi(t.substr(4, 2));
                f.d = std::stoi(t.substr(6, 2));
                f.have_date = true;
                bad_range = !valid_date(f.y, f.m, f.d);
            }
            else if (all_digits(t) && t.size() <= 10)
            {
                numbers.push_back(std::stoll(t));
                number_digits.push_back(t.size());
            }
            else
                return syntax();
            continue;
        }
        if (t[0] == '+' || t[0] == '-')
        {
            if (l == "-infinity")
            {
                f.special = l;
                continue;
            }
            if (!f.have_time && w != what::date)
                return syntax();
            zone z;
            if (!load_zone(t, z, false))
                return syntax();
            f.tz = std::move(z);
            f.have_zone = true;
            continue;
        }
        if (l == "t")
            continue;
        if (l == "am" || l == "a.m." || l == "pm" || l == "p.m.")
        {
            f.ampm = l[0] == 'a' ? 1 : 2;
            continue;
        }
        if (l == "bc" || l == "ad")
        {
            f.bc = l == "bc";
            continue;
        }
        if (l == "epoch" || l == "infinity" || l == "now" || l == "today" || l == "tomorrow" || l == "yesterday" ||
            l == "allballs")
        {
            f.special = l;
            continue;
        }
        if (const int mo = month_of(t))
        {
            f.m = mo;
            continue;
        }
        if (is_weekday(t))
            continue;
        zone z;
        if (load_zone(t, z))
        {
            f.tz = std::move(z);
            f.have_zone = true;
            continue;
        }
        // A word with a slash names a zone the system has not: Postgres says so; any other word is no date.
        if (t.find('/') != std::string::npos)
        {
            e = err("22023", "time zone \"" + t + "\" not recognized");
            return false;
        }
        return syntax();
    }
    // A month word with numbers: Jan 2 2020, 2 Jan 2020.
    if (!f.have_date && f.m && !numbers.empty())
    {
        if (numbers.size() < 2)
            return syntax();
        size_t yi = 1;
        if (numbers[0] > 31)
        {
            f.y = numbers[0];
            f.d = static_cast<int>(numbers[1]);
            yi = 0;
        }
        else
        {
            f.d = static_cast<int>(numbers[0]);
            f.y = numbers[1];
        }
        // A year of one or two digits is this century's or the last, as Postgres reads it.
        if (number_digits[yi] <= 2)
            f.y += f.y < 70 ? 2000 : 1900;
        numbers.erase(numbers.begin(), numbers.begin() + 2);
        f.have_date = true;
        bad_range = !valid_date(f.y, f.m, f.d);
    }
    if (!numbers.empty())
        return syntax();
    if (f.bc)
        f.y = 1 - f.y;
    if (!f.special.empty())
    {
        const zone& z = tz ? *tz : f.tz;
        if (f.special == "infinity" || f.special == "-infinity")
        {
            if (w == what::time)
                return syntax();
            const bool neg = f.special[0] == '-';
            out = w == what::date ? (neg ? date_neg_inf : date_pos_inf) : (neg ? ts_neg_inf : ts_pos_inf);
            return true;
        }
        if (f.special == "allballs")
        {
            if (w != what::time)
                return syntax();
            out = 0;
            return true;
        }
        int64_t base_us = 0;
        if (f.special == "epoch")
            base_us = -epoch_days_1970 * usecs_per_day;
        else
        {
            // now and the days around it, in the session's zone.
            const int64_t local = now_us + static_cast<int64_t>(utc_offset(z, floor_div(now_us, usecs_per_sec) + epoch_days_1970 * secs_per_day)) * usecs_per_sec;
            if (f.special == "now")
            {
                if (w == what::time)
                    out = ((local % usecs_per_day) + usecs_per_day) % usecs_per_day;
                else if (w == what::date)
                    out = floor_div(local, usecs_per_day);
                else
                    out = w == what::timestamp ? local : now_us;
                return true;
            }
            const int64_t day = floor_div(local, usecs_per_day) + (f.special == "tomorrow" ? 1 : f.special == "yesterday" ? -1 : 0);
            if (w == what::time)
                return syntax();
            if (w == what::date)
            {
                out = day;
                return true;
            }
            base_us = day * usecs_per_day;
            if (w == what::timestamptz)
                base_us = (local_to_utc(z, floor_div(base_us, usecs_per_sec) + epoch_days_1970 * secs_per_day) - epoch_days_1970 * secs_per_day) * usecs_per_sec;
            out = base_us;
            return true;
        }
        if (w == what::date)
            out = floor_div(base_us, usecs_per_day);
        else if (w == what::time)
            return syntax();
        else
            out = base_us;
        return true;
    }
    if (f.ampm)
    {
        if (f.h < 1 || f.h > 12)
            return range();
        if (f.ampm == 1 && f.h == 12)
            f.h = 0;
        else if (f.ampm == 2 && f.h != 12)
            f.h += 12;
    }
    if (f.have_time && (f.h > 24 || f.mi > 59 || f.s > 60 || (f.h == 24 && (f.mi || f.s || f.us))))
        return range();
    int64_t time_us = f.have_time ? ((f.h * 60 + f.mi) * 60 + f.s) * usecs_per_sec + f.us : 0;
    if (w == what::time)
    {
        if (!f.have_time)
            return syntax();
        time_us = round_precision(time_us, precision);
        if (time_us > usecs_per_day)
            return range();
        out = time_us;
        return true;
    }
    if (!f.have_date)
        return syntax();
    if (bad_range)
        return range();
    const int64_t days = days_of(f.y, f.m, f.d);
    if (w == what::date)
    {
        if (days < min_date_days || days > max_date_days)
        {
            e = err("22008", "date out of range: " + quoted);
            return false;
        }
        out = days;
        return true;
    }
    int64_t us = days * usecs_per_day + round_precision(time_us, precision);
    if (w == what::timestamptz)
    {
        const int64_t local_secs = floor_div(us, usecs_per_sec) + epoch_days_1970 * secs_per_day;
        const int64_t frac = us - floor_div(us, usecs_per_sec) * usecs_per_sec;
        int64_t utc = 0;
        if (f.have_zone)
            utc = f.tz.rules ? local_to_utc(f.tz, local_secs) : local_secs - f.tz.fixed_offset;
        else
            utc = tz ? local_to_utc(*tz, local_secs) : local_secs;
        us = (utc - epoch_days_1970 * secs_per_day) * usecs_per_sec + frac;
    }
    if (us < min_ts_us || us > max_ts_us)
    {
        e = err("22008", "timestamp out of range: " + quoted);
        return false;
    }
    out = us;
    return true;
}

// ── output ──────────────────────────────────────────────────────────────────

namespace
{

void put_ymd(std::string& o, int64_t y, int m, int d)
{
    char buf[48];
    const int64_t shown = y <= 0 ? 1 - y : y;
    std::snprintf(buf, sizeof buf, "%04lld-%02d-%02d", static_cast<long long>(shown), m, d);
    o += buf;
}

void put_time(std::string& o, uint64_t us, bool hours_free = false)
{
    char buf[48];
    const auto secs = static_cast<int64_t>(us / usecs_per_sec), frac = static_cast<int64_t>(us % usecs_per_sec);
    if (hours_free)
        std::snprintf(buf, sizeof buf, "%02lld:%02lld:%02lld", static_cast<long long>(secs / 3600),
                      static_cast<long long>(secs / 60 % 60), static_cast<long long>(secs % 60));
    else
        std::snprintf(buf, sizeof buf, "%02lld:%02lld:%02lld", static_cast<long long>(secs / 3600 % 25),
                      static_cast<long long>(secs / 60 % 60), static_cast<long long>(secs % 60));
    o += buf;
    if (frac)
    {
        std::snprintf(buf, sizeof buf, ".%06lld", static_cast<long long>(frac));
        std::string f(buf);
        while (f.back() == '0')
            f.pop_back();
        o += f;
    }
}

}   // namespace

std::string date_text(int32_t days)
{
    if (days == date_pos_inf)
        return "infinity";
    if (days == date_neg_inf)
        return "-infinity";
    const ymd v = ymd_of(days);
    std::string o;
    put_ymd(o, v.y, v.m, v.d);
    if (v.y <= 0)
        o += " BC";
    return o;
}

std::string time_text(int64_t us)
{
    std::string o;
    put_time(o, static_cast<uint64_t>(us));
    return o;
}

std::string timestamp_text(int64_t us)
{
    if (us == ts_pos_inf)
        return "infinity";
    if (us == ts_neg_inf)
        return "-infinity";
    const int64_t day = floor_div(us, usecs_per_day);
    const ymd v = ymd_of(day);
    std::string o;
    put_ymd(o, v.y, v.m, v.d);
    o += ' ';
    put_time(o, static_cast<uint64_t>(us - day * usecs_per_day));
    if (v.y <= 0)
        o += " BC";
    return o;
}

std::string timestamptz_text(int64_t us, const zone& z)
{
    if (us == ts_pos_inf || us == ts_neg_inf)
        return timestamp_text(us);
    const int32_t off = utc_offset(z, floor_div(us, usecs_per_sec) + epoch_days_1970 * secs_per_day);
    const int64_t local = us + static_cast<int64_t>(off) * usecs_per_sec;
    const int64_t day = floor_div(local, usecs_per_day);
    const ymd v = ymd_of(day);
    std::string o;
    put_ymd(o, v.y, v.m, v.d);
    o += ' ';
    put_time(o, static_cast<uint64_t>(local - day * usecs_per_day));
    const int32_t a = std::abs(off);
    char buf[24];
    std::snprintf(buf, sizeof buf, "%c%02d", off < 0 ? '-' : '+', a / 3600);
    o += buf;
    if (a % 3600)
    {
        std::snprintf(buf, sizeof buf, ":%02d", a / 60 % 60);
        o += buf;
        if (a % 60)
        {
            std::snprintf(buf, sizeof buf, ":%02d", a % 60);
            o += buf;
        }
    }
    if (v.y <= 0)
        o += " BC";
    return o;
}

std::string interval_text(const interval_v& iv)
{
    if (const int inf = interval_infinite(iv))
        return inf > 0 ? "infinity" : "-infinity";
    std::string o;
    bool is_before = false, is_zero = true;
    const auto field = [&](int64_t value, const char* unit, const char* units) {
        if (value == 0)
            return;
        if (!o.empty())
            o += ' ';
        if (is_before && value > 0)
            o += '+';
        o += std::to_string(value) + ' ' + (value == 1 ? unit : units);
        is_before = value < 0;
        is_zero = false;
    };
    field(iv.months / 12, "year", "years");
    field(iv.months % 12, "mon", "mons");
    field(iv.days, "day", "days");
    if (iv.micros != 0 || is_zero)
    {
        const bool minus = iv.micros < 0;
        if (!o.empty())
            o += ' ';
        if (minus)
            o += '-';
        else if (is_before)
            o += '+';
        const uint64_t a = minus ? static_cast<uint64_t>(-(iv.micros + 1)) + 1 : static_cast<uint64_t>(iv.micros);
        put_time(o, a, true);
    }
    return o;
}

// ── interval input ──────────────────────────────────────────────────────────

namespace
{

// Postgres' INTERVAL_MASK bits of the fields, as atttypmod carries them; the full range is 0x7fff.
enum : int { f_month = 2, f_year = 4, f_day = 8, f_hour = 1024, f_minute = 2048, f_second = 4096 };

// The fields an interval's units take, each at most once (Postgres' DecodeInterval keeps the same mask).
enum : int
{
    m_year = 1, m_month = 2, m_day = 4, m_week = 8, m_hour = 16, m_minute = 32, m_second = 64, m_milli = 128,
    m_micro = 256, m_decade = 512, m_century = 1024, m_millennium = 2048, m_all_secs = m_second | m_milli | m_micro,
};

// A unit's place: months, days or microseconds, how many of them one is, and its field in the mask.
bool unit_of(std::string_view w, int& place, double& per, int& mask)
{
    const std::string l = lower(w);
    struct u
    {
        const char* name;
        int place;   // 0 months, 1 days, 2 microseconds
        double per;
    };
    static constexpr u units[] = {
        {"microsecond", 2, 1},     {"microseconds", 2, 1},     {"usec", 2, 1},          {"usecs", 2, 1},
        {"us", 2, 1},              {"microsecon", 2, 1},       {"millisecond", 2, 1e3}, {"milliseconds", 2, 1e3},
        {"ms", 2, 1e3},            {"msec", 2, 1e3},           {"msecs", 2, 1e3},       {"millisecon", 2, 1e3},
        {"second", 2, 1e6},        {"seconds", 2, 1e6},        {"s", 2, 1e6},           {"sec", 2, 1e6},
        {"secs", 2, 1e6},          {"minute", 2, 6e7},         {"minutes", 2, 6e7},     {"m", 2, 6e7},
        {"min", 2, 6e7},           {"mins", 2, 6e7},           {"hour", 2, 3.6e9},      {"hours", 2, 3.6e9},
        {"h", 2, 3.6e9},           {"hr", 2, 3.6e9},           {"hrs", 2, 3.6e9},       {"day", 1, 1},
        {"days", 1, 1},            {"d", 1, 1},                {"week", 1, 7},          {"weeks", 1, 7},
        {"w", 1, 7},               {"month", 0, 1},            {"months", 0, 1},        {"mon", 0, 1},
        {"mons", 0, 1},            {"year", 0, 12},            {"years", 0, 12},        {"y", 0, 12},
        {"yr", 0, 12},             {"yrs", 0, 12},             {"decade", 0, 120},      {"decades", 0, 120},
        {"dec", 0, 120},           {"decs", 0, 120},           {"century", 0, 1200},    {"centuries", 0, 1200},
        {"c", 0, 1200},            {"cent", 0, 1200},          {"millennium", 0, 12000}, {"millennia", 0, 12000},
        {"mil", 0, 12000},         {"mils", 0, 12000},
    };
    for (const u& x : units)
        if (l == x.name)
        {
            place = x.place;
            per = x.per;
            mask = x.per == 1 && place == 2 ? m_micro : x.per == 1e3 ? m_milli : x.per == 1e6 ? m_second
                 : x.per == 6e7 ? m_minute : x.per == 3.6e9 ? m_hour : place == 1 ? (x.per == 7 ? m_week : m_day)
                 : x.per == 1 ? m_month : x.per == 12 ? m_year : x.per == 120 ? m_decade : x.per == 1200 ? m_century
                                                                                                         : m_millennium;
            return true;
        }
    return false;
}

// Adds `v` of a unit, its fraction cascading down as Postgres' AdjustFractMonths/Days do (a month is 30 days).
bool add_unit(interval_v& iv, double v, int place, double per)
{
    if (place == 0)
    {
        const double months = v * per;
        const double whole = std::trunc(months);
        if (std::fabs(whole) > 2147483647.0)
            return false;
        iv.months += static_cast<int32_t>(whole);
        const double days = (months - whole) * 30;
        const double wd = std::trunc(days);
        iv.days += static_cast<int32_t>(wd);
        iv.micros += static_cast<int64_t>(std::rint((days - wd) * 86400e6));
        return true;
    }
    if (place == 1)
    {
        const double days = v * per;
        const double wd = std::trunc(days);
        if (std::fabs(wd) > 2147483647.0)
            return false;
        iv.days += static_cast<int32_t>(wd);
        iv.micros += static_cast<int64_t>(std::rint((days - wd) * 86400e6));
        return true;
    }
    // Whole units exactly, the fraction rounded half to even on its own (Postgres' AdjustMicroseconds).
    const double whole = std::trunc(v);
    if (std::fabs(whole * per) > 9.2e18)
        return false;
    iv.micros += static_cast<int64_t>(whole) * static_cast<int64_t>(per) + static_cast<int64_t>(std::rint((v - whole) * per));
    return true;
}

bool iso8601(std::string_view s, interval_v& iv)
{
    size_t i = 1;
    bool time = false, any = false;
    while (i < s.size())
    {
        if (s[i] == 'T' || s[i] == 't')
        {
            time = true;
            ++i;
            continue;
        }
        const size_t from = i;
        if (i < s.size() && (s[i] == '-' || s[i] == '+'))
            ++i;
        while (i < s.size() && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '.'))
            ++i;
        if (i == from || i >= s.size())
            return false;
        const double v = std::strtod(std::string(s.substr(from, i - from)).c_str(), nullptr);
        const char u = static_cast<char>(std::toupper(static_cast<unsigned char>(s[i++])));
        any = true;
        if (!time)
        {
            if (u == 'Y')
                add_unit(iv, v, 0, 12);
            else if (u == 'M')
                add_unit(iv, v, 0, 1);
            else if (u == 'W')
                add_unit(iv, v, 1, 7);
            else if (u == 'D')
                add_unit(iv, v, 1, 1);
            else
                return false;
        }
        else if (u == 'H')
            add_unit(iv, v, 2, 3.6e9);
        else if (u == 'M')
            add_unit(iv, v, 2, 6e7);
        else if (u == 'S')
            add_unit(iv, v, 2, 1e6);
        else
            return false;
    }
    return any;
}

}   // namespace

interval_v apply_interval_typmod(interval_v iv, int32_t typmod)
{
    if (typmod < 0)
        return iv;
    const int range = (typmod >> 16) & 0x7fff;
    const int precision = typmod & 0xffff;
    if (range)
    {
        // The lowest field the range keeps: what is below it goes.
        if (!(range & (f_month | f_day | f_hour | f_minute | f_second)) && (range & f_year))
        {
            iv.months = iv.months / 12 * 12;
            iv.days = 0;
            iv.micros = 0;
        }
        else if (!(range & (f_day | f_hour | f_minute | f_second)) && (range & f_month))
        {
            iv.days = 0;
            iv.micros = 0;
        }
        else if (!(range & (f_hour | f_minute | f_second)) && (range & f_day))
            iv.micros = 0;
        else if (!(range & (f_minute | f_second)) && (range & f_hour))
            iv.micros = iv.micros / 3600000000LL * 3600000000LL;
        else if (!(range & f_second) && (range & f_minute))
            iv.micros = iv.micros / 60000000LL * 60000000LL;
    }
    if (precision != 0xffff && precision < 6)
        iv.micros = round_precision(iv.micros, precision);
    return iv;
}

int32_t interval_typmod(std::string_view fields, int32_t precision)
{
    const std::string f = lower(fields);
    int range = 0x7fff;
    if (f == "year") range = f_year;
    else if (f == "month") range = f_month;
    else if (f == "day") range = f_day;
    else if (f == "hour") range = f_hour;
    else if (f == "minute") range = f_minute;
    else if (f == "second") range = f_second;
    else if (f == "year to month") range = f_year | f_month;
    else if (f == "day to hour") range = f_day | f_hour;
    else if (f == "day to minute") range = f_day | f_hour | f_minute;
    else if (f == "day to second") range = f_day | f_hour | f_minute | f_second;
    else if (f == "hour to minute") range = f_hour | f_minute;
    else if (f == "hour to second") range = f_hour | f_minute | f_second;
    else if (f == "minute to second") range = f_minute | f_second;
    return (range << 16) | (precision < 0 ? 0xffff : precision);
}

bool parse_interval(std::string_view input, int32_t typmod, interval_v& out, db_error& e)
{
    const std::string quoted = "\"" + std::string(input) + "\"";
    const auto syntax = [&] {
        e = err("22007", "invalid input syntax for type interval: " + quoted);
        return false;
    };
    interval_v iv{0, 0, 0};
    std::string_view s = input;
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    if (const std::string l = lower(s); l == "infinity" || l == "+infinity" || l == "-infinity")
    {
        out = l[0] == '-' ? interval_neg_inf : interval_pos_inf;
        return true;
    }
    if (!s.empty() && (s[0] == 'P' || s[0] == 'p') && s.find(' ') == std::string_view::npos)
    {
        if (!iso8601(s, iv))
            return syntax();
        out = apply_interval_typmod(iv, typmod);
        return true;
    }
    std::vector<std::string> toks;
    for (size_t i = 0; i < s.size();)
    {
        if (std::isspace(static_cast<unsigned char>(s[i])) || s[i] == ',')
        {
            ++i;
            continue;
        }
        size_t j = i;
        if (std::isalpha(static_cast<unsigned char>(s[i])) || s[i] == '@')
        {
            if (s[i] == '@')
                ++j;
            while (j < s.size() && std::isalpha(static_cast<unsigned char>(s[j])))
                ++j;
        }
        else
        {
            if (s[j] == '+' || s[j] == '-')
                ++j;
            while (j < s.size() && (std::isdigit(static_cast<unsigned char>(s[j])) || s[j] == '.' || s[j] == ':' || s[j] == '-'))
                ++j;
        }
        if (j == i)
            return syntax();
        toks.emplace_back(s.substr(i, j - i));
        i = j;
    }
    if (toks.empty())
        return syntax();
    const int range = typmod >= 0 ? (typmod >> 16) & 0x7fff : 0;
    bool ago = false, any = false;
    int fmask = 0;
    const auto take = [&](int m) {
        if (fmask & m)
            return false;
        fmask |= m;
        return true;
    };
    for (size_t k = 0; k < toks.size(); ++k)
    {
        const std::string& t = toks[k];
        if (t == "@")
            continue;
        if (lower_eq(t, "ago"))
        {
            ago = true;
            continue;
        }
        if (std::isalpha(static_cast<unsigned char>(t[0])))
            return syntax();
        any = true;
        // h:m[:s]: a time, its sign for all of it.
        if (t.find(':') != std::string::npos)
        {
            std::string_view b = t;
            int sign = 1;
            if (b[0] == '-' || b[0] == '+')
            {
                sign = b[0] == '-' ? -1 : 1;
                b.remove_prefix(1);
            }
            fields f;
            if (!read_time(b, f) || !take(m_hour | m_minute | m_all_secs))
                return syntax();
            int64_t us = ((f.h * 60 + f.mi) * 60 + f.s) * usecs_per_sec + f.us;
            // MINUTE TO SECOND reads m:s.
            if (range == (f_minute | f_second) && std::count(b.begin(), b.end(), ':') == 1)
                us = (f.h * 60 + f.mi) * usecs_per_sec + f.us;
            iv.micros += sign * us;
            continue;
        }
        // y-m: SQL's year-month form.
        if (t.find('-', 1) != std::string::npos)
        {
            std::string_view b = t;
            int sign = 1;
            if (b[0] == '-' || b[0] == '+')
            {
                sign = b[0] == '-' ? -1 : 1;
                b.remove_prefix(1);
            }
            const size_t dash = b.find('-');
            if (!all_digits(b.substr(0, dash)) || !all_digits(b.substr(dash + 1)) || !take(m_year | m_month))
                return syntax();
            iv.months += sign * (std::stoi(std::string(b.substr(0, dash))) * 12 + std::stoi(std::string(b.substr(dash + 1))));
            continue;
        }
        char* end = nullptr;
        const double v = std::strtod(t.c_str(), &end);
        if (end != t.c_str() + t.size())
            return syntax();
        int place = 2, mask = m_second;
        double per = 1e6;
        if (k + 1 < toks.size() && std::isalpha(static_cast<unsigned char>(toks[k + 1][0])) && !lower_eq(toks[k + 1], "ago"))
        {
            if (!unit_of(toks[k + 1], place, per, mask))
                return syntax();
            ++k;
        }
        else if (k + 1 < toks.size() && toks[k + 1].find(':') != std::string::npos)
            place = 1, per = 1, mask = m_day;   // "3 4:05:06": days, then a time
        else if (range)
        {
            // A bare number is the range's lowest field: INTERVAL '1' DAY is a day.
            if (range & f_second) place = 2, per = 1e6, mask = m_second;
            else if (range & f_minute) place = 2, per = 6e7, mask = m_minute;
            else if (range & f_hour) place = 2, per = 3.6e9, mask = m_hour;
            else if (range & f_day) place = 1, per = 1, mask = m_day;
            else if (range & f_month) place = 0, per = 1, mask = m_month;
            else place = 0, per = 12, mask = m_year;
        }
        // Seconds with a fraction take the smaller second fields too.
        if (mask == m_second && v != std::trunc(v))
            mask = m_all_secs;
        if (!take(mask))
            return syntax();
        if (!add_unit(iv, v, place, per))
        {
            e = err("22015", "interval field value out of range: " + quoted);
            return false;
        }
    }
    if (!any)
        return syntax();
    if (ago)
        iv = interval_neg(iv);
    out = apply_interval_typmod(iv, typmod);
    return true;
}

// ── arithmetic ──────────────────────────────────────────────────────────────

interval_v interval_neg(const interval_v& a)
{
    if (const int inf = interval_infinite(a))
        return inf > 0 ? interval_neg_inf : interval_pos_inf;
    return interval_v{-a.micros, -a.days, -a.months};
}

interval_v interval_add(const interval_v& a, const interval_v& b)
{
    return interval_v{a.micros + b.micros, a.days + b.days, a.months + b.months};
}

bool interval_add(const interval_v& a, const interval_v& b, interval_v& out)
{
    const int ia = interval_infinite(a), ib = interval_infinite(b);
    if (ia || ib)
    {
        if (ia && ib && ia != ib)
            return false;
        out = (ia ? ia : ib) > 0 ? interval_pos_inf : interval_neg_inf;
        return true;
    }
    int64_t us = 0;
    int32_t d = 0, m = 0;
    if (__builtin_add_overflow(a.micros, b.micros, &us) || __builtin_add_overflow(a.days, b.days, &d) ||
        __builtin_add_overflow(a.months, b.months, &m))
        return false;
    out = interval_v{us, d, m};
    // A finite sum that lands on an infinity's fields is out of range too.
    return !interval_infinite(out);
}

int interval_compare(const interval_v& a, const interval_v& b)
{
    const auto span = [](const interval_v& x) {
        return static_cast<__int128>(x.months) * 30 * usecs_per_day + static_cast<__int128>(x.days) * usecs_per_day + x.micros;
    };
    const __int128 x = span(a), y = span(b);
    return x < y ? -1 : x > y ? 1 : 0;
}

bool interval_mul(const interval_v& a, double f, interval_v& out)
{
    if (std::isnan(f))
        return false;
    if (const int inf = interval_infinite(a))
    {
        if (f == 0)
            return false;
        out = (inf > 0) == (f > 0) ? interval_pos_inf : interval_neg_inf;
        return true;
    }
    if (std::isinf(f))
    {
        if (a.micros == 0 && a.days == 0 && a.months == 0)
            return false;
        const bool pos = (interval_compare(a, interval_v{0, 0, 0}) > 0) == (f > 0);
        out = pos ? interval_pos_inf : interval_neg_inf;
        return true;
    }
    // Postgres' interval_mul step by step: each field truncated, the months' remainder as days, what is left as
    // seconds, each rounded to the microsecond.
    const auto tsround = [](double x) { return std::rint(x * 1e6) / 1e6; };
    const double months = a.months * f, days = a.days * f;
    if (std::isnan(months) || std::fabs(months) > 2147483647.0 || std::fabs(days) > 2147483647.0)
        return false;
    int32_t rm = static_cast<int32_t>(months), rd = static_cast<int32_t>(days);
    const double month_remainder_days = tsround((a.months * f - rm) * 30);
    double sec_remainder = tsround((a.days * f - rd + month_remainder_days - static_cast<int>(month_remainder_days)) * 86400);
    if (std::fabs(sec_remainder) >= 86400)
    {
        rd += static_cast<int>(sec_remainder / 86400);
        sec_remainder -= static_cast<int>(sec_remainder / 86400) * 86400.0;
    }
    rd += static_cast<int32_t>(month_remainder_days);
    const double us = std::rint(a.micros * f + sec_remainder * 1e6);
    // FLOAT8_FITS_IN_INT64: from -2^63 up to but not including 2^63.
    if (std::isnan(us) || us < -9223372036854775808.0 || us >= 9223372036854775808.0)
        return false;
    out = interval_v{static_cast<int64_t>(us), rd, rm};
    return true;
}

interval_v justify_hours(interval_v iv)
{
    if (interval_infinite(iv))
        return iv;
    int64_t whole = iv.micros / usecs_per_day;
    iv.micros -= whole * usecs_per_day;
    iv.days += static_cast<int32_t>(whole);
    if (iv.days > 0 && iv.micros < 0)
    {
        iv.micros += usecs_per_day;
        --iv.days;
    }
    else if (iv.days < 0 && iv.micros > 0)
    {
        iv.micros -= usecs_per_day;
        ++iv.days;
    }
    return iv;
}

interval_v justify_interval(interval_v r)
{
    if (interval_infinite(r))
        return r;
    // As Postgres: days into months first where both signs agree, then the time's whole days, then the signs evened.
    if ((r.days > 0 && r.micros > 0) || (r.days < 0 && r.micros < 0))
    {
        const int32_t wm = r.days / 30;
        r.days -= wm * 30;
        r.months += wm;
    }
    const int64_t wd = r.micros / usecs_per_day;
    r.micros -= wd * usecs_per_day;
    r.days += static_cast<int32_t>(wd);
    const int32_t wm = r.days / 30;
    r.days -= wm * 30;
    r.months += wm;
    if (r.months > 0 && (r.days < 0 || (r.days == 0 && r.micros < 0)))
    {
        r.days += 30;
        --r.months;
    }
    else if (r.months < 0 && (r.days > 0 || (r.days == 0 && r.micros > 0)))
    {
        r.days -= 30;
        ++r.months;
    }
    if (r.days > 0 && r.micros < 0)
    {
        r.micros += usecs_per_day;
        --r.days;
    }
    else if (r.days < 0 && r.micros > 0)
    {
        r.micros -= usecs_per_day;
        ++r.days;
    }
    return r;
}

interval_v justify_days(interval_v iv)
{
    if (interval_infinite(iv))
        return iv;
    const int32_t whole = iv.days / 30;
    iv.days -= whole * 30;
    iv.months += whole;
    if (iv.months > 0 && iv.days < 0)
    {
        iv.days += 30;
        --iv.months;
    }
    else if (iv.months < 0 && iv.days > 0)
    {
        iv.days -= 30;
        ++iv.months;
    }
    return iv;
}

bool add_interval(int64_t ts, const interval_v& iv, const zone* tz, int64_t& out)
{
    const int inf = interval_infinite(iv);
    if (ts == ts_pos_inf || ts == ts_neg_inf)
    {
        // infinity plus -infinity has no answer.
        if (inf && (inf > 0) != (ts == ts_pos_inf))
            return false;
        out = ts;
        return true;
    }
    if (inf)
    {
        out = inf > 0 ? ts_pos_inf : ts_neg_inf;
        return true;
    }
    int64_t t = ts;
    const auto to_local = [&](int64_t u) -> int64_t {
        if (!tz)
            return u;
        return u + static_cast<int64_t>(utc_offset(*tz, floor_div(u, usecs_per_sec) + epoch_days_1970 * secs_per_day)) * usecs_per_sec;
    };
    const auto from_local = [&](int64_t l) -> int64_t {
        if (!tz)
            return l;
        const int64_t secs = floor_div(l, usecs_per_sec), frac = l - secs * usecs_per_sec;
        return (local_to_utc(*tz, secs + epoch_days_1970 * secs_per_day) - epoch_days_1970 * secs_per_day) * usecs_per_sec + frac;
    };
    if (iv.months != 0 || iv.days != 0)
    {
        int64_t local = to_local(t);
        const int64_t day = floor_div(local, usecs_per_day);
        const int64_t time = local - day * usecs_per_day;
        ymd v = ymd_of(day);
        if (iv.months)
        {
            int64_t m = v.y * 12 + (v.m - 1) + iv.months;
            v.y = floor_div(m, 12);
            v.m = static_cast<int>(m - v.y * 12) + 1;
            v.d = std::min(v.d, month_days(v.y, v.m));
        }
        local = (days_of(v.y, v.m, v.d) + iv.days) * usecs_per_day + time;
        t = from_local(local);
    }
    t += iv.micros;
    if (t < min_ts_us || t > max_ts_us)
        return false;
    out = t;
    return true;
}

interval_v subtract(int64_t a, int64_t b)
{
    if (a == ts_pos_inf || a == ts_neg_inf)
        return a == b ? interval_v{0, 0, 0} : a == ts_pos_inf ? interval_pos_inf : interval_neg_inf;
    if (b == ts_pos_inf || b == ts_neg_inf)
        return b == ts_pos_inf ? interval_neg_inf : interval_pos_inf;
    return justify_hours(interval_v{a - b, 0, 0});
}

interval_v age(int64_t a, int64_t b, const zone* tz)
{
    // With an infinite end the answer is infinite (Postgres 17), as subtract gives it.
    if (a == ts_pos_inf || a == ts_neg_inf || b == ts_pos_inf || b == ts_neg_inf)
        return subtract(a, b);
    // Postgres' timestamp_age: the fields of each, subtracted, then the negatives borrowed upward.
    const auto split = [&](int64_t u, ymd& d, int64_t& time) {
        int64_t l = u;
        if (tz)
            l += static_cast<int64_t>(utc_offset(*tz, floor_div(u, usecs_per_sec) + epoch_days_1970 * secs_per_day)) * usecs_per_sec;
        const int64_t day = floor_div(l, usecs_per_day);
        d = ymd_of(day);
        time = l - day * usecs_per_day;
    };
    ymd x, y;
    int64_t tx = 0, ty = 0;
    split(a, x, tx);
    split(b, y, ty);
    const bool neg = a < b;
    if (neg)
    {
        std::swap(x, y);
        std::swap(tx, ty);
    }
    int64_t us = tx - ty;
    int64_t days = x.d - y.d, months = x.m - y.m, years = x.y - y.y;
    if (us < 0)
    {
        us += usecs_per_day;
        --days;
    }
    while (days < 0)
    {
        // Postgres borrows the length of the earlier date's own month.
        days += month_days(y.y, y.m);
        --months;
    }
    while (months < 0)
    {
        months += 12;
        --years;
    }
    interval_v r{us, static_cast<int32_t>(days), static_cast<int32_t>(years * 12 + months)};
    return neg ? interval_neg(r) : r;
}

// A unit's name as Postgres' DecodeUnits and DecodeSpecial read it (its first ten letters, its abbreviations), in
// the one spelling this file tests; empty for a name Postgres does not know.
std::string unit_of(std::string_view field, bool special = true)
{
    std::string f = lower(field);
    if (f.size() > 10)
        f.resize(10);
    static const std::pair<const char*, const char*> names[] = {
        {"c", "century"}, {"cent", "century"}, {"centuries", "century"}, {"century", "century"},
        {"d", "day"}, {"day", "day"}, {"days", "day"},
        {"dec", "decade"}, {"decade", "decade"}, {"decades", "decade"}, {"decs", "decade"},
        {"h", "hour"}, {"hour", "hour"}, {"hours", "hour"}, {"hr", "hour"}, {"hrs", "hour"},
        {"m", "minute"}, {"min", "minute"}, {"mins", "minute"}, {"minute", "minute"}, {"minutes", "minute"}, {"mm", "minute"},
        {"microsecon", "microseconds"}, {"us", "microseconds"}, {"usec", "microseconds"}, {"useconds", "microseconds"},
        {"usecs", "microseconds"},
        {"mil", "millennium"}, {"millennia", "millennium"}, {"millennium", "millennium"}, {"mils", "millennium"},
        {"millisecon", "milliseconds"}, {"ms", "milliseconds"}, {"msec", "milliseconds"}, {"mseconds", "milliseconds"},
        {"msecs", "milliseconds"},
        {"mon", "month"}, {"mons", "month"}, {"month", "month"}, {"months", "month"},
        {"qtr", "quarter"}, {"quarter", "quarter"},
        {"s", "second"}, {"sec", "second"}, {"second", "second"}, {"seconds", "second"}, {"secs", "second"},
        {"timezone", "timezone"}, {"timezone_h", "timezone_hour"}, {"timezone_m", "timezone_minute"},
        {"w", "week"}, {"week", "week"}, {"weeks", "week"},
        {"y", "year"}, {"year", "year"}, {"years", "year"}, {"yr", "year"}, {"yrs", "year"},
        {"dow", "dow"}, {"doy", "doy"}, {"isodow", "isodow"}, {"isoyear", "isoyear"}, {"j", "julian"}, {"jd", "julian"},
        {"julian", "julian"}, {"epoch", "epoch"}};
    // DecodeSpecial's names, which date_trunc does not read.
    static const char* const special_only[] = {"dow", "doy", "isodow", "isoyear", "j", "jd", "julian", "epoch", "mm"};
    if (!special)
        for (const char* x : special_only)
            if (f == x)
                return {};
    for (const auto& [k, v] : names)
        if (f == k)
            return v;
    return {};
}

bool trunc_interval(std::string_view field, const interval_v& iv, interval_v& out, db_error& e)
{
    const std::string f = unit_of(field, false);
    if (f.empty())
    {
        e = err("22023", "unit \"" + lower(field) + "\" not recognized for type interval");
        return false;
    }
    static const char* const order[] = {"millennium", "century", "decade", "year", "quarter", "month", "day", "hour",
                                        "minute", "second", "milliseconds", "microseconds"};
    int at = -1;
    for (int i = 0; i < 12; ++i)
        if (f == order[i])
            at = i;
    if (at < 0)
    {
        e = err("0A000", "unit \"" + lower(field) + "\" not supported for type interval");
        return false;
    }
    if (interval_infinite(iv))
        return out = iv, true;
    // Postgres' interval2itm, its fields cleared from the unit down, and itm2interval; C's division throughout.
    int64_t year = iv.months / 12, mon = iv.months % 12, mday = iv.days;
    int64_t hour = iv.micros / 3600000000LL, rest = iv.micros % 3600000000LL;
    int64_t min = rest / 60000000LL, sec = rest % 60000000LL / 1000000, usec = rest % 1000000;
    if (at <= 0) year = year / 1000 * 1000;
    if (at <= 1) year = year / 100 * 100;
    if (at <= 2) year = year / 10 * 10;
    if (at <= 3) mon = 0;
    if (at <= 4) mon = 3 * (mon / 3);
    if (at <= 5) mday = 0;
    if (at <= 6) hour = 0;
    if (at <= 7) min = 0;
    if (at <= 8) sec = 0;
    if (at <= 9) usec = 0;
    if (at == 10) usec = usec / 1000 * 1000;
    out = interval_v{hour * 3600000000LL + min * 60000000LL + sec * 1000000 + usec, static_cast<int32_t>(mday),
                     static_cast<int32_t>(year * 12 + mon)};
    return true;
}

bool trunc(std::string_view field, int64_t ts, const zone* tz, int64_t& out, db_error& e)
{
    if (ts == ts_pos_inf || ts == ts_neg_inf)
    {
        out = ts;
        return true;
    }
    const std::string f = unit_of(field, false);
    int64_t l = ts;
    if (tz)
        l += static_cast<int64_t>(utc_offset(*tz, floor_div(ts, usecs_per_sec) + epoch_days_1970 * secs_per_day)) * usecs_per_sec;
    const int64_t day = floor_div(l, usecs_per_day);
    int64_t time = l - day * usecs_per_day;
    ymd v = ymd_of(day);
    int64_t r = 0;
    if (f == "microseconds")
        r = l;
    else if (f == "milliseconds")
        r = floor_div(l, 1000) * 1000;
    else if (f == "second")
        r = floor_div(l, usecs_per_sec) * usecs_per_sec;
    else if (f == "minute")
        r = floor_div(l, 60000000LL) * 60000000LL;
    else if (f == "hour")
        r = floor_div(l, 3600000000LL) * 3600000000LL;
    else if (f == "day")
        r = day * usecs_per_day;
    else if (f == "week")
    {
        // Monday of the ISO week.
        const int64_t wd = ((day + 5) % 7 + 7) % 7;   // 2000-01-01 was a Saturday: Monday is 0
        r = (day - wd) * usecs_per_day;
    }
    else if (f == "month")
        r = days_of(v.y, v.m, 1) * usecs_per_day;
    else if (f == "quarter")
        r = days_of(v.y, (v.m - 1) / 3 * 3 + 1, 1) * usecs_per_day;
    else if (f == "year")
        r = days_of(v.y, 1, 1) * usecs_per_day;
    else if (f == "decade")
        r = days_of(floor_div(v.y, 10) * 10, 1, 1) * usecs_per_day;
    else if (f == "century")
        r = days_of(v.y > 0 ? (v.y - 1) / 100 * 100 + 1 : -((-v.y) / 100 * 100) - 99, 1, 1) * usecs_per_day;
    else if (f == "millennium")
        r = days_of(v.y > 0 ? (v.y - 1) / 1000 * 1000 + 1 : -((-v.y) / 1000 * 1000) - 999, 1, 1) * usecs_per_day;
    else
    {
        e = err(f.empty() ? "22023" : "0A000", "unit \"" + lower(field) + (f.empty() ? "\" not recognized for type " : "\" not supported for type ") +
                             (tz ? "timestamp with time zone" : "timestamp without time zone"));
        return false;
    }
    (void)time;
    // Below a day the value keeps its own offset, as Postgres' timestamptz_trunc does not redo the zone there.
    if (tz && (f == "hour" || f == "minute" || f == "second" || f == "milliseconds" || f == "microseconds"))
        r -= l - ts;
    else if (tz)
    {
        const int64_t secs = floor_div(r, usecs_per_sec), frac = r - secs * usecs_per_sec;
        r = (local_to_utc(*tz, secs + epoch_days_1970 * secs_per_day) - epoch_days_1970 * secs_per_day) * usecs_per_sec + frac;
    }
    out = r;
    return true;
}

namespace
{

// A value with `scale` digits after the point, as numeric's text: 12.500000 from 12500000 at scale 6.
std::string scaled(int64_t v, int scale)
{
    const bool neg = v < 0;
    std::string d = neg ? std::to_string(static_cast<unsigned long long>(-(v + 1)) + 1) : std::to_string(v);
    if (scale > 0)
    {
        if (static_cast<int>(d.size()) <= scale)
            d.insert(0, static_cast<size_t>(scale) + 1 - d.size(), '0');
        d.insert(d.size() - static_cast<size_t>(scale), 1, '.');
    }
    return neg ? "-" + d : d;
}

}   // namespace

bool extract(std::string_view field, what w, int64_t v, const zone* tz, std::string& out, db_error& e)
{
    const std::string f = unit_of(field);
    const char* type_name = w == what::date ? "date" : w == what::time ? "time without time zone"
                          : w == what::timestamp ? "timestamp without time zone" : "timestamp with time zone";
    if (f.empty())
    {
        e = err("22023", "unit \"" + lower(field) + "\" not recognized for type " + type_name);
        return false;
    }
    const bool inf = w == what::date ? (v == date_pos_inf || v == date_neg_inf)
                   : w != what::time && (v == ts_pos_inf || v == ts_neg_inf);
    if (inf)
    {
        // Postgres' NonFiniteTimestampTzPart: the growing units are infinite, the cyclic ones NULL (empty here).
        static const char* const growing[] = {"year", "decade", "century", "millennium", "julian", "isoyear", "epoch"};
        static const char* const cyclic[] = {"microseconds", "milliseconds", "second", "minute", "hour", "day", "month",
                                             "quarter", "week", "dow", "isodow", "doy", "timezone", "timezone_hour",
                                             "timezone_minute"};
        const bool neg = v == date_neg_inf || v == ts_neg_inf;
        for (const char* g : growing)
            if (f == g)
                return out = neg ? "-Infinity" : "Infinity", true;
        for (const char* c : cyclic)
            if (f == c && (w != what::date || (f != "microseconds" && f != "milliseconds" && f != "second" &&
                                               f != "minute" && f != "hour" && f.rfind("timezone", 0) != 0)))
                return out.clear(), true;
        e = err("0A000", "unit \"" + lower(field) + "\" not supported for type " + type_name);
        return false;
    }
    int64_t l = v, day = 0, time = 0;
    if (w == what::date)
        day = v;
    else if (w == what::time)
        time = v;
    else
    {
        if (w == what::timestamptz && tz)
            l += static_cast<int64_t>(utc_offset(*tz, floor_div(v, usecs_per_sec) + epoch_days_1970 * secs_per_day)) * usecs_per_sec;
        day = floor_div(l, usecs_per_day);
        time = l - day * usecs_per_day;
    }
    const ymd d = ymd_of(day);
    const bool has_date = w != what::time, has_time = w != what::date;
    const auto bad = [&] {
        e = err("0A000", "unit \"" + std::string(field) + "\" not supported for type " +
                             (w == what::date ? "date" : w == what::time ? "time without time zone"
                                                  : w == what::timestamp ? "timestamp without time zone"
                                                                         : "timestamp with time zone"));
        return false;
    };
    if (f == "epoch")
    {
        if (w == what::date)
            out = scaled(day * secs_per_day + epoch_days_1970 * secs_per_day, 0);
        else if (w == what::time)
            out = scaled(time, 6);
        else
            out = scaled(v + epoch_days_1970 * usecs_per_day, 6);
        return true;
    }
    if (has_time && (f == "microseconds" || f == "milliseconds" || f == "second" || f == "minute" || f == "hour"))
    {
        const int64_t sec_us = time % 60000000LL;
        if (f == "microseconds")
            out = std::to_string(sec_us);
        else if (f == "milliseconds")
            out = scaled(sec_us, 3);
        else if (f == "second")
            out = scaled(sec_us, 6);
        else if (f == "minute")
            out = std::to_string(time / 60000000LL % 60);
        else
            out = std::to_string(time / 3600000000LL);
        return true;
    }
    if (!has_date)
        return bad();
    if (!has_time && (f == "microseconds" || f == "milliseconds" || f == "second" || f == "minute" || f == "hour" ||
                      f == "timezone" || f == "timezone_hour" || f == "timezone_minute"))
        return bad();
    if (f == "day")
        out = std::to_string(d.d);
    else if (f == "month")
        out = std::to_string(d.m);
    else if (f == "year")
        out = std::to_string(d.y > 0 ? d.y : d.y - 1);
    else if (f == "quarter")
        out = std::to_string((d.m - 1) / 3 + 1);
    else if (f == "dow")
        out = std::to_string(((day + 6) % 7 + 7) % 7);   // Sunday 0: 2000-01-01 was a Saturday
    else if (f == "isodow")
    {
        const int64_t dow = ((day + 6) % 7 + 7) % 7;
        out = std::to_string(dow == 0 ? 7 : dow);
    }
    else if (f == "doy")
        out = std::to_string(day - days_of(d.y, 1, 1) + 1);
    else if (f == "decade")
        out = std::to_string(floor_div(d.y, 10));
    else if (f == "century")
        out = std::to_string(d.y > 0 ? (d.y + 99) / 100 : -((99 - (d.y - 1)) / 100));
    else if (f == "millennium")
        out = std::to_string(d.y > 0 ? (d.y + 999) / 1000 : -((999 - (d.y - 1)) / 1000));
    else if (f == "week" || f == "isoyear")
    {
        // ISO 8601: the week with the year's first Thursday is week 1.
        const auto iso = [&](int64_t dd, int64_t& year) {
            const int64_t wd = ((dd + 5) % 7 + 7) % 7;   // Monday 0
            const int64_t thursday = dd - wd + 3;
            year = ymd_of(thursday).y;
            return (thursday - days_of(year, 1, 1)) / 7 + 1;
        };
        int64_t year = 0;
        const int64_t week = iso(day, year);
        out = std::to_string(f == "week" ? week : year);
    }
    else if (f == "julian")
    {
        // Postgres: the Julian day plus the time's share of the day, divided with numeric's division scale.
        if (!has_time)
            out = std::to_string(day + 2451545);
        else
        {
            numeric part;
            numeric::div(numeric::from_int(time), numeric::from_int(usecs_per_day), part);
            out = numeric::add(numeric::from_int(day + 2451545), part).text();
        }
    }
    else if (f == "timezone" || f == "timezone_hour" || f == "timezone_minute")
    {
        if (w != what::timestamptz)
            return bad();
        const int32_t off = tz ? utc_offset(*tz, floor_div(v, usecs_per_sec) + epoch_days_1970 * secs_per_day) : 0;
        out = std::to_string(f == "timezone" ? off : f == "timezone_hour" ? off / 3600 : off / 60 % 60);
    }
    else
    {
        e = err("0A000", "unit \"" + lower(field) + "\" not supported for type " +
                             (w == what::date ? "date" : w == what::time ? "time without time zone"
                                                  : w == what::timestamp ? "timestamp without time zone"
                                                                         : "timestamp with time zone"));
        return false;
    }
    return true;
}

bool extract_interval(std::string_view field, const interval_v& iv, std::string& out, db_error& e)
{
    const std::string f = unit_of(field);
    if (f.empty())
    {
        e = err("22023", "unit \"" + lower(field) + "\" not recognized for type interval");
        return false;
    }
    if (const int inf = interval_infinite(iv))
    {
        // Postgres' NonFiniteIntervalPart.
        for (const char* g : {"hour", "day", "year", "decade", "century", "millennium", "epoch"})
            if (f == g)
                return out = inf < 0 ? "-Infinity" : "Infinity", true;
        for (const char* c : {"microseconds", "milliseconds", "second", "minute", "week", "month", "quarter"})
            if (f == c)
                return out.clear(), true;
        e = err("0A000", "unit \"" + lower(field) + "\" not supported for type interval");
        return false;
    }
    if (f == "epoch")
    {
        // Postgres: years as 365.25 days, months as 30 days.
        const __int128 secs = static_cast<__int128>(iv.months / 12) * 31557600LL * usecs_per_sec +
                              static_cast<__int128>(iv.months % 12) * 30 * usecs_per_day +
                              static_cast<__int128>(iv.days) * usecs_per_day + iv.micros;
        out = scaled(static_cast<int64_t>(secs), 6);
        return true;
    }
    const int64_t sec_us = iv.micros % 60000000LL;
    if (f == "microseconds")
        out = std::to_string(sec_us);
    else if (f == "milliseconds")
        out = scaled(sec_us, 3);
    else if (f == "second")
        out = scaled(sec_us, 6);
    else if (f == "minute")
        out = std::to_string(iv.micros / 60000000LL % 60);
    else if (f == "hour")
        out = std::to_string(iv.micros / 3600000000LL);
    else if (f == "day")
        out = std::to_string(iv.days);
    else if (f == "month")
        out = std::to_string(iv.months % 12);
    else if (f == "quarter")
        out = std::to_string(iv.months / 12 >= 0 ? (iv.months % 12) / 3 + 1 : -((-(iv.months % 12)) / 3 + 1));
    else if (f == "year")
        out = std::to_string(iv.months / 12);
    else if (f == "decade")
        out = std::to_string(iv.months / 120);
    else if (f == "century")
        out = std::to_string(iv.months / 1200);
    else if (f == "millennium")
        out = std::to_string(iv.months / 12000);
    else if (f == "week")
        out = std::to_string(iv.days / 7);
    else if (f == "dow" || f == "isodow" || f == "doy" || f == "isoyear" || f == "julian" || f == "timezone" ||
             f == "timezone_hour" || f == "timezone_minute")
    {
        e = err("0A000", "unit \"" + std::string(field) + "\" not supported for type interval");
        return false;
    }
    else
    {
        e = err("0A000", "unit \"" + lower(field) + "\" not supported for type interval");
        return false;
    }
    return true;
}

}   // namespace socketley::sql::db::dt
