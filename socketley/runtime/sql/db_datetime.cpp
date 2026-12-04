#include "db_datetime.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>
#include <cstdlib>
#include <climits>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>

#include "../../shared/util/civil_time.h"
#include "db_numeric.h"
#include "db_tzabbrev.h"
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
        // tzcode's bounds: hours to 167 (a week), minutes to 59, seconds to 60.
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
            if ((part[k] = part[k] * 10 + (s[i++] - '0')) > (k == 0 ? 167 : k == 1 ? 59 : 60))
                return false;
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
        // pg_tzset finds a name in any case (america/new_york), one part of the path at a time.
        std::string path = "/usr/share/zoneinfo";
        size_t at = 0;
        bool found = true;
        while (found && at <= name.size())
        {
            const size_t slash = std::min(name.find('/', at), name.size());
            const std::string part = name.substr(at, slash - at);
            found = false;
            std::error_code ec;
            for (const auto& d : std::filesystem::directory_iterator(path, ec))
            {
                const std::string n = d.path().filename().string();
                if (n.size() == part.size() &&
                    std::equal(n.begin(), n.end(), part.begin(), [](char a, char b) {
                        return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                    }))
                {
                    path += "/" + n;
                    found = true;
                    break;
                }
            }
            at = slash + 1;
        }
        if (found)
            f.open(path, std::ios::binary);
        if (!found || !f)
        {
            g_zones[name] = nullptr;
            return nullptr;
        }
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

bool abbrev_offset(const zone& z, std::string_view abbr, int64_t utc_secs, int32_t& east, bool* dst)
{
    if (!z.rules)
        return false;
    const tz_rules& r = *z.rules;
    const std::string low = lower(abbr);
    const auto same = [&](const std::string& a) { return a.size() == low.size() && lower_eq(a, low); };
    // The latest transition at or before t into a type of this name, else the earliest after it.
    const tz_rules::type* best = nullptr;
    int64_t best_at = 0;
    bool after = false;
    for (size_t k = 0; k < r.at.size(); ++k)
    {
        const auto& ty = r.types[r.to[k]];
        if (!same(ty.abbr))
            continue;
        if (r.at[k] <= utc_secs ? (!best || after || r.at[k] > best_at) : (!best || (after && r.at[k] < best_at)))
        {
            after = r.at[k] > utc_secs;
            best = &ty;
            best_at = r.at[k];
        }
    }
    if (!best)
        for (const auto& ty : r.types)
            if (same(ty.abbr))
                best = &ty;
    if (!best)
        return false;
    east = best->offset;
    if (dst)
        *dst = best->dst;
    return true;
}

// ── input ───────────────────────────────────────────────────────────────────
// Postgres 18's datetime.c, ported: ParseDateTime cuts the text into fields, DecodeDateTime and DecodeTimeOnly read
// them with the date order of DateStyle, the zone abbreviations of the session's zone and of the Default table, and
// zone names of the tzdata; the input functions of date.c and timestamp.c then check the range.

namespace
{

// datetime.h's token types and field kinds.
enum : int
{
    RESERV = 0, MONTH = 1, YEAR = 2, DAY = 3, JULIAN = 4, TZ = 5, DTZ = 6, DYNTZ = 7, IGNORE_DTF = 8, AMPM = 9,
    HOUR = 10, MINUTE = 11, SECOND = 12, MILLISECOND = 13, MICROSECOND = 14, DOY = 15, DOW = 16, UNITS = 17,
    ADBC = 18, ISOTIME = 23, DTZMOD = 28, UNKNOWN_FIELD = 31
};
enum : int
{
    DTK_NUMBER = 0, DTK_STRING = 1, DTK_DATE = 2, DTK_TIME = 3, DTK_TZ = 4, DTK_SPECIAL = 6, DTK_EARLY = 9,
    DTK_LATE = 10, DTK_EPOCH = 11, DTK_NOW = 12, DTK_YESTERDAY = 13, DTK_TODAY = 14, DTK_TOMORROW = 15,
    DTK_ZULU = 16, DTK_SECOND = 18, DTK_MINUTE = 19, DTK_HOUR = 20, DTK_DAY = 21, DTK_MONTH = 23, DTK_YEAR = 25,
    DTK_JULIAN = 31, DTK_DOW = 32, DTK_DOY = 33, DTK_ISOYEAR = 36, DTK_ISODOW = 37
};
enum : int { AM = 0, PM = 1, HR24 = 2, AD = 0, BC = 1 };
enum : int
{
    DTERR_BAD_FORMAT = -1, DTERR_FIELD_OVERFLOW = -2, DTERR_MD_FIELD_OVERFLOW = -3, DTERR_TZDISP_OVERFLOW = -5,
    DTERR_BAD_TIMEZONE = -6, DTERR_BAD_ZONE_ABBREV = -7
};

constexpr int dtk_m(int t) { return 1 << t; }
constexpr int DATE_M = dtk_m(YEAR) | dtk_m(MONTH) | dtk_m(DAY);
constexpr int TIME_M = dtk_m(HOUR) | dtk_m(MINUTE) | dtk_m(SECOND) | dtk_m(MILLISECOND) | dtk_m(MICROSECOND);
constexpr size_t max_date_fields = 25, max_date_len = 128, tok_max_len = 10;
constexpr int max_tzdisp_hour = 15;
constexpr int64_t julian_epoch = 2451545;   // POSTGRES_EPOCH_JDATE

struct token
{
    const char* name;
    int type, value;
};

// datetktbl, as Postgres sorts it.
constexpr token date_tokens[] = {
    {"+infinity", RESERV, DTK_LATE}, {"-infinity", RESERV, DTK_EARLY}, {"ad", ADBC, AD}, {"allballs", RESERV, DTK_ZULU},
    {"am", AMPM, AM}, {"apr", MONTH, 4}, {"april", MONTH, 4}, {"at", IGNORE_DTF, 0}, {"aug", MONTH, 8},
    {"august", MONTH, 8}, {"bc", ADBC, BC}, {"d", UNITS, DTK_DAY}, {"dec", MONTH, 12}, {"december", MONTH, 12},
    {"dow", UNITS, DTK_DOW}, {"doy", UNITS, DTK_DOY}, {"dst", DTZMOD, 3600}, {"epoch", RESERV, DTK_EPOCH},
    {"feb", MONTH, 2}, {"february", MONTH, 2}, {"fri", DOW, 5}, {"friday", DOW, 5}, {"h", UNITS, DTK_HOUR},
    {"infinity", RESERV, DTK_LATE}, {"isodow", UNITS, DTK_ISODOW}, {"isoyear", UNITS, DTK_ISOYEAR},
    {"j", UNITS, DTK_JULIAN}, {"jan", MONTH, 1}, {"january", MONTH, 1}, {"jd", UNITS, DTK_JULIAN}, {"jul", MONTH, 7},
    {"julian", UNITS, DTK_JULIAN}, {"july", MONTH, 7}, {"jun", MONTH, 6}, {"june", MONTH, 6}, {"m", UNITS, DTK_MONTH},
    {"mar", MONTH, 3}, {"march", MONTH, 3}, {"may", MONTH, 5}, {"mm", UNITS, DTK_MINUTE}, {"mon", DOW, 1},
    {"monday", DOW, 1}, {"nov", MONTH, 11}, {"november", MONTH, 11}, {"now", RESERV, DTK_NOW}, {"oct", MONTH, 10},
    {"october", MONTH, 10}, {"on", IGNORE_DTF, 0}, {"pm", AMPM, PM}, {"s", UNITS, DTK_SECOND}, {"sat", DOW, 6},
    {"saturday", DOW, 6}, {"sep", MONTH, 9}, {"sept", MONTH, 9}, {"september", MONTH, 9}, {"sun", DOW, 0},
    {"sunday", DOW, 0}, {"t", ISOTIME, DTK_TIME}, {"thu", DOW, 4}, {"thur", DOW, 4}, {"thurs", DOW, 4},
    {"thursday", DOW, 4}, {"today", RESERV, DTK_TODAY}, {"tomorrow", RESERV, DTK_TOMORROW}, {"tue", DOW, 2},
    {"tues", DOW, 2}, {"tuesday", DOW, 2}, {"wed", DOW, 3}, {"wednesday", DOW, 3}, {"weds", DOW, 3},
    {"y", UNITS, DTK_YEAR}, {"yesterday", RESERV, DTK_YESTERDAY},
};

// datebsearch: keys compared on their first TOKMAXLEN characters.
const token* date_token(std::string_view key)
{
    const std::string_view k = key.substr(0, tok_max_len);
    for (const token& t : date_tokens)
        if (std::string_view(t.name).substr(0, tok_max_len) == k)
            return &t;
    return nullptr;
}

struct tm_fields
{
    int64_t year{0};
    int mon{0}, mday{0}, hour{0}, min{0}, sec{0}, yday{0}, wday{0}, isdst{-1};
};

struct decode_context
{
    const zone* session{nullptr};   // TimeZone, DateStyle's order
    int64_t now_us{0};
    date_order order() const { return session ? session->order : date_order::mdy; }
    std::string bad_zone;            // DTERR_BAD_TIMEZONE's name
    std::string bad_abbrev;          // DTERR_BAD_ZONE_ABBREV's abbreviation
    std::vector<zone> zones;         // the zones fields named, kept while decoding
};

bool is_digit(char c) { return std::isdigit(static_cast<unsigned char>(c)); }
bool is_alpha(char c) { return std::isalpha(static_cast<unsigned char>(c)); }
bool is_alnum(char c) { return std::isalnum(static_cast<unsigned char>(c)); }
char to_lower(char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); }

// strtoint: a signed integer from `p`, `end` past it; false past int32 (ERANGE).
bool str_to_int(const std::string& s, size_t p, int& out, size_t& end)
{
    const char* b = s.c_str() + p;
    char* e = nullptr;
    errno = 0;
    const long long v = std::strtoll(b, &e, 10);
    end = p + static_cast<size_t>(e - b);
    if (errno == ERANGE || v > INT32_MAX || v < INT32_MIN)
        return false;
    out = static_cast<int>(v);
    return true;
}

int64_t date2j(int64_t y, int m, int d) { return days_of(y, m, d) + julian_epoch; }

void j2date(int64_t jd, tm_fields& tm)
{
    const ymd v = ymd_of(jd - julian_epoch);
    tm.year = v.y;
    tm.mon = v.m;
    tm.mday = v.d;
}

bool valid_julian(int64_t y, int m) { return (y > -4713 || (y == -4713 && m >= 11)) && y < 5874898; }

bool time_overflows(int h, int m, int s, int64_t fsec)
{
    if (h < 0 || h > 24 || m < 0 || m >= 60 || s < 0 || s > 60 || fsec < 0 || fsec > usecs_per_sec)
        return true;
    return ((static_cast<int64_t>(h) * 60 + m) * 60 + s) * usecs_per_sec + fsec > usecs_per_day;
}

// ParseFraction and ParseFractionalSecond: ".ddd" to a fraction, digits only.
int parse_fraction(const std::string& s, double& frac)
{
    if (s.size() == 1)
        return frac = 0, 0;
    if (s.find_first_not_of("0123456789", 1) != std::string::npos)
        return DTERR_BAD_FORMAT;
    frac = std::strtod(s.c_str(), nullptr);
    return 0;
}

int parse_fractional_second(const std::string& s, int64_t& fsec)
{
    double f = 0;
    if (const int r = parse_fraction(s, f))
        return r;
    fsec = static_cast<int64_t>(std::rint(f * 1000000));
    return 0;
}

// The local time of the session's zone now, as GetCurrentDateTime and GetCurrentTimeUsec give it.
void current_tm(const decode_context& cx, tm_fields& tm, int64_t* fsec, int* tzp)
{
    const int32_t off = cx.session ? utc_offset(*cx.session, floor_div(cx.now_us, usecs_per_sec) +
                                                                  epoch_days_1970 * secs_per_day)
                                   : 0;
    const int64_t local = cx.now_us + static_cast<int64_t>(off) * usecs_per_sec;
    const int64_t day = floor_div(local, usecs_per_day);
    const int64_t t = local - day * usecs_per_day;
    j2date(day + julian_epoch, tm);
    tm.hour = static_cast<int>(t / 3600000000LL);
    tm.min = static_cast<int>(t / 60000000LL % 60);
    tm.sec = static_cast<int>(t / usecs_per_sec % 60);
    if (fsec)
        *fsec = t % usecs_per_sec;
    if (tzp)
        *tzp = -off;
}

// ParseDateTime: fields of digits and their separators (dates, times, numbers), words lower-cased (months, zones,
// specials), signed offsets; false for text Postgres cannot cut.
int parse_fields(std::string_view s, std::vector<std::string>& field, std::vector<int>& ftype)
{
    size_t used = 0, i = 0;
    // The work buffer Postgres cuts into: every field and its terminator within MAXDATELEN + MAXDATEFIELDS.
    const auto room = [&](const std::string& f) { return used + f.size() < max_date_len + max_date_fields; };
    while (i < s.size())
    {
        if (std::isspace(static_cast<unsigned char>(s[i])))
        {
            ++i;
            continue;
        }
        if (field.size() >= max_date_fields)
            return DTERR_BAD_FORMAT;
        std::string f;
        int type = DTK_NUMBER;
        const char c = s[i];
        if (is_digit(c))
        {
            while (i < s.size() && is_digit(s[i]))
                f += s[i++];
            if (i < s.size() && s[i] == ':')
            {
                type = DTK_TIME;
                f += s[i++];
                while (i < s.size() && (is_digit(s[i]) || s[i] == ':' || s[i] == '.'))
                    f += s[i++];
            }
            else if (i < s.size() && (s[i] == '-' || s[i] == '/' || s[i] == '.'))
            {
                const char delim = s[i];
                f += s[i++];
                if (i < s.size() && is_digit(s[i]))
                {
                    type = delim == '.' ? DTK_NUMBER : DTK_DATE;
                    while (i < s.size() && is_digit(s[i]))
                        f += s[i++];
                    if (i < s.size() && s[i] == delim)
                    {
                        type = DTK_DATE;
                        f += s[i++];
                        while (i < s.size() && (is_digit(s[i]) || s[i] == delim))
                            f += s[i++];
                    }
                }
                else
                {
                    type = DTK_DATE;
                    while (i < s.size() && (is_alnum(s[i]) || s[i] == delim))
                        f += to_lower(s[i++]);
                }
            }
        }
        else if (c == '.')
        {
            f += s[i++];
            while (i < s.size() && is_digit(s[i]))
                f += s[i++];
        }
        else if (is_alpha(c))
        {
            type = DTK_STRING;
            while (i < s.size() && is_alpha(s[i]))
                f += to_lower(s[i++]);
            // A date with embedded separators, or a zone name with '/', '+', '-', '_' or ':' in it.
            bool is_date = false;
            if (i < s.size() && (s[i] == '-' || s[i] == '/' || s[i] == '.'))
                is_date = true;
            else if (i < s.size() && (s[i] == '+' || is_digit(s[i])))
                is_date = date_token(f) == nullptr;
            if (is_date)
            {
                type = DTK_DATE;
                do
                    f += to_lower(s[i++]);
                while (i < s.size() && (s[i] == '+' || s[i] == '-' || s[i] == '/' || s[i] == '_' || s[i] == '.' ||
                                        s[i] == ':' || is_alnum(s[i])));
            }
        }
        else if (c == '+' || c == '-')
        {
            f += s[i++];
            while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])))
                ++i;
            if (i < s.size() && is_digit(s[i]))
            {
                type = DTK_TZ;
                f += s[i++];
                while (i < s.size() && (is_digit(s[i]) || s[i] == ':' || s[i] == '.' || s[i] == '-'))
                    f += s[i++];
            }
            else if (i < s.size() && is_alpha(s[i]))
            {
                type = DTK_SPECIAL;
                while (i < s.size() && is_alpha(s[i]))
                    f += to_lower(s[i++]);
            }
            else
                return DTERR_BAD_FORMAT;
        }
        else if (std::ispunct(static_cast<unsigned char>(c)))
        {
            ++i;
            continue;
        }
        else
            return DTERR_BAD_FORMAT;
        if (!room(f))
            return DTERR_BAD_FORMAT;
        used += f.size() + 1;
        field.push_back(std::move(f));
        ftype.push_back(type);
    }
    return 0;
}

// DecodeTimezone: +hh, +hhmm, +hh:mm[:ss]; *tzp seconds west of UTC.
int decode_timezone(std::string_view str, int& tzp)
{
    if (str.empty() || (str[0] != '+' && str[0] != '-'))
        return DTERR_BAD_FORMAT;
    const std::string s(str);
    int hr = 0, min = 0, sec = 0;
    size_t cp = 0;
    if (!str_to_int(s, 1, hr, cp))
        return DTERR_TZDISP_OVERFLOW;
    if (cp < s.size() && s[cp] == ':')
    {
        if (!str_to_int(s, cp + 1, min, cp))
            return DTERR_TZDISP_OVERFLOW;
        if (cp < s.size() && s[cp] == ':' && !str_to_int(s, cp + 1, sec, cp))
            return DTERR_TZDISP_OVERFLOW;
    }
    else if (cp == s.size() && s.size() > 3)
    {
        min = hr % 100;
        hr = hr / 100;
    }
    if (hr < 0 || hr > max_tzdisp_hour || min < 0 || min >= 60 || sec < 0 || sec >= 60)
        return DTERR_TZDISP_OVERFLOW;
    int tz = (hr * 60 + min) * 60 + sec;
    if (s[0] == '-')
        tz = -tz;
    tzp = -tz;
    if (cp != s.size())
        return DTERR_BAD_FORMAT;
    return 0;
}

// The uses of an abbreviation in a zone's rules: whether one offset and DST flag answer every one.
bool zone_abbrev(const zone& z, std::string_view lowtoken, bool& fixed, int32_t& offset, bool& dst)
{
    if (!z.rules)
        return false;
    bool found = false;
    fixed = true;
    for (const auto& ty : z.rules->types)
        if (ty.abbr.size() == lowtoken.size() && lower_eq(ty.abbr, lowtoken))
        {
            if (found && (ty.offset != offset || ty.dst != dst))
                fixed = false;
            offset = ty.offset;
            dst = ty.dst;
            found = true;
        }
    return found;
}

// DecodeTimezoneAbbrev: the session zone's own abbreviations first, then the Default table; `offset` east of UTC.
int decode_abbrev(decode_context& cx, const std::string& lowtoken, int& type, int32_t& offset, const zone*& tz)
{
    tz = nullptr;
    offset = 0;
    bool fixed = false, dst = false;
    if (cx.session && zone_abbrev(*cx.session, lowtoken, fixed, offset, dst))
    {
        type = fixed ? (dst ? DTZ : TZ) : DYNTZ;
        if (!fixed)
            tz = cx.session;
        return 0;
    }
    const std::string_view k = std::string_view(lowtoken).substr(0, tok_max_len);
    for (const tz_abbrev& a : tz_abbrevs)
        if (std::string_view(a.name).substr(0, tok_max_len) == k)
        {
            if (a.kind == abbrev_kind::dyntz)
            {
                zone z;
                if (!load_zone(a.zone, z))
                {
                    cx.bad_zone = a.zone;
                    cx.bad_abbrev = lowtoken;
                    return DTERR_BAD_ZONE_ABBREV;
                }
                cx.zones.push_back(std::move(z));
                type = DYNTZ;
                tz = &cx.zones.back();
                return 0;
            }
            type = a.kind == abbrev_kind::dtz ? DTZ : TZ;
            offset = a.offset;
            return 0;
        }
    type = UNKNOWN_FIELD;
    return 0;
}

int decode_special(const std::string& lowtoken, int& val)
{
    const token* t = date_token(lowtoken);
    if (!t)
        return val = 0, UNKNOWN_FIELD;
    val = t->value;
    return t->type;
}

// pg_tzset: a zone of the tzdata by name, any case.
const zone* named_zone(decode_context& cx, const std::string& name)
{
    zone z;
    if (!load_zone(name, z))
        return nullptr;
    cx.zones.push_back(std::move(z));
    return &cx.zones.back();
}

// DetermineTimeZoneOffset: the local time read in `z`, seconds west of UTC; isdst set.
int determine_offset(tm_fields& tm, const zone& z, int64_t* t_out = nullptr)
{
    if (!valid_julian(tm.year, tm.mon))
    {
        tm.isdst = 0;
        if (t_out)
            *t_out = 0;
        return 0;
    }
    const int64_t local = (date2j(tm.year, tm.mon, tm.mday) - 2440588) * secs_per_day +
                          (static_cast<int64_t>(tm.hour) * 60 + tm.min) * 60 + tm.sec;
    const int64_t t = local_to_utc(z, local);
    bool dst = false;
    utc_offset(z, t, nullptr, &dst);
    tm.isdst = dst ? 1 : 0;
    if (t_out)
        *t_out = t;
    return static_cast<int>(t - local);
}

// DetermineTimeZoneAbbrevOffset: what the abbreviation meant in `z` near that time, else the zone's offset.
int determine_abbrev_offset(tm_fields& tm, const std::string& abbr, const zone& z)
{
    int64_t t = 0;
    const int zone_offset = determine_offset(tm, z, &t);
    int32_t east = 0;
    bool dst = false;
    if (!abbrev_offset(z, abbr, t, east, &dst))
        return zone_offset;
    tm.isdst = dst ? 1 : 0;
    return -east;
}

int decode_number_field(std::string str, int fmask, int& tmask, tm_fields& tm, int64_t& fsec, bool& is2digits)
{
    if (str.find_first_not_of("0123456789.") != std::string::npos)
        return DTERR_BAD_FORMAT;
    if (const size_t dot = str.find('.'); dot != std::string::npos)
    {
        if (const int r = parse_fractional_second(str.substr(dot), fsec))
            return r;
        str.resize(dot);
    }
    else if ((fmask & DATE_M) != DATE_M)
    {
        if (str.size() >= 6)
        {
            tmask = DATE_M;
            const size_t len = str.size();
            tm.mday = std::atoi(str.c_str() + len - 2);
            tm.mon = std::atoi(str.substr(len - 4, 2).c_str());
            tm.year = std::atoll(str.substr(0, len - 4).c_str());
            if (len - 4 == 2)
                is2digits = true;
            return DTK_DATE;
        }
    }
    if ((fmask & TIME_M) != TIME_M)
    {
        if (str.size() == 6)
        {
            tmask = TIME_M;
            tm.sec = std::atoi(str.c_str() + 4);
            tm.min = std::atoi(str.substr(2, 2).c_str());
            tm.hour = std::atoi(str.substr(0, 2).c_str());
            return DTK_TIME;
        }
        if (str.size() == 4)
        {
            tmask = TIME_M;
            tm.sec = 0;
            tm.min = std::atoi(str.c_str() + 2);
            tm.hour = std::atoi(str.substr(0, 2).c_str());
            return DTK_TIME;
        }
    }
    return DTERR_BAD_FORMAT;
}

int decode_number(const decode_context& cx, const std::string& str, bool have_text_month, int fmask, int& tmask,
                  tm_fields& tm, int64_t& fsec, bool& is2digits)
{
    tmask = 0;
    const size_t flen = str.size();
    int val = 0;
    size_t cp = 0;
    if (!str_to_int(str, 0, val, cp))
        return DTERR_FIELD_OVERFLOW;
    if (cp == 0)
        return DTERR_BAD_FORMAT;
    if (cp < str.size() && str[cp] == '.')
    {
        // More than two digits before the point: a run of date or time digits (yyyymmdd.hhmmss would not do).
        if (cp > 2)
        {
            const int r = decode_number_field(str, fmask | DATE_M, tmask, tm, fsec, is2digits);
            return r < 0 ? r : 0;
        }
        if (const int r = parse_fractional_second(str.substr(cp), fsec))
            return r;
    }
    else if (cp != str.size())
        return DTERR_BAD_FORMAT;
    // Three digits after a year alone: its day of the year.
    if (flen == 3 && (fmask & DATE_M) == dtk_m(YEAR) && val >= 1 && val <= 366)
    {
        tmask = dtk_m(DOY) | dtk_m(MONTH) | dtk_m(DAY);
        tm.yday = val;
        return 0;
    }
    const date_order order = cx.order();
    switch (fmask & DATE_M)
    {
    case 0:
        if (flen >= 3 || order == date_order::ymd)
            tmask = dtk_m(YEAR), tm.year = val;
        else if (order == date_order::dmy)
            tmask = dtk_m(DAY), tm.mday = val;
        else
            tmask = dtk_m(MONTH), tm.mon = val;
        break;
    case dtk_m(YEAR): tmask = dtk_m(MONTH), tm.mon = val; break;
    case dtk_m(MONTH):
        if (have_text_month && (flen >= 3 || order == date_order::ymd))
            tmask = dtk_m(YEAR), tm.year = val;
        else
            tmask = dtk_m(DAY), tm.mday = val;
        break;
    case dtk_m(YEAR) | dtk_m(MONTH):
        if (have_text_month && flen >= 3 && is2digits)
        {
            tmask = dtk_m(DAY);
            tm.mday = static_cast<int>(tm.year);
            tm.year = val;
            is2digits = false;
        }
        else
            tmask = dtk_m(DAY), tm.mday = val;
        break;
    case dtk_m(DAY): tmask = dtk_m(MONTH), tm.mon = val; break;
    case dtk_m(MONTH) | dtk_m(DAY): tmask = dtk_m(YEAR), tm.year = val; break;
    case DATE_M:
    {
        const int r = decode_number_field(str, fmask, tmask, tm, fsec, is2digits);
        return r < 0 ? r : 0;
    }
    default: return DTERR_BAD_FORMAT;
    }
    if (tmask == dtk_m(YEAR))
        is2digits = flen <= 2;
    return 0;
}

// DecodeDate: a date of digits and month names between any separators.
int decode_date(const decode_context& cx, const std::string& in, int fmask, int& tmask, bool& is2digits, tm_fields& tm)
{
    tmask = 0;
    std::vector<std::string> fields;
    size_t i = 0;
    while (i < in.size() && fields.size() < max_date_fields)
    {
        while (i < in.size() && !is_alnum(in[i]))
            ++i;
        if (i == in.size())
            return DTERR_BAD_FORMAT;
        std::string f;
        if (is_digit(in[i]))
            while (i < in.size() && is_digit(in[i]))
                f += in[i++];
        else
            while (i < in.size() && is_alpha(in[i]))
                f += in[i++];
        if (i < in.size())
            ++i;
        fields.push_back(std::move(f));
    }
    bool have_text_month = false;
    std::vector<bool> done(fields.size());
    for (size_t k = 0; k < fields.size(); ++k)
        if (!fields[k].empty() && is_alpha(fields[k][0]))
        {
            int val = 0;
            const int type = decode_special(fields[k], val);
            if (type == IGNORE_DTF)
                continue;
            if (type != MONTH)
                return DTERR_BAD_FORMAT;
            tm.mon = val;
            have_text_month = true;
            if (fmask & dtk_m(MONTH))
                return DTERR_BAD_FORMAT;
            fmask |= dtk_m(MONTH);
            tmask |= dtk_m(MONTH);
            done[k] = true;
        }
    for (size_t k = 0; k < fields.size(); ++k)
    {
        if (done[k])
            continue;
        if (fields[k].empty())
            return DTERR_BAD_FORMAT;
        int dmask = 0;
        int64_t fsec = 0;
        if (const int r = decode_number(cx, fields[k], have_text_month, fmask, dmask, tm, fsec, is2digits))
            return r;
        if (fmask & dmask)
            return DTERR_BAD_FORMAT;
        fmask |= dmask;
        tmask |= dmask;
    }
    if ((fmask & ~(dtk_m(DOY) | dtk_m(TZ))) != DATE_M)
        return DTERR_BAD_FORMAT;
    return 0;
}

int validate_date(int fmask, bool isjulian, bool is2digits, bool bc, tm_fields& tm)
{
    if (fmask & dtk_m(YEAR))
    {
        if (isjulian)
        {
        }
        else if (bc)
        {
            if (tm.year <= 0)
                return DTERR_FIELD_OVERFLOW;
            tm.year = -(tm.year - 1);
        }
        else if (is2digits)
        {
            if (tm.year < 0)
                return DTERR_FIELD_OVERFLOW;
            if (tm.year < 70)
                tm.year += 2000;
            else if (tm.year < 100)
                tm.year += 1900;
        }
        else if (tm.year <= 0)
            return DTERR_FIELD_OVERFLOW;
    }
    if (fmask & dtk_m(DOY))
        j2date(date2j(tm.year, 1, 1) + tm.yday - 1, tm);
    if ((fmask & dtk_m(MONTH)) && (tm.mon < 1 || tm.mon > 12))
        return DTERR_MD_FIELD_OVERFLOW;
    if ((fmask & dtk_m(DAY)) && (tm.mday < 1 || tm.mday > 31))
        return DTERR_MD_FIELD_OVERFLOW;
    if ((fmask & DATE_M) == DATE_M && tm.mday > month_days(tm.year, tm.mon))
        return DTERR_FIELD_OVERFLOW;
    return 0;
}

// DecodeTimeCommon and DecodeTime: h:m, h:m:s, h:m:s.f, or m:s.f.
int decode_time(const std::string& s, int& tmask, tm_fields& tm, int64_t& fsec)
{
    tmask = TIME_M;
    fsec = 0;
    const char* b = s.c_str();
    char* e = nullptr;
    errno = 0;
    const long long h = std::strtoll(b, &e, 10);
    if (errno == ERANGE)
        return DTERR_FIELD_OVERFLOW;
    size_t cp = static_cast<size_t>(e - b);
    if (cp >= s.size() || s[cp] != ':')
        return DTERR_BAD_FORMAT;
    int64_t hour = h;
    int min = 0, sec = 0;
    if (!str_to_int(s, cp + 1, min, cp))
        return DTERR_FIELD_OVERFLOW;
    if (cp == s.size())
        sec = 0;
    else if (s[cp] == '.')
    {
        if (const int r = parse_fractional_second(s.substr(cp), fsec))
            return r;
        if (hour > INT32_MAX || hour < INT32_MIN)
            return DTERR_FIELD_OVERFLOW;
        sec = min;
        min = static_cast<int>(hour);
        hour = 0;
    }
    else if (s[cp] == ':')
    {
        if (!str_to_int(s, cp + 1, sec, cp))
            return DTERR_FIELD_OVERFLOW;
        if (cp < s.size() && s[cp] == '.')
        {
            if (const int r = parse_fractional_second(s.substr(cp), fsec))
                return r;
        }
        else if (cp != s.size())
            return DTERR_BAD_FORMAT;
    }
    else
        return DTERR_BAD_FORMAT;
    if (hour < 0 || min < 0 || min > 59 || sec < 0 || sec > 60 || fsec < 0 || fsec > usecs_per_sec)
        return DTERR_FIELD_OVERFLOW;
    if (hour > INT32_MAX)
        return DTERR_FIELD_OVERFLOW;
    tm.hour = static_cast<int>(hour);
    tm.min = min;
    tm.sec = sec;
    return 0;
}

void dt2time(int64_t jd, tm_fields& tm, int64_t& fsec)
{
    tm.hour = static_cast<int>(jd / 3600000000LL);
    jd -= static_cast<int64_t>(tm.hour) * 3600000000LL;
    tm.min = static_cast<int>(jd / 60000000LL);
    jd -= static_cast<int64_t>(tm.min) * 60000000LL;
    tm.sec = static_cast<int>(jd / usecs_per_sec);
    fsec = jd - static_cast<int64_t>(tm.sec) * usecs_per_sec;
}

// DecodeDateTime: 0 for a date with or without a time, 1 for a time alone, a DTERR code for anything else.
int decode_datetime(decode_context& cx, std::vector<std::string>& field, std::vector<int>& ftype, int& dtype,
                    tm_fields& tm, int64_t& fsec, int* tzp)
{
    int fmask = 0, tmask = 0, type = 0, ptype = 0, mer = HR24;
    bool have_text_month = false, isjulian = false, is2digits = false, bc = false;
    const zone* named = nullptr;
    const zone* abbrev_zone = nullptr;
    std::string abbrev;
    dtype = DTK_DATE;
    tm = tm_fields{};
    fsec = 0;
    if (tzp)
        *tzp = 0;
    const size_t nf = field.size();
    for (size_t i = 0; i < nf; ++i)
    {
        std::string& f = field[i];
        switch (ftype[i])
        {
        case DTK_DATE:
            if (ptype == DTK_JULIAN)
            {
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                int jday = 0;
                size_t cp = 0;
                if (!str_to_int(f, 0, jday, cp) || jday < 0)
                    return DTERR_FIELD_OVERFLOW;
                j2date(jday, tm);
                isjulian = true;
                if (const int r = decode_timezone(std::string_view(f).substr(cp), *tzp))
                    return r;
                tmask = DATE_M | TIME_M | dtk_m(TZ);
                ptype = 0;
                break;
            }
            if (ptype != 0 || (fmask & (dtk_m(MONTH) | dtk_m(DAY))) == (dtk_m(MONTH) | dtk_m(DAY)))
            {
                // After the date: a time with a zone (11:00-08), or a zone's name.
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                if (is_digit(f[0]) || ptype != 0)
                {
                    if (ptype != 0)
                    {
                        if (ptype != DTK_TIME)
                            return DTERR_BAD_FORMAT;
                        ptype = 0;
                    }
                    if ((fmask & TIME_M) == TIME_M)
                        return DTERR_BAD_FORMAT;
                    const size_t dash = f.find('-');
                    if (dash == std::string::npos)
                        return DTERR_BAD_FORMAT;
                    if (const int r = decode_timezone(std::string_view(f).substr(dash), *tzp))
                        return r;
                    const int r = decode_number_field(f.substr(0, dash), fmask, tmask, tm, fsec, is2digits);
                    if (r < 0)
                        return r;
                    tmask |= dtk_m(TZ);
                }
                else
                {
                    named = named_zone(cx, f);
                    if (!named)
                    {
                        cx.bad_zone = f;
                        return DTERR_BAD_TIMEZONE;
                    }
                    tmask = dtk_m(TZ);
                }
            }
            else if (const int r = decode_date(cx, f, fmask, tmask, is2digits, tm))
                return r;
            break;
        case DTK_TIME:
            if (ptype != 0)
            {
                if (ptype != DTK_TIME)
                    return DTERR_BAD_FORMAT;
                ptype = 0;
            }
            if (const int r = decode_time(f, tmask, tm, fsec))
                return r;
            if (time_overflows(tm.hour, tm.min, tm.sec, fsec))
                return DTERR_FIELD_OVERFLOW;
            break;
        case DTK_TZ:
        {
            if (!tzp)
                return DTERR_BAD_FORMAT;
            int tz = 0;
            if (const int r = decode_timezone(f, tz))
                return r;
            *tzp = tz;
            tmask = dtk_m(TZ);
            break;
        }
        case DTK_NUMBER:
            if (ptype != 0)
            {
                int value = 0;
                size_t cp = 0;
                if (!str_to_int(f, 0, value, cp))
                    return DTERR_FIELD_OVERFLOW;
                if (cp < f.size() && f[cp] != '.')
                    return DTERR_BAD_FORMAT;
                switch (ptype)
                {
                case DTK_JULIAN:
                    if (value < 0)
                        return DTERR_FIELD_OVERFLOW;
                    tmask = DATE_M;
                    j2date(value, tm);
                    isjulian = true;
                    if (cp < f.size())
                    {
                        double t = 0;
                        if (const int r = parse_fraction(f.substr(cp), t))
                            return r;
                        dt2time(static_cast<int64_t>(t * static_cast<double>(usecs_per_day)), tm, fsec);
                        tmask |= TIME_M;
                    }
                    break;
                case DTK_TIME:
                {
                    const int r = decode_number_field(f, fmask | DATE_M, tmask, tm, fsec, is2digits);
                    if (r < 0)
                        return r;
                    if (tmask != TIME_M)
                        return DTERR_BAD_FORMAT;
                    break;
                }
                default: return DTERR_BAD_FORMAT;
                }
                ptype = 0;
            }
            else
            {
                const size_t flen = f.size();
                const size_t dot = f.find('.');
                if (dot != std::string::npos && !(fmask & DATE_M))
                {
                    if (const int r = decode_date(cx, f, fmask, tmask, is2digits, tm))
                        return r;
                }
                else if (dot != std::string::npos && dot > 2)
                {
                    const int r = decode_number_field(f, fmask, tmask, tm, fsec, is2digits);
                    if (r < 0)
                        return r;
                }
                else if (flen >= 6 && (!(fmask & DATE_M) || !(fmask & TIME_M)))
                {
                    const int r = decode_number_field(f, fmask, tmask, tm, fsec, is2digits);
                    if (r < 0)
                        return r;
                }
                else if (const int r = decode_number(cx, f, have_text_month, fmask, tmask, tm, fsec, is2digits))
                    return r;
            }
            break;
        case DTK_STRING:
        case DTK_SPECIAL:
        {
            int val = 0;
            int32_t offset = 0;
            const zone* valtz = nullptr;
            if (const int r = decode_abbrev(cx, f, type, offset, valtz))
                return r;
            val = offset;
            if (type == UNKNOWN_FIELD)
                type = decode_special(f, val);
            if (type == IGNORE_DTF)
                continue;
            tmask = dtk_m(type);
            switch (type)
            {
            case RESERV:
                switch (val)
                {
                case DTK_NOW:
                    tmask = DATE_M | TIME_M | dtk_m(TZ);
                    dtype = DTK_DATE;
                    current_tm(cx, tm, &fsec, tzp);
                    break;
                case DTK_YESTERDAY:
                case DTK_TODAY:
                case DTK_TOMORROW:
                {
                    tmask = DATE_M;
                    dtype = DTK_DATE;
                    tm_fields cur;
                    current_tm(cx, cur, nullptr, nullptr);
                    j2date(date2j(cur.year, cur.mon, cur.mday) + (val == DTK_YESTERDAY ? -1 : val == DTK_TOMORROW ? 1 : 0),
                           tm);
                    break;
                }
                case DTK_ZULU:
                    tmask = TIME_M | dtk_m(TZ);
                    dtype = DTK_DATE;
                    tm.hour = tm.min = tm.sec = 0;
                    if (tzp)
                        *tzp = 0;
                    break;
                case DTK_EPOCH:
                case DTK_LATE:
                case DTK_EARLY:
                    tmask = DATE_M | TIME_M | dtk_m(TZ);
                    dtype = val;
                    break;
                default: return DTERR_BAD_FORMAT;
                }
                break;
            case MONTH:
                // A number read as the month before a month's name was the day (2 Feb).
                if ((fmask & dtk_m(MONTH)) && !have_text_month && !(fmask & dtk_m(DAY)) && tm.mon >= 1 && tm.mon <= 31)
                {
                    tm.mday = tm.mon;
                    tmask = dtk_m(DAY);
                }
                have_text_month = true;
                tm.mon = val;
                break;
            case DTZMOD:
                tmask |= dtk_m(DTZ);
                tm.isdst = 1;
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                *tzp -= val;
                break;
            case DTZ:
                tmask |= dtk_m(TZ);
                tm.isdst = 1;
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                *tzp = -val;
                break;
            case TZ:
                tm.isdst = 0;
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                *tzp = -val;
                break;
            case DYNTZ:
                tmask |= dtk_m(TZ);
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                abbrev_zone = valtz;
                abbrev = f;
                break;
            case AMPM: mer = val; break;
            case ADBC: bc = val == BC; break;
            case DOW: tm.wday = val; break;
            case UNITS:
                tmask = 0;
                if (ptype != 0)
                    return DTERR_BAD_FORMAT;
                ptype = val;
                break;
            case ISOTIME:
                tmask = 0;
                if ((fmask & DATE_M) != DATE_M || ptype != 0)
                    return DTERR_BAD_FORMAT;
                ptype = val;
                break;
            case UNKNOWN_FIELD:
                named = named_zone(cx, f);
                if (!named)
                    return DTERR_BAD_FORMAT;
                tmask = dtk_m(TZ);
                break;
            default: return DTERR_BAD_FORMAT;
            }
            break;
        }
        default: return DTERR_BAD_FORMAT;
        }
        if (tmask & fmask)
            return DTERR_BAD_FORMAT;
        fmask |= tmask;
    }
    if (ptype != 0)
        return DTERR_BAD_FORMAT;
    if (dtype == DTK_DATE)
    {
        if (const int r = validate_date(fmask, isjulian, is2digits, bc, tm))
            return r;
        if (mer != HR24 && tm.hour > 12)
            return DTERR_FIELD_OVERFLOW;
        if (mer == AM && tm.hour == 12)
            tm.hour = 0;
        else if (mer == PM && tm.hour != 12)
            tm.hour += 12;
        if ((fmask & DATE_M) != DATE_M)
            return (fmask & TIME_M) == TIME_M ? 1 : DTERR_BAD_FORMAT;
        if (named)
        {
            if (fmask & dtk_m(DTZMOD))
                return DTERR_BAD_FORMAT;
            *tzp = determine_offset(tm, *named);
        }
        if (abbrev_zone)
        {
            if (fmask & dtk_m(DTZMOD))
                return DTERR_BAD_FORMAT;
            *tzp = determine_abbrev_offset(tm, abbrev, *abbrev_zone);
        }
        if (tzp && !(fmask & dtk_m(TZ)))
        {
            if (fmask & dtk_m(DTZMOD))
                return DTERR_BAD_FORMAT;
            *tzp = cx.session ? determine_offset(tm, *cx.session) : 0;
        }
    }
    return 0;
}

// DecodeTimeOnly: a time with an optional date and zone, for time and timetz.
int decode_time_only(decode_context& cx, std::vector<std::string>& field, std::vector<int>& ftype, int& dtype,
                     tm_fields& tm, int64_t& fsec, int* tzp)
{
    int fmask = 0, tmask = 0, type = 0, ptype = 0, mer = HR24;
    bool isjulian = false, is2digits = false, bc = false;
    const zone* named = nullptr;
    const zone* abbrev_zone = nullptr;
    std::string abbrev;
    dtype = DTK_TIME;
    tm = tm_fields{};
    fsec = 0;
    if (tzp)
        *tzp = 0;
    const size_t nf = field.size();
    for (size_t i = 0; i < nf; ++i)
    {
        std::string& f = field[i];
        switch (ftype[i])
        {
        case DTK_DATE:
            if (!tzp)
                return DTERR_BAD_FORMAT;
            if (i == 0 && nf >= 2 && (ftype[nf - 1] == DTK_DATE || ftype[1] == DTK_TIME))
            {
                if (const int r = decode_date(cx, f, fmask, tmask, is2digits, tm))
                    return r;
            }
            else if (is_digit(f[0]))
            {
                if ((fmask & TIME_M) == TIME_M)
                    return DTERR_BAD_FORMAT;
                const size_t dash = f.find('-');
                if (dash == std::string::npos)
                    return DTERR_BAD_FORMAT;
                if (const int r = decode_timezone(std::string_view(f).substr(dash), *tzp))
                    return r;
                const int r = decode_number_field(f.substr(0, dash), fmask | DATE_M, tmask, tm, fsec, is2digits);
                if (r < 0)
                    return r;
                ftype[i] = r;
                tmask |= dtk_m(TZ);
            }
            else
            {
                named = named_zone(cx, f);
                if (!named)
                {
                    cx.bad_zone = f;
                    return DTERR_BAD_TIMEZONE;
                }
                ftype[i] = DTK_TZ;
                tmask = dtk_m(TZ);
            }
            break;
        case DTK_TIME:
            if (ptype != 0)
            {
                if (ptype != DTK_TIME)
                    return DTERR_BAD_FORMAT;
                ptype = 0;
            }
            if (const int r = decode_time(f, tmask, tm, fsec))
                return r;
            break;
        case DTK_TZ:
        {
            if (!tzp)
                return DTERR_BAD_FORMAT;
            int tz = 0;
            if (const int r = decode_timezone(f, tz))
                return r;
            *tzp = tz;
            tmask = dtk_m(TZ);
            break;
        }
        case DTK_NUMBER:
            if (ptype != 0)
            {
                int value = 0;
                size_t cp = 0;
                if (!str_to_int(f, 0, value, cp))
                    return DTERR_FIELD_OVERFLOW;
                if (cp < f.size() && f[cp] != '.')
                    return DTERR_BAD_FORMAT;
                switch (ptype)
                {
                case DTK_JULIAN:
                    if (!tzp)
                        return DTERR_BAD_FORMAT;
                    if (value < 0)
                        return DTERR_FIELD_OVERFLOW;
                    tmask = DATE_M;
                    j2date(value, tm);
                    isjulian = true;
                    if (cp < f.size())
                    {
                        double t = 0;
                        if (const int r = parse_fraction(f.substr(cp), t))
                            return r;
                        dt2time(static_cast<int64_t>(t * static_cast<double>(usecs_per_day)), tm, fsec);
                        tmask |= TIME_M;
                    }
                    break;
                case DTK_TIME:
                {
                    const int r = decode_number_field(f, fmask | DATE_M, tmask, tm, fsec, is2digits);
                    if (r < 0)
                        return r;
                    ftype[i] = r;
                    if (tmask != TIME_M)
                        return DTERR_BAD_FORMAT;
                    break;
                }
                default: return DTERR_BAD_FORMAT;
                }
                ptype = 0;
                dtype = DTK_DATE;
            }
            else
            {
                const size_t flen = f.size();
                const size_t dot = f.find('.');
                if (dot != std::string::npos)
                {
                    if (i == 0 && nf >= 2 && ftype[nf - 1] == DTK_DATE)
                    {
                        if (const int r = decode_date(cx, f, fmask, tmask, is2digits, tm))
                            return r;
                    }
                    else if (dot > 2)
                    {
                        const int r = decode_number_field(f, fmask | DATE_M, tmask, tm, fsec, is2digits);
                        if (r < 0)
                            return r;
                        ftype[i] = r;
                    }
                    else
                        return DTERR_BAD_FORMAT;
                }
                else if (flen > 4)
                {
                    const int r = decode_number_field(f, fmask | DATE_M, tmask, tm, fsec, is2digits);
                    if (r < 0)
                        return r;
                    ftype[i] = r;
                }
                else if (const int r = decode_number(cx, f, false, fmask | DATE_M, tmask, tm, fsec, is2digits))
                    return r;
            }
            break;
        case DTK_STRING:
        case DTK_SPECIAL:
        {
            int val = 0;
            int32_t offset = 0;
            const zone* valtz = nullptr;
            if (const int r = decode_abbrev(cx, f, type, offset, valtz))
                return r;
            val = offset;
            if (type == UNKNOWN_FIELD)
                type = decode_special(f, val);
            if (type == IGNORE_DTF)
                continue;
            tmask = dtk_m(type);
            switch (type)
            {
            case RESERV:
                switch (val)
                {
                case DTK_NOW:
                    tmask = TIME_M;
                    dtype = DTK_TIME;
                    current_tm(cx, tm, &fsec, nullptr);
                    break;
                case DTK_ZULU:
                    tmask = TIME_M | dtk_m(TZ);
                    dtype = DTK_TIME;
                    tm.hour = tm.min = tm.sec = 0;
                    tm.isdst = 0;
                    break;
                default: return DTERR_BAD_FORMAT;
                }
                break;
            case DTZMOD:
                tmask |= dtk_m(DTZ);
                tm.isdst = 1;
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                *tzp -= val;
                break;
            case DTZ:
                tmask |= dtk_m(TZ);
                tm.isdst = 1;
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                *tzp = -val;
                ftype[i] = DTK_TZ;
                break;
            case TZ:
                tm.isdst = 0;
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                *tzp = -val;
                ftype[i] = DTK_TZ;
                break;
            case DYNTZ:
                tmask |= dtk_m(TZ);
                if (!tzp)
                    return DTERR_BAD_FORMAT;
                abbrev_zone = valtz;
                abbrev = f;
                ftype[i] = DTK_TZ;
                break;
            case AMPM: mer = val; break;
            case ADBC: bc = val == BC; break;
            case UNITS:
            case ISOTIME:
                tmask = 0;
                if (ptype != 0)
                    return DTERR_BAD_FORMAT;
                ptype = val;
                break;
            case UNKNOWN_FIELD:
                named = named_zone(cx, f);
                if (!named)
                    return DTERR_BAD_FORMAT;
                tmask = dtk_m(TZ);
                break;
            default: return DTERR_BAD_FORMAT;
            }
            break;
        }
        default: return DTERR_BAD_FORMAT;
        }
        if (tmask & fmask)
            return DTERR_BAD_FORMAT;
        fmask |= tmask;
    }
    if (ptype != 0)
        return DTERR_BAD_FORMAT;
    if (const int r = validate_date(fmask, isjulian, is2digits, bc, tm))
        return r;
    if (mer != HR24 && tm.hour > 12)
        return DTERR_FIELD_OVERFLOW;
    if (mer == AM && tm.hour == 12)
        tm.hour = 0;
    else if (mer == PM && tm.hour != 12)
        tm.hour += 12;
    if (time_overflows(tm.hour, tm.min, tm.sec, fsec))
        return DTERR_FIELD_OVERFLOW;
    if ((fmask & TIME_M) != TIME_M)
        return DTERR_BAD_FORMAT;
    // A zone given by name: its offset when it has one only, else it needs the date to tell.
    const auto with_date = [&](tm_fields& tt) -> int {
        if ((fmask & DATE_M) == 0)
            current_tm(cx, tt, nullptr, nullptr);
        else if ((fmask & DATE_M) != DATE_M)
            return DTERR_BAD_FORMAT;
        else
        {
            tt.year = tm.year;
            tt.mon = tm.mon;
            tt.mday = tm.mday;
        }
        tt.hour = tm.hour;
        tt.min = tm.min;
        tt.sec = tm.sec;
        return 0;
    };
    if (named)
    {
        if (fmask & dtk_m(DTZMOD))
            return DTERR_BAD_FORMAT;
        if (!named->rules)
            *tzp = -named->fixed_offset;
        else
        {
            if ((fmask & DATE_M) != DATE_M)
                return DTERR_BAD_FORMAT;
            *tzp = determine_offset(tm, *named);
        }
    }
    if (abbrev_zone)
    {
        if (fmask & dtk_m(DTZMOD))
            return DTERR_BAD_FORMAT;
        tm_fields tt;
        if (const int r = with_date(tt))
            return r;
        *tzp = determine_abbrev_offset(tt, abbrev, *abbrev_zone);
        tm.isdst = tt.isdst;
    }
    if (tzp && !(fmask & dtk_m(TZ)))
    {
        if (fmask & dtk_m(DTZMOD))
            return DTERR_BAD_FORMAT;
        tm_fields tt;
        if (const int r = with_date(tt))
            return r;
        *tzp = cx.session ? determine_offset(tt, *cx.session) : 0;
        tm.isdst = tt.isdst;
    }
    return 0;
}

// DateTimeParseError's messages.
db_error parse_error(int dterr, const decode_context& cx, std::string_view input, const char* type)
{
    const std::string q = "\"" + std::string(input) + "\"";
    switch (dterr)
    {
    case DTERR_FIELD_OVERFLOW: return err("22008", "date/time field value out of range: " + q);
    case DTERR_MD_FIELD_OVERFLOW:
    {
        db_error e = err("22008", "date/time field value out of range: " + q);
        e.hint = "Perhaps you need a different \"DateStyle\" setting.";
        return e;
    }
    case DTERR_TZDISP_OVERFLOW: return err("22009", "time zone displacement out of range: " + q);
    case DTERR_BAD_TIMEZONE: return err("22023", "time zone \"" + cx.bad_zone + "\" not recognized");
    case DTERR_BAD_ZONE_ABBREV:
        return db_error{"F0000", "time zone \"" + cx.bad_zone + "\" not recognized",
                        "This time zone name appears in the configuration file for time zone abbreviation \"" +
                            cx.bad_abbrev + "\"."};
    default: return err("22007", std::string("invalid input syntax for type ") + type + ": " + q);
    }
}

const char* type_word(what w)
{
    switch (w)
    {
    case what::date: return "date";
    case what::time: return "time";
    case what::timestamp: return "timestamp";
    case what::timestamptz: return "timestamp with time zone";
    }
    return "timestamp";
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

bool parse_timetz(std::string_view input, const zone* tz, int64_t now_us, int32_t precision, int64_t& us, int32_t& west,
                  db_error& e)
{
    decode_context cx;
    cx.session = tz;
    cx.now_us = now_us;
    cx.zones.reserve(max_date_fields * 2);
    std::vector<std::string> field;
    std::vector<int> ftype;
    tm_fields tm;
    int64_t fsec = 0;
    int zone_west = 0, dtype = 0;
    int r = parse_fields(input, field, ftype);
    if (r == 0)
        r = decode_time_only(cx, field, ftype, dtype, tm, fsec, &zone_west);
    if (r != 0)
    {
        e = parse_error(r, cx, input, "time with time zone");
        return false;
    }
    us = round_precision(((static_cast<int64_t>(tm.hour) * 60 + tm.min) * 60 + tm.sec) * usecs_per_sec + fsec, precision);
    west = zone_west;
    return true;
}

std::string timetz_text(int64_t us, int32_t west)
{
    std::string out = time_text(us);
    const int32_t a = west < 0 ? -west : west;
    char buf[16];
    if (a % 60)
        std::snprintf(buf, sizeof buf, "%c%02d:%02d:%02d", west <= 0 ? '+' : '-', a / 3600, a / 60 % 60, a % 60);
    else if (a / 60 % 60)
        std::snprintf(buf, sizeof buf, "%c%02d:%02d", west <= 0 ? '+' : '-', a / 3600, a / 60 % 60);
    else
        std::snprintf(buf, sizeof buf, "%c%02d", west <= 0 ? '+' : '-', a / 3600);
    return out + buf;
}

bool parse(std::string_view input, what w, const zone* tz, int64_t now_us, int32_t precision, int64_t& out, db_error& e)
{
    decode_context cx;
    cx.session = tz;
    cx.now_us = now_us;
    cx.zones.reserve(max_date_fields * 2);
    std::vector<std::string> field;
    std::vector<int> ftype;
    tm_fields tm;
    int64_t fsec = 0;
    int zone_west = 0, dtype = 0;
    int r = parse_fields(input, field, ftype);
    if (r == 0)
        r = w == what::time ? decode_time_only(cx, field, ftype, dtype, tm, fsec, &zone_west)
                            : decode_datetime(cx, field, ftype, dtype, tm, fsec, &zone_west);
    if (r != 0)
    {
        e = parse_error(r, cx, input, type_word(w));
        return false;
    }
    const auto quoted = [&] { return "\"" + std::string(input) + "\""; };
    if (w == what::time)
    {
        // tm2time, then AdjustTimeForTypmod.
        out = round_precision(((static_cast<int64_t>(tm.hour) * 60 + tm.min) * 60 + tm.sec) * usecs_per_sec + fsec,
                              precision);
        return true;
    }
    if (dtype == DTK_LATE || dtype == DTK_EARLY)
    {
        out = w == what::date ? (dtype == DTK_LATE ? date_pos_inf : date_neg_inf)
                              : (dtype == DTK_LATE ? ts_pos_inf : ts_neg_inf);
        return true;
    }
    if (dtype == DTK_EPOCH)
    {
        out = w == what::date ? -epoch_days_1970 : -epoch_days_1970 * usecs_per_day;
        return true;
    }
    if (w == what::date)
    {
        // date_in: the Julian range, then the date's own.
        if (!valid_julian(tm.year, tm.mon))
        {
            e = err("22008", "date out of range: " + quoted());
            return false;
        }
        const int64_t days = date2j(tm.year, tm.mon, tm.mday) - julian_epoch;
        if (days < min_date_days || days >= max_date_days - julian_epoch)
        {
            e = err("22008", "date out of range: " + quoted());
            return false;
        }
        out = days;
        return true;
    }
    // tm2timestamp: the Julian range, the local time, the zone for timestamptz, the timestamp range.
    const auto out_of_range = [&] {
        e = err("22008", "timestamp out of range: " + quoted());
        return false;
    };
    if (!valid_julian(tm.year, tm.mon))
        return out_of_range();
    const int64_t date = date2j(tm.year, tm.mon, tm.mday) - julian_epoch;
    const int64_t time = ((static_cast<int64_t>(tm.hour) * 60 + tm.min) * 60 + tm.sec) * usecs_per_sec + fsec;
    int64_t us = 0;
    if (__builtin_mul_overflow(date, usecs_per_day, &us) || __builtin_add_overflow(us, time, &us))
        return out_of_range();
    if (w == what::timestamptz && __builtin_add_overflow(us, static_cast<int64_t>(zone_west) * usecs_per_sec, &us))
        return out_of_range();
    if (us < min_ts_us || us >= max_ts_us)
        return out_of_range();
    out = round_precision(us, precision);
    return true;
}

bool zone_by_name(std::string_view name, const zone* session, zone& out, db_error& e, std::string* dyn_abbrev)
{
    // DecodeTimezoneName: the abbreviation first (lower-cased), a fixed one as its offset, a dynamic one as its zone.
    decode_context cx;
    cx.session = session;
    cx.zones.reserve(2);
    std::string low(name.substr(0, 63));
    for (char& c : low)
        c = to_lower(c);
    int type = UNKNOWN_FIELD;
    int32_t offset = 0;
    const zone* tz = nullptr;
    if (const int r = decode_abbrev(cx, low, type, offset, tz))
    {
        e = parse_error(r, cx, name, "time zone");
        return false;
    }
    if (type == TZ || type == DTZ)
    {
        out = zone{};
        out.name.assign(name);
        out.fixed_offset = offset;
        return true;
    }
    if (type == DYNTZ && tz)
    {
        out = *tz;
        if (dyn_abbrev)
            *dyn_abbrev = low;
        return true;
    }
    if (!load_zone(name, out))
    {
        e = err("22023", "time zone \"" + std::string(name) + "\" not recognized");
        return false;
    }
    return true;
}

bool sane_zone_offset(std::string_view name, int64_t local_us, const zone* session, int& west, db_error& e)
{
    const std::string n(name);
    const std::string q = "\"" + n + "\"";
    if (!n.empty() && is_digit(n[0]))
    {
        e = err("22023", "invalid input syntax for type numeric time zone: " + q);
        e.hint = "Numeric time zones must have \"-\" or \"+\" as first character.";
        return false;
    }
    const int r = decode_timezone(n, west);
    if (r == 0)
        return true;
    if (r == DTERR_TZDISP_OVERFLOW)
    {
        e = err("22023", "numeric time zone " + q + " out of range");
        return false;
    }
    if (r != DTERR_BAD_FORMAT)
    {
        e = err("22023", "time zone " + q + " not recognized");
        return false;
    }
    const int64_t day = floor_div(local_us, usecs_per_day);
    const int64_t t = local_us - day * usecs_per_day;
    tm_fields tm;
    j2date(day + julian_epoch, tm);
    tm.hour = static_cast<int>(t / 3600000000LL);
    tm.min = static_cast<int>(t / 60000000LL % 60);
    tm.sec = static_cast<int>(t / usecs_per_sec % 60);
    decode_context cx;
    cx.session = session;
    cx.zones.reserve(2);
    std::string low = n.substr(0, 63);
    for (char& c : low)
        c = to_lower(c);
    int type = UNKNOWN_FIELD;
    int32_t offset = 0;
    const zone* tz = nullptr;
    if (const int r2 = decode_abbrev(cx, low, type, offset, tz))
    {
        e = parse_error(r2, cx, name, "time zone");
        return false;
    }
    if (type == TZ || type == DTZ)
        west = -offset;
    else if (type == DYNTZ && tz)
        west = determine_abbrev_offset(tm, n, *tz);
    else
    {
        zone z;
        if (!load_zone(n, z))
        {
            e = err("22023", "time zone " + q + " not recognized");
            return false;
        }
        west = determine_offset(tm, z);
    }
    return true;
}

// ── output ──────────────────────────────────────────────────────────────────

namespace
{

const char* const month_abbrs[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
const char* const day_abbrs[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};

void zeropad(std::string& o, int64_t v, int width)
{
    char buf[32];
    std::snprintf(buf, sizeof buf, "%0*lld", width, static_cast<long long>(v));
    o += buf;
}

// AppendSeconds: the seconds, then the fraction to `precision` digits without its trailing zeros.
void append_seconds(std::string& o, int64_t sec, int64_t fsec, int precision, bool fillzeros)
{
    zeropad(o, sec < 0 ? -sec : sec, fillzeros ? 2 : 1);
    if (fsec == 0)
        return;
    const int64_t v = fsec < 0 ? -fsec : fsec;
    o += '.';
    int64_t lim = 1;
    for (int i = 0; i < precision; ++i)
        lim *= 10;
    if (v >= lim)
    {
        o += std::to_string(v);
        return;
    }
    char buf[32];
    std::snprintf(buf, sizeof buf, "%0*lld", precision, static_cast<long long>(v));
    std::string f(buf);
    while (!f.empty() && f.back() == '0')
        f.pop_back();
    o += f;
}

void shown_year(std::string& o, int64_t y) { zeropad(o, y > 0 ? y : -(y - 1), 4); }

// EncodeDateOnly's day, month and year in the style's order and separators.
void encode_date(std::string& o, int64_t y, int m, int d, const zone* z)
{
    const date_style s = z ? z->dates : date_style::iso;
    const bool dmy = z && z->order == date_order::dmy;
    switch (s)
    {
    case date_style::iso:
        shown_year(o, y);
        o += '-';
        zeropad(o, m, 2);
        o += '-';
        zeropad(o, d, 2);
        break;
    case date_style::german:
        zeropad(o, d, 2);
        o += '.';
        zeropad(o, m, 2);
        o += '.';
        shown_year(o, y);
        break;
    case date_style::sql:
    case date_style::postgres:
    {
        const char sep = s == date_style::sql ? '/' : '-';
        zeropad(o, dmy ? d : m, 2);
        o += sep;
        zeropad(o, dmy ? m : d, 2);
        o += sep;
        shown_year(o, y);
        break;
    }
    }
    if (y <= 0)
        o += " BC";
}

// EncodeTimezone: an offset east of UTC as +hh, +hh:mm or +hh:mm:ss.
void encode_offset(std::string& o, int32_t east)
{
    const int32_t a = east < 0 ? -east : east;
    o += east >= 0 ? '+' : '-';
    zeropad(o, a / 3600, 2);
    if (a % 60)
    {
        o += ':';
        zeropad(o, a / 60 % 60, 2);
        o += ':';
        zeropad(o, a % 60, 2);
    }
    else if (a / 60 % 60)
    {
        o += ':';
        zeropad(o, a / 60 % 60, 2);
    }
}

// EncodeDateTime: `local` microseconds of a local time; `tz` the offset and abbreviation to print, when given.
void encode_datetime(std::string& o, int64_t local, const zone* z, const int32_t* east, const std::string* abbr)
{
    const date_style s = z ? z->dates : date_style::iso;
    const bool dmy = z && z->order == date_order::dmy;
    const int64_t day = floor_div(local, usecs_per_day);
    const int64_t t = local - day * usecs_per_day;
    const ymd v = ymd_of(day);
    const int64_t secs = t / usecs_per_sec, fsec = t % usecs_per_sec;
    const auto hms = [&] {
        zeropad(o, secs / 3600, 2);
        o += ':';
        zeropad(o, secs / 60 % 60, 2);
        o += ':';
        append_seconds(o, secs % 60, fsec, 6, true);
    };
    const auto zone_part = [&](bool space_before_offset) {
        if (!east)
            return;
        if (abbr && !abbr->empty())
            o += ' ' + *abbr;
        else
        {
            if (space_before_offset)
                o += ' ';
            encode_offset(o, *east);
        }
    };
    switch (s)
    {
    case date_style::iso:
        shown_year(o, v.y);
        o += '-';
        zeropad(o, v.m, 2);
        o += '-';
        zeropad(o, v.d, 2);
        o += ' ';
        hms();
        if (east)
            encode_offset(o, *east);
        break;
    case date_style::sql:
    case date_style::german:
        if (s == date_style::german)
        {
            zeropad(o, v.d, 2);
            o += '.';
            zeropad(o, v.m, 2);
            o += '.';
        }
        else
        {
            zeropad(o, dmy ? v.d : v.m, 2);
            o += '/';
            zeropad(o, dmy ? v.m : v.d, 2);
            o += '/';
        }
        shown_year(o, v.y);
        o += ' ';
        hms();
        zone_part(false);
        break;
    case date_style::postgres:
        o += day_abbrs[((day + 6) % 7 + 7) % 7];
        o += ' ';
        if (dmy)
        {
            zeropad(o, v.d, 2);
            o += ' ';
            o += month_abbrs[v.m - 1];
        }
        else
        {
            o += month_abbrs[v.m - 1];
            o += ' ';
            zeropad(o, v.d, 2);
        }
        o += ' ';
        hms();
        o += ' ';
        shown_year(o, v.y);
        zone_part(true);
        break;
    }
    if (v.y <= 0)
        o += " BC";
}

}   // namespace

std::string date_text(int32_t days, const zone* z)
{
    if (days == date_pos_inf)
        return "infinity";
    if (days == date_neg_inf)
        return "-infinity";
    const ymd v = ymd_of(days);
    std::string o;
    encode_date(o, v.y, v.m, v.d, z);
    return o;
}

std::string time_text(int64_t us)
{
    // EncodeTimeOnly: the same in every DateStyle.
    std::string o;
    const int64_t secs = us / usecs_per_sec;
    zeropad(o, secs / 3600, 2);
    o += ':';
    zeropad(o, secs / 60 % 60, 2);
    o += ':';
    append_seconds(o, secs % 60, us % usecs_per_sec, 6, true);
    return o;
}

std::string timestamp_text(int64_t us, const zone* z)
{
    if (us == ts_pos_inf)
        return "infinity";
    if (us == ts_neg_inf)
        return "-infinity";
    std::string o;
    encode_datetime(o, us, z, nullptr, nullptr);
    return o;
}

std::string timestamptz_text(int64_t us, const zone& z)
{
    if (us == ts_pos_inf || us == ts_neg_inf)
        return timestamp_text(us, nullptr);
    std::string abbr;
    const int32_t off = utc_offset(z, floor_div(us, usecs_per_sec) + epoch_days_1970 * secs_per_day, &abbr);
    if (abbr.empty() && z.dates != date_style::iso)
    {
        // A fixed offset's abbreviation, as pg_tzset_offset names it (-08, +05:30).
        encode_offset(abbr, off);
    }
    std::string o;
    encode_datetime(o, us + static_cast<int64_t>(off) * usecs_per_sec, &z, &off, &abbr);
    return o;
}

std::string interval_text(const interval_v& iv, const zone* z)
{
    if (const int inf = interval_infinite(iv))
        return inf > 0 ? "infinity" : "-infinity";
    // interval2itm: years and months from the months, the time cut into hours, minutes, seconds, microseconds.
    int64_t year = iv.months / 12, mon = iv.months % 12, mday = iv.days;
    int64_t t = iv.micros;
    int64_t hour = t / 3600000000LL;
    t -= hour * 3600000000LL;
    int64_t min = t / 60000000LL;
    t -= min * 60000000LL;
    int64_t sec = t / usecs_per_sec;
    int64_t fsec = t - sec * usecs_per_sec;
    std::string o;
    bool is_before = false, is_zero = true;
    char buf[96];
    const interval_style style = z ? z->intervals : interval_style::postgres;
    switch (style)
    {
    case interval_style::sql_standard:
    {
        const bool has_negative = year < 0 || mon < 0 || mday < 0 || hour < 0 || min < 0 || sec < 0 || fsec < 0;
        const bool has_positive = year > 0 || mon > 0 || mday > 0 || hour > 0 || min > 0 || sec > 0 || fsec > 0;
        const bool has_year_month = year != 0 || mon != 0;
        const bool has_day_time = mday != 0 || hour != 0 || min != 0 || sec != 0 || fsec != 0;
        const bool sql_standard_value = !(has_negative && has_positive) && !(has_year_month && has_day_time);
        if (has_negative && sql_standard_value)
        {
            o += '-';
            year = -year, mon = -mon, mday = -mday, hour = -hour, min = -min, sec = -sec, fsec = -fsec;
        }
        if (!has_negative && !has_positive)
            o += '0';
        else if (!sql_standard_value)
        {
            const char ys = year < 0 || mon < 0 ? '-' : '+', ds = mday < 0 ? '-' : '+',
                       ss = hour < 0 || min < 0 || sec < 0 || fsec < 0 ? '-' : '+';
            std::snprintf(buf, sizeof buf, "%c%lld-%lld %c%lld %c%lld:%02lld:", ys, std::llabs(year), std::llabs(mon), ds,
                          std::llabs(mday), ss, std::llabs(hour), std::llabs(min));
            o += buf;
            append_seconds(o, sec, fsec, 6, true);
        }
        else if (has_year_month)
        {
            std::snprintf(buf, sizeof buf, "%lld-%lld", static_cast<long long>(year), static_cast<long long>(mon));
            o += buf;
        }
        else
        {
            if (mday != 0)
                std::snprintf(buf, sizeof buf, "%lld %lld:%02lld:", static_cast<long long>(mday), static_cast<long long>(hour),
                              static_cast<long long>(min));
            else
                std::snprintf(buf, sizeof buf, "%lld:%02lld:", static_cast<long long>(hour), static_cast<long long>(min));
            o += buf;
            append_seconds(o, sec, fsec, 6, true);
        }
        break;
    }
    case interval_style::iso_8601:
    {
        if (year == 0 && mon == 0 && mday == 0 && hour == 0 && min == 0 && sec == 0 && fsec == 0)
            return "PT0S";
        const auto part = [&](int64_t v, char unit) {
            if (v != 0)
                o += std::to_string(v) + unit;
        };
        o += 'P';
        part(year, 'Y');
        part(mon, 'M');
        part(mday, 'D');
        if (hour != 0 || min != 0 || sec != 0 || fsec != 0)
            o += 'T';
        part(hour, 'H');
        part(min, 'M');
        if (sec != 0 || fsec != 0)
        {
            if (sec < 0 || fsec < 0)
                o += '-';
            append_seconds(o, sec, fsec, 6, false);
            o += 'S';
        }
        break;
    }
    case interval_style::postgres:
    {
        const auto part = [&](int64_t v, const char* units) {
            if (v == 0)
                return;
            std::snprintf(buf, sizeof buf, "%s%s%lld %s%s", !is_zero ? " " : "", is_before && v > 0 ? "+" : "",
                          static_cast<long long>(v), units, v != 1 ? "s" : "");
            o += buf;
            is_before = v < 0;
            is_zero = false;
        };
        part(year, "year");
        part(mon, "mon");
        part(mday, "day");
        if (is_zero || hour != 0 || min != 0 || sec != 0 || fsec != 0)
        {
            const bool minus = hour < 0 || min < 0 || sec < 0 || fsec < 0;
            std::snprintf(buf, sizeof buf, "%s%s%02lld:%02lld:", is_zero ? "" : " ", minus ? "-" : is_before ? "+" : "",
                          std::llabs(hour), std::llabs(min));
            o += buf;
            append_seconds(o, sec, fsec, 6, true);
        }
        break;
    }
    case interval_style::postgres_verbose:
    {
        o += '@';
        const auto part = [&](int64_t v, const char* units) {
            if (v == 0)
                return;
            if (is_zero)
            {
                is_before = v < 0;
                v = std::llabs(v);
            }
            else if (is_before)
                v = -v;
            std::snprintf(buf, sizeof buf, " %lld %s%s", static_cast<long long>(v), units, v == 1 ? "" : "s");
            o += buf;
            is_zero = false;
        };
        part(year, "year");
        part(mon, "mon");
        part(mday, "day");
        part(hour, "hour");
        part(min, "min");
        if (sec != 0 || fsec != 0)
        {
            o += ' ';
            if (sec < 0 || (sec == 0 && fsec < 0))
            {
                if (is_zero)
                    is_before = true;
                else if (!is_before)
                    o += '-';
            }
            else if (is_before)
                o += '-';
            append_seconds(o, sec, fsec, 6, false);
            o += std::llabs(sec) != 1 || fsec != 0 ? " secs" : " sec";
            is_zero = false;
        }
        if (is_zero)
            o += " 0";
        if (is_before)
            o += " ago";
        break;
    }
    }
    return o;
}

// ── interval input ──────────────────────────────────────────────────────────
// interval_in of Postgres 18: ParseDateTime's fields read by DecodeInterval (units, h:m:s, y-m, "ago", the
// sql_standard sign of IntervalStyle), else the text as ISO 8601 (P1Y2M, P0001-02-03T04:05:06), then the typmod.

namespace
{

// Postgres' INTERVAL_MASK bits of the fields, as atttypmod carries them; the full range is 0x7fff.
enum : int { f_month = 2, f_year = 4, f_day = 8, f_hour = 1024, f_minute = 2048, f_second = 4096 };
constexpr int full_range = 0x7fff;

enum : int
{
    AGO = 19, WEEK = 24, DECADE = 25, CENTURY = 26, MILLENNIUM = 27
};
enum : int
{
    DTK_DELTA = 17, DTK_WEEK = 22, DTK_QUARTER = 24, DTK_DECADE = 26, DTK_CENTURY = 27, DTK_MILLENNIUM = 28,
    DTK_MILLISEC = 29, DTK_MICROSEC = 30, DTK_TZ_HOUR = 34, DTK_TZ_MINUTE = 35, DTERR_INTERVAL_OVERFLOW = -4
};
constexpr int ALL_SECS_M = dtk_m(SECOND) | dtk_m(MILLISECOND) | dtk_m(MICROSECOND);

// deltatktbl.
constexpr token delta_tokens[] = {
    {"@", IGNORE_DTF, 0}, {"ago", AGO, 0}, {"c", UNITS, DTK_CENTURY}, {"cent", UNITS, DTK_CENTURY},
    {"centuries", UNITS, DTK_CENTURY}, {"century", UNITS, DTK_CENTURY}, {"d", UNITS, DTK_DAY}, {"day", UNITS, DTK_DAY},
    {"days", UNITS, DTK_DAY}, {"dec", UNITS, DTK_DECADE}, {"decade", UNITS, DTK_DECADE},
    {"decades", UNITS, DTK_DECADE}, {"decs", UNITS, DTK_DECADE}, {"h", UNITS, DTK_HOUR}, {"hour", UNITS, DTK_HOUR},
    {"hours", UNITS, DTK_HOUR}, {"hr", UNITS, DTK_HOUR}, {"hrs", UNITS, DTK_HOUR}, {"m", UNITS, DTK_MINUTE},
    {"microsecon", UNITS, DTK_MICROSEC}, {"mil", UNITS, DTK_MILLENNIUM}, {"millennia", UNITS, DTK_MILLENNIUM},
    {"millennium", UNITS, DTK_MILLENNIUM}, {"millisecon", UNITS, DTK_MILLISEC}, {"mils", UNITS, DTK_MILLENNIUM},
    {"min", UNITS, DTK_MINUTE}, {"mins", UNITS, DTK_MINUTE}, {"minute", UNITS, DTK_MINUTE},
    {"minutes", UNITS, DTK_MINUTE}, {"mon", UNITS, DTK_MONTH}, {"mons", UNITS, DTK_MONTH},
    {"month", UNITS, DTK_MONTH}, {"months", UNITS, DTK_MONTH}, {"ms", UNITS, DTK_MILLISEC},
    {"msec", UNITS, DTK_MILLISEC}, {"millisecond", UNITS, DTK_MILLISEC}, {"mseconds", UNITS, DTK_MILLISEC},
    {"msecs", UNITS, DTK_MILLISEC}, {"qtr", UNITS, DTK_QUARTER}, {"quarter", UNITS, DTK_QUARTER},
    {"s", UNITS, DTK_SECOND}, {"sec", UNITS, DTK_SECOND}, {"second", UNITS, DTK_SECOND},
    {"seconds", UNITS, DTK_SECOND}, {"secs", UNITS, DTK_SECOND}, {"timezone", UNITS, DTK_TZ},
    {"timezone_h", UNITS, DTK_TZ_HOUR}, {"timezone_m", UNITS, DTK_TZ_MINUTE}, {"us", UNITS, DTK_MICROSEC},
    {"usec", UNITS, DTK_MICROSEC}, {"microsecond", UNITS, DTK_MICROSEC}, {"useconds", UNITS, DTK_MICROSEC},
    {"usecs", UNITS, DTK_MICROSEC}, {"w", UNITS, DTK_WEEK}, {"week", UNITS, DTK_WEEK}, {"weeks", UNITS, DTK_WEEK},
    {"y", UNITS, DTK_YEAR}, {"year", UNITS, DTK_YEAR}, {"years", UNITS, DTK_YEAR}, {"yr", UNITS, DTK_YEAR},
    {"yrs", UNITS, DTK_YEAR},
};

int decode_units(const std::string& lowtoken, int& val)
{
    const std::string_view k = std::string_view(lowtoken).substr(0, tok_max_len);
    for (const token& t : delta_tokens)
        if (std::string_view(t.name).substr(0, tok_max_len) == k)
            return val = t.value, t.type;
    return val = 0, UNKNOWN_FIELD;
}

// pg_itm_in: what the fields add up to before it becomes an interval.
struct itm_in
{
    int64_t usec{0};
    int32_t mday{0}, mon{0}, year{0};
};

bool adjust_fract_microseconds(double frac, int64_t scale, itm_in& r)
{
    if (frac == 0)
        return true;
    frac *= static_cast<double>(scale);
    int64_t usec = static_cast<int64_t>(frac);
    frac -= static_cast<double>(usec);
    if (frac > 0.5)
        ++usec;
    else if (frac < -0.5)
        --usec;
    return !__builtin_add_overflow(r.usec, usec, &r.usec);
}

bool adjust_fract_days(double frac, int scale, itm_in& r)
{
    if (frac == 0)
        return true;
    frac *= scale;
    const int extra = static_cast<int>(frac);
    if (__builtin_add_overflow(r.mday, extra, &r.mday))
        return false;
    return adjust_fract_microseconds(frac - extra, usecs_per_day, r);
}

bool adjust_fract_years(double frac, int scale, itm_in& r)
{
    const int extra = static_cast<int>(std::rint(frac * scale * 12));
    return !__builtin_add_overflow(r.mon, extra, &r.mon);
}

bool adjust_microseconds(int64_t val, double fval, int64_t scale, itm_in& r)
{
    int64_t p = 0;
    if (__builtin_mul_overflow(val, scale, &p) || __builtin_add_overflow(r.usec, p, &r.usec))
        return false;
    return adjust_fract_microseconds(fval, scale, r);
}

bool adjust_days(int64_t val, int scale, itm_in& r)
{
    int32_t d = 0;
    return val >= INT32_MIN && val <= INT32_MAX && !__builtin_mul_overflow(static_cast<int32_t>(val), scale, &d) &&
           !__builtin_add_overflow(r.mday, d, &r.mday);
}

bool adjust_months(int64_t val, itm_in& r)
{
    return val >= INT32_MIN && val <= INT32_MAX && !__builtin_add_overflow(r.mon, static_cast<int32_t>(val), &r.mon);
}

bool adjust_years(int64_t val, int scale, itm_in& r)
{
    int32_t y = 0;
    return val >= INT32_MIN && val <= INT32_MAX && !__builtin_mul_overflow(static_cast<int32_t>(val), scale, &y) &&
           !__builtin_add_overflow(r.year, y, &r.year);
}

// DecodeTimeForInterval: h:m[:s[.f]] (or m:s.f, or m:s in a MINUTE TO SECOND range) as microseconds.
int decode_time_for_interval(const std::string& s, int range, int& tmask, itm_in& r)
{
    tmask = TIME_M;
    const char* b = s.c_str();
    char* e = nullptr;
    errno = 0;
    int64_t hour = std::strtoll(b, &e, 10);
    if (errno == ERANGE)
        return DTERR_FIELD_OVERFLOW;
    size_t cp = static_cast<size_t>(e - b);
    if (cp >= s.size() || s[cp] != ':')
        return DTERR_BAD_FORMAT;
    int min = 0, sec = 0;
    int64_t fsec = 0;
    if (!str_to_int(s, cp + 1, min, cp))
        return DTERR_FIELD_OVERFLOW;
    if (cp == s.size())
    {
        if (range == (f_minute | f_second))
        {
            if (hour > INT32_MAX || hour < INT32_MIN)
                return DTERR_FIELD_OVERFLOW;
            sec = min;
            min = static_cast<int>(hour);
            hour = 0;
        }
    }
    else if (s[cp] == '.')
    {
        if (const int r2 = parse_fractional_second(s.substr(cp), fsec))
            return r2;
        if (hour > INT32_MAX || hour < INT32_MIN)
            return DTERR_FIELD_OVERFLOW;
        sec = min;
        min = static_cast<int>(hour);
        hour = 0;
    }
    else if (s[cp] == ':')
    {
        if (!str_to_int(s, cp + 1, sec, cp))
            return DTERR_FIELD_OVERFLOW;
        if (cp < s.size() && s[cp] == '.')
        {
            if (const int r2 = parse_fractional_second(s.substr(cp), fsec))
                return r2;
        }
        else if (cp != s.size())
            return DTERR_BAD_FORMAT;
    }
    else
        return DTERR_BAD_FORMAT;
    if (hour < 0 || min < 0 || min > 59 || sec < 0 || sec > 60 || fsec < 0 || fsec > usecs_per_sec)
        return DTERR_FIELD_OVERFLOW;
    r.usec = fsec;
    if (!adjust_microseconds(hour, 0, 3600000000LL, r) || !adjust_microseconds(min, 0, 60000000LL, r) ||
        !adjust_microseconds(sec, 0, usecs_per_sec, r))
        return DTERR_FIELD_OVERFLOW;
    return 0;
}

int decode_interval(std::vector<std::string>& field, std::vector<int>& ftype, int range, bool sql_standard,
                    int& dtype, itm_in& r)
{
    bool force_negative = false, is_before = false, parsing_unit_val = false;
    int fmask = 0, tmask = 0, type = IGNORE_DTF, uval = 0;
    dtype = DTK_DELTA;
    r = itm_in{};
    const int nf = static_cast<int>(field.size());
    // sql_standard: a leading '-' with no other sign makes every field negative (-1 2:03:04).
    if (sql_standard && nf > 0 && field[0][0] == '-')
    {
        force_negative = true;
        for (int i = 1; i < nf; ++i)
            if (field[static_cast<size_t>(i)][0] == '-' || field[static_cast<size_t>(i)][0] == '+')
            {
                force_negative = false;
                break;
            }
    }
    for (int i = nf - 1; i >= 0; --i)
    {
        const std::string& f = field[static_cast<size_t>(i)];
        switch (ftype[static_cast<size_t>(i)])
        {
        case DTK_TIME:
            if (const int e = decode_time_for_interval(f, range, tmask, r))
                return e;
            if (force_negative && r.usec > 0)
                r.usec = -r.usec;
            type = DTK_DAY;
            parsing_unit_val = false;
            break;
        case DTK_TZ:
            // A signed time (-02:03:04); otherwise a signed number, read below.
            if (f.find(':', 1) != std::string::npos)
            {
                itm_in t = r;
                if (decode_time_for_interval(f.substr(1), range, tmask, t) == 0)
                {
                    r = t;
                    if (f[0] == '-')
                    {
                        if (r.usec == INT64_MIN)
                            return DTERR_FIELD_OVERFLOW;
                        r.usec = -r.usec;
                    }
                    if (force_negative && r.usec > 0)
                        r.usec = -r.usec;
                    type = DTK_DAY;
                    parsing_unit_val = false;
                    break;
                }
            }
            [[fallthrough]];
        case DTK_DATE:
        case DTK_NUMBER:
        {
            if (type == IGNORE_DTF)
            {
                // A number without a unit takes the range's lowest field.
                switch (range)
                {
                case f_year: type = DTK_YEAR; break;
                case f_month:
                case f_year | f_month: type = DTK_MONTH; break;
                case f_day: type = DTK_DAY; break;
                case f_hour:
                case f_day | f_hour: type = DTK_HOUR; break;
                case f_minute:
                case f_hour | f_minute:
                case f_day | f_hour | f_minute: type = DTK_MINUTE; break;
                default: type = DTK_SECOND; break;
                }
            }
            const char* b = f.c_str();
            char* e = nullptr;
            errno = 0;
            int64_t val = std::strtoll(b, &e, 10);
            if (errno == ERANGE)
                return DTERR_FIELD_OVERFLOW;
            size_t cp = static_cast<size_t>(e - b);
            double fval = 0;
            if (cp < f.size() && f[cp] == '-')
            {
                // y-m.
                int val2 = 0;
                if (!str_to_int(f, cp + 1, val2, cp) || val2 < 0 || val2 >= 12)
                    return DTERR_FIELD_OVERFLOW;
                if (cp != f.size())
                    return DTERR_BAD_FORMAT;
                type = DTK_MONTH;
                if (f[0] == '-')
                    val2 = -val2;
                if (__builtin_mul_overflow(val, int64_t{12}, &val) || __builtin_add_overflow(val, int64_t{val2}, &val))
                    return DTERR_FIELD_OVERFLOW;
            }
            else if (cp < f.size() && f[cp] == '.')
            {
                if (const int e2 = parse_fraction(f.substr(cp), fval))
                    return e2;
                if (f[0] == '-')
                    fval = -fval;
            }
            else if (cp != f.size())
                return DTERR_BAD_FORMAT;
            tmask = 0;
            if (force_negative)
            {
                if (val > 0)
                    val = -val;
                if (fval > 0)
                    fval = -fval;
            }
            switch (type)
            {
            case DTK_MICROSEC:
                if (!adjust_microseconds(val, fval, 1, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(MICROSECOND);
                break;
            case DTK_MILLISEC:
                if (!adjust_microseconds(val, fval, 1000, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(MILLISECOND);
                break;
            case DTK_SECOND:
                if (!adjust_microseconds(val, fval, usecs_per_sec, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = fval == 0 ? dtk_m(SECOND) : ALL_SECS_M;
                break;
            case DTK_MINUTE:
                if (!adjust_microseconds(val, fval, 60000000LL, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(MINUTE);
                break;
            case DTK_HOUR:
                if (!adjust_microseconds(val, fval, 3600000000LL, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(HOUR);
                type = DTK_DAY;
                break;
            case DTK_DAY:
                if (!adjust_days(val, 1, r) || !adjust_fract_microseconds(fval, usecs_per_day, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(DAY);
                break;
            case DTK_WEEK:
                if (!adjust_days(val, 7, r) || !adjust_fract_days(fval, 7, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(WEEK);
                break;
            case DTK_MONTH:
                if (!adjust_months(val, r) || !adjust_fract_days(fval, 30, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(MONTH);
                break;
            case DTK_YEAR:
                if (!adjust_years(val, 1, r) || !adjust_fract_years(fval, 1, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(YEAR);
                break;
            case DTK_DECADE:
                if (!adjust_years(val, 10, r) || !adjust_fract_years(fval, 10, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(DECADE);
                break;
            case DTK_CENTURY:
                if (!adjust_years(val, 100, r) || !adjust_fract_years(fval, 100, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(CENTURY);
                break;
            case DTK_MILLENNIUM:
                if (!adjust_years(val, 1000, r) || !adjust_fract_years(fval, 1000, r))
                    return DTERR_FIELD_OVERFLOW;
                tmask = dtk_m(MILLENNIUM);
                break;
            default: return DTERR_BAD_FORMAT;
            }
            parsing_unit_val = false;
            break;
        }
        case DTK_STRING:
        case DTK_SPECIAL:
        {
            if (parsing_unit_val)
                return DTERR_BAD_FORMAT;
            type = decode_units(f, uval);
            if (type == UNKNOWN_FIELD)
                type = decode_special(f, uval);
            if (type == IGNORE_DTF)
                continue;
            tmask = 0;
            switch (type)
            {
            case UNITS:
                type = uval;
                parsing_unit_val = true;
                break;
            case AGO:
                if (i != nf - 1)
                    return DTERR_BAD_FORMAT;
                is_before = true;
                type = uval;
                break;
            case RESERV:
                tmask = DATE_M | TIME_M;
                if ((uval != DTK_LATE && uval != DTK_EARLY) || i != nf - 1)
                    return DTERR_BAD_FORMAT;
                dtype = uval;
                break;
            default: return DTERR_BAD_FORMAT;
            }
            break;
        }
        default: return DTERR_BAD_FORMAT;
        }
        if (tmask & fmask)
            return DTERR_BAD_FORMAT;
        fmask |= tmask;
    }
    if (fmask == 0 || parsing_unit_val)
        return DTERR_BAD_FORMAT;
    if (is_before)
    {
        if (r.usec == INT64_MIN || r.mday == INT32_MIN || r.mon == INT32_MIN || r.year == INT32_MIN)
            return DTERR_FIELD_OVERFLOW;
        r.usec = -r.usec;
        r.mday = -r.mday;
        r.mon = -r.mon;
        r.year = -r.year;
    }
    return 0;
}

// ParseISO8601Number: a number of up to 1e15, split into its whole and fractional parts.
int parse_iso_number(const std::string& s, size_t& p, int64_t& ipart, double& fpart)
{
    if (p >= s.size() || !(is_digit(s[p]) || s[p] == '-' || s[p] == '.'))
        return DTERR_BAD_FORMAT;
    const char* b = s.c_str() + p;
    char* e = nullptr;
    errno = 0;
    const double v = std::strtod(b, &e);
    if (e == b || errno != 0)
        return DTERR_BAD_FORMAT;
    p += static_cast<size_t>(e - b);
    if (std::isnan(v) || v < -1.0e15 || v > 1.0e15)
        return DTERR_FIELD_OVERFLOW;
    ipart = v >= 0 ? static_cast<int64_t>(std::floor(v)) : static_cast<int64_t>(-std::floor(-v));
    fpart = v - static_cast<double>(ipart);
    return 0;
}

size_t iso_integer_width(const std::string& s, size_t p)
{
    if (p < s.size() && s[p] == '-')
        ++p;
    size_t n = 0;
    while (p + n < s.size() && is_digit(s[p + n]))
        ++n;
    return n;
}

// DecodeISO8601Interval: the designator form (P1Y2M3DT4H5M6S) and the alternative one (P0001-02-03T04:05:06).
int decode_iso8601_interval(const std::string& str, itm_in& r)
{
    r = itm_in{};
    if (str.size() < 2 || str[0] != 'P')
        return DTERR_BAD_FORMAT;
    bool datepart = true, havefield = false;
    size_t p = 1;
    while (p < str.size())
    {
        if (str[p] == 'T')
        {
            datepart = false;
            havefield = false;
            ++p;
            continue;
        }
        const size_t fieldstart = p;
        int64_t val = 0;
        double fval = 0;
        if (const int e = parse_iso_number(str, p, val, fval))
            return e;
        const char unit = p < str.size() ? str[p++] : '\0';
        if (datepart)
        {
            switch (unit)
            {
            case 'Y':
                if (!adjust_years(val, 1, r) || !adjust_fract_years(fval, 1, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case 'M':
                if (!adjust_months(val, r) || !adjust_fract_days(fval, 30, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case 'W':
                if (!adjust_days(val, 7, r) || !adjust_fract_days(fval, 7, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case 'D':
                if (!adjust_days(val, 1, r) || !adjust_fract_microseconds(fval, usecs_per_day, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case 'T':
            case '\0':
                if (iso_integer_width(str, fieldstart) == 8 && !havefield)
                {
                    if (!adjust_years(val / 10000, 1, r) || !adjust_months((val / 100) % 100, r) ||
                        !adjust_days(val % 100, 1, r) || !adjust_fract_microseconds(fval, usecs_per_day, r))
                        return DTERR_FIELD_OVERFLOW;
                    if (unit == '\0')
                        return 0;
                    datepart = false;
                    havefield = false;
                    continue;
                }
                [[fallthrough]];
            case '-':
                if (havefield)
                    return DTERR_BAD_FORMAT;
                if (!adjust_years(val, 1, r) || !adjust_fract_years(fval, 1, r))
                    return DTERR_FIELD_OVERFLOW;
                if (unit == '\0')
                    return 0;
                if (unit == 'T')
                {
                    datepart = false;
                    havefield = false;
                    continue;
                }
                if (const int e = parse_iso_number(str, p, val, fval))
                    return e;
                if (!adjust_months(val, r) || !adjust_fract_days(fval, 30, r))
                    return DTERR_FIELD_OVERFLOW;
                if (p == str.size())
                    return 0;
                if (str[p] == 'T')
                {
                    datepart = false;
                    havefield = false;
                    continue;
                }
                if (str[p] != '-')
                    return DTERR_BAD_FORMAT;
                ++p;
                if (const int e = parse_iso_number(str, p, val, fval))
                    return e;
                if (!adjust_days(val, 1, r) || !adjust_fract_microseconds(fval, usecs_per_day, r))
                    return DTERR_FIELD_OVERFLOW;
                if (p == str.size())
                    return 0;
                if (str[p] == 'T')
                {
                    datepart = false;
                    havefield = false;
                    continue;
                }
                return DTERR_BAD_FORMAT;
            default: return DTERR_BAD_FORMAT;
            }
        }
        else
        {
            switch (unit)
            {
            case 'H':
                if (!adjust_microseconds(val, fval, 3600000000LL, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case 'M':
                if (!adjust_microseconds(val, fval, 60000000LL, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case 'S':
                if (!adjust_microseconds(val, fval, usecs_per_sec, r))
                    return DTERR_FIELD_OVERFLOW;
                break;
            case '\0':
                if (iso_integer_width(str, fieldstart) == 6 && !havefield)
                {
                    if (!adjust_microseconds(val / 10000, 0, 3600000000LL, r) ||
                        !adjust_microseconds((val / 100) % 100, 0, 60000000LL, r) ||
                        !adjust_microseconds(val % 100, 0, usecs_per_sec, r) || !adjust_fract_microseconds(fval, 1, r))
                        return DTERR_FIELD_OVERFLOW;
                    return 0;
                }
                [[fallthrough]];
            case ':':
                if (havefield)
                    return DTERR_BAD_FORMAT;
                if (!adjust_microseconds(val, fval, 3600000000LL, r))
                    return DTERR_FIELD_OVERFLOW;
                if (unit == '\0')
                    return 0;
                if (const int e = parse_iso_number(str, p, val, fval))
                    return e;
                if (!adjust_microseconds(val, fval, 60000000LL, r))
                    return DTERR_FIELD_OVERFLOW;
                if (p == str.size())
                    return 0;
                if (str[p] != ':')
                    return DTERR_BAD_FORMAT;
                ++p;
                if (const int e = parse_iso_number(str, p, val, fval))
                    return e;
                if (!adjust_microseconds(val, fval, usecs_per_sec, r))
                    return DTERR_FIELD_OVERFLOW;
                if (p == str.size())
                    return 0;
                return DTERR_BAD_FORMAT;
            default: return DTERR_BAD_FORMAT;
            }
        }
        havefield = true;
    }
    return 0;
}

}   // namespace

interval_v apply_interval_typmod(interval_v iv, int32_t typmod, bool* overflow)
{
    // AdjustIntervalForTypmod: none for no typmod or an infinity.
    if (typmod < 0 || interval_infinite(iv))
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
    {
        // Half a unit added away from zero, then truncated, refused past int64.
        static constexpr int64_t scales[] = {1000000, 100000, 10000, 1000, 100, 10};
        const int64_t scale = scales[precision], half = scale / 2;
        if (iv.micros >= 0 ? __builtin_add_overflow(iv.micros, half, &iv.micros)
                           : __builtin_sub_overflow(iv.micros, half, &iv.micros))
        {
            if (overflow)
                *overflow = true;
            return iv;
        }
        iv.micros -= iv.micros % scale;
    }
    return iv;
}

int32_t interval_typmod(std::string_view fields, int32_t precision)
{
    const std::string f = lower(fields);
    int range = full_range;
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

std::string interval_typmod_text(int32_t typmod)
{
    if (typmod < 0)
        return "";
    std::string s;
    switch ((typmod >> 16) & 0x7fff)
    {
    case f_year: s = " year"; break;
    case f_month: s = " month"; break;
    case f_day: s = " day"; break;
    case f_hour: s = " hour"; break;
    case f_minute: s = " minute"; break;
    case f_second: s = " second"; break;
    case f_year | f_month: s = " year to month"; break;
    case f_day | f_hour: s = " day to hour"; break;
    case f_day | f_hour | f_minute: s = " day to minute"; break;
    case f_day | f_hour | f_minute | f_second: s = " day to second"; break;
    case f_hour | f_minute: s = " hour to minute"; break;
    case f_hour | f_minute | f_second: s = " hour to second"; break;
    case f_minute | f_second: s = " minute to second"; break;
    default: break;
    }
    if ((typmod & 0xffff) != 0xffff)
        s += "(" + std::to_string(typmod & 0xffff) + ")";
    return s;
}

bool parse_interval(std::string_view input, int32_t typmod, interval_v& out, db_error& e, const zone* z)
{
    const int range = typmod >= 0 ? (typmod >> 16) & 0x7fff : full_range;
    std::vector<std::string> field;
    std::vector<int> ftype;
    itm_in r;
    int dtype = DTK_DELTA;
    int dterr = parse_fields(input, field, ftype);
    if (dterr == 0)
        dterr = decode_interval(field, ftype, range, z && z->intervals == interval_style::sql_standard, dtype, r);
    if (dterr == DTERR_BAD_FORMAT)
    {
        dtype = DTK_DELTA;
        dterr = decode_iso8601_interval(std::string(input), r);
    }
    if (dterr != 0)
    {
        const std::string q = "\"" + std::string(input) + "\"";
        e = dterr == DTERR_FIELD_OVERFLOW ? err("22015", "interval field value out of range: " + q)
                                          : err("22007", "invalid input syntax for type interval: " + q);
        return false;
    }
    if (dtype == DTK_LATE || dtype == DTK_EARLY)
    {
        out = dtype == DTK_LATE ? interval_pos_inf : interval_neg_inf;
        return true;
    }
    // itmin2interval.
    int64_t months = 0;
    if (__builtin_mul_overflow(static_cast<int64_t>(r.year), int64_t{12}, &months) ||
        __builtin_add_overflow(months, static_cast<int64_t>(r.mon), &months) || months > INT32_MAX || months < INT32_MIN)
    {
        e = err("22008", "interval out of range");
        return false;
    }
    // Fields at the sentinels' values give the infinities, as itmin2interval lets them.
    interval_v iv{r.usec, r.mday, static_cast<int32_t>(months)};
    bool overflow = false;
    out = apply_interval_typmod(iv, typmod, &overflow);
    if (overflow)
    {
        e = err("22008", "interval out of range");
        return false;
    }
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

bool interval_negate(const interval_v& a, interval_v& out)
{
    if (const int inf = interval_infinite(a))
        return out = inf > 0 ? interval_neg_inf : interval_pos_inf, true;
    if (a.micros == INT64_MIN || a.days == INT32_MIN || a.months == INT32_MIN)
        return false;
    out = interval_v{-a.micros, -a.days, -a.months};
    return !interval_infinite(out);
}

bool interval_sub(const interval_v& a, const interval_v& b, interval_v& out)
{
    const int ia = interval_infinite(a), ib = interval_infinite(b);
    if (ia)
    {
        if (ia == ib)
            return false;
        return out = a, true;
    }
    if (ib)
        return out = ib > 0 ? interval_neg_inf : interval_pos_inf, true;
    if (__builtin_sub_overflow(a.micros, b.micros, &out.micros) || __builtin_sub_overflow(a.days, b.days, &out.days) ||
        __builtin_sub_overflow(a.months, b.months, &out.months))
        return false;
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
    // FLOAT8_FITS_IN_INT32: from -2^31 up to but not including 2^31.
    const double months = a.months * f, days = a.days * f;
    const auto fits = [](double x) { return !std::isnan(x) && x >= -2147483648.0 && x < 2147483648.0; };
    if (!fits(months) || !fits(days))
        return false;
    int32_t rm = static_cast<int32_t>(months), rd = static_cast<int32_t>(days);
    const double month_remainder_days = tsround((a.months * f - rm) * 30);
    double sec_remainder = tsround((a.days * f - rd + month_remainder_days - static_cast<int>(month_remainder_days)) * 86400);
    if (std::fabs(sec_remainder) >= 86400)
    {
        if (__builtin_add_overflow(rd, static_cast<int>(sec_remainder / 86400), &rd))
            return false;
        sec_remainder -= static_cast<int>(sec_remainder / 86400) * 86400.0;
    }
    if (__builtin_add_overflow(rd, static_cast<int32_t>(month_remainder_days), &rd))
        return false;
    const double us = std::rint(a.micros * f + sec_remainder * 1e6);
    // FLOAT8_FITS_IN_INT64: from -2^63 up to but not including 2^63.
    if (std::isnan(us) || us < -9223372036854775808.0 || us >= 9223372036854775808.0)
        return false;
    out = interval_v{static_cast<int64_t>(us), rd, rm};
    return !interval_infinite(out);
}

interval_v justify_hours(interval_v iv, bool* overflow)
{
    if (interval_infinite(iv))
        return iv;
    int64_t whole = iv.micros / usecs_per_day;
    iv.micros -= whole * usecs_per_day;
    if (__builtin_add_overflow(iv.days, static_cast<int32_t>(whole), &iv.days) && overflow)
        *overflow = true;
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

interval_v justify_interval(interval_v r, bool* overflow)
{
    if (interval_infinite(r))
        return r;
    const auto months_plus = [&](int32_t m) {
        if (__builtin_add_overflow(r.months, m, &r.months) && overflow)
            *overflow = true;
    };
    // As Postgres: days into months first where both signs agree, then the time's whole days, then the signs evened.
    if ((r.days > 0 && r.micros > 0) || (r.days < 0 && r.micros < 0))
    {
        const int32_t wm = r.days / 30;
        r.days -= wm * 30;
        months_plus(wm);
    }
    const int64_t wd = r.micros / usecs_per_day;
    r.micros -= wd * usecs_per_day;
    r.days += static_cast<int32_t>(wd);
    const int32_t wm = r.days / 30;
    r.days -= wm * 30;
    months_plus(wm);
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

interval_v justify_days(interval_v iv, bool* overflow)
{
    if (interval_infinite(iv))
        return iv;
    const int32_t whole = iv.days / 30;
    iv.days -= whole * 30;
    if (__builtin_add_overflow(iv.months, whole, &iv.months) && overflow)
        *overflow = true;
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
        int64_t day_of = 0;
        if (__builtin_add_overflow(days_of(v.y, v.m, v.d), int64_t{iv.days}, &day_of) ||
            __builtin_mul_overflow(day_of, usecs_per_day, &local) || __builtin_add_overflow(local, time, &local))
            return false;
        t = from_local(local);
    }
    if (__builtin_add_overflow(t, iv.micros, &t))
        return false;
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
        if (f == "week")
            e.detail = "Months usually have fractional weeks.";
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
    const std::string f = unit_of(field, false);
    // An infinity stays one, for a unit that exists and that the type truncates to.
    if (ts == ts_pos_inf || ts == ts_neg_inf)
    {
        static const char* const units[] = {"microseconds", "milliseconds", "second", "minute", "hour", "day", "week",
                                            "month", "quarter", "year", "decade", "century", "millennium"};
        bool known = false;
        for (const char* u : units)
            known = known || f == u;
        if (!known)
        {
            const std::string type = tz ? "timestamp with time zone" : "timestamp without time zone";
            e = f.empty() ? err("22023", "unit \"" + lower(field) + "\" not recognized for type " + type)
                          : err("0A000", "unit \"" + lower(field) + "\" not supported for type " + type);
            return false;
        }
        out = ts;
        return true;
    }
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
std::string scaled(__int128 v, int scale)
{
    const bool neg = v < 0;
    unsigned __int128 m = neg ? static_cast<unsigned __int128>(-(v + 1)) + 1 : static_cast<unsigned __int128>(v);
    std::string d;
    do
    {
        d.insert(d.begin(), static_cast<char>('0' + static_cast<int>(m % 10)));
        m /= 10;
    } while (m);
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
            out = scaled(static_cast<__int128>(v) + epoch_days_1970 * usecs_per_day, 6);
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
        // There is no ISO year 0: before 1 AD the year counts one further back, as Postgres' isoyear does.
        out = std::to_string(f == "week" ? week : year <= 0 ? year - 1 : year);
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
        out = scaled(secs, 6);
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
        out = std::to_string(iv.months >= 0 ? (iv.months % 12) / 3 + 1 : -((-int64_t{iv.months} % 12) / 3 + 1));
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
