#pragma once
// Civil time in UTC by arithmetic (Howard Hinnant's days_from_civil and civil_from_days), never through gmtime_r and
// its time zone lock: a time's fields and back, ISO 8601 read, and the times a command line names. Lifted from the
// storage runtime's S3 names, where the over ten copies in the tree came from.
#include <charconv>
#include <cstdio>
#include <cstdint>
#include <string>
#include <string_view>

#include "duration_parse.h"

namespace socketley::civil
{

// A UTC time in its fields, by arithmetic rather than gmtime_r, which takes the time zone lock.
struct utc_fields
{
    int64_t  year;
    unsigned month, day, hour, minute, second, weekday, milli;
};

inline utc_fields utc_of(int64_t ms)
{
    int64_t s = ms / 1000, milli = ms % 1000;
    if (milli < 0)
    {
        milli += 1000;
        --s;
    }
    int64_t days = s / 86400, rem = s % 86400;
    if (rem < 0)
    {
        rem += 86400;
        --days;
    }
    utc_fields f{};
    f.weekday = static_cast<unsigned>((days % 7 + 11) % 7);
    // Howard Hinnant's civil_from_days.
    const int64_t z   = days + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const auto doe    = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp  = (5 * doy + 2) / 153;
    f.day    = doy - (153 * mp + 2) / 5 + 1;
    f.month  = mp < 10 ? mp + 3 : mp - 9;
    f.year   = static_cast<int64_t>(yoe) + era * 400 + (f.month <= 2);
    f.hour   = static_cast<unsigned>(rem / 3600);
    f.minute = static_cast<unsigned>(rem / 60 % 60);
    f.second = static_cast<unsigned>(rem % 60);
    f.milli  = static_cast<unsigned>(milli);
    return f;
}

inline int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const auto yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

// YYYY-MM-DD, optionally with THH:MM:SS, a fraction and Z or +00:00; `midnight` says whether the time was 00:00:00.000.
inline bool parse_iso8601(std::string_view s, int64_t& ms, bool& midnight)
{
    auto num = [&](size_t at, size_t n, unsigned& v) -> bool
    {
        if (at + n > s.size())
            return false;
        v = 0;
        for (size_t i = at; i < at + n; ++i)
        {
            if (s[i] < '0' || s[i] > '9')
                return false;
            v = v * 10 + static_cast<unsigned>(s[i] - '0');
        }
        return true;
    };
    unsigned y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (!num(0, 4, y) || s.size() < 10 || s[4] != '-' || !num(5, 2, mo) || s[7] != '-' || !num(8, 2, d))
        return false;
    static constexpr unsigned month_days[] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (mo < 1 || mo > 12 || d < 1 || d > month_days[mo - 1])
        return false;
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (mo == 2 && d == 29 && !leap)
        return false;
    size_t at = 10;
    bool zero_fraction = true;
    int64_t offset_s = 0;
    if (at < s.size())
    {
        if (s[at] != 'T' || !num(at + 1, 2, h) || s.size() < at + 9 || s[at + 3] != ':' || !num(at + 4, 2, mi) ||
            s[at + 6] != ':' || !num(at + 7, 2, se) || h > 23 || mi > 59 || se > 59)
            return false;
        at += 9;
        if (at < s.size() && s[at] == '.')
        {
            ++at;
            const size_t from = at;
            while (at < s.size() && s[at] >= '0' && s[at] <= '9')
            {
                zero_fraction = zero_fraction && s[at] == '0';
                ++at;
            }
            if (at == from)
                return false;
        }
        // Z, nothing, or an offset from UTC as +hh:mm or -hh:mm, which the time is taken back by.
        const std::string_view zone = s.substr(at);
        if (zone.size() == 6 && (zone[0] == '+' || zone[0] == '-') && zone[3] == ':')
        {
            unsigned oh = 0, om = 0;
            if (!num(at + 1, 2, oh) || !num(at + 4, 2, om) || oh > 23 || om > 59)
                return false;
            offset_s = (zone[0] == '+' ? 1 : -1) * static_cast<int64_t>(oh * 3600 + om * 60);
        }
        else if (zone != "Z" && !zone.empty())
            return false;
    }
    const int64_t secs = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - offset_s;
    ms = secs * 1000;
    midnight = secs % 86400 == 0 && zero_fraction;
    return true;
}

// 2006-01-02T15:04:05.000Z of a time in UTC ms.
inline std::string iso8601_of(int64_t ms)
{
    const utc_fields f = utc_of(ms);
    char buf[40];
    std::snprintf(buf, sizeof buf, "%04lld-%02u-%02uT%02u:%02u:%02u.%03uZ", static_cast<long long>(f.year), f.month,
                  f.day, f.hour, f.minute, f.second, f.milli);
    return buf;
}

// A time as a person types it on a command line, in UTC ms: an ISO date or date and time (2026-11-01,
// 2026-11-01T03:00:00Z, with an offset), a time of today (03:00 or 03:00:15; yesterday's when that is still ahead),
// a span back from now (-1h, 1h ago, 30m) or milliseconds since the epoch. False for anything else.
inline bool parse_when(std::string_view s, int64_t now_ms, int64_t& out)
{
    if (s.empty())
        return false;
    // A span back: "-1h", "1h ago", "90s ago".
    std::string_view span = s;
    bool back = false;
    if (span.front() == '-')
    {
        span.remove_prefix(1);
        back = true;
    }
    if (span.ends_with(" ago"))
    {
        span.remove_suffix(4);
        back = true;
    }
    if (back)
    {
        uint64_t secs = 0;
        if (parse_duration_seconds(span, 100ull * 365 * 86400, secs) != duration_parse::ok)
            return false;
        out = now_ms - static_cast<int64_t>(secs) * 1000;
        return true;
    }
    // A time of today: hh:mm or hh:mm:ss.
    if ((s.size() == 5 || s.size() == 8) && s[2] == ':' && (s.size() == 5 || s[5] == ':'))
    {
        unsigned h = 0, m = 0, sec = 0;
        const auto two = [&](size_t at, unsigned& v) {
            if (s[at] < '0' || s[at] > '9' || s[at + 1] < '0' || s[at + 1] > '9')
                return false;
            v = static_cast<unsigned>((s[at] - '0') * 10 + (s[at + 1] - '0'));
            return true;
        };
        if (!two(0, h) || !two(3, m) || (s.size() == 8 && !two(6, sec)) || h > 23 || m > 59 || sec > 59)
            return false;
        const int64_t day = (now_ms >= 0 ? now_ms : now_ms - 86399999) / 86400000 * 86400000;
        out = day + (static_cast<int64_t>(h) * 3600 + m * 60 + sec) * 1000;
        if (out > now_ms)
            out -= 86400000;
        return true;
    }
    if (s.size() >= 10 && s[4] == '-' && s[7] == '-')
    {
        bool midnight = false;
        // A date and a time without seconds, as people write it, read with them, a zone after it or not.
        std::string full(s);
        if (full.size() >= 16 && full[10] == 'T' && full[13] == ':' && (full.size() == 16 || full[16] != ':'))
            full.insert(16, ":00");
        return parse_iso8601(full, out, midnight);
    }
    // Milliseconds since the epoch, as Kafka's tools take a timestamp.
    int64_t v = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || v < 0)
        return false;
    out = v;
    return true;
}

}   // namespace socketley::civil
