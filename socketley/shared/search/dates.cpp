#include "dates.h"

#include <algorithm>
#include <charconv>
#include <cstdio>

namespace socketley::search
{

namespace
{

// Howard Hinnant's days from the civil date and back, proleptic Gregorian.
int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

void civil_from_days(int64_t z, int64_t& y, unsigned& m, unsigned& d)
{
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y += m <= 2;
}

unsigned days_in_month(int64_t y, unsigned m)
{
    static constexpr unsigned n[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return m == 2 && leap ? 29 : n[m - 1];
}

constexpr int64_t day_ms = 86'400'000;

int64_t floor_div(int64_t a, int64_t b)
{
    return a / b - ((a % b != 0) && ((a < 0) != (b < 0)));
}

bool digits(std::string_view s, size_t at, size_t n, unsigned& out)
{
    if (at + n > s.size())
        return false;
    out = 0;
    for (size_t i = 0; i < n; ++i)
    {
        const char c = s[at + i];
        if (c < '0' || c > '9')
            return false;
        out = out * 10 + static_cast<unsigned>(c - '0');
    }
    return true;
}

}   // namespace

bool parse_offset(std::string_view tz, int& offset_minutes)
{
    offset_minutes = 0;
    if (tz == "Z" || tz == "UTC" || tz == "Etc/UTC" || tz == "GMT" || tz.empty())
        return true;
    if (tz[0] != '+' && tz[0] != '-')
        return false;
    unsigned h = 0, m = 0;
    if (!digits(tz, 1, 2, h))
        return false;
    size_t at = 3;
    if (at < tz.size() && tz[at] == ':')
        ++at;
    if (at < tz.size() && !digits(tz, at, 2, m))
        return false;
    if (at < tz.size() && at + 2 != tz.size())
        return false;
    if (h > 23 || m > 59)
        return false;
    offset_minutes = static_cast<int>(h * 60 + m) * (tz[0] == '-' ? -1 : 1);
    return true;
}

bool parse_iso_date(std::string_view s, int64_t& ms)
{
    unsigned y = 0, mo = 0, d = 0;
    if (s.size() < 10 || !digits(s, 0, 4, y) || s[4] != '-' || !digits(s, 5, 2, mo) || s[7] != '-' ||
        !digits(s, 8, 2, d) || mo < 1 || mo > 12 || d < 1 || d > days_in_month(y, mo))
        return false;
    int64_t t = days_from_civil(y, mo, d) * day_ms;
    size_t at = 10;
    int offset = 0;
    if (at < s.size() && (s[at] == 'T' || s[at] == ' '))
    {
        unsigned h = 0, mi = 0, se = 0;
        if (!digits(s, at + 1, 2, h) || h > 23)
            return false;
        at += 3;
        if (at < s.size() && s[at] == ':')
        {
            if (!digits(s, at + 1, 2, mi) || mi > 59)
                return false;
            at += 3;
            if (at < s.size() && s[at] == ':')
            {
                if (!digits(s, at + 1, 2, se) || se > 60)
                    return false;
                at += 3;
                if (at < s.size() && (s[at] == '.' || s[at] == ','))
                {
                    ++at;
                    unsigned frac = 0, n = 0;
                    while (at < s.size() && s[at] >= '0' && s[at] <= '9')
                    {
                        if (n < 3)
                            frac = frac * 10 + static_cast<unsigned>(s[at] - '0');
                        ++n;
                        ++at;
                    }
                    if (n == 0)
                        return false;
                    while (n < 3)
                    {
                        frac *= 10;
                        ++n;
                    }
                    t += frac;
                }
            }
        }
        t += (static_cast<int64_t>(h) * 3600 + mi * 60 + se) * 1000;
    }
    if (at < s.size())
    {
        if (!parse_offset(s.substr(at), offset))
            return false;
    }
    ms = t - static_cast<int64_t>(offset) * 60'000;
    return true;
}

bool parse_date_value(std::string_view s, int64_t& ms, bool seconds)
{
    if (parse_iso_date(s, ms))
        return true;
    int64_t n = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    if (s.empty() || r.ec != std::errc{} || r.ptr != s.data() + s.size())
        return false;
    ms = seconds ? n * 1000 : n;
    return true;
}

std::string format_iso_date(int64_t ms, int offset_minutes)
{
    const int64_t local = ms + static_cast<int64_t>(offset_minutes) * 60'000;
    const int64_t days = floor_div(local, day_ms);
    int64_t rest = local - days * day_ms;
    int64_t y = 0;
    unsigned m = 0, d = 0;
    civil_from_days(days, y, m, d);
    const int h = static_cast<int>(rest / 3'600'000);
    rest %= 3'600'000;
    const int mi = static_cast<int>(rest / 60'000);
    rest %= 60'000;
    const int se = static_cast<int>(rest / 1000);
    const int milli = static_cast<int>(rest % 1000);
    char b[48];
    if (offset_minutes == 0)
        std::snprintf(b, sizeof b, "%04lld-%02u-%02uT%02d:%02d:%02d.%03dZ", static_cast<long long>(y), m, d, h, mi, se,
                      milli);
    else
    {
        const int a = offset_minutes < 0 ? -offset_minutes : offset_minutes;
        std::snprintf(b, sizeof b, "%04lld-%02u-%02uT%02d:%02d:%02d.%03d%c%02d:%02d", static_cast<long long>(y), m, d, h,
                      mi, se, milli, offset_minutes < 0 ? '-' : '+', a / 60, a % 60);
    }
    return b;
}

date_unit parse_calendar_unit(std::string_view s)
{
    if (s.starts_with('1') && s.size() > 1)
        s.remove_prefix(1);
    if (s == "y" || s == "year")
        return date_unit::year;
    if (s == "q" || s == "quarter")
        return date_unit::quarter;
    if (s == "M" || s == "month")
        return date_unit::month;
    if (s == "w" || s == "week")
        return date_unit::week;
    if (s == "d" || s == "day")
        return date_unit::day;
    if (s == "h" || s == "H" || s == "hour")
        return date_unit::hour;
    if (s == "m" || s == "minute")
        return date_unit::minute;
    if (s == "s" || s == "second")
        return date_unit::second;
    return date_unit::none;
}

int64_t round_down(int64_t ms, date_unit u, int offset_minutes)
{
    const int64_t off = static_cast<int64_t>(offset_minutes) * 60'000;
    const int64_t local = ms + off;
    const auto fixed = [&](int64_t step) { return floor_div(local, step) * step - off; };
    switch (u)
    {
    case date_unit::second: return fixed(1000);
    case date_unit::minute: return fixed(60'000);
    case date_unit::hour: return fixed(3'600'000);
    case date_unit::day: return fixed(day_ms);
    case date_unit::week:
    {
        // 1970-01-01 was a Thursday: weeks start three days later, on Monday the 5th.
        const int64_t days = floor_div(local, day_ms);
        const int64_t monday = days - ((days + 3) % 7 + 7) % 7;
        return monday * day_ms - off;
    }
    case date_unit::month:
    case date_unit::quarter:
    case date_unit::year:
    {
        int64_t y = 0;
        unsigned m = 0, d = 0;
        civil_from_days(floor_div(local, day_ms), y, m, d);
        if (u == date_unit::year)
            m = 1;
        else if (u == date_unit::quarter)
            m = (m - 1) / 3 * 3 + 1;
        return days_from_civil(y, m, 1) * day_ms - off;
    }
    case date_unit::none: break;
    }
    return ms;
}

int64_t add_units(int64_t ms, int64_t n, date_unit u, int offset_minutes)
{
    switch (u)
    {
    case date_unit::second: return ms + n * 1000;
    case date_unit::minute: return ms + n * 60'000;
    case date_unit::hour: return ms + n * 3'600'000;
    case date_unit::day: return ms + n * day_ms;
    case date_unit::week: return ms + n * 7 * day_ms;
    case date_unit::month:
    case date_unit::quarter:
    case date_unit::year:
    {
        const int64_t off = static_cast<int64_t>(offset_minutes) * 60'000;
        const int64_t local = ms + off;
        const int64_t days = floor_div(local, day_ms);
        const int64_t within = local - days * day_ms;
        int64_t y = 0;
        unsigned m = 0, d = 0;
        civil_from_days(days, y, m, d);
        const int64_t months = n * (u == date_unit::year ? 12 : u == date_unit::quarter ? 3 : 1);
        int64_t total = y * 12 + (m - 1) + months;
        const int64_t ny = floor_div(total, 12);
        const unsigned nm = static_cast<unsigned>(total - ny * 12) + 1;
        const unsigned nd = std::min(d, days_in_month(ny, nm));
        return days_from_civil(ny, nm, nd) * day_ms + within - off;
    }
    case date_unit::none: break;
    }
    return ms;
}

bool parse_fixed_interval(std::string_view s, int64_t& ms)
{
    int64_t n = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    if (r.ec != std::errc{} || n <= 0)
        return false;
    const std::string_view unit(r.ptr, static_cast<size_t>(s.data() + s.size() - r.ptr));
    int64_t per = 0;
    if (unit == "ms")
        per = 1;
    else if (unit == "s")
        per = 1000;
    else if (unit == "m")
        per = 60'000;
    else if (unit == "h")
        per = 3'600'000;
    else if (unit == "d")
        per = day_ms;
    else
        return false;
    ms = n * per;
    return true;
}

bool date_math(std::string_view s, int64_t now_ms, bool round_up, int offset_minutes, int64_t& ms)
{
    std::string_view rest;
    if (s.starts_with("now"))
    {
        ms = now_ms;
        rest = s.substr(3);
    }
    else
    {
        const size_t bars = s.find("||");
        const std::string_view date = bars == std::string_view::npos ? s : s.substr(0, bars);
        if (!parse_date_value(date, ms))
            return false;
        // A date without its own zone is read in the one the query names.
        if (offset_minutes && date.size() <= 23 && date.find_first_of("Z+") == std::string_view::npos &&
            (date.size() < 11 || date.find('-', 10) == std::string_view::npos))
            ms -= static_cast<int64_t>(offset_minutes) * 60'000;
        rest = bars == std::string_view::npos ? std::string_view() : s.substr(bars + 2);
    }
    while (!rest.empty())
    {
        const char op = rest[0];
        rest.remove_prefix(1);
        if (op == '/')
        {
            const date_unit u = parse_calendar_unit(rest.substr(0, 1));
            if (u == date_unit::none || rest.size() != 1)
                return false;
            ms = round_down(ms, u, offset_minutes);
            if (round_up)
                ms = add_units(ms, 1, u, offset_minutes) - 1;
            return true;
        }
        if (op != '+' && op != '-')
            return false;
        int64_t n = 1;
        size_t used = 0;
        if (!rest.empty() && rest[0] >= '0' && rest[0] <= '9')
        {
            const auto r = std::from_chars(rest.data(), rest.data() + rest.size(), n);
            used = static_cast<size_t>(r.ptr - rest.data());
        }
        if (used >= rest.size())
            return false;
        const date_unit u = parse_calendar_unit(rest.substr(used, 1));
        if (u == date_unit::none)
            return false;
        ms = add_units(ms, op == '-' ? -n : n, u, offset_minutes);
        rest.remove_prefix(used + 1);
    }
    return true;
}

}   // namespace socketley::search
