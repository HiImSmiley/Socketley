// Time's functions past the core ones (plan sqldb_P61 6.3): to_char of times, intervals and numbers, to_timestamp and
// to_date by a template, make_date/time/timestamp(tz)/interval, date_bin, isfinite, clock_timestamp, as Postgres'
// formatting.c and timestamp.c answer them.
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <strings.h>

#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

const char* const month_names[] = {"January", "February", "March",     "April",   "May",      "June",
                                   "July",    "August",   "September", "October", "November", "December"};
const char* const day_names[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
const char* const roman_months[] = {"I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"};

int64_t fdiv(int64_t a, int64_t b) { return a / b - ((a % b != 0) && ((a < 0) != (b < 0))); }

// The fields of a time as to_char reads them.
struct fields
{
    int64_t year{2000};   // astronomical: 0 is 1 BC
    int month{1}, day{1};
    int64_t hour{0};
    int minute{0}, second{0};
    int64_t usec{0};
    int64_t days{0};      // since 2000-01-01, for the day of week, J and the ISO week
    int32_t offset{0};    // seconds east of UTC
    std::string abbr;
    bool has_zone{false}, is_interval{false};
};

fields of_timestamp(int64_t us, const zone* tz)
{
    fields f;
    if (tz)
    {
        const int64_t secs = fdiv(us, dt::usecs_per_sec);
        f.offset = dt::utc_offset(*tz, secs + 10957LL * 86400, &f.abbr);
        us += static_cast<int64_t>(f.offset) * dt::usecs_per_sec;
        f.has_zone = true;
    }
    f.days = fdiv(us, dt::usecs_per_day);
    const int64_t t = us - f.days * dt::usecs_per_day;
    const dt::ymd d = dt::ymd_of(f.days);
    f.year = d.y;
    f.month = d.m;
    f.day = d.d;
    f.hour = t / 3600000000LL;
    f.minute = static_cast<int>(t / 60000000LL % 60);
    f.second = static_cast<int>(t / 1000000 % 60);
    f.usec = t % 1000000;
    return f;
}

fields of_interval(const interval_v& iv)
{
    fields f;
    f.is_interval = true;
    f.year = iv.months / 12;
    f.month = static_cast<int>(iv.months % 12);
    f.day = iv.days;
    const int64_t t = iv.micros;
    f.hour = t / 3600000000LL;
    f.minute = static_cast<int>(t / 60000000LL % 60);
    f.second = static_cast<int>(t / 1000000 % 60);
    f.usec = t % 1000000;
    return f;
}

// ISO 8601: the year whose week holds the date's Thursday, and the week in it.
void iso_week(int64_t days, int64_t& year, int& week, int& weekday)
{
    const int64_t wd = ((days + 5) % 7 + 7) % 7;   // Monday 0
    weekday = static_cast<int>(wd) + 1;
    const int64_t thursday = days - wd + 3;
    year = dt::ymd_of(thursday).y;
    week = static_cast<int>((thursday - dt::days_of(year, 1, 1)) / 7 + 1);
}

// A number zero-padded to `width` characters, its sign among them ("%0*d").
std::string pad(int64_t v, int width, bool fm)
{
    std::string s = std::to_string(v < 0 ? -v : v);
    const int w = width - (v < 0 ? 1 : 0);
    if (!fm && static_cast<int>(s.size()) < w)
        s.insert(0, static_cast<size_t>(w) - s.size(), '0');
    return v < 0 ? "-" + s : s;
}

std::string ordinal(int64_t v, bool upper)
{
    const int64_t n = (v < 0 ? -v : v) % 100;
    const char* s = (n >= 11 && n <= 13) ? "th" : n % 10 == 1 ? "st" : n % 10 == 2 ? "nd" : n % 10 == 3 ? "rd" : "th";
    std::string r(s);
    if (upper)
        for (char& c : r)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return r;
}

std::string cased(std::string_view name, int mode)   // 0 UPPER, 1 Capitalized, 2 lower
{
    std::string s(name);
    for (size_t i = 0; i < s.size(); ++i)
        s[i] = static_cast<char>(mode == 0 ? std::toupper(static_cast<unsigned char>(s[i]))
                                 : mode == 2 || i > 0 ? std::tolower(static_cast<unsigned char>(s[i])) : s[i]);
    return s;
}

// The template's keywords, longest first where one begins another.
const char* const keywords[] = {
    "HH24", "HH12", "HH", "MI", "SSSSS", "SSSS", "SS", "MS", "US", "FF1", "FF2", "FF3", "FF4", "FF5", "FF6",
    "A.M.", "P.M.", "a.m.", "p.m.", "AM", "PM", "am", "pm", "Y,YYY", "YYYY", "YYY", "YY", "Y", "IDDD", "ID", "IW", "IYYY",
    "IYY", "IY", "I",
    "B.C.", "A.D.", "b.c.", "a.d.", "BC", "AD", "bc", "ad", "MONTH", "Month", "month", "MON", "Mon", "mon", "MM",
    "DAY", "Day", "day", "DY", "Dy", "dy", "DDD", "DD", "D", "WW", "W", "CC", "J", "Q", "RM", "rm",
    "TZH", "TZM", "TZ", "tz", "OF"};

// The keyword at the start of `f`: an exact one, else one whose case does not matter (hh24, yyyy, mi ...).
const char* keyword_at(std::string_view f)
{
    for (const char* k : keywords)
        if (f.starts_with(k))
            return k;
    static const char* const caseless[] = {"HH24", "HH12", "HH", "MI", "SSSSS", "SSSS", "SS", "MS", "US", "FF1", "FF2",
                                           "FF3", "FF4", "FF5", "FF6", "Y,YYY", "YYYY", "YYY", "YY", "Y", "IDDD", "ID",
                                           "IW", "IYYY", "IYY", "IY", "I", "MM", "DDD", "DD", "D", "WW", "W", "CC",
                                           "J", "Q", "TZH", "TZM", "OF"};
    for (const char* k : caseless)
    {
        const size_t n = std::strlen(k);
        if (f.size() >= n && strncasecmp(f.data(), k, n) == 0)
            return k;
    }
    return nullptr;
}

bool to_char_time(std::string_view fmt, const fields& f, std::string& out, db_error& e)
{
    for (size_t i = 0; i < fmt.size();)
    {
        if (fmt[i] == '"')
        {
            // A quoted literal, \" inside it.
            for (++i; i < fmt.size() && fmt[i] != '"'; ++i)
            {
                if (fmt[i] == '\\' && i + 1 < fmt.size())
                    ++i;
                out += fmt[i];
            }
            ++i;
            continue;
        }
        if (fmt[i] == '\\' && i + 1 < fmt.size() && fmt[i + 1] == '"')
        {
            out += '"';
            i += 2;
            continue;
        }
        bool fm = false, th = false, th_upper = false;
        size_t j = i;
        if (fmt.substr(j).starts_with("FM"))
        {
            fm = true;
            j += 2;
        }
        if (fmt.substr(j).starts_with("TM"))
            j += 2;
        const char* kw = keyword_at(fmt.substr(j));
        if (!kw)
        {
            out += fmt[i++];
            continue;
        }
        j += std::strlen(kw);
        if (fmt.substr(j).starts_with("TH") || fmt.substr(j).starts_with("th"))
        {
            th = true;
            th_upper = fmt[j] == 'T';
            j += 2;
        }
        const std::string_view k(kw);
        int64_t num = 0;
        bool numeric_field = true;
        std::string text;
        int width = 2;
        const int64_t hour12 = f.hour % 12 == 0 ? 12 : f.hour % 12;
        const int64_t ad_year = f.year > 0 ? f.year : 1 - f.year;   // the year as written, without its era
        const int dow = static_cast<int>(((f.days + 6) % 7 + 7) % 7);   // Sunday 0
        if (k == "HH24")
            num = f.hour;
        else if (k == "HH12" || k == "HH")
            num = hour12;
        else if (k == "MI")
            num = f.minute;
        else if (k == "SS")
            num = f.second;
        else if (k == "SSSS" || k == "SSSSS")
        {
            num = f.hour * 3600 + f.minute * 60 + f.second;
            width = 0;
        }
        else if (k == "MS")
        {
            num = f.usec / 1000;
            width = 3;
        }
        else if (k == "US")
        {
            num = f.usec;
            width = 6;
        }
        else if (k.starts_with("FF"))
        {
            const int n = k[2] - '0';
            num = f.usec;
            for (int d = 6; d > n; --d)
                num /= 10;
            width = n;
        }
        else if (k == "AM" || k == "PM")
        {
            numeric_field = false;
            text = f.hour % 24 < 12 ? "AM" : "PM";
        }
        else if (k == "am" || k == "pm")
        {
            numeric_field = false;
            text = f.hour % 24 < 12 ? "am" : "pm";
        }
        else if (k == "A.M." || k == "P.M.")
        {
            numeric_field = false;
            text = f.hour % 24 < 12 ? "A.M." : "P.M.";
        }
        else if (k == "a.m." || k == "p.m.")
        {
            numeric_field = false;
            text = f.hour % 24 < 12 ? "a.m." : "p.m.";
        }
        else if (k == "Y,YYY")
        {
            numeric_field = false;
            char buf[32];
            std::snprintf(buf, sizeof buf, "%lld,%03lld", static_cast<long long>(ad_year / 1000),
                          static_cast<long long>(ad_year % 1000));
            text = buf;
        }
        else if (k == "YYYY")
        {
            num = f.is_interval ? f.year : ad_year;
            width = 4;
        }
        else if (k == "YYY" || k == "YY" || k == "Y")
        {
            const int64_t mod = k.size() == 3 ? 1000 : k.size() == 2 ? 100 : 10;
            num = ad_year % mod;
            width = static_cast<int>(k.size());
        }
        else if (k.starts_with("I") && k.find('Y') != std::string_view::npos)
        {
            int64_t iy = 0;
            int w = 0, wd = 0;
            iso_week(f.days, iy, w, wd);
            const int64_t y = iy > 0 ? iy : 1 - iy;
            const size_t len = k.size();
            num = len == 4 ? y : y % (len == 3 ? 1000 : len == 2 ? 100 : 10);
            width = static_cast<int>(len);
        }
        else if (k == "I")
        {
            int64_t iy = 0;
            int w = 0, wd = 0;
            iso_week(f.days, iy, w, wd);
            num = (iy > 0 ? iy : 1 - iy) % 10;
            width = 1;
        }
        else if (k == "BC" || k == "AD" || k == "bc" || k == "ad" || k == "B.C." || k == "A.D." || k == "b.c." ||
                 k == "a.d.")
        {
            numeric_field = false;
            const bool bc = f.year <= 0;
            const bool dots = k.size() == 4, lower = std::islower(static_cast<unsigned char>(k[0])) != 0;
            text = dots ? (bc ? "B.C." : "A.D.") : (bc ? "BC" : "AD");
            if (lower)
                text = cased(text, 2);
        }
        else if (k == "MONTH" || k == "Month" || k == "month" || k == "MON" || k == "Mon" || k == "mon")
        {
            numeric_field = false;
            const int mode = k[1] == 'O' ? 0 : std::isupper(static_cast<unsigned char>(k[0])) ? 1 : 2;
            std::string name = month_names[(f.month - 1 + 12) % 12];
            if (k.size() == 3)
                name = name.substr(0, 3);
            text = cased(name, mode);
            if (k.size() == 5 && !fm)
                text.resize(9, ' ');
        }
        else if (k == "MM")
            num = f.month;
        else if (k == "DAY" || k == "Day" || k == "day" || k == "DY" || k == "Dy" || k == "dy")
        {
            numeric_field = false;
            const int mode = k[1] == 'A' || k[1] == 'Y' ? 0 : std::isupper(static_cast<unsigned char>(k[0])) ? 1 : 2;
            std::string name = day_names[dow];
            if (k.size() == 2)
                name = name.substr(0, 3);
            text = cased(name, mode);
            if (k.size() == 3 && !fm)
                text.resize(9, ' ');
        }
        else if (k == "DDD")
        {
            num = f.is_interval ? f.day : f.days - dt::days_of(f.year, 1, 1) + 1;
            width = 3;
        }
        else if (k == "IDDD")
        {
            int64_t iy = 0;
            int w = 0, wd = 0;
            iso_week(f.days, iy, w, wd);
            num = (w - 1) * 7 + wd;
            width = 3;
        }
        else if (k == "DD")
            num = f.day;
        else if (k == "D")
        {
            num = dow + 1;
            width = 1;
        }
        else if (k == "ID")
        {
            int64_t iy = 0;
            int w = 0, wd = 0;
            iso_week(f.days, iy, w, wd);
            num = wd;
            width = 1;
        }
        else if (k == "W")
        {
            num = (f.day - 1) / 7 + 1;
            width = 1;
        }
        else if (k == "WW")
            num = (f.days - dt::days_of(f.year, 1, 1)) / 7 + 1;
        else if (k == "IW")
        {
            int64_t iy = 0;
            int w = 0, wd = 0;
            iso_week(f.days, iy, w, wd);
            num = w;
        }
        else if (k == "CC")
        {
            // The century: 2001-2100 is 21; before 1 AD negative.
            num = f.year > 0 ? (f.year + 99) / 100 : -((99 - (f.year - 1)) / 100);
            if (f.is_interval)
                num = f.year / 100;
        }
        else if (k == "J")
        {
            num = f.days + 2451545;
            width = 0;
        }
        else if (k == "Q")
        {
            num = (f.month - 1) / 3 + 1;
            width = 1;
        }
        else if (k == "RM" || k == "rm")
        {
            numeric_field = false;
            text = roman_months[(f.month - 1 + 12) % 12];
            if (!fm)
                text.resize(4, ' ');
            if (k == "rm")
                text = cased(text, 2);
        }
        else if (k == "TZ" || k == "tz")
        {
            numeric_field = false;
            text = f.has_zone ? f.abbr : "";
            if (k == "tz")
                text = cased(text, 2);
        }
        else if (k == "TZH" || k == "TZM" || k == "OF")
        {
            numeric_field = false;
            const int32_t a = f.offset < 0 ? -f.offset : f.offset;
            char buf[16];
            if (k == "TZH")
                std::snprintf(buf, sizeof buf, "%c%02d", f.offset < 0 ? '-' : '+', a / 3600);
            else if (k == "TZM")
                std::snprintf(buf, sizeof buf, "%02d", a / 60 % 60);
            else if (a % 3600)
                std::snprintf(buf, sizeof buf, "%c%02d:%02d", f.offset < 0 ? '-' : '+', a / 3600, a / 60 % 60);
            else
                std::snprintf(buf, sizeof buf, "%c%02d", f.offset < 0 ? '-' : '+', a / 3600);
            text = buf;
        }
        if (numeric_field)
        {
            // CC writes its two digits after a minus, the other fields count the minus in their width.
            text = k == "CC" && num < 0 && !fm ? "-" + pad(-num, width, false) : pad(num, width, fm);
            if (th)
                text += ordinal(num, th_upper);
        }
        out += text;
        i = j;
    }
    (void)e;
    return true;
}

// ── numbers ─────────────────────────────────────────────────────────────────

// to_char(number, template), Postgres' NUM_processor: 9 a digit or a blank, 0 a digit or a zero, . or D the point,
// , or G a group, S a sign that moves to the first digit, SG MI PL fixed signs, PR angle brackets, EEEE scientific, FM
// no padding (and no trailing zeros of 9s after the point); without a sign of its own a leading place holds '-'.
bool to_char_number(std::string_view fmt, const numeric& value, bool is_float, std::string& out, db_error& e)
{
    struct tok
    {
        char k;   // '9' '0' '.' ',' 'S' 'G' (SG) 'M' (MI) 'P' (PL) 'R' (PR) 'E' (EEEE) or a literal 'L'
        char c;
    };
    std::vector<tok> t;
    bool fm = false;
    int int_digits = 0, frac_digits = 0;
    bool point = false, sign_float = false, fixed_sign = false, pr = false, eeee = false;
    std::vector<char> frac_kind;
    for (size_t i = 0; i < fmt.size(); ++i)
    {
        const std::string_view r = fmt.substr(i);
        if (pr)
        {
            e = err("42601", "\"PR\" must be the last pattern used");
            return false;
        }
        if (r.starts_with("FM") || r.starts_with("fm"))
        {
            fm = true;
            ++i;
        }
        else if (r.starts_with("EEEE") || r.starts_with("eeee"))
        {
            eeee = true;
            t.push_back({'E', 0});
            i += 3;
        }
        else if (r.starts_with("SG") || r.starts_with("sg"))
        {
            fixed_sign = true;
            t.push_back({'G', 0});
            ++i;
        }
        else if (r.starts_with("MI") || r.starts_with("mi"))
        {
            fixed_sign = true;
            t.push_back({'M', 0});
            ++i;
        }
        else if (r.starts_with("PL") || r.starts_with("pl"))
        {
            t.push_back({'P', 0});
            ++i;
        }
        else if (r.starts_with("PR") || r.starts_with("pr"))
        {
            pr = true;
            t.push_back({'R', 0});
            ++i;
        }
        else if (fmt[i] == '9' || fmt[i] == '0')
        {
            if (point)
            {
                ++frac_digits;
                frac_kind.push_back(fmt[i]);
            }
            else
                ++int_digits;
            t.push_back({fmt[i], 0});
        }
        else if (fmt[i] == '.' || fmt[i] == 'D' || fmt[i] == 'd')
        {
            point = true;
            t.push_back({'.', 0});
        }
        else if (fmt[i] == ',' || fmt[i] == 'G' || fmt[i] == 'g')
            t.push_back({',', 0});
        else if (fmt[i] == 'S' || fmt[i] == 's')
        {
            sign_float = true;
            t.push_back({'S', 0});
        }
        else
            t.push_back({'L', fmt[i]});
    }
    // The sign: a numeric's as rounded (-0.004 to two places is 0), a float's as it is (-0.004 shows -0).
    const bool neg = value.negative() && (is_float || !value.finite() || eeee || !value.round(frac_digits).zero());
    if (!value.finite())
    {
        // NaN and the infinities: every digit place a '#'.
        std::string r(fm ? 0 : 1, ' ');
        for (const tok& x : t)
            r += x.k == '9' || x.k == '0' ? '#' : x.k == '.' ? '.' : x.k == 'L' ? x.c : ' ';
        out = r;
        return true;
    }
    std::string ip, fp;
    if (eeee)
    {
        // The exponent from the value as given, the mantissa rounded after it: 99999 to 9.9EEEE is 10.0e+04, as Postgres
        // writes numeric.
        const numeric a = value.abs();
        int exp10 = 0;
        if (!a.zero())
        {
            const std::string txt = a.text();
            const size_t dot = txt.find('.');
            const std::string intpart = dot == std::string::npos ? txt : txt.substr(0, dot);
            if (intpart != "0")
                exp10 = static_cast<int>(intpart.size()) - 1;
            else
            {
                size_t k = dot + 1;
                while (k < txt.size() && txt[k] == '0')
                    ++k;
                exp10 = -static_cast<int>(k - dot);
            }
        }
        std::string ms;
        {
            // a / 10^exp10 exactly, then rounded to the fraction's digits.
            numeric p10 = numeric::from_int(1);
            for (int k = 0; k < std::abs(exp10); ++k)
                p10 = numeric::mul(p10, numeric::from_int(10));
            numeric q;
            if (exp10 >= 0)
                numeric::div_trunc(a, p10, frac_digits + 20, q);
            else
                q = numeric::mul(a, p10);
            ms = q.round(frac_digits).text();
        }
        char ebuf[16];
        std::snprintf(ebuf, sizeof ebuf, "e%c%02d", exp10 < 0 ? '-' : '+', std::abs(exp10));
        if (is_float)
        {
            char buf[64];
            std::snprintf(buf, sizeof buf, "%.*e", frac_digits, std::fabs(value.to_double()));
            ms = buf;
            const size_t ep = ms.find('e');
            std::snprintf(ebuf, sizeof ebuf, "e%c%02d", ms[ep + 1], std::atoi(ms.c_str() + ep + 2));
            ms = ms.substr(0, ep);
        }
        out = std::string(neg ? "-" : (fm ? "" : " ")) + ms + ebuf;
        return true;
    }
    {
        const std::string txt = value.abs().round(frac_digits).text();
        const size_t dot = txt.find('.');
        ip = dot == std::string::npos ? txt : txt.substr(0, dot);
        fp = dot == std::string::npos ? std::string() : txt.substr(dot + 1);
        fp.resize(static_cast<size_t>(frac_digits), '0');
        if (ip == "0")
            ip.clear();
    }
    const bool overflow = static_cast<int>(ip.size()) > int_digits;
    // FM: the trailing zeros of 9 places after the point go.
    size_t frac_keep = fp.size();
    if (fm)
        while (frac_keep > 0 && fp[frac_keep - 1] == '0' && frac_kind[frac_keep - 1] == '9')
            --frac_keep;
    // A zero shows one digit where nothing else would: no point in the template, or nothing left after it in FM.
    if (ip.empty() && !overflow && (!point || (fm && frac_keep == 0)))
    {
        bool has_zero_place = false;
        for (const tok& x : t)
            has_zero_place = has_zero_place || x.k == '0';
        if (!has_zero_place)
            ip = "0";
    }
    std::string body;
    int place = 0;              // integer places passed
    bool started = false;       // a digit (or a 0 place) printed
    size_t fi = 0;
    bool after = false;
    for (const tok& x : t)
    {
        switch (x.k)
        {
        case '9':
        case '0':
            if (after)
            {
                if (overflow)
                    body += '#';
                else if (fi < frac_keep)
                    body += fp[fi];
                ++fi;
                break;
            }
            {
                const int first = int_digits - static_cast<int>(ip.size());
                if (overflow)
                    body += '#';
                else if (place >= first)
                {
                    body += ip[static_cast<size_t>(place - first)];
                    started = true;
                }
                else if (x.k == '0' || started)
                {
                    body += '0';
                    started = true;
                }
                else if (!fm)
                    body += ' ';
                ++place;
            }
            break;
        case '.':
            after = true;
            body += '.';
            break;
        case ',':
            if (started || overflow)
                body += ',';
            else if (!fm)
                body += ' ';
            break;
        case 'S': body += '\x01'; break;    // the moving sign, placed below
        case 'G': body += neg ? '-' : '+'; break;
        case 'M': body += neg ? '-' : ' '; break;
        case 'P': body += neg ? ' ' : '+'; break;
        case 'R': break;
        case 'L': body += x.c; break;
        default: break;
        }
    }
    // The moving sign: S's, or the leading place's when the template has no fixed sign.
    const bool has_slot = !sign_float && !fixed_sign && !pr;
    const char sign = neg ? '-' : sign_float ? '+' : ' ';
    std::string r;
    if (sign_float || has_slot)
    {
        std::string b = body;
        size_t s_at = b.find('\x01');
        if (s_at != std::string::npos)
            b.erase(s_at, 1);
        else
            s_at = 0;
        // Before the first character of the number: a digit, a '#', or the point.
        size_t first = b.find_first_of("0123456789#.");
        if (first == std::string::npos)
            first = b.size();
        if (fm)
            r = b.substr(0, first) + (sign == ' ' ? std::string() : std::string(1, sign)) + b.substr(first);
        else if (first > 0 && b[first - 1] == ' ')
        {
            b[first - 1] = sign;
            r = (sign_float ? std::string() : std::string(1, ' ')) + b;
            if (sign_float)
                r.insert(s_at <= first - 1 ? s_at : 0, " ");
        }
        else
        {
            // No blank before the digits: the sign takes the place of its own token (or the leading one).
            r = b;
            r.insert(sign_float ? std::min(s_at, r.size()) : 0, 1, sign);
        }
    }
    else
        r = body;
    if (pr)
        r = neg ? "<" + r + ">" : " " + r + " ";
    out = std::move(r);
    return true;
}

// ── parsing by a template ───────────────────────────────────────────────────

// to_timestamp(text, template) and to_date, as formatting.c's DCH_from_char reads with FX off: a template separator
// takes one separator of the text, a number reads all its digits when a separator follows it in the template (else
// exactly its length, a sign counted), the text running out ends the reading, and the fields not given default
// (the year to 0, which is 1 BC).
bool parse_by_template(std::string_view s, std::string_view fmt, const zone* tz, bool date_only, int64_t& out, db_error& e)
{
    int64_t year = 0;
    bool have_year = false;
    int64_t month = 0, day = 0, hour = 0, minute = 0, second = 0, usec = 0, doy = 0, julian = 0;
    bool pm = false, has_ampm = false, bc = false, has_julian = false, has_tz = false;
    int32_t tz_offset = 0;
    size_t at = 0;
    const auto range_error = [&] {
        e = err("22008", "date/time field value out of range: \"" + std::string(s) + "\"");
        return false;
    };
    // The template's elements: a keyword (with its length) or a separator.
    for (size_t i = 0; i < fmt.size();)
    {
        if (at >= s.size())
            break;
        if (fmt[i] == '"')
        {
            for (++i; i < fmt.size() && fmt[i] != '"'; ++i)
                if (at < s.size())
                    ++at;
            ++i;
            continue;
        }
        size_t j = i;
        if (fmt.substr(j).starts_with("FM") || fmt.substr(j).starts_with("FX") || fmt.substr(j).starts_with("TM"))
            j += 2;
        const char* kw = keyword_at(fmt.substr(j));
        if (!kw)
        {
            // A separator of the template: blanks of the text, then one separator of it.
            while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at])))
                ++at;
            const bool skipped = at > 0 && std::isspace(static_cast<unsigned char>(s[at - 1]));
            if (at < s.size() && !std::isalnum(static_cast<unsigned char>(s[at])) &&
                !(std::isspace(static_cast<unsigned char>(fmt[i])) && skipped))
                ++at;
            ++i;
            continue;
        }
        const std::string k(kw);
        j += k.size();
        if (fmt.substr(j).starts_with("TH") || fmt.substr(j).starts_with("th"))
            j += 2;
        // What follows in the template: a separator or the end lets a number read all its digits.
        const bool open_end = j >= fmt.size() || !keyword_at(fmt.substr(fmt.substr(j).starts_with("FM") ? j + 2 : j));
        while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at])))
            ++at;
        if (at >= s.size())
            break;
        std::string up = k;
        for (char& c : up)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        const auto read_num = [&](int len, int64_t& v, size_t* digits = nullptr) {
            const size_t from = at;
            size_t end = at;
            if (end < s.size() && (s[end] == '-' || s[end] == '+'))
                ++end;
            while (end < s.size() && std::isdigit(static_cast<unsigned char>(s[end])) &&
                   (open_end || len <= 0 || static_cast<int>(end - from) < len))
                ++end;
            const std::string txt(s.substr(from, end - from));
            char* stop = nullptr;
            errno = 0;
            const long long r = std::strtoll(txt.c_str(), &stop, 10);
            if (txt.empty() || stop == txt.c_str())
            {
                e = err("22007", "invalid value \"" + std::string(s.substr(from, std::max<size_t>(len, 1))) + "\" for \"" + k + "\"");
                return false;
            }
            if (errno == ERANGE || r > INT32_MAX || r < INT32_MIN)
            {
                e = err("22008", "value for \"" + k + "\" in source string is out of range");
                return false;
            }
            at = from + static_cast<size_t>(stop - txt.c_str());
            if (digits)
                *digits = at - from;
            v = r;
            return true;
        };
        int64_t v = 0;
        if (up == "HH24" || up == "HH12" || up == "HH")
        {
            if (!read_num(2, v))
                return false;
            hour = v;
        }
        else if (up == "MI")
        {
            if (!read_num(2, v))
                return false;
            minute = v;
        }
        else if (up == "SS")
        {
            if (!read_num(2, v))
                return false;
            second = v;
        }
        else if (up == "MS" || up == "US" || up.starts_with("FF"))
        {
            size_t n = 0;
            const int len = up == "MS" ? 3 : up == "US" ? 6 : up[2] - '0';
            if (!read_num(len, v, &n))
                return false;
            int64_t scale = 1;
            for (size_t d = n; d < 6; ++d)
                scale *= 10;
            usec = up == "MS" ? v * 1000 * (n < 3 ? (n == 1 ? 100 : 10) : 1) : v * scale;
        }
        else if (up == "AM" || up == "PM" || up == "A.M." || up == "P.M.")
        {
            std::string w(s.substr(at, k.size()));
            for (char& c : w)
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            if (w != "AM" && w != "PM" && w != "A.M." && w != "P.M.")
            {
                e = err("22007", "invalid value \"" + std::string(s.substr(at, k.size())) + "\" for \"" + k + "\"");
                return false;
            }
            has_ampm = true;
            pm = w[0] == 'P';
            at += k.size();
        }
        else if (up == "Y,YYY")
        {
            int64_t a = 0, b = 0;
            if (!read_num(0, a))
                return false;
            if (at < s.size() && s[at] == ',')
            {
                ++at;
                if (!read_num(3, b))
                    return false;
            }
            year = a * 1000 + b;
            have_year = true;
        }
        else if (up == "YYYY" || up == "IYYY" || up == "YYY" || up == "YY" || up == "Y" || up == "IYY" || up == "IY" ||
                 up == "I")
        {
            size_t n = 0;
            const int len = static_cast<int>(up.size()) - (up[0] == 'I' && up.size() > 1 ? 1 : 0);
            if (!read_num(up == "YYYY" || up == "IYYY" ? 4 : len, v, &n))
                return false;
            year = v;
            // Fewer digits than four: Postgres' adjust_partial_year_to_2020.
            if (up != "YYYY" && up != "IYYY" && n < 4)
            {
                if (n == 1)
                    year = v + 2020;
                else if (n == 2)
                    year = v < 70 ? v + 2000 : v + 1900;
                else if (n == 3)
                    year = v < 520 ? v + 2000 : v + 1000;
            }
            have_year = true;
        }
        else if (up == "BC" || up == "AD" || up == "B.C." || up == "A.D.")
        {
            std::string w(s.substr(at, k.size()));
            for (char& c : w)
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            bc = w == "BC" || w == "B.C.";
            at += k.size();
        }
        else if (up == "MONTH" || up == "MON")
        {
            int found = -1;
            for (int m = 0; m < 12 && found < 0; ++m)
            {
                const std::string full = month_names[m];
                const std::string name = up == "MON" ? full.substr(0, 3) : full;
                if (s.size() - at >= name.size() && strncasecmp(s.data() + at, name.c_str(), name.size()) == 0)
                {
                    found = m;
                    at += name.size();
                }
            }
            if (found < 0)
            {
                e = err("22007", "invalid value \"" + std::string(s.substr(at, 3)) + "\" for \"" + k + "\"");
                return false;
            }
            month = found + 1;
        }
        else if (up == "MM")
        {
            if (!read_num(2, v))
                return false;
            month = v;
        }
        else if (up == "DAY" || up == "DY")
        {
            bool ok = false;
            for (int d = 0; d < 7 && !ok; ++d)
            {
                const std::string full = day_names[d];
                const std::string name = up == "DY" ? full.substr(0, 3) : full;
                if (s.size() - at >= name.size() && strncasecmp(s.data() + at, name.c_str(), name.size()) == 0)
                {
                    ok = true;
                    at += name.size();
                }
            }
            if (!ok)
            {
                e = err("22007", "invalid value \"" + std::string(s.substr(at, 3)) + "\" for \"" + k + "\"");
                return false;
            }
        }
        else if (up == "DD")
        {
            if (!read_num(2, v))
                return false;
            day = v;
        }
        else if (up == "DDD" || up == "IDDD")
        {
            if (!read_num(3, v))
                return false;
            doy = v;
        }
        else if (up == "J")
        {
            if (!read_num(0, v))
                return false;
            julian = v;
            has_julian = true;
        }
        else if (up == "TZH" || up == "OF")
        {
            if (!read_num(2, v))
                return false;
            tz_offset = static_cast<int32_t>(v * 3600);
            has_tz = true;
            if (up == "OF" && at < s.size() && s[at] == ':')
            {
                ++at;
                int64_t m = 0;
                if (!read_num(2, m))
                    return false;
                tz_offset += static_cast<int32_t>((tz_offset < 0 ? -m : m) * 60);
            }
        }
        else if (up == "TZM")
        {
            if (!read_num(2, v))
                return false;
            tz_offset += static_cast<int32_t>((tz_offset < 0 ? -v : v) * 60);
            has_tz = true;
        }
        else if (up == "TZ")
        {
            e = err("0A000", "formatting field \"TZ\" is only supported in to_char");
            return false;
        }
        else
        {
            // D, ID, W, WW, IW, Q, CC, SSSS, RM: read, and not needed for the result.
            if (!read_num(static_cast<int>(up.size()), v))
                return false;
        }
        i = j;
    }
    if (has_ampm)
    {
        if (hour < 1 || hour > 12)
        {
            e = err("22008", "hour \"" + std::to_string(hour) + "\" is invalid for the 12-hour clock");
            return false;
        }
        hour = (hour % 12) + (pm ? 12 : 0);
    }
    // The year as Postgres keeps it: AD as written, BC (or year 0 not given) one less than its negation.
    int64_t ay = have_year ? (bc ? 1 - year : year) : 0;
    if (have_year && !bc && year == 0)
        ay = 0;
    int64_t days = 0;
    if (has_julian)
        days = julian - 2451545;
    else if (doy)
    {
        if (doy < 1 || doy > 366)
        {
            // Out of the year's days: a field out of range with a year given, a template that does not fit without.
            if (have_year)
                return range_error();
            e = err("22007", "invalid value \"" + std::to_string(doy) + "\" for \"DDD\"");
            return false;
        }
        days = dt::days_of(ay, 1, 1) + doy - 1;
    }
    else
    {
        // A month or day not given (or given as 0) is the first.
        const int64_t m = month ? month : 1, d = day ? day : 1;
        if (m < 1 || m > 12 || d < 1 || d > 31 || !dt::valid_date(ay, static_cast<int>(m), static_cast<int>(d)))
            return range_error();
        days = dt::days_of(ay, static_cast<int>(m), static_cast<int>(d));
    }
    if (hour < 0 || hour > 24 || minute < 0 || minute > 59 || second < 0 || second > 60)
        return range_error();
    // The ranges of date (to 5874897 AD) and timestamp (to 294276 AD).
    if (days < -2451545 || days > 2145031948)
        return range_error();
    if (date_only)
    {
        out = days;
        return true;
    }
    if (days < -2451545 || days > 106741026)
    {
        e = err("22008", "timestamp out of range");
        return false;
    }
    const int64_t local = days * dt::usecs_per_day + ((hour * 60 + minute) * 60 + second) * dt::usecs_per_sec + usec;
    if (has_tz)
        out = local - static_cast<int64_t>(tz_offset) * dt::usecs_per_sec;
    else
    {
        const int64_t secs = fdiv(local, dt::usecs_per_sec);
        out = (dt::local_to_utc(*tz, secs + 10957LL * 86400) - 10957LL * 86400) * dt::usecs_per_sec + (local - secs * dt::usecs_per_sec);
    }
    return true;
}

// ── the row functions ───────────────────────────────────────────────────────

template <int W>   // 0 timestamp, 1 timestamptz, 2 interval, 3 date
ROW_FN(to_char_ts)
{
    UNUSED_ROW;
    fields f;
    if (W == 2)
        f = of_interval(a[0].iv);
    else
    {
        int64_t us = W == 3 ? static_cast<int64_t>(a[0].i32) * dt::usecs_per_day : a[0].i64;
        if ((W == 3 && (a[0].i32 == dt::date_pos_inf || a[0].i32 == dt::date_neg_inf)) || us == dt::ts_pos_inf ||
            us == dt::ts_neg_inf)
            return on = true, true;
        f = of_timestamp(us, W == 1 ? &session_zone(cx) : nullptr);
    }
    std::string s;
    if (!to_char_time(sv(a[1]), f, s, e))
        return false;
    if (s.empty())
        return on = true, true;
    o = bytes_out(cx, std::move(s));
    return true;
}

template <type_oid T>
ROW_FN(to_char_num)
{
    UNUSED_ROW;
    numeric v = T == types::numeric ? *a[0].num
              : T == types::int4 ? numeric::from_int(a[0].i32)
              : T == types::int8 ? numeric::from_int(a[0].i64)
              : T == types::int2 ? numeric::from_int(a[0].i16)
              : numeric::from_double(T == types::float4 ? a[0].f32 : a[0].f64, T == types::float4 ? 6 : 15);
    std::string s;
    if (!to_char_number(sv(a[1]), v, T == types::float4 || T == types::float8, s, e))
        return false;
    o = bytes_out(cx, std::move(s));
    return true;
}

template <bool DATE>
ROW_FN(to_timestamp_fmt)
{
    UNUSED_ROW;
    int64_t v = 0;
    if (!parse_by_template(sv(a[0]), sv(a[1]), &session_zone(cx), DATE, v, e))
        return false;
    if (DATE)
        o.i32 = static_cast<int32_t>(v);
    else
        o.i64 = v;
    return true;
}

ROW_FN(to_timestamp_epoch)
{
    UNUSED_ROW;
    const double secs = a[0].f64;
    if (std::isnan(secs))
    {
        e = err("22008", "timestamp cannot be NaN");
        return false;
    }
    if (std::isinf(secs))
        return o.i64 = secs > 0 ? dt::ts_pos_inf : dt::ts_neg_inf, true;
    const double us = std::rint((secs - 946684800.0) * 1e6);
    if (us < -211813488000000000.0 || us > 9223371331200000000.0)
    {
        e = err("22008", "timestamp out of range: \"" + std::to_string(secs) + "\"");
        return false;
    }
    o.i64 = static_cast<int64_t>(us);
    return true;
}

bool make_date_of(int64_t y, int64_t m, int64_t d, int64_t& days, db_error& e)
{
    // A negative year is BC: -44 is 44 BC.
    if (y == 0)
    {
        e = err("22008", "date field value out of range: " + std::to_string(y) + "-" + std::to_string(m) + "-" + std::to_string(d));
        return false;
    }
    const int64_t ay = y < 0 ? y + 1 : y;
    if (m < 1 || m > 12 || !dt::valid_date(ay, static_cast<int>(m), static_cast<int>(d)))
    {
        e = err("22008", "date field value out of range: " + std::to_string(y) + "-" + std::to_string(m) + "-" + std::to_string(d));
        return false;
    }
    days = dt::days_of(ay, static_cast<int>(m), static_cast<int>(d));
    return true;
}

bool make_time_of(int64_t h, int64_t mi, double sec, int64_t& us, db_error& e)
{
    if (h < 0 || h > 24 || mi < 0 || mi > 59 || sec < 0 || sec > 60 || (h == 24 && (mi > 0 || sec > 0)))
    {
        char buf[96];
        std::snprintf(buf, sizeof buf, "time field value out of range: %lld:%02lld:%02g", static_cast<long long>(h),
                      static_cast<long long>(mi), sec);
        e = err("22008", buf);
        return false;
    }
    us = (h * 3600 + mi * 60) * dt::usecs_per_sec + static_cast<int64_t>(std::rint(sec * 1e6));
    return true;
}

ROW_FN(make_date_fn)
{
    UNUSED_ROW;
    int64_t d = 0;
    if (!make_date_of(a[0].i32, a[1].i32, a[2].i32, d, e))
        return false;
    o.i32 = static_cast<int32_t>(d);
    return true;
}

ROW_FN(make_time_fn)
{
    UNUSED_ROW;
    return make_time_of(a[0].i32, a[1].i32, a[2].f64, o.i64, e);
}

template <bool TZ>
ROW_FN(make_timestamp_fn)
{
    UNUSED_ROW;
    int64_t d = 0, t = 0;
    if (!make_date_of(a[0].i32, a[1].i32, a[2].i32, d, e) || !make_time_of(a[3].i32, a[4].i32, a[5].f64, t, e))
        return false;
    const int64_t local = d * dt::usecs_per_day + t;
    if (!TZ)
        return o.i64 = local, true;
    const zone* z = &session_zone(cx);
    zone named;
    if (a.size() > 6)
    {
        if (!dt::load_zone(sv(a[6]), named))
        {
            e = err("22023", "time zone \"" + std::string(sv(a[6])) + "\" not recognized");
            return false;
        }
        z = &named;
    }
    const int64_t secs = fdiv(local, dt::usecs_per_sec);
    o.i64 = (dt::local_to_utc(*z, secs + 10957LL * 86400) - 10957LL * 86400) * dt::usecs_per_sec + (local - secs * dt::usecs_per_sec);
    return true;
}

// make_interval(years, months, weeks, days, hours, mins, secs), each argument defaulting to 0.
ROW_FN(make_interval_fn)
{
    UNUSED_ROW;
    const auto i = [&](size_t k) -> int64_t { return k < a.size() ? a[k].i32 : 0; };
    const double secs = a.size() > 6 ? a[6].f64 : 0.0;
    if (std::isinf(secs) || std::isnan(secs))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    const __int128 months = static_cast<__int128>(i(0)) * 12 + i(1);
    const __int128 days = static_cast<__int128>(i(2)) * 7 + i(3);
    const double us = (static_cast<double>(i(4)) * 3600 + static_cast<double>(i(5)) * 60) * 1e6 + std::rint(secs * 1e6);
    if (months > INT32_MAX || months < INT32_MIN || days > INT32_MAX || days < INT32_MIN || std::fabs(us) > 9.2e18)
    {
        e = err("22008", "interval out of range");
        return false;
    }
    o.iv = interval_v{static_cast<int64_t>(us), static_cast<int32_t>(days), static_cast<int32_t>(months)};
    return true;
}

// date_bin(stride, source, origin): the start of the stride the source falls in, counted from the origin.
template <bool TZ>
ROW_FN(date_bin_fn)
{
    UNUSED_ROW;
    const interval_v st = a[0].iv;
    if (st.months != 0)
    {
        e = err("0A000", "timestamps cannot be binned into intervals containing months or years");
        return false;
    }
    const __int128 stride = static_cast<__int128>(st.days) * dt::usecs_per_day + st.micros;
    if (stride <= 0)
    {
        e = err("22008", "stride must be greater than zero");
        return false;
    }
    const int64_t src = a[1].i64, origin = a[2].i64;
    if (src == dt::ts_pos_inf || src == dt::ts_neg_inf || origin == dt::ts_pos_inf || origin == dt::ts_neg_inf)
    {
        e = err("22008", "timestamp out of range");
        return false;
    }
    const __int128 diff = static_cast<__int128>(src) - origin;
    __int128 q = diff / stride;
    if (diff % stride != 0 && diff < 0)
        --q;
    o.i64 = static_cast<int64_t>(origin + q * stride);
    return true;
}

template <int W>   // 0 date, 1 timestamp(tz), 2 interval
ROW_FN(isfinite_fn)
{
    UNUSED_ROW;
    if (W == 0)
        o.b = a[0].i32 != dt::date_pos_inf && a[0].i32 != dt::date_neg_inf;
    else if (W == 1)
        o.b = a[0].i64 != dt::ts_pos_inf && a[0].i64 != dt::ts_neg_inf;
    else
        o.b = dt::interval_infinite(a[0].iv) == 0;
    return true;
}

ROW_FN(clock_timestamp_fn)
{
    UNUSED_ROW;
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    o.i64 = std::chrono::duration_cast<std::chrono::microseconds>(now).count() - 946684800LL * dt::usecs_per_sec;
    return true;
}

}   // namespace

void register_time(registry& g)
{
    using namespace types;
    add_fn(g, "to_char", {timestamp, text}, text, to_char_ts<0>, true, volatility::stable);
    add_fn(g, "to_char", {timestamptz, text}, text, to_char_ts<1>, true, volatility::stable);
    add_fn(g, "to_char", {interval, text}, text, to_char_ts<2>, true, volatility::stable);
    add_fn(g, "to_char", {int4, text}, text, to_char_num<int4>, true, volatility::stable);
    add_fn(g, "to_char", {int8, text}, text, to_char_num<int8>, true, volatility::stable);
    add_fn(g, "to_char", {float4, text}, text, to_char_num<float4>, true, volatility::stable);
    add_fn(g, "to_char", {float8, text}, text, to_char_num<float8>, true, volatility::stable);
    add_fn(g, "to_char", {types::numeric, text}, text, to_char_num<types::numeric>, true, volatility::stable);
    add_fn(g, "to_timestamp", {text, text}, timestamptz, to_timestamp_fmt<false>, true, volatility::stable);
    add_fn(g, "to_timestamp", {float8}, timestamptz, to_timestamp_epoch);
    add_fn(g, "to_date", {text, text}, date, to_timestamp_fmt<true>, true, volatility::stable);
    add_fn(g, "make_date", {int4, int4, int4}, date, make_date_fn);
    add_fn(g, "make_time", {int4, int4, float8}, time, make_time_fn);
    add_fn(g, "make_timestamp", {int4, int4, int4, int4, int4, float8}, timestamp, make_timestamp_fn<false>);
    add_fn(g, "make_timestamptz", {int4, int4, int4, int4, int4, float8}, timestamptz, make_timestamp_fn<true>, true,
           volatility::stable);
    add_fn(g, "make_timestamptz", {int4, int4, int4, int4, int4, float8, text}, timestamptz, make_timestamp_fn<true>,
           true, volatility::stable);
    // make_interval's defaults: one entry per number of arguments given.
    const std::vector<type_oid> mi = {int4, int4, int4, int4, int4, int4, float8};
    for (size_t k = 0; k <= mi.size(); ++k)
        add_fn(g, "make_interval", std::vector<type_oid>(mi.begin(), mi.begin() + static_cast<ptrdiff_t>(k)), interval,
               make_interval_fn);
    add_fn(g, "date_bin", {interval, timestamp, timestamp}, timestamp, date_bin_fn<false>);
    add_fn(g, "date_bin", {interval, timestamptz, timestamptz}, timestamptz, date_bin_fn<true>);
    add_fn(g, "isfinite", {date}, bool_, isfinite_fn<0>);
    add_fn(g, "isfinite", {timestamp}, bool_, isfinite_fn<1>);
    add_fn(g, "isfinite", {timestamptz}, bool_, isfinite_fn<1>);
    add_fn(g, "isfinite", {interval}, bool_, isfinite_fn<2>);
    add_fn(g, "clock_timestamp", {}, timestamptz, clock_timestamp_fn, true, volatility::volatile_);
}

}   // namespace socketley::sql::db::fn
