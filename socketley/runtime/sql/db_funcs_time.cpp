// Time's functions past the core ones (plan sqldb_P61 6.3): to_char of times and intervals, to_timestamp and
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
    "TZH", "TZM", "tzh", "tzm", "TZ", "tz", "OF", "of"};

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
            if (f.is_interval)
            {
                // DCH_RM of an interval: nothing for no months; whole years by their sign; negative months from
                // December back.
                if (f.month == 0 && f.year == 0)
                {
                    i = j;
                    continue;
                }
                const int m = f.month == 0 ? (f.year >= 0 ? 12 : 1) : f.month < 0 ? 13 + f.month : f.month;
                text = roman_months[m - 1];
            }
            else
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
        else if (k == "TZH" || k == "TZM" || k == "OF" || k == "tzh" || k == "tzm" || k == "of")
        {
            numeric_field = false;
            const int32_t a = f.offset < 0 ? -f.offset : f.offset;
            char buf[16];
            if (k == "TZH" || k == "tzh")
                std::snprintf(buf, sizeof buf, "%c%02d", f.offset < 0 ? '-' : '+', a / 3600);
            else if (k == "TZM" || k == "tzm")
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
    {
        if (dt::interval_infinite(a[0].iv))
            return on = true, true;
        f = of_interval(a[0].iv);
    }
    else
    {
        if (W == 3 && (a[0].i32 == dt::date_pos_inf || a[0].i32 == dt::date_neg_inf))
            return on = true, true;
        if (W == 3 && a[0].i32 >= dt::ts_end_days)
        {
            e = err("22008", "date out of range for timestamp");
            return false;
        }
        const int64_t us = W == 3 ? static_cast<int64_t>(a[0].i32) * dt::usecs_per_day : a[0].i64;
        if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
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

// make_date's refusal: the year as given, month and day in two digits.
std::string date_range_message(int64_t y, int64_t m, int64_t d)
{
    char buf[96];
    std::snprintf(buf, sizeof buf, "date field value out of range: %lld-%02lld-%02lld", static_cast<long long>(y),
                  static_cast<long long>(m), static_cast<long long>(d));
    return buf;
}

bool make_date_of(int64_t y, int64_t m, int64_t d, int64_t& days, db_error& e)
{
    // A negative year is BC: -44 is 44 BC; -2147483648 has no positive and is refused, as make_date does.
    if (y == 0 || y == INT32_MIN)
    {
        e = err("22008", date_range_message(y, m, d));
        return false;
    }
    const int64_t ay = y < 0 ? y + 1 : y;
    if (m < 1 || m > 12 || !dt::valid_date(ay, static_cast<int>(m), static_cast<int>(d)))
    {
        e = err("22008", date_range_message(y, m, d));
        return false;
    }
    // The Julian range, then the date's own, as make_date checks them.
    days = dt::days_of(ay, static_cast<int>(m), static_cast<int>(d));
    if (ay < -4713 || (ay == -4713 && m < 11) || ay >= 5874898 || days < -2451545 || days >= 2147483494LL - 2451545)
    {
        char buf[96];
        std::snprintf(buf, sizeof buf, "date out of range: %lld-%02lld-%02lld", static_cast<long long>(y),
                      static_cast<long long>(m), static_cast<long long>(d));
        e = err("22008", buf);
        return false;
    }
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
    if (a.size() > 6)
    {
        // make_timestamptz_at_timezone: the zone read by parse_sane_timezone at this local time.
        int west = 0;
        if (!dt::sane_zone_offset(sv(a[6]), local, z, west, e))
            return false;
        o.i64 = local + static_cast<int64_t>(west) * dt::usecs_per_sec;
        return true;
    }
    const int64_t secs = fdiv(local, dt::usecs_per_sec);
    o.i64 = (dt::local_to_utc(*z, secs + 10957LL * 86400) - 10957LL * 86400) * dt::usecs_per_sec + (local - secs * dt::usecs_per_sec);
    return true;
}

// CURRENT_DATE, LOCALTIME, LOCALTIMESTAMP and CURRENT_TIMESTAMP(p): the transaction's start in the session's zone,
// a precision rounding the fraction.
template <int W>   // 0 current_date, 1 localtime, 2 localtimestamp, 3 current_timestamp
ROW_FN(sql_value_fn)
{
    UNUSED_ROW;
    const int64_t now = cx.mysql ? cx.statement_ts : cx.xact_ts;
    const int32_t p = a.empty() ? -1 : a[0].i32;
    if (p < 0 && !a.empty())
    {
        e = err("22023", "TIMESTAMP(" + std::to_string(p) + ") precision must not be negative");
        return false;
    }
    // MySQL cuts the fraction where Postgres rounds it.
    const auto prec = [&cx](int64_t us, int32_t q) {
        if (!cx.mysql || q < 0 || q >= 6)
            return dt::round_precision(us, q);
        int64_t unit = 1;
        for (int32_t i = q; i < 6; ++i)
            unit *= 10;
        return us - (us % unit + unit) % unit;
    };
    if (W == 3)
        return o.i64 = prec(now, std::min(p, 6)), true;
    const int64_t local = now + static_cast<int64_t>(dt::utc_offset(session_zone(cx), fdiv(now, dt::usecs_per_sec) +
                                                                                      10957LL * 86400)) *
                                    dt::usecs_per_sec;
    const int64_t day = fdiv(local, dt::usecs_per_day);
    if (W == 0)
        o.i32 = static_cast<int32_t>(day);
    else if (W == 1)
        o.i64 = prec(local - day * dt::usecs_per_day, std::min(p, 6)) % dt::usecs_per_day;
    else
        o.i64 = prec(local, std::min(p, 6));
    return true;
}

// MySQL's TIMESTAMPDIFF(MONTH, a, b): the whole months from a to b, one less where b's day and time fall before a's.
ROW_FN(my_months_fn)
{
    UNUSED_ROW;
    const auto split = [](int64_t us, dt::ymd& d, int64_t& time) {
        const int64_t day = fdiv(us, dt::usecs_per_day);
        d = dt::ymd_of(day);
        time = us - day * dt::usecs_per_day;
    };
    dt::ymd x{}, y{};
    int64_t tx = 0, ty = 0;
    const bool neg = a[1].i64 < a[0].i64;
    split(neg ? a[1].i64 : a[0].i64, x, tx);
    split(neg ? a[0].i64 : a[1].i64, y, ty);
    int64_t m = (y.y - x.y) * 12 + (y.m - x.m);
    if (y.d < x.d || (y.d == x.d && ty < tx))
        --m;
    o.i64 = neg ? -m : m;
    return true;
}

// MySQL's reading of a value as a DATETIME where a function wants one: a date at midnight, a time on the statement's
// day, a timestamp with a zone in the session's.
template <int K>   // 0 timestamp, 1 timestamptz, 2 date, 3 time, 4 text
ROW_FN(my_datetime_fn)
{
    UNUSED_ROW;
    const auto local = [&cx](int64_t utc) {
        return utc + static_cast<int64_t>(dt::utc_offset(session_zone(cx), fdiv(utc, dt::usecs_per_sec) +
                                                                                10957LL * 86400)) *
                         dt::usecs_per_sec;
    };
    switch (K)
    {
    case 0: o.i64 = a[0].i64; return true;
    case 1: o.i64 = local(a[0].i64); return true;
    case 2: o.i64 = static_cast<int64_t>(a[0].i32) * dt::usecs_per_day; return true;
    case 3:
    {
        const int64_t now = local(cx.mysql ? cx.statement_ts : cx.xact_ts);
        o.i64 = fdiv(now, dt::usecs_per_day) * dt::usecs_per_day + a[0].i64;
        return true;
    }
    default: return from_text({types::timestamp, -1}, sv(a[0]), *cx.out, o, e, cx.tz);
    }
}

// MySQL's DATE_ADD by whole days or more: a DATE stays a DATE, anything else is a DATETIME.
template <int K>   // 0 date, 1 timestamp, 2 timestamptz (as local), 3 text
ROW_FN(my_date_add_fn)
{
    UNUSED_ROW;
    int64_t ts = 0;
    datum t{};
    switch (K)
    {
    case 0: ts = static_cast<int64_t>(a[0].i32) * dt::usecs_per_day; break;
    case 2:
        if (!my_datetime_fn<1>(cx, a, n, t, on, e))
            return false;
        ts = t.i64;
        break;
    case 3:
        if (!from_text({types::timestamp, -1}, sv(a[0]), *cx.out, t, e, cx.tz))
            return false;
        ts = t.i64;
        break;
    default: ts = a[0].i64; break;
    }
    int64_t r = 0;
    if (!dt::add_interval(ts, a[1].iv, nullptr, r))
    {
        e = err("22008", "timestamp out of range");
        return false;
    }
    if (K == 0)
        o.i32 = static_cast<int32_t>(fdiv(r, dt::usecs_per_day));
    else
        o.i64 = r;
    return true;
}

// MySQL's INTERVAL 'text' of a unit of several fields: its numbers, the leftmost ones left out where fewer are given,
// a leading minus for them all, the microseconds a fraction.
ROW_FN(my_interval_fn)
{
    UNUSED_ROW;
    const std::string_view v = sv(a[0]), u = sv(a[1]);
    static constexpr std::pair<std::string_view, std::string_view> units[] = {
        {"year_month", "YM"}, {"day_hour", "dh"}, {"day_minute", "dhm"}, {"day_second", "dhms"},
        {"day_microsecond", "dhmsf"}, {"hour_minute", "hm"}, {"hour_second", "hms"}, {"hour_microsecond", "hmsf"},
        {"minute_second", "ms"}, {"minute_microsecond", "msf"}, {"second_microsecond", "sf"}};
    std::string_view fields;
    for (const auto& [n, f] : units)
        if (n == u)
            fields = f;
    std::vector<std::pair<int64_t, size_t>> nums;   // each number and its digits
    bool neg = false, seen = false;
    for (size_t i = 0; i < v.size();)
    {
        if (v[i] >= '0' && v[i] <= '9')
        {
            int64_t x = 0;
            const size_t from = i;
            for (; i < v.size() && v[i] >= '0' && v[i] <= '9'; ++i)
                x = x < 1000000000000LL ? x * 10 + (v[i] - '0') : x;
            nums.emplace_back(x, i - from);
            seen = true;
            continue;
        }
        if (!seen && v[i] == '-')
            neg = true;
        ++i;
    }
    if (fields.empty() || nums.size() > fields.size())
    {
        e = err("22007", "incorrect INTERVAL value: '" + std::string(v) + "'");
        return false;
    }
    int64_t months = 0, days = 0, us = 0;
    const size_t skip = fields.size() - nums.size();
    for (size_t k = 0; k < nums.size(); ++k)
    {
        auto [x, digits] = nums[k];
        switch (fields[skip + k])
        {
        case 'Y': months += x * 12; break;
        case 'M': months += x; break;
        case 'd': days += x; break;
        case 'h': us += x * 3600000000LL; break;
        case 'm': us += x * 60000000LL; break;
        case 's': us += x * 1000000LL; break;
        default:
            for (; digits < 6; ++digits)
                x *= 10;
            for (; digits > 6; --digits)
                x /= 10;
            us += x;
            break;
        }
    }
    o.iv = interval_v{neg ? -us : us, static_cast<int32_t>(neg ? -days : days), static_cast<int32_t>(neg ? -months : months)};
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
    if (std::isinf(secs * 1e6))
    {
        e = err("22003", "value out of range: overflow");
        return false;
    }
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
// timestamp_bin: its checks in Postgres' order, the bin rounded toward minus infinity.
ROW_FN(date_bin_fn)
{
    UNUSED_ROW;
    const interval_v st = a[0].iv;
    const int64_t src = a[1].i64, origin = a[2].i64;
    const auto out_of_range = [&](const char* what) {
        e = err("22008", what);
        return false;
    };
    if (src == dt::ts_pos_inf || src == dt::ts_neg_inf)
        return o.i64 = src, true;
    if (origin == dt::ts_pos_inf || origin == dt::ts_neg_inf)
        return out_of_range("origin out of range");
    if (dt::interval_infinite(st))
        return out_of_range("timestamps cannot be binned into infinite intervals");
    if (st.months != 0)
    {
        e = err("0A000", "timestamps cannot be binned into intervals containing months or years");
        return false;
    }
    int64_t stride = 0;
    if (__builtin_mul_overflow(static_cast<int64_t>(st.days), dt::usecs_per_day, &stride) ||
        __builtin_add_overflow(stride, st.micros, &stride))
        return out_of_range("interval out of range");
    if (stride <= 0)
        return out_of_range("stride must be greater than zero");
    int64_t diff = 0;
    if (__builtin_sub_overflow(src, origin, &diff))
        return out_of_range("interval out of range");
    const int64_t modulo = diff % stride;
    int64_t r = origin + (diff - modulo);
    if (modulo < 0 && (__builtin_sub_overflow(r, stride, &r) || r < -211813488000000000LL || r >= 9223371331200000000LL))
        return out_of_range("timestamp out of range");
    o.i64 = r;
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
    add_fn(g, "to_timestamp", {text, text}, timestamptz, to_timestamp_fmt<false>, true, volatility::stable);
    add_fn(g, "to_timestamp", {float8}, timestamptz, to_timestamp_epoch);
    add_fn(g, "to_date", {text, text}, date, to_timestamp_fmt<true>, true, volatility::stable);
    add_fn(g, "make_date", {int4, int4, int4}, date, make_date_fn);
    add_fn(g, "make_time", {int4, int4, float8}, time, make_time_fn);
    add_fn(g, "make_timestamp", {int4, int4, int4, int4, int4, float8}, timestamp, make_timestamp_fn<false>);
    add_fn(g, "current_date", {}, date, sql_value_fn<0>, true, volatility::stable);
    add_fn(g, "localtime", {}, time, sql_value_fn<1>, true, volatility::stable);
    add_fn(g, "localtime", {int4}, time, sql_value_fn<1>, true, volatility::stable);
    add_fn(g, "localtimestamp", {}, timestamp, sql_value_fn<2>, true, volatility::stable);
    add_fn(g, "localtimestamp", {int4}, timestamp, sql_value_fn<2>, true, volatility::stable);
    add_fn(g, "socketley_my_months", {timestamp, timestamp}, int8, my_months_fn);
    add_fn(g, "socketley_my_datetime", {timestamp}, timestamp, my_datetime_fn<0>);
    add_fn(g, "socketley_my_datetime", {timestamptz}, timestamp, my_datetime_fn<1>, true, volatility::stable);
    add_fn(g, "socketley_my_datetime", {date}, timestamp, my_datetime_fn<2>);
    add_fn(g, "socketley_my_datetime", {time}, timestamp, my_datetime_fn<3>, true, volatility::stable);
    add_fn(g, "socketley_my_datetime", {text}, timestamp, my_datetime_fn<4>, true, volatility::stable);
    add_fn(g, "socketley_my_date_add", {date, interval}, date, my_date_add_fn<0>);
    add_fn(g, "socketley_my_interval", {text, text}, interval, my_interval_fn);
    add_fn(g, "socketley_my_date_add", {timestamp, interval}, timestamp, my_date_add_fn<1>);
    add_fn(g, "socketley_my_date_add", {timestamptz, interval}, timestamp, my_date_add_fn<2>, true, volatility::stable);
    add_fn(g, "socketley_my_date_add", {text, interval}, timestamp, my_date_add_fn<3>, true, volatility::stable);
    add_fn(g, "current_timestamp", {int4}, timestamptz, sql_value_fn<3>, true, volatility::stable);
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
