#include "fs_names.h"

#include <cstdio>
#include <vector>

#include "../util/unicode.h"
#include "../util/utf8.h"

namespace socketley::fs
{

namespace
{

constexpr size_t key_max = 1024;
// Past this a pattern is no listing's, and the matcher's table stays small.
constexpr size_t pattern_max = 1024;

bool code_points(std::string_view s, std::vector<uint32_t>& out)
{
    out.clear();
    for (size_t i = 0; i < s.size();)
    {
        const uint32_t cp = unicode::decode(s, i);
        if (cp == unicode::invalid)
            return false;
        out.push_back(cp);
    }
    return true;
}

struct matcher
{
    const std::vector<uint32_t>& p;
    const std::vector<uint32_t>& n;
    bool exact;
    // Each (pattern, name) position: 0 not yet asked, 1 matches, 2 does not.
    std::vector<uint8_t> memo;
    size_t last_dot;

    bool same(uint32_t a, uint32_t b) const
    {
        return a == b || (!exact && unicode::fold(a) == unicode::fold(b));
    }

    bool at(size_t i, size_t j)
    {
        uint8_t& m = memo[i * (n.size() + 1) + j];
        if (m)
            return m == 1;
        const bool r = step(i, j);
        m = r ? 1 : 2;
        return r;
    }

    bool step(size_t i, size_t j)
    {
        if (i == p.size())
            return j == n.size();
        switch (p[i])
        {
            case '*':
                return at(i + 1, j) || (j < n.size() && at(i, j + 1));
            case '?':
                return j < n.size() && at(i + 1, j + 1);
            // DOS_STAR: any run that ends no later than just past the name's last period.
            case '<':
            {
                const size_t stop = last_dot != SIZE_MAX && last_dot >= j ? last_dot + 1 : n.size();
                for (size_t k = j; k <= stop; ++k)
                    if (at(i + 1, k))
                        return true;
                return false;
            }
            // DOS_QM: one character, or none at a period or the name's end.
            case '>':
                if (j < n.size() && n[j] != '.')
                    return at(i + 1, j + 1);
                return at(i + 1, j);
            // DOS_DOT: a period, or nothing past the name's end.
            case '"':
                if (j < n.size() && n[j] == '.')
                    return at(i + 1, j + 1);
                return j == n.size() && at(i + 1, j);
            default:
                return j < n.size() && same(p[i], n[j]) && at(i + 1, j + 1);
        }
    }
};

}   // namespace

fs_err check_name(std::string_view name)
{
    if (name.empty() || name == "." || name == "..")
        return fs_err::name_invalid;
    if (name.size() > name_max)
        return fs_err::too_long;
    if (!utf8::valid(name))
        return fs_err::name_invalid;
    for (const char c : name)
        if (static_cast<uint8_t>(c) < 0x20 || c == '/' || c == 0x7f)
            return fs_err::name_invalid;
    return fs_err::ok;
}

fs_err path_to_key(std::string_view path, char sep, std::string_view prefix, bool folder, std::string& key)
{
    key.assign(prefix);
    if (!path.empty() && path.back() == sep)
    {
        path.remove_suffix(1);
        folder = true;
    }
    if (path.empty())
        return fs_err::ok;
    std::string name;
    for (size_t at = 0; at <= path.size();)
    {
        const size_t end = std::min(path.find(sep, at), path.size());
        const std::string_view part = path.substr(at, end - at);
        if (const fs_err e = check_name(part); e != fs_err::ok)
            return e;
        if (!unicode::nfc(part, name))
            return fs_err::name_invalid;
        // NFC can lengthen a name (U+0344 becomes U+0308 U+0301), so the bound holds for the name the key keeps.
        if (name.size() > name_max)
            return fs_err::too_long;
        key += name;
        if (end < path.size())
            key += '/';
        at = end + 1;
    }
    if (folder)
        key += '/';
    return key.size() > key_max ? fs_err::too_long : fs_err::ok;
}

fs_err windows_path(std::string_view path, std::string& out)
{
    std::string stream;
    const fs_err e = windows_path(path, out, stream);
    return e == fs_err::ok && !stream.empty() ? fs_err::name_invalid : e;
}

fs_err windows_path(std::string_view path, std::string& out, std::string& stream)
{
    out.clear();
    stream.clear();
    out.reserve(path.size());
    for (size_t at = 0; at <= path.size();)
    {
        const size_t end = std::min(path.find('\\', at), path.size());
        std::string_view name = path.substr(at, end - at);
        if (const size_t colon = name.find(':'); colon != std::string_view::npos)
        {
            // MS-FSCC 2.1.5.1: name:stream:type, on the last name only, the type $DATA when given; "name::$DATA" is
            // the file's own bytes.
            if (end < path.size() || colon == 0)
                return fs_err::name_invalid;
            const std::string_view rest = name.substr(colon + 1);
            const size_t second = rest.find(':');
            const std::string_view sname = rest.substr(0, second);
            if (second != std::string_view::npos)
            {
                std::string type;
                if (!unicode::fold(rest.substr(second), type) || type != ":$data")
                    return fs_err::name_invalid;
            }
            else if (sname.empty())
                return fs_err::name_invalid;
            if (sname.size() > 255 || sname.find_first_of(std::string_view("/\\\0", 3)) != std::string_view::npos)
                return fs_err::name_invalid;
            for (size_t i = 0; i < sname.size();)
                if (unicode::decode(sname, i) == unicode::invalid)
                    return fs_err::name_invalid;
            stream = std::string(sname);
            name = name.substr(0, colon);
        }
        for (size_t i = 0; i < name.size();)
        {
            const uint32_t cp = unicode::decode(name, i);
            if (cp == unicode::invalid || cp == '/')
                return fs_err::name_invalid;
            unicode::append(out, unicode::sfm_to_native(cp));
        }
        if (end < path.size())
            out += '/';
        at = end + 1;
    }
    return fs_err::ok;
}

std::string windows_name(std::string_view name)
{
    if (check_name(name) != fs_err::ok)
        return {};
    std::string out;
    out.reserve(name.size() + 8);
    for (size_t i = 0; i < name.size();)
    {
        const uint32_t cp = unicode::decode(name, i);
        if (cp >= 0xf001 && cp <= 0xf029)
            return {};
        unicode::append(out, unicode::sfm_from_native(cp, i == name.size()));
    }
    return out;
}

std::string_view leaf(std::string_view key)
{
    if (!key.empty() && key.back() == '/')
        key.remove_suffix(1);
    const size_t slash = key.rfind('/');
    return slash == std::string_view::npos ? key : key.substr(slash + 1);
}

bool dos_match(std::string_view pattern, std::string_view name, bool exact)
{
    if (pattern == "*" || pattern == "<")
        return true;
    std::vector<uint32_t> p, n;
    if (pattern.size() > pattern_max || !code_points(pattern, p) || !code_points(name, n))
        return false;
    matcher m{p, n, exact, std::vector<uint8_t>((p.size() + 1) * (n.size() + 1), 0), SIZE_MAX};
    for (size_t k = 0; k < n.size(); ++k)
        if (n[k] == '.')
            m.last_dot = k;
    return m.at(0, 0);
}

namespace
{

// Days since 1970-01-01 of a civil date, and back (H. Hinnant's algorithms), so no time zone is ever consulted.
int64_t days_of_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

void civil_of_days(int64_t z, int64_t& y, unsigned& m, unsigned& d)
{
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y = static_cast<int64_t>(yoe) + era * 400 + (m <= 2);
}

}   // namespace

std::string gmt_token(int64_t ms)
{
    if (ms < 0)
        ms = 0;
    const int64_t secs = ms / 1000, days = secs / 86400, rem = secs % 86400;
    int64_t y;
    unsigned m, d;
    civil_of_days(days, y, m, d);
    char b[96];
    std::snprintf(b, sizeof b, "@GMT-%04lld.%02u.%02u-%02lld.%02lld.%02lld", static_cast<long long>(y), m, d,
                  static_cast<long long>(rem / 3600), static_cast<long long>(rem / 60 % 60),
                  static_cast<long long>(rem % 60));
    return b;
}

bool parse_gmt_token(std::string_view s, int64_t& ms)
{
    // "@GMT-" YYYY "." MM "." DD "-" HH "." MM "." SS: 24 characters, the separators where they belong.
    static constexpr std::string_view shape = "@GMT-0000.00.00-00.00.00";
    if (s.size() != shape.size())
        return false;
    for (size_t i = 0; i < s.size(); ++i)
        if (shape[i] == '0' ? (s[i] < '0' || s[i] > '9') : s[i] != shape[i])
            return false;
    const auto num = [&](size_t at, size_t n)
    {
        unsigned v = 0;
        for (size_t i = 0; i < n; ++i)
            v = v * 10 + static_cast<unsigned>(s[at + i] - '0');
        return v;
    };
    const unsigned y = num(5, 4), mo = num(10, 2), d = num(13, 2), h = num(16, 2), mi = num(19, 2), se = num(22, 2);
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || se > 59)
        return false;
    // A day the month has: the 31st of April or the 29th of February in a common year names no time.
    static constexpr unsigned month_days[12] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (d > month_days[mo - 1] || (mo == 2 && d == 29 && !leap))
        return false;
    ms = ((days_of_civil(y, mo, d) * 24 + h) * 60 + mi) * 60000 + static_cast<int64_t>(se) * 1000;
    return true;
}

bool strip_gmt_token(std::string& path, char sep, int64_t& ms)
{
    size_t at = 0;
    while (at <= path.size())
    {
        size_t end = path.find(sep, at);
        if (end == std::string::npos)
            end = path.size();
        if (parse_gmt_token(std::string_view(path).substr(at, end - at), ms))
        {
            // The component and one separator beside it go.
            if (end < path.size())
                path.erase(at, end - at + 1);
            else
                path.erase(at > 0 ? at - 1 : at, end - (at > 0 ? at - 1 : at));
            return true;
        }
        at = end + 1;
    }
    return false;
}

}   // namespace socketley::fs
