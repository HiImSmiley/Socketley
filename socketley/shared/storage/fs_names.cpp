#include "fs_names.h"

#include <algorithm>
#include <cstdio>
#include <vector>

#include "../util/unicode.h"
#include "../util/utf8.h"

namespace socketley::fs
{

namespace
{

constexpr size_t key_max = 1024;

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

bool wildcard(uint32_t c)
{
    return c == '*' || c == '?' || c == '<' || c == '>' || c == '"';
}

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
            // The characters Windows keeps for patterns and devices are no part of a name as they are (MS-FSCC 2.1.5.2;
            // a Windows client sends SFM's private-use ones for them, which the line below maps): OBJECT_NAME_INVALID,
            // as smbtorture smb2.streams.names expects of "stream*:...". A stream's name may hold them.
            if (cp == '*' || cp == '?' || cp == '<' || cp == '>' || cp == '"' || cp == '|')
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

dos_pattern::dos_pattern(std::string_view pattern, bool exact) : m_exact(exact)
{
    if (pattern == "*" || pattern == "<")
    {
        m_all = true;
        return;
    }
    std::vector<uint32_t> p;
    if (!code_points(pattern, p))
    {
        m_none = true;
        return;
    }
    // A run of '*' is one '*'.
    for (const uint32_t c : p)
        if (c != '*' || m_p.empty() || m_p.back() != '*')
            m_p.push_back(c);
    // Longer than a name may be, it is no listing's: each name then costs at most name_max squared steps.
    if (m_p.size() > name_max)
    {
        m_none = true;
        return;
    }
    m_plain = std::none_of(m_p.begin(), m_p.end(), wildcard);
    m_fold = m_p;
    if (!m_exact)
        for (uint32_t& c : m_fold)
            c = unicode::fold(c);
}

bool dos_pattern::matches(std::string_view name)
{
    if (m_all)
        return true;
    if (m_none || !code_points(name, m_n))
        return false;
    const size_t len = m_n.size();
    m_nf = m_n;
    if (!m_exact)
        for (uint32_t& c : m_nf)
            c = unicode::fold(c);
    const auto same = [this](size_t i, size_t j) { return m_p[i] == m_n[j] || (!m_exact && m_fold[i] == m_nf[j]); };
    if (m_plain)
    {
        if (len != m_p.size())
            return false;
        for (size_t i = 0; i < len; ++i)
            if (!same(i, i))
                return false;
        return true;
    }
    size_t last_dot = SIZE_MAX;
    for (size_t k = 0; k < len; ++k)
        if (m_n[k] == '.')
            last_dot = k;
    // Whether the pattern from element i matches the name from position j, a row for each i from the pattern's end
    // back: each element reads the row after it alone, so a name costs pattern times name steps and two rows.
    m_next.assign(len + 1, 0);
    m_next[len] = 1;
    m_row.assign(len + 1, 0);
    for (size_t i = m_p.size(); i-- > 0;)
    {
        switch (m_p[i])
        {
            case '*':
            {
                uint8_t any = 0;
                for (size_t j = len + 1; j-- > 0;)
                    m_row[j] = any |= m_next[j];
                break;
            }
            case '?':
                for (size_t j = 0; j < len; ++j)
                    m_row[j] = m_next[j + 1];
                m_row[len] = 0;
                break;
            // DOS_STAR: any run that ends no later than just past the name's last period.
            case '<':
            {
                const size_t past = last_dot == SIZE_MAX ? 0 : last_dot + 1;
                uint8_t any = 0;
                for (size_t j = len + 1; j-- > past;)
                    m_row[j] = any |= m_next[j];
                any = m_next[past];
                for (size_t j = past; j-- > 0;)
                    m_row[j] = any |= m_next[j];
                break;
            }
            // DOS_QM: one character, or none at a period or the name's end.
            case '>':
                for (size_t j = 0; j < len; ++j)
                    m_row[j] = m_n[j] != '.' ? m_next[j + 1] : m_next[j];
                m_row[len] = m_next[len];
                break;
            // DOS_DOT: a period, or nothing past the name's end.
            case '"':
                for (size_t j = 0; j < len; ++j)
                    m_row[j] = m_n[j] == '.' ? m_next[j + 1] : 0;
                m_row[len] = m_next[len];
                break;
            default:
                for (size_t j = 0; j < len; ++j)
                    m_row[j] = same(i, j) ? m_next[j + 1] : 0;
                m_row[len] = 0;
        }
        m_row.swap(m_next);
    }
    return m_next[0] != 0;
}

bool dos_match(std::string_view pattern, std::string_view name, bool exact)
{
    return dos_pattern(pattern, exact).matches(name);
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
