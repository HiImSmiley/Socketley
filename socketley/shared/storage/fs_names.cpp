#include "fs_names.h"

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
    out.clear();
    out.reserve(path.size());
    for (size_t at = 0; at <= path.size();)
    {
        const size_t end = std::min(path.find('\\', at), path.size());
        std::string_view name = path.substr(at, end - at);
        if (const size_t colon = name.find(':'); colon != std::string_view::npos)
        {
            // MS-FSCC 2.1.5.1: name:stream:type, where only the unnamed $DATA stream, the file's own bytes, is had.
            std::string type;
            if (end < path.size() || !unicode::fold(name.substr(colon), type) || type != "::$data")
                return fs_err::name_invalid;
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

}   // namespace socketley::fs
