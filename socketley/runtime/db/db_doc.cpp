#include "db_doc.h"
#include "../../shared/json/json_escape.h"

#include <charconv>
#include <algorithm>
#include <cmath>
#include <cstdlib>

namespace socketley::db
{

bool valid_path(std::string_view path)
{
    if (path.empty())
        return false;
    size_t depth = 0;
    while (true)
    {
        const size_t dot = path.find('.');
        const std::string_view name = path.substr(0, dot);
        if (name.empty() || name.size() > 64 || ++depth > max_path_depth)
            return false;
        for (const char c : name)
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
                return false;
        if (dot == std::string_view::npos)
            return true;
        path.remove_prefix(dot + 1);
    }
}

const jvalue* at_path(const jvalue& doc, std::string_view path)
{
    const jvalue* at = &doc;
    while (at)
    {
        const size_t dot = path.find('.');
        at = member(*at, path.substr(0, dot));
        if (dot == std::string_view::npos)
            return at;
        path.remove_prefix(dot + 1);
    }
    return nullptr;
}

namespace
{

constexpr size_t no_end = std::string_view::npos;

size_t skip_space(std::string_view s, size_t p)
{
    while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r'))
        ++p;
    return p;
}

// Past the string that opens at s[p].
size_t past_string(std::string_view s, size_t p)
{
    for (++p; p < s.size(); ++p)
    {
        if (s[p] == '\\')
            ++p;
        else if (s[p] == '"')
            return p + 1;
    }
    return no_end;
}

// Past the value that begins at s[p].
size_t past_value(std::string_view s, size_t p)
{
    if (p >= s.size())
        return no_end;
    if (s[p] == '"')
        return past_string(s, p);
    if (s[p] == '{' || s[p] == '[')
    {
        int depth = 0;
        while (p < s.size())
        {
            const char ch = s[p];
            if (ch == '"')
            {
                p = past_string(s, p);
                if (p == no_end)
                    return no_end;
                continue;
            }
            if (ch == '{' || ch == '[')
                ++depth;
            else if ((ch == '}' || ch == ']') && --depth == 0)
                return p + 1;
            ++p;
        }
        return no_end;
    }
    while (p < s.size() && s[p] != ',' && s[p] != '}' && s[p] != ']' && s[p] != ' ' && s[p] != '\t' &&
           s[p] != '\n' && s[p] != '\r')
        ++p;
    return p;
}

}   // namespace

int path_text(std::string_view doc, std::string_view path, std::string_view& out)
{
    while (true)
    {
        size_t p = skip_space(doc, 0);
        if (p >= doc.size() || doc[p] != '{')
            return 0;
        const size_t dot = path.find('.');
        const std::string_view name = path.substr(0, dot);
        p = skip_space(doc, p + 1);
        // The first member of the name, as member() takes it.
        bool found = false;
        while (p < doc.size() && doc[p] == '"')
        {
            const size_t name_end = past_string(doc, p);
            if (name_end == no_end)
                return -1;
            const std::string_view key = doc.substr(p + 1, name_end - p - 2);
            if (key.find('\\') != std::string_view::npos)
                return -1;
            p = skip_space(doc, name_end);
            if (p >= doc.size() || doc[p] != ':')
                return -1;
            p = skip_space(doc, p + 1);
            const size_t value_end = past_value(doc, p);
            if (value_end == no_end || value_end == p)
                return -1;
            if (key == name)
            {
                if (dot == std::string_view::npos)
                {
                    out = doc.substr(p, value_end - p);
                    return 1;
                }
                doc = doc.substr(p, value_end - p);
                path.remove_prefix(dot + 1);
                found = true;
                break;
            }
            p = skip_space(doc, value_end);
            if (p < doc.size() && doc[p] == ',')
                p = skip_space(doc, p + 1);
        }
        if (!found)
            return 0;
    }
}

jvalue* make_path(jvalue& doc, std::string_view path, std::string& why)
{
    jvalue* at = &doc;
    while (true)
    {
        if (at->k != jvalue::kind::object)
        {
            why = "a step of the path is not an object";
            return nullptr;
        }
        const size_t dot = path.find('.');
        const std::string_view name = path.substr(0, dot);
        jvalue* next = member(*at, name);
        if (!next)
        {
            at->members.emplace_back(std::string(name), jvalue{});
            next = &at->members.back().second;
            if (dot != std::string_view::npos)
                next->k = jvalue::kind::object;
        }
        if (dot == std::string_view::npos)
            return next;
        at = next;
        path.remove_prefix(dot + 1);
    }
}

bool erase_path(jvalue& doc, std::string_view path)
{
    jvalue* at = &doc;
    while (at && at->k == jvalue::kind::object)
    {
        const size_t dot = path.find('.');
        const std::string_view name = path.substr(0, dot);
        if (dot == std::string_view::npos)
        {
            for (auto it = at->members.begin(); it != at->members.end(); ++it)
                if (it->first == name)
                {
                    at->members.erase(it);
                    return true;
                }
            return false;
        }
        at = member(*at, name);
        path.remove_prefix(dot + 1);
    }
    return false;
}

bool number_of(const jvalue& v, double& out)
{
    if (v.k != jvalue::kind::number)
        return false;
    const auto r = std::from_chars(v.s.data(), v.s.data() + v.s.size(), out);
    if (r.ec == std::errc::result_out_of_range)
        out = std::strtod(v.s.c_str(), nullptr);
    else if (r.ec != std::errc())
        return false;
    return std::isfinite(out);
}

bool same(const jvalue& a, const jvalue& b)
{
    if (a.k != b.k)
        return false;
    switch (a.k)
    {
        case jvalue::kind::null:
            return true;
        case jvalue::kind::boolean:
            return a.b == b.b;
        case jvalue::kind::number:
        {
            double x = 0, y = 0;
            return number_of(a, x) && number_of(b, y) ? x == y : a.s == b.s;
        }
        case jvalue::kind::string:
            return a.s == b.s;
        case jvalue::kind::array:
            if (a.items.size() != b.items.size())
                return false;
            for (size_t i = 0; i < a.items.size(); ++i)
                if (!same(a.items[i], b.items[i]))
                    return false;
            return true;
        case jvalue::kind::object:
            if (a.members.size() != b.members.size())
                return false;
            for (const auto& [k, m] : a.members)
            {
                const jvalue* o = member(b, k);
                if (!o || !same(m, *o))
                    return false;
            }
            return true;
    }
    return false;
}

// `v` with members in name order and numbers written by value, so two values same() calls equal write the same text.
static void canonical(jvalue& v)
{
    if (v.k == jvalue::kind::number)
    {
        double x = 0;
        if (number_of(v, x))
        {
            char buf[40];
            const auto r = std::to_chars(buf, buf + sizeof buf, x == 0 ? 0.0 : x);
            v.s.assign(buf, r.ptr);
        }
    }
    for (auto& i : v.items)
        canonical(i);
    for (auto& m : v.members)
        canonical(m.second);
    std::stable_sort(v.members.begin(), v.members.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
}

ikey key_of(const jvalue* v)
{
    ikey k;
    if (!v)
        return k;
    switch (v->k)
    {
        case jvalue::kind::null:
            break;
        case jvalue::kind::boolean:
            k.rank = v->b ? ikey::yes : ikey::no;
            break;
        case jvalue::kind::number:
            if (number_of(*v, k.num))
                k.rank = ikey::number;
            else
            {
                k.rank = ikey::other;
                k.str = v->s;
            }
            break;
        case jvalue::kind::string:
            k.rank = ikey::string;
            k.str = v->s;
            break;
        case jvalue::kind::array:
        case jvalue::kind::object:
        {
            k.rank = ikey::other;
            jvalue c = *v;
            canonical(c);
            json::write_into(k.str, c);
            break;
        }
    }
    return k;
}

}   // namespace socketley::db
