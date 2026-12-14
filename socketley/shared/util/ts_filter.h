#pragma once
// The label filters of RedisTimeSeries' TS.MGET, TS.MRANGE, TS.QUERYINDEX and TS.QUERYLABELS, read as the module
// reads them: `label=value`, `label!=value`, `label=` (the label is missing), `label!=` (it is present), and the lists
// `label=(v1,v2)` and `label!=(v1,v2)`; and the check a series' label pair must pass to be filtered on at all.
//
// The reading follows the module's own, quirks included, as they were taken from a Redis 8.12 server: a `!=` anywhere
// splits there; otherwise the label ends at the first `=`, the `=`s after it are skipped and a plain value ends at the
// next `=`.  A query needs at least one matcher that names what a series has (`label=value` or `label=(...)`).
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::tsf
{

struct matcher
{
    std::string label;
    bool negate{false};
    // Written as a parenthesized list, which matches the listed values only (an empty one matches nothing).
    bool list{false};
    // A trailing `)` past the list's own: the module then matches nothing.
    bool dead{false};
    std::vector<std::string> values;

    // Whether it names something a series has, which a query needs one of.
    bool positive() const { return !negate && (list || (!values.empty() && !values[0].empty())); }

    // Whether a series passes whose values for the label (a series may carry a label more than once) are those
    // `each(f)` calls f with.
    template <class Each>
    bool matches(Each&& each) const
    {
        if (dead) return false;
        bool has = false, in = false;
        each([&](const std::string& v) {
            has = true;
            if (list)
            {
                for (const auto& x : values)
                    if (x == v) { in = true; break; }
            }
            else if (!values[0].empty() && v == values[0])
                in = true;
        });
        if (!list && values[0].empty()) return negate ? has : !has;
        return negate ? !in : in;
    }
};

enum class parse_error
{
    none,
    failed,        // "TSDB: failed parsing labels"
    no_matcher     // "TSDB: please provide at least one matcher"
};

// A list's items, `(a,b)`, read from just past its `(`; false when it is not one.
inline bool parse_list(std::string_view s, matcher& m)
{
    // The module takes more `(` and `=` at a list's start as part of its opening.
    size_t i = 0;
    while (i < s.size() && (s[i] == '(' || s[i] == '=')) ++i;
    s.remove_prefix(i);
    const size_t close = s.find(')');
    if (close == std::string_view::npos) return false;
    const std::string_view body = s.substr(0, close);
    const std::string_view rest = s.substr(close + 1);
    if (!rest.empty())
    {
        if (rest[0] == ')') m.dead = true;
        else if (rest[0] != '(') return false;
    }
    m.list = true;
    if (body.empty()) return true;
    size_t at = 0;
    while (true)
    {
        const size_t comma = body.find(',', at);
        const std::string_view item = body.substr(at, comma == std::string_view::npos ? body.size() - at : comma - at);
        if (item.empty() || item.find_first_of("(=") != std::string_view::npos) return false;
        m.values.emplace_back(item);
        if (comma == std::string_view::npos) break;
        at = comma + 1;
    }
    return true;
}

// One filter expression.
inline bool parse_one(std::string_view e, matcher& m)
{
    m = matcher{};
    if (const size_t ne = e.find("!="); ne != std::string_view::npos)
    {
        m.negate = true;
        m.label.assign(e.substr(0, ne));
        const std::string_view v = e.substr(ne + 2);
        if (!v.empty() && v[0] == '(') return parse_list(v.substr(1), m);
        m.values.emplace_back(v);
        return true;
    }
    // Split on runs of `=` as strtok would: the label is the first piece, the value the second.
    if (e.find('=') == std::string_view::npos) return false;
    size_t i = 0;
    while (i < e.size() && e[i] == '=') ++i;
    if (i == e.size()) return false;
    const size_t eq = e.find('=', i);
    if (eq == std::string_view::npos)
    {
        // Only leading `=`s: the one piece is the label, and there is no value.
        m.label.assign(e.substr(i));
        m.values.emplace_back();
        return true;
    }
    m.label.assign(e.substr(i, eq - i));
    size_t v = eq;
    while (v < e.size() && e[v] == '=') ++v;
    const std::string_view rest = e.substr(v);
    if (!rest.empty() && rest[0] == '(') return parse_list(rest.substr(1), m);
    const size_t end = rest.find('=');
    m.values.emplace_back(rest.substr(0, end == std::string_view::npos ? rest.size() : end));
    return true;
}

// A whole query, every expression of it, as the commands take one.
template <class It>
parse_error parse(It first, It last, std::vector<matcher>& out)
{
    out.clear();
    bool any = false;
    for (It it = first; it != last; ++it)
    {
        matcher m;
        if (!parse_one(std::string_view(*it), m)) return parse_error::failed;
        any = any || m.positive();
        out.push_back(std::move(m));
    }
    return any ? parse_error::none : parse_error::no_matcher;
}

// Whether a series passes every matcher; `each(name, f)` calls f with each of its values of the label `name`.
template <class Each>
bool passes(const std::vector<matcher>& q, Each&& each)
{
    for (const auto& m : q)
        if (!m.matches([&](auto&& f) { each(std::string_view(m.label), f); })) return false;
    return true;
}

// Whether a label pair may be put on a series: neither part empty, and no value holding the list syntax's `(`, `)`
// or `,`.
inline bool valid_label(std::string_view name, std::string_view value)
{
    if (name.empty() || value.empty()) return false;
    for (char c : value)
        if (c == '(' || c == ')' || c == ',') return false;
    return true;
}

}   // namespace socketley::tsf
