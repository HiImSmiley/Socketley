#include "filter.h"

#include <charconv>
#include <cmath>

#include "../util/unicode.h"

namespace socketley::search
{

namespace
{

constexpr int max_depth = 151;
constexpr const char* operations =
    "`=`, `!=`, `>=`, `>`, `<=`, `<`, `IN`, `NOT IN`, `TO`, `EXISTS`, `NOT EXISTS`, `IS NULL`, `IS NOT NULL`, "
    "`IS EMPTY`, `IS NOT EMPTY`, `CONTAINS`, `NOT CONTAINS`, `STARTS WITH`, `NOT STARTS WITH`, `_geoRadius`, "
    "`_geoBoundingBox` or `_geoPolygon`";

bool reserved(std::string_view w)
{
    for (const char* k : {"AND", "OR", "IN", "NOT", "TO", "EXISTS", "IS", "NULL", "EMPTY", "CONTAINS", "STARTS", "WITH"})
        if (w == k)
            return true;
    return false;
}

bool word_char(uint32_t cp)
{
    if (cp < 0x80)
        return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') || (cp >= '0' && cp <= '9') || cp == '_' ||
               cp == '-' || cp == '.';
    // Past ASCII every letter and digit; spaces and punctuation of the other blocks are taken as not.
    return cp != unicode::invalid && !(cp >= 0x2000 && cp <= 0x206f) && cp != 0xa0 && cp != 0x3000 &&
           !(cp >= 0x3001 && cp <= 0x3003) && !(cp >= 0xff01 && cp <= 0xff0f);
}

struct value
{
    std::string text;
    size_t from{0}, to{0};   // byte offsets of what was written, quotes included
    bool quoted{false};
};

class parser
{
public:
    explicit parser(std::string_view in) : m_in(in) {}

    bool run(filter_node& out, filter_error& err)
    {
        if (!expression(out))
        {
            err.message = m_why + "\n" + m_span + " `" + std::string(m_in) + "`";
            return false;
        }
        ws();
        if (m_at < m_in.size())
        {
            const std::string_view rest = m_in.substr(m_at);
            size_t end = m_in.size();
            while (end > m_at && is_ws(m_in[end - 1]))
                --end;
            fail_span(std::string("Found unexpected characters at the end of the filter: `") +
                          std::string(m_in.substr(m_at, end - m_at)) + "`. You probably forgot an `OR` or an `AND` rule.",
                      m_at, end);
            (void)rest;
            err.message = m_why + "\n" + m_span + " `" + std::string(m_in) + "`";
            return false;
        }
        return true;
    }

private:
    static bool is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
    void ws()
    {
        while (m_at < m_in.size() && is_ws(m_in[m_at]))
            ++m_at;
    }
    // A character count from 1 for a byte offset.
    size_t col(size_t byte) const
    {
        size_t n = 0;
        for (size_t i = 0; i < byte && i < m_in.size(); ++i)
            n += (static_cast<unsigned char>(m_in[i]) & 0xc0) != 0x80;
        return n + 1;
    }
    bool fail_span(std::string why, size_t from, size_t to)
    {
        if (m_why.empty())
        {
            m_why = std::move(why);
            const size_t a = col(from), b = col(to) - 1;
            m_span = to > from + 0 && b > a ? std::to_string(a) + "-" + std::to_string(b) : std::to_string(a);
        }
        return false;
    }
    bool fail_at_end(std::string why)
    {
        if (m_why.empty())
        {
            m_why = std::move(why);
            m_span = std::to_string(col(m_in.size()));
        }
        return false;
    }

    // An uppercase keyword as a whole word at the cursor; taken when `take`.
    bool keyword(std::string_view k, bool take = true)
    {
        ws();
        if (m_in.substr(m_at, k.size()) != k)
            return false;
        const size_t end = m_at + k.size();
        if (end < m_in.size())
        {
            size_t i = end;
            const uint32_t cp = unicode::decode(m_in, i);
            if (word_char(cp) || cp == '(')
                return false;
        }
        if (take)
            m_at = end;
        return true;
    }

    bool read_value(value& v, bool want_field)
    {
        ws();
        v = value{};
        v.from = m_at;
        if (m_at >= m_in.size())
            return fail_at_end(want_field ? std::string("Was expecting an operation ") + operations +
                                                " but instead got nothing."
                                          : "Was expecting a value but instead got nothing.");
        const char q = m_in[m_at];
        if (q == '"' || q == '\'')
        {
            v.quoted = true;
            size_t i = m_at + 1;
            std::string raw;
            while (i < m_in.size() && m_in[i] != q)
            {
                if (m_in[i] == '\\' && i + 1 < m_in.size() && m_in[i + 1] == q)
                {
                    raw += q;
                    i += 2;
                    continue;
                }
                raw += m_in[i++];
            }
            if (i >= m_in.size())
                return fail_span(std::string("Expression `") + std::string(m_in.substr(m_at)) +
                                     "` is missing the following closing delimiter: `" + q + "`.",
                                 m_at, m_in.size());
            v.text = unescape(raw);
            m_at = i + 1;
            v.to = m_at;
            return true;
        }
        size_t i = m_at;
        while (i < m_in.size())
        {
            size_t j = i;
            const uint32_t cp = unicode::decode(m_in, j);
            if (!word_char(cp))
                break;
            i = j;
        }
        if (i == m_at)
        {
            size_t end = m_in.size();
            while (end > m_at && is_ws(m_in[end - 1]))
                --end;
            if (want_field)
                return fail_span(std::string("Was expecting an operation ") + operations + " at `" +
                                     std::string(m_in.substr(m_at, end - m_at)) + "`.",
                                 m_at, end);
            return fail_span("Was expecting a value but instead got nothing.", m_at, m_at + 1);
        }
        v.text = std::string(m_in.substr(m_at, i - m_at));
        if (reserved(v.text))
            return fail_span("Was expecting a value but instead got `" + v.text +
                                 "`, which is a reserved keyword. To use `" + v.text +
                                 "` as a field name or a value, surround it by quotes.",
                             m_at, i + 1);
        m_at = i;
        v.to = m_at;
        return true;
    }

    static std::string unescape(const std::string& s)
    {
        std::string out;
        for (size_t i = 0; i < s.size(); ++i)
        {
            if (s[i] != '\\' || i + 1 >= s.size())
            {
                out += s[i];
                continue;
            }
            const char c = s[++i];
            switch (c)
            {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case '0': out += '\0'; break;
                case '\\': out += '\\'; break;
                case '\'': out += '\''; break;
                case '"': out += '"'; break;
                case 'u':
                    if (i + 1 < s.size() && s[i + 1] == '{')
                    {
                        const size_t close = s.find('}', i + 2);
                        uint32_t cp = 0;
                        if (close != std::string::npos &&
                            std::from_chars(s.data() + i + 2, s.data() + close, cp, 16).ptr == s.data() + close)
                        {
                            unicode::append(out, cp);
                            i = close;
                            break;
                        }
                    }
                    out += "\\u";
                    break;
                default:
                    out += '\\';
                    out += c;
            }
        }
        return out;
    }

    bool expression(filter_node& out)
    {
        if (++m_depth > max_depth)
            return depth_error();
        filter_node first;
        if (!conjunction(first))
            return false;
        std::vector<filter_node> parts;
        parts.push_back(std::move(first));
        while (keyword("OR"))
        {
            filter_node next;
            if (!conjunction(next))
                return false;
            parts.push_back(std::move(next));
        }
        --m_depth;
        if (parts.size() == 1)
            out = std::move(parts[0]);
        else
        {
            out = filter_node{};
            out.k = filter_node::kind::any_of;
            out.kids = std::move(parts);
        }
        return true;
    }

    bool conjunction(filter_node& out)
    {
        if (++m_depth > max_depth)
            return depth_error();
        filter_node first;
        if (!negation(first))
            return false;
        std::vector<filter_node> parts;
        parts.push_back(std::move(first));
        while (keyword("AND"))
        {
            filter_node next;
            if (!negation(next))
                return false;
            parts.push_back(std::move(next));
        }
        --m_depth;
        if (parts.size() == 1)
            out = std::move(parts[0]);
        else
        {
            out = filter_node{};
            out.k = filter_node::kind::all_of;
            out.kids = std::move(parts);
        }
        return true;
    }

    bool negation(filter_node& out)
    {
        if (++m_depth > max_depth)
            return depth_error();
        const size_t save = m_at;
        if (keyword("NOT"))
        {
            // NOT IN, NOT EXISTS and the like belong to a condition, never at its start.
            filter_node inner;
            if (!negation(inner))
                return false;
            out = filter_node{};
            out.k = filter_node::kind::negate;
            out.kids.push_back(std::move(inner));
            --m_depth;
            return true;
        }
        m_at = save;
        if (++m_depth > max_depth)
            return depth_error();
        const bool ok = primary(out);
        m_depth -= 2;
        return ok;
    }

    bool depth_error()
    {
        return fail_span("The filter exceeded the maximum depth limit. Try rewriting the filter so that it contains "
                         "fewer nested conditions.",
                         0, m_in.size());
    }

    bool number(std::string_view s, double& d)
    {
        while (!s.empty() && is_ws(s.front()))
            s.remove_prefix(1);
        while (!s.empty() && is_ws(s.back()))
            s.remove_suffix(1);
        const auto r = std::from_chars(s.data(), s.data() + s.size(), d);
        return r.ec == std::errc{} && r.ptr == s.data() + s.size() && std::isfinite(d);
    }

    // The arguments between the parentheses after a geo rule's name, split at top-level commas.
    bool geo_args(std::string_view name, std::vector<std::string_view>& args, size_t& close)
    {
        ws();
        if (m_at >= m_in.size() || m_in[m_at] != '(')
            return fail_span("Was expecting a value but instead got nothing.", m_at, m_at + 1);
        int nest = 0;
        size_t i = m_at + 1, start = i;
        for (; i < m_in.size(); ++i)
        {
            const char c = m_in[i];
            if (c == '[')
                ++nest;
            else if (c == ']')
                --nest;
            else if (c == ',' && nest == 0)
            {
                args.push_back(m_in.substr(start, i - start));
                start = i + 1;
            }
            else if (c == ')' && nest == 0)
                break;
        }
        if (i >= m_in.size())
            return fail_span(std::string("Expression `") + std::string(m_in.substr(m_at)) +
                                 "` is missing the following closing delimiter: `)`.",
                             m_at, m_in.size());
        const std::string_view last = m_in.substr(start, i - start);
        if (last.find_first_not_of(" \t\n\r") != std::string_view::npos || !args.empty())
            args.push_back(last);
        close = i + 1;
        (void)name;
        return true;
    }

    bool geo(filter_node& out, std::string_view name)
    {
        const size_t name_at = m_at;
        m_at += name.size();
        std::vector<std::string_view> args;
        size_t close = 0;
        if (!geo_args(name, args, close))
            return false;
        out = filter_node{};
        out.field = "_geo";
        if (name == "_geoRadius")
        {
            out.k = filter_node::kind::geo_radius;
            if (args.size() != 3 && args.size() != 4)
                return fail_span("Was expecting 3 or 4 arguments for `_geoRadius`, but instead found " +
                                     std::to_string(args.size()) + ".",
                                 close, close);
            for (size_t k = 0; k < 3; ++k)
            {
                double d = 0;
                if (!number(args[k], d))
                    return fail_span("Was expecting a value but instead got nothing.", name_at, close);
                out.geo.push_back(d);
            }
        }
        else
        {
            // Pairs: [lat, lng], each a point.
            std::vector<std::pair<double, double>> points;
            for (std::string_view a : args)
            {
                while (!a.empty() && is_ws(a.front()))
                    a.remove_prefix(1);
                while (!a.empty() && is_ws(a.back()))
                    a.remove_suffix(1);
                if (a.size() < 2 || a.front() != '[' || a.back() != ']')
                    return fail_span(name == "_geoBoundingBox"
                                         ? "The `_geoBoundingBox` filter expects two pairs of arguments: "
                                           "`_geoBoundingBox([latitude, longitude], [latitude, longitude])`."
                                         : "The `_geoPolygon` filter expects at least 3 points",
                                     close - 1, close - 1);
                a = a.substr(1, a.size() - 2);
                const size_t comma = a.find(',');
                double lat = 0, lng = 0;
                if (comma == std::string_view::npos || !number(a.substr(0, comma), lat) ||
                    !number(a.substr(comma + 1), lng))
                    return fail_span("Was expecting a value but instead got nothing.", name_at, close);
                points.emplace_back(lat, lng);
            }
            if (name == "_geoBoundingBox")
            {
                out.k = filter_node::kind::geo_box;
                if (points.size() != 2)
                    return fail_span("The `_geoBoundingBox` filter expects two pairs of arguments: "
                                     "`_geoBoundingBox([latitude, longitude], [latitude, longitude])`.",
                                     close, close);
            }
            else
            {
                out.k = filter_node::kind::geo_polygon;
                if (points.size() < 3)
                    return fail_span("The `_geoPolygon` filter expects at least 3 points but only " +
                                         std::to_string(points.size()) + " were specified",
                                     close, close);
            }
            for (const auto& [lat, lng] : points)
            {
                out.geo.push_back(lat);
                out.geo.push_back(lng);
            }
        }
        out.field_from = static_cast<uint32_t>(col(name_at));
        out.field_to = static_cast<uint32_t>(col(close) - 1);
        m_at = close;
        return true;
    }

    bool primary(filter_node& out)
    {
        ws();
        if (m_at < m_in.size() && m_in[m_at] == '(')
        {
            const size_t open = m_at++;
            if (!expression(out))
                return false;
            ws();
            if (m_at >= m_in.size() || m_in[m_at] != ')')
            {
                size_t end = m_in.size();
                while (end > open && is_ws(m_in[end - 1]))
                    --end;
                return fail_span(std::string("Expression `") + std::string(m_in.substr(open, end - open)) +
                                     "` is missing the following closing delimiter: `)`.",
                                 open, end);
            }
            ++m_at;
            return true;
        }
        for (const char* g : {"_geoRadius", "_geoBoundingBox", "_geoPolygon"})
            if (m_in.substr(m_at, std::string_view(g).size()) == g)
            {
                const size_t after = m_at + std::string_view(g).size();
                size_t k = after;
                while (k < m_in.size() && is_ws(m_in[k]))
                    ++k;
                if (k < m_in.size() && m_in[k] == '(')
                    return geo(out, g);
            }
        value field;
        if (!read_value(field, true))
            return false;
        if (!field.quoted && (field.text == "_geo" || field.text.rfind("_geoPoint", 0) == 0 ||
                              field.text.rfind("_geoDistance", 0) == 0))
        {
            size_t end = m_in.size();
            while (end > field.from && is_ws(m_in[end - 1]))
                --end;
            return fail_span("`_geo` is a reserved keyword and thus can't be used as a filter expression. Use the "
                             "`_geoRadius(latitude, longitude, distance)` or "
                             "`_geoBoundingBox([latitude, longitude], [latitude, longitude])` built-in rules to filter "
                             "on `_geo` coordinates.",
                             field.from, end);
        }
        // A quoted field may be empty (`"" = x`), which names no attribute: refused here, so every condition names one.
        if (field.text.empty())
            return fail_span("A filter's field name is empty: `" +
                                 std::string(m_in.substr(field.from, field.to - field.from)) + "` names no attribute.",
                             field.from, field.to);
        out = filter_node{};
        out.field = field.text;
        out.field_from = static_cast<uint32_t>(col(field.from + (field.quoted ? 1 : 0)));
        out.field_to = static_cast<uint32_t>(col(field.to - (field.quoted ? 1 : 0)) - 1);
        ws();
        const auto rhs = [&](filter_node::kind k) {
            out.k = k;
            value v;
            if (!read_value(v, false))
                return false;
            if (!v.quoted)
                for (const char* g : {"_geoRadius", "_geoBoundingBox", "_geoPolygon"})
                    if (v.text == g)
                    {
                        size_t end = m_at;
                        int depth = 0;
                        while (end < m_in.size())
                        {
                            if (m_in[end] == '(')
                                ++depth;
                            if (m_in[end] == ')' && --depth <= 0)
                            {
                                ++end;
                                break;
                            }
                            ++end;
                        }
                        return fail_span(std::string("The `") + g + "` filter is an operation and can't be used as a value.",
                                         field.from, end);
                    }
            out.values.push_back(v.text);
            return true;
        };
        const auto negated = [&](filter_node inner) {
            out = filter_node{};
            out.k = filter_node::kind::negate;
            out.field = inner.field;
            out.kids.push_back(std::move(inner));
        };
        if (m_in.substr(m_at, 2) == "!=")
        {
            m_at += 2;
            return rhs(filter_node::kind::not_equal);
        }
        if (m_in.substr(m_at, 2) == ">=")
        {
            m_at += 2;
            return rhs(filter_node::kind::greater_eq);
        }
        if (m_in.substr(m_at, 2) == "<=")
        {
            m_at += 2;
            return rhs(filter_node::kind::less_eq);
        }
        if (m_in.substr(m_at, 1) == "=")
        {
            ++m_at;
            return rhs(filter_node::kind::equal);
        }
        if (m_in.substr(m_at, 1) == ">")
        {
            ++m_at;
            return rhs(filter_node::kind::greater);
        }
        if (m_in.substr(m_at, 1) == "<")
        {
            ++m_at;
            return rhs(filter_node::kind::less);
        }
        if (keyword("IN"))
            return list(out);
        if (keyword("EXISTS"))
        {
            out.k = filter_node::kind::exists;
            return true;
        }
        if (keyword("CONTAINS"))
            return rhs(filter_node::kind::contains);
        if (keyword("STARTS"))
        {
            if (!keyword("WITH"))
                return fail_span(std::string("Was expecting an operation ") + operations + ".", m_at, m_at + 1);
            return rhs(filter_node::kind::starts_with);
        }
        if (keyword("IS"))
        {
            const bool no = keyword("NOT");
            if (keyword("NULL"))
                out.k = filter_node::kind::is_null;
            else if (keyword("EMPTY"))
                out.k = filter_node::kind::is_empty;
            else
                return fail_span(std::string("Was expecting an operation ") + operations + ".", m_at, m_at + 1);
            if (no)
                negated(std::move(out));
            return true;
        }
        if (keyword("NOT"))
        {
            filter_node inner = out;
            bool ok = true;
            if (keyword("IN"))
                ok = list(inner);
            else if (keyword("EXISTS"))
                inner.k = filter_node::kind::exists;
            else if (keyword("CONTAINS"))
            {
                value v;
                ok = read_value(v, false);
                inner.k = filter_node::kind::contains;
                inner.values.push_back(v.text);
            }
            else if (keyword("STARTS") && keyword("WITH"))
            {
                value v;
                ok = read_value(v, false);
                inner.k = filter_node::kind::starts_with;
                inner.values.push_back(v.text);
            }
            else
                return fail_span(std::string("Was expecting an operation ") + operations + ".", m_at, m_at + 1);
            if (!ok)
                return false;
            negated(std::move(inner));
            return true;
        }
        // `field low TO high`.
        const size_t save = m_at;
        value low;
        if (m_at < m_in.size() && read_value(low, false))
        {
            if (keyword("TO"))
            {
                value high;
                if (!read_value(high, false))
                    return false;
                out.k = filter_node::kind::range;
                out.values = {low.text, high.text};
                return true;
            }
        }
        m_why.clear();
        m_at = save;
        size_t end = m_in.size();
        while (end > field.from && is_ws(m_in[end - 1]))
            --end;
        if (m_at >= m_in.size())
            return fail_at_end(std::string("Was expecting an operation ") + operations + " but instead got nothing.");
        return fail_span(std::string("Was expecting an operation ") + operations + " at `" +
                             std::string(m_in.substr(field.from, end - field.from)) + "`.",
                         field.from, end);
    }

    bool list(filter_node& out)
    {
        out.k = filter_node::kind::in;
        ws();
        if (m_at >= m_in.size() || m_in[m_at] != '[')
        {
            size_t end = m_in.size();
            while (end > m_at && is_ws(m_in[end - 1]))
                --end;
            return fail_span("Expected `[` after `IN` keyword.", m_at, end);
        }
        ++m_at;
        while (true)
        {
            ws();
            if (m_at < m_in.size() && m_in[m_at] == ']')
            {
                ++m_at;
                return true;
            }
            if (m_at >= m_in.size())
                return fail_at_end("Expected matching `]` after the list of field names given to `IN[`");
            value v;
            if (!read_value(v, false))
            {
                if (m_at >= m_in.size())
                {
                    m_why.clear();
                    return fail_at_end("Expected matching `]` after the list of field names given to `IN[`");
                }
                return false;
            }
            out.values.push_back(v.text);
            ws();
            if (m_at < m_in.size() && m_in[m_at] == ',')
            {
                ++m_at;
                continue;
            }
            if (m_at < m_in.size() && m_in[m_at] == ']')
                continue;
            return fail_at_end("Expected matching `]` after the list of field names given to `IN[`");
        }
    }

    std::string_view m_in;
    size_t m_at{0};
    int m_depth{0};
    std::string m_why, m_span;
};

}   // namespace

bool parse_filter(std::string_view text, filter_node& out, filter_error& err)
{
    out = filter_node{};
    err = filter_error{};
    return parser(text).run(out, err);
}

void filter_fields(const filter_node& f, std::vector<const filter_node*>& out)
{
    switch (f.k)
    {
        case filter_node::kind::all_of:
        case filter_node::kind::any_of:
        case filter_node::kind::negate:
            for (const auto& k : f.kids)
                filter_fields(k, out);
            return;
        default: out.push_back(&f);
    }
}

}   // namespace socketley::search
