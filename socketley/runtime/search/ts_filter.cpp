#include "ts_filter.h"

#include <algorithm>
#include <charconv>
#include <vector>

namespace socketley::search
{

// filter_by as Typesense writes it into Meilisearch's filter: `f:v`, `f:=v`, `f:!=v`, `f:>v`, `f:[a,b]`, `f:[1..5]`,
// `f:!=[a,b]`, && and || and parentheses; a value in backticks as written.
bool ts_filter(std::string_view in, std::string& out, std::string& why)
{
    size_t i = 0;
    int depth = 0;
    const auto ws = [&] {
        while (i < in.size() && in[i] == ' ')
            ++i;
    };
    const auto value = [&](std::string& v) {
        ws();
        v.clear();
        if (i < in.size() && in[i] == '`')
        {
            const size_t e = in.find('`', i + 1);
            if (e == std::string_view::npos)
                return false;
            v.assign(in.substr(i + 1, e - i - 1));
            i = e + 1;
            return true;
        }
        while (i < in.size() && in[i] != ',' && in[i] != ']' && in[i] != ')' && in[i] != ' ' &&
               !(in[i] == '&' && i + 1 < in.size() && in[i + 1] == '&') && !(in[i] == '|' && i + 1 < in.size() && in[i + 1] == '|'))
            v += in[i++];
        return !v.empty();
    };
    const auto lit = [](const std::string& v) {
        // Numbers as they are; the rest quoted for Meilisearch's filter.
        double d = 0;
        const auto r = std::from_chars(v.data(), v.data() + v.size(), d);
        if (r.ec == std::errc{} && r.ptr == v.data() + v.size())
            return v;
        std::string o = "\"";
        for (const char c : v)
        {
            if (c == '"' || c == '\\')
                o += '\\';
            o += c;
        }
        return o + "\"";
    };
    while (i < in.size())
    {
        ws();
        if (i >= in.size())
            break;
        if (in[i] == '(' || in[i] == ')')
        {
            depth += in[i] == '(' ? 1 : -1;
            if (depth < 0)
                return why = "Could not parse the filter query: unbalanced parentheses.", false;
            out += in[i++];
            continue;
        }
        if (in.substr(i, 2) == "&&")
        {
            out += " AND ";
            i += 2;
            continue;
        }
        if (in.substr(i, 2) == "||")
        {
            out += " OR ";
            i += 2;
            continue;
        }
        const size_t colon = in.find(':', i);
        if (colon == std::string_view::npos)
            return why = "Could not parse the filter query.", false;
        std::string field(in.substr(i, colon - i));
        while (!field.empty() && field.back() == ' ')
            field.pop_back();
        // A name is a name: a space, a parenthesis or a quote in it would be read as the filter's own.
        if (field.empty() || !std::all_of(field.begin(), field.end(), [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
                       c == '.' || c == '-';
            }))
            return why = "Could not parse the filter query: `" + field + "` is not a field name.", false;
        i = colon + 1;
        ws();
        std::string op = "=";
        bool negate = false;
        if (in.substr(i, 2) == "!=")
        {
            negate = true;
            i += 2;
        }
        else if (in.substr(i, 2) == ">=" || in.substr(i, 2) == "<=")
        {
            op = std::string(in.substr(i, 2));
            i += 2;
        }
        else if (i < in.size() && (in[i] == '>' || in[i] == '<' || in[i] == '='))
        {
            if (in[i] != '=')
                op = std::string(1, in[i]);
            ++i;
        }
        ws();
        if (i < in.size() && in[i] == '[')
        {
            ++i;
            std::vector<std::string> vals;
            while (i < in.size() && in[i] != ']')
            {
                std::string v;
                if (!value(v))
                    return why = "Could not parse the filter query.", false;
                vals.push_back(v);
                ws();
                if (i < in.size() && in[i] == ',')
                    ++i;
            }
            if (i >= in.size())
                return why = "Could not parse the filter query: a list without its `]`.", false;
            ++i;
            // [a..b] is a range.
            if (vals.size() == 1 && vals[0].find("..") != std::string::npos)
            {
                const size_t dd = vals[0].find("..");
                out += (negate ? "NOT " : "") + field + " " + lit(vals[0].substr(0, dd)) + " TO " + lit(vals[0].substr(dd + 2));
                continue;
            }
            out += field + (negate ? " NOT IN [" : " IN [");
            for (size_t k = 0; k < vals.size(); ++k)
                out += (k ? ", " : "") + lit(vals[k]);
            out += "]";
            continue;
        }
        std::string v;
        if (!value(v))
            return why = "Could not parse the filter query.", false;
        out += field + " " + (negate ? std::string("!=") : op) + " " + lit(v);
    }
    if (depth != 0)
        return why = "Could not parse the filter query: unbalanced parentheses.", false;
    return true;
}

}   // namespace socketley::search
