#include "embedder.h"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <functional>

#include "../json/json_escape.h"
#include "../util/nesting.h"
#include "../util/unicode.h"
#include "../util/xxhash.h"
#include "index.h"
#include "segment.h"

namespace socketley::search
{

// ---- the template's parts ----

namespace tmpl_detail
{

struct step
{
    std::string name;   // a member, or size/first/last
    bool index{false};
    size_t at{0};
};

struct expr
{
    bool literal{false};
    jvalue value;       // a literal's
    bool empty{false};  // the literal `empty`
    std::string root;
    std::vector<step> steps;
};

struct filter_call
{
    std::string name;
    std::vector<expr> args;
};

struct compare
{
    expr left;
    std::string op;     // empty: the left side's truth
    expr right;
};

struct cond
{
    std::vector<compare> parts;
    std::vector<bool> ands;   // between parts: and (true) or or (false)
};

}   // namespace tmpl_detail

using namespace tmpl_detail;

struct doc_template::node
{
    enum class kind : uint8_t { text, output, loop, branch };
    kind k{kind::text};
    std::string text;
    expr value;
    std::vector<filter_call> filters;
    // A loop: its variable, what it walks, how many and from where; a branch: its arms, the first inverted for unless.
    std::string var;
    expr list;
    long limit{-1}, offset{0};
    std::vector<node> body, other;
    std::vector<std::pair<cond, std::vector<node>>> arms;
    bool unless{false};
};

doc_template::~doc_template() = default;

namespace
{

// ---- lexing a tag's or an output's inside ----

struct tok
{
    enum class kind : uint8_t { ident, str, num, op, punct } k;
    std::string s;
};

bool ident_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
           c == '?';
}

bool lex(std::string_view in, std::vector<tok>& out, std::string& why)
{
    size_t i = 0;
    while (i < in.size())
    {
        const char c = in[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
        {
            ++i;
            continue;
        }
        if (c == '"' || c == '\'')
        {
            const size_t end = in.find(c, i + 1);
            if (end == std::string_view::npos)
            {
                why = "a string is not closed";
                return false;
            }
            out.push_back({tok::kind::str, std::string(in.substr(i + 1, end - i - 1))});
            i = end + 1;
            continue;
        }
        if ((c >= '0' && c <= '9') || (c == '-' && i + 1 < in.size() && in[i + 1] >= '0' && in[i + 1] <= '9'))
        {
            size_t j = i + 1;
            while (j < in.size() && ((in[j] >= '0' && in[j] <= '9') || in[j] == '.'))
                ++j;
            out.push_back({tok::kind::num, std::string(in.substr(i, j - i))});
            i = j;
            continue;
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_')
        {
            size_t j = i + 1;
            while (j < in.size() && ident_char(in[j]))
                ++j;
            out.push_back({tok::kind::ident, std::string(in.substr(i, j - i))});
            i = j;
            continue;
        }
        for (const std::string_view op : {"==", "!=", "<>", "<=", ">=", "<", ">"})
            if (in.substr(i, op.size()) == op)
            {
                out.push_back({tok::kind::op, std::string(op == "<>" ? "!=" : op)});
                i += op.size();
                goto next;
            }
        if (c == '.' || c == '[' || c == ']' || c == '|' || c == ':' || c == ',')
        {
            out.push_back({tok::kind::punct, std::string(1, c)});
            ++i;
            continue;
        }
        why = std::string("the character `") + c + "` is not understood";
        return false;
    next:;
    }
    return true;
}

// ---- parsing ----

struct reader
{
    const std::vector<tok>& t;
    size_t at{0};
    std::string& why;
    const std::vector<std::string>& scope;

    bool done() const { return at >= t.size(); }
    bool is(tok::kind k, std::string_view s = {}) const
    {
        return at < t.size() && t[at].k == k && (s.empty() || t[at].s == s);
    }

    bool primary(expr& e)
    {
        if (done())
        {
            why = "a value is missing";
            return false;
        }
        const tok& x = t[at];
        if (x.k == tok::kind::str)
        {
            e.literal = true;
            e.value.k = jvalue::kind::string;
            e.value.s = x.s;
            ++at;
            return true;
        }
        if (x.k == tok::kind::num)
        {
            e.literal = true;
            e.value.k = jvalue::kind::number;
            e.value.s = x.s;
            ++at;
            return true;
        }
        if (x.k != tok::kind::ident)
        {
            why = "`" + x.s + "` stands where a value is wanted";
            return false;
        }
        ++at;
        if (x.s == "true" || x.s == "false")
        {
            e.literal = true;
            e.value.k = jvalue::kind::boolean;
            e.value.b = x.s == "true";
            return true;
        }
        if (x.s == "nil" || x.s == "null")
        {
            e.literal = true;
            return true;
        }
        if (x.s == "empty" || x.s == "blank")
        {
            e.literal = true;
            e.empty = true;
            return true;
        }
        if (std::find(scope.begin(), scope.end(), x.s) == scope.end())
        {
            why = "the template names `" + x.s + "`, which is neither `doc` nor `fields`";
            return false;
        }
        e.root = x.s;
        for (;;)
        {
            if (is(tok::kind::punct, "."))
            {
                ++at;
                if (!is(tok::kind::ident))
                {
                    why = "a name must follow `.`";
                    return false;
                }
                e.steps.push_back({t[at].s, false, 0});
                ++at;
                continue;
            }
            if (is(tok::kind::punct, "["))
            {
                ++at;
                if (is(tok::kind::num))
                {
                    size_t n = 0;
                    std::from_chars(t[at].s.data(), t[at].s.data() + t[at].s.size(), n);
                    e.steps.push_back({{}, true, n});
                }
                else if (is(tok::kind::str))
                    e.steps.push_back({t[at].s, false, 0});
                else
                {
                    why = "`[` takes a number or a string";
                    return false;
                }
                ++at;
                if (!is(tok::kind::punct, "]"))
                {
                    why = "`]` is missing";
                    return false;
                }
                ++at;
                continue;
            }
            break;
        }
        return true;
    }

    bool filters(std::vector<filter_call>& out)
    {
        static constexpr std::string_view known[] = {"downcase", "upcase",   "capitalize", "strip",  "lstrip",
                                                     "rstrip",   "truncate", "truncatewords", "default", "join",
                                                     "size",     "first",    "last",    "append", "prepend",
                                                     "replace",  "remove"};
        while (is(tok::kind::punct, "|"))
        {
            ++at;
            if (!is(tok::kind::ident))
            {
                why = "a filter's name must follow `|`";
                return false;
            }
            filter_call f;
            f.name = t[at].s;
            ++at;
            if (std::find(std::begin(known), std::end(known), f.name) == std::end(known))
            {
                why = "the filter `" + f.name + "` is not one a template may use";
                return false;
            }
            if (is(tok::kind::punct, ":"))
            {
                ++at;
                do
                {
                    expr a;
                    if (!primary(a))
                        return false;
                    f.args.push_back(std::move(a));
                } while (is(tok::kind::punct, ",") && (++at, true));
            }
            out.push_back(std::move(f));
        }
        return true;
    }

    bool condition(cond& c)
    {
        for (;;)
        {
            compare p;
            if (!primary(p.left))
                return false;
            if (is(tok::kind::op) || is(tok::kind::ident, "contains"))
            {
                p.op = t[at].s;
                ++at;
                if (!primary(p.right))
                    return false;
            }
            c.parts.push_back(std::move(p));
            if (is(tok::kind::ident, "and") || is(tok::kind::ident, "or"))
            {
                c.ands.push_back(t[at].s == "and");
                ++at;
                continue;
            }
            break;
        }
        if (!done())
        {
            why = "`" + t[at].s + "` is not understood in a condition";
            return false;
        }
        return true;
    }
};

// The template cut into text, outputs and tags, whitespace control applied.
struct tpiece
{
    enum class kind : uint8_t { text, output, tag } k;
    std::string s;   // text, or the inside of an output or a tag
    std::string tag; // a tag's name
    std::string rest;
};

bool cut(std::string_view in, std::vector<tpiece>& out, std::string& why)
{
    size_t i = 0;
    bool strip_next = false;
    const auto lstrip = [](std::string& s) {
        size_t n = 0;
        while (n < s.size() && (s[n] == ' ' || s[n] == '\t' || s[n] == '\n' || s[n] == '\r'))
            ++n;
        s.erase(0, n);
    };
    const auto rstrip = [](std::string& s) {
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\n' || s.back() == '\r'))
            s.pop_back();
    };
    while (i <= in.size())
    {
        const size_t o = in.find("{{", i), g = in.find("{%", i);
        const size_t open = std::min(o, g);
        tpiece text{tpiece::kind::text, std::string(in.substr(i, open == std::string_view::npos ? std::string_view::npos : open - i)), {}, {}};
        if (strip_next)
            lstrip(text.s);
        strip_next = false;
        if (open == std::string_view::npos)
        {
            if (!text.s.empty())
                out.push_back(std::move(text));
            break;
        }
        const bool is_tag = open == g;
        const std::string_view close = is_tag ? "%}" : "}}";
        const size_t end = in.find(close, open + 2);
        if (end == std::string_view::npos)
        {
            why = is_tag ? "a `{%` is not closed by `%}`" : "a `{{` is not closed by `}}`";
            return false;
        }
        std::string_view inner = in.substr(open + 2, end - open - 2);
        if (inner.starts_with('-'))
        {
            rstrip(text.s);
            inner.remove_prefix(1);
        }
        if (inner.ends_with('-'))
        {
            strip_next = true;
            inner.remove_suffix(1);
        }
        if (!text.s.empty())
            out.push_back(std::move(text));
        i = end + 2;
        if (!is_tag)
        {
            out.push_back({tpiece::kind::output, std::string(inner), {}, {}});
            continue;
        }
        size_t a = 0;
        while (a < inner.size() && inner[a] == ' ')
            ++a;
        size_t b = a;
        while (b < inner.size() && ident_char(inner[b]))
            ++b;
        tpiece p{tpiece::kind::tag, {}, std::string(inner.substr(a, b - a)), std::string(inner.substr(b))};
        // raw and comment take everything to their end tag as it stands.
        if (p.tag == "raw" || p.tag == "comment")
        {
            const std::string endtag = "end" + p.tag;
            size_t at = i;
            for (;;)
            {
                const size_t t = in.find("{%", at);
                if (t == std::string_view::npos)
                {
                    why = "`{% " + p.tag + " %}` has no `{% " + endtag + " %}`";
                    return false;
                }
                const size_t e = in.find("%}", t);
                if (e == std::string_view::npos)
                {
                    why = "a `{%` is not closed by `%}`";
                    return false;
                }
                std::string_view n = in.substr(t + 2, e - t - 2);
                while (!n.empty() && (n.front() == ' ' || n.front() == '-'))
                    n.remove_prefix(1);
                while (!n.empty() && (n.back() == ' ' || n.back() == '-'))
                    n.remove_suffix(1);
                if (n == endtag)
                {
                    if (p.tag == "raw")
                        out.push_back({tpiece::kind::text, std::string(in.substr(i, t - i)), {}, {}});
                    i = e + 2;
                    break;
                }
                at = e + 2;
            }
            continue;
        }
        out.push_back(std::move(p));
    }
    return true;
}

struct builder
{
    const std::vector<tpiece>& p;
    size_t at{0};
    std::string& why;
    std::vector<std::string> scope{"doc", "fields"};
    int depth{0};

    // Nodes up to one of the tags `ends`, whose name is left in `ended`.
    bool nodes(std::vector<doc_template::node>& out, std::initializer_list<std::string_view> ends, std::string& ended)
    {
        // `{% if %}` and `{% for %}` nest no deeper than a grammar read from a request may (util/nesting.h): a
        // template of thousands of them ran a worker off its stack here, and again in render_nodes.
        const nesting_guard deeper(depth);
        if (!deeper)
        {
            why = "the template nests deeper than " + std::to_string(max_nesting) + " tags";
            return false;
        }
        while (at < p.size())
        {
            const tpiece& x = p[at++];
            if (x.k == tpiece::kind::text)
            {
                doc_template::node n;
                n.text = x.s;
                out.push_back(std::move(n));
                continue;
            }
            std::vector<tok> toks;
            if (!lex(x.k == tpiece::kind::output ? x.s : x.rest, toks, why))
                return false;
            reader r{toks, 0, why, scope};
            if (x.k == tpiece::kind::output)
            {
                doc_template::node n;
                n.k = doc_template::node::kind::output;
                if (!r.primary(n.value) || !r.filters(n.filters))
                    return false;
                if (!r.done())
                {
                    why = "`" + toks[r.at].s + "` is not understood in `{{" + x.s + "}}`";
                    return false;
                }
                out.push_back(std::move(n));
                continue;
            }
            if (std::find(ends.begin(), ends.end(), x.tag) != ends.end())
            {
                ended = x.tag;
                return true;
            }
            if (x.tag == "for")
            {
                doc_template::node n;
                n.k = doc_template::node::kind::loop;
                if (!r.is(tok::kind::ident) || (n.var = toks[r.at].s, ++r.at, !r.is(tok::kind::ident, "in")))
                {
                    why = "`{% for %}` is written `{% for x in list %}`";
                    return false;
                }
                ++r.at;
                if (!r.primary(n.list))
                    return false;
                while (r.is(tok::kind::ident, "limit") || r.is(tok::kind::ident, "offset"))
                {
                    const bool lim = toks[r.at].s == "limit";
                    ++r.at;
                    if (!r.is(tok::kind::punct, ":") || (++r.at, !r.is(tok::kind::num)))
                    {
                        why = "`limit` and `offset` take a number";
                        return false;
                    }
                    long v = 0;
                    std::from_chars(toks[r.at].s.data(), toks[r.at].s.data() + toks[r.at].s.size(), v);
                    (lim ? n.limit : n.offset) = v;
                    ++r.at;
                }
                if (!r.done())
                {
                    why = "`" + toks[r.at].s + "` is not understood in `{% for %}`";
                    return false;
                }
                scope.push_back(n.var);
                scope.push_back("forloop");
                std::string end;
                if (!nodes(n.body, {"endfor", "else"}, end))
                    return false;
                if (end == "else" && !nodes(n.other, {"endfor"}, end))
                    return false;
                scope.resize(scope.size() - 2);
                if (end != "endfor")
                {
                    why = "`{% for %}` has no `{% endfor %}`";
                    return false;
                }
                out.push_back(std::move(n));
                continue;
            }
            if (x.tag == "if" || x.tag == "unless")
            {
                doc_template::node n;
                n.k = doc_template::node::kind::branch;
                n.unless = x.tag == "unless";
                const std::string endtag = "end" + x.tag;
                cond c;
                if (!r.condition(c))
                    return false;
                for (;;)
                {
                    std::vector<doc_template::node> body;
                    std::string end;
                    if (!nodes(body, {endtag, "elsif", "else"}, end))
                        return false;
                    n.arms.push_back({std::move(c), std::move(body)});
                    if (end == "elsif")
                    {
                        std::vector<tok> ct;
                        if (!lex(p[at - 1].rest, ct, why))
                            return false;
                        reader cr{ct, 0, why, scope};
                        c = cond{};
                        if (!cr.condition(c))
                            return false;
                        continue;
                    }
                    if (end == "else" && !nodes(n.other, {endtag}, end))
                        return false;
                    if (end != endtag)
                    {
                        why = "`{% " + x.tag + " %}` has no `{% " + endtag + " %}`";
                        return false;
                    }
                    break;
                }
                out.push_back(std::move(n));
                continue;
            }
            why = "the tag `{% " + x.tag + " %}` is not one a template may use";
            return false;
        }
        return true;
    }
};

// ---- rendering ----

struct frame
{
    std::string name;
    const jvalue* value;
};

jvalue number(double d)
{
    jvalue j;
    j.k = jvalue::kind::number;
    char b[32];
    const auto r = std::to_chars(b, b + sizeof b, d);
    j.s.assign(b, r.ptr);
    return j;
}

jvalue text_value(std::string s)
{
    jvalue j;
    j.k = jvalue::kind::string;
    j.s = std::move(s);
    return j;
}

jvalue eval(const expr& e, const std::vector<frame>& scope)
{
    if (e.literal)
        return e.value;
    const jvalue* cur = nullptr;
    for (auto it = scope.rbegin(); it != scope.rend(); ++it)
        if (it->name == e.root)
        {
            cur = it->value;
            break;
        }
    if (!cur)
        return {};
    jvalue held;   // a value a step makes rather than finds
    for (const step& s : e.steps)
    {
        if (s.index)
        {
            if (cur->k != jvalue::kind::array || s.at >= cur->items.size())
                return {};
            cur = &cur->items[s.at];
            continue;
        }
        if (cur->k == jvalue::kind::object)
        {
            const jvalue* m = nullptr;
            for (const auto& [k, v] : cur->members)
                if (k == s.name)
                    m = &v;
            if (m)
            {
                cur = m;
                continue;
            }
        }
        if (s.name == "size" && (cur->k == jvalue::kind::array || cur->k == jvalue::kind::string ||
                                 cur->k == jvalue::kind::object))
        {
            held = number(static_cast<double>(cur->k == jvalue::kind::array    ? cur->items.size()
                                              : cur->k == jvalue::kind::object ? cur->members.size()
                                                                                : cur->s.size()));
            cur = &held;
            continue;
        }
        if ((s.name == "first" || s.name == "last") && cur->k == jvalue::kind::array && !cur->items.empty())
        {
            jvalue pick = s.name == "first" ? cur->items.front() : cur->items.back();
            held = std::move(pick);
            cur = &held;
            continue;
        }
        return {};
    }
    return *cur;
}

void show(const jvalue& v, std::string& out)
{
    switch (v.k)
    {
    case jvalue::kind::null: return;
    case jvalue::kind::boolean: out += v.b ? "true" : "false"; return;
    case jvalue::kind::number: out += number_text(v.s); return;
    case jvalue::kind::string: out += v.s; return;
    case jvalue::kind::array:
        for (const jvalue& x : v.items)
            show(x, out);
        return;
    case jvalue::kind::object: write_json(out, v); return;
    }
}

std::string shown(const jvalue& v)
{
    std::string s;
    show(v, s);
    return s;
}

bool truthy(const jvalue& v)
{
    return !(v.k == jvalue::kind::null || (v.k == jvalue::kind::boolean && !v.b));
}

bool is_empty(const jvalue& v)
{
    return (v.k == jvalue::kind::string && v.s.empty()) || (v.k == jvalue::kind::array && v.items.empty()) ||
           (v.k == jvalue::kind::object && v.members.empty());
}

bool equal(const jvalue& a, const jvalue& b)
{
    if (a.k == jvalue::kind::number && b.k == jvalue::kind::number)
        return std::strtod(a.s.c_str(), nullptr) == std::strtod(b.s.c_str(), nullptr);
    if (a.k != b.k)
        return false;
    if (a.k == jvalue::kind::boolean)
        return a.b == b.b;
    if (a.k == jvalue::kind::array)
    {
        if (a.items.size() != b.items.size())
            return false;
        for (size_t i = 0; i < a.items.size(); ++i)
            if (!equal(a.items[i], b.items[i]))
                return false;
        return true;
    }
    if (a.k == jvalue::kind::object)
        return shown(a) == shown(b);
    return a.s == b.s;
}

bool holds(const compare& c, const std::vector<frame>& scope)
{
    const jvalue l = eval(c.left, scope);
    if (c.op.empty())
        return c.left.empty ? false : truthy(l);
    const jvalue r = eval(c.right, scope);
    if (c.op == "==" || c.op == "!=")
    {
        bool same;
        if (c.right.empty || c.left.empty)
            same = is_empty(c.right.empty ? l : r);
        else
            same = equal(l, r);
        return c.op == "==" ? same : !same;
    }
    if (c.op == "contains")
    {
        if (l.k == jvalue::kind::string)
            return l.s.find(shown(r)) != std::string::npos;
        if (l.k == jvalue::kind::array)
            for (const jvalue& x : l.items)
                if (equal(x, r))
                    return true;
        return false;
    }
    int order = 0;
    if (l.k == jvalue::kind::number && r.k == jvalue::kind::number)
    {
        const double a = std::strtod(l.s.c_str(), nullptr), b = std::strtod(r.s.c_str(), nullptr);
        order = a < b ? -1 : a > b ? 1 : 0;
    }
    else if (l.k == jvalue::kind::string && r.k == jvalue::kind::string)
        order = l.s.compare(r.s) < 0 ? -1 : l.s == r.s ? 0 : 1;
    else
        return false;
    return c.op == "<" ? order < 0 : c.op == ">" ? order > 0 : c.op == "<=" ? order <= 0 : order >= 0;
}

bool holds(const cond& c, const std::vector<frame>& scope)
{
    // Liquid reads and/or from the right: a and b or c is a and (b or c).
    bool v = holds(c.parts.back(), scope);
    for (size_t i = c.parts.size() - 1; i-- > 0;)
    {
        const bool l = holds(c.parts[i], scope);
        v = c.ands[i] ? (l && v) : (l || v);
    }
    return v;
}

long as_long(const jvalue& v, long fallback)
{
    if (v.k != jvalue::kind::number && v.k != jvalue::kind::string)
        return fallback;
    return std::strtol(v.s.c_str(), nullptr, 10);
}

std::string trim(std::string s, bool left, bool right)
{
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; };
    if (right)
        while (!s.empty() && space(s.back()))
            s.pop_back();
    if (left)
    {
        size_t n = 0;
        while (n < s.size() && space(s[n]))
            ++n;
        s.erase(0, n);
    }
    return s;
}

// The first `n` code points of `s`.
std::string first_chars(const std::string& s, size_t n)
{
    size_t at = 0, count = 0;
    while (at < s.size() && count < n)
    {
        ++at;
        while (at < s.size() && (static_cast<unsigned char>(s[at]) & 0xC0) == 0x80)
            ++at;
        ++count;
    }
    return s.substr(0, at);
}

size_t chars(const std::string& s)
{
    size_t n = 0;
    for (const char c : s)
        n += (static_cast<unsigned char>(c) & 0xC0) != 0x80;
    return n;
}

jvalue apply(const filter_call& f, jvalue v, const std::vector<frame>& scope)
{
    const auto arg = [&](size_t i) { return i < f.args.size() ? eval(f.args[i], scope) : jvalue{}; };
    const std::string& n = f.name;
    if (n == "default")
        return truthy(v) && !is_empty(v) ? v : arg(0);
    if (n == "size")
        return number(static_cast<double>(v.k == jvalue::kind::array    ? v.items.size()
                                          : v.k == jvalue::kind::object ? v.members.size()
                                                                        : chars(shown(v))));
    if (n == "first" || n == "last")
    {
        if (v.k == jvalue::kind::array)
            return v.items.empty() ? jvalue{} : n == "first" ? v.items.front() : v.items.back();
        const std::string s = shown(v);
        return s.empty() ? jvalue{} : text_value(n == "first" ? first_chars(s, 1) : s.substr(s.size() - 1));
    }
    if (n == "join")
    {
        const std::string sep = f.args.empty() ? " " : shown(arg(0));
        if (v.k != jvalue::kind::array)
            return text_value(shown(v));
        std::string out;
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += sep;
            show(v.items[i], out);
        }
        return text_value(std::move(out));
    }
    std::string s = shown(v);
    if (n == "downcase")
    {
        std::string out;
        return text_value(unicode::fold(s, out) ? out : s);
    }
    if (n == "upcase")
    {
        for (char& c : s)
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - 32);
        return text_value(std::move(s));
    }
    if (n == "capitalize")
    {
        if (!s.empty() && s[0] >= 'a' && s[0] <= 'z')
            s[0] = static_cast<char>(s[0] - 32);
        return text_value(std::move(s));
    }
    if (n == "strip" || n == "lstrip" || n == "rstrip")
        return text_value(trim(std::move(s), n != "rstrip", n != "lstrip"));
    if (n == "append")
        return text_value(s + shown(arg(0)));
    if (n == "prepend")
        return text_value(shown(arg(0)) + s);
    if (n == "replace" || n == "remove")
    {
        const std::string from = shown(arg(0)), to = n == "replace" ? shown(arg(1)) : std::string();
        if (from.empty())
            return text_value(std::move(s));
        std::string out;
        size_t at = 0;
        for (size_t hit; (hit = s.find(from, at)) != std::string::npos; at = hit + from.size())
            out.append(s, at, hit - at).append(to);
        out.append(s, at);
        return text_value(std::move(out));
    }
    if (n == "truncate")
    {
        const long most = std::max(0L, as_long(arg(0), 50));
        const std::string ell = f.args.size() > 1 ? shown(arg(1)) : "...";
        if (chars(s) <= static_cast<size_t>(most))
            return text_value(std::move(s));
        const long keep = std::max(0L, most - static_cast<long>(chars(ell)));
        return text_value(first_chars(s, static_cast<size_t>(keep)) + ell);
    }
    if (n == "truncatewords")
    {
        const long most = std::max(1L, as_long(arg(0), 15));
        const std::string ell = f.args.size() > 1 ? shown(arg(1)) : "...";
        std::vector<std::string> words;
        size_t at = 0;
        while (at < s.size())
        {
            while (at < s.size() && (s[at] == ' ' || s[at] == '\t' || s[at] == '\n' || s[at] == '\r'))
                ++at;
            size_t e = at;
            while (e < s.size() && !(s[e] == ' ' || s[e] == '\t' || s[e] == '\n' || s[e] == '\r'))
                ++e;
            if (e > at)
                words.push_back(s.substr(at, e - at));
            at = e;
        }
        if (words.size() <= static_cast<size_t>(most))
            return text_value(std::move(s));
        std::string out;
        for (long i = 0; i < most; ++i)
            out += (i ? " " : "") + words[static_cast<size_t>(i)];
        return text_value(out + ell);
    }
    return v;
}

// What one render may spend.  A template's loops multiply -- n nested `{% for %}` over a list of two run 2^n times,
// and with a body that writes nothing no bound on the bytes stops them (fuzz_search_template: 120 nested within the
// nesting bound ran past its 30 s) -- so a render has steps as well as bytes, and /render-template, which asks for
// no cut, a ceiling on the bytes.  Spent, a render stops where it is, as at its byte bound.
constexpr uint64_t max_render_steps = 1'000'000;
constexpr size_t max_render_bytes = 16u << 20;

struct render_budget
{
    size_t bytes;     // past these nothing more is made
    uint64_t steps;   // the nodes still to be visited
    bool spent(const std::string& out) const { return steps == 0 || out.size() > bytes; }
};

void render_nodes(const std::vector<doc_template::node>& nodes, std::vector<frame>& scope, std::string& out,
                  render_budget& budget)
{
    for (const doc_template::node& n : nodes)
    {
        // Past the bound nothing more is kept, so nothing more is made.
        if (budget.spent(out))
            return;
        --budget.steps;
        switch (n.k)
        {
        case doc_template::node::kind::text: out += n.text; break;
        case doc_template::node::kind::output:
        {
            jvalue v = eval(n.value, scope);
            for (const filter_call& f : n.filters)
                v = apply(f, std::move(v), scope);
            show(v, out);
            break;
        }
        case doc_template::node::kind::loop:
        {
            const jvalue list = eval(n.list, scope);
            std::vector<const jvalue*> items;
            if (list.k == jvalue::kind::array)
                for (const jvalue& x : list.items)
                    items.push_back(&x);
            const size_t from = static_cast<size_t>(std::max(0L, n.offset));
            const size_t to = n.limit < 0 ? items.size() : std::min(items.size(), from + static_cast<size_t>(n.limit));
            if (from >= to)
            {
                render_nodes(n.other, scope, out, budget);
                break;
            }
            for (size_t i = from; i < to; ++i)
            {
                jvalue loop;
                loop.k = jvalue::kind::object;
                loop.members.emplace_back("index", number(static_cast<double>(i - from + 1)));
                loop.members.emplace_back("index0", number(static_cast<double>(i - from)));
                loop.members.emplace_back("length", number(static_cast<double>(to - from)));
                jvalue first, last;
                first.k = last.k = jvalue::kind::boolean;
                first.b = i == from;
                last.b = i + 1 == to;
                loop.members.emplace_back("first", first);
                loop.members.emplace_back("last", last);
                scope.push_back({n.var, items[i]});
                scope.push_back({"forloop", &loop});
                render_nodes(n.body, scope, out, budget);
                scope.resize(scope.size() - 2);
                if (budget.spent(out))
                    return;
            }
            break;
        }
        case doc_template::node::kind::branch:
        {
            bool taken = false;
            for (size_t i = 0; i < n.arms.size() && !taken; ++i)
            {
                bool v = holds(n.arms[i].first, scope);
                if (i == 0 && n.unless)
                    v = !v;
                if (v)
                {
                    render_nodes(n.arms[i].second, scope, out, budget);
                    taken = true;
                }
            }
            if (!taken)
                render_nodes(n.other, scope, out, budget);
            break;
        }
        }
    }
}

}   // namespace

std::shared_ptr<const doc_template> doc_template::parse(std::string_view text, std::string& why)
{
    std::vector<tpiece> pieces;
    if (!cut(text, pieces, why))
        return nullptr;
    builder b{pieces, 0, why};
    auto t = std::make_shared<doc_template>();
    std::string end;
    if (!b.nodes(t->m_nodes, {}, end))
        return nullptr;
    if (!end.empty())
    {
        why = "`{% " + end + " %}` closes nothing";
        return nullptr;
    }
    return t;
}

std::shared_ptr<const doc_template> doc_template::parse_fragment(const jvalue& value, bool search, std::string& why)
{
    auto t = std::make_shared<doc_template>();
    t->m_search = search;
    t->m_fragment = std::make_shared<const jvalue>(value);
    // Each string, in the order render() walks them.
    const std::function<bool(const jvalue&)> leaves = [&](const jvalue& v) {
        if (v.k == jvalue::kind::string)
        {
            std::vector<tpiece> pieces;
            if (!cut(v.s, pieces, why))
                return false;
            builder b{pieces, 0, why};
            if (search)
                b.scope = {"q", "media"};
            auto leaf = std::make_shared<doc_template>();
            leaf->m_search = search;
            std::string end;
            if (!b.nodes(leaf->m_nodes, {}, end))
                return false;
            if (!end.empty())
            {
                why = "`{% " + end + " %}` closes nothing";
                return false;
            }
            t->m_leaves.push_back(std::move(leaf));
            return true;
        }
        for (const jvalue& x : v.items)
            if (!leaves(x))
                return false;
        for (const auto& [k, x] : v.members)
            if (!leaves(x))
                return false;
        return true;
    };
    if (!leaves(value))
        return nullptr;
    return t;
}

std::string doc_template::render(const jvalue& doc, const std::vector<std::string>& searchable, size_t max_bytes) const
{
    if (m_fragment)
    {
        size_t next = 0;
        const std::function<jvalue(const jvalue&)> walk = [&](const jvalue& v) {
            jvalue out = v;
            if (v.k == jvalue::kind::string)
                out.s = next < m_leaves.size() ? m_leaves[next++]->render(doc, searchable, 0) : v.s;
            for (size_t i = 0; i < v.items.size(); ++i)
                out.items[i] = walk(v.items[i]);
            for (size_t i = 0; i < v.members.size(); ++i)
                out.members[i].second = walk(v.members[i].second);
            return out;
        };
        std::string out;
        write_json(out, walk(*m_fragment));
        return out;
    }
    if (m_search)
    {
        // A search fragment's string: q and media, the members of `doc`.
        static const jvalue none;
        const jvalue* q = value_at(doc, "q");
        const jvalue* media = value_at(doc, "media");
        std::vector<frame> scope{{"q", q ? q : &none}, {"media", media ? media : &none}};
        std::string out;
        render_budget budget{max_render_bytes, max_render_steps};
        render_nodes(m_nodes, scope, out, budget);
        return out;
    }
    jvalue fields;
    fields.k = jvalue::kind::array;
    if (doc.k == jvalue::kind::object)
        for (const auto& [name, value] : doc.members)
        {
            if (name == "_vectors")
                continue;
            jvalue f;
            f.k = jvalue::kind::object;
            f.members.emplace_back("name", text_value(name));
            f.members.emplace_back("value", value);
            jvalue s;
            s.k = jvalue::kind::boolean;
            for (const std::string& p : searchable)
                s.b = s.b || pattern_matches(p, name);
            f.members.emplace_back("is_searchable", s);
            fields.items.push_back(std::move(f));
        }
    std::vector<frame> scope{{"doc", &doc}, {"fields", &fields}};
    std::string out;
    render_budget budget{max_bytes ? max_bytes : max_render_bytes, max_render_steps};
    render_nodes(m_nodes, scope, out, budget);
    if (max_bytes && out.size() > max_bytes)
    {
        size_t at = max_bytes;
        while (at > 0 && (static_cast<unsigned char>(out[at]) & 0xC0) == 0x80)
            --at;
        out.resize(at);
    }
    return out;
}

std::string_view default_document_template()
{
    return "{% for field in fields %}{% if field.is_searchable and field.value != nil %}{{ field.name }}: "
           "{{ field.value }}\n{% endif %}{% endfor %}";
}

// ---- embedders ----

namespace
{

std::string_view source_name(embed_source s)
{
    switch (s)
    {
    case embed_source::user_provided: return "userProvided";
    case embed_source::open_ai: return "openAi";
    case embed_source::ollama: return "ollama";
    case embed_source::rest: return "rest";
    }
    return "";
}

// How often `needle` stands as a whole string anywhere in `v`.
size_t count_string(const jvalue& v, std::string_view needle)
{
    if (v.k == jvalue::kind::string)
        return v.s == needle;
    size_t n = 0;
    for (const jvalue& x : v.items)
        n += count_string(x, needle);
    for (const auto& m : v.members)
        n += count_string(m.second, needle);
    return n;
}

bool repeats(const jvalue& v)
{
    return count_string(v, "{{..}}") > 0;
}

// The request with each "{{text}}" put in, an array of [item, "{{..}}"] made one item a text.
jvalue fill(const jvalue& t, std::span<const std::string> texts, size_t one)
{
    if (t.k == jvalue::kind::string && t.s == "{{text}}")
        return text_value(one < texts.size() ? texts[one] : std::string());
    // A fragment embedder's text is its fragment rendered, JSON put where the request says.
    if (t.k == jvalue::kind::string && t.s == "{{fragment}}")
    {
        jvalue v;
        json::json_policy p;
        p.max_depth = 64;
        p.object_root = false;
        if (one >= texts.size() || !json::json_reader(texts[one], p).document(v))
            return text_value(one < texts.size() ? texts[one] : std::string());
        return v;
    }
    jvalue out = t;
    if (t.k == jvalue::kind::array)
    {
        if (t.items.size() == 2 && t.items[1].k == jvalue::kind::string && t.items[1].s == "{{..}}")
        {
            out.items.clear();
            for (size_t i = 0; i < texts.size(); ++i)
                out.items.push_back(fill(t.items[0], texts, i));
            return out;
        }
        for (size_t i = 0; i < t.items.size(); ++i)
            out.items[i] = fill(t.items[i], texts, one);
    }
    if (t.k == jvalue::kind::object)
        for (size_t i = 0; i < t.members.size(); ++i)
            out.members[i].second = fill(t.members[i].second, texts, one);
    return out;
}

bool vector_of(const jvalue& v, std::vector<float>& out)
{
    if (v.k != jvalue::kind::array || v.items.empty())
        return false;
    out.clear();
    out.reserve(v.items.size());
    for (const jvalue& x : v.items)
    {
        if (x.k != jvalue::kind::number)
            return false;
        out.push_back(std::strtof(x.s.c_str(), nullptr));
    }
    return true;
}

// Where the response's template says "{{embedding}}", the answer's vectors, in order.
bool take(const jvalue& t, const jvalue& a, std::vector<std::vector<float>>& out, std::string& why,
          const std::string& at)
{
    if (t.k == jvalue::kind::string && t.s == "{{embedding}}")
    {
        std::vector<float> v;
        if (!vector_of(a, v))
        {
            why = "the answer has no array of numbers at `" + at + "`";
            return false;
        }
        out.push_back(std::move(v));
        return true;
    }
    if (t.k == jvalue::kind::object)
    {
        for (const auto& [k, x] : t.members)
        {
            if (count_string(x, "{{embedding}}") == 0)
                continue;
            const jvalue* m = nullptr;
            if (a.k == jvalue::kind::object)
                for (const auto& [ak, av] : a.members)
                    if (ak == k)
                        m = &av;
            if (!m)
            {
                why = "the answer has no `" + at + (at.empty() ? "" : ".") + k + "`";
                return false;
            }
            if (!take(x, *m, out, why, at + (at.empty() ? "" : ".") + k))
                return false;
        }
        return true;
    }
    if (t.k == jvalue::kind::array)
    {
        if (a.k != jvalue::kind::array)
        {
            why = "the answer has no array at `" + at + "`";
            return false;
        }
        if (t.items.size() == 2 && t.items[1].k == jvalue::kind::string && t.items[1].s == "{{..}}")
        {
            for (size_t i = 0; i < a.items.size(); ++i)
                if (!take(t.items[0], a.items[i], out, why, at + "[" + std::to_string(i) + "]"))
                    return false;
            return true;
        }
        for (size_t i = 0; i < t.items.size(); ++i)
        {
            if (count_string(t.items[i], "{{embedding}}") == 0)
                continue;
            if (i >= a.items.size())
            {
                why = "the answer has no `" + at + "[" + std::to_string(i) + "]`";
                return false;
            }
            if (!take(t.items[i], a.items[i], out, why, at + "[" + std::to_string(i) + "]"))
                return false;
        }
    }
    return true;
}

bool ollama_single(const embedder_config& e)
{
    return e.url.ends_with("/api/embeddings");
}

}   // namespace

std::string embedder_config::fingerprint() const
{
    std::string f(source_name(source));
    f += '\n' + model + '\n' + (document_template.empty() ? std::string(default_document_template()) : document_template);
    f += '\n' + std::to_string(template_max_bytes) + '\n' + std::to_string(dimensions_given ? dimensions : 0) + '\n';
    if (source == embed_source::rest)
    {
        write_json(f, request);
        f += '\n';
        write_json(f, response);
    }
    return f;
}

std::string embedder_config::service() const
{
    std::string s = fingerprint() + '\n' + url + '\n' + api_key;
    for (const auto& [k, v] : headers)
        s += '\n' + k + ": " + v;
    return s;
}

size_t embedder_config::batch_limit() const
{
    if (source == embed_source::ollama)
        return ollama_single(*this) ? 1 : 128;
    if (source == embed_source::rest)
        return repeats(request) ? 128 : 1;
    return 128;
}

bool read_embedder(std::string_view name, const jvalue& v, embedder_config& out, std::string& why)
{
    const std::string at = "`." + std::string(name);
    out = embedder_config{};
    out.name = std::string(name);
    if (v.k != jvalue::kind::object)
    {
        why = at + "`: expected an object";
        return false;
    }
    const jvalue* source = value_at(v, "source");
    if (!source || source->k != jvalue::kind::string)
    {
        why = "Missing field `source` inside " + at + "`";
        return false;
    }
    if (source->s == "huggingFace")
    {
        why = at + ".source`: socketley runs no model in its own process. Serve the model with Text Embeddings "
                   "Inference or Ollama beside it and name that service with `\"source\": \"rest\"` or "
                   "`\"source\": \"ollama\"`; socketley(1) under EMBEDDERS shows both.";
        return false;
    }
    // A composite: one embedder for the documents, another for the queries, of the same dimensions.
    if (source->s == "composite")
    {
        for (const auto& [f, x] : v.members)
            if (f != "source" && f != "searchEmbedder" && f != "indexingEmbedder")
            {
                why = at + "`: Field `" + f + "` unavailable for source `composite`. Available fields: `source`, "
                           "`searchEmbedder`, `indexingEmbedder`";
                return false;
            }
        const jvalue* se = value_at(v, "searchEmbedder");
        const jvalue* ie = value_at(v, "indexingEmbedder");
        if (!se || se->k == jvalue::kind::null || !ie || ie->k == jvalue::kind::null)
        {
            why = "Missing field `" + std::string(!se || se->k == jvalue::kind::null ? "searchEmbedder" : "indexingEmbedder") +
                  "` inside " + at + "`";
            return false;
        }
        for (const jvalue* sub : {se, ie})
            if (const jvalue* ss = sub->k == jvalue::kind::object ? value_at(*sub, "source") : nullptr;
                ss && ss->k == jvalue::kind::string && (ss->s == "composite" || ss->s == "userProvided"))
            {
                why = at + "." + (sub == se ? "searchEmbedder" : "indexingEmbedder") + ".source`: a composite embedder's " +
                      "embedders compute vectors; `" + ss->s + "` is not one of `openAi`, `ollama`, `rest`";
                return false;
            }
        if (value_at(*se, "documentTemplate") || value_at(*se, "documentTemplateMaxBytes"))
        {
            why = at + ".searchEmbedder`: Field `" +
                  std::string(value_at(*se, "documentTemplate") ? "documentTemplate" : "documentTemplateMaxBytes") +
                  "` unavailable for a composite embedder's search embedder";
            return false;
        }
        embedder_config search;
        if (!read_embedder(std::string(name) + ".searchEmbedder", *se, search, why) ||
            !read_embedder(std::string(name) + ".indexingEmbedder", *ie, out, why))
            return false;
        if (search.dimensions && out.dimensions && search.dimensions != out.dimensions)
        {
            why = at + "`: the search embedder makes vectors of " + std::to_string(search.dimensions) +
                  " dimensions, the indexing embedder of " + std::to_string(out.dimensions);
            return false;
        }
        out.name = std::string(name);
        search.name = std::string(name);
        out.search = std::make_shared<const embedder_config>(std::move(search));
        return true;
    }
    if (source->s == "userProvided")
        out.source = embed_source::user_provided;
    else if (source->s == "openAi")
        out.source = embed_source::open_ai;
    else if (source->s == "ollama")
        out.source = embed_source::ollama;
    else if (source->s == "rest")
        out.source = embed_source::rest;
    else
    {
        why = at + ".source`: unknown value `" + source->s +
              "`, expected one of `openAi`, `huggingFace`, `ollama`, `userProvided`, `rest`";
        return false;
    }
    // The fields each source takes, as Meilisearch lists them.
    std::vector<std::string_view> allowed{"source", "dimensions", "distribution", "binaryQuantized",
                                          "x-socketley-quantization", "x-socketley-diskFormat"};
    if (out.computes())
        for (const std::string_view f : {"documentTemplate", "documentTemplateMaxBytes", "apiKey", "url"})
            allowed.push_back(f);
    if (out.source == embed_source::open_ai || out.source == embed_source::ollama)
        allowed.push_back("model");
    if (out.source == embed_source::rest)
        for (const std::string_view f : {"request", "response", "headers", "indexingFragments", "searchFragments"})
            allowed.push_back(f);
    for (const auto& [f, x] : v.members)
        if (std::find(allowed.begin(), allowed.end(), f) == allowed.end())
        {
            std::string list;
            for (const std::string_view a : allowed)
                list += std::string(list.empty() ? "" : ", ") + "`" + std::string(a) + "`";
            why = at + "`: Field `" + f + "` unavailable for source `" + source->s + "`. Available fields: " + list;
            return false;
        }
    const auto str = [&](std::string_view f, std::string& into) {
        const jvalue* x = value_at(v, f);
        if (!x || x->k == jvalue::kind::null)
            return true;
        if (x->k != jvalue::kind::string)
        {
            why = at + "." + std::string(f) + "`: expected a string";
            return false;
        }
        into = x->s;
        return true;
    };
    if (!str("model", out.model) || !str("apiKey", out.api_key) || !str("url", out.url) ||
        !str("documentTemplate", out.document_template))
        return false;
    if (const jvalue* d = value_at(v, "dimensions"); d && d->k != jvalue::kind::null)
    {
        uint64_t n = 0;
        const auto r = std::from_chars(d->s.data(), d->s.data() + d->s.size(), n);
        if (d->k != jvalue::kind::number || r.ec != std::errc{} || r.ptr != d->s.data() + d->s.size() || n == 0 ||
            n > 65536)
        {
            why = at + ".dimensions`: expected a positive integer";
            return false;
        }
        out.dimensions = static_cast<uint32_t>(n);
        out.dimensions_given = true;
    }
    if (const jvalue* m = value_at(v, "documentTemplateMaxBytes"); m && m->k != jvalue::kind::null)
    {
        uint64_t n = 0;
        const auto r = std::from_chars(m->s.data(), m->s.data() + m->s.size(), n);
        if (m->k != jvalue::kind::number || r.ec != std::errc{} || n == 0)
        {
            why = at + ".documentTemplateMaxBytes`: expected a positive integer";
            return false;
        }
        out.template_max_bytes = static_cast<size_t>(n);
    }
    if (const jvalue* b = value_at(v, "binaryQuantized"); b && b->k != jvalue::kind::null && b->k != jvalue::kind::boolean)
    {
        why = at + ".binaryQuantized`: expected a boolean";
        return false;
    }
    else if (b && b->k == jvalue::kind::boolean && b->b)
        out.quant = vec_quant::binary;
    if (const jvalue* q = value_at(v, "x-socketley-quantization"); q && q->k != jvalue::kind::null)
    {
        if (q->k != jvalue::kind::string || (q->s != "int8" && q->s != "binary" && q->s != "none"))
        {
            why = at + ".x-socketley-quantization`: expected one of `int8`, `binary`, `none`";
            return false;
        }
        out.quant = q->s == "binary" ? vec_quant::binary : q->s == "none" ? vec_quant::none : vec_quant::int8;
    }
    if (const jvalue* f = value_at(v, "x-socketley-diskFormat"); f && f->k != jvalue::kind::null)
    {
        if (f->k != jvalue::kind::string || (f->s != "f32" && f->s != "f16"))
        {
            why = at + ".x-socketley-diskFormat`: expected `f32` or `f16`";
            return false;
        }
        out.half = f->s == "f16";
    }
    if (const jvalue* d = value_at(v, "distribution"); d && d->k != jvalue::kind::null)
    {
        const jvalue* mean = d->k == jvalue::kind::object ? value_at(*d, "mean") : nullptr;
        const jvalue* sigma = d->k == jvalue::kind::object ? value_at(*d, "sigma") : nullptr;
        if (!mean || !sigma || mean->k != jvalue::kind::number || sigma->k != jvalue::kind::number)
        {
            why = at + ".distribution`: expected an object with the numbers `mean` and `sigma`";
            return false;
        }
    }
    switch (out.source)
    {
    case embed_source::user_provided:
        if (!out.dimensions_given)
        {
            why = "Missing field `dimensions` inside " + at + "`: a userProvided embedder states them.";
            return false;
        }
        return true;
    case embed_source::open_ai:
        if (out.model.empty())
            out.model = "text-embedding-3-small";
        if (out.url.empty())
            out.url = "https://api.openai.com/v1/embeddings";
        if (!out.dimensions_given)
            out.dimensions = out.model == "text-embedding-3-large" ? 3072
                             : out.model == "text-embedding-3-small" || out.model == "text-embedding-ada-002" ? 1536
                                                                                                               : 0;
        else if (out.model == "text-embedding-ada-002")
        {
            why = at + ".dimensions`: the model `text-embedding-ada-002` has 1536 dimensions and takes no other";
            return false;
        }
        break;
    case embed_source::ollama:
        if (out.model.empty())
        {
            why = "Missing field `model` inside " + at + "`: an ollama embedder names its model";
            return false;
        }
        if (out.url.empty())
            out.url = "http://localhost:11434/api/embed";
        break;
    case embed_source::rest:
    {
        const jvalue* rq = value_at(v, "request");
        const jvalue* rs = value_at(v, "response");
        if (out.url.empty())
        {
            why = "Missing field `url` inside " + at + "`";
            return false;
        }
        if (!rq || rq->k == jvalue::kind::null)
        {
            why = "Missing field `request` inside " + at + "`";
            return false;
        }
        if (!rs || rs->k == jvalue::kind::null)
        {
            why = "Missing field `response` inside " + at + "`";
            return false;
        }
        out.request = *rq;
        out.response = *rs;
        // Fragments: each named one's `value`, JSON whose strings are templates.
        for (const char* list : {"indexingFragments", "searchFragments"})
            if (const jvalue* fs = value_at(v, list); fs && fs->k != jvalue::kind::null)
            {
                if (fs->k != jvalue::kind::object)
                {
                    why = at + "." + list + "`: expected an object of fragments";
                    return false;
                }
                for (const auto& [fname, f] : fs->members)
                {
                    if (f.k == jvalue::kind::null)
                        continue;
                    const jvalue* value = f.k == jvalue::kind::object ? value_at(f, "value") : nullptr;
                    if (!value)
                    {
                        why = "Missing field `value` inside " + at + "." + list + "." + fname + "`";
                        return false;
                    }
                    (std::string_view(list) == "indexingFragments" ? out.indexing_fragments : out.search_fragments)
                        .emplace_back(fname, *value);
                }
            }
        const bool fragments = !out.indexing_fragments.empty() || !out.search_fragments.empty();
        if (fragments && (out.indexing_fragments.empty() || out.search_fragments.empty()))
        {
            why = at + "`: `indexingFragments` and `searchFragments` are given together";
            return false;
        }
        if (fragments && !out.document_template.empty())
        {
            why = at + "`: `documentTemplate` cannot be used with fragments";
            return false;
        }
        if (count_string(*rq, fragments ? "{{fragment}}" : "{{text}}") != 1)
        {
            why = at + ".request`: the request must hold \"" + std::string(fragments ? "{{fragment}}" : "{{text}}") +
                  "\" exactly once";
            return false;
        }
        if (count_string(*rs, "{{embedding}}") != 1)
        {
            why = at + ".response`: the response must hold \"{{embedding}}\" exactly once";
            return false;
        }
        if (repeats(*rq) != repeats(*rs))
        {
            why = at + "`: \"{{..}}\" stands in both the request and the response, or in neither";
            return false;
        }
        if (const jvalue* h = value_at(v, "headers"); h && h->k != jvalue::kind::null)
        {
            if (h->k != jvalue::kind::object)
            {
                why = at + ".headers`: expected an object of strings";
                return false;
            }
            for (const auto& [k, x] : h->members)
            {
                if (x.k != jvalue::kind::string || k.find_first_of("\r\n:") != std::string::npos ||
                    x.s.find_first_of("\r\n") != std::string::npos)
                {
                    why = at + ".headers." + k + "`: expected a header's name and a string of one line";
                    return false;
                }
                out.headers.emplace_back(k, x.s);
            }
        }
        break;
    }
    }
    if (!out.url.starts_with("http://") && !out.url.starts_with("https://"))
    {
        why = at + ".url`: expected an http:// or https:// URL";
        return false;
    }
    if (!out.indexing_fragments.empty())
    {
        // The fragments decide the vectors, as a template does: kept as the template's text for the fingerprint.
        out.tmpl = doc_template::parse_fragment(out.indexing_fragments.front().second, false, why);
        if (!out.tmpl)
        {
            why = at + ".indexingFragments." + out.indexing_fragments.front().first + "`: " + why;
            return false;
        }
        out.search_tmpl = doc_template::parse_fragment(out.search_fragments.front().second, true, why);
        if (!out.search_tmpl)
        {
            why = at + ".searchFragments." + out.search_fragments.front().first + "`: " + why;
            return false;
        }
        write_json(out.document_template, *value_at(v, "indexingFragments"));
        return true;
    }
    out.tmpl = doc_template::parse(out.document_template.empty() ? default_document_template()
                                                                 : std::string_view(out.document_template),
                                   why);
    if (!out.tmpl)
    {
        why = at + ".documentTemplate`: " + why;
        return false;
    }
    return true;
}

std::string embed_request_body(const embedder_config& e, std::span<const std::string> texts)
{
    std::string out;
    if (e.source == embed_source::open_ai || (e.source == embed_source::ollama && !ollama_single(e)))
    {
        out = e.source == embed_source::open_ai ? "{\"input\":[" : "{\"model\":";
        if (e.source == embed_source::ollama)
        {
            json::quote_into(out, e.model);
            out += ",\"input\":[";
        }
        for (size_t i = 0; i < texts.size(); ++i)
        {
            if (i)
                out += ',';
            json::quote_into(out, texts[i]);
        }
        out += ']';
        if (e.source == embed_source::open_ai)
        {
            out += ",\"model\":";
            json::quote_into(out, e.model);
            if (e.dimensions_given && e.model.starts_with("text-embedding-3"))
                out += ",\"dimensions\":" + std::to_string(e.dimensions);
        }
        return out + "}";
    }
    if (e.source == embed_source::ollama)
    {
        out = "{\"model\":";
        json::quote_into(out, e.model);
        out += ",\"prompt\":";
        json::quote_into(out, texts.empty() ? std::string_view() : std::string_view(texts[0]));
        return out + "}";
    }
    write_json(out, fill(e.request, texts, 0));
    return out;
}

bool embed_answer_vectors(const embedder_config& e, std::string_view body, size_t texts,
                          std::vector<std::vector<float>>& out, std::string& why)
{
    out.clear();
    jvalue a;
    json::json_policy p;
    p.max_depth = 64;
    p.object_root = false;
    if (!json::json_reader(body, p).document(a))
    {
        why = "the answer is no JSON";
        return false;
    }
    if (e.source == embed_source::open_ai)
    {
        const jvalue* data = value_at(a, "data");
        if (!data || data->k != jvalue::kind::array)
        {
            why = "the answer has no `data`";
            return false;
        }
        out.resize(data->items.size());
        for (size_t i = 0; i < data->items.size(); ++i)
        {
            const jvalue& item = data->items[i];
            size_t at = i;
            if (const jvalue* ix = value_at(item, "index"); ix && ix->k == jvalue::kind::number)
                std::from_chars(ix->s.data(), ix->s.data() + ix->s.size(), at);
            const jvalue* emb = value_at(item, "embedding");
            if (at >= out.size() || !emb || !vector_of(*emb, out[at]))
            {
                why = "the answer's `data[" + std::to_string(i) + "]` holds no embedding";
                return false;
            }
        }
    }
    else if (e.source == embed_source::ollama)
    {
        std::vector<float> one;
        if (const jvalue* all = value_at(a, "embeddings"); all && all->k == jvalue::kind::array)
            for (const jvalue& x : all->items)
            {
                if (!vector_of(x, one))
                {
                    why = "the answer's `embeddings` hold something other than arrays of numbers";
                    return false;
                }
                out.push_back(one);
            }
        else if (const jvalue* single = value_at(a, "embedding"); single && vector_of(*single, one))
            out.push_back(one);
        else
        {
            why = "the answer has no `embeddings`";
            return false;
        }
    }
    else if (!take(e.response, a, out, why, ""))
        return false;
    if (out.size() != texts)
    {
        why = "the answer holds " + std::to_string(out.size()) + " embeddings for " + std::to_string(texts) + " texts";
        return false;
    }
    return true;
}

std::string redacted_key(std::string_view key)
{
    // Meilisearch's hide_secret: by the key's bytes, none of it kept under 10, then its first 2, 3 or 5 bytes, each
    // carried to the end of the character it falls in.
    const size_t n = key.size();
    const auto keep = [&](size_t bytes, const char* tail) {
        size_t at = std::min(bytes, n);
        while (at < n && (static_cast<unsigned char>(key[at]) & 0xC0) == 0x80)
            ++at;
        return std::string(key.substr(0, at)) + tail;
    };
    if (n < 10)
        return "XXX...";
    if (n < 20)
        return keep(2, "XXXX...");
    if (n < 30)
        return keep(3, "XXXXX...");
    return keep(5, "XXXXXX...");
}

void redact_embedder_keys(jvalue& embedders)
{
    if (embedders.k != jvalue::kind::object)
        return;
    const std::function<void(jvalue&)> one = [&](jvalue& e) {
        for (auto& [f, x] : e.members)
            if (f == "apiKey" && x.k == jvalue::kind::string)
                x.s = redacted_key(x.s);
            else if ((f == "searchEmbedder" || f == "indexingEmbedder") && x.k == jvalue::kind::object)
                one(x);
    };
    for (auto& [name, e] : embedders.members)
        one(e);
}

const embedder_config& query_embedder(const embedder_config& e)
{
    return e.search ? *e.search : e;
}

std::string query_text(const embedder_config& e, const std::string& q)
{
    const embedder_config& s = query_embedder(e);
    if (!s.search_tmpl)
        return q;
    jvalue ctx;
    ctx.k = jvalue::kind::object;
    ctx.members.emplace_back("q", text_value(q));
    return s.search_tmpl->render(ctx, {}, 0);
}

std::string embed_tag(std::string_view fingerprint, std::string_view text)
{
    std::string both;
    both.reserve(fingerprint.size() + 1 + text.size());
    both.append(fingerprint).push_back('\0');
    both.append(text);
    const uint64_t h = xxhash::xxh64(both.data(), both.size(), 0x5eed);
    static constexpr char hex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 0; i < 16; ++i)
        out[static_cast<size_t>(i)] = hex[(h >> (60 - 4 * i)) & 0xf];
    return out;
}

}   // namespace socketley::search
