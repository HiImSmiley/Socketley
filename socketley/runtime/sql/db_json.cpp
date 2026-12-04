#include "db_json.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>

#include "../../shared/json/json_escape.h"
#include "db_datetime.h"
#include "db_keys.h"
#include "db_numeric.h"

namespace socketley::sql::db::jsonb
{

namespace
{

using jv = json::jvalue;
using kind = json::jvalue::kind;

// escape_json: \b and \f by name, the rest as json's escaping writes it.
void string_into(std::string_view s, std::string& out)
{
    out += '"';
    size_t from = 0;
    for (size_t i = 0; i < s.size(); ++i)
        if (s[i] == '\b' || s[i] == '\f')
        {
            json::escape_into(out, s.substr(from, i - from));
            out += s[i] == '\b' ? "\\b" : "\\f";
            from = i + 1;
        }
    json::escape_into(out, s.substr(from));
    out += '"';
}

// An object's members as jsonb keeps them: the last of a duplicate, shorter keys first, then by bytes.
std::vector<const std::pair<std::string, jv>*> members(const jv& v)
{
    std::vector<const std::pair<std::string, jv>*> m;
    for (const auto& p : v.members)
    {
        auto it = std::find_if(m.begin(), m.end(), [&](const auto* x) { return x->first == p.first; });
        if (it != m.end())
            *it = &p;
        else
            m.push_back(&p);
    }
    std::sort(m.begin(), m.end(), [](const auto* a, const auto* b) {
        return a->first.size() != b->first.size() ? a->first.size() < b->first.size() : a->first < b->first;
    });
    return m;
}

void write_impl(const jv& v, std::string& out, bool normal, bool* overflow = nullptr)
{
    switch (v.k)
    {
    case kind::null: out += "null"; break;
    case kind::boolean: out += v.b ? "true" : "false"; break;
    case kind::number:
    {
        // A number as numeric writes it: 1.0 stays 1.0, 1e2 becomes 100.
        numeric n;
        bool over = false;
        if (numeric::parse(v.s, n, &over))
            out += normal ? n.canonical().text() : n.text();
        else
            out += v.s;
        if (over && overflow)
            *overflow = true;
        break;
    }
    case kind::string: string_into(v.s, out); break;
    case kind::array:
        out += '[';
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += ", ";
            write_impl(v.items[i], out, normal, overflow);
        }
        out += ']';
        break;
    case kind::object:
    {
        const auto m = members(v);
        out += '{';
        for (size_t i = 0; i < m.size(); ++i)
        {
            if (i)
                out += ", ";
            string_into(m[i]->first, out);
            out += ": ";
            write_impl(m[i]->second, out, normal, overflow);
        }
        out += '}';
        break;
    }
    }
}

int rank(kind k)
{
    switch (k)
    {
    case kind::null: return 0;
    case kind::string: return 1;
    case kind::number: return 2;
    case kind::boolean: return 3;
    case kind::array: return 4;
    case kind::object: return 5;
    }
    return 0;
}

int scalar_compare(const jv& a, const jv& b)
{
    switch (a.k)
    {
    case kind::null: return 0;
    case kind::boolean: return a.b == b.b ? 0 : a.b ? 1 : -1;
    case kind::number:
    {
        numeric x, y;
        numeric::parse(a.s, x);
        numeric::parse(b.s, y);
        return x.compare(y);
    }
    case kind::string:
    {
        const int c = a.s.compare(b.s);
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    default: return 0;
    }
}

int compare_impl(const jv& a, const jv& b)
{
    if (a.k != b.k)
        return rank(a.k) > rank(b.k) ? 1 : -1;
    if (a.k == kind::array)
    {
        if (a.items.size() != b.items.size())
            return a.items.size() > b.items.size() ? 1 : -1;
        for (size_t i = 0; i < a.items.size(); ++i)
            if (const int c = compare_impl(a.items[i], b.items[i]))
                return c;
        return 0;
    }
    if (a.k == kind::object)
    {
        const auto ma = members(a), mb = members(b);
        if (ma.size() != mb.size())
            return ma.size() > mb.size() ? 1 : -1;
        for (size_t i = 0; i < ma.size(); ++i)
        {
            // Keys in their stored order, each before its value.
            const int k = ma[i]->first.compare(mb[i]->first);
            if (k)
                return k < 0 ? -1 : 1;
            if (const int c = compare_impl(ma[i]->second, mb[i]->second))
                return c;
        }
        return 0;
    }
    return scalar_compare(a, b);
}

bool scalar(const jv& v) { return v.k != kind::array && v.k != kind::object; }

bool equal_scalar(const jv& a, const jv& b) { return a.k == b.k && scalar_compare(a, b) == 0; }

bool contains_impl(const jv& a, const jv& b)
{
    if (b.k == kind::object)
    {
        if (a.k != kind::object)
            return false;
        const auto ma = members(a);
        for (const auto* m : members(b))
        {
            const auto it = std::find_if(ma.begin(), ma.end(), [&](const auto* x) { return x->first == m->first; });
            if (it == ma.end())
                return false;
            const jv &have = (*it)->second, &want = m->second;
            if (scalar(want) ? !equal_scalar(have, want) : (have.k != want.k || !contains_impl(have, want)))
                return false;
        }
        return true;
    }
    if (b.k == kind::array)
    {
        if (a.k != kind::array)
            return false;
        for (const jv& want : b.items)
        {
            bool found = false;
            for (const jv& have : a.items)
            {
                found = scalar(want) ? equal_scalar(have, want) : (have.k == want.k && contains_impl(have, want));
                if (found)
                    break;
            }
            if (!found)
                return false;
        }
        return true;
    }
    return equal_scalar(a, b);
}

void write_json_impl(const jv& v, std::string& out)
{
    switch (v.k)
    {
    case kind::null: out += "null"; break;
    case kind::boolean: out += v.b ? "true" : "false"; break;
    case kind::number: out += v.s; break;
    case kind::string: string_into(v.s, out); break;
    case kind::array:
        out += '[';
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += ',';
            write_json_impl(v.items[i], out);
        }
        out += ']';
        break;
    case kind::object:
        out += '{';
        for (size_t i = 0; i < v.members.size(); ++i)
        {
            if (i)
                out += ',';
            string_into(v.members[i].first, out);
            out += ':';
            write_json_impl(v.members[i].second, out);
        }
        out += '}';
        break;
    }
}

jv string_value(std::string s)
{
    jv v;
    v.k = kind::string;
    v.s = std::move(s);
    return v;
}

// A timestamp as JSON writes it (XSD): the ISO text with a T, a zone as +hh:mm.
std::string xsd_timestamp(int64_t us, const zone* tz)
{
    if (us == dt::ts_pos_inf)
        return "infinity";
    if (us == dt::ts_neg_inf)
        return "-infinity";
    int32_t off = 0;
    if (tz)
    {
        const int64_t secs = us >= 0 ? us / dt::usecs_per_sec : (us - dt::usecs_per_sec + 1) / dt::usecs_per_sec;
        off = dt::utc_offset(*tz, secs + 10957LL * 86400);
    }
    std::string s = dt::timestamp_text(us + static_cast<int64_t>(off) * dt::usecs_per_sec);
    const bool bc = s.ends_with(" BC");
    if (bc)
        s.resize(s.size() - 3);
    const size_t sp = s.find(' ');
    if (sp != std::string::npos)
        s[sp] = 'T';
    if (tz)
    {
        const int32_t a = off < 0 ? -off : off;
        char buf[16];
        if (a % 60)
            std::snprintf(buf, sizeof buf, "%c%02d:%02d:%02d", off < 0 ? '-' : '+', a / 3600, a / 60 % 60, a % 60);
        else
            std::snprintf(buf, sizeof buf, "%c%02d:%02d", off < 0 ? '-' : '+', a / 3600, a / 60 % 60);
        s += buf;
    }
    if (bc)
        s += " BC";
    return s;
}

}   // namespace

namespace
{

// Postgres' JSON lexer and parser (common/jsonapi.c) run again over text the reader refused, for the DETAIL and
// CONTEXT they give: the error's token, the line it is on and what of that line leads up to it.
class pg_json_check
{
public:
    pg_json_check(std::string_view in, bool binary) : m_in(in), m_binary(binary) {}

    // What Postgres makes of the text, with `detail` and `context` for a refusal.
    json_check run(std::string& detail, std::string& context)
    {
        if (!lex() || !value("Expected JSON value") || !(m_tok == tok::end || fail_found("Expected end of input")))
        {
            detail = m_detail;
            context = where();
            return m_deep ? json_check::too_deep : m_untranslatable ? json_check::untranslatable : json_check::invalid;
        }
        return json_check::valid;
    }

private:
    enum class tok { end, lbrace, rbrace, lbracket, rbracket, comma, colon, string, number, true_, false_, null, bad };

    static bool alnum(unsigned char c) { return std::isalnum(c) || c == '_' || c >= 0x80; }

    std::string token() const { return std::string(m_in.substr(m_start, m_term - m_start)); }

    bool fail(std::string d)
    {
        m_detail = std::move(d);
        return false;
    }

    // The parser's error at the current token: the input's end, or what it expected and found.
    bool fail_found(const char* expected)
    {
        if (m_tok == tok::end)
            return fail("The input string ended unexpectedly.");
        return fail(std::string(expected) + ", but found \"" + token() + "\".");
    }

    bool lex()
    {
        while (m_at < m_in.size() && (m_in[m_at] == ' ' || m_in[m_at] == '\t' || m_in[m_at] == '\n' || m_in[m_at] == '\r'))
        {
            if (m_in[m_at] == '\n')
            {
                ++m_line;
                m_line_start = m_at + 1;
            }
            ++m_at;
        }
        m_start = m_at;
        if (m_at >= m_in.size())
        {
            m_tok = tok::end;
            m_term = m_at;
            return true;
        }
        m_tok = tok::bad;
        const char c = m_in[m_at];
        switch (c)
        {
        case '{': return single(tok::lbrace);
        case '}': return single(tok::rbrace);
        case '[': return single(tok::lbracket);
        case ']': return single(tok::rbracket);
        case ',': return single(tok::comma);
        case ':': return single(tok::colon);
        case '"': return string();
        case '-': return number();
        default: break;
        }
        if (c >= '0' && c <= '9')
            return number();
        size_t p = m_at;
        while (p < m_in.size() && alnum(static_cast<unsigned char>(m_in[p])))
            ++p;
        if (p == m_at)
        {
            m_term = m_at + std::max<size_t>(1, utf8_len(m_at));
            return fail("Token \"" + token() + "\" is invalid.");
        }
        m_term = m_at = p;
        const std::string_view w = m_in.substr(m_start, p - m_start);
        m_tok = w == "true" ? tok::true_ : w == "false" ? tok::false_ : w == "null" ? tok::null : tok::bad;
        if (m_tok == tok::bad)
            return fail("Token \"" + token() + "\" is invalid.");
        return true;
    }

    size_t utf8_len(size_t i) const
    {
        const auto c = static_cast<unsigned char>(m_in[i]);
        const size_t n = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
        return std::min(n, m_in.size() - i);
    }

    bool single(tok t)
    {
        m_tok = t;
        m_term = m_at = m_at + 1;
        return true;
    }

    bool number()
    {
        size_t p = m_at;
        bool ok = true;
        if (p < m_in.size() && m_in[p] == '-')
            ++p;
        const auto digits = [&] {
            const size_t from = p;
            while (p < m_in.size() && m_in[p] >= '0' && m_in[p] <= '9')
                ++p;
            return p > from;
        };
        if (p < m_in.size() && m_in[p] == '0')
            ++p;
        else if (!digits())
            ok = false;
        if (ok && p < m_in.size() && m_in[p] == '.')
        {
            ++p;
            ok = digits();
        }
        if (ok && p < m_in.size() && (m_in[p] == 'e' || m_in[p] == 'E'))
        {
            ++p;
            if (p < m_in.size() && (m_in[p] == '+' || m_in[p] == '-'))
                ++p;
            ok = digits();
        }
        // Letters and digits run on into the token, which is then no number.
        while (p < m_in.size() && alnum(static_cast<unsigned char>(m_in[p])))
        {
            ok = false;
            ++p;
        }
        m_term = m_at = p;
        m_tok = tok::number;
        if (!ok)
            return fail("Token \"" + token() + "\" is invalid.");
        return true;
    }

    bool string()
    {
        size_t s = m_at + 1;
        uint32_t high = 0;
        for (;;)
        {
            if (s >= m_in.size())
            {
                m_term = m_in.size();
                return fail("Token \"" + token() + "\" is invalid.");
            }
            const auto c = static_cast<unsigned char>(m_in[s]);
            if (c == '"')
                break;
            if (c < 0x20)
            {
                m_term = s;
                char buf[64];
                std::snprintf(buf, sizeof buf, "Character with value 0x%02x must be escaped.", c);
                return fail(buf);
            }
            if (c != '\\')
            {
                if (high)
                    return m_term = s + utf8_len(s), fail("Unicode low surrogate must follow a high surrogate.");
                s += utf8_len(s);
                continue;
            }
            if (s + 1 >= m_in.size())
            {
                m_term = m_in.size();
                return fail("Token \"" + token() + "\" is invalid.");
            }
            const char e = m_in[s + 1];
            if (e == 'u')
            {
                uint32_t cp = 0;
                size_t k = s + 2;
                for (int i = 0; i < 4; ++i, ++k)
                {
                    const int h = k < m_in.size() ? hexval(m_in[k]) : -1;
                    if (h < 0)
                    {
                        m_term = k < m_in.size() ? k + utf8_len(k) : m_in.size();
                        return fail("\"\\u\" must be followed by four hexadecimal digits.");
                    }
                    cp = cp * 16 + static_cast<uint32_t>(h);
                }
                m_term = k;
                s = k;
                // json keeps its text as written; jsonb de-escapes, where a pair must be whole and NUL cannot be.
                if (!m_binary)
                    continue;
                if (cp >= 0xd800 && cp <= 0xdbff)
                {
                    if (high)
                        return fail("Unicode high surrogate must not follow a high surrogate.");
                    high = cp;
                }
                else if (cp >= 0xdc00 && cp <= 0xdfff)
                {
                    if (!high)
                        return fail("Unicode low surrogate must follow a high surrogate.");
                    high = 0;
                }
                else
                {
                    if (high)
                        return fail("Unicode low surrogate must follow a high surrogate.");
                    // jsonb keeps the string as text, where no NUL can be.
                    if (cp == 0)
                        return m_untranslatable = true, fail("\\u0000 cannot be converted to text.");
                }
                continue;
            }
            if (high)
                return m_term = s + 2, fail("Unicode low surrogate must follow a high surrogate.");
            if (std::strchr("\"\\/bfnrt", e) == nullptr || e == '\0')
            {
                m_start = s;
                m_term = s + 1 + utf8_len(s + 1);
                return fail("Escape sequence \"" + token() + "\" is invalid.");
            }
            s += 2;
        }
        if (high)
            return m_term = s + 1, fail("Unicode low surrogate must follow a high surrogate.");
        m_term = m_at = s + 1;
        m_tok = tok::string;
        return true;
    }

    static int hexval(char c)
    {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    }

    bool value(const char* expected)
    {
        switch (m_tok)
        {
        case tok::lbrace:
        case tok::lbracket:
        {
            if (++m_depth > max_json_depth)
                return m_deep = true, fail("");
            const bool ok = m_tok == tok::lbrace ? object() : array();
            --m_depth;
            return ok;
        }
        case tok::string: case tok::number: case tok::true_: case tok::false_: case tok::null: return lex();
        default: return fail_found(expected);
        }
    }

    bool object()
    {
        if (!lex())
            return false;
        if (m_tok == tok::rbrace)
            return lex();
        for (bool first = true;; first = false)
        {
            if (m_tok != tok::string)
                return fail_found(first ? "Expected string or \"}\"" : "Expected string");
            if (!lex())
                return false;
            if (m_tok != tok::colon)
                return fail_found("Expected \":\"");
            if (!lex() || !value("Expected JSON value"))
                return false;
            if (m_tok == tok::rbrace)
                return lex();
            if (m_tok != tok::comma)
                return fail_found("Expected \",\" or \"}\"");
            if (!lex())
                return false;
        }
    }

    bool array()
    {
        if (!lex())
            return false;
        if (m_tok == tok::rbracket)
            return lex();
        for (;;)
        {
            if (!value("Expected JSON value"))
                return false;
            if (m_tok == tok::rbracket)
                return lex();
            if (m_tok != tok::comma)
                return fail_found("Expected \",\" or \"]\"");
            if (!lex())
                return false;
        }
    }

    // report_json_context: the error's line up to its token's end, cut to the last 50 bytes or so.
    std::string where() const
    {
        const size_t end = std::min(m_term, m_in.size());
        size_t from = m_line_start;
        while (end - from >= 50)
            from += utf8_len(from);
        if (from - m_line_start <= 3)
            from = m_line_start;
        std::string out = "JSON data, line " + std::to_string(m_line) + ": ";
        if (from > m_line_start)
            out += "...";
        out.append(m_in.substr(from, end - from));
        if (m_tok != tok::end && end < m_in.size() && m_in[end] != '\n' && m_in[end] != '\r')
            out += "...";
        return out;
    }

    std::string_view m_in;
    bool m_binary;
    size_t m_at = 0, m_start = 0, m_term = 0, m_line_start = 0;
    int m_line = 1;
    tok m_tok = tok::end;
    int m_depth = 0;
    bool m_deep = false, m_untranslatable = false;
    std::string m_detail;
};

}   // namespace

json_check check(std::string_view text, bool binary, std::string& detail, std::string& context)
{
    return pg_json_check(text, binary).run(detail, context);
}

bool read(std::string_view text, json::jvalue& out)
{
    json::json_policy p;
    p.object_root = false;
    p.unique_names = false;
    p.max_depth = max_json_depth;
    json::json_reader r(text, p);
    return r.document(out);
}

void quote(std::string_view s, std::string& out) { string_into(s, out); }

void write(const json::jvalue& v, std::string& out) { write_impl(v, out, false); }

bool write_input(const json::jvalue& v, std::string& out)
{
    bool overflow = false;
    write_impl(v, out, false, &overflow);
    return !overflow;
}

void write_normal(const json::jvalue& v, std::string& out) { write_impl(v, out, true); }

void write_json(const json::jvalue& v, std::string& out) { write_json_impl(v, out); }

int compare(const json::jvalue& a, const json::jvalue& b)
{
    // A top-level scalar is kept as an array of one: against an array, the scalar sorts first unless the counts
    // differ, which decide then (so [] sorts before any scalar).
    const bool sa = scalar(a), sb = scalar(b);
    if ((sa || a.k == kind::array) && (sb || b.k == kind::array) && !(sa && sb))
    {
        const size_t na = sa ? 1 : a.items.size(), nb = sb ? 1 : b.items.size();
        if (na != nb)
            return na > nb ? 1 : -1;
        if (sa != sb)
            return sa ? -1 : 1;
    }
    return compare_impl(a, b);
}

namespace
{

void key_count(std::string& out, size_t n)
{
    for (int i = 7; i >= 0; --i)
        out += static_cast<char>(static_cast<uint64_t>(n) >> (8 * i));
}

// A string that ends itself and keeps byte order: 0x00 as 0x00 0xff, the end 0x00 0x01.
void key_string(std::string& out, std::string_view s)
{
    for (const char c : s)
    {
        out += c;
        if (c == '\0')
            out += '\xff';
    }
    out += '\0';
    out += '\x01';
}

// compare_impl's order: the kind's rank, then a container's size, its members (keys in stored order) or elements.
void key_value(const jv& v, std::string& out)
{
    out += static_cast<char>(1 + rank(v.k));
    switch (v.k)
    {
    case kind::null: break;
    case kind::boolean: out += v.b ? '\x01' : '\0'; break;
    case kind::number:
        if (!keys::put_numeric(out, v.s))
            key_string(out, v.s);
        break;
    case kind::string: key_string(out, v.s); break;
    case kind::array:
        key_count(out, v.items.size());
        for (const jv& x : v.items)
            key_value(x, out);
        break;
    case kind::object:
    {
        const auto m = members(v);
        key_count(out, m.size());
        for (const auto* p : m)
        {
            key_string(out, p->first);
            key_value(p->second, out);
        }
        break;
    }
    }
}

}   // namespace

void key_bytes(const json::jvalue& v, std::string& out)
{
    // compare()'s top level: an object after every array and scalar; a scalar is an array of one, and among those of
    // one count the scalar first.
    if (v.k == kind::object)
    {
        out += '\x02';
        key_value(v, out);
        return;
    }
    out += '\x01';
    const bool raw = scalar(v);
    key_count(out, raw ? 1 : v.items.size());
    out += raw ? '\0' : '\x01';
    if (raw)
        key_value(v, out);
    else
        for (const jv& x : v.items)
            key_value(x, out);
}

bool contains(const json::jvalue& a, const json::jvalue& b)
{
    // A top-level array contains a scalar it holds; a top-level scalar contains only itself.
    if (scalar(b) && a.k == kind::array)
        return std::any_of(a.items.begin(), a.items.end(), [&](const jv& x) { return equal_scalar(x, b); });
    if (scalar(a) && !scalar(b))
        return false;
    return contains_impl(a, b);
}

void from_datum(type_oid t, const datum& d, const zone* tz, json::jvalue& out, bool as_json, const reg_namer* names)
{
    out = jv{};
    const type_info* info = type_of(t);
    if (info && info->cat == category::array)
    {
        arena a;
        array_value v;
        array_read(d.s, a, v);
        // Nested arrays by dimension, the elements row-major.
        std::vector<size_t> sizes(v.dims.begin(), v.dims.end());
        size_t at = 0;
        const std::function<void(size_t, jv&)> build = [&](size_t dim, jv& into) {
            into.k = kind::array;
            for (int32_t i = 0; i < v.dims[dim]; ++i)
            {
                jv item;
                if (dim + 1 < v.dims.size())
                    build(dim + 1, item);
                else
                {
                    if (!v.nulls[at] && as_json && (v.elem == types::json || v.elem == types::jsonb))
                    {
                        // json and jsonb keep their own text inside to_json's, as a record's fields do.
                        item.k = kind::number;
                        to_text(type_ref{v.elem, -1}, v.items[at], item.s, tz);
                    }
                    else if (!v.nulls[at])
                        from_datum(v.elem, v.items[at], tz, item, as_json, names);
                    ++at;
                }
                into.items.push_back(std::move(item));
            }
        };
        if (v.dims.empty())
            out.k = kind::array;
        else
            build(0, out);
        return;
    }
    if (is_row_type(t))
    {
        // A record is an object of its fields by name, as row_to_json makes it.
        arena a;
        record_value r;
        record_read(d.s, a, r);
        out.k = kind::object;
        for (size_t i = 0; i < r.values.size(); ++i)
        {
            jv f;
            const type_oid ft = r.types[i].oid;
            if (!r.nulls[i] && as_json && (ft == types::json || ft == types::jsonb))
            {
                // json and jsonb keep their own text inside to_json's, which a number's text is written as.
                f.k = kind::number;
                to_text(r.types[i], r.values[i], f.s, tz);
            }
            else if (!r.nulls[i])
                from_datum(ft, r.values[i], tz, f, as_json, names);
            out.members.emplace_back(r.names[i], std::move(f));
        }
        return;
    }
    std::string s;
    if (names && (t == types::regclass || t == types::regtype || t == types::regproc || t == types::regprocedure ||
                  t == types::regnamespace) && (*names)(t, d, s))
    {
        out = string_value(std::move(s));
        return;
    }
    switch (t)
    {
    case types::bool_:
        out.k = kind::boolean;
        out.b = d.b;
        return;
    case types::int2:
    case types::int4:
    case types::int8:
    case types::oid:
        out.k = kind::number;
        to_text(type_ref{t, -1}, d, out.s);
        return;
    case types::float4:
    case types::float8:
    {
        const double f = t == types::float4 ? d.f32 : d.f64;
        to_text(type_ref{t, -1}, d, s);
        if (std::isnan(f) || std::isinf(f))
            out = string_value(std::move(s));
        else
        {
            out.k = kind::number;
            out.s = std::move(s);
        }
        return;
    }
    case types::numeric:
        s = d.num->text();
        if (!d.num->finite())
            out = string_value(std::move(s));
        else
        {
            out.k = kind::number;
            out.s = std::move(s);
        }
        return;
    case types::json:
    case types::jsonb:
        if (!read(d.s.view(), out))
            out = jv{};
        return;
    case types::date:
        out = string_value(dt::date_text(d.i32));
        return;
    case types::timestamp:
        out = string_value(xsd_timestamp(d.i64, nullptr));
        return;
    case types::timestamptz:
    {
        static const zone utc = [] {
            zone z;
            dt::load_zone("UTC", z);
            return z;
        }();
        out = string_value(xsd_timestamp(d.i64, tz ? tz : &utc));
        return;
    }
    default:
        to_text(type_ref{t, -1}, d, s, tz);
        out = string_value(std::move(s));
        return;
    }
}

}   // namespace socketley::sql::db::jsonb
