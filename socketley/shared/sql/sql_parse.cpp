#include "sql_parse.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <utility>

#include "../util/utf8.h"
#include "sql_keywords.h"
#include "sql_token.h"

namespace socketley::sql::ast
{

func_call::func_call() : expr(expr_kind::func) {}
func_call::~func_call() = default;
sublink_expr::sublink_expr() : expr(expr_kind::sublink) {}
sublink_expr::~sublink_expr() = default;
subselect_ref::subselect_ref() : from_item(from_kind::subselect) {}
subselect_ref::~subselect_ref() = default;

namespace
{

using lex::tk;

// Nesting beyond this is refused as Postgres refuses a stack too deep, before the stack is.
constexpr int max_depth = 400;
constexpr size_t npos = std::string_view::npos;

// Where a parse stops: the byte, the message, the SQLSTATE.
struct failure
{
    size_t off;
    std::string message;
    const char* sqlstate;
    std::string hint{};
    std::string detail{};
};

// A token as the parser reads it: adjacent string pieces and a UESCAPE joined into one, its text decoded.
struct ptok
{
    tk k;
    kw_class c{kw_class::none};
    uint8_t sub{0};   // a string's kind; for an operator, whether it is one
    uint32_t off{0}, len{0}, end{0};
    uint32_t err{0}, err_len{0};   // where a lexer error is reported, when not at the token; the text it quotes
};

enum : uint8_t { str_plain, str_bit, str_hex, str_national };
enum : uint8_t { op_ok, op_bad };

// Expression precedence, lowest first, as Postgres' grammar declares it.
enum : int
{
    l_or = 1, l_and, l_not, l_is, l_cmp, l_like, l_escape, l_op, l_add, l_mul, l_exp, l_at, l_collate, l_unary,
    l_sub, l_cast, l_dot,
};

void put_utf8(std::string& out, uint32_t cp)
{
    if (cp < 0x80)
        out += static_cast<char>(cp);
    else if (cp < 0x800)
    {
        out += static_cast<char>(0xc0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3f));
    }
    else if (cp < 0x10000)
    {
        out += static_cast<char>(0xe0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        out += static_cast<char>(0x80 | (cp & 0x3f));
    }
    else
    {
        out += static_cast<char>(0xf0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        out += static_cast<char>(0x80 | (cp & 0x3f));
    }
}

int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f')
        return (c | 0x20) - 'a' + 10;
    return -1;
}

// The identifiers parse() cut while it runs, for its caller's notices.
thread_local std::vector<std::pair<std::string, std::string>>* g_truncated = nullptr;

std::string truncate_name(std::string s)
{
    if (s.size() <= max_name)
        return s;
    size_t n = max_name;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xc0) == 0x80)
        --n;
    std::string cut = s.substr(0, n);
    // The parser may read a name twice while it decides; Postgres' scanner says it once.
    if (g_truncated && std::find_if(g_truncated->begin(), g_truncated->end(),
                                    [&](const auto& t) { return t.first == s; }) == g_truncated->end())
        g_truncated->emplace_back(std::move(s), cut);
    return cut;
}

std::string fold(std::string_view w)
{
    std::string s(w);
    for (char& c : s)
        c = lex::lower(c);
    return truncate_name(std::move(s));
}

// A quoted body with its doubled quotes undone.
std::string undouble(std::string_view body, char q)
{
    std::string out;
    out.reserve(body.size());
    for (size_t i = 0; i < body.size(); ++i)
    {
        out += body[i];
        if (body[i] == q && i + 1 < body.size() && body[i + 1] == q)
            ++i;
    }
    return out;
}

// A code point from an escape, a surrogate pair joined; false where it is none.
bool code_point(uint32_t cp, uint32_t& pending, std::string& out)
{
    if (pending)
    {
        if (cp < 0xdc00 || cp > 0xdfff)
            return false;
        put_utf8(out, 0x10000 + ((pending - 0xd800) << 10) + (cp - 0xdc00));
        pending = 0;
        return true;
    }
    if (cp >= 0xd800 && cp <= 0xdbff)
    {
        pending = cp;
        return true;
    }
    if (cp == 0 || (cp >= 0xdc00 && cp <= 0xdfff) || cp > 0x10ffff)
        return false;
    put_utf8(out, cp);
    return true;
}

bool hex_run(std::string_view s, size_t at, size_t n, uint32_t& v)
{
    if (at + n > s.size())
        return false;
    v = 0;
    for (size_t i = 0; i < n; ++i)
    {
        const int h = hexval(s[at + i]);
        if (h < 0)
            return false;
        v = v * 16 + static_cast<uint32_t>(h);
    }
    return true;
}

// E'...': backslash escapes as Postgres reads them; `at` is where in the body a refused escape begins.
// E'...': backslash escapes as Postgres reads them; `at` is where in the body a refused escape begins and `near` how
// much of it the scanner's message quotes (none for a malformed escape, the escape or the one character after a
// lone high surrogate otherwise).
bool decode_escapes(std::string_view body, std::string& out, std::string& why, size_t& at, size_t& near)
{
    uint32_t pending = 0;
    near = 0;
    const auto lone_surrogate = [&](size_t len) {
        near = len;
        return why = "invalid Unicode surrogate pair", false;
    };
    for (size_t i = 0; i < body.size(); ++i)
    {
        const char c = body[i];
        at = i;
        if (c == '\'' && i + 1 < body.size() && body[i + 1] == '\'')
        {
            if (pending)
                return lone_surrogate(1);
            out += '\'';
            ++i;
            continue;
        }
        if (c != '\\' || i + 1 >= body.size())
        {
            if (pending)
                return lone_surrogate(1);
            out += c;
            continue;
        }
        const char n = body[++i];
        uint32_t cp = 0;
        if (n == 'u' || n == 'U')
        {
            const size_t len = n == 'u' ? 4 : 8;
            if (!hex_run(body, i + 1, len, cp))
                return why = "invalid Unicode escape", false;
            i += len;
            const bool was = pending != 0;
            if (!code_point(cp, pending, out))
            {
                if (was || (cp >= 0xdc00 && cp <= 0xdfff))
                    return lone_surrogate(2 + len);
                near = 2 + len;
                return why = "invalid Unicode escape value", false;
            }
            continue;
        }
        if (pending)
            return lone_surrogate(1);
        switch (n)
        {
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'x':
        {
            int v = 0, k = 0;
            while (k < 2 && i + 1 < body.size() && hexval(body[i + 1]) >= 0)
                v = v * 16 + hexval(body[++i]), ++k;
            if (k == 0)
                out += 'x';
            else
                out += static_cast<char>(v);
            break;
        }
        default:
            if (n >= '0' && n <= '7')
            {
                int v = n - '0', k = 1;
                while (k < 3 && i + 1 < body.size() && body[i + 1] >= '0' && body[i + 1] <= '7')
                    v = v * 8 + (body[++i] - '0'), ++k;
                out += static_cast<char>(v & 0xff);
            }
            else
                out += n;
        }
    }
    at = body.size();
    // A high surrogate at the end: the scanner quotes the closing quote.
    if (pending)
        return lone_surrogate(1);
    return true;
}

// U&'...' and U&"...": escapes of four or (after +) six hex digits behind the escape character.
bool decode_unicode(std::string_view body, char esc, std::string& out, std::string& why, size_t& at)
{
    uint32_t pending = 0;
    for (size_t i = 0; i < body.size(); ++i)
    {
        at = i;
        if (body[i] != esc)
        {
            if (pending)
                return why = "invalid Unicode surrogate pair", false;
            out += body[i];
            continue;
        }
        if (i + 1 < body.size() && body[i + 1] == esc)
        {
            if (pending)
                return why = "invalid Unicode surrogate pair", false;
            out += esc;
            ++i;
            continue;
        }
        uint32_t cp = 0;
        const bool six = i + 1 < body.size() && body[i + 1] == '+';
        if (!hex_run(body, i + (six ? 2 : 1), six ? 6 : 4, cp))
            return why = "invalid Unicode escape", false;
        i += six ? 7 : 4;
        const bool was = pending != 0;
        if (!code_point(cp, pending, out))
            return why = was || (cp >= 0xdc00 && cp <= 0xdfff) ? "invalid Unicode surrogate pair" : "invalid Unicode escape value", false;
    }
    at = body.size();
    if (pending)
        return why = "invalid Unicode surrogate pair", false;
    return true;
}

// The digits of `s` from `i` with single underscores between them; false where none.
bool digit_run(std::string_view s, size_t& i, std::string& out, int radix)
{
    const auto ok = [&](char c) {
        const int h = hexval(c);
        return h >= 0 && h < radix;
    };
    if (i >= s.size() || !ok(s[i]))
        return false;
    while (i < s.size())
    {
        if (ok(s[i]))
            out += s[i++];
        else if (s[i] == '_' && i + 1 < s.size() && ok(s[i + 1]))
            ++i;
        else
            break;
    }
    return true;
}

// A numeric literal: decimal, 0x/0o/0b with underscores, the radix ones written in decimal; false on trailing junk.
bool numeric_literal(std::string_view s, std::string& out, bool& integer)
{
    integer = true;
    size_t i = 0;
    if (s.size() > 2 && s[0] == '0' && ((s[1] | 0x20) == 'x' || (s[1] | 0x20) == 'o' || (s[1] | 0x20) == 'b'))
    {
        const int radix = (s[1] | 0x20) == 'x' ? 16 : (s[1] | 0x20) == 'o' ? 8 : 2;
        i = 2;
        if (i < s.size() && s[i] == '_')
            ++i;
        std::string d;
        if (!digit_run(s, i, d, radix) || i != s.size())
            return false;
        std::string dec = "0";   // little-endian decimal digits
        for (const char c : d)
        {
            int carry = hexval(c);
            for (char& x : dec)
            {
                const int v = (x - '0') * radix + carry;
                x = static_cast<char>('0' + v % 10);
                carry = v / 10;
            }
            while (carry)
                dec += static_cast<char>('0' + carry % 10), carry /= 10;
        }
        while (dec.size() > 1 && dec.back() == '0')
            dec.pop_back();
        out.assign(dec.rbegin(), dec.rend());
        return true;
    }
    const bool lead = digit_run(s, i, out, 10);
    if (i < s.size() && s[i] == '.')
    {
        integer = false;
        out += s[i++];
        const bool frac = digit_run(s, i, out, 10);
        if (!lead && !frac)
            return false;
    }
    else if (!lead)
        return false;
    if (i < s.size() && (s[i] | 0x20) == 'e')
    {
        integer = false;
        out += 'e';
        ++i;
        if (i < s.size() && (s[i] == '+' || s[i] == '-'))
            out += s[i++];
        if (!digit_run(s, i, out, 10))
            return false;
    }
    return i == s.size();
}

// Postgres' message for bytes that are no UTF-8: the first such sequence, as far as its lead byte says it runs.
std::string bad_utf8(std::string_view v)
{
    size_t i = 0;
    while (i < v.size())
    {
        const auto b = static_cast<uint8_t>(v[i]);
        const size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 1;
        if (utf8::valid(v.substr(i, n)) && i + n <= v.size())
        {
            i += n;
            continue;
        }
        std::string out = "invalid byte sequence for encoding \"UTF8\":";
        for (size_t k = 0; k < n && i + k < v.size(); ++k)
        {
            char h[8];
            std::snprintf(h, sizeof h, " 0x%02x", static_cast<uint8_t>(v[i + k]));
            out += h;
        }
        return out;
    }
    return "invalid byte sequence for encoding \"UTF8\"";
}

bool valid_op(std::string_view o)
{
    if (o == ":" || o == ":=")
        return true;
    for (const char c : o)
        if (!std::strchr("+-*/<>=~!@#%^&|`?", c))
            return false;
    return !o.empty();
}

bool comparison(std::string_view o) { return o == "=" || o == "<" || o == ">" || o == "<=" || o == ">=" || o == "<>"; }

bool scalar_sublink(const expr_ptr& e)
{
    return e && e->kind == expr_kind::sublink && static_cast<const sublink_expr&>(*e).t == sublink_expr::type::scalar;
}

template <class T, class... A>
std::unique_ptr<T> mk(loc_t at, A&&... a)
{
    auto p = std::make_unique<T>(std::forward<A>(a)...);
    p->loc = at;
    return p;
}

expr_ptr str_const(loc_t at, std::string v)
{
    auto c = mk<constant>(at);
    c->t = constant::type::string;
    c->value = std::move(v);
    return c;
}

expr_ptr int_const(loc_t at, std::string v)
{
    auto c = mk<constant>(at);
    c->t = constant::type::integer;
    c->value = std::move(v);
    return c;
}

qname sys_name(std::string n, loc_t at = 0)
{
    qname q;
    q.parts = {"pg_catalog", std::move(n)};
    q.loc = at;
    return q;
}

class parser
{
public:
    explicit parser(std::string_view text, const parse_options& o = {}) : m_t(text), m_o(o) { scan(); }

    // The scanner's warnings, each with its literal's offset.
    std::vector<std::pair<size_t, parse_error::warning>> m_warnings;

    void statements(std::vector<statement_ptr>& out)
    {
        for (;;)
        {
            while (accept(tk::semicolon))
            {
            }
            if (!peek())
                return;
            const size_t first = m_p;
            statement_ptr s = statement_();
            s->loc = m_k[first].off;
            s->len = m_k[m_p - 1].end - s->loc;
            out.push_back(std::move(s));
            if (!peek())
                return;
            expect(tk::semicolon);
        }
    }

private:
    // ── tokens ───────────────────────────────────────────────────────────────

    void scan()
    {
        lex::lexer lx(m_t, dialect::postgres);
        lx.backslash_strings(!m_o.standard_strings);
        std::vector<lex::tok> raw;
        lex::tok x{};
        while (lx.next(x))
            raw.push_back(x);
        m_open = lx.open_comment();
        for (size_t i = 0; i < raw.size(); ++i)
        {
            const lex::tok& r = raw[i];
            ptok p;
            p.k = r.k;
            p.off = r.off;
            p.len = r.len;
            p.end = r.off + r.len;
            std::string v;
            std::string why;
            const char* state = "42601";
            const std::string_view text = m_t.substr(r.off, r.len);
            bool bad = false;
            switch (r.k)
            {
            case tk::word:
                v = fold(text);
                p.c = keyword_class(v);
                break;
            case tk::ident:
                bad = !identifier(raw, i, p, v, why);
                break;
            case tk::string:
                bad = !string_(raw, i, p, v, why, state);
                break;
            case tk::number:
            {
                bool integer = true;
                if (!numeric_literal(text, v, integer))
                {
                    bad = true;
                    why = "trailing junk after numeric literal";
                    if (text.size() == 2 && text[0] == '0')
                        why = (text[1] | 0x20) == 'x' ? "invalid hexadecimal integer"
                            : (text[1] | 0x20) == 'o' ? "invalid octal integer"
                            : (text[1] | 0x20) == 'b' ? "invalid binary integer"
                                                      : why;
                }
                p.sub = integer ? 1 : 0;
                break;
            }
            case tk::param:
                v.assign(text.substr(1));
                if (i + 1 < raw.size() && raw[i + 1].off == r.off + r.len &&
                    (raw[i + 1].k == tk::word || raw[i + 1].k == tk::number))
                {
                    bad = true;
                    why = "trailing junk after parameter";
                    p.len += raw[i + 1].len;
                }
                else if (v.size() > 9)
                {
                    bad = true;
                    why = "parameter number too large";
                }
                break;
            case tk::op:
                v.assign(text == "!=" ? std::string_view("<>") : text);
                p.sub = valid_op(v) ? op_ok : op_bad;
                break;
            default:
                break;
            }
            m_k.push_back(p);
            m_v.push_back(std::move(v));
            if (bad)
            {
                m_bad = m_k.size() - 1;
                m_bad_msg = std::move(why);
                m_bad_state = state;
                m_bad_hint = std::move(m_pending_hint);
                m_bad_detail = std::move(m_pending_detail);
                return;
            }
        }
    }

    // Whether the gap between two string pieces continues the first: whitespace and -- comments with a newline.
    bool continues(size_t from, size_t to) const
    {
        bool nl = false;
        for (size_t i = from; i < to; ++i)
        {
            const char c = m_t[i];
            if (c == '\n')
                nl = true;
            else if (c == '-' && i + 1 < to && m_t[i + 1] == '-')
            {
                while (i < to && m_t[i] != '\n')
                    ++i;
                nl = nl || i < to;
            }
            else if (!lex::space(static_cast<unsigned char>(c)))
                return false;
        }
        return nl;
    }

    // A UESCAPE 'c' after token i, which it takes: the escape character, or 0 where it is none.
    char uescape(const std::vector<lex::tok>& raw, size_t& i, ptok& p, std::string& why)
    {
        if (i + 1 < raw.size() && lex::is(m_t, raw[i + 1], "uescape"))
        {
            if (i + 2 >= raw.size() || raw[i + 2].k != tk::string)
            {
                p.err = i + 2 < raw.size() ? raw[i + 2].off : raw[i + 1].off;
                p.err_len = i + 2 < raw.size() ? raw[i + 2].len : raw[i + 1].len;
                return why = "UESCAPE must be followed by a simple string literal", 0;
            }
            if (raw[i + 2].len != 3 || m_t[raw[i + 2].off] != '\'' || m_t[raw[i + 2].off + 2] != '\'')
            {
                p.err = raw[i + 2].off;
                p.err_len = raw[i + 2].len;
                return why = "invalid Unicode escape character", 0;
            }
            const char c = m_t[raw[i + 2].off + 1];
            if (hexval(c) >= 0 || c == '+' || c == '\'' || c == '"' || lex::space(static_cast<unsigned char>(c)))
            {
                p.err = raw[i + 2].off;
                p.err_len = raw[i + 2].len;
                return why = "invalid Unicode escape character", 0;
            }
            p.end = raw[i + 2].off + raw[i + 2].len;
            i += 2;
            return c;
        }
        return '\\';
    }

    bool identifier(const std::vector<lex::tok>& raw, size_t& i, ptok& p, std::string& v, std::string& why)
    {
        const lex::tok& r = raw[i];
        const std::string_view text = m_t.substr(r.off, r.len);
        const bool u = text[0] != '"';
        const std::string_view q = text.substr(u ? 2 : 0);
        if (q.size() < 2 || q.back() != '"')
            return why = "unterminated quoted identifier", false;
        const std::string body = undouble(q.substr(1, q.size() - 2), '"');
        if (body.empty())
            return why = "zero-length delimited identifier", false;
        if (u)
        {
            const char esc = uescape(raw, i, p, why);
            size_t at = 0;
            if (!esc)
                return false;
            if (!decode_unicode(body, esc, v, why, at))
                return p.err = r.off + 3 + static_cast<uint32_t>(at), false;
        }
        else
            v = body;
        v = truncate_name(std::move(v));
        return true;
    }

    bool string_(const std::vector<lex::tok>& raw, size_t& i, ptok& p, std::string& v, std::string& why,
                 const char*& state)
    {
        const lex::tok& r = raw[i];
        const std::string_view text = m_t.substr(r.off, r.len);
        if (text[0] == '$')
        {
            const size_t tag = text.find('$', 1) + 1;
            if (text.size() < tag * 2 || text.substr(text.size() - tag) != text.substr(0, tag))
                return why = "unterminated dollar-quoted string", false;
            v.assign(text.substr(tag, text.size() - 2 * tag));
            if (!utf8::valid(v))
                return state = "22021", why = bad_utf8(v), false;
            return true;
        }
        char c0 = lex::lower(text[0]);
        const size_t pre = text[0] == '\'' ? 0 : c0 == 'u' ? 2 : 1;
        // Where the closing quote is: a backslash escapes it inside E''.
        const auto closed = [&](std::string_view piece, bool esc) {
            if (piece.size() < 2 || piece.back() != '\'')
                return false;
            size_t k = 1;
            while (k < piece.size())
            {
                if (esc && piece[k] == '\\')
                    k += 2;
                else if (piece[k] == '\'')
                {
                    if (k + 1 < piece.size() && piece[k + 1] == '\'')
                        k += 2;
                    else
                        return k == piece.size() - 1;
                }
                else
                    ++k;
            }
            return false;
        };
        // With standard_conforming_strings off '' and N'' read backslashes as E'' does.
        const bool plain_esc = !m_o.standard_strings && (text[0] == '\'' || c0 == 'n');
        const bool esc = c0 == 'e' || plain_esc;
        const char* unterminated = c0 == 'b' ? "unterminated bit string literal"
                                 : c0 == 'x' ? "unterminated hexadecimal string literal"
                                             : "unterminated quoted string";
        std::string_view first = text.substr(pre);
        if (!closed(first, esc))
            return why = unterminated, false;
        std::string body(first.substr(1, first.size() - 2));
        // Pieces separated by a newline are one string.
        while (i + 1 < raw.size() && raw[i + 1].k == tk::string && m_t[raw[i + 1].off] == '\'' &&
               continues(raw[i].off + raw[i].len, raw[i + 1].off))
        {
            const std::string_view piece = m_t.substr(raw[i + 1].off, raw[i + 1].len);
            if (!closed(piece, esc))
            {
                p.off = raw[i + 1].off;
                return why = unterminated, false;
            }
            body.append(piece.substr(1, piece.size() - 2));
            ++i;
            p.end = raw[i].off + raw[i].len;
        }
        if (plain_esc)
        {
            // Postgres' check_string_escape_warning: the first backslash of the literal names the warning.
            if (const size_t b = body.find('\\'); b != std::string::npos && b + 1 < body.size() && m_o.escape_warning)
            {
                const char n = body[b + 1];
                parse_error::warning w;
                w.message = n == '\'' ? "nonstandard use of \\' in a string literal"
                          : n == '\\' ? "nonstandard use of \\\\ in a string literal"
                                       : "nonstandard use of escape in a string literal";
                w.hint = n == '\'' ? "Use '' to write quotes in strings, or use the escape string syntax (E'...')."
                       : n == '\\' ? "Use the escape string syntax for backslashes, e.g., E'\\\\'."
                                    : "Use the escape string syntax for escapes, e.g., E'\\r\\n'.";
                m_warnings.emplace_back(r.off + pre, std::move(w));
            }
            if (c0 == 'n')
                p.sub = str_national;
            c0 = 'e';
        }
        switch (c0)
        {
        case 'e':
        {
            size_t at = 0, near = 0;
            if (!decode_escapes(body, v, why, at, near))
            {
                if (why == "invalid Unicode escape")
                {
                    state = "22025";
                    m_pending_hint = "Unicode escapes must be \\uXXXX or \\UXXXXXXXX.";
                }
                p.err = r.off + pre + 1 + static_cast<uint32_t>(at);
                p.err_len = static_cast<uint32_t>(near);
                return false;
            }
        }
            break;
        case 'u':
        {
            if (!m_o.standard_strings)
            {
                state = "0A000";
                m_pending_detail = "String constants with Unicode escapes cannot be used when \"standard_conforming_strings\" is off.";
                p.err = r.off;
                p.err_len = 0;
                return why = "unsafe use of string constant with Unicode escapes", false;
            }
            const char e = uescape(raw, i, p, why);
            size_t at = 0;
            if (!e)
                return false;
            if (!decode_unicode(undouble(body, '\''), e, v, why, at))
            {
                if (why == "invalid Unicode escape")
                    m_pending_hint = "Unicode escapes must be \\XXXX or \\+XXXXXX.";
                return p.err = r.off + 3 + static_cast<uint32_t>(at), false;
            }
            break;
        }
        case 'b':
        case 'x':
            p.sub = c0 == 'b' ? str_bit : str_hex;
            v = std::string(1, c0) + undouble(body, '\'');
            return true;
        case 'n':
            p.sub = str_national;
            v = undouble(body, '\'');
            break;
        default:
            v = undouble(body, '\'');
        }
        if (!utf8::valid(v))
            return state = "22021", why = bad_utf8(v), false;
        return true;
    }

    // The token `ahead` past the current one, null at the end; the lexer's own errors when the parser reaches them.
    const ptok* peek(size_t ahead = 0)
    {
        const size_t i = m_p + ahead;
        if (i == m_bad)
        {
            const ptok& b = m_k[i];
            // Postgres reports bytes that are no UTF-8 without a position.
            if (std::strcmp(m_bad_state, "22021") == 0)
                throw failure{npos, m_bad_msg, m_bad_state};
            // Escapes inside a string are reported at the escape, with no token quoted, as Postgres reports them.
            if (b.err && !b.err_len)
                throw failure{b.err, m_bad_msg, m_bad_state, m_bad_hint, m_bad_detail};
            const uint32_t off = b.err ? b.err : b.off, len = b.err ? b.err_len : b.len;
            throw failure{off, m_bad_msg + " at or near \"" + std::string(m_t.substr(off, len)) + "\"", m_bad_state,
                          m_bad_hint, m_bad_detail};
        }
        if (i >= m_k.size())
        {
            if (m_open != npos)
                throw failure{m_open, "unterminated /* comment at or near \"" +
                                          std::string(m_t.substr(m_open, std::min<size_t>(m_t.size() - m_open, 64))) + "\"",
                              "42601"};
            return nullptr;
        }
        return &m_k[i];
    }

    std::string raw(size_t i) const { return std::string(m_t.substr(m_k[i].off, m_k[i].len)); }
    // Past the last token the text is empty, so a rule that reads before it checks fails at expect().
    const std::string& v(size_t ahead = 0) const
    {
        static const std::string none;
        return m_p + ahead < m_v.size() ? m_v[m_p + ahead] : none;
    }
    loc_t here() { const ptok* t = peek(); return t ? t->off : static_cast<loc_t>(m_t.size()); }

    bool at(tk k, size_t ahead = 0)
    {
        const ptok* t = peek(ahead);
        return t && t->k == k;
    }

    bool kw(std::string_view w, size_t ahead = 0)
    {
        const ptok* t = peek(ahead);
        return t && t->k == tk::word && m_v[m_p + ahead] == w;
    }

    bool at_op(std::string_view o, size_t ahead = 0)
    {
        const ptok* t = peek(ahead);
        return t && t->k == tk::op && t->sub == op_ok && m_v[m_p + ahead] == o;
    }

    void advance() { ++m_p; }

    bool accept(tk k)
    {
        if (!at(k))
            return false;
        ++m_p;
        return true;
    }

    bool accept(std::string_view w)
    {
        if (!kw(w))
            return false;
        ++m_p;
        return true;
    }

    // Both words, or neither taken.
    bool accept2(std::string_view a, std::string_view b)
    {
        if (!kw(a) || !kw(b, 1))
            return false;
        m_p += 2;
        return true;
    }

    bool accept_op(std::string_view o)
    {
        if (!at_op(o))
            return false;
        ++m_p;
        return true;
    }

    void expect(tk k)
    {
        if (!accept(k))
            fail();
    }

    void expect(std::string_view w)
    {
        if (!accept(w))
            fail();
    }

    [[noreturn]] void fail()
    {
        if (!peek())
            throw failure{m_t.size(), "syntax error at end of input", "42601"};
        throw failure{m_k[m_p].off, "syntax error at or near \"" + raw(m_p) + "\"", "42601"};
    }

    [[noreturn]] void fail(loc_t at, std::string message, const char* state = "42601")
    {
        throw failure{at, std::move(message), state};
    }

    std::string text_since(size_t first) const
    {
        if (m_p <= first)
            return std::string();
        return std::string(m_t.substr(m_k[first].off, m_k[m_p - 1].end - m_k[first].off));
    }

    struct depth_guard
    {
        parser& p;
        explicit depth_guard(parser& x) : p(x)
        {
            if (++p.m_depth > max_depth)
                throw failure{npos, "stack depth limit exceeded", "54001"};
        }
        ~depth_guard() { --p.m_depth; }
        depth_guard(const depth_guard&) = delete;
        depth_guard& operator=(const depth_guard&) = delete;
    };

    // A left-deep chain a loop builds (a + b + c, UNION after UNION) nests as deep as parentheses, so it counts too.
    void chain_link(int& links)
    {
        if (m_depth + ++links > max_depth)
            throw failure{npos, "stack depth limit exceeded", "54001"};
    }

    // Inside an expression, FROM or WITH a SELECT is a subquery, which may not have INTO.
    struct nest_guard
    {
        parser& p;
        explicit nest_guard(parser& x) : p(x) { ++p.m_nest; }
        ~nest_guard() { --p.m_nest; }
        nest_guard(const nest_guard&) = delete;
        nest_guard& operator=(const nest_guard&) = delete;
    };

    // Parenthesised text is a full expression again, also inside a b_expr.
    struct full_expr
    {
        parser& p;
        bool was;
        bool label;
        explicit full_expr(parser& x, bool b = false) : p(x), was(x.m_b), label(x.m_label_ok)
        {
            p.m_b = b;
            p.m_label_ok = false;
        }
        ~full_expr()
        {
            p.m_b = was;
            p.m_label_ok = label;
        }
        full_expr(const full_expr&) = delete;
        full_expr& operator=(const full_expr&) = delete;
    };

    // ── names ────────────────────────────────────────────────────────────────

    enum class nm : uint8_t { col_id, type_func, label, non_reserved };

    bool name_at(size_t ahead, nm level)
    {
        const ptok* t = peek(ahead);
        if (!t)
            return false;
        if (t->k == tk::ident)
            return true;
        if (t->k != tk::word)
            return false;
        switch (t->c)
        {
        case kw_class::none:
        case kw_class::unreserved: return true;
        case kw_class::col_name: return level != nm::type_func;
        case kw_class::type_func_name: return level != nm::col_id;
        case kw_class::reserved: return level == nm::label;
        }
        return false;
    }

    std::string name(nm level)
    {
        if (!name_at(0, level))
            fail();
        return m_v[m_p++];
    }

    std::string col_id() { return name(nm::col_id); }
    std::string col_label() { return name(nm::label); }

    qname qualified_name()
    {
        qname q;
        q.loc = here();
        q.parts.push_back(col_id());
        while (at(tk::dot) && name_at(1, nm::label))
        {
            advance();
            q.parts.push_back(col_label());
        }
        return q;
    }

    std::vector<std::string> name_list()
    {
        std::vector<std::string> out;
        do
            out.push_back(col_id());
        while (accept(tk::comma));
        return out;
    }

    // ( a, b, c )
    std::vector<std::string> paren_names()
    {
        expect(tk::lparen);
        std::vector<std::string> out = name_list();
        expect(tk::rparen);
        return out;
    }

    std::vector<qname> qualified_list()
    {
        std::vector<qname> out;
        do
            out.push_back(qualified_name());
        while (accept(tk::comma));
        return out;
    }

    // A plain string constant, as utility statements take one.
    std::string sconst()
    {
        const ptok* t = peek();
        if (!t || t->k != tk::string || t->sub == str_bit || t->sub == str_hex)
            fail();
        return m_v[m_p++];
    }

    bool at_sconst()
    {
        const ptok* t = peek();
        return t && t->k == tk::string && t->sub != str_bit && t->sub != str_hex;
    }

    // A signed number, as options take one.
    std::string numeric_only()
    {
        std::string sign;
        if (at_op("-") || at_op("+"))
        {
            if (v() == "-")
                sign = "-";
            advance();
        }
        if (!at(tk::number))
            fail();
        return sign + m_v[m_p++];
    }

    bool at_number() { return at(tk::number) || ((at_op("-") || at_op("+")) && at(tk::number, 1)); }

    // ── types ────────────────────────────────────────────────────────────────

    void type_mods(type_name& t)
    {
        if (!at(tk::lparen))
            return;
        advance();
        full_expr g(*this);
        do
            t.mods.push_back(a_expr());
        while (accept(tk::comma));
        expect(tk::rparen);
    }

    bool with_time_zone()
    {
        if ((kw("with") || kw("without")) && kw("time", 1) && kw("zone", 2))
        {
            const bool with = kw("with");
            m_p += 3;
            return with;
        }
        return false;
    }

    // INTERVAL's fields after the type or its literal: YEAR TO MONTH, DAY TO SECOND(3), ...
    void interval_fields(type_name& t)
    {
        static constexpr std::string_view units[] = {"year", "month", "day", "hour", "minute", "second"};
        const auto unit = [&]() -> int {
            for (int u = 0; u < 6; ++u)
                if (kw(units[u]))
                    return u;
            return -1;
        };
        const int a = unit();
        if (a < 0)
            return;
        advance();
        std::string f(units[a]);
        int last = a;
        if (kw("to") && a != 1 && a != 5)
        {
            const int b = (advance(), unit());
            // YEAR TO MONTH, DAY/HOUR/MINUTE TO a smaller unit down to SECOND.
            if (b < 0 || b <= a || (a == 0 && b != 1) || (a != 0 && b < 3))
                fail();
            advance();
            f += " to ";
            f += units[b];
            last = b;
        }
        t.interval_fields = f;
        if (last == 5 && at(tk::lparen))
            type_mods(t);
    }

    // Whether the word at `ahead` begins one of the types the grammar spells with keywords.
    bool keyword_type_at(size_t ahead)
    {
        const ptok* t = peek(ahead);
        if (!t || t->k != tk::word)
            return false;
        const std::string& w = m_v[m_p + ahead];
        static constexpr std::string_view words[] = {"bigint", "bit", "boolean", "char", "character", "dec",
                                                     "decimal", "float", "int", "integer", "interval", "json",
                                                     "national", "nchar", "numeric", "real", "smallint", "time",
                                                     "timestamp", "varchar"};
        if (w == "double")
            return kw("precision", ahead + 1);
        return std::find(std::begin(words), std::end(words), w) != std::end(words);
    }

    void simple_type(type_name& t)
    {
        t.loc = here();
        if (keyword_type_at(0))
        {
            const std::string w = v();
            const loc_t at0 = here();
            advance();
            if (w == "int" || w == "integer")
                t.name = sys_name("int4", at0);
            else if (w == "smallint")
                t.name = sys_name("int2", at0);
            else if (w == "bigint")
                t.name = sys_name("int8", at0);
            else if (w == "real")
                t.name = sys_name("float4", at0);
            else if (w == "double")
            {
                advance();
                t.name = sys_name("float8", at0);
            }
            else if (w == "float")
            {
                t.name = sys_name("float8", at0);
                if (accept(tk::lparen))
                {
                    const loc_t pat = here();
                    if (!at(tk::number) || !(m_k[m_p].sub & 1))
                        fail();
                    const std::string& d = v();
                    const long p = d.size() > 3 ? 1000 : std::stol(d);
                    advance();
                    expect(tk::rparen);
                    if (p < 1)
                        fail(pat, "precision for type float must be at least 1 bit", "22023");
                    if (p > 53)
                        fail(pat, "precision for type float must be less than 54 bits", "22023");
                    if (p <= 24)
                        t.name = sys_name("float4", at0);
                }
            }
            else if (w == "dec" || w == "decimal" || w == "numeric")
            {
                t.name = sys_name("numeric", at0);
                type_mods(t);
            }
            else if (w == "boolean")
                t.name = sys_name("bool", at0);
            else if (w == "bit")
            {
                t.name = sys_name(accept("varying") ? "varbit" : "bit", at0);
                type_mods(t);
            }
            else if (w == "char" || w == "character" || w == "nchar" || w == "national")
            {
                if (w == "national" && !accept("char") && !accept("character"))
                    fail();
                t.name = sys_name(accept("varying") ? "varchar" : "bpchar", at0);
                type_mods(t);
            }
            else if (w == "varchar")
            {
                t.name = sys_name("varchar", at0);
                type_mods(t);
            }
            else if (w == "timestamp" || w == "time")
            {
                type_mods(t);
                const bool tz = with_time_zone();
                t.name = sys_name(w == "time" ? (tz ? "timetz" : "time") : (tz ? "timestamptz" : "timestamp"), at0);
            }
            else if (w == "interval")
            {
                t.name = sys_name("interval", at0);
                if (at(tk::lparen))
                    type_mods(t);
                else
                    interval_fields(t);
            }
            else
                t.name = sys_name("json", at0);
            return;
        }
        t.name.loc = here();
        t.name.parts.push_back(name(nm::type_func));
        while (at(tk::dot) && name_at(1, nm::label))
        {
            advance();
            t.name.parts.push_back(col_label());
        }
        type_mods(t);
    }

    void array_bounds(type_name& t)
    {
        for (;;)
        {
            if (at(tk::lbracket))
            {
                advance();
                if (at(tk::number))
                    advance();
                expect(tk::rbracket);
                ++t.array_dims;
            }
            else if (kw("array"))
            {
                advance();
                if (accept(tk::lbracket))
                {
                    if (!at(tk::number))
                        fail();
                    advance();
                    expect(tk::rbracket);
                }
                ++t.array_dims;
                return;
            }
            else
                return;
        }
    }

    type_name type_()
    {
        type_name t;
        if (accept("setof"))
            t.setof = true;
        simple_type(t);
        array_bounds(t);
        return t;
    }

    // ── expressions ──────────────────────────────────────────────────────────

    expr_ptr a_expr(int min = 0)
    {
        depth_guard g(*this);
        nest_guard n(*this);
        expr_ptr left = prefix();
        int last = 0, links = 0;
        for (;;)
        {
            const int l = infix_level(left);
            if (l == 0 || l < min)
                break;
            if (l == last && (l == l_is || l == l_cmp || l == l_like))
                fail();
            // AND and OR join one flat list; every other operator wraps what came before.
            if (l != l_and && l != l_or)
                chain_link(links);
            left = infix(std::move(left), l);
            last = l;
        }
        return left;
    }

    // An expression as DEFAULT and BETWEEN's lower bound take it: no AND, OR, NOT, IS NULL, IN, LIKE, BETWEEN.
    expr_ptr b_expr(int min = 0)
    {
        full_expr g(*this, true);
        return a_expr(min);
    }

    expr_ptr expr_in_parens()
    {
        expect(tk::lparen);
        full_expr g(*this);
        expr_ptr e = a_expr();
        expect(tk::rparen);
        return e;
    }

    std::vector<expr_ptr> expr_list()
    {
        full_expr g(*this);
        std::vector<expr_ptr> out;
        do
            out.push_back(a_expr());
        while (accept(tk::comma));
        return out;
    }

    // A support or strategy number: a small unsigned integer literal.
    int small_number()
    {
        int n = 0;
        const std::string& t = v();
        if (!at(tk::number) || std::from_chars(t.data(), t.data() + t.size(), n).ec != std::errc{} || n < 0 ||
            n > 32767)
            fail();
        advance();
        return n;
    }

    // An operator's name in DDL: op, schema.op, or OPERATOR(schema.op); the symbol is the last part.
    qname operator_name()
    {
        qname n;
        n.loc = here();
        if (kw("operator") && at(tk::lparen, 1))
        {
            std::string op;
            qualified_op(op, n);
            n.parts.push_back(op);
            return n;
        }
        while (name_at(0, nm::col_id) && at(tk::dot, 1))
        {
            n.parts.push_back(m_v[m_p]);
            m_p += 2;
        }
        const ptok* t = peek();
        if (!t || t->k != tk::op || t->sub != op_ok || v() == ":" || v() == ":=")
            fail();
        n.parts.push_back(v());
        advance();
        return n;
    }

    // OPERATOR(schema.op) from its keyword.
    void qualified_op(std::string& op, qname& schema)
    {
        advance();
        expect(tk::lparen);
        schema.loc = here();
        while (name_at(0, nm::col_id) && at(tk::dot, 1))
        {
            schema.parts.push_back(m_v[m_p]);
            m_p += 2;
        }
        const ptok* t = peek();
        if (!t || t->k != tk::op || t->sub != op_ok || v() == ":" || v() == ":=")
            fail();
        op = v();
        advance();
        expect(tk::rparen);
    }

    // An operator that may stand before its operand: + -, and any but the grammar's own single characters.
    static bool prefix_op(std::string_view o)
    {
        return !(o == "*" || o == "/" || o == "%" || o == "^" || comparison(o) || o == ":" || o == ":=" || o == "=>");
    }

    expr_ptr prefix()
    {
        const ptok* t = peek();
        if (!t)
            fail();
        const loc_t at0 = t->off;
        if (t->k == tk::word && v() == "not")
        {
            if (m_b)
                fail();
            advance();
            auto e = mk<bool_expr>(at0, expr_kind::not_);
            e->args.push_back(a_expr(l_not));
            return e;
        }
        if (t->k == tk::op && t->sub == op_ok && prefix_op(v()))
        {
            const std::string o = v();
            advance();
            expr_ptr x = a_expr(o == "-" || o == "+" ? l_unary : l_op + 1);
            if (o == "-" && x->kind == expr_kind::constant)
            {
                auto& c = static_cast<constant&>(*x);
                if (c.t == constant::type::integer || c.t == constant::type::numeric)
                {
                    c.value = c.value[0] == '-' ? c.value.substr(1) : "-" + c.value;
                    c.loc = at0;
                    return x;
                }
            }
            auto e = mk<op_expr>(at0);
            e->op = o;
            e->right = std::move(x);
            return e;
        }
        if (t->k == tk::word && v() == "operator" && at(tk::lparen, 1))
        {
            auto e = mk<op_expr>(at0);
            qualified_op(e->op, e->op_schema);
            e->right = a_expr(l_op + 1);
            return e;
        }
        return primary();
    }

    int infix_level(const expr_ptr& left)
    {
        const ptok* t = peek();
        if (!t)
            return 0;
        switch (t->k)
        {
        case tk::op:
        {
            if (t->sub != op_ok)
                return 0;
            const std::string& o = v();
            if (comparison(o))
                return l_cmp;
            if (o == "+" || o == "-")
                return l_add;
            if (o == "*" || o == "/" || o == "%")
                return l_mul;
            if (o == "^")
                return l_exp;
            if (o == ":" || o == ":=" || o == "=>")
                return 0;
            return l_op;
        }
        case tk::lbracket: return l_sub;
        case tk::cast: return l_cast;
        case tk::dot: return l_dot;
        case tk::word: break;
        default: return 0;
        }
        const std::string& w = v();
        if (w == "operator")
            return at(tk::lparen, 1) ? l_op : 0;
        if (m_label_ok && w != "isnull" && w != "notnull" && target_end_at(1))
            return 0;
        if (w == "is")
        {
            const size_t a = kw("not", 1) ? 2 : 1;
            if (m_b)
                return kw("distinct", a) ? l_is : 0;
            static constexpr std::string_view after[] = {"null", "true", "false", "unknown", "distinct", "normalized",
                                                         "nfc", "nfd", "nfkc", "nfkd", "json"};
            for (const std::string_view x : after)
                if (kw(x, a))
                    return l_is;
            return 0;
        }
        if (m_b)
            return 0;
        if (w == "or")
            return l_or;
        if (w == "and")
            return l_and;
        if (w == "isnull" || w == "notnull")
            return l_is;
        if (w == "between" || w == "in" || w == "like" || w == "ilike")
            return l_like;
        if (w == "similar")
            return kw("to", 1) ? l_like : 0;
        if (w == "not")
            return kw("between", 1) || kw("in", 1) || kw("like", 1) || kw("ilike", 1) ||
                           (kw("similar", 1) && kw("to", 2))
                       ? l_like
                       : 0;
        if (w == "at")
            return (kw("time", 1) && kw("zone", 2)) || kw("local", 1) ? l_at : 0;
        if (w == "collate")
            return l_collate;
        if (w == "overlaps")
            return left->kind == expr_kind::row ? l_cmp : 0;
        return 0;
    }

    // op ANY/ALL/SOME (...) after the operator, or a plain binary operator.
    expr_ptr binary(expr_ptr left, std::string op, qname schema, loc_t at0, int l)
    {
        if ((kw("any") || kw("all") || kw("some")) && at(tk::lparen, 1))
        {
            const bool all = kw("all");
            m_p += 2;
            std::vector<expr_ptr> items;
            select_ptr sel;
            paren_contents(items, sel, true);
            if (sel)
            {
                auto s = mk<sublink_expr>(at0);
                s->t = all ? sublink_expr::type::all : sublink_expr::type::any;
                s->op = std::move(op);
                s->test = std::move(left);
                s->sub = std::move(sel);
                return s;
            }
            auto a = mk<any_all_expr>(at0);
            a->op = std::move(op);
            a->all = all;
            a->left = std::move(left);
            a->right = std::move(items[0]);
            return a;
        }
        auto e = mk<op_expr>(at0);
        e->op = std::move(op);
        e->op_schema = std::move(schema);
        e->left = std::move(left);
        e->right = a_expr(l + 1);
        return e;
    }

    expr_ptr infix(expr_ptr left, int l)
    {
        const ptok& t = *peek();
        const loc_t at0 = t.off;
        switch (t.k)
        {
        case tk::op:
        {
            std::string o = v();
            advance();
            return binary(std::move(left), std::move(o), qname{}, at0, l);
        }
        case tk::lbracket:
        {
            advance();
            full_expr g(*this);
            auto s = mk<subscript_expr>(at0);
            s->arg = std::move(left);
            if (!at_op(":"))
                s->lower = a_expr();
            if (accept_op(":"))
            {
                s->slice = true;
                if (!at(tk::rbracket))
                    s->upper = a_expr();
            }
            expect(tk::rbracket);
            return s;
        }
        case tk::cast:
        {
            advance();
            auto c = mk<cast_expr>(at0);
            c->arg = std::move(left);
            c->type = type_();
            return c;
        }
        case tk::dot:
        {
            advance();
            auto f = mk<field_expr>(at0);
            f->arg = std::move(left);
            if (accept_op("*"))
                f->field = "*";
            else
                f->field = col_label();
            return f;
        }
        default:
            break;
        }
        const std::string w = v();
        if (w == "operator")
        {
            std::string op;
            qname schema;
            qualified_op(op, schema);
            return binary(std::move(left), std::move(op), std::move(schema), at0, l);
        }
        if (w == "or" || w == "and")
        {
            advance();
            const expr_kind k = w == "or" ? expr_kind::or_ : expr_kind::and_;
            expr_ptr right = a_expr(l + 1);
            if (left->kind == k)
            {
                static_cast<bool_expr&>(*left).args.push_back(std::move(right));
                return left;
            }
            auto b = mk<bool_expr>(at0, k);
            b->args.push_back(std::move(left));
            b->args.push_back(std::move(right));
            return b;
        }
        if (w == "isnull" || w == "notnull")
        {
            advance();
            auto e = mk<test_expr>(at0, expr_kind::null_test);
            e->arg = std::move(left);
            e->negated = w == "notnull";
            return e;
        }
        if (w == "is")
        {
            advance();
            const bool neg = accept("not");
            if (accept("distinct"))
            {
                expect("from");
                auto d = mk<distinct_expr>(at0);
                d->left = std::move(left);
                d->negated = neg;
                d->right = a_expr(l_is + 1);
                return d;
            }
            if (m_b)
                fail();
            if (kw("normalized") || ((kw("nfc") || kw("nfd") || kw("nfkc") || kw("nfkd")) && kw("normalized", 1)))
            {
                auto f = mk<func_call>(at0);
                f->name = sys_name("is_normalized", at0);
                f->args.push_back(std::move(left));
                if (!kw("normalized"))
                {
                    f->args.push_back(str_const(here(), v()));
                    advance();
                }
                advance();
                if (!neg)
                    return f;
                auto n = mk<bool_expr>(at0, expr_kind::not_);
                n->args.push_back(std::move(f));
                return n;
            }
            // IS JSON [VALUE | SCALAR | ARRAY | OBJECT] [WITH | WITHOUT UNIQUE [KEYS]]: the item kind 0 to 3, plus 4
            // for WITH UNIQUE, as the one argument after the value.
            if (accept("json"))
            {
                int what = accept("scalar") ? 1 : accept("array") ? 2 : accept("object") ? 3 : 0;
                if (!what)
                    accept("value");
                if ((kw("with") || kw("without")) && kw("unique", 1))
                {
                    what += kw("with") ? 4 : 0;
                    m_p += 2;
                    accept("keys");
                }
                auto f = mk<func_call>(at0);
                f->name = sys_name("socketley_is_json", at0);
                f->args.push_back(std::move(left));
                f->args.push_back(int_const(at0, std::to_string(what)));
                if (!neg)
                    return f;
                auto n = mk<bool_expr>(at0, expr_kind::not_);
                n->args.push_back(std::move(f));
                return n;
            }
            test_expr::what w2;
            expr_kind k = expr_kind::bool_test;
            if (kw("null"))
                w2 = test_expr::what::null, k = expr_kind::null_test;
            else if (kw("true"))
                w2 = test_expr::what::true_;
            else if (kw("false"))
                w2 = test_expr::what::false_;
            else if (kw("unknown"))
                w2 = test_expr::what::unknown;
            else
                fail();
            advance();
            auto e = mk<test_expr>(at0, k);
            e->arg = std::move(left);
            e->negated = neg;
            e->w = w2;
            return e;
        }
        if (w == "at")
        {
            advance();
            auto z = mk<zone_expr>(at0);
            z->arg = std::move(left);
            if (!accept("local"))
            {
                expect("time");
                expect("zone");
                z->zone = a_expr(l_at + 1);
            }
            return z;
        }
        if (w == "collate")
        {
            advance();
            auto c = mk<collate_expr>(at0);
            c->arg = std::move(left);
            c->collation = any_name();
            return c;
        }
        if (w == "overlaps")
        {
            advance();
            expr_ptr right = a_expr(l_cmp + 1);
            auto& lr = static_cast<list_expr&>(*left);
            if (lr.items.size() != 2)
                fail(at0, "wrong number of parameters on left side of OVERLAPS expression");
            if (right->kind != expr_kind::row || static_cast<list_expr&>(*right).items.size() != 2)
                fail(at0, "wrong number of parameters on right side of OVERLAPS expression");
            auto f = mk<func_call>(at0);
            f->name = sys_name("overlaps");
            for (auto* side : {&lr, &static_cast<list_expr&>(*right)})
                for (auto& x : side->items)
                    f->args.push_back(std::move(x));
            return f;
        }
        // [NOT] BETWEEN / IN / LIKE / ILIKE / SIMILAR TO
        const bool neg = accept("not");
        if (accept("between"))
        {
            auto b = mk<between_expr>(at0);
            b->arg = std::move(left);
            b->negated = neg;
            if (accept("symmetric"))
                b->symmetric = true;
            else
                accept("asymmetric");
            b->low = b_expr(l_like + 1);
            expect("and");
            b->high = a_expr(l_like + 1);
            return b;
        }
        if (accept("in"))
        {
            if (!at(tk::lparen))
                fail();
            advance();
            std::vector<expr_ptr> items;
            select_ptr sel;
            paren_contents(items, sel, false);
            if (!sel && items.size() == 1 && scalar_sublink(items[0]))
                sel = std::move(static_cast<sublink_expr&>(*items[0]).sub);
            if (sel)
            {
                auto s = mk<sublink_expr>(at0);
                s->t = sublink_expr::type::any;
                s->op = "=";
                s->test = std::move(left);
                s->negated = neg;
                s->sub = std::move(sel);
                return s;
            }
            auto in = mk<in_expr>(at0);
            in->arg = std::move(left);
            in->negated = neg;
            in->list = std::move(items);
            return in;
        }
        like_expr::type lt = like_expr::type::like;
        if (accept("like"))
            lt = like_expr::type::like;
        else if (accept("ilike"))
            lt = like_expr::type::ilike;
        else if (accept2("similar", "to"))
            lt = like_expr::type::similar;
        else
            fail();
        if (lt != like_expr::type::similar && (kw("any") || kw("all") || kw("some")) && at(tk::lparen, 1))
        {
            std::string op = lt == like_expr::type::like ? "~~" : "~~*";
            if (neg)
                op = "!" + op;
            return binary(std::move(left), std::move(op), qname{}, at0, l_like);
        }
        auto e = mk<like_expr>(at0);
        e->t = lt;
        e->negated = neg;
        e->arg = std::move(left);
        e->pattern = a_expr(l_escape + 1);
        if (accept("escape"))
            e->escape = a_expr(l_escape + 1);
        return e;
    }

    qname any_name()
    {
        qname q;
        q.loc = here();
        q.parts.push_back(col_id());
        while (at(tk::dot) && name_at(1, nm::label))
        {
            advance();
            q.parts.push_back(col_label());
        }
        return q;
    }

    bool starts_select(size_t ahead = 0) { return kw("select", ahead) || kw("values", ahead) || kw("with", ahead) || kw("table", ahead); }

    bool at_select_tail()
    {
        return kw("union") || kw("intersect") || kw("except") || kw("order") || kw("limit") || kw("offset") ||
               kw("fetch") || kw("for");
    }

    // After an opening parenthesis: a SELECT into `sel`, or a list of expressions; the closing one taken.
    void paren_contents(std::vector<expr_ptr>& items, select_ptr& sel, bool single)
    {
        full_expr g(*this);
        if (starts_select())
        {
            sel = select_no_parens();
            expect(tk::rparen);
            return;
        }
        expr_ptr e = a_expr();
        if (scalar_sublink(e) && at_select_tail())
        {
            sel = select_tail(std::move(static_cast<sublink_expr&>(*e).sub));
            expect(tk::rparen);
            return;
        }
        items.push_back(std::move(e));
        while (!single && accept(tk::comma))
            items.push_back(a_expr());
        expect(tk::rparen);
    }

    expr_ptr sublink(loc_t at0, sublink_expr::type t, select_ptr s)
    {
        auto e = mk<sublink_expr>(at0);
        e->t = t;
        e->sub = std::move(s);
        return e;
    }

    expr_ptr primary()
    {
        depth_guard g(*this);
        const ptok* t = peek();
        if (!t)
            fail();
        const loc_t at0 = t->off;
        switch (t->k)
        {
        case tk::number:
        {
            auto c = mk<constant>(at0);
            c->t = (t->sub & 1) ? constant::type::integer : constant::type::numeric;
            c->value = v();
            advance();
            return c;
        }
        case tk::string:
        {
            const uint8_t sk = t->sub;
            auto c = mk<constant>(at0);
            c->t = sk == str_bit || sk == str_hex ? constant::type::bit_string : constant::type::string;
            c->value = v();
            advance();
            if (sk != str_national)
                return c;
            auto cast = mk<cast_expr>(at0);
            cast->arg = std::move(c);
            cast->type.name = sys_name("bpchar", at0);
            cast->type.loc = at0;
            return cast;
        }
        case tk::param:
        {
            auto p = mk<param_ref>(at0);
            p->number = std::stoi(v());
            advance();
            return p;
        }
        case tk::lparen:
        {
            advance();
            std::vector<expr_ptr> items;
            select_ptr sel;
            paren_contents(items, sel, false);
            if (sel)
                return sublink(at0, sublink_expr::type::scalar, std::move(sel));
            if (items.size() == 1)
                return std::move(items[0]);
            auto r = mk<list_expr>(at0, expr_kind::row);
            r->items = std::move(items);
            return r;
        }
        case tk::word:
        case tk::ident:
            return word_primary();
        default:
            fail();
        }
    }

    expr_ptr value_function(loc_t at0, std::string name, bool precision)
    {
        advance();
        auto f = mk<func_call>(at0);
        f->name.parts.push_back(std::move(name));
        f->name.loc = at0;
        if (precision && accept(tk::lparen))
        {
            if (!at(tk::number) || !(m_k[m_p].sub & 1))
                fail();
            f->args.push_back(int_const(here(), v()));
            advance();
            expect(tk::rparen);
        }
        return f;
    }

    // A cast of the string at the current token to `t`, with INTERVAL's fields after it.
    expr_ptr typed_literal(loc_t at0, type_name t)
    {
        if (!at_sconst())
            fail();
        auto c = mk<cast_expr>(at0);
        c->arg = str_const(here(), v());
        advance();
        if (t.name.parts.size() == 2 && t.name.parts[1] == "interval" && t.name.parts[0] == "pg_catalog" &&
            t.interval_fields.empty() && t.mods.empty())
            interval_fields(t);
        c->type = std::move(t);
        return c;
    }

    expr_ptr word_primary()
    {
        const ptok& t = *peek();
        const loc_t at0 = t.off;
        if (t.k == tk::word && t.c != kw_class::none && t.c != kw_class::unreserved)
        {
            const std::string w = v();
            if (expr_ptr e = keyword_primary(w, t.c, at0))
                return e;
        }
        if (t.k == tk::word && keyword_type_at(0))
        {
            // A keyword type before a string or its own modifiers is a typed literal; alone, a column of that name.
            const bool literal = at(tk::string, 1) || at(tk::lparen, 1) || kw("precision", 1) || kw("varying", 1) ||
                                 kw("char", 1) || kw("character", 1) || ((kw("with", 1) || kw("without", 1)) && kw("time", 2));
            if (literal)
            {
                type_name ty;
                simple_type(ty);
                return typed_literal(at0, std::move(ty));
            }
        }
        // a name: a column, a function call, a typed literal
        std::vector<std::string> parts;
        const size_t first_tok = m_p;
        const kw_class first = t.k == tk::word ? t.c : kw_class::none;
        parts.push_back(v());
        advance();
        bool star = false;
        while (at(tk::dot))
        {
            if (at_op("*", 1))
            {
                m_p += 2;
                star = true;
                break;
            }
            if (!name_at(1, nm::label))
                break;
            advance();
            parts.push_back(col_label());
        }
        if (!star && at(tk::lparen))
        {
            if (parts.size() == 1 && first == kw_class::col_name)
                fail(at0, "syntax error at or near \"" + raw(first_tok) + "\"");
            qname q;
            q.parts = std::move(parts);
            q.loc = at0;
            return func_rest(at0, std::move(q));
        }
        if (!star && at_sconst())
        {
            type_name ty;
            ty.loc = at0;
            ty.name.parts = std::move(parts);
            ty.name.loc = at0;
            return typed_literal(at0, std::move(ty));
        }
        if (first == kw_class::type_func_name || first == kw_class::reserved)
            fail(at0, "syntax error at or near \"" + raw(first_tok) + "\"");
        auto c = mk<column_ref>(at0);
        c->fields = std::move(parts);
        if (star)
            c->fields.push_back("*");
        return c;
    }

    // The expressions a keyword begins; null where the keyword is an ordinary name here.
    expr_ptr keyword_primary(const std::string& w, kw_class c, loc_t at0)
    {
        if (c == kw_class::reserved)
        {
            if (w == "null" || w == "true" || w == "false")
            {
                advance();
                auto k = mk<constant>(at0);
                k->t = w == "null" ? constant::type::null : constant::type::boolean;
                k->value = w == "true" ? "t" : w == "false" ? "f" : "";
                return k;
            }
            if (w == "default")
            {
                advance();
                return mk<leaf_expr>(at0, expr_kind::default_);
            }
            if (w == "case")
                return case_();
            if (w == "cast")
            {
                advance();
                expect(tk::lparen);
                full_expr g(*this);
                auto e = mk<cast_expr>(at0);
                e->arg = a_expr();
                expect("as");
                e->type = type_();
                expect(tk::rparen);
                return e;
            }
            if (w == "array")
                return array_(at0);
            if (w == "current_date" || w == "current_role" || w == "current_user" || w == "session_user" ||
                w == "system_user" || w == "user" || w == "current_catalog")
                return value_function(at0, w, false);
            if (w == "current_time" || w == "current_timestamp" || w == "localtime" || w == "localtimestamp")
                return value_function(at0, w, true);
            fail();
        }
        if (c == kw_class::type_func_name)
        {
            if (w == "current_schema" && !at(tk::lparen, 1))
                return value_function(at0, w, false);
            if (w == "collation" && kw("for", 1))
            {
                m_p += 2;
                auto f = mk<func_call>(at0);
                f->name = sys_name("pg_collation_for", at0);
                f->args.push_back(expr_in_parens());
                return f;
            }
            return nullptr;
        }
        // col_name keywords with their own grammar, before a parenthesis
        if (!at(tk::lparen, 1))
            return nullptr;
        if (w == "exists")
        {
            advance();
            return sublink(at0, sublink_expr::type::exists, select_with_parens());
        }
        if (w == "row")
        {
            advance();
            advance();
            auto r = mk<list_expr>(at0, expr_kind::row);
            r->explicit_row = true;
            if (!at(tk::rparen))
                r->items = expr_list();
            expect(tk::rparen);
            return r;
        }
        if (w == "coalesce" || w == "greatest" || w == "least" || w == "nullif" || w == "grouping")
        {
            advance();
            advance();
            auto f = mk<func_call>(at0);
            f->name.parts.push_back(w);
            f->name.loc = at0;
            f->args = expr_list();
            if (w == "nullif" && f->args.size() != 2)
                fail(at0, "syntax error at or near \"nullif\"");
            expect(tk::rparen);
            return f;
        }
        if (w == "json_object" || w == "json_array")
        {
            advance();
            advance();
            full_expr g(*this);
            return json_constructor(at0, w == "json_object");
        }
        if (w == "extract" || w == "position" || w == "substring" || w == "trim" || w == "overlay" || w == "normalize")
        {
            advance();
            advance();
            full_expr g(*this);
            auto f = mk<func_call>(at0);
            f->name = sys_name(w, at0);
            special_args(w, *f);
            expect(tk::rparen);
            return f;
        }
        if (keyword_type_at(0))
            return nullptr;
        fail(at0, "syntax error at or near \"" + raw(m_p) + "\"");
    }

    // JSON_OBJECT(k VALUE v, ... [NULL|ABSENT ON NULL] [WITH|WITHOUT UNIQUE [KEYS]] [RETURNING t [FORMAT JSON]]) and
    // JSON_ARRAY(v, ...) as json(b)_build_object/_array: ABSENT ON NULL (JSON_ARRAY's default) and WITH UNIQUE KEYS are
    // the _absent and _unique variants, RETURNING other than json or jsonb a cast of the json result.
    expr_ptr json_constructor(loc_t at0, bool object)
    {
        const auto options = [&] { return at(tk::rparen) || kw("returning") || (kw("null") && kw("on", 1)) ||
                                          kw("absent") || kw("with") || kw("without"); };
        const auto formatted = [&](expr_ptr v) -> expr_ptr {
            if (!accept("format"))
                return v;
            expect("json");
            auto c = mk<cast_expr>(v->loc);
            c->type.name = sys_name("json", v->loc);
            c->arg = std::move(v);
            return c;
        };
        if (!object && (kw("select") || kw("values") || kw("with")))
            return json_array_query(at0, formatted);
        auto f = mk<func_call>(at0);
        while (!options())
        {
            expr_ptr k = a_expr();
            // json_object(text[]) and json_object(keys, values): a plain call, which Postgres' grammar keeps apart.
            if (object && f->args.empty() && !at_op(":") && !kw("value"))
            {
                f->args.push_back(std::move(k));
                while (accept(tk::comma))
                    f->args.push_back(a_expr());
                expect(tk::rparen);
                f->name = sys_name("json_object", at0);
                return f;
            }
            if (object)
            {
                if (!accept_op(":"))
                    expect("value");
                f->args.push_back(std::move(k));
                f->args.push_back(formatted(a_expr()));
            }
            else
                f->args.push_back(formatted(std::move(k)));
            if (!accept(tk::comma))
                break;
        }
        bool absent = !object, unique = false;
        if (accept("null"))
        {
            expect("on");
            expect("null");
            absent = false;
        }
        else if (accept("absent"))
        {
            expect("on");
            expect("null");
            absent = true;
        }
        if (object && accept("with"))
        {
            expect("unique");
            accept("keys");
            unique = true;
        }
        else if (object && accept("without"))
        {
            expect("unique");
            accept("keys");
        }
        type_name returning;
        if (accept("returning"))
        {
            returning = type_();
            if (accept("format"))
                expect("json");
        }
        expect(tk::rparen);
        const std::string t = returning.name.last();
        const bool binary = t == "jsonb";
        f->name = sys_name(std::string(binary ? "jsonb" : "json") + (object ? "_build_object" : "_build_array") +
                               (absent && !f->args.empty() ? "_absent" : "") + (unique ? "_unique" : ""),
                           at0);
        if (t.empty() || t == "json" || t == "jsonb")
            return f;
        auto c = mk<cast_expr>(at0);
        c->type = std::move(returning);
        c->arg = std::move(f);
        return c;
    }

    // JSON_ARRAY(query [FORMAT JSON] [RETURNING t]) as Postgres 19 transforms it: the aggregate of the query's one
    // column with its NULLs left out and '[]' for no rows, COALESCE((SELECT json_agg_strict(v) FROM (query) AS
    // json_array_query(v)), '[]'), cast to a RETURNING type other than json or jsonb.
    template <class Formatted>
    expr_ptr json_array_query(loc_t at0, const Formatted& formatted)
    {
        select_ptr q = select_no_parens();
        if (q->t == select_stmt::type::simple && q->targets.size() > 1)
            fail(at0, "subquery must return only one column");
        auto v = mk<column_ref>(at0);
        v->fields = {"json_array_query", "v"};
        expr_ptr arg = formatted(std::move(v));
        type_name returning;
        if (accept("returning"))
        {
            returning = type_();
            if (accept("format"))
                expect("json");
        }
        expect(tk::rparen);
        const std::string t = returning.name.last();
        auto empty = mk<cast_expr>(at0);
        empty->type.name = sys_name(t == "jsonb" ? "jsonb" : "json", at0);
        empty->arg = str_const(at0, "[]");
        auto agg = mk<func_call>(at0);
        agg->name = sys_name(t == "jsonb" ? "jsonb_agg_strict" : "json_agg_strict", at0);
        agg->args.push_back(std::move(arg));
        auto from = mk<subselect_ref>(at0);
        from->sub = std::move(q);
        from->alias.name = "json_array_query";
        from->alias.columns = {"v"};
        auto s = std::make_unique<select_stmt>();
        s->loc = at0;
        target tg;
        tg.loc = at0;
        tg.value = std::move(agg);
        s->targets.push_back(std::move(tg));
        s->from.push_back(std::move(from));
        auto f = mk<func_call>(at0);
        f->name.parts.push_back("coalesce");
        f->name.loc = at0;
        f->args.push_back(sublink(at0, sublink_expr::type::scalar, std::move(s)));
        f->args.push_back(std::move(empty));
        if (t.empty() || t == "json" || t == "jsonb")
            return f;
        auto c = mk<cast_expr>(at0);
        c->type = std::move(returning);
        c->arg = std::move(f);
        return c;
    }

    // The arguments of EXTRACT, POSITION, SUBSTRING, TRIM, OVERLAY and NORMALIZE, inside their parentheses.
    void special_args(const std::string& w, func_call& f)
    {
        if (w == "extract")
        {
            std::string field;
            if (at_sconst())
                field = sconst();
            else
                field = name(nm::non_reserved);
            f.args.push_back(str_const(f.loc, field));
            expect("from");
            f.args.push_back(a_expr());
            return;
        }
        if (w == "position")
        {
            expr_ptr needle = b_expr();
            expect("in");
            f.args.push_back(b_expr());
            f.args.push_back(std::move(needle));
            return;
        }
        if (w == "normalize")
        {
            f.args.push_back(a_expr());
            if (accept(tk::comma))
            {
                if (!(kw("nfc") || kw("nfd") || kw("nfkc") || kw("nfkd")))
                    fail();
                f.args.push_back(str_const(here(), v()));
                advance();
            }
            return;
        }
        if (w == "trim")
        {
            const char* fn = "btrim";
            if (accept("both"))
                fn = "btrim";
            else if (accept("leading"))
                fn = "ltrim";
            else if (accept("trailing"))
                fn = "rtrim";
            f.name.parts[1] = fn;
            if (accept("from"))
            {
                f.args = expr_list();
                return;
            }
            expr_ptr first = a_expr();
            if (accept("from"))
            {
                f.args = expr_list();
                f.args.push_back(std::move(first));
                return;
            }
            f.args.push_back(std::move(first));
            while (accept(tk::comma))
                f.args.push_back(a_expr());
            return;
        }
        if (w == "substring" && at(tk::rparen))
        {
            f.name.parts.erase(f.name.parts.begin());
            return;
        }
        expr_ptr first = a_expr();
        if (w == "substring")
        {
            f.args.push_back(std::move(first));
            if (accept("from"))
            {
                f.args.push_back(a_expr());
                if (accept("for"))
                    f.args.push_back(a_expr());
            }
            else if (accept("for"))
            {
                expr_ptr len = a_expr();
                f.args.push_back(accept("from") ? a_expr() : int_const(f.loc, "1"));
                f.args.push_back(std::move(len));
            }
            else if (accept("similar"))
            {
                f.args.push_back(a_expr());
                expect("escape");
                f.args.push_back(a_expr());
            }
            else
            {
                f.name.parts.erase(f.name.parts.begin());
                while (accept(tk::comma))
                    f.args.push_back(a_expr());
            }
            return;
        }
        // overlay
        f.args.push_back(std::move(first));
        if (accept("placing"))
        {
            f.args.push_back(a_expr());
            expect("from");
            f.args.push_back(a_expr());
            if (accept("for"))
                f.args.push_back(a_expr());
        }
        else
        {
            f.name.parts.erase(f.name.parts.begin());
            while (accept(tk::comma))
                f.args.push_back(a_expr());
        }
    }

    expr_ptr case_()
    {
        const loc_t at0 = here();
        advance();
        full_expr g(*this);
        auto c = mk<case_expr>(at0);
        if (!kw("when"))
            c->arg = a_expr();
        if (!kw("when"))
            fail();
        while (accept("when"))
        {
            expr_ptr cond = a_expr();
            expect("then");
            c->whens.emplace_back(std::move(cond), a_expr());
        }
        if (accept("else"))
            c->otherwise = a_expr();
        expect("end");
        return c;
    }

    // ARRAY[...] with nested brackets, or ARRAY(SELECT ...).
    expr_ptr array_(loc_t at0)
    {
        advance();
        if (at(tk::lparen))
            return sublink(at0, sublink_expr::type::array, select_with_parens());
        if (!at(tk::lbracket))
            fail();
        return array_brackets(at0);
    }

    expr_ptr array_brackets(loc_t at0)
    {
        depth_guard d(*this);
        expect(tk::lbracket);
        full_expr g(*this);
        auto a = mk<list_expr>(at0, expr_kind::array);
        if (at(tk::lbracket))
        {
            do
                a->items.push_back(array_brackets(here()));
            while (accept(tk::comma));
        }
        else if (!at(tk::rbracket))
            a->items = expr_list();
        expect(tk::rbracket);
        return a;
    }

    // A function's parentheses and what may follow them: WITHIN GROUP, FILTER, OVER, or a string for a typed literal.
    expr_ptr func_rest(loc_t at0, qname name)
    {
        auto f = mk<func_call>(at0);
        f->name = std::move(name);
        expect(tk::lparen);
        {
            full_expr g(*this);
            if (accept_op("*"))
                f->agg_star = true;
            else if (!at(tk::rparen))
            {
                if (accept("distinct"))
                    f->agg_distinct = true;
                else
                    accept("all");
                do
                {
                    if (f->variadic)
                        fail();
                    if (accept("variadic"))
                        f->variadic = true;
                    std::string arg;
                    if (name_at(0, nm::type_func) && (at_op("=>", 1) || at_op(":=", 1)))
                    {
                        arg = v();
                        m_p += 2;
                    }
                    else if (std::any_of(f->arg_names.begin(), f->arg_names.end(), [](const std::string& s) { return !s.empty(); }))
                        fail(here(), "positional argument cannot follow named argument");
                    f->arg_names.push_back(std::move(arg));
                    f->args.push_back(a_expr());
                } while (accept(tk::comma));
                if (accept2("order", "by"))
                    sort_list(f->agg_order);
            }
            expect(tk::rparen);
        }
        if (std::all_of(f->arg_names.begin(), f->arg_names.end(), [](const std::string& s) { return s.empty(); }))
            f->arg_names.clear();
        if (kw("within") && kw("group", 1))
        {
            m_p += 2;
            expect(tk::lparen);
            expect("order");
            expect("by");
            if (!f->agg_order.empty())
                fail(here(), "cannot use multiple ORDER BY clauses with WITHIN GROUP");
            if (f->agg_distinct)
                fail(here(), "cannot use DISTINCT with WITHIN GROUP");
            sort_list(f->agg_order);
            f->within_group = true;
            expect(tk::rparen);
        }
        if (kw("filter") && at(tk::lparen, 1))
        {
            m_p += 2;
            expect("where");
            full_expr g(*this);
            f->filter = a_expr();
            expect(tk::rparen);
        }
        if ((kw("ignore") || kw("respect")) && kw("nulls", 1))
        {
            f->null_treatment = kw("ignore") ? func_call::nulls::ignore : func_call::nulls::respect;
            m_p += 2;
        }
        if (kw("over"))
        {
            advance();
            f->over = std::make_unique<window_def>();
            if (at(tk::lparen))
                window_spec(*f->over);
            else
                f->over->ref = col_id();
        }
        if (at_sconst() && !f->agg_star && !f->agg_distinct && !f->variadic && f->agg_order.empty() &&
            f->arg_names.empty() && !f->filter && !f->over && f->null_treatment == func_call::nulls::unsaid &&
            !f->args.empty())
        {
            type_name ty;
            ty.loc = at0;
            ty.name = std::move(f->name);
            ty.mods = std::move(f->args);
            return typed_literal(at0, std::move(ty));
        }
        return f;
    }

    void sort_list(std::vector<sort_by>& out)
    {
        full_expr g(*this);
        do
        {
            sort_by s;
            s.e = a_expr();
            if (accept("asc"))
                s.d = sort_by::dir::asc;
            else if (accept("desc"))
                s.d = sort_by::dir::desc;
            else if (kw("using"))
            {
                advance();
                s.d = sort_by::dir::using_;
                if (kw("operator") && at(tk::lparen, 1))
                {
                    qname schema;
                    qualified_op(s.using_op, schema);
                    for (auto it = schema.parts.rbegin(); it != schema.parts.rend(); ++it)
                        s.using_op = *it + "." + s.using_op;
                }
                else
                {
                    const ptok* t = peek();
                    if (!t || t->k != tk::op || t->sub != op_ok || v() == ":" || v() == ":=")
                        fail();
                    s.using_op = v();
                    advance();
                }
            }
            nulls_order(s.n);
            out.push_back(std::move(s));
        } while (accept(tk::comma));
    }

    void nulls_order(sort_by::nulls& n)
    {
        if (kw("nulls") && (kw("first", 1) || kw("last", 1)))
        {
            n = kw("first", 1) ? sort_by::nulls::first : sort_by::nulls::last;
            m_p += 2;
        }
    }

    void frame_bound_(frame_bound& b)
    {
        if (accept("unbounded"))
        {
            if (accept("preceding"))
                b.t = frame_bound::type::unbounded_preceding;
            else
            {
                expect("following");
                b.t = frame_bound::type::unbounded_following;
            }
            return;
        }
        if (accept2("current", "row"))
        {
            b.t = frame_bound::type::current_row;
            return;
        }
        b.offset = a_expr();
        if (accept("preceding"))
            b.t = frame_bound::type::preceding;
        else
        {
            expect("following");
            b.t = frame_bound::type::following;
        }
    }

    // ( [name] [PARTITION BY ...] [ORDER BY ...] [frame] )
    void window_spec(window_def& w)
    {
        expect(tk::lparen);
        full_expr g(*this);
        if (name_at(0, nm::col_id) && !kw("partition") && !kw("order") && !kw("range") && !kw("rows") && !kw("groups"))
            w.ref = col_id();
        if (accept2("partition", "by"))
            w.partition = expr_list();
        if (accept2("order", "by"))
            sort_list(w.order);
        if (kw("range") || kw("rows") || kw("groups"))
        {
            const loc_t at0 = here();
            w.mode = kw("range") ? window_def::frame::range : kw("rows") ? window_def::frame::rows : window_def::frame::groups;
            advance();
            if (accept("between"))
            {
                frame_bound_(w.start);
                expect("and");
                frame_bound_(w.end);
                w.has_end = true;
            }
            else
                frame_bound_(w.start);
            if (w.start.t == frame_bound::type::unbounded_following)
                fail(at0, "frame start cannot be UNBOUNDED FOLLOWING");
            if (w.has_end && w.end.t == frame_bound::type::unbounded_preceding)
                fail(at0, "frame end cannot be UNBOUNDED PRECEDING");
            if (!w.has_end && w.start.t == frame_bound::type::following)
                fail(at0, "frame starting from following row cannot end with current row");
            if (accept("exclude"))
            {
                if (accept2("current", "row"))
                    w.excl = window_def::exclude::current_row;
                else if (accept("group"))
                    w.excl = window_def::exclude::group;
                else if (accept("ties"))
                    w.excl = window_def::exclude::ties;
                else if (accept2("no", "others"))
                    w.excl = window_def::exclude::no_others;
                else
                    fail();
            }
        }
        expect(tk::rparen);
    }

    // ── SELECT ───────────────────────────────────────────────────────────────

    select_ptr select_with_parens()
    {
        expect(tk::lparen);
        full_expr g(*this);
        select_ptr s = select_no_parens();
        expect(tk::rparen);
        return s;
    }

    // [WITH ...] a set expression with its ORDER BY, LIMIT, OFFSET, FETCH and locking clauses.
    select_ptr select_no_parens(std::unique_ptr<with_clause> w = nullptr)
    {
        depth_guard g(*this);
        const loc_t at0 = here();
        if (!w && kw("with"))
            w = with_clause_();
        select_ptr s = set_continue(select_primary(), 0);
        tail_clauses(*s);
        if (w)
        {
            if (s->with)
                fail(at0, "multiple WITH clauses not allowed");
            s->with = std::move(w);
        }
        return s;
    }

    select_ptr select_tail(select_ptr s)
    {
        s = set_continue(std::move(s), 0);
        tail_clauses(*s);
        return s;
    }

    // UNION and EXCEPT bind looser than INTERSECT, all of them to the left.
    select_ptr set_continue(select_ptr left, int min)
    {
        int links = 0;
        for (;;)
        {
            const int l = kw("union") || kw("except") ? 1 : kw("intersect") ? 2 : 0;
            if (!l || l < min)
                return left;
            chain_link(links);
            auto s = std::make_unique<select_stmt>();
            s->loc = here();
            s->t = select_stmt::type::set_op;
            s->op = kw("union") ? select_stmt::set_op::union_ : kw("except") ? select_stmt::set_op::except
                                                                               : select_stmt::set_op::intersect;
            advance();
            if (accept("all"))
                s->set_all = true;
            else
                accept("distinct");
            s->left = std::move(left);
            s->right = set_continue(select_primary(), l + 1);
            left = std::move(s);
        }
    }

    select_ptr select_primary()
    {
        depth_guard g(*this);
        if (at(tk::lparen))
            return select_with_parens();
        if (kw("select"))
            return simple_select();
        if (kw("values"))
            return values_();
        if (kw("table"))
        {
            auto s = std::make_unique<select_stmt>();
            s->loc = here();
            advance();
            target star;
            star.loc = here();
            auto c = mk<column_ref>(star.loc);
            c->fields.push_back("*");
            star.value = std::move(c);
            s->targets.push_back(std::move(star));
            s->from.push_back(relation_expr());
            return s;
        }
        fail();
    }

    select_ptr values_()
    {
        auto s = std::make_unique<select_stmt>();
        s->loc = here();
        s->t = select_stmt::type::values;
        advance();
        do
        {
            const loc_t row = here();
            expect(tk::lparen);
            s->values.push_back(expr_list());
            expect(tk::rparen);
            if (s->values.back().size() != s->values.front().size())
                fail(s->values.back().empty() ? row : s->values.back()[0]->loc, "VALUES lists must all be the same length");
        } while (accept(tk::comma));
        return s;
    }

    bool target_end()
    {
        const ptok* t = peek();
        if (!t || t->k == tk::semicolon || t->k == tk::rparen)
            return true;
        static constexpr std::string_view words[] = {"into", "from", "where", "group", "having", "window",
                                                     "union", "intersect", "except", "order", "limit", "offset",
                                                     "fetch", "for", "on", "with", "returning"};
        return t->k == tk::word && std::find(std::begin(words), std::end(words), v()) != std::end(words);
    }

    void target_list(std::vector<target>& out)
    {
        full_expr g(*this);
        do
        {
            target t;
            t.loc = here();
            if (at_op("*"))
            {
                advance();
                auto c = mk<column_ref>(t.loc);
                c->fields.push_back("*");
                t.value = std::move(c);
            }
            else
            {
                m_label_ok = true;
                t.value = a_expr();
                m_label_ok = false;
                if (accept("as"))
                    t.alias = col_label();
                // FORMAT before JSON is no label, as Postgres' lexer makes it FORMAT_LA.
                else if (at(tk::ident) || (at(tk::word) && bare_label(v()) && !(kw("format") && kw("json", 1))))
                    t.alias = m_v[m_p++];
            }
            out.push_back(std::move(t));
        } while (accept(tk::comma));
    }

    bool target_end_at(size_t ahead)
    {
        const size_t keep = m_p;
        m_p += ahead;
        const bool e = target_end();
        m_p = keep;
        return e;
    }

    select_ptr simple_select()
    {
        auto s = std::make_unique<select_stmt>();
        s->loc = here();
        advance();
        if (accept("all"))
            s->dist = select_stmt::distinct::all;
        else if (accept("distinct"))
        {
            s->dist = select_stmt::distinct::distinct;
            if (accept("on"))
            {
                s->dist = select_stmt::distinct::on;
                expect(tk::lparen);
                s->distinct_on = expr_list();
                expect(tk::rparen);
            }
        }
        if (!target_end())
            target_list(s->targets);
        else if (s->dist != select_stmt::distinct::none && s->dist != select_stmt::distinct::all)
            fail();
        if (kw("into"))
        {
            if (m_nest > 0 || !m_top_select)
            {
                size_t k = 1;
                while (kw("temporary", k) || kw("temp", k) || kw("local", k) || kw("global", k) || kw("unlogged", k) ||
                       kw("table", k))
                    ++k;
                fail(peek(k) ? m_k[m_p + k].off : static_cast<loc_t>(m_t.size()), "SELECT ... INTO is not allowed here");
            }
            advance();
            if (accept("temporary") || accept("temp"))
                s->into_temp = true;
            else if ((kw("local") || kw("global")) && (kw("temporary", 1) || kw("temp", 1)))
            {
                m_p += 2;
                s->into_temp = true;
            }
            else if (accept("unlogged"))
                s->into_unlogged = true;
            accept("table");
            s->into = std::make_unique<qname>(qualified_name());
        }
        if (accept("from"))
            from_list(s->from);
        if (accept("where"))
        {
            full_expr g(*this);
            s->where = a_expr();
        }
        if (accept2("group", "by"))
        {
            if (accept("distinct"))
                s->group_distinct = true;
            else
                accept("all");
            full_expr g(*this);
            do
                s->group_by.push_back(grouping_item());
            while (accept(tk::comma));
        }
        if (accept("having"))
        {
            full_expr g(*this);
            s->having = a_expr();
        }
        if (accept("window"))
        {
            do
            {
                window_def w;
                w.name = col_id();
                expect("as");
                window_spec(w);
                s->windows.push_back(std::move(w));
            } while (accept(tk::comma));
        }
        return s;
    }

    grouping grouping_item()
    {
        depth_guard d(*this);
        grouping g;
        if (at(tk::lparen) && at(tk::rparen, 1))
        {
            m_p += 2;
            g.t = grouping::type::empty;
            return g;
        }
        if ((kw("rollup") || kw("cube")) && at(tk::lparen, 1))
        {
            g.t = kw("rollup") ? grouping::type::rollup : grouping::type::cube;
            m_p += 2;
            for (auto& e : expr_list())
            {
                grouping x;
                x.e = std::move(e);
                g.items.push_back(std::move(x));
            }
            expect(tk::rparen);
            return g;
        }
        if (kw("grouping") && kw("sets", 1) && at(tk::lparen, 2))
        {
            g.t = grouping::type::sets;
            m_p += 3;
            do
                g.items.push_back(grouping_item());
            while (accept(tk::comma));
            expect(tk::rparen);
            return g;
        }
        g.e = a_expr();
        return g;
    }

    void tail_clauses(select_stmt& s)
    {
        if (kw("order") && kw("by", 1))
        {
            if (!s.order_by.empty())
                fail(peek(2) ? m_k[m_p + 2].off : static_cast<loc_t>(m_t.size()), "multiple ORDER BY clauses not allowed");
            m_p += 2;
            sort_list(s.order_by);
        }
        bool limit = s.limit != nullptr, offset = s.offset != nullptr;
        loc_t ties = 0, skip = 0;
        for (;;)
        {
            const loc_t at0 = here();
            if (accept("limit"))
            {
                if (limit)
                    fail(at0, "multiple LIMIT clauses not allowed");
                limit = true;
                full_expr g(*this);
                if (accept("all"))
                    s.limit = mk<constant>(at0);
                else
                    s.limit = a_expr();
                if (at(tk::comma))
                    fail(at0, "LIMIT #,# syntax is not supported");
            }
            else if (accept("offset"))
            {
                if (offset)
                    fail(at0, "multiple OFFSET clauses not allowed");
                offset = true;
                full_expr g(*this);
                s.offset = a_expr();
                if (!accept("row"))
                    accept("rows");
            }
            else if (accept("fetch"))
            {
                if (limit)
                    fail(at0, "multiple LIMIT clauses not allowed");
                limit = true;
                if (!accept("first"))
                    expect("next");
                full_expr g(*this);
                if (kw("row") || kw("rows"))
                    s.limit = int_const(here(), "1");
                else
                    s.limit = a_expr(l_unary);
                if (!accept("row"))
                    expect("rows");
                if (!accept("only"))
                {
                    ties = here();
                    expect("with");
                    expect("ties");
                    s.fetch_with_ties = true;
                }
            }
            else if (kw("for") && kw("read", 1) && kw("only", 2))
                m_p += 3;
            else if (kw("for") && (kw("update", 1) || kw("no", 1) || kw("share", 1) || kw("key", 1)))
            {
                advance();
                locking l;
                if (accept("update"))
                    l.s = locking::strength::update;
                else if (accept("share"))
                    l.s = locking::strength::share;
                else if (accept("no"))
                {
                    expect("key");
                    expect("update");
                    l.s = locking::strength::no_key_update;
                }
                else
                {
                    expect("key");
                    expect("share");
                    l.s = locking::strength::key_share;
                }
                if (accept("of"))
                    l.of = qualified_list();
                if (accept("nowait"))
                    l.w = locking::wait::nowait;
                else if (kw("skip") && kw("locked", 1))
                {
                    skip = here();
                    m_p += 2;
                    l.w = locking::wait::skip_locked;
                }
                s.locks.push_back(std::move(l));
            }
            else
                break;
        }
        if (ties && s.order_by.empty())
            fail(ties, "WITH TIES cannot be specified without ORDER BY clause");
        if (s.fetch_with_ties && skip)
            fail(skip, "SKIP LOCKED and WITH TIES options cannot be used together");
    }

    std::unique_ptr<with_clause> with_clause_()
    {
        auto w = std::make_unique<with_clause>();
        expect("with");
        w->recursive = accept("recursive");
        do
        {
            cte c;
            c.loc = here();
            c.name = col_id();
            if (at(tk::lparen))
                c.columns = paren_names();
            expect("as");
            if (accept("materialized"))
                c.materialized = cte::mat::yes;
            else if (accept2("not", "materialized"))
                c.materialized = cte::mat::no;
            expect(tk::lparen);
            {
                full_expr g(*this);
                nest_guard n(*this);
                c.query = preparable();
            }
            expect(tk::rparen);
            if (kw("search"))
            {
                auto sc = std::make_unique<cte_search>();
                sc->loc = here();
                expect("search");
                if (accept("breadth"))
                    sc->breadth = true;
                else
                    expect("depth");
                expect("first");
                expect("by");
                sc->by = name_list();
                expect("set");
                sc->set = col_id();
                c.search = std::move(sc);
            }
            if (kw("cycle"))
            {
                auto cy = std::make_unique<cte_cycle>();
                cy->loc = here();
                expect("cycle");
                cy->cols = name_list();
                expect("set");
                cy->mark = col_id();
                if (accept("to"))
                {
                    cy->to = b_expr();
                    expect("default");
                    cy->dflt = b_expr();
                }
                expect("using");
                cy->path = col_id();
                c.cycle = std::move(cy);
            }
            w->ctes.push_back(std::move(c));
        } while (accept(tk::comma));
        return w;
    }

    // ── FROM ─────────────────────────────────────────────────────────────────

    void from_list(std::vector<from_ptr>& out)
    {
        full_expr g(*this);
        nest_guard n(*this);
        do
            out.push_back(table_ref_());
        while (accept(tk::comma));
    }

    bool at_join()
    {
        return kw("join") || kw("cross") || kw("natural") || kw("inner") || kw("left") || kw("right") || kw("full");
    }

    from_ptr table_ref_() { return joins(from_primary()); }

    from_ptr joins(from_ptr left)
    {
        depth_guard d(*this);
        while (at_join())
        {
            auto j = mk<join_ref>(here());
            if (accept("cross"))
            {
                expect("join");
                j->t = join_ref::type::cross;
                j->left = std::move(left);
                j->right = from_primary();
                left = std::move(j);
                continue;
            }
            j->natural = accept("natural");
            if (accept("left"))
                j->t = join_ref::type::left, accept("outer");
            else if (accept("right"))
                j->t = join_ref::type::right, accept("outer");
            else if (accept("full"))
                j->t = join_ref::type::full, accept("outer");
            else
                accept("inner");
            expect("join");
            j->left = std::move(left);
            j->right = from_primary();
            if (!j->natural)
            {
                if (!kw("on") && !kw("using") && at_join())
                    j->right = joins(std::move(j->right));
                if (accept("on"))
                    j->on = a_expr();
                else if (accept("using"))
                {
                    j->using_cols = paren_names();
                    if (accept("as"))
                        j->using_alias = col_id();
                }
                else
                    fail();
            }
            left = std::move(j);
        }
        return left;
    }

    // [ONLY] name [*], ONLY (name), with an alias and TABLESAMPLE.
    from_ptr relation_expr()
    {
        auto t = mk<table_ref>(here());
        if (accept("only"))
        {
            t->only = true;
            if (accept(tk::lparen))
            {
                t->name = qualified_name();
                expect(tk::rparen);
                return t;
            }
        }
        t->name = qualified_name();
        accept_op("*");
        return t;
    }

    void alias_(alias_clause& a, function_ref* fn)
    {
        const bool as = accept("as");
        if (as && fn && at(tk::lparen))
        {
            coldefs(a, fn);
            return;
        }
        if (!as && !name_at(0, nm::col_id))
            return;
        a.name = col_id();
        if (at(tk::lparen))
            coldefs(a, fn);
    }

    // ( a, b ) or, after a function, ( a int, b text ).
    void coldefs(alias_clause& a, function_ref* fn)
    {
        expect(tk::lparen);
        bool typed = false, plain = false;
        do
        {
            std::string n = col_id();
            if (fn && !at(tk::comma) && !at(tk::rparen))
            {
                typed = true;
                type_name t = type_();
                fn->column_types.emplace_back(std::move(n), std::move(t));
            }
            else
            {
                plain = true;
                a.columns.push_back(std::move(n));
            }
        } while (accept(tk::comma));
        if (typed && plain)
            fail(here(), "a column definition list must give every column a type");
        expect(tk::rparen);
    }

    // Whether the name at the current token is called: name [. name]... (
    bool at_function()
    {
        size_t i = 0;
        static constexpr std::string_view special[] = {"cast", "current_date", "current_time", "current_timestamp",
                                                       "localtime", "localtimestamp", "current_role", "current_user",
                                                       "session_user", "system_user", "user", "current_catalog",
                                                       "current_schema"};
        if (at(tk::word) && std::find(std::begin(special), std::end(special), v()) != std::end(special))
            return true;
        if (kw("collation") && kw("for", 1))
            return true;
        if (!name_at(i, nm::type_func) && !(peek() && peek()->k == tk::word && peek()->c == kw_class::col_name))
            return false;
        while (at(tk::dot, i + 1) && name_at(i + 2, nm::label))
            i += 2;
        return at(tk::lparen, i + 1);
    }

    from_ptr from_primary()
    {
        depth_guard d(*this);
        const loc_t at0 = here();
        const bool lateral = accept("lateral");
        if (at(tk::lparen))
        {
            from_ptr r;
            if (starts_select(1))
            {
                auto s = mk<subselect_ref>(at0);
                s->sub = select_with_parens();
                r = std::move(s);
            }
            else
            {
                advance();
                full_expr g(*this);
                from_ptr inner = table_ref_();
                if (inner->kind == from_kind::subselect && !inner->alias.present() && at_select_tail())
                {
                    auto& sub = static_cast<subselect_ref&>(*inner);
                    sub.sub = select_tail(std::move(sub.sub));
                }
                const loc_t close = here();
                expect(tk::rparen);
                if (inner->kind == from_kind::subselect && !inner->alias.present())
                    r = std::move(inner);
                else if (inner->kind == from_kind::join && !inner->alias.present())
                {
                    r = std::move(inner);
                    alias_(r->alias, nullptr);
                    return r;
                }
                else
                    fail(close, "syntax error at or near \")\"");
            }
            alias_(r->alias, nullptr);
            r->lateral = lateral;
            return r;
        }
        if (kw("rows") && kw("from", 1) && at(tk::lparen, 2))
        {
            m_p += 3;
            auto f = mk<function_ref>(at0);
            f->rows_from = true;
            f->lateral = lateral;
            bool defs = false;
            do
            {
                f->funcs.push_back(primary());
                f->func_column_types.emplace_back();
                if (accept("as"))
                {
                    defs = true;
                    expect(tk::lparen);
                    do
                    {
                        std::string n = col_id();
                        f->func_column_types.back().emplace_back(std::move(n), type_());
                    } while (accept(tk::comma));
                    expect(tk::rparen);
                }
            } while (accept(tk::comma));
            if (!defs)
                f->func_column_types.clear();
            expect(tk::rparen);
            split_unnest(*f);
            function_tail(*f);
            return f;
        }
        if (!lateral && kw("only"))
        {
            from_ptr t = relation_expr();
            alias_(t->alias, nullptr);
            tablesample(static_cast<table_ref&>(*t));
            return t;
        }
        if (at_function())
        {
            auto f = mk<function_ref>(at0);
            f->lateral = lateral;
            f->funcs.push_back(primary());
            split_unnest(*f);
            function_tail(*f);
            return f;
        }
        if (lateral)
            fail();
        from_ptr t = relation_expr();
        alias_(t->alias, nullptr);
        tablesample(static_cast<table_ref&>(*t));
        return t;
    }

    // unnest(a, b) in FROM reads as ROWS FROM (unnest(a), unnest(b)), as Postgres' transformRangeFunction has it.
    void split_unnest(function_ref& f)
    {
        std::vector<expr_ptr> out;
        for (expr_ptr& x : f.funcs)
        {
            auto* c = x->kind == expr_kind::func ? static_cast<func_call*>(x.get()) : nullptr;
            const bool multi = c && c->args.size() > 1 && c->name.last() == "unnest" &&
                               (c->name.parts.size() == 1 ||
                                (c->name.parts.size() == 2 && c->name.parts[0] == "pg_catalog")) &&
                               c->agg_order.empty() && !c->filter && !c->over && !c->agg_star && !c->agg_distinct &&
                               !c->variadic && !c->within_group &&
                               std::all_of(c->arg_names.begin(), c->arg_names.end(),
                                           [](const std::string& n) { return n.empty(); });
            if (!multi)
            {
                out.push_back(std::move(x));
                continue;
            }
            if (f.rows_from)
                fail(c->loc, "multi-argument UNNEST() is not allowed in ROWS FROM()");
            for (expr_ptr& a : c->args)
            {
                auto u = mk<func_call>(c->loc);
                u->name = c->name;
                u->args.push_back(std::move(a));
                out.push_back(std::move(u));
            }
        }
        f.funcs = std::move(out);
    }

    void function_tail(function_ref& f)
    {
        if (kw("with") && kw("ordinality", 1))
        {
            m_p += 2;
            f.ordinality = true;
        }
        alias_(f.alias, &f);
    }

    void tablesample(table_ref& t)
    {
        if (!accept("tablesample"))
            return;
        t.sample_method.loc = here();
        t.sample_method.parts.push_back(name(nm::type_func));
        while (at(tk::dot) && name_at(1, nm::label))
        {
            advance();
            t.sample_method.parts.push_back(col_label());
        }
        expect(tk::lparen);
        t.sample_args = expr_list();
        expect(tk::rparen);
        if (accept("repeatable"))
            t.sample_seed = expr_in_parens();
    }

    // ── DML ──────────────────────────────────────────────────────────────────

    // What WITH, EXPLAIN, PREPARE and COPY take: a SELECT, INSERT, UPDATE or DELETE, after an optional WITH.
    statement_ptr preparable()
    {
        depth_guard d(*this);
        const loc_t at0 = here();
        std::unique_ptr<with_clause> w;
        if (kw("with"))
            w = with_clause_();
        if (kw("insert"))
        {
            m_top_select = false;
            return insert_(std::move(w));
        }
        if (kw("update"))
            return update_(std::move(w));
        if (kw("delete"))
            return delete_(std::move(w));
        if (!w && !starts_select() && !at(tk::lparen))
            fail();
        auto s = mk<select_statement>(at0);
        s->select = select_no_parens(std::move(w));
        return s;
    }

    void returning(returning_list& r)
    {
        if (!accept("returning"))
            return;
        if (kw("with") && at(tk::lparen, 1))
        {
            m_p += 2;
            do
            {
                const bool old = kw("old");
                if (!old && !kw("new"))
                    fail();
                const loc_t at0 = here();
                advance();
                expect("as");
                std::string& a = old ? r.old_alias : r.new_alias;
                if (!a.empty())
                    fail(at0, old ? "OLD cannot be specified multiple times" : "NEW cannot be specified multiple times");
                a = col_id();
            } while (accept(tk::comma));
            expect(tk::rparen);
        }
        target_list(r.targets);
    }

    // A column with its indirection: a.b[1], as INSERT's column list and UPDATE's SET name them.
    std::string set_target(std::vector<expr_ptr>& ind)
    {
        std::string c = col_id();
        for (;;)
        {
            if (at(tk::dot) && name_at(1, nm::label))
            {
                const loc_t at0 = here();
                advance();
                ind.push_back(str_const(at0, col_label()));
            }
            else if (at(tk::lbracket))
            {
                const loc_t at0 = here();
                advance();
                full_expr g(*this);
                auto s = mk<subscript_expr>(at0);
                if (!at_op(":"))
                    s->lower = a_expr();
                if (accept_op(":"))
                {
                    s->slice = true;
                    if (!at(tk::rbracket))
                        s->upper = a_expr();
                }
                expect(tk::rbracket);
                ind.push_back(std::move(s));
            }
            else
                return c;
        }
    }

    void set_clauses(std::vector<set_clause>& out)
    {
        full_expr g(*this);
        do
        {
            set_clause c;
            c.loc = here();
            if (accept(tk::lparen))
            {
                do
                {
                    c.indirection.emplace_back();
                    c.columns.push_back(set_target(c.indirection.back()));
                } while (accept(tk::comma));
                expect(tk::rparen);
            }
            else
            {
                c.indirection.emplace_back();
                c.columns.push_back(set_target(c.indirection.back()));
            }
            if (!accept_op("="))
                fail();
            c.value = a_expr();
            out.push_back(std::move(c));
        } while (accept(tk::comma));
    }

    void index_elem_(index_elem& e)
    {
        full_expr g(*this);
        e.loc = here();
        if (at(tk::lparen))
            e.e = expr_in_parens();
        else if (at_function())
            e.e = primary();
        else
            e.column = col_id();
        if (accept("collate"))
            e.collation = any_name();
        if (name_at(0, nm::col_id) && !(kw("nulls") && (kw("first", 1) || kw("last", 1))))
        {
            e.opclass = any_name();
            if (at(tk::lparen))
                e.opclass_options = reloptions();
        }
        if (accept("asc"))
            e.d = sort_by::dir::asc;
        else if (accept("desc"))
            e.d = sort_by::dir::desc;
        nulls_order(e.n);
    }

    std::vector<index_elem> index_elems()
    {
        expect(tk::lparen);
        std::vector<index_elem> out;
        do
        {
            out.emplace_back();
            index_elem_(out.back());
        } while (accept(tk::comma));
        expect(tk::rparen);
        return out;
    }

    statement_ptr insert_(std::unique_ptr<with_clause> w)
    {
        auto s = mk<insert_statement>(here());
        s->with = std::move(w);
        expect("insert");
        expect("into");
        s->table = qualified_name();
        if (accept("as"))
            s->alias = col_id();
        if (at(tk::lparen) && !starts_select(1) && !at(tk::lparen, 1))
        {
            advance();
            do
            {
                s->column_indirection.emplace_back();
                s->column_locs.push_back(here());
                s->columns.push_back(set_target(s->column_indirection.back()));
            } while (accept(tk::comma));
            expect(tk::rparen);
            if (std::all_of(s->column_indirection.begin(), s->column_indirection.end(),
                            [](const std::vector<expr_ptr>& v) { return v.empty(); }))
                s->column_indirection.clear();
        }
        if (accept("overriding"))
        {
            if (accept("system"))
                s->over = insert_statement::overriding::system;
            else
            {
                expect("user");
                s->over = insert_statement::overriding::user;
            }
            expect("value");
        }
        if (accept2("default", "values"))
            s->default_values = true;
        else
            s->source = select_no_parens();
        if (kw("on") && kw("conflict", 1))
        {
            const loc_t clause = here();
            m_p += 2;
            s->conflict = std::make_unique<on_conflict>();
            on_conflict& c = *s->conflict;
            c.loc = clause;
            if (at(tk::lparen))
            {
                c.target = index_elems();
                if (accept("where"))
                {
                    full_expr g(*this);
                    c.target_where = a_expr();
                }
            }
            else if (accept2("on", "constraint"))
                c.constraint = col_id();
            expect("do");
            if (accept("nothing"))
                c.do_update = false;
            else if (accept("select"))
            {
                c.do_select = true;
                if (accept("for"))
                {
                    if (accept("update"))
                        c.lock = locking::strength::update;
                    else if (accept("share"))
                        c.lock = locking::strength::share;
                    else if (accept("no"))
                    {
                        expect("key");
                        expect("update");
                        c.lock = locking::strength::no_key_update;
                    }
                    else
                    {
                        expect("key");
                        expect("share");
                        c.lock = locking::strength::key_share;
                    }
                }
                if (accept("where"))
                {
                    full_expr g(*this);
                    c.where = a_expr();
                }
            }
            else
            {
                // DO UPDATE without a target is refused by the binder: MySQL's front binds it as ON DUPLICATE KEY.
                expect("update");
                expect("set");
                c.do_update = true;
                set_clauses(c.set);
                if (accept("where"))
                {
                    full_expr g(*this);
                    c.where = a_expr();
                }
            }
        }
        returning(s->returning);
        return s;
    }

    // An alias after UPDATE's or DELETE's table, which SET may not be without AS.
    std::string dml_alias(bool update)
    {
        if (accept("as"))
            return col_id();
        if (name_at(0, nm::col_id) && !(update && kw("set")))
            return col_id();
        return std::string();
    }

    void where_current(expr_ptr& where, std::string& cursor)
    {
        if (!accept("where"))
            return;
        if (accept2("current", "of"))
        {
            cursor = col_id();
            return;
        }
        full_expr g(*this);
        where = a_expr();
    }

    statement_ptr update_(std::unique_ptr<with_clause> w)
    {
        auto s = mk<update_statement>(here());
        s->with = std::move(w);
        expect("update");
        s->only = accept("only");
        s->table = qualified_name();
        accept_op("*");
        s->alias = dml_alias(true);
        expect("set");
        set_clauses(s->set);
        if (accept("from"))
            from_list(s->from);
        where_current(s->where, s->current_of);
        returning(s->returning);
        return s;
    }

    statement_ptr delete_(std::unique_ptr<with_clause> w)
    {
        auto s = mk<delete_statement>(here());
        s->with = std::move(w);
        expect("delete");
        expect("from");
        s->only = accept("only");
        s->table = qualified_name();
        accept_op("*");
        s->alias = dml_alias(false);
        if (accept("using"))
            from_list(s->using_);
        where_current(s->where, s->current_of);
        returning(s->returning);
        return s;
    }

    // An option's value, as COPY, EXPLAIN and WITH (...) take one: a word, a string, a number, *, (a, b).
    void option_value(option& o, bool lists)
    {
        if (at_sconst())
        {
            o.k = option::kind::string;
            o.value = sconst();
        }
        else if (at_number())
        {
            o.k = option::kind::number;
            o.value = numeric_only();
        }
        else if (at_op("*") && lists)
        {
            advance();
            o.k = option::kind::star;
        }
        else if (at(tk::lparen) && lists)
        {
            o.k = option::kind::list;
            o.list = paren_names();
        }
        else if (at(tk::ident) || at(tk::word))
        {
            const ptok* t = peek();
            if (t->k == tk::word && t->c == kw_class::reserved && v() != "true" && v() != "false" && v() != "on" &&
                v() != "default")
                fail();
            o.k = option::kind::word;
            o.value = m_v[m_p++];
        }
    }

    // ( name [value], ... ) as COPY and EXPLAIN take it.
    std::vector<option> generic_options()
    {
        expect(tk::lparen);
        std::vector<option> out;
        do
        {
            option o;
            // Where the option's name is, as Postgres' DefElem points its errors.
            o.loc = peek() ? peek()->off : 0;
            o.name = col_label();
            if (!at(tk::comma) && !at(tk::rparen))
                option_value(o, true);
            out.push_back(std::move(o));
        } while (accept(tk::comma));
        expect(tk::rparen);
        return out;
    }

    // ( name [= value], ... ) of a table, an index or a view; a name may carry a namespace.
    std::vector<option> reloptions()
    {
        expect(tk::lparen);
        std::vector<option> out;
        do
        {
            option o;
            o.name = col_label();
            if (at(tk::dot))
            {
                advance();
                o.name += "." + col_label();
            }
            if (accept_op("="))
            {
                option_value(o, false);
                if (o.k == option::kind::none)
                {
                    // a keyword or a type name stands as a word
                    if (!peek() || (peek()->k != tk::word && peek()->k != tk::ident))
                        fail();
                    o.k = option::kind::word;
                    o.value = m_v[m_p++];
                }
            }
            out.push_back(std::move(o));
        } while (accept(tk::comma));
        expect(tk::rparen);
        return out;
    }

    static option opt(std::string name, option::kind k = option::kind::none, std::string value = {})
    {
        option o;
        o.name = std::move(name);
        o.k = k;
        o.value = std::move(value);
        return o;
    }

    statement_ptr copy_()
    {
        auto s = mk<copy_statement>(here());
        expect("copy");
        if (accept(tk::lparen))
        {
            full_expr g(*this);
            statement_ptr q = preparable();
            if (q->kind == stmt_kind::select)
                s->query = std::move(static_cast<select_statement&>(*q).select);
            else
                s->dml = std::move(q);
            expect(tk::rparen);
            expect("to");
            s->from = false;
        }
        else
        {
            if (accept("binary"))
                s->options.push_back(opt("format", option::kind::word, "binary"));
            s->table = qualified_name();
            if (at(tk::lparen))
                s->columns = paren_names();
            if (accept("from"))
                s->from = true;
            else
            {
                expect("to");
                s->from = false;
            }
        }
        if (accept("program"))
        {
            s->w = copy_statement::where_::program;
            s->file = sconst();
        }
        else if (accept("stdin") || accept("stdout"))
            s->w = copy_statement::where_::stdio;
        else
        {
            s->w = copy_statement::where_::file;
            s->file = sconst();
        }
        if (kw("using") && kw("delimiters", 1))
        {
            m_p += 2;
            s->options.push_back(opt("delimiter", option::kind::string, sconst()));
        }
        else if (accept("delimiters"))
            s->options.push_back(opt("delimiter", option::kind::string, sconst()));
        accept("with");
        if (at(tk::lparen))
        {
            for (auto& o : generic_options())
                s->options.push_back(std::move(o));
        }
        else
            legacy_copy_options(s->options);
        if (accept("where"))
        {
            if (!s->from)
                fail(m_k[m_p - 1].off, "WHERE clause not allowed with COPY TO", "0A000");
            full_expr g(*this);
            s->where = a_expr();
        }
        return s;
    }

    void legacy_copy_options(std::vector<option>& out)
    {
        for (;;)
        {
            if (accept("binary"))
                out.push_back(opt("format", option::kind::word, "binary"));
            else if (accept("csv"))
                out.push_back(opt("format", option::kind::word, "csv"));
            else if (accept("json"))
                out.push_back(opt("format", option::kind::word, "json"));
            else if (accept("header"))
                out.push_back(opt("header"));
            else if (accept("freeze"))
                out.push_back(opt("freeze"));
            else if (kw("delimiter") || kw("null") || kw("quote") || kw("escape") || kw("encoding"))
            {
                std::string n = v();
                advance();
                if (n != "encoding")
                    accept("as");
                out.push_back(opt(std::move(n), option::kind::string, sconst()));
            }
            else if (accept("force"))
            {
                std::string n = "force_quote";
                if (accept2("not", "null"))
                    n = "force_not_null";
                else if (accept("null"))
                    n = "force_null";
                else
                    expect("quote");
                option o = opt(std::move(n));
                if (accept_op("*"))
                    o.k = option::kind::star;
                else
                {
                    o.k = option::kind::list;
                    o.list = name_list();
                }
                out.push_back(std::move(o));
            }
            else
                return;
        }
    }

    // ── DDL ──────────────────────────────────────────────────────────────────

    bool if_not_exists()
    {
        if (kw("if") && kw("not", 1) && kw("exists", 2))
        {
            m_p += 3;
            return true;
        }
        return false;
    }

    bool if_exists() { return accept2("if", "exists"); }

    void sequence_options(sequence_options& o, bool alter)
    {
        for (;;)
        {
            if (accept("as"))
            {
                type_name t;
                simple_type(t);
                option as = opt("as", option::kind::word, to_sql(t));
                as.loc = t.loc;
                o.items.push_back(std::move(as));
            }
            else if (accept("cache"))
                o.items.push_back(opt("cache", option::kind::number, numeric_only()));
            else if (accept("cycle"))
                o.items.push_back(opt("cycle"));
            else if (kw("no") && (kw("cycle", 1) || kw("minvalue", 1) || kw("maxvalue", 1)))
            {
                o.items.push_back(opt("no " + v(1)));
                m_p += 2;
            }
            else if (accept("increment"))
            {
                accept("by");
                o.items.push_back(opt("increment", option::kind::number, numeric_only()));
            }
            else if (kw("minvalue") || kw("maxvalue"))
            {
                std::string n = v();
                advance();
                o.items.push_back(opt(std::move(n), option::kind::number, numeric_only()));
            }
            else if (accept2("owned", "by"))
            {
                if (accept("none"))
                    o.items.push_back(opt("owned by", option::kind::word, "none"));
                else
                {
                    qname q = any_name();
                    o.items.push_back(opt("owned by", option::kind::list));
                    o.items.back().list = std::move(q.parts);
                }
            }
            else if (accept2("sequence", "name"))
            {
                option x = opt("sequence name", option::kind::list);
                x.list = any_name().parts;
                o.items.push_back(std::move(x));
            }
            else if (accept("start"))
            {
                accept("with");
                o.items.push_back(opt("start", option::kind::number, numeric_only()));
            }
            else if (alter && accept("restart"))
            {
                if (accept("with") || at_number())
                    o.items.push_back(opt("restart", option::kind::number, numeric_only()));
                else
                    o.items.push_back(opt("restart"));
            }
            else
                return;
        }
    }

    // DEFERRABLE, NOT DEFERRABLE, INITIALLY ..., NOT VALID, NO INHERIT after a constraint.
    bool constraint_attr(constraint& c)
    {
        if (accept("deferrable"))
            c.deferrable = true;
        else if (accept2("not", "deferrable"))
            c.deferrable = false;
        else if (accept("initially"))
        {
            if (accept("deferred"))
                c.initially_deferred = true;
            else
            {
                expect("immediate");
                c.initially_deferred = false;
            }
        }
        else if (accept2("not", "valid"))
            c.not_valid = true;
        else if (accept2("no", "inherit"))
            c.no_inherit = true;
        else if (kw("not") && kw("enforced", 1))
        {
            c.enforced_loc = here();
            accept2("not", "enforced");
            c.not_enforced = true;
        }
        else if (accept("enforced"))
            c.not_enforced = false;
        else
            return false;
        return true;
    }

    // A run of constraint attributes, refused where two contradict each other as Postgres' grammar refuses them.
    void constraint_attrs(constraint& c, bool& any, unsigned* written = nullptr)
    {
        const loc_t start = here();
        unsigned seen = 0;
        for (;;)
        {
            const loc_t at_attr = here();
            unsigned bit = kw("deferrable") ? 1u
                         : kw("not") && kw("deferrable", 1) ? 2u
                         : kw("initially") && kw("deferred", 1) ? 4u
                         : kw("initially") && kw("immediate", 1) ? 8u
                         : kw("not") && kw("enforced", 1) ? 64u
                         : kw("enforced") ? 128u
                         : kw("not") && kw("valid", 1) ? 16u
                         : kw("no") && kw("inherit", 1) ? 32u
                                          : 0u;
            if (!constraint_attr(c))
                return;
            any = true;
            seen |= bit;
            if (written)
                *written |= (bit & 15u ? 1u : 0u) | (bit & 192u ? 2u : 0u) | (bit & 16u ? 4u : 0u) | (bit & 32u ? 8u : 0u);
            if ((seen & 3u) == 3u || (seen & 12u) == 12u || (seen & 192u) == 192u)
                fail(at_attr, "conflicting constraint properties");
            if ((seen & 6u) == 6u)
                fail(start, "constraint declared INITIALLY DEFERRED must be DEFERRABLE");
            if ((seen & 4u) && !(seen & 2u))
                c.deferrable = true;
        }
    }

    constraint::action key_action()
    {
        if (accept2("no", "action"))
            return constraint::action::no_action;
        if (accept("restrict"))
            return constraint::action::restrict;
        if (accept("cascade"))
            return constraint::action::cascade;
        expect("set");
        if (accept("null"))
            return constraint::action::set_null;
        expect("default");
        return constraint::action::set_default;
    }

    void references(constraint& c)
    {
        expect("references");
        c.t = constraint::type::foreign_key;
        c.ref_table = qualified_name();
        if (at(tk::lparen))
            c.ref_columns = paren_names();
        if (accept("match"))
        {
            if (accept("full"))
                c.m = constraint::match::full;
            else if (accept("partial"))
                c.m = constraint::match::partial;
            else
            {
                expect("simple");
                c.m = constraint::match::simple;
            }
        }
        for (int k = 0; k < 2 && kw("on") && (kw("delete", 1) || kw("update", 1)); ++k)
        {
            const bool del = kw("delete", 1);
            const loc_t at0 = here();
            m_p += 2;
            if ((del ? c.on_delete : c.on_update) != constraint::action::none)
                fail(at0, "syntax error at or near \"ON\"");
            const constraint::action a = key_action();
            if (at(tk::lparen) && (a == constraint::action::set_null || a == constraint::action::set_default))
            {
                if (!del)
                    fail(at0, std::string("a column list with ") +
                                     (a == constraint::action::set_null ? "SET NULL" : "SET DEFAULT") +
                                     " is only supported for ON DELETE actions", "0A000");
                c.on_delete_columns = paren_names();
            }
            (del ? c.on_delete : c.on_update) = a;
        }
    }

    void index_params(constraint& c)
    {
        if (accept("include"))
            c.include = paren_names();
        if (kw("with") && at(tk::lparen, 1))
        {
            advance();
            c.with = reloptions();
        }
        if (kw("using") && kw("index", 1) && kw("tablespace", 2))
        {
            m_p += 3;
            c.tablespace = col_id();
        }
    }

    void nulls_distinct(bool& not_distinct)
    {
        if (kw("nulls") && kw("distinct", 1))
            m_p += 2;
        else if (kw("nulls") && kw("not", 1) && kw("distinct", 2))
        {
            m_p += 3;
            not_distinct = true;
        }
    }

    void generated(constraint& c)
    {
        expect("generated");
        if (accept("always"))
            c.always = true;
        else
        {
            expect("by");
            expect("default");
            c.always = false;
        }
        expect("as");
        if (accept("identity"))
        {
            c.t = constraint::type::identity;
            if (accept(tk::lparen))
            {
                sequence_options(c.identity, false);
                expect(tk::rparen);
            }
            return;
        }
        if (!c.always)
            fail(here(), "for a generated column, GENERATED ALWAYS must be specified");
        c.t = constraint::type::generated;
        c.e = expr_in_parens();
        if (accept("virtual"))
            c.stored = false;
        else
        {
            accept("stored");
            c.stored = true;
        }
    }

    void column_constraints(column_def& col)
    {
        size_t deferrability_at = SIZE_MAX;   // the constraint a DEFERRABLE or NOT DEFERRABLE was written for
        // transformConstraintAttrs: each kind of attribute once per constraint.
        size_t seen_at = SIZE_MAX;
        unsigned seen = 0;
        const auto once = [&](unsigned bit, const char* message) {
            if (seen_at != col.constraints.size() - 1)
            {
                seen_at = col.constraints.size() - 1;
                seen = 0;
            }
            if (seen & bit)
                fail(here(), message);
            seen |= bit;
        };
        for (;;)
        {
            constraint c;
            c.loc = here();
            const bool named = accept("constraint");
            if (named)
                c.name = col_id();
            if (accept2("not", "null"))
            {
                c.t = constraint::type::not_null;
                if (accept2("no", "inherit"))
                    c.no_inherit = true;
            }
            else if (accept("null"))
                c.t = constraint::type::null;
            else if (accept("unique"))
            {
                c.t = constraint::type::unique;
                nulls_distinct(c.nulls_not_distinct);
                index_params(c);
            }
            else if (kw("primary") && kw("key", 1))
            {
                m_p += 2;
                c.t = constraint::type::primary_key;
                index_params(c);
            }
            else if (accept("check"))
            {
                c.t = constraint::type::check;
                c.e = expr_in_parens();
                if (accept2("no", "inherit"))
                    c.no_inherit = true;
            }
            else if (accept("default"))
            {
                c.t = constraint::type::default_;
                c.e = b_expr();
            }
            else if (kw("generated"))
                generated(c);
            else if (!named && kw("on") && kw("update", 1))
            {
                // MySQL's ON UPDATE CURRENT_TIMESTAMP, which the MySQL dialect writes for the engine.
                m_p += 2;
                c.t = constraint::type::on_update;
                c.e = b_expr();
            }
            else if (kw("references"))
                references(c);
            else if (!named && accept("collate"))
            {
                c.t = constraint::type::collate;
                c.collation = any_name();
            }
            else if (!named && (kw("enforced") || (kw("not") && kw("enforced", 1))))
            {
                if (col.constraints.empty() || (col.constraints.back().t != constraint::type::check &&
                                                col.constraints.back().t != constraint::type::foreign_key))
                    fail(here(), kw("not") ? "misplaced NOT ENFORCED clause" : "misplaced ENFORCED clause");
                once(4u, "multiple ENFORCED/NOT ENFORCED clauses not allowed");
                constraint_attr(col.constraints.back());
                continue;
            }
            else if (!named && (kw("deferrable") || kw("initially") || (kw("not") && kw("deferrable", 1))))
            {
                const loc_t at0 = here();
                const char* what = kw("deferrable")             ? "misplaced DEFERRABLE clause"
                                 : kw("not")                    ? "misplaced NOT DEFERRABLE clause"
                                 : kw("deferred", 1)            ? "misplaced INITIALLY DEFERRED clause"
                                                                : "misplaced INITIALLY IMMEDIATE clause";
                if (col.constraints.empty())
                    fail(at0, what);
                constraint& last = col.constraints.back();
                if (last.t != constraint::type::foreign_key && last.t != constraint::type::unique &&
                    last.t != constraint::type::primary_key)
                    fail(at0, what);
                const bool deferred = kw("initially") && kw("deferred", 1);
                if (kw("initially"))
                    once(2u, "multiple INITIALLY IMMEDIATE/DEFERRED clauses not allowed");
                else
                {
                    once(1u, "multiple DEFERRABLE/NOT DEFERRABLE clauses not allowed");
                    deferrability_at = col.constraints.size() - 1;
                }
                constraint_attr(last);
                // transformConstraintAttrs: INITIALLY DEFERRED alone makes the constraint DEFERRABLE.
                if (deferred && deferrability_at != col.constraints.size() - 1)
                    last.deferrable = true;
                else if (deferred && !last.deferrable)
                    fail(at0, "constraint declared INITIALLY DEFERRED must be DEFERRABLE");
                continue;
            }
            else if (named)
                fail();
            else
                return;
            col.constraints.push_back(std::move(c));
        }
    }

    column_def column_def_()
    {
        column_def c;
        c.loc = here();
        c.name = col_id();
        c.type = type_();
        if (accept("storage"))
            name(nm::label);
        if (kw("compression"))
        {
            c.compression_loc = here();
            ++m_p;
            c.compression = name(nm::label);
        }
        column_constraints(c);
        return c;
    }

    bool at_table_constraint()
    {
        return kw("constraint") || kw("check") || kw("unique") || kw("primary") || kw("foreign") ||
               (kw("exclude") && (kw("using", 1) || at(tk::lparen, 1))) || (kw("not") && kw("null", 1));
    }

    constraint table_constraint()
    {
        constraint c;
        c.loc = here();
        if (accept("constraint"))
            c.name = col_id();
        if (accept("check"))
        {
            c.t = constraint::type::check;
            c.e = expr_in_parens();
        }
        else if (accept("unique"))
        {
            c.t = constraint::type::unique;
            nulls_distinct(c.nulls_not_distinct);
            if (accept2("using", "index"))
                c.using_index = col_id();
            else
            {
                c.columns = paren_names();
                index_params(c);
            }
        }
        else if (kw("primary") && kw("key", 1))
        {
            m_p += 2;
            c.t = constraint::type::primary_key;
            if (accept2("using", "index"))
                c.using_index = col_id();
            else
            {
                c.columns = paren_names();
                index_params(c);
            }
        }
        else if (kw("foreign") && kw("key", 1))
        {
            m_p += 2;
            c.columns = paren_names();
            references(c);
        }
        else if (accept2("not", "null"))
        {
            c.t = constraint::type::not_null;
            c.columns.push_back(col_id());
        }
        else if (accept("exclude"))
        {
            // EXCLUDE [USING method] (elem WITH op, ...) index_parameters [WHERE (predicate)]
            c.t = constraint::type::exclude;
            c.method = accept("using") ? col_id() : "btree";
            expect(tk::lparen);
            do
            {
                c.exclude.emplace_back();
                index_elem_(c.exclude.back());
                expect("with");
                std::string op;
                if (kw("operator") && at(tk::lparen, 1))
                {
                    qname schema;
                    qualified_op(op, schema);
                    for (auto it = schema.parts.rbegin(); it != schema.parts.rend(); ++it)
                        op = *it + "." + op;
                }
                else
                {
                    const ptok* t = peek();
                    if (!t || t->k != tk::op || t->sub != op_ok || v() == ":" || v() == ":=")
                        fail();
                    op = v();
                    advance();
                }
                c.exclude_ops.push_back(std::move(op));
            } while (accept(tk::comma));
            expect(tk::rparen);
            index_params(c);
            if (accept("where"))
                c.e = expr_in_parens();
        }
        else
            fail();
        bool any = false;
        constraint_attrs(c, any);
        return c;
    }

    // FOR VALUES IN (...) / FROM (...) TO (...) / WITH (MODULUS m, REMAINDER r), or DEFAULT, kept as written.
    std::string partition_bound(partition_bound_spec& b)
    {
        const size_t first = m_p;
        b.loc = here();
        using K = partition_bound_spec::kind;
        if (accept("default"))
        {
            b.k = K::default_;
            return text_since(first);
        }
        expect("for");
        expect("values");
        if (accept("in"))
        {
            b.k = K::list;
            expect(tk::lparen);
            b.in = expr_list();
            expect(tk::rparen);
        }
        else if (accept("from"))
        {
            b.k = K::range;
            expect(tk::lparen);
            b.from = expr_list();
            expect(tk::rparen);
            expect("to");
            expect(tk::lparen);
            b.to = expr_list();
            expect(tk::rparen);
        }
        else
        {
            b.k = K::hash;
            expect("with");
            expect(tk::lparen);
            do
            {
                const std::string label = col_label();
                const std::string n = numeric_only();
                if (label == "modulus")
                    b.modulus = n;
                else if (label == "remainder")
                    b.remainder = n;
                else
                    b.modulus = "?" + label;   // the DDL names the option it does not know
            } while (accept(tk::comma));
            expect(tk::rparen);
        }
        return text_since(first);
    }

    statement_ptr create_table(loc_t at0, create_table_statement::persistence p)
    {
        auto s = mk<create_table_statement>(at0);
        s->p = p;
        expect("table");
        s->if_not_exists = if_not_exists();
        s->name = qualified_name();
        bool ctas_columns = false;
        if (kw("partition") && kw("of", 1))
        {
            m_p += 2;
            s->partition_of = qualified_name();
            if (accept(tk::lparen))
            {
                do
                {
                    if (at_table_constraint())
                        s->constraints.push_back(table_constraint());
                    else
                    {
                        column_def c;
                        c.loc = here();
                        c.name = col_id();
                        accept2("with", "options");
                        column_constraints(c);
                        s->columns.push_back(std::move(c));
                    }
                } while (accept(tk::comma));
                expect(tk::rparen);
            }
            s->partition_bound = partition_bound(s->bound);
        }
        else if (accept(tk::lparen))
        {
            if (name_at(0, nm::col_id) && (at(tk::comma, 1) || at(tk::rparen, 1)) && !at_table_constraint())
            {
                ctas_columns = true;
                for (auto& n : name_list())
                {
                    column_def c;
                    c.name = std::move(n);
                    s->columns.push_back(std::move(c));
                }
            }
            else if (!at(tk::rparen))
            {
                do
                {
                    if (kw("like"))
                    {
                        advance();
                        qname q = qualified_name();
                        std::string how;
                        while (kw("including") || kw("excluding"))
                        {
                            how += (how.empty() ? "" : " ") + v();
                            advance();
                            static constexpr std::string_view options[] = {"comments", "compression", "constraints",
                                "defaults", "generated", "identity", "indexes", "statistics", "storage", "all"};
                            if (std::find(std::begin(options), std::end(options), v()) == std::end(options))
                                fail();
                            how += " " + name(nm::label);
                        }
                        s->like.emplace_back(std::move(q), std::move(how));
                        s->like_at.push_back(s->columns.size());
                    }
                    else if (at_table_constraint())
                        s->constraints.push_back(table_constraint());
                    else
                        s->columns.push_back(column_def_());
                } while (accept(tk::comma));
            }
            expect(tk::rparen);
        }
        else if (!kw("as"))
            fail();
        if (accept("inherits"))
        {
            expect(tk::lparen);
            s->inherits = qualified_list();
            expect(tk::rparen);
        }
        if (kw("partition") && kw("by", 1))
        {
            m_p += 2;
            const size_t first = m_p;
            s->partition_loc = here();
            s->partition_strategy = col_id();
            s->partition_key = index_elems();
            s->partition_by = text_since(first);
        }
        if (accept("using"))
            s->access_method = col_id();
        if (kw("with") && at(tk::lparen, 1))
        {
            advance();
            s->with = reloptions();
        }
        else if (kw("without") && kw("oids", 1))
            m_p += 2;
        if (kw("on") && kw("commit", 1))
        {
            m_p += 2;
            if (accept2("preserve", "rows"))
                s->commit = create_table_statement::on_commit::preserve_rows;
            else if (accept2("delete", "rows"))
                s->commit = create_table_statement::on_commit::delete_rows;
            else
            {
                expect("drop");
                s->commit = create_table_statement::on_commit::drop;
            }
        }
        if (accept("tablespace"))
            s->tablespace = col_id();
        if (accept("as"))
        {
            if (kw("execute"))
                s->as_execute = execute_();
            else
                s->as_query = select_no_parens();
            if (kw("with") && (kw("data", 1) || (kw("no", 1) && kw("data", 2))))
            {
                advance();
                s->with_no_data = accept("no");
                expect("data");
            }
        }
        else if (ctas_columns)
            fail();
        return s;
    }

    statement_ptr create_index(loc_t at0)
    {
        auto s = mk<create_index_statement>(at0);
        s->unique = accept("unique");
        expect("index");
        s->concurrently = accept("concurrently");
        if (if_not_exists())
        {
            s->if_not_exists = true;
            s->name = col_id();
        }
        else if (!kw("on"))
            s->name = col_id();
        expect("on");
        s->only = accept("only");
        s->table = qualified_name();
        if (accept("using"))
            s->method = col_id();
        s->elems = index_elems();
        if (accept("include"))
            s->include = paren_names();
        nulls_distinct(s->nulls_not_distinct);
        if (kw("with") && at(tk::lparen, 1))
        {
            advance();
            s->with = reloptions();
        }
        if (accept("tablespace"))
            s->tablespace = col_id();
        if (accept("where"))
        {
            full_expr g(*this);
            s->where = a_expr();
        }
        return s;
    }

    statement_ptr create_view(loc_t at0, bool or_replace, bool temp, bool materialized)
    {
        auto s = mk<create_view_statement>(at0);
        s->or_replace = or_replace;
        s->temp = temp;
        s->materialized = materialized;
        if (!materialized)
            s->recursive = accept("recursive");
        expect(materialized ? "materialized" : "view");
        if (materialized)
        {
            expect("view");
            s->if_not_exists = if_not_exists();
        }
        s->name = qualified_name();
        if (at(tk::lparen))
            s->columns = paren_names();
        if (materialized && accept("using"))
            col_id();
        if (kw("with") && at(tk::lparen, 1))
        {
            advance();
            s->with = reloptions();
        }
        if (materialized && accept("tablespace"))
            col_id();
        expect("as");
        s->query = select_no_parens();
        if (s->recursive && s->columns.empty())
            fail(at0, "missing list of column names for recursive view");
        if (s->recursive)
        {
            // makeRecursiveViewSelect: WITH RECURSIVE name (columns) AS (query) SELECT columns FROM name.
            auto inner = std::make_unique<select_statement>();
            inner->loc = s->query->loc;
            inner->select = std::move(s->query);
            cte c;
            c.name = s->name.last();
            c.columns = s->columns;
            c.loc = at0;
            c.query = std::move(inner);
            auto outer = std::make_unique<select_stmt>();
            outer->loc = at0;
            outer->with = std::make_unique<with_clause>();
            outer->with->recursive = true;
            outer->with->ctes.push_back(std::move(c));
            for (const std::string& col : s->columns)
            {
                auto r = std::make_unique<column_ref>();
                r->loc = at0;
                r->fields = {col};
                target t;
                t.value = std::move(r);
                t.loc = at0;
                outer->targets.push_back(std::move(t));
            }
            auto from = std::make_unique<table_ref>();
            from->loc = at0;
            from->name.parts = {s->name.last()};
            outer->from.push_back(std::move(from));
            s->query = std::move(outer);
            s->recursive = false;
        }
        if (!materialized && kw("with") && (kw("check", 1) || kw("local", 1) || kw("cascaded", 1)))
        {
            advance();
            s->check_option = accept("local") ? create_view_statement::check::local
                                              : (accept("cascaded"), create_view_statement::check::cascaded);
            expect("check");
            expect("option");
        }
        if (materialized && kw("with") && (kw("data", 1) || (kw("no", 1) && kw("data", 2))))
        {
            advance();
            s->with_no_data = accept("no");
            expect("data");
        }
        return s;
    }

    // A function's argument list: [mode] [name] type [DEFAULT expr | = expr], each.
    void function_args(std::vector<function_arg>& out)
    {
        expect(tk::lparen);
        if (accept(tk::rparen))
            return;
        do
        {
            function_arg a;
            if (accept("in"))
                a.m = accept("out") ? function_arg::mode::inout : function_arg::mode::in;
            else if (accept("out"))
                a.m = function_arg::mode::out;
            else if (accept("inout"))
                a.m = function_arg::mode::inout;
            else if (accept("variadic"))
                a.m = function_arg::mode::variadic;
            // A name comes before the type when two names follow each other (or a name and a type keyword).
            bool named = (at(tk::word) || at(tk::ident)) && (at(tk::word, 1) || at(tk::ident, 1));
            for (const char* w : {"precision", "varying", "with", "without", "character", "char", "year", "month", "day",
                                  "hour", "minute", "second", "zone"})
                named = named && !kw(w, 1);
            if (named)
                a.name = col_id();
            a.type = type_();
            if (accept("default") || accept_op("="))
                a.default_ = a_expr();
            out.push_back(std::move(a));
        } while (accept(tk::comma));
        expect(tk::rparen);
    }

    statement_ptr create_function(loc_t at0, bool or_replace)
    {
        auto s = mk<create_function_statement>(at0);
        s->or_replace = or_replace;
        s->procedure = accept("procedure");
        if (!s->procedure)
            expect("function");
        s->name = qualified_name();
        function_args(s->args);
        if (!s->procedure && accept("returns"))
        {
            if (accept("table"))
            {
                s->returns_table = true;
                expect(tk::lparen);
                do
                {
                    function_arg a;
                    a.m = function_arg::mode::out;
                    a.name = col_id();
                    a.type = type_();
                    s->args.push_back(std::move(a));
                } while (accept(tk::comma));
                expect(tk::rparen);
            }
            else
                s->returns = type_();
        }
        for (;;)
        {
            if (accept("language"))
                s->language = at_sconst() ? sconst() : name(nm::non_reserved);
            else if (accept("as"))
            {
                s->body = sconst();
                if (accept(tk::comma))
                    sconst();
            }
            else if (accept("immutable"))
                s->volatility = 'i';
            else if (accept("stable"))
                s->volatility = 's';
            else if (accept("volatile"))
                s->volatility = 'v';
            else if (accept("strict"))
                s->strict = 1;
            else if (accept2("called", "on"))
            {
                expect("null");
                expect("input");
                s->strict = 0;
            }
            else if (accept2("returns", "null"))
            {
                expect("on");
                expect("null");
                expect("input");
                s->strict = 1;
            }
            else if (accept2("not", "leakproof"))
                s->leakproof = 0;
            else if (accept("leakproof"))
                s->leakproof = 1;
            else if (accept("external") || kw("security"))
            {
                expect("security");
                if (accept("definer"))
                    s->security_definer = 1;
                else
                {
                    expect("invoker");
                    s->security_definer = 0;
                }
            }
            else if (accept("parallel"))
                s->parallel = name(nm::non_reserved);
            else if (accept("cost"))
                s->cost = std::stod(numeric_only());
            else if (accept("rows"))
                s->rows = std::stod(numeric_only());
            else if (accept("window"))
                fail(here(), "WINDOW functions of a user are not supported", "0A000");
            else if (accept("set"))
            {
                std::string n = col_label();
                while (accept_op("."))
                    n += "." + col_label();
                std::string v;
                if (accept("from"))
                {
                    expect("current");
                    v = "FROM CURRENT";
                }
                else
                {
                    if (!accept("to"))
                        expect(tk::op);
                    const size_t first = m_p;
                    do
                        advance();
                    while (accept(tk::comma));
                    v = text_since(first);
                }
                s->set.emplace_back(std::move(n), std::move(v));
            }
            else if (kw("return"))
            {
                const size_t first = m_p;
                advance();
                a_expr();
                s->sql_body = text_since(first);
            }
            else if (kw("begin") && kw("atomic", 1))
                fail(here(), "BEGIN ATOMIC bodies are not supported: write AS $$ ... $$", "0A000");
            else
                break;
        }
        return s;
    }

    statement_ptr create_trigger(loc_t at0, bool or_replace)
    {
        auto s = mk<create_trigger_statement>(at0);
        s->or_replace = or_replace;
        s->constraint = accept("constraint");
        expect("trigger");
        s->name = col_id();
        using T = create_trigger_statement::timing;
        if (accept("before"))
            s->when_ = T::before;
        else if (accept("after"))
            s->when_ = T::after;
        else
        {
            expect("instead");
            expect("of");
            s->when_ = T::instead_of;
        }
        do
        {
            if (accept("insert"))
                s->events |= 4;
            else if (accept("delete"))
                s->events |= 8;
            else if (accept("truncate"))
                s->events |= 32;
            else
            {
                expect("update");
                s->events |= 16;
                if (accept("of"))
                    do
                        s->update_columns.push_back(col_id());
                    while (accept(tk::comma));
            }
        } while (accept("or"));
        expect("on");
        s->table = qualified_name();
        if (s->constraint && accept("from"))
            qualified_name();
        for (;;)
        {
            if (accept("deferrable"))
                s->deferrable = true;
            else if (accept2("not", "deferrable"))
                s->deferrable = false;
            else if (accept("initially"))
            {
                if (accept("deferred"))
                    s->initially_deferred = true;
                else
                    expect("immediate");
            }
            else
                break;
        }
        if (accept("referencing"))
            while (kw("new") || kw("old"))
            {
                const bool nw = kw("new");
                advance();
                if (!accept("table"))
                    expect("row");
                accept("as");
                s->referencing.emplace_back(nw, col_id());
            }
        if (accept("for"))
        {
            accept("each");
            if (accept("row"))
                s->row = true;
            else
                expect("statement");
        }
        if (accept("when"))
        {
            expect(tk::lparen);
            s->when_loc = here();
            s->when = a_expr();
            expect(tk::rparen);
        }
        expect("execute");
        if (!accept("function"))
            expect("procedure");
        s->function = qualified_name();
        expect(tk::lparen);
        if (!accept(tk::rparen))
        {
            do
            {
                const ptok* t = peek();
                if (!t || t->k == tk::rparen || t->k == tk::comma)
                    fail();
                if (at_sconst())
                    s->args.push_back(sconst());
                else
                {
                    // A number, a name or a keyword: its text as written (Postgres keeps identifiers lower-cased).
                    std::string sign;
                    if (at_op("-"))
                    {
                        sign = "-";
                        advance();
                    }
                    s->args.push_back(sign + m_v[m_p]);
                    advance();
                }
            } while (accept(tk::comma));
            expect(tk::rparen);
        }
        return s;
    }

    statement_ptr policy(loc_t at0, bool create)
    {
        auto s = mk<policy_statement>(at0);
        s->create = create;
        expect("policy");
        s->name = col_id();
        expect("on");
        s->table = qualified_name();
        if (!create && accept("rename"))
        {
            expect("to");
            s->new_name = col_id();
            return s;
        }
        if (create && accept("as"))
        {
            if (accept("restrictive"))
                s->restrictive = true;
            else
                expect("permissive");
        }
        if (create && accept("for"))
        {
            if (accept("select"))
                s->command = 'r';
            else if (accept("insert"))
                s->command = 'a';
            else if (accept("update"))
                s->command = 'w';
            else if (accept("delete"))
                s->command = 'd';
            else
                expect("all");
        }
        if (accept("to"))
        {
            s->roles.emplace();
            do
                s->roles->push_back(role_spec_());
            while (accept(tk::comma));
        }
        if (accept("using"))
        {
            expect(tk::lparen);
            s->using_loc = here();
            s->using_ = a_expr();
            expect(tk::rparen);
        }
        if (accept2("with", "check"))
        {
            expect(tk::lparen);
            s->check_loc = here();
            s->check = a_expr();
            expect(tk::rparen);
        }
        return s;
    }

    statement_ptr create_()
    {
        const loc_t at0 = here();
        expect("create");
        const bool or_replace = accept2("or", "replace");
        bool temp = false, unlogged = false;
        if ((kw("global") || kw("local")) && (kw("temporary", 1) || kw("temp", 1)))
            m_p += 2, temp = true;
        else if (accept("temporary") || accept("temp"))
            temp = true;
        else if (accept("unlogged"))
            unlogged = true;
        if (kw("view") || kw("recursive"))
            return create_view(at0, or_replace, temp, false);
        if (!temp && !unlogged && (kw("function") || kw("procedure")))
            return create_function(at0, or_replace);
        if (!temp && !unlogged && (kw("trigger") || (kw("constraint") && kw("trigger", 1))))
            return create_trigger(at0, or_replace);
        if (!temp && !unlogged && !or_replace && kw("policy"))
            return policy(at0, true);
        if (or_replace)
            fail();
        if (!temp && !unlogged && (kw("role") || kw("user") || kw("group")))
            return create_role(at0);
        if (kw("table"))
            return create_table(at0, temp ? create_table_statement::persistence::temp
                                     : unlogged ? create_table_statement::persistence::unlogged
                                                : create_table_statement::persistence::permanent);
        if (kw("sequence"))
        {
            advance();
            auto s = mk<create_sequence_statement>(at0);
            s->temp = temp;
            s->unlogged = unlogged;
            s->if_not_exists = if_not_exists();
            s->name = qualified_name();
            sequence_options(s->options, false);
            return s;
        }
        if (temp)
            fail();
        if (kw("materialized") && !unlogged)
            return create_view(at0, false, false, true);
        if (unlogged)
            fail();
        if (kw("index") || kw("unique"))
            return create_index(at0);
        if (accept("database"))
        {
            auto s = mk<create_database_statement>(at0);
            s->name = col_id();
            accept("with");
            while (peek() && (peek()->k == tk::word || peek()->k == tk::ident))
            {
                option o;
                o.loc = peek()->off;
                o.name = col_label();
                if (o.name == "connection")
                {
                    expect("limit");
                    o.name = "connection_limit";
                }
                accept_op("=");
                option_value(o, false);
                if (o.k == option::kind::none)
                {
                    if (!peek() || (peek()->k != tk::word && peek()->k != tk::ident))
                        fail();
                    o.k = option::kind::word;
                    o.value = m_v[m_p++];
                }
                s->options.push_back(std::move(o));
            }
            return s;
        }
        if (accept("schema"))
        {
            auto s = mk<create_schema_statement>(at0);
            s->if_not_exists = if_not_exists();
            if (accept("authorization"))
                s->authorization = name(nm::non_reserved);
            else
            {
                s->name = col_id();
                if (accept("authorization"))
                    s->authorization = name(nm::non_reserved);
            }
            while (kw("create"))
            {
                const size_t k = m_p;
                statement_ptr e = create_();
                const stmt_kind sk = e->kind;
                if (sk != stmt_kind::create_table && sk != stmt_kind::create_view && sk != stmt_kind::create_index &&
                    sk != stmt_kind::create_sequence)
                    fail(m_k[k].off, "CREATE SCHEMA may hold only tables, views, indexes and sequences", "0A000");
                e->loc = m_k[k].off;
                e->len = m_k[m_p - 1].end - e->loc;
                s->elements.push_back(std::move(e));
            }
            return s;
        }
        if (accept("type"))
        {
            auto s = mk<create_type_statement>(at0);
            s->name = qualified_name();
            const bool as = accept("as");
            if (as && at(tk::lparen))
            {
                s->composite = true;
                expect(tk::lparen);
                if (!accept(tk::rparen))
                {
                    do
                    {
                        column_def c;
                        c.loc = here();
                        c.name = col_id();
                        c.type = type_();
                        column_constraints(c);
                        s->attributes.push_back(std::move(c));
                    } while (accept(tk::comma));
                    expect(tk::rparen);
                }
                return s;
            }
            if (as && accept("range"))
            {
                s->range = true;
                expect(tk::lparen);
                do
                {
                    const loc_t p = here();
                    const std::string param = name(nm::label);
                    if (!accept_op("="))
                        fail();
                    qname* q = param == "subtype_opclass"        ? &s->subtype_opclass
                               : param == "collation"            ? &s->collation
                               : param == "canonical"            ? &s->canonical
                               : param == "subtype_diff"         ? &s->subtype_diff
                               : param == "multirange_type_name" ? &s->multirange_name
                                                                 : nullptr;
                    if (param == "subtype")
                    {
                        if (s->subtype)
                            fail(p, "conflicting or redundant options", "42601");
                        s->subtype = type_();
                    }
                    else if (!q)
                    {
                        // DefineRange refuses it without a position, after the statement parsed.
                        s->unknown.push_back(param);
                        for (int depth = 0; peek() && (depth > 0 || (!at(tk::comma) && !at(tk::rparen)));)
                        {
                            depth += at(tk::lparen) ? 1 : at(tk::rparen) ? -1 : 0;
                            advance();
                        }
                    }
                    else
                    {
                        if (!q->parts.empty())
                            fail(p, "conflicting or redundant options", "42601");
                        *q = qualified_name();
                    }
                } while (accept(tk::comma));
                expect(tk::rparen);
                return s;
            }
            // CREATE TYPE name: a shell, which a base type's input and output functions are declared over first.
            if (!as && (!peek() || at(tk::semicolon)))
            {
                s->shell = true;
                return s;
            }
            if (!as && accept(tk::lparen))
            {
                s->base = true;
                do
                {
                    create_type_statement::base_param bp;
                    bp.loc = here();
                    bp.name = name(nm::label);
                    if (accept_op("="))
                    {
                        bp.has_value = true;
                        if (at(tk::string))
                            bp.text = sconst();
                        else if (at(tk::number))
                        {
                            bp.text = v();
                            advance();
                        }
                        else if (kw("true") || kw("false"))
                        {
                            bp.text = v();
                            advance();
                        }
                        else if (at_op("-") && at(tk::number, 1))
                        {
                            advance();
                            bp.text = "-" + v();
                            advance();
                        }
                        else
                        {
                            // A name (a function, a type such as ELEMENT's or LIKE's), or a word as VARIABLE.
                            const size_t first = m_p;
                            type_name t = type_();
                            bp.q = t.name;
                            bp.text = t.name.parts.empty() ? text_since(first) : t.name.last();
                        }
                    }
                    s->params.push_back(std::move(bp));
                } while (accept(tk::comma));
                expect(tk::rparen);
                return s;
            }
            if (!as || !accept("enum"))
                fail();
            expect(tk::lparen);
            if (!accept(tk::rparen))
            {
                do
                    s->labels.push_back(sconst());
                while (accept(tk::comma));
                expect(tk::rparen);
            }
            return s;
        }
        if (accept("domain"))
        {
            auto s = mk<create_domain_statement>(at0);
            s->name = qualified_name();
            accept("as");
            column_def c;
            c.loc = here();
            c.type = type_();
            column_constraints(c);
            s->type = std::move(c.type);
            s->constraints = std::move(c.constraints);
            return s;
        }
        if (accept2("operator", "class"))
        {
            auto s = mk<create_opclass_statement>(at0);
            s->name = qualified_name();
            s->is_default = accept("default");
            expect("for");
            expect("type");
            s->type = type_();
            expect("using");
            s->method = col_id();
            if (accept("family"))
                s->family = qualified_name();
            expect("as");
            do
            {
                create_opclass_statement::item it;
                it.loc = here();
                if (accept("operator"))
                {
                    it.number = small_number();
                    it.name = operator_name();
                    if (accept(tk::lparen))
                    {
                        it.types.emplace();
                        it.types->push_back(type_());
                        expect(tk::comma);
                        it.types->push_back(type_());
                        expect(tk::rparen);
                    }
                    if (accept("for") && !accept("search"))
                    {
                        expect("order");
                        expect("by");
                        qualified_name();
                        it.order_by = true;
                    }
                }
                else if (accept("function"))
                {
                    it.k = create_opclass_statement::item::what::function;
                    it.number = small_number();
                    // FUNCTION n (op types) f(args): the parenthesized types before the name are the operator's.
                    if (at(tk::lparen))
                    {
                        advance();
                        do
                            type_();
                        while (accept(tk::comma));
                        expect(tk::rparen);
                    }
                    it.name = qualified_name();
                    std::vector<function_arg> args;
                    if (at(tk::lparen))
                    {
                        function_args(args);
                        it.types.emplace();
                        for (function_arg& a : args)
                            it.types->push_back(std::move(a.type));
                    }
                }
                else
                {
                    expect("storage");
                    it.k = create_opclass_statement::item::what::storage;
                    it.storage = type_();
                }
                s->items.push_back(std::move(it));
            } while (accept(tk::comma));
            return s;
        }
        if (accept("operator"))
        {
            auto s = mk<create_operator_statement>(at0);
            s->name = operator_name();
            expect(tk::lparen);
            do
            {
                const std::string param = name(nm::label);
                if (param == "hashes" || param == "merges")
                {
                    (param == "hashes" ? s->hashes : s->merges) = true;
                    continue;
                }
                if (!accept_op("="))
                    fail();
                if (param == "function" || param == "procedure")
                    s->function = qualified_name();
                else if (param == "leftarg")
                    s->left = type_();
                else if (param == "rightarg")
                    s->right = type_();
                else if (param == "commutator" || param == "negator")
                    (param == "commutator" ? s->commutator : s->negator) = operator_name();
                else if (param == "restrict")
                    s->restrict_ = qualified_name();
                else if (param == "join")
                    s->join = qualified_name();
                else
                {
                    // DefineOperator warns of an attribute it does not know and goes on.
                    s->unknown.push_back(param);
                    for (int depth = 0; peek() && (depth > 0 || (!at(tk::comma) && !at(tk::rparen)));)
                    {
                        depth += at(tk::lparen) ? 1 : at(tk::rparen) ? -1 : 0;
                        advance();
                    }
                }
            } while (accept(tk::comma));
            expect(tk::rparen);
            return s;
        }
        if (accept("cast"))
        {
            auto s = mk<create_cast_statement>(at0);
            expect(tk::lparen);
            s->source = type_();
            expect("as");
            s->target = type_();
            expect(tk::rparen);
            if (accept2("without", "function"))
                s->how = create_cast_statement::method::binary;
            else
            {
                expect("with");
                if (accept("inout"))
                    s->how = create_cast_statement::method::inout;
                else
                {
                    expect("function");
                    s->function = qualified_name();
                    if (at(tk::lparen))
                    {
                        std::vector<function_arg> args;
                        function_args(args);
                        s->signature.emplace();
                        for (function_arg& a : args)
                            s->signature->push_back(std::move(a.type));
                    }
                }
            }
            if (accept("as"))
            {
                if (accept("assignment"))
                    s->context = 'a';
                else
                {
                    expect("implicit");
                    s->context = 'i';
                }
            }
            return s;
        }
        if (accept("collation"))
        {
            auto s = mk<create_collation_statement>(at0);
            s->if_not_exists = if_not_exists();
            s->name = qualified_name();
            if (accept("from"))
                s->from = qualified_name();
            else
                s->options = reloptions();
            return s;
        }
        if (accept("publication"))
        {
            auto s = mk<publication_statement>(at0);
            s->name = col_id();
            if (accept("for"))
            {
                if (kw("all"))
                {
                    // ALL TABLES and ALL SEQUENCES, each at most once, in either order: Postgres 19's list.
                    do
                    {
                        const loc_t at = here();
                        expect("all");
                        const bool tables = accept("tables");
                        if (!tables)
                            expect("sequences");
                        bool& seen = tables ? s->all_tables : s->all_sequences;
                        if (seen)
                            throw failure{at, "invalid publication object list", "42601", {},
                                          std::string(tables ? "ALL TABLES" : "ALL SEQUENCES") +
                                              " can be specified only once."};
                        seen = true;
                    } while (accept(tk::comma));
                }
                else
                    publication_objects(*s, true);
            }
            if (accept("with"))
                s->options = reloptions();
            return s;
        }
        if (accept("extension"))
        {
            auto s = mk<create_extension_statement>(at0);
            s->if_not_exists = if_not_exists();
            s->name = col_id();
            accept("with");
            for (;;)
            {
                if (accept("schema"))
                    s->schema = col_id();
                else if (accept("version"))
                    s->version = at_sconst() ? sconst() : name(nm::non_reserved);
                else if (accept("cascade"))
                    s->cascade = true;
                else
                    break;
            }
            return s;
        }
        fail();
    }

    // TABLE [ONLY] t [*] [(cols)] [WHERE (e)] | TABLES IN SCHEMA s | CURRENT_SCHEMA, each after a comma taking the
    // kind before it when it names none, as Postgres' pubobj_expr does.
    void publication_objects(publication_statement& s, bool details)
    {
        bool schema = false;
        do
        {
            if (accept("table"))
                schema = false;
            else if (accept("tables"))
            {
                expect("in");
                expect("schema");
                schema = true;
            }
            else if (s.objects.empty())
                fail();
            publication_object o;
            o.schema = schema;
            if (schema)
            {
                o.name.loc = here();
                if (!accept("current_schema"))
                    o.name.parts.push_back(col_id());
            }
            else
            {
                o.only = accept("only");
                const bool paren = o.only && accept(tk::lparen);
                o.name = qualified_name();
                if (paren)
                    expect(tk::rparen);
                accept_op("*");
                if (details && at(tk::lparen))
                    o.columns = paren_names();
                if (details && accept("where"))
                    o.where = expr_in_parens();
            }
            s.objects.push_back(std::move(o));
        } while (accept(tk::comma));
    }

    statement_ptr alter_publication(loc_t at0)
    {
        using A = publication_statement::act;
        auto s = mk<publication_statement>(at0);
        s->name = col_id();
        if (accept("add"))
        {
            s->a = A::add;
            publication_objects(*s, true);
        }
        else if (accept("drop"))
        {
            s->a = A::drop;
            publication_objects(*s, false);
        }
        else if (accept("set"))
        {
            if (at(tk::lparen))
            {
                s->a = A::options;
                s->options = reloptions();
            }
            else
            {
                s->a = A::set;
                publication_objects(*s, true);
            }
        }
        else if (accept2("owner", "to"))
        {
            s->a = A::owner;
            s->owner = role_spec_();
        }
        else
        {
            expect("rename");
            expect("to");
            s->a = A::rename;
            s->new_name = col_id();
        }
        return s;
    }

    statement_ptr alter_type(loc_t at0)
    {
        using A = alter_type_statement::action;
        auto s = mk<alter_type_statement>(at0);
        s->name = qualified_name();
        if ((kw("add") || kw("drop") || kw("alter") || kw("rename")) && kw("attribute", 1))
            return alter_type_attributes(at0, s->name);
        if (accept("add"))
        {
            expect("value");
            s->act = A::add_value;
            s->if_not_exists = if_not_exists();
            s->value = sconst();
            if (accept("before") || (s->after = accept("after")))
                s->neighbor = sconst();
        }
        else if (accept("rename"))
        {
            if (accept("value"))
            {
                s->act = A::rename_value;
                s->value = sconst();
                expect("to");
                s->new_name = sconst();
            }
            else
            {
                s->act = A::rename;
                expect("to");
                s->new_name = col_id();
            }
        }
        else if (accept2("owner", "to"))
        {
            s->act = A::owner;
            s->owner = role_spec_();
        }
        else if (accept("set"))
        {
            expect("schema");
            s->act = A::set_schema;
            s->new_name = col_id();
        }
        else
            fail();
        return s;
    }

    statement_ptr alter_function(loc_t at0)
    {
        using A = alter_function_statement::action;
        auto s = mk<alter_function_statement>(at0);
        s->procedure = accept("procedure");
        if (!s->procedure)
            expect("function");
        s->name = any_name();
        if (at(tk::lparen))
        {
            std::vector<function_arg> args;
            function_args(args);
            s->signature.emplace();
            for (function_arg& a : args)
                if (a.m != function_arg::mode::out)
                    s->signature->push_back(std::move(a.type));
        }
        if (accept2("owner", "to"))
        {
            s->act = A::owner;
            s->owner = role_spec_();
        }
        else if (accept("rename"))
        {
            expect("to");
            s->act = A::rename;
            s->new_name = col_id();
        }
        else if (accept2("set", "schema"))
        {
            s->act = A::set_schema;
            s->new_name = col_id();
        }
        else
            fail(here(), "ALTER FUNCTION takes OWNER TO, RENAME TO and SET SCHEMA here; to change a function's body or "
                         "options, CREATE OR REPLACE it", "0A000");
        return s;
    }

    // ALTER TYPE t ADD | DROP | ALTER ATTRIBUTE ..., or RENAME ATTRIBUTE: commands on the composite type's columns.
    statement_ptr alter_type_attributes(loc_t at0, qname name)
    {
        using T = alter_table_cmd::type;
        auto s = mk<alter_table_statement>(at0);
        s->obj = alter_table_statement::object::type;
        s->name = std::move(name);
        const auto behavior = [&](alter_table_cmd& c) {
            if (accept("cascade"))
                c.cascade = true;
            else
                accept("restrict");
        };
        if (accept("rename"))
        {
            expect("attribute");
            alter_table_cmd c;
            c.t = T::rename_column;
            c.name = col_id();
            expect("to");
            c.new_name = col_id();
            behavior(c);
            s->cmds.push_back(std::move(c));
            return s;
        }
        do
        {
            alter_table_cmd c;
            if (accept("add"))
            {
                expect("attribute");
                c.t = T::add_column;
                c.column.loc = here();
                c.column.name = col_id();
                c.column.type = type_();
                if (accept("collate"))
                {
                    constraint k;
                    k.t = constraint::type::collate;
                    k.collation = any_name();
                    c.column.constraints.push_back(std::move(k));
                }
            }
            else if (accept("drop"))
            {
                expect("attribute");
                c.t = T::drop_column;
                c.if_exists = if_exists();
                c.name = col_id();
            }
            else
            {
                expect("alter");
                expect("attribute");
                c.t = T::alter_type;
                c.name = col_id();
                if (accept("set"))
                    expect("data");
                expect("type");
                c.new_type = type_();
                if (accept("collate"))
                    c.collation = any_name();
            }
            behavior(c);
            s->cmds.push_back(std::move(c));
        } while (accept(tk::comma));
        return s;
    }

    // One command of ALTER TABLE.
    alter_table_cmd alter_cmd()
    {
        using T = alter_table_cmd::type;
        alter_table_cmd c;
        if (accept("add"))
        {
            if (at_table_constraint())
            {
                c.t = T::add_constraint;
                c.con = table_constraint();
                return c;
            }
            accept("column");
            c.t = T::add_column;
            c.if_not_exists = if_not_exists();
            c.column = column_def_();
            return c;
        }
        if (accept("drop"))
        {
            if (accept("constraint"))
            {
                c.t = T::drop_constraint;
                c.if_exists = if_exists();
                c.name = col_id();
            }
            else
            {
                accept("column");
                c.t = T::drop_column;
                c.if_exists = if_exists();
                c.name = col_id();
            }
            if (accept("cascade"))
                c.cascade = true;
            else
                accept("restrict");
            return c;
        }
        if (accept("alter"))
        {
            if (accept("constraint"))
            {
                c.t = T::alter_constraint;
                c.name = col_id();
                bool any = false;
                for (;;)
                {
                    const loc_t at = here();
                    constraint_attrs(c.con, any, &c.attrs);
                    if (c.attrs & alter_table_cmd::not_valid)
                        fail(at, "constraints cannot be altered to be NOT VALID");
                    if (!accept("inherit"))
                        break;
                    c.attrs |= alter_table_cmd::inheritability;
                    any = true;
                }
                if (!any)
                    fail();
                return c;
            }
            accept("column");
            if (at(tk::number) && (m_k[m_p].sub & 1))
            {
                c.name = v();
                c.text = "#";
                advance();
            }
            else
                c.name = col_id();
            if ((kw("set") && kw("data", 1) && kw("type", 2)) || kw("type"))
            {
                m_p += kw("type") ? 1 : 3;
                c.t = T::alter_type;
                c.new_type = type_();
                if (accept("collate"))
                    c.collation = any_name();
                if (accept("using"))
                {
                    full_expr g(*this);
                    c.e = a_expr();
                }
                return c;
            }
            if (kw("set") && kw("default", 1))
            {
                m_p += 2;
                c.t = T::set_default;
                full_expr g(*this);
                c.e = a_expr();
                return c;
            }
            if (accept2("drop", "default"))
                { c.t = T::drop_default; return c; }
            if (kw("set") && kw("on", 1) && kw("update", 2))
            {
                m_p += 3;
                c.t = T::set_on_update;
                full_expr g(*this);
                c.e = a_expr();
                return c;
            }
            if (kw("drop") && kw("on", 1) && kw("update", 2))
                { m_p += 3; c.t = T::drop_on_update; return c; }
            if (kw("set") && kw("not", 1) && kw("null", 2))
                { m_p += 3; c.t = T::set_not_null; return c; }
            if (kw("drop") && kw("not", 1) && kw("null", 2))
                { m_p += 3; c.t = T::drop_not_null; return c; }
            if (accept2("drop", "identity"))
            {
                c.t = T::drop_identity;
                c.if_exists = if_exists();
                return c;
            }
            if (accept2("drop", "expression"))
            {
                c.t = T::drop_expression;
                c.if_exists = if_exists();
                return c;
            }
            if (kw("add") && kw("generated", 1))
            {
                advance();
                constraint g;
                generated(g);
                if (g.t != constraint::type::identity)
                    fail();
                c.t = T::add_identity;
                c.always = g.always;
                c.identity = std::move(g.identity);
                return c;
            }
            if (kw("set") && kw("statistics", 1))
            {
                m_p += 2;
                c.t = T::set_statistics;
                c.e = int_const(here(), numeric_only());
                return c;
            }
            if (kw("set") && (kw("storage", 1) || kw("compression", 1)))
            {
                c.t = kw("storage", 1) ? T::set_storage : T::set_compression;
                m_p += 2;
                c.text = name(nm::label);
                return c;
            }
            if (kw("set") && at(tk::lparen, 1))
            {
                advance();
                c.t = T::set_options;
                c.options = reloptions();
                return c;
            }
            if (kw("reset") && at(tk::lparen, 1))
            {
                advance();
                c.t = T::reset_options;
                c.options = reloptions();
                return c;
            }
            if ((kw("set") || kw("restart")))
            {
                c.t = T::set_identity;
                while (kw("set") || kw("restart"))
                {
                    if (accept("restart"))
                    {
                        if (accept("with") || at_number())
                            c.identity.items.push_back(opt("restart", option::kind::number, numeric_only()));
                        else
                            c.identity.items.push_back(opt("restart"));
                        continue;
                    }
                    advance();
                    // SET GENERATED { ALWAYS | BY DEFAULT }: the column's kind, the one option of no sequence.
                    if (accept("generated"))
                    {
                        if (!accept("always"))
                        {
                            expect("by");
                            expect("default");
                            c.identity.items.push_back(opt("generated", option::kind::word, "by default"));
                        }
                        else
                            c.identity.items.push_back(opt("generated", option::kind::word, "always"));
                        continue;
                    }
                    const size_t before = c.identity.items.size();
                    sequence_options(c.identity, false);
                    if (c.identity.items.size() == before)
                        fail();
                }
                return c;
            }
            fail();
        }
        if (accept("validate"))
        {
            expect("constraint");
            c.t = T::validate_constraint;
            c.name = col_id();
            return c;
        }
        if (kw("owner") && kw("to", 1))
        {
            m_p += 2;
            c.t = T::owner_to;
            c.owner = role_spec_();
            return c;
        }
        if (kw("set") && at(tk::lparen, 1))
        {
            advance();
            c.t = T::set_options;
            c.options = reloptions();
            return c;
        }
        if (kw("reset") && at(tk::lparen, 1))
        {
            advance();
            c.t = T::reset_options;
            c.options = reloptions();
            return c;
        }
        if (kw("set") && kw("without", 1) && (kw("cluster", 2) || kw("oids", 2)))
        {
            c.t = kw("cluster", 2) ? T::set_without_cluster : T::set_without_oids;
            m_p += 3;
            return c;
        }
        if ((kw("enable") || kw("disable") || kw("force") || (kw("no") && kw("force", 1))) &&
            kw("row", kw("no") ? 2 : 1))
        {
            c.t = T::row_security;
            c.text = kw("no") ? (advance(), "no force") : v();
            advance();
            expect("row");
            expect("level");
            expect("security");
            return c;
        }
        if (accept2("set", "logged"))
            { c.t = T::set_logged; return c; }
        if (accept2("set", "unlogged"))
            { c.t = T::set_unlogged; return c; }
        if (accept2("set", "tablespace"))
        {
            c.t = T::set_tablespace;
            c.name = col_id();
            return c;
        }
        if (accept2("cluster", "on"))
        {
            c.t = T::cluster_on;
            c.name = col_id();
            return c;
        }
        if (accept2("replica", "identity"))
        {
            c.t = T::replica_identity;
            if (accept("default") || accept("full") || accept("nothing"))
                c.text = m_v[m_p - 1];
            else
            {
                expect("using");
                expect("index");
                c.text = "using index";
                c.name = col_id();
            }
            return c;
        }
        if (kw("enable") || kw("disable"))
        {
            const bool en = kw("enable");
            advance();
            if (accept("replica") || accept("always"))
                c.text = m_v[m_p - 1];
            expect("trigger");
            c.t = en ? T::enable_trigger : T::disable_trigger;
            if (accept("all") || accept("user"))
                c.text += (c.text.empty() ? "" : " ") + m_v[m_p - 1];
            else
                c.name = col_id();
            return c;
        }
        if (accept2("attach", "partition"))
        {
            c.t = T::attach_partition;
            c.target = qualified_name();
            if (kw("for") || kw("default"))
                c.text = partition_bound(c.bound);
            return c;
        }
        if (accept2("detach", "partition"))
        {
            c.t = T::detach_partition;
            c.target = qualified_name();
            if (accept("concurrently") || accept("finalize"))
                c.text = m_v[m_p - 1];
            return c;
        }
        if (accept("inherit"))
        {
            c.t = T::inherit;
            c.target = qualified_name();
            return c;
        }
        if (accept2("no", "inherit"))
        {
            c.t = T::no_inherit;
            c.target = qualified_name();
            return c;
        }
        fail();
    }

    statement_ptr alter_domain(loc_t at0)
    {
        using A = alter_domain_statement::action;
        auto s = mk<alter_domain_statement>(at0);
        s->name = qualified_name();
        if (accept("set"))
        {
            if (accept("default"))
            {
                s->act = A::set_default;
                s->value = a_expr();
            }
            else if (accept2("not", "null"))
                s->act = A::set_not_null;
            else if (kw("schema"))
                fail(here(), "ALTER DOMAIN SET SCHEMA is not supported yet", "0A000");
            else
                fail();
        }
        else if (accept("drop"))
        {
            if (accept("default"))
                s->act = A::drop_default;
            else if (accept2("not", "null"))
                s->act = A::drop_not_null;
            else
            {
                expect("constraint");
                s->act = A::drop_constraint;
                s->if_exists = if_exists();
                s->target = col_id();
                if (accept("cascade"))
                    s->cascade = true;
                else
                    accept("restrict");
            }
        }
        else if (accept("add"))
        {
            s->act = A::add_constraint;
            s->con.loc = here();
            if (accept("constraint"))
                s->con.name = col_id();
            if (accept2("not", "null"))
                s->con.t = constraint::type::not_null;
            else
            {
                expect("check");
                s->con.t = constraint::type::check;
                s->con.e = expr_in_parens();
            }
            if (accept2("not", "valid"))
                s->con.not_valid = true;
        }
        else if (accept("rename"))
        {
            if (accept("constraint"))
            {
                s->act = A::rename_constraint;
                s->target = col_id();
                expect("to");
                s->new_name = col_id();
            }
            else
            {
                expect("to");
                s->act = A::rename;
                s->new_name = col_id();
            }
        }
        else if (accept2("validate", "constraint"))
        {
            s->act = A::validate_constraint;
            s->target = col_id();
        }
        else if (accept2("owner", "to"))
        {
            s->act = A::owner;
            s->owner = role_spec_();
        }
        else
            fail();
        return s;
    }

    statement_ptr alter_()
    {
        const loc_t at0 = here();
        expect("alter");
        using O = alter_table_statement::object;
        O obj;
        if (accept("table"))
            obj = O::table;
        else if (accept("index"))
            obj = O::index;
        else if (accept("view"))
            obj = O::view;
        else if (accept2("materialized", "view"))
            obj = O::materialized_view;
        else if (accept2("foreign", "table"))
            obj = O::foreign_table;
        else if (accept("sequence"))
            obj = O::sequence;
        else if (kw("role") || kw("user") || kw("group"))
            return alter_role(at0);
        else if (accept("type"))
            return alter_type(at0);
        else if (kw("function") || kw("procedure"))
            return alter_function(at0);
        else if (accept("domain"))
            return alter_domain(at0);
        else if (accept("publication"))
            return alter_publication(at0);
        else if (kw("policy"))
            return policy(at0, false);
        else if (accept("trigger"))
        {
            auto s = mk<alter_rename_statement>(at0);
            s->object = "trigger";
            s->name.loc = here();
            s->name.parts.push_back(col_id());
            expect("on");
            s->on = qualified_name();
            expect("rename");
            expect("to");
            s->new_name = col_id();
            return s;
        }
        else if (accept("collation"))
        {
            auto s = mk<alter_rename_statement>(at0);
            s->object = "collation";
            s->name = qualified_name();
            if (accept2("owner", "to"))
                s->owner = role_spec_();
            else if (accept2("refresh", "version"))
                s->refresh_version = true;
            else if (accept2("set", "schema"))
                s->new_schema = col_id();
            else
            {
                expect("rename");
                expect("to");
                s->new_name = col_id();
            }
            return s;
        }
        else if (accept("schema"))
        {
            auto s = mk<alter_rename_statement>(at0);
            s->object = "schema";
            s->name.loc = here();
            s->name.parts.push_back(col_id());
            if (accept2("owner", "to"))
            {
                s->owner = role_spec_();
                return s;
            }
            expect("rename");
            expect("to");
            s->new_name = col_id();
            return s;
        }
        else
            fail();
        const bool ifx = if_exists();
        const bool only = obj == O::table && accept("only");
        qname name = qualified_name();
        if (obj == O::table)
            accept_op("*");
        if (obj == O::sequence && !kw("rename") && !kw("owner") && !(kw("set") && (kw("schema", 1) || kw("logged", 1) || kw("unlogged", 1))))
        {
            auto s = mk<alter_sequence_statement>(at0);
            s->name = std::move(name);
            s->if_exists = ifx;
            sequence_options(s->options, true);
            if (s->options.items.empty())
                fail();
            return s;
        }
        auto s = mk<alter_table_statement>(at0);
        s->obj = obj;
        s->name = std::move(name);
        s->if_exists = ifx;
        s->only = only;
        using T = alter_table_cmd::type;
        if (accept("rename"))
        {
            alter_table_cmd c;
            if (accept("to"))
            {
                c.t = T::rename_table;
                c.new_name = col_id();
            }
            else
            {
                if (accept("constraint"))
                    c.t = T::rename_constraint;
                else
                {
                    accept("column");
                    c.t = T::rename_column;
                }
                c.name = col_id();
                expect("to");
                c.new_name = col_id();
            }
            s->cmds.push_back(std::move(c));
            return s;
        }
        if (accept2("set", "schema"))
        {
            alter_table_cmd c;
            c.t = T::set_schema;
            c.name = col_id();
            s->cmds.push_back(std::move(c));
            return s;
        }
        do
            s->cmds.push_back(alter_cmd());
        while (accept(tk::comma));
        return s;
    }

    statement_ptr drop_()
    {
        if (kw("drop") && (kw("role", 1) || kw("user", 1) || kw("group", 1) || kw("owned", 1)))
        {
            const loc_t at0 = here();
            advance();
            return drop_role(at0);
        }
        auto s = mk<drop_statement>(here());
        expect("drop");
        static constexpr std::string_view plain[] = {"table", "sequence", "view", "index", "schema", "type",
                                                     "domain", "extension", "collation", "database", "function",
                                                     "procedure", "trigger", "policy", "publication"};
        if (accept2("operator", "class"))
        {
            // DROP OPERATOR CLASS name USING method: the method kept as `on`'s one part.
            s->object = "operator class";
            s->if_exists = if_exists();
            s->names.push_back(qualified_name());
            expect("using");
            s->on.parts.push_back(col_id());
            if (accept("cascade"))
                s->cascade = true;
            else if (accept("restrict"))
                s->restrict = true;
            return s;
        }
        if (accept("operator"))
        {
            s->object = "operator";
            s->if_exists = if_exists();
            do
            {
                s->names.push_back(operator_name());
                expect(tk::lparen);
                std::vector<type_name> sig(2);
                if (!accept("none"))
                    sig[0] = type_();
                expect(tk::comma);
                sig[1] = type_();
                expect(tk::rparen);
                s->signatures.emplace_back(std::move(sig));
            } while (accept(tk::comma));
            if (accept("cascade"))
                s->cascade = true;
            else if (accept("restrict"))
                s->restrict = true;
            return s;
        }
        if (accept("cast"))
        {
            s->object = "cast";
            s->if_exists = if_exists();
            expect(tk::lparen);
            std::vector<type_name> sig;
            sig.push_back(type_());
            expect("as");
            sig.push_back(type_());
            expect(tk::rparen);
            s->names.emplace_back();
            s->signatures.emplace_back(std::move(sig));
            if (accept("cascade"))
                s->cascade = true;
            else if (accept("restrict"))
                s->restrict = true;
            return s;
        }
        if (accept2("materialized", "view"))
            s->object = "materialized view";
        else if (accept2("foreign", "table"))
            s->object = "foreign table";
        else if (peek() && std::find(std::begin(plain), std::end(plain), v()) != std::end(plain) && at(tk::word))
        {
            s->object = v();
            advance();
        }
        else
            fail();
        if (s->object == "index")
            s->concurrently = accept("concurrently");
        s->if_exists = if_exists();
        if (s->object == "database")
        {
            // One name, then [WITH] ( FORCE [, ...] ).
            s->names.push_back(qname{{col_id()}});
            if (accept("with") || at(tk::lparen))
            {
                expect(tk::lparen);
                do
                {
                    expect("force");
                    s->force = true;
                } while (accept(tk::comma));
                expect(tk::rparen);
            }
            return s;
        }
        if (s->object == "trigger" || s->object == "policy")
        {
            s->names.push_back(qname{{col_id()}});
            expect("on");
            s->on = qualified_name();
        }
        else if (s->object == "function" || s->object == "procedure")
            do
            {
                s->names.push_back(any_name());
                std::optional<std::vector<type_name>> sig;
                if (at(tk::lparen))
                {
                    std::vector<function_arg> args;
                    function_args(args);
                    sig.emplace();
                    for (function_arg& a : args)
                        if (a.m != function_arg::mode::out)
                            sig->push_back(std::move(a.type));
                }
                s->signatures.push_back(std::move(sig));
            } while (accept(tk::comma));
        else
            do
                s->names.push_back(any_name());
            while (accept(tk::comma));
        if (accept("cascade"))
            s->cascade = true;
        else if (accept("restrict"))
            s->restrict = true;
        return s;
    }

    // REPACK [(...)] [name [(columns)]] [USING INDEX [index]], and CLUSTER in each of its forms since 8.3.
    statement_ptr repack_()
    {
        auto s = mk<vacuum_statement>(here());
        s->vacuum = s->full = true;
        const bool cluster = accept("cluster");
        if (!cluster)
            expect("repack");
        s->cmd = cluster ? vacuum_statement::command::cluster : vacuum_statement::command::repack;
        if (at(tk::lparen))
            s->options = generic_options();
        else if (cluster && kw("verbose"))
        {
            option o;
            o.loc = peek()->off;
            o.name = "verbose";
            advance();
            s->options.push_back(std::move(o));
        }
        const bool end = !peek() || at(tk::semicolon);
        if (cluster)
        {
            s->index = std::string();
            if (end)
                return s;
            // CLUSTER index ON table, kept from before 8.3.
            if (s->options.empty() || s->options[0].name == "verbose")
                if (peek(1) && kw("on", 1) && !at(tk::lparen))
                {
                    s->index = col_id();
                    expect("on");
                    s->tables.emplace_back(qualified_name(), std::vector<std::string>{});
                    return s;
                }
            s->tables.emplace_back(qualified_name(), std::vector<std::string>{});
            if (accept("using"))
                s->index = col_id();
            return s;
        }
        if (end)
            return s;
        if (!kw("using"))
        {
            std::pair<qname, std::vector<std::string>> t;
            t.first = qualified_name();
            if (accept(tk::lparen))
            {
                do
                    t.second.push_back(col_id());
                while (accept(tk::comma));
                expect(tk::rparen);
            }
            s->tables.push_back(std::move(t));
        }
        if (accept("using"))
        {
            expect("index");
            s->index = std::string();
            if (peek() && !at(tk::semicolon))
                s->index = col_id();
        }
        return s;
    }

    // REINDEX [(...)] {INDEX | TABLE | SCHEMA} [CONCURRENTLY] name, and {DATABASE | SYSTEM} with the name left out.
    statement_ptr reindex_()
    {
        auto s = mk<vacuum_statement>(here());
        expect("reindex");
        s->cmd = vacuum_statement::command::reindex;
        if (at(tk::lparen))
            s->options = generic_options();
        for (const char* w : {"index", "table", "schema", "database", "system"})
            if (accept(w))
            {
                s->target = w;
                break;
            }
        if (s->target.empty())
            fail();
        // CONCURRENTLY written after the kind is the option given in parentheses.
        if (kw("concurrently"))
        {
            option o;
            o.loc = peek()->off;
            o.name = "concurrently";
            advance();
            s->options.push_back(std::move(o));
        }
        const bool whole = s->target == "database" || s->target == "system";
        if (whole && (!peek() || at(tk::semicolon)))
            return s;
        if (s->target == "schema" || whole)
        {
            qname n;
            n.loc = peek() ? peek()->off : 0;
            n.parts.push_back(col_id());
            s->tables.emplace_back(std::move(n), std::vector<std::string>{});
        }
        else
            s->tables.emplace_back(qualified_name(), std::vector<std::string>{});
        return s;
    }

    statement_ptr vacuum_()
    {
        auto s = mk<vacuum_statement>(here());
        s->vacuum = accept("vacuum");
        if (!s->vacuum)
        {
            advance();
            s->analyze = true;
        }
        const auto flag = [&](std::string_view w) {
            if (w == "full")
                s->full = true;
            else if (w == "freeze")
                s->freeze = true;
            else if (w == "verbose")
                s->verbose = true;
            else if (w == "analyze" || w == "analyse")
                s->analyze = true;
        };
        if (accept(tk::lparen))
        {
            // VACUUM (FULL, ANALYZE true, ...): each option a word with an optional value.
            do
            {
                const std::string w = v();
                advance();
                bool on = true;
                if (!at(tk::comma) && !at(tk::rparen))
                {
                    const std::string val = v();
                    on = !(val == "false" || val == "off" || val == "0");
                    advance();
                }
                if (on)
                    flag(w);
            } while (accept(tk::comma));
            expect(tk::rparen);
        }
        else
            for (const char* w : {"full", "freeze", "verbose", "analyze", "analyse"})
                if (accept(w))
                    flag(w);
        if (s->vacuum && (accept("analyze") || accept("analyse")))
            s->analyze = true;
        accept("verbose");
        if (peek() && !at(tk::semicolon))
            do
            {
                std::pair<qname, std::vector<std::string>> t;
                t.first = qualified_name();
                if (accept(tk::lparen))
                {
                    do
                        t.second.push_back(col_id());
                    while (accept(tk::comma));
                    expect(tk::rparen);
                }
                s->tables.push_back(std::move(t));
            } while (accept(tk::comma));
        return s;
    }

    statement_ptr truncate_()
    {
        auto s = mk<truncate_statement>(here());
        expect("truncate");
        accept("table");
        do
        {
            if (accept("only"))
                s->only = true;
            s->tables.push_back(qualified_name());
            accept_op("*");
        } while (accept(tk::comma));
        if (accept2("restart", "identity"))
            s->restart_identity = true;
        else
            accept2("continue", "identity");
        if (accept("cascade"))
            s->cascade = true;
        else
            accept("restrict");
        return s;
    }

    statement_ptr refresh_()
    {
        auto s = mk<refresh_statement>(here());
        expect("refresh");
        expect("materialized");
        expect("view");
        s->concurrently = accept("concurrently");
        s->name = qualified_name();
        if (accept("with"))
        {
            s->no_data = accept("no");
            expect("data");
        }
        return s;
    }

    statement_ptr lock_()
    {
        auto s = mk<lock_statement>(here());
        expect("lock");
        accept("table");
        do
        {
            accept("only");
            s->tables.push_back(qualified_name());
            accept_op("*");
        } while (accept(tk::comma));
        if (accept("in"))
        {
            static const char* const modes[] = {"access share", "row share", "row exclusive", "share update exclusive",
                                                "share row exclusive", "share", "exclusive", "access exclusive"};
            bool found = false;
            for (const char* m : modes)
            {
                std::vector<std::string> words;
                for (std::string_view r = m; !r.empty();)
                {
                    const size_t sp = r.find(' ');
                    words.emplace_back(r.substr(0, sp));
                    r = sp == std::string_view::npos ? std::string_view() : r.substr(sp + 1);
                }
                size_t k = 0;
                while (k < words.size() && kw(words[k], k))
                    ++k;
                if (k == words.size() && kw("mode", k))
                {
                    m_p += k;
                    s->mode = m;
                    found = true;
                    break;
                }
            }
            if (!found)
                fail();
            expect("mode");
        }
        if (accept("nowait"))
            s->nowait = true;
        return s;
    }

    // ── transactions, session, utilities ─────────────────────────────────────

    void transaction_modes(transaction_statement& t)
    {
        bool first = true;
        for (;;)
        {
            if (!first)
                accept(tk::comma);
            if (accept2("isolation", "level"))
            {
                if (accept("serializable"))
                    t.isolation = "serializable";
                else if (accept2("repeatable", "read"))
                    t.isolation = "repeatable read";
                else if (accept2("read", "committed"))
                    t.isolation = "read committed";
                else if (accept2("read", "uncommitted"))
                    t.isolation = "read uncommitted";
                else
                    fail();
            }
            else if (accept2("read", "only"))
                t.access = transaction_statement::rw::read_only;
            else if (accept2("read", "write"))
                t.access = transaction_statement::rw::read_write;
            else if (accept("deferrable"))
                t.deferrable = transaction_statement::deferrable_::yes;
            else if (accept2("not", "deferrable"))
                t.deferrable = transaction_statement::deferrable_::no;
            else
            {
                if (!first && m_k[m_p - 1].k == tk::comma)
                    fail();
                return;
            }
            first = false;
        }
    }

    void chain(transaction_statement& t)
    {
        if (accept("and"))
        {
            t.chain = !accept("no");
            expect("chain");
        }
    }

    statement_ptr transaction_()
    {
        using T = transaction_statement::type;
        auto s = mk<transaction_statement>(here());
        const std::string w = v();
        advance();
        if (w == "begin" || w == "start")
        {
            s->t = w == "begin" ? T::begin : T::start;
            if (w == "start")
                expect("transaction");
            else if (!accept("work"))
                accept("transaction");
            transaction_modes(*s);
        }
        else if (w == "savepoint")
        {
            s->t = T::savepoint;
            s->savepoint = col_id();
        }
        else if (w == "release")
        {
            s->t = T::release;
            accept("savepoint");
            s->savepoint = col_id();
        }
        else if (w == "commit" || w == "end")
        {
            s->t = T::commit;
            if (w == "commit" && accept("prepared"))
            {
                s->t = T::commit_prepared;
                s->savepoint = sconst();
                return s;
            }
            if (!accept("work"))
                accept("transaction");
            chain(*s);
        }
        else
        {
            s->t = T::rollback;
            if (w == "rollback" && accept("prepared"))
            {
                s->t = T::rollback_prepared;
                s->savepoint = sconst();
                return s;
            }
            if (!accept("work"))
                accept("transaction");
            if (w == "rollback" && accept("to"))
            {
                s->t = T::rollback_to;
                accept("savepoint");
                s->savepoint = col_id();
                return s;
            }
            chain(*s);
        }
        return s;
    }

    // A dotted setting name: search_path, plpgsql.extra_warnings.
    std::string var_name()
    {
        std::string n = col_id();
        while (at(tk::dot))
        {
            advance();
            n += "." + col_id();
        }
        return n;
    }

    // One value of SET: a word or a string as a string, a signed number as a number.
    expr_ptr var_value()
    {
        const loc_t at0 = here();
        if (at_number())
        {
            std::string n = numeric_only();
            auto c = mk<constant>(at0);
            c->t = n.find_first_of(".eE") == std::string::npos ? constant::type::integer : constant::type::numeric;
            c->value = std::move(n);
            return c;
        }
        if (at_sconst())
            return str_const(at0, sconst());
        if (kw("true") || kw("false") || kw("on"))
            return str_const(at0, m_v[m_p++]);
        return str_const(at0, name(nm::non_reserved));
    }

    statement_ptr set_()
    {
        const loc_t at0 = here();
        expect("set");
        if (accept("constraints"))
        {
            auto s = mk<set_constraints_statement>(at0);
            if (!accept("all"))
                s->names = qualified_list();
            if (accept("deferred"))
                s->deferred = true;
            else
                expect("immediate");
            return s;
        }
        auto s = mk<set_statement>(at0);
        if (kw("session") && kw("characteristics", 1))
        {
            m_p += 2;
            expect("as");
            s->characteristics = true;
        }
        else if (accept("local"))
            s->s = set_statement::scope::local;
        else if (!(kw("session") && kw("authorization", 1)))
            accept("session");
        if (s->characteristics || kw("transaction"))
        {
            expect("transaction");
            if (kw("snapshot"))
                fail(here(), "SET TRANSACTION SNAPSHOT is not supported", "0A000");
            s->name = "transaction";
            s->transaction = std::make_unique<transaction_statement>();
            transaction_modes(*s->transaction);
            return s;
        }
        if (kw("time") && kw("zone", 1))
        {
            m_p += 2;
            s->name = "timezone";
            if (accept("local") || accept("default"))
                s->to_default = true;
            else if (kw("interval"))
            {
                const loc_t i0 = here();
                type_name t;
                simple_type(t);
                s->values.push_back(typed_literal(i0, std::move(t)));
            }
            else
                s->values.push_back(var_value());
            return s;
        }
        const bool var = at(tk::word) && (kw("to", 1) || at_op("=", 1));
        if (!var && accept("schema"))
        {
            s->name = "search_path";
            s->values.push_back(str_const(here(), sconst()));
            return s;
        }
        if (!var && accept("names"))
        {
            s->name = "client_encoding";
            if (accept("default"))
                s->to_default = true;
            else if (at_sconst())
                s->values.push_back(str_const(here(), sconst()));
            else
                s->to_default = true;
            return s;
        }
        if (!var && kw("xml") && kw("option", 1))
        {
            m_p += 2;
            s->name = "xmloption";
            if (!kw("document") && !kw("content"))
                fail();
            s->values.push_back(str_const(here(), v()));
            advance();
            return s;
        }
        if (!var && accept("role"))
        {
            s->name = "role";
            s->values.push_back(var_value());
            return s;
        }
        if (kw("session") && kw("authorization", 1))
        {
            m_p += 2;
            s->name = "session_authorization";
            if (accept("default"))
                s->to_default = true;
            else
                s->values.push_back(var_value());
            return s;
        }
        s->name = var_name();
        if (accept2("from", "current"))
        {
            s->from_current = true;
            return s;
        }
        if (!accept("to") && !accept_op("="))
            fail();
        if (accept("default"))
        {
            s->to_default = true;
            return s;
        }
        // NULL alone: an empty list, refused for a setting that is no list.
        if (kw("null"))
        {
            s->values.push_back(mk<constant>(here()));
            advance();
            return s;
        }
        do
            s->values.push_back(var_value());
        while (accept(tk::comma));
        return s;
    }

    // The setting RESET and SHOW name: a variable, TIME ZONE, ...; "all" for ALL.
    std::string setting_name()
    {
        if (accept("all"))
            return "all";
        if (accept2("time", "zone"))
            return "timezone";
        if (kw("transaction") && kw("isolation", 1) && kw("level", 2))
            return m_p += 3, "transaction_isolation";
        if (accept2("session", "authorization"))
            return "session_authorization";
        return var_name();
    }

    statement_ptr explain_()
    {
        auto s = mk<explain_statement>(here());
        expect("explain");
        if (at(tk::lparen) && !starts_select(1) && !at(tk::lparen, 1))
            s->options = generic_options();
        else
        {
            if (accept("analyze") || accept("analyse"))
                s->options.push_back(opt("analyze"));
            if (accept("verbose"))
                s->options.push_back(opt("verbose"));
        }
        const loc_t at1 = here();
        const size_t first = m_p;
        s->stmt = statement_();
        switch (s->stmt->kind)
        {
        case stmt_kind::select:
        case stmt_kind::insert:
        case stmt_kind::update:
        case stmt_kind::delete_:
        case stmt_kind::execute:
            break;
        case stmt_kind::create_table:
            if (static_cast<create_table_statement&>(*s->stmt).as_query)
                break;
            [[fallthrough]];
        case stmt_kind::create_view:
            if (s->stmt->kind == stmt_kind::create_view && static_cast<create_view_statement&>(*s->stmt).materialized)
                break;
            [[fallthrough]];
        default:
            fail(at1, "syntax error at or near \"" + raw(first) + "\"");
        }
        return s;
    }

    statement_ptr declare_()
    {
        const loc_t at0 = here();
        expect("declare");
        auto s = mk<declare_cursor_statement>(at0);
        s->name = col_id();
        for (;;)
        {
            if (accept("binary"))
                s->binary = true;
            else if (accept("insensitive") || accept("asensitive"))
                continue;
            else if (accept("scroll"))
                s->scroll = true;
            else if (kw("no") && kw("scroll", 1))
                m_p += 2, s->no_scroll = true;
            else
                break;
        }
        if (s->scroll && s->no_scroll)
            fail(at0, "cannot specify both SCROLL and NO SCROLL", "42P11");
        expect("cursor");
        if (accept("with"))
            expect("hold"), s->hold = true;
        else if (accept("without"))
            expect("hold");
        expect("for");
        const loc_t q = here();
        statement_ptr inner = preparable();
        if (inner->kind != stmt_kind::select)
            fail(q, "DECLARE CURSOR must not contain data-modifying statements in WITH", "0A000");
        s->query = std::move(inner);
        return s;
    }

    statement_ptr fetch_()
    {
        const loc_t at0 = here();
        auto s = mk<fetch_statement>(at0);
        s->move = kw("move");
        advance();
        using D = fetch_statement::dir;
        const auto count = [&] {
            const std::string n = numeric_only();
            errno = 0;
            const long long v = std::strtoll(n.c_str(), nullptr, 10);
            if (errno || n.find('.') != std::string::npos)
                fail();
            return static_cast<int64_t>(v);
        };
        if (accept("next"))
            s->d = D::forward;
        else if (accept("prior"))
            s->d = D::backward;
        else if (accept("first"))
            s->d = D::absolute;
        else if (accept("last"))
            s->d = D::absolute, s->count = -1;
        else if (accept("absolute"))
            s->d = D::absolute, s->count = count();
        else if (accept("relative"))
            s->d = D::relative, s->count = count();
        else if (accept("all"))
            s->all = true;
        else if (kw("forward") || kw("backward"))
        {
            s->d = kw("backward") ? D::backward : D::forward;
            advance();
            if (accept("all"))
                s->all = true;
            else if (at_number())
                s->count = count();
        }
        else if (at_number())
        {
            s->count = count();
            if (s->count < 0)
                s->d = D::backward, s->count = -s->count;
        }
        if (!accept("from"))
            accept("in");
        s->name = col_id();
        return s;
    }

    statement_ptr prepare_()
    {
        const loc_t at0 = here();
        expect("prepare");
        if (kw("transaction"))
        {
            advance();
            auto t = mk<transaction_statement>(at0);
            t->t = transaction_statement::type::prepare;
            t->savepoint = sconst();
            return t;
        }
        auto s = mk<prepare_statement>(at0);
        s->name = col_id();
        if (accept(tk::lparen))
        {
            do
                s->types.push_back(type_());
            while (accept(tk::comma));
            expect(tk::rparen);
        }
        expect("as");
        s->stmt = preparable();
        return s;
    }

    statement_ptr execute_()
    {
        auto s = mk<execute_statement>(here());
        expect("execute");
        s->name = col_id();
        if (accept(tk::lparen))
        {
            s->params = expr_list();
            expect(tk::rparen);
        }
        return s;
    }

    statement_ptr comment_()
    {
        auto s = mk<comment_statement>(here());
        expect("comment");
        expect("on");
        static constexpr std::string_view plain[] = {"table", "column", "index", "sequence", "view", "schema",
                                                     "type", "extension", "domain", "database", "collation"};
        if (accept2("materialized", "view"))
            s->object = "materialized view";
        else if (accept("constraint"))
        {
            s->object = "constraint";
            s->constraint = col_id();
            expect("on");
            if (accept("domain"))
                s->object = "domain constraint";
        }
        else if (accept("trigger"))
        {
            s->object = "trigger";
            s->constraint = col_id();
            expect("on");
        }
        else if (at(tk::word) && std::find(std::begin(plain), std::end(plain), v()) != std::end(plain))
        {
            s->object = v();
            advance();
        }
        else
            fail();
        s->name = any_name();
        if (s->object == "column" && s->name.parts.size() < 2)
            fail(s->name.loc, "column name must be qualified");
        expect("is");
        if (accept("null"))
            s->null_text = true;
        else
            s->text = sconst();
        return s;
    }

    // ── roles and privileges ─────────────────────────────────────────────────

    role_spec role_spec_()
    {
        role_spec r;
        r.loc = here();
        using R = role_spec::type;
        if (accept("public"))
            r.t = R::public_;
        else if (accept("current_user"))
            r.t = R::current_user;
        else if (accept("current_role"))
            r.t = R::current_role;
        else if (accept("session_user"))
            r.t = R::session_user;
        else
            r.name = name(nm::non_reserved);
        if (r.t != R::name)
            r.name = m_v[m_p - 1];
        return r;
    }

    std::vector<role_spec> role_list()
    {
        std::vector<role_spec> out;
        do
            out.push_back(role_spec_());
        while (accept(tk::comma));
        return out;
    }

    std::vector<std::string> role_names()
    {
        std::vector<std::string> out;
        do
            out.push_back(name(nm::non_reserved));
        while (accept(tk::comma));
        return out;
    }

    // GRANT/REVOKE: privileges ON objects, or roles TO roles.
    statement_ptr grant_()
    {
        const loc_t at0 = here();
        const bool grant = accept("grant");
        if (!grant)
            expect("revoke");
        bool grant_option = false, admin_option = false, no_inherit = false, no_set = false;
        if (!grant)
        {
            // REVOKE GRANT OPTION FOR / ADMIN OPTION FOR / INHERIT OPTION FOR / SET OPTION FOR.
            if ((kw("grant") || kw("admin") || kw("inherit") || kw("set")) && kw("option", 1) && kw("for", 2))
            {
                const std::string w = v();
                m_p += 3;
                grant_option = w == "grant";
                admin_option = w == "admin";
                no_inherit = w == "inherit";
                no_set = w == "set";
            }
        }
        std::vector<std::string> privs;
        std::vector<std::vector<std::string>> cols;
        bool all = false;
        if (kw("all") && (kw("privileges", 1) || kw("on", 1) || at(tk::lparen, 1)))
        {
            advance();
            accept("privileges");
            all = true;
            if (at(tk::lparen))
                cols.push_back(paren_names());
        }
        else
            do
            {
                privs.push_back(name(nm::label));
                cols.emplace_back(at(tk::lparen) ? paren_names() : std::vector<std::string>{});
            } while (accept(tk::comma));
        if (accept("on"))
        {
            if (admin_option || no_inherit || no_set)
                fail();
            auto s = mk<grant_statement>(at0);
            s->grant = grant;
            s->grant_option = grant_option;
            using T = grant_statement::target;
            for (std::string& p : privs)
            {
                if (p == "temp")
                    p = "temporary";
                static constexpr std::string_view known[] = {"select", "insert", "update", "delete", "truncate",
                                                             "references", "trigger", "usage", "create", "connect",
                                                             "temporary", "execute", "maintain"};
                if (std::find(std::begin(known), std::end(known), p) == std::end(known))
                    fail(at0, "unrecognized privilege type \"" + p + "\"", "42601");
            }
            s->privileges = std::move(privs);
            s->columns = std::move(cols);
            if (kw("all") && (kw("tables", 1) || kw("sequences", 1) || kw("functions", 1) || kw("procedures", 1) ||
                              kw("routines", 1)))
            {
                const std::string w = v(1);
                m_p += 2;
                expect("in");
                expect("schema");
                s->on = w == "tables" ? T::all_tables : w == "sequences" ? T::all_sequences : T::all_functions;
                for (const std::string& n : name_list())
                {
                    qname q;
                    q.parts.push_back(n);
                    s->objects.push_back(std::move(q));
                }
            }
            else if (accept("schema") || accept("database") || accept("language"))
            {
                const std::string w = m_v[m_p - 1];
                s->on = w == "schema" ? T::schema : w == "database" ? T::database : T::language;
                for (const std::string& n : name_list())
                {
                    qname q;
                    q.parts.push_back(n);
                    s->objects.push_back(std::move(q));
                }
            }
            else if (accept("function") || accept("procedure") || accept("routine"))
            {
                s->on = T::function;
                do
                {
                    s->objects.push_back(any_name());
                    if (at(tk::lparen))
                        skip_parens();
                } while (accept(tk::comma));
            }
            else
            {
                if (accept("sequence"))
                    s->on = T::sequence;
                else if (accept("type"))
                    s->on = T::type;
                else if (accept("domain"))
                    s->on = T::domain;
                else
                    accept("table");
                s->objects = qualified_list();
            }
            if (grant)
                expect("to");
            else
                expect("from");
            s->grantees = role_list();
            if (grant && accept("with"))
            {
                expect("grant");
                expect("option");
                s->grant_option = true;
            }
            if (accept2("granted", "by"))
                s->granted_by = role_spec_();
            if (!grant)
            {
                if (accept("cascade"))
                    s->cascade = true;
                else if (accept("restrict"))
                    s->restrict = true;
            }
            return s;
        }
        // Roles: plain names, no columns, no ALL.
        if (all || grant_option)
            fail();
        for (const auto& c : cols)
            if (!c.empty())
                fail();
        auto s = mk<grant_role_statement>(at0);
        s->grant = grant;
        s->admin_option = admin_option;
        s->no_inherit = no_inherit;
        s->no_set = no_set;
        s->roles = std::move(privs);
        if (grant)
            expect("to");
        else
            expect("from");
        s->grantees = role_list();
        if (grant)
            while (accept("with") || accept(tk::comma))
            {
                if (!accept("admin") && !accept("inherit") && !accept("set"))
                    fail();
                const std::string what = m_v[m_p - 1];
                bool on = true;
                if (accept("option") || accept("true"))
                    on = true;
                else if (accept("false"))
                    on = false;
                else
                    fail();
                if (what == "admin")
                    s->admin_option = on;
                else if (what == "inherit")
                    s->no_inherit = !on;
                else
                    s->no_set = !on;
            }
        if (accept2("granted", "by"))
            s->granted_by = role_spec_();
        if (!grant)
        {
            if (accept("cascade"))
                s->cascade = true;
            else if (accept("restrict"))
                s->restrict = true;
        }
        return s;
    }

    // ( ... ) taken whole, as a function's argument types in GRANT ... ON FUNCTION f(int).
    void skip_parens()
    {
        expect(tk::lparen);
        int depth = 1;
        while (depth > 0)
        {
            if (!peek())
                fail();
            if (at(tk::lparen))
                ++depth;
            else if (at(tk::rparen))
                --depth;
            advance();
        }
    }

    // CREATE/ALTER ROLE's options, after the name and an optional WITH.
    void role_options(std::vector<option>& out, bool create)
    {
        for (;;)
        {
            const loc_t at1 = here();
            if (accept("password") || accept2("encrypted", "password"))
            {
                option o = opt("password");
                if (!accept("null"))
                {
                    o.k = option::kind::string;
                    o.value = sconst();
                }
                o.loc = at1;
                out.push_back(std::move(o));
            }
            else if (kw("unencrypted") && kw("password", 1))
                fail(at1, "UNENCRYPTED PASSWORD is no longer supported", "0A000");
            else if (accept2("connection", "limit"))
            {
                option o = opt("connection limit", option::kind::number, numeric_only());
                o.loc = at1;
                out.push_back(std::move(o));
            }
            else if (accept2("valid", "until"))
            {
                option o = opt("valid until", option::kind::string, sconst());
                o.loc = at1;
                out.push_back(std::move(o));
            }
            else if (create && (accept2("in", "role") || accept2("in", "group")))
            {
                option o = opt("in role", option::kind::list);
                o.list = role_names();
                out.push_back(std::move(o));
            }
            else if (create && (accept("role") || accept("user") || accept("admin")))
            {
                const std::string w = m_v[m_p - 1];
                option o = opt(w == "admin" ? "admin" : "role", option::kind::list);
                o.list = role_names();
                out.push_back(std::move(o));
            }
            else if (create && accept("sysid"))
                out.push_back(opt("sysid", option::kind::number, numeric_only()));
            else if (at(tk::word) && !kw("rename") && !kw("set") && !kw("reset") && !kw("in"))
            {
                static constexpr std::string_view flags[] = {
                    "superuser", "nosuperuser", "createdb", "nocreatedb", "createrole", "nocreaterole",
                    "inherit", "noinherit", "login", "nologin", "replication", "noreplication",
                    "bypassrls", "nobypassrls"};
                if (std::find(std::begin(flags), std::end(flags), v()) == std::end(flags))
                    fail(at1, "unrecognized role option \"" + v() + "\"", "42601");
                option o = opt(v());
                o.loc = at1;
                advance();
                out.push_back(std::move(o));
            }
            else
                return;
        }
    }

    // CREATE ROLE/USER/GROUP, after CREATE.
    statement_ptr create_role(loc_t at0)
    {
        auto s = mk<role_statement>(at0);
        s->t = role_statement::type::create;
        s->user = accept("user");
        if (!s->user && !accept("group"))
            expect("role");
        s->names.push_back(role_spec_());
        accept("with");
        role_options(s->options, true);
        return s;
    }

    // ALTER ROLE/USER/GROUP, after ALTER.
    statement_ptr alter_role(loc_t at0)
    {
        auto s = mk<role_statement>(at0);
        s->t = role_statement::type::alter;
        const bool group = accept("group");
        if (!group && !accept("user"))
            expect("role");
        s->names.push_back(role_spec_());
        if (group)
        {
            // ALTER GROUP g ADD/DROP USER u, ...: membership, as GRANT/REVOKE g TO/FROM u.
            if (accept("rename"))
            {
                expect("to");
                s->new_name = name(nm::non_reserved);
                return s;
            }
            auto g = mk<grant_role_statement>(at0);
            if (accept("add"))
                g->grant = true;
            else
            {
                expect("drop");
                g->grant = false;
            }
            expect("user");
            g->roles.push_back(s->names[0].name);
            g->grantees = role_list();
            return g;
        }
        if (accept("rename"))
        {
            expect("to");
            s->new_name = name(nm::non_reserved);
            return s;
        }
        if (accept2("in", "database"))
        {
            option o = opt("in database", option::kind::word, col_id());
            s->options.push_back(std::move(o));
        }
        if (accept("set"))
        {
            option o = opt("set", option::kind::list);
            o.value = var_name();
            if (accept2("from", "current"))
                o.k = option::kind::star;
            else
            {
                if (!accept("to") && !accept_op("="))
                    fail();
                if (accept("default"))
                    o.k = option::kind::none;
                else
                    do
                    {
                        const expr_ptr e = var_value();
                        o.list.push_back(e->kind == expr_kind::constant ? static_cast<const constant&>(*e).value
                                                                        : to_sql(*e));
                    } while (accept(tk::comma));
            }
            s->options.push_back(std::move(o));
            return s;
        }
        if (accept("reset"))
        {
            option o = opt("reset", option::kind::word);
            o.value = accept("all") ? std::string("all") : var_name();
            s->options.push_back(std::move(o));
            return s;
        }
        accept("with");
        role_options(s->options, false);
        if (s->options.empty())
            fail();
        return s;
    }

    // DROP ROLE/USER/GROUP and DROP OWNED BY, after DROP.
    statement_ptr drop_role(loc_t at0)
    {
        auto s = mk<role_statement>(at0);
        if (accept("owned"))
        {
            expect("by");
            s->t = role_statement::type::drop_owned;
            s->names = role_list();
            if (accept("cascade"))
                s->options.push_back(opt("cascade"));
            else
                accept("restrict");
            return s;
        }
        s->t = role_statement::type::drop;
        if (!accept("user") && !accept("group"))
            expect("role");
        s->if_exists = if_exists();
        s->names = role_list();
        return s;
    }

    statement_ptr reassign_()
    {
        auto s = mk<role_statement>(here());
        expect("reassign");
        expect("owned");
        expect("by");
        s->t = role_statement::type::reassign_owned;
        s->names = role_list();
        expect("to");
        s->to = role_spec_();
        return s;
    }

    statement_ptr statement_()
    {
        depth_guard d(*this);
        const ptok* t = peek();
        if (!t)
            fail();
        const loc_t at0 = t->off;
        if (t->k == tk::lparen)
        {
            m_top_select = true;
            statement_ptr s = preparable();
            m_top_select = false;
            return s;
        }
        if (t->k != tk::word)
            fail();
        const std::string w = v();
        if (w == "select" || w == "values" || w == "table" || w == "with")
        {
            m_top_select = true;
            statement_ptr s = preparable();
            m_top_select = false;
            return s;
        }
        if (w == "insert" || w == "update" || w == "delete")
            return preparable();
        if (w == "merge")
            fail(here(), "MERGE is not supported: INSERT ... ON CONFLICT DO UPDATE upserts", "0A000");
        if (w == "copy")
            return copy_();
        if (w == "create")
            return create_();
        if (w == "alter")
            return alter_();
        if (w == "drop")
            return drop_();
        if (w == "truncate")
            return truncate_();
        if (w == "refresh")
            return refresh_();
        if (w == "lock")
            return lock_();
        if (w == "vacuum" || w == "analyze" || w == "analyse")
            return vacuum_();
        if (w == "repack" || w == "cluster")
            return repack_();
        if (w == "reindex")
            return reindex_();
        if (w == "begin" || w == "start" || w == "commit" || w == "end" || w == "rollback" || w == "abort" ||
            w == "savepoint" || w == "release")
            return transaction_();
        if (w == "set")
            return set_();
        if (w == "reset")
        {
            advance();
            auto s = mk<reset_statement>(at0);
            s->name = setting_name();
            if (s->name == "all")
                s->name.clear();
            return s;
        }
        if (w == "show")
        {
            advance();
            auto s = mk<show_statement>(at0);
            s->name = setting_name();
            return s;
        }
        if (w == "declare")
            return declare_();
        if (w == "fetch" || w == "move")
            return fetch_();
        if (w == "close")
        {
            advance();
            auto s = mk<close_cursor_statement>(at0);
            if (!accept("all"))
                s->name = col_id();
            return s;
        }
        if (w == "explain")
            return explain_();
        if (w == "prepare")
            return prepare_();
        if (w == "execute")
            return execute_();
        if (w == "deallocate")
        {
            advance();
            accept("prepare");
            auto s = mk<deallocate_statement>(at0);
            if (!accept("all"))
                s->name = col_id();
            return s;
        }
        if (w == "comment")
            return comment_();
        if (w == "grant" || w == "revoke")
            return grant_();
        if (w == "reassign")
            return reassign_();
        if (w == "do")
        {
            advance();
            auto s = mk<do_statement>(at0);
            bool code = false;
            for (int k = 0; k < 2 && peek(); ++k)
            {
                if (accept("language"))
                {
                    if (!s->language.empty())
                        fail();
                    s->language = at_sconst() ? sconst() : name(nm::non_reserved);
                }
                else if (!code && at_sconst())
                {
                    s->code = sconst();
                    code = true;
                }
                else
                    break;
            }
            if (!code)
                fail();
            return s;
        }
        if (w == "call")
        {
            advance();
            auto s = mk<call_statement>(at0);
            s->call = a_expr();
            if (!s->call || s->call->kind != expr_kind::func)
                fail();
            return s;
        }
        if (w == "wait" && kw("for", 1))
        {
            advance();
            advance();
            expect("lsn");
            auto s = mk<wait_statement>(at0);
            s->lsn = sconst();
            if (accept("with"))
                s->options = generic_options();
            return s;
        }
        if (w == "checkpoint")
        {
            advance();
            auto s = mk<checkpoint_statement>(at0);
            if (at(tk::lparen))
                s->options = generic_options();
            return s;
        }
        if (w == "discard")
        {
            advance();
            auto s = mk<discard_statement>(at0);
            if (accept("all") || accept("plans") || accept("sequences") || accept("temp"))
                s->what = m_v[m_p - 1];
            else if (accept("temporary"))
                s->what = "temp";
            else
                fail();
            return s;
        }
        if (w == "listen" || w == "unlisten")
        {
            advance();
            auto s = mk<listen_statement>(at0);
            s->unlisten = w == "unlisten";
            if (s->unlisten && accept_op("*"))
                s->channel = "*";
            else
                s->channel = col_id();
            return s;
        }
        if (w == "notify")
        {
            advance();
            auto s = mk<notify_statement>(at0);
            s->channel = col_id();
            if (accept(tk::comma))
            {
                s->has_payload = true;
                s->payload = sconst();
            }
            return s;
        }
        fail();
    }

    std::string_view m_t;
    parse_options m_o;
    std::vector<ptok> m_k;
    std::vector<std::string> m_v;
    size_t m_p = 0;
    size_t m_bad = npos;
    std::string m_bad_msg;
    const char* m_bad_state = "42601";
    std::string m_bad_hint, m_pending_hint;   // a lexer error's hint, and the one its token is being read with
    std::string m_bad_detail, m_pending_detail;
    size_t m_open = npos;
    int m_depth = 0;
    int m_nest = 0;
    bool m_top_select = false;
    bool m_label_ok = false;   // a word operator that ends a target is that target's label
    bool m_b = false;
};

uint32_t char_position(std::string_view t, size_t off)
{
    uint32_t n = 1;
    for (size_t i = 0; i < off && i < t.size(); ++i)
        if ((static_cast<unsigned char>(t[i]) & 0xc0) != 0x80)
            ++n;
    return n;
}

}   // namespace

bool parse(std::string_view text, std::vector<statement_ptr>& out, parse_error& err)
{
    return parse(text, out, err, parse_options{});
}

bool parse(std::string_view text, std::vector<statement_ptr>& out, parse_error& err, const parse_options& o)
{
    out.clear();
    err.warnings.clear();
    // Postgres checks a query's encoding before it parses it, and names no position.
    if (!utf8::valid(text))
    {
        err.sqlstate = "22021";
        err.message = bad_utf8(text);
        err.position = 0;
        return false;
    }
    err.truncated.clear();
    g_truncated = &err.truncated;
    struct reset
    {
        ~reset() { g_truncated = nullptr; }
    } r;
    std::optional<parser> p;
    // The scanner warns of what it read before the parser stops, as Postgres' scanner runs one token ahead.
    const auto warn = [&](size_t upto) {
        if (p)
            for (auto& [off, w] : p->m_warnings)
                if (off <= upto)
                {
                    w.position = char_position(text, off);
                    err.warnings.push_back(std::move(w));
                }
    };
    try
    {
        p.emplace(text, o);
        p->statements(out);
        warn(npos);
        return true;
    }
    catch (const failure& f)
    {
        warn(f.off);
        out.clear();
        err.sqlstate = f.sqlstate;
        err.message = f.message;
        err.hint = f.hint;
        err.detail = f.detail;
        err.position = f.off == npos ? 0 : char_position(text, f.off);
        return false;
    }
}

}   // namespace socketley::sql::ast
