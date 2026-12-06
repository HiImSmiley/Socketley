// jsonpath (plan sqldb_P61 6.3): its scanner and grammar as jsonpath_scan.l and jsonpath_gram.y read a path, the text
// jsonpath_out writes for one, and jsonpath_exec.c's evaluation over a jsonb document in lax and strict mode.
#include "db_jsonpath.h"

#include <cmath>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <set>

#include <strings.h>

#include "../../shared/json/json_escape.h"
#include "db_datetime.h"
#include "db_funcs_registry.h"
#include "db_json.h"
#include "db_numeric.h"
#include "db_txn.h"
#include "db_tzabbrev.h"

namespace socketley::sql::db::jsonpath
{

namespace
{

using fn::err;

// ── the parse tree ──────────────────────────────────────────────────────────

enum class op : uint8_t
{
    null_, boolean, number, string, variable, root, current, last,
    key, any_key, any_array, index_array, any, filter,
    and_, or_, not_, is_unknown, exists, eq, ne, lt, gt, le, ge, starts_with, like_regex,
    add, sub, mul, div, mod, plus, minus,
    m_type, m_size, m_abs, m_floor, m_ceiling, m_double, m_keyvalue, m_bigint, m_boolean, m_date, m_integer,
    m_number, m_string, m_decimal, m_datetime, m_time, m_time_tz, m_timestamp, m_timestamp_tz,
    m_replace, m_lower, m_upper, m_ltrim, m_rtrim, m_btrim, m_initcap, m_split_part
};

// The like_regex flags as jsonpath.h numbers them.
enum : uint32_t { re_icase = 1, re_dotall = 2, re_mline = 4, re_wspace = 8, re_quote = 16 };

constexpr uint32_t level_last = UINT32_MAX;

struct node
{
    op k{op::null_};
    bool b{false};
    std::string s;         // a string, a key, a variable's name, a like_regex pattern
    numeric n;             // a number
    int a{-1}, c{-1};      // the argument (or left operand) and the right operand
    int next{-1};          // the accessor after this item
    std::vector<std::pair<int, int>> subs;   // an index array's subscripts, `to` -1 for a single one
    uint32_t first{0}, last{0};               // .** levels
    uint32_t flags{0};                        // like_regex
};

struct tree
{
    bool lax{true};
    int root{-1};
    std::vector<node> nodes;
};

const char* op_name(op k)
{
    switch (k)
    {
    case op::and_: return "&&";
    case op::or_: return "||";
    case op::eq: return "==";
    case op::ne: return "!=";
    case op::lt: return "<";
    case op::gt: return ">";
    case op::le: return "<=";
    case op::ge: return ">=";
    case op::add:
    case op::plus: return "+";
    case op::sub:
    case op::minus: return "-";
    case op::mul: return "*";
    case op::div: return "/";
    case op::mod: return "%";
    case op::m_type: return "type";
    case op::m_size: return "size";
    case op::m_abs: return "abs";
    case op::m_floor: return "floor";
    case op::m_ceiling: return "ceiling";
    case op::m_double: return "double";
    case op::m_datetime: return "datetime";
    case op::m_keyvalue: return "keyvalue";
    case op::starts_with: return "starts with";
    case op::like_regex: return "like_regex";
    case op::m_bigint: return "bigint";
    case op::m_boolean: return "boolean";
    case op::m_date: return "date";
    case op::m_decimal: return "decimal";
    case op::m_integer: return "integer";
    case op::m_number: return "number";
    case op::m_string: return "string";
    case op::m_time: return "time";
    case op::m_time_tz: return "time_tz";
    case op::m_timestamp: return "timestamp";
    case op::m_timestamp_tz: return "timestamp_tz";
    case op::m_replace: return "replace";
    case op::m_lower: return "lower";
    case op::m_upper: return "upper";
    case op::m_ltrim: return "ltrim";
    case op::m_rtrim: return "rtrim";
    case op::m_btrim: return "btrim";
    case op::m_initcap: return "initcap";
    case op::m_split_part: return "split_part";
    default: return "?";
    }
}

// ── the scanner ─────────────────────────────────────────────────────────────

enum class tk : uint8_t
{
    end, integer, real, string, variable, ident, punct, and_, or_, not_, any, lt, le, eq, ne, ge, gt, failed
};

// The keywords, as checkKeyword finds them: in any case but null, true and false.
enum class kw : uint8_t
{
    none, is, to, abs, lax, date, flag, last, null_, size, time, true_, type, with, false_, floor, bigint, double_,
    exists, number, starts, strict, string, boolean, ceiling, decimal, integer, time_tz, unknown, datetime, keyvalue,
    timestamp, like_regex, timestamp_tz, lower, upper, ltrim, rtrim, btrim, initcap, replace, split_part
};

struct token
{
    tk t{tk::end};
    std::string text;      // the value: an identifier or string after its escapes, a number's digits
    std::string at;        // what yytext holds when this token is refused, empty for the end of the input
    char ch{0};            // a punctuation character
    kw word{kw::none};
    db_error fail;         // a scanner error, raised when the parser reaches this token
};

struct parse_failure
{
    db_error e;
};

bool special(unsigned char c)
{
    return std::strchr("?%$.[]{}()|&!=<>@#,*:-+/\\\" \t\n\r\f", c) != nullptr && c != 0;
}
bool blank(unsigned char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'; }
bool other(unsigned char c) { return !special(c); }

kw keyword_of(std::string_view s)
{
    static const std::pair<const char*, kw> words[] = {
        {"is", kw::is}, {"to", kw::to}, {"abs", kw::abs}, {"lax", kw::lax}, {"date", kw::date}, {"flag", kw::flag},
        {"last", kw::last}, {"null", kw::null_}, {"size", kw::size}, {"time", kw::time}, {"true", kw::true_},
        {"type", kw::type}, {"with", kw::with}, {"false", kw::false_}, {"floor", kw::floor}, {"bigint", kw::bigint},
        {"double", kw::double_}, {"exists", kw::exists}, {"number", kw::number}, {"starts", kw::starts},
        {"strict", kw::strict}, {"string", kw::string}, {"boolean", kw::boolean}, {"ceiling", kw::ceiling},
        {"decimal", kw::decimal}, {"integer", kw::integer}, {"time_tz", kw::time_tz}, {"unknown", kw::unknown},
        {"datetime", kw::datetime}, {"keyvalue", kw::keyvalue}, {"timestamp", kw::timestamp},
        {"like_regex", kw::like_regex}, {"timestamp_tz", kw::timestamp_tz}, {"lower", kw::lower},
        {"upper", kw::upper}, {"ltrim", kw::ltrim}, {"rtrim", kw::rtrim}, {"btrim", kw::btrim},
        {"initcap", kw::initcap}, {"replace", kw::replace}, {"split_part", kw::split_part}};
    for (const auto& [w, k] : words)
    {
        const std::string_view word(w);
        if (word.size() != s.size())
            continue;
        bool same = true, exact = true;
        for (size_t i = 0; i < s.size(); ++i)
        {
            const char c = s[i];
            if (c != word[i])
                exact = false;
            if (std::tolower(static_cast<unsigned char>(c)) != word[i])
                same = false;
        }
        if (!same)
            continue;
        if ((k == kw::null_ || k == kw::true_ || k == kw::false_) && !exact)
            return kw::none;
        return k;
    }
    return kw::none;
}

db_error syntax(std::string_view message, const token& at)
{
    if (at.at.empty())
        return err("42601", std::string(message) + " at end of jsonpath input");
    return err("42601", std::string(message) + " at or near \"" + at.at + "\" of jsonpath input");
}

db_error invalid(std::string detail)
{
    return db_error{"42601", "invalid input syntax for type jsonpath", std::move(detail)};
}

class scanner
{
public:
    explicit scanner(std::string_view in) : m_in(in) {}

    std::vector<token> all()
    {
        std::vector<token> out;
        for (;;)
        {
            token t = next();
            const bool stop = t.t == tk::end || t.t == tk::failed;
            out.push_back(std::move(t));
            if (stop)
                break;
        }
        return out;
    }

private:
    size_t peek_len(size_t from, bool (*cls)(unsigned char)) const
    {
        size_t i = from;
        while (i < m_in.size() && cls(static_cast<unsigned char>(m_in[i])))
            ++i;
        return i - from;
    }

    static bool dec(unsigned char c) { return c >= '0' && c <= '9'; }

    // A run of digits of `cls` with single underscores between them, from `p`; 0 for none.
    size_t digits(size_t p, bool (*cls)(unsigned char)) const
    {
        if (p >= m_in.size() || !cls(static_cast<unsigned char>(m_in[p])))
            return 0;
        size_t i = p + 1;
        for (;;)
        {
            if (i < m_in.size() && cls(static_cast<unsigned char>(m_in[i])))
                ++i;
            else if (i + 1 < m_in.size() && m_in[i] == '_' && cls(static_cast<unsigned char>(m_in[i + 1])))
                i += 2;
            else
                break;
        }
        return i - p;
    }

    size_t decinteger(size_t p) const
    {
        if (p >= m_in.size() || !dec(static_cast<unsigned char>(m_in[p])))
            return 0;
        if (m_in[p] == '0')
            return 1;
        return digits(p, dec);
    }

    size_t decimal(size_t p) const
    {
        if (const size_t i = decinteger(p); i && p + i < m_in.size() && m_in[p + i] == '.')
            return i + 1 + digits(p + i + 1, dec);
        if (p < m_in.size() && m_in[p] == '.')
            if (const size_t d = digits(p + 1, dec))
                return 1 + d;
        return 0;
    }

    // {real} (sign_only false) or {realfail} (true) from p.
    size_t real(size_t p, bool sign_only) const
    {
        size_t best = 0;
        for (const size_t base : {decimal(p), decinteger(p)})
        {
            if (!base)
                continue;
            size_t i = p + base;
            if (i >= m_in.size() || (m_in[i] != 'e' && m_in[i] != 'E'))
                continue;
            ++i;
            const bool sign = i < m_in.size() && (m_in[i] == '+' || m_in[i] == '-');
            if (sign_only)
            {
                if (sign)
                    best = std::max(best, i + 1 - p);
                continue;
            }
            if (sign)
                ++i;
            if (const size_t d = digits(i, dec))
                best = std::max(best, i + d - p);
        }
        return best;
    }

    size_t prefixed(size_t p, char lower, bool (*cls)(unsigned char)) const
    {
        if (p + 2 < m_in.size() + 1 && p + 1 < m_in.size() && m_in[p] == '0' &&
            std::tolower(static_cast<unsigned char>(m_in[p + 1])) == lower)
            if (const size_t d = digits(p + 2, cls))
                return 2 + d;
        return 0;
    }

    size_t junk(size_t base, size_t p) const
    {
        return base && p + base < m_in.size() && other(static_cast<unsigned char>(m_in[p + base])) ? base + 1 : 0;
    }

    static bool hexd(unsigned char c) { return std::isxdigit(c) != 0; }
    static bool octd(unsigned char c) { return c >= '0' && c <= '7'; }
    static bool bind(unsigned char c) { return c == '0' || c == '1'; }

    static int hexval(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }

    static void put_utf8(std::string& out, uint32_t cp)
    {
        if (cp < 0x80)
            out += static_cast<char>(cp);
        else if (cp < 0x800)
        {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
        else if (cp < 0x10000)
        {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
        else
        {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    // One code point of an escape into `out`, \u0000 refused as text cannot hold it.
    static bool add_char(std::string& out, uint32_t cp, db_error& e)
    {
        if (cp == 0)
        {
            e = db_error{"22P05", "unsupported Unicode escape sequence", "\\u0000 cannot be converted to text."};
            return false;
        }
        if (cp > 0x10FFFF)
        {
            e = err("22P05", "invalid Unicode code point");
            return false;
        }
        put_utf8(out, cp);
        return true;
    }

    // An escape inside an identifier, a string or a quoted variable at m_pos (a backslash); false with `e` set.
    bool escape(std::string& out, db_error& e)
    {
        const size_t p = m_pos;
        if (p + 1 >= m_in.size())
        {
            e = syntax("unexpected end after backslash", token{tk::failed, {}, "\\", 0, kw::none, {}});
            return false;
        }
        const char c = m_in[p + 1];
        // A run of \u escapes, read together so a surrogate pair makes one character.
        if (c == 'u')
        {
            int hi = -1;
            size_t i = p;
            while (i + 1 < m_in.size() && m_in[i] == '\\' && m_in[i + 1] == 'u')
            {
                size_t j = i + 2;
                uint32_t cp = 0;
                bool ok = false;
                if (j < m_in.size() && m_in[j] == '{')
                {
                    size_t k = j + 1, n = 0;
                    while (k < m_in.size() && n < 6 && hexval(m_in[k]) >= 0)
                        cp = (cp << 4) | static_cast<uint32_t>(hexval(m_in[k++])), ++n;
                    if (n >= 1 && k < m_in.size() && m_in[k] == '}')
                        ok = true, j = k + 1;
                    else
                        j = k;
                }
                else
                {
                    size_t n = 0;
                    while (j < m_in.size() && n < 4 && hexval(m_in[j]) >= 0)
                        cp = (cp << 4) | static_cast<uint32_t>(hexval(m_in[j++])), ++n;
                    ok = n == 4;
                }
                if (!ok)
                {
                    e = syntax("invalid Unicode escape sequence",
                               token{tk::failed, {}, std::string(m_in.substr(p, j - p)), 0, kw::none, {}});
                    return false;
                }
                if (cp >= 0xD800 && cp <= 0xDBFF)
                {
                    if (hi != -1)
                    {
                        e = invalid("Unicode high surrogate must not follow a high surrogate.");
                        return false;
                    }
                    hi = static_cast<int>(cp);
                }
                else if (cp >= 0xDC00 && cp <= 0xDFFF)
                {
                    if (hi == -1)
                    {
                        e = invalid("Unicode low surrogate must follow a high surrogate.");
                        return false;
                    }
                    if (!add_char(out, 0x10000 + ((static_cast<uint32_t>(hi) - 0xD800) << 10) + (cp - 0xDC00), e))
                        return false;
                    hi = -1;
                }
                else
                {
                    if (hi != -1)
                    {
                        e = invalid("Unicode low surrogate must follow a high surrogate.");
                        return false;
                    }
                    if (!add_char(out, cp, e))
                        return false;
                }
                i = j;
            }
            if (hi != -1)
            {
                e = invalid("Unicode low surrogate must follow a high surrogate.");
                return false;
            }
            m_pos = i;
            return true;
        }
        if (c == 'x')
        {
            const int h1 = p + 2 < m_in.size() ? hexval(m_in[p + 2]) : -1;
            const int h2 = p + 3 < m_in.size() ? hexval(m_in[p + 3]) : -1;
            if (h1 < 0 || h2 < 0)
            {
                e = syntax("invalid hexadecimal character sequence",
                           token{tk::failed, {}, std::string(m_in.substr(p, h1 < 0 ? 2 : 3)), 0, kw::none, {}});
                return false;
            }
            if (!add_char(out, static_cast<uint32_t>(h1 * 16 + h2), e))
                return false;
            m_pos = p + 4;
            return true;
        }
        switch (c)
        {
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'v': out += '\v'; break;
        case '\n':
            // flex's `.` takes no newline: a backslash before one is a lone backslash.
            e = syntax("unexpected end after backslash", token{tk::failed, {}, "\\", 0, kw::none, {}});
            return false;
        default: out += c; break;
        }
        m_pos = p + 2;
        return true;
    }

    token failed(db_error e)
    {
        token t;
        t.t = tk::failed;
        t.fail = std::move(e);
        return t;
    }

    // The rest of an unquoted identifier (xnq): the text so far in `t.text`.
    token identifier(token t)
    {
        for (;;)
        {
            if (m_pos >= m_in.size())
            {
                t.at.clear();
                break;
            }
            const auto c = static_cast<unsigned char>(m_in[m_pos]);
            if (c == '\\')
            {
                db_error e;
                if (!escape(t.text, e))
                    return failed(std::move(e));
                continue;
            }
            if (other(c))
            {
                t.text += static_cast<char>(c);
                ++m_pos;
                continue;
            }
            if (blank(c))
            {
                const size_t n = peek_len(m_pos, blank);
                t.at = std::string(m_in.substr(m_pos, n));
                m_pos += n;
                break;
            }
            if (c == '/' && m_pos + 1 < m_in.size() && m_in[m_pos + 1] == '*')
            {
                t.at = "/*";
                m_pos += 2;
                const size_t close = m_in.find("*/", m_pos);
                if (close == std::string_view::npos)
                {
                    m_pending = syntax("unexpected end of comment", token{});
                    m_pos = m_in.size();
                }
                else
                    m_pos = close + 2;
                break;
            }
            // A special character or a quote ends it and is read again (yyless(0) leaves yytext empty).
            t.at.clear();
            break;
        }
        t.t = tk::ident;
        t.word = keyword_of(t.text);
        return t;
    }

    // A quoted string or variable after its opening quote.
    token quoted(tk type)
    {
        token t;
        t.t = type;
        for (;;)
        {
            if (m_pos >= m_in.size())
                return failed(syntax("unterminated quoted string", token{}));
            const char c = m_in[m_pos];
            if (c == '"')
            {
                ++m_pos;
                t.at = "\"";
                return t;
            }
            if (c == '\\')
            {
                db_error e;
                if (!escape(t.text, e))
                    return failed(std::move(e));
                continue;
            }
            t.text += c;
            ++m_pos;
        }
    }

    token next()
    {
        if (m_pending)
            return failed(std::move(m_pending));
        for (;;)
        {
            while (m_pos < m_in.size() && blank(static_cast<unsigned char>(m_in[m_pos])))
                ++m_pos;
            if (m_pos + 1 < m_in.size() && m_in[m_pos] == '/' && m_in[m_pos + 1] == '*')
            {
                const size_t close = m_in.find("*/", m_pos + 2);
                if (close == std::string_view::npos)
                    return failed(syntax("unexpected end of comment", token{}));
                m_pos = close + 2;
                continue;
            }
            break;
        }
        token t;
        if (m_pos >= m_in.size())
            return t;
        const size_t p = m_pos;
        const auto c = static_cast<unsigned char>(m_in[p]);
        const auto two = [&](const char* s) { return m_in.substr(p, 2) == s; };
        const auto op2 = [&](tk type, size_t n) {
            t.t = type;
            t.at = std::string(m_in.substr(p, n));
            m_pos = p + n;
            return t;
        };
        if (two("&&"))
            return op2(tk::and_, 2);
        if (two("||"))
            return op2(tk::or_, 2);
        if (two("**"))
            return op2(tk::any, 2);
        if (two("<="))
            return op2(tk::le, 2);
        if (two("<>"))
            return op2(tk::ne, 2);
        if (two("=="))
            return op2(tk::eq, 2);
        if (two("!="))
            return op2(tk::ne, 2);
        if (two(">="))
            return op2(tk::ge, 2);
        if (c == '<')
            return op2(tk::lt, 1);
        if (c == '>')
            return op2(tk::gt, 1);
        if (c == '!')
            return op2(tk::not_, 1);
        if (c == '$')
        {
            if (p + 1 < m_in.size() && m_in[p + 1] == '"')
            {
                m_pos = p + 2;
                return quoted(tk::variable);
            }
            const size_t n = peek_len(p + 1, other);
            if (n)
            {
                t.t = tk::variable;
                t.text = std::string(m_in.substr(p + 1, n));
                t.at = std::string(m_in.substr(p, n + 1));
                m_pos = p + 1 + n;
                return t;
            }
        }
        if (c == '"')
        {
            m_pos = p + 1;
            return quoted(tk::string);
        }
        if (c == '\\')
            return identifier(token{});
        // A dot before a digit starts {decimal}, the longer match.
        if (special(c) && !(c == '.' && p + 1 < m_in.size() && dec(static_cast<unsigned char>(m_in[p + 1]))))
        {
            t.t = tk::punct;
            t.ch = static_cast<char>(c);
            t.at = std::string(1, static_cast<char>(c));
            m_pos = p + 1;
            return t;
        }
        // The longest of the number rules and {other}+, the earlier rule on a tie (jsonpath_scan.l's order).
        const size_t len_other = peek_len(p, other);
        struct rule
        {
            size_t len;
            int what;   // 0 integer, 1 real, 2 realfail, 3 junk
        };
        const size_t di = decinteger(p), dm = decimal(p), re = real(p, false);
        const rule rules[] = {{prefixed(p, 'x', hexd), 0}, {prefixed(p, 'o', octd), 0}, {prefixed(p, 'b', bind), 0},
                              {dm, 1}, {re, 1}, {di, 0}, {real(p, true), 2}, {junk(di, p), 3}, {junk(dm, p), 3},
                              {junk(re, p), 3}};
        const rule* best = nullptr;
        for (const rule& r : rules)
            if (r.len && (!best || r.len > best->len))
                best = &r;
        if (best && best->len >= len_other)
        {
            const std::string text(m_in.substr(p, best->len));
            m_pos = p + best->len;
            if (best->what == 2)
                return failed(syntax("invalid numeric literal", token{tk::failed, {}, text, 0, kw::none, {}}));
            if (best->what == 3)
                return failed(
                    syntax("trailing junk after numeric literal", token{tk::failed, {}, text, 0, kw::none, {}}));
            t.t = best->what == 0 ? tk::integer : tk::real;
            t.text = text;
            t.at = text;
            return t;
        }
        return identifier(token{});
    }

    std::string_view m_in;
    size_t m_pos{0};
    db_error m_pending;
};

// ── the grammar ─────────────────────────────────────────────────────────────

// A parsed piece: its node and whether the grammar has it as a predicate or as an expression.
struct piece
{
    int n{-1};
    bool pred{false};
};

class parser
{
public:
    parser(std::vector<token> toks, tree& t) : m_toks(std::move(toks)), m_t(t) {}

    // Nothing but blanks and comments: no path at all.
    bool empty_input() const { return m_toks.front().t == tk::end; }

    void run()
    {
        if (peek().t == tk::ident && (peek().word == kw::strict || peek().word == kw::lax))
            m_t.lax = take().word == kw::lax;
        const piece p = parse_or();
        if (peek().t != tk::end)
            fail_here();
        m_t.root = p.n;
    }

private:
    const token& peek()
    {
        const token& t = m_toks[std::min(m_at, m_toks.size() - 1)];
        if (t.t == tk::failed)
            throw parse_failure{t.fail};
        return t;
    }
    const token& peek2()
    {
        const token& t = m_toks[std::min(m_at + 1, m_toks.size() - 1)];
        return t;
    }
    token take()
    {
        const token t = peek();
        if (m_at < m_toks.size() - 1)
            ++m_at;
        return t;
    }
    [[noreturn]] void fail_here() { throw parse_failure{syntax("syntax error", peek())}; }
    bool punct(char c) { return peek().t == tk::punct && peek().ch == c; }
    void expect(char c)
    {
        if (!punct(c))
            fail_here();
        take();
    }
    bool word(kw w) { return peek().t == tk::ident && peek().word == w; }

    int add(node n)
    {
        m_t.nodes.push_back(std::move(n));
        return static_cast<int>(m_t.nodes.size() - 1);
    }
    int make(op k, int a = -1, int c = -1)
    {
        node n;
        n.k = k;
        n.a = a;
        n.c = c;
        return add(std::move(n));
    }
    // makeItemUnary: a sign over a bare number folds into it.
    int unary(op k, int a)
    {
        node& x = m_t.nodes[static_cast<size_t>(a)];
        if (x.k == op::number && x.next < 0)
        {
            if (k == op::minus)
                x.n = x.n.neg();
            return a;
        }
        return make(k, a);
    }
    int number(const std::string& text)
    {
        node n;
        n.k = op::number;
        bool over = false;
        if (!numeric::parse(text, n.n, &over))
            throw parse_failure{over ? err("22003", "value overflows numeric format")
                                     : err("22P02", "invalid input syntax for type numeric: \"" + text + "\"")};
        return add(std::move(n));
    }
    void append(int head, int tail)
    {
        int at = head;
        while (m_t.nodes[static_cast<size_t>(at)].next >= 0)
            at = m_t.nodes[static_cast<size_t>(at)].next;
        m_t.nodes[static_cast<size_t>(at)].next = tail;
    }
    void need_expr(const piece& p)
    {
        if (p.pred)
            fail_here();
    }

    piece parse_or()
    {
        piece l = parse_and();
        while (peek().t == tk::or_)
        {
            if (!l.pred)
                fail_here();
            take();
            const piece r = parse_and();
            if (!r.pred)
                fail_here();
            l = {make(op::or_, l.n, r.n), true};
        }
        return l;
    }

    piece parse_and()
    {
        piece l = parse_not();
        while (peek().t == tk::and_)
        {
            if (!l.pred)
                fail_here();
            take();
            const piece r = parse_not();
            if (!r.pred)
                fail_here();
            l = {make(op::and_, l.n, r.n), true};
        }
        return l;
    }

    // NOT_P delimited_predicate: !(predicate) or !exists(expr).
    piece parse_not()
    {
        if (peek().t != tk::not_)
            return parse_predicate();
        take();
        if (word(kw::exists))
            return {make(op::not_, parse_exists()), true};
        expect('(');
        const piece inner = parse_or();
        if (!inner.pred)
            fail_here();
        expect(')');
        return {make(op::not_, inner.n), true};
    }

    int parse_exists()
    {
        take();
        expect('(');
        const piece arg = parse_or();
        need_expr(arg);
        expect(')');
        return make(op::exists, arg.n);
    }

    piece parse_predicate()
    {
        const piece l = parse_additive();
        if (l.pred)
            return l;
        const token& t = peek();
        op cmp = op::null_;
        switch (t.t)
        {
        case tk::eq: cmp = op::eq; break;
        case tk::ne: cmp = op::ne; break;
        case tk::lt: cmp = op::lt; break;
        case tk::le: cmp = op::le; break;
        case tk::gt: cmp = op::gt; break;
        case tk::ge: cmp = op::ge; break;
        default: break;
        }
        if (cmp != op::null_)
        {
            take();
            const piece r = parse_additive();
            need_expr(r);
            return {make(cmp, l.n, r.n), true};
        }
        if (word(kw::starts))
        {
            take();
            if (!word(kw::with))
                fail_here();
            take();
            const token init = peek();
            if (init.t != tk::string && init.t != tk::variable)
                fail_here();
            take();
            node n;
            n.k = init.t == tk::string ? op::string : op::variable;
            n.s = init.text;
            return {make(op::starts_with, l.n, add(std::move(n))), true};
        }
        if (word(kw::like_regex))
        {
            take();
            if (peek().t != tk::string)
                fail_here();
            node n;
            n.k = op::like_regex;
            n.a = l.n;
            n.s = take().text;
            if (word(kw::flag))
            {
                take();
                if (peek().t != tk::string)
                    fail_here();
                const std::string flags = take().text;
                for (size_t i = 0; i < flags.size(); ++i)
                    switch (flags[i])
                    {
                    case 'i': n.flags |= re_icase; break;
                    case 's': n.flags |= re_dotall; break;
                    case 'm': n.flags |= re_mline; break;
                    case 'x': n.flags |= re_wspace; break;
                    case 'q': n.flags |= re_quote; break;
                    default:
                    {
                        const size_t len = json::utf8_sequence(flags, i);
                        throw parse_failure{invalid("Unrecognized flag character \"" +
                                                    flags.substr(i, len ? len : 1) +
                                                    "\" in LIKE_REGEX predicate.")};
                    }
                    }
            }
            check_regex(n);
            return {add(std::move(n)), true};
        }
        return l;
    }

    // The pattern compiled as makeItemLikeRegex checks it.
    void check_regex(const node& n)
    {
        if (!(n.flags & re_quote) && (n.flags & re_wspace))
            throw parse_failure{err("0A000", "XQuery \"x\" flag (expanded regular expressions) is not implemented")};
        std::shared_ptr<const are::program> re;
        db_error e;
        if (!fn::compile_like_regex(n.s, (n.flags & re_icase) != 0, (n.flags & re_dotall) != 0,
                                    (n.flags & re_mline) != 0, (n.flags & re_quote) != 0, re, e))
            throw parse_failure{e};
    }

    piece parse_additive()
    {
        piece l = parse_multiplicative();
        while (punct('+') || punct('-'))
        {
            need_expr(l);
            const op k = take().ch == '+' ? op::add : op::sub;
            const piece r = parse_multiplicative();
            need_expr(r);
            l = {make(k, l.n, r.n), false};
        }
        return l;
    }

    piece parse_multiplicative()
    {
        piece l = parse_unary();
        while (punct('*') || punct('/') || punct('%'))
        {
            need_expr(l);
            const char c = take().ch;
            const op k = c == '*' ? op::mul : c == '/' ? op::div : op::mod;
            const piece r = parse_unary();
            need_expr(r);
            l = {make(k, l.n, r.n), false};
        }
        return l;
    }

    piece parse_unary()
    {
        if (punct('+') || punct('-'))
        {
            const op k = take().ch == '+' ? op::plus : op::minus;
            const piece a = parse_unary();
            need_expr(a);
            return {unary(k, a.n), false};
        }
        return parse_accessor_expr();
    }

    bool at_accessor()
    {
        return punct('.') || punct('[') || punct('?');
    }

    piece parse_accessor_expr()
    {
        piece head;
        if (punct('('))
        {
            take();
            head = parse_or();
            expect(')');
            if (head.pred)
            {
                if (word(kw::is))
                {
                    take();
                    if (!word(kw::unknown))
                        fail_here();
                    take();
                    return {make(op::is_unknown, head.n), true};
                }
                if (!at_accessor())
                    return head;
                head.pred = false;
            }
        }
        else if (word(kw::exists))
            return {parse_exists(), true};
        else
            head = {parse_primary(), false};
        while (at_accessor())
            append(head.n, parse_accessor());
        return head;
    }

    int parse_primary()
    {
        const token& t = peek();
        node n;
        switch (t.t)
        {
        case tk::string:
            n.k = op::string;
            n.s = take().text;
            return add(std::move(n));
        case tk::integer:
        case tk::real: return number(take().text);
        case tk::variable:
            n.k = op::variable;
            n.s = take().text;
            return add(std::move(n));
        case tk::punct:
            if (t.ch == '$' || t.ch == '@')
            {
                n.k = take().ch == '$' ? op::root : op::current;
                return add(std::move(n));
            }
            break;
        case tk::ident:
            if (t.word == kw::null_ || t.word == kw::true_ || t.word == kw::false_ || t.word == kw::last)
            {
                const kw w = take().word;
                n.k = w == kw::null_ ? op::null_ : w == kw::last ? op::last : op::boolean;
                n.b = w == kw::true_;
                return add(std::move(n));
            }
            break;
        default: break;
        }
        fail_here();
    }

    uint32_t any_level()
    {
        if (word(kw::last))
        {
            take();
            return level_last;
        }
        if (peek().t != tk::integer)
            fail_here();
        const std::string s = take().text;
        numeric n;
        int64_t v = 0;
        if (!numeric::parse(s, n) || !n.to_int64(v) || v > INT32_MAX)
            throw parse_failure{err("22003", "value \"" + s + "\" is out of range for type integer")};
        return static_cast<uint32_t>(v);
    }

    // csv_elem of .decimal(): an integer with an optional sign.
    int csv_elem()
    {
        if (punct('+') || punct('-'))
        {
            const op k = take().ch == '+' ? op::plus : op::minus;
            if (peek().t != tk::integer)
                fail_here();
            return unary(k, number(take().text));
        }
        if (peek().t != tk::integer)
            fail_here();
        return number(take().text);
    }

    int parse_accessor()
    {
        if (punct('?'))
        {
            take();
            expect('(');
            const piece p = parse_or();
            if (!p.pred)
                fail_here();
            expect(')');
            return make(op::filter, p.n);
        }
        if (punct('['))
        {
            take();
            if (punct('*') && peek2().t == tk::punct && peek2().ch == ']')
            {
                take();
                take();
                return make(op::any_array);
            }
            node n;
            n.k = op::index_array;
            for (;;)
            {
                const piece from = parse_or();
                need_expr(from);
                int to = -1;
                if (word(kw::to))
                {
                    take();
                    const piece t = parse_or();
                    need_expr(t);
                    to = t.n;
                }
                n.subs.emplace_back(from.n, to);
                if (punct(','))
                {
                    take();
                    continue;
                }
                break;
            }
            expect(']');
            return add(std::move(n));
        }
        expect('.');
        const token& t = peek();
        if (t.t == tk::punct && t.ch == '*')
        {
            take();
            return make(op::any_key);
        }
        if (t.t == tk::any)
        {
            take();
            node n;
            n.k = op::any;
            n.first = 0;
            n.last = level_last;
            if (punct('{'))
            {
                take();
                n.first = n.last = any_level();
                if (word(kw::to))
                {
                    take();
                    n.last = any_level();
                }
                expect('}');
            }
            return add(std::move(n));
        }
        if (t.t == tk::string)
        {
            node n;
            n.k = op::key;
            n.s = take().text;
            return add(std::move(n));
        }
        if (t.t != tk::ident)
            fail_here();
        const token name = take();
        if (!punct('('))
        {
            node n;
            n.k = op::key;
            n.s = name.text;
            return add(std::move(n));
        }
        // A method: its name a keyword and '(' after it.
        op m = op::null_;
        switch (name.word)
        {
        case kw::abs: m = op::m_abs; break;
        case kw::size: m = op::m_size; break;
        case kw::type: m = op::m_type; break;
        case kw::floor: m = op::m_floor; break;
        case kw::double_: m = op::m_double; break;
        case kw::ceiling: m = op::m_ceiling; break;
        case kw::keyvalue: m = op::m_keyvalue; break;
        case kw::bigint: m = op::m_bigint; break;
        case kw::boolean: m = op::m_boolean; break;
        case kw::date: m = op::m_date; break;
        case kw::integer: m = op::m_integer; break;
        case kw::number: m = op::m_number; break;
        case kw::string: m = op::m_string; break;
        case kw::decimal: m = op::m_decimal; break;
        case kw::datetime: m = op::m_datetime; break;
        case kw::time: m = op::m_time; break;
        case kw::time_tz: m = op::m_time_tz; break;
        case kw::timestamp: m = op::m_timestamp; break;
        case kw::timestamp_tz: m = op::m_timestamp_tz; break;
        case kw::lower: m = op::m_lower; break;
        case kw::upper: m = op::m_upper; break;
        case kw::ltrim: m = op::m_ltrim; break;
        case kw::rtrim: m = op::m_rtrim; break;
        case kw::btrim: m = op::m_btrim; break;
        case kw::initcap: m = op::m_initcap; break;
        case kw::replace: m = op::m_replace; break;
        case kw::split_part: m = op::m_split_part; break;
        default: break;
        }
        if (m == op::null_)
            fail_here();
        take();
        node n;
        n.k = m;
        if (m == op::m_decimal)
        {
            std::vector<int> args;
            if (!punct(')'))
                for (;;)
                {
                    args.push_back(csv_elem());
                    if (!punct(','))
                        break;
                    take();
                }
            expect(')');
            if (args.size() > 2)
                throw parse_failure{invalid(".decimal() can only have an optional precision[,scale].")};
            if (!args.empty())
                n.a = args[0];
            if (args.size() > 1)
                n.c = args[1];
            return add(std::move(n));
        }
        const auto str_elem = [&] {
            if (peek().t != tk::string)
                fail_here();
            node s;
            s.k = op::string;
            s.s = take().text;
            return add(std::move(s));
        };
        if (m == op::m_replace || m == op::m_split_part)
        {
            n.a = str_elem();
            expect(',');
            n.c = m == op::m_replace ? str_elem() : csv_elem();
            expect(')');
            return add(std::move(n));
        }
        if (m == op::m_datetime || m == op::m_ltrim || m == op::m_rtrim || m == op::m_btrim)
        {
            if (peek().t == tk::string)
            {
                node s;
                s.k = op::string;
                s.s = take().text;
                n.a = add(std::move(s));
            }
            expect(')');
            return add(std::move(n));
        }
        if (m == op::m_time || m == op::m_time_tz || m == op::m_timestamp || m == op::m_timestamp_tz)
        {
            if (peek().t == tk::integer)
                n.a = number(take().text);
            expect(')');
            return add(std::move(n));
        }
        expect(')');
        return add(std::move(n));
    }

    std::vector<token> m_toks;
    size_t m_at{0};
    tree& m_t;
};

// flattenJsonPathParseItem's checks: @ only inside a filter, LAST only inside an array subscript.
void check(const tree& t, int at, int nesting, bool in_subscript)
{
    for (; at >= 0; at = t.nodes[static_cast<size_t>(at)].next)
    {
        const node& n = t.nodes[static_cast<size_t>(at)];
        switch (n.k)
        {
        case op::current:
            if (nesting <= 0)
                throw parse_failure{err("42601", "@ is not allowed in root expressions")};
            break;
        case op::last:
            if (!in_subscript)
                throw parse_failure{err("42601", "LAST is allowed only in array subscripts")};
            break;
        case op::filter: check(t, n.a, nesting + 1, in_subscript); break;
        case op::index_array:
            for (const auto& [from, to] : n.subs)
            {
                check(t, from, nesting, true);
                if (to >= 0)
                    check(t, to, nesting, true);
            }
            break;
        default:
            if (n.a >= 0)
                check(t, n.a, nesting, in_subscript);
            if (n.c >= 0)
                check(t, n.c, nesting, in_subscript);
            break;
        }
    }
}

bool parse_tree(std::string_view text, tree& t, db_error& e)
{
    try
    {
        scanner s(text);
        parser p(s.all(), t);
        // An empty path (nothing but blanks and comments) is no path.
        if (p.empty_input())
        {
            e = err("22P02", "invalid input syntax for type jsonpath: \"" + std::string(text) + "\"");
            return false;
        }
        p.run();
        check(t, t.root, 0, false);
        return true;
    }
    catch (const parse_failure& f)
    {
        e = f.e;
        return false;
    }
}

// ── jsonpath_out ────────────────────────────────────────────────────────────

int priority(op k)
{
    switch (k)
    {
    case op::or_: return 0;
    case op::and_: return 1;
    case op::eq:
    case op::ne:
    case op::lt:
    case op::gt:
    case op::le:
    case op::ge:
    case op::starts_with: return 2;
    case op::add:
    case op::sub: return 3;
    case op::mul:
    case op::div:
    case op::mod: return 4;
    case op::plus:
    case op::minus: return 5;
    default: return 6;
    }
}

// escape_json: \b and \f by name, as Postgres writes them.
void quote(std::string& out, std::string_view s) { jsonb::quote(s, out); }

void print(const tree& t, int at, std::string& out, bool in_key, bool brackets)
{
    const node& v = t.nodes[static_cast<size_t>(at)];
    const auto child = [&](int c, bool b) { print(t, c, out, false, b); };
    const auto prio = [&](int c) { return priority(t.nodes[static_cast<size_t>(c)].k); };
    switch (v.k)
    {
    case op::null_: out += "null"; break;
    case op::string: quote(out, v.s); break;
    case op::number:
        if (v.next >= 0)
            out += '(';
        out += v.n.text();
        if (v.next >= 0)
            out += ')';
        break;
    case op::boolean: out += v.b ? "true" : "false"; break;
    case op::and_:
    case op::or_:
    case op::eq:
    case op::ne:
    case op::lt:
    case op::gt:
    case op::le:
    case op::ge:
    case op::add:
    case op::sub:
    case op::mul:
    case op::div:
    case op::mod:
    case op::starts_with:
        if (brackets)
            out += '(';
        child(v.a, prio(v.a) <= priority(v.k));
        out += ' ';
        out += op_name(v.k);
        out += ' ';
        child(v.c, prio(v.c) <= priority(v.k));
        if (brackets)
            out += ')';
        break;
    case op::not_:
        out += "!(";
        child(v.a, false);
        out += ')';
        break;
    case op::is_unknown:
        out += '(';
        child(v.a, false);
        out += ") is unknown";
        break;
    case op::plus:
    case op::minus:
        if (brackets)
            out += '(';
        out += v.k == op::plus ? '+' : '-';
        child(v.a, prio(v.a) <= priority(v.k));
        if (brackets)
            out += ')';
        break;
    case op::any_array: out += "[*]"; break;
    case op::any_key:
        if (in_key)
            out += '.';
        out += '*';
        break;
    case op::index_array:
        out += '[';
        for (size_t i = 0; i < v.subs.size(); ++i)
        {
            if (i)
                out += ',';
            child(v.subs[i].first, false);
            if (v.subs[i].second >= 0)
            {
                out += " to ";
                child(v.subs[i].second, false);
            }
        }
        out += ']';
        break;
    case op::any:
        if (in_key)
            out += '.';
        if (v.first == 0 && v.last == level_last)
            out += "**";
        else if (v.first == v.last)
            out += v.first == level_last ? "**{last}" : "**{" + std::to_string(v.first) + "}";
        else if (v.first == level_last)
            out += "**{last to " + std::to_string(v.last) + "}";
        else if (v.last == level_last)
            out += "**{" + std::to_string(v.first) + " to last}";
        else
            out += "**{" + std::to_string(v.first) + " to " + std::to_string(v.last) + "}";
        break;
    case op::key:
        if (in_key)
            out += '.';
        quote(out, v.s);
        break;
    case op::current: out += '@'; break;
    case op::root: out += '$'; break;
    case op::variable:
        out += '$';
        quote(out, v.s);
        break;
    case op::filter:
        out += "?(";
        child(v.a, false);
        out += ')';
        break;
    case op::exists:
        out += "exists (";
        child(v.a, false);
        out += ')';
        break;
    case op::last: out += "last"; break;
    case op::like_regex:
        if (brackets)
            out += '(';
        child(v.a, prio(v.a) <= priority(v.k));
        out += " like_regex ";
        quote(out, v.s);
        if (v.flags)
        {
            out += " flag \"";
            if (v.flags & re_icase)
                out += 'i';
            if (v.flags & re_dotall)
                out += 's';
            if (v.flags & re_mline)
                out += 'm';
            if (v.flags & re_wspace)
                out += 'x';
            if (v.flags & re_quote)
                out += 'q';
            out += '"';
        }
        if (brackets)
            out += ')';
        break;
    case op::m_decimal:
        out += ".decimal(";
        if (v.a >= 0)
            child(v.a, false);
        if (v.c >= 0)
        {
            out += ',';
            child(v.c, false);
        }
        out += ')';
        break;
    case op::m_datetime:
    case op::m_time:
    case op::m_time_tz:
    case op::m_timestamp:
    case op::m_timestamp_tz:
    case op::m_ltrim:
    case op::m_rtrim:
    case op::m_btrim:
    case op::m_replace:
    case op::m_split_part:
        out += '.';
        out += op_name(v.k);
        out += '(';
        if (v.a >= 0)
            child(v.a, false);
        if (v.c >= 0)
        {
            out += ',';
            child(v.c, false);
        }
        out += ')';
        break;
    default:
        out += '.';
        out += op_name(v.k);
        out += "()";
        break;
    }
    if (v.next >= 0)
        print(t, v.next, out, true, true);
}

// ── evaluation ──────────────────────────────────────────────────────────────

enum class res : uint8_t { ok, not_found, error };
enum class tri : uint8_t { f, t, unknown };

// A jsonpath item: a scalar, an array or object of a document (by reference), or a datetime.
struct item
{
    enum class kind : uint8_t { null, boolean, number, string, array, object, datetime };
    kind k{kind::null};
    bool b{false};
    numeric n;
    std::string s;
    const json::jvalue* node{nullptr};
    // A datetime: its type and typmod, days (date) or microseconds, and the zone in seconds west of UTC.
    type_oid dt{0};
    int32_t typmod{-1};
    int64_t v{0};
    int32_t west{0};
};

bool container(const item& i) { return i.k == item::kind::array || i.k == item::kind::object; }

item of_json(const json::jvalue& j)
{
    item i;
    switch (j.k)
    {
    case json::jvalue::kind::null: break;
    case json::jvalue::kind::boolean:
        i.k = item::kind::boolean;
        i.b = j.b;
        break;
    case json::jvalue::kind::number:
        i.k = item::kind::number;
        numeric::parse(j.s, i.n);
        break;
    case json::jvalue::kind::string:
        i.k = item::kind::string;
        i.s = j.s;
        break;
    case json::jvalue::kind::array:
        i.k = item::kind::array;
        i.node = &j;
        break;
    case json::jvalue::kind::object:
        i.k = item::kind::object;
        i.node = &j;
        break;
    }
    return i;
}

item number_item(numeric n)
{
    item i;
    i.k = item::kind::number;
    i.n = std::move(n);
    return i;
}

item string_item(std::string s)
{
    item i;
    i.k = item::kind::string;
    i.s = std::move(s);
    return i;
}

const char* type_name(const item& i)
{
    switch (i.k)
    {
    case item::kind::null: return "null";
    case item::kind::boolean: return "boolean";
    case item::kind::number: return "number";
    case item::kind::string: return "string";
    case item::kind::array: return "array";
    case item::kind::object: return "object";
    case item::kind::datetime:
        switch (i.dt)
        {
        case types::date: return "date";
        case types::time: return "time without time zone";
        case types::timetz: return "time with time zone";
        case types::timestamp: return "timestamp without time zone";
        default: return "timestamp with time zone";
        }
    }
    return "null";
}

// ── datetimes as JSON writes them (JsonEncodeDateTime, XSD style) ──────────

std::string two(int64_t v)
{
    std::string s = std::to_string(v);
    return s.size() < 2 ? "0" + s : s;
}

std::string iso_date(int64_t days)
{
    const dt::ymd d = dt::ymd_of(days);
    const int64_t y = d.y > 0 ? d.y : 1 - d.y;
    std::string ys = std::to_string(y);
    if (ys.size() < 4)
        ys.insert(0, 4 - ys.size(), '0');
    return ys + "-" + two(d.m) + "-" + two(d.d) + (d.y > 0 ? "" : " BC");
}

std::string iso_time(int64_t us)
{
    const int64_t secs = us / dt::usecs_per_sec, frac = us % dt::usecs_per_sec;
    std::string out = two(secs / 3600) + ":" + two(secs / 60 % 60) + ":" + two(secs % 60);
    if (frac)
    {
        std::string f = std::to_string(frac);
        f.insert(0, 6 - f.size(), '0');
        while (!f.empty() && f.back() == '0')
            f.pop_back();
        out += "." + f;
    }
    return out;
}

// EncodeTimezone in XSD style: +hh:mm, with :ss where the offset has seconds.
std::string iso_zone(int32_t west)
{
    const int32_t east = -west;
    const int32_t a = east < 0 ? -east : east;
    std::string out = std::string(east < 0 ? "-" : "+") + two(a / 3600) + ":" + two(a / 60 % 60);
    if (a % 60)
        out += ":" + two(a % 60);
    return out;
}

int64_t floor_div(int64_t a, int64_t b) { return a / b - ((a % b != 0) && ((a < 0) != (b < 0)) ? 1 : 0); }

std::string datetime_text(const item& i)
{
    switch (i.dt)
    {
    case types::date:
        if (i.v == dt::date_pos_inf)
            return "infinity";
        if (i.v == dt::date_neg_inf)
            return "-infinity";
        return iso_date(i.v);
    case types::time: return iso_time(i.v);
    case types::timetz: return iso_time(i.v) + iso_zone(i.west);
    case types::timestamp:
    case types::timestamptz:
    {
        if (i.v == dt::ts_pos_inf)
            return "infinity";
        if (i.v == dt::ts_neg_inf)
            return "-infinity";
        const int64_t local = i.dt == types::timestamptz ? i.v - static_cast<int64_t>(i.west) * dt::usecs_per_sec : i.v;
        const int64_t days = floor_div(local, dt::usecs_per_day);
        const int64_t rest = local - days * dt::usecs_per_day;
        std::string d = iso_date(days);
        const bool bc = d.ends_with(" BC");
        if (bc)
            d.resize(d.size() - 3);
        std::string out = d + "T" + iso_time(rest);
        if (i.dt == types::timestamptz)
            out += iso_zone(i.west);
        return bc ? out + " BC" : out;
    }
    default: return {};
    }
}

void write_item(const item& i, std::string& out)
{
    switch (i.k)
    {
    case item::kind::null: out += "null"; break;
    case item::kind::boolean: out += i.b ? "true" : "false"; break;
    case item::kind::number: out += i.n.text(); break;
    case item::kind::string: jsonb::quote(i.s, out); break;
    case item::kind::datetime: jsonb::quote(datetime_text(i), out); break;
    default: jsonb::write(*i.node, out); break;
    }
}

// Where each array or object of a base object starts in Postgres' binary jsonb, what .keyvalue() numbers its
// objects by: a container's header, its JEntries, then its keys and values, numbers and containers 4-aligned.
void lay_out(const json::jvalue& v, int64_t& pos, std::map<const json::jvalue*, int64_t>& at)
{
    const auto align = [&] { pos = (pos + 3) & ~int64_t{3}; };
    switch (v.k)
    {
    case json::jvalue::kind::array:
        align();
        at[&v] = pos;
        pos += 4 + 4 * static_cast<int64_t>(v.items.size());
        for (const auto& x : v.items)
            lay_out(x, pos, at);
        break;
    case json::jvalue::kind::object:
        align();
        at[&v] = pos;
        pos += 4 + 8 * static_cast<int64_t>(v.members.size());
        for (const auto& m : v.members)
            pos += static_cast<int64_t>(m.first.size());
        for (const auto& m : v.members)
            lay_out(m.second, pos, at);
        break;
    case json::jvalue::kind::string: pos += static_cast<int64_t>(v.s.size()); break;
    case json::jvalue::kind::number:
    {
        align();
        numeric n;
        numeric::parse(v.s, n);
        pos += static_cast<int64_t>(n.varlena_size());
        break;
    }
    default: break;
    }
}

struct thrown
{
    db_error e;
};

class executor
{
public:
    executor(const tree& t, const run_options& o, const json::jvalue* vars) : m_t(t), m_o(o), m_vars(vars)
    {
        m_lax = t.lax;
        m_ignore_structural = m_lax;
        m_throw = o.throw_errors;
        m_last_generated = 1 + (vars ? 1 : 0);
    }

    res run(const item& root, std::vector<item>* found)
    {
        m_root = root;
        m_current = root;
        if (!m_lax && !found)
        {
            // Strict mode needs every value, to see that none is an error.
            std::vector<item> vals;
            const res r = exec(m_t.root, root, &vals);
            if (r == res::error)
                return r;
            return vals.empty() ? res::not_found : res::ok;
        }
        return exec(m_t.root, root, found);
    }

private:
    struct base
    {
        const json::jvalue* root{nullptr};
        int64_t id{0};
    };

    const node& at(int i) const { return m_t.nodes[static_cast<size_t>(i)]; }

    // RETURN_ERROR: thrown, or the error result when errors are suppressed.
    res error(const char* state, std::string msg, std::string detail = {}, std::string hint = {})
    {
        if (m_throw)
        {
            db_error e{state, std::move(msg), std::move(detail)};
            e.hint = std::move(hint);
            throw thrown{std::move(e)};
        }
        return res::error;
    }
    res error(const db_error& e)
    {
        if (m_throw)
            throw thrown{e};
        return res::error;
    }

    void set_base(const item& i, int64_t id)
    {
        m_base.root = container(i) ? i.node : nullptr;
        m_base.id = id;
    }

    res exec(int n, const item& jb, std::vector<item>* found) { return exec(n, jb, found, m_lax); }

    res next_item(int next, const item& v, std::vector<item>* found)
    {
        if (next >= 0)
            return exec(next, v, found);
        if (found)
            found->push_back(v);
        return res::ok;
    }

    res unwrap_target_array(int n, const item& jb, std::vector<item>* found, bool unwrap_elements)
    {
        return any_item(n, jb, found, 1, 1, 1, false, unwrap_elements);
    }

    // executeAnyItem: the children of `jb` from `level` on, down to `last`, each through `n` (none: collected).
    res any_item(int n, const item& jb, std::vector<item>* found, uint32_t level, uint32_t first, uint32_t last,
                 bool ignore_structural, bool unwrap_next)
    {
        res r = res::not_found;
        if (level > last)
            return r;
        const json::jvalue& c = *jb.node;
        const size_t count = c.k == json::jvalue::kind::array ? c.items.size() : c.members.size();
        for (size_t i = 0; i < count; ++i)
        {
            const json::jvalue& v = c.k == json::jvalue::kind::array ? c.items[i] : c.members[i].second;
            const item x = of_json(v);
            const bool nested = container(x);
            if (level >= first || (first == level_last && last == level_last && !nested))
            {
                if (n >= 0)
                {
                    const bool saved = m_ignore_structural;
                    if (ignore_structural)
                        m_ignore_structural = true;
                    r = exec(n, x, found, unwrap_next);
                    m_ignore_structural = saved;
                    if (r == res::error || (r == res::ok && !found))
                        break;
                }
                else if (found)
                    found->push_back(x);
                else
                    return res::ok;
            }
            if (level < last && nested)
            {
                r = any_item(n, x, found, level + 1, first, last, ignore_structural, unwrap_next);
                if (r == res::error || (r == res::ok && !found))
                    break;
            }
        }
        return r;
    }

    res unwrap_result(int n, const item& jb, bool unwrap, std::vector<item>* found)
    {
        if (unwrap && m_lax)
        {
            std::vector<item> seq;
            const res r = exec(n, jb, &seq);
            if (r == res::error)
                return r;
            for (const item& i : seq)
                if (i.k == item::kind::array)
                    unwrap_target_array(-1, i, found, false);
                else
                    found->push_back(i);
            return res::ok;
        }
        return exec(n, jb, found);
    }

    res unwrap_result_quiet(int n, const item& jb, bool unwrap, std::vector<item>* found)
    {
        const bool saved = m_throw;
        m_throw = false;
        res r;
        try
        {
            r = unwrap_result(n, jb, unwrap, found);
        }
        catch (...)
        {
            m_throw = saved;
            throw;
        }
        m_throw = saved;
        return r;
    }

    item variable(const std::string& name)
    {
        if (m_vars)
            for (const auto& m : m_vars->members)
                if (m.first == name)
                {
                    m_base.root = m_vars;
                    m_base.id = 1;
                    return of_json(m.second);
                }
        throw thrown{err("42704", "could not find jsonpath variable \"" + name + "\"")};
    }

    res append_bool(int n, std::vector<item>* found, tri st)
    {
        if (at(n).next < 0 && !found)
            return res::ok;
        item v;
        if (st != tri::unknown)
        {
            v.k = item::kind::boolean;
            v.b = st == tri::t;
        }
        return next_item(at(n).next, v, found);
    }

    res exec(int ni, const item& jb, std::vector<item>* found, bool unwrap)
    {
        const node& n = at(ni);
        res r = res::not_found;
        const bool has_next = n.next >= 0;
        switch (n.k)
        {
        case op::null_:
        case op::boolean:
        case op::number:
        case op::string:
        case op::variable:
        {
            if (!has_next && !found && n.k != op::variable)
                return res::ok;
            const base saved = m_base;
            item v;
            switch (n.k)
            {
            case op::boolean:
                v.k = item::kind::boolean;
                v.b = n.b;
                break;
            case op::number: v = number_item(n.n); break;
            case op::string: v = string_item(n.s); break;
            case op::variable: v = variable(n.s); break;
            default: break;
            }
            r = next_item(n.next, v, found);
            m_base = saved;
            return r;
        }
        case op::and_:
        case op::or_:
        case op::not_:
        case op::is_unknown:
        case op::eq:
        case op::ne:
        case op::lt:
        case op::gt:
        case op::le:
        case op::ge:
        case op::exists:
        case op::starts_with:
        case op::like_regex: return append_bool(ni, found, bool_item(ni, jb, true));
        case op::add:
        case op::sub:
        case op::mul:
        case op::div:
        case op::mod: return binary_arith(ni, jb, found);
        case op::plus:
        case op::minus: return unary_arith(ni, jb, found);
        case op::any_array:
            if (jb.k == item::kind::array)
                return unwrap_target_array(n.next, jb, found, m_lax);
            if (m_lax)
                return next_item(n.next, jb, found);
            if (!m_ignore_structural)
                return error("22039", "jsonpath wildcard array accessor can only be applied to an array");
            return r;
        case op::any_key:
            if (jb.k == item::kind::object)
                return any_item(n.next, jb, found, 1, 1, 1, false, m_lax);
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            if (!m_ignore_structural)
                return error("2203C", "jsonpath wildcard member accessor can only be applied to an object");
            return r;
        case op::index_array: return index_array(ni, jb, found);
        case op::any:
        {
            if (n.first == 0)
            {
                const bool saved = m_ignore_structural;
                m_ignore_structural = true;
                r = next_item(n.next, jb, found);
                m_ignore_structural = saved;
                if (r == res::ok && !found)
                    return r;
            }
            if (container(jb))
                r = any_item(n.next, jb, found, 1, n.first, n.last, true, m_lax);
            return r;
        }
        case op::key:
            if (jb.k == item::kind::object)
            {
                const json::jvalue* v = nullptr;
                for (const auto& m : jb.node->members)
                    if (m.first == n.s)
                        v = &m.second;
                if (v)
                    return next_item(n.next, of_json(*v), found);
                if (!m_ignore_structural)
                    return error("2203A", "JSON object does not contain key \"" + n.s + "\"");
                return r;
            }
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            if (!m_ignore_structural)
                return error("2203A", "jsonpath member accessor can only be applied to an object");
            return r;
        case op::current: return next_item(n.next, m_current, found);
        case op::root:
        {
            const base saved = m_base;
            set_base(m_root, 0);
            r = next_item(n.next, m_root, found);
            m_base = saved;
            return r;
        }
        case op::filter:
        {
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            if (nested_bool(n.a, jb) != tri::t)
                return res::not_found;
            return next_item(n.next, jb, found);
        }
        case op::m_type: return next_item(n.next, string_item(type_name(jb)), found);
        case op::m_size:
        {
            int64_t size = jb.k == item::kind::array ? static_cast<int64_t>(jb.node->items.size()) : -1;
            if (size < 0)
            {
                if (!m_lax)
                {
                    if (!m_ignore_structural)
                        return error("22039", "jsonpath item method .size() can only be applied to an array");
                    return r;
                }
                size = 1;
            }
            return next_item(n.next, number_item(numeric::from_int(size)), found);
        }
        case op::m_abs:
        case op::m_floor:
        case op::m_ceiling:
        {
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            if (jb.k != item::kind::number)
                return error("22036", std::string("jsonpath item method .") + op_name(n.k) +
                                          "() can only be applied to a numeric value");
            if (!has_next && !found)
                return res::ok;
            return next_item(n.next,
                             number_item(n.k == op::m_abs     ? jb.n.abs()
                                         : n.k == op::m_floor ? jb.n.floor()
                                                              : jb.n.ceil()),
                             found);
        }
        case op::m_double:
        case op::m_bigint:
        case op::m_integer:
        case op::m_boolean:
        case op::m_decimal:
        case op::m_number:
        case op::m_string:
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            return conversion(ni, jb, found);
        case op::m_keyvalue:
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            return keyvalue(ni, jb, found);
        case op::m_replace:
        case op::m_lower:
        case op::m_upper:
        case op::m_ltrim:
        case op::m_rtrim:
        case op::m_btrim:
        case op::m_initcap:
        case op::m_split_part:
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            return string_method(ni, jb, found);
        case op::m_datetime:
        case op::m_date:
        case op::m_time:
        case op::m_time_tz:
        case op::m_timestamp:
        case op::m_timestamp_tz:
            if (unwrap && jb.k == item::kind::array)
                return unwrap_target_array(ni, jb, found, false);
            return datetime_method(ni, jb, found);
        case op::last:
        {
            if (m_innermost_size < 0)
                throw thrown{err("XX000", "evaluating jsonpath LAST outside of array subscript")};
            if (!has_next && !found)
                return res::ok;
            return next_item(n.next, number_item(numeric::from_int(m_innermost_size - 1)), found);
        }
        default: break;
        }
        return r;
    }

    res array_index(int n, const item& jb, int32_t& out)
    {
        std::vector<item> found;
        const res r = exec(n, jb, &found);
        if (r == res::error)
            return r;
        if (found.size() != 1 || found[0].k != item::kind::number)
            return error("22033", "jsonpath array subscript is not a single numeric value");
        int64_t v = 0;
        if (!found[0].n.trunc(0).to_int64(v) || v > INT32_MAX || v < INT32_MIN)
            return error("22033", "jsonpath array subscript is out of integer range");
        out = static_cast<int32_t>(v);
        return res::ok;
    }

    res index_array(int ni, const item& jb, std::vector<item>* found)
    {
        const node& n = at(ni);
        res r = res::not_found;
        if (jb.k != item::kind::array && !m_lax)
        {
            if (!m_ignore_structural)
                return error("22039", "jsonpath array accessor can only be applied to an array");
            return r;
        }
        const int saved = m_innermost_size;
        const bool singleton = jb.k != item::kind::array;
        const int32_t size = singleton ? 1 : static_cast<int32_t>(jb.node->items.size());
        m_innermost_size = size;
        struct restore
        {
            int& target;
            int value;
            ~restore() { target = value; }
        } guard{m_innermost_size, saved};
        for (const auto& [from_n, to_n] : n.subs)
        {
            int32_t from = 0, to = 0;
            r = array_index(from_n, jb, from);
            if (r == res::error)
                break;
            if (to_n >= 0)
            {
                r = array_index(to_n, jb, to);
                if (r == res::error)
                    break;
            }
            else
                to = from;
            if (!m_ignore_structural && (from < 0 || from > to || to >= size))
                return error("22033", "jsonpath array subscript is out of bounds");
            if (from < 0)
                from = 0;
            if (to >= size)
                to = size - 1;
            r = res::not_found;
            for (int32_t i = from; i <= to; ++i)
            {
                if (n.next < 0 && !found)
                    return res::ok;
                r = next_item(n.next, singleton ? jb : of_json(jb.node->items[static_cast<size_t>(i)]), found);
                if (r == res::error || (r == res::ok && !found))
                    break;
            }
            if (r == res::error || (r == res::ok && !found))
                break;
        }
        return r;
    }

    // ── predicates ──────────────────────────────────────────────────────────

    tri nested_bool(int n, const item& jb)
    {
        const item prev = m_current;
        m_current = jb;
        const tri r = bool_item(n, jb, false);
        m_current = prev;
        return r;
    }

    tri bool_item(int ni, const item& jb, bool can_have_next)
    {
        (void)can_have_next;
        const node& n = at(ni);
        switch (n.k)
        {
        case op::and_:
        {
            const tri l = bool_item(n.a, jb, false);
            if (l == tri::f)
                return tri::f;
            const tri r = bool_item(n.c, jb, false);
            return r == tri::t ? l : r;
        }
        case op::or_:
        {
            const tri l = bool_item(n.a, jb, false);
            if (l == tri::t)
                return tri::t;
            const tri r = bool_item(n.c, jb, false);
            return r == tri::f ? l : r;
        }
        case op::not_:
        {
            const tri r = bool_item(n.a, jb, false);
            return r == tri::unknown ? tri::unknown : r == tri::t ? tri::f : tri::t;
        }
        case op::is_unknown: return bool_item(n.a, jb, false) == tri::unknown ? tri::t : tri::f;
        case op::eq:
        case op::ne:
        case op::lt:
        case op::gt:
        case op::le:
        case op::ge: return predicate(ni, n.a, n.c, jb, true);
        case op::starts_with: return predicate(ni, n.a, n.c, jb, false);
        case op::like_regex: return predicate(ni, n.a, -1, jb, false);
        case op::exists:
        {
            if (!m_lax)
            {
                std::vector<item> vals;
                if (unwrap_result_quiet(n.a, jb, false, &vals) == res::error)
                    return tri::unknown;
                return vals.empty() ? tri::f : tri::t;
            }
            const res r = unwrap_result_quiet(n.a, jb, false, nullptr);
            if (r == res::error)
                return tri::unknown;
            return r == res::ok ? tri::t : tri::f;
        }
        default: break;
        }
        throw thrown{err("XX000", "invalid boolean jsonpath item type")};
    }

    tri predicate(int pred, int l, int r, const item& jb, bool unwrap_right)
    {
        std::vector<item> lseq, rseq;
        if (unwrap_result_quiet(l, jb, true, &lseq) == res::error)
            return tri::unknown;
        if (r >= 0 && unwrap_result_quiet(r, jb, unwrap_right, &rseq) == res::error)
            return tri::unknown;
        bool error_seen = false, found_true = false;
        for (const item& lv : lseq)
        {
            const size_t passes = r >= 0 ? rseq.size() : 1;
            for (size_t i = 0; i < passes; ++i)
            {
                const tri x = apply(pred, lv, r >= 0 ? &rseq[i] : nullptr);
                if (x == tri::unknown)
                {
                    if (!m_lax)
                        return tri::unknown;
                    error_seen = true;
                }
                else if (x == tri::t)
                {
                    if (m_lax)
                        return tri::t;
                    found_true = true;
                }
            }
        }
        if (found_true)
            return tri::t;
        if (error_seen)
            return tri::unknown;
        return tri::f;
    }

    tri apply(int pred, const item& l, const item* r)
    {
        const node& n = at(pred);
        if (n.k == op::starts_with)
        {
            if (l.k != item::kind::string || r->k != item::kind::string)
                return tri::unknown;
            return l.s.size() >= r->s.size() && l.s.compare(0, r->s.size(), r->s) == 0 ? tri::t : tri::f;
        }
        if (n.k == op::like_regex)
        {
            if (l.k != item::kind::string)
                return tri::unknown;
            auto& re = m_regexes[pred];
            db_error e;
            if (!re && !fn::compile_like_regex(n.s, (n.flags & re_icase) != 0, (n.flags & re_dotall) != 0,
                                               (n.flags & re_mline) != 0, (n.flags & re_quote) != 0, re, e))
                throw thrown{e};
            std::vector<int> g;
            bool found = false;
            // A statement timeout ends the statement whether or not the path's errors are suppressed.
            if (!fn::re_exec(*re, l.s, 0, g, 0, {m_o.deadline_us, m_o.clock}, found, e))
                throw thrown{e};
            return found ? tri::t : tri::f;
        }
        return compare_items(n.k, l, *r);
    }

    tri compare_items(op k, const item& a, const item& b)
    {
        const bool a_container = container(a), b_container = container(b);
        const bool same = a.k == b.k || (a_container && b_container);
        if (!same)
        {
            if (a.k == item::kind::null || b.k == item::kind::null)
                return k == op::ne ? tri::t : tri::f;
            return tri::unknown;
        }
        int cmp = 0;
        switch (a.k)
        {
        case item::kind::null: cmp = 0; break;
        case item::kind::boolean: cmp = a.b == b.b ? 0 : a.b ? 1 : -1; break;
        case item::kind::number: cmp = a.n.compare(b.n); break;
        case item::kind::string:
            if (k == op::eq)
                return a.s == b.s ? tri::t : tri::f;
            cmp = a.s.compare(b.s);
            cmp = cmp < 0 ? -1 : cmp > 0 ? 1 : 0;
            break;
        case item::kind::datetime:
        {
            bool cast_error = false;
            cmp = compare_datetime(a, b, cast_error);
            if (cast_error)
                return tri::unknown;
            break;
        }
        default: return tri::unknown;
        }
        bool r = false;
        switch (k)
        {
        case op::eq: r = cmp == 0; break;
        case op::ne: r = cmp != 0; break;
        case op::lt: r = cmp < 0; break;
        case op::gt: r = cmp > 0; break;
        case op::le: r = cmp <= 0; break;
        case op::ge: r = cmp >= 0; break;
        default: break;
        }
        return r ? tri::t : tri::f;
    }

    // ── arithmetic ──────────────────────────────────────────────────────────

    res binary_arith(int ni, const item& jb, std::vector<item>* found)
    {
        const node& n = at(ni);
        std::vector<item> lseq, rseq;
        res r = unwrap_result(n.a, jb, true, &lseq);
        if (r == res::error)
            return r;
        r = unwrap_result(n.c, jb, true, &rseq);
        if (r == res::error)
            return r;
        if (lseq.size() != 1 || lseq[0].k != item::kind::number)
            return error("22038", std::string("left operand of jsonpath operator ") + op_name(n.k) +
                                      " is not a single numeric value");
        if (rseq.size() != 1 || rseq[0].k != item::kind::number)
            return error("22038", std::string("right operand of jsonpath operator ") + op_name(n.k) +
                                      " is not a single numeric value");
        const numeric& a = lseq[0].n;
        const numeric& b = rseq[0].n;
        numeric out;
        switch (n.k)
        {
        case op::add: out = numeric::add(a, b); break;
        case op::sub: out = numeric::sub(a, b); break;
        case op::mul: out = numeric::mul(a, b); break;
        case op::div:
        case op::mod:
            if (!(n.k == op::div ? numeric::div(a, b, out) : numeric::mod(a, b, out)))
                return error("22012", "division by zero");
            break;
        default: break;
        }
        if (out.overflows())
            return error("22003", "value overflows numeric format");
        if (n.next < 0 && !found)
            return res::ok;
        return next_item(n.next, number_item(std::move(out)), found);
    }

    res unary_arith(int ni, const item& jb, std::vector<item>* found)
    {
        const node& n = at(ni);
        std::vector<item> seq;
        res r = unwrap_result(n.a, jb, true, &seq);
        if (r == res::error)
            return r;
        r = res::not_found;
        const bool has_next = n.next >= 0;
        for (item& v : seq)
        {
            if (v.k == item::kind::number)
            {
                if (!found && !has_next)
                    return res::ok;
            }
            else
            {
                if (!found && !has_next)
                    continue;
                return error("2203B", std::string("operand of unary jsonpath operator ") + op_name(n.k) +
                                          " is not a numeric value");
            }
            if (n.k == op::minus)
                v.n = v.n.neg();
            const res r2 = next_item(n.next, v, found);
            if (r2 == res::error)
                return r2;
            if (r2 == res::ok)
            {
                if (!found)
                    return res::ok;
                r = res::ok;
            }
        }
        return r;
    }

    // ── item methods ────────────────────────────────────────────────────────

    res invalid_argument(op k, const std::string& text, const char* type)
    {
        return error("22036", "argument \"" + text + "\" of jsonpath item method ." + op_name(k) +
                                  "() is invalid for type " + type);
    }

    res conversion(int ni, const item& jb, std::vector<item>* found)
    {
        const node& n = at(ni);
        const std::string method = std::string("jsonpath item method .") + op_name(n.k) + "()";
        arena scratch;
        datum d{};
        db_error ignored;
        item out;
        switch (n.k)
        {
        case op::m_double:
        {
            if (jb.k == item::kind::number)
            {
                const std::string t = jb.n.text();
                if (!from_text({types::float8, -1}, t, scratch, d, ignored))
                    return invalid_argument(n.k, t, "double precision");
                if (std::isinf(d.f64) || std::isnan(d.f64))
                    return error("22036", "NaN or Infinity is not allowed for " + method);
                out = jb;
            }
            else if (jb.k == item::kind::string)
            {
                if (!from_text({types::float8, -1}, jb.s, scratch, d, ignored))
                    return invalid_argument(n.k, jb.s, "double precision");
                if (std::isinf(d.f64) || std::isnan(d.f64))
                    return error("22036", "NaN or Infinity is not allowed for " + method);
                out = number_item(numeric::from_double(d.f64));
            }
            else
                return error("22036", method + " can only be applied to a string or numeric value");
            break;
        }
        case op::m_bigint:
        case op::m_integer:
        {
            const bool big = n.k == op::m_bigint;
            const char* tname = big ? "bigint" : "integer";
            int64_t v = 0;
            if (jb.k == item::kind::number)
            {
                if (!jb.n.to_int64(v) || (!big && (v > INT32_MAX || v < INT32_MIN)))
                    return invalid_argument(n.k, jb.n.text(), tname);
            }
            else if (jb.k == item::kind::string)
            {
                if (!from_text({big ? types::int8 : types::int4, -1}, jb.s, scratch, d, ignored))
                    return invalid_argument(n.k, jb.s, tname);
                v = big ? d.i64 : d.i32;
            }
            else
                return error("22036", method + " can only be applied to a string or numeric value");
            out = number_item(numeric::from_int(v));
            break;
        }
        case op::m_boolean:
        {
            bool v = false;
            if (jb.k == item::kind::boolean)
                v = jb.b;
            else if (jb.k == item::kind::number)
            {
                const std::string t = jb.n.text();
                if (!from_text({types::int4, -1}, t, scratch, d, ignored))
                    return invalid_argument(n.k, t, "boolean");
                v = d.i32 != 0;
            }
            else if (jb.k == item::kind::string)
            {
                if (!from_text({types::bool_, -1}, jb.s, scratch, d, ignored))
                    return invalid_argument(n.k, jb.s, "boolean");
                v = d.b;
            }
            else
                return error("22036", method + " can only be applied to a boolean, string, or numeric value");
            out.k = item::kind::boolean;
            out.b = v;
            break;
        }
        case op::m_decimal:
        case op::m_number:
        {
            numeric num;
            std::string text;
            if (jb.k == item::kind::number)
            {
                num = jb.n;
                if (!num.finite())
                    return error("22036", "NaN or Infinity is not allowed for " + method);
                text = num.text();
            }
            else if (jb.k == item::kind::string)
            {
                text = jb.s;
                if (!numeric::parse(text, num))
                    return invalid_argument(n.k, text, "numeric");
                if (!num.finite())
                    return error("22036", "NaN or Infinity is not allowed for " + method);
            }
            else
                return error("22036", method + " can only be applied to a string or numeric value");
            if (n.k == op::m_decimal && n.a >= 0)
            {
                int64_t precision = 0, scale = 0;
                if (!at(n.a).n.to_int64(precision) || precision > INT32_MAX || precision < INT32_MIN)
                    return error("22036", "precision of " + method + " is out of range for type integer");
                if (n.c >= 0 && (!at(n.c).n.to_int64(scale) || scale > INT32_MAX || scale < INT32_MIN))
                    return error("22036", "scale of " + method + " is out of range for type integer");
                if (precision < 1 || precision > 1000)
                    return error("22023", "NUMERIC precision " + std::to_string(precision) +
                                              " must be between 1 and 1000");
                if (scale < -1000 || scale > 1000)
                    return error("22023", "NUMERIC scale " + std::to_string(scale) +
                                              " must be between -1000 and 1000");
                std::string why;
                if (!numeric::parse(text, num) ||
                    !num.apply_typmod(static_cast<int>(precision), static_cast<int>(scale), why))
                    return invalid_argument(n.k, text, "numeric");
            }
            out = number_item(std::move(num));
            break;
        }
        case op::m_string:
            switch (jb.k)
            {
            case item::kind::string: out = jb; break;
            case item::kind::number: out = string_item(jb.n.text()); break;
            case item::kind::boolean: out = string_item(jb.b ? "true" : "false"); break;
            case item::kind::datetime: out = string_item(datetime_text(jb)); break;
            default:
                return error("22036", method +
                                          " can only be applied to a boolean, string, numeric, or datetime value");
            }
            break;
        default: break;
        }
        return next_item(n.next, out, found);
    }

    // .lower(), .replace() and the rest: the text function of that name over a string item.
    res string_method(int ni, const item& jb, std::vector<item>* found)
    {
        const node& n = m_t.nodes[static_cast<size_t>(ni)];
        if (jb.k != item::kind::string)
            return error("22023", std::string("jsonpath item method .") + op_name(n.k) +
                                      "() can only be applied to a string");
        const std::string_view str = jb.s;
        const auto arg = [&](int at) -> const node& { return m_t.nodes[static_cast<size_t>(at)]; };
        std::string out;
        switch (n.k)
        {
        case op::m_replace: out = fn::text_replace(str, arg(n.a).s, arg(n.c).s); break;
        case op::m_lower: out = fn::text_lower(str); break;
        case op::m_upper: out = fn::text_upper(str); break;
        case op::m_initcap: out = fn::text_initcap(str); break;
        case op::m_ltrim:
        case op::m_rtrim:
        case op::m_btrim:
            out = fn::text_trim(str, n.a >= 0 ? std::string_view(arg(n.a).s) : std::string_view(" "),
                                n.k == op::m_btrim ? 0 : n.k == op::m_ltrim ? 1 : 2);
            break;
        default:
        {
            int64_t k = 0;
            const numeric& at = arg(n.c).n;
            if (!at.to_int64(k) || k < INT32_MIN || k > INT32_MAX)
                return error("22023", "field position of jsonpath item method .split_part() is out of range for type integer");
            if (k == 0)
                return error("22023", "field position of jsonpath item method .split_part() must not be zero");
            out = fn::text_split_part(str, arg(n.a).s, static_cast<int32_t>(k));
            break;
        }
        }
        if (n.next < 0 && !found)
            return res::ok;
        return next_item(n.next, string_item(std::move(out)), found);
    }

    int64_t container_id(const item& jb)
    {
        if (!m_base.root)
            return m_base.id * 10000000000LL;
        if (!m_laid_out.contains(m_base.root))
        {
            int64_t pos = 0;
            lay_out(*m_base.root, pos, m_offsets);
            m_laid_out.insert(m_base.root);
        }
        const auto it = m_offsets.find(jb.node);
        return (it == m_offsets.end() ? 0 : it->second) + m_base.id * 10000000000LL;
    }

    res keyvalue(int ni, const item& jb, std::vector<item>* found)
    {
        const node& n = at(ni);
        if (jb.k != item::kind::object)
            return error("2203C", "jsonpath item method .keyvalue() can only be applied to an object");
        const json::jvalue& obj = *jb.node;
        if (obj.members.empty())
            return res::not_found;
        res r = res::not_found;
        const int64_t id = container_id(jb);
        for (const auto& [key, value] : obj.members)
        {
            r = res::ok;
            if (n.next < 0 && !found)
                break;
            json::jvalue& o = m_generated.emplace_back();
            o.k = json::jvalue::kind::object;
            json::jvalue idv, kv;
            idv.k = json::jvalue::kind::number;
            idv.s = std::to_string(id);
            kv.k = json::jvalue::kind::string;
            kv.s = key;
            o.members.emplace_back("id", std::move(idv));
            o.members.emplace_back("key", std::move(kv));
            o.members.emplace_back("value", value);
            item x;
            x.k = item::kind::object;
            x.node = &o;
            const base saved = m_base;
            m_base.root = &o;
            m_base.id = m_last_generated++;
            r = next_item(n.next, x, found);
            m_base = saved;
            if (r == res::error)
                return r;
            if (r == res::ok && !found)
                break;
        }
        return r;
    }

    res datetime_method(int ni, const item& jb, std::vector<item>* found);
    int compare_datetime(const item& a, const item& b, bool& cast_error);

    const tree& m_t;
    const run_options& m_o;
    const json::jvalue* m_vars;
    bool m_lax{true}, m_ignore_structural{true}, m_throw{true};
    item m_root, m_current;
    base m_base;
    int64_t m_last_generated{1};
    int m_innermost_size{-1};
    std::deque<json::jvalue> m_generated;
    std::map<const json::jvalue*, int64_t> m_offsets;
    std::set<const json::jvalue*> m_laid_out;
    std::map<int, std::shared_ptr<const are::program>> m_regexes;
};

// ── datetimes: the template in standard mode (formatting.c's DCH_from_char with std) ──

struct dt_value
{
    type_oid type{0};
    int32_t typmod{-1};
    int64_t v{0};
    int32_t west{0};
};

// A template keyword: its name as written, how many digits it reads, and what it says about the value.
enum class dk : uint8_t
{
    year4, year3, year2, year1, year_comma, month, day, doy, hh24, hh12, mi, ss, ms, us, ff, ampm, ampm_dots, adbc,
    adbc_dots, tzh, tzm, tz, of, mon, month_name, julian, sssss, fx
};

struct dkey
{
    const char* name;
    dk k;
    int len;
};

constexpr dkey dkeys[] = {
    {"Y,YYY", dk::year_comma, 5}, {"YYYY", dk::year4, 4}, {"YYY", dk::year3, 3}, {"YY", dk::year2, 2},
    {"Y", dk::year1, 1}, {"MONTH", dk::month_name, 5}, {"MON", dk::mon, 3}, {"MM", dk::month, 2},
    {"MS", dk::ms, 2}, {"MI", dk::mi, 2}, {"DDD", dk::doy, 3}, {"DD", dk::day, 2}, {"HH24", dk::hh24, 4},
    {"HH12", dk::hh12, 4}, {"HH", dk::hh12, 2}, {"SSSSS", dk::sssss, 5}, {"SSSS", dk::sssss, 4},
    {"SS", dk::ss, 2}, {"US", dk::us, 2}, {"FF1", dk::ff, 3}, {"FF2", dk::ff, 3}, {"FF3", dk::ff, 3},
    {"FF4", dk::ff, 3}, {"FF5", dk::ff, 3}, {"FF6", dk::ff, 3}, {"A.M.", dk::ampm_dots, 4},
    {"P.M.", dk::ampm_dots, 4}, {"AM", dk::ampm, 2}, {"PM", dk::ampm, 2}, {"A.D.", dk::adbc_dots, 4},
    {"B.C.", dk::adbc_dots, 4}, {"AD", dk::adbc, 2}, {"BC", dk::adbc, 2}, {"TZH", dk::tzh, 3},
    {"TZM", dk::tzm, 3}, {"TZ", dk::tz, 2}, {"OF", dk::of, 2}, {"J", dk::julian, 1}, {"FX", dk::fx, 2}};

bool digit_key(dk k)
{
    switch (k)
    {
    case dk::ampm:
    case dk::ampm_dots:
    case dk::adbc:
    case dk::adbc_dots:
    case dk::tz:
    case dk::of:
    case dk::mon:
    case dk::month_name:
    case dk::fx: return false;
    default: return true;
    }
}

struct fmt_node
{
    enum class type : uint8_t { action, separator, space, chr } t;
    const dkey* key{nullptr};
    std::string ch;
};

// parse_format in standard mode: keywords, ASCII punctuation as separators, blanks, quoted literals; any other
// character is refused.
std::vector<fmt_node> parse_template(std::string_view f)
{
    std::vector<fmt_node> out;
    size_t i = 0;
    while (i < f.size())
    {
        const dkey* best = nullptr;
        for (const dkey& k : dkeys)
        {
            const std::string_view name(k.name);
            if (f.size() - i < name.size() || (best && std::strlen(best->name) >= name.size()))
                continue;
            const std::string_view at = f.substr(i, name.size());
            bool upper = true, lower = true;
            for (size_t j = 0; j < name.size(); ++j)
            {
                upper = upper && at[j] == name[j];
                lower = lower && at[j] == static_cast<char>(std::tolower(static_cast<unsigned char>(name[j])));
            }
            // Month and Mon also read capitalized.
            bool capital = (k.k == dk::month_name || k.k == dk::mon) && at[0] == name[0];
            for (size_t j = 1; capital && j < name.size(); ++j)
                capital = at[j] == static_cast<char>(std::tolower(static_cast<unsigned char>(name[j])));
            if (upper || lower || capital)
                best = &k;
        }
        if (best)
        {
            out.push_back({fmt_node::type::action, best, {}});
            i += std::strlen(best->name);
            continue;
        }
        if (f[i] == '"')
        {
            ++i;
            while (i < f.size())
            {
                if (f[i] == '"')
                {
                    ++i;
                    break;
                }
                if (f[i] == '\\' && i + 1 < f.size())
                    ++i;
                const size_t len = std::max<size_t>(1, json::utf8_sequence(f, i));
                out.push_back({fmt_node::type::chr, nullptr, std::string(f.substr(i, len))});
                i += len;
            }
            continue;
        }
        if (f[i] == '\\' && i + 1 < f.size() && f[i + 1] == '"')
            ++i;
        const auto c = static_cast<unsigned char>(f[i]);
        const size_t len = c >= 0x80 ? std::max<size_t>(1, json::utf8_sequence(f, i)) : 1;
        const std::string ch(f.substr(i, len));
        if (c > 0x20 && c < 0x7F && !std::isalnum(c))
            out.push_back({fmt_node::type::separator, nullptr, ch});
        else if (std::isspace(c))
            out.push_back({fmt_node::type::space, nullptr, ch});
        else
            throw thrown{err("22007", "invalid datetime format separator: \"" + ch + "\"")};
        i += len;
    }
    return out;
}

struct dt_fields
{
    int64_t year{0};
    bool have_year{false};
    int year_digits{0};
    int64_t month{0}, day{0}, doy{0}, hour{0}, minute{0}, second{0}, us{0}, julian{0}, sssss{-1};
    bool have_julian{false};
    int ff{0};
    int clock12{0};   // 1 when a 12-hour field was read
    int pm{-1};
    bool bc{false};
    int tzsign{0};
    int64_t tzh{0}, tzm{0};
    bool has_tz{false};
    int32_t tz_west{0};
    const dt::tz_abbrev* dyn{nullptr};   // an abbreviation whose zone gives its offset at the time read
};

const char* const month_names[] = {"January", "February", "March",     "April",   "May",      "June",
                                   "July",    "August",   "September", "October", "November", "December"};

// One datetime string read by a template in standard mode; false with Postgres' refusal in `e`.
bool read_datetime(std::string_view s, std::string_view fmt, const std::vector<fmt_node>& nodes, const zone* tz,
                   dt_value& out, db_error& e)
{
    const auto fail = [&](const char* state, std::string msg, std::string detail = {}, std::string hint = {}) {
        e = db_error{state, std::move(msg), std::move(detail)};
        e.hint = std::move(hint);
        return false;
    };
    (void)fmt;
    dt_fields f;
    size_t at = 0;
    size_t i = 0;
    for (; i < nodes.size() && at < s.size(); ++i)
    {
        const fmt_node& n = nodes[i];
        if (n.t == fmt_node::type::separator || n.t == fmt_node::type::space)
        {
            if (s[at] != n.ch[0])
                return fail("22007", "unmatched format separator \"" + n.ch + "\"");
            ++at;
            continue;
        }
        if (n.t == fmt_node::type::chr)
        {
            const size_t len = std::max<size_t>(1, json::utf8_sequence(s, at));
            if (s.substr(at, n.ch.size()) != n.ch)
                return fail("22007", "unmatched format character \"" + n.ch + "\"");
            at += len;
            continue;
        }
        const dkey& k = *n.key;
        // is_next_separator: the end, or a field that is not digits, lets a number take every digit it has.
        const bool slurp = i + 1 >= nodes.size() || (nodes[i + 1].t == fmt_node::type::action
                                                         ? !digit_key(nodes[i + 1].key->k)
                                                         : !(nodes[i + 1].ch.size() == 1 &&
                                                             std::isdigit(static_cast<unsigned char>(nodes[i + 1].ch[0]))));
        // from_char_parse_int_len.
        const auto read_int = [&](int len, int64_t& dest, int* used_out = nullptr) {
            const size_t init = at;
            while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at])))
                ++at;
            const std::string rest(s.substr(at));
            const std::string copy = rest.substr(0, static_cast<size_t>(len));
            long long result = 0;
            if (slurp)
            {
                const std::string from(s.substr(init));
                char* end = nullptr;
                errno = 0;
                result = std::strtoll(from.c_str(), &end, 10);
                at = init + static_cast<size_t>(end - from.c_str());
            }
            else
            {
                if (rest.size() < static_cast<size_t>(len))
                    return fail("22007", "source string too short for \"" + std::string(k.name) + "\" formatting field",
                                "Field requires " + std::to_string(len) + " characters, but only " +
                                    std::to_string(rest.size()) + " remain.",
                                "If your source string is not fixed-width, try using the \"FM\" modifier.");
                char* end = nullptr;
                errno = 0;
                result = std::strtoll(copy.c_str(), &end, 10);
                const auto used = static_cast<size_t>(end - copy.c_str());
                if (used > 0 && used < static_cast<size_t>(len))
                    return fail("22007", "invalid value \"" + copy + "\" for \"" + k.name + "\"",
                                "Field requires " + std::to_string(len) + " characters, but only " +
                                    std::to_string(used) + " could be parsed.",
                                "If your source string is not fixed-width, try using the \"FM\" modifier.");
                at += used;
            }
            if (at == init)
                return fail("22007", "invalid value \"" + copy + "\" for \"" + k.name + "\"",
                            "Value must be an integer.");
            if (errno == ERANGE || result < INT32_MIN || result > INT32_MAX)
                return fail("22008", "value for \"" + std::string(k.name) + "\" in source string is out of range",
                            "Value must be in the range -2147483648 to 2147483647.");
            dest = result;
            if (used_out)
                *used_out = static_cast<int>(at - init);
            return true;
        };
        const auto word = [&](std::initializer_list<const char*> words, int& which) {
            which = 0;
            for (const char* w : words)
            {
                const size_t len = std::strlen(w);
                if (s.size() - at >= len && strncasecmp(s.data() + at, w, len) == 0)
                {
                    at += len;
                    return true;
                }
                ++which;
            }
            return fail("22007", "invalid value \"" + std::string(s.substr(at, std::strlen(k.name))) + "\" for \"" +
                                     k.name + "\"",
                        "The given value did not match any of the allowed values for this field.");
        };
        int which = 0, used = 0;
        int64_t v = 0;
        switch (k.k)
        {
        case dk::fx: break;
        case dk::ampm:
            if (!word({"am", "pm"}, which))
                return false;
            f.pm = which;
            f.clock12 = 1;
            break;
        case dk::ampm_dots:
            if (!word({"a.m.", "p.m."}, which))
                return false;
            f.pm = which;
            f.clock12 = 1;
            break;
        case dk::adbc:
            if (!word({"ad", "bc"}, which))
                return false;
            f.bc = which == 1;
            break;
        case dk::adbc_dots:
            if (!word({"a.d.", "b.c."}, which))
                return false;
            f.bc = which == 1;
            break;
        case dk::hh24:
        case dk::hh12:
            if (!read_int(2, f.hour))
                return false;
            if (k.k == dk::hh12)
                f.clock12 = 1;
            break;
        case dk::mi:
            if (!read_int(2, f.minute))
                return false;
            break;
        case dk::ss:
            if (!read_int(2, f.second))
                return false;
            break;
        case dk::sssss:
            if (!read_int(k.len, f.sssss))
                return false;
            break;
        case dk::ms:
            if (!read_int(3, v, &used))
                return false;
            f.us = v * (used == 1 ? 100 : used == 2 ? 10 : 1) * 1000;
            break;
        case dk::ff:
        case dk::us:
        {
            const int len = k.k == dk::us ? 6 : k.name[2] - '0';
            if (k.k == dk::ff)
                f.ff = len;
            if (!read_int(len, v, &used))
                return false;
            static const int64_t scale[] = {1, 100000, 10000, 1000, 100, 10, 1};
            f.us = v * (used >= 1 && used <= 6 ? scale[used] : 1);
            break;
        }
        case dk::tz:
        {
            // DecodeTimezoneAbbrevPrefix: the longest abbreviation of the Default set the text starts with.
            size_t best = 0;
            const dt::tz_abbrev* found = nullptr;
            for (const dt::tz_abbrev& a : dt::tz_abbrevs)
            {
                const size_t len = std::strlen(a.name);
                if (len <= best || s.size() - at < len || strncasecmp(s.data() + at, a.name, len) != 0)
                    continue;
                best = len;
                found = &a;
            }
            if (best)
            {
                f.has_tz = true;
                f.tz_west = -found->offset;
                f.dyn = found->kind == dt::abbrev_kind::dyntz ? found : nullptr;
                f.tzsign = 0;
                at += best;
                break;
            }
            if (std::isalpha(static_cast<unsigned char>(s[at])))
                return fail("22023", "invalid value \"" + std::string(s.substr(at)) + "\" for \"" + k.name + "\"",
                            "Time zone abbreviation is not recognized.");
            [[fallthrough]];
        }
        case dk::of:
            if (s[at] == '+' || s[at] == '-' || s[at] == ' ')
                f.tzsign = s[at++] == '-' ? -1 : 1;
            else
                f.tzsign = 1;
            if (!read_int(2, f.tzh))
                return false;
            if (at < s.size() && s[at] == ':')
            {
                ++at;
                if (!read_int(2, f.tzm))
                    return false;
            }
            break;
        case dk::tzh:
            if (s[at] == '+' || s[at] == '-' || s[at] == ' ')
                f.tzsign = s[at++] == '-' ? -1 : 1;
            else
                f.tzsign = 1;
            if (!read_int(2, f.tzh))
                return false;
            break;
        case dk::tzm:
            if (!f.tzsign)
                f.tzsign = 1;
            if (!read_int(2, f.tzm))
                return false;
            break;
        case dk::mon:
        case dk::month_name:
        {
            int found = -1;
            for (int m = 0; m < 12 && found < 0; ++m)
            {
                const std::string name =
                    k.k == dk::mon ? std::string(month_names[m]).substr(0, 3) : std::string(month_names[m]);
                if (s.size() - at >= name.size() && strncasecmp(s.data() + at, name.c_str(), name.size()) == 0)
                {
                    found = m;
                    at += name.size();
                }
            }
            if (found < 0)
                return fail("22007", "invalid value \"" + std::string(s.substr(at, std::strlen(k.name))) +
                                         "\" for \"" + k.name + "\"",
                            "The given value did not match any of the allowed values for this field.");
            f.month = found + 1;
            break;
        }
        case dk::month:
            if (!read_int(2, f.month))
                return false;
            break;
        case dk::day:
            if (!read_int(2, f.day))
                return false;
            break;
        case dk::doy:
            if (!read_int(3, f.doy))
                return false;
            break;
        case dk::julian:
            if (!read_int(1, f.julian))
                return false;
            f.have_julian = true;
            break;
        case dk::year4:
        case dk::year3:
        case dk::year2:
        case dk::year1:
            if (!read_int(k.len, f.year, &used))
                return false;
            f.have_year = true;
            f.year_digits = k.k == dk::year4 ? 4 : used;
            if (k.k != dk::year4 && used < 4)
            {
                // adjust_partial_year_to_2020
                if (used == 1)
                    f.year += 2020;
                else if (used == 2)
                    f.year += f.year < 70 ? 2000 : 1900;
                else if (used == 3)
                    f.year += f.year < 520 ? 2000 : 1000;
            }
            break;
        case dk::year_comma:
        {
            int64_t thousands = 0, rest = 0;
            if (!read_int(1, thousands))
                return false;
            if (at < s.size() && s[at] == ',')
            {
                ++at;
                if (!read_int(3, rest))
                    return false;
            }
            f.year = thousands * 1000 + rest;
            f.have_year = true;
            break;
        }
        }
    }
    if (i < nodes.size())
        return fail("22007", "input string is too short for datetime format");
    while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at])))
        ++at;
    if (at < s.size())
        return fail("22007", "trailing characters remain in input string after datetime format");

    // DCH_datetime_type
    bool dated = false, timed = false, zoned = false;
    for (const fmt_node& n : nodes)
    {
        if (n.t != fmt_node::type::action)
            continue;
        switch (n.key->k)
        {
        case dk::fx: break;
        case dk::ampm:
        case dk::ampm_dots:
        case dk::hh24:
        case dk::hh12:
        case dk::mi:
        case dk::ss:
        case dk::ms:
        case dk::us:
        case dk::ff:
        case dk::sssss: timed = true; break;
        case dk::tz:
        case dk::of:
        case dk::tzh:
        case dk::tzm: zoned = true; break;
        default: dated = true; break;
        }
    }

    const std::string quoted = "\"" + std::string(s) + "\"";
    const auto range = [&] { return fail("22008", "date/time field value out of range: " + quoted); };
    if (f.clock12)
    {
        if (f.hour < 1 || f.hour > 12)
            return fail("22008", "hour \"" + std::to_string(f.hour) + "\" is invalid for the 12-hour clock", {},
                        "Use the 24-hour clock, or give an hour between 1 and 12.");
        if (f.pm == 1 && f.hour < 12)
            f.hour += 12;
        else if (f.pm == 0 && f.hour == 12)
            f.hour = 0;
    }
    if (f.sssss >= 0)
    {
        f.hour = f.sssss / 3600;
        f.minute = f.sssss / 60 % 60;
        f.second = f.sssss % 60;
    }
    if (f.tzsign)
    {
        if (f.tzh < 0 || f.tzh > 15 || f.tzm < 0 || f.tzm >= 60)
            return fail("22009", "time zone displacement out of range: " + quoted);
        f.has_tz = true;
        f.tz_west = static_cast<int32_t>((f.tzh * 60 + f.tzm) * 60);
        if (f.tzsign > 0)
            f.tz_west = -f.tz_west;
    }
    // The year as Postgres keeps it: BC negated, then astronomical (1 BC is 0).
    int64_t year = f.year;
    if (f.bc)
        year = -year;
    if (year < 0)
        ++year;
    int64_t days = 0;
    if (f.have_julian)
        days = f.julian - 2451545;
    else if (f.doy)
    {
        if (f.doy < 1 || f.doy > 366)
            return range();
        days = dt::days_of(year, 1, 1) + f.doy - 1;
    }
    else
    {
        const int64_t m = f.month ? f.month : 1, d = f.day ? f.day : 1;
        if (m < 1 || m > 12 || d < 1 || d > 31 || !dt::valid_date(year, static_cast<int>(m), static_cast<int>(d)))
            return range();
        days = dt::days_of(year, static_cast<int>(m), static_cast<int>(d));
    }
    if (f.hour < 0 || f.hour > 24 || f.minute < 0 || f.minute > 59 || f.second < 0 || f.second > 60 ||
        (f.hour == 24 && (f.minute || f.second || f.us)))
        return range();
    const int64_t time_us = ((f.hour * 60 + f.minute) * 60 + f.second) * dt::usecs_per_sec + f.us;
    out.typmod = f.ff ? f.ff : -1;
    if (f.dyn)
    {
        // DetermineTimeZoneAbbrevOffset: the abbreviation's offset in its zone at the local time read.
        zone z;
        if (!dt::load_zone(f.dyn->zone, z))
            return fail("F0000", "time zone \"" + std::string(f.dyn->zone) + "\" not recognized");
        const int64_t local = floor_div(days * dt::usecs_per_day + time_us, dt::usecs_per_sec) + 946684800LL;
        int32_t east = 0;
        if (!dt::abbrev_offset(z, f.dyn->name, dt::local_to_utc(z, local), east))
            east = dt::utc_offset(z, dt::local_to_utc(z, local));
        f.tz_west = -east;
    }
    (void)tz;
    if (dated)
    {
        if (timed)
        {
            if (days < -2451545 || days >= dt::ts_end_days)
                return fail("22008", zoned ? "timestamptz out of range" : "timestamp out of range");
            int64_t v = days * dt::usecs_per_day + time_us;
            if (zoned)
            {
                if (!f.has_tz)
                    return fail("22007", "missing time zone in input string for type timestamptz");
                out.west = f.tz_west;
                v += static_cast<int64_t>(f.tz_west) * dt::usecs_per_sec;
                out.type = types::timestamptz;
            }
            else
                out.type = types::timestamp;
            out.v = out.typmod >= 0 ? dt::round_precision(v, out.typmod) : v;
            return true;
        }
        if (zoned)
            return fail("22007", "datetime format is zoned but not timed");
        if (days < -2451545 || days > 2145031948)
            return fail("22008", "date out of range: " + quoted);
        out.type = types::date;
        out.v = days;
        return true;
    }
    if (timed)
    {
        if (time_us > dt::usecs_per_day)
            return fail("22008", zoned ? "timetz out of range" : "time out of range");
        out.v = out.typmod >= 0 ? dt::round_precision(time_us, out.typmod) : time_us;
        if (zoned)
        {
            if (!f.has_tz)
                return fail("22007", "missing time zone in input string for type timetz");
            out.west = f.tz_west;
            out.type = types::timetz;
        }
        else
            out.type = types::time;
        return true;
    }
    return fail("22007", "datetime format is not dated and not timed");
}

// The session's zone: seconds east of UTC at a UTC instant, and a local time's UTC instant with its offset.
int32_t east_at(const zone* z, int64_t utc_us)
{
    if (!z)
        return 0;
    return dt::utc_offset(*z, floor_div(utc_us, dt::usecs_per_sec) + 946684800LL);
}

int64_t local_to_utc(const zone* z, int64_t local_us, int32_t& west)
{
    if (!z)
    {
        west = 0;
        return local_us;
    }
    const int64_t secs = floor_div(local_us, dt::usecs_per_sec);
    const int64_t utc = dt::local_to_utc(*z, secs + 946684800LL) - 946684800LL;
    west = static_cast<int32_t>(utc - secs);
    return local_us + static_cast<int64_t>(west) * dt::usecs_per_sec;
}

int64_t mod_day(int64_t us)
{
    const int64_t r = us % dt::usecs_per_day;
    return r < 0 ? r + dt::usecs_per_day : r;
}

// checkTimezoneIsUsedForCast: a cast between a value with a zone and one without needs the _tz functions.
void need_tz(bool use_tz, const char* from, const char* to)
{
    if (!use_tz)
    {
        db_error e{"0A000", std::string("cannot convert value from ") + from + " to " + to +
                                " without time zone usage"};
        e.hint = "Use *_tz() function for time zone support.";
        throw thrown{std::move(e)};
    }
}

res executor::datetime_method(int ni, const item& jb, std::vector<item>* found)
{
    const node& n = at(ni);
    const std::string name = op_name(n.k);
    if (jb.k != item::kind::string)
        return error("22031", "jsonpath item method ." + name + "() can only be applied to a string");
    const std::string& text = jb.s;
    dt_value v;
    int32_t precision = -1;
    if (n.k == op::m_datetime && n.a >= 0)
    {
        const std::string& fmt = at(n.a).s;
        const std::vector<fmt_node> nodes = parse_template(fmt);
        db_error e;
        if (!read_datetime(text, fmt, nodes, m_o.tz, v, e))
            return error(e);
    }
    else
    {
        if (n.k != op::m_datetime && n.k != op::m_date && n.a >= 0)
        {
            int64_t p = 0;
            if (!at(n.a).n.to_int64(p) || p > INT32_MAX || p < INT32_MIN)
                return error("22031", "time precision of jsonpath item method ." + name +
                                          "() is out of range for type integer");
            precision = static_cast<int32_t>(p);
        }
        static const char* const iso[] = {
            "yyyy-mm-dd",
            "HH24:MI:SS.USTZ",
            "HH24:MI:SSTZ",
            "HH24:MI:SS.US",
            "HH24:MI:SS",
            "yyyy-mm-dd HH24:MI:SS.USTZ",
            "yyyy-mm-dd HH24:MI:SSTZ",
            "yyyy-mm-dd\"T\"HH24:MI:SS.USTZ",
            "yyyy-mm-dd\"T\"HH24:MI:SSTZ",
            "yyyy-mm-dd HH24:MI:SS.US",
            "yyyy-mm-dd HH24:MI:SS",
            "yyyy-mm-dd\"T\"HH24:MI:SS.US",
            "yyyy-mm-dd\"T\"HH24:MI:SS",
        };
        bool ok = false;
        for (const char* f : iso)
        {
            db_error e;
            if (read_datetime(text, f, parse_template(f), m_o.tz, v, e))
            {
                ok = true;
                break;
            }
        }
        if (!ok)
        {
            if (n.k == op::m_datetime)
                return error("22031", "datetime format is not recognized: \"" + text + "\"", {},
                             "Use a datetime template argument to specify the input data format.");
            return error("22031", name + " format is not recognized: \"" + text + "\"");
        }
    }
    const zone* z = m_o.tz;
    const auto not_recognized = [&](const char* what) {
        return error("22031", std::string(what) + " format is not recognized: \"" + text + "\"");
    };
    // anytime_typmod_check and anytimestamp_typmod_check: past 6 the precision is reduced, with a warning.
    const auto checked = [&](bool timestamp, bool with_tz) {
        if (precision > 6)
        {
            if (m_o.notice)
            {
                db_error w{"22023", std::string(timestamp ? "TIMESTAMP(" : "TIME(") + std::to_string(precision) + ")" +
                                        (with_tz ? " WITH TIME ZONE" : "") +
                                        " precision reduced to maximum allowed, 6"};
                w.warning = true;
                m_o.notice(w);
            }
            precision = 6;
        }
        return precision;
    };
    switch (n.k)
    {
    case op::m_datetime: break;
    case op::m_date:
        switch (v.type)
        {
        case types::date: break;
        case types::time:
        case types::timetz: return not_recognized("date");
        case types::timestamp:
            v.v = floor_div(v.v, dt::usecs_per_day);
            break;
        default:
            need_tz(m_o.use_tz, "timestamptz", "date");
            v.v = floor_div(v.v + static_cast<int64_t>(east_at(z, v.v)) * dt::usecs_per_sec, dt::usecs_per_day);
            break;
        }
        v.type = types::date;
        v.typmod = -1;
        break;
    case op::m_time:
        switch (v.type)
        {
        case types::date: return not_recognized("time");
        case types::time: break;
        case types::timetz: need_tz(m_o.use_tz, "timetz", "time"); break;
        case types::timestamp: v.v = mod_day(v.v); break;
        default:
            need_tz(m_o.use_tz, "timestamptz", "time");
            v.v = mod_day(v.v + static_cast<int64_t>(east_at(z, v.v)) * dt::usecs_per_sec);
            break;
        }
        if (precision != -1)
        {
            v.v = dt::round_precision(v.v, checked(false, false));
            v.typmod = precision;
        }
        v.type = types::time;
        break;
    case op::m_time_tz:
        switch (v.type)
        {
        case types::date:
        case types::timestamp: return not_recognized("time_tz");
        case types::time:
        {
            need_tz(m_o.use_tz, "time", "timetz");
            // time_timetz: the session's offset on today's date at that time.
            const int64_t today = floor_div(m_o.now_us + static_cast<int64_t>(east_at(z, m_o.now_us)) *
                                                              dt::usecs_per_sec,
                                            dt::usecs_per_day);
            int32_t west = 0;
            local_to_utc(z, today * dt::usecs_per_day + v.v, west);
            v.west = west;
            break;
        }
        case types::timetz: break;
        default:
        {
            const int32_t east = east_at(z, v.v);
            v.v = mod_day(v.v + static_cast<int64_t>(east) * dt::usecs_per_sec);
            v.west = -east;
            break;
        }
        }
        if (precision != -1)
        {
            v.v = dt::round_precision(v.v, checked(false, true));
            v.typmod = precision;
        }
        v.type = types::timetz;
        break;
    case op::m_timestamp:
        switch (v.type)
        {
        case types::date: v.v = v.v * dt::usecs_per_day; break;
        case types::time:
        case types::timetz: return not_recognized("timestamp");
        case types::timestamp: break;
        default:
            need_tz(m_o.use_tz, "timestamptz", "timestamp");
            v.v += static_cast<int64_t>(east_at(z, v.v)) * dt::usecs_per_sec;
            break;
        }
        if (precision != -1)
        {
            v.v = dt::round_precision(v.v, checked(true, false));
            v.typmod = precision;
        }
        v.type = types::timestamp;
        break;
    case op::m_timestamp_tz:
        switch (v.type)
        {
        case types::date:
        {
            need_tz(m_o.use_tz, "date", "timestamptz");
            int32_t west = 0;
            v.v = local_to_utc(z, v.v * dt::usecs_per_day, west);
            v.west = west;
            break;
        }
        case types::time:
        case types::timetz: return not_recognized("timestamp_tz");
        case types::timestamp:
        {
            need_tz(m_o.use_tz, "timestamp", "timestamptz");
            int32_t west = 0;
            v.v = local_to_utc(z, v.v, west);
            v.west = west;
            break;
        }
        default: break;
        }
        if (precision != -1)
        {
            v.v = dt::round_precision(v.v, checked(true, true));
            v.typmod = precision;
        }
        v.type = types::timestamptz;
        break;
    default: break;
    }
    if (n.next < 0 && !found)
        return res::ok;
    item x;
    x.k = item::kind::datetime;
    x.dt = v.type;
    x.typmod = v.typmod;
    x.v = v.v;
    x.west = v.west;
    return next_item(n.next, x, found);
}

int executor::compare_datetime(const item& a, const item& b, bool& cast_error)
{
    const zone* z = m_o.tz;
    cast_error = false;
    using i128 = __int128;
    const auto cmp = [](i128 x, i128 y) { return x < y ? -1 : x > y ? 1 : 0; };
    // A date as a timestamp (its midnight), and a timestamp as a timestamptz (in the session's zone).
    const auto date_ts = [](const item& d) { return static_cast<i128>(d.v) * dt::usecs_per_day; };
    const auto ts_tstz = [&](int64_t ts) {
        int32_t west = 0;
        return static_cast<i128>(local_to_utc(z, ts, west));
    };
    const auto date_tstz = [&](const item& d) {
        if (d.v >= dt::ts_end_days)
            return static_cast<i128>(INT64_MAX) + 1;
        if (d.v < -2451545)
            return static_cast<i128>(INT64_MIN) - 1;
        int32_t west = 0;
        return static_cast<i128>(local_to_utc(z, d.v * dt::usecs_per_day, west));
    };
    const auto timetz_key = [](int64_t time, int32_t west) { return static_cast<i128>(time) + static_cast<i128>(west) * dt::usecs_per_sec; };
    const auto time_as_tz = [&](const item& t, int32_t& west) {
        need_tz(m_o.use_tz, "time", "timetz");
        const int64_t today = floor_div(m_o.now_us + static_cast<int64_t>(east_at(z, m_o.now_us)) * dt::usecs_per_sec,
                                        dt::usecs_per_day);
        local_to_utc(z, today * dt::usecs_per_day + t.v, west);
        return t.v;
    };
    const auto timetz_cmp = [&](int64_t t1, int32_t w1, int64_t t2, int32_t w2) {
        const int c = cmp(timetz_key(t1, w1), timetz_key(t2, w2));
        return c ? c : cmp(w1, w2);
    };
    switch (a.dt)
    {
    case types::date:
        switch (b.dt)
        {
        case types::date: return cmp(a.v, b.v);
        case types::timestamp: return cmp(date_ts(a), b.v);
        case types::timestamptz: need_tz(m_o.use_tz, "date", "timestamptz"); return cmp(date_tstz(a), b.v);
        default: cast_error = true; return 0;
        }
    case types::time:
        switch (b.dt)
        {
        case types::time: return cmp(a.v, b.v);
        case types::timetz:
        {
            int32_t w = 0;
            const int64_t t = time_as_tz(a, w);
            return timetz_cmp(t, w, b.v, b.west);
        }
        default: cast_error = true; return 0;
        }
    case types::timetz:
        switch (b.dt)
        {
        case types::time:
        {
            int32_t w = 0;
            const int64_t t = time_as_tz(b, w);
            return timetz_cmp(a.v, a.west, t, w);
        }
        case types::timetz: return timetz_cmp(a.v, a.west, b.v, b.west);
        default: cast_error = true; return 0;
        }
    case types::timestamp:
        switch (b.dt)
        {
        case types::date: return -cmp(date_ts(b), a.v);
        case types::timestamp: return cmp(a.v, b.v);
        case types::timestamptz: need_tz(m_o.use_tz, "timestamp", "timestamptz"); return cmp(ts_tstz(a.v), b.v);
        default: cast_error = true; return 0;
        }
    default:
        switch (b.dt)
        {
        case types::date: need_tz(m_o.use_tz, "date", "timestamptz"); return -cmp(date_tstz(b), a.v);
        case types::timestamp: need_tz(m_o.use_tz, "timestamp", "timestamptz"); return -cmp(ts_tstz(b.v), a.v);
        case types::timestamptz: return cmp(a.v, b.v);
        default: cast_error = true; return 0;
        }
    }
}

}   // namespace

bool parse(std::string_view text, std::string& canonical, db_error& e)
{
    tree t;
    if (!parse_tree(text, t, e))
        return false;
    canonical.clear();
    if (!t.lax)
        canonical += "strict ";
    print(t, t.root, canonical, false, true);
    return true;
}

outcome run(std::string_view path, std::string_view doc, const std::string_view* vars, const run_options& o,
            std::vector<std::string>* found, db_error& e)
{
    // The last path read stays parsed: a scan runs one path over each of its rows.
    thread_local std::string last_path;
    thread_local tree last;
    if (last.root < 0 || path != last_path)
    {
        tree fresh;
        if (!parse_tree(path, fresh, e))
            return outcome::error;
        last = std::move(fresh);
        last_path.assign(path);
    }
    const tree& t = last;
    json::jvalue root_doc, vars_doc;
    jsonb::read(doc, root_doc);
    if (vars)
    {
        jsonb::read(*vars, vars_doc);
        if (vars_doc.k != json::jvalue::kind::object)
        {
            e = db_error{"22023", "\"vars\" argument is not an object",
                         "Jsonpath parameters should be encoded as key-value pairs of \"vars\" object."};
            return outcome::error;
        }
    }
    try
    {
        executor x(t, o, vars ? &vars_doc : nullptr);
        std::vector<item> items;
        const res r = x.run(of_json(root_doc), found ? &items : nullptr);
        if (found)
            for (const item& i : items)
            {
                std::string s;
                write_item(i, s);
                found->push_back(std::move(s));
            }
        return r == res::ok ? outcome::ok : r == res::not_found ? outcome::not_found : outcome::error;
    }
    catch (const thrown& f)
    {
        e = f.e;
        return outcome::error;
    }
}

namespace
{

// extract_jsp_query's walk over the parse tree.
struct gin_draw
{
    const tree& t;
    bool path_ops;
    std::vector<gin_node>& out;
    // The path so far: per item its kind and a key's name.
    using path = std::vector<std::pair<op, std::string>>;

    int add(gin_node n)
    {
        out.push_back(std::move(n));
        return static_cast<int>(out.size() - 1);
    }
    int combine(gin_node::kind k, std::vector<int> args)
    {
        if (args.size() == 1)
            return args[0];
        gin_node n;
        n.k = k;
        n.args = std::move(args);
        return add(std::move(n));
    }
    static bool scalar(const node& n) { return (n.k == op::null_ || n.k == op::boolean || n.k == op::number ||
                                                n.k == op::string) && n.next < 0; }
    // add_path_item of the class; false for an item it does not follow.
    bool step(path& p, const node& n) const
    {
        switch (n.k)
        {
        case op::root: p.clear(); return true;
        case op::key: p.emplace_back(op::key, n.s); return true;
        case op::index_array:
        case op::any_array:
            if (!path_ops)
                p.emplace_back(n.k, std::string());
            return true;
        case op::any:
        case op::any_key:
            if (path_ops)
                return false;
            p.emplace_back(n.k, std::string());
            return true;
        default: return false;
        }
    }
    gin_node scalar_node(const node& v, bool as_key) const
    {
        gin_node g;
        g.k = gin_node::kind::scalar;
        g.as_key = as_key;
        switch (v.k)
        {
        case op::null_: g.sk = gin_node::scalar_kind::null; break;
        case op::boolean: g.sk = gin_node::scalar_kind::boolean, g.b = v.b; break;
        case op::number: g.sk = gin_node::scalar_kind::number, g.s = v.n.text(); break;
        default: g.sk = gin_node::scalar_kind::string, g.s = v.s; break;
        }
        return g;
    }
    // extract_nodes: the path's own entries after the filters', only for `path == scalar`.
    void own(const path& p, const node* v, std::vector<int>& nodes)
    {
        if (!v)
            return;
        if (path_ops)
        {
            gin_node g = scalar_node(*v, false);
            for (const auto& [k, name] : p)
                if (k == op::key)
                    g.path.push_back(name);
            nodes.push_back(add(std::move(g)));
            return;
        }
        for (const auto& [k, name] : p)
            if (k == op::key)
            {
                gin_node g;
                g.s = name;
                nodes.push_back(add(std::move(g)));
            }
        if (v->k != op::string)
        {
            nodes.push_back(add(scalar_node(*v, false)));
            return;
        }
        // A string may be stored as a key (an array's element, a root scalar) or as a value: both, where either fits.
        const op last = p.empty() ? op::root : p.back().first;
        const bool maybe = t.lax || last == op::any;
        const bool as_key = p.empty() || last == op::any_array || last == op::index_array;
        if (maybe)
            nodes.push_back(combine(gin_node::kind::or_, {add(scalar_node(*v, true)), add(scalar_node(*v, false))}));
        else
            nodes.push_back(add(scalar_node(*v, as_key)));
    }
    // extract_jsp_path_expr: EXISTS(path), or `path == scalar` with `v`.
    int path_expr(path p, int at, const node* v)
    {
        std::vector<int> nodes;
        for (; at >= 0; at = t.nodes[static_cast<size_t>(at)].next)
        {
            const node& n = t.nodes[static_cast<size_t>(at)];
            if (n.k == op::current)
                continue;
            if (n.k == op::filter)
            {
                if (const int f = bool_expr(p, n.a, false); f >= 0)
                    nodes.push_back(f);
                continue;
            }
            if (!step(p, n))
                return nodes.empty() ? -1 : combine(gin_node::kind::and_, std::move(nodes));
        }
        own(p, v, nodes);
        return nodes.empty() ? -1 : combine(gin_node::kind::and_, std::move(nodes));
    }
    // extract_jsp_bool_expr.
    int bool_expr(const path& p, int at, bool negated)
    {
        if (at < 0)
            return -1;
        const node& n = t.nodes[static_cast<size_t>(at)];
        switch (n.k)
        {
        case op::and_:
        case op::or_:
        {
            const bool is_and = negated != (n.k == op::and_);
            const int l = bool_expr(p, n.a, negated), r = bool_expr(p, n.c, negated);
            if (l < 0 || r < 0)
                return is_and ? std::max(l, r) : -1;
            return combine(is_and ? gin_node::kind::and_ : gin_node::kind::or_, {l, r});
        }
        case op::not_: return bool_expr(p, n.a, !negated);
        case op::exists: return negated ? -1 : path_expr(p, n.a, nullptr);
        case op::eq:
        {
            if (negated || n.a < 0 || n.c < 0)
                return -1;
            const node& l = t.nodes[static_cast<size_t>(n.a)];
            const node& r = t.nodes[static_cast<size_t>(n.c)];
            if (scalar(l))
                return path_expr(p, n.c, &l);
            if (scalar(r))
                return path_expr(p, n.a, &r);
            return -1;
        }
        default: return -1;
        }
    }
};

}   // namespace

int gin_query(std::string_view path, bool exists, bool path_ops, std::vector<gin_node>& out)
{
    out.clear();
    tree t;
    db_error e;
    if (!parse_tree(path, t, e) || t.root < 0)
        return -1;
    gin_draw d{t, path_ops, out};
    return exists ? d.path_expr({}, t.root, nullptr) : d.bool_expr({}, t.root, false);
}

}   // namespace socketley::sql::db::jsonpath
