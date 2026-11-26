#include "search_edit.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <vector>

#include "../../shared/search/segment.h"
#include "../../shared/util/nesting.h"
#include "../../shared/util/unicode.h"

namespace socketley::search
{

using json::jvalue;
using K = jvalue::kind;

namespace
{

constexpr size_t most_source = 64 * 1024;
constexpr int most_depth = 64;   // on the shared nesting_guard (util/nesting.h), below max_nesting
constexpr uint64_t most_steps = 1'000'000;
constexpr size_t most_string = 16u << 20;

enum class tk : uint8_t { end, ident, integer, floating, string, punct };

struct token
{
    tk t{tk::end};
    std::string text;
    size_t at{0};
};

bool alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
bool digit(char c) { return c >= '0' && c <= '9'; }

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

// The tokens of `s`.  A template (`...${e}...`) comes as "`(", its literal pieces as strings, "${" e "}$" for each
// expression, and "`)".
bool lex(std::string_view s, std::vector<token>& out, std::string& why)
{
    // Per open template: -1 while in its literal text, else the depth of braces inside its current ${ }.
    std::vector<int> open;
    size_t i = 0;
    const auto at_text = [&] { return !open.empty() && open.back() == -1; };
    while (true)
    {
        if (at_text())
        {
            std::string piece;
            const size_t from = i;
            while (true)
            {
                if (i >= s.size())
                {
                    why = "a template string (`) is not closed";
                    return false;
                }
                if (s[i] == '`')
                {
                    if (!piece.empty())
                        out.push_back({tk::string, piece, from});
                    out.push_back({tk::punct, "`)", i});
                    open.pop_back();
                    ++i;
                    break;
                }
                if (s[i] == '$' && i + 1 < s.size() && s[i + 1] == '{')
                {
                    if (!piece.empty())
                        out.push_back({tk::string, piece, from});
                    out.push_back({tk::punct, "${", i});
                    open.back() = 0;
                    i += 2;
                    break;
                }
                piece += s[i++];
            }
            continue;
        }
        while (i < s.size())
        {
            const char c = s[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                ++i;
            else if (c == '/' && i + 1 < s.size() && s[i + 1] == '/')
                while (i < s.size() && s[i] != '\n')
                    ++i;
            else if (c == '/' && i + 1 < s.size() && s[i + 1] == '*')
            {
                const size_t e = s.find("*/", i + 2);
                if (e == std::string_view::npos)
                {
                    why = "a comment is not closed";
                    return false;
                }
                i = e + 2;
            }
            else
                break;
        }
        if (i >= s.size())
        {
            if (!open.empty())
            {
                why = "a template string (`) is not closed";
                return false;
            }
            out.push_back({tk::end, {}, i});
            return true;
        }
        const size_t at = i;
        const char c = s[i];
        if (alpha(c))
        {
            while (i < s.size() && (alpha(s[i]) || digit(s[i])))
                ++i;
            out.push_back({tk::ident, std::string(s.substr(at, i - at)), at});
            continue;
        }
        if (digit(c))
        {
            bool fl = false;
            while (i < s.size() && (digit(s[i]) || s[i] == '_'))
                ++i;
            if (i + 1 < s.size() && s[i] == '.' && digit(s[i + 1]))
            {
                fl = true;
                ++i;
                while (i < s.size() && (digit(s[i]) || s[i] == '_'))
                    ++i;
            }
            if (i < s.size() && (s[i] == 'e' || s[i] == 'E'))
            {
                size_t j = i + 1;
                if (j < s.size() && (s[j] == '+' || s[j] == '-'))
                    ++j;
                if (j < s.size() && digit(s[j]))
                {
                    fl = true;
                    i = j;
                    while (i < s.size() && digit(s[i]))
                        ++i;
                }
            }
            std::string t;
            for (const char ch : s.substr(at, i - at))
                if (ch != '_')
                    t += ch;
            out.push_back({fl ? tk::floating : tk::integer, t, at});
            continue;
        }
        if (c == '"' || c == '\'')
        {
            std::string v;
            ++i;
            while (true)
            {
                if (i >= s.size())
                {
                    why = "a string is not closed";
                    return false;
                }
                const char ch = s[i++];
                if (ch == c)
                    break;
                if (ch != '\\')
                {
                    v += ch;
                    continue;
                }
                if (i >= s.size())
                    continue;
                const char e = s[i++];
                switch (e)
                {
                case 'n': v += '\n'; break;
                case 't': v += '\t'; break;
                case 'r': v += '\r'; break;
                case '0': v += '\0'; break;
                case 'x':
                case 'u':
                case 'U':
                {
                    const size_t len = e == 'x' ? 2 : e == 'u' ? 4 : 8;
                    uint32_t cp = 0;
                    if (i + len > s.size() || std::from_chars(s.data() + i, s.data() + i + len, cp, 16).ptr != s.data() + i + len ||
                        cp > 0x10ffff)
                    {
                        why = "a string holds a bad \\" + std::string(1, e) + " escape";
                        return false;
                    }
                    put_utf8(v, cp);
                    i += len;
                    break;
                }
                default: v += e;
                }
            }
            // 'c' is a character in Rhai, which here is a string of one.
            out.push_back({tk::string, v, at});
            continue;
        }
        if (c == '`')
        {
            out.push_back({tk::punct, "`(", at});
            open.push_back(-1);
            ++i;
            continue;
        }
        if (!open.empty() && c == '{')
            ++open.back();
        if (!open.empty() && c == '}')
        {
            if (open.back() == 0)
            {
                out.push_back({tk::punct, "}$", at});
                open.back() = -1;
                ++i;
                continue;
            }
            --open.back();
        }
        static constexpr std::string_view two[] = {"#{", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%="};
        bool done = false;
        for (const std::string_view t : two)
            if (s.substr(i, 2) == t)
            {
                // A map's `}` inside ${ } closes the map, not the expression.
                if (t == "#{" && !open.empty())
                    ++open.back();
                out.push_back({tk::punct, std::string(t), at});
                i += 2;
                done = true;
                break;
            }
        if (done)
            continue;
        if (std::string_view("(){}[],;.=<>+-*/%!:").find(c) == std::string_view::npos)
        {
            why = "an unexpected character `" + std::string(1, c) + "` at " + std::to_string(at);
            return false;
        }
        out.push_back({tk::punct, std::string(1, c), at});
        ++i;
    }
}

enum class nk : uint8_t
{
    lit, templ, var, prop, index, call, method, unary, binary, andand, oror, array, map,
    let, assign, expr, if_, block,
};

struct node
{
    nk k{nk::lit};
    std::string text;
    jvalue lit;
    std::vector<int> kids;
    std::vector<std::string> keys;
    bool constant{false};
};

}   // namespace

struct doc_function::program
{
    std::vector<node> nodes;
    int root{-1};
};

namespace
{

class parser
{
public:
    parser(const std::vector<token>& t, std::vector<node>& n, std::string& why) : m_t(t), m_n(n), m_why(why) {}

    int program()
    {
        const int b = block_until("");
        if (b >= 0 && m_t[m_at].t != tk::end)
            return fail("an unexpected `" + m_t[m_at].text + "` at " + std::to_string(m_t[m_at].at));
        return b;
    }

private:
    const std::vector<token>& m_t;
    std::vector<node>& m_n;
    std::string& m_why;
    size_t m_at{0};
    int m_depth{0};

    int fail(std::string why)
    {
        if (m_why.empty())
            m_why = std::move(why);
        return -1;
    }
    bool is(std::string_view p) const { return m_t[m_at].t == tk::punct && m_t[m_at].text == p; }
    bool word(std::string_view w) const { return m_t[m_at].t == tk::ident && m_t[m_at].text == w; }
    bool take(std::string_view p)
    {
        if (!is(p))
            return false;
        ++m_at;
        return true;
    }
    bool expect(std::string_view p)
    {
        if (take(p))
            return true;
        const token& t = m_t[m_at];
        fail("`" + std::string(p) + "` expected at " + std::to_string(t.at) +
             (t.t == tk::end ? std::string(", the function ended") : ", found `" + t.text + "`"));
        return false;
    }
    int make(nk k, std::string text = {}, std::vector<int> kids = {})
    {
        node n;
        n.k = k;
        n.text = std::move(text);
        n.kids = std::move(kids);
        m_n.push_back(std::move(n));
        return static_cast<int>(m_n.size() - 1);
    }
    // Statements up to `close` ("}" or the end, ""), as a block.
    int block_until(std::string_view close)
    {
        const nesting_guard g(m_depth, most_depth);
        if (!g)
            return fail("the function nests deeper than " + std::to_string(most_depth));
        std::vector<int> kids;
        while (true)
        {
            while (take(";"))
                ;
            if (close.empty() ? m_t[m_at].t == tk::end : is(close))
                break;
            if (m_t[m_at].t == tk::end)
                return fail("`}` expected, the function ended");
            const int s = statement();
            if (s < 0)
                return -1;
            kids.push_back(s);
        }
        if (!close.empty())
            ++m_at;
        return make(nk::block, {}, std::move(kids));
    }

    int statement()
    {
        if (word("let") || word("const"))
        {
            const bool c = word("const");
            ++m_at;
            if (m_t[m_at].t != tk::ident)
                return fail("a name expected after `let` at " + std::to_string(m_t[m_at].at));
            const std::string name = m_t[m_at++].text;
            int value;
            if (take("="))
                value = expr();
            else
                value = make(nk::lit);
            if (value < 0)
                return -1;
            const int s = make(nk::let, name, {value});
            m_n[s].constant = c;
            return s;
        }
        if (word("if"))
            return if_statement();
        if (take("{"))
            return block_until("}");
        const int e = expr();
        if (e < 0)
            return -1;
        for (const char* op : {"=", "+=", "-=", "*=", "/=", "%="})
            if (take(op))
            {
                const nk k = m_n[e].k;
                if (k != nk::var && k != nk::prop && k != nk::index)
                    return fail(std::string("`") + op + "` assigns to a variable, a property or an index, not to this");
                const int v = expr();
                if (v < 0)
                    return -1;
                return make(nk::assign, op, {e, v});
            }
        return make(nk::expr, {}, {e});
    }

    int if_statement()
    {
        const nesting_guard g(m_depth, most_depth);
        if (!g)
            return fail("the function nests deeper than " + std::to_string(most_depth));
        ++m_at;   // if
        const int c = expr();
        if (c < 0 || !expect("{"))
            return -1;
        const int then = block_until("}");
        if (then < 0)
            return -1;
        std::vector<int> kids{c, then};
        if (word("else"))
        {
            ++m_at;
            int other;
            if (word("if"))
                other = if_statement();
            else if (!expect("{"))
                return -1;
            else
                other = block_until("}");
            if (other < 0)
                return -1;
            kids.push_back(other);
        }
        return make(nk::if_, {}, std::move(kids));
    }

    int expr()
    {
        const nesting_guard g(m_depth, most_depth);
        if (!g)
            return fail("the function nests deeper than " + std::to_string(most_depth));
        return oror();
    }
    int oror()
    {
        int l = andand();
        while (l >= 0 && take("||"))
        {
            const int r = andand();
            l = r < 0 ? -1 : make(nk::oror, {}, {l, r});
        }
        return l;
    }
    int andand()
    {
        int l = equality();
        while (l >= 0 && take("&&"))
        {
            const int r = equality();
            l = r < 0 ? -1 : make(nk::andand, {}, {l, r});
        }
        return l;
    }
    int binary_level(int (parser::*next)(), std::initializer_list<const char*> ops)
    {
        int l = (this->*next)();
        while (l >= 0)
        {
            const char* hit = nullptr;
            for (const char* op : ops)
                if (is(op))
                    hit = op;
            if (!hit)
                break;
            ++m_at;
            const int r = (this->*next)();
            l = r < 0 ? -1 : make(nk::binary, hit, {l, r});
        }
        return l;
    }
    int equality() { return binary_level(&parser::relation, {"==", "!="}); }
    int relation() { return binary_level(&parser::sum, {"<", "<=", ">", ">="}); }
    int sum() { return binary_level(&parser::product, {"+", "-"}); }
    int product() { return binary_level(&parser::unary, {"*", "/", "%"}); }
    int unary()
    {
        for (const char* op : {"!", "-", "+"})
            if (take(op))
            {
                const nesting_guard g(m_depth, most_depth);
                if (!g)
                    return fail("the function nests deeper than " + std::to_string(most_depth));
                const int e = unary();
                return e < 0 ? -1 : make(nk::unary, op, {e});
            }
        return postfix();
    }
    bool args(std::vector<int>& into)
    {
        if (take(")"))
            return true;
        while (true)
        {
            const int a = expr();
            if (a < 0)
                return false;
            into.push_back(a);
            if (take(")"))
                return true;
            if (!expect(","))
                return false;
        }
    }
    int postfix()
    {
        int p = primary();
        while (p >= 0)
        {
            if (take("."))
            {
                if (m_t[m_at].t != tk::ident)
                    return fail("a name expected after `.` at " + std::to_string(m_t[m_at].at));
                const std::string name = m_t[m_at++].text;
                if (take("("))
                {
                    std::vector<int> kids{p};
                    if (!args(kids))
                        return -1;
                    p = make(nk::method, name, std::move(kids));
                }
                else
                    p = make(nk::prop, name, {p});
            }
            else if (take("["))
            {
                const int i = expr();
                if (i < 0 || !expect("]"))
                    return -1;
                p = make(nk::index, {}, {p, i});
            }
            else
                break;
        }
        return p;
    }
    int primary()
    {
        const token& t = m_t[m_at];
        if (t.t == tk::integer)
        {
            int64_t v = 0;
            if (std::from_chars(t.text.data(), t.text.data() + t.text.size(), v).ec != std::errc{})
                return fail("the integer `" + t.text + "` is out of range");
            ++m_at;
            const int n = make(nk::lit);
            m_n[n].lit.k = K::number;
            m_n[n].lit.s = std::to_string(v);
            return n;
        }
        if (t.t == tk::floating)
        {
            ++m_at;
            const int n = make(nk::lit);
            m_n[n].lit.k = K::number;
            m_n[n].lit.s = t.text;
            return n;
        }
        if (t.t == tk::string)
        {
            ++m_at;
            const int n = make(nk::lit);
            m_n[n].lit.k = K::string;
            m_n[n].lit.s = t.text;
            return n;
        }
        if (take("`("))
        {
            std::vector<int> kids;
            while (!take("`)"))
            {
                if (m_t[m_at].t == tk::string)
                {
                    const int n = make(nk::lit);
                    m_n[n].lit.k = K::string;
                    m_n[n].lit.s = m_t[m_at++].text;
                    kids.push_back(n);
                }
                else if (take("${"))
                {
                    const int e = expr();
                    if (e < 0 || !expect("}$"))
                        return -1;
                    kids.push_back(e);
                }
                else
                    return fail("a template string is not closed");
            }
            return make(nk::templ, {}, std::move(kids));
        }
        if (t.t == tk::ident)
        {
            if (t.text == "true" || t.text == "false")
            {
                ++m_at;
                const int n = make(nk::lit);
                m_n[n].lit.k = K::boolean;
                m_n[n].lit.b = t.text == "true";
                return n;
            }
            for (const char* kw : {"if", "else", "let", "const", "while", "loop", "for", "fn", "return", "switch",
                                   "import", "export", "throw", "try", "do", "until", "break", "continue"})
                if (t.text == kw)
                    return fail("`" + t.text + "` is not taken in an edit function (at " + std::to_string(t.at) + ")");
            const std::string name = t.text;
            ++m_at;
            if (take("("))
            {
                std::vector<int> kids;
                if (!args(kids))
                    return -1;
                return make(nk::call, name, std::move(kids));
            }
            return make(nk::var, name);
        }
        if (take("("))
        {
            if (take(")"))
                return make(nk::lit);
            const int e = expr();
            if (e < 0 || !expect(")"))
                return -1;
            return e;
        }
        if (take("["))
        {
            std::vector<int> kids;
            while (!take("]"))
            {
                const int e = expr();
                if (e < 0)
                    return -1;
                kids.push_back(e);
                if (!take(",") && !is("]"))
                    { expect("]"); return -1; }
            }
            return make(nk::array, {}, std::move(kids));
        }
        if (take("#{"))
        {
            std::vector<int> kids;
            std::vector<std::string> keys;
            while (!take("}"))
            {
                if (m_t[m_at].t != tk::ident && m_t[m_at].t != tk::string)
                    return fail("a property name expected in a map at " + std::to_string(m_t[m_at].at));
                keys.push_back(m_t[m_at++].text);
                if (!expect(":"))
                    return -1;
                const int e = expr();
                if (e < 0)
                    return -1;
                kids.push_back(e);
                if (!take(",") && !is("}"))
                    { expect("}"); return -1; }
            }
            const int n = make(nk::map, {}, std::move(kids));
            m_n[n].keys = std::move(keys);
            return n;
        }
        if (t.t == tk::end)
            return fail("an expression expected, the function ended");
        return fail("an unexpected `" + t.text + "` at " + std::to_string(t.at));
    }
};

// ---- values ----

bool is_int(const jvalue& v) { return v.k == K::number && v.s.find_first_of(".eE") == std::string::npos; }

// An integer's value, where it is one that fits 64 bits.
bool int_of(const jvalue& v, int64_t& out)
{
    return is_int(v) && std::from_chars(v.s.data(), v.s.data() + v.s.size(), out).ec == std::errc{};
}

// A number's value: an integer where it is one that fits, else a float.
bool number_of(const jvalue& v, int64_t& i, double& d, bool& integer)
{
    if (v.k != K::number)
        return false;
    integer = is_int(v) && std::from_chars(v.s.data(), v.s.data() + v.s.size(), i).ec == std::errc{};
    if (integer)
        d = static_cast<double>(i);
    else if (std::from_chars(v.s.data(), v.s.data() + v.s.size(), d).ec != std::errc{})
        d = 0;
    return true;
}

jvalue int_value(int64_t i)
{
    jvalue v;
    v.k = K::number;
    v.s = std::to_string(i);
    return v;
}

jvalue float_value(double d)
{
    jvalue v;
    v.k = K::number;
    char b[32];
    const auto r = std::to_chars(b, b + sizeof b, d);
    v.s.assign(b, r.ptr);
    // A float stays one: 2.0, not 2.
    if (v.s.find_first_of(".e") == std::string::npos)
        v.s += ".0";
    return v;
}

jvalue string_value(std::string s)
{
    jvalue v;
    v.k = K::string;
    v.s = std::move(s);
    return v;
}

jvalue bool_value(bool b)
{
    jvalue v;
    v.k = K::boolean;
    v.b = b;
    return v;
}

const char* type_name(const jvalue& v)
{
    switch (v.k)
    {
    case K::null: return "()";
    case K::boolean: return "bool";
    case K::number: return is_int(v) ? "i64" : "f64";
    case K::string: return "string";
    case K::array: return "array";
    case K::object: return "map";
    }
    return "?";
}

// A value as a template or `+` joins it: a string as itself, () as nothing.
std::string text_of(const jvalue& v)
{
    switch (v.k)
    {
    case K::null: return {};
    case K::boolean: return v.b ? "true" : "false";
    case K::number:
    case K::string: return v.s;
    default:
    {
        std::string out;
        write_json(out, v);
        return out;
    }
    }
}

bool equal(const jvalue& a, const jvalue& b)
{
    int64_t ia = 0, ib = 0;
    double da = 0, db = 0;
    bool xa = false, xb = false;
    if (number_of(a, ia, da, xa) && number_of(b, ib, db, xb))
        return xa && xb ? ia == ib : da == db;
    if (a.k != b.k)
        return false;
    switch (a.k)
    {
    case K::null: return true;
    case K::boolean: return a.b == b.b;
    case K::string: return a.s == b.s;
    default:
    {
        std::string ta, tb;
        write_json(ta, a);
        write_json(tb, b);
        return ta == tb;
    }
    }
}

// The code points of a UTF-8 string, by where each begins.
std::vector<size_t> starts_of(std::string_view s)
{
    std::vector<size_t> at;
    for (size_t i = 0; i < s.size(); ++i)
        if ((static_cast<uint8_t>(s[i]) & 0xc0) != 0x80)
            at.push_back(i);
    return at;
}

class runner
{
public:
    runner(const std::vector<node>& n) : m_n(n) {}

    struct var
    {
        std::string name;
        jvalue value;
        bool constant{false};
    };
    std::vector<var> vars;
    std::string why;

    bool exec(int at)
    {
        if (!step())
            return false;
        const node& n = m_n[at];
        switch (n.k)
        {
        case nk::block:
        {
            const size_t mark = vars.size();
            for (const int k : n.kids)
                if (!exec(k))
                    return false;
            vars.erase(vars.begin() + static_cast<std::ptrdiff_t>(mark), vars.end());
            return true;
        }
        case nk::let:
        {
            jvalue v;
            if (!eval(n.kids[0], v))
                return false;
            vars.push_back({n.text, std::move(v), n.constant});
            return true;
        }
        case nk::assign:
        {
            jvalue v;
            if (!eval(n.kids[1], v))
                return false;
            jvalue* p = place(n.kids[0]);
            if (!p)
                return false;
            if (n.text == "=")
            {
                *p = std::move(v);
                return true;
            }
            jvalue r;
            if (!binary(n.text.substr(0, 1), *p, v, r))
                return false;
            // binary() made `r` from copies, so `p` still points where it did.
            *p = std::move(r);
            return true;
        }
        case nk::expr:
        {
            jvalue v;
            return eval(n.kids[0], v);
        }
        case nk::if_:
        {
            jvalue c;
            if (!eval(n.kids[0], c))
                return false;
            if (c.k != K::boolean)
                return fail(std::string("an `if` takes a bool, not ") + type_name(c));
            if (c.b)
                return exec(n.kids[1]);
            return n.kids.size() < 3 || exec(n.kids[2]);
        }
        default: return fail("not a statement");
        }
    }

private:
    const std::vector<node>& m_n;
    uint64_t m_steps{0};

    bool fail(std::string w)
    {
        if (why.empty())
            why = std::move(w);
        return false;
    }
    bool step() { return ++m_steps <= most_steps || fail("the function took more than a million steps"); }
    bool sized(const jvalue& v) { return v.k != K::string || v.s.size() <= most_string || fail("a string past 16 MiB"); }

    var* lookup(const std::string& name)
    {
        for (size_t i = vars.size(); i-- > 0;)
            if (vars[i].name == name)
                return &vars[i];
        return nullptr;
    }

    // Where an assignment or a method that changes its receiver writes: a variable, a property (made where the map
    // lacks it) or an element.
    jvalue* place(int at)
    {
        if (!step())
            return nullptr;
        const node& n = m_n[at];
        if (n.k == nk::var)
        {
            var* v = lookup(n.text);
            if (!v)
                { fail("the variable `" + n.text + "` is not defined"); return nullptr; }
            if (v->constant)
                { fail("`" + n.text + "` is a constant"); return nullptr; }
            return &v->value;
        }
        if (n.k == nk::prop)
        {
            jvalue* b = place(n.kids[0]);
            if (!b)
                return nullptr;
            if (b->k != K::object)
                { fail("the property `" + n.text + "` of " + type_name(*b) + ", which is not a map"); return nullptr; }
            for (auto& [k, v] : b->members)
                if (k == n.text)
                    return &v;
            b->members.emplace_back(n.text, jvalue{});
            return &b->members.back().second;
        }
        if (n.k == nk::index)
        {
            jvalue i;
            if (!eval(n.kids[1], i))
                return nullptr;
            jvalue* b = place(n.kids[0]);
            if (!b)
                return nullptr;
            if (b->k == K::object && i.k == K::string)
            {
                for (auto& [k, v] : b->members)
                    if (k == i.s)
                        return &v;
                b->members.emplace_back(i.s, jvalue{});
                return &b->members.back().second;
            }
            if (int64_t x = 0; b->k == K::array && int_of(i, x))
            {
                const int64_t size = static_cast<int64_t>(b->items.size());
                if (x < 0)
                    x += size;
                if (x < 0 || x >= size)
                    { fail("the index " + i.s + " is past the array's " + std::to_string(size) + " elements"); return nullptr; }
                return &b->items[static_cast<size_t>(x)];
            }
            { fail(std::string("a ") + type_name(*b) + " is not indexed by a " + type_name(i)); return nullptr; }
        }
        { fail("not a place to write to"); return nullptr; }
    }

    bool truth(int at, bool& out)
    {
        jvalue v;
        if (!eval(at, v))
            return false;
        if (v.k != K::boolean)
            return fail(std::string("`&&`, `||` and `!` take bools, not ") + type_name(v));
        out = v.b;
        return true;
    }

    bool binary(const std::string& op, const jvalue& a, const jvalue& b, jvalue& out)
    {
        if (op == "==" || op == "!=")
        {
            out = bool_value(equal(a, b) == (op == "=="));
            return true;
        }
        int64_t ia = 0, ib = 0;
        double da = 0, db = 0;
        bool xa = false, xb = false;
        const bool numbers = number_of(a, ia, da, xa) && number_of(b, ib, db, xb);
        if (op == "<" || op == "<=" || op == ">" || op == ">=")
        {
            int c = 0;
            if (numbers)
                c = xa && xb ? (ia < ib ? -1 : ia > ib) : (da < db ? -1 : da > db);
            else if (a.k == K::string && b.k == K::string)
                c = a.s < b.s ? -1 : a.s > b.s;
            else
            {
                // Two values of different types are neither less nor more.
                out = bool_value(false);
                return true;
            }
            out = bool_value(op == "<" ? c < 0 : op == "<=" ? c <= 0 : op == ">" ? c > 0 : c >= 0);
            return true;
        }
        if (op == "+" && (a.k == K::string || b.k == K::string))
        {
            out = string_value(text_of(a) + text_of(b));
            return sized(out);
        }
        if (op == "+" && a.k == K::array && b.k == K::array)
        {
            out = a;
            out.items.insert(out.items.end(), b.items.begin(), b.items.end());
            return true;
        }
        if (!numbers)
            return fail("`" + op + "` takes numbers, not " + type_name(a) + " and " + type_name(b));
        if (xa && xb)
        {
            int64_t r = 0;
            bool over = false;
            if (op == "+")
                over = __builtin_add_overflow(ia, ib, &r);
            else if (op == "-")
                over = __builtin_sub_overflow(ia, ib, &r);
            else if (op == "*")
                over = __builtin_mul_overflow(ia, ib, &r);
            else
            {
                if (ib == 0)
                    return fail("a division by zero");
                if (ia == INT64_MIN && ib == -1)
                    over = true;
                else
                    r = op == "/" ? ia / ib : ia % ib;
            }
            if (over)
                return fail("an integer past 64 bits");
            out = int_value(r);
            return true;
        }
        double r = op == "+" ? da + db : op == "-" ? da - db : op == "*" ? da * db : op == "/" ? da / db : std::fmod(da, db);
        if (!std::isfinite(r))
            return fail("a float that is not finite");
        out = float_value(r);
        return true;
    }

    bool method(const node& n, jvalue& out)
    {
        std::vector<jvalue> a(n.kids.size() - 1);
        for (size_t i = 1; i < n.kids.size(); ++i)
            if (!eval(n.kids[i], a[i - 1]))
                return false;
        const std::string& m = n.text;
        static constexpr std::string_view changing[] = {"remove", "push", "pop", "clear", "trim", "replace"};
        const nk rk = m_n[n.kids[0]].k;
        bool changes = false;
        for (const std::string_view c : changing)
            changes = changes || m == c;
        jvalue temp;
        jvalue* self = nullptr;
        if (changes && (rk == nk::var || rk == nk::prop || rk == nk::index))
            self = place(n.kids[0]);
        else
        {
            if (!eval(n.kids[0], temp))
                return false;
            self = &temp;
        }
        if (!self)
            return false;
        jvalue& s = *self;
        const auto arity = [&](size_t k) {
            return a.size() == k || fail("`" + m + "` takes " + std::to_string(k) + " arguments, not " + std::to_string(a.size()));
        };
        const auto str_arg = [&](size_t i) { return a[i].k == K::string || fail("`" + m + "` takes a string"); };
        out = jvalue{};
        if (m == "len" || m == "is_empty")
        {
            if (!arity(0))
                return false;
            size_t len = 0;
            if (s.k == K::string)
                len = starts_of(s.s).size();
            else if (s.k == K::array)
                len = s.items.size();
            else if (s.k == K::object)
                len = s.members.size();
            else
                return fail(std::string("`") + m + "` of a " + type_name(s));
            out = m == "len" ? int_value(static_cast<int64_t>(len)) : bool_value(len == 0);
            return true;
        }
        if (m == "to_string")
        {
            out = string_value(text_of(s));
            return arity(0);
        }
        if (s.k == K::string)
        {
            if (m == "to_upper" || m == "to_lower")
            {
                std::string r;
                if (!arity(0) || !(m == "to_upper" ? unicode::upcase(s.s, r) : unicode::fold(s.s, r)))
                    return fail("`" + m + "` of a string that is not UTF-8");
                out = string_value(std::move(r));
                return true;
            }
            if (m == "contains" || m == "starts_with" || m == "ends_with" || m == "index_of")
            {
                if (!arity(1) || !str_arg(0))
                    return false;
                const std::string& x = a[0].s;
                if (m == "contains")
                    out = bool_value(s.s.find(x) != std::string::npos);
                else if (m == "starts_with")
                    out = bool_value(s.s.starts_with(x));
                else if (m == "ends_with")
                    out = bool_value(s.s.ends_with(x));
                else
                {
                    const size_t at = s.s.find(x);
                    if (at == std::string::npos)
                        out = int_value(-1);
                    else
                    {
                        const auto starts = starts_of(s.s.substr(0, at));
                        out = int_value(static_cast<int64_t>(starts.size()));
                    }
                }
                return true;
            }
            if (m == "sub_string")
            {
                const auto starts = starts_of(s.s);
                const int64_t size = static_cast<int64_t>(starts.size());
                int64_t from = 0, len = size;
                if (a.empty() || a.size() > 2 || !int_of(a[0], from) || (a.size() == 2 && !int_of(a[1], len)))
                    return fail("`sub_string` takes a start and a length, integers");
                if (from < 0)
                    from = std::max<int64_t>(0, from + size);
                from = std::min(from, size);
                len = std::clamp<int64_t>(len, 0, size - from);
                const size_t b = from < size ? starts[static_cast<size_t>(from)] : s.s.size();
                const size_t e = from + len < size ? starts[static_cast<size_t>(from + len)] : s.s.size();
                out = string_value(s.s.substr(b, e - b));
                return true;
            }
            if (m == "trim")
            {
                const size_t b = s.s.find_first_not_of(" \t\r\n");
                const size_t e = s.s.find_last_not_of(" \t\r\n");
                s.s = b == std::string::npos ? std::string() : s.s.substr(b, e - b + 1);
                return arity(0);
            }
            if (m == "replace")
            {
                if (!arity(2) || !str_arg(0) || !str_arg(1))
                    return false;
                if (a[0].s.empty())
                    return true;
                std::string r;
                for (size_t at = 0;;)
                {
                    const size_t hit = s.s.find(a[0].s, at);
                    r.append(s.s, at, hit == std::string::npos ? std::string::npos : hit - at);
                    if (hit == std::string::npos)
                        break;
                    r += a[1].s;
                    if (r.size() > most_string)
                        return fail("a string past 16 MiB");
                    at = hit + a[0].s.size();
                }
                s.s = std::move(r);
                return true;
            }
            if (m == "split")
            {
                if (!arity(1) || !str_arg(0))
                    return false;
                out.k = K::array;
                if (a[0].s.empty())
                {
                    out.items.push_back(s);
                    return true;
                }
                for (size_t at = 0;;)
                {
                    const size_t hit = s.s.find(a[0].s, at);
                    out.items.push_back(string_value(s.s.substr(at, hit == std::string::npos ? std::string::npos : hit - at)));
                    if (hit == std::string::npos)
                        break;
                    at = hit + a[0].s.size();
                }
                return true;
            }
        }
        if (s.k == K::object)
        {
            if (m == "contains" || m == "remove")
            {
                if (!arity(1) || !str_arg(0))
                    return false;
                for (auto it = s.members.begin(); it != s.members.end(); ++it)
                    if (it->first == a[0].s)
                    {
                        if (m == "contains")
                            out = bool_value(true);
                        else
                        {
                            out = std::move(it->second);
                            s.members.erase(it);
                        }
                        return true;
                    }
                if (m == "contains")
                    out = bool_value(false);
                return true;
            }
            if (m == "keys" || m == "values")
            {
                if (!arity(0))
                    return false;
                out.k = K::array;
                for (const auto& [k, v] : s.members)
                    out.items.push_back(m == "keys" ? string_value(k) : v);
                return true;
            }
            if (m == "clear")
            {
                s.members.clear();
                return arity(0);
            }
        }
        if (s.k == K::array)
        {
            if (m == "contains")
            {
                if (!arity(1))
                    return false;
                bool hit = false;
                for (const jvalue& x : s.items)
                    hit = hit || equal(x, a[0]);
                out = bool_value(hit);
                return true;
            }
            if (m == "push")
            {
                if (!arity(1))
                    return false;
                s.items.push_back(std::move(a[0]));
                return true;
            }
            if (m == "pop")
            {
                if (!arity(0))
                    return false;
                if (!s.items.empty())
                {
                    out = std::move(s.items.back());
                    s.items.pop_back();
                }
                return true;
            }
            if (m == "remove")
            {
                int64_t i = 0;
                if (!arity(1) || !int_of(a[0], i))
                    return fail("`remove` of an array takes an index");
                const int64_t size = static_cast<int64_t>(s.items.size());
                if (i < 0)
                    i += size;
                if (i >= 0 && i < size)
                {
                    out = std::move(s.items[static_cast<size_t>(i)]);
                    s.items.erase(s.items.begin() + i);
                }
                return true;
            }
            if (m == "clear")
            {
                s.items.clear();
                return arity(0);
            }
        }
        if (s.k == K::number)
        {
            int64_t i = 0;
            double d = 0;
            bool integer = false;
            number_of(s, i, d, integer);
            if (!arity(0))
                return false;
            if (m == "to_int")
            {
                if (!integer && !(std::isfinite(d) && std::fabs(d) < 9.2e18))
                    return fail("a float too large for an integer");
                out = int_value(integer ? i : static_cast<int64_t>(d));
                return true;
            }
            if (m == "to_float")
            {
                out = float_value(d);
                return true;
            }
            if (m == "abs")
            {
                if (integer && i == INT64_MIN)
                    return fail("an integer past 64 bits");
                out = integer ? int_value(i < 0 ? -i : i) : float_value(std::fabs(d));
                return true;
            }
            if (m == "floor" || m == "ceiling" || m == "round")
            {
                out = float_value(m == "floor" ? std::floor(d) : m == "ceiling" ? std::ceil(d) : std::round(d));
                return true;
            }
        }
        return fail("no method `" + m + "` of a " + type_name(s));
    }

    bool call(const node& n, jvalue& out)
    {
        std::vector<jvalue> a(n.kids.size());
        for (size_t i = 0; i < n.kids.size(); ++i)
            if (!eval(n.kids[i], a[i]))
                return false;
        const std::string& f = n.text;
        if (a.size() != 1)
            return fail("no function `" + f + "` of " + std::to_string(a.size()) + " arguments");
        if (f == "type_of")
        {
            out = string_value(type_name(a[0]));
            return true;
        }
        if (f == "parse_int" || f == "parse_float")
        {
            if (a[0].k != K::string)
                return fail("`" + f + "` takes a string");
            const std::string& s = a[0].s;
            if (f == "parse_int")
            {
                int64_t i = 0;
                if (std::from_chars(s.data(), s.data() + s.size(), i).ptr != s.data() + s.size() || s.empty())
                    return fail("`" + s + "` is not an integer");
                out = int_value(i);
            }
            else
            {
                double d = 0;
                if (std::from_chars(s.data(), s.data() + s.size(), d).ptr != s.data() + s.size() || s.empty() || !std::isfinite(d))
                    return fail("`" + s + "` is not a float");
                out = float_value(d);
            }
            return true;
        }
        return fail("no function `" + f + "`");
    }

public:
    bool eval(int at, jvalue& out)
    {
        if (!step())
            return false;
        const node& n = m_n[at];
        switch (n.k)
        {
        case nk::lit: out = n.lit; return true;
        case nk::templ:
        {
            std::string s;
            for (const int k : n.kids)
            {
                jvalue v;
                if (!eval(k, v))
                    return false;
                s += text_of(v);
                if (s.size() > most_string)
                    return fail("a string past 16 MiB");
            }
            out = string_value(std::move(s));
            return true;
        }
        case nk::var:
        {
            const var* v = lookup(n.text);
            if (!v)
                return fail("the variable `" + n.text + "` is not defined");
            out = v->value;
            return true;
        }
        case nk::prop:
        {
            jvalue b;
            if (!eval(n.kids[0], b))
                return false;
            if (b.k != K::object)
                return fail("the property `" + n.text + "` of " + type_name(b) + ", which is not a map");
            out = jvalue{};
            for (auto& [k, v] : b.members)
                if (k == n.text)
                {
                    out = std::move(v);
                    break;
                }
            return true;
        }
        case nk::index:
        {
            jvalue b, i;
            if (!eval(n.kids[0], b) || !eval(n.kids[1], i))
                return false;
            if (b.k == K::object && i.k == K::string)
            {
                out = jvalue{};
                for (auto& [k, v] : b.members)
                    if (k == i.s)
                    {
                        out = std::move(v);
                        break;
                    }
                return true;
            }
            if (int64_t x = 0; (b.k == K::array || b.k == K::string) && int_of(i, x))
            {
                const auto starts = b.k == K::string ? starts_of(b.s) : std::vector<size_t>{};
                const int64_t size = static_cast<int64_t>(b.k == K::array ? b.items.size() : starts.size());
                if (x < 0)
                    x += size;
                if (x < 0 || x >= size)
                    return fail("the index " + i.s + " is past the " + std::to_string(size) + " elements");
                if (b.k == K::array)
                    out = std::move(b.items[static_cast<size_t>(x)]);
                else
                {
                    const size_t from = starts[static_cast<size_t>(x)];
                    const size_t to = x + 1 < size ? starts[static_cast<size_t>(x + 1)] : b.s.size();
                    out = string_value(b.s.substr(from, to - from));
                }
                return true;
            }
            return fail(std::string("a ") + type_name(b) + " is not indexed by a " + type_name(i));
        }
        case nk::call: return call(n, out);
        case nk::method: return method(n, out);
        case nk::unary:
        {
            if (n.text == "!")
            {
                bool b = false;
                if (!truth(n.kids[0], b))
                    return false;
                out = bool_value(!b);
                return true;
            }
            jvalue v;
            if (!eval(n.kids[0], v))
                return false;
            if (v.k != K::number)
                return fail("`" + n.text + "` takes a number, not " + type_name(v));
            if (n.text == "+")
            {
                out = std::move(v);
                return true;
            }
            return binary("-", int_value(0), v, out);
        }
        case nk::binary:
        {
            jvalue a, b;
            if (!eval(n.kids[0], a) || !eval(n.kids[1], b))
                return false;
            return binary(n.text, a, b, out);
        }
        case nk::andand:
        case nk::oror:
        {
            bool l = false, r = false;
            if (!truth(n.kids[0], l))
                return false;
            if (l == (n.k == nk::oror))
            {
                out = bool_value(l);
                return true;
            }
            if (!truth(n.kids[1], r))
                return false;
            out = bool_value(r);
            return true;
        }
        case nk::array:
        {
            out = jvalue{};
            out.k = K::array;
            for (const int k : n.kids)
            {
                jvalue v;
                if (!eval(k, v))
                    return false;
                out.items.push_back(std::move(v));
            }
            return true;
        }
        case nk::map:
        {
            out = jvalue{};
            out.k = K::object;
            for (size_t i = 0; i < n.kids.size(); ++i)
            {
                jvalue v;
                if (!eval(n.kids[i], v))
                    return false;
                bool had = false;
                for (auto& [k, x] : out.members)
                    if (k == n.keys[i])
                    {
                        x = v;
                        had = true;
                    }
                if (!had)
                    out.members.emplace_back(n.keys[i], std::move(v));
            }
            return true;
        }
        default: return fail("not an expression");
        }
    }
};

}   // namespace

doc_function::doc_function() = default;
doc_function::~doc_function() = default;
doc_function::doc_function(doc_function&&) noexcept = default;
doc_function& doc_function::operator=(doc_function&&) noexcept = default;

bool doc_function::compile(std::string_view source, std::string& why)
{
    m_p.reset();
    if (source.size() > most_source)
    {
        why = "the function is longer than 64 KiB";
        return false;
    }
    std::vector<token> tokens;
    if (!lex(source, tokens, why))
        return false;
    auto p = std::make_unique<program>();
    p->root = parser(tokens, p->nodes, why).program();
    if (p->root < 0)
        return false;
    m_p = std::move(p);
    return true;
}

doc_function::outcome doc_function::run(jvalue& doc, const jvalue& context, std::string& why) const
{
    if (!m_p)
    {
        why = "the function was not read";
        return outcome::failed;
    }
    std::string before;
    write_json(before, doc);
    runner r(m_p->nodes);
    r.vars.push_back({"doc", std::move(doc), false});
    r.vars.push_back({"context", context, false});
    const bool ran = r.exec(m_p->root);
    doc = std::move(r.vars[0].value);
    if (!ran)
    {
        why = r.why;
        return outcome::failed;
    }
    if (doc.k == K::null)
        return outcome::deleted;
    if (doc.k != K::object)
    {
        why = std::string("the function left `doc` a ") + type_name(doc) + ", not a map";
        return outcome::failed;
    }
    // No deeper than a document is read (json::document_depth): an edit run again and again on its own result would
    // otherwise nest a document past what the journal and the segments read back, and lose its index at the restart.
    if (json::nesting_depth(doc) > json::document_depth)
    {
        why = "the function left `doc` nested deeper than " + std::to_string(json::document_depth) + " levels";
        return outcome::failed;
    }
    std::string after;
    write_json(after, doc);
    return after == before ? outcome::kept : outcome::edited;
}

}   // namespace socketley::search
