#include "jpath.h"

#include <algorithm>
#include <cmath>
#include <deque>

#include "../util/regex.h"

namespace socketley::json
{

// ─── the compiled form ─────────────────────────────────────────────────────

struct jfilter;

enum class sel : uint8_t { name, names, indexes, slice, wild, filter };

struct jstep
{
    bool descent{false};
    sel k{sel::name};
    std::vector<std::string> names;
    std::vector<int64_t> idx;
    int64_t from{0}, to{0}, by{1};
    bool has_from{false}, has_to{false};
    std::unique_ptr<jfilter> f;
};

struct jmethod
{
    std::string name;
    std::vector<std::unique_ptr<jexpr>> args;
};

struct jexpr
{
    enum kind : uint8_t { path, num, lit, neg, add, sub, mul, div, rem };
    kind k{path};
    // A path: from the root ($) or the filter's value (@).
    bool from_root{true};
    std::vector<jstep> steps;
    std::vector<jmethod> methods;
    bool keys{false};
    jnode value;   // num, lit
    std::unique_ptr<jexpr> l, r;
};

enum class cmpop : uint8_t { none, eq, ne, lt, le, gt, ge, re, in, nin, subsetof, anyof, noneof, size, empty };

struct jfilter
{
    enum kind : uint8_t { test, exists, negate, both, either };
    kind k{test};
    cmpop op{cmpop::none};
    std::unique_ptr<jexpr> l, r;
    std::unique_ptr<jfilter> a, b;
    std::unique_ptr<socketley::regex> rx;
    bool rx_bad{false};
};

jpath::jpath() = default;
jpath::~jpath() = default;
jpath::jpath(jpath&&) noexcept = default;
jpath& jpath::operator=(jpath&&) noexcept = default;

// ─── parsing ───────────────────────────────────────────────────────────────

namespace
{

// The names pest reports for what it expected, in the order it lists them.
enum want : uint64_t
{
    w_eoi = 1ull << 0,
    w_string = 1ull << 1,
    w_function = 1ull << 2,
    w_strings = 1ull << 3,
    w_number = 1ull << 4,
    w_range = 1ull << 5,
    w_all = 1ull << 6,
    w_pos_number = 1ull << 7,
    w_factor = 1ull << 8,
    w_negation = 1ull << 9,
    w_filter = 1ull << 10,
    w_ge = 1ull << 11,
    w_gt = 1ull << 12,
    w_le = 1ull << 13,
    w_lt = 1ull << 14,
    w_eq = 1ull << 15,
    w_ne = 1ull << 16,
    w_re = 1ull << 17,
    w_in = 1ull << 18,
    w_nin = 1ull << 19,
    w_subsetof = 1ull << 20,
    w_anyof = 1ull << 21,
    w_noneof = 1ull << 22,
    w_size = 1ull << 23,
    w_empty = 1ull << 24,
    w_add = 1ull << 25,
    w_sub = 1ull << 26,
    w_mul = 1ull << 27,
    w_div = 1ull << 28,
    w_rem = 1ull << 29,
    w_method = 1ull << 30,
    w_keys = 1ull << 31,
    w_root = 1ull << 32,
    w_and = 1ull << 33,
    w_or = 1ull << 34,
    w_scan = 1ull << 35,
};

constexpr const char* want_names[] = {
    "EOI", "<string>", "function_name", "'<string>[,<string>,...]'", "'<number>'", "['start:end:steps']", "'*'",
    "pos_number", "arith_factor", "negation", "'[?(filter_expression)]'", "ge", "gt", "le", "lt", "eq", "ne", "re",
    "in_op", "nin_op", "subsetof_op", "anyof_op", "noneof_op", "size_op", "empty_op", "add", "sub", "mul", "div",
    "rem", "postfix_method", "get_keys_op", "root", "and", "or", "'..'"};

constexpr uint64_t w_arith = w_add | w_sub | w_mul | w_div | w_rem;
constexpr uint64_t w_cmps = w_ge | w_gt | w_le | w_lt | w_eq | w_ne | w_re | w_in | w_nin | w_subsetof | w_anyof |
                            w_noneof | w_size | w_empty;

bool literal_char(unsigned char c)
{
    if (c <= 0x20 || c >= 0x7f) return false;
    switch (c)
    {
        case '!': case '&': case '*': case ',': case ';': case '<': case '=': case '>': case '?': case '@':
        case '\\': case '|': case '~': case '{': case '}': case '(': case ')': case '\'': case '"': case '.':
        case '[': case ']':
            return false;
        default:
            return true;
    }
}

struct pparser
{
    std::string_view s;
    size_t i{0};
    size_t far{0};
    uint64_t names{0};
    bool hard{false};   // an error placed by hand, not to be moved
    bool soft{false};   // a bracket that ends the path where it opens
    int depth{0};
    // Where a test must begin: 0 at the opening of a filter, 1 after "&&", "||" or "!".
    int unary_at{0};

    void expect(size_t at, uint64_t w)
    {
        if (hard) return;
        if (at > far || names == 0)
        {
            far = at;
            names = w;
        }
        else if (at == far)
            names |= w;
    }
    void expect_only(size_t at, uint64_t w)
    {
        if (hard) return;
        far = at;
        names = w;
        hard = true;
    }

    std::string message() const
    {
        std::string m = "Error occurred at position " + std::to_string(far) + ", Error at position " +
                        std::to_string(far) + ": expected one of the following: ";
        bool first = true;
        for (size_t b = 0; b < std::size(want_names); ++b)
            if (names & (1ull << b))
            {
                if (!first) m += ", ";
                first = false;
                m += want_names[b];
            }
        return m;
    }

    bool at_end() const { return i >= s.size(); }
    char peek(size_t k = 0) const { return i + k < s.size() ? s[i + k] : '\0'; }
    size_t after_ws() const
    {
        size_t k = i;
        while (k < s.size() && (s[k] == ' ' || s[k] == '\t' || s[k] == '\n' || s[k] == '\r')) ++k;
        return k;
    }
    void ws()
    {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
    }

    // An integer as a bracket names one: -?(0|[1-9][0-9]*), saturated.
    bool integer(int64_t& v)
    {
        size_t k = i;
        bool neg = false;
        if (k < s.size() && s[k] == '-')
        {
            neg = true;
            ++k;
        }
        if (k >= s.size() || s[k] < '0' || s[k] > '9') return false;
        __int128 acc = 0;
        const bool zero = s[k] == '0';
        while (k < s.size() && s[k] >= '0' && s[k] <= '9')
        {
            if (zero && acc == 0 && k > (neg ? i + 1 : i)) break;
            acc = acc * 10 + (s[k] - '0');
            if (acc > static_cast<__int128>(INT64_MAX)) acc = static_cast<__int128>(INT64_MAX) + 1;
            ++k;
        }
        if (neg) acc = -acc;
        if (acc > INT64_MAX) acc = INT64_MAX;
        if (acc < INT64_MIN) acc = INT64_MIN;
        v = static_cast<int64_t>(acc);
        i = k;
        return true;
    }

    // A number in an expression: -?(0|[1-9][0-9]*)(.[0-9]+)?, an integer or a float.
    bool number(jnode& v)
    {
        const size_t start = i;
        size_t k = i;
        if (k < s.size() && s[k] == '-') ++k;
        if (k >= s.size() || s[k] < '0' || s[k] > '9') return false;
        if (s[k] == '0') ++k;
        else
            while (k < s.size() && s[k] >= '0' && s[k] <= '9') ++k;
        bool frac = false;
        if (k + 1 < s.size() && s[k] == '.' && s[k + 1] >= '0' && s[k + 1] <= '9')
        {
            frac = true;
            ++k;
            while (k < s.size() && s[k] >= '0' && s[k] <= '9') ++k;
        }
        const std::string t(s.substr(start, k - start));
        if (frac)
            v = jnode::real(std::strtod(t.c_str(), nullptr));
        else
        {
            errno = 0;
            const long long n = std::strtoll(t.c_str(), nullptr, 10);
            if (errno == ERANGE) v = jnode::real(std::strtod(t.c_str(), nullptr));
            else v = jnode::integer(n);
        }
        i = k;
        return true;
    }

    // A quoted string of a bracket or a filter, '...' or "...", its quote and a backslash escaped by a backslash.
    bool quoted(std::string& out)
    {
        const char q = peek();
        if (q != '\'' && q != '"') return false;
        size_t k = i + 1;
        out.clear();
        while (k < s.size())
        {
            if (s[k] == '\\')
            {
                if (k + 1 < s.size() && (s[k + 1] == q || s[k + 1] == '\\'))
                {
                    out.push_back(s[k + 1]);
                    k += 2;
                    continue;
                }
                return false;
            }
            if (s[k] == q)
            {
                i = k + 1;
                return true;
            }
            out.push_back(s[k++]);
        }
        return false;
    }

    bool name(std::string& out)
    {
        const size_t start = i;
        while (i < s.size() && literal_char(static_cast<unsigned char>(s[i]))) ++i;
        if (i == start) return false;
        out.assign(s.substr(start, i - start));
        return true;
    }

    // A bracket step, at its '['.
    bool bracket(jstep& st)
    {
        const size_t open = i;
        ++i;
        ws();
        const size_t inner = i;
        if (peek() == '*')
        {
            ++i;
            ws();
            if (peek() == ']')
            {
                ++i;
                st.k = sel::wild;
                return true;
            }
            expect(inner, w_strings | w_number | w_range | w_all);
            return false;
        }
        if (peek() == '?')
        {
            ++i;
            ws();
            if (peek() != '(' && peek() != '@' && peek() != '$')
            {
                expect_only(i, w_filter);
                return false;
            }
            unary_at = 0;
            auto f = filter_or();
            if (!f) return false;
            ws();
            if (peek() != ']')
            {
                expect(i, w_and | w_or);
                return false;
            }
            ++i;
            st.k = sel::filter;
            st.f = std::move(f);
            return true;
        }
        if (peek() == '\'' || peek() == '"')
        {
            std::vector<std::string> names_;
            for (;;)
            {
                std::string n;
                if (!quoted(n))
                {
                    expect(inner, w_strings | w_number | w_range | w_all);
                    return false;
                }
                names_.push_back(std::move(n));
                ws();
                if (peek() == ',')
                {
                    ++i;
                    ws();
                    continue;
                }
                if (peek() == ']')
                {
                    ++i;
                    break;
                }
                expect(inner, w_number | w_range);
                return false;
            }
            if (names_.size() == 1)
            {
                st.k = sel::name;
                st.names = std::move(names_);
            }
            else
            {
                st.k = sel::names;
                st.names = std::move(names_);
            }
            return true;
        }
        // Indexes or a slice.
        int64_t first = 0;
        const bool has_first = integer(first);
        ws();
        if (peek() == ':')
        {
            st.k = sel::slice;
            st.has_from = has_first;
            st.from = first;
            ++i;
            ws();
            int64_t to = 0;
            st.has_to = integer(to);
            st.to = to;
            ws();
            if (peek() == ':')
            {
                ++i;
                ws();
                if (peek() != ']')
                {
                    const size_t at = i;
                    if (peek() >= '1' && peek() <= '9')
                    {
                        int64_t by = 0;
                        integer(by);
                        st.by = by;
                    }
                    else
                    {
                        expect_only(at, w_pos_number);
                        return false;
                    }
                }
                ws();
            }
            if (peek() != ']')
            {
                // The slice was read but nothing closes it: pest names nothing past the bracket.
                soft = true;
                i = open;
                return false;
            }
            ++i;
            return true;
        }
        if (!has_first)
        {
            expect(inner, w_strings | w_number | w_range | w_all);
            return false;
        }
        st.k = sel::indexes;
        st.idx.push_back(first);
        for (;;)
        {
            ws();
            if (peek() == ']')
            {
                ++i;
                return true;
            }
            if (peek() != ',')
            {
                expect_only(inner, w_range);
                return false;
            }
            ++i;
            ws();
            int64_t v = 0;
            if (!integer(v))
            {
                expect_only(i, w_number);
                return false;
            }
            st.idx.push_back(v);
        }
    }

    // A path's steps after its root; false on an error.
    bool steps(jexpr& e)
    {
        for (;;)
        {
            // Blanks may stand between steps.
            const size_t before_ws = i;
            ws();
            if (peek() != '.' && peek() != '[') i = before_ws;
            if (peek() == '.' && peek(1) == '.')
            {
                const size_t at = i;
                i += 2;
                ws();
                jstep st;
                st.descent = true;
                if (peek() == '*')
                {
                    ++i;
                    st.k = sel::wild;
                }
                else if (peek() == '[')
                {
                    if (!bracket(st)) return false;
                }
                else
                {
                    std::string n;
                    if (!name(n))
                    {
                        expect(i, w_string | w_all);
                        (void)at;
                        return false;
                    }
                    st.k = sel::name;
                    st.names.push_back(std::move(n));
                }
                e.steps.push_back(std::move(st));
                continue;
            }
            if (peek() == '.')
            {
                ++i;
                ws();
                if (peek() == '[')
                {
                    // ".[...]" is the bracket alone.
                    jstep st;
                    if (!bracket(st))
                    {
                        if (!soft) return false;
                        soft = false;
                        expect(i, w_method | w_keys | w_scan);
                        return true;
                    }
                    e.steps.push_back(std::move(st));
                    continue;
                }
                if (peek() == '*')
                {
                    ++i;
                    jstep st;
                    st.k = sel::wild;
                    e.steps.push_back(std::move(st));
                    continue;
                }
                std::string n;
                const size_t at = i;
                if (!name(n))
                {
                    expect(at, w_string | w_function | w_all);
                    return false;
                }
                if (peek() == '(')
                {
                    // A function: what follows are methods.
                    i = at;
                    return methods(e, true);
                }
                jstep st;
                st.k = sel::name;
                st.names.push_back(std::move(n));
                e.steps.push_back(std::move(st));
                continue;
            }
            if (peek() == '[')
            {
                jstep st;
                if (!bracket(st))
                {
                    if (!soft) return false;
                    soft = false;
                    expect(i, w_method | w_keys | w_scan);
                    return true;
                }
                e.steps.push_back(std::move(st));
                continue;
            }
            if (peek() == '~')
            {
                ++i;
                e.keys = true;
                expect(after_ws(), w_arith);
                return true;
            }
            expect(after_ws(), w_method | w_keys | (e.steps.empty() ? w_root : w_scan));
            return true;
        }
    }

    // `.name(args)` after a path, the dot already behind us when `dotted`.
    bool methods(jexpr& e, bool dotted)
    {
        for (;;)
        {
            if (!dotted)
            {
                if (peek() != '.')
                {
                    expect(after_ws(), w_method);
                    return true;
                }
                ++i;
            }
            dotted = false;
            jmethod m;
            const size_t at = i;
            if (!name(m.name) || peek() != '(')
            {
                expect(at, w_function);
                return false;
            }
            ++i;
            ws();
            if (peek() == ')') ++i;
            else
                for (;;)
                {
                    auto a = operand();
                    if (!a) return false;
                    m.args.push_back(std::move(a));
                    ws();
                    if (peek() == ',')
                    {
                        ++i;
                        ws();
                        continue;
                    }
                    if (peek() == ')')
                    {
                        ++i;
                        break;
                    }
                    expect(i, w_arith);
                    return false;
                }
            e.methods.push_back(std::move(m));
        }
    }

    std::unique_ptr<jexpr> path_expr()
    {
        auto e = std::make_unique<jexpr>();
        e->k = jexpr::path;
        e->from_root = peek() == '$';
        ++i;
        if (!steps(*e)) return nullptr;
        return e;
    }

    std::unique_ptr<jexpr> factor()
    {
        if (++depth > 64)
        {
            expect(i, w_factor);
            return nullptr;
        }
        struct leave
        {
            int& d;
            ~leave() { --d; }
        } guard{depth};
        const char c = peek();
        if (c == '$' || c == '@') return path_expr();
        if (c == '(')
        {
            ++i;
            ws();
            auto e = expr();
            if (!e) return nullptr;
            ws();
            if (peek() != ')')
            {
                expect(i, w_arith);
                return nullptr;
            }
            ++i;
            return e;
        }
        if (c == '-')
        {
            const size_t at = i;
            jnode v;
            if (number(v))
            {
                auto e = std::make_unique<jexpr>();
                e->k = jexpr::num;
                e->value = std::move(v);
                expect(after_ws(), w_method | w_keys);
                return e;
            }
            i = at + 1;
            ws();
            auto inner = factor();
            if (!inner) return nullptr;
            auto e = std::make_unique<jexpr>();
            e->k = jexpr::neg;
            e->l = std::move(inner);
            return e;
        }
        jnode v;
        if (number(v))
        {
            auto e = std::make_unique<jexpr>();
            e->k = jexpr::num;
            e->value = std::move(v);
            expect(i, w_method | w_keys);
            return e;
        }
        expect(i, w_factor);
        return nullptr;
    }

    std::unique_ptr<jexpr> term()
    {
        auto l = factor();
        if (!l) return nullptr;
        for (;;)
        {
            const size_t save = i;
            ws();
            const char c = peek();
            jexpr::kind k;
            if (c == '*') k = jexpr::mul;
            else if (c == '/') k = jexpr::div;
            else if (c == '%') k = jexpr::rem;
            else
            {
                expect(i, w_mul | w_div | w_rem);
                i = save;
                return l;
            }
            ++i;
            ws();
            auto r = factor();
            if (!r) return nullptr;
            auto e = std::make_unique<jexpr>();
            e->k = k;
            e->l = std::move(l);
            e->r = std::move(r);
            l = std::move(e);
        }
    }

    std::unique_ptr<jexpr> expr()
    {
        auto l = term();
        if (!l) return nullptr;
        for (;;)
        {
            const size_t save = i;
            ws();
            const char c = peek();
            jexpr::kind k;
            if (c == '+') k = jexpr::add;
            else if (c == '-') k = jexpr::sub;
            else
            {
                expect(i, w_add | w_sub);
                i = save;
                return l;
            }
            ++i;
            ws();
            auto r = term();
            if (!r) return nullptr;
            auto e = std::make_unique<jexpr>();
            e->k = k;
            e->l = std::move(l);
            e->r = std::move(r);
            l = std::move(e);
        }
    }

    // ─── filters ───

    // A JSON literal of a filter: a quoted string, true, false, null, an array or an object.
    bool json_literal(jnode& out)
    {
        const char c = peek();
        if (c == '\'' || c == '"')
        {
            std::string v;
            if (!quoted(v)) return false;
            out = jnode::string(std::move(v));
            return true;
        }
        auto word = [&](std::string_view w) {
            if (s.substr(i, w.size()) != w) return false;
            i += w.size();
            return true;
        };
        if (word("true"))
        {
            out = jnode::boolean(true);
            return true;
        }
        if (word("false"))
        {
            out = jnode::boolean(false);
            return true;
        }
        if (word("null"))
        {
            out = jnode();
            return true;
        }
        if (c == '[' || c == '{')
        {
            // The JSON text runs to the bracket that closes it.
            size_t k = i;
            int level = 0;
            bool in_str = false;
            for (; k < s.size(); ++k)
            {
                const char ch = s[k];
                if (in_str)
                {
                    if (ch == '\\') ++k;
                    else if (ch == '"') in_str = false;
                    continue;
                }
                if (ch == '"') in_str = true;
                else if (ch == '[' || ch == '{') ++level;
                else if (ch == ']' || ch == '}')
                {
                    if (--level == 0) break;
                }
            }
            if (k >= s.size()) return false;
            std::string text(s.substr(i, k + 1 - i));
            // Single quotes read as JSON's double ones.
            for (char& ch : text)
                if (ch == '\'') ch = '"';
            std::string err;
            if (!parse(text, out, err)) return false;
            i = k + 1;
            return true;
        }
        return false;
    }

    std::unique_ptr<jexpr> operand()
    {
        const size_t at = i;
        jnode v;
        if (json_literal(v))
        {
            auto e = std::make_unique<jexpr>();
            e->k = jexpr::lit;
            e->value = std::move(v);
            expect(i, w_method | w_keys | w_arith);
            return e;
        }
        i = at;
        return expr();
    }

    bool comparison_op(cmpop& op)
    {
        auto tok = [&](std::string_view t, bool word) {
            if (s.substr(i, t.size()) != t) return false;
            if (word && i + t.size() < s.size() && literal_char(static_cast<unsigned char>(s[i + t.size()])))
                return false;
            i += t.size();
            return true;
        };
        if (tok("==", false)) op = cmpop::eq;
        else if (tok("!=", false)) op = cmpop::ne;
        else if (tok("<=", false)) op = cmpop::le;
        else if (tok(">=", false)) op = cmpop::ge;
        else if (tok("<", false)) op = cmpop::lt;
        else if (tok(">", false)) op = cmpop::gt;
        else if (tok("=~", false)) op = cmpop::re;
        else if (tok("subsetof", true)) op = cmpop::subsetof;
        else if (tok("anyof", true)) op = cmpop::anyof;
        else if (tok("noneof", true)) op = cmpop::noneof;
        else if (tok("size", true)) op = cmpop::size;
        else if (tok("empty", true)) op = cmpop::empty;
        else if (tok("nin", true)) op = cmpop::nin;
        else if (tok("in", true)) op = cmpop::in;
        else return false;
        return true;
    }

    std::unique_ptr<jfilter> filter_test()
    {
        const size_t start = i;
        auto l = operand();
        if (!l)
        {
            if (i == start || far == start)
            {
                if (unary_at == 1) expect_only(start, w_factor | w_negation);
                else if (start >= s.size() || s[start] == ']') expect_only(start, w_factor);
                else expect_only(start, w_factor | w_filter);
            }
            return nullptr;
        }
        const size_t save = i;
        ws();
        const size_t op_at = i;
        cmpop op = cmpop::none;
        if (!comparison_op(op))
        {
            expect(i, w_cmps | w_and | w_or);
            i = save;
            auto f = std::make_unique<jfilter>();
            f->k = jfilter::exists;
            f->l = std::move(l);
            return f;
        }
        ws();
        (void)op_at;
        // A comparison missing its right side is the error, whatever an outer reading would make of it.
        const size_t r_start = i;
        auto r = operand();
        if (!r)
        {
            // An unclosed string is left to the outer reading.
            if (r_start < s.size() && (s[r_start] == '"' || s[r_start] == '\'')) return nullptr;
            if (i == r_start || far == r_start) expect_only(r_start, w_factor);
            else hard = true;
            return nullptr;
        }
        auto f = std::make_unique<jfilter>();
        f->k = jfilter::test;
        f->op = op;
        f->l = std::move(l);
        f->r = std::move(r);
        if (op == cmpop::re && f->r->k == jexpr::lit && f->r->value.is_string())
        {
            f->rx = std::make_unique<socketley::regex>();
            std::string why;
            if (!f->rx->compile(f->r->value.s(), why, socketley::regex::syntax::re2, true)) f->rx_bad = true;
        }
        return f;
    }

    std::unique_ptr<jfilter> filter_unary()
    {
        if (++depth > 64)
        {
            expect(i, w_factor);
            return nullptr;
        }
        struct leave
        {
            int& d;
            ~leave() { --d; }
        } guard{depth};
        ws();
        if (peek() == '!' && peek(1) != '=')
        {
            ++i;
            ws();
            unary_at = 1;
            auto inner = filter_unary();
            if (!inner) return nullptr;
            auto f = std::make_unique<jfilter>();
            f->k = jfilter::negate;
            f->a = std::move(inner);
            return f;
        }
        if (peek() == '(')
        {
            // A group of tests, unless it is an arithmetic operand.
            const size_t at = i;
            const size_t far0 = far;
            const uint64_t names0 = names;
            const bool hard0 = hard;
            ++i;
            auto inner = filter_or();
            if (inner)
            {
                ws();
                // Tests that stop at something no filter goes on with are the error.
                if (peek() != ')' && !at_end() && peek() != ']' && far >= i)
                {
                    hard = true;
                    return nullptr;
                }
                if (peek() == ')')
                {
                    ++i;
                    const size_t after = i;
                    ws();
                    cmpop op;
                    const char c = peek();
                    const bool more = c == '+' || c == '-' || c == '*' || c == '/' || c == '%' || comparison_op(op);
                    i = after;
                    if (!more) return inner;
                }
            }
            else if (hard)
                return nullptr;
            i = at;
            far = far0;
            names = names0;
            hard = hard0;
        }
        return filter_test();
    }

    std::unique_ptr<jfilter> filter_and()
    {
        auto l = filter_unary();
        if (!l) return nullptr;
        for (;;)
        {
            const size_t save = i;
            ws();
            if (!(peek() == '&' && peek(1) == '&'))
            {
                expect(i, w_and);
                i = save;
                return l;
            }
            i += 2;
            unary_at = 1;
            auto r = filter_unary();
            if (!r) return nullptr;
            auto f = std::make_unique<jfilter>();
            f->k = jfilter::both;
            f->a = std::move(l);
            f->b = std::move(r);
            l = std::move(f);
        }
    }

    std::unique_ptr<jfilter> filter_or()
    {
        auto l = filter_and();
        if (!l) return nullptr;
        for (;;)
        {
            const size_t save = i;
            ws();
            if (!(peek() == '|' && peek(1) == '|'))
            {
                expect(i, w_or);
                i = save;
                return l;
            }
            i += 2;
            unary_at = 1;
            auto r = filter_and();
            if (!r) return nullptr;
            auto f = std::make_unique<jfilter>();
            f->k = jfilter::either;
            f->a = std::move(l);
            f->b = std::move(r);
            l = std::move(f);
        }
    }
};

bool is_pure(const jexpr& e)
{
    return e.k == jexpr::path && e.methods.empty() && !e.keys;
}

}   // namespace

bool jpath::compile(std::string_view text, std::string& err)
{
    m_e.reset();
    m_legacy = false;
    m_computed = false;
    m_static = false;
    // JSONPath begins with $ (alone, or with a step), a group, or a minus before either; anything else is legacy.
    bool jsonpath = false;
    if (!text.empty())
    {
        if (text[0] == '$') jsonpath = text.size() == 1 || text[1] == '.' || text[1] == '[';
        else if (text[0] == '(') jsonpath = true;
        else if (text[0] == '-')
        {
            size_t k = 1;
            while (k < text.size() && (text[k] == ' ' || text[k] == '\t')) ++k;
            jsonpath = k < text.size() && (text[k] == '$' || text[k] == '(');
        }
    }
    if (jsonpath) m_text.assign(text);
    else
    {
        m_legacy = true;
        m_text.assign(!text.empty() && text[0] == '.' ? "$" : "$.");
        m_text.append(text);
        // A legacy "." alone is the root.
        if (m_text == "$.") m_text = text.empty() ? "$." : "$";
    }
    pparser p;
    p.s = m_text;
    auto e = p.expr();
    if (e)
    {
        p.ws();
        if (!p.at_end())
        {
            p.expect(p.i, w_eoi);
            e.reset();
        }
    }
    if (!e)
    {
        err = p.message();
        return false;
    }
    m_e = std::move(e);
    m_computed = !is_pure(*m_e);
    if (!m_computed)
    {
        m_static = true;
        for (const auto& st : m_e->steps)
            if (st.descent || !((st.k == sel::name && st.names.size() == 1) || (st.k == sel::indexes && st.idx.size() == 1)))
                m_static = false;
    }
    return true;
}

bool jpath::is_root() const
{
    return m_e && !m_computed && m_e->steps.empty();
}

bool jpath::last_key(std::string& key) const
{
    if (!m_e || !m_static || m_e->steps.empty()) return false;
    const jstep& st = m_e->steps.back();
    if (st.k != sel::name) return false;
    key = st.names[0];
    return true;
}

bool jpath::last_step_keys(std::vector<std::string>& keys) const
{
    if (!m_e || m_computed || m_e->steps.empty()) return false;
    const jstep& st = m_e->steps.back();
    if (st.descent || (st.k != sel::name && st.k != sel::names)) return false;
    keys = st.names;
    return true;
}

bool jpath::last_index(int64_t& idx) const
{
    if (!m_e || m_computed || m_e->steps.empty()) return false;
    const jstep& st = m_e->steps.back();
    if (st.descent || st.k != sel::indexes || st.idx.size() != 1) return false;
    idx = st.idx[0];
    return true;
}

// ─── evaluation ────────────────────────────────────────────────────────────

namespace
{

struct ctx
{
    const jnode* root;
    bool chains{false};
    std::deque<jnode>* arena{nullptr};
};

struct node_ref
{
    const jnode* v;
    jloc loc;
    std::vector<std::pair<std::string, int64_t>> chain;
};

// A list of values: places in the document, and values made by the evaluation, kept in an arena where they do not
// move until the whole evaluation is done.
struct vlist
{
    std::deque<jnode>* arena;
    std::vector<const jnode*> v;
    explicit vlist(std::deque<jnode>* a) : arena(a) {}
    void add_made(jnode n)
    {
        arena->push_back(std::move(n));
        v.push_back(&arena->back());
    }
};

size_t utf8_chars(const std::string& s)
{
    size_t n = 0;
    for (unsigned char c : s)
        if ((c & 0xC0) != 0x80) ++n;
    return n;
}

bool truthy_filter(const jfilter& f, const jnode& cur, const ctx& c);
void eval(const jexpr& e, const jnode& cur, const ctx& c, vlist& out);

void child_refs(const node_ref& h, const ctx& c, std::vector<node_ref>& out)
{
    const jnode& v = *h.v;
    if (v.is_array())
    {
        const auto& items = v.a().items;
        for (size_t k = 0; k < items.size(); ++k)
        {
            node_ref r{&items[k], {const_cast<jnode*>(&v), k}, {}};
            if (c.chains)
            {
                r.chain = h.chain;
                r.chain.emplace_back(std::string(), static_cast<int64_t>(k));
            }
            out.push_back(std::move(r));
        }
    }
    else if (v.is_object())
    {
        for (size_t k = 0; k < v.o().size(); ++k)
        {
            node_ref r{&v.o().at(k).second, {const_cast<jnode*>(&v), k}, {}};
            if (c.chains)
            {
                r.chain = h.chain;
                r.chain.emplace_back(v.o().at(k).first, -1);
            }
            out.push_back(std::move(r));
        }
    }
}

void push_item(const node_ref& h, size_t k, const ctx& c, std::vector<node_ref>& out)
{
    const jnode& v = *h.v;
    node_ref r{&v.a().items[k], {const_cast<jnode*>(&v), k}, {}};
    if (c.chains)
    {
        r.chain = h.chain;
        r.chain.emplace_back(std::string(), static_cast<int64_t>(k));
    }
    out.push_back(std::move(r));
}

void push_member(const node_ref& h, size_t k, const ctx& c, std::vector<node_ref>& out)
{
    const jnode& v = *h.v;
    node_ref r{&v.o().at(k).second, {const_cast<jnode*>(&v), k}, {}};
    if (c.chains)
    {
        r.chain = h.chain;
        r.chain.emplace_back(v.o().at(k).first, -1);
    }
    out.push_back(std::move(r));
}

void select(const jstep& st, const node_ref& h, const ctx& c, std::vector<node_ref>& out)
{
    const jnode& v = *h.v;
    switch (st.k)
    {
        case sel::name:
        case sel::names:
            if (!v.is_object()) return;
            for (const auto& n : st.names)
            {
                const size_t k = v.o().find(n);
                if (k != jobject::npos) push_member(h, k, c, out);
            }
            return;
        case sel::indexes:
        {
            if (!v.is_array()) return;
            const int64_t len = static_cast<int64_t>(v.a().items.size());
            if (len == 0) return;
            for (int64_t ix : st.idx)
            {
                int64_t k = ix < 0 ? len + ix : ix;
                if (k < 0) k = 0;
                if (k >= len) continue;
                push_item(h, static_cast<size_t>(k), c, out);
            }
            return;
        }
        case sel::slice:
        {
            if (!v.is_array()) return;
            const int64_t len = static_cast<int64_t>(v.a().items.size());
            auto norm = [&](int64_t x) {
                if (x < 0) x += len;
                return std::clamp<int64_t>(x, 0, len);
            };
            const int64_t from = st.has_from ? norm(st.from) : 0;
            const int64_t to = st.has_to ? norm(st.to) : len;
            for (int64_t k = from; k < to; k += st.by) push_item(h, static_cast<size_t>(k), c, out);
            return;
        }
        case sel::wild:
            child_refs(h, c, out);
            return;
        case sel::filter:
            if (v.is_array())
            {
                for (size_t k = 0; k < v.a().items.size(); ++k)
                    if (truthy_filter(*st.f, v.a().items[k], c)) push_item(h, k, c, out);
            }
            else if (v.is_object())
            {
                for (size_t k = 0; k < v.o().size(); ++k)
                    if (truthy_filter(*st.f, v.o().at(k).second, c)) push_member(h, k, c, out);
            }
            return;
    }
}

void descend(const jstep& st, const node_ref& h, const ctx& c, std::vector<node_ref>& out, int depth)
{
    select(st, h, c, out);
    if (depth > 256) return;
    std::vector<node_ref> kids;
    child_refs(h, c, kids);
    for (const auto& k : kids)
        if (k.v->is_container()) descend(st, k, c, out, depth + 1);
}

void walk(const std::vector<jstep>& steps, const node_ref& start, const ctx& c, std::vector<node_ref>& out)
{
    std::vector<node_ref> cur{start}, next;
    for (const auto& st : steps)
    {
        next.clear();
        for (const auto& h : cur)
        {
            if (st.descent) descend(st, h, c, next, 0);
            else select(st, h, c, next);
        }
        cur.swap(next);
        if (cur.empty()) break;
    }
    out = std::move(cur);
}

// The single number of a list, false when it holds anything else.
bool single_number(const vlist& l, const jnode*& n)
{
    if (l.v.size() != 1 || !l.v[0]->is_number()) return false;
    n = l.v[0];
    return true;
}

// A function of the values a path gave: length, keys, concat and append take one value; the others take one
// array's items, or the values themselves when there are several.
void apply_method(const jmethod& m, const std::vector<const jnode*>& in, const jnode& cur, const ctx& c, vlist& out)
{
    const std::string& f = m.name;
    const size_t argc = m.args.size();
    if (in.empty()) return;
    const bool aggregate = f == "min" || f == "max" || f == "sum" || f == "avg" || f == "stddev" || f == "first" ||
                           f == "last" || f == "index";
    if (aggregate)
    {
        std::vector<const jnode*> items;
        if (in.size() == 1)
        {
            if (!in[0]->is_array()) return;
            for (const auto& x : in[0]->a().items) items.push_back(&x);
        }
        else
            items = in;
        if (f == "first" || f == "last")
        {
            if (argc || items.empty()) return;
            out.v.push_back(f == "first" ? items.front() : items.back());
            return;
        }
        if (f == "index")
        {
            if (argc != 1) return;
            vlist a(out.arena);
            eval(*m.args[0], cur, c, a);
            const jnode* n = nullptr;
            if (!single_number(a, n) || n->type() != jtype::integer) return;
            const int64_t len = static_cast<int64_t>(items.size());
            const int64_t k = n->i() < 0 ? len + n->i() : n->i();
            if (k < 0 || k >= len) return;
            out.v.push_back(items[static_cast<size_t>(k)]);
            return;
        }
        if (argc || items.empty()) return;
        double lo = 0, hi = 0, sum = 0;
        bool first = true;
        for (const jnode* x : items)
        {
            if (!x->is_number()) return;
            const double d = x->num();
            if (first || d < lo) lo = d;
            if (first || d > hi) hi = d;
            first = false;
            sum += d;
        }
        const double n = static_cast<double>(items.size());
        double r = 0;
        if (f == "min") r = lo;
        else if (f == "max") r = hi;
        else if (f == "sum") r = sum;
        else if (f == "avg") r = sum / n;
        else
        {
            const double mean = sum / n;
            double acc = 0;
            for (const jnode* x : items) acc += (x->num() - mean) * (x->num() - mean);
            r = std::sqrt(acc / n);
        }
        out.add_made(jnode::real(r));
        return;
    }
    if (in.size() != 1) return;
    const jnode& v = *in[0];
    if (f == "length")
    {
        if (argc) return;
        if (v.is_array()) out.add_made(jnode::integer(static_cast<int64_t>(v.a().items.size())));
        else if (v.is_object()) out.add_made(jnode::integer(static_cast<int64_t>(v.o().size())));
        else if (v.is_string()) out.add_made(jnode::integer(static_cast<int64_t>(utf8_chars(v.s()))));
        return;
    }
    if (f == "keys")
    {
        if (argc || !v.is_object()) return;
        for (const auto& [k, x] : v.o()) out.add_made(jnode::string(k));
        return;
    }
    if (f == "concat")
    {
        if (!v.is_string()) return;
        std::string s = v.s();
        for (const auto& arg : m.args)
        {
            vlist a(out.arena);
            eval(*arg, cur, c, a);
            if (a.v.size() != 1 || !a.v[0]->is_string()) return;
            s += a.v[0]->s();
        }
        out.add_made(jnode::string(std::move(s)));
        return;
    }
    if (f == "append")
    {
        if (argc != 1 || !v.is_array()) return;
        vlist a(out.arena);
        eval(*m.args[0], cur, c, a);
        if (a.v.size() != 1) return;
        for (const auto& x : v.a().items) out.v.push_back(&x);
        out.add_made(*a.v[0]);
        return;
    }
}

void arith(jexpr::kind k, const jnode& a, const jnode& b, vlist& out)
{
    const bool ints = a.type() == jtype::integer && b.type() == jtype::integer;
    if (ints)
    {
        const int64_t x = a.i(), y = b.i();
        int64_t r = 0;
        switch (k)
        {
            case jexpr::add:
                if (!__builtin_add_overflow(x, y, &r)) return out.add_made(jnode::integer(r));
                return out.add_made(jnode::real(static_cast<double>(x) + static_cast<double>(y)));
            case jexpr::sub:
                if (!__builtin_sub_overflow(x, y, &r)) return out.add_made(jnode::integer(r));
                return out.add_made(jnode::real(static_cast<double>(x) - static_cast<double>(y)));
            case jexpr::mul:
                if (!__builtin_mul_overflow(x, y, &r)) return out.add_made(jnode::integer(r));
                return out.add_made(jnode::real(static_cast<double>(x) * static_cast<double>(y)));
            case jexpr::div:
                if (y == 0) return;
                return out.add_made(jnode::real(static_cast<double>(x) / static_cast<double>(y)));
            case jexpr::rem:
                if (y == 0) return;
                if (x == INT64_MIN && y == -1) return out.add_made(jnode::integer(0));
                return out.add_made(jnode::integer(x % y));
            default: return;
        }
    }
    const double x = a.num(), y = b.num();
    double r = 0;
    switch (k)
    {
        case jexpr::add: r = x + y; break;
        case jexpr::sub: r = x - y; break;
        case jexpr::mul: r = x * y; break;
        case jexpr::div:
            if (y == 0) return;
            r = x / y;
            break;
        case jexpr::rem:
            if (y == 0) return;
            r = std::fmod(x, y);
            break;
        default: return;
    }
    if (!std::isfinite(r)) return;
    out.add_made(jnode::real(r));
}

void eval(const jexpr& e, const jnode& cur, const ctx& c, vlist& out)
{
    switch (e.k)
    {
        case jexpr::num:
        case jexpr::lit:
            out.v.push_back(&e.value);
            return;
        case jexpr::neg:
        {
            vlist a(out.arena);
            eval(*e.l, cur, c, a);
            const jnode* n = nullptr;
            if (!single_number(a, n)) return;
            if (n->type() == jtype::integer && n->i() != INT64_MIN) out.add_made(jnode::integer(-n->i()));
            else out.add_made(jnode::real(-n->num()));
            return;
        }
        case jexpr::add:
        case jexpr::sub:
        case jexpr::mul:
        case jexpr::div:
        case jexpr::rem:
        {
            vlist a(out.arena), b(out.arena);
            eval(*e.l, cur, c, a);
            eval(*e.r, cur, c, b);
            const jnode *x = nullptr, *y = nullptr;
            if (!single_number(a, x) || !single_number(b, y)) return;
            arith(e.k, *x, *y, out);
            return;
        }
        case jexpr::path:
        {
            ctx c2{c.root, false, c.arena};
            std::vector<node_ref> hits;
            walk(e.steps, node_ref{e.from_root ? c.root : &cur, {}, {}}, c2, hits);
            vlist cur_list(out.arena);
            for (const auto& h : hits) cur_list.v.push_back(h.v);
            for (const auto& m : e.methods)
            {
                vlist next(out.arena);
                apply_method(m, cur_list.v, cur, c, next);
                cur_list.v = std::move(next.v);
            }
            if (e.keys)
            {
                for (const jnode* v : cur_list.v)
                    if (v->is_object())
                        for (const auto& kv : v->o()) out.add_made(jnode::string(kv.first));
                return;
            }
            out.v.insert(out.v.end(), cur_list.v.begin(), cur_list.v.end());
            return;
        }
    }
}

bool equal_loose(const jnode& a, const jnode& b)
{
    if (a.is_number() && b.is_number())
    {
        if (a.type() == jtype::integer && b.type() == jtype::integer) return a.i() == b.i();
        return a.num() == b.num();
    }
    if (a.type() != b.type()) return false;
    switch (a.type())
    {
        case jtype::array:
        {
            const auto& x = a.a().items;
            const auto& y = b.a().items;
            if (x.size() != y.size()) return false;
            for (size_t k = 0; k < x.size(); ++k)
                if (!equal_loose(x[k], y[k])) return false;
            return true;
        }
        case jtype::object:
        {
            if (a.o().size() != b.o().size()) return false;
            for (const auto& [k, m] : a.o())
            {
                const jnode* o = b.o().get(k);
                if (!o || !equal_loose(m, *o)) return false;
            }
            return true;
        }
        default: return equal(a, b);
    }
}

// -1, 0, 1, or 2 when the two do not order.
int order(const jnode& a, const jnode& b)
{
    if (a.is_number() && b.is_number())
    {
        if (a.type() == jtype::integer && b.type() == jtype::integer) return a.i() < b.i() ? -1 : a.i() > b.i() ? 1 : 0;
        const double x = a.num(), y = b.num();
        return x < y ? -1 : x > y ? 1 : x == y ? 0 : 2;
    }
    if (a.is_string() && b.is_string())
    {
        const int r = a.s().compare(b.s());
        return r < 0 ? -1 : r > 0 ? 1 : 0;
    }
    return 2;
}

bool member_of(const jnode& x, const std::vector<const jnode*>& set)
{
    for (const jnode* y : set)
        if (equal_loose(x, *y)) return true;
    return false;
}

// The values a right side gives as a set: an array's items, or the values themselves.
void as_set(const vlist& r, std::vector<const jnode*>& out)
{
    if (r.v.size() == 1 && r.v[0]->is_array())
    {
        for (const auto& x : r.v[0]->a().items) out.push_back(&x);
        return;
    }
    out = r.v;
}

bool test_pair(const jfilter& f, const jnode& l, const vlist& rl, const ctx&)
{
    switch (f.op)
    {
        case cmpop::eq:
        case cmpop::ne:
        case cmpop::lt:
        case cmpop::le:
        case cmpop::gt:
        case cmpop::ge:
            for (const jnode* r : rl.v)
            {
                bool ok = false;
                if (f.op == cmpop::eq) ok = equal_loose(l, *r);
                else if (f.op == cmpop::ne) ok = !equal_loose(l, *r);
                else
                {
                    const int o = order(l, *r);
                    if (o == 2) continue;
                    ok = f.op == cmpop::lt ? o < 0 : f.op == cmpop::le ? o <= 0 : f.op == cmpop::gt ? o > 0 : o >= 0;
                }
                if (ok) return true;
            }
            return false;
        case cmpop::re:
        {
            if (!l.is_string() || f.rx_bad) return false;
            if (f.rx) return f.rx->matches(l.s());
            for (const jnode* r : rl.v)
            {
                if (!r->is_string()) continue;
                socketley::regex rx;
                std::string why;
                if (rx.compile(r->s(), why, socketley::regex::syntax::re2, true) && rx.matches(l.s())) return true;
            }
            return false;
        }
        case cmpop::in:
        case cmpop::nin:
        {
            std::vector<const jnode*> set;
            as_set(rl, set);
            return member_of(l, set) == (f.op == cmpop::in);
        }
        case cmpop::subsetof:
        case cmpop::anyof:
        case cmpop::noneof:
        {
            std::vector<const jnode*> set;
            as_set(rl, set);
            if (f.op == cmpop::subsetof && !l.is_array()) return false;
            std::vector<const jnode*> mine;
            if (l.is_array())
                for (const auto& x : l.a().items) mine.push_back(&x);
            else
                mine.push_back(&l);
            if (f.op == cmpop::subsetof)
            {
                for (const jnode* x : mine)
                    if (!member_of(*x, set)) return false;
                return true;
            }
            bool any = false;
            for (const jnode* x : mine)
                if (member_of(*x, set)) any = true;
            return f.op == cmpop::anyof ? any : !any;
        }
        case cmpop::size:
        {
            if (rl.v.size() != 1 || !rl.v[0]->is_number()) return false;
            int64_t n = 0;
            if (l.is_array()) n = static_cast<int64_t>(l.a().items.size());
            else if (l.is_string()) n = static_cast<int64_t>(utf8_chars(l.s()));
            else return false;
            return static_cast<double>(n) == rl.v[0]->num();
        }
        case cmpop::empty:
        {
            if (rl.v.size() != 1 || !rl.v[0]->is_bool()) return false;
            bool e = false;
            if (l.is_array()) e = l.a().items.empty();
            else if (l.is_object()) e = l.o().empty();
            else if (l.is_string()) e = l.s().empty();
            else return false;
            return e == rl.v[0]->b();
        }
        default: return false;
    }
}

bool truthy_filter(const jfilter& f, const jnode& cur, const ctx& c)
{
    switch (f.k)
    {
        case jfilter::negate: return !truthy_filter(*f.a, cur, c);
        case jfilter::both: return truthy_filter(*f.a, cur, c) && truthy_filter(*f.b, cur, c);
        case jfilter::either: return truthy_filter(*f.a, cur, c) || truthy_filter(*f.b, cur, c);
        case jfilter::exists:
        {
            vlist l(c.arena);
            eval(*f.l, cur, c, l);
            return !l.v.empty();
        }
        case jfilter::test:
        {
            vlist l(c.arena), r(c.arena);
            eval(*f.l, cur, c, l);
            eval(*f.r, cur, c, r);
            // A left side that names nothing differs from everything and holds none of anything.
            if (l.v.empty()) return f.op == cmpop::ne || f.op == cmpop::noneof || f.op == cmpop::nin;
            for (const jnode* x : l.v)
                if (test_pair(f, *x, r, c)) return true;
            return false;
        }
    }
    return false;
}

}   // namespace

void jpath::find(jnode& root, std::vector<jhit>& out, bool chains) const
{
    out.clear();
    if (!m_e || m_computed) return;
    std::deque<jnode> arena;
    ctx c{&root, chains, &arena};
    std::vector<node_ref> hits;
    walk(m_e->steps, node_ref{&root, {}, {}}, c, hits);
    out.reserve(hits.size());
    for (auto& h : hits) out.push_back(jhit{const_cast<jnode*>(h.v), h.loc, std::move(h.chain)});
}

void jpath::find_parents(jnode& root, std::vector<jhit>& out, bool chains) const
{
    out.clear();
    if (!m_e || m_computed || m_e->steps.empty()) return;
    std::deque<jnode> arena;
    ctx c{&root, chains, &arena};
    std::vector<node_ref> hits;
    // The last step's own selector is left out: the walk stops one short by a view of all but it.
    const std::vector<jstep>& all = m_e->steps;
    std::vector<node_ref> cur{node_ref{&root, {}, {}}}, next;
    for (size_t k = 0; k + 1 < all.size(); ++k)
    {
        next.clear();
        for (const auto& h : cur)
        {
            if (all[k].descent) descend(all[k], h, c, next, 0);
            else select(all[k], h, c, next);
        }
        cur.swap(next);
        if (cur.empty()) break;
    }
    out.reserve(cur.size());
    for (auto& h : cur) out.push_back(jhit{const_cast<jnode*>(h.v), h.loc, std::move(h.chain)});
}

void jpath::values(const jnode& root, std::vector<jnode>& out) const
{
    out.clear();
    if (!m_e) return;
    std::deque<jnode> arena;
    ctx c{&root, false, &arena};
    vlist l(&arena);
    eval(*m_e, root, c, l);
    out.reserve(l.v.size());
    for (const jnode* v : l.v) out.push_back(*v);
}

}   // namespace socketley::json
