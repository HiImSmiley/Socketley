#include "rq_expr.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>

#include "rq_text.h"
#include "../util/nesting.h"

namespace socketley::search::rq
{

struct expr
{
    enum class kind : uint8_t { num, str, null, prop, call, neg, lnot, bin };
    kind k{kind::null};
    // A symbol or function nothing knows, kept to report once the text is read.
    bool missing{false};
    double n{0};
    std::string s;   // a string, a property, a function's name, an operator
    std::vector<expr*> kids;
    ~expr()
    {
        for (expr* k : kids)
            delete k;
    }
};

void expr_deleter::operator()(expr* e) const { delete e; }

std::string num_text(double d)
{
    char b[64];
    if (std::isfinite(d) && d == std::floor(d) && std::fabs(d) < 9.2e18)
        std::snprintf(b, sizeof b, "%lld", static_cast<long long>(d));
    else
        std::snprintf(b, sizeof b, "%.12g", d);
    return b;
}

bool to_num(const value& v, double& d)
{
    if (v.k == value::kind::num)
    {
        d = v.n;
        return true;
    }
    if (v.k != value::kind::str || v.s.empty())
        return false;
    char* e = nullptr;
    d = std::strtod(v.s.c_str(), &e);
    return *e == 0;
}

bool truthy(const value& v)
{
    switch (v.k)
    {
        case value::kind::num: return v.n != 0;
        case value::kind::str: return !v.s.empty();
        case value::kind::arr: return !v.a.empty();
        default: return false;
    }
}

int compare_values(const value& a, const value& b)
{
    if (a.k == value::kind::num && b.k == value::kind::num)
        return a.n < b.n ? -1 : a.n > b.n ? 1 : 0;
    if (a.k == value::kind::null || b.k == value::kind::null)
        return a.k == b.k ? 0 : a.k == value::kind::null ? -1 : 1;
    double x, y;
    if (a.k == value::kind::num && to_num(b, y))
        return a.n < y ? -1 : a.n > y ? 1 : 0;
    if (b.k == value::kind::num && to_num(a, x))
        return x < b.n ? -1 : x > b.n ? 1 : 0;
    const std::string sa = a.k == value::kind::num ? num_text(a.n) : a.s;
    const std::string sb = b.k == value::kind::num ? num_text(b.n) : b.s;
    const int c = sa.compare(sb);
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

namespace
{

struct lexer
{
    std::string_view s;
    size_t at{0};
    const std::map<std::string, std::string>* params{nullptr};
    std::string err;
    std::string near;
    // The first unknown symbol, unknown function or bad arity, and the last operator that lost its right operand.
    std::string sym_err, op_err;
    int depth{0};

    enum class tk : uint8_t { end, num, str, prop, ident, op, lp, rp, comma, bad };
    tk t{tk::end};
    std::string text;
    double num{0};
    size_t pos{0};
    // Where the last token began: the end of the text reports its offset.
    size_t last{0};

    void next()
    {
        const auto digit = [](char x) { return x >= '0' && x <= '9'; };
        for (;;)
        {
            while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at])))
                ++at;
            text.clear();
            if (at >= s.size())
            {
                pos = last;
                t = tk::end;
                return;
            }
            pos = last = at;
            const char c = s[at];
            if (digit(c) || ((c == '-' || c == '+') && at + 1 < s.size() && digit(s[at + 1])))
            {
                size_t e = at + 1;
                while (e < s.size() && digit(s[e]))
                    ++e;
                if (e < s.size() && s[e] == '.')
                    for (++e; e < s.size() && digit(s[e]);)
                        ++e;
                if (e < s.size() && (s[e] == 'e' || s[e] == 'E'))
                {
                    size_t x = e + 1;
                    if (x < s.size() && (s[x] == '-' || s[x] == '+'))
                        ++x;
                    if (x < s.size() && digit(s[x]))
                    {
                        while (x < s.size() && digit(s[x]))
                            ++x;
                        e = x;
                    }
                }
                text.assign(s.substr(at, e - at));
                num = std::strtod(text.c_str(), nullptr);
                at = e;
                t = tk::num;
                near = text;
                return;
            }
            if (c == '"' || c == '\'')
            {
                size_t e = at + 1;
                std::string v;
                while (e < s.size() && s[e] != c)
                {
                    if (s[e] == '\\' && e + 1 < s.size())
                        ++e;
                    v += s[e++];
                }
                // A quote nothing closes is a character the expression skips.
                if (e >= s.size())
                {
                    ++at;
                    continue;
                }
                near.assign(s.substr(at, e + 1 - at));
                text = std::move(v);
                at = e + 1;
                t = tk::str;
                return;
            }
            if (c == '@' || c == '$')
            {
                size_t e = at + 1;
                while (e < s.size() && (std::isalnum(static_cast<unsigned char>(s[e])) || s[e] == '_' || s[e] == '.' ||
                                        s[e] == '$' || s[e] == '[' || s[e] == ']' || s[e] == ':' ||
                                        static_cast<unsigned char>(s[e]) >= 0x80))
                    ++e;
                if (e == at + 1)
                {
                    ++at;
                    continue;
                }
                text.assign(s.substr(at + 1, e - at - 1));
                at = e;
                if (c == '$')
                {
                    // A parameter is its value, a number where it reads as one.
                    const auto it = params ? params->find(text) : decltype(params->end()){};
                    if (!params || it == params->end())
                    {
                        err = "SEARCH_PARAM_NOT_FOUND No such parameter `" + text + "`";
                        t = tk::bad;
                        return;
                    }
                    char* end = nullptr;
                    const double d = std::strtod(it->second.c_str(), &end);
                    if (!it->second.empty() && *end == 0)
                    {
                        t = tk::num;
                        num = d;
                    }
                    else
                        t = tk::str;
                    text = it->second;
                    return;
                }
                t = tk::prop;
                near = text;
                return;
            }
            if (std::isalpha(static_cast<unsigned char>(c)) || c == '_')
            {
                while (at < s.size() && (std::isalnum(static_cast<unsigned char>(s[at])) || s[at] == '_'))
                    text += s[at++];
                t = tk::ident;
                near = text;
                return;
            }
            if (c == '(' || c == ')' || c == ',')
            {
                ++at;
                t = c == '(' ? tk::lp : c == ')' ? tk::rp : tk::comma;
                return;
            }
            static const char* ops[] = {"==", "!=", "<=", ">=", "&&", "||", "<", ">", "+", "-", "*", "/", "%", "^", "!"};
            for (const char* o : ops)
                if (s.substr(at, std::strlen(o)) == o)
                {
                    text = o;
                    at += text.size();
                    t = tk::op;
                    return;
                }
            // Any other character is skipped.
            ++at;
        }
    }

    bool syntax()
    {
        if (err.empty())
            err = "SEARCH_EXPR Syntax error at offset " + std::to_string(pos) + " near '" + near + "'" +
                  (sym_err.empty() ? "" : ": " + sym_err);
        return false;
    }

    expr* make(expr::kind k)
    {
        expr* e = new expr;
        e->k = k;
        return e;
    }

    // What a symbol nothing knows parses to: a value an operator refuses as its right operand.
    expr* missing(std::string why)
    {
        if (sym_err.empty())
            sym_err = std::move(why);
        expr* e = make(expr::kind::null);
        e->missing = true;
        return e;
    }

    expr* primary()
    {
        const nesting_guard level(depth);
        if (!level)
            return syntax(), nullptr;
        switch (t)
        {
            case tk::num:
            {
                expr* e = make(expr::kind::num);
                e->n = num;
                next();
                return e;
            }
            case tk::str:
            {
                expr* e = make(expr::kind::str);
                e->s = text;
                next();
                return e;
            }
            case tk::prop:
            {
                expr* e = make(expr::kind::prop);
                e->s = text;
                next();
                return e;
            }
            case tk::lp:
            {
                next();
                expr* e = parse_or();
                if (!e)
                    return nullptr;
                if (t != tk::rp)
                {
                    delete e;
                    return syntax(), nullptr;
                }
                next();
                return e;
            }
            case tk::op:
                if (text == "!")
                {
                    next();
                    expr* k = primary();
                    if (!k)
                        return nullptr;
                    if (k->missing)
                        return k;
                    expr* e = make(expr::kind::lnot);
                    e->kids.push_back(k);
                    return e;
                }
                return syntax(), nullptr;
            case tk::ident:
            {
                std::string name = text;
                next();
                if (t != tk::lp)
                {
                    if (name == "NULL")
                        return make(expr::kind::null);
                    return missing("Unknown symbol '" + name + "'");
                }
                std::vector<expr*> args;
                const auto drop = [&] {
                    for (expr* x : args)
                        delete x;
                    return nullptr;
                };
                next();
                if (t == tk::rp)
                    next();
                else
                    for (;;)
                    {
                        expr* x = parse_or();
                        if (!x)
                            return drop();
                        args.push_back(x);
                        if (t == tk::comma)
                        {
                            next();
                            continue;
                        }
                        if (t == tk::rp)
                        {
                            next();
                            break;
                        }
                        drop();
                        return syntax(), nullptr;
                    }
                // The name and the number of arguments are checked once the call is whole.
                std::string low;
                for (const char c : name)
                    low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                struct fn_arity
                {
                    const char* name;
                    size_t lo, hi;
                };
                static constexpr fn_arity fns[] = {
                    {"upper", 1, 1},      {"lower", 1, 1},       {"substr", 3, 3},     {"strlen", 1, 1},
                    {"format", 1, 65535}, {"split", 1, 3},       {"startswith", 2, 2}, {"contains", 2, 2},
                    {"matched_terms", 0, 1}, {"exists", 1, 1},   {"abs", 1, 1},        {"ceil", 1, 1},
                    {"floor", 1, 1},      {"log", 1, 1},         {"log2", 1, 1},       {"exp", 1, 1},
                    {"sqrt", 1, 1},       {"timefmt", 1, 2},     {"parsetime", 2, 2},  {"day", 1, 1},
                    {"hour", 1, 1},       {"minute", 1, 1},      {"month", 1, 1},      {"dayofweek", 1, 1},
                    {"dayofmonth", 1, 1}, {"dayofyear", 1, 1},   {"year", 1, 1},       {"monthofyear", 1, 1},
                    {"geodistance", 2, 4}, {"to_number", 1, 1},  {"to_str", 1, 1},     {"case", 3, 3}};
                const fn_arity* f = nullptr;
                for (const fn_arity& x : fns)
                    if (low == x.name)
                        f = &x;
                if (!f)
                {
                    drop();
                    return missing("Unknown function name '" + name + "'");
                }
                if (args.size() < f->lo || args.size() > f->hi)
                {
                    const size_t got = args.size();
                    drop();
                    return missing("Function '" + low + "' expects " +
                                   (f->lo == f->hi ? std::to_string(f->lo)
                                                   : "between " + std::to_string(f->lo) + " and " + std::to_string(f->hi)) +
                                   " arguments, but got " + std::to_string(got));
                }
                expr* e = make(expr::kind::call);
                e->s = low;
                e->kids = std::move(args);
                return e;
            }
            default: return syntax(), nullptr;
        }
    }

    static int prec(const std::string& op)
    {
        if (op == "||")
            return 1;
        if (op == "&&")
            return 2;
        if (op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">=")
            return 3;
        if (op == "+" || op == "-")
            return 4;
        if (op == "*" || op == "/" || op == "%")
            return 5;
        if (op == "^")
            return 6;
        return 0;
    }

    expr* binary(int min)
    {
        expr* l = primary();
        if (!l)
            return nullptr;
        bool compared = false;
        while (t == tk::op && prec(text) >= min && prec(text) > 0)
        {
            const std::string op = text;
            const int p = prec(op);
            // A comparison does not chain.
            if (p == 3 && compared)
            {
                delete l;
                return syntax(), nullptr;
            }
            compared = compared || p == 3;
            next();
            expr* r = binary(op == "^" ? p : p + 1);
            if (!r)
            {
                delete l;
                return nullptr;
            }
            if (l->missing)
            {
                delete r;
                continue;
            }
            if (r->missing)
            {
                delete l;
                l = r;
                op_err = std::string("Missing (or badly formatted) value for expr->") + (p >= 4 ? "op" : "pred") +
                         ".right";
                continue;
            }
            expr* b = make(expr::kind::bin);
            b->s = op;
            b->kids = {l, r};
            l = b;
        }
        return l;
    }
    expr* parse_or() { return binary(1); }
};

void props(const expr& e, std::vector<std::string>& out)
{
    if (e.k == expr::kind::prop)
    {
        for (const std::string& x : out)
            if (x == e.s)
                return;
        out.push_back(e.s);
    }
    for (const expr* k : e.kids)
        props(*k, out);
}

value num(double d) { return value::number(d); }

bool need_num(const value& v, double& d, std::string& err)
{
    if (to_num(v, d))
        return true;
    err = "SEARCH_NUMERIC_VALUE_INVALID Invalid numeric value";
    return false;
}

int type_code(const value& v)
{
    switch (v.k)
    {
        case value::kind::num: return 1;
        case value::kind::str: return 3;
        case value::kind::arr: return 6;
        case value::kind::null: return 4;
        default: return 0;
    }
}

bool need_str(const value& v, const char* fn, int i, std::string& err)
{
    if (v.k == value::kind::str)
        return true;
    err = "SEARCH_PARSE_ARGS Invalid type (" + std::to_string(type_code(v)) + ") for argument " + std::to_string(i) +
          " in function '" + fn + "'. VALIDATE_ARG__STRING(v, " + std::to_string(i) + ") was false.";
    return false;
}

std::string as_text(const value& v)
{
    switch (v.k)
    {
        case value::kind::num: return num_text(v.n);
        case value::kind::str: return v.s;
        default: return {};
    }
}

bool time_part(const std::string& fn, double t, value& out)
{
    const time_t tt = static_cast<time_t>(t);
    struct tm tm;
    gmtime_r(&tt, &tm);
    if (fn == "dayofweek")
        return out = num(tm.tm_wday), true;
    if (fn == "dayofmonth")
        return out = num(tm.tm_mday), true;
    if (fn == "dayofyear")
        return out = num(tm.tm_yday), true;
    if (fn == "year")
        return out = num(tm.tm_year + 1900), true;
    if (fn == "monthofyear")
        return out = num(tm.tm_mon), true;
    if (fn == "minute")
        tm.tm_sec = 0;
    else if (fn == "hour")
        tm.tm_sec = tm.tm_min = 0;
    else if (fn == "day")
        tm.tm_sec = tm.tm_min = tm.tm_hour = 0;
    else if (fn == "month")
    {
        tm.tm_sec = tm.tm_min = tm.tm_hour = 0;
        tm.tm_mday = 1;
    }
    out = num(static_cast<double>(timegm(&tm)));
    return true;
}

bool call(const expr& e, std::vector<value>& a, expr_env& env, value& out, std::string& err)
{
    const std::string& fn = e.s;
    const auto argc_bad = [&](size_t lo, size_t hi) {
        if (a.size() >= lo && a.size() <= hi)
            return false;
        err = "SEARCH_PARSE_ARGS Function '" + fn + "' was called with an invalid number of arguments";
        return true;
    };
    double d = 0, d2 = 0;
    if (fn == "upper" || fn == "lower")
    {
        if (argc_bad(1, 1))
            return false;
        out = a[0];
        if (out.k == value::kind::str)
            for (char& c : out.s)
                c = static_cast<char>(fn == "upper" ? std::toupper(static_cast<unsigned char>(c))
                                                    : std::tolower(static_cast<unsigned char>(c)));
        return true;
    }
    if (fn == "strlen")
    {
        if (argc_bad(1, 1) || !need_str(a[0], "strlen", 0, err))
            return false;
        out = num(static_cast<double>(a[0].s.size()));
        return true;
    }
    if (fn == "substr")
    {
        if (argc_bad(3, 3) || !need_str(a[0], "substr", 0, err))
            return false;
        double off = 0, len = 0;
        if (!need_num(a[1], off, err) || !need_num(a[2], len, err))
            return false;
        const int64_t n = static_cast<int64_t>(a[0].s.size());
        int64_t o = static_cast<int64_t>(off), l = static_cast<int64_t>(len);
        if (o < 0)
            o += n;
        if (o < 0)
            o = 0;
        if (o > n)
            o = n;
        if (l < 0)
            l = n - o + l + 1;
        if (l < 0)
            l = 0;
        if (o + l > n)
            l = n - o;
        out = value::string(a[0].s.substr(static_cast<size_t>(o), static_cast<size_t>(l)));
        return true;
    }
    if (fn == "format")
    {
        if (a.empty() || !need_str(a[0], "format", 0, err))
        {
            if (err.empty())
                err = "SEARCH_PARSE_ARGS Function '" + fn + "' was called with an invalid number of arguments";
            return false;
        }
        std::string o;
        size_t ai = 1;
        const std::string& f = a[0].s;
        for (size_t i = 0; i < f.size(); ++i)
        {
            if (f[i] != '%')
            {
                o += f[i];
                continue;
            }
            if (i + 1 >= f.size())
            {
                err = "SEARCH_PARSE_ARGS Bad format string!";
                return false;
            }
            const char c = f[++i];
            if (c == '%')
                o += '%';
            else if (c == 's')
            {
                if (ai >= a.size())
                {
                    err = "SEARCH_PARSE_ARGS Not enough arguments for format";
                    return false;
                }
                const value& v = a[ai++];
                o += v.k == value::kind::null ? std::string("(null)") : as_text(v);
            }
            else
            {
                err = "SEARCH_PARSE_ARGS Unknown format specifier passed";
                return false;
            }
        }
        out = value::string(std::move(o));
        return true;
    }
    if (fn == "split")
    {
        if (argc_bad(1, 3) || !need_str(a[0], "split", 0, err))
            return false;
        const std::string sep = a.size() > 1 ? as_text(a[1]) : ",";
        const std::string strip = a.size() > 2 ? as_text(a[2]) : " ";
        out = value{};
        out.k = value::kind::arr;
        const std::string& s = a[0].s;
        size_t at = 0;
        while (at <= s.size())
        {
            size_t e2 = s.find_first_of(sep, at);
            if (e2 == std::string::npos)
                e2 = s.size();
            std::string piece = s.substr(at, e2 - at);
            const size_t b = piece.find_first_not_of(strip);
            const size_t l = piece.find_last_not_of(strip);
            piece = b == std::string::npos ? std::string() : piece.substr(b, l - b + 1);
            if (!piece.empty())
                out.a.push_back(value::string(piece));
            if (e2 >= s.size())
                break;
            at = e2 + 1;
        }
        return true;
    }
    if (fn == "startswith")
    {
        if (argc_bad(2, 2) || !need_str(a[0], "startswith", 0, err) || !need_str(a[1], "startswith", 1, err))
            return false;
        out = num(a[0].s.starts_with(a[1].s) ? 1 : 0);
        return true;
    }
    if (fn == "contains")
    {
        if (argc_bad(2, 2) || !need_str(a[0], "contains", 0, err) || !need_str(a[1], "contains", 1, err))
            return false;
        size_t n = 0;
        if (a[1].s.empty())
            n = a[0].s.size() + 1;
        else
            for (size_t p = a[0].s.find(a[1].s); p != std::string::npos; p = a[0].s.find(a[1].s, p + 1))
                ++n;
        out = num(static_cast<double>(n));
        return true;
    }
    if (fn == "matched_terms")
    {
        double mx = 100;
        if (!a.empty() && !need_num(a[0], mx, err))
            return false;
        out = env.matched ? env.matched(static_cast<size_t>(mx)) : value{};
        return true;
    }
    if (fn == "abs" || fn == "ceil" || fn == "floor" || fn == "log" || fn == "log2" || fn == "exp" || fn == "sqrt" ||
        fn == "to_number")
    {
        if (argc_bad(1, 1) || !need_num(a[0], d, err))
            return false;
        out = num(fn == "abs" ? std::fabs(d) : fn == "ceil" ? std::ceil(d) : fn == "floor" ? std::floor(d)
                  : fn == "log" ? std::log(d) : fn == "log2" ? std::log2(d) : fn == "exp" ? std::exp(d)
                  : fn == "sqrt" ? std::sqrt(d) : d);
        return true;
    }
    if (fn == "to_str")
    {
        if (argc_bad(1, 1))
            return false;
        out = value::string(as_text(a[0]));
        return true;
    }
    if (fn == "case")
    {
        if (argc_bad(3, 3))
            return false;
        out = truthy(a[0]) ? a[1] : a[2];
        return true;
    }
    if (fn == "timefmt")
    {
        if (argc_bad(1, 2))
            return false;
        if (!to_num(a[0], d))
        {
            out = value{};
            return true;
        }
        const std::string f = a.size() > 1 ? as_text(a[1]) : "%FT%TZ";
        const time_t tt = static_cast<time_t>(d);
        struct tm tm;
        gmtime_r(&tt, &tm);
        char b[512];
        const size_t n = std::strftime(b, sizeof b, f.c_str(), &tm);
        out = value::string(std::string(b, n));
        return true;
    }
    if (fn == "parsetime")
    {
        if (argc_bad(2, 2))
            return false;
        if (a[0].k != value::kind::str)
        {
            out = value{};
            return true;
        }
        struct tm tm;
        std::memset(&tm, 0, sizeof tm);
        const std::string f = as_text(a[1]);
        const char* r = strptime(a[0].s.c_str(), f.c_str(), &tm);
        if (!r)
        {
            out = value{};
            return true;
        }
        out = num(static_cast<double>(timegm(&tm)));
        return true;
    }
    if (fn == "day" || fn == "hour" || fn == "minute" || fn == "month" || fn == "dayofweek" || fn == "dayofmonth" ||
        fn == "dayofyear" || fn == "year" || fn == "monthofyear")
    {
        if (argc_bad(1, 1))
            return false;
        if (!to_num(a[0], d))
        {
            out = value{};
            return true;
        }
        return time_part(fn, d, out);
    }
    if (fn == "geodistance")
    {
        double lon1, lat1, lon2, lat2;
        const auto point = [&](const value& v, double& lo, double& la) {
            return v.k == value::kind::str && parse_lonlat(v.s, lo, la);
        };
        bool ok = false;
        if (a.size() == 2)
            ok = point(a[0], lon1, lat1) && point(a[1], lon2, lat2);
        else if (a.size() == 3)
            ok = (point(a[0], lon1, lat1) && to_num(a[1], lon2) && to_num(a[2], lat2)) ||
                 (to_num(a[0], lon1) && to_num(a[1], lat1) && point(a[2], lon2, lat2));
        else if (a.size() == 4)
            ok = to_num(a[0], lon1) && to_num(a[1], lat1) && to_num(a[2], lon2) && to_num(a[3], lat2);
        else
        {
            err = "SEARCH_PARSE_ARGS Function '" + fn + "' was called with an invalid number of arguments";
            return false;
        }
        if (!ok)
        {
            out = num(-1);
            return true;
        }
        out = num(std::round(geo_distance(lon1, lat1, lon2, lat2) * 100.0) / 100.0);
        return true;
    }
    (void)d2;
    err = "SEARCH_EXPR Unknown function name '" + fn + "'";
    return false;
}

bool eval(const expr& e, expr_env& env, value& out, std::string& err)
{
    switch (e.k)
    {
        case expr::kind::num: out = num(e.n); return true;
        case expr::kind::str: out = value::string(e.s); return true;
        case expr::kind::null: out = value{}; return true;
        case expr::kind::prop: return env.prop(e.s, out, err);
        case expr::kind::neg:
        {
            value v;
            double d;
            if (!eval(*e.kids[0], env, v, err) || !need_num(v, d, err))
                return false;
            out = num(-d);
            return true;
        }
        case expr::kind::lnot:
        {
            value v;
            if (!eval(*e.kids[0], env, v, err))
                return false;
            out = num(truthy(v) ? 0 : 1);
            return true;
        }
        case expr::kind::call:
        {
            if (e.s == "exists")
            {
                if (e.kids.size() != 1)
                {
                    err = "SEARCH_PARSE_ARGS Function 'exists' was called with an invalid number of arguments";
                    return false;
                }
                value v;
                // A property the row lacks is what exists() asks about, not a failure.
                if (e.kids[0]->k == expr::kind::prop)
                {
                    std::string lacks;
                    out = num(env.prop(e.kids[0]->s, v, lacks) && v.k != value::kind::null ? 1 : 0);
                    return true;
                }
                if (!eval(*e.kids[0], env, v, err))
                    return false;
                out = num(v.k == value::kind::null ? 0 : 1);
                return true;
            }
            std::vector<value> args(e.kids.size());
            for (size_t i = 0; i < e.kids.size(); ++i)
                if (!eval(*e.kids[i], env, args[i], err))
                    return false;
            return call(e, args, env, out, err);
        }
        case expr::kind::bin:
        {
            const std::string& op = e.s;
            value l;
            if (!eval(*e.kids[0], env, l, err))
                return false;
            if (op == "&&" || op == "||")
            {
                const bool lt = truthy(l);
                if (op == "&&" && !lt)
                    return out = num(0), true;
                if (op == "||" && lt)
                    return out = num(1), true;
                value r;
                if (!eval(*e.kids[1], env, r, err))
                    return false;
                out = num(truthy(r) ? 1 : 0);
                return true;
            }
            value r;
            if (!eval(*e.kids[1], env, r, err))
                return false;
            if (op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">=")
            {
                const int c = compare_values(l, r);
                const bool b = op == "==" ? c == 0 : op == "!=" ? c != 0 : op == "<" ? c < 0 : op == "<=" ? c <= 0
                               : op == ">" ? c > 0 : c >= 0;
                out = num(b ? 1 : 0);
                return true;
            }
            double a, b;
            if (!need_num(l, a, err) || !need_num(r, b, err))
                return false;
            if (op == "+")
                out = num(a + b);
            else if (op == "-")
                out = num(a - b);
            else if (op == "*")
                out = num(a * b);
            else if (op == "/")
                out = num(a / b);
            else if (op == "%")
                out = num(static_cast<double>(static_cast<long long>(a) % (static_cast<long long>(b) ? static_cast<long long>(b) : 1)));
            else
                out = num(std::pow(a, b));
            return true;
        }
    }
    return false;
}

}   // namespace

bool parse_expr(std::string_view text, const std::map<std::string, std::string>* params, expr_ptr& out, std::string& err)
{
    lexer l;
    l.s = text;
    l.params = params;
    l.next();
    if (l.t == lexer::tk::bad && !l.err.empty())
    {
        err = l.err;
        return false;
    }
    expr* e = l.parse_or();
    if (e && l.t != lexer::tk::end)
    {
        delete e;
        e = nullptr;
        l.syntax();
    }
    if (e && (!l.op_err.empty() || !l.sym_err.empty()))
    {
        delete e;
        e = nullptr;
        l.err = "SEARCH_EXPR " + (l.op_err.empty() ? l.sym_err : l.op_err);
    }
    if (!e)
    {
        err = l.err.empty() ? "SEARCH_EXPR Syntax error" : l.err;
        return false;
    }
    out.reset(e);
    return true;
}

void expr_props(const expr& e, std::vector<std::string>& out) { props(e, out); }

bool eval_expr(const expr& e, expr_env& env, value& out, std::string& err) { return eval(e, env, out, err); }

}   // namespace socketley::search::rq
