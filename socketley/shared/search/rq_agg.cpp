#include "rq_agg.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <deque>
#include <memory>
#include <random>
#include <set>
#include <unordered_map>

namespace socketley::search::rq
{

namespace
{

bool ieq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if ((a[i] | 0x20) != (b[i] | 0x20) || (std::isalpha(static_cast<unsigned char>(b[i])) == 0 && a[i] != b[i]))
            return false;
    return true;
}

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

bool int_of(std::string_view w, int64_t& v)
{
    const auto r = std::from_chars(w.data(), w.data() + w.size(), v);
    return r.ec == std::errc{} && r.ptr == w.data() + w.size();
}

std::string strip_at(std::string_view p)
{
    return std::string(!p.empty() && p[0] == '@' ? p.substr(1) : p);
}

std::string bad_args(std::string_view what)
{
    return "SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Could not convert argument to expected type";
}

std::string missing_args(std::string_view what)
{
    return "SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Expected an argument, but none provided";
}

bool reducer_named(std::string_view w, std::string& fn)
{
    static constexpr std::string_view names[] = {"count",  "count_distinct", "count_distinctish", "sum",
                                                 "min",    "max",            "avg",               "stddev",
                                                 "quantile", "tolist",       "first_value",       "random_sample",
                                                 "collect"};
    for (std::string_view n : names)
        if (ieq(w, n))
        {
            fn = std::string(n);
            return true;
        }
    return false;
}

bool parse_sort_keys(const std::string_view* a, int end, int& i, std::vector<sort_key>& keys)
{
    while (i < end)
    {
        sort_key k;
        k.prop = strip_at(a[i++]);
        if (i < end && (ieq(a[i], "ASC") || ieq(a[i], "DESC")))
            k.asc = ieq(a[i++], "ASC");
        keys.push_back(std::move(k));
    }
    return true;
}

bool parse_reducer(const std::string_view* a, int n, int& i, reducer& r, std::string& err)
{
    // REDUCE <fn> <nargs> <args...> [AS <name>]
    if (i >= n)
    {
        err = missing_args("REDUCE");
        return false;
    }
    if (!reducer_named(a[i], r.fn))
    {
        err = "SEARCH_REDUCER_NOT_FOUND No such reducer: " + std::string(a[i]);
        return false;
    }
    // Redis names the reducer as it was typed in its errors.
    const std::string typed(a[i]);
    ++i;
    int64_t na = 0;
    if (i >= n || !int_of(a[i], na))
    {
        err = bad_args(typed);
        return false;
    }
    if (na < 0)
    {
        err = "SEARCH_PARSE_ARGS Bad arguments for " + typed + ": Value is outside acceptable bounds";
        return false;
    }
    if (na > n - i - 1)
    {
        err = missing_args(typed);
        return false;
    }
    ++i;
    const int end = i + static_cast<int>(na);
    std::vector<std::string_view> args(a + i, a + end);
    i = end;
    std::string gen = "__generated_alias" + r.fn;
    for (size_t k = 0; k < args.size(); ++k)
    {
        if (k)
            gen += ',';
        gen += lower(strip_at(args[k]));
    }
    // A reducer reads the arguments it needs and leaves any more unread.
    const auto need = [&](size_t want) {
        if (args.size() >= want)
            return true;
        err = "SEARCH_PARSE_ARGS Missing arguments for " + typed;
        return false;
    };
    const auto unknown_at = [&](size_t k) {
        err = "SEARCH_ARG_UNRECOGNIZED Unknown argument `" + std::string(args[k]) + "` at position " +
              std::to_string(k) + " for " + typed;
        return false;
    };
    if (r.fn == "count")
    {
        if (!args.empty())
        {
            err = "SEARCH_ATTR_BAD Count accepts 0 values only";
            return false;
        }
    }
    else if (r.fn == "quantile")
    {
        if (!need(2))
            return false;
        r.prop = strip_at(args[0]);
        std::string q(args[1]);
        char* e = nullptr;
        r.q = std::strtod(q.c_str(), &e);
        if (q.empty() || *e)
        {
            err = bad_args(typed);
            return false;
        }
        if (!(r.q >= 0 && r.q <= 1))
        {
            err = "SEARCH_PARSE_ARGS Percentage must be between 0.0 and 1.0";
            return false;
        }
    }
    else if (r.fn == "random_sample")
    {
        if (!need(1))
            return false;
        r.prop = strip_at(args[0]);
        int64_t s = 0;
        if (args.size() < 2)
        {
            err = missing_args("<sample size>");
            return false;
        }
        if (!int_of(args[1], s))
        {
            err = bad_args("<sample size>");
            return false;
        }
        if (s < 0)
        {
            err = "SEARCH_PARSE_ARGS Bad arguments for <sample size>: Value is outside acceptable bounds";
            return false;
        }
        if (s > 1000)
        {
            err = "SEARCH_PARSE_ARGS Sample size too large";
            return false;
        }
        r.sample = static_cast<size_t>(s);
    }
    else if (r.fn == "first_value")
    {
        if (!need(1))
            return false;
        r.prop = strip_at(args[0]);
        if (args.size() >= 2)
        {
            if (!ieq(args[1], "BY"))
                return unknown_at(1);
            if (args.size() < 3)
            {
                err = "SEARCH_PARSE_ARGS Missing arguments for " + typed;
                return false;
            }
            r.by = strip_at(args[2]);
            if (args.size() >= 4)
            {
                if (!ieq(args[3], "ASC") && !ieq(args[3], "DESC"))
                    return unknown_at(3);
                r.by_asc = ieq(args[3], "ASC");
            }
            if (args.size() >= 5)
                return unknown_at(4);
        }
    }
    else if (r.fn == "collect")
    {
        size_t k = 0;
        if (k < args.size() && ieq(args[k], "FIELDS"))
        {
            ++k;
            if (k < args.size() && args[k] == "*")
            {
                r.all_fields = true;
                ++k;
            }
            else
            {
                int64_t nf = 0;
                if (k >= args.size() || !int_of(args[k], nf) || nf < 1 || static_cast<size_t>(nf) > args.size() - k - 1)
                {
                    err = bad_args("FIELDS");
                    return false;
                }
                ++k;
                for (int64_t f = 0; f < nf; ++f)
                    r.fields.push_back(strip_at(args[k++]));
            }
        }
        else
        {
            err = "SEARCH_PARSE_ARGS COLLECT requires FIELDS";
            return false;
        }
        while (k < args.size())
        {
            if (ieq(args[k], "SORTBY"))
            {
                int64_t ns = 0;
                if (k + 1 >= args.size() || !int_of(args[k + 1], ns) || ns < 1 ||
                    static_cast<size_t>(ns) > args.size() - k - 2)
                {
                    err = bad_args("SORTBY");
                    return false;
                }
                std::vector<std::string_view> sv(args.begin() + static_cast<long>(k) + 2,
                                                 args.begin() + static_cast<long>(k) + 2 + ns);
                int j = 0;
                parse_sort_keys(sv.data(), static_cast<int>(sv.size()), j, r.sort);
                k += 2 + static_cast<size_t>(ns);
            }
            else if (ieq(args[k], "LIMIT"))
            {
                if (k + 2 >= args.size() || !int_of(args[k + 1], r.off) || !int_of(args[k + 2], r.lim) || r.off < 0 ||
                    r.lim < 0)
                {
                    err = bad_args("LIMIT");
                    return false;
                }
                k += 3;
            }
            else if (ieq(args[k], "DISTINCT"))
            {
                r.distinct = true;
                ++k;
            }
            else
            {
                err = "SEARCH_ARG_UNRECOGNIZED Unknown argument `" + std::string(args[k]) + "` for COLLECT";
                return false;
            }
        }
    }
    else
    {
        if (!need(1))
            return false;
        r.prop = strip_at(args[0]);
    }
    if (i < n && ieq(a[i], "AS") && i + 1 >= n)
    {
        err = missing_args("AS");
        return false;
    }
    if (i + 1 < n && ieq(a[i], "AS"))
    {
        r.alias = std::string(a[i + 1]);
        i += 2;
    }
    else
        r.alias = gen;
    return true;
}

}   // namespace

bool parse_agg_step(const std::string_view* a, int n, int& i, std::vector<agg_step>& steps,
                    const std::map<std::string, std::string>* params, std::string& err)
{
    const std::string_view w = a[i];
    const auto unknown = [&]() {
        err = "SEARCH_ARG_UNRECOGNIZED Unknown argument `" + std::string(a[i]) + "` at position " +
              std::to_string(i) + " for <main>";
        return false;
    };
    if (ieq(w, "LOAD"))
    {
        agg_step s;
        s.k = agg_step::kind::load;
        if (i + 1 >= n)
        {
            err = missing_args("LOAD");
            return false;
        }
        if (a[i + 1] == "*")
        {
            s.all = true;
            i += 2;
        }
        else
        {
            int64_t c = 0;
            if (!int_of(a[i + 1], c))
            {
                err = "SEARCH_PARSE_ARGS Bad arguments for LOAD: Expected number of fields or `*`";
                return false;
            }
            if (c < 0)
            {
                err = "SEARCH_PARSE_ARGS Bad arguments for LOAD: Value is outside acceptable bounds";
                return false;
            }
            if (c > n - i - 2)
            {
                err = missing_args("LOAD");
                return false;
            }
            const int end = i + 2 + static_cast<int>(c);
            for (int k = i + 2; k < end;)
            {
                std::string ident = strip_at(a[k]);
                std::string as = ident;
                if (k + 2 < end && ieq(a[k + 1], "AS"))
                {
                    as = std::string(a[k + 2]);
                    k += 3;
                }
                else
                    ++k;
                s.loads.emplace_back(std::move(ident), std::move(as));
            }
            i = end;
        }
        steps.push_back(std::move(s));
        return true;
    }
    if (ieq(w, "APPLY") || ieq(w, "FILTER"))
    {
        agg_step s;
        s.k = ieq(w, "APPLY") ? agg_step::kind::apply : agg_step::kind::filter;
        if (i + 1 >= n)
        {
            err = missing_args(ieq(w, "APPLY") ? "APPLY" : "FILTER");
            return false;
        }
        s.text = std::string(a[i + 1]);
        i += 2;
        if (s.k == agg_step::kind::apply)
        {
            if (i < n && ieq(a[i], "AS"))
            {
                if (i + 1 >= n)
                {
                    err = missing_args("AS");
                    return false;
                }
                s.alias = std::string(a[i + 1]);
                i += 2;
            }
            else
                s.alias = s.text;
        }
        if (!parse_expr(s.text, params, s.e, err))
            return false;
        steps.push_back(std::move(s));
        return true;
    }
    if (ieq(w, "GROUPBY"))
    {
        agg_step s;
        s.k = agg_step::kind::group;
        int64_t c = 0;
        if (i + 1 >= n || !int_of(a[i + 1], c) || c < 0 || c > n - i - 2)
        {
            err = bad_args("GROUPBY");
            return false;
        }
        for (int k = 0; k < c; ++k)
        {
            const std::string_view p = a[i + 2 + k];
            if (p.empty() || p[0] != '@')
            {
                err = "SEARCH_PARSE_ARGS Bad arguments for GROUPBY: Unknown property `" + std::string(p) +
                      "`. Did you mean `@" + std::string(p) + "`?";
                return false;
            }
            s.props.push_back(strip_at(p));
        }
        i += 2 + static_cast<int>(c);
        while (i < n && ieq(a[i], "REDUCE"))
        {
            ++i;
            reducer r;
            if (!parse_reducer(a, n, i, r, err))
                return false;
            s.reducers.push_back(std::move(r));
        }
        steps.push_back(std::move(s));
        return true;
    }
    if (ieq(w, "SORTBY"))
    {
        agg_step s;
        s.k = agg_step::kind::sort;
        int64_t c = 0;
        if (i + 1 >= n || !int_of(a[i + 1], c) || c < 0 || c > n - i - 2)
        {
            err = bad_args("SORTBY");
            return false;
        }
        const int end = i + 2 + static_cast<int>(c);
        for (int k = i + 2; k < end;)
        {
            const std::string_view p = a[k];
            if (p.empty() || p[0] != '@')
            {
                err = "SEARCH_PARSE_ARGS MISSING ASC or DESC after sort field (" +
                      std::string(p) + ")";
                return false;
            }
            sort_key key;
            key.prop = strip_at(p);
            ++k;
            if (k < end && (ieq(a[k], "ASC") || ieq(a[k], "DESC")))
                key.asc = ieq(a[k++], "ASC");
            s.keys.push_back(std::move(key));
        }
        i = end;
        if (i < n && ieq(a[i], "MAX"))
        {
            if (i + 1 >= n || !int_of(a[i + 1], s.max) || s.max < 0)
            {
                err = bad_args("MAX");
                return false;
            }
            i += 2;
        }
        steps.push_back(std::move(s));
        return true;
    }
    if (ieq(w, "LIMIT"))
    {
        agg_step s;
        s.k = agg_step::kind::limit;
        if (i + 2 >= n)
        {
            err = "SEARCH_PARSE_ARGS LIMIT requires two arguments";
            return false;
        }
        if (!int_of(a[i + 1], s.off) || !int_of(a[i + 2], s.num) || s.off < 0 || s.num < 0)
        {
            err = "SEARCH_PARSE_ARGS LIMIT needs two numeric arguments";
            return false;
        }
        if (s.num == 0 && s.off > 0)
        {
            err = "SEARCH_LIMIT_OVER The `offset` of the LIMIT must be 0 when `num` is 0";
            return false;
        }
        i += 3;
        steps.push_back(std::move(s));
        return true;
    }
    return unknown();
}

bool parse_aggregate(const std::string_view* a, int n, agg_request& r, std::string& err)
{
    r.query = std::string(a[2]);
    // PARAMS first: an expression anywhere may name one.
    for (int i = 3; i + 1 < n; ++i)
        if (ieq(a[i], "PARAMS"))
        {
            int64_t c = 0;
            if (!int_of(a[i + 1], c) || c < 0 || c % 2 || c > n - i - 2)
                break;
            for (int k = 0; k < c; k += 2)
                r.params[std::string(a[i + 2 + k])] = std::string(a[i + 3 + k]);
            break;
        }
    for (int i = 3; i < n;)
    {
        const std::string_view w = a[i];
        const auto num_arg = [&](std::string_view what, int64_t& v, int64_t lo) {
            if (i + 1 >= n)
            {
                err = missing_args(what);
                return false;
            }
            if (!int_of(a[i + 1], v) || v < lo)
            {
                err = bad_args(what);
                return false;
            }
            i += 2;
            return true;
        };
        const auto str_arg = [&](std::string_view what, std::string& v) {
            if (i + 1 >= n)
            {
                err = missing_args(what);
                return false;
            }
            v = std::string(a[i + 1]);
            i += 2;
            return true;
        };
        if (ieq(w, "VERBATIM"))
            r.verbatim = true, ++i;
        else if (ieq(w, "NOSTOPWORDS"))
            r.nostopwords = true, ++i;
        else if (ieq(w, "ADDSCORES"))
            r.addscores = true, ++i;
        else if (ieq(w, "INORDER"))
            r.inorder = true, ++i;
        else if (ieq(w, "TIMEOUT"))
        {
            if (!num_arg("TIMEOUT", r.timeout, 0))
                return false;
        }
        else if (ieq(w, "DIALECT"))
        {
            int64_t d = 0;
            if (i + 1 >= n)
            {
                err = "SEARCH_PARSE_ARGS Need an argument for DIALECT";
                return false;
            }
            if (!int_of(a[i + 1], d) || d < 1 || d > 4)
            {
                err = "SEARCH_PARSE_ARGS DIALECT requires a non negative integer >=1 and <= 4";
                return false;
            }
            r.dialect = static_cast<int>(d);
            i += 2;
        }
        else if (ieq(w, "SLOP"))
        {
            int64_t s = 0;
            if (!num_arg("SLOP", s, -1))
                return false;
            r.slop = static_cast<int>(s);
        }
        else if (ieq(w, "SCORER"))
        {
            if (!str_arg("SCORER", r.scorer))
                return false;
        }
        else if (ieq(w, "LANGUAGE"))
        {
            if (!str_arg("LANGUAGE", r.language))
                return false;
        }
        else if (ieq(w, "FORMAT"))
        {
            if (!str_arg("FORMAT", r.format))
                return false;
        }
        else if (ieq(w, "EXPANDER"))
        {
            std::string x;
            if (!str_arg("EXPANDER", x))
                return false;
        }
        else if (ieq(w, "PARAMS"))
        {
            int64_t c = 0;
            if (i + 1 >= n || !int_of(a[i + 1], c) || c < 0 || c > n - i - 2)
            {
                err = bad_args("PARAMS");
                return false;
            }
            if (c % 2 || c == 0)
            {
                err = "SEARCH_ADD_ARGS Parameters must be specified in PARAM VALUE pairs";
                return false;
            }
            i += 2 + static_cast<int>(c);
        }
        else if (ieq(w, "WITHCURSOR"))
        {
            r.withcursor = true;
            ++i;
            while (i < n)
            {
                if (ieq(a[i], "COUNT"))
                {
                    if (!num_arg("COUNT", r.cursor_count, 0))
                        return false;
                }
                else if (ieq(a[i], "MAXIDLE"))
                {
                    if (!num_arg("MAXIDLE", r.maxidle, 0))
                        return false;
                }
                else
                    break;
            }
        }
        else if (!parse_agg_step(a, n, i, r.steps, &r.params, err))
            return false;
    }
    return true;
}

const value* agg_row::get(std::string_view name) const
{
    for (const auto& [k, v] : p)
        if (k == name)
            return &v;
    return nullptr;
}

void agg_row::set(const std::string& name, value v)
{
    for (auto& [k, x] : p)
        if (k == name)
        {
            x = std::move(v);
            return;
        }
    p.emplace_back(name, std::move(v));
}

namespace
{

std::string prop_not_found(const std::string& p)
{
    return "SEARCH_PROP_NOT_FOUND Property not loaded nor in pipeline: `" + p + "`";
}

// The rows of the pipeline, pulled one at a time from its last stage as Redis's result processors are.
struct stage
{
    virtual ~stage() = default;
    // The next row into `r`: 1 a row, 0 the end, -1 a refusal (`err` set).
    virtual int next(agg_row& r, std::string& err) = 0;
};

struct context
{
    agg_input& in;
    const agg_request& req;
    uint64_t total{0};
    // With LOAD *, the properties in the order Redis's row lookup first holds them, which orders every row's reply.
    bool track{false};
    std::unordered_map<std::string, size_t> order;
    // How many rows the read under way still gives: what a read-ahead takes at most.
    size_t budget{SIZE_MAX};
    void note(const std::string& name)
    {
        if (track)
            order.emplace(name, order.size());
    }
};

// A property of a row as a reference reads it: the row's, or the document's field (put into the row); false
// where neither has it.
bool resolve(context& c, agg_row& r, const std::string& p, value& out)
{
    if (const value* v = r.get(p))
    {
        out = *v;
        return true;
    }
    if (r.hit >= 0 && c.in.field)
    {
        value v;
        if (c.in.field(static_cast<size_t>(r.hit), p, v))
        {
            c.note(p);
            r.set(p, v);
            out = std::move(v);
            return true;
        }
    }
    out = value{};
    return false;
}

struct source : stage
{
    context& c;
    size_t i{0};
    explicit source(context& cx) : c(cx) {}
    int next(agg_row& r, std::string&) override
    {
        if (i >= c.in.n)
            return 0;
        r = agg_row{};
        r.hit = static_cast<int64_t>(i);
        if (c.in.seed)
            c.in.seed(i, r);
        if (c.req.addscores && c.in.score)
            r.set("__score", value::number(c.in.score(i)));
        for (const auto& kv : r.p)
            c.note(kv.first);
        ++i;
        ++c.total;
        return 1;
    }
};

struct loader : stage
{
    context& c;
    stage& up;
    const agg_step& s;
    loader(context& cx, stage& u, const agg_step& st) : c(cx), up(u), s(st) {}
    int next(agg_row& r, std::string& err) override
    {
        const int k = up.next(r, err);
        if (k != 1 || r.hit < 0)
            return k;
        const size_t h = static_cast<size_t>(r.hit);
        if (s.all)
        {
            std::vector<std::pair<std::string, value>> all;
            if (c.in.load_all)
                c.in.load_all(h, all);
            for (auto& [name, v] : all)
            {
                c.note(name);
                if (!r.get(name))
                    r.set(name, std::move(v));
            }
            return 1;
        }
        for (const auto& [ident, as] : s.loads)
        {
            c.note(as);
            value v;
            if (c.in.load && c.in.load(h, ident, v))
                r.set(as, std::move(v));
        }
        return 1;
    }
};

struct env_of
{
    context& c;
    agg_row& r;
    expr_env env;
    env_of(context& cx, agg_row& row) : c(cx), r(row)
    {
        // A property the row lacks fails the expression, as Redis's does.
        env.prop = [this](const std::string& p, value& out, std::string& err) {
            if (resolve(c, r, p, out))
                return true;
            err = "SEARCH_VALUE_NOT_FOUND Could not find the value for a parameter name, consider using EXISTS if "
                  "applicable for " + p;
            return false;
        };
        env.matched = [this](size_t max) {
            if (r.hit < 0 || !c.in.matched)
                return value{};
            return c.in.matched(static_cast<size_t>(r.hit), max);
        };
    }
};

struct applier : stage
{
    context& c;
    stage& up;
    const agg_step& s;
    applier(context& cx, stage& u, const agg_step& st) : c(cx), up(u), s(st) {}
    int next(agg_row& r, std::string& err) override
    {
        for (;;)
        {
            const int k = up.next(r, err);
            if (k != 1)
                return k;
            env_of e(c, r);
            value v;
            if (!eval_expr(*s.e, e.env, v, err))
                return -1;
            if (s.k == agg_step::kind::apply)
            {
                r.set(s.alias, std::move(v));
                return 1;
            }
            if (truthy(v))
                return 1;
            if (c.total)
                --c.total;
        }
    }
};

// A property of a row without putting it there, for comparisons the sort makes of rows it holds constant.
bool peek(context& c, const agg_row& r, const std::string& p, value& out)
{
    if (const value* v = r.get(p))
    {
        out = *v;
        return true;
    }
    out = value{};
    return r.hit >= 0 && c.in.field && c.in.field(static_cast<size_t>(r.hit), p, out);
}

int compare_rows(context& c, const agg_row& x, const agg_row& y, const std::vector<sort_key>& keys)
{
    for (const sort_key& k : keys)
    {
        value a, b;
        const bool ha = peek(c, x, k.prop, a), hb = peek(c, y, k.prop, b);
        // A row without the property goes last whichever way the rest is sorted.
        if (!ha || !hb)
        {
            if (ha != hb)
                return ha ? -1 : 1;
            continue;
        }
        // A null the row holds (a group of rows without the property) sorts below every value.
        const bool an = a.k == value::kind::null, bn = b.k == value::kind::null;
        if (an && bn)
            continue;
        const int d = an ? -1 : bn ? 1 : compare_values(a, b);
        if (d)
            return k.asc ? d : -d;
    }
    return 0;
}

struct sorter : stage
{
    context& c;
    stage& up;
    const agg_step& s;
    int64_t cap;
    std::vector<agg_row> rows;
    size_t at{0};
    bool filled{false};
    sorter(context& cx, stage& u, const agg_step& st, int64_t limit) : c(cx), up(u), s(st), cap(limit) {}
    int next(agg_row& r, std::string& err) override
    {
        if (!filled)
        {
            filled = true;
            agg_row x;
            int k;
            while ((k = up.next(x, err)) == 1)
            {
                for (const sort_key& key : s.keys)
                {
                    value v;
                    resolve(c, x, key.prop, v);
                }
                rows.push_back(std::move(x));
            }
            if (k < 0)
                return -1;
            // Rows equal on every key keep their documents' order in the first key's direction, as Redis's do.
            const bool asc = s.keys.empty() || s.keys[0].asc;
            const auto id_of = [&](const agg_row& x) {
                return c.in.id ? c.in.id(static_cast<size_t>(x.hit)) : static_cast<uint64_t>(x.hit);
            };
            std::stable_sort(rows.begin(), rows.end(), [&](const agg_row& p, const agg_row& q) {
                const int d = compare_rows(c, p, q, s.keys);
                if (d || p.hit < 0 || q.hit < 0)
                    return d < 0;
                return asc ? id_of(p) < id_of(q) : id_of(p) > id_of(q);
            });
            if (cap >= 0 && rows.size() > static_cast<size_t>(cap))
                rows.resize(static_cast<size_t>(cap));
        }
        if (at >= rows.size())
            return 0;
        r = std::move(rows[at++]);
        return 1;
    }
};

struct pager : stage
{
    stage& up;
    int64_t off, num;
    int64_t seen{0};
    pager(stage& u, int64_t o, int64_t n) : up(u), off(o), num(n) {}
    int next(agg_row& r, std::string& err) override
    {
        if (seen >= off + num)
            return 0;
        for (;;)
        {
            const int k = up.next(r, err);
            if (k != 1)
                return k;
            if (seen++ >= off)
                return 1;
        }
    }
};

// Rows read ahead of what pulls them, as Redis's loader reads a document batch at once: as many as the read under
// way still gives.
struct buffer : stage
{
    context& c;
    stage& up;
    std::deque<agg_row> q;
    bool done{false};
    buffer(context& cx, stage& u) : c(cx), up(u) {}
    int next(agg_row& r, std::string& err) override
    {
        if (q.empty() && !done)
        {
            const size_t cap = std::max<size_t>(c.budget, 1);
            agg_row x;
            int k = 1;
            while (q.size() < cap && (k = up.next(x, err)) == 1)
                q.push_back(std::move(x));
            if (k < 0)
                return -1;
            done = k == 0;
        }
        if (q.empty())
            return 0;
        r = std::move(q.front());
        q.pop_front();
        return 1;
    }
};

// What a reducer keeps for one group.
struct acc
{
    double n{0}, sum{0}, sq{0}, mn{INFINITY}, mx{-INFINITY};
    uint64_t count{0};
    std::vector<value> list;
    std::set<std::string> seen;
    std::vector<double> nums;
    value first, first_by;
    bool has_first{false};
    std::vector<agg_row> rows;
};

std::string key_text(const value& v)
{
    switch (v.k)
    {
        case value::kind::num: return "n" + num_text(v.n);
        case value::kind::str: return "s" + v.s;
        case value::kind::null: return "0";
        default:
        {
            std::string s = "a";
            for (const value& x : v.a)
                s += key_text(x) + '\x01';
            return s;
        }
    }
}

value reduce_out(const reducer& rd, acc& a, context& c)
{
    const std::string& f = rd.fn;
    if (f == "count")
        return value::number(static_cast<double>(a.count));
    if (f == "count_distinct" || f == "count_distinctish")
        return value::number(static_cast<double>(a.seen.size()));
    if (f == "sum")
        return value::number(a.sum);
    if (f == "min")
        return value::number(a.mn);
    if (f == "max")
        return value::number(a.mx);
    if (f == "avg")
        return value::number(a.n ? a.sum / a.n : 0);
    if (f == "stddev")
    {
        if (a.n < 2)
            return value::number(0);
        const double mean = a.sum / a.n;
        const double var = (a.sq - a.n * mean * mean) / (a.n - 1);
        return value::number(std::sqrt(var > 0 ? var : 0));
    }
    if (f == "quantile")
    {
        if (a.nums.empty())
            return value{};
        // The sample at rank ceil(q * n), as Redis's stream gives while it holds every sample.
        std::sort(a.nums.begin(), a.nums.end());
        const double rank = std::ceil(rd.q * static_cast<double>(a.nums.size()));
        const size_t at = rank < 1 ? 0 : std::min(static_cast<size_t>(rank) - 1, a.nums.size() - 1);
        return value::number(a.nums[at]);
    }
    if (f == "tolist" || f == "random_sample")
    {
        value v;
        v.k = value::kind::arr;
        v.a = std::move(a.list);
        return v;
    }
    if (f == "first_value")
        return a.has_first ? a.first : value{};
    if (f == "collect")
    {
        std::vector<agg_row>& rows = a.rows;
        if (!rd.sort.empty())
            std::stable_sort(rows.begin(), rows.end(),
                             [&](const agg_row& p, const agg_row& q) { return compare_rows(c, p, q, rd.sort) < 0; });
        value out;
        out.k = value::kind::arr;
        std::set<std::string> distinct;
        int64_t skipped = 0;
        for (agg_row& r : rows)
        {
            value m;
            m.k = value::kind::map;
            if (rd.all_fields)
            {
                for (const auto& [k, v] : r.p)
                {
                    m.a.push_back(value::string(k));
                    m.a.push_back(v);
                }
            }
            else
                for (const std::string& fld : rd.fields)
                {
                    value v;
                    resolve(c, r, fld, v);
                    if (v.k == value::kind::null)
                        continue;
                    m.a.push_back(value::string(fld));
                    m.a.push_back(std::move(v));
                }
            if (rd.distinct && !distinct.insert(key_text(m)).second)
                continue;
            if (skipped++ < rd.off)
                continue;
            if (rd.lim >= 0 && static_cast<int64_t>(out.a.size()) >= rd.lim)
                break;
            out.a.push_back(std::move(m));
        }
        return out;
    }
    return value{};
}

void reduce_add(const reducer& rd, acc& a, context& c, agg_row& r, std::mt19937_64& rng)
{
    const std::string& f = rd.fn;
    if (f == "count")
    {
        ++a.count;
        return;
    }
    if (f == "collect")
    {
        if (!rd.all_fields)
            for (const std::string& fld : rd.fields)
            {
                value v;
                resolve(c, r, fld, v);
            }
        for (const sort_key& k : rd.sort)
        {
            value v;
            resolve(c, r, k.prop, v);
        }
        a.rows.push_back(r);
        return;
    }
    value v;
    resolve(c, r, rd.prop, v);
    if (f == "count_distinct" || f == "count_distinctish")
    {
        if (v.k != value::kind::null)
            a.seen.insert(key_text(v));
        return;
    }
    if (f == "tolist")
    {
        if (v.k == value::kind::null)
            return;
        const auto add = [&](const value& x) {
            if (a.seen.insert(key_text(x)).second)
                a.list.push_back(x);
        };
        if (v.k == value::kind::arr)
            for (const value& x : v.a)
                add(x);
        else
            add(v);
        return;
    }
    if (f == "random_sample")
    {
        if (v.k == value::kind::null)
            return;
        ++a.count;
        if (a.list.size() < rd.sample)
            a.list.push_back(v);
        else
        {
            const uint64_t j = rng() % a.count;
            if (j < rd.sample)
                a.list[j] = v;
        }
        return;
    }
    if (f == "first_value")
    {
        if (rd.by.empty())
        {
            if (!a.has_first)
            {
                a.first = v;
                a.has_first = true;
            }
            return;
        }
        value b;
        resolve(c, r, rd.by, b);
        if (!a.has_first)
        {
            a.first = v;
            a.first_by = b;
            a.has_first = true;
            return;
        }
        if (b.k == value::kind::null)
            return;
        const int d = a.first_by.k == value::kind::null ? (rd.by_asc ? -1 : 1) : compare_values(b, a.first_by);
        if (rd.by_asc ? d < 0 : d > 0)
        {
            a.first = v;
            a.first_by = b;
        }
        return;
    }
    double d = 0;
    if (v.k == value::kind::arr)
    {
        for (const value& x : v.a)
            if (to_num(x, d))
            {
                a.n += 1, a.sum += d, a.sq += d * d, a.mn = std::min(a.mn, d), a.mx = std::max(a.mx, d);
                a.nums.push_back(d);
            }
        return;
    }
    if (!to_num(v, d))
        return;
    a.n += 1;
    a.sum += d;
    a.sq += d * d;
    a.mn = std::min(a.mn, d);
    a.mx = std::max(a.mx, d);
    a.nums.push_back(d);
}

struct grouper : stage
{
    context& c;
    stage& up;
    const agg_step& s;
    std::vector<agg_row> out;
    size_t at{0};
    bool filled{false};
    grouper(context& cx, stage& u, const agg_step& st) : c(cx), up(u), s(st) {}
    int next(agg_row& r, std::string& err) override
    {
        if (!filled)
        {
            filled = true;
            struct group
            {
                std::vector<value> keys;
                std::vector<acc> accs;
            };
            std::vector<group> groups;
            std::map<std::string, size_t> by;
            std::mt19937_64 rng(0x5eed);
            agg_row x;
            int k;
            while ((k = up.next(x, err)) == 1)
            {
                std::vector<value> keys(s.props.size());
                for (size_t i = 0; i < s.props.size(); ++i)
                    resolve(c, x, s.props[i], keys[i]);
                // A property holding a list puts the row in a group for each of its items.
                std::vector<std::vector<value>> combos{{}};
                for (const value& kv : keys)
                {
                    std::vector<std::vector<value>> next;
                    if (kv.k == value::kind::arr && !kv.a.empty())
                    {
                        for (const auto& cmb : combos)
                            for (const value& item : kv.a)
                            {
                                auto e = cmb;
                                e.push_back(item);
                                next.push_back(std::move(e));
                            }
                    }
                    else
                        for (auto cmb : combos)
                        {
                            cmb.push_back(kv);
                            next.push_back(std::move(cmb));
                        }
                    combos = std::move(next);
                }
                for (auto& cmb : combos)
                {
                    std::string id;
                    for (const value& kv : cmb)
                        id += key_text(kv) + '\x02';
                    auto it = by.find(id);
                    if (it == by.end())
                    {
                        it = by.emplace(id, groups.size()).first;
                        group g;
                        g.keys = cmb;
                        g.accs.resize(s.reducers.size());
                        groups.push_back(std::move(g));
                    }
                    group& g = groups[it->second];
                    for (size_t i = 0; i < s.reducers.size(); ++i)
                        reduce_add(s.reducers[i], g.accs[i], c, x, rng);
                }
            }
            if (k < 0)
                return -1;
            for (group& g : groups)
            {
                agg_row o;
                for (size_t i = 0; i < s.props.size(); ++i)
                    o.set(s.props[i], g.keys[i]);
                for (size_t i = 0; i < s.reducers.size(); ++i)
                    o.set(s.reducers[i].alias, reduce_out(s.reducers[i], g.accs[i], c));
                out.push_back(std::move(o));
            }
            c.total = out.size();
        }
        if (at >= out.size())
            return 0;
        r = std::move(out[at++]);
        return 1;
    }
};

}   // namespace

bool check_aggregate(const agg_request& r, agg_input& in, std::string& err)
{
    std::set<std::string> have;
    bool reset = false, all = false;
    if (r.addscores)
        have.insert("__score");
    const auto known = [&](const std::string& p) {
        return have.count(p) || (!reset && in.known && in.known(p));
    };
    const auto need = [&](const std::string& p) {
        if (known(p))
            return true;
        err = prop_not_found(p);
        return false;
    };
    // An expression reads only what the pipeline holds where the caller says so.
    const auto need_expr = [&](const std::string& p) {
        if (!in.expr_known || have.count(p) || (!reset && (all || in.expr_known(p))))
            return need(p);
        err = prop_not_found(p);
        return false;
    };
    for (const agg_step& s : r.steps)
        switch (s.k)
        {
            case agg_step::kind::load:
                if (s.all)
                    reset = false, all = true;
                for (const auto& [ident, as] : s.loads)
                    have.insert(as);
                break;
            case agg_step::kind::apply:
            case agg_step::kind::filter:
            {
                std::vector<std::string> ps;
                expr_props(*s.e, ps);
                for (const std::string& p : ps)
                    if (!need_expr(p))
                        return false;
                if (s.k == agg_step::kind::apply)
                    have.insert(s.alias);
                break;
            }
            case agg_step::kind::group:
            {
                for (const std::string& p : s.props)
                    if (!known(p))
                    {
                        err = "SEARCH_PROP_NOT_FOUND No such property `" + p + "`";
                        return false;
                    }
                for (const reducer& rd : s.reducers)
                {
                    if (!rd.prop.empty() && !known(rd.prop))
                    {
                        err = prop_not_found(rd.prop);
                        return false;
                    }
                    if (!rd.by.empty() && !need(rd.by))
                        return false;
                }
                std::set<std::string> next(s.props.begin(), s.props.end());
                for (const reducer& rd : s.reducers)
                    next.insert(rd.alias);
                have = std::move(next);
                reset = true;
                break;
            }
            case agg_step::kind::sort:
                for (const sort_key& k : s.keys)
                {
                    if (!known(k.prop))
                    {
                        err = "SEARCH_PROP_NOT_FOUND Property `" + k.prop + "` not loaded nor in schema";
                        return false;
                    }
                    // The sort reads its keys into the rows.
                    have.insert(k.prop);
                }
                break;
            case agg_step::kind::limit:
                break;
        }
    return true;
}

bool run_aggregate(const agg_request& r, agg_input& in, agg_output& out, std::string& err)
{
    if (!check_aggregate(r, in, err))
        return false;
    context c{in, r, 0, false, {}};
    const size_t per_read = r.cursor_count > 0 ? static_cast<size_t>(r.cursor_count) : 1000;
    // Without a GROUPBY or SORTBY, a LOAD that reads documents reads ahead of a LIMIT from 0 (by a cursor's read).
    bool streams = true, all = false, grouped = false;
    const agg_step* first_limit = nullptr;
    for (const agg_step& s : r.steps)
    {
        streams = streams && s.k != agg_step::kind::group && s.k != agg_step::kind::sort;
        grouped = grouped || s.k == agg_step::kind::group;
        all = all || (s.k == agg_step::kind::load && s.all);
        if (s.k == agg_step::kind::limit && !first_limit)
            first_limit = &s;
    }
    const auto reads_docs = [&](const agg_step& s) {
        if (s.k != agg_step::kind::load)
            return false;
        if (s.all || !in.from_doc)
            return true;
        for (const auto& [ident, as] : s.loads)
            if (in.from_doc(ident))
                return true;
        return false;
    };
    bool read_ahead = streams && (!first_limit || first_limit->off == 0);
    // The properties the steps name, in the order Redis's parse puts them in the row lookup before any row.
    c.track = all && !grouped;
    if (c.track)
    {
        if (r.addscores)
            c.note("__score");
        for (const agg_step& s : r.steps)
        {
            if (s.k == agg_step::kind::load)
                for (const auto& [ident, as] : s.loads)
                    c.note(as);
            if (s.k == agg_step::kind::apply || s.k == agg_step::kind::filter)
            {
                std::vector<std::string> ps;
                expr_props(*s.e, ps);
                for (const std::string& p : ps)
                    c.note(p);
                if (s.k == agg_step::kind::apply)
                    c.note(s.alias);
            }
            if (s.k == agg_step::kind::sort)
                for (const sort_key& k : s.keys)
                    c.note(k.prop);
        }
    }
    std::vector<std::unique_ptr<stage>> chain;
    chain.push_back(std::make_unique<source>(c));
    // A SORTBY with no MAX keeps as many rows as the LIMIT right after it pages to, else ten.
    for (size_t i = 0; i < r.steps.size(); ++i)
    {
        const agg_step& s = r.steps[i];
        stage& up = *chain.back();
        switch (s.k)
        {
            case agg_step::kind::load:
                chain.push_back(std::make_unique<loader>(c, up, s));
                if (read_ahead && reads_docs(s))
                {
                    read_ahead = false;
                    chain.push_back(std::make_unique<buffer>(c, *chain.back()));
                }
                break;
            case agg_step::kind::apply:
            case agg_step::kind::filter: chain.push_back(std::make_unique<applier>(c, up, s)); break;
            case agg_step::kind::group: chain.push_back(std::make_unique<grouper>(c, up, s)); break;
            case agg_step::kind::sort:
            {
                int64_t cap = s.max;
                if (cap < 0)
                {
                    cap = 10;
                    if (i + 1 < r.steps.size() && r.steps[i + 1].k == agg_step::kind::limit)
                        cap = r.steps[i + 1].off + r.steps[i + 1].num;
                }
                chain.push_back(std::make_unique<sorter>(c, up, s, cap));
                break;
            }
            case agg_step::kind::limit:
                // LIMIT 0 0 reads every row and gives none: the count alone.
                if (s.off == 0 && s.num == 0)
                {
                    agg_row x;
                    int k;
                    while ((k = up.next(x, err)) == 1)
                    {
                    }
                    if (k < 0)
                        return false;
                    out.total = c.total;
                    return true;
                }
                chain.push_back(std::make_unique<pager>(up, s.off, s.num));
                break;
        }
    }
    agg_row x;
    int k = 0;
    if (r.withcursor)
    {
        // Each read pulls as many rows as it gives, and a full read leaves the cursor open even at the end.
        for (;;)
        {
            const uint64_t before = c.total;
            size_t got = 0;
            while (got < per_read && (c.budget = per_read - got, k = chain.back()->next(x, err)) == 1)
            {
                out.rows.push_back(std::move(x));
                ++got;
            }
            // A read after the first that fails gives its error when the cursor reaches it.
            if (k < 0 && out.chunks.empty())
                return false;
            if (k < 0)
            {
                out.chunks.push_back({0, 0, std::move(err)});
                err.clear();
                break;
            }
            out.chunks.push_back({got, c.total - before, {}});
            if (got < per_read)
                break;
        }
    }
    else
    {
        while ((k = chain.back()->next(x, err)) == 1)
            out.rows.push_back(std::move(x));
        if (k < 0)
            return false;
    }
    if (c.track)
        for (agg_row& row : out.rows)
            std::stable_sort(row.p.begin(), row.p.end(), [&](const auto& a, const auto& b) {
                const auto ia = c.order.find(a.first), ib = c.order.find(b.first);
                return (ia == c.order.end() ? SIZE_MAX : ia->second) < (ib == c.order.end() ? SIZE_MAX : ib->second);
            });
    out.total = c.total;
    return true;
}

}   // namespace socketley::search::rq
