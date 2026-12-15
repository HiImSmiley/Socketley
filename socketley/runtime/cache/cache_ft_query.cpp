// FT.SEARCH, FT.AGGREGATE, FT.PROFILE, FT.HYBRID, FT.EXPLAIN, FT.SPELLCHECK, FT.TAGVALS, FT.INFO, FT.CURSOR, FT.MGET
// and FT.SYNDUMP: a query run on this shard's part of an index, and the replies made from one part or from the parts
// every shard answered (ext_gather_ft), the same way for both.
#include "cache_ft_impl.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <unordered_map>

#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_store.h"
#include "resp_parser.h"
#include "../../shared/json/jtree.h"
#include "../../shared/search/rq_text.h"
#include "../../shared/search/stem.h"

namespace
{

using rq::value;

// ─── bytes ─────────────────────────────────────────────────────────────────

void put_u(std::string& o, uint64_t v)
{
    char b[8];
    std::memcpy(b, &v, 8);
    o.append(b, 8);
}

bool get_u(std::string_view& in, uint64_t& v)
{
    if (in.size() < 8)
        return false;
    std::memcpy(&v, in.data(), 8);
    in.remove_prefix(8);
    return true;
}

void put_s(std::string& o, std::string_view s)
{
    put_u(o, s.size());
    o.append(s);
}

bool get_s(std::string_view& in, std::string& s)
{
    uint64_t n = 0;
    if (!get_u(in, n) || n > in.size())
        return false;
    s.assign(in.substr(0, n));
    in.remove_prefix(n);
    return true;
}

void put_list(std::string& o, const std::vector<std::string>& v)
{
    put_u(o, v.size());
    for (const std::string& s : v)
        put_s(o, s);
}

bool get_list(std::string_view& in, std::vector<std::string>& v)
{
    uint64_t n = 0;
    if (!get_u(in, n) || n > in.size())
        return false;
    v.resize(n);
    for (std::string& s : v)
        if (!get_s(in, s))
            return false;
    return true;
}

void err(std::string& rb, std::string_view m) { resp::encode_error_code_into(rb, m); }

std::string shortest(double d)
{
    std::string t;
    ext_double_text(t, d);
    return t;
}

bool int_of(std::string_view w, int64_t& v)
{
    const auto r = std::from_chars(w.data(), w.data() + w.size(), v);
    return r.ec == std::errc{} && r.ptr == w.data() + w.size();
}

bool dbl_of(std::string_view w, double& d)
{
    if (w.empty())
        return false;
    std::string t(w);
    char* e = nullptr;
    d = std::strtod(t.c_str(), &e);
    return *e == 0;
}

// ─── requests ──────────────────────────────────────────────────────────────

struct num_filter
{
    std::string field;
    double lo{0}, hi{0};
    bool lo_incl{true}, hi_incl{true};
};

struct geo_filter
{
    std::string field;
    double lon{0}, lat{0}, radius{0};
    std::string unit;
};

struct request
{
    enum class kind : uint8_t { search, aggregate, hybrid };
    kind k{kind::search};
    std::string index;
    bool profile{false}, limited{false};
    // The query and what it is read and run with.
    std::string query;
    int dialect{0};
    bool verbatim{false}, nostopwords{false}, inorder{false};
    int slop{-1};
    std::map<std::string, std::string> params;
    std::string language, scorer, payload;
    std::vector<std::string> inkeys, infields;
    bool has_infields{false};
    std::vector<num_filter> nfilters;
    std::vector<geo_filter> gfilters;
    // FT.SEARCH's reply.
    bool nocontent{false}, withscores{false}, withpayloads{false}, withsortkeys{false}, explainscore{false};
    bool has_return{false};
    std::vector<std::pair<std::string, std::string>> returns;
    bool summarize{false}, highlight{false};
    std::vector<std::string> sum_fields, hl_fields;
    std::vector<std::string> hs_fields;   // both, in the order named, which the reply puts first
    int64_t frags{3}, len{20};
    std::string sep{"... "}, open{"<b>"}, close{"</b>"};
    bool has_sort{false}, sort_asc{true}, withcount{false};
    std::string sortby;
    int64_t off{0}, num{10};
    // FT.AGGREGATE's.
    rq::agg_request agg;
    // FT.HYBRID's.
    std::string vfield, vparam;
    bool vrange{false};
    int64_t knn_k{10}, ef{-1};
    double radius{0}, epsilon{-1};
    std::string vfilter, text_yield, vec_yield, score_yield;
    bool linear{false}, nosort{false};
    double constant{60}, alpha{0.3}, beta{0.7};
    int64_t window{20};
};

std::string unknown_arg(std::string_view w, int pos)
{
    return "SEARCH_ARG_UNRECOGNIZED Unknown argument `" + std::string(w) + "` at position " + std::to_string(pos) +
           " for <main>";
}

std::string bad_args(std::string_view what)
{
    return "SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Could not convert argument to expected type";
}

std::string missing(std::string_view what)
{
    return "SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Expected an argument, but none provided";
}

bool range_end(std::string_view w, double& d, bool& incl)
{
    incl = true;
    if (!w.empty() && w[0] == '(')
    {
        incl = false;
        w.remove_prefix(1);
    }
    if (ftx::ieq(w, "inf") || ftx::ieq(w, "+inf"))
    {
        d = INFINITY;
        return true;
    }
    if (ftx::ieq(w, "-inf"))
    {
        d = -INFINITY;
        return true;
    }
    return dbl_of(w, d);
}

// FT.SEARCH's arguments from a[3] on.
bool parse_search(const std::string_view* a, int n, request& r, std::string& e)
{
    r.k = request::kind::search;
    r.query = std::string(a[2]);
    for (int i = 3; i < n;)
    {
        const std::string w = ftx::upper(a[i]);
        const auto need = [&](int k, std::string_view what) {
            if (i + k < n)
                return true;
            e = missing(what);
            return false;
        };
        const auto count = [&](std::string_view what, int64_t& c) {
            if (!need(1, what))
                return false;
            if (!int_of(a[i + 1], c) || c < 0)
            {
                e = bad_args(what);
                return false;
            }
            if (c > n - i - 2)
            {
                e = "SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Expected an argument, but none provided";
                return false;
            }
            return true;
        };
        if (w == "NOCONTENT")
            r.nocontent = true, ++i;
        else if (w == "VERBATIM")
            r.verbatim = true, ++i;
        else if (w == "NOSTOPWORDS")
            r.nostopwords = true, ++i;
        else if (w == "WITHSCORES")
            r.withscores = true, ++i;
        else if (w == "WITHPAYLOADS")
            r.withpayloads = true, ++i;
        else if (w == "WITHSORTKEYS")
            r.withsortkeys = true, ++i;
        else if (w == "EXPLAINSCORE")
            r.explainscore = true, ++i;
        else if (w == "INORDER")
            r.inorder = true, ++i;
        else if (w == "FILTER")
        {
            if (!need(3, "FILTER"))
                return false;
            num_filter f;
            f.field = std::string(a[i + 1][0] == '@' ? a[i + 1].substr(1) : a[i + 1]);
            if (!range_end(a[i + 2], f.lo, f.lo_incl) || !range_end(a[i + 3], f.hi, f.hi_incl))
            {
                e = "SEARCH_NUMERIC_VALUE_INVALID Bad upper range: " + std::string(a[i + 3]);
                if (!range_end(a[i + 2], f.lo, f.lo_incl))
                    e = "SEARCH_NUMERIC_VALUE_INVALID Bad lower range: " + std::string(a[i + 2]);
                return false;
            }
            r.nfilters.push_back(std::move(f));
            i += 4;
        }
        else if (w == "GEOFILTER")
        {
            if (!need(5, "GEOFILTER"))
                return false;
            geo_filter g;
            g.field = std::string(a[i + 1][0] == '@' ? a[i + 1].substr(1) : a[i + 1]);
            if (!dbl_of(a[i + 2], g.lon) || !dbl_of(a[i + 3], g.lat) || !dbl_of(a[i + 4], g.radius))
            {
                e = bad_args("GEOFILTER");
                return false;
            }
            g.unit = ftx::lower(a[i + 5]);
            if (g.unit != "m" && g.unit != "km" && g.unit != "mi" && g.unit != "ft")
            {
                e = "SEARCH_PARSE_ARGS Invalid GeoFilter unit";
                return false;
            }
            r.gfilters.push_back(std::move(g));
            i += 6;
        }
        else if (w == "INKEYS" || w == "INFIELDS")
        {
            int64_t c = 0;
            if (!count(w, c))
                return false;
            auto& into = w == "INKEYS" ? r.inkeys : r.infields;
            for (int64_t k = 0; k < c; ++k)
                into.emplace_back(a[i + 2 + k]);
            if (w == "INFIELDS")
                r.has_infields = true;
            i += 2 + static_cast<int>(c);
        }
        else if (w == "RETURN")
        {
            int64_t c = 0;
            if (!count("RETURN", c))
                return false;
            r.has_return = true;
            const int end = i + 2 + static_cast<int>(c);
            for (int k = i + 2; k < end;)
            {
                std::string id(a[k]);
                std::string as = id;
                if (k + 2 == end && ftx::ieq(a[k + 1], "AS"))
                {
                    e = "SEARCH_PARSE_ARGS RETURN path AS name - must be accompanied with NAME";
                    return false;
                }
                if (k + 2 < end && ftx::ieq(a[k + 1], "AS"))
                {
                    as = std::string(a[k + 2]);
                    k += 3;
                }
                else
                    ++k;
                r.returns.emplace_back(std::move(id), std::move(as));
            }
            i = end;
        }
        else if (w == "SUMMARIZE" || w == "HIGHLIGHT")
        {
            const bool sum = w == "SUMMARIZE";
            (sum ? r.summarize : r.highlight) = true;
            ++i;
            while (i < n)
            {
                const std::string o = ftx::upper(a[i]);
                if (o == "FIELDS")
                {
                    int64_t c = 0;
                    if (!count("FIELDS", c))
                        return false;
                    for (int64_t k = 0; k < c; ++k)
                    {
                        (sum ? r.sum_fields : r.hl_fields).emplace_back(a[i + 2 + k]);
                        if (std::find(r.hs_fields.begin(), r.hs_fields.end(), a[i + 2 + k]) == r.hs_fields.end())
                            r.hs_fields.emplace_back(a[i + 2 + k]);
                    }
                    i += 2 + static_cast<int>(c);
                }
                else if (sum && (o == "FRAGS" || o == "LEN"))
                {
                    int64_t v = 0;
                    if (!need(1, o) || !int_of(a[i + 1], v) || v < 0)
                    {
                        e = bad_args(o);
                        return false;
                    }
                    (o == "FRAGS" ? r.frags : r.len) = v;
                    i += 2;
                }
                else if (sum && o == "SEPARATOR")
                {
                    if (!need(1, "SEPARATOR"))
                        return false;
                    r.sep = std::string(a[i + 1]);
                    i += 2;
                }
                else if (!sum && o == "TAGS")
                {
                    if (!need(2, "TAGS"))
                        return false;
                    r.open = std::string(a[i + 1]);
                    r.close = std::string(a[i + 2]);
                    i += 3;
                }
                else
                    break;
            }
        }
        else if (w == "SLOP")
        {
            int64_t s = 0;
            if (!need(1, "SLOP"))
                return false;
            if (!int_of(a[i + 1], s) || s < -1)
            {
                e = bad_args("SLOP");
                return false;
            }
            r.slop = static_cast<int>(s);
            i += 2;
        }
        else if (w == "TIMEOUT")
        {
            int64_t t = 0;
            if (!need(1, "TIMEOUT"))
                return false;
            if (!int_of(a[i + 1], t) || t < 0)
            {
                e = bad_args("TIMEOUT");
                return false;
            }
            i += 2;
        }
        else if (w == "LANGUAGE" || w == "EXPANDER" || w == "SCORER" || w == "PAYLOAD" || w == "FORMAT")
        {
            if (!need(1, w))
                return false;
            const std::string v(a[i + 1]);
            if (w == "LANGUAGE")
                r.language = ftx::lower(v);
            else if (w == "SCORER")
            {
                rq::scorer k;
                if (!rq::scorer_named(v, k))
                {
                    e = "SEARCH_QUERY_BAD No such scorer " + v;
                    return false;
                }
                r.scorer = v;
            }
            else if (w == "PAYLOAD")
                r.payload = v;
            i += 2;
        }
        else if (w == "SORTBY")
        {
            if (!need(1, "SORTBY"))
                return false;
            r.has_sort = true;
            r.sortby = std::string(a[i + 1][0] == '@' ? a[i + 1].substr(1) : a[i + 1]);
            i += 2;
            if (i < n && (ftx::ieq(a[i], "ASC") || ftx::ieq(a[i], "DESC")))
                r.sort_asc = ftx::ieq(a[i++], "ASC");
            if (i < n && ftx::ieq(a[i], "WITHCOUNT"))
                r.withcount = true, ++i;
            else if (i < n && ftx::ieq(a[i], "WITHOUTCOUNT"))
                ++i;
        }
        else if (w == "LIMIT")
        {
            if (i + 2 >= n)
            {
                e = "SEARCH_PARSE_ARGS LIMIT requires two arguments";
                return false;
            }
            if (!int_of(a[i + 1], r.off) || !int_of(a[i + 2], r.num) || r.off < 0 || r.num < 0)
            {
                e = "SEARCH_PARSE_ARGS LIMIT needs two numeric arguments";
                return false;
            }
            if (r.num == 0 && r.off > 0)
            {
                e = "SEARCH_LIMIT_OVER The `offset` of the LIMIT must be 0 when `num` is 0";
                return false;
            }
            if (r.off + r.num > ftx::cfg_int("MAXSEARCHRESULTS", 1000000) && r.num > 0)
            {
                e = "SEARCH_LIMIT_OVER LIMIT exceeds maximum of " + std::to_string(ftx::cfg_int("MAXSEARCHRESULTS", 1000000));
                return false;
            }
            i += 3;
        }
        else if (w == "PARAMS")
        {
            int64_t c = 0;
            if (!count("PARAMS", c))
                return false;
            if (c == 0 || c % 2)
            {
                e = "SEARCH_ADD_ARGS Parameters must be specified in PARAM VALUE pairs";
                return false;
            }
            for (int64_t k = 0; k < c; k += 2)
            {
                const std::string name(a[i + 2 + k]);
                if (r.params.count(name))
                {
                    e = "SEARCH_DUP_PARAM Duplicate parameter `" + name + "`";
                    return false;
                }
                r.params[name] = std::string(a[i + 3 + k]);
            }
            i += 2 + static_cast<int>(c);
        }
        else if (w == "DIALECT")
        {
            int64_t d = 0;
            if (i + 1 >= n)
            {
                e = "SEARCH_PARSE_ARGS Need an argument for DIALECT";
                return false;
            }
            if (!int_of(a[i + 1], d) || d < 1 || d > 4)
            {
                e = "SEARCH_PARSE_ARGS DIALECT requires a non negative integer >=1 and <= 4";
                return false;
            }
            r.dialect = static_cast<int>(d);
            i += 2;
        }
        else
        {
            e = unknown_arg(a[i], i);
            return false;
        }
    }
    return true;
}

bool parse_hybrid(const std::string_view* a, int n, request& r, std::string& e)
{
    r.k = request::kind::hybrid;
    int i = 2;
    // The subqueries may be counted first: two, the only number Redis takes.
    if (i < n && !ftx::ieq(a[i], "SEARCH"))
    {
        int64_t subs = 0;
        if (!int_of(a[i], subs) || subs <= 0)
        {
            e = "SEARCH_SYNTAX Invalid subqueries count: expected an unsigned integer";
            return false;
        }
        if (subs != 2)
        {
            e = "SEARCH_PARSE_ARGS FT.HYBRID currently supports only two subqueries";
            return false;
        }
        ++i;
    }
    if (i >= n || !ftx::ieq(a[i], "SEARCH"))
    {
        e = "SEARCH_SYNTAX SEARCH keyword is required";
        return false;
    }
    if (i + 1 >= n)
    {
        e = missing("SEARCH");
        return false;
    }
    r.query = std::string(a[i + 1]);
    i += 2;
    for (bool more = true; more && i < n;)
    {
        more = false;
        if (ftx::ieq(a[i], "SCORER") && i + 1 < n)
        {
            r.scorer = std::string(a[i + 1]);
            rq::scorer k;
            if (!rq::scorer_named(r.scorer, k))
            {
                e = "SEARCH_SCORER_NOT_FOUND Scoring function `" + r.scorer + "` not found";
                return false;
            }
            i += 2;
            more = true;
        }
        else if (ftx::ieq(a[i], "YIELD_SCORE_AS") && i + 1 < n)
        {
            r.text_yield = std::string(a[i + 1]);
            i += 2;
            more = true;
        }
    }
    if (i < n && !ftx::ieq(a[i], "VSIM"))
    {
        e = "SEARCH_ARG_UNRECOGNIZED Unknown argument `" + std::string(a[i]) + "` in SEARCH";
        return false;
    }
    if (i >= n)
    {
        e = "SEARCH_SYNTAX VSIM argument is required";
        return false;
    }
    if (i + 1 >= n || a[i + 1].empty() || a[i + 1][0] != '@')
    {
        e = "SEARCH_SYNTAX Missing @ prefix for vector field name";
        return false;
    }
    r.vfield = std::string(a[i + 1].substr(1));
    if (i + 2 >= n || a[i + 2].empty() || a[i + 2][0] != '$')
    {
        e = "SEARCH_SYNTAX Invalid vector argument, expected a parameter name starting with $";
        return false;
    }
    r.vparam = std::string(a[i + 2].substr(1));
    i += 3;
    if (i < n && (ftx::ieq(a[i], "KNN") || ftx::ieq(a[i], "RANGE")))
    {
        r.vrange = ftx::ieq(a[i], "RANGE");
        int64_t c = 0;
        if (i + 1 >= n || !int_of(a[i + 1], c) || c < 0 || c > n - i - 2)
        {
            e = bad_args(r.vrange ? "RANGE" : "KNN");
            return false;
        }
        const int end = i + 2 + static_cast<int>(c);
        for (int k = i + 2; k + 1 < end + 1 && k < end; k += 2)
        {
            const std::string o = ftx::upper(a[k]);
            const std::string_view v = k + 1 < end ? a[k + 1] : std::string_view();
            if (o == "K" && int_of(v, r.knn_k) && r.knn_k > 0)
                continue;
            if (o == "EF_RUNTIME" && int_of(v, r.ef))
                continue;
            if (o == "RADIUS" && dbl_of(v, r.radius))
                continue;
            if (o == "EPSILON" && dbl_of(v, r.epsilon))
                continue;
            if (o == "SHARD_K_RATIO" || o == "RERANK")
                continue;
            if (o == "K" || o == "EF_RUNTIME" || o == "RADIUS" || o == "EPSILON")
                e = bad_args(o);
            else
                e = "SEARCH_ARG_UNRECOGNIZED Unknown argument `" + std::string(a[k]) + "` in " + (r.vrange ? "RANGE" : "KNN");
            return false;
        }
        i = end;
    }
    if (i < n && ftx::ieq(a[i], "FILTER") && i + 1 < n && !ftx::ieq(a[i + 1], "") )
    {
        int64_t c = 0;
        if (int_of(a[i + 1], c) && c >= 1 && c <= n - i - 2)
        {
            r.vfilter = std::string(a[i + 2]);
            i += 2 + static_cast<int>(c);
        }
        else
        {
            r.vfilter = std::string(a[i + 1]);
            i += 2;
        }
    }
    if (i + 1 < n && ftx::ieq(a[i], "YIELD_SCORE_AS"))
    {
        r.vec_yield = std::string(a[i + 1]);
        i += 2;
    }
    // PARAMS anywhere after: the tail's expressions may name them.
    for (int k = i; k + 1 < n; ++k)
        if (ftx::ieq(a[k], "PARAMS"))
        {
            int64_t c = 0;
            if (int_of(a[k + 1], c) && c > 0 && c % 2 == 0 && c <= n - k - 2)
                for (int64_t p = 0; p < c; p += 2)
                    r.params[std::string(a[k + 2 + p])] = std::string(a[k + 3 + p]);
            break;
        }
    r.agg.params = r.params;
    for (; i < n;)
    {
        const std::string w = ftx::upper(a[i]);
        if (w == "COMBINE")
        {
            if (i + 1 >= n)
            {
                e = missing("COMBINE");
                return false;
            }
            const std::string m = ftx::upper(a[i + 1]);
            if (m != "RRF" && m != "LINEAR")
            {
                e = "SEARCH_PARSE_ARGS Unknown COMBINE method `" + std::string(a[i + 1]) + "`";
                return false;
            }
            r.linear = m == "LINEAR";
            int64_t c = 0;
            if (i + 2 >= n || !int_of(a[i + 2], c) || c < 0 || c > n - i - 3)
            {
                e = bad_args(m);
                return false;
            }
            const int end = i + 3 + static_cast<int>(c);
            for (int k = i + 3; k + 1 < end + 1 && k < end; k += 2)
            {
                const std::string o = ftx::upper(a[k]);
                const std::string_view v = k + 1 < end ? a[k + 1] : std::string_view();
                double d = 0;
                int64_t x = 0;
                if (o == "CONSTANT" && dbl_of(v, d))
                    r.constant = d;
                else if (o == "WINDOW" && int_of(v, x) && x > 0)
                    r.window = x;
                else if (o == "ALPHA" && dbl_of(v, d))
                    r.alpha = d;
                else if (o == "BETA" && dbl_of(v, d))
                    r.beta = d;
                else if (o == "YIELD_SCORE_AS" && !v.empty())
                    r.score_yield = std::string(v);
                else if (o == "CONSTANT" || o == "WINDOW" || o == "ALPHA" || o == "BETA")
                {
                    e = bad_args(o);
                    return false;
                }
                else
                {
                    e = "SEARCH_PARSE_ARGS " + std::string(a[k]) + ": Unknown argument";
                    return false;
                }
            }
            i = end;
            if (i + 1 < n && ftx::ieq(a[i], "YIELD_SCORE_AS"))
            {
                r.score_yield = std::string(a[i + 1]);
                i += 2;
            }
        }
        else if (w == "LIMIT")
        {
            if (i + 2 >= n)
            {
                e = "SEARCH_PARSE_ARGS LIMIT requires two arguments";
                return false;
            }
            if (!int_of(a[i + 1], r.off) || !int_of(a[i + 2], r.num) || r.off < 0 || r.num < 0)
            {
                e = "SEARCH_PARSE_ARGS LIMIT needs two numeric arguments";
                return false;
            }
            if (r.num == 0 && r.off > 0)
            {
                e = "SEARCH_LIMIT_OVER The `offset` of the LIMIT must be 0 when `num` is 0";
                return false;
            }
            r.agg.steps.emplace_back();
            r.agg.steps.back().k = rq::agg_step::kind::limit;
            r.agg.steps.back().off = r.off;
            r.agg.steps.back().num = r.num;
            i += 3;
        }
        else if (w == "NOSORT")
            r.nosort = true, ++i;
        else if (w == "EXPLAINSCORE")
            r.explainscore = true, ++i;
        else if (w == "PARAMS")
        {
            int64_t c = 0;
            if (i + 1 >= n || !int_of(a[i + 1], c) || c < 0 || c > n - i - 2)
            {
                e = bad_args("PARAMS");
                return false;
            }
            i += 2 + static_cast<int>(c);
        }
        else if (w == "TIMEOUT" || w == "FORMAT" || w == "DIALECT")
        {
            if (i + 1 >= n)
            {
                e = missing(w);
                return false;
            }
            i += 2;
        }
        else if (w == "SORTBY" && i + 1 < n && !(a[i + 1].size() && std::isdigit(static_cast<unsigned char>(a[i + 1][0]))))
        {
            rq::agg_step s;
            s.k = rq::agg_step::kind::sort;
            rq::sort_key key;
            key.prop = std::string(a[i + 1][0] == '@' ? a[i + 1].substr(1) : a[i + 1]);
            i += 2;
            if (i < n && (ftx::ieq(a[i], "ASC") || ftx::ieq(a[i], "DESC")))
                key.asc = ftx::ieq(a[i++], "ASC");
            s.keys.push_back(std::move(key));
            s.max = -1;
            r.agg.steps.push_back(std::move(s));
        }
        else if (w != "LOAD" && w != "GROUPBY" && w != "APPLY" && w != "FILTER" && w != "SORTBY")
        {
            e = "SEARCH_PARSE_ARGS " + std::string(a[i]) + ": Unknown argument";
            return false;
        }
        else if (!rq::parse_agg_step(a, n, i, r.agg.steps, &r.params, e))
            return false;
    }
    // The combined score's name may not be one the subqueries yield, nor the score's own.
    if (!r.score_yield.empty() &&
        (r.score_yield == r.text_yield || r.score_yield == r.vec_yield || r.score_yield == "__score"))
    {
        e = "SEARCH_FIELD_DUP Could not create score alias, name already exists in query, score alias: " + r.score_yield;
        return false;
    }
    bool grouped = false;
    for (const rq::agg_step& st : r.agg.steps)
    {
        grouped = grouped || st.k == rq::agg_step::kind::group;
        // The combined score's name may not be one LOAD gives.
        if (st.k == rq::agg_step::kind::load && !r.score_yield.empty())
            for (const auto& [ident, as] : st.loads)
                if (as == r.score_yield)
                {
                    e = "SEARCH_FIELD_DUP Could not create score alias, name already exists in query, score alias: " +
                        r.score_yield;
                    return false;
                }
    }
    if (grouped && r.explainscore)
    {
        e = "SEARCH_PARSE_ARGS EXPLAINSCORE is not supported with GROUPBY";
        return false;
    }
    return true;
}

// The request a command makes: FT.PROFILE's own taken off, the rest read as the command it profiles.
bool parse_request(const std::string_view* a, int n, request& r, std::string& e)
{
    std::vector<std::string_view> v(a, a + n);
    if (ftx::ieq(a[0], "FT.PROFILE"))
    {
        r.profile = true;
        if (n < 5)
        {
            e = "ERR wrong number of arguments for 'FT.PROFILE' command";
            return false;
        }
        int i = 2;
        const bool search = ftx::ieq(a[i], "SEARCH");
        if (!search && !ftx::ieq(a[i], "AGGREGATE") && !ftx::ieq(a[i], "HYBRID"))
        {
            e = "SEARCH_PARSE_ARGS No `SEARCH`, `AGGREGATE` or `HYBRID` provided";
            return false;
        }
        const bool hybrid = ftx::ieq(a[i], "HYBRID");
        ++i;
        if (i < n && ftx::ieq(a[i], "LIMITED"))
            r.limited = true, ++i;
        if (i >= n || !ftx::ieq(a[i], "QUERY"))
        {
            e = "SEARCH_PARSE_ARGS The QUERY keyword is expected";
            return false;
        }
        ++i;
        if (i >= n)
        {
            e = "SEARCH_PARSE_ARGS No query string provided";
            return false;
        }
        v.assign({search ? std::string_view("FT.SEARCH") : hybrid ? std::string_view("FT.HYBRID") : std::string_view("FT.AGGREGATE"), a[1]});
        v.insert(v.end(), a + i, a + n);
    }
    r.index = std::string(v[1]);
    const int vn = static_cast<int>(v.size());
    if (ftx::ieq(v[0], "FT.SEARCH"))
        return parse_search(v.data(), vn, r, e);
    if (ftx::ieq(v[0], "FT.HYBRID"))
        return parse_hybrid(v.data(), vn, r, e);
    r.k = request::kind::aggregate;
    if (!rq::parse_aggregate(v.data(), vn, r.agg, e))
        return false;
    r.query = r.agg.query;
    r.dialect = r.agg.dialect;
    r.verbatim = r.agg.verbatim;
    r.nostopwords = r.agg.nostopwords;
    r.inorder = r.agg.inorder;
    r.slop = r.agg.slop;
    r.params = r.agg.params;
    r.language = r.agg.language;
    r.scorer = r.agg.scorer;
    return true;
}

int dialect_of(const request& r)
{
    return r.dialect ? r.dialect : static_cast<int>(ftx::cfg_int("DEFAULT_DIALECT", 1));
}

// A prefix, suffix or infix shorter than MINPREFIX matches nothing, as Redis's does.
void drop_short_affixes(rq::qnode& n, size_t min)
{
    if ((n.k == rq::qnode::kind::prefix || n.k == rq::qnode::kind::suffix || n.k == rq::qnode::kind::infix) &&
        n.text.size() < min)
    {
        n.k = rq::qnode::kind::empty;
        n.kids.clear();
        return;
    }
    for (rq::qnode& k : n.kids)
        drop_short_affixes(k, min);
}

// ─── documents ─────────────────────────────────────────────────────────────

// A schema field's value in a document, as a row reads it: a hash field's text, or what a JSON path names.
// Below dialect 3 a JSON path gives its first match (a string unquoted, a boolean as 1 or 0, null as a null),
// from dialect 3 the JSON array of every match, none where the first match is an empty array.
bool doc_value(const rq::schema& s, const ftx::doc_content& d, const std::string& ident, value& out, bool for_load,
               int dialect)
{
    (void)s;
    if (d.gone)
        return false;
    if (!d.json)
    {
        for (const auto& [k, v] : d.f)
            if (k == ident)
            {
                out = value::string(v);
                return true;
            }
        return false;
    }
    if (d.f.empty())
        return false;
    socketley::json::jnode root;
    std::string why;
    if (!socketley::json::parse(d.f[0].second, root, why))
        return false;
    socketley::json::jpath p;
    if (!p.compile(ident, why))
        return false;
    std::vector<socketley::json::jnode> vs;
    p.values(root, vs);
    if (vs.empty())
        return false;
    if (dialect >= 3)
    {
        if (vs[0].is_array() && vs[0].a().items.empty())
            return false;
        socketley::json::jnode arr = socketley::json::jnode::array();
        for (auto& v : vs)
            arr.a().items.push_back(std::move(v));
        std::string t;
        socketley::json::write(t, arr);
        out = value::string(std::move(t));
        return true;
    }
    const auto& v = vs[0];
    if (v.is_string())
        out = value::string(v.s());
    else if (v.is_null())
        out = value{};
    else if (v.is_bool())
        out = value::string(v.b() ? "1" : "0");
    else if (v.is_number() && !for_load)
        out = value::number(v.num());
    else
    {
        std::string t;
        socketley::json::write(t, v);
        out = value::string(std::move(t));
    }
    return true;
}

// A JSON document's whole text as `$` gives it: from dialect 3 inside an array.
std::string whole_doc(const std::string& text, int dialect)
{
    return dialect >= 3 ? "[" + text + "]" : text;
}

// The identifier a name reads in a document: an attribute's path, else the name itself.
std::string ident_of(const rq::schema& s, const std::string& name)
{
    if (const rq::field_def* f = s.find(name))
        return f->path;
    return name;
}

bool special_field(const rq::schema& s, std::string_view f)
{
    return f == (s.score_field.empty() ? std::string_view("__score") : std::string_view(s.score_field)) ||
           f == (s.language_field.empty() ? std::string_view("__language") : std::string_view(s.language_field)) ||
           f == (s.payload_field.empty() ? std::string_view("__payload") : std::string_view(s.payload_field));
}

// ─── replies ───────────────────────────────────────────────────────────────

void put_value_reply(rw& o, const value& v)
{
    switch (v.k)
    {
        case value::kind::null: o.null(); break;
        case value::kind::num: o.bulk(rq::num_text(v.n)); break;
        case value::kind::str: o.bulk(v.s); break;
        case value::kind::arr:
            o.arr(v.a.size());
            for (const value& x : v.a)
                put_value_reply(o, x);
            break;
        case value::kind::map:
            o.map(v.a.size() / 2);
            for (const value& x : v.a)
                put_value_reply(o, x);
            break;
    }
}

// An explanation tree as EXPLAINSCORE prints it: a node's text, then its children in a list.
void put_explain(rw& o, const value& v)
{
    if (v.k == value::kind::str)
        return o.bulk(v.s);
    if (v.k != value::kind::arr)
        return o.bulk("");
    // A node is its line and the list of its children's nodes.
    o.arr(v.a.size());
    for (const value& x : v.a)
        put_explain(o, x);
}

// The terms a query names, for HIGHLIGHT and SUMMARIZE: words as written and the stems the expander added.
void query_terms(const rq::qnode& q, std::set<std::string>& words, std::set<std::string>& stems)
{
    if (q.k == rq::qnode::kind::term)
    {
        if (!q.text.empty() && q.text[0] == '+')
            stems.insert(q.text.substr(1));
        else if (!q.text.empty() && q.text[0] != '~' && q.text[0] != '<')
            words.insert(q.text);
    }
    if (q.k == rq::qnode::kind::neg)
        return;
    for (const rq::qnode& k : q.kids)
        query_terms(k, words, stems);
}

struct marker
{
    const std::set<std::string>& words;
    const std::set<std::string>& stems;
    const socketley::search::stemmer* st;
    bool hit(const rq::token& t) const
    {
        if (words.count(t.term))
            return true;
        if (st && !stems.empty() && t.term.size() >= 4)
            return stems.count(st->stem(t.term)) != 0;
        return false;
    }
};

std::string highlight_text(std::string_view text, const marker& m, const request& r)
{
    std::vector<rq::token> toks;
    rq::tokenize(text, toks);
    std::string out;
    size_t at = 0;
    for (const rq::token& t : toks)
        if (m.hit(t))
        {
            out.append(text.substr(at, t.start - at));
            out += r.open;
            out.append(text.substr(t.start, t.len));
            out += r.close;
            at = t.start + t.len;
        }
    out.append(text.substr(at));
    return out;
}

std::string summarize_text(std::string_view text, const marker& m, const request& r, bool hl)
{
    const auto sep = [&](size_t i) { return i < text.size() && rq::is_separator(static_cast<unsigned char>(text[i])); };
    std::vector<rq::token> toks;
    rq::tokenize(text, toks);
    std::vector<size_t> hits;
    for (size_t i = 0; i < toks.size(); ++i)
        if (m.hit(toks[i]))
            hits.push_back(i);
    const int64_t len = std::max<int64_t>(r.len, 0);
    if (hits.empty())
    {
        // No term in it: its start, cut after the last separator within 6 bytes a word of each fragment, plus 6.
        const size_t budget = static_cast<size_t>(std::max<int64_t>(r.frags, 0) * 6 * len + 6);
        size_t cut = 0;
        for (size_t i = 0; i < text.size() && i < budget; ++i)
            if (sep(i))
                cut = i + 1;
        if (cut == 0)
            return std::string(text);
        while (cut > 0 && (text[cut - 1] == ' ' || text[cut - 1] == '\t' || text[cut - 1] == '\n' || text[cut - 1] == '\r'))
            --cut;
        return std::string(text.substr(0, cut));
    }
    // Terms at most 8 words apart make one fragment.
    std::vector<std::pair<size_t, size_t>> groups;   // first and last hit, by index into hits
    for (size_t h = 0; h < hits.size(); ++h)
        if (!groups.empty() && hits[h] - hits[groups.back().second] <= 8)
            groups.back().second = h;
        else
            groups.emplace_back(h, h);
    const size_t take = std::min(groups.size(), static_cast<size_t>(std::max<int64_t>(r.frags, 0)));
    std::string out;
    for (size_t g = 0; g < take; ++g)
    {
        const size_t first = hits[groups[g].first], last = hits[groups[g].second];
        const int64_t inner = static_cast<int64_t>(last - first + 1) - static_cast<int64_t>(groups[g].second - groups[g].first + 1);
        // What LEN leaves after the words between the terms, half on each side, at 6 bytes a word.
        const int64_t rest = len - inner;
        const size_t room = rest > 0 ? static_cast<size_t>(rest / 2) * 6 : 0;
        const size_t lo = g > 0 ? toks[hits[groups[g - 1].second]].start + toks[hits[groups[g - 1].second]].len : 0;
        const size_t hi = g + 1 < groups.size() ? toks[hits[groups[g + 1].first]].start : text.size();
        const size_t hs = toks[first].start, he = toks[last].start + toks[last].len;
        size_t from = hs;
        if (room > 0)
        {
            // The bytes before, from just after their first separator.
            const size_t ws = std::max(lo, hs > room ? hs - room : 0);
            size_t i = ws;
            while (i < hs && !sep(i))
                ++i;
            while (i < hs && sep(i))
                ++i;
            from = i < hs ? i : hs;
        }
        size_t to = he;
        // The words after that end within the room and have a separator after them.
        for (size_t j = last + 1; j < toks.size() && room > 0; ++j)
        {
            const size_t e = toks[j].start + toks[j].len;
            if (toks[j].start >= hi || e - he > room || !sep(e))
                break;
            to = e;
        }
        if (to == he && rest > 0 && he < hi && sep(he))
            to = he + 1;
        // The piece, its terms marked when HIGHLIGHT asks.
        size_t at = from;
        for (size_t j = 0; j < toks.size(); ++j)
        {
            const rq::token& t = toks[j];
            if (t.start < from || t.start + t.len > to)
                continue;
            if (hl && m.hit(t))
            {
                out.append(text.substr(at, t.start - at));
                out += r.open;
                out.append(text.substr(t.start, t.len));
                out += r.close;
                at = t.start + t.len;
            }
        }
        out.append(text.substr(at, to - at));
        out += r.sep;
    }
    return out;
}

// ─── cursors ───────────────────────────────────────────────────────────────

struct cursor
{
    std::string index;
    std::vector<rq::agg_row> rows;
    size_t at{0};
    int64_t count{1000};
    int64_t maxidle{300000};
    int64_t last_ms{0};
    bool r3{false};
    bool profile{false};
    // The reads still to come at `count` rows each: how many rows each gives and the total it reports.
    std::vector<rq::agg_output::chunk> chunks;
    size_t next_chunk{0};
};

std::mutex g_cur_mu;
std::map<uint64_t, cursor> g_cursors;

uint64_t cursor_new(cursor c)
{
    static std::mt19937_64 rng(static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::lock_guard<std::mutex> lk(g_cur_mu);
    uint64_t id = 0;
    do
        id = rng() % 2147483647u + 1;
    while (g_cursors.count(id));
    c.last_ms = ftx::now_ms();
    g_cursors.emplace(id, std::move(c));
    return id;
}

void cursors_expire()
{
    const int64_t now = ftx::now_ms();
    std::lock_guard<std::mutex> lk(g_cur_mu);
    for (auto it = g_cursors.begin(); it != g_cursors.end();)
        it = now - it->second.last_ms > it->second.maxidle ? g_cursors.erase(it) : std::next(it);
}

size_t cursors_of(std::string_view index)
{
    std::lock_guard<std::mutex> lk(g_cur_mu);
    size_t n = 0;
    for (const auto& [id, c] : g_cursors)
        n += c.index == index;
    return n;
}

size_t cursors_all()
{
    std::lock_guard<std::mutex> lk(g_cur_mu);
    return g_cursors.size();
}

void put_rows(rw& o, const std::vector<rq::agg_row>& rows, size_t from, size_t to, uint64_t total, bool r3)
{
    if (r3)
    {
        o.map(5);
        o.bulk("attributes");
        o.arr(0);
        o.bulk("format");
        o.bulk("STRING");
        o.bulk("results");
        o.arr(to - from);
        for (size_t i = from; i < to; ++i)
        {
            o.map(2);
            o.bulk("extra_attributes");
            o.map(rows[i].p.size());
            for (const auto& [k, v] : rows[i].p)
            {
                o.bulk(k);
                put_value_reply(o, v);
            }
            o.bulk("values");
            o.arr(0);
        }
        o.bulk("total_results");
        o.integer(static_cast<int64_t>(total));
        o.bulk("warning");
        o.arr(0);
        return;
    }
    o.arr(1 + (to - from));
    o.integer(static_cast<int64_t>(total));
    for (size_t i = from; i < to; ++i)
    {
        o.arr(rows[i].p.size() * 2);
        for (const auto& [k, v] : rows[i].p)
        {
            o.bulk(k);
            put_value_reply(o, v);
        }
    }
}

// ─── the reply of a query's result ─────────────────────────────────────────

using loader_fn = std::function<void(size_t)>;

struct finisher
{
    finisher(const request& rq_, const rq::schema& s_, ftx::result& res_, loader_fn load_, bool r3_)
        : r(rq_), s(s_), res(res_), load(std::move(load_)), r3(r3_)
    {
    }
    const request& r;
    const rq::schema& s;
    ftx::result& res;
    loader_fn load;
    bool r3;
    const socketley::search::stemmer* st{nullptr};
    rq::qnode q;
    bool have_q{false};

    const ftx::doc_content& doc(size_t i)
    {
        if (!res.have[i] && load)
            load(i);
        return res.docs[i];
    }

    std::vector<double> scores;
    std::vector<value> why;

    void score(bool explain)
    {
        rq::scorer k = rq::scorer::bm25std;
        rq::scorer_named(r.scorer.empty() ? ftx::cfg("DEFAULT_SCORER") : r.scorer, k);
        rq::score_all(res.part, k, static_cast<double>(ftx::cfg_int("BM25STD_TANH_FACTOR", 4)), r.payload, explain,
                      scores, why);
    }

    // A hit's value of a sort key: its sort vector's where the field is SORTABLE, else the document's.
    value sort_value(size_t i, const std::string& name)
    {
        const rq::field_def* f = s.find(name);
        const rq::hit& h = res.part.hits[i];
        // The distance a KNN or range query yields.
        if (!f && h.has_dist && name == knn_yield())
            return value::number(h.dist);
        if (f && f->sort_slot >= 0 && static_cast<size_t>(f->sort_slot) < h.sortv.size())
            return h.sortv[static_cast<size_t>(f->sort_slot)];
        value v;
        if (doc_value(s, doc(i), ident_of(s, name), v, false, 2))
        {
            double d = 0;
            if (f && f->type == rq::ftype::numeric && rq::to_num(v, d))
                return value::number(d);
            if (f && f->type == rq::ftype::text)
                return value::string(rq::fold(v.s));
            return v;
        }
        return value{};
    }

    std::string knn_yield() const
    {
        if (!have_q)
            return {};
        if (q.k == rq::qnode::kind::knn)
            return q.yield;
        if (q.k == rq::qnode::kind::vrange && !q.yield.empty())
            return q.yield;
        return {};
    }

    void search(std::string& rb);
    void aggregate(std::string& rb);
    void hybrid(std::string& rb);
};

void finisher::search(std::string& rb)
{
    rw o{rb, r3};
    const size_t n = res.part.hits.size();
    score(r.explainscore);
    std::vector<size_t> order(n);
    for (size_t i = 0; i < n; ++i)
        order[i] = i;
    const auto& hits = res.part.hits;
    const std::string yield = knn_yield();
    const size_t from = std::min<size_t>(n, static_cast<size_t>(r.off));
    const size_t to = std::min<size_t>(n, from + static_cast<size_t>(r.num));
    // Every order here ends on the id and then on the place a hit came in, as a stable sort would keep it, so only the
    // page's end has to be put in place.
    const auto page_end = order.begin() + static_cast<std::ptrdiff_t>(to);
    std::vector<value> sv;
    if (r.has_sort)
    {
        sv.resize(n);
        for (size_t i = 0; i < n; ++i)
            sv[i] = sort_value(i, r.sortby);
        std::partial_sort(order.begin(), page_end, order.end(), [&](size_t a, size_t b) {
            const bool an = sv[a].k == value::kind::null, bn = sv[b].k == value::kind::null;
            if (an != bn)
                return bn;
            if (!an)
            {
                const int d = rq::compare_values(sv[a], sv[b]);
                if (d)
                    return r.sort_asc ? d < 0 : d > 0;
            }
            // Equal values keep the order of their ids in the sort's direction.
            if (hits[a].id != hits[b].id)
                return r.sort_asc ? hits[a].id < hits[b].id : hits[a].id > hits[b].id;
            return a < b;
        });
    }
    else if (dialect_of(r) == 4 && have_q && q.k == rq::qnode::kind::wildcard)
        // Dialect 4 answers `*` in the order of the documents, scored but not ranked.
        std::partial_sort(order.begin(), page_end, order.end(),
                          [&](size_t a, size_t b) { return hits[a].id != hits[b].id ? hits[a].id < hits[b].id : a < b; });
    else
        std::partial_sort(order.begin(), page_end, order.end(), [&](size_t a, size_t b) {
            if (scores[a] != scores[b])
                return scores[a] > scores[b];
            return hits[a].id != hits[b].id ? hits[a].id < hits[b].id : a < b;
        });
    const bool content = !r.nocontent && !(r.has_return && r.returns.empty());
    std::set<std::string> words, stems;
    if (have_q && (r.highlight || r.summarize))
        query_terms(q, words, stems);
    const marker mk{words, stems, st};
    const int dialect = dialect_of(r);
    // A field RETURN names: from dialect 3 a SORTABLE field of a JSON document reads its sort vector.
    const auto ret_value = [&](size_t i, const ftx::doc_content& d, const std::string& id, value& v) {
        const rq::field_def* f = d.json && dialect >= 3 ? s.find(id) : nullptr;
        if (f && f->sort_slot >= 0 && static_cast<size_t>(f->sort_slot) < hits[i].sortv.size() &&
            hits[i].sortv[static_cast<size_t>(f->sort_slot)].k != value::kind::null)
        {
            v = hits[i].sortv[static_cast<size_t>(f->sort_slot)];
            return true;
        }
        return doc_value(s, d, ident_of(s, id), v, true, dialect);
    };
    const auto text_of = [](const value& v) -> std::optional<std::string> {
        if (v.k == value::kind::null)
            return std::nullopt;
        return v.k == value::kind::num ? rq::num_text(v.n) : v.s;
    };
    // The fields of one hit, as the reply lists them: a null where a JSON path names a null.
    const auto fields = [&](size_t i) {
        std::vector<std::pair<std::string, std::optional<std::string>>> out;
        const ftx::doc_content& d = doc(i);
        if (!yield.empty() && hits[i].has_dist)
            out.emplace_back(yield, rq::num_text(hits[i].dist));
        if (r.has_return)
        {
            const size_t front = out.size();
            for (const auto& [id, as] : r.returns)
            {
                value v;
                if (as == yield && !yield.empty())
                    continue;
                if (d.json && id == "$")
                {
                    if (!d.f.empty())
                        out.emplace_back(as, whole_doc(d.f[0].second, dialect));
                    continue;
                }
                if (!ret_value(i, d, id, v))
                    continue;
                // The field SORTBY names comes first.
                if (r.has_sort && id == r.sortby)
                    out.emplace(out.begin() + static_cast<std::ptrdiff_t>(front), as, text_of(v));
                else
                    out.emplace_back(as, text_of(v));
            }
        }
        else if (d.json)
        {
            // A JSON document gives the field SORTBY names, then itself.
            value v;
            if (r.has_sort && s.find(r.sortby) && ret_value(i, d, r.sortby, v))
                out.emplace_back(r.sortby, text_of(v));
            if (!d.f.empty())
                out.emplace_back(d.f[0].first, whole_doc(d.f[0].second, dialect));
        }
        else
        {
            if (r.has_sort)
                for (const auto& [k, v] : d.f)
                    if (k == ident_of(s, r.sortby))
                        out.emplace_back(k, v);
            for (const auto& [k, v] : d.f)
            {
                if (special_field(s, k))
                    continue;
                if (r.has_sort && k == ident_of(s, r.sortby))
                    continue;
                out.emplace_back(k, v);
            }
        }
        // The fields HIGHLIGHT and SUMMARIZE name come first, in the order named.
        if (!r.hs_fields.empty())
        {
            size_t front = yield.empty() ? 0 : 1;
            for (const std::string& nm : r.hs_fields)
                for (size_t j = front; j < out.size(); ++j)
                    if (out[j].first == nm)
                    {
                        std::rotate(out.begin() + static_cast<std::ptrdiff_t>(front), out.begin() + static_cast<std::ptrdiff_t>(j),
                                    out.begin() + static_cast<std::ptrdiff_t>(j) + 1);
                        ++front;
                        break;
                    }
        }
        if (r.highlight || r.summarize)
            for (auto& [k, v] : out)
            {
                const rq::field_def* f = s.find(k);
                if (!f)
                    for (const rq::field_def& x : s.fields)
                        if (x.path == k)
                            f = &x;
                if (!f)
                    continue;
                // SUMMARIZE cuts every field it covers, HIGHLIGHT marks only the TEXT ones.
                const bool hl = r.highlight && f->type == rq::ftype::text &&
                                (r.hl_fields.empty() || std::find(r.hl_fields.begin(), r.hl_fields.end(), k) != r.hl_fields.end());
                const bool sm = r.summarize && (r.sum_fields.empty() || std::find(r.sum_fields.begin(), r.sum_fields.end(), k) != r.sum_fields.end());
                if (!v)
                    continue;
                if (sm)
                    v = summarize_text(*v, mk, r, hl);
                else if (hl)
                    v = highlight_text(*v, mk, r);
            }
        return out;
    };
    const auto sortkey = [&](size_t i) -> std::string {
        if (!r.has_sort)
            return {};
        const value& v = sv[i];
        if (v.k == value::kind::num)
            return "#" + rq::num_text(v.n);
        if (v.k == value::kind::str)
            return "$" + v.s;
        return {};
    };
    if (r3)
    {
        o.map(5);
        o.bulk("attributes");
        o.arr(0);
        o.bulk("format");
        o.bulk("STRING");
        o.bulk("results");
        o.arr(to - from);
        for (size_t p = from; p < to; ++p)
        {
            const size_t i = order[p];
            const bool sc = r.withscores || r.explainscore;
            const size_t pairs = 2 + sc + r.withpayloads + r.withsortkeys + (content ? 1 : 0);
            o.map(pairs);
            o.bulk("id");
            o.bulk(hits[i].key);
            if (sc)
            {
                o.bulk("score");
                if (r.explainscore)
                {
                    o.arr(2);
                    o.dbl(scores[i]);
                    put_explain(o, why[i]);
                }
                else
                    o.dbl(scores[i]);
            }
            if (r.withpayloads)
            {
                o.bulk("payload");
                if (hits[i].payload)
                    o.bulk(*hits[i].payload);
                else
                    o.null();
            }
            if (r.withsortkeys)
            {
                o.bulk("sortkey");
                const std::string k = sortkey(i);
                if (k.empty())
                    o.null();
                else
                    o.bulk(k);
            }
            if (content)
            {
                const auto f = fields(i);
                o.bulk("extra_attributes");
                o.map(f.size());
                for (const auto& [k, v] : f)
                {
                    o.bulk(k);
                    v ? o.bulk(*v) : o.null();
                }
            }
            o.bulk("values");
            o.arr(0);
        }
        o.bulk("total_results");
        o.integer(static_cast<int64_t>(res.total ? res.total : n));
        o.bulk("warning");
        o.arr(0);
        return;
    }
    const size_t per = 1 + (r.withscores || r.explainscore) + r.withpayloads + r.withsortkeys + (content ? 1 : 0);
    o.arr(1 + (to - from) * per);
    o.integer(static_cast<int64_t>(res.total ? res.total : n));
    for (size_t p = from; p < to; ++p)
    {
        const size_t i = order[p];
        o.bulk(hits[i].key);
        if (r.withscores || r.explainscore)
        {
            if (r.explainscore)
            {
                o.arr(2);
                o.bulk(shortest(scores[i]));
                put_explain(o, why[i]);
            }
            else
                o.bulk(shortest(scores[i]));
        }
        if (r.withpayloads)
        {
            if (hits[i].payload)
                o.bulk(*hits[i].payload);
            else
                o.null();
        }
        if (r.withsortkeys)
        {
            const std::string k = sortkey(i);
            if (k.empty())
                o.null();
            else
                o.bulk(k);
        }
        if (content)
        {
            const auto f = fields(i);
            o.arr(f.size() * 2);
            for (const auto& [k, v] : f)
            {
                o.bulk(k);
                v ? o.bulk(*v) : o.null();
            }
        }
    }
}

// The pipeline's input over a result's hits in id order.
struct rows_in
{
    finisher& fn;
    std::vector<size_t> order;
    rq::agg_input in;
    std::vector<double> scores;
    explicit rows_in(finisher& f, bool with_scores) : fn(f)
    {
        const auto& hits = fn.res.part.hits;
        order.resize(hits.size());
        for (size_t i = 0; i < hits.size(); ++i)
            order[i] = i;
        std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return hits[a].id < hits[b].id; });
        if (with_scores)
            fn.score(false);
        in.n = hits.size();
        const rq::schema& s = fn.s;
        in.known = [&s, this](const std::string& p) {
            if (s.find(p))
                return true;
            const std::string y = fn.knn_yield();
            return !y.empty() && p == y;
        };
        // An expression reads a field before any LOAD only from its sort vector.
        in.expr_known = [&s, this](const std::string& p) {
            if (const rq::field_def* f = s.find(p))
                return f->sort_slot >= 0;
            const std::string y = fn.knn_yield();
            return !y.empty() && p == y;
        };
        in.field = [this](size_t i, const std::string& p, value& out) {
            const size_t h = order[i];
            const rq::field_def* f = fn.s.find(p);
            if (!f)
                return false;
            const rq::hit& hit = fn.res.part.hits[h];
            if (f->sort_slot >= 0 && static_cast<size_t>(f->sort_slot) < hit.sortv.size() &&
                hit.sortv[static_cast<size_t>(f->sort_slot)].k != value::kind::null)
            {
                out = hit.sortv[static_cast<size_t>(f->sort_slot)];
                return true;
            }
            return doc_value(fn.s, fn.doc(h), f->path, out, false, dialect_of(fn.r));
        };
        in.load = [this](size_t i, const std::string& ident, value& out) {
            const size_t h = order[i];
            if (ident == "__key")
            {
                out = value::string(fn.res.part.hits[h].key);
                return true;
            }
            if (fn.res.part.hits[h].has_dist && ident == fn.knn_yield())
            {
                out = value::number(fn.res.part.hits[h].dist);
                return true;
            }
            const ftx::doc_content& d = fn.doc(h);
            const int dialect = dialect_of(fn.r);
            if (d.json && ident == "$")
            {
                if (d.f.empty())
                    return false;
                out = value::string(whole_doc(d.f[0].second, dialect));
                return true;
            }
            // From dialect 3 a SORTABLE field of a JSON document loads from its sort vector.
            const rq::field_def* f = d.json && dialect >= 3 ? fn.s.find(ident) : nullptr;
            const rq::hit& hit = fn.res.part.hits[h];
            if (f && f->sort_slot >= 0 && static_cast<size_t>(f->sort_slot) < hit.sortv.size() &&
                hit.sortv[static_cast<size_t>(f->sort_slot)].k != value::kind::null)
            {
                out = hit.sortv[static_cast<size_t>(f->sort_slot)];
                return true;
            }
            return doc_value(fn.s, d, ident_of(fn.s, ident), out, true, dialect);
        };
        // A SORTABLE number, or a SORTABLE field kept as written (UNF), loads from the sort vector.
        in.from_doc = [&s](const std::string& ident) {
            const rq::field_def* f = s.on == rq::on_type::hash ? s.find(ident) : nullptr;
            return !f || f->sort_slot < 0 || (f->type != rq::ftype::numeric && !f->unf);
        };
        in.load_all = [this](size_t i, std::vector<std::pair<std::string, value>>& out) {
            const ftx::doc_content& d = fn.doc(order[i]);
            for (const auto& [k, v] : d.f)
                out.emplace_back(k, value::string(d.json ? whole_doc(v, dialect_of(fn.r)) : v));
        };
        in.score = [this](size_t i) { return fn.scores.empty() ? 0.0 : fn.scores[order[i]]; };
        in.seed = [this](size_t i, rq::agg_row& row) {
            const rq::hit& h = fn.res.part.hits[order[i]];
            const std::string y = fn.knn_yield();
            if (h.has_dist && !y.empty())
                row.set(y, value::number(h.dist));
        };
        in.matched = [this](size_t i, size_t max) {
            value v;
            v.k = value::kind::arr;
            std::vector<uint32_t> ts;
            const rq::hit& h = fn.res.part.hits[order[i]];
            rq::collect_terms(fn.res.part, h.root, ts);
            std::set<std::string> seen;
            for (const uint32_t t : ts)
            {
                const std::string& term = fn.res.part.terms[fn.res.part.nodes[t].term];
                if (term.empty() || term[0] == '+' || term[0] == '~' || term[0] == '<' || term[0] == '\x01')
                    continue;
                if (seen.insert(term).second && v.a.size() < max)
                    v.a.push_back(value::string(term));
            }
            return v;
        };
    }
};

void finisher::aggregate(std::string& rb)
{
    rw o{rb, r3};
    bool wants_scores = r.agg.addscores;
    for (const rq::agg_step& st : r.agg.steps)
        for (const rq::sort_key& k : st.keys)
            wants_scores = wants_scores || k.prop == "__score";
    rows_in ri(*this, wants_scores);
    rq::agg_output out;
    std::string e;
    if (!rq::run_aggregate(r.agg, ri.in, out, e))
        return err(rb, e);
    if (!r.agg.withcursor)
        return put_rows(o, out.rows, 0, out.rows.size(), out.total, r3);
    cursor c;
    c.index = r.index;
    c.count = r.agg.cursor_count > 0 ? r.agg.cursor_count : 1000;
    c.maxidle = r.agg.maxidle > 0 ? std::min<int64_t>(r.agg.maxidle, ftx::cfg_int("CURSOR_MAX_IDLE", 300000))
                                  : ftx::cfg_int("CURSOR_MAX_IDLE", 300000);
    c.r3 = r3;
    // LIMIT 0 0 reads no rows: its one read gives the count and ends.
    if (out.chunks.empty())
        out.chunks.push_back({0, out.total, {}});
    const rq::agg_output::chunk first = out.chunks.front();
    o.arr(2);
    put_rows(o, out.rows, 0, first.rows, first.total, r3);
    if (out.chunks.size() == 1)
        return o.integer(0);
    c.chunks.assign(out.chunks.begin() + 1, out.chunks.end());
    c.rows = std::move(out.rows);
    c.at = first.rows;
    o.integer(static_cast<int64_t>(cursor_new(std::move(c))));
}

void finisher::hybrid(std::string& rb)
{
    // The text query's hits ranked by score, the vector's by distance, each list cut at its window.
    rw o{rb, r3};
    // A hit's tree is the union of its text and vector branches: the text branch alone is what the scorer explains.
    const auto& nodes = res.part.nodes;
    const std::function<bool(uint32_t)> has_metric = [&](uint32_t nd) {
        const rq::rnode& n = nodes[nd];
        if (n.k == rq::rnode::kind::metric)
            return true;
        for (uint32_t k = 0; k < n.nkids; ++k)
            if (has_metric(res.part.kids[n.kid0 + k]))
                return true;
        return false;
    };
    for (rq::hit& h : res.part.hits)
    {
        const rq::rnode& n = nodes[h.root];
        if (n.k == rq::rnode::kind::uni && n.nkids >= 1 && n.nkids <= 2 &&
            (n.nkids == 1 || has_metric(res.part.kids[n.kid0 + 1])))
            h.root = res.part.kids[n.kid0];
    }
    score(r.explainscore);
    const auto& hits = res.part.hits;
    std::vector<size_t> text, vec;
    for (size_t i = 0; i < hits.size(); ++i)
    {
        if (hits[i].slop != 0)
            text.push_back(i);
        if (hits[i].has_dist)
            vec.push_back(i);
    }
    std::stable_sort(text.begin(), text.end(), [&](size_t a, size_t b) {
        if (scores[a] != scores[b])
            return scores[a] > scores[b];
        return hits[a].id < hits[b].id;
    });
    std::stable_sort(vec.begin(), vec.end(), [&](size_t a, size_t b) {
        if (hits[a].dist != hits[b].dist)
            return hits[a].dist < hits[b].dist;
        return hits[a].id < hits[b].id;
    });
    if (text.size() > static_cast<size_t>(r.window))
        text.resize(static_cast<size_t>(r.window));
    if (!r.vrange && vec.size() > static_cast<size_t>(r.knn_k))
        vec.resize(static_cast<size_t>(r.knn_k));
    if (vec.size() > static_cast<size_t>(r.window))
        vec.resize(static_cast<size_t>(r.window));
    std::map<size_t, double> fused, vscore;
    std::map<size_t, size_t> trank, vrank;
    for (size_t k = 0; k < text.size(); ++k)
        trank[text[k]] = k + 1;
    for (size_t k = 0; k < vec.size(); ++k)
        vrank[vec[k]] = k + 1;
    std::set<size_t> in_text(text.begin(), text.end());
    std::vector<size_t> seen;
    const auto add = [&](size_t i, double v) {
        if (!fused.count(i))
            seen.push_back(i);
        fused[i] += v;
    };
    for (size_t k = 0; k < text.size(); ++k)
        add(text[k], r.linear ? r.alpha * scores[text[k]] : 1.0 / (r.constant + static_cast<double>(k + 1)));
    for (size_t k = 0; k < vec.size(); ++k)
    {
        const double d = hits[vec[k]].dist;
        vscore[vec[k]] = 1.0 / (1.0 + d);
        add(vec[k], r.linear ? r.beta * vscore[vec[k]] : 1.0 / (r.constant + static_cast<double>(k + 1)));
    }
    std::vector<size_t> order = seen;
    if (!r.nosort)
        std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            if (fused[a] != fused[b])
                return fused[a] > fused[b];
            return hits[a].id < hits[b].id;
        });
    // The fused list as the pipeline's rows: the key and the score, unless a LOAD names what to give.
    std::vector<rq::agg_row> rows;
    rq::agg_input in;
    in.n = order.size();
    const auto yielded = [this](const std::string& p) {
        return p == "__key" || p == "__score" || (!r.text_yield.empty() && p == r.text_yield) ||
               (!r.vec_yield.empty() && p == r.vec_yield) || (!r.score_yield.empty() && p == r.score_yield);
    };
    in.known = [this, yielded](const std::string& p) { return s.find(p) != nullptr || yielded(p); };
    // An expression reads a field only once LOAD gave it; GROUPBY and SORTBY read it themselves.
    in.expr_known = yielded;
    in.id = [&](size_t i) { return hits[order[i]].id; };
    in.field = [&](size_t i, const std::string& p, value& out) {
        const rq::field_def* f = s.find(p);
        return f && doc_value(s, doc(order[i]), f->path, out, false, dialect_of(r));
    };
    in.load = [&](size_t i, const std::string& ident, value& out) {
        if (ident == "__key")
        {
            out = value::string(hits[order[i]].key);
            return true;
        }
        if (ident == "__score")
        {
            out = value::number(fused[order[i]]);
            return true;
        }
        if (!r.text_yield.empty() && ident == r.text_yield)
        {
            if (!in_text.count(order[i]))
                return false;
            out = value::number(scores[order[i]]);
            return true;
        }
        if (!r.vec_yield.empty() && ident == r.vec_yield)
        {
            if (!vscore.count(order[i]))
                return false;
            out = value::number(vscore[order[i]]);
            return true;
        }
        return doc_value(s, doc(order[i]), ident_of(s, ident), out, true, dialect_of(r));
    };
    in.load_all = [&](size_t i, std::vector<std::pair<std::string, value>>& out) {
        for (const auto& [k, v] : doc(order[i]).f)
            out.emplace_back(k, value::string(v));
    };
    bool loads = false;
    for (const rq::agg_step& st : r.agg.steps)
        loads = loads || st.k == rq::agg_step::kind::load;
    // A row: the text score under its name where the text matched, the key and the fused score unless LOAD names
    // what to give, then the vector score and the fused one under theirs.
    in.seed = [&](size_t i, rq::agg_row& row) {
        const size_t h = order[i];
        if (!r.text_yield.empty() && in_text.count(h))
            row.set(r.text_yield, value::number(scores[h]));
        if (!loads)
        {
            row.set("__key", value::string(hits[h].key));
            if (r.score_yield.empty())
                row.set("__score", value::number(fused[h]));
        }
        if (!r.vec_yield.empty() && vscore.count(h))
            row.set(r.vec_yield, value::number(vscore[h]));
        if (!r.score_yield.empty())
            row.set(r.score_yield, value::number(fused[h]));
    };
    // The steps run over every row, SORTBY before the page wherever LIMIT stands; the page is cut after.
    rq::agg_request& ar = const_cast<request&>(r).agg;
    std::vector<rq::agg_step> limits;
    std::vector<size_t> limit_at;
    for (size_t k = 0; k < ar.steps.size(); ++k)
        if (ar.steps[k].k == rq::agg_step::kind::limit)
            limit_at.push_back(k);
    int64_t off = 0, num = 10;
    for (size_t k = limit_at.size(); k-- > 0;)
    {
        limits.insert(limits.begin(), std::move(ar.steps[limit_at[k]]));
        ar.steps.erase(ar.steps.begin() + static_cast<std::ptrdiff_t>(limit_at[k]));
    }
    if (!limits.empty())
        off = limits.back().off, num = limits.back().num;
    // The indices of the sorts as they stand without the limits.
    std::vector<size_t> sorts;
    for (size_t k = 0; k < ar.steps.size(); ++k)
        if (ar.steps[k].k == rq::agg_step::kind::sort && ar.steps[k].max < 0)
        {
            ar.steps[k].max = static_cast<int64_t>(std::max<size_t>(order.size(), 1));
            sorts.push_back(k);
        }
    rq::agg_output out;
    std::string e;
    const bool ok = rq::run_aggregate(ar, in, out, e);
    for (const size_t k : sorts)
        ar.steps[k].max = -1;
    for (size_t k = 0; k < limit_at.size(); ++k)
        ar.steps.insert(ar.steps.begin() + static_cast<std::ptrdiff_t>(limit_at[k]), std::move(limits[k]));
    if (!ok)
        return err(rb, e);
    const size_t total = out.rows.size();
    const size_t from = std::min(total, static_cast<size_t>(off));
    const size_t to = std::min(total, from + static_cast<size_t>(num));
    // The yielded scores close the row, after what LOAD gave.
    const auto tail = [&](const std::string& k) { return !k.empty() && (k == r.vec_yield || k == r.score_yield); };
    const auto line = [](const char* fmt, auto... xs) {
        char b[256];
        std::snprintf(b, sizeof b, fmt, xs...);
        return value::string(b);
    };
    const auto node = [](value head, std::vector<value> kids) {
        value v, k;
        v.k = k.k = value::kind::arr;
        k.a = std::move(kids);
        v.a.push_back(std::move(head));
        v.a.push_back(std::move(k));
        return v;
    };
    // EXPLAINSCORE's account of one fused score, in Redis's words.
    const auto explain = [&](size_t h) {
        const bool lin = r.linear;
        const bool tm = trank.count(h), vm = vrank.count(h);
        const double ts = tm ? scores[h] : 0, vs = vm ? vscore[h] : 0;
        std::string tpart, vpart;
        char b[128];
        if (!tm)
            tpart = "0 [text: no match]";
        else if (lin)
            std::snprintf(b, sizeof b, "%.4f * %.4f", r.alpha, ts), tpart = b;
        else
            std::snprintf(b, sizeof b, "1 / (constant %.2f + rank %zu)", r.constant, trank[h]), tpart = b;
        if (!vm)
            vpart = "0 [vector: no match]";
        else if (lin)
            std::snprintf(b, sizeof b, "%.4f * %.4f", r.beta, vs), vpart = b;
        else
            std::snprintf(b, sizeof b, "1 / (constant %.2f + rank %zu)", r.constant, vrank[h]), vpart = b;
        std::snprintf(b, sizeof b, "%.17g", fused[h]);
        const value final_line = value::string("final score: " + tpart + " + " + vpart + " = " + b);
        const value hyb = lin ? line("Hybrid score (LINEAR: alpha=%.4f, beta=%.4f, window=%lld)", r.alpha, r.beta,
                                     static_cast<long long>(r.window))
                              : line("Hybrid score (RRF: window=%lld, constant=%.2f)", static_cast<long long>(r.window),
                                     r.constant);
        value tv;
        if (!tm)
            tv = value::string(lin ? "text contribution = <no match>" : "text rank = <no match>");
        else
        {
            std::string name = ftx::upper(r.scorer.empty() ? ftx::cfg("DEFAULT_SCORER") : r.scorer);
            std::vector<value> sk;
            if (lin)
                sk.push_back(line("normalized text score = %.4f", ts));
            sk.push_back(h < why.size() ? why[h] : value::string(""));
            value scorer = node(value::string("Text scorer: " + name), std::move(sk));
            tv = lin ? node(line("text contribution = %.4f * %.4f = %.4f", r.alpha, ts, r.alpha * ts), {std::move(scorer)})
                     : node(line("text rank = %zu", trank[h]), {std::move(scorer)});
        }
        std::vector<value> vk;
        if (r.vrange)
            vk.push_back(value::string(std::string("matched within radius = ") + (vm ? "true" : "false")));
        if (!vm)
            vk.push_back(value::string(lin ? "vector contribution = <no match>" : "vector rank = <no match>"));
        else if (lin)
        {
            vk.push_back(line("vector contribution = %.4f * %.4f = %.4f", r.beta, vs, r.beta * vs));
            vk.push_back(line("normalized vector score = %.4f", vs));
        }
        else
            vk.push_back(line("vector rank = %zu", vrank[h]));
        value vv = node(r.vrange ? line("vector branch (RANGE: radius=%.4f)", r.radius) : value::string("vector branch (KNN)"),
                        std::move(vk));
        value both;
        both.k = value::kind::arr;
        both.a.push_back(std::move(tv));
        both.a.push_back(std::move(vv));
        value hv;
        hv.k = value::kind::arr;
        hv.a.push_back(hyb);
        hv.a.push_back(std::move(both));
        return node(final_line, {std::move(hv)});
    };
    o.map(4);
    o.bulk("total_results");
    o.integer(static_cast<int64_t>(total));
    o.bulk("results");
    o.arr(to - from);
    for (size_t ri = from; ri < to; ++ri)
    {
        const rq::agg_row& row = out.rows[ri];
        const bool ex = r.explainscore && row.hit >= 0;
        o.map(row.p.size() + (ex ? 1 : 0));
        if (ex)
        {
            const size_t h = order[static_cast<size_t>(row.hit)];
            o.bulk("score");
            o.arr(2);
            o.dbl(fused[h]);
            put_explain(o, explain(h));
        }
        for (int pass = 0; pass < 3; ++pass)
            for (const auto& [k, v] : row.p)
                if ((pass == 0 && !tail(k)) || (pass == 1 && k == r.vec_yield && !k.empty()) ||
                    (pass == 2 && k == r.score_yield && !k.empty() && k != r.vec_yield))
                {
                    o.bulk(k);
                    put_value_reply(o, v);
                }
    }
    o.bulk("warnings");
    o.arr(0);
    o.bulk("execution_time");
    if (r3)
        o.dbl(0.1);
    else
        o.bulk("0.1");
}

// FT.PROFILE's profile of one shard, around the reply it wraps.
void put_profile(rw& o, const request& r, const rq::qnode* q, size_t hits, bool r3)
{
    const auto timing = [&](std::string_view k) {
        o.bulk(k);
        if (r3)
            o.dbl(0);
        else
            o.bulk("0");
    };
    std::function<void(const rq::qnode&)> iter = [&](const rq::qnode& n) {
        std::string type = "TEXT";
        std::vector<const rq::qnode*> kids;
        switch (n.k)
        {
            case rq::qnode::kind::uni: type = "UNION"; break;
            case rq::qnode::kind::inter: type = "INTERSECT"; break;
            case rq::qnode::kind::wildcard: type = "WILDCARD"; break;
            case rq::qnode::kind::neg: type = "NOT"; break;
            case rq::qnode::kind::opt: type = "OPTIONAL"; break;
            case rq::qnode::kind::numeric: type = "NUMERIC"; break;
            case rq::qnode::kind::tag: type = "TAG"; break;
            case rq::qnode::kind::geo: type = "GEO"; break;
            case rq::qnode::kind::knn:
            case rq::qnode::kind::vrange: type = "VECTOR"; break;
            case rq::qnode::kind::empty: type = "EMPTY"; break;
            default: break;
        }
        if (n.k == rq::qnode::kind::uni || n.k == rq::qnode::kind::inter || n.k == rq::qnode::kind::neg ||
            n.k == rq::qnode::kind::opt)
            for (const rq::qnode& k : n.kids)
                kids.push_back(&k);
        const bool term = n.k == rq::qnode::kind::term;
        const size_t pairs = 4 + (term ? 1 : 0) + (kids.empty() ? 0 : 2) + (n.k == rq::qnode::kind::uni || n.k == rq::qnode::kind::inter ? 1 : 0);
        o.map(pairs);
        o.bulk("Type");
        o.bulk(type);
        if (n.k == rq::qnode::kind::uni || n.k == rq::qnode::kind::inter)
        {
            o.bulk("Query type");
            o.bulk(type);
        }
        if (term)
        {
            o.bulk("Term");
            o.bulk(n.text);
        }
        timing("Time");
        o.bulk("Number of reading operations");
        o.integer(static_cast<int64_t>(hits));
        if (!kids.empty())
        {
            o.bulk("Child iterators");
            o.arr(kids.size());
            for (const rq::qnode* k : kids)
                iter(*k);
        }
        o.bulk("Estimated number of matches");
        o.integer(static_cast<int64_t>(hits));
        if (!kids.empty())
        {
            o.bulk("Number of reading operations");
            o.integer(static_cast<int64_t>(hits));
        }
    };
    o.map(2);
    o.bulk("Shards");
    o.arr(1);
    o.map(8);
    timing("Total profile time");
    timing("Parsing time");
    timing("Workers queue time");
    timing("Pipeline creation time");
    timing("Total GIL time");
    o.bulk("Warning");
    o.arr(1);
    o.bulk("None");
    o.bulk("Iterators profile");
    if (q)
        iter(*q);
    else
        o.map(0);
    o.bulk("Result processors profile");
    const bool search = r.k == request::kind::search;
    o.arr(search ? 4 : 2);
    const char* names[] = {"Index", "Scorer", "Sorter", "Threadsafe-Loader"};
    for (int i = 0; i < 4; ++i)
    {
        if (!search && (i == 1 || i == 2))
            continue;
        const bool loader = i == 3;
        o.map(loader ? 4 : 3);
        o.bulk("Type");
        o.bulk(names[i]);
        if (loader)
            timing("GIL-Time");
        timing("Time");
        o.bulk("Results processed");
        o.integer(static_cast<int64_t>(hits));
    }
    o.bulk("Coordinator");
    if (r3)
        o.map(0);
    else
        o.arr(0);
}

// The reply of a query from its (merged) result.
void finish(request& r, const rq::schema& s, ftx::result& res, loader_fn load, bool r3, std::string& rb)
{
    finisher f(r, s, res, std::move(load), r3);
    f.st = nullptr;
    static thread_local std::map<std::string, std::unique_ptr<socketley::search::stemmer>> stemmers;
    const std::string lang = r.language.empty() ? s.language : r.language;
    if (const char* sn = socketley::search::stemmer::snowball_name(lang))
    {
        auto& p = stemmers[sn];
        if (!p)
            p = std::make_unique<socketley::search::stemmer>(sn);
        f.st = p.get();
    }
    rq::parse_options po;
    po.dialect = dialect_of(r);
    po.verbatim = r.verbatim;
    po.nostopwords = r.nostopwords;
    po.params = &r.params;
    po.stem = f.st;
    std::string e;
    if (r.k != request::kind::hybrid && rq::parse_query(r.query, s, po, f.q, e))
        f.have_q = true;
    // Every shard gave its K nearest: the K nearest of them all stay.
    if (f.have_q && f.q.k == rq::qnode::kind::knn && res.part.hits.size() > f.q.knn_k)
    {
        auto& hits = res.part.hits;
        std::vector<size_t> keep(hits.size());
        for (size_t i = 0; i < keep.size(); ++i)
            keep[i] = i;
        std::stable_sort(keep.begin(), keep.end(), [&](size_t a, size_t b) {
            if (hits[a].dist != hits[b].dist)
                return hits[a].dist < hits[b].dist;
            return hits[a].id < hits[b].id;
        });
        keep.resize(f.q.knn_k);
        std::sort(keep.begin(), keep.end());
        for (size_t j = 0; j < keep.size(); ++j)
        {
            if (keep[j] == j)
                continue;
            hits[j] = std::move(hits[keep[j]]);
            if (keep[j] < res.docs.size())
                res.docs[j] = std::move(res.docs[keep[j]]);
            if (keep[j] < res.have.size())
                res.have[j] = res.have[keep[j]];
        }
        hits.resize(keep.size());
        res.docs.resize(std::min(res.docs.size(), keep.size()));
        res.have.resize(std::min(res.have.size(), keep.size()));
    }
    std::string body;
    std::string& to = r.profile ? body : rb;
    switch (r.k)
    {
        case request::kind::search: f.search(to); break;
        case request::kind::aggregate: f.aggregate(to); break;
        case request::kind::hybrid: f.hybrid(to); break;
    }
    if (!r.profile)
        return;
    if (!body.empty() && body[0] == '-')
    {
        rb += body;
        return;
    }
    rw o{rb, r3};
    if (r3)
    {
        o.map(2);
        o.bulk("Results");
        rb += body;
        o.bulk("Profile");
    }
    else
    {
        o.arr(2);
        rb += body;
    }
    put_profile(o, r, f.have_q ? &f.q : nullptr, res.part.hits.size(), r3);
}

}   // namespace

// ─── one shard's part ──────────────────────────────────────────────────────

namespace
{

// A document's content read from the store.
void read_doc(cache_store& st, const rq::schema& s, const std::string& key, ftx::doc_content& d)
{
    d = ftx::doc_content{};
    if (s.on == rq::on_type::hash)
    {
        const hash_inner* h = st.hash_ptr(key);
        if (!h)
        {
            d.gone = true;
            return;
        }
        for (const auto& [k, v] : *h)
            d.f.emplace_back(std::string(k), std::string(v));
        for (const rq::field_def& fd : s.fields)
        {
            std::vector<socketley::json::jnode> vs;
            if (!ftx::hash_path(st, key, fd.path, vs) || vs.empty())
                continue;
            std::string t;
            if (vs[0].is_string())
                t = vs[0].s();
            else
                socketley::json::write(t, vs[0]);
            d.f.emplace_back(fd.path, std::move(t));
        }
        return;
    }
    bool wrong = false;
    const ext_object* o = st.ext_get(key, ext_kind::json, wrong);
    const socketley::json::jnode* root = o ? cache_json_document(o) : nullptr;
    if (!root)
    {
        d.gone = true;
        return;
    }
    d.json = true;
    std::string t;
    socketley::json::write(t, *root);
    d.f.emplace_back("$", std::move(t));
}

void put_part(std::string& o, const request& r, const std::vector<std::string>& args, const std::string& name,
              const std::vector<std::string>& def, const ftx::result& res)
{
    (void)r;
    put_list(o, args);
    put_s(o, name);
    put_list(o, def);
    rq::put_partial(o, res.part);
    put_u(o, res.docs.size());
    for (size_t i = 0; i < res.docs.size(); ++i)
    {
        const ftx::doc_content& d = res.docs[i];
        o += static_cast<char>(!res.have[i] ? 0 : d.gone ? 3 : d.json ? 2 : 1);
        put_u(o, d.f.size());
        for (const auto& [k, v] : d.f)
        {
            put_s(o, k);
            put_s(o, v);
        }
    }
}

bool get_part(std::string_view& in, std::vector<std::string>& args, std::string& name, std::vector<std::string>& def,
              ftx::result& res)
{
    if (!get_list(in, args) || !get_s(in, name) || !get_list(in, def) || !rq::get_partial(in, res.part))
        return false;
    uint64_t n = 0;
    if (!get_u(in, n) || n != res.part.hits.size())
        return false;
    res.docs.resize(n);
    res.have.assign(n, 1);
    for (uint64_t i = 0; i < n; ++i)
    {
        if (in.empty())
            return false;
        const char k = in[0];
        in.remove_prefix(1);
        ftx::doc_content& d = res.docs[i];
        d.gone = k == 3;
        d.json = k == 2;
        uint64_t c = 0;
        if (!get_u(in, c) || c > in.size())
            return false;
        d.f.resize(c);
        for (auto& [a, b] : d.f)
            if (!get_s(in, a) || !get_s(in, b))
                return false;
    }
    return true;
}

}   // namespace

void cache_ft::query(const std::string_view* args, int argc, std::string& rb, bool r3, bool gathered, gather_round round,
                     std::string_view global)
{
    const std::string cmd = ftx::lower(args[0]);
    rw o{rb, r3};
    const auto arity = [&] {
        resp::encode_error_code_into(rb, "ERR wrong number of arguments for '" + ftx::upper(args[0]) + "' command");
    };
    cursors_expire();
    if (cmd == "ft.cursor")
    {
        if (argc < 2)
            return arity();
        const std::string sub = ftx::upper(args[1]);
        if (sub == "GC")
        {
            if (argc < 3)
                return resp::encode_error_code_into(rb, "ERR wrong number of arguments for 'FT.CURSOR|GC' command");
            cursors_expire();
            return o.integer(0);
        }
        if (sub != "READ" && sub != "DEL")
            return err(rb, "ERR unknown subcommand '" + std::string(args[1]) + "'. Try FT.CURSOR HELP.");
        if (argc < 4)
            return resp::encode_error_code_into(rb, "ERR wrong number of arguments for 'FT.CURSOR|" + sub + "' command");
        if (!find(args[2]))
            return err(rb, ftx::not_found(args[2]));
        int64_t id = 0;
        if (!int_of(args[3], id))
            return err(rb, "SEARCH_PARSE_ARGS Bad cursor ID");
        int64_t count = -1;
        if (argc >= 6 && ftx::ieq(args[4], "COUNT") && !int_of(args[5], count))
            return err(rb, bad_args("COUNT"));
        std::unique_lock<std::mutex> lk(g_cur_mu);
        const auto it = g_cursors.find(static_cast<uint64_t>(id));
        if (it == g_cursors.end() || it->second.index != std::string(args[2]))
        {
            if (sub == "DEL")
                return err(rb, "Cursor does not exist");
            return err(rb, "Cursor not found, id: " + std::to_string(id));
        }
        if (sub == "DEL")
        {
            g_cursors.erase(it);
            return resp::encode_ok_into(rb);
        }
        cursor& c = it->second;
        c.last_ms = ftx::now_ms();
        const size_t want = static_cast<size_t>(count > 0 ? count : c.count);
        // A read of the cursor's own size gives what the pipeline gave then; another size cuts the rows anew.
        size_t to = std::min(c.rows.size(), c.at + want);
        uint64_t total = to - c.at;
        bool done = to - c.at < want;
        if (want == static_cast<size_t>(c.count) && c.next_chunk < c.chunks.size())
        {
            const rq::agg_output::chunk ch = c.chunks[c.next_chunk++];
            if (!ch.err.empty())
            {
                g_cursors.erase(it);
                return err(rb, ch.err);
            }
            to = std::min(c.rows.size(), c.at + ch.rows);
            total = ch.total;
            done = c.next_chunk >= c.chunks.size();
        }
        else
            c.next_chunk = c.chunks.size();
        o.arr(2);
        put_rows(o, c.rows, c.at, to, total, r3);
        c.at = to;
        if (done)
        {
            g_cursors.erase(it);
            return o.integer(0);
        }
        return o.integer(id);
    }
    if (argc < 2)
        return arity();
    if (cmd == "ft.mget")
    {
        if (!find(args[1]))
            return err(rb, ftx::not_found(args[1]));
        // Each key's fields, or null where this shard holds no document of it.
        std::string part;
        rw p{part, r3};
        p.arr(static_cast<size_t>(argc - 2));
        for (int i = 2; i < argc; ++i)
        {
            const hash_inner* h = m_store.hash_ptr(args[i]);
            if (!h)
            {
                p.null();
                continue;
            }
            p.arr(h->size() * 2);
            for (const auto& [k, v] : *h)
            {
                p.bulk(k);
                p.bulk(v);
            }
        }
        if (!gathered)
            return (void)(rb += part);
        return resp::encode_bulk_into(rb, std::string("ft\nM") + (r3 ? '3' : '2') + part);
    }
    ft_index* f = find(args[1]);
    if (!f)
        return err(rb, ftx::not_found(args[1]));
    catch_up(*f);
    const rq::schema& s = f->ix->spec();
    if (cmd == "ft.syndump")
    {
        const auto& syn = f->ix->synonyms();
        o.map(syn.size());
        for (const auto& [term, groups] : syn)
        {
            o.bulk(term);
            o.arr(groups.size());
            for (const std::string& g : groups)
                o.bulk(g);
        }
        return;
    }
    if (cmd == "ft.tagvals")
    {
        if (argc != 3)
            return arity();
        const int fi = s.index_of(args[2]);
        if (fi < 0)
            return err(rb, "SEARCH_ATTR_BAD No such field");
        if (s.fields[static_cast<size_t>(fi)].type != rq::ftype::tag)
            return err(rb, "SEARCH_ATTR_BAD Not a tag field");
        const std::vector<std::string> vals = f->ix->tag_values(fi);
        ++f->admin_ops;
        if (gathered)
        {
            std::string part = std::string("ft\nT") + (r3 ? '3' : '2');
            put_list(part, vals);
            return resp::encode_bulk_into(rb, part);
        }
        o.set(vals.size());
        for (const std::string& v : vals)
            o.bulk(v);
        return;
    }
    if (cmd == "ft.info")
    {
        const rq::index_stats st = f->ix->stats();
        std::string part = std::string("ft\nI") + (r3 ? '3' : '2');
        put_s(part, f->name);
        put_list(part, f->definition);
        const uint64_t nums[] = {st.num_docs, st.max_doc_id, st.num_terms, st.num_records, f->failures,
                                 f->scanning ? 1u : 0u, f->uses, f->admin_ops, f->dialects[0], f->dialects[1],
                                 f->dialects[2], f->dialects[3], cursors_of(f->name), cursors_all(), st.blocks,
                                 st.offsets, f->gc_cycles, f->gc_bytes};
        for (const uint64_t v : nums)
            put_u(part, v);
        const double dbls[] = {st.total_len, static_cast<double>(st.inverted_bytes), static_cast<double>(st.vector_bytes),
                               static_cast<double>(st.offset_bytes), static_cast<double>(st.doc_bytes),
                               static_cast<double>(st.sortable_bytes), static_cast<double>(st.tag_bytes),
                               static_cast<double>(st.text_bytes), static_cast<double>(st.geoshape_bytes),
                               f->indexing_ms, f->gc_ms};
        for (const double v : dbls)
        {
            uint64_t b = 0;
            std::memcpy(&b, &v, 8);
            put_u(part, b);
        }
        put_s(part, f->last_error);
        put_s(part, f->last_error_key);
        put_u(part, f->field_failures.size());
        for (size_t i = 0; i < f->field_failures.size(); ++i)
        {
            put_u(part, f->field_failures[i]);
            put_s(part, f->field_error[i]);
            put_s(part, f->field_error_key[i]);
        }
        ++f->admin_ops;
        if (gathered)
            return resp::encode_bulk_into(rb, part);
        const std::string_view one = part;
        if (!ext_gather_ft(&one, 1, rb))
            err(rb, "ERR FT.INFO could not be answered");
        return;
    }
    if (cmd == "ft.explain" || cmd == "ft.explaincli")
    {
        if (argc < 3)
            return arity();
        // FT.SEARCH's arguments, the ones the query takes read.
        request r;
        std::string e;
        r.index = std::string(args[1]);
        if (!parse_search(args, argc, r, e))
            return err(rb, e);
        rq::parse_options po;
        po.dialect = dialect_of(r);
        po.verbatim = r.verbatim;
        po.params = &r.params;
        po.synonyms = f->ix->synonyms().empty() ? nullptr : &f->ix->synonyms();
        po.stem = f->ix->stemmer_for(r.language.empty() ? s.language : r.language);
    po.chinese = (r.language.empty() ? s.language : r.language) == "chinese";
        rq::qnode q;
        if (!rq::parse_query(r.query, s, po, q, e))
            return err(rb, e);
        const std::string text = rq::explain(q, s);
        ++f->admin_ops;
        if (cmd == "ft.explain")
            return o.bulk(text);
        std::vector<std::string_view> lines;
        for (size_t at = 0; at < text.size();)
        {
            const size_t nl = text.find('\n', at);
            lines.push_back(std::string_view(text).substr(at, nl == std::string::npos ? std::string::npos : nl - at));
            if (nl == std::string::npos)
                break;
            at = nl + 1;
        }
        o.arr(lines.size() + 1);
        for (const std::string_view l : lines)
            o.bulk(l);
        o.bulk("");
        return;
    }
    if (cmd == "ft.spellcheck")
    {
        if (argc < 3)
            return arity();
        int64_t dist = 1;
        std::vector<std::pair<bool, std::string>> dicts;
        int dialect = 0;
        for (int i = 3; i < argc;)
        {
            if (ftx::ieq(args[i], "DISTANCE") && i + 1 < argc)
            {
                if (!int_of(args[i + 1], dist) || dist < 1 || dist > 4)
                    return err(rb, "bad distance given, distance must be a natural number between 1 to 4");
                i += 2;
            }
            else if (ftx::ieq(args[i], "TERMS") && i + 2 < argc)
            {
                const bool inc = ftx::ieq(args[i + 1], "INCLUDE");
                if (!inc && !ftx::ieq(args[i + 1], "EXCLUDE"))
                    return err(rb, "bad format, exclude/include operation was not given");
                if (!m_dicts.count(std::string(args[i + 2])))
                    return err(rb, "Dict does not exist: " + std::string(args[i + 2]));
                dicts.emplace_back(inc, std::string(args[i + 2]));
                i += 3;
            }
            else if (ftx::ieq(args[i], "DIALECT") && i + 1 < argc)
            {
                int64_t d = 0;
                if (!int_of(args[i + 1], d) || d < 1 || d > 4)
                    return err(rb, "SEARCH_PARSE_ARGS DIALECT requires a non negative integer >=1 and <= 4");
                dialect = static_cast<int>(d);
                i += 2;
            }
            else
                return err(rb, unknown_arg(args[i], i));
        }
        rq::parse_options po;
        po.dialect = dialect ? dialect : static_cast<int>(ftx::cfg_int("DEFAULT_DIALECT", 1));
        po.verbatim = true;
        rq::qnode q;
        std::string e;
        if (!rq::parse_query(args[2], s, po, q, e))
            return err(rb, e);
        ++f->uses;
        std::vector<std::string> words;
        std::function<void(const rq::qnode&)> walk = [&](const rq::qnode& n) {
            if (n.k == rq::qnode::kind::neg)
                return;
            if (n.k == rq::qnode::kind::term && !n.number && !n.text.empty() && n.text[0] != '+' && n.text[0] != '~' && n.text[0] != '<' &&
                std::find(words.begin(), words.end(), n.text) == words.end())
                words.push_back(n.text);
            for (const rq::qnode& k : n.kids)
                walk(k);
        };
        walk(q);
        // Each word that is no term of the index, with the terms within DISTANCE of it and their frequencies.
        std::string part = std::string("ft\nS") + (r3 ? '3' : '2');
        put_u(part, f->ix->stats().num_docs);
        put_u(part, words.size());
        for (const std::string& w : words)
        {
            put_s(part, w);
            bool excluded = false;
            for (const auto& [inc, d] : dicts)
                if (!inc && m_dicts[d].count(w))
                    excluded = true;
            const uint64_t own = f->ix->term_df(w);
            put_u(part, excluded ? 1 : 0);
            put_u(part, own);
            std::vector<std::pair<std::string, uint64_t>> cands;
            f->ix->each_term([&](const std::string& t, uint64_t df) {
                if (t != w && t[0] != '<' && rq::fuzzy_match(w, t, static_cast<int>(dist)))
                    cands.emplace_back(t, df);
            });
            for (const auto& [inc, d] : dicts)
                for (const std::string& t : m_dicts[d])
                {
                    if (!rq::fuzzy_match(w, rq::fold(t), static_cast<int>(dist)))
                        continue;
                    if (inc)
                        cands.emplace_back(t, 0);
                    else
                        std::erase_if(cands, [&](const auto& c) { return c.first == t; });
                }
            put_u(part, cands.size());
            for (const auto& [t, df] : cands)
            {
                put_s(part, t);
                put_u(part, df);
            }
        }
        if (gathered)
            return resp::encode_bulk_into(rb, part);
        const std::string_view one = part;
        if (!ext_gather_ft(&one, 1, rb))
            err(rb, "ERR FT.SPELLCHECK could not be answered");
        return;
    }
    // FT.SEARCH, FT.AGGREGATE, FT.PROFILE, FT.HYBRID.
    request r;
    std::string e;
    if (argc < 3)
        return arity();
    if (!parse_request(args, argc, r, e))
        return err(rb, e);
    const int dialect = dialect_of(r);
    // A search asked in two rounds is counted once, in the round that answers it.
    if (round != gather_round::stats)
    {
        ++f->uses;
        ++f->dialects[std::clamp(dialect, 1, 4) - 1];
    }
    rq::parse_options po;
    po.dialect = dialect;
    po.verbatim = r.verbatim;
    po.nostopwords = r.nostopwords;
    po.params = &r.params;
    po.synonyms = f->ix->synonyms().empty() ? nullptr : &f->ix->synonyms();
    po.stem = f->ix->stemmer_for(r.language.empty() ? s.language : r.language);
    po.chinese = (r.language.empty() ? s.language : r.language) == "chinese";
    rq::qnode q;
    if (!rq::parse_query(r.query, s, po, q, e))
        return err(rb, e);
    m_dialects_used |= static_cast<uint8_t>(1u << (std::clamp(dialect, 1, 4) - 1));
    drop_short_affixes(q, static_cast<size_t>(ftx::cfg_int("MINPREFIX", 2)));
    // A page ranked by score alone can be cut on each shard once the scores are the whole index's: no SORTBY, no
    // nearest neighbours, and not the document order dialect 4 gives `*`.
    bool by_score = r.k == request::kind::search && !r.has_sort && !r.profile &&
                    !(dialect == 4 && q.k == rq::qnode::kind::wildcard);
    {
        const std::function<void(const rq::qnode&)> walk = [&](const rq::qnode& n) {
            if (n.k == rq::qnode::kind::knn || n.k == rq::qnode::kind::vrange)
                by_score = false;
            for (const rq::qnode& k : n.kids)
                walk(k);
        };
        walk(q);
    }
    // An index without offsets or highlighting has nothing to mark, the error keeps Redis's spelling.
    if ((s.nooffsets || s.nohl) && (r.highlight || r.summarize))
        return err(rb, "SEARCH_QUERY_BAD Cannot use HIGHLIGHT/SUMMARIZE because NOOFSETS was specified at index level");
    // SORTBY names an attribute of the schema or a distance the query yields.
    if (r.k == request::kind::search && r.has_sort && s.index_of(r.sortby) < 0)
    {
        bool yielded = false;
        const std::function<void(const rq::qnode&)> walk = [&](const rq::qnode& n) {
            if ((n.k == rq::qnode::kind::knn || n.k == rq::qnode::kind::vrange) &&
                (n.yield == r.sortby || (n.yield.empty() && n.field >= 0 &&
                                         "__" + s.fields[static_cast<size_t>(n.field)].name + "_score" == r.sortby)))
                yielded = true;
            for (const rq::qnode& k : n.kids)
                walk(k);
        };
        walk(q);
        if (!yielded)
            return err(rb, "SEARCH_PROP_NOT_FOUND Property `" + r.sortby + "` not loaded nor in schema");
    }
    // FILTER and GEOFILTER: their ranges with the query.
    if (!r.nfilters.empty() || !r.gfilters.empty())
    {
        rq::qnode all;
        all.k = rq::qnode::kind::inter;
        all.kids.push_back(std::move(q));
        for (const num_filter& nf : r.nfilters)
        {
            const int fi = s.index_of(nf.field);
            if (fi < 0 || s.fields[static_cast<size_t>(fi)].type != rq::ftype::numeric)
                return err(rb, "SEARCH_FIELD_NOT_FOUND Unknown Field '" + nf.field + "'");
            rq::qnode n;
            n.k = rq::qnode::kind::numeric;
            n.field = fi;
            n.lo = nf.lo;
            n.hi = nf.hi;
            n.lo_incl = nf.lo_incl;
            n.hi_incl = nf.hi_incl;
            all.kids.push_back(std::move(n));
        }
        for (const geo_filter& g : r.gfilters)
        {
            const int fi = s.index_of(g.field);
            if (fi < 0 || s.fields[static_cast<size_t>(fi)].type != rq::ftype::geo)
                return err(rb, "SEARCH_FIELD_NOT_FOUND Unknown Field '" + g.field + "'");
            rq::qnode n;
            n.k = rq::qnode::kind::geo;
            n.field = fi;
            n.lon = g.lon;
            n.lat = g.lat;
            n.radius = g.radius;
            n.unit = g.unit;
            all.kids.push_back(std::move(n));
        }
        q = std::move(all);
    }
    if (r.k == request::kind::hybrid)
    {
        // The text query and the vector one as a union: a hit of the first has its records, of the second its
        // distance.
        // The text side scores its tags at no weight, as Redis's hybrid search does.
        const std::function<void(rq::qnode&)> untag = [&](rq::qnode& n) {
            if (n.k == rq::qnode::kind::tag)
                n.weight = 0;
            for (rq::qnode& k : n.kids)
                untag(k);
        };
        untag(q);
        const int vf = s.index_of(r.vfield);
        if (vf < 0)
            return err(rb, "SEARCH_SYNTAX Unknown field `" + r.vfield + "`");
        if (s.fields[static_cast<size_t>(vf)].type != rq::ftype::vector)
            return err(rb, "SEARCH_SYNTAX Expected a VECTOR field `" + r.vfield + "`");
        const auto it = r.params.find(r.vparam);
        if (it == r.params.end())
            return err(rb, "SEARCH_PARAM_NOT_FOUND No such parameter `" + r.vparam + "`");
        rq::qnode v;
        v.k = r.vrange ? rq::qnode::kind::vrange : rq::qnode::kind::knn;
        v.field = vf;
        v.blob = it->second;
        v.blob_name = r.vparam;
        v.knn_k = static_cast<size_t>(r.knn_k);
        v.vradius = r.radius;
        v.yield = "__" + r.vfield + "_score";
        if (!r.vfilter.empty())
        {
            rq::qnode fq;
            if (!rq::parse_query(r.vfilter, s, po, fq, e))
                return err(rb, e);
            if (v.k == rq::qnode::kind::knn)
                v.kids.push_back(std::move(fq));
        }
        else if (v.k == rq::qnode::kind::knn)
        {
            rq::qnode w;
            w.k = rq::qnode::kind::wildcard;
            v.kids.push_back(std::move(w));
        }
        rq::qnode both;
        both.k = rq::qnode::kind::uni;
        both.kids.push_back(std::move(q));
        both.kids.push_back(std::move(v));
        q = std::move(both);
    }
    rq::run_options ro;
    ro.slop = r.slop;
    ro.inorder = r.inorder;
    ro.inkeys = r.inkeys;
    ro.language = r.language;
    if (r.has_infields)
    {
        ro.has_infields = true;
        ro.infields = rq::fmask::none();
        for (const std::string& name : r.infields)
            if (const rq::field_def* fd = s.find(name); fd && fd->text_bit >= 0)
                ro.infields.set(fd->text_bit);
    }
    ftx::result res;
    if (!f->ix->run(q, ro, res.part, e))
        return err(rb, e);
    if (r.k == request::kind::hybrid)
    {
        // A hit of the text query alone is marked by a non-zero slop; a vector hit alone by its distance.
        ftx::result tq;
        rq::qnode t = std::move(q.kids[0]);
        if (f->ix->run(t, ro, tq.part, e))
        {
            std::set<uint64_t> ids;
            for (const rq::hit& h : tq.part.hits)
                ids.insert(h.id);
            for (rq::hit& h : res.part.hits)
                h.slop = ids.count(h.id) ? std::max<uint32_t>(h.slop, 1) : 0;
        }
    }
    // The first of two rounds: what this shard's hits add to the statistics a score reads, and nothing else.
    if (round == gather_round::stats)
    {
        std::string part = std::string("ft\nW") + (r3 ? '3' : '2');
        put_list(part, std::vector<std::string>(args, args + argc));
        put_u(part, res.part.num_docs);
        uint64_t b = 0;
        std::memcpy(&b, &res.part.total_len, 8);
        put_u(part, b);
        put_u(part, res.part.terms.size());
        for (size_t i = 0; i < res.part.terms.size(); ++i)
        {
            put_s(part, res.part.terms[i]);
            put_u(part, res.part.df[i]);
        }
        return resp::encode_bulk_into(rb, part);
    }
    // The second: the whole index's statistics in place of this shard's, and with them only the hits that can still
    // reach the page, as the merge orders them (score, then id, then place).
    uint64_t total = res.part.hits.size();
    if (round == gather_round::global)
    {
        std::string_view in = global;
        uint64_t nd = 0, b = 0, nt = 0;
        if (!get_u(in, nd) || !get_u(in, b) || !get_u(in, nt))
            return err(rb, "ERR the shards disagree on a search's statistics");
        std::unordered_map<std::string, uint64_t> gdf;
        for (uint64_t i = 0; i < nt; ++i)
        {
            std::string t;
            uint64_t d = 0;
            if (!get_s(in, t) || !get_u(in, d))
                return err(rb, "ERR the shards disagree on a search's statistics");
            gdf.emplace(std::move(t), d);
        }
        res.part.num_docs = nd;
        std::memcpy(&res.part.total_len, &b, 8);
        for (size_t i = 0; i < res.part.terms.size(); ++i)
            if (const auto it = gdf.find(res.part.terms[i]); it != gdf.end())
                res.part.df[i] = it->second;
        const size_t want = static_cast<size_t>(std::max<int64_t>(0, r.off)) + static_cast<size_t>(std::max<int64_t>(0, r.num));
        if (by_score && want < res.part.hits.size())
        {
            rq::scorer k = rq::scorer::bm25std;
            rq::scorer_named(r.scorer.empty() ? ftx::cfg("DEFAULT_SCORER") : r.scorer, k);
            std::vector<double> sc;
            std::vector<rq::value> why;
            rq::score_all(res.part, k, static_cast<double>(ftx::cfg_int("BM25STD_TANH_FACTOR", 4)), r.payload, false, sc,
                          why);
            const auto& hits = res.part.hits;
            std::vector<size_t> order(hits.size());
            for (size_t i = 0; i < order.size(); ++i)
                order[i] = i;
            std::partial_sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(want), order.end(),
                              [&](size_t a, size_t b2) {
                                  if (sc[a] != sc[b2])
                                      return sc[a] > sc[b2];
                                  return hits[a].id != hits[b2].id ? hits[a].id < hits[b2].id : a < b2;
                              });
            // A score within a rounding of the last kept one stays too, since the merge adds a hit's records up in
            // its own order and may land an ulp away; an equal score is ordered by id alike on both sides.
            size_t keep = want;
            if (want > 0)
            {
                const double last = sc[order[want - 1]];
                for (size_t j = want; j < order.size(); ++j)
                    if (sc[order[j]] != last && sc[order[j]] >= last - std::fabs(last) * 1e-9)
                        order[keep++] = order[j];
            }
            order.resize(keep);
            // The kept hits in the order they came, so the merge's last tie-break, the place, reads as before.
            std::sort(order.begin(), order.end());
            rq::keep_hits(res.part, order);
        }
    }
    // A hit whose key went away since is dropped from the index and the result.
    res.docs.resize(res.part.hits.size());
    res.have.assign(res.part.hits.size(), 0);
    const bool preload = gathered && !(r.k == request::kind::search && (r.nocontent || (r.has_return && r.returns.empty())) &&
                                       !r.has_sort);
    for (size_t i = 0; i < res.part.hits.size(); ++i)
    {
        const std::string& key = res.part.hits[i].key;
        m_store.check_expiry(key);
        if (preload)
        {
            read_doc(m_store, s, key, res.docs[i]);
            res.have[i] = 1;
        }
    }
    std::vector<std::string> sargs(args, args + argc);
    if (gathered)
    {
        // A second round's part carries the whole index's statistics, which the merge takes once, and its own count.
        std::string part = std::string(round == gather_round::global ? "ft\nG" : "ft\nQ") + (r3 ? '3' : '2');
        put_part(part, r, sargs, f->name, f->definition, res);
        if (round == gather_round::global)
            put_u(part, total);
        return resp::encode_bulk_into(rb, part);
    }
    finish(r, s, res, [&](size_t i) {
        read_doc(m_store, s, res.part.hits[i].key, res.docs[i]);
        res.have[i] = 1;
    }, r3, rb);
}

// ─── the shards' parts put together ────────────────────────────────────────

namespace
{

void info_reply(std::string& rb, bool r3, const std::string& name, const std::vector<std::string>& def,
                const std::vector<uint64_t>& nums, const std::vector<double>& dbls, const std::string& last_error,
                const std::string& last_key, const std::vector<std::tuple<uint64_t, std::string, std::string>>& fields)
{
    rw o{rb, r3};
    rq::schema s;
    std::string e;
    ftx::parse_definition(def, s, e);
    const auto mb = [&](std::string_view k, double bytes) {
        o.bulk(k);
        const double v = bytes / (1024.0 * 1024.0);
        if (r3)
            o.dbl(v);
        else
            o.bulk(shortest(v));
    };
    const auto num_s = [&](std::string_view k, double v) {
        o.bulk(k);
        if (r3)
            o.dbl(v);
        else
            o.bulk(std::isnan(v) ? std::string("nan") : shortest(v));
    };
    const uint64_t num_docs = nums[0], max_id = nums[1], num_terms = nums[2], records = nums[3];
    o.map(s.custom_stopwords ? 36 : 35);
    o.bulk("index_name");
    o.bulk(name);
    o.bulk("index_options");
    {
        std::vector<std::string> opts;
        if (s.nofreqs)
            opts.push_back("NOFREQS");
        if (s.nooffsets)
            opts.push_back("NOOFFSETS");
        if (s.nohl && !s.nooffsets)
            opts.push_back("NOHL");
        else if (s.nooffsets)
            opts.push_back("NOHL");
        if (s.nofields)
            opts.push_back("NOFIELDS");
        if (s.maxtextfields)
            opts.push_back("MAXTEXTFIELDS");
        o.arr(opts.size());
        for (const std::string& x : opts)
            o.bulk(x);
    }
    o.bulk("index_definition");
    {
        size_t pairs = 4 + !s.filter.empty() + (s.language != "english") + !s.language_field.empty() +
                       !s.score_field.empty() + !s.payload_field.empty();
        o.map(pairs);
        o.bulk("key_type");
        o.bulk(s.on == rq::on_type::json ? "JSON" : "HASH");
        o.bulk("prefixes");
        if (s.prefixes.empty())
        {
            o.arr(1);
            o.bulk("");
        }
        else
        {
            o.arr(s.prefixes.size());
            for (const std::string& p : s.prefixes)
                o.bulk(p);
        }
        if (!s.filter.empty())
        {
            o.bulk("filter");
            o.bulk(s.filter);
        }
        if (s.language != "english")
        {
            o.bulk("default_language");
            o.bulk(s.language);
        }
        if (!s.language_field.empty())
        {
            o.bulk("language_field");
            o.bulk(s.language_field);
        }
        o.bulk("default_score");
        if (r3)
            o.dbl(s.default_score);
        else
            o.bulk(shortest(s.default_score));
        if (!s.score_field.empty())
        {
            o.bulk("score_field");
            o.bulk(s.score_field);
        }
        if (!s.payload_field.empty())
        {
            o.bulk("payload_field");
            o.bulk(s.payload_field);
        }
        o.bulk("indexes_all");
        o.bulk(s.indexall ? "true" : "false");
    }
    o.bulk("attributes");
    o.arr(s.fields.size());
    for (const rq::field_def& f : s.fields)
    {
        std::vector<std::pair<std::string, std::string>> kv;
        std::vector<std::string> flags;
        bool dim_int = false;
        const char* tname = "TEXT";
        switch (f.type)
        {
            case rq::ftype::text: tname = "TEXT"; break;
            case rq::ftype::tag: tname = "TAG"; break;
            case rq::ftype::numeric: tname = "NUMERIC"; break;
            case rq::ftype::geo: tname = "GEO"; break;
            case rq::ftype::vector: tname = "VECTOR"; break;
            case rq::ftype::geoshape: tname = "GEOSHAPE"; break;
        }
        if (f.type == rq::ftype::text)
            kv.emplace_back("WEIGHT", shortest(f.weight));
        if (f.type == rq::ftype::tag)
            kv.emplace_back("SEPARATOR", f.separator ? std::string(1, f.separator) : std::string());
        if (f.type == rq::ftype::geoshape)
            kv.emplace_back("coord_system", f.geo_flat ? "FLAT" : "SPHERICAL");
        if (f.type == rq::ftype::vector)
        {
            kv.emplace_back("algorithm", f.vec.algo);
            kv.emplace_back("data_type", f.vec.type);
            kv.emplace_back("dim", std::to_string(f.vec.dim));
            dim_int = true;
            kv.emplace_back("distance_metric", f.vec.metric);
            if (f.vec.algo == "HNSW")
            {
                std::string m = "16", efc = "200", efr = "10", comp, training = "10240";
                for (const auto& [k, v] : f.vec.attrs)
                {
                    if (k == "M")
                        m = v;
                    else if (k == "EF_CONSTRUCTION")
                        efc = v;
                    else if (k == "EF_RUNTIME")
                        efr = v;
                    else if (k == "COMPRESSION")
                        comp = ftx::upper(v);
                    else if (k == "TRAINING_THRESHOLD")
                        training = v;
                }
                kv.emplace_back("M", m);
                kv.emplace_back("ef_construction", efc);
                kv.emplace_back("ef_runtime", efr);
                if (!comp.empty())
                {
                    kv.emplace_back("compression", comp);
                    kv.emplace_back("training_threshold", training);
                }
            }
        }
        // In Redis's order; PHONETIC is not shown.
        if (f.casesensitive)
            flags.push_back("CASESENSITIVE");
        if (f.sortable)
            flags.push_back("SORTABLE");
        if (f.sortable && (f.unf || f.type == rq::ftype::numeric || (f.type == rq::ftype::tag && f.casesensitive)))
            flags.push_back("UNF");
        if (f.nostem)
            flags.push_back("NOSTEM");
        if (f.noindex)
            flags.push_back("NOINDEX");
        if (f.suffixtrie)
            flags.push_back("WITHSUFFIXTRIE");
        if (f.indexempty)
            flags.push_back("INDEXEMPTY");
        if (f.indexmissing)
            flags.push_back("INDEXMISSING");
        if (r3)
        {
            o.map(3 + kv.size() + 1);
            o.bulk("identifier");
            o.bulk(f.path);
            o.bulk("attribute");
            o.bulk(f.name);
            o.bulk("type");
            o.bulk(tname);
            for (const auto& [k, v] : kv)
            {
                o.bulk(k);
                if (k == "WEIGHT")
                    o.dbl(f.weight);
                else if (k == "dim" || k == "M" || k == "ef_construction" || k == "ef_runtime" || k == "training_threshold")
                    o.integer(std::stoll(v));
                else
                    o.bulk(v);
            }
            o.bulk("flags");
            o.arr(flags.size());
            for (const std::string& x : flags)
                o.bulk(x);
            continue;
        }
        o.arr(6 + kv.size() * 2 + flags.size());
        o.bulk("identifier");
        o.bulk(f.path);
        o.bulk("attribute");
        o.bulk(f.name);
        o.bulk("type");
        o.bulk(tname);
        for (const auto& [k, v] : kv)
        {
            o.bulk(k);
            if ((dim_int && k == "dim") || k == "M" || k == "ef_construction" || k == "ef_runtime" || k == "training_threshold")
                o.integer(std::stoll(v));
            else
                o.bulk(v);
        }
        for (const std::string& x : flags)
            o.bulk(x);
    }
    o.bulk("num_docs");
    o.integer(static_cast<int64_t>(num_docs));
    o.bulk("max_doc_id");
    o.integer(static_cast<int64_t>(max_id));
    o.bulk("num_terms");
    o.integer(static_cast<int64_t>(num_terms));
    o.bulk("num_records");
    o.integer(static_cast<int64_t>(records));
    mb("inverted_sz_mb", dbls[1]);
    mb("vector_index_sz_mb", dbls[2]);
    o.bulk("total_inverted_index_blocks");
    o.integer(static_cast<int64_t>(nums[14]));
    mb("offset_vectors_sz_mb", dbls[3]);
    mb("doc_table_size_mb", dbls[4]);
    mb("sortable_values_size_mb", dbls[5]);
    mb("key_table_size_mb", 0);
    mb("tag_overhead_sz_mb", dbls[6]);
    mb("text_overhead_sz_mb", dbls[7]);
    mb("total_index_memory_sz_mb", dbls[1] + dbls[2] + dbls[3] + dbls[4] + dbls[5] + dbls[6] + dbls[7] + dbls[8]);
    mb("geoshapes_sz_mb", dbls[8]);
    num_s("records_per_doc_avg", num_docs ? static_cast<double>(records) / static_cast<double>(num_docs) : NAN);
    num_s("bytes_per_record_avg", records ? dbls[1] / static_cast<double>(records) : NAN);
    num_s("offsets_per_term_avg", records ? static_cast<double>(nums[15]) / static_cast<double>(records) : NAN);
    num_s("offset_bits_per_record_avg", nums[15] ? 8.0 : NAN);
    o.bulk("hash_indexing_failures");
    o.integer(static_cast<int64_t>(nums[4]));
    num_s("total_indexing_time", dbls[9]);
    o.bulk("indexing");
    o.integer(static_cast<int64_t>(nums[5]));
    num_s("percent_indexed", nums[5] ? 0.5 : 1.0);
    o.bulk("number_of_uses");
    o.integer(static_cast<int64_t>(nums[6]));
    o.bulk("number_of_admin_ops");
    o.integer(static_cast<int64_t>(nums[7]));
    o.bulk("cleaning");
    o.integer(0);
    o.bulk("gc_stats");
    o.map(7);
    num_s("bytes_collected", static_cast<double>(nums[17]));
    num_s("total_ms_run", dbls[10]);
    num_s("total_cycles", static_cast<double>(nums[16]));
    num_s("average_cycle_time_ms", nums[16] ? dbls[10] / static_cast<double>(nums[16]) : NAN);
    num_s("last_run_time_ms", 0);
    num_s("gc_numeric_trees_missed", 0);
    num_s("gc_blocks_denied", 0);
    o.bulk("cursor_stats");
    o.map(5);
    o.bulk("global_idle");
    o.integer(0);
    o.bulk("global_total");
    o.integer(static_cast<int64_t>(nums[13]));
    o.bulk("index_capacity");
    o.integer(ftx::cfg_int("INDEX_CURSOR_LIMIT", 128));
    o.bulk("index_total");
    o.integer(static_cast<int64_t>(nums[12]));
    o.bulk("index_total_internal");
    o.integer(0);
    if (s.custom_stopwords)
    {
        std::vector<std::string> words = s.stopwords;
        std::sort(words.begin(), words.end());
        o.bulk("stopwords_list");
        o.arr(words.size());
        for (const std::string& w : words)
            o.bulk(w);
    }
    o.bulk("dialect_stats");
    o.map(4);
    for (int d = 0; d < 4; ++d)
    {
        o.bulk("dialect_" + std::to_string(d + 1));
        o.integer(static_cast<int64_t>(nums[8 + static_cast<size_t>(d)]));
    }
    o.bulk("Index Errors");
    o.map(4);
    o.bulk("indexing failures");
    o.integer(static_cast<int64_t>(nums[4]));
    o.bulk("last indexing error");
    o.bulk(last_error.empty() ? "N/A" : last_error);
    o.bulk("last indexing error key");
    o.bulk(last_key.empty() ? "N/A" : last_key);
    o.bulk("background indexing status");
    o.bulk("OK");
    o.bulk("field statistics");
    o.arr(s.fields.size());
    for (size_t i = 0; i < s.fields.size(); ++i)
    {
        const rq::field_def& f = s.fields[i];
        const bool vec = f.type == rq::ftype::vector;
        o.map(3 + (vec ? 4 : 0));
        o.bulk("identifier");
        o.bulk(f.path);
        o.bulk("attribute");
        o.bulk(f.name);
        o.bulk("Index Errors");
        o.map(3);
        const auto& [fails, ferr, fkey] = i < fields.size() ? fields[i] : std::tuple<uint64_t, std::string, std::string>{};
        o.bulk("indexing failures");
        o.integer(static_cast<int64_t>(fails));
        o.bulk("last indexing error");
        o.bulk(ferr.empty() ? "N/A" : ferr);
        o.bulk("last indexing error key");
        o.bulk(fkey.empty() ? "N/A" : fkey);
        if (vec)
        {
            o.bulk("memory");
            o.integer(static_cast<int64_t>(dbls[2]));
            o.bulk("marked_deleted");
            o.integer(0);
            o.bulk("direct_hnsw_insertions");
            o.integer(0);
            o.bulk("flat_buffer_size");
            o.integer(0);
        }
    }
}

}   // namespace

namespace
{

// A gathered FT.SEARCH's parts read back, each shard's hits merged with the documents they came with; a second
// round's parts ('G') carry the whole index's statistics, taken once rather than summed, and their own counts.
struct gathered_search
{
    std::vector<std::string> args, def;
    std::string name;
    ftx::result res;

    bool take(const std::string_view* parts, size_t n)
    {
        std::vector<rq::partial> ps;
        bool global = false;
        rq::partial stats;
        // Each term's whole-index frequency, from whichever second-round part has the term at all.
        std::unordered_map<std::string, uint64_t> gdf;
        // The shards' own counts, which stand for the hits only where a shard sent fewer than it had.
        uint64_t total = 0, sent = 0;
        for (size_t p = 0; p < n; ++p)
        {
            // A first round's statistics, which the second round already holds.
            if (parts[p].starts_with("ft\nW"))
                continue;
            if (parts[p].size() < 5 || !(parts[p].starts_with("ft\nQ") || parts[p].starts_with("ft\nG")))
                return false;
            const bool g = parts[p][3] == 'G';
            std::string_view in = parts[p].substr(5);
            ftx::result one;
            if (!get_part(in, args, name, def, one))
                return false;
            if (g)
            {
                uint64_t t = 0;
                if (!get_u(in, t))
                    return false;
                total += t;
                if (!global)
                {
                    stats.num_docs = one.part.num_docs;
                    stats.total_len = one.part.total_len;
                }
                for (size_t i = 0; i < one.part.terms.size() && i < one.part.df.size(); ++i)
                    gdf.emplace(one.part.terms[i], one.part.df[i]);
                sent += one.part.hits.size();
                global = true;
            }
            ps.push_back(std::move(one.part));
            for (size_t i = 0; i < one.docs.size(); ++i)
            {
                res.docs.push_back(std::move(one.docs[i]));
                res.have.push_back(1);
            }
        }
        if (ps.empty())
            return false;
        rq::merge_partials(ps, res.part);
        if (global)
        {
            res.part.num_docs = stats.num_docs;
            res.part.total_len = stats.total_len;
            for (size_t i = 0; i < res.part.terms.size() && i < res.part.df.size(); ++i)
                if (const auto it = gdf.find(res.part.terms[i]); it != gdf.end())
                    res.part.df[i] = it->second;
            if (total > sent)
                res.total = total;
        }
        return true;
    }

    // The request and the schema the parts were answered for; false with `e` set for a request the client is told
    // is wrong, and with it empty for parts that do not read.
    bool ready(request& r, rq::schema& s, std::string& e)
    {
        if (!ftx::parse_definition(def, s, e))
        {
            e.clear();
            return false;
        }
        std::vector<std::string_view> av(args.begin(), args.end());
        if (!parse_request(av.data(), static_cast<int>(av.size()), r, e))
            return false;
        r.index = name;
        return true;
    }
};

}   // namespace

bool ext_gather_ft(const std::string_view* parts, size_t n, std::string& out)
{
    if (n == 0 || parts[0].size() < 5 || !parts[0].starts_with("ft\n"))
        return false;
    const char kind = parts[0][3];
    if (kind == 'R')
    {
        out.append(parts[0].substr(4));
        return true;
    }
    const bool r3 = parts[0].size() > 4 && parts[0][4] == '3';
    rw o{out, r3};
    if (kind == 'M')
    {
        // Each key's answer from the shard that has it.
        std::vector<std::string> best;
        for (size_t p = 0; p < n; ++p)
        {
            std::string_view in = parts[p].substr(5);
            // The array header, then one element per key: a null or an array.
            const size_t eol = in.find("\r\n");
            if (eol == std::string_view::npos || in[0] != '*')
                return false;
            size_t count = 0;
            std::from_chars(in.data() + 1, in.data() + eol, count);
            in.remove_prefix(eol + 2);
            if (best.empty())
                best.resize(count);
            for (size_t k = 0; k < count && k < best.size(); ++k)
            {
                const size_t e2 = in.find("\r\n");
                if (e2 == std::string_view::npos)
                    return false;
                const bool null = in[0] == '_' || (in[0] == '*' && in[1] == '-') || (in[0] == '$' && in[1] == '-');
                if (null)
                {
                    in.remove_prefix(e2 + 2);
                    continue;
                }
                size_t m = 0;
                std::from_chars(in.data() + 1, in.data() + e2, m);
                size_t at = e2 + 2;
                for (size_t j = 0; j < m; ++j)
                {
                    const size_t e3 = in.find("\r\n", at);
                    size_t len = 0;
                    std::from_chars(in.data() + at + 1, in.data() + e3, len);
                    at = e3 + 2 + len + 2;
                }
                best[k] = std::string(in.substr(0, at));
                in.remove_prefix(at);
            }
        }
        o.arr(best.size());
        for (const std::string& b : best)
        {
            if (b.empty())
                o.null();
            else
                out += b;
        }
        return true;
    }
    if (kind == 'T')
    {
        std::set<std::string> all;
        for (size_t p = 0; p < n; ++p)
        {
            std::string_view in = parts[p].substr(5);
            std::vector<std::string> v;
            if (!get_list(in, v))
                return false;
            all.insert(v.begin(), v.end());
        }
        o.set(all.size());
        for (const std::string& v : all)
            o.bulk(v);
        return true;
    }
    if (kind == 'S')
    {
        uint64_t docs = 0;
        std::vector<std::string> words;
        std::map<std::string, uint64_t> own;
        std::map<std::string, bool> excluded;
        std::map<std::string, std::map<std::string, uint64_t>> cands;
        for (size_t p = 0; p < n; ++p)
        {
            std::string_view in = parts[p].substr(5);
            uint64_t d = 0, nw = 0;
            if (!get_u(in, d) || !get_u(in, nw))
                return false;
            docs += d;
            for (uint64_t k = 0; k < nw; ++k)
            {
                std::string w;
                uint64_t ex = 0, df = 0, nc = 0;
                if (!get_s(in, w) || !get_u(in, ex) || !get_u(in, df) || !get_u(in, nc))
                    return false;
                if (std::find(words.begin(), words.end(), w) == words.end())
                    words.push_back(w);
                own[w] += df;
                excluded[w] = excluded[w] || ex;
                auto& c = cands[w];
                for (uint64_t j = 0; j < nc; ++j)
                {
                    std::string t;
                    uint64_t tdf = 0;
                    if (!get_s(in, t) || !get_u(in, tdf))
                        return false;
                    c[t] += tdf;
                }
            }
        }
        std::vector<std::string> shown;
        for (const std::string& w : words)
            if (!own[w] && !excluded[w])
                shown.push_back(w);
        if (r3)
        {
            o.map(1);
            o.bulk("results");
            o.map(shown.size());
        }
        else
            o.arr(shown.size());
        for (const std::string& w : shown)
        {
            std::vector<std::pair<double, std::string>> list;
            for (const auto& [t, df] : cands[w])
                list.emplace_back(docs ? static_cast<double>(df) / static_cast<double>(docs) : 0.0, t);
            std::stable_sort(list.begin(), list.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
            if (r3)
            {
                o.bulk(w);
                o.arr(list.size());
                for (const auto& [sc, t] : list)
                {
                    o.map(1);
                    o.bulk(t);
                    o.dbl(sc);
                }
                continue;
            }
            o.arr(3);
            o.bulk("TERM");
            o.bulk(w);
            o.arr(list.size());
            for (const auto& [sc, t] : list)
            {
                o.arr(2);
                o.bulk(shortest(sc));
                o.bulk(t);
            }
        }
        return true;
    }
    if (kind == 'I')
    {
        std::string name;
        std::vector<std::string> def;
        std::vector<uint64_t> nums(18, 0);
        std::vector<double> dbls(11, 0);
        std::string last_error, last_key;
        std::vector<std::tuple<uint64_t, std::string, std::string>> fields;
        for (size_t p = 0; p < n; ++p)
        {
            std::string_view in = parts[p].substr(5);
            std::vector<std::string> d;
            if (!get_s(in, name) || !get_list(in, d))
                return false;
            def = std::move(d);
            for (size_t k = 0; k < nums.size(); ++k)
            {
                uint64_t v = 0;
                if (!get_u(in, v))
                    return false;
                // The id high mark, the cursor counts and the build flag are the largest; the rest add up.
                if (k == 1 || k == 5 || k == 12 || k == 13 || k == 6 || k == 7)
                    nums[k] = std::max(nums[k], v);
                else
                    nums[k] += v;
            }
            for (double& d2 : dbls)
            {
                uint64_t b = 0;
                if (!get_u(in, b))
                    return false;
                double v = 0;
                std::memcpy(&v, &b, 8);
                d2 += v;
            }
            std::string le, lk;
            uint64_t nf = 0;
            if (!get_s(in, le) || !get_s(in, lk) || !get_u(in, nf))
                return false;
            if (!le.empty())
                last_error = le, last_key = lk;
            fields.resize(std::max<size_t>(fields.size(), nf));
            for (uint64_t k = 0; k < nf; ++k)
            {
                uint64_t c = 0;
                std::string e1, e2;
                if (!get_u(in, c) || !get_s(in, e1) || !get_s(in, e2))
                    return false;
                std::get<0>(fields[k]) += c;
                if (!e1.empty())
                    std::get<1>(fields[k]) = e1, std::get<2>(fields[k]) = e2;
            }
        }
        info_reply(out, r3, name, def, nums, dbls, last_error, last_key, fields);
        return true;
    }
    if (kind == 'Q' || kind == 'W')
    {
        gathered_search g;
        if (!g.take(parts, n))
            return false;
        request r;
        rq::schema s;
        std::string e;
        if (!g.ready(r, s, e))
        {
            if (e.empty())
                return false;
            err(out, e);
            return true;
        }
        finish(r, s, g.res, nullptr, r3, out);
        return true;
    }
    return false;
}

bool ext_gather_ft_global(const std::string_view* parts, size_t n, std::string& raw)
{
    std::vector<std::string> args;
    std::map<std::string, uint64_t> df;
    uint64_t docs = 0;
    double len = 0;
    bool r3 = false;
    for (size_t p = 0; p < n; ++p)
    {
        if (parts[p].size() < 5 || !parts[p].starts_with("ft\nW"))
            return false;
        r3 = parts[p][4] == '3';
        std::string_view in = parts[p].substr(5);
        uint64_t nd = 0, b = 0, nt = 0;
        if (!get_list(in, args) || !get_u(in, nd) || !get_u(in, b) || !get_u(in, nt))
            return false;
        double l = 0;
        std::memcpy(&l, &b, 8);
        docs += nd;
        len += l;
        for (uint64_t i = 0; i < nt; ++i)
        {
            std::string t;
            uint64_t d = 0;
            if (!get_s(in, t) || !get_u(in, d))
                return false;
            df[t] += d;
        }
    }
    if (args.empty())
        return false;
    std::string stats;
    put_u(stats, docs);
    uint64_t b = 0;
    std::memcpy(&b, &len, 8);
    put_u(stats, b);
    put_u(stats, df.size());
    for (const auto& [t, d] : df)
    {
        put_s(stats, t);
        put_u(stats, d);
    }
    resp::encode_array_header_into(raw, static_cast<int>(args.size()) + 2);
    for (const std::string& a : args)
        resp::encode_bulk_into(raw, a);
    resp::encode_bulk_into(raw, stats);
    resp::encode_bulk_into(raw, r3 ? std::string_view("\x01gatherg3") : std::string_view("\x01gatherg"));
    return true;
}
