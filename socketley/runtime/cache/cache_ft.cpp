#include "cache_ft_impl.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <iostream>
#include <mutex>

#include <fcntl.h>
#include <unistd.h>

#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_store.h"
#include "resp_parser.h"
#include "../../shared/ipc/cache_command.h"
#include "../../shared/json/jtree.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/rq_text.h"
#include "../../shared/util/glob_match.h"

namespace
{

#include "cache_ft_config.inc"

// Document ids are taken as a write is noted, from the machine's monotonic clock (each shard is a process of its own)
// and rising within a process, so the shards' ids order their documents as the writes came.
std::atomic<uint64_t> g_doc_seq{0};

uint64_t next_doc_id()
{
    const uint64_t now = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    uint64_t prev = g_doc_seq.load(std::memory_order_relaxed);
    uint64_t next = 0;
    do
        next = std::max(now, prev + 1);
    while (!g_doc_seq.compare_exchange_weak(prev, next, std::memory_order_relaxed));
    return next;
}
uint64_t last_doc_id() { return g_doc_seq.load(std::memory_order_relaxed); }

std::mutex g_cfg_mu;
std::map<std::string, std::string, std::less<>> g_cfg;

const ft_param* param_named(std::string_view name)
{
    for (const ft_param& p : ft_params)
        if (ftx::ieq(p.name, name))
            return &p;
    return nullptr;
}

const ft_param* param_of_search(std::string_view name)
{
    for (const ft_param& p : ft_params)
        if (!p.search.empty() && p.search == name)
            return &p;
    return nullptr;
}

std::optional<std::string> param_value(const ft_param& p)
{
    std::lock_guard<std::mutex> lk(g_cfg_mu);
    if (const auto it = g_cfg.find(p.name); it != g_cfg.end())
        return it->second;
    if (!p.dflt)
        return std::nullopt;
    return std::string(p.dflt);
}

bool is_bool_param(const ft_param& p)
{
    return p.dflt && (std::string_view(p.dflt) == "true" || std::string_view(p.dflt) == "false");
}

bool is_num_param(const ft_param& p)
{
    if (!p.dflt)
        return false;
    const std::string_view d = p.dflt;
    int64_t v = 0;
    const auto r = std::from_chars(d.data(), d.data() + d.size(), v);
    return (r.ec == std::errc{} && r.ptr == d.data() + d.size()) || d == "unlimited";
}

// A value for FT.CONFIG SET checked: empty `why` when taken, `stored` what FT.CONFIG GET gives back.
bool param_check(const ft_param& p, std::string_view v, std::string& stored, std::string& why)
{
    if (p.fixed)
    {
        why = "SEARCH_OPTION_BAD Not modifiable at runtime";
        return false;
    }
    const std::string name(p.name);
    if (is_bool_param(p))
    {
        if (ftx::ieq(v, "true") || ftx::ieq(v, "yes"))
            stored = "true";
        else if (ftx::ieq(v, "false") || ftx::ieq(v, "no"))
            stored = "false";
        else
        {
            why = "SEARCH_PARSE_ARGS Could not convert argument to expected type";
            return false;
        }
        return true;
    }
    if (is_num_param(p))
    {
        int64_t n = 0;
        const auto r = std::from_chars(v.data(), v.data() + v.size(), n);
        if (r.ec != std::errc{} || r.ptr != v.data() + v.size())
        {
            why = "SEARCH_PARSE_ARGS Could not convert argument to expected type";
            return false;
        }
        if (name == "MAXAGGREGATERESULTS" && n == -1)
        {
            stored = "unlimited";
            return true;
        }
        const int64_t lo = (name == "MINPREFIX" || name == "DEFAULT_DIALECT" || name == "MINSTEMLEN" ||
                            name == "BM25STD_TANH_FACTOR" || name == "INDEX_CURSOR_LIMIT" || name == "WORKERS_PRIORITY_BIAS_THRESHOLD")
                               ? 1
                               : 0;
        if (name == "DEFAULT_DIALECT" && n > 4)
        {
            why = "SEARCH_VALUE_BAD Default dialect version cannot be higher than 4";
            return false;
        }
        if (n < lo || (name == "BM25STD_TANH_FACTOR" && n > 10000))
        {
            why = "SEARCH_PARSE_ARGS Value is outside acceptable bounds";
            return false;
        }
        stored = std::to_string(n);
        return true;
    }
    if (name == "ON_TIMEOUT")
    {
        if (!ftx::ieq(v, "return") && !ftx::ieq(v, "fail"))
        {
            why = "SEARCH_PARSE_ARGS Invalid ON_TIMEOUT value";
            return false;
        }
        stored = ftx::lower(v);
        return true;
    }
    if (name == "ON_OOM")
    {
        if (!ftx::ieq(v, "return") && !ftx::ieq(v, "fail") && !ftx::ieq(v, "ignore"))
        {
            why = "SEARCH_PARSE_ARGS Invalid ON_OOM value";
            return false;
        }
        stored = ftx::lower(v);
        return true;
    }
    if (name == "DEFAULT_SCORER")
    {
        rq::scorer k;
        if (!rq::scorer_named(v, k))
        {
            why = "SEARCH_PARSE_ARGS Scorer `" + std::string(v) + "` not found";
            return false;
        }
        stored = ftx::upper(v);
        return true;
    }
    stored = std::string(v);
    return true;
}

void param_store(const ft_param& p, std::string v)
{
    std::lock_guard<std::mutex> lk(g_cfg_mu);
    g_cfg[std::string(p.name)] = std::move(v);
    // MAXEXPANSIONS and MAXPREFIXEXPANSIONS are one setting under two names.
    if (p.name == "MAXEXPANSIONS")
        g_cfg["MAXPREFIXEXPANSIONS"] = g_cfg["MAXEXPANSIONS"];
    else if (p.name == "MAXPREFIXEXPANSIONS")
        g_cfg["MAXEXPANSIONS"] = g_cfg["MAXPREFIXEXPANSIONS"];
}

void error(std::string& rb, std::string_view m) { resp::encode_error_code_into(rb, m); }

// One record of the definitions file: its parts as <length>:<bytes>, and those as one <length>:<bytes>.
void put_record(std::string& out, const std::vector<std::string_view>& parts)
{
    std::string one;
    socketley::stream_args_encode(one, parts.data(), parts.size());
    const std::string_view whole(one);
    socketley::stream_args_encode(out, &whole, 1);
}

constexpr std::string_view defs_magic = "socketley-ft 2";

// The glob that matches every key under `prefix`, its own glob characters escaped.
std::string prefix_glob(std::string_view prefix)
{
    std::string g;
    for (const char c : prefix)
    {
        if (c == '*' || c == '?' || c == '[' || c == ']' || c == '\\')
            g += '\\';
        g += c;
    }
    g += '*';
    return g;
}

bool parse_num(std::string_view s, double& d)
{
    std::string t(s);
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
        t.pop_back();
    size_t b = 0;
    while (b < t.size() && (t[b] == ' ' || t[b] == '\t'))
        ++b;
    if (b >= t.size())
        return false;
    char* e = nullptr;
    d = std::strtod(t.c_str() + b, &e);
    return *e == 0 && !std::isnan(d);
}

constexpr size_t scan_page = 256;

}   // namespace

// ─── shared helpers ────────────────────────────────────────────────────────

namespace ftx
{

std::string cfg(std::string_view name)
{
    if (const ft_param* p = param_named(name))
        return param_value(*p).value_or(std::string());
    return {};
}

int64_t cfg_int(std::string_view name, int64_t dflt)
{
    const std::string v = cfg(name);
    int64_t n = 0;
    const auto r = std::from_chars(v.data(), v.data() + v.size(), n);
    return r.ec == std::errc{} ? n : dflt;
}

int64_t now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

int64_t now_us()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

std::string upper(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return o;
}

bool ieq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

std::string not_found(std::string_view name) { return "SEARCH_INDEX_NOT_FOUND Index not found: " + std::string(name); }

namespace
{

bool known_language(std::string_view l)
{
    static constexpr std::string_view langs[] = {"arabic",  "armenian", "basque",    "catalan",  "chinese",  "danish",
                                                 "dutch",   "english",  "finnish",   "french",   "german",   "greek",
                                                 "hindi",   "hungarian", "indonesian", "irish",  "italian",  "lithuanian",
                                                 "nepali",  "norwegian", "portuguese", "romanian", "russian", "serbian",
                                                 "spanish", "swedish",  "tamil",     "turkish",  "yiddish"};
    for (std::string_view x : langs)
        if (ieq(l, x))
            return true;
    return false;
}

bool num_whole(std::string_view s, int64_t& v)
{
    const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}

bool num_double(std::string_view s, double& d)
{
    if (s.empty())
        return false;
    std::string t(s);
    char* e = nullptr;
    d = std::strtod(t.c_str(), &e);
    return *e == 0;
}

bool vector_attrs(const std::vector<std::string>& a, size_t& i, rq::field_def& fd, std::string& err)
{
    const auto bad = [&](std::string m) {
        err = "SEARCH_PARSE_ARGS " + std::move(m);
        return false;
    };
    if (i >= a.size())
        return bad("Bad arguments for vector similarity algorithm: Expected an argument, but none provided");
    const std::string algo = upper(a[i]);
    if (algo != "FLAT" && algo != "HNSW" && algo != "SVS-VAMANA")
        return bad("Bad arguments for vector similarity algorithm: Unknown argument");
    ++i;
    if (i >= a.size())
        return bad("Bad arguments for vector similarity number of parameters: Expected an argument, but none provided");
    int64_t np = 0;
    if (!num_whole(a[i], np))
        return bad("Bad arguments for vector similarity number of parameters: Could not convert argument to expected type");
    if (np < 0 || np % 2 || static_cast<size_t>(np) > a.size() - i - 1)
        return bad("Bad arguments for vector similarity number of parameters: Expected an argument, but none provided");
    ++i;
    fd.vec.algo = algo;
    const std::string where = "Bad arguments for vector similarity " + algo + " index ";
    const size_t end = i + static_cast<size_t>(np);
    bool has_type = false, has_dim = false, has_metric = false;
    for (; i < end; i += 2)
    {
        const std::string k = upper(a[i]);
        const std::string& v = a[i + 1];
        int64_t n = 0;
        if (k == "TYPE")
        {
            const std::string t = upper(v);
            if (t != "FLOAT32" && t != "FLOAT64" && t != "FLOAT16" && t != "BFLOAT16" && t != "INT8" && t != "UINT8")
                return bad(where + "`TYPE`: Unknown argument");
            fd.vec.type = t;
            has_type = true;
        }
        else if (k == "DIM")
        {
            if (!num_whole(v, n))
                return bad(where + "`DIM`: Could not convert argument to expected type");
            if (n <= 0 || n > 32768)
                return bad(where + "`DIM`: Value is outside acceptable bounds");
            fd.vec.dim = static_cast<uint32_t>(n);
            has_dim = true;
        }
        else if (k == "DISTANCE_METRIC")
        {
            const std::string m = upper(v);
            if (m != "L2" && m != "IP" && m != "COSINE")
                return bad(where + "`DISTANCE_METRIC`: Unknown argument");
            fd.vec.metric = m;
            has_metric = true;
        }
        else if (k == "INITIAL_CAP" || k == "BLOCK_SIZE" || (algo == "HNSW" && (k == "M" || k == "EF_CONSTRUCTION" || k == "EF_RUNTIME")))
        {
            if (!num_whole(v, n))
                return bad(where + "`" + k + "`: Could not convert argument to expected type");
            if (n < 0)
                return bad(where + "`" + k + "`: Value is outside acceptable bounds");
        }
        else if (algo == "HNSW" && k == "EPSILON")
        {
            double d = 0;
            if (!num_double(v, d))
                return bad(where + "`" + k + "`: Could not convert argument to expected type");
        }
        else if (algo == "HNSW" && k == "COMPRESSION")
        {
            if (upper(v) != "SQ8")
                return bad(where + "`COMPRESSION`: Unknown argument");
        }
        else if (algo == "HNSW" && k == "TRAINING_THRESHOLD")
        {
            if (!num_whole(v, n))
                return bad(where + "`" + k + "`: Could not convert argument to expected type");
            if (n < 0)
                return bad(where + "`" + k + "`: Value is outside acceptable bounds");
        }
        else if (algo == "SVS-VAMANA" &&
                 (k == "COMPRESSION" || k == "CONSTRUCTION_WINDOW_SIZE" || k == "GRAPH_MAX_DEGREE" || k == "SEARCH_WINDOW_SIZE" ||
                  k == "EPSILON" || k == "TRAINING_THRESHOLD" || k == "REDUCE"))
        {
        }
        // A parameter another algorithm takes.
        else if (k == "M" || k == "EF_CONSTRUCTION" || k == "EF_RUNTIME" || k == "EPSILON" || k == "COMPRESSION" ||
                 k == "CONSTRUCTION_WINDOW_SIZE" || k == "GRAPH_MAX_DEGREE" || k == "SEARCH_WINDOW_SIZE" ||
                 k == "TRAINING_THRESHOLD" || k == "REDUCE")
            return bad("Bad arguments for algorithm " + algo + ": " + std::string(a[i]));
        else
            return bad(where + "`" + std::string(a[i]) + "`: Unknown argument");
        fd.vec.attrs.emplace_back(k, k == "TYPE" || k == "DISTANCE_METRIC" ? upper(v) : v);
    }
    if (!has_type)
        return bad("Missing mandatory parameter: cannot create " + algo + " index without specifying TYPE argument");
    if (!has_dim)
        return bad("Missing mandatory parameter: cannot create " + algo + " index without specifying DIM argument");
    if (!has_metric)
        return bad("Missing mandatory parameter: cannot create " + algo + " index without specifying DISTANCE_METRIC argument");
    if (algo == "HNSW")
    {
        bool comp = false, training = false;
        for (const auto& [k, v] : fd.vec.attrs)
            comp |= k == "COMPRESSION", training |= k == "TRAINING_THRESHOLD";
        if (comp && fd.vec.type != "FLOAT32" && fd.vec.type != "FLOAT16")
        {
            err = "SEARCH_QUERY_BAD COMPRESSION is only supported for FLOAT32 and FLOAT16 vector types";
            return false;
        }
        if (training && !comp)
        {
            err = "SEARCH_QUERY_BAD TRAINING_THRESHOLD is irrelevant when compression was not requested";
            return false;
        }
    }
    return true;
}

}   // namespace

bool parse_fields(const std::vector<std::string>& a, size_t i, rq::schema& s, std::string& err)
{
    const auto bad = [&](std::string m) {
        err = std::move(m);
        return false;
    };
    if (i >= a.size())
        return bad("SEARCH_PARSE_ARGS Fields arguments are missing");
    while (i < a.size())
    {
        rq::field_def fd;
        fd.path = a[i];
        fd.name = a[i];
        ++i;
        if (i < a.size() && ieq(a[i], "AS"))
        {
            if (i + 1 >= a.size())
                return bad("SEARCH_PARSE_ARGS Field `AS` does not have a type");
            fd.name = a[i + 1];
            i += 2;
        }
        if (i >= a.size())
            return bad("SEARCH_PARSE_ARGS Field `" + fd.name + "` does not have a type");
        const std::string t = upper(a[i]);
        if (t == "TEXT")
            fd.type = rq::ftype::text;
        else if (t == "TAG")
            fd.type = rq::ftype::tag;
        else if (t == "NUMERIC")
            fd.type = rq::ftype::numeric;
        else if (t == "GEO")
            fd.type = rq::ftype::geo;
        else if (t == "VECTOR")
            fd.type = rq::ftype::vector;
        else if (t == "GEOSHAPE")
            fd.type = rq::ftype::geoshape;
        else
            return bad("SEARCH_PARSE_ARGS Invalid field type for field `" + fd.path + "`");
        ++i;
        if (s.on == rq::on_type::json && fd.type == rq::ftype::tag)
            fd.separator = 0;
        if (fd.type == rq::ftype::vector && !vector_attrs(a, i, fd, err))
            return false;
        // The type's own options first, then SORTABLE and NOINDEX: a word after those starts the next field.
        for (bool more = true; more && i < a.size();)
        {
            const std::string o = upper(a[i]);
            more = false;
            if (fd.type == rq::ftype::text)
            {
                if (o == "NOSTEM")
                    fd.nostem = more = true, ++i;
                else if (o == "WEIGHT")
                {
                    double w = 0;
                    if (i + 1 >= a.size())
                        return bad("SEARCH_PARSE_ARGS Bad arguments for weight: Expected an argument, but none provided");
                    if (!num_double(a[i + 1], w))
                        return bad("SEARCH_PARSE_ARGS Bad arguments for weight: Could not convert argument to expected type");
                    if (w < 0)
                        return bad("SEARCH_PARSE_ARGS Bad arguments for weight: Value is outside acceptable bounds");
                    fd.weight = w;
                    i += 2;
                    more = true;
                }
                else if (o == "PHONETIC")
                {
                    if (i + 1 >= a.size())
                        return bad("SEARCH_PARSE_ARGS Bad arguments for PHONETIC: Expected an argument, but none provided");
                    const std::string m = lower(a[i + 1]);
                    if (m != "dm:en" && m != "dm:fr" && m != "dm:pt" && m != "dm:es")
                        return bad("SEARCH_QUERY_BAD Matcher Format: <2 chars algorithm>:<2 chars language>. Support "
                                   "algorithms: double metaphone (dm). Supported languages: English (en), French (fr), "
                                   "Portuguese (pt) and Spanish (es)");
                    fd.phonetic = m;
                    i += 2;
                    more = true;
                }
                else if (o == "WITHSUFFIXTRIE")
                    fd.suffixtrie = more = true, ++i;
                else if (o == "INDEXEMPTY")
                    fd.indexempty = more = true, ++i;
                else if (o == "INDEXMISSING")
                    fd.indexmissing = more = true, ++i;
            }
            else if (fd.type == rq::ftype::tag)
            {
                if (o == "SEPARATOR")
                {
                    if (i + 1 >= a.size())
                        return bad("SEARCH_PARSE_ARGS SEPARATOR requires an argument");
                    if (a[i + 1].size() != 1)
                        return bad("SEARCH_PARSE_ARGS Tag separator must be a single character. Got `%s`" + a[i + 1]);
                    fd.separator = a[i + 1][0];
                    i += 2;
                    more = true;
                }
                else if (o == "CASESENSITIVE")
                    fd.casesensitive = more = true, ++i;
                else if (o == "WITHSUFFIXTRIE")
                    fd.suffixtrie = more = true, ++i;
                else if (o == "INDEXEMPTY")
                    fd.indexempty = more = true, ++i;
                else if (o == "INDEXMISSING")
                    fd.indexmissing = more = true, ++i;
            }
            else if (fd.type == rq::ftype::geoshape)
            {
                if (o == "FLAT")
                    fd.geo_flat = more = true, ++i;
                else if (o == "SPHERICAL")
                    fd.geo_flat = false, more = true, ++i;
                else if (o == "INDEXMISSING")
                    fd.indexmissing = more = true, ++i;
            }
            else if (o == "INDEXMISSING")
                fd.indexmissing = more = true, ++i;
        }
        for (bool more = true; more && i < a.size();)
        {
            const std::string o = upper(a[i]);
            more = false;
            if (o == "SORTABLE" && fd.type != rq::ftype::vector && fd.type != rq::ftype::geoshape)
            {
                fd.sortable = more = true;
                ++i;
                if (i < a.size() && ieq(a[i], "UNF"))
                    fd.unf = true, ++i;
                // A number or a tag is kept as it came.
                if (fd.type == rq::ftype::numeric || fd.type == rq::ftype::tag)
                    fd.unf = fd.unf || fd.type == rq::ftype::numeric;
                // A JSON document's sortable values are always kept as written.
                fd.unf = fd.unf || s.on == rq::on_type::json;
            }
            else if (o == "NOINDEX")
                fd.noindex = more = true, ++i;
        }
        if (fd.noindex && fd.indexmissing)
            return bad("SEARCH_PARSE_ARGS 'Field cannot be defined with both `NOINDEX` and `INDEXMISSING` `" + fd.name + "` '");
        for (const rq::field_def& x : s.fields)
            if (x.name == fd.name || (x.path == fd.path && s.on == rq::on_type::hash && x.name == fd.name))
                return bad("SEARCH_QUERY_BAD Duplicate field in schema - " + fd.name);
        if (fd.type == rq::ftype::text)
        {
            int bits = 0;
            for (const rq::field_def& x : s.fields)
                bits += x.type == rq::ftype::text;
            if (bits >= (s.maxtextfields ? 128 : 32) && !s.maxtextfields)
                return bad("SEARCH_LIMIT_MAX Schema is limited to 32 TEXT fields");
            fd.text_bit = bits;
        }
        if (fd.sortable)
            fd.sort_slot = s.sort_slots++;
        s.fields.push_back(std::move(fd));
    }
    return true;
}

bool parse_definition(const std::vector<std::string>& a, rq::schema& s, std::string& err)
{
    const auto bad = [&](std::string m) {
        err = std::move(m);
        return false;
    };
    s = rq::schema{};
    s.stopwords = rq::default_stopwords();
    s.min_phonetic = static_cast<uint32_t>(std::max<int64_t>(0, cfg_int("MIN_PHONETIC_TERM_LEN", 3)));
    size_t i = 0;
    const auto count = [&](std::string_view what, int64_t& n) {
        if (i + 1 >= a.size())
            return bad("SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Expected an argument, but none provided");
        if (!num_whole(a[i + 1], n) || n < 0)
            return bad("SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Could not convert argument to expected type");
        if (static_cast<size_t>(n) > a.size() - i - 2)
            return bad("SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Expected an argument, but none provided");
        return true;
    };
    const auto text = [&](std::string_view what, std::string& v) {
        if (i + 1 >= a.size())
            return bad("SEARCH_PARSE_ARGS Bad arguments for " + std::string(what) + ": Expected an argument, but none provided");
        v = a[i + 1];
        i += 2;
        return true;
    };
    for (; i < a.size();)
    {
        const std::string w = upper(a[i]);
        if (w == "SCHEMA")
        {
            if (s.nofields && s.maxtextfields)
                return bad("SEARCH_QUERY_BAD MAXTEXTFIELDS cannot be used with NOFIELDS");
            return parse_fields(a, i + 1, s, err);
        }
        if (w == "ON")
        {
            if (i + 1 >= a.size())
                return bad("SEARCH_PARSE_ARGS Bad arguments for ON: Expected an argument, but none provided");
            const std::string t = upper(a[i + 1]);
            if (t == "HASH")
                s.on = rq::on_type::hash;
            else if (t == "JSON")
                s.on = rq::on_type::json;
            else
                return bad("SEARCH_ADD_ARGS Invalid rule type: " + a[i + 1]);
            i += 2;
        }
        else if (w == "PREFIX")
        {
            int64_t n = 0;
            if (!count("PREFIX", n))
                return false;
            for (int64_t k = 0; k < n; ++k)
                s.prefixes.push_back(a[i + 2 + static_cast<size_t>(k)]);
            i += 2 + static_cast<size_t>(n);
        }
        else if (w == "FILTER")
        {
            if (!text("FILTER", s.filter))
                return false;
            rq::expr_ptr e;
            if (!rq::parse_expr(s.filter, nullptr, e, err))
                return false;
        }
        else if (w == "LANGUAGE")
        {
            std::string l;
            if (!text("LANGUAGE", l))
                return false;
            if (!known_language(l))
                return bad("SEARCH_ADD_ARGS Invalid language");
            s.language = lower(l);
        }
        else if (w == "LANGUAGE_FIELD")
        {
            if (!text("LANGUAGE_FIELD", s.language_field))
                return false;
        }
        else if (w == "SCORE")
        {
            std::string v;
            if (!text("SCORE", v))
                return false;
            double d = 0;
            if (!num_double(v, d) || d < 0 || d > 1)
                return bad("SEARCH_ADD_ARGS Invalid score");
            s.default_score = d;
        }
        else if (w == "SCORE_FIELD")
        {
            if (!text("SCORE_FIELD", s.score_field))
                return false;
        }
        else if (w == "PAYLOAD_FIELD")
        {
            if (!text("PAYLOAD_FIELD", s.payload_field))
                return false;
        }
        else if (w == "MAXTEXTFIELDS")
            s.maxtextfields = true, ++i;
        else if (w == "TEMPORARY")
        {
            if (i + 1 >= a.size())
                return bad("SEARCH_PARSE_ARGS Bad arguments for TEMPORARY: Expected an argument, but none provided");
            if (!num_whole(a[i + 1], s.temporary_secs) || s.temporary_secs < 0)
                return bad("SEARCH_PARSE_ARGS Bad arguments for TEMPORARY: Could not convert argument to expected type");
            s.temporary = true;
            i += 2;
        }
        else if (w == "NOOFFSETS")
            s.nooffsets = true, ++i;
        else if (w == "NOHL")
            s.nohl = true, ++i;
        else if (w == "NOFIELDS")
            s.nofields = true, ++i;
        else if (w == "NOFREQS")
            s.nofreqs = true, ++i;
        else if (w == "SKIPINITIALSCAN")
            s.skip_initial_scan = true, ++i;
        else if (w == "INDEXALL")
        {
            if (i + 1 >= a.size())
                return bad("SEARCH_PARSE_ARGS Bad arguments for INDEXALL: Expected an argument, but none provided");
            if (ieq(a[i + 1], "ENABLE"))
                s.indexall = true;
            else if (ieq(a[i + 1], "DISABLE"))
                s.indexall = false;
            else
                return bad("SEARCH_PARSE_ARGS Bad arguments for INDEXALL: Unknown argument");
            i += 2;
        }
        else if (w == "STOPWORDS")
        {
            int64_t n = 0;
            if (!count("STOPWORDS", n))
                return false;
            s.custom_stopwords = true;
            s.stopwords.clear();
            for (int64_t k = 0; k < n; ++k)
                s.stopwords.push_back(lower(a[i + 2 + static_cast<size_t>(k)]));
            i += 2 + static_cast<size_t>(n);
        }
        else if (w == "ASYNC" || w == "NOHL")
            ++i;
        else
            return bad("SEARCH_ARG_UNRECOGNIZED Unknown argument `" + a[i] + "`");
    }
    return bad("SEARCH_PARSE_ARGS No schema found");
}

bool hash_path(const cache_store& st, const std::string& key, const std::string& name,
               std::vector<socketley::json::jnode>& out)
{
    if (!name.starts_with("$.") || st.hget(key, name))
        return false;
    const size_t end = name.find_first_of(".[", 2);
    const std::string field = name.substr(2, end == std::string::npos ? std::string::npos : end - 2);
    const auto v = field.empty() ? std::nullopt : st.hget(key, field);
    if (!v)
        return true;
    if (end == std::string::npos)
    {
        out.push_back(socketley::json::jnode::string(*v));
        return true;
    }
    socketley::json::jpath jp;
    socketley::json::jnode root;
    std::string err;
    if (jp.compile("$" + name.substr(end), err) && socketley::json::parse(*v, root, err))
        jp.values(root, out);
    return true;
}

}   // namespace ftx

// ─── CONFIG's search-* parameters ──────────────────────────────────────────

bool cache_ft_config_get(std::string_view name, std::string& out)
{
    const ft_param* p = param_of_search(name);
    if (!p)
        return false;
    const std::optional<std::string> v = param_value(*p);
    out = v.value_or(std::string());
    if (is_bool_param(*p))
        out = out == "true" ? "yes" : "no";
    else if (out == "unlimited")
        out = "2147483648";
    return true;
}

namespace
{

// The bounds CONFIG SET holds a search-* number to, as Redis's module declares them.
std::pair<int64_t, int64_t> config_bounds(std::string_view name)
{
    constexpr int64_t top = INT64_MAX;
    struct bound
    {
        std::string_view name;
        int64_t lo, hi;
    };
    static constexpr bound bounds[] = {
        {"DEFAULT_DIALECT", 1, 4},         {"MINPREFIX", 1, top},           {"BM25STD_TANH_FACTOR", 1, 10000},
        {"MINSTEMLEN", 2, 4294967295LL},   {"CURSOR_MAX_IDLE", 1, top},     {"WORKERS", 0, 16},
        {"MAXPREFIXEXPANSIONS", 1, top},   {"MAXEXPANSIONS", 1, top},       {"FORK_GC_RUN_INTERVAL", 1, top},
        {"UNION_ITERATOR_HEAP", 1, top}};
    for (const bound& b : bounds)
        if (b.name == name)
            return {b.lo, b.hi};
    return {0, top};
}

}   // namespace

bool cache_ft_config_set(std::string_view name, std::string_view value, std::string& why, bool& known, bool apply)
{
    const ft_param* p = param_of_search(name);
    known = p != nullptr;
    if (!p)
        return true;
    std::string stored;
    std::string v(value);
    if (p->name == "MAXAGGREGATERESULTS" && v == "2147483648")
        v = "-1";
    ft_param relaxed = *p;
    relaxed.fixed = false;
    // A number: CONFIG's own bounds and words, the result limits taking -1 for unlimited.
    if (is_num_param(*p) && !is_bool_param(*p))
    {
        int64_t n = 0;
        const auto r = std::from_chars(v.data(), v.data() + v.size(), n);
        if (r.ec != std::errc{} || r.ptr != v.data() + v.size())
        {
            why = "argument couldn't be parsed into an integer";
            return false;
        }
        const bool limit = p->name == "MAXAGGREGATERESULTS" || p->name == "MAXSEARCHRESULTS";
        if (limit && n < -1)
        {
            why = std::string(p->search) + ": value " + v + " is out of range";
            return false;
        }
        const auto [lo, hi] = config_bounds(p->name);
        if (!limit && (n < lo || n > hi))
        {
            why = "argument must be between " + std::to_string(lo) + " and " + std::to_string(hi) + " inclusive";
            return false;
        }
        stored = limit && n == -1 ? "unlimited" : std::to_string(n);
        if (apply)
            param_store(*p, stored);
        return true;
    }
    if (!param_check(relaxed, v, stored, why))
    {
        // CONFIG's own words for a value it refuses.
        why = is_bool_param(*p) ? "argument must be 'yes' or 'no'" : "argument couldn't be parsed into an integer";
        return false;
    }
    if (apply)
        param_store(*p, stored);
    return true;
}

// ─── the index's life ──────────────────────────────────────────────────────

cache_ft::cache_ft(cache_store& store, std::string defs_path, std::string shared_path)
    : m_store(store), m_defs_path(std::move(defs_path)), m_shared_path(std::move(shared_path))
{
}

cache_ft::~cache_ft()
{
    m_store.log_evictions(nullptr);
}

bool cache_ft::writes(std::string_view verb)
{
    const std::string v = ftx::lower(verb);
    return v == "ft.create" || v == "ft.dropindex" || v == "ft.alter" || v == "ft.synupdate" || v == "ft.dictadd" ||
           v == "ft.dictdel" || v == "ft.aliasadd" || v == "ft.aliasdel" || v == "ft.aliasupdate" || v == "ft._createifnx" ||
           v == "ft._alterifnx" || v == "ft._dropindexifx" || v == "ft._dropifx" || v == "ft._aliasaddifnx" ||
           v == "ft._aliasdelifx" || v == "ft.drop" || v == "ft.add" || v == "ft.safeadd" || v == "ft.del" ||
           (v == "ft.config");
}

bool cache_ft::grows(std::string_view verb)
{
    const std::string v = ftx::lower(verb);
    return v == "ft.create" || v == "ft.alter" || v == "ft.synupdate" || v == "ft.dictadd" || v == "ft._createifnx" ||
           v == "ft._alterifnx" || v == "ft.add" || v == "ft.safeadd" || v == "ft.aliasadd" || v == "ft.aliasupdate";
}

bool cache_ft::gathers(std::string_view verb)
{
    const std::string v = ftx::lower(verb);
    if (v == "ft.add" || v == "ft.safeadd" || v == "ft.del" || v == "ft.get" || v.starts_with("ft.sug") ||
        v == "ft.cursor" || v == "ft.explain" || v == "ft.explaincli" || v == "ft._list" || v == "ft.dictdump" ||
        v == "ft.syndump" || v == "ft.aliaslist")
        return false;
    return v.starts_with("ft.") || v.starts_with("ft._");
}

bool cache_ft::matches(const ft_index& f, std::string_view key) const
{
    const rq::schema& s = f.ix->spec();
    if (s.prefixes.empty())
        return true;
    for (const std::string& p : s.prefixes)
        if (key.starts_with(p))
            return true;
    return false;
}

void cache_ft::touched(std::string_view key)
{
    if (m_indexes.empty())
        return;
    bool any = false;
    for (const auto& [name, f] : m_indexes)
        if (matches(*f, key))
        {
            any = true;
            break;
        }
    if (!any)
        return;
    std::string k(key);
    if (const auto it = m_noted_id.find(k); it != m_noted_id.end())
    {
        m_noted.erase(it->second);
        m_noted_id.erase(it);
    }
    const uint64_t id = next_doc_id();
    m_noted.emplace(id, k);
    m_noted_id.emplace(std::move(k), id);
}

void cache_ft::ttl_touched(std::string_view key)
{
    if (!m_indexes.empty())
        m_ttl_noted.emplace(key);
}

void cache_ft::touched_all()
{
    m_noted.clear();
    m_noted_id.clear();
    for (auto& [name, f] : m_indexes)
    {
        rq::schema s = f->ix->spec();
        auto syn = f->ix->synonyms();
        f->ix = std::make_unique<rq::index>(std::move(s));
        f->ix->synonyms() = std::move(syn);
        f->scanning = true;
        f->scan_from = last_doc_id();
        f->scan_prefix = 0;
        f->scan_cursor = 0;
    }
}

namespace
{

// A JSON value taken into a field's input as its type reads it, an array item by item.
void take_json(const rq::field_def& fd, const socketley::json::jnode& v, rq::field_input& fi)
{
    if (v.is_null())
        return;
    if (v.is_array() && fd.type != rq::ftype::vector)
    {
        for (const auto& x : v.a().items)
            take_json(fd, x, fi);
        return;
    }
    fi.present = true;
    switch (fd.type)
    {
        case rq::ftype::text:
        case rq::ftype::geo:
        case rq::ftype::geoshape:
            if (v.is_string())
                fi.strs.push_back(v.s());
            else if (fi.bad.empty())
                fi.bad = "Invalid JSON type: String type can represent only TEXT, TAG, GEO or GEOMETRY field";
            break;
        case rq::ftype::tag:
            if (v.is_string())
                fi.strs.push_back(v.s());
            else if (v.is_bool())
                fi.strs.push_back(v.b() ? "true" : "false");
            else if (fi.bad.empty())
                fi.bad = "Invalid JSON type: Numeric type can represent only NUMERIC field";
            break;
        case rq::ftype::numeric:
            if (v.is_number())
                fi.nums.push_back(v.num());
            else if (fi.bad.empty())
                fi.bad = "Invalid JSON type: String type can represent only TEXT, TAG, GEO or GEOMETRY field";
            break;
        case rq::ftype::vector:
            if (v.is_array())
            {
                for (const auto& x : v.a().items)
                {
                    if (x.is_number())
                        fi.nums.push_back(x.num());
                    else if (x.is_array())
                        for (const auto& y : x.a().items)
                            fi.nums.push_back(y.is_number() ? y.num() : 0);
                }
            }
            else if (fi.bad.empty())
                fi.bad = "Invalid JSON type: Expected an array for a VECTOR field";
            break;
    }
}

}   // namespace

void cache_ft::reindex(ft_index& f, const std::string& key, uint64_t id)
{
    const rq::schema& s = f.ix->spec();
    m_store.check_expiry(key);
    rq::doc_input d;
    d.key = key;
    d.score = s.default_score;
    d.language = s.language;
    d.f.resize(s.fields.size());
    const int64_t t0 = ftx::now_ms();
    if (s.on == rq::on_type::hash)
    {
        const hash_inner* h = m_store.hash_ptr(key);
        if (!h)
        {
            f.ix->remove(key);
            return;
        }
        // FILTER: an expression over the hash's fields.
        if (f.filter)
        {
            rq::expr_env env;
            // A field the hash lacks fails the expression, and the document stays out.
            env.prop = [&](const std::string& p, rq::value& out, std::string&) {
                const auto v = m_store.hget(key, p);
                out = v ? rq::value::string(std::string(*v)) : rq::value{};
                return v.has_value();
            };
            rq::value r;
            std::string why;
            if (!rq::eval_expr(*f.filter, env, r, why) || !rq::truthy(r))
            {
                f.ix->remove(key);
                return;
            }
        }
        const std::string& sf = s.score_field.empty() ? std::string("__score") : s.score_field;
        if (const auto v = m_store.hget(key, sf))
        {
            double sc = 0;
            if (parse_num(*v, sc) && sc >= 0 && sc <= 1)
                d.score = sc;
        }
        const std::string& lf = s.language_field.empty() ? std::string("__language") : s.language_field;
        if (const auto v = m_store.hget(key, lf))
            d.language = ftx::lower(*v);
        const std::string& pf = s.payload_field.empty() ? std::string("__payload") : s.payload_field;
        if (const auto v = m_store.hget(key, pf))
            d.payload = std::string(*v);
        for (size_t i = 0; i < s.fields.size(); ++i)
        {
            const rq::field_def& fd = s.fields[i];
            const auto v = m_store.hget(key, fd.path);
            if (!v)
            {
                std::vector<socketley::json::jnode> vs;
                if (ftx::hash_path(m_store, key, fd.path, vs))
                    for (const auto& x : vs)
                        take_json(fd, x, d.f[i]);
                continue;
            }
            rq::field_input& fi = d.f[i];
            fi.present = true;
            if (fd.type == rq::ftype::numeric)
            {
                double x = 0;
                if (!parse_num(*v, x))
                    fi.bad = "Invalid numeric value: '" + std::string(*v) + "'";
                else
                    fi.nums.push_back(x);
            }
            else
                fi.strs.emplace_back(*v);
        }
    }
    else
    {
        bool wrong = false;
        const ext_object* o = m_store.ext_get(key, ext_kind::json, wrong);
        const socketley::json::jnode* root = o ? cache_json_document(o) : nullptr;
        if (!root)
        {
            f.ix->remove(key);
            return;
        }
        if (f.filter)
        {
            rq::expr_env env;
            env.prop = [&](const std::string& p, rq::value& out, std::string&) {
                out = rq::value{};
                socketley::json::jpath jp;
                std::string e;
                if (!jp.compile(p.starts_with("$") ? p : "$." + p, e))
                    return true;
                std::vector<socketley::json::jnode> vs;
                jp.values(*root, vs);
                if (vs.empty())
                    return true;
                if (vs[0].is_string())
                    out = rq::value::string(vs[0].s());
                else if (vs[0].is_number())
                    out = rq::value::number(vs[0].num());
                return true;
            };
            rq::value r;
            std::string why;
            if (!rq::eval_expr(*f.filter, env, r, why) || !rq::truthy(r))
            {
                f.ix->remove(key);
                return;
            }
        }
        const auto path_text = [&](const std::string& p, std::string& out) {
            socketley::json::jpath jp;
            std::string e;
            if (p.empty() || !jp.compile(p, e))
                return false;
            std::vector<socketley::json::jnode> vs;
            jp.values(*root, vs);
            if (vs.empty() || !vs[0].is_string())
                return false;
            out = vs[0].s();
            return true;
        };
        std::string t;
        if (path_text(s.score_field, t))
        {
            double sc = 0;
            if (parse_num(t, sc))
                d.score = sc;
        }
        if (path_text(s.language_field, t))
            d.language = ftx::lower(t);
        if (path_text(s.payload_field, t))
            d.payload = t;
        for (size_t i = 0; i < s.fields.size() && i < f.paths.size(); ++i)
        {
            const rq::field_def& fd = s.fields[i];
            std::vector<socketley::json::jnode> vs;
            f.paths[i].values(*root, vs);
            rq::field_input& fi = d.f[i];
            for (const auto& v : vs)
                take_json(fd, v, fi);
        }
    }
    if (id <= f.ix->last_id())
        id = next_doc_id();
    std::string why;
    if (!f.ix->put(d, id, why))
    {
        ++f.failures;
        f.last_error = why;
        f.last_error_key = key;
        for (size_t i = 0; i < d.f.size() && i < f.field_failures.size(); ++i)
            if (!d.f[i].bad.empty() || (s.fields[i].type == rq::ftype::vector && d.f[i].present))
            {
                if (d.f[i].bad.empty() && why.find("vector") == std::string::npos && why.find("Vector") == std::string::npos)
                    continue;
                ++f.field_failures[i];
                f.field_error[i] = why;
                f.field_error_key[i] = key;
                break;
            }
    }
    f.indexing_ms += static_cast<double>(ftx::now_ms() - t0);
}

bool cache_ft::scan(ft_index& f, int64_t until_us)
{
    const rq::schema& s = f.ix->spec();
    cache_store::scan_filter filter;
    if (s.on == rq::on_type::hash)
        filter.type_map = cache_store::scan_map_of_type("hash");
    else
    {
        filter.type_map = 6;
        filter.ext_kind = static_cast<uint8_t>(ext_kind::json);
    }
    const auto now_us = [] {
        return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count();
    };
    std::vector<std::string> keys;
    while (f.scanning)
    {
        const size_t prefixes = std::max<size_t>(1, s.prefixes.size());
        const std::string glob = prefix_glob(s.prefixes.empty() ? std::string_view() : std::string_view(s.prefixes[f.scan_prefix]));
        {
            // Copied out before any is read: reading one may drop an expired key and move the others' names.
            std::vector<std::string_view> page;
            f.scan_cursor = m_store.scan(f.scan_cursor, glob, scan_page, page, filter);
            keys.assign(page.begin(), page.end());
        }
        for (const std::string& key : keys)
        {
            // A key written since is taken up in its own turn, or was already.
            if (m_noted_id.count(key) || (f.ix->has(key) && f.ix->id_of(key) > f.scan_from))
                continue;
            reindex(f, key, next_doc_id());
            ++f.scanned;
        }
        if (f.scan_cursor == 0 && ++f.scan_prefix >= prefixes)
            f.scanning = false;
        if (now_us() >= until_us)
            break;
    }
    if (!f.scanning)
        account();
    return !f.scanning;
}

void cache_ft::catch_up()
{
    // The keys the memory limit took since the last answer, each noted as a write of it is.
    if (const uint64_t ev = m_store.evicted(); ev != m_evicted_seen)
    {
        if (ev - m_evicted_seen != m_evicted.size())
            touched_all();
        else
            for (const std::string& k : m_evicted)
                touched(k);
        m_evicted.clear();
        m_evicted_seen = ev;
    }
    m_store.log_evictions(m_indexes.empty() ? nullptr : &m_evicted);
    // The keys given a time to live: one that has gone takes its document with it, as Redis drops an expired one.
    for (auto it = m_ttl_noted.begin(); it != m_ttl_noted.end();)
    {
        m_store.check_expiry(*it);
        const int64_t ttl = m_store.get_pttl(*it);
        if (ttl == -2)
            touched(*it);
        if (ttl < 0)
            it = m_ttl_noted.erase(it);
        else
            ++it;
    }
    if (!m_noted.empty())
    {
        const auto noted = std::move(m_noted);
        m_noted.clear();
        m_noted_id.clear();
        for (const auto& [id, key] : noted)
            for (auto& [name, f] : m_indexes)
                if (matches(*f, key))
                    reindex(*f, key, id);
    }
    account();
    // TEMPORARY indexes past their idle time are dropped.
    const int64_t now = ftx::now_ms();
    for (auto it = m_indexes.begin(); it != m_indexes.end();)
    {
        const rq::schema& s = it->second->ix->spec();
        if (s.temporary && now - it->second->last_use_ms > s.temporary_secs * 1000)
        {
            const std::string name = it->first;
            ++it;
            drop(name);
            save();
        }
        else
            ++it;
    }
}

void cache_ft::catch_up(ft_index& f)
{
    catch_up();
    // A small index is read whole before it answers; a large one goes on in the ticks.
    if (f.scanning)
    {
        const int64_t until = std::chrono::duration_cast<std::chrono::microseconds>(
                                  std::chrono::steady_clock::now().time_since_epoch())
                                  .count() +
                              2000;
        scan(f, until);
    }
    f.last_use_ms = ftx::now_ms();
    collect(f, ftx::now_us() + 1000);
}

void cache_ft::collect(ft_index& f, int64_t until_us)
{
    // A cycle begins once enough documents wait and its interval has passed, as the fork GC's does, and not while the
    // keys are read again, which leaves each document's old entries dead as it goes.
    if (!f.ix->collecting())
    {
        const int64_t now = ftx::now_ms();
        if (f.scanning || f.ix->dead() == 0 ||
            f.ix->dead() < static_cast<size_t>(ftx::cfg_int("FORK_GC_CLEAN_THRESHOLD", 100)) ||
            now - f.last_gc_ms < ftx::cfg_int("FORK_GC_RUN_INTERVAL", 30) * 1000)
            return;
        f.last_gc_ms = now;
    }
    const auto t0 = std::chrono::steady_clock::now();
    if (f.ix->collect_step([&] { return ftx::now_us() >= until_us; }))
        ++f.gc_cycles;
    f.gc_ms += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

bool cache_ft::busy() const
{
    for (const auto& [name, f] : m_indexes)
        if (f->scanning || f->ix->collecting())
            return true;
    return false;
}

bool cache_ft::work(int64_t budget_us)
{
    const int64_t until = std::chrono::duration_cast<std::chrono::microseconds>(
                              std::chrono::steady_clock::now().time_since_epoch())
                              .count() +
                          budget_us;
    catch_up();
    for (auto& [name, f] : m_indexes)
        if (f->scanning && !scan(*f, until))
            return true;
    for (auto& [name, f] : m_indexes)
        collect(*f, until);
    return busy();
}

cache_ft::ft_index* cache_ft::find(std::string_view name)
{
    if (const auto it = m_indexes.find(std::string(name)); it != m_indexes.end())
        return it->second.get();
    if (const auto a = m_aliases.find(std::string(name)); a != m_aliases.end())
        if (const auto it = m_indexes.find(a->second); it != m_indexes.end())
            return it->second.get();
    return nullptr;
}

// The name is a copy, since a caller's may be the dropped index's own.
void cache_ft::drop(std::string name)
{
    m_indexes.erase(name);
    account();
    for (auto it = m_aliases.begin(); it != m_aliases.end();)
        it = it->second == name ? m_aliases.erase(it) : std::next(it);
    if (m_indexes.empty())
        m_store.log_evictions(nullptr);
}

// ─── persistence ───────────────────────────────────────────────────────────

void cache_ft::save()
{
    if (m_defs_path.empty())
        return;
    std::string out;
    put_record(out, {defs_magic});
    for (const auto& [name, f] : m_indexes)
    {
        std::vector<std::string_view> parts{"I", name};
        parts.insert(parts.end(), f->definition.begin(), f->definition.end());
        put_record(out, parts);
        std::map<std::string, std::vector<std::string>> groups;
        for (const auto& [term, gs] : f->ix->synonyms())
            for (const std::string& g : gs)
                groups[g].push_back(term);
        for (const auto& [g, terms] : groups)
        {
            parts.assign({"S", name, g});
            parts.insert(parts.end(), terms.begin(), terms.end());
            put_record(out, parts);
        }
    }
    for (const auto& [alias, name] : m_aliases)
        put_record(out, {"L", alias, name});
    for (const auto& [d, terms] : m_dicts)
    {
        std::vector<std::string_view> parts{"D", d};
        parts.insert(parts.end(), terms.begin(), terms.end());
        put_record(out, parts);
    }
    std::string why;
    m_defs_whole = m_defs_added = 0;
    if (!socketley::replace_file(m_defs_path, out, socketley::durability::none, &why))
        std::cerr << "[cache] the FT.* definitions were not written: " << why << "\n";
    else
        m_defs_whole = out.size();
}

void cache_ft::append(const std::vector<std::string_view>& parts)
{
    if (m_defs_path.empty())
        return;
    std::string out;
    put_record(out, parts);
    // The file written whole where it is not known to end at a record, and once what was added outweighs it.
    if (m_defs_whole == 0 || m_defs_added + out.size() > std::max<size_t>(m_defs_whole, 64 * 1024))
        return save();
    const int fd = ::open(m_defs_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    const bool put = fd >= 0 && ::write(fd, out.data(), out.size()) == static_cast<ssize_t>(out.size());
    if (fd >= 0)
        ::close(fd);
    if (!put)
        return save();
    m_defs_added += out.size();
}

void cache_ft::account()
{
    size_t bytes = 0;
    for (const auto& [name, f] : m_indexes)
        bytes += f->ix->heap_bytes();
    m_store.set_external_memory(bytes);
}

namespace
{

std::unique_ptr<cache_ft::ft_index> make_index(const std::string& name, const std::vector<std::string>& def, std::string& err)
{
    rq::schema s;
    if (!ftx::parse_definition(def, s, err))
        return nullptr;
    auto f = std::make_unique<cache_ft::ft_index>();
    f->name = name;
    f->definition = def;
    if (!s.filter.empty() && !rq::parse_expr(s.filter, nullptr, f->filter, err))
        return nullptr;
    if (s.on == rq::on_type::json)
        for (const rq::field_def& fd : s.fields)
        {
            socketley::json::jpath p;
            std::string e;
            if (!p.compile(fd.path, e))
            {
                err = "SEARCH_PATH_BAD Invalid JSONPath '" + fd.path + "' in attribute '" + fd.name + "' in index '" + name + "'";
                return nullptr;
            }
            f->paths.push_back(std::move(p));
        }
    f->field_failures.assign(s.fields.size(), 0);
    f->field_error.assign(s.fields.size(), std::string());
    f->field_error_key.assign(s.fields.size(), std::string());
    f->scanning = !s.skip_initial_scan;
    f->ix = std::make_unique<rq::index>(std::move(s));
    f->last_use_ms = ftx::now_ms();
    return f;
}

}   // namespace

void cache_ft::load()
{
    m_loaded = true;
    if (m_defs_path.empty())
        return;
    std::string in, why;
    if (!socketley::read_file(m_defs_path, in, {.missing_ok = true, .max_bytes = size_t{1} << 30}, &why))
    {
        std::cerr << "[cache] the FT.* definitions were not read: " << why << "\n";
        return;
    }
    // A shard without its own file yet reads the one all shards once shared, and writes its own whole next time.
    bool shared = false;
    if (in.empty() && !m_shared_path.empty())
    {
        if (!socketley::read_file(m_shared_path, in, {.missing_ok = true, .max_bytes = size_t{1} << 30}, &why))
        {
            std::cerr << "[cache] the FT.* definitions were not read: " << why << "\n";
            return;
        }
        shared = !in.empty();
    }
    std::vector<std::string_view> records;
    for (std::string_view rest = in; !rest.empty();)
    {
        size_t len = 0;
        const auto r = std::from_chars(rest.data(), rest.data() + rest.size(), len);
        const size_t head = static_cast<size_t>(r.ptr - rest.data()) + 1;
        if (r.ec != std::errc{} || r.ptr == rest.data() || head > rest.size() || *r.ptr != ':' || rest.size() - head < len)
            break;
        records.push_back(rest.substr(head, len));
        rest.remove_prefix(head + len);
        // Records are put at its end only while it ends at one: half a record there makes the next change write it whole.
        if (rest.empty() && !shared)
            m_defs_whole = in.size();
    }
    std::vector<std::string_view> head;
    if (records.empty() || !socketley::stream_args_decode(records[0], head) || head.size() != 1 || head[0] != defs_magic)
    {
        if (!in.empty())
            std::cerr << "[cache] " << m_defs_path << " is no FT.* definitions file of this version, left unread\n";
        return;
    }
    for (size_t r = 1; r < records.size(); ++r)
    {
        std::vector<std::string_view> parts;
        if (!socketley::stream_args_decode(records[r], parts) || parts.size() < 2)
            continue;
        if (parts[0] == "I")
        {
            std::vector<std::string> def(parts.begin() + 2, parts.end());
            if (auto f = make_index(std::string(parts[1]), def, why))
            {
                // The keys are read again whole, as they were when it was made.
                f->scanning = true;
                f->scan_from = last_doc_id();
                m_indexes[std::string(parts[1])] = std::move(f);
            }
        }
        else if (parts[0] == "S" && parts.size() >= 3)
        {
            if (auto it = m_indexes.find(std::string(parts[1])); it != m_indexes.end())
                for (size_t i = 3; i < parts.size(); ++i)
                    it->second->ix->synonyms()[std::string(parts[i])].push_back(std::string(parts[2]));
        }
        else if (parts[0] == "L" && parts.size() == 3)
            m_aliases[std::string(parts[1])] = std::string(parts[2]);
        else if (parts[0] == "D" || parts[0] == "A")
            m_dicts[std::string(parts[1])].insert(parts.begin() + 2, parts.end());
        else if (parts[0] == "R")
        {
            auto& d = m_dicts[std::string(parts[1])];
            for (size_t i = 2; i < parts.size(); ++i)
                d.erase(std::string(parts[i]));
            if (d.empty())
                m_dicts.erase(std::string(parts[1]));
        }
    }
}

void cache_ft::commands(std::vector<std::vector<std::string>>& out)
{
    if (!m_loaded)
        load();
    for (const auto& [name, f] : m_indexes)
    {
        std::vector<std::string> c{"FT.CREATE", name};
        c.insert(c.end(), f->definition.begin(), f->definition.end());
        out.push_back(std::move(c));
        std::map<std::string, std::vector<std::string>> groups;
        for (const auto& [term, gs] : f->ix->synonyms())
            for (const std::string& g : gs)
                groups[g].push_back(term);
        for (const auto& [g, terms] : groups)
        {
            // Without SKIPINITIALSCAN: what the follower indexed before it took the group is read again with it.
            std::vector<std::string> s{"FT.SYNUPDATE", name, g};
            s.insert(s.end(), terms.begin(), terms.end());
            out.push_back(std::move(s));
        }
    }
    for (const auto& [alias, name] : m_aliases)
        out.push_back({"FT.ALIASADD", alias, name});
    for (const auto& [d, terms] : m_dicts)
    {
        if (terms.empty())
            continue;
        std::vector<std::string> c{"FT.DICTADD", d};
        c.insert(c.end(), terms.begin(), terms.end());
        out.push_back(std::move(c));
    }
}

void cache_ft::reset()
{
    m_dialects_used = 0;
    m_indexes.clear();
    m_aliases.clear();
    m_dicts.clear();
    m_ttl_noted.clear();
    m_noted.clear();
    m_noted_id.clear();
    m_store.log_evictions(nullptr);
    m_loaded = true;
    account();
    save();
}

// ─── definitions ───────────────────────────────────────────────────────────

void cache_ft::create(const std::string_view* args, int argc, std::string& rb, bool ifnx)
{
    const std::string name(args[1]);
    if (m_indexes.count(name))
    {
        if (ifnx)
            return resp::encode_ok_into(rb);
        return error(rb, "SEARCH_INDEX_EXISTS Index already exists");
    }
    std::vector<std::string> def(args + 2, args + argc);
    std::string why;
    auto f = make_index(name, def, why);
    if (!f)
        return error(rb, why);
    ++f->admin_ops;
    ft_index& born = *(m_indexes[name] = std::move(f));
    save();
    catch_up(born);
    resp::encode_ok_into(rb);
}

void cache_ft::alter(const std::string_view* args, int argc, std::string& rb, bool ifnx)
{
    ft_index* f = find(args[1]);
    if (!f)
        return error(rb, ftx::not_found(args[1]));
    int i = 2;
    bool skip = false;
    if (i < argc && ftx::ieq(args[i], "SKIPINITIALSCAN"))
        skip = true, ++i;
    if (i >= argc || !ftx::ieq(args[i], "SCHEMA"))
        return error(rb, "SEARCH_PARSE_ARGS Unknown argument `" + std::string(i < argc ? args[i] : "") + "`");
    ++i;
    if (i >= argc || !ftx::ieq(args[i], "ADD"))
        return error(rb, "SEARCH_PARSE_ARGS Unknown action passed to ALTER SCHEMA");
    ++i;
    std::vector<std::string> fields(args + i, args + argc);
    rq::schema s = f->ix->spec();
    std::string why;
    if (!ftx::parse_fields(fields, 0, s, why))
    {
        if (ifnx && why.find("Duplicate field") != std::string::npos)
            return resp::encode_ok_into(rb);
        return error(rb, why);
    }
    // The definition grows by the new fields, so a start reads it back as it is now.
    std::vector<std::string> def = f->definition;
    def.insert(def.end(), fields.begin(), fields.end());
    auto made = make_index(f->name, def, why);
    if (!made)
        return error(rb, why);
    made->ix->synonyms() = f->ix->synonyms();
    made->admin_ops = f->admin_ops + 1;
    made->uses = f->uses;
    std::copy(std::begin(f->dialects), std::end(f->dialects), std::begin(made->dialects));
    if (skip)
    {
        // The documents indexed so far stay as they are, the new fields read only from writes on.
        made->ix = std::move(f->ix);
        made->ix->spec_mut() = std::move(s);
        made->scanning = false;
    }
    else
    {
        made->scanning = true;
        made->scan_from = last_doc_id();
    }
    const std::string name = f->name;
    m_indexes[name] = std::move(made);
    save();
    catch_up(*m_indexes[name]);
    resp::encode_ok_into(rb);
}

void cache_ft::dropindex(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed,
                         bool legacy, bool ifx)
{
    ft_index* f = argc >= 2 ? find(args[1]) : nullptr;
    if (!f || f->name != args[1])
    {
        if (ifx)
            return resp::encode_ok_into(rb);
        return error(rb, ftx::not_found(args[1]));
    }
    catch_up(*f);
    bool dd = legacy;
    for (int i = 2; i < argc; ++i)
    {
        if (!legacy && ftx::ieq(args[i], "DD"))
            dd = true;
        else if (legacy && ftx::ieq(args[i], "KEEPDOCS"))
            dd = false;
    }
    if (dd)
        doomed = f->ix->keys();
    drop(f->name);
    save();
    resp::encode_ok_into(rb);
}

// ─── the commands ──────────────────────────────────────────────────────────

void cache_ft::command(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed,
                       bool r3, std::vector<std::vector<std::string>>* hsets)
{
    if (!m_loaded)
        load();
    bool gathered = false;
    gather_round round = gather_round::whole;
    std::string_view global;
    if (argc > 1 && args[argc - 1].starts_with("\x01gather"))
    {
        const std::string_view m = args[argc - 1].substr(7);
        if (m == "" || m == "3" || m == "s" || m == "s3" || ((m == "g" || m == "g3") && argc > 2))
        {
            gathered = true;
            r3 = m.ends_with('3');
            round = m.starts_with('s') ? gather_round::stats : m.starts_with('g') ? gather_round::global
                                                                                 : gather_round::whole;
            --argc;
            // The global statistics come before the mark.
            if (round == gather_round::global)
                global = args[--argc];
        }
    }
    const std::string cmd = ftx::lower(args[0]);
    // A shard's part of a gathered command that changes definitions is its own answer, the first shard's the one
    // the client gets.
    std::string own;
    std::string& to = gathered ? own : rb;
    const auto finish = [&] {
        if (!gathered)
            return;
        if (!own.empty() && own[0] == '-')
            rb += own;
        else
            resp::encode_bulk_into(rb, "ft\nR" + own);
    };
    const auto arity = [&](int lo, bool exact = false) {
        if (exact ? argc == lo : argc >= lo)
            return true;
        std::string m = "ERR wrong number of arguments for '" + ftx::upper(args[0]) + "' command";
        resp::encode_error_code_into(to, m);
        finish();
        return false;
    };
    if (cmd == "ft.search" || cmd == "ft.aggregate" || cmd == "ft.profile" || cmd == "ft.hybrid" ||
        cmd == "ft.explain" || cmd == "ft.explaincli" || cmd == "ft.spellcheck" || cmd == "ft.tagvals" ||
        cmd == "ft.info" || cmd == "ft.cursor" || cmd == "ft.mget" || cmd == "ft.syndump")
    {
        catch_up();
        return query(args, argc, rb, r3, gathered, round, global);
    }
    if (cmd == "ft._list")
    {
        catch_up();
        rw o{to, r3};
        const bool state = argc > 1 && ftx::ieq(args[1], "WITHCLUSTERSTATE");
        o.set(m_indexes.size());
        for (const auto& [name, f] : m_indexes)
        {
            if (state)
            {
                o.map(2);
                o.bulk("index");
                o.bulk(name);
                o.bulk("status");
                o.bulk("ok");
            }
            else
                o.bulk(name);
        }
        return finish();
    }
    if (cmd == "ft.create" || cmd == "ft._createifnx")
    {
        if (arity(4))
            create(args, argc, to, cmd == "ft._createifnx");
        return finish();
    }
    if (cmd == "ft.alter" || cmd == "ft._alterifnx")
    {
        if (arity(4))
        {
            catch_up();
            alter(args, argc, to, cmd == "ft._alterifnx");
        }
        return finish();
    }
    if (cmd == "ft.dropindex" || cmd == "ft._dropindexifx")
    {
        if (arity(2))
            dropindex(args, argc, to, doomed, false, cmd == "ft._dropindexifx");
        return finish();
    }
    if (cmd == "ft.drop" || cmd == "ft._dropifx")
    {
        if (arity(2))
            dropindex(args, argc, to, doomed, true, cmd == "ft._dropifx");
        return finish();
    }
    if (cmd == "ft.aliasadd" || cmd == "ft._aliasaddifnx" || cmd == "ft.aliasupdate")
    {
        if (!arity(3, true))
            return;
        const std::string alias(args[1]);
        const auto it = m_indexes.find(std::string(args[2]));
        if (it == m_indexes.end())
        {
            error(to, cmd == "ft._aliasaddifnx" ? "SEARCH_INDEX_NOT_FOUND Unknown index name (or name is an alias itself)"
                                                 : ftx::not_found(args[2]));
            return finish();
        }
        if (cmd != "ft.aliasupdate" && m_aliases.count(alias))
        {
            if (cmd == "ft._aliasaddifnx")
                resp::encode_ok_into(to);
            else
                error(to, "SEARCH_INDEX_EXISTS Alias already exists");
            return finish();
        }
        if (m_indexes.count(alias))
        {
            error(to, "SEARCH_ALIAS_CONFLICT Alias conflicts with an existing index name");
            return finish();
        }
        m_aliases[alias] = it->first;
        ++it->second->admin_ops;
        save();
        resp::encode_ok_into(to);
        return finish();
    }
    if (cmd == "ft.aliasdel" || cmd == "ft._aliasdelifx")
    {
        if (!arity(2, true))
            return;
        if (!m_aliases.erase(std::string(args[1])))
        {
            if (cmd == "ft._aliasdelifx")
                resp::encode_ok_into(to);
            else
                error(to, "Alias does not exist");
            return finish();
        }
        save();
        resp::encode_ok_into(to);
        return finish();
    }
    if (cmd == "ft.aliaslist")
    {
        // The aliases of one index, named by its own name.
        if (!arity(2, true))
            return;
        const std::string ix(args[1]);
        if (!m_indexes.count(ix))
        {
            error(to, ftx::not_found(ix));
            return finish();
        }
        std::vector<std::string> names;
        for (const auto& [a, n] : m_aliases)
            if (n == ix)
                names.push_back(a);
        rw o{to, r3};
        o.arr(names.size());
        for (const std::string& a : names)
            o.bulk(a);
        return finish();
    }
    if (cmd == "ft.dictadd" || cmd == "ft.dictdel" || cmd == "ft.dictdump")
    {
        if (!arity(cmd == "ft.dictdump" ? 2 : 3))
            return;
        if (cmd == "ft.dictdump")
        {
            // A dictionary nobody made dumps as an empty set.
            const auto it = m_dicts.find(std::string(args[1]));
            rw o{to, r3};
            o.set(it == m_dicts.end() ? 0 : it->second.size());
            if (it != m_dicts.end())
                for (const std::string& t : it->second)
                    o.bulk(t);
            return finish();
        }
        auto& d = m_dicts[std::string(args[1])];
        int64_t n = 0;
        for (int i = 2; i < argc; ++i)
            n += cmd == "ft.dictadd" ? d.insert(std::string(args[i])).second : static_cast<int64_t>(d.erase(std::string(args[i])));
        if (d.empty())
            m_dicts.erase(std::string(args[1]));
        // The change as one record at the file's end, not the file again for every term a dictionary gains.
        std::vector<std::string_view> parts{cmd == "ft.dictadd" ? "A" : "R", args[1]};
        parts.insert(parts.end(), args + 2, args + argc);
        append(parts);
        resp::encode_integer_into(to, n);
        return finish();
    }
    if (cmd == "ft.synupdate")
    {
        if (!arity(4))
            return;
        ft_index* f = find(args[1]);
        if (!f)
        {
            error(to, ftx::not_found(args[1]));
            return finish();
        }
        int i = 3;
        bool skip = false;
        if (ftx::ieq(args[i], "SKIPINITIALSCAN"))
            skip = true, ++i;
        // The writes so far are indexed before the group exists, so SKIPINITIALSCAN leaves them without it.
        catch_up();
        const std::string group(args[2]);
        auto& syn = f->ix->synonyms();
        for (; i < argc; ++i)
        {
            const std::string t = rq::fold(args[i]);
            auto& gs = syn[t];
            if (std::find(gs.begin(), gs.end(), group) == gs.end())
                gs.push_back(group);
        }
        ++f->admin_ops;
        save();
        // The documents are read again so their words carry the group, unless told to leave them.
        if (!skip)
        {
            // Each document is indexed over its old entries, which count until the collector runs as in Redis.
            f->scanning = true;
            f->scan_from = last_doc_id();
            f->scan_prefix = 0;
            f->scan_cursor = 0;
            catch_up(*f);
        }
        resp::encode_ok_into(to);
        return finish();
    }
    if (cmd == "ft.synadd")
    {
        error(to, "No longer supported, use FT.SYNUPDATE");
        return finish();
    }
    if (cmd == "ft.config")
    {
        rw o{to, r3};
        if (argc < 2)
        {
            arity(2);
            return;
        }
        const std::string sub = ftx::upper(args[1]);
        if (sub == "GET" || sub == "HELP")
        {
            if (argc != 3)
            {
                error(to, "ERR wrong number of arguments for 'FT.CONFIG|" + sub + "' command");
                return finish();
            }
            const std::string pat = ftx::upper(args[2]);
            std::vector<const ft_param*> hit;
            for (const ft_param& p : ft_params)
                if (socketley::glob_match(pat, ftx::upper(p.name)))
                    hit.push_back(&p);
            if (sub == "GET")
            {
                if (r3)
                    o.map(hit.size());
                else
                    o.arr(hit.size());
                for (const ft_param* p : hit)
                {
                    if (!r3)
                        o.arr(2);
                    o.bulk(p->name);
                    const auto v = param_value(*p);
                    if (v)
                        o.bulk(*v);
                    else
                        o.null();
                }
            }
            else
            {
                o.arr(hit.size());
                for (const ft_param* p : hit)
                {
                    o.arr(5);
                    o.bulk(p->name);
                    o.bulk("Description");
                    o.bulk(p->help);
                    o.bulk("Value");
                    const auto v = param_value(*p);
                    if (v)
                        o.bulk(*v);
                    else
                        o.null();
                }
            }
            return finish();
        }
        if (sub == "SET")
        {
            if (argc < 3)
            {
                error(to, "ERR wrong number of arguments for 'FT.CONFIG|SET' command");
                return finish();
            }
            const ft_param* p = param_named(args[2]);
            if (!p)
            {
                error(to, "SEARCH_OPTION_INVALID Invalid option");
                return finish();
            }
            if (argc < 4)
            {
                error(to, p->fixed ? "SEARCH_OPTION_BAD Not modifiable at runtime"
                                   : "SEARCH_PARSE_ARGS Expected an argument, but none provided");
                return finish();
            }
            std::string stored, why;
            if (!param_check(*p, args[3], stored, why))
            {
                error(to, why);
                return finish();
            }
            param_store(*p, stored);
            resp::encode_ok_into(to);
            return finish();
        }
        error(to, "ERR unknown subcommand '" + std::string(args[1]) + "'. Try FT.CONFIG HELP.");
        return finish();
    }
    if (cmd == "ft.add" || cmd == "ft.safeadd" || cmd == "ft.del" || cmd == "ft.get")
    {
        catch_up();
        legacy(args, argc, to, doomed, hsets);
        return finish();
    }
    error(to, "ERR unknown command '" + std::string(args[0]) + "'");
    finish();
}

// FT.ADD, FT.SAFEADD, FT.DEL, FT.GET: Redis 1.x's document commands, now writes and reads of the hash itself.
void cache_ft::legacy(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed,
                      std::vector<std::vector<std::string>>* hsets)
{
    const std::string cmd = ftx::lower(args[0]);
    const auto arity = [&] {
        resp::encode_error_code_into(rb, "ERR wrong number of arguments for '" + ftx::upper(args[0]) + "' command");
    };
    if (cmd == "ft.get")
    {
        if (argc != 3)
            return arity();
        if (!find(args[1]))
            return error(rb, ftx::not_found(args[1]));
        const hash_inner* h = m_store.hash_ptr(args[2]);
        if (!h)
            return resp::encode_null_into(rb);
        resp::encode_array_header_into(rb, static_cast<int>(h->size() * 2));
        for (const auto& [k, v] : *h)
        {
            resp::encode_bulk_into(rb, k);
            resp::encode_bulk_into(rb, v);
        }
        return;
    }
    if (cmd == "ft.del")
    {
        if (argc < 3 || argc > 4)
            return arity();
        ft_index* f = find(args[1]);
        if (!f)
            return error(rb, ftx::not_found(args[1]));
        const bool there = f->ix->has(args[2]) && m_store.hash_ptr(args[2]);
        if (there)
            doomed.emplace_back(args[2]);
        return resp::encode_integer_into(rb, there ? 1 : 0);
    }
    // FT.ADD index doc score [REPLACE [PARTIAL]] [NOCREATE] [LANGUAGE l] [PAYLOAD p] [IF cond] FIELDS f v ...
    if (argc < 4)
        return arity();
    ft_index* f = find(args[1]);
    if (!f)
        return error(rb, ftx::not_found(args[1]));
    double score = 0;
    if (!parse_num(args[3], score))
        return error(rb, "SEARCH_ADD_ARGS Could not parse document score");
    if (score < 0 || score > 1)
        return error(rb, "SEARCH_ADD_ARGS Score must be between 0 and 1");
    bool replace = false, partial = false, nocreate = false;
    std::optional<std::string> language, payload, cond;
    int i = 4;
    for (; i < argc && !ftx::ieq(args[i], "FIELDS"); ++i)
    {
        const std::string w = ftx::upper(args[i]);
        if (w == "REPLACE")
            replace = true;
        else if (w == "PARTIAL")
            partial = true;
        else if (w == "NOCREATE")
            nocreate = true;
        else if ((w == "LANGUAGE" || w == "PAYLOAD" || w == "IF") && i + 1 < argc)
        {
            (w == "LANGUAGE" ? language : w == "PAYLOAD" ? payload : cond) = std::string(args[i + 1]);
            ++i;
        }
        else
            return error(rb, "SEARCH_ADD_ARGS Unknown keyword `" + std::string(args[i]) + "` provided");
    }
    if (i >= argc)
        return error(rb, "SEARCH_ADD_ARGS No field list found");
    ++i;
    if ((argc - i) % 2 || argc == i)
        return error(rb, "SEARCH_ADD_ARGS Fields must be specified in FIELD VALUE pairs");
    if (language && !rq::fold(*language).empty())
    {
        static constexpr std::string_view langs[] = {"arabic", "armenian", "basque", "catalan", "chinese", "danish",
                                                     "dutch", "english", "finnish", "french", "german", "greek",
                                                     "hindi", "hungarian", "indonesian", "irish", "italian",
                                                     "lithuanian", "nepali", "norwegian", "portuguese", "romanian",
                                                     "russian", "serbian", "spanish", "swedish", "tamil", "turkish",
                                                     "yiddish"};
        if (std::none_of(std::begin(langs), std::end(langs), [&](std::string_view l) { return ftx::ieq(l, *language); }))
            return error(rb, "SEARCH_ADD_ARGS Invalid language");
    }
    const std::string key(args[2]);
    m_store.check_expiry(key);
    const bool exists = m_store.hash_ptr(key) != nullptr;
    if (exists && !replace)
        return error(rb, "SEARCH_DOCUMENT_EXISTS Document already exists");
    if (!exists && nocreate)
        return error(rb, "SEARCH_DOCUMENT_NOT_FOUND Document does not exist");
    if (cmd == "ft.safeadd" && exists && !replace)
        return error(rb, "SEARCH_DOCUMENT_EXISTS Document already exists");
    if (cond && exists)
    {
        rq::expr_ptr e;
        std::string why;
        if (!rq::parse_expr(*cond, nullptr, e, why))
            return error(rb, why);
        rq::expr_env env;
        env.prop = [&](const std::string& p, rq::value& out, std::string&) {
            const auto v = m_store.hget(key, p);
            out = v ? rq::value::string(std::string(*v)) : rq::value{};
            return true;
        };
        rq::value r;
        if (!rq::eval_expr(*e, env, r, why))
            return error(rb, why);
        if (!rq::truthy(r))
            return resp::encode_simple_into(rb, "NOADD");
    }
    if (!hsets)
        return error(rb, "ERR FT.ADD cannot write here");
    if (exists && replace && !partial)
        hsets->push_back({"DEL", key});
    std::vector<std::string> h{"HSET", key};
    for (int k = i; k < argc; ++k)
        h.emplace_back(args[k]);
    if (score != 1 || (exists && partial))
    {
        h.emplace_back("__score");
        char b[64];
        const auto r = std::to_chars(b, b + sizeof b, score);
        h.emplace_back(b, r.ptr);
    }
    if (language)
    {
        h.emplace_back("__language");
        h.push_back(*language);
    }
    if (payload)
    {
        h.emplace_back("__payload");
        h.push_back(*payload);
    }
    hsets->push_back(std::move(h));
    resp::encode_ok_into(rb);
}

void cache_ft::info(std::string& out)
{
    if (!m_loaded)
        load();
    size_t docs = 0, mem = 0, small = 0, large = 0, blocks = 0;
    uint64_t failures = 0, most = 0;
    double ms = 0;
    size_t text = 0, text_sort = 0, num = 0, tag = 0, geo = 0, vec = 0, flat = 0, hnsw = 0, shape = 0;
    for (const auto& [name, f] : m_indexes)
    {
        const rq::index_stats st = f->ix->stats();
        docs += st.num_docs;
        blocks += st.blocks;
        const size_t m = f->ix->memory();
        mem += m;
        small = small ? std::min(small, m) : m;
        large = std::max(large, m);
        failures += f->failures;
        most = std::max(most, f->failures);
        ms += f->indexing_ms;
        for (const rq::field_def& fd : f->ix->spec().fields)
            switch (fd.type)
            {
                case rq::ftype::text: ++text, text_sort += fd.sortable; break;
                case rq::ftype::numeric: ++num; break;
                case rq::ftype::tag: ++tag; break;
                case rq::ftype::geo: ++geo; break;
                case rq::ftype::geoshape: ++shape; break;
                case rq::ftype::vector: ++vec, (fd.vec.algo == "HNSW" ? hnsw : flat)++; break;
            }
    }
    const auto kv = [&](std::string_view k, const std::string& v) {
        out.append(k);
        out += ':';
        out += v;
        out += "\r\n";
    };
    const auto mb = [](size_t b) {
        char t[64];
        std::snprintf(t, sizeof t, "%.17g", static_cast<double>(b) / (1024.0 * 1024.0));
        return std::string(t);
    };
    out += "# search_version\r\n";
    kv("search_version", "8.12.1");
    kv("search_redis_version", "8.12.2 - oss");
    out += "\r\n# search_indexes\r\n";
    kv("search_number_of_indexes", std::to_string(m_indexes.size()));
    kv("search_number_of_active_indexes", "0");
    kv("search_number_of_active_indexes_running_queries", "0");
    kv("search_number_of_active_indexes_indexing", std::to_string(busy() ? 1 : 0));
    kv("search_total_active_write_threads", "0");
    kv("search_total_indexing_time", std::to_string(static_cast<int64_t>(ms)));
    kv("search_total_num_docs_in_indexes", std::to_string(docs));
    kv("search_total_inverted_index_blocks", std::to_string(blocks));
    if (!m_indexes.empty())
    {
        out += "\r\n# search_fields_statistics\r\n";
        if (text)
            kv("search_fields_text", "Text=" + std::to_string(text) + (text_sort ? ",Sortable=" + std::to_string(text_sort) : "") + ",IndexErrors=0");
        if (num)
            kv("search_fields_numeric", "Numeric=" + std::to_string(num) + ",IndexErrors=0");
        if (tag)
            kv("search_fields_tag", "Tag=" + std::to_string(tag) + ",IndexErrors=0");
        if (geo)
            kv("search_fields_geo", "Geo=" + std::to_string(geo) + ",IndexErrors=0");
        if (shape)
            kv("search_fields_geoshape", "Geoshape=" + std::to_string(shape) + ",IndexErrors=0");
        if (vec)
            kv("search_fields_vector", "Vector=" + std::to_string(vec) + (flat ? ",Flat=" + std::to_string(flat) : "") +
                                           (hnsw ? ",HNSW=" + std::to_string(hnsw) : "") + ",IndexErrors=0");
        for (const char* k : {"text", "tag", "numeric", "geo", "geoshape", "vector"})
            kv(std::string("search_total_indexing_ops_") + k + "_fields", "0");
        kv("search_total_relabel_ops_vector_fields", "0");
        out += "\r\n# search_memory\r\n";
        kv("search_used_memory_indexes", std::to_string(mem));
        kv("search_used_memory_indexes_human", mb(mem));
        kv("search_smallest_memory_index", std::to_string(small));
        kv("search_smallest_memory_index_human", mb(small));
        kv("search_largest_memory_index", std::to_string(large));
        kv("search_largest_memory_index_human", mb(large));
        out += "\r\n# search_vector_index\r\n";
        kv("search_used_memory_vector_index", "0");
        kv("search_hnsw_direct_main_thread_insertions", "0");
        kv("search_tiered_index_frontend_buffer_size", "0");
        out += "\r\n# search_cursors\r\n";
        for (const char* k : {"search_global_idle_user", "search_global_idle_internal", "search_global_total_user", "search_global_total_internal"})
            kv(k, "0");
        out += "\r\n# search_garbage_collector\r\n";
        for (const char* k : {"search_gc_bytes_collected", "search_gc_total_cycles", "search_gc_total_ms_run",
                              "search_gc_total_docs_not_collected", "search_gc_marked_deleted_vectors"})
            kv(k, "0");
        out += "\r\n# search_queries\r\n";
        for (const char* k : {"search_total_queries_processed", "search_total_query_commands", "search_total_query_execution_time_ms",
                              "search_total_active_queries", "search_total_coord_dispatch_time_ms"})
            kv(k, "0");
        out += "\r\n# search_warnings_and_errors\r\n";
        kv("search_errors_indexing_failures", std::to_string(failures));
        kv("search_errors_for_index_with_max_failures", std::to_string(most));
        kv("search_OOM_indexing_failures_indexes_count", "0");
        static constexpr const char* tails[] = {"errors_syntax", "errors_arguments", "errors_timeout", "errors_timeout_while_queued",
                                                "errors_timeout_while_executing", "errors_timeout_while_replying", "warnings_timeout",
                                                "warnings_timeout_while_queued", "warnings_timeout_while_executing",
                                                "warnings_timeout_while_replying", "errors_oom", "errors_unavailable_slots",
                                                "warnings_oom", "warnings_max_prefix_expansions", "warnings_asm_inaccurate_results"};
        for (const char* t : tails)
            kv(std::string("search_shard_total_query_") + t, "0");
        out += "\r\n# search_coordinator_warnings_and_errors\r\n";
        for (const char* t : tails)
            kv(std::string("search_coord_total_query_") + t, "0");
        out += "\r\n# search_multi_threading\r\n";
        for (const char* k : {"search_uv_threads_running_queries", "search_uv_threads_running_topology_update", "search_active_worker_threads",
                              "search_active_coord_threads", "search_workers_low_priority_pending_jobs", "search_workers_high_priority_pending_jobs",
                              "search_workers_admin_priority_pending_jobs", "search_coord_high_priority_pending_jobs"})
            kv(k, "0");
        // Whether a query of each dialect was parsed since the last flush, as Redis keeps it across a dropped index.
        out += "\r\n# search_dialect_statistics\r\n";
        for (int d = 0; d < 4; ++d)
            kv("search_dialect_" + std::to_string(d + 1), (m_dialects_used >> d) & 1 ? "1" : "0");
    }
    out += "\r\n# search_runtime_configurations\r\n";
    const auto c = [](std::string_view n) { return ftx::cfg(n); };
    kv("search_extension_load", c("EXTLOAD"));
    kv("search_friso_ini", c("FRISOINI"));
    kv("search_default_scorer", c("DEFAULT_SCORER"));
    kv("search_enableGC", c("NOGC") == "true" ? "OFF" : "ON");
    kv("search_minimal_term_prefix", c("MINPREFIX"));
    kv("search_minimal_stem_length", c("MINSTEMLEN"));
    kv("search_maximal_prefix_expansions", c("MAXPREFIXEXPANSIONS"));
    kv("search_query_timeout_ms", c("TIMEOUT"));
    kv("search_timeout_policy", c("ON_TIMEOUT"));
    kv("search_oom_policy", c("ON_OOM"));
    kv("search_cursor_read_size", "1000");
    kv("search_cursor_max_idle_time", c("CURSOR_MAX_IDLE"));
    kv("search_max_doc_table_size", c("MAXDOCTABLESIZE"));
    kv("search_max_search_results", c("MAXSEARCHRESULTS"));
    kv("search_max_aggregate_results", c("MAXAGGREGATERESULTS") == "unlimited" ? "2147483648" : c("MAXAGGREGATERESULTS"));
    kv("search_max_aggregate_groups", c("MAX_AGGREGATE_GROUPS"));
    kv("search_gc_scan_size", c("GCSCANSIZE"));
    kv("search_min_phonetic_term_length", c("MIN_PHONETIC_TERM_LEN"));
    kv("search_bm25std_tanh_factor", c("BM25STD_TANH_FACTOR"));
    kv("search_info_on_zero_indexes", "OFF");
}
