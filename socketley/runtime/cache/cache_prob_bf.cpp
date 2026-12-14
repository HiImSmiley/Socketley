// BF.* and CF.*: scalable Bloom filters and cuckoo filters, answered as Redis 8's bf module answers them, their
// SCANDUMP chunks in its layout so a dump taken there loads here.
#include "cache_prob.h"

#include <cstdio>
#include <vector>

namespace cache_prob
{

namespace
{

namespace sp = socketley::prob;

constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";
constexpr std::string_view e_no_memory = "ERR Insufficient memory to create filter";
constexpr std::string_view e_max_expansions = "Maximum expansions reached";
constexpr int64_t max_capacity = 1073741824;

// The settings' names, made once.
const std::string k_bf_error_rate = "bf-error-rate";
const std::string k_bf_expansion_factor = "bf-expansion-factor";
const std::string k_bf_initial_size = "bf-initial-size";
const std::string k_cf_bucket_size = "cf-bucket-size";
const std::string k_cf_expansion_factor = "cf-expansion-factor";
const std::string k_cf_initial_size = "cf-initial-size";
const std::string k_cf_max_expansions = "cf-max-expansions";
const std::string k_cf_max_iterations = "cf-max-iterations";

std::string text_of(double v)
{
    char b[40];
    std::snprintf(b, sizeof b, "%.17g", v);
    return b;
}

// ─── Bloom ─────────────────────────────────────────────────────────────────

struct bloom_params
{
    int64_t capacity;
    double error;
    int64_t expansion;
    bool nonscaling;
};

bloom_params bloom_defaults(ext_ctx& c)
{
    return {config_int(c, k_bf_initial_size, 100), config_double(c, k_bf_error_rate, 0.01),
            config_int(c, k_bf_expansion_factor, 2), false};
}

// A new filter at `key`, its making sent ahead to the followers as a BF.RESERVE; null when refused (answered).
bloom_value* bloom_make(ext_ctx& c, std::string_view key, const bloom_params& p)
{
    auto v = std::make_unique<bloom_value>();
    const sp::bloom_layer shape = sp::scaling_bloom::shape(static_cast<uint64_t>(p.capacity),
                                                           std::min(p.error, 0.25) * (p.nonscaling ? 1 : 0.5));
    if (!c.st.ext_admit(key, static_cast<size_t>(shape.bytes)))
    {
        c.out.err(e_oom);
        return nullptr;
    }
    if (!v->f.init(static_cast<uint64_t>(p.capacity), p.error, static_cast<uint32_t>(p.expansion), p.nonscaling))
    {
        c.out.err(e_no_memory);
        return nullptr;
    }
    auto* made = static_cast<bloom_value*>(c.st.ext_make(key, std::move(v)));
    if (!made)
    {
        c.out.err(e_oom);
        return nullptr;
    }
    const std::string err = text_of(p.error), cap = std::to_string(p.capacity), exp = std::to_string(p.expansion);
    if (p.nonscaling) c.repl_as(key, {"BF.RESERVE", key, err, cap, "NONSCALING"});
    else c.repl_as(key, {"BF.RESERVE", key, err, cap, "EXPANSION", exp});
    return made;
}

// One item into a filter: 1 added, 0 present, or an error answered (-1).
int bloom_add_one(ext_ctx& c, std::string_view key, bloom_value& b, std::string_view item, std::string& err)
{
    const sp::bloom_hash h = sp::bloom_hash_of(item);
    if (const uint64_t grow = b.f.growth_due();
        grow && !b.f.contains(h) && !c.st.ext_admit(key, static_cast<size_t>(grow)))
    {
        err = e_oom;
        return -1;
    }
    const auto r = c.st.ext_change(key, b, [&](ext_object&) { return b.f.add(h); });
    switch (r)
    {
    case sp::scaling_bloom::added::yes: return 1;
    case sp::scaling_bloom::added::present: return 0;
    case sp::scaling_bloom::added::full: err = "ERR non scaling filter is full"; return -1;
    default: err = e_no_memory; return -1;
    }
}

void bf_reserve(ext_ctx& c)
{
    if (c.n < 4 || c.n > 7) return c.out.arity("bf.reserve");
    bloom_params p = bloom_defaults(c);
    if (!read_double(c.a[2], p.error)) return c.out.err("ERR bad error rate");
    if (!(p.error > 0 && p.error < 1)) return c.out.err("ERR error rate must be in the range (0.000000, 1.000000)");
    if (!pi64(c.a[3], p.capacity)) return c.out.err("ERR bad capacity");
    if (p.capacity < 1 || p.capacity > max_capacity)
        return c.out.err("ERR capacity must be in the range [1, 1073741824]");
    bool has_expansion = false;
    // A default expansion of 0 makes every filter nonscaling, which an EXPANSION given then contradicts.
    p.nonscaling = p.expansion == 0;
    for (int i = 4; i < c.n; ++i)
        if (ieq(c.a[i], "nonscaling")) p.nonscaling = true;
    for (int i = 4; i < c.n; ++i)
        if (ieq(c.a[i], "expansion"))
        {
            if (i + 1 >= c.n) return c.out.err("ERR no expansion");
            if (!pi64(c.a[i + 1], p.expansion)) return c.out.err("ERR bad expansion");
            if (p.expansion < 0 || p.expansion > 32768)
                return c.out.err("ERR expansion must be in the range [0, 32768]");
            has_expansion = true;
            break;
        }
    if (p.nonscaling && has_expansion) return c.out.err("Nonscaling filters cannot expand");
    if (p.expansion == 0) p.nonscaling = true;
    bool wrong = false;
    if (value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong)) return c.out.err("ERR item exists");
    if (wrong) return c.out.wrongtype();
    auto v = std::make_unique<bloom_value>();
    const sp::bloom_layer shape = sp::scaling_bloom::shape(static_cast<uint64_t>(p.capacity),
                                                           std::min(p.error, 0.25) * (p.nonscaling ? 1 : 0.5));
    if (!c.st.ext_admit(c.a[1], static_cast<size_t>(shape.bytes))) return c.out.err(e_oom);
    if (!v->f.init(static_cast<uint64_t>(p.capacity), p.error, static_cast<uint32_t>(p.expansion), p.nonscaling))
        return c.out.err(e_no_memory);
    if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
    c.out.ok();
    c.repl();
}

void bf_add(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("bf.add");
    bool wrong = false;
    bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    if (wrong) return c.out.wrongtype();
    if (!b && !(b = bloom_make(c, c.a[1], bloom_defaults(c)))) return;
    std::string err;
    const int r = bloom_add_one(c, c.a[1], *b, c.a[2], err);
    if (r < 0) return c.out.err(err);
    c.out.boolean(r != 0);
    if (r) c.repl();
}

// The answers of MADD and INSERT: one per item up to the first refusal, which ends the list.
void bloom_add_all(ext_ctx& c, bloom_value& b, int from)
{
    std::vector<int> got;
    std::string err;
    bool changed = false;
    for (int i = from; i < c.n; ++i)
    {
        const int r = bloom_add_one(c, c.a[1], b, c.a[i], err);
        got.push_back(r);
        if (r < 0) break;
        changed |= r > 0;
    }
    c.out.arr(got.size());
    for (const int r : got)
        if (r < 0) c.out.err(err);
        else c.out.boolean(r != 0);
    if (changed) c.repl();
}

void bf_madd(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("bf.madd");
    bool wrong = false;
    bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    if (wrong) return c.out.wrongtype();
    if (!b && !(b = bloom_make(c, c.a[1], bloom_defaults(c)))) return;
    bloom_add_all(c, *b, 2);
}

void bf_insert(ext_ctx& c)
{
    bloom_params p = bloom_defaults(c);
    bool nocreate = false;
    int items = 0;
    for (int i = 2; i < c.n && !items; ++i)
    {
        const std::string_view t = c.a[i];
        if (ieq(t, "capacity") || ieq(t, "error") || ieq(t, "expansion"))
        {
            if (i + 1 >= c.n) return c.out.arity("bf.insert");
            const std::string_view v = c.a[++i];
            if (ieq(t, "capacity"))
            {
                if (!pi64(v, p.capacity) || p.capacity < 1 || p.capacity > max_capacity)
                    return c.out.err("Bad capacity");
            }
            else if (ieq(t, "error"))
            {
                if (!read_double(v, p.error) || !(p.error > 0 && p.error < 1)) return c.out.err("Bad error rate");
            }
            else if (!pi64(v, p.expansion) || p.expansion < 0 || p.expansion > 32768)
                return c.out.err("Bad expansion");
        }
        else if (ieq(t, "nocreate")) nocreate = true;
        else if (ieq(t, "nonscaling")) p.nonscaling = true;
        else if (ieq(t, "items")) items = i + 1;
        else return c.out.err("Unknown argument received");
    }
    if (!items || items >= c.n) return c.out.arity("bf.insert");
    if (p.expansion == 0) p.nonscaling = true;
    bool wrong = false;
    bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    if (wrong) return c.out.wrongtype();
    if (!b)
    {
        if (nocreate) return c.out.err("ERR not found");
        if (!(b = bloom_make(c, c.a[1], p))) return;
    }
    bloom_add_all(c, *b, items);
}

void bf_exists(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("bf.exists");
    bool wrong = false;
    const bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    c.out.boolean(b && b->f.contains(sp::bloom_hash_of(c.a[2])));
}

void bf_mexists(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("bf.mexists");
    bool wrong = false;
    const bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i) c.out.boolean(b && b->f.contains(sp::bloom_hash_of(c.a[i])));
}

void bf_card(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("bf.card");
    bool wrong = false;
    const bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    if (wrong) return c.out.wrongtype();
    c.out.integer(b ? static_cast<int64_t>(b->f.items) : 0);
}

// A filter named by a read command: null when there is none or it is another type (both answered).
bloom_value* bloom_named(ext_ctx& c)
{
    bool wrong = false;
    bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    if (wrong) c.out.wrongtype();
    else if (!b) c.out.err("ERR not found");
    return b;
}

void bf_info(ext_ctx& c)
{
    if (c.n > 3) return c.out.arity("bf.info");
    bloom_value* b = bloom_named(c);
    if (!b) return;
    const sp::scaling_bloom& f = b->f;
    const auto expansion = [&] {
        if (f.nonscaling()) c.out.null();
        else c.out.integer(f.growth);
    };
    if (c.n == 3)
    {
        // One field: RESP2's list of its value, RESP3's map of its name to it.
        const auto one = [&](std::string_view name) {
            if (c.out.r3)
            {
                c.out.map(1);
                c.out.simple(name);
            }
            else
                c.out.arr(1);
        };
        const std::string_view t = c.a[2];
        if (ieq(t, "capacity")) { one("Capacity"); return c.out.integer(static_cast<int64_t>(f.capacity())); }
        if (ieq(t, "size")) { one("Size"); return c.out.integer(static_cast<int64_t>(f.info_size())); }
        if (ieq(t, "filters"))
        {
            one("Number of filters");
            return c.out.integer(static_cast<int64_t>(f.layers.size()));
        }
        if (ieq(t, "items")) { one("Number of items inserted"); return c.out.integer(static_cast<int64_t>(f.items)); }
        if (ieq(t, "expansion")) { one("Expansion rate"); return expansion(); }
        return c.out.err("Invalid information value");
    }
    c.out.map(5);
    c.out.simple("Capacity");
    c.out.integer(static_cast<int64_t>(f.capacity()));
    c.out.simple("Size");
    c.out.integer(static_cast<int64_t>(f.info_size()));
    c.out.simple("Number of filters");
    c.out.integer(static_cast<int64_t>(f.layers.size()));
    c.out.simple("Number of items inserted");
    c.out.integer(static_cast<int64_t>(f.items));
    c.out.simple("Expansion rate");
    expansion();
}

void bf_debug(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("bf.debug");
    bloom_value* b = bloom_named(c);
    if (!b) return;
    c.out.arr(1 + b->f.layers.size());
    c.out.bulk("size:" + std::to_string(b->f.items));
    char line[256];
    for (const sp::bloom_layer& l : b->f.layers)
    {
        const int n = std::snprintf(line, sizeof line,
                                    "bytes:%llu bits:%llu hashes:%u hashwidth:64 capacity:%llu size:%llu ratio:%g",
                                    static_cast<unsigned long long>(l.bytes), static_cast<unsigned long long>(l.bits),
                                    l.hashes, static_cast<unsigned long long>(l.capacity),
                                    static_cast<unsigned long long>(l.items), l.ratio);
        c.out.bulk(std::string_view(line, static_cast<size_t>(std::min<int>(n, sizeof line - 1))));
    }
}

void bf_scandump(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("bf.scandump");
    int64_t it = 0;
    if (!pi64(c.a[2], it)) return c.out.err("Second argument must be numeric");
    bloom_value* b = bloom_named(c);
    if (!b) return;
    c.out.arr(2);
    if (it == 0)
    {
        std::string h;
        b->f.dump_header(h);
        c.out.integer(1);
        return c.out.bulk(h);
    }
    const std::string_view chunk = b->f.chunk_at(it);
    c.out.integer(chunk.empty() ? 0 : it + static_cast<int64_t>(chunk.size()));
    c.out.bulk(chunk);
}

void bf_loadchunk(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("bf.loadchunk");
    int64_t it = 0;
    if (!pi64(c.a[2], it)) return c.out.err("ERR Second argument must be numeric");
    bool wrong = false;
    bloom_value* b = value_at<bloom_value>(c, c.a[1], ext_kind::bloom, wrong);
    if (wrong) return c.out.wrongtype();
    if (!b)
    {
        if (it != 1) return c.out.err("ERR not found");
        auto v = std::make_unique<bloom_value>();
        if (!v->f.load_header(c.a[3])) return c.out.err("ERR received bad data");
        if (!c.st.ext_admit(c.a[1], static_cast<size_t>(v->f.total_bytes()))) return c.out.err(e_oom);
        if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
        c.out.ok();
        return c.repl();
    }
    const auto r = c.st.ext_change(c.a[1], *b, [&](ext_object&) { return b->f.load_chunk(it, c.a[3]); });
    switch (r)
    {
    case sp::scaling_bloom::load_error::bad_data: return c.out.err("ERR received bad data");
    case sp::scaling_bloom::load_error::no_link: return c.out.err("ERR invalid offset - no link found");
    case sp::scaling_bloom::load_error::too_big: return c.out.err("ERR invalid chunk - Too big for current filter");
    default: break;
    }
    c.out.ok();
    c.repl();
}

// ─── Cuckoo ────────────────────────────────────────────────────────────────

struct cuckoo_params
{
    int64_t capacity;
    int64_t bucket_size;
    int64_t max_iterations;
    int64_t expansion;
};

cuckoo_params cuckoo_defaults(ext_ctx& c)
{
    return {config_int(c, k_cf_initial_size, 1024), config_int(c, k_cf_bucket_size, 2),
            config_int(c, k_cf_max_iterations, 20), config_int(c, k_cf_expansion_factor, 1)};
}

// The reference refuses a write once the filters reach cf-max-expansions, checked once before the command's items.
bool cuckoo_at_limit(ext_ctx& c, const cuckoo_value& v)
{
    return !c.applying() && v.f.filters.size() >= static_cast<uint64_t>(config_int(c, k_cf_max_expansions, 32));
}

std::unique_ptr<cuckoo_value> cuckoo_new(ext_ctx& c, std::string_view key, const cuckoo_params& p)
{
    const uint64_t buckets = sp::cuckoo_filter::next_pow2(static_cast<uint64_t>(p.capacity / p.bucket_size));
    if (!c.st.ext_admit(key, static_cast<size_t>(buckets * static_cast<uint64_t>(p.bucket_size))))
    {
        c.out.err(e_oom);
        return nullptr;
    }
    auto v = std::make_unique<cuckoo_value>();
    if (!v->f.init(static_cast<uint64_t>(p.capacity), static_cast<uint16_t>(p.bucket_size),
                   static_cast<uint16_t>(p.max_iterations), static_cast<uint16_t>(p.expansion)))
    {
        c.out.err(e_no_memory);
        return nullptr;
    }
    return v;
}

// A new filter at `key` made by ADD or INSERT, sent ahead to the followers as a CF.RESERVE; null when refused.
cuckoo_value* cuckoo_make(ext_ctx& c, std::string_view key, const cuckoo_params& p)
{
    auto v = cuckoo_new(c, key, p);
    if (!v) return nullptr;
    auto* made = static_cast<cuckoo_value*>(c.st.ext_make(key, std::move(v)));
    if (!made)
    {
        c.out.err(e_oom);
        return nullptr;
    }
    const std::string cap = std::to_string(p.capacity), bs = std::to_string(p.bucket_size),
                      mi = std::to_string(p.max_iterations), ex = std::to_string(p.expansion);
    c.repl_as(key, {"CF.RESERVE", key, cap, "BUCKETSIZE", bs, "MAXITERATIONS", mi, "EXPANSION", ex});
    return made;
}

void cf_reserve(ext_ctx& c)
{
    if (c.n < 3 || c.n % 2 == 0) return c.out.arity("cf.reserve");
    cuckoo_params p = cuckoo_defaults(c);
    if (!pi64(c.a[2], p.capacity)) return c.out.err("Bad capacity");
    struct option
    {
        std::string_view name;
        int64_t* to;
        int64_t lo, hi;
    };
    const option opts[] = {{"bucketsize", &p.bucket_size, 1, 255},
                           {"maxiterations", &p.max_iterations, 1, 65535},
                           {"expansion", &p.expansion, 0, 32768}};
    for (const option& o : opts)
        for (int i = 3; i + 1 < c.n; i += 2)
            if (ieq(c.a[i], o.name))
            {
                const std::string up = [&] {
                    std::string s(o.name);
                    for (char& ch : s) ch = static_cast<char>(ch - 32);
                    return s;
                }();
                if (!pi64(c.a[i + 1], *o.to)) return c.out.err("Couldn't parse " + up);
                if (*o.to < o.lo || *o.to > o.hi)
                    return c.out.err(up + ": value must be in the range [" + std::to_string(o.lo) + ", " +
                                     std::to_string(o.hi) + "]");
                break;
            }
    if (p.capacity < 2 * p.bucket_size || p.capacity > max_capacity)
        return c.out.err("Capacity must be in the range [2 * BUCKETSIZE, 1073741824]");
    bool wrong = false;
    if (value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong)) return c.out.err("ERR item exists");
    if (wrong) return c.out.wrongtype();
    auto v = cuckoo_new(c, c.a[1], p);
    if (!v) return;
    if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
    c.out.ok();
    c.repl();
}

// One item into a filter: 1 added, 0 present (with `nx`), -1 full, or a refusal (-2, its text in `err`).
int cuckoo_add_one(ext_ctx& c, std::string_view key, cuckoo_value& v, std::string_view item, bool nx,
                   std::string& err)
{
    const sp::cuckoo_hash h = sp::cuckoo_hash_of(item);
    if (nx && v.f.contains(h)) return 0;
    if (const uint64_t grow = v.f.growth_bytes(); grow && !c.st.ext_admit(key, static_cast<size_t>(grow)))
    {
        err = e_oom;
        return -2;
    }
    const auto r = c.st.ext_change(key, v, [&](ext_object&) { return v.f.insert(h, sp::cuckoo_filter::filter_limit); });
    switch (r)
    {
    case sp::cuckoo_filter::added::yes: return 1;
    case sp::cuckoo_filter::added::full: err = "Filter is full"; return -1;
    case sp::cuckoo_filter::added::max_expansions: err = e_max_expansions; return -2;
    default: err = e_no_memory; return -2;
    }
}

void cf_add_cmd(ext_ctx& c, bool nx)
{
    if (c.n != 3) return c.out.arity(nx ? "cf.addnx" : "cf.add");
    bool wrong = false;
    cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    if (wrong) return c.out.wrongtype();
    if (!v && !(v = cuckoo_make(c, c.a[1], cuckoo_defaults(c)))) return;
    if (cuckoo_at_limit(c, *v)) return c.out.err(e_max_expansions);
    std::string err;
    const int r = cuckoo_add_one(c, c.a[1], *v, c.a[2], nx, err);
    if (r < 0) return c.out.err(err);
    c.out.boolean(r != 0);
    if (r) c.repl();
}

void cf_add(ext_ctx& c) { cf_add_cmd(c, false); }
void cf_addnx(ext_ctx& c) { cf_add_cmd(c, true); }

void cf_insert_cmd(ext_ctx& c, bool nx)
{
    const std::string_view name = nx ? "cf.insertnx" : "cf.insert";
    cuckoo_params p = cuckoo_defaults(c);
    bool nocreate = false;
    int items = 0;
    for (int i = 2; i < c.n && !items; ++i)
    {
        const std::string_view t = c.a[i];
        if (ieq(t, "capacity"))
        {
            if (i + 1 >= c.n) return c.out.arity(name);
            if (!pi64(c.a[++i], p.capacity)) return c.out.err("Bad capacity");
        }
        else if (ieq(t, "nocreate")) nocreate = true;
        else if (ieq(t, "items")) items = i + 1;
        else return c.out.err("Unknown argument received");
    }
    if (!items || items >= c.n) return c.out.arity(name);
    if (p.capacity < 2 * p.bucket_size || p.capacity > max_capacity)
        return c.out.err("Capacity must be in the range [cf-bucket-size * 2, 1073741824]");
    bool wrong = false;
    cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    if (wrong) return c.out.wrongtype();
    if (!v)
    {
        if (nocreate) return c.out.err("ERR not found");
        if (!(v = cuckoo_make(c, c.a[1], p))) return;
    }
    if (cuckoo_at_limit(c, *v)) return c.out.err(e_max_expansions);
    std::vector<int> got;
    got.reserve(static_cast<size_t>(c.n - items));
    std::string err;
    bool changed = false, refused = false;
    for (int i = items; i < c.n; ++i)
    {
        const int r = cuckoo_add_one(c, c.a[1], *v, c.a[i], nx, err);
        if (r == -2)
        {
            refused = true;
            break;
        }
        changed |= r > 0;
        got.push_back(r);
    }
    if (refused) c.out.err(err);
    else
    {
        // RESP3 answers CF.INSERT's outcomes as booleans, a full filter's -1 as false; CF.INSERTNX keeps its numbers.
        c.out.arr(got.size());
        for (const int r : got)
            if (c.out.r3 && !nx) c.out.boolean(r == 1);
            else c.out.integer(r);
    }
    if (changed) c.repl();
}

void cf_insert(ext_ctx& c) { cf_insert_cmd(c, false); }
void cf_insertnx(ext_ctx& c) { cf_insert_cmd(c, true); }

void cf_exists(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("cf.exists");
    bool wrong = false;
    const cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    c.out.boolean(v && v->f.contains(sp::cuckoo_hash_of(c.a[2])));
}

void cf_mexists(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("cf.mexists");
    bool wrong = false;
    const cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i) c.out.boolean(v && v->f.contains(sp::cuckoo_hash_of(c.a[i])));
}

void cf_count(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("cf.count");
    bool wrong = false;
    const cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    c.out.integer(v ? static_cast<int64_t>(v->f.count(sp::cuckoo_hash_of(c.a[2]))) : 0);
}

void cf_del(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("cf.del");
    bool wrong = false;
    cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    if (!v) return c.out.err("Not found");
    const sp::cuckoo_hash h = sp::cuckoo_hash_of(c.a[2]);
    const bool gone = c.st.ext_change(c.a[1], *v, [&](ext_object&) { return v->f.remove(h); });
    c.out.boolean(gone);
    if (gone) c.repl();
}

void cf_compact(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("cf.compact");
    bool wrong = false;
    cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    if (!v) return c.out.err("Cuckoo filter was not found");
    c.st.ext_change(c.a[1], *v, [&](ext_object&) { v->f.compact(); });
    c.out.ok();
    c.repl();
}

cuckoo_value* cuckoo_named(ext_ctx& c)
{
    bool wrong = false;
    cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    if (wrong) c.out.wrongtype();
    else if (!v) c.out.err("ERR not found");
    return v;
}

void cf_info(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("cf.info");
    const cuckoo_value* v = cuckoo_named(c);
    if (!v) return;
    const sp::cuckoo_filter& f = v->f;
    c.out.map(8);
    c.out.simple("Size");
    c.out.integer(static_cast<int64_t>(f.info_size()));
    c.out.simple("Number of buckets");
    c.out.integer(static_cast<int64_t>(f.buckets0));
    c.out.simple("Number of filters");
    c.out.integer(static_cast<int64_t>(f.filters.size()));
    c.out.simple("Number of items inserted");
    c.out.integer(static_cast<int64_t>(f.items));
    c.out.simple("Number of items deleted");
    c.out.integer(static_cast<int64_t>(f.deletes));
    c.out.simple("Bucket size");
    c.out.integer(f.bucket_size);
    c.out.simple("Expansion rate");
    c.out.integer(f.expansion);
    c.out.simple("Max iterations");
    c.out.integer(f.max_iterations);
}

void cf_debug(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("cf.debug");
    const cuckoo_value* v = cuckoo_named(c);
    if (!v) return;
    const sp::cuckoo_filter& f = v->f;
    char line[256];
    const int n = std::snprintf(line, sizeof line,
                                "bktsize:%u buckets:%llu items:%llu deletes:%llu filters:%zu max_iterations:%u "
                                "expansion:%u",
                                unsigned{f.bucket_size}, static_cast<unsigned long long>(f.buckets0),
                                static_cast<unsigned long long>(f.items), static_cast<unsigned long long>(f.deletes),
                                f.filters.size(), unsigned{f.max_iterations}, unsigned{f.expansion});
    c.out.bulk(std::string_view(line, static_cast<size_t>(std::min<int>(n, sizeof line - 1))));
}

void cf_scandump(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("cf.scandump");
    int64_t it = 0;
    if (!pi64(c.a[2], it) || it < 0) return c.out.err("Invalid position");
    const cuckoo_value* v = cuckoo_named(c);
    if (!v) return;
    c.out.arr(2);
    if (it == 0)
    {
        if (v->f.items == 0)
        {
            c.out.integer(0);
            return c.out.null();
        }
        std::string h;
        v->f.dump_header(h);
        c.out.integer(1);
        return c.out.bulk(h);
    }
    const std::string_view chunk = v->f.chunk_at(it);
    if (chunk.empty())
    {
        c.out.integer(0);
        return c.out.null();
    }
    c.out.integer(it + static_cast<int64_t>(chunk.size()));
    c.out.bulk(chunk);
}

void cf_loadchunk(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("cf.loadchunk");
    int64_t it = 0;
    // A negative position is no parse error for the reference; it fails later as a chunk that does not load.
    if (!pi64(c.a[2], it) || it == 0) return c.out.err("Invalid position");
    bool wrong = false;
    cuckoo_value* v = value_at<cuckoo_value>(c, c.a[1], ext_kind::cuckoo, wrong);
    if (wrong) return c.out.wrongtype();
    if (!v)
    {
        if (it != 1) return c.out.err("ERR not found");
        auto made = std::make_unique<cuckoo_value>();
        if (!made->f.load_header(c.a[3])) return c.out.err("Invalid header");
        if (!c.st.ext_admit(c.a[1], static_cast<size_t>(made->f.total_bytes()))) return c.out.err(e_oom);
        if (!c.st.ext_make(c.a[1], std::move(made))) return c.out.err(e_oom);
        c.out.ok();
        return c.repl();
    }
    if (it == 1) return c.out.err("ERR item exists");
    const bool ok = c.st.ext_change(c.a[1], *v, [&](ext_object&) { return v->f.load_chunk(it, c.a[3]); });
    if (!ok) return c.out.err("Couldn't load chunk!");
    c.out.ok();
    c.repl();
}

const ext_cmd bloom_cmds[] = {
    {"bf.add", bf_add, xf_write},
    {"bf.card", bf_card, 0},
    {"bf.debug", bf_debug, 0},
    {"bf.exists", bf_exists, 0},
    {"bf.info", bf_info, 0},
    {"bf.insert", bf_insert, xf_write},
    {"bf.loadchunk", bf_loadchunk, xf_write},
    {"bf.madd", bf_madd, xf_write},
    {"bf.mexists", bf_mexists, 0},
    {"bf.reserve", bf_reserve, xf_write},
    {"bf.scandump", bf_scandump, 0},
};

const ext_cmd cuckoo_cmds[] = {
    {"cf.add", cf_add, xf_write},
    {"cf.addnx", cf_addnx, xf_write},
    {"cf.compact", cf_compact, xf_write},
    {"cf.count", cf_count, 0},
    {"cf.debug", cf_debug, 0},
    {"cf.del", cf_del, xf_write},
    {"cf.exists", cf_exists, 0},
    {"cf.info", cf_info, 0},
    {"cf.insert", cf_insert, xf_write},
    {"cf.insertnx", cf_insertnx, xf_write},
    {"cf.loadchunk", cf_loadchunk, xf_write},
    {"cf.mexists", cf_mexists, 0},
    {"cf.reserve", cf_reserve, xf_write},
    {"cf.scandump", cf_scandump, 0},
};

}   // namespace

std::unique_ptr<ext_object> bloom_value::clone() const
{
    auto v = std::make_unique<bloom_value>();
    v->f = std::move(*f.copy());
    return v;
}

size_t bloom_value::heap_bytes() const
{
    return sizeof(*this) + f.layers.capacity() * sizeof(sp::bloom_layer) + static_cast<size_t>(f.total_bytes());
}

void bloom_value::serialize(std::string& out) const
{
    out.push_back(format_version);
    f.encode(out);
}

std::unique_ptr<ext_object> load_bloom(std::string_view blob)
{
    auto v = std::make_unique<bloom_value>();
    if (!v->f.decode(blob)) return nullptr;
    return v;
}

std::unique_ptr<ext_object> cuckoo_value::clone() const
{
    auto v = std::make_unique<cuckoo_value>();
    v->f = std::move(*f.copy());
    return v;
}

size_t cuckoo_value::heap_bytes() const
{
    return sizeof(*this) + f.filters.capacity() * sizeof(sp::cuckoo_filter::table) +
           static_cast<size_t>(f.total_bytes());
}

void cuckoo_value::serialize(std::string& out) const
{
    out.push_back(format_version);
    f.encode(out);
}

std::unique_ptr<ext_object> load_cuckoo(std::string_view blob)
{
    auto v = std::make_unique<cuckoo_value>();
    if (!v->f.decode(blob)) return nullptr;
    return v;
}

ext_family family_bloom() { return {bloom_cmds, std::size(bloom_cmds)}; }
ext_family family_cuckoo() { return {cuckoo_cmds, std::size(cuckoo_cmds)}; }

}   // namespace cache_prob
