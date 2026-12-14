// Redis 8's time series (the RedisTimeSeries module's TS.* commands), answered by the cache itself: series of
// samples in compressed or plain chunks, retention, duplicate policies, IGNORE, labels and the label filters that
// TS.MGET, TS.MRANGE, TS.QUERYINDEX and TS.QUERYLABELS select by, compaction rules with every aggregator, and the
// 8.10 additions TS.NRANGE and TS.READ.  The series model and the aggregators are in cache_ts_series.h, the filter
// language in shared/util/ts_filter.h.  Under --shards the filter commands are run on every shard and their parts
// put together here (ext_gather_ts), as the module's coordinator does across a cluster.
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_instance.h"
#include "cache_store.h"
#include "cache_ts_series.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <map>
#include <random>
#include <set>

#include "../../shared/ipc/cache_shard_map.h"
#include "../../shared/util/ts_filter.h"

using namespace ts;

namespace
{

// ─── errors, as the module words them ───────────────────────────────────────

constexpr std::string_view e_exists = "ERR TSDB: key already exists";
constexpr std::string_view e_nokey = "ERR TSDB: the key does not exist";
constexpr std::string_view e_not_ts = "ERR TSDB: the key is not a TSDB key";
constexpr std::string_view e_wrongtype = "ERR WRONGTYPE Operation against a key holding the wrong kind of value";
constexpr std::string_view e_bad_ts = "ERR TSDB: invalid timestamp";
constexpr std::string_view e_neg_ts = "ERR TSDB: invalid timestamp, must be a nonnegative integer";
constexpr std::string_view e_bad_value = "ERR TSDB: invalid value";
constexpr std::string_view e_old = "ERR TSDB: Timestamp is older than retention";
constexpr std::string_view e_dup_block =
    "ERR TSDB: Error at upsert, update is not supported when DUPLICATE_POLICY is set to BLOCK mode, or either current "
    "or new value is NaN and DUPLICATE_POLICY is MAX/MIN/SUM";
constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";
constexpr std::string_view e_from = "ERR TSDB: wrong fromTimestamp";
constexpr std::string_view e_to = "ERR TSDB: wrong toTimestamp";
constexpr std::string_view e_matcher = "ERR TSDB: please provide at least one matcher";
constexpr std::string_view e_filter = "ERR TSDB: failed parsing labels";

// ─── numbers ───────────────────────────────────────────────────────────────

// A value as the module writes one in RESP2: the shortest digits, plain while the exponent is 0..15, as d.dddEx
// past it; NaN and the infinities by name.
void value_text(std::string& out, double v)
{
    if (std::isnan(v)) { out.append("NaN"); return; }
    if (std::isinf(v)) { out.append(v > 0 ? "Infinity" : "-Infinity"); return; }
    if (v == 0) { out.append(std::signbit(v) ? "-0" : "0"); return; }
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    const std::string_view sci(buf, static_cast<size_t>(r.ptr - buf));
    const size_t e_at = sci.find('e');
    const bool neg = sci[0] == '-';
    std::string digits;
    for (size_t i = neg ? 1 : 0; i < e_at; ++i)
        if (sci[i] != '.') digits.push_back(sci[i]);
    int e = 0;
    std::from_chars(sci.data() + e_at + (sci[e_at + 1] == '+' ? 2 : 1), sci.data() + sci.size(), e);
    const int nd = static_cast<int>(digits.size());
    if (neg) out.push_back('-');
    if (e >= 0 && e <= 15)
    {
        if (nd <= e + 1)
        {
            out.append(digits);
            out.append(static_cast<size_t>(e + 1 - nd), '0');
        }
        else
        {
            out.append(digits, 0, static_cast<size_t>(e + 1));
            out.push_back('.');
            out.append(digits, static_cast<size_t>(e + 1), std::string::npos);
        }
        return;
    }
    out.push_back(digits[0]);
    if (nd > 1)
    {
        out.push_back('.');
        out.append(digits, 1, std::string::npos);
    }
    out.push_back('E');
    out.append(std::to_string(e));
}

// A sample's value: RESP3's double, RESP2's simple string of the module's spelling.
void put_value(rw& o, double v)
{
    if (o.r3)
    {
        o.dbl(v);
        return;
    }
    std::string t;
    value_text(t, v);
    o.simple(t);
}

void put_sample(rw& o, int64_t t, double v)
{
    o.arr(2);
    o.integer(t);
    put_value(o, v);
}

// A sample's value as TS.ADD reads one: JSON's number grammar, any NaN, and nothing that overflows.
bool parse_value(std::string_view s, double& v, bool nan_ok = true)
{
    std::string_view x = s;
    if (!x.empty() && (x[0] == '+' || x[0] == '-')) x.remove_prefix(1);
    if (ieq(x, "nan"))
    {
        if (!nan_ok) return false;
        v = std::numeric_limits<double>::quiet_NaN();
        return true;
    }
    size_t i = 0;
    if (!s.empty() && s[0] == '-') ++i;
    const auto digit = [&](size_t k) { return k < s.size() && s[k] >= '0' && s[k] <= '9'; };
    if (!digit(i)) return false;
    if (s[i] == '0') ++i;
    else
        while (digit(i)) ++i;
    if (i < s.size() && s[i] == '.')
    {
        ++i;
        if (!digit(i)) return false;
        while (digit(i)) ++i;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E'))
    {
        ++i;
        if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
        if (!digit(i)) return false;
        while (digit(i)) ++i;
    }
    if (i != s.size()) return false;
    const std::string buf(s);
    char* end = nullptr;
    const double d = std::strtod(buf.c_str(), &end);
    if (std::isinf(d)) return false;
    v = d;
    return true;
}

// A range's end: an integer of at least 0, or `-` / `+` for the first and the last.
bool parse_bound(std::string_view s, int64_t& v, bool is_from)
{
    if (s == "-") { v = 0; return true; }
    if (s == "+") { v = std::numeric_limits<int64_t>::max(); return true; }
    (void)is_from;
    return pi64(s, v) && v >= 0;
}

// ─── settings ──────────────────────────────────────────────────────────────

std::string cfg_text(ext_ctx& c, const std::string& name, std::string_view dflt)
{
    auto& m = c.xs().config;
    auto it = m.find(name);
    return it == m.end() ? std::string(dflt) : it->second;
}

int64_t cfg_int(ext_ctx& c, const std::string& name, int64_t dflt)
{
    int64_t v = dflt;
    const std::string t = cfg_text(c, name, "");
    if (!t.empty() && !pi64(t, v)) v = dflt;
    return v;
}

int8_t dup_of(std::string_view s)
{
    for (int8_t i = 0; i < 6; ++i)
        if (ieq(s, dup_names[i])) return i;
    return dp_none;
}

int8_t cfg_dup(ext_ctx& c)
{
    const int8_t d = dup_of(cfg_text(c, "ts-duplicate-policy", "block"));
    return d == dp_none ? int8_t(dp_block) : d;
}

agg_t agg_of(std::string_view s, bool& ok)
{
    for (uint8_t i = 0; i < ag_n; ++i)
        if (ieq(s, agg_names[i])) { ok = true; return static_cast<agg_t>(i); }
    ok = false;
    return ag_avg;
}

// One rule of ts-compaction-policy: `agg:bucket:retention[:align]`, each duration a whole number with its unit (m for
// ms, s, M for minutes, h, d) or a bare 0.
struct policy_rule
{
    agg_t agg;
    int64_t bucket, retention, align;
};

bool parse_duration(std::string_view s, int64_t& out)
{
    if (s == "0")
    {
        out = 0;
        return true;
    }
    if (s.size() < 2) return false;
    int64_t mul = 0;
    switch (s.back())
    {
        case 'm': mul = 1; break;
        case 's': mul = 1000; break;
        case 'M': mul = 60000; break;
        case 'h': mul = 3600000; break;
        case 'd': mul = 86400000; break;
        default: return false;
    }
    s.remove_suffix(1);
    int64_t n = 0;
    for (const char ch : s)
    {
        if (ch < '0' || ch > '9') return false;
        if (n > (std::numeric_limits<int64_t>::max() - (ch - '0')) / 10) return false;
        n = n * 10 + (ch - '0');
    }
    if (n > std::numeric_limits<int64_t>::max() / mul) return false;
    out = n * mul;
    return true;
}

// A duration as the module writes a policy back: in the largest unit it is a whole number of.
void duration_text(std::string& out, int64_t v)
{
    if (v == 0)
    {
        out += "0d";
        return;
    }
    static constexpr std::pair<int64_t, char> units[] = {{86400000, 'd'}, {3600000, 'h'}, {60000, 'M'}, {1000, 's'}};
    for (const auto& [mul, u] : units)
        if (v % mul == 0)
        {
            out += std::to_string(v / mul);
            out += u;
            return;
        }
    out += std::to_string(v);
    out += 'm';
}

bool parse_policy(std::string_view text, std::vector<policy_rule>& out)
{
    out.clear();
    size_t at = 0;
    while (at <= text.size())
    {
        const size_t semi = text.find(';', at);
        const std::string_view one = text.substr(at, semi == std::string_view::npos ? text.size() - at : semi - at);
        at = semi == std::string_view::npos ? text.size() + 1 : semi + 1;
        if (one.empty()) continue;
        std::vector<std::string_view> f;
        size_t p = 0;
        while (true)
        {
            const size_t colon = one.find(':', p);
            f.push_back(one.substr(p, colon == std::string_view::npos ? one.size() - p : colon - p));
            if (colon == std::string_view::npos) break;
            p = colon + 1;
        }
        if (f.size() != 3 && f.size() != 4) return false;
        policy_rule r{};
        bool ok = false;
        r.agg = agg_of(f[0], ok);
        if (!ok) return false;
        if (!parse_duration(f[1], r.bucket) || r.bucket <= 0) return false;
        if (!parse_duration(f[2], r.retention)) return false;
        r.align = 0;
        if (f.size() == 4 && !parse_duration(f[3], r.align)) return false;
        out.push_back(r);
    }
    return true;
}

std::string policy_text(const std::vector<policy_rule>& rules)
{
    std::string t;
    for (const auto& r : rules)
    {
        if (!t.empty()) t += ';';
        t += agg_names[r.agg];
        t += ':';
        duration_text(t, r.bucket);
        t += ':';
        duration_text(t, r.retention);
        if (r.align)
        {
            t += ':';
            duration_text(t, r.align);
        }
    }
    return t;
}

// ─── identity ──────────────────────────────────────────────────────────────

uint64_t next_id()
{
    static std::mt19937_64 gen{std::random_device{}()};
    uint64_t v = 0;
    while (v == 0) v = gen();
    return v;
}

// ─── memory, as the module counts it in TS.INFO ────────────────────────────

// The allocation jemalloc (as Redis builds it) hands out for `n` bytes.
size_t usable(size_t n)
{
    if (n <= 8) return 8;
    if (n <= 64) return (n + 7) / 8 * 8;
    if (n <= 128) return (n + 15) / 16 * 16;
    size_t pow = 128;
    while (pow * 2 < n) pow *= 2;
    const size_t step = pow / 4;
    return (n + step - 1) / step * step;
}

// A key name as a Redis string object holds it.
size_t robj_bytes(size_t len)
{
    if (len <= 44) return usable(16 + 3 + len + 1);
    return 16 + usable((len < 256 ? 3 : len < 65536 ? 5 : 9) + len + 1);
}

int64_t memory_usage(const series& s, std::string_view key)
{
    size_t m = 288 + robj_bytes(key.size());
    for (const auto& c : s.chunks) m += c.packed ? 48 + usable(c.size + 64) : usable(c.size);
    if (s.chunks.size() > 1) m += 72 + 56 * (s.chunks.size() - 2);
    for (const auto& [k, v] : s.labels)
        m += 272 + 2 * robj_bytes(k.size()) + robj_bytes(v.size()) + usable(k.size() + v.size() + 6) - 64;
    m += 104 * s.rules.size();
    return static_cast<int64_t>(m);
}

// ─── option parsing ────────────────────────────────────────────────────────

// The first argument at or after `from` that is the token `t`, -1 when none.
template <class C>
int find_tok(C& c, int from, std::string_view t, int to = -1)
{
    const int end = to < 0 ? c.n : to;
    for (int i = from; i < end; ++i)
        if (ieq(c.a[i], t)) return i;
    return -1;
}

// The arguments and the reply alone, for parsing a command's options where there is no store (the gather merge).
struct argv_ctx
{
    std::string_view* a;
    int n;
    rw out;
};

struct create_opts
{
    bool has_retention{false}, has_chunk{false}, has_dup{false}, has_ignore{false}, has_labels{false};
    bool has_encoding{false};
    int64_t retention{0}, chunk{4096}, ign_t{0};
    double ign_v{0};
    bool compressed{true};
    int8_t dup{dp_none};
    std::vector<std::pair<std::string, std::string>> labels;
};

// The creation options of TS.CREATE, TS.ADD, TS.INCRBY and TS.ALTER, each found where it first appears from `from` on;
// false when one was refused (and answered).
template <class C>
bool parse_create(C& c, int from, create_opts& o, bool alter)
{
    if (int i = find_tok(c, from, "labels"); i >= 0)
    {
        o.has_labels = true;
        for (int k = i + 1; k + 1 < c.n; k += 2)
        {
            if (!socketley::tsf::valid_label(c.a[k], c.a[k + 1]))
            {
                c.out.err("ERR TSDB: Couldn't parse LABELS");
                return false;
            }
            o.labels.emplace_back(std::string(c.a[k]), std::string(c.a[k + 1]));
        }
    }
    if (int i = find_tok(c, from, "retention"); i >= 0)
    {
        if (i + 1 >= c.n || !pi64(c.a[i + 1], o.retention))
        {
            c.out.err("ERR TSDB: Couldn't parse RETENTION");
            return false;
        }
        if (o.retention < 0)
        {
            c.out.err("TSDB: Couldn't parse RETENTION");
            return false;
        }
        o.has_retention = true;
    }
    if (int i = find_tok(c, from, "chunk_size"); i >= 0)
    {
        if (i + 1 >= c.n || !pi64(c.a[i + 1], o.chunk))
        {
            c.out.err("ERR TSDB: Couldn't parse CHUNK_SIZE");
            return false;
        }
        if (o.chunk < 48 || o.chunk > 1048576 || o.chunk % 8 != 0)
        {
            c.out.err("ERR TSDB: CHUNK_SIZE value must be a multiple of 8 in the range [48 .. 1048576]");
            return false;
        }
        o.has_chunk = true;
    }
    if (!alter)
    {
        if (find_tok(c, from, "uncompressed") >= 0) { o.compressed = false; o.has_encoding = true; }
        if (int i = find_tok(c, from, "encoding"); i >= 0)
        {
            if (i + 1 >= c.n)
            {
                c.out.arity(c.a[0]);
                return false;
            }
            if (ieq(c.a[i + 1], "compressed")) o.compressed = true;
            else if (ieq(c.a[i + 1], "uncompressed")) o.compressed = false;
            else
            {
                c.out.err("ERR TSDB: unknown ENCODING parameter");
                return false;
            }
            o.has_encoding = true;
        }
    }
    else if (int i = find_tok(c, from, "encoding"); i >= 0 && i + 1 >= c.n)
    {
        c.out.arity(c.a[0]);
        return false;
    }
    if (int i = find_tok(c, from, "duplicate_policy"); i >= 0)
    {
        if (i + 1 >= c.n)
        {
            c.out.err("ERR TSDB: Couldn't parse DUPLICATE_POLICY");
            return false;
        }
        o.dup = dup_of(c.a[i + 1]);
        if (o.dup == dp_none)
        {
            c.out.err("ERR TSDB: Unknown DUPLICATE_POLICY");
            return false;
        }
        o.has_dup = true;
    }
    if (int i = find_tok(c, from, "ignore"); i >= 0)
    {
        if (i + 2 >= c.n || !pi64(c.a[i + 1], o.ign_t) || !pf64(c.a[i + 2], o.ign_v))
        {
            c.out.err("ERR TSDB: Couldn't parse IGNORE");
            return false;
        }
        if (o.ign_t < 0 || o.ign_v < 0)
        {
            c.out.err("ERR TSDB: IGNORE arguments cannot be negative");
            return false;
        }
        o.has_ignore = true;
    }
    return true;
}

// ─── series at keys ────────────────────────────────────────────────────────

series* as_series(ext_object* o) { return static_cast<series*>(o); }

// A series' partner by name and identity: where it is now (a RENAME moved it), null when it is gone.
series* locate(ext_ctx& c, std::string& name, uint64_t id)
{
    bool wrong = false;
    if (auto* o = c.st.ext_find(name, ext_kind::timeseries, wrong); o && as_series(o)->id == id) return as_series(o);
    std::string found;
    c.st.ext_each(ext_kind::timeseries, [&](std::string_view k, const ext_object* o) {
        if (found.empty() && static_cast<const series*>(o)->id == id) found.assign(k);
    });
    if (found.empty()) return nullptr;
    auto* o = c.st.ext_find(found, ext_kind::timeseries, wrong);
    if (!o) return nullptr;
    name = found;
    return as_series(o);
}

// The series is at `key` now: its partners learn of a RENAME, and links to partners that are gone are dropped.
void settle(ext_ctx& c, std::string_view key, series& s)
{
    if (s.self != key)
    {
        c.st.ext_change(key, s, [&](ext_object&) { s.self.assign(key); });
        for (auto& r : s.rules)
            if (series* d = locate(c, r.dest, r.dest_id); d && d->src_id == s.id && d->src != key)
                c.st.ext_change(r.dest, *d, [&](ext_object&) { d->src.assign(key); });
        if (s.src_id)
        {
            std::string sname = s.src;
            if (series* p = locate(c, sname, s.src_id))
                for (auto& r : p->rules)
                    if (r.dest_id == s.id && r.dest != key)
                        c.st.ext_change(sname, *p, [&](ext_object&) { r.dest.assign(key); });
        }
    }
    if (s.src_id)
    {
        std::string sname = s.src;
        series* p = locate(c, sname, s.src_id);
        bool linked = false;
        if (p)
            for (const auto& r : p->rules)
                if (r.dest_id == s.id) linked = true;
        if (!linked) c.st.ext_change(key, s, [&](ext_object&) { s.src.clear(); s.src_id = 0; });
        else if (sname != s.src) c.st.ext_change(key, s, [&](ext_object&) { s.src = sname; });
    }
    for (size_t i = 0; i < s.rules.size();)
    {
        std::string dname = s.rules[i].dest;
        series* d = locate(c, dname, s.rules[i].dest_id);
        if (!d || d->src_id != s.id)
        {
            c.st.ext_change(key, s, [&](ext_object&) { s.rules.erase(s.rules.begin() + static_cast<std::ptrdiff_t>(i)); });
            continue;
        }
        if (dname != s.rules[i].dest) c.st.ext_change(key, s, [&](ext_object&) { s.rules[i].dest = dname; });
        ++i;
    }
}

// The series at `key`: null with `wrong` when the key holds something else; settled with its partners.
series* get_series(ext_ctx& c, std::string_view key, bool& wrong)
{
    auto* o = c.st.ext_find(key, ext_kind::timeseries, wrong);
    if (!o) return nullptr;
    series* s = as_series(o);
    if (s->self != key || s->src_id || !s->rules.empty()) settle(c, key, *s);
    return s;
}

// ─── compaction ────────────────────────────────────────────────────────────

enum class bucket_result { empty, value, keep };

// A bucket of the source aggregated as a rule asks: `open` for the bucket still filling (TWA's earlier sample is the
// one kept when it opened), `again` for a closed bucket figured anew after a change, which the module does with every
// sample counted for COUNT and COUNTNAN and leaves the destination as it was where a NaN spoils the arithmetic, and
// `latest` for LATEST's look at the open bucket.
bucket_result bucket_value(const series& src, const rule& r, int64_t start, double& out, bool open = false,
                           bool again = false, bool latest = false)
{
    std::vector<sample> pts;
    const int64_t end = start > std::numeric_limits<int64_t>::max() - r.bucket ? std::numeric_limits<int64_t>::max()
                                                                                : start + r.bucket;
    src.collect(std::max<int64_t>(start, open ? r.since : 0), end - 1, pts);
    if (pts.empty()) return bucket_result::empty;
    acc a;
    a.a = r.agg;
    for (const auto& s : pts) a.add(s);
    if (again)
    {
        if (r.agg == ag_count || r.agg == ag_countnan || r.agg == ag_countall)
        {
            out = static_cast<double>(pts.size());
            return bucket_result::value;
        }
        if (a.nan_n > 0)
            switch (r.agg)
            {
                case ag_min:
                case ag_max:
                case ag_range: break;
                case ag_first:
                    if (std::isnan(pts.front().v)) return bucket_result::keep;
                    break;
                case ag_last:
                    if (std::isnan(pts.back().v)) return bucket_result::keep;
                    break;
                default: return bucket_result::keep;
            }
        if (!a.seen()) return bucket_result::keep;
    }
    // LATEST shows the open bucket whatever it holds, a COUNTNAN of none as 0.
    if (!a.seen() && !latest) return bucket_result::empty;
    if (r.agg == ag_twa && a.seen())
    {
        sample prev{}, next{};
        bool hp = false;
        if (open)
        {
            hp = r.has_prev;
            prev = r.prev;
        }
        else
            hp = src.before(std::max<int64_t>(start, 0), prev, true);
        bool hn = src.after(end, next);
        if (hp && std::isnan(prev.v)) hp = false;
        if (hn && std::isnan(next.v)) hn = false;
        out = twa(a.pts, std::max<int64_t>(start, 0), end, hp ? &prev : nullptr, hn ? &next : nullptr);
        return bucket_result::value;
    }
    out = a.value();
    return bucket_result::value;
}

void ready_key(ext_ctx& c, std::string_view key) { c.ready(key); }

// The rule's destination given the bucket at `start` (written over what it holds), or the bucket taken out of it
// when nothing is left in the source.
void write_bucket(ext_ctx& c, series& src, rule& r, int64_t start, bool notify, bool open = false)
{
    series* d = locate(c, r.dest, r.dest_id);
    if (!d) return;
    const int64_t at = std::max<int64_t>(start, 0);
    double v = 0;
    const bucket_result got = bucket_value(src, r, start, v, open, !open);
    if (got == bucket_result::keep) return;
    if (got == bucket_result::empty)
    {
        if (d->any()) c.st.ext_change(r.dest, *d, [&](ext_object&) { d->remove(at, at); });
        return;
    }
    if (d->retention > 0 && d->any() && at < d->last_ts() - d->retention) return;
    c.st.ext_change(r.dest, *d, [&](ext_object&) {
        if (!d->any() || at > d->last_ts()) d->append(at, v);
        else d->upsert(at, v, [](double, double&) { return true; });
    });
    if (notify) c.notify('d', "ts.add:dest", r.dest);
    ready_key(c, r.dest);
}

// After a sample at `t` went in (`appended` when it is the newest): a rule whose bucket closed writes it, and one whose
// closed bucket changed writes it again.
void compact_after_add(ext_ctx& c, std::string_view key, series& s, int64_t t, bool appended)
{
    for (auto& r : s.rules)
    {
        const int64_t b = bucket_of(t, r.bucket, r.align);
        if (appended)
        {
            if (!r.open_set || b > r.open)
            {
                // The first bucket has nothing before it the rule saw.
                const bool first = !r.open_set;
                if (first) r.since = t;
                else write_bucket(c, s, r, r.open, true, true);
                r.open_set = true;
                r.open = b;
                r.has_prev = !first && s.before(t, r.prev, true);
            }
        }
        else if (r.open_set && b < r.open)
            write_bucket(c, s, r, b, true);
    }
    (void)key;
}

// The open bucket of the rule that feeds `dest`, for LATEST; false when there is none.
bool latest_of(ext_ctx& c, const series& dest, sample& out)
{
    if (!dest.src_id) return false;
    std::string sname = dest.src;
    series* p = locate(c, sname, dest.src_id);
    if (!p) return false;
    for (const auto& r : p->rules)
        if (r.dest_id == dest.id && r.open_set)
        {
            double v = 0;
            if (bucket_value(*p, r, r.open, v, true, false, true) != bucket_result::value) return false;
            out = {std::max<int64_t>(r.open, 0), v};
            return true;
        }
    return false;
}

// ─── adding samples ────────────────────────────────────────────────────────

enum class add_result { ok, ignored, blocked, old };

// One sample into a series under `policy` (the series' own when dp_none); the timestamp it answers with in `reply`.
add_result add_sample(ext_ctx& c, std::string_view key, series& s, int64_t t, double v, int8_t policy, int64_t& reply)
{
    int8_t pol = policy != dp_none ? policy : s.dup != dp_none ? s.dup : cfg_dup(c);
    const bool has = s.any();
    const int64_t last = has ? s.last_ts() : 0;
    if (has && s.retention > 0 && t < last - s.retention) return add_result::old;
    if (has && pol == dp_last && t >= last && (s.ign_t > 0 || s.ign_v > 0))
    {
        const sample l = s.last();
        if (t - last <= s.ign_t && std::fabs(v - l.v) <= s.ign_v)
        {
            reply = last;
            return add_result::ignored;
        }
    }
    reply = t;
    if (!has || t > last)
    {
        c.st.ext_change(key, s, [&](ext_object&) { s.append(t, v); });
        compact_after_add(c, key, s, t, true);
        return add_result::ok;
    }
    int r = 0;
    c.st.ext_change(key, s, [&](ext_object&) {
        r = s.upsert(t, v, [&](double old, double& out) {
            switch (pol)
            {
                case dp_block: return false;
                case dp_first: out = old; return true;
                case dp_last: return true;
                case dp_min:
                    if (std::isnan(old) || std::isnan(v)) return false;
                    out = std::min(old, v);
                    return true;
                case dp_max:
                    if (std::isnan(old) || std::isnan(v)) return false;
                    out = std::max(old, v);
                    return true;
                case dp_sum:
                    if (std::isnan(old) || std::isnan(v)) return false;
                    out = old + v;
                    return true;
                default: return false;
            }
        });
    });
    if (r < 0) return add_result::blocked;
    compact_after_add(c, key, s, t, false);
    return add_result::ok;
}

// A new series at `key` by its options and the settings' defaults, with the compaction policy's rules when `policy`.
series* create_series(ext_ctx& c, std::string_view key, const create_opts& o, bool policy)
{
    auto s = std::make_unique<series>();
    s->id = next_id();
    s->self.assign(key);
    s->retention = o.has_retention ? o.retention : cfg_int(c, "ts-retention-policy", 0);
    s->chunk_size = static_cast<uint32_t>(o.has_chunk ? o.chunk : cfg_int(c, "ts-chunk-size-bytes", 4096));
    s->compressed = o.compressed;
    s->dup = o.has_dup ? o.dup : cfg_dup(c);
    if (o.has_ignore)
    {
        s->ign_t = o.ign_t;
        s->ign_v = o.ign_v;
    }
    else
    {
        s->ign_t = cfg_int(c, "ts-ignore-max-time-diff", 0);
        double d = 0;
        if (pf64(cfg_text(c, "ts-ignore-max-val-diff", "0"), d)) s->ign_v = d;
    }
    s->labels = o.labels;
    s->reset_chunks();
    series* made = as_series(c.st.ext_make(key, std::move(s)));
    if (!made || !policy) return made;
    std::vector<policy_rule> rules;
    if (!parse_policy(cfg_text(c, "ts-compaction-policy", ""), rules) || rules.empty()) return made;
    for (const auto& pr : rules)
    {
        std::string dk(key);
        dk += '_';
        dk += agg_upper[pr.agg];
        dk += '_';
        dk += std::to_string(pr.bucket);
        // Under --shards a destination another shard owns is not made here, where nothing could reach it.
        if (const auto f = c.server(); f.shards > 1 && cache_shard_of(dk, f.shards) != f.shard) continue;
        bool wrong = false;
        if (c.st.ext_find(dk, ext_kind::timeseries, wrong) || wrong) continue;
        auto d = std::make_unique<series>();
        d->id = next_id();
        d->self = dk;
        d->retention = pr.retention;
        d->chunk_size = made->chunk_size;
        d->compressed = false;
        d->dup = dp_none;
        d->labels = made->labels;
        d->labels.emplace_back("aggregation", std::string(agg_upper[pr.agg]));
        d->labels.emplace_back("time_bucket", std::to_string(pr.bucket));
        d->src.assign(key);
        d->src_id = made->id;
        d->reset_chunks();
        const uint64_t did = d->id;
        if (!c.st.ext_make(dk, std::move(d))) continue;
        rule r;
        r.dest = dk;
        r.dest_id = did;
        r.bucket = pr.bucket;
        r.agg = pr.agg;
        r.align = pr.align;
        bool w2 = false;
        made = as_series(c.st.ext_find(key, ext_kind::timeseries, w2));
        if (!made) return nullptr;
        c.st.ext_change(key, *made, [&](ext_object&) { made->rules.push_back(std::move(r)); });
    }
    return made;
}

// ─── TS.CREATE, TS.ALTER ───────────────────────────────────────────────────

void cmd_create(ext_ctx& c)
{
    create_opts o;
    if (!parse_create(c, 2, o, false)) return;
    bool wrong = false;
    if (c.st.ext_find(c.a[1], ext_kind::timeseries, wrong) || wrong || c.st.exists(c.a[1]))
        return c.out.err(e_exists);
    if (!create_series(c, c.a[1], o, false)) return c.out.err(e_oom);
    c.notify('d', "ts.create", c.a[1]);
    c.repl();
    c.out.ok();
}

void cmd_alter(ext_ctx& c)
{
    create_opts o;
    if (!parse_create(c, 2, o, true)) return;
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!s) return c.out.err(e_nokey);
    c.st.ext_change(c.a[1], *s, [&](ext_object&) {
        if (o.has_retention) s->retention = o.retention;
        if (o.has_chunk) s->chunk_size = static_cast<uint32_t>(o.chunk);
        if (o.has_dup) s->dup = o.dup;
        if (o.has_ignore)
        {
            s->ign_t = o.ign_t;
            s->ign_v = o.ign_v;
        }
        if (o.has_labels) s->labels = std::move(o.labels);
        if (o.has_retention)
            s->floor = s->retention > 0 && s->any() ? s->last_ts() - s->retention : no_floor;
    });
    c.notify('d', "ts.alter", c.a[1]);
    c.repl();
    c.out.ok();
}

// ─── TS.ADD, TS.MADD, TS.INCRBY, TS.DECRBY ─────────────────────────────────

// A sample's timestamp: `*` for now; false (answered as `bad`) when it is no nonnegative integer.
bool parse_ts(ext_ctx& c, std::string_view s, int64_t& t, std::string_view* err)
{
    if (s == "*")
    {
        t = c.now_ms();
        return true;
    }
    if (!pi64(s, t))
    {
        *err = e_bad_ts;
        return false;
    }
    if (t < 0)
    {
        *err = e_neg_ts;
        return false;
    }
    return true;
}

void answer_add(ext_ctx& c, add_result r, int64_t reply)
{
    switch (r)
    {
        case add_result::ok:
        case add_result::ignored: c.out.integer(reply); return;
        case add_result::blocked: c.out.err(e_dup_block); return;
        case add_result::old: c.out.err(e_old); return;
    }
}

void cmd_add(ext_ctx& c)
{
    int64_t t = 0;
    std::string_view err;
    if (!parse_ts(c, c.a[2], t, &err)) return c.out.err(err);
    double v = 0;
    if (!parse_value(c.a[3], v)) return c.out.err(e_bad_value);
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong || (!s && c.st.exists(c.a[1]))) return c.out.err(e_not_ts);
    int8_t over = dp_none;
    if (!s)
    {
        create_opts o;
        if (!parse_create(c, 4, o, false)) return;
        if (int i = find_tok(c, 4, "on_duplicate"); i >= 0)
        {
            if (i + 1 >= c.n) return c.out.err("ERR TSDB: Couldn't parse DUPLICATE_POLICY");
            over = dup_of(c.a[i + 1]);
            if (over == dp_none) return c.out.err("ERR TSDB: Unknown DUPLICATE_POLICY");
        }
        s = create_series(c, c.a[1], o, true);
        if (!s) return c.out.err(e_oom);
    }
    else if (int i = find_tok(c, 4, "on_duplicate"); i >= 0)
    {
        if (i + 1 >= c.n) return c.out.err("ERR TSDB: Couldn't parse DUPLICATE_POLICY");
        over = dup_of(c.a[i + 1]);
        if (over == dp_none) return c.out.err("ERR TSDB: Unknown DUPLICATE_POLICY");
    }
    if (!c.st.ext_admit(c.a[1], sizeof(sample))) return c.out.err(e_oom);
    int64_t reply = 0;
    const add_result r = add_sample(c, c.a[1], *s, t, v, over, reply);
    c.notify('d', "ts.add", c.a[1]);
    if (r == add_result::ok) ready_key(c, c.a[1]);
    if (c.a[2] == "*")
    {
        std::vector<std::string_view> args(c.a, c.a + c.n);
        const std::string ts_text = std::to_string(t);
        args[2] = ts_text;
        c.repl_as(c.a[1], args);
    }
    else
        c.repl();
    answer_add(c, r, reply);
}

void cmd_madd(ext_ctx& c)
{
    if ((c.n - 1) % 3 != 0) return c.out.arity(c.a[0]);
    const int k = (c.n - 1) / 3;
    c.out.arr(static_cast<size_t>(k));
    std::vector<std::string> stamps;
    bool star = false;
    for (int i = 0; i < k; ++i)
    {
        const std::string_view key = c.a[1 + 3 * i];
        bool wrong = false;
        series* s = get_series(c, key, wrong);
        int64_t t = 0;
        double v = 0;
        std::string_view err;
        if (!s) c.out.err(e_not_ts);
        else if (!parse_ts(c, c.a[2 + 3 * i], t, &err)) c.out.err(err);
        else if (!parse_value(c.a[3 + 3 * i], v)) c.out.err(e_bad_value);
        else if (!c.st.ext_admit(key, sizeof(sample))) c.out.err(e_oom);
        else
        {
            int64_t reply = 0;
            const add_result r = add_sample(c, key, *s, t, v, dp_none, reply);
            if (r == add_result::ok) ready_key(c, key);
            answer_add(c, r, reply);
        }
        if (c.a[2 + 3 * i] == "*") star = true;
        stamps.push_back(std::to_string(t));
    }
    for (int i = 0; i < k; ++i) c.notify('d', "ts.add", c.a[1 + 3 * i]);
    if (star)
    {
        std::vector<std::string_view> args(c.a, c.a + c.n);
        for (int i = 0; i < k; ++i)
            if (args[2 + 3 * i] == "*") args[2 + 3 * i] = stamps[static_cast<size_t>(i)];
        c.repl_as(c.a[1], args);
    }
    else
        c.repl();
}

void incr_decr(ext_ctx& c, bool down)
{
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong || (!s && c.st.exists(c.a[1]))) return c.out.err(e_wrongtype);
    double delta = 0;
    if (!parse_value(c.a[2], delta, false)) return c.out.err("ERR TSDB: invalid increase/decrease value");
    int64_t t = 0;
    bool explicit_ts = false;
    if (int i = find_tok(c, 3, "timestamp"); i >= 0)
    {
        if (i + 1 >= c.n) return c.out.err(e_bad_ts);
        if (c.a[i + 1] == "*") t = c.now_ms();
        else
        {
            if (!pi64(c.a[i + 1], t)) return c.out.err(e_bad_ts);
            explicit_ts = true;
            // The module answers a negative timestamp with -1 and adds nothing.
            if (t < 0) return c.out.integer(-1);
        }
    }
    else
        t = c.now_ms();
    if (!s)
    {
        create_opts o;
        if (!parse_create(c, 3, o, false)) return;
        s = create_series(c, c.a[1], o, true);
        if (!s) return c.out.err(e_oom);
    }
    if (s->any() && t < s->last_ts())
        return c.out.err("TSDB: timestamp must be equal to or higher than the maximum existing timestamp");
    if (!c.st.ext_admit(c.a[1], sizeof(sample))) return c.out.err(e_oom);
    const double base = s->any() ? s->last().v : 0;
    const double v = down ? base - delta : base + delta;
    int64_t reply = 0;
    const add_result r = add_sample(c, c.a[1], *s, t, v, dp_last, reply);
    c.notify('d', down ? "ts.decrby" : "ts.incrby", c.a[1]);
    if (r == add_result::ok) ready_key(c, c.a[1]);
    if (explicit_ts) c.repl();
    else
    {
        std::vector<std::string_view> args(c.a, c.a + 3);
        const std::string ts_text = std::to_string(t);
        args.push_back("TIMESTAMP");
        args.push_back(ts_text);
        for (int i = 3; i < c.n; ++i)
            if (ieq(c.a[i], "timestamp") && i + 1 < c.n) ++i;
            else args.push_back(c.a[i]);
        c.repl_as(c.a[1], args);
    }
    answer_add(c, r, reply);
}

void cmd_incrby(ext_ctx& c) { incr_decr(c, false); }
void cmd_decrby(ext_ctx& c) { incr_decr(c, true); }

// ─── TS.DEL ────────────────────────────────────────────────────────────────

void cmd_del(ext_ctx& c)
{
    int64_t from = 0, to = 0;
    if (!parse_bound(c.a[2], from, true)) return c.out.err(e_from);
    if (!parse_bound(c.a[3], to, false)) return c.out.err(e_to);
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!s) return c.out.err(e_nokey);
    int64_t gone = 0;
    if (from <= to)
    {
        c.st.ext_change(c.a[1], *s, [&](ext_object&) { gone = s->remove(from, to); });
        if (gone > 0)
            for (auto& r : s->rules)
            {
                if (!r.open_set) continue;
                const int64_t first = bucket_of(from, r.bucket, r.align);
                for (int64_t b = first; b <= to && b < r.open; b += r.bucket)
                {
                    write_bucket(c, *s, r, b, false);
                    if (b > std::numeric_limits<int64_t>::max() - r.bucket) break;
                }
            }
    }
    c.notify('d', "ts.del", c.a[1]);
    c.repl();
    c.out.integer(gone);
}

// ─── TS.CREATERULE, TS.DELETERULE ──────────────────────────────────────────

// An aggregation's names, comma separated; false when refused (and answered).
bool parse_aggs(rw& o, std::string_view s, std::vector<agg_t>& out)
{
    out.clear();
    size_t at = 0;
    while (true)
    {
        const size_t comma = s.find(',', at);
        const std::string_view one = s.substr(at, comma == std::string_view::npos ? s.size() - at : comma - at);
        if (one.empty() && (comma != std::string_view::npos || at > 0))
        {
            o.err("ERR TSDB: Empty aggregation type in list");
            return false;
        }
        bool ok = false;
        const agg_t a = agg_of(one, ok);
        if (!ok)
        {
            o.err("ERR TSDB: Unknown aggregation type");
            return false;
        }
        out.push_back(a);
        if (comma == std::string_view::npos) break;
        at = comma + 1;
    }
    return true;
}

void cmd_createrule(ext_ctx& c)
{
    if (!ieq(c.a[3], "aggregation") || c.n > 7) return c.out.arity(c.a[0]);
    std::vector<agg_t> aggs;
    if (!parse_aggs(c.out, c.a[4], aggs)) return;
    if (aggs.size() != 1) return c.out.err("ERR TSDB: CREATERULE requires exactly one aggregation type");
    int64_t bucket = 0, align = 0;
    if (!pi64(c.a[5], bucket)) return c.out.err("ERR TSDB: Couldn't parse AGGREGATION");
    if (bucket <= 0) return c.out.err("ERR TSDB: bucketDuration must be greater than zero");
    if (c.n == 7 && (!pi64(c.a[6], align) || align < 0)) return c.out.err("ERR TSDB: Couldn't parse alignTimestamp");
    if (c.a[1] == c.a[2]) return c.out.err("ERR TSDB: the source key and destination key should be different");
    bool wrong = false;
    series* src = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!src) return c.out.err(e_nokey);
    series* dst = get_series(c, c.a[2], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!dst) return c.out.err(e_nokey);
    src = get_series(c, c.a[1], wrong);
    if (src->src_id) return c.out.err("ERR TSDB: the source key already has a source rule");
    if (dst->src_id) return c.out.err("ERR TSDB: the destination key already has a src rule");
    if (!dst->rules.empty()) return c.out.err("ERR TSDB: the destination key already has a dst rule");
    rule r;
    r.dest.assign(c.a[2]);
    r.dest_id = dst->id;
    r.bucket = bucket;
    r.agg = aggs[0];
    r.align = align;
    c.st.ext_change(c.a[1], *src, [&](ext_object&) { src->rules.push_back(std::move(r)); });
    c.st.ext_change(c.a[2], *dst, [&](ext_object&) {
        dst->src.assign(c.a[1]);
        dst->src_id = src->id;
    });
    c.notify('d', "ts.createrule:src", c.a[1]);
    c.notify('d', "ts.createrule:dest", c.a[2]);
    c.repl();
    c.out.ok();
}

void cmd_deleterule(ext_ctx& c)
{
    bool wrong = false;
    series* src = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!src) return c.out.err(e_nokey);
    auto it = std::find_if(src->rules.begin(), src->rules.end(), [&](const rule& r) { return r.dest == c.a[2]; });
    if (it == src->rules.end()) return c.out.err("ERR TSDB: compaction rule does not exist");
    const uint64_t did = it->dest_id;
    std::string dname = it->dest;
    c.st.ext_change(c.a[1], *src, [&](ext_object&) { src->rules.erase(it); });
    if (series* d = locate(c, dname, did))
        c.st.ext_change(dname, *d, [&](ext_object&) {
            d->src.clear();
            d->src_id = 0;
        });
    c.notify('d', "ts.deleterule:src", c.a[1]);
    c.notify('d', "ts.deleterule:dest", c.a[2]);
    c.repl();
    c.out.ok();
}

// ─── TS.GET, TS.INFO ───────────────────────────────────────────────────────

void cmd_get(ext_ctx& c)
{
    bool latest = false;
    if (c.n == 3)
    {
        if (!ieq(c.a[2], "latest")) return c.out.err("ERR TSDB: wrong 3rd argument");
        latest = true;
    }
    else if (c.n > 3) return c.out.arity(c.a[0]);
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!s) return c.out.err(e_nokey);
    sample l{};
    if (latest && latest_of(c, *s, l) && (!s->any() || l.ts > s->last_ts())) return put_sample(c.out, l.ts, l.v);
    if (!s->any()) return c.out.arr(0);
    l = s->last();
    if (l.ts < s->floor) return c.out.arr(0);
    put_sample(c.out, l.ts, l.v);
}

void put_labels(rw& o, const std::vector<std::pair<std::string, std::string>>& labels)
{
    if (o.r3)
    {
        o.map(labels.size());
        for (const auto& [k, v] : labels)
        {
            o.bulk(k);
            o.bulk(v);
        }
        return;
    }
    o.arr(labels.size());
    for (const auto& [k, v] : labels)
    {
        o.arr(2);
        o.bulk(k);
        o.bulk(v);
    }
}

void cmd_info(ext_ctx& c)
{
    const bool debug = c.n >= 3 && ieq(c.a[2], "debug");
    if (c.n > 3) return c.out.arity(c.a[0]);
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!s) return c.out.err(e_nokey);
    rw& o = c.out;
    o.map(debug ? 16 : 14);
    const int64_t total = s->live_count();
    o.simple("totalSamples");
    o.integer(total);
    o.simple("memoryUsage");
    o.integer(memory_usage(*s, c.a[1]));
    o.simple("firstTimestamp");
    o.integer(total ? s->first_live_ts() : 0);
    o.simple("lastTimestamp");
    o.integer(total ? s->last_ts() : 0);
    o.simple("retentionTime");
    o.integer(s->retention);
    o.simple("chunkCount");
    o.integer(static_cast<int64_t>(s->chunks.size()));
    o.simple("chunkSize");
    o.integer(s->chunk_size);
    o.simple("chunkType");
    o.simple(s->compressed ? "compressed" : "uncompressed");
    o.simple("duplicatePolicy");
    if (s->dup == dp_none) o.null();
    else o.simple(dup_names[s->dup]);
    o.simple("labels");
    put_labels(o, s->labels);
    o.simple("sourceKey");
    if (s->src_id) o.bulk(s->src);
    else o.null();
    o.simple("rules");
    if (o.r3) o.map(s->rules.size());
    else o.arr(s->rules.size());
    for (const auto& r : s->rules)
    {
        if (o.r3)
        {
            o.bulk(r.dest);
            o.arr(3);
        }
        else
        {
            o.arr(4);
            o.bulk(r.dest);
        }
        o.integer(r.bucket);
        o.simple(agg_upper[r.agg]);
        o.integer(r.align);
    }
    o.simple("ignoreMaxTimeDiff");
    o.integer(s->ign_t);
    o.simple("ignoreMaxValDiff");
    o.dbl(s->ign_v);
    if (!debug) return;
    o.simple("keySelfName");
    o.bulk(c.a[1]);
    o.simple("Chunks");
    o.arr(s->chunks.size());
    for (const auto& ch : s->chunks)
    {
        o.map(5);
        o.simple("startTimestamp");
        o.integer(ch.empty() ? -1 : ch.first_ts());
        o.simple("endTimestamp");
        o.integer(ch.empty() ? -1 : ch.last_ts());
        o.simple("samples");
        o.integer(static_cast<int64_t>(ch.count()));
        o.simple("size");
        o.integer(ch.size);
        o.simple("bytesPerSample");
        o.dbl(ch.empty() ? 0.0 : static_cast<double>(static_cast<float>(ch.size) / static_cast<float>(ch.count())));
    }
}

// ─── range queries ─────────────────────────────────────────────────────────

struct range_q
{
    int64_t from{0}, to{0};
    bool from_dash{false}, to_plus{false}, rev{false}, latest{false};
    bool has_fts{false}, has_fv{false}, has_agg{false}, empty{false};
    std::vector<int64_t> fts;
    double vmin{0}, vmax{0};
    int64_t count{0};
    std::vector<agg_t> aggs;
    int64_t dur{0}, align{0};
    int bt{0};   // 0 start, 1 end, 2 mid
    bool align_start{false}, align_end{false}, has_align{false};
};

// Rows of a range answer: a timestamp and `width` values each.
struct rows
{
    size_t width{1};
    std::vector<int64_t> ts;
    std::vector<double> v;
    size_t size() const { return ts.size(); }
};

// The options of TS.RANGE and its kin, found in [lo, hi); `naggs` aggregator lists follow AGGREGATION (TS.NRANGE has
// one per key).  False when refused (and answered).
template <class C>
bool parse_range_opts(C& c, int lo, int hi, range_q& q, int naggs = 1)
{
    q.latest = find_tok(c, lo, "latest", hi) >= 0;
    if (int i = find_tok(c, lo, "filter_by_ts", hi); i >= 0)
    {
        q.has_fts = true;
        for (int k = i + 1; k < hi; ++k)
        {
            int64_t t = 0;
            if (!pi64(c.a[k], t)) break;
            q.fts.push_back(t);
        }
        if (q.fts.empty())
        {
            c.out.err("ERR TSDB: FILTER_BY_TS one or more arguments are missing");
            return false;
        }
        std::sort(q.fts.begin(), q.fts.end());
    }
    if (int i = find_tok(c, lo, "filter_by_value", hi); i >= 0)
    {
        if (i + 2 >= hi)
        {
            c.out.err("ERR TSDB: FILTER_BY_VALUE one or more arguments are missing");
            return false;
        }
        if (!pf64(c.a[i + 1], q.vmin))
        {
            c.out.err("ERR TSDB: Couldn't parse MIN");
            return false;
        }
        if (!pf64(c.a[i + 2], q.vmax))
        {
            c.out.err("ERR TSDB: Couldn't parse MAX");
            return false;
        }
        q.has_fv = true;
    }
    // COUNT is the first such word that is not AGGREGATION's aggregator.
    int count_at = -1;
    {
        const int ag = find_tok(c, lo, "aggregation", hi);
        for (int k = lo; k < hi && count_at < 0; ++k)
            if (ieq(c.a[k], "count") && k != ag + 1) count_at = k;
    }
    if (int i = count_at; i >= 0)
    {
        if (i + 1 >= hi)
        {
            c.out.err("ERR TSDB: COUNT argument is missing");
            return false;
        }
        if (!pi64(c.a[i + 1], q.count))
        {
            c.out.err("ERR TSDB: Couldn't parse COUNT");
            return false;
        }
        if (q.count <= 0)
        {
            c.out.err("ERR TSDB: Invalid COUNT value");
            return false;
        }
    }
    if (int i = find_tok(c, lo, "aggregation", hi); i >= 0)
    {
        if (i + naggs + 1 >= hi)
        {
            c.out.err("ERR TSDB: Couldn't parse AGGREGATION");
            return false;
        }
        for (int k = 0; k < naggs; ++k)
        {
            std::vector<agg_t> one;
            if (!parse_aggs(c.out, c.a[i + 1 + k], one)) return false;
            q.aggs.insert(q.aggs.end(), one.begin(), one.end());
        }
        if (!pi64(c.a[i + 1 + naggs], q.dur))
        {
            c.out.err("ERR TSDB: Couldn't parse AGGREGATION");
            return false;
        }
        if (q.dur <= 0)
        {
            c.out.err("ERR TSDB: bucketDuration must be greater than zero");
            return false;
        }
        q.has_agg = true;
        // EMPTY is taken only right after the bucket duration or after BUCKETTIMESTAMP's value.
        if (const int e = find_tok(c, lo, "empty", hi); e >= 0)
        {
            const int bd = i + 1 + naggs;
            if (e != bd + 1 && e != bd + 3)
            {
                c.out.err("ERR TSDB: EMPTY flag should be the 3rd or 5th flag after AGGREGATION flag");
                return false;
            }
            q.empty = true;
        }
        if (int b = find_tok(c, lo, "buckettimestamp", hi); b >= 0)
        {
            if (b + 1 >= hi)
            {
                c.out.arity(c.a[0]);
                return false;
            }
            const std::string_view x = c.a[b + 1];
            if (x == "-" || ieq(x, "start")) q.bt = 0;
            else if (x == "+" || ieq(x, "end")) q.bt = 1;
            else if (x == "~" || ieq(x, "mid")) q.bt = 2;
            else
            {
                c.out.err("ERR TSDB: unknown BUCKETTIMESTAMP parameter");
                return false;
            }
        }
    }
    if (int i = find_tok(c, lo, "align", hi); i >= 0)
    {
        const std::string_view x = i + 1 < hi ? c.a[i + 1] : std::string_view();
        if (x == "-" || ieq(x, "start")) q.align_start = true;
        else if (x == "+" || ieq(x, "end")) q.align_end = true;
        else if (!pi64(x, q.align) || q.align < 0)
        {
            c.out.err("ERR TSDB: unknown ALIGN parameter");
            return false;
        }
        if (!q.has_agg)
        {
            c.out.err("ERR TSDB: ALIGN parameter can only be used with AGGREGATION");
            return false;
        }
        if (q.align_start)
        {
            if (q.from_dash)
            {
                c.out.err("ERR TSDB: start alignment can only be used with explicit start timestamp");
                return false;
            }
            q.align = q.from;
        }
        if (q.align_end)
        {
            if (q.to_plus)
            {
                c.out.err("ERR TSDB: end alignment can only be used with explicit end timestamp");
                return false;
            }
            q.align = q.to;
        }
        q.has_align = true;
        if (q.dur > 0) q.align %= q.dur;
    }
    return true;
}

template <class C>
bool parse_bounds(C& c, int at, range_q& q)
{
    if (!parse_bound(c.a[at], q.from, true))
    {
        c.out.err(e_from);
        return false;
    }
    if (!parse_bound(c.a[at + 1], q.to, false))
    {
        c.out.err(e_to);
        return false;
    }
    q.from_dash = c.a[at] == "-";
    q.to_plus = c.a[at + 1] == "+";
    return true;
}

// The query run over one series.
void run_range(ext_ctx& c, const series& s, const range_q& q, rows& out)
{
    out.width = q.has_agg ? q.aggs.size() : 1;
    out.ts.clear();
    out.v.clear();
    std::vector<sample> pts;
    s.collect(q.from, q.to, pts);
    if (q.latest)
    {
        sample l{};
        if (latest_of(c, s, l) && l.ts >= q.from && l.ts <= q.to && (pts.empty() || l.ts > pts.back().ts))
            pts.push_back(l);
    }
    if (q.has_fts || q.has_fv)
    {
        std::vector<sample> keep;
        keep.reserve(pts.size());
        for (const auto& p : pts)
        {
            if (q.has_fts && !std::binary_search(q.fts.begin(), q.fts.end(), p.ts)) continue;
            if (q.has_fv && !(p.v >= q.vmin && p.v <= q.vmax)) continue;
            keep.push_back(p);
        }
        pts.swap(keep);
    }
    const size_t limit = q.count > 0 ? static_cast<size_t>(q.count) : SIZE_MAX;
    if (!q.has_agg)
    {
        const size_t n = std::min(pts.size(), limit);
        out.ts.reserve(n);
        out.v.reserve(n);
        for (size_t i = 0; i < n; ++i)
        {
            const sample& p = q.rev ? pts[pts.size() - 1 - i] : pts[i];
            out.ts.push_back(p.ts);
            out.v.push_back(p.v);
        }
        return;
    }
    // The buckets in time order: each one's start and its samples' span in `pts`.
    struct bucket
    {
        int64_t start;
        size_t lo, hi;
    };
    std::vector<bucket> bs;
    for (size_t i = 0; i < pts.size();)
    {
        const int64_t b = bucket_of(pts[i].ts, q.dur, q.align);
        size_t j = i;
        while (j < pts.size() && bucket_of(pts[j].ts, q.dur, q.align) == b) ++j;
        bs.push_back({b, i, j});
        i = j;
    }
    if (q.empty && s.any())
    {
        const int64_t lo_t = std::max(q.from, std::max(s.first_live_ts(), s.floor));
        const int64_t hi_t = std::min(q.to, s.last_ts());
        if (lo_t <= hi_t)
        {
            std::vector<bucket> all;
            const int64_t first = bucket_of(lo_t, q.dur, q.align), last = bucket_of(hi_t, q.dur, q.align);
            size_t k = 0;
            for (int64_t b = first; b <= last; b += q.dur)
            {
                while (k < bs.size() && bs[k].start < b) all.push_back(bs[k++]);
                if (k < bs.size() && bs[k].start == b) all.push_back(bs[k++]);
                else
                {
                    const size_t at = all.empty() ? 0 : all.back().hi;
                    all.push_back({b, at, at});
                }
                if (b > std::numeric_limits<int64_t>::max() - q.dur) break;
            }
            while (k < bs.size()) all.push_back(bs[k++]);
            bs.swap(all);
        }
    }
    const bool any_twa = std::find(q.aggs.begin(), q.aggs.end(), ag_twa) != q.aggs.end();
    const bool any_last = std::find(q.aggs.begin(), q.aggs.end(), ag_last) != q.aggs.end();
    // The samples just outside the range, for TWA's ends and an empty bucket's LAST: the nearest, and the nearest
    // that is a number.
    sample edge_prev{}, edge_next{}, near_next{};
    bool has_edge_prev = false, has_edge_next = false, has_near_next = false;
    if (any_twa || (any_last && q.empty))
    {
        has_edge_prev = s.before(q.from, edge_prev, true);
        if (q.to < std::numeric_limits<int64_t>::max())
        {
            has_near_next = s.after(q.to + 1, near_next);
            has_edge_next = has_near_next;
            edge_next = near_next;
            while (has_edge_next && std::isnan(edge_next.v)) has_edge_next = s.after(edge_next.ts + 1, edge_next);
        }
    }
    std::vector<acc> accs(out.width);
    for (size_t k = 0; k < out.width; ++k) accs[k].a = q.aggs[k];
    const size_t nb = bs.size();
    out.ts.reserve(std::min(nb, limit));
    out.v.reserve(std::min(nb, limit) * out.width);
    // Each bucket's row, in the order the answer gives them.
    for (size_t step = 0; step < nb && out.ts.size() < limit; ++step)
    {
        const size_t bi = q.rev ? nb - 1 - step : step;
        const bucket& b = bs[bi];
        for (auto& a : accs) a.reset();
        if (q.rev)
            for (size_t i = b.hi; i-- > b.lo;)
                for (auto& a : accs) a.add(pts[i]);
        else
            for (size_t i = b.lo; i < b.hi; ++i)
                for (auto& a : accs) a.add(pts[i]);
        bool any_seen = false;
        for (const auto& a : accs) any_seen = any_seen || a.seen();
        if (!any_seen && b.lo != b.hi && !q.empty) continue;
        // A bucket's start is shown from 0 on; its end and middle as they are, wrapped as the module's arithmetic does.
        if (q.bt == 0) out.ts.push_back(std::max<int64_t>(b.start, 0));
        else
            out.ts.push_back(static_cast<int64_t>(static_cast<uint64_t>(b.start) +
                                                  static_cast<uint64_t>(q.bt == 1 ? q.dur : q.dur / 2)));
        for (auto& a : accs)
        {
            double v;
            if (a.a == ag_twa)
            {
                std::vector<sample> fwd(a.pts);
                if (q.rev) std::reverse(fwd.begin(), fwd.end());
                const int64_t lo = std::max(b.start, q.from);
                const int64_t be = b.start > std::numeric_limits<int64_t>::max() - q.dur
                                       ? std::numeric_limits<int64_t>::max()
                                       : b.start + q.dur;
                const int64_t hi = std::min(be, q.to);
                sample prev{}, next{};
                bool hp = false, hn = false;
                if (b.lo != b.hi)
                {
                    // A bucket with samples leans on the last number before it and on the sample right after it, unless
                    // that one is no number.
                    for (size_t i = b.lo; i-- > 0;)
                        if (!std::isnan(pts[i].v)) { prev = pts[i]; hp = true; break; }
                    if (!hp && has_edge_prev) { prev = edge_prev; hp = true; }
                    if (b.hi < pts.size()) { next = pts[b.hi]; hn = true; }
                    else if (has_near_next) { next = near_next; hn = true; }
                    if (hn && std::isnan(next.v)) hn = false;
                }
                else
                {
                    // An empty bucket is drawn between the nearest numbers on either side.
                    for (size_t i = b.lo; i-- > 0;)
                        if (!std::isnan(pts[i].v)) { prev = pts[i]; hp = true; break; }
                    if (!hp && has_edge_prev) { prev = edge_prev; hp = true; }
                    for (size_t i = b.hi; i < pts.size(); ++i)
                        if (!std::isnan(pts[i].v)) { next = pts[i]; hn = true; break; }
                    if (!hn && has_edge_next) { next = edge_next; hn = true; }
                }
                v = twa(fwd, lo, hi, hp ? &prev : nullptr, hn ? &next : nullptr);
            }
            else if (!a.seen() && a.a == ag_last)
            {
                v = std::numeric_limits<double>::quiet_NaN();
                bool found = false;
                for (size_t i = b.lo; i-- > 0;)
                    if (!std::isnan(pts[i].v)) { v = pts[i].v; found = true; break; }
                if (!found && has_edge_prev) v = edge_prev.v;
            }
            else
                v = a.value();
            out.v.push_back(v);
        }
    }
}

void put_rows(rw& o, const rows& r)
{
    o.arr(r.size());
    for (size_t i = 0; i < r.size(); ++i)
    {
        o.arr(1 + r.width);
        o.integer(r.ts[i]);
        for (size_t k = 0; k < r.width; ++k) put_value(o, r.v[i * r.width + k]);
    }
}

void range_cmd(ext_ctx& c, bool rev)
{
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err(e_wrongtype);
    if (!s) return c.out.err(e_nokey);
    range_q q;
    q.rev = rev;
    if (!parse_bounds(c, 2, q)) return;
    if (!parse_range_opts(c, 4, c.n, q)) return;
    rows r;
    run_range(c, *s, q, r);
    put_rows(c.out, r);
}

void cmd_range(ext_ctx& c) { range_cmd(c, false); }
void cmd_revrange(ext_ctx& c) { range_cmd(c, true); }

// ─── TS.NRANGE, TS.NREVRANGE ───────────────────────────────────────────────

void nrange_cmd(ext_ctx& c, bool rev)
{
    int64_t nk = 0;
    if (!pi64(c.a[1], nk) || nk <= 0) return c.out.err("ERR TSDB: numkeys must be a positive integer");
    if (nk > c.n - 4) return c.out.arity(c.a[0]);
    const int keys_end = 2 + static_cast<int>(nk);
    range_q q;
    q.rev = rev;
    if (!parse_bounds(c, keys_end, q)) return;
    if (int i = find_tok(c, keys_end + 2, "aggregation"); i >= 0)
    {
        // One aggregator list per key; anything else is refused before it is read.
        int listed = 0;
        for (int k = i + 1; k < c.n; ++k)
        {
            int64_t d = 0;
            if (pi64(c.a[k], d)) break;
            ++listed;
        }
        if (listed != nk && listed + i + 1 < c.n)
            return c.out.err("ERR TSDB: the number of AGGREGATION arguments must be equal to numkeys");
    }
    if (!parse_range_opts(c, keys_end + 2, c.n, q, static_cast<int>(nk))) return;
    // The keys are looked up once every argument has been read.
    std::vector<series*> ss;
    for (int i = 2; i < keys_end; ++i)
    {
        bool wrong = false;
        series* s = get_series(c, c.a[i], wrong);
        if (wrong) return c.out.err(e_wrongtype);
        if (!s) return c.out.err(e_nokey);
        ss.push_back(s);
    }
    // Each key's own aggregators, as many as its list named.
    std::vector<std::vector<agg_t>> per;
    if (q.has_agg)
    {
        const int i = find_tok(c, keys_end + 2, "aggregation");
        for (int k = 0; k < nk; ++k)
        {
            std::vector<agg_t> one;
            parse_aggs(c.out, c.a[i + 1 + k], one);
            per.push_back(one);
        }
    }
    std::vector<rows> rs(ss.size());
    for (size_t k = 0; k < ss.size(); ++k)
    {
        range_q qk = q;
        if (q.has_agg) qk.aggs = per[k];
        qk.count = 0;
        qk.rev = false;
        run_range(c, *ss[k], qk, rs[k]);
    }
    std::vector<int64_t> stamps;
    for (const auto& r : rs) stamps.insert(stamps.end(), r.ts.begin(), r.ts.end());
    std::sort(stamps.begin(), stamps.end());
    stamps.erase(std::unique(stamps.begin(), stamps.end()), stamps.end());
    if (rev) std::reverse(stamps.begin(), stamps.end());
    if (q.count > 0 && stamps.size() > static_cast<size_t>(q.count)) stamps.resize(static_cast<size_t>(q.count));
    size_t width = 0;
    for (const auto& r : rs) width += r.width;
    c.out.arr(stamps.size());
    std::vector<size_t> at(rs.size(), 0);
    for (const int64_t t : stamps)
    {
        c.out.arr(2);
        c.out.integer(t);
        c.out.arr(width);
        for (size_t k = 0; k < rs.size(); ++k)
        {
            const rows& r = rs[k];
            auto it = std::lower_bound(r.ts.begin(), r.ts.end(), t);
            const bool hit = it != r.ts.end() && *it == t;
            const size_t row = static_cast<size_t>(it - r.ts.begin());
            for (size_t w = 0; w < r.width; ++w)
                put_value(c.out, hit ? r.v[row * r.width + w] : std::numeric_limits<double>::quiet_NaN());
        }
    }
}

void cmd_nrange(ext_ctx& c) { nrange_cmd(c, false); }
void cmd_nrevrange(ext_ctx& c) { nrange_cmd(c, true); }

// ─── TS.READ ───────────────────────────────────────────────────────────────

void cmd_read(ext_ctx& c)
{
    int64_t block_ms = -1, min_count = 0, max_count = 0;
    bool has_block = false, has_max = false;
    for (int i = 3; i < c.n;)
    {
        if (ieq(c.a[i], "block") && i + 2 < c.n)
        {
            if (!has_block)
            {
                has_block = true;
                if (!pi64(c.a[i + 1], block_ms) || block_ms < 0)
                    return c.out.err("TSDB: BLOCK milliseconds must be a non-negative integer");
                if (!pi64(c.a[i + 2], min_count) || min_count <= 0)
                    return c.out.err("TSDB: BLOCK min_count must be a positive integer");
            }
            i += 3;
        }
        else if (ieq(c.a[i], "max_count") && i + 1 < c.n)
        {
            if (!has_max)
            {
                has_max = true;
                if (!pi64(c.a[i + 1], max_count) || max_count <= 0)
                    return c.out.err("TSDB: MAX_COUNT must be a positive integer");
            }
            i += 2;
        }
        else
            return c.out.arity(c.a[0]);
    }
    if (has_block && has_max && min_count > max_count)
        return c.out.err("TSDB: BLOCK min_count must be <= MAX_COUNT");
    bool wrong = false;
    series* s = get_series(c, c.a[1], wrong);
    if (wrong) return c.out.err("WRONGTYPE Operation against a key holding the wrong kind of value");
    int64_t from = 0;
    if (c.a[2] == "-") from = 0;
    else if (c.a[2] == "+") from = s && s->any() ? s->last_ts() : 0;
    else if (!pi64(c.a[2], from) || from < 0) return c.out.err("TSDB: invalid timestamp");
    std::vector<sample> pts;
    if (s) s->collect(from, std::numeric_limits<int64_t>::max(), pts);
    if (has_max && pts.size() > static_cast<size_t>(max_count)) pts.resize(static_cast<size_t>(max_count));
    std::string reply;
    rw tmp{reply, c.out.r3};
    tmp.arr(pts.size());
    for (const auto& p : pts) put_sample(tmp, p.ts, p.v);
    if (has_block && static_cast<int64_t>(pts.size()) < min_count && !c.in_multi() && !c.in_script())
    {
        if (c.block({c.a[1]}, static_cast<double>(block_ms) / 1000.0))
        {
            if (!c.waking()) c.block_timeout_reply(reply);
            return;
        }
        return;
    }
    c.out.b.append(reply);
}

// ─── the filter commands ───────────────────────────────────────────────────

// One series a filter command found: its key, labels, and what it answers with (a last sample, or range rows).
struct found
{
    std::string key;
    std::vector<std::pair<std::string, std::string>> labels;
    bool has_sample{false};
    sample last{};
    rows r;
};

// The series that pass `q`, in key order.
void select_series(ext_ctx& c, const std::vector<socketley::tsf::matcher>& q,
                   std::vector<std::pair<std::string, series*>>& out)
{
    std::vector<std::string> keys;
    c.st.ext_each(ext_kind::timeseries, [&](std::string_view k, const ext_object* o) {
        const auto* s = static_cast<const series*>(o);
        const auto each = [&](std::string_view l, auto&& f) {
            for (const auto& [lk, lv] : s->labels)
                if (lk == l) f(lv);
        };
        if (socketley::tsf::passes(q, each)) keys.emplace_back(k);
    });
    std::sort(keys.begin(), keys.end());
    for (auto& k : keys)
    {
        bool wrong = false;
        if (series* s = get_series(c, k, wrong)) out.emplace_back(std::move(k), s);
    }
}

template <class C>
bool parse_filters(C& c, int lo, int hi, std::vector<socketley::tsf::matcher>& q)
{
    std::vector<std::string_view> exprs(c.a + lo, c.a + hi);
    const auto e = socketley::tsf::parse(exprs.begin(), exprs.end(), q);
    if (e == socketley::tsf::parse_error::failed || exprs.empty())
    {
        c.out.err(e_filter);
        return false;
    }
    if (e == socketley::tsf::parse_error::no_matcher)
    {
        c.out.err(e_matcher);
        return false;
    }
    return true;
}

// What a filter command asks besides its filters, read from its arguments alone, so a shard's part and the merge
// read it the same.
struct multi_q
{
    uint32_t cmd{0};   // 0 mget, 1 mrange, 2 mrevrange, 3 queryindex, 4 querylabels
    bool withlabels{false};
    std::vector<std::string> selected;
    bool has_selected{false};
    bool groupby{false};
    bool exclude_empty{false};
    std::string group_label;
    agg_t reducer{ag_sum};
    bool latest{false};
    range_q rq;
    int filter_at{0}, filter_end{0};
    bool qlabels_values{false};
    std::string qlabels_label;
    bool qlabels_all{true};
};

constexpr std::string_view gather_mark = "\x01gather";
constexpr std::string_view gather_mark3 = "\x01gather3";

// Parses a filter command and its filters into `q`; false when refused (and answered).
template <class C>
bool parse_multi(C& c, multi_q& m, std::vector<socketley::tsf::matcher>& q)
{
    const std::string_view name = c.a[0];
    if (ieq(name, "ts.queryindex"))
    {
        m.cmd = 3;
        m.filter_at = 1;
        m.filter_end = c.n;
        return parse_filters(c, m.filter_at, m.filter_end, q);
    }
    if (ieq(name, "ts.querylabels"))
    {
        m.cmd = 4;
        int i = 1;
        if (ieq(c.a[1], "labels")) i = 2;
        else if (ieq(c.a[1], "values"))
        {
            if (c.n < 3) { c.out.arity(c.a[0]); return false; }
            m.qlabels_values = true;
            m.qlabels_label.assign(c.a[2]);
            i = 3;
        }
        else
        {
            c.out.err("ERR TSDB: unknown subtype, must be one of LABELS|VALUES");
            return false;
        }
        if (i < c.n)
        {
            if (!ieq(c.a[i], "filter"))
            {
                c.out.err("ERR TSDB: unknown argument, expected FILTER");
                return false;
            }
            if (i + 1 >= c.n)
            {
                c.out.err("ERR TSDB: FILTER given with no filter expressions");
                return false;
            }
            m.qlabels_all = false;
            m.filter_at = i + 1;
            m.filter_end = c.n;
            return parse_filters(c, m.filter_at, m.filter_end, q);
        }
        return true;
    }
    const bool mget = ieq(name, "ts.mget");
    m.cmd = mget ? 0 : ieq(name, "ts.mrange") ? 1 : 2;
    const int opts_from = mget ? 1 : 3;
    const int f = find_tok(c, opts_from, "filter");
    if (!mget)
    {
        // The range and its options are read first, so their refusals come before any about FILTER.
        m.rq.rev = m.cmd == 2;
        if (!parse_bounds(c, 1, m.rq) || !parse_range_opts(c, 3, f >= 0 ? f : c.n, m.rq)) return false;
    }
    if (f < 0)
    {
        if (mget) c.out.arity(c.a[0]);
        else c.out.err("ERR TSDB: missing FILTER argument");
        return false;
    }
    const int sl = find_tok(c, opts_from, "selected_labels", f);
    m.withlabels = find_tok(c, opts_from, "withlabels", f) >= 0;
    if (sl >= 0)
    {
        if (m.withlabels)
        {
            c.out.err("ERR TSDB: cannot accept WITHLABELS and SELECT_LABELS together");
            return false;
        }
        for (int k = sl + 1; k < f; ++k)
        {
            if (ieq(c.a[k], "latest") || ieq(c.a[k], "count") || ieq(c.a[k], "aggregation") ||
                ieq(c.a[k], "align") || ieq(c.a[k], "filter_by_ts") || ieq(c.a[k], "filter_by_value") ||
                ieq(c.a[k], "withlabels") || ieq(c.a[k], "groupby") || ieq(c.a[k], "excludeempty"))
                break;
            m.selected.emplace_back(c.a[k]);
        }
        if (m.selected.empty())
        {
            c.out.err("ERR TSDB: SELECT_LABELS should have at least 1 parameter");
            return false;
        }
        m.has_selected = true;
    }
    m.filter_at = f + 1;
    m.filter_end = c.n;
    if (mget)
    {
        m.latest = find_tok(c, opts_from, "latest", f) >= 0;
        if (m.filter_at == m.filter_end)
        {
            c.out.err(e_matcher);
            return false;
        }
        return parse_filters(c, m.filter_at, m.filter_end, q);
    }
    if (find_tok(c, opts_from, "groupby", f) >= 0)
    {
        c.out.err("ERR TSDB: GROUPBY should always come after filter");
        return false;
    }
    const int g = find_tok(c, m.filter_at, "groupby");
    if (g >= 0) m.filter_end = g;
    if (m.filter_at == m.filter_end)
    {
        c.out.err("ERR TSDB: missing labels for filter argument");
        return false;
    }
    if (!parse_filters(c, m.filter_at, m.filter_end, q)) return false;
    const bool exclude = find_tok(c, opts_from, "excludeempty") >= 0;
    if (g < 0)
    {
        m.exclude_empty = exclude;
        return true;
    }
    if (g + 2 >= c.n)
    {
        c.out.arity(c.a[0]);
        return false;
    }
    if (exclude)
    {
        c.out.err("ERR TSDB: EXCLUDEEMPTY is not allowed with GROUPBY");
        return false;
    }
    if (g + 3 >= c.n || !ieq(c.a[g + 2], "reduce"))
    {
        c.out.arity(c.a[0]);
        return false;
    }
    m.groupby = true;
    m.group_label.assign(c.a[g + 1]);
    bool ok = false;
    m.reducer = agg_of(c.a[g + 3], ok);
    if (!ok || m.reducer == ag_first || m.reducer == ag_last || m.reducer == ag_twa)
    {
        c.out.err("ERR TSDB: Invalid reducer type");
        return false;
    }
    if (g + 4 < c.n)
    {
        c.out.arity(c.a[0]);
        return false;
    }
    if (m.rq.has_agg && m.rq.aggs.size() > 1)
    {
        c.out.err("ERR TSDB: GROUPBY is not allowed when multiple aggregators are specified");
        return false;
    }
    return true;
}

// ─── a part's bytes: what one shard found, for the merge ───────────────────

void put_u32(std::string& o, uint32_t v) { o.append(reinterpret_cast<const char*>(&v), 4); }
void put_i64(std::string& o, int64_t v) { o.append(reinterpret_cast<const char*>(&v), 8); }
void put_f64(std::string& o, double v) { o.append(reinterpret_cast<const char*>(&v), 8); }
void put_str(std::string& o, std::string_view s)
{
    put_u32(o, static_cast<uint32_t>(s.size()));
    o.append(s);
}

struct reader
{
    const char* p;
    const char* e;
    bool ok{true};
    uint32_t u32()
    {
        uint32_t v = 0;
        if (e - p < 4) { ok = false; return 0; }
        std::memcpy(&v, p, 4);
        p += 4;
        return v;
    }
    int64_t i64()
    {
        int64_t v = 0;
        if (e - p < 8) { ok = false; return 0; }
        std::memcpy(&v, p, 8);
        p += 8;
        return v;
    }
    double f64()
    {
        double v = 0;
        if (e - p < 8) { ok = false; return 0; }
        std::memcpy(&v, p, 8);
        p += 8;
        return v;
    }
    std::string str()
    {
        const uint32_t n = u32();
        if (!ok || static_cast<size_t>(e - p) < n) { ok = false; return {}; }
        std::string s(p, n);
        p += n;
        return s;
    }
    bool done() const { return p == e; }
};

void encode_found(std::string& o, const std::vector<found>& fs)
{
    put_u32(o, static_cast<uint32_t>(fs.size()));
    for (const auto& f : fs)
    {
        put_str(o, f.key);
        put_u32(o, static_cast<uint32_t>(f.labels.size()));
        for (const auto& [k, v] : f.labels)
        {
            put_str(o, k);
            put_str(o, v);
        }
        o.push_back(f.has_sample ? 1 : 0);
        put_i64(o, f.last.ts);
        put_f64(o, f.last.v);
        put_u32(o, static_cast<uint32_t>(f.r.width));
        put_u32(o, static_cast<uint32_t>(f.r.size()));
        for (size_t i = 0; i < f.r.size(); ++i)
        {
            put_i64(o, f.r.ts[i]);
            for (size_t w = 0; w < f.r.width; ++w) put_f64(o, f.r.v[i * f.r.width + w]);
        }
    }
}

bool decode_found(reader& r, std::vector<found>& out)
{
    const uint32_t n = r.u32();
    for (uint32_t i = 0; i < n && r.ok; ++i)
    {
        found f;
        f.key = r.str();
        const uint32_t nl = r.u32();
        for (uint32_t k = 0; k < nl && r.ok; ++k)
        {
            std::string a = r.str();
            std::string b = r.str();
            f.labels.emplace_back(std::move(a), std::move(b));
        }
        if (r.e - r.p < 1) return false;
        f.has_sample = *r.p++ != 0;
        f.last.ts = r.i64();
        f.last.v = r.f64();
        f.r.width = r.u32();
        const uint32_t rows_n = r.u32();
        if (!r.ok || f.r.width == 0 || f.r.width > 64) return false;
        for (uint32_t k = 0; k < rows_n && r.ok; ++k)
        {
            f.r.ts.push_back(r.i64());
            for (size_t w = 0; w < f.r.width; ++w) f.r.v.push_back(r.f64());
        }
        out.push_back(std::move(f));
    }
    return r.ok;
}

// What this shard found for a filter command.
void find_local(ext_ctx& c, const multi_q& m, const std::vector<socketley::tsf::matcher>& q, std::vector<found>& out,
                std::set<std::string>& names)
{
    if (m.cmd == 4 && m.qlabels_all)
    {
        c.st.ext_each(ext_kind::timeseries, [&](std::string_view, const ext_object* o) {
            const auto* s = static_cast<const series*>(o);
            if (m.qlabels_values)
            {
                if (const std::string* v = s->label(m.qlabels_label)) names.insert(*v);
            }
            else
                for (const auto& [k, v] : s->labels) names.insert(k);
        });
        return;
    }
    std::vector<std::pair<std::string, series*>> hits;
    select_series(c, q, hits);
    for (auto& [k, s] : hits)
    {
        if (m.cmd == 4)
        {
            if (m.qlabels_values)
            {
                if (const std::string* v = s->label(m.qlabels_label)) names.insert(*v);
            }
            else
                for (const auto& [lk, lv] : s->labels) names.insert(lk);
            continue;
        }
        found f;
        f.key = k;
        if (m.cmd != 3) f.labels = s->labels;
        if (m.cmd == 0)
        {
            sample l{};
            if (m.latest && latest_of(c, *s, l) && (!s->any() || l.ts > s->last_ts()))
            {
                f.has_sample = true;
                f.last = l;
            }
            else if (s->any() && s->last_ts() >= s->floor)
            {
                f.has_sample = true;
                f.last = s->last();
            }
        }
        else if (m.cmd == 1 || m.cmd == 2)
            run_range(c, *s, m.rq, f.r);
        out.push_back(std::move(f));
    }
}

// The answer of a filter command from what every shard found.
void render_multi(const multi_q& m, std::vector<found>& fs, std::set<std::string>& names, bool r3, std::string& b)
{
    rw o{b, r3};
    if (m.cmd == 4)
    {
        o.set(names.size());
        for (const auto& n : names) o.bulk(n);
        return;
    }
    std::sort(fs.begin(), fs.end(), [](const found& x, const found& y) { return x.key < y.key; });
    if (m.cmd == 3)
    {
        o.set(fs.size());
        for (const auto& f : fs) o.bulk(f.key);
        return;
    }
    // The labels a series is shown with.
    const auto labels_of = [&](const found& f, std::vector<std::pair<std::string, const std::string*>>& out) {
        out.clear();
        if (m.withlabels)
            for (const auto& [k, v] : f.labels) out.emplace_back(k, &v);
        else if (m.has_selected)
            for (const auto& name : m.selected)
            {
                const std::string* v = nullptr;
                for (const auto& [k, x] : f.labels)
                    if (k == name) { v = &x; break; }
                out.emplace_back(name, v);
            }
    };
    const auto put_label_list = [&](const std::vector<std::pair<std::string, const std::string*>>& ls) {
        if (r3) o.map(ls.size());
        else o.arr(ls.size());
        for (const auto& [k, v] : ls)
        {
            if (!r3) o.arr(2);
            o.bulk(k);
            if (v) o.bulk(*v);
            else o.null();
        }
    };
    std::vector<std::pair<std::string, const std::string*>> ls;
    if (m.cmd == 0)
    {
        if (r3) o.map(fs.size());
        else o.arr(fs.size());
        for (const auto& f : fs)
        {
            if (!r3)
            {
                o.arr(3);
                o.bulk(f.key);
            }
            else
            {
                o.bulk(f.key);
                o.arr(2);
            }
            labels_of(f, ls);
            put_label_list(ls);
            if (f.has_sample) put_sample(o, f.last.ts, f.last.v);
            else o.arr(0);
        }
        return;
    }
    const auto put_aggs = [&]() {
        o.map(1);
        o.bulk("aggregators");
        o.arr(m.rq.has_agg ? m.rq.aggs.size() : 0);
        if (m.rq.has_agg)
            for (const auto a : m.rq.aggs) o.bulk(agg_names[a]);
    };
    if (m.exclude_empty)
        fs.erase(std::remove_if(fs.begin(), fs.end(), [](const found& f) { return f.r.size() == 0; }), fs.end());
    if (!m.groupby)
    {
        if (r3) o.map(fs.size());
        else o.arr(fs.size());
        for (const auto& f : fs)
        {
            if (!r3)
            {
                o.arr(3);
                o.bulk(f.key);
            }
            else
            {
                o.bulk(f.key);
                o.arr(3);
            }
            labels_of(f, ls);
            put_label_list(ls);
            if (r3) put_aggs();
            put_rows(o, f.r);
        }
        return;
    }
    // GROUPBY: the series by their value of the label, each group's samples reduced timestamp by timestamp.
    std::map<std::string, std::vector<const found*>> groups;
    for (const auto& f : fs)
        for (const auto& [k, v] : f.labels)
            if (k == m.group_label)
            {
                groups[v].push_back(&f);
                break;
            }
    if (r3) o.map(groups.size());
    else o.arr(groups.size());
    for (const auto& [value, members] : groups)
    {
        const std::string name = m.group_label + "=" + value;
        std::string sources;
        for (const auto* f : members)
        {
            if (!sources.empty()) sources += ',';
            sources += f->key;
        }
        std::map<int64_t, std::vector<double>> at;
        for (const auto* f : members)
            for (size_t i = 0; i < f->r.size(); ++i) at[f->r.ts[i]].push_back(f->r.v[i * f->r.width]);
        rows red;
        red.width = 1;
        for (const auto& [t, vals] : at)
        {
            acc a;
            a.a = m.reducer;
            for (const double v : vals) a.add({t, v});
            red.ts.push_back(t);
            red.v.push_back(a.value());
        }
        if (m.rq.rev)
        {
            std::reverse(red.ts.begin(), red.ts.end());
            std::reverse(red.v.begin(), red.v.end());
        }
        if (m.rq.count > 0 && red.ts.size() > static_cast<size_t>(m.rq.count))
        {
            red.ts.resize(static_cast<size_t>(m.rq.count));
            red.v.resize(static_cast<size_t>(m.rq.count));
        }
        found g;
        g.key = name;
        g.labels.emplace_back(m.group_label, value);
        if (!r3)
        {
            o.arr(3);
            o.bulk(name);
            if (m.withlabels)
            {
                o.arr(3);
                o.arr(2);
                o.bulk(m.group_label);
                o.bulk(value);
                o.arr(2);
                o.bulk("__reducer__");
                o.bulk(agg_names[m.reducer]);
                o.arr(2);
                o.bulk("__source__");
                o.bulk(sources);
            }
            else
            {
                labels_of(g, ls);
                put_label_list(ls);
            }
            put_rows(o, red);
            continue;
        }
        o.bulk(name);
        o.arr(4);
        labels_of(g, ls);
        put_label_list(ls);
        o.map(1);
        o.bulk("reducers");
        o.arr(1);
        o.bulk(agg_names[m.reducer]);
        o.map(1);
        o.bulk("sources");
        o.arr(members.size());
        for (const auto* f : members) o.bulk(f->key);
        put_rows(o, red);
    }
}

void multi_cmd(ext_ctx& c)
{
    // A shard's part of a gather carries the mark as its last argument: it answers with what it found, unrendered,
    // and the protocol the reply is to be rendered in.
    const std::string_view tail = c.n > 1 ? c.a[c.n - 1] : std::string_view();
    const bool part = tail == gather_mark || tail == gather_mark3;
    if (part) --c.n;
    multi_q m;
    std::vector<socketley::tsf::matcher> q;
    if (!parse_multi(c, m, q))
    {
        if (part) ++c.n;
        return;
    }
    std::vector<found> fs;
    std::set<std::string> names;
    find_local(c, m, q, fs, names);
    if (!part) return render_multi(m, fs, names, c.out.r3, c.out.b);
    std::string blob = "ts\n";
    blob.push_back(tail == gather_mark3 ? 1 : 0);
    put_u32(blob, static_cast<uint32_t>(c.n));
    for (int i = 0; i < c.n; ++i) put_str(blob, c.a[i]);
    encode_found(blob, fs);
    put_u32(blob, static_cast<uint32_t>(names.size()));
    for (const auto& n : names) put_str(blob, n);
    ++c.n;
    c.out.bulk(blob);
}

// ─── the family ────────────────────────────────────────────────────────────

void cmd_cluster_internal(ext_ctx& c)
{
    c.out.err("ERR this cache spreads its series over its own shards and takes no cluster topology");
}

const ext_cmd cmds[] = {
    {"ts.create", cmd_create, xf_write},
    {"ts.alter", cmd_alter, xf_write},
    {"ts.add", cmd_add, xf_write},
    {"ts.madd", cmd_madd, xf_write},
    {"ts.incrby", cmd_incrby, xf_write},
    {"ts.decrby", cmd_decrby, xf_write},
    {"ts.del", cmd_del, xf_write},
    {"ts.createrule", cmd_createrule, xf_write},
    {"ts.deleterule", cmd_deleterule, xf_write},
    {"ts.get", cmd_get, 0},
    {"ts.info", cmd_info, 0},
    {"ts.range", cmd_range, 0},
    {"ts.revrange", cmd_revrange, 0},
    {"ts.nrange", cmd_nrange, 0},
    {"ts.nrevrange", cmd_nrevrange, 0},
    {"ts.read", cmd_read, xf_block},
    {"ts.mget", multi_cmd, xf_gather},
    {"ts.mrange", multi_cmd, xf_gather},
    {"ts.mrevrange", multi_cmd, xf_gather},
    {"ts.queryindex", multi_cmd, xf_gather},
    {"ts.querylabels", multi_cmd, xf_gather},
    {"timeseries.clusterset", cmd_cluster_internal, xf_admin},
    {"timeseries.refreshcluster", cmd_cluster_internal, xf_admin},
};

}   // namespace

// ─── the series' own bytes ─────────────────────────────────────────────────

namespace ts
{

std::unique_ptr<ext_object> series::clone() const
{
    // A copy is a series of its own: no rules, no source, a fresh identity, its key learnt on first use.
    auto s = std::make_unique<series>(*this);
    s->id = next_id();
    s->self.clear();
    s->rules.clear();
    s->src.clear();
    s->src_id = 0;
    return s;
}

size_t series::heap_bytes() const
{
    size_t n = sizeof(series) + self.capacity() + src.capacity() + chunks.capacity() * sizeof(chunk);
    if (rest_dirty)
    {
        rest_heap = 0;
        for (size_t i = 0; i + 1 < chunks.size(); ++i) rest_heap += chunks[i].heap();
        rest_dirty = false;
    }
    n += rest_heap + chunks.back().heap();
    for (const auto& [k, v] : labels) n += sizeof(std::pair<std::string, std::string>) + k.capacity() + v.capacity();
    for (const auto& r : rules) n += sizeof(rule) + r.dest.capacity();
    return n;
}

void series::serialize(std::string& out) const
{
    out.push_back(1);
    put_i64(out, static_cast<int64_t>(id));
    put_str(out, self);
    put_i64(out, retention);
    put_u32(out, chunk_size);
    out.push_back(compressed ? 1 : 0);
    out.push_back(static_cast<char>(dup));
    put_i64(out, ign_t);
    put_f64(out, ign_v);
    put_u32(out, static_cast<uint32_t>(labels.size()));
    for (const auto& [k, v] : labels)
    {
        put_str(out, k);
        put_str(out, v);
    }
    put_str(out, src);
    put_i64(out, static_cast<int64_t>(src_id));
    put_u32(out, static_cast<uint32_t>(rules.size()));
    for (const auto& r : rules)
    {
        put_str(out, r.dest);
        put_i64(out, static_cast<int64_t>(r.dest_id));
        put_i64(out, r.bucket);
        out.push_back(static_cast<char>(r.agg));
        put_i64(out, r.align);
        out.push_back(r.open_set ? 1 : 0);
        put_i64(out, r.open);
        put_i64(out, r.since);
        out.push_back(r.has_prev ? 1 : 0);
        put_i64(out, r.prev.ts);
        put_f64(out, r.prev.v);
    }
    put_i64(out, floor);
    put_u32(out, static_cast<uint32_t>(chunks.size()));
    std::vector<sample> tmp;
    for (const auto& c : chunks)
    {
        put_u32(out, c.size);
        tmp.clear();
        c.unpack(tmp);
        put_u32(out, static_cast<uint32_t>(tmp.size()));
        for (const auto& s : tmp)
        {
            put_i64(out, s.ts);
            put_f64(out, s.v);
        }
    }
}

}   // namespace ts

ext_family ext_family_ts()
{
    return { cmds, std::size(cmds) };
}

std::unique_ptr<ext_object> ext_load_ts(std::string_view blob)
{
    if (blob.empty() || blob[0] != 1) return nullptr;
    reader r{blob.data() + 1, blob.data() + blob.size()};
    auto s = std::make_unique<series>();
    s->id = static_cast<uint64_t>(r.i64());
    s->self = r.str();
    s->retention = r.i64();
    s->chunk_size = r.u32();
    if (r.e - r.p < 2) return nullptr;
    s->compressed = *r.p++ != 0;
    s->dup = static_cast<int8_t>(*r.p++);
    s->ign_t = r.i64();
    s->ign_v = r.f64();
    const uint32_t nl = r.u32();
    for (uint32_t i = 0; i < nl && r.ok; ++i)
    {
        std::string k = r.str();
        std::string v = r.str();
        s->labels.emplace_back(std::move(k), std::move(v));
    }
    s->src = r.str();
    s->src_id = static_cast<uint64_t>(r.i64());
    const uint32_t nr = r.u32();
    for (uint32_t i = 0; i < nr && r.ok; ++i)
    {
        rule x;
        x.dest = r.str();
        x.dest_id = static_cast<uint64_t>(r.i64());
        x.bucket = r.i64();
        if (r.e - r.p < 1) return nullptr;
        x.agg = static_cast<agg_t>(static_cast<uint8_t>(*r.p++) % ag_n);
        x.align = r.i64();
        if (r.e - r.p < 1) return nullptr;
        x.open_set = *r.p++ != 0;
        x.open = r.i64();
        x.since = r.i64();
        if (r.e - r.p < 1) return nullptr;
        x.has_prev = *r.p++ != 0;
        x.prev.ts = r.i64();
        x.prev.v = r.f64();
        if (x.bucket <= 0) return nullptr;
        s->rules.push_back(std::move(x));
    }
    s->floor = r.i64();
    const uint32_t nc = r.u32();
    if (!r.ok || s->chunk_size < 48 || s->chunk_size > 1048576 || s->dup < dp_none || s->dup > dp_sum) return nullptr;
    for (uint32_t i = 0; i < nc && r.ok; ++i)
    {
        chunk c = chunk::fresh(s->compressed, r.u32());
        const uint32_t n = r.u32();
        if (!r.ok || static_cast<size_t>(r.e - r.p) / 16 < n) return nullptr;
        std::vector<sample> v(n);
        for (auto& x : v)
        {
            x.ts = r.i64();
            x.v = r.f64();
        }
        for (size_t k = 1; k < v.size(); ++k)
            if (v[k].ts <= v[k - 1].ts) return nullptr;
        if (s->compressed)
        {
            const uint32_t sz = c.size;
            c.repack(v);
            c.size = std::max(sz, c.size);
        }
        else
            c.raw = std::move(v);
        if (!c.empty() || nc == 1) s->chunks.push_back(std::move(c));
    }
    if (!r.ok || !r.done()) return nullptr;
    if (s->chunks.empty()) s->reset_chunks();
    return s;
}

// The parts every shard answered a filter command with, put together as one answer (cache_ext.cpp's gather merge).
bool ext_gather_ts(const std::string_view* parts, size_t n, std::string& out)
{
    bool r3 = false;
    std::vector<found> fs;
    std::set<std::string> names;
    std::vector<std::string> args;
    for (size_t i = 0; i < n; ++i)
    {
        std::string_view p = parts[i];
        if (p.substr(0, 3) != "ts\n") return false;
        p.remove_prefix(3);
        if (p.empty()) return false;
        if (i == 0) r3 = p[0] != 0;
        p.remove_prefix(1);
        reader r{p.data(), p.data() + p.size()};
        const uint32_t na = r.u32();
        std::vector<std::string> a;
        for (uint32_t k = 0; k < na && r.ok; ++k) a.push_back(r.str());
        if (i == 0) args = std::move(a);
        if (!decode_found(r, fs)) return false;
        const uint32_t nn = r.u32();
        for (uint32_t k = 0; k < nn && r.ok; ++k) names.insert(r.str());
        if (!r.ok || !r.done()) return false;
    }
    if (args.empty()) return false;
    // The options read again from the command's own arguments, by the parser its parts used.
    std::vector<std::string_view> av(args.begin(), args.end());
    std::string scratch;
    argv_ctx c{av.data(), static_cast<int>(av.size()), rw{scratch, r3}};
    multi_q m;
    std::vector<socketley::tsf::matcher> q;
    if (!parse_multi(c, m, q)) return false;
    render_multi(m, fs, names, r3, out);
    return true;
}

// A CONFIG SET of one of the module's settings, refused in the module's words.
bool ext_config_ts(std::string_view name, std::string_view v, std::string& why, std::string& stored)
{
    int64_t n = 0;
    const auto whole = [&](int64_t lo, int64_t hi, std::string_view range) {
        if (!pi64(v, n))
        {
            why = "argument couldn't be parsed into an integer";
            return false;
        }
        if (n < lo || n > hi)
        {
            why = range;
            return false;
        }
        stored = std::to_string(n);
        return true;
    };
    constexpr std::string_view long_range = "argument must be between 0 and 9223372036854775807 inclusive";
    if (name == "ts-chunk-size-bytes") return whole(48, 1048576, "argument must be between 48 and 1048576 inclusive");
    if (name == "ts-retention-policy" || name == "ts-ignore-max-time-diff")
        return whole(0, std::numeric_limits<int64_t>::max(), long_range);
    if (name == "ts-ignore-max-val-diff")
    {
        double d = 0;
        if (!pf64(v, d))
        {
            why = "Invalid value for `ts-ignore-max-val-diff`";
            return false;
        }
        if (d < 0 || d > std::numeric_limits<double>::max())
        {
            // The module's message, cut where its buffer ends.
            char range[512];
            std::snprintf(range, sizeof range,
                          "Invalid value for `ts-ignore-max-val-diff`. Value must be in the range [0.000000 .. %f]",
                          std::numeric_limits<double>::max());
            why.assign(range, std::min<size_t>(std::strlen(range), 255));
            return false;
        }
        char buf[512];
        std::snprintf(buf, sizeof buf, "%f", d);
        stored = buf;
        return true;
    }
    if (name == "ts-encoding")
    {
        if (!ieq(v, "compressed") && !ieq(v, "uncompressed"))
        {
            why = "Invalid encoding: " + std::string(v);
            return false;
        }
        // The module gives back "uncompressed" once it was set, whichever was.
        stored = "uncompressed";
        return true;
    }
    if (name == "ts-duplicate-policy")
    {
        const int8_t d = dup_of(v);
        if (d == dp_none)
        {
            why = "Invalid duplicate policy: " + std::string(v);
            return false;
        }
        stored = dup_names[d];
        return true;
    }
    if (name == "ts-compaction-policy")
    {
        std::vector<policy_rule> rules;
        if (!parse_policy(v, rules))
        {
            why = "Invalid compaction policy: " + std::string(v);
            return false;
        }
        stored = policy_text(rules);
        return true;
    }
    if (name == "ts-num-threads") return whole(1, 16, "argument must be between 1 and 16 inclusive");
    if (name == "ts-topology-events" || name == "ts-libmr-protocol")
    {
        why = "can't set immutable config";
        return false;
    }
    stored.assign(v);
    return true;
}
