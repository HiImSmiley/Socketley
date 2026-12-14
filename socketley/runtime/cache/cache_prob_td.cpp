// TDIGEST.*: merging t-digests, answered as Redis 8's bf module answers them, a reading folding the unmerged values
// in as there (and telling the followers, so their digests stay the same).
#include "cache_prob.h"

#include <cmath>
#include <vector>

namespace cache_prob
{

namespace
{

namespace sp = socketley::prob;

constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";
constexpr std::string_view e_missing = "ERR T-Digest: key does not exist";

tdigest_value* digest_named(ext_ctx& c, std::string_view key)
{
    bool wrong = false;
    tdigest_value* v = value_at<tdigest_value>(c, key, ext_kind::tdigest, wrong);
    if (wrong) c.out.wrongtype();
    else if (!v) c.out.err(e_missing);
    return v;
}

// A compression argument; false when refused (answered).
bool read_compression(ext_ctx& c, std::string_view s, int64_t& v)
{
    if (!pi64(s, v)) return c.out.err("ERR T-Digest: error parsing compression parameter"), false;
    if (v <= 0) return c.out.err("ERR T-Digest: compression parameter needs to be a positive integer"), false;
    if (sp::tdigest::capacity_for(v) > INT32_MAX) return c.out.err("ERR T-Digest: allocation failed"), false;
    return true;
}

// The digest at a[1] ready to be read: its unmerged values folded in where they live (the followers told by the
// command itself), or in a copy on a follower, whose digest changes only by its leader's word.
const sp::tdigest& readable(ext_ctx& c, tdigest_value& v, sp::tdigest& scratch)
{
    if (v.d.unmerged == 0) return v.d;
    if (c.server().role == 2 && !c.applying())
    {
        scratch = v.d;
        scratch.compress();
        return scratch;
    }
    c.st.ext_change(c.a[1], v, [&](ext_object&) { v.d.compress(); });
    c.repl();
    return v.d;
}

void td_create(ext_ctx& c)
{
    if (c.n != 2 && c.n != 4) return c.out.arity("tdigest.create");
    bool wrong = false;
    if (value_at<tdigest_value>(c, c.a[1], ext_kind::tdigest, wrong))
        return c.out.err("ERR T-Digest: key already exists");
    if (wrong) return c.out.wrongtype();
    int64_t compression = 100;
    if (c.n == 4)
    {
        if (!ieq(c.a[2], "compression")) return c.out.err("ERR T-Digest: wrong keyword");
        if (!read_compression(c, c.a[3], compression)) return;
    }
    if (!c.st.ext_admit(c.a[1], sizeof(tdigest_value))) return c.out.err(e_oom);
    auto v = std::make_unique<tdigest_value>();
    v->d.init(compression);
    if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
    c.out.ok();
    c.repl();
}

void td_reset(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("tdigest.reset");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    c.st.ext_change(c.a[1], *v, [&](ext_object&) {
        v->d.reset();
        v->d.mean.shrink_to_fit();
        v->d.weight.shrink_to_fit();
    });
    c.out.ok();
    c.repl();
}

// A value TDIGEST.ADD takes: 0 taken, 1 not a number, 2 not finite.
int read_value(std::string_view s, double& v)
{
    if (!read_double(s, v)) return 1;
    return std::isinf(v) ? 2 : 0;
}

void td_add(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("tdigest.add");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    constexpr int held = 16;
    double vals[held];
    for (int i = 2; i < c.n; ++i)
    {
        double d = 0;
        const int r = read_value(c.a[i], d);
        if (r == 1) return c.out.err("ERR T-Digest: error parsing val parameter");
        if (r == 2) return c.out.err("ERR T-Digest: val parameter needs to be a finite number");
        if (i - 2 < held) vals[i - 2] = d;
    }
    c.st.ext_change(c.a[1], *v, [&](ext_object&) {
        for (int i = 2; i < c.n; ++i)
        {
            double d = 0;
            if (i - 2 < held) d = vals[i - 2];
            else read_value(c.a[i], d);
            v->d.add(d);
        }
    });
    c.out.ok();
    c.repl();
}

void td_merge(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("tdigest.merge");
    int64_t keys = 0;
    if (!pi64(c.a[2], keys)) return c.out.err("ERR T-Digest: error parsing numkeys");
    if (keys <= 0) return c.out.err("ERR T-Digest: numkeys needs to be a positive integer");
    if (keys > c.n - 3) return c.out.arity("tdigest.merge");
    const int nk = static_cast<int>(keys);
    int64_t compression = 0;
    bool override_dest = false;
    // The reference looks the options up among the words after the keys: the first COMPRESSION takes the word after
    // it, any OVERRIDE counts, and other words are refused only when neither option is there.
    bool named = false;
    for (int i = 3 + nk; i < c.n; ++i)
        if (ieq(c.a[i], "compression"))
        {
            if (i + 1 >= c.n) return c.out.arity("tdigest.merge");
            if (!read_compression(c, c.a[i + 1], compression)) return;
            named = true;
            break;
        }
    for (int i = 3 + nk; i < c.n; ++i)
        if (ieq(c.a[i], "override")) override_dest = named = true;
    if (3 + nk < c.n && !named) return c.out.err("ERR T-Digest: wrong keyword");
    bool wrong = false;
    tdigest_value* dest = value_at<tdigest_value>(c, c.a[1], ext_kind::tdigest, wrong);
    if (wrong) return c.out.wrongtype();
    std::vector<tdigest_value*> src;
    src.reserve(static_cast<size_t>(nk));
    int64_t widest = 0;
    for (int i = 0; i < nk; ++i)
    {
        tdigest_value* s = digest_named(c, c.a[3 + i]);
        if (!s) return;
        src.push_back(s);
        widest = std::max(widest, s->d.compression);
    }
    const bool keep = dest && !override_dest;
    if (!compression) compression = keep ? dest->d.compression : widest;
    // Each source folded before it is read, and the result folded before each next one comes in, as the reference
    // merges; the destination's own values first when they are kept.
    sp::tdigest out;
    out.init(compression);
    const auto absorb = [&](std::string_view key, tdigest_value& s) {
        out.compress();
        if (s.d.unmerged) c.st.ext_change(key, s, [&](ext_object&) { s.d.compress(); });
        out.absorb(s.d);
    };
    if (keep)
    {
        sp::tdigest own = dest->d;
        own.compress();
        out.compress();
        out.absorb(own);
    }
    for (int i = 0; i < nk; ++i) absorb(c.a[3 + i], *src[static_cast<size_t>(i)]);
    if (dest)
        c.st.ext_change(c.a[1], *dest, [&](ext_object&) { dest->d = std::move(out); });
    else
    {
        if (!c.st.ext_admit(c.a[1], sizeof(tdigest_value) + out.heap_bytes())) return c.out.err(e_oom);
        auto v = std::make_unique<tdigest_value>();
        v->d = std::move(out);
        if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
    }
    c.out.ok();
    c.repl();
}

void td_min_max(ext_ctx& c, bool max)
{
    if (c.n != 2) return c.out.arity(max ? "tdigest.max" : "tdigest.min");
    const tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    if (v->d.observations() == 0) return c.out.dbl(NAN);
    c.out.dbl(max ? v->d.max : v->d.min);
}

void td_min(ext_ctx& c) { td_min_max(c, false); }
void td_max(ext_ctx& c) { td_min_max(c, true); }

void td_quantile(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("tdigest.quantile");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    for (int i = 2; i < c.n; ++i)
    {
        double q = 0;
        if (!read_double(c.a[i], q)) return c.out.err("ERR T-Digest: error parsing quantile");
        if (q < 0 || q > 1) return c.out.err("ERR T-Digest: quantile should be in [0,1]");
    }
    sp::tdigest scratch;
    const sp::tdigest& d = readable(c, *v, scratch);
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        double q = 0;
        read_double(c.a[i], q);
        c.out.dbl(d.quantile(q));
    }
}

void td_cdf(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("tdigest.cdf");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    for (int i = 2; i < c.n; ++i)
        if (double x = 0; !read_double(c.a[i], x)) return c.out.err("ERR T-Digest: error parsing cdf");
    sp::tdigest scratch;
    const sp::tdigest& d = readable(c, *v, scratch);
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        double x = 0;
        read_double(c.a[i], x);
        c.out.dbl(d.cdf(x));
    }
}

void td_trimmed_mean(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("tdigest.trimmed_mean");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    double lo = 0, hi = 0;
    if (!read_double(c.a[2], lo)) return c.out.err("ERR T-Digest: error parsing low_cut_percentile");
    if (!read_double(c.a[3], hi)) return c.out.err("ERR T-Digest: error parsing high_cut_percentile");
    if (lo < 0 || lo > 1 || hi < 0 || hi > 1)
        return c.out.err("ERR T-Digest: low_cut_percentile and high_cut_percentile should be in [0,1]");
    if (lo >= hi) return c.out.err("ERR T-Digest: low_cut_percentile should be lower than high_cut_percentile");
    sp::tdigest scratch;
    c.out.dbl(readable(c, *v, scratch).trimmed_mean(lo, hi));
}

int64_t half_round_down(double v)
{
    const double f = std::floor(v);
    return static_cast<int64_t>(v - f > 0.5 ? f + 1 : f);
}

void td_rank_cmd(ext_ctx& c, bool reverse)
{
    if (c.n < 3) return c.out.arity(reverse ? "tdigest.revrank" : "tdigest.rank");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    for (int i = 2; i < c.n; ++i)
        if (double x = 0; !read_double(c.a[i], x)) return c.out.err("ERR T-Digest: error parsing value");
    sp::tdigest scratch;
    const sp::tdigest& d = readable(c, *v, scratch);
    const int64_t total = d.observations();
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        double x = 0;
        read_double(c.a[i], x);
        if (total == 0) c.out.integer(-2);
        else if (x < d.min) c.out.integer(reverse ? total : -1);
        else if (x > d.max) c.out.integer(reverse ? -1 : total);
        else c.out.integer(half_round_down(d.rank(x, reverse)));
    }
}

void td_rank(ext_ctx& c) { td_rank_cmd(c, false); }
void td_revrank(ext_ctx& c) { td_rank_cmd(c, true); }

void td_byrank_cmd(ext_ctx& c, bool reverse)
{
    if (c.n < 3) return c.out.arity(reverse ? "tdigest.byrevrank" : "tdigest.byrank");
    tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    for (int i = 2; i < c.n; ++i)
    {
        int64_t r = 0;
        if (!pi64(c.a[i], r)) return c.out.err("ERR T-Digest: error parsing rank");
        if (r < 0) return c.out.err("ERR T-Digest: rank needs to be non negative");
    }
    sp::tdigest scratch;
    const sp::tdigest& d = readable(c, *v, scratch);
    const int64_t total = d.observations();
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        int64_t r = 0;
        pi64(c.a[i], r);
        const double n = static_cast<double>(total);
        if (total == 0) c.out.dbl(NAN);
        else if (r >= total) c.out.dbl(reverse ? -HUGE_VAL : HUGE_VAL);
        else c.out.dbl(d.quantile(reverse ? static_cast<double>(total - 1 - r) / n : static_cast<double>(r) / n));
    }
}

void td_byrank(ext_ctx& c) { td_byrank_cmd(c, false); }
void td_byrevrank(ext_ctx& c) { td_byrank_cmd(c, true); }

void td_info(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("tdigest.info");
    const tdigest_value* v = digest_named(c, c.a[1]);
    if (!v) return;
    const sp::tdigest& d = v->d;
    c.out.map(9);
    c.out.simple("Compression");
    c.out.integer(d.compression);
    c.out.simple("Capacity");
    c.out.integer(d.capacity);
    c.out.simple("Merged nodes");
    c.out.integer(d.merged);
    c.out.simple("Unmerged nodes");
    c.out.integer(d.unmerged);
    c.out.simple("Merged weight");
    c.out.integer(d.merged_weight);
    c.out.simple("Unmerged weight");
    c.out.integer(d.unmerged_weight);
    c.out.simple("Observations");
    c.out.integer(d.observations());
    c.out.simple("Total compressions");
    c.out.integer(d.compressions);
    c.out.simple("Memory usage");
    c.out.integer(d.memory_usage());
}

const ext_cmd tdigest_cmds[] = {
    {"tdigest.add", td_add, xf_write},
    {"tdigest.byrank", td_byrank, 0},
    {"tdigest.byrevrank", td_byrevrank, 0},
    {"tdigest.cdf", td_cdf, 0},
    {"tdigest.create", td_create, xf_write},
    {"tdigest.info", td_info, 0},
    {"tdigest.max", td_max, 0},
    {"tdigest.merge", td_merge, xf_write},
    {"tdigest.min", td_min, 0},
    {"tdigest.quantile", td_quantile, 0},
    {"tdigest.rank", td_rank, 0},
    {"tdigest.reset", td_reset, xf_write},
    {"tdigest.revrank", td_revrank, 0},
    {"tdigest.trimmed_mean", td_trimmed_mean, 0},
};

}   // namespace

void tdigest_value::serialize(std::string& out) const
{
    out.push_back(format_version);
    d.encode(out);
}

void tdigest_value::serialize_saved(std::string& out) const
{
    if (d.unmerged == 0) return serialize(out);
    tdigest_value merged(*this);
    merged.d.compress();
    merged.serialize(out);
}

std::unique_ptr<ext_object> load_tdigest(std::string_view blob)
{
    auto v = std::make_unique<tdigest_value>();
    if (!v->d.decode(blob)) return nullptr;
    return v;
}

ext_family family_tdigest() { return {tdigest_cmds, std::size(tdigest_cmds)}; }

}   // namespace cache_prob
