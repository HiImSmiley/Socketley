// CMS.* and TOPK.*: count-min sketches and top-k sketches, answered as Redis 8's bf module answers them.
#include "cache_prob.h"

#include <cmath>
#include <vector>

namespace cache_prob
{

namespace
{

namespace sp = socketley::prob;

constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";

// ─── CMS ───────────────────────────────────────────────────────────────────

// A sketch named by a command that needs one: null when there is none or it is another type (both answered).
cms_value* cms_named(ext_ctx& c, std::string_view key)
{
    bool wrong = false;
    cms_value* v = value_at<cms_value>(c, key, ext_kind::cms, wrong);
    if (wrong) c.out.wrongtype();
    else if (!v) c.out.err("CMS: key does not exist");
    return v;
}

bool key_taken(ext_ctx& c, std::string_view key)
{
    c.st.check_expiry(key);
    return c.st.exists(key);
}

// A cell size from INITBY*'s optional CELL_SIZE pair at a[4], a[5]; false when refused (answered).
bool cms_cell(ext_ctx& c, uint8_t& cell)
{
    cell = 4;
    if (c.n == 4) return true;
    if (!ieq(c.a[4], "cell_size"))
    {
        c.out.err("CMS: unknown argument");
        return false;
    }
    int64_t n = 0;
    if (!pi64(c.a[5], n) || (n != 1 && n != 2 && n != 4 && n != 8))
    {
        c.out.err("CMS: CELL_SIZE must be 1, 2, 4 or 8");
        return false;
    }
    cell = static_cast<uint8_t>(n);
    return true;
}

void cms_create(ext_ctx& c, uint64_t width, uint64_t depth, uint8_t cell)
{
    const unsigned __int128 cells = static_cast<unsigned __int128>(width) * depth;
    if (cells > static_cast<unsigned __int128>(INT64_MAX)) return c.out.err("CMS: invalid init arguments");
    const unsigned __int128 bytes = cells * cell;
    if (bytes > (static_cast<unsigned __int128>(1) << 46))
        return c.out.err("CMS: Insufficient memory to create the key");
    if (!c.st.ext_admit(c.a[1], static_cast<size_t>(bytes))) return c.out.err(e_oom);
    auto v = std::make_unique<cms_value>();
    if (!v->s.init(width, depth, cell)) return c.out.err("CMS: Insufficient memory to create the key");
    if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
    c.out.ok();
    c.repl();
}

void cms_initbydim(ext_ctx& c)
{
    if (c.n != 4 && c.n != 6) return c.out.arity("cms.initbydim");
    if (key_taken(c, c.a[1])) return c.out.err("CMS: key already exists");
    int64_t width = 0, depth = 0;
    if (!pi64(c.a[2], width) || width < 1) return c.out.err("CMS: invalid width");
    if (!pi64(c.a[3], depth) || depth < 1) return c.out.err("CMS: invalid depth");
    uint8_t cell = 4;
    if (!cms_cell(c, cell)) return;
    cms_create(c, static_cast<uint64_t>(width), static_cast<uint64_t>(depth), cell);
}

void cms_initbyprob(ext_ctx& c)
{
    if (c.n != 4 && c.n != 6) return c.out.arity("cms.initbyprob");
    if (key_taken(c, c.a[1])) return c.out.err("CMS: key already exists");
    double err = 0, prob = 0;
    if (!read_double(c.a[2], err) || !(err > 0 && err < 1)) return c.out.err("CMS: invalid overestimation value");
    if (!read_double(c.a[3], prob) || !(prob > 0 && prob < 1)) return c.out.err("CMS: invalid prob value");
    uint8_t cell = 4;
    if (!cms_cell(c, cell)) return;
    const double w = std::ceil(2 / err), d = std::ceil(std::log(prob) / std::log(0.5));
    if (!(w < 1.8e19) || !(d < 1.8e19)) return c.out.err("CMS: invalid init arguments");
    cms_create(c, static_cast<uint64_t>(w), static_cast<uint64_t>(d < 1 ? 1 : d), cell);
}

void cms_incrby(ext_ctx& c)
{
    if (c.n < 4 || (c.n - 2) % 2) return c.out.arity("cms.incrby");
    cms_value* v = cms_named(c, c.a[1]);
    if (!v) return;
    for (int i = 3; i < c.n; i += 2)
    {
        int64_t by = 0;
        if (!pi64(c.a[i], by)) return c.out.err("CMS: Cannot parse number");
        if (by == INT64_MIN) return c.out.err("CMS: invalid increment");
    }
    c.out.arr(static_cast<size_t>((c.n - 2) / 2));
    bool changed = false;
    c.st.ext_change(c.a[1], *v, [&](ext_object&) {
        for (int i = 2; i < c.n; i += 2)
        {
            int64_t by = 0;
            pi64(c.a[i + 1], by);
            uint64_t est = 0;
            switch (v->s.incrby(c.a[i], by, est))
            {
            case sp::count_min::step::overflow: c.out.err("CMS: INCRBY overflow"); break;
            case sp::count_min::step::underflow: c.out.err("CMS: INCRBY underflow"); break;
            default:
                c.out.integer(static_cast<int64_t>(est));
                changed = true;
                break;
            }
        }
    });
    if (changed) c.repl();
}

void cms_query(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("cms.query");
    const cms_value* v = cms_named(c, c.a[1]);
    if (!v) return;
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i) c.out.integer(static_cast<int64_t>(v->s.query(c.a[i])));
}

void cms_info(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("cms.info");
    const cms_value* v = cms_named(c, c.a[1]);
    if (!v) return;
    c.out.map(4);
    c.out.simple("width");
    c.out.integer(static_cast<int64_t>(v->s.width));
    c.out.simple("depth");
    c.out.integer(static_cast<int64_t>(v->s.depth));
    c.out.simple("count");
    c.out.integer(static_cast<int64_t>(v->s.count));
    c.out.simple("cell_size");
    c.out.integer(v->s.cell);
}

void cms_merge(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("cms.merge");
    cms_value* dest = cms_named(c, c.a[1]);
    if (!dest) return;
    int64_t keys = 0;
    if (!pi64(c.a[2], keys)) return c.out.err("CMS: invalid numkeys");
    if (keys < 1) return c.out.err("CMS: Number of keys must be positive");
    if (keys > c.n - 3) return c.out.err("CMS: wrong number of keys");
    const int nk = static_cast<int>(keys);
    const int after = 3 + nk;
    std::vector<int64_t> weights(static_cast<size_t>(nk), 1);
    if (after < c.n)
    {
        if (!ieq(c.a[after], "weights")) return c.out.err("CMS: wrong number of keys");
        if (c.n - after - 1 != nk) return c.out.err("CMS: wrong number of keys/weights");
        for (int i = 0; i < nk; ++i)
            if (!pi64(c.a[after + 1 + i], weights[static_cast<size_t>(i)]))
                return c.out.err("CMS: invalid weight value");
    }
    std::vector<const sp::count_min*> src;
    src.reserve(static_cast<size_t>(nk));
    for (int i = 0; i < nk; ++i)
    {
        const cms_value* s = cms_named(c, c.a[3 + i]);
        if (!s) return;
        if (s->s.width != dest->s.width || s->s.depth != dest->s.depth)
            return c.out.err("CMS: width/depth is not equal");
        if (s->s.cell != dest->s.cell) return c.out.err("CMS: cell size is not equal");
        src.push_back(&s->s);
    }
    // The sums are taken whole before any is written, so a source that is the destination counts as it was.
    const uint64_t cells = dest->s.width * dest->s.depth;
    const uint64_t top = sp::count_min::cell_max(dest->s.cell);
    constexpr __int128 far = static_cast<__int128>(1) << 100;
    std::vector<uint64_t> sum(static_cast<size_t>(cells));
    for (uint64_t j = 0; j < cells; ++j)
    {
        __int128 acc = 0;
        for (size_t i = 0; i < src.size(); ++i)
        {
            acc += static_cast<__int128>(weights[i]) * static_cast<__int128>(src[i]->get(j));
            if (acc > far || acc < -far) break;
        }
        if (acc < 0 || acc > static_cast<__int128>(top)) return c.out.err("CMS: MERGE overflow");
        sum[static_cast<size_t>(j)] = static_cast<uint64_t>(acc);
    }
    uint64_t count = 0;
    for (size_t i = 0; i < src.size(); ++i) count += static_cast<uint64_t>(weights[i]) * src[i]->count;
    c.st.ext_change(c.a[1], *dest, [&](ext_object&) {
        for (uint64_t j = 0; j < cells; ++j) dest->s.put(j, sum[static_cast<size_t>(j)]);
        dest->s.count = count;
    });
    c.out.ok();
    c.repl();
}

// ─── TOPK ──────────────────────────────────────────────────────────────────

topk_value* topk_named(ext_ctx& c)
{
    bool wrong = false;
    topk_value* v = value_at<topk_value>(c, c.a[1], ext_kind::topk, wrong);
    if (wrong) c.out.wrongtype();
    else if (!v) c.out.err("TopK: key does not exist");
    return v;
}

void topk_reserve(ext_ctx& c)
{
    if (c.n != 3 && c.n != 6) return c.out.arity("topk.reserve");
    if (key_taken(c, c.a[1])) return c.out.err("TopK: key already exists");
    int64_t k = 0, width = 8, depth = 7;
    double decay = 0.9;
    if (!pi64(c.a[2], k) || k < 1 || k > UINT32_MAX) return c.out.err("TopK: invalid k");
    if (c.n == 6)
    {
        if (!pi64(c.a[3], width) || width < 1 || width > UINT32_MAX) return c.out.err("TopK: invalid width");
        if (!pi64(c.a[4], depth) || depth < 1 || depth > UINT32_MAX) return c.out.err("TopK: invalid depth");
        if (!read_double(c.a[5], decay) || !(decay > 0 && decay <= 1))
            return c.out.err("TopK: invalid decay value. must be '<= 1' & '> 0'");
    }
    const uint64_t bytes =
        static_cast<uint64_t>(width) * static_cast<uint64_t>(depth) * 8 + static_cast<uint64_t>(k) * 24;
    if (!c.st.ext_admit(c.a[1], static_cast<size_t>(bytes))) return c.out.err(e_oom);
    auto v = std::make_unique<topk_value>();
    if (!v->s.init(static_cast<uint32_t>(k), static_cast<uint32_t>(width), static_cast<uint32_t>(depth), decay))
        return c.out.err("TopK: Insufficient memory to create the key");
    if (!c.st.ext_make(c.a[1], std::move(v))) return c.out.err(e_oom);
    c.out.ok();
    c.repl();
}

void topk_add(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("topk.add");
    topk_value* v = topk_named(c);
    if (!v) return;
    c.out.arr(static_cast<size_t>(c.n - 2));
    std::string expelled;
    c.st.ext_change(c.a[1], *v, [&](ext_object&) {
        for (int i = 2; i < c.n; ++i)
            if (v->s.add(c.a[i], 1, expelled)) c.out.bulk(expelled);
            else c.out.null();
    });
    c.repl();
}

void topk_incrby(ext_ctx& c)
{
    if (c.n < 4 || (c.n - 2) % 2) return c.out.arity("topk.incrby");
    topk_value* v = topk_named(c);
    if (!v) return;
    std::string body;
    rw out{body, c.out.r3};
    size_t done = 0;
    std::string expelled;
    c.st.ext_change(c.a[1], *v, [&](ext_object&) {
        for (int i = 2; i < c.n; i += 2)
        {
            int64_t by = 0;
            ++done;
            if (!pi64(c.a[i + 1], by) || by < 0 || by > 100000)
            {
                out.err("TopK: increment must be an integer greater or equal to 0                            and "
                        "smaller or equal to 100,000");
                break;
            }
            if (v->s.add(c.a[i], static_cast<uint32_t>(by), expelled)) out.bulk(expelled);
            else out.null();
        }
    });
    c.out.arr(done);
    c.out.b.append(body);
    c.repl();
}

void topk_query(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("topk.query");
    const topk_value* v = topk_named(c);
    if (!v) return;
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
        c.out.boolean(v->s.find(c.a[i], sp::top_k::fingerprint(c.a[i])) != nullptr);
}

void topk_count(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("topk.count");
    const topk_value* v = topk_named(c);
    if (!v) return;
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i) c.out.integer(v->s.count(c.a[i]));
}

void topk_list(ext_ctx& c)
{
    if (c.n > 3) return c.out.arity("topk.list");
    const topk_value* v = topk_named(c);
    if (!v) return;
    bool counts = false;
    if (c.n == 3)
    {
        if (!ieq(c.a[2], "withcount")) return c.out.err("WITHCOUNT keyword expected");
        counts = true;
    }
    const auto l = v->s.list();
    c.out.arr(l.size() * (counts ? 2 : 1));
    for (const sp::top_k::entry* e : l)
    {
        c.out.bulk(e->name());
        if (counts) c.out.integer(e->count);
    }
}

void topk_info(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("topk.info");
    const topk_value* v = topk_named(c);
    if (!v) return;
    c.out.map(4);
    c.out.simple("k");
    c.out.integer(v->s.k);
    c.out.simple("width");
    c.out.integer(v->s.width);
    c.out.simple("depth");
    c.out.integer(v->s.depth);
    c.out.simple("decay");
    c.out.dbl(v->s.decay);
}

const ext_cmd sketch_cmds[] = {
    {"cms.incrby", cms_incrby, xf_write},
    {"cms.info", cms_info, 0},
    {"cms.initbydim", cms_initbydim, xf_write},
    {"cms.initbyprob", cms_initbyprob, xf_write},
    {"cms.merge", cms_merge, xf_write},
    {"cms.query", cms_query, 0},
    {"topk.add", topk_add, xf_write},
    {"topk.count", topk_count, 0},
    {"topk.incrby", topk_incrby, xf_write},
    {"topk.info", topk_info, 0},
    {"topk.list", topk_list, 0},
    {"topk.query", topk_query, 0},
    {"topk.reserve", topk_reserve, xf_write},
};

}   // namespace

std::unique_ptr<ext_object> cms_value::clone() const
{
    auto v = std::make_unique<cms_value>();
    if (v->s.init(s.width, s.depth, s.cell))
        std::memcpy(v->s.cells.get(), s.cells.get(), static_cast<size_t>(s.bytes()));
    v->s.count = s.count;
    return v;
}

void cms_value::serialize(std::string& out) const
{
    out.push_back(format_version);
    s.encode(out);
}

std::unique_ptr<ext_object> load_cms(std::string_view blob)
{
    auto v = std::make_unique<cms_value>();
    if (!v->s.decode(blob)) return nullptr;
    return v;
}

void topk_value::serialize(std::string& out) const
{
    out.push_back(format_version);
    s.encode(out);
}

std::unique_ptr<ext_object> load_topk(std::string_view blob)
{
    auto v = std::make_unique<topk_value>();
    if (!v->s.decode(blob)) return nullptr;
    return v;
}

ext_family family_sketch() { return {sketch_cmds, std::size(sketch_cmds)}; }

}   // namespace cache_prob
