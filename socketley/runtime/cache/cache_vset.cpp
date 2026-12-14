// Redis 8's vector sets: VADD, VSIM, VREM, VCARD, VDIM, VEMB, VGETATTR, VSETATTR, VINFO, VLINKS, VRANDMEMBER, VISMEMBER
// and VRANGE, answered as Redis 8.12's vectorset module answers them.  A set is a graph (shared/search/vset_graph.h)
// whose nodes carry an element and its optional JSON attributes, with the elements kept in order for VRANGE; VSIM's
// FILTER language is shared/search/vset_filter.h.  Every search runs on the shard's own thread (the reference's
// threads, CAS and NOTHREAD change nothing a client sees but its latency), and a set's levels come from a generator
// it carries, so replaying its commands on a follower builds the same graph.
#include "cache_ext_impl.h"
#include "cache_store.h"

#include <atomic>
#include <bit>
#include <cmath>
#include <cstring>
#include <map>
#include <random>
#include <unordered_set>

#include "../../shared/search/vset_filter.h"
#include "../../shared/search/vset_graph.h"

namespace
{

namespace ss = socketley::search;
using ss::vec_quant;

constexpr uint32_t max_dim = 1u << 16;
constexpr int64_t default_ef_build = 200, default_ef_search = 100, default_count = 10, default_m = 16;
constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";

// Each set's number, as VINFO's vset-uid gives it: counted from 0 by this process, as the reference counts.
std::atomic<uint64_t> next_uid{0};

class vset_value final : public ext_object
{
public:
    ss::vset_graph g;
    uint32_t proj_in{0};   // the input dimension REDUCE projects from, 0 without a projection
    uint64_t uid{0};
    uint64_t attrs{0};     // elements with attributes (an empty one set by VADD counts)
    std::map<std::string, uint32_t, std::less<>> names;
    // By node: its element, and its attributes.
    std::vector<const std::string*> name_of;
    std::vector<std::string> attr;
    std::vector<uint8_t> has_attr;
    size_t side{0};   // the bytes of the elements and attributes

    vset_value(uint32_t dim, vec_quant q, uint32_t m, uint64_t seed) : g(dim, q, m, seed) {}

    ext_kind kind() const override { return ext_kind::vectorset; }
    std::unique_ptr<ext_object> clone() const override
    {
        auto c = std::make_unique<vset_value>(*this);
        for (const auto& [k, n] : c->names) c->name_of[n] = &k;
        return c;
    }
    size_t heap_bytes() const override
    {
        return sizeof(*this) + g.memory() + side + name_of.capacity() * (sizeof(void*) + sizeof(std::string) + 1);
    }
    void serialize(std::string& out) const override;
    size_t size() const override { return g.size(); }

    static size_t name_cost(std::string_view s) { return s.size() + 64; }
    void fit()
    {
        const size_t s = g.slots();
        if (name_of.size() >= s) return;
        name_of.resize(s, nullptr);
        attr.resize(s);
        has_attr.resize(s, 0);
    }
    uint32_t node_of(std::string_view ele) const
    {
        const auto it = names.find(ele);
        return it == names.end() ? ss::vset_graph::nil : it->second;
    }
    void set_attr(uint32_t n, std::string_view a)
    {
        if (!has_attr[n]) ++attrs;
        side -= attr[n].size();
        attr[n].assign(a);
        side += a.size();
        has_attr[n] = 1;
    }
    void clear_attr(uint32_t n)
    {
        if (!has_attr[n]) return;
        --attrs;
        side -= attr[n].size();
        attr[n].clear();
        attr[n].shrink_to_fit();
        has_attr[n] = 0;
    }
    // Adds an element, or moves an element present to its new vector (`a` its attributes when given, empty to
    // clear); true when it was added.
    bool put(std::string_view ele, const float* v, const std::string_view* a, uint32_t ef)
    {
        const auto it = names.find(ele);
        if (it != names.end())
        {
            // An update takes the node out and puts it back, as the reference does: a new node, newest in the list.
            const uint32_t old = it->second;
            std::string kept = std::move(attr[old]);
            const bool had = has_attr[old];
            attr[old].clear();
            has_attr[old] = 0;
            name_of[old] = nullptr;
            g.remove(old);
            const uint32_t n = g.insert(v, ef);
            fit();
            it->second = n;
            name_of[n] = &it->first;
            attr[n] = std::move(kept);
            has_attr[n] = had;
            if (a)
            {
                if (a->empty()) clear_attr(n);
                else set_attr(n, *a);
            }
            return false;
        }
        const uint32_t n = g.insert(v, ef);
        fit();
        const auto ins = names.emplace(std::string(ele), n).first;
        name_of[n] = &ins->first;
        side += name_cost(ele);
        if (a) set_attr(n, *a);
        return true;
    }
    void drop(uint32_t n)
    {
        clear_attr(n);
        const auto it = names.find(*name_of[n]);
        side -= name_cost(it->first);
        names.erase(it);
        name_of[n] = nullptr;
        g.remove(n);
    }
};

// ─── the serial form ────────────────────────────────────────────────────────

template <class T>
void put_raw(std::string& out, T v)
{
    char b[sizeof(T)];
    std::memcpy(b, &v, sizeof(T));
    out.append(b, sizeof(T));
}

template <class T>
bool get_raw(std::string_view& in, T& v)
{
    if (in.size() < sizeof(T)) return false;
    std::memcpy(&v, in.data(), sizeof(T));
    in.remove_prefix(sizeof(T));
    return true;
}

void put_str(std::string& out, std::string_view s)
{
    put_raw<uint32_t>(out, static_cast<uint32_t>(s.size()));
    out.append(s);
}

bool get_str(std::string_view& in, std::string_view& s)
{
    uint32_t n = 0;
    if (!get_raw(in, n) || in.size() < n) return false;
    s = in.substr(0, n);
    in.remove_prefix(n);
    return true;
}

constexpr uint8_t format_version = 1;

void vset_value::serialize(std::string& out) const
{
    put_raw<uint8_t>(out, format_version);
    put_raw<uint32_t>(out, proj_in);
    put_raw<uint64_t>(out, attrs);
    g.write(out);
    for (uint32_t n = g.head(); n != ss::vset_graph::nil; n = g.next(n))
    {
        put_raw<uint32_t>(out, n);
        put_str(out, *name_of[n]);
        put_raw<uint8_t>(out, has_attr[n]);
        if (has_attr[n]) put_str(out, attr[n]);
    }
}

std::unique_ptr<vset_value> load(std::string_view in)
{
    uint8_t ver = 0;
    uint32_t proj = 0;
    uint64_t attrs = 0;
    if (!get_raw(in, ver) || ver != format_version || !get_raw(in, proj) || !get_raw(in, attrs)) return nullptr;
    auto v = std::make_unique<vset_value>(1, vec_quant::int8, default_m, 0);
    if (!v->g.read(in) || v->g.size() == 0) return nullptr;
    if (proj != 0 && (proj < v->g.dim() || proj > max_dim)) return nullptr;
    v->proj_in = proj;
    v->fit();
    uint64_t counted = 0;
    for (size_t i = 0; i < v->g.size(); ++i)
    {
        uint32_t n = 0;
        uint8_t ha = 0;
        std::string_view name, a;
        if (!get_raw(in, n) || n >= v->g.slots() || v->name_of[n] || !get_str(in, name) || !get_raw(in, ha) || ha > 1)
            return nullptr;
        if ((ha && !get_str(in, a)) || !v->g.live(n)) return nullptr;
        const auto ins = v->names.emplace(std::string(name), n);
        if (!ins.second) return nullptr;
        v->name_of[n] = &ins.first->first;
        v->side += vset_value::name_cost(name);
        if (ha)
        {
            v->attr[n].assign(a);
            v->has_attr[n] = 1;
            v->side += a.size();
            ++counted;
        }
    }
    if (!in.empty() || counted != attrs) return nullptr;
    v->attrs = attrs;
    v->uid = next_uid.fetch_add(1);
    return v;
}

// ─── arguments ──────────────────────────────────────────────────────────────

// A whole integer as the reference reads one (no sign but '-', no leading zero, "-0" refused).
bool read_ll(std::string_view s, int64_t& v)
{
    if (s.empty() || s.size() >= 21) return false;
    if (s == "0")
    {
        v = 0;
        return true;
    }
    size_t i = 0;
    const bool neg = s[0] == '-';
    if (neg && s.size() == 1) return false;
    if (neg) i = 1;
    if (s[i] < '1' || s[i] > '9') return false;
    unsigned __int128 acc = 0;
    for (; i < s.size(); ++i)
    {
        if (s[i] < '0' || s[i] > '9') return false;
        acc = acc * 10 + static_cast<unsigned>(s[i] - '0');
        if (acc > static_cast<unsigned __int128>(INT64_MAX) + 1) return false;
    }
    if (!neg && acc > static_cast<unsigned __int128>(INT64_MAX)) return false;
    v = neg ? static_cast<int64_t>(-static_cast<__int128>(acc)) : static_cast<int64_t>(acc);
    return true;
}

// A double as the reference reads one: strtod over the whole text, no leading space, no NaN, no overflow or
// underflow to zero.
bool read_double(std::string_view s, double& v)
{
    if (s.empty() || s.size() > 512 || std::isspace(static_cast<unsigned char>(s.front()))) return false;
    char buf[520];
    std::memcpy(buf, s.data(), s.size());
    buf[s.size()] = 0;
    char* end = nullptr;
    errno = 0;
    const double d = std::strtod(buf, &end);
    if (end != buf + s.size() || std::isnan(d)) return false;
    if (errno == ERANGE && (std::isinf(d) || d == 0)) return false;
    v = d;
    return true;
}

void wrong_args(ext_ctx& c, std::string_view name)
{
    std::string m = "ERR wrong number of arguments for '";
    m += name;
    m += "' command";
    c.out.err(m);
}

struct vec_arg
{
    std::vector<float> v;
    uint32_t reduce{0};
    int used{0};   // arguments the vector took, REDUCE's included
    bool values{false};
};

// `[REDUCE dim] FP32 blob | VALUES n v1..vn` from a[at]; false when it is no vector.
bool parse_vector(ext_ctx& c, int at, bool reduce_allowed, vec_arg& out)
{
    if (reduce_allowed && c.n > at + 2 && ieq(c.a[at], "reduce"))
    {
        int64_t r = 0;
        if (!read_ll(c.a[at + 1], r) || r <= 0) return false;
        out.reduce = static_cast<uint32_t>(r);
        at += 2;
        out.used += 2;
    }
    if (at >= c.n) return false;
    const std::string_view fmt = c.a[at];
    if (ieq(fmt, "fp32"))
    {
        if (c.n < at + 2) return false;
        const std::string_view blob = c.a[at + 1];
        if (blob.size() % 4 || blob.size() < 4 || blob.size() / 4 > max_dim) return false;
        out.v.resize(blob.size() / 4);
        std::memcpy(out.v.data(), blob.data(), blob.size());
        out.used += 2;
    }
    else if (ieq(fmt, "values"))
    {
        if (c.n < at + 2) return false;
        int64_t dim = 0;
        if (!read_ll(c.a[at + 1], dim) || dim < 1 || dim > max_dim || c.n < at + 2 + dim) return false;
        out.v.resize(static_cast<size_t>(dim));
        for (int64_t j = 0; j < dim; ++j)
        {
            double d = 0;
            if (!read_double(c.a[at + 2 + j], d)) return false;
            out.v[static_cast<size_t>(j)] = static_cast<float>(d);
        }
        out.used += static_cast<int>(dim) + 2;
        out.values = true;
    }
    else
        return false;
    return !(out.reduce && out.reduce > out.v.size());
}

// The random projection REDUCE applies: a Hadamard-pattern matrix of ±1/sqrt(in) (the sign of each cell the parity of
// the bits its row and column share), deterministic, so a follower projects alike; its cells made as they are used.
std::vector<float> project(const std::vector<float>& in, uint32_t out_dim)
{
    const uint32_t in_dim = static_cast<uint32_t>(in.size());
    const float scale = static_cast<float>(1.0 / std::sqrt(static_cast<double>(in_dim)));
    std::vector<float> out(out_dim);
    for (uint32_t i = 0; i < out_dim; ++i)
    {
        float sum = 0;
        for (uint32_t j = 0; j < in_dim; ++j) sum += ((std::popcount(i & j) & 1) ? -scale : scale) * in[j];
        out[i] = sum;
    }
    return out;
}

std::string_view quant_name(vec_quant q)
{
    switch (q)
    {
        case vec_quant::none: return "f32";
        case vec_quant::int8: return "int8";
        default: return "bin";
    }
}

vset_value* find_set(ext_ctx& c, std::string_view key, bool& wrong)
{
    return static_cast<vset_value*>(c.st.ext_find(key, ext_kind::vectorset, wrong));
}

uint64_t key_seed(std::string_view key)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (const char ch : key) h = (h ^ static_cast<uint8_t>(ch)) * 0x100000001b3ull;
    return h;
}

uint64_t& rand_state()
{
    thread_local uint64_t s = std::random_device{}() ^ (static_cast<uint64_t>(std::random_device{}()) << 32);
    return s;
}

// ─── VADD ───────────────────────────────────────────────────────────────────

void cmd_vadd(ext_ctx& c)
{
    if (c.n < 5) return wrong_args(c, "VADD");
    vec_arg in;
    if (!parse_vector(c, 2, true, in)) return c.out.err("ERR invalid vector specification");
    if (c.n - 2 - in.used < 1) return wrong_args(c, "VADD");
    int64_t ef = default_ef_build, m = default_m;
    bool has_attr = false;
    std::string_view attr;
    vec_quant q = vec_quant::int8;
    for (int j = 2 + in.used + 1; j < c.n; ++j)
    {
        const std::string_view o = c.a[j];
        if (ieq(o, "cas")) continue;
        if (ieq(o, "ef") && j + 1 < c.n)
        {
            if (!read_ll(c.a[j + 1], ef) || ef <= 0 || ef > 1000000) return c.out.err("ERR invalid EF");
            ++j;
        }
        else if (ieq(o, "m") && j + 1 < c.n)
        {
            if (!read_ll(c.a[j + 1], m) || m < ss::vset_graph::min_m || m > ss::vset_graph::max_m)
                return c.out.err("ERR invalid M");
            ++j;
        }
        else if (ieq(o, "setattr") && j + 1 < c.n)
        {
            has_attr = true;
            attr = c.a[++j];
        }
        else if (ieq(o, "noquant")) q = vec_quant::none;
        else if (ieq(o, "bin")) q = vec_quant::binary;
        else if (ieq(o, "q8")) q = vec_quant::int8;
        else return c.out.err("ERR invalid option after element");
    }
    const std::string_view key = c.a[1], ele = c.a[2 + in.used];
    bool wrong = false;
    vset_value* v = find_set(c, key, wrong);
    if (wrong) return c.out.wrongtype();
    const std::string_view* a = has_attr ? &attr : nullptr;
    const uint32_t dim = static_cast<uint32_t>(in.v.size());
    if (!v)
    {
        auto nv = std::make_unique<vset_value>(in.reduce ? in.reduce : dim, q, static_cast<uint32_t>(m), key_seed(key));
        std::vector<float> vec = std::move(in.v);
        if (in.reduce)
        {
            nv->proj_in = dim;
            vec = project(vec, in.reduce);
        }
        nv->put(ele, vec.data(), a, static_cast<uint32_t>(ef));
        nv->uid = next_uid.fetch_add(1);
        if (!c.st.ext_make(key, std::move(nv))) return c.out.err(e_oom);
        c.out.boolean(true);
        c.repl();
        return;
    }
    if (v->g.quant() != q) return c.out.err("ERR asked quantization mismatch with existing vector set");
    if (v->g.m() != static_cast<uint32_t>(m)) return c.out.err("ERR asked M value mismatch with existing vector set");
    if ((!v->proj_in && v->g.dim() != dim) || (v->proj_in && v->g.dim() != in.reduce))
        return c.out.err("ERR Vector dimension mismatch - got " + std::to_string(static_cast<int>(dim)) +
                         " but set has " + std::to_string(static_cast<int>(v->g.dim())));
    if (in.reduce)
    {
        if (!v->proj_in) return c.out.err("ERR cannot add projection to existing set without projection");
        if (in.reduce != v->g.dim()) return c.out.err("ERR projection dimension mismatch with existing set");
    }
    std::vector<float> vec = std::move(in.v);
    if (v->proj_in)
    {
        if (dim != v->proj_in)
            return c.out.err("ERR Input dimension mismatch for projection - got " +
                             std::to_string(static_cast<int>(dim)) + " but projection expects " +
                             std::to_string(static_cast<int>(v->proj_in)));
        vec = project(vec, v->g.dim());
    }
    const size_t growth = v->g.code_bytes() + 4u * 3u * v->g.m() + ele.size() + attr.size() + 160;
    if (!c.st.ext_admit(key, growth)) return c.out.err(e_oom);
    v = find_set(c, key, wrong);
    if (!v) return c.out.err(e_oom);
    bool added = false;
    c.st.ext_change(key, *v, [&](ext_object&) { added = v->put(ele, vec.data(), a, static_cast<uint32_t>(ef)); });
    c.out.boolean(added);
    // An update moves the element too, so it goes to the followers as an addition does.
    c.repl();
}

// ─── VSIM ───────────────────────────────────────────────────────────────────

struct filter_gate
{
    const vset_value* v;
    const ss::vset_filter* f;
    static bool keep(void* ctx, uint32_t n)
    {
        const auto* g = static_cast<const filter_gate*>(ctx);
        return g->v->has_attr[n] && g->f->test(g->v->attr[n]);
    }
};

void cmd_vsim(ext_ctx& c)
{
    if (c.n < 4) return wrong_args(c, "VSIM");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.arr(0);
    const ss::vset_graph& g = v->g;
    std::vector<float> vec;
    int vec_args = 0;
    if (ieq(c.a[2], "ele"))
    {
        const uint32_t n = v->node_of(c.a[3]);
        if (n == ss::vset_graph::nil) return c.out.err("ERR element not found in set");
        vec.resize(g.dim());
        g.vector_of(n, vec.data());
        vec_args = 2;
    }
    else
    {
        vec_arg in;
        if (!parse_vector(c, 2, false, in)) return c.out.err("ERR invalid vector specification");
        vec = std::move(in.v);
        vec_args = in.used;
        // A full-size query is projected as the set's vectors were; one of the projected size is taken as it is.
        if (v->proj_in && vec.size() != g.dim())
        {
            if (vec.size() != v->proj_in)
                return c.out.err("ERR Input dimension mismatch for projection - got " +
                                 std::to_string(static_cast<int>(vec.size())) + " but projection expects " +
                                 std::to_string(static_cast<int>(v->proj_in)));
            vec = project(vec, g.dim());
        }
    }
    if (vec.size() != g.dim())
        return c.out.err("ERR Vector dimension mismatch - got " + std::to_string(static_cast<int>(vec.size())) +
                         " but set has " + std::to_string(static_cast<int>(g.dim())));
    bool scores = false, attribs = false, truth = false;
    int64_t count = default_count, ef = 0, filter_ef = 0;
    double epsilon = 2.0;
    std::unique_ptr<ss::vset_filter> filter;
    for (int j = 2 + vec_args; j < c.n;)
    {
        const std::string_view o = c.a[j];
        const bool more = j + 1 < c.n;
        if (ieq(o, "withscores")) scores = true, ++j;
        else if (ieq(o, "withattribs")) attribs = true, ++j;
        else if (ieq(o, "truth")) truth = true, ++j;
        else if (ieq(o, "nothread")) ++j;
        else if (ieq(o, "count") && more)
        {
            if (!read_ll(c.a[j + 1], count) || count <= 0) return c.out.err("ERR invalid COUNT");
            j += 2;
        }
        else if (ieq(o, "epsilon") && more)
        {
            if (!read_double(c.a[j + 1], epsilon) || epsilon <= 0) return c.out.err("ERR invalid EPSILON");
            j += 2;
        }
        else if (ieq(o, "ef") && more)
        {
            if (!read_ll(c.a[j + 1], ef) || ef <= 0 || ef > 1000000) return c.out.err("ERR invalid EF");
            j += 2;
        }
        else if (ieq(o, "filter-ef") && more)
        {
            if (!read_ll(c.a[j + 1], filter_ef) || filter_ef <= 0) return c.out.err("ERR invalid FILTER-EF");
            j += 2;
        }
        else if (ieq(o, "filter") && more)
        {
            const std::string_view text = c.a[j + 1];
            size_t at = 0;
            filter = ss::vset_filter::compile(text, at);
            if (!filter)
            {
                if (at >= text.size()) at = 0;
                const std::string_view shown = text.substr(0, text.find('\0'));
                std::string m = "ERR syntax error in FILTER expression near: ";
                m.append(shown.substr(std::min(at, shown.size())));
                return c.out.err(m);
            }
            j += 2;
        }
        else
            return c.out.err("ERR syntax error in VSIM command");
    }
    // COUNT * 100 by default, wrapped as the reference's arithmetic wraps it.
    if (filter_ef == 0) filter_ef = static_cast<int64_t>(static_cast<uint64_t>(count) * 100u);
    // The walk keeps at least the default 100 (or EF), at least COUNT, at most the whole set.
    uint64_t k = ef == 0 ? static_cast<uint64_t>(default_ef_search) : static_cast<uint64_t>(ef);
    if (static_cast<uint64_t>(count) > k) k = static_cast<uint64_t>(count);
    if (k > g.size()) k = g.size();

    ss::vset_graph::query q;
    g.prepare(vec.data(), q);
    std::vector<ss::vset_graph::hit> hits;
    filter_gate fg{v, filter.get()};
    const ss::vset_graph::gate gate{&filter_gate::keep, &fg};
    const ss::vset_graph::gate* gp = filter ? &gate : nullptr;
    if (truth) g.scan(q, static_cast<uint32_t>(k), hits, gp);
    else g.search(q, static_cast<uint32_t>(k), hits, gp, static_cast<uint32_t>(filter_ef));

    const float eps = static_cast<float>(epsilon);
    size_t shown = 0;
    while (shown < hits.size() && shown < static_cast<uint64_t>(count) && !(hits[shown].dist / 2 > eps)) ++shown;
    const bool as_map = c.out.r3 && (scores || attribs);
    if (as_map) c.out.map(shown);
    else c.out.arr(shown * (1 + scores + attribs));
    for (size_t i = 0; i < shown; ++i)
    {
        const uint32_t n = hits[i].node;
        c.out.bulk(*v->name_of[n]);
        if (c.out.r3 && scores && attribs) c.out.arr(2);
        if (scores) c.out.dbl(1.0 - hits[i].dist / 2.0);
        if (attribs)
        {
            if (v->has_attr[n]) c.out.bulk(v->attr[n]);
            else c.out.null();
        }
    }
}

// ─── the rest ───────────────────────────────────────────────────────────────

void cmd_vdim(ext_ctx& c)
{
    if (c.n != 2) return wrong_args(c, "VDIM");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.err("ERR key does not exist");
    c.out.integer(v->g.dim());
}

void cmd_vcard(ext_ctx& c)
{
    if (c.n != 2) return wrong_args(c, "VCARD");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    c.out.integer(v ? static_cast<int64_t>(v->g.size()) : 0);
}

void cmd_vrem(ext_ctx& c)
{
    if (c.n != 3) return wrong_args(c, "VREM");
    bool wrong = false;
    vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.boolean(false);
    const uint32_t n = v->node_of(c.a[2]);
    if (n == ss::vset_graph::nil) return c.out.boolean(false);
    c.st.ext_change(c.a[1], *v, [&](ext_object&) { v->drop(n); });
    if (v->g.size() == 0) c.st.del(c.a[1]);
    c.out.boolean(true);
    c.repl();
}

void cmd_vemb(ext_ctx& c)
{
    if (c.n < 3) return wrong_args(c, "VEMB");
    bool raw = false;
    for (int j = 3; j < c.n; ++j)
    {
        if (ieq(c.a[j], "raw")) raw = true;
        else return c.out.err("ERR invalid option");
    }
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.null();
    const uint32_t n = v->node_of(c.a[2]);
    if (n == ss::vset_graph::nil) return c.out.null();
    const ss::vset_graph& g = v->g;
    if (raw)
    {
        const bool q8 = g.quant() == vec_quant::int8;
        c.out.arr(q8 ? 4 : 3);
        c.out.simple(quant_name(g.quant()));
        c.out.bulk(g.code(n));
        c.out.dbl(g.l2(n));
        if (q8) c.out.dbl(g.range(n));
        return;
    }
    std::vector<float> vec(g.dim());
    g.vector_of(n, vec.data());
    c.out.arr(vec.size());
    for (const float f : vec) c.out.dbl(f);
}

void cmd_vsetattr(ext_ctx& c)
{
    if (c.n != 4) return wrong_args(c, "VSETATTR");
    bool wrong = false;
    vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.boolean(false);
    const uint32_t n = v->node_of(c.a[2]);
    if (n == ss::vset_graph::nil) return c.out.boolean(false);
    if (!c.a[3].empty() && !c.st.ext_admit(c.a[1], c.a[3].size())) return c.out.err(e_oom);
    v = find_set(c, c.a[1], wrong);
    if (!v) return c.out.err(e_oom);
    c.st.ext_change(c.a[1], *v, [&](ext_object&) {
        if (c.a[3].empty()) v->clear_attr(n);
        else v->set_attr(n, c.a[3]);
    });
    c.out.boolean(true);
    c.repl();
}

void cmd_vgetattr(ext_ctx& c)
{
    if (c.n != 3) return wrong_args(c, "VGETATTR");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.null();
    const uint32_t n = v->node_of(c.a[2]);
    if (n == ss::vset_graph::nil || !v->has_attr[n]) return c.out.null();
    c.out.bulk(v->attr[n]);
}

void cmd_vlinks(ext_ctx& c)
{
    if (c.n < 3 || c.n > 4) return wrong_args(c, "VLINKS");
    const bool scores = c.n == 4;
    if (scores && !ieq(c.a[3], "withscores")) return wrong_args(c, "VLINKS");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.null();
    const uint32_t n = v->node_of(c.a[2]);
    if (n == ss::vset_graph::nil) return c.out.null();
    const ss::vset_graph& g = v->g;
    c.out.arr(g.level(n) + 1);
    for (int l = static_cast<int>(g.level(n)); l >= 0; --l)
    {
        const auto links = g.links(n, static_cast<uint32_t>(l));
        if (scores) c.out.map(links.size());
        else c.out.arr(links.size());
        for (const uint32_t o : links)
        {
            c.out.bulk(*v->name_of[o]);
            if (scores)
            {
                const float sim = static_cast<float>(1.0 - g.distance(n, o) / 2.0);
                c.out.dbl(sim);
            }
        }
    }
}

void cmd_vinfo(ext_ctx& c)
{
    if (c.n != 2) return wrong_args(c, "VINFO");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.null_array();
    const ss::vset_graph& g = v->g;
    c.out.map(9);
    c.out.simple("quant-type");
    c.out.simple(quant_name(g.quant()));
    c.out.simple("hnsw-m");
    c.out.integer(g.m());
    c.out.simple("vector-dim");
    c.out.integer(g.dim());
    c.out.simple("projection-input-dim");
    c.out.integer(v->proj_in);
    c.out.simple("size");
    c.out.integer(static_cast<int64_t>(g.size()));
    c.out.simple("max-level");
    c.out.integer(g.top_level());
    c.out.simple("attributes-count");
    c.out.integer(static_cast<int64_t>(v->attrs));
    c.out.simple("vset-uid");
    c.out.integer(static_cast<int64_t>(v->uid));
    c.out.simple("hnsw-max-node-uid");
    c.out.integer(static_cast<int64_t>(g.last_id()));
}

void cmd_vrandmember(ext_ctx& c)
{
    if (c.n != 2 && c.n != 3) return wrong_args(c, "VRANDMEMBER");
    int64_t count = 1;
    const bool with_count = c.n == 3;
    if (with_count)
    {
        if (!read_ll(c.a[2], count)) return c.out.err("ERR COUNT value is not an integer");
        if (count == 0) return c.out.arr(0);
        if (count == INT64_MIN) return c.out.err("ERR COUNT value is out of range");
    }
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return with_count ? c.out.arr(0) : c.out.null();
    const ss::vset_graph& g = v->g;
    uint64_t& rng = rand_state();
    if (!with_count) return c.out.bulk(*v->name_of[g.random_node(rng)]);
    const bool dups = count < 0;
    uint64_t want = static_cast<uint64_t>(dups ? -count : count);
    if (!dups && want > g.size()) want = g.size();
    c.out.arr(want);
    if (dups)
    {
        for (uint64_t i = 0; i < want; ++i) c.out.bulk(*v->name_of[g.random_node(rng)]);
        return;
    }
    // Few of many: random walks, repeats skipped; many: a run of the list from a random node, as the reference does.
    if (static_cast<double>(want) <= static_cast<double>(g.size()) * 0.2)
    {
        std::unordered_set<uint32_t> seen;
        while (seen.size() < want)
        {
            const uint32_t n = g.random_node(rng);
            if (seen.insert(n).second) c.out.bulk(*v->name_of[n]);
        }
        return;
    }
    uint32_t cur = g.random_node(rng);
    for (uint64_t i = 0; i < want; ++i)
    {
        if (cur == ss::vset_graph::nil) cur = g.head();
        c.out.bulk(*v->name_of[cur]);
        cur = g.next(cur);
    }
}

void cmd_vismember(ext_ctx& c)
{
    if (c.n != 3) return wrong_args(c, "VISMEMBER");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    c.out.boolean(v && v->node_of(c.a[2]) != ss::vset_graph::nil);
}

struct range_end
{
    bool incl{false}, min{false}, max{false};
    std::string_view ele;
};

bool parse_range(std::string_view s, range_end& r)
{
    if (s.empty()) return false;
    if (s == "-") return r.min = true;
    if (s == "+") return r.max = true;
    if (s[0] != '[' && s[0] != '(') return false;
    if (s.size() < 2) return false;
    r.incl = s[0] == '[';
    r.ele = s.substr(1);
    return true;
}

void cmd_vrange(ext_ctx& c)
{
    if (c.n < 4 || c.n > 5) return wrong_args(c, "VRANGE");
    int64_t count = -1;
    if (c.n == 5 && !read_ll(c.a[4], count)) return c.out.err("ERR invalid COUNT value");
    range_end lo, hi;
    if (!parse_range(c.a[2], lo)) return c.out.err("ERR invalid start range format");
    if (!parse_range(c.a[3], hi)) return c.out.err("ERR invalid end range format");
    if (lo.max || hi.min) return c.out.err("ERR '-' can only be used as first argument, '+' only as second");
    bool wrong = false;
    const vset_value* v = find_set(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!v) return c.out.arr(0);
    auto it = lo.min ? v->names.begin() : lo.incl ? v->names.lower_bound(lo.ele) : v->names.upper_bound(lo.ele);
    std::vector<const std::string*> out;
    for (; it != v->names.end(); ++it)
    {
        if (count >= 0 && static_cast<int64_t>(out.size()) >= count) break;
        if (!hi.max)
        {
            const int cmp = std::string_view(it->first).compare(hi.ele);
            if (hi.incl ? cmp > 0 : cmp >= 0) break;
        }
        out.push_back(&it->first);
    }
    c.out.arr(out.size());
    for (const std::string* s : out) c.out.bulk(*s);
}

}   // namespace

ext_family ext_family_vset()
{
    static const ext_cmd cmds[] = {
        {"vadd", cmd_vadd, xf_write},
        {"vsim", cmd_vsim, 0},
        {"vdim", cmd_vdim, 0},
        {"vcard", cmd_vcard, 0},
        {"vrem", cmd_vrem, xf_write},
        {"vemb", cmd_vemb, 0},
        {"vsetattr", cmd_vsetattr, xf_write},
        {"vgetattr", cmd_vgetattr, 0},
        {"vlinks", cmd_vlinks, 0},
        {"vinfo", cmd_vinfo, 0},
        {"vrandmember", cmd_vrandmember, 0},
        {"vismember", cmd_vismember, 0},
        {"vrange", cmd_vrange, 0},
    };
    return {cmds, sizeof cmds / sizeof cmds[0]};
}

std::unique_ptr<ext_object> ext_load_vset(std::string_view blob)
{
    return load(blob);
}
