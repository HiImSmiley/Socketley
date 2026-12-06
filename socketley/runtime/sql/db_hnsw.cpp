#include "db_hnsw.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <queue>
#include <shared_mutex>

#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "../../shared/loop/eventfd_wake.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/ipc/memfd_region.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/util/byte_codec.h"
#include "db_txn.h"

namespace socketley::sql::db::vec
{

namespace
{

constexpr int max_level = 15;

struct class_row
{
    const char* name;
    type_oid type;
    metric m;
    bool hnsw, ivfflat;
    bool ivfflat_default;
};

constexpr class_row classes[] = {
    {"vector_l2_ops", types::vector, metric::l2, true, true, true},
    {"vector_ip_ops", types::vector, metric::ip, true, true, false},
    {"vector_cosine_ops", types::vector, metric::cosine, true, true, false},
    {"vector_l1_ops", types::vector, metric::l1, true, false, false},
    {"halfvec_l2_ops", types::halfvec, metric::l2, true, true, false},
    {"halfvec_ip_ops", types::halfvec, metric::ip, true, true, false},
    {"halfvec_cosine_ops", types::halfvec, metric::cosine, true, true, false},
    {"halfvec_l1_ops", types::halfvec, metric::l1, true, false, false},
    {"sparsevec_l2_ops", types::sparsevec, metric::l2, true, false, false},
    {"sparsevec_ip_ops", types::sparsevec, metric::ip, true, false, false},
    {"sparsevec_cosine_ops", types::sparsevec, metric::cosine, true, false, false},
    {"sparsevec_l1_ops", types::sparsevec, metric::l1, true, false, false},
    {"bit_hamming_ops", types::bit, metric::hamming, true, true, false},
    {"bit_jaccard_ops", types::bit, metric::jaccard, true, false, false},
};

// The scratch of one walk: the nodes seen, by a generation, and the two heaps.
struct walk
{
    std::vector<uint32_t> seen;
    uint32_t gen{0};
    using item = std::pair<float, uint32_t>;
    std::vector<item> near, far;   // candidates (a min-heap) and results (a max-heap)
    std::vector<uint32_t> nb;
    void begin(size_t n)
    {
        if (seen.size() < n)
            seen.resize(n + n / 2 + 16, 0);
        if (++gen == 0)
        {
            std::fill(seen.begin(), seen.end(), 0);
            gen = 1;
        }
        near.clear();
        far.clear();
    }
    bool mark(uint32_t n)
    {
        if (seen[n] == gen)
            return false;
        seen[n] = gen;
        return true;
    }
};

float sparse_l1(const sparse_view& a, const sparse_view& b)
{
    float d = 0;
    size_t i = 0, j = 0;
    while (i < a.nnz || j < b.nnz)
    {
        const uint32_t x = i < a.nnz ? a.index(i) : UINT32_MAX, y = j < b.nnz ? b.index(j) : UINT32_MAX;
        if (x == y)
            d += std::fabs(a.value(i++) - b.value(j++));
        else if (x < y)
            d += std::fabs(a.value(i++));
        else
            d += std::fabs(b.value(j++));
    }
    return d;
}

sparse_view sparse_at(const char* p)
{
    sparse_view v;
    uint32_t nnz = 0;
    std::memcpy(&nnz, p + 4, 4);
    sparse_read(std::string_view(p, 8 + static_cast<size_t>(nnz) * 8), v);
    return v;
}

uint64_t key_hash(std::string_view k) { return std::hash<std::string_view>{}(k); }

// What one graph's memfd holds at most: arrays at fixed places in a sparse file larger than any index, each mapped only
// as far as it is used, so nothing moves or is copied as it grows and nothing is reserved (4 G nodes, 16 TiB of keys,
// 64 TiB of values; the file's size costs nothing).
constexpr uint64_t most_nodes = (uint64_t{1} << 32) - 1;
constexpr uint64_t most_key_bytes = uint64_t{1} << 44;
constexpr uint64_t most_data_bytes = uint64_t{1} << 46;
constexpr uint64_t graph_magic = 0x32485753484c4b53ull;   // "SKLHSWH2"
// A new graph's first windows, each grown fourfold as it fills: a small index maps a few hundred KiB.
constexpr uint64_t first_nodes = 1024, first_key_bytes = 64 << 10, first_data_bytes = 1 << 20, first_upper_ids = 4096;
constexpr uint64_t page_bytes = 4096;

struct layout
{
    uint64_t data_off, keys_off, keys_len, level, dead, born, upper_off, l0, upper, keys, data, total;
    uint64_t upper_cap;   // ids
};

layout layout_for(uint32_t m)
{
    constexpr uint64_t align = uint64_t{2} << 20;
    layout l{};
    uint64_t at = align;   // the head's
    const auto take = [&](uint64_t bytes) {
        const uint64_t here = at;
        at += (bytes + align - 1) / align * align;
        return here;
    };
    l.data_off = take(most_nodes * 8);
    l.keys_off = take(most_nodes * 8);
    l.keys_len = take(most_nodes * 4);
    l.level = take(most_nodes);
    l.dead = take(most_nodes * 8);
    l.born = take(most_nodes * 8);
    l.upper_off = take(most_nodes * 8);
    l.l0 = take(most_nodes * (2 * uint64_t{m} + 1) * 4);
    // One upper layer per node on average: m to the minus level makes it about 1 / (m - 1).
    l.upper_cap = most_nodes * (uint64_t{m} + 1);
    l.upper = take(l.upper_cap * 4);
    l.keys = take(most_key_bytes);
    l.data = take(most_data_bytes);
    l.total = at;
    return l;
}

}   // namespace

struct hnsw_graph::scratch : walk
{
};

struct hnsw_graph::head
{
    uint64_t magic;
    std::atomic<uint64_t> ep;        // the entry + 1 and its level + 1 << 32, stored after the count it is below
    std::atomic<uint32_t> count;     // the nodes a view may read
    std::atomic<uint32_t> state;     // 0 building, 1 ready, 2 gone
    std::atomic<uint32_t> dim;
    uint32_t type, metric, m, efc;
    // How far the owner has mapped each array, stored before a count that needs it: a view maps as far.
    std::atomic<uint64_t> nodes, key_bytes, data_bytes, upper_ids;
};
static_assert(sizeof(std::atomic<uint64_t>) == 8 && std::atomic<uint64_t>::is_always_lock_free);

namespace
{
thread_local hnsw_graph::scratch t_walk;

uint64_t pack_ep(int64_t entry, int top) { return static_cast<uint64_t>(entry + 1) | static_cast<uint64_t>(top + 1) << 32; }
}

bool opclass_for(std::string_view method, std::string_view name, type_oid t, const std::string& type_name, opclass& out,
                 db_error& e)
{
    const bool ivf = method == "ivfflat";
    for (const class_row& c : classes)
    {
        if (!(ivf ? c.ivfflat : c.hnsw))
            continue;
        if (name.empty() ? !(ivf && c.ivfflat_default && c.type == t) : name != c.name)
            continue;
        if (c.type != t)
        {
            e = db_error{"42804", "operator class \"" + std::string(c.name) + "\" does not accept data type " + type_name};
            return false;
        }
        out = {c.type, c.m};
        return true;
    }
    if (name.empty())
    {
        e = db_error{"42704", "data type " + type_name + " has no default operator class for access method \"" +
                                  std::string(method) + "\""};
        e.hint = "You must specify an operator class for the index or define a default operator class for the data type.";
    }
    else
        e = db_error{"42704", "operator class \"" + std::string(name) + "\" does not exist for access method \"" +
                                  std::string(method) + "\""};
    return false;
}

std::vector<class_entry> catalog_classes()
{
    std::vector<class_entry> out;
    for (size_t i = 0; i < std::size(classes); ++i)
    {
        const class_row& c = classes[i];
        if (c.hnsw)
            out.push_back({static_cast<uint32_t>(9830 + i), hnsw_am, c.name, c.type, false});
        if (c.ivfflat)
            out.push_back({static_cast<uint32_t>(9850 + i), ivfflat_am, c.name, c.type, c.ivfflat_default});
    }
    out.push_back({9870, 403, "vector_ops", types::vector, true});
    out.push_back({9871, 403, "halfvec_ops", types::halfvec, true});
    out.push_back({9872, 403, "sparsevec_ops", types::sparsevec, true});
    return out;
}

uint32_t class_oid(std::string_view method, std::string_view name, type_oid t)
{
    const uint32_t am = method == "hnsw" ? hnsw_am : method == "ivfflat" ? ivfflat_am : 403;
    for (const class_entry& c : catalog_classes())
        if (c.am == am && c.type == t && (name.empty() ? c.def : name == c.name))
            return c.id;
    return 0;
}

const char* opclass_name(opclass c)
{
    for (const class_row& r : classes)
        if (r.type == c.type && r.m == c.m)
            return r.name;
    return "";
}

const char* operator_of(metric m)
{
    switch (m)
    {
    case metric::l2: return "<->";
    case metric::ip: return "<#>";
    case metric::cosine: return "<=>";
    case metric::l1: return "<+>";
    case metric::hamming: return "<~>";
    case metric::jaccard: return "<%>";
    }
    return "";
}

bool index_dims_ok(std::string_view method, type_oid t, int32_t typmod, db_error& e)
{
    if (typmod < 0)
        return e = db_error{"22023", "column does not have dimensions"}, false;
    const bool ivf = method == "ivfflat";
    const int32_t most = t == types::vector ? 2000 : t == types::halfvec ? 4000 : t == types::bit ? 64000 : sparse_max_dim;
    if (typmod > most)
        return e = db_error{"54000", "column cannot have more than " + std::to_string(most) + " dimensions for " +
                                         std::string(ivf ? "ivfflat" : "hnsw") + " index"},
               false;
    return true;
}

bool index_value_ok(type_oid t, std::string_view v, db_error& e)
{
    sparse_view s;
    if (t == types::sparsevec && sparse_read(v, s) && s.nnz > 1000)
        return e = db_error{"54000", "sparsevec cannot have more than 1000 non-zero elements for hnsw index"}, false;
    return true;
}

std::shared_ptr<hnsw_graph> new_graph(opclass c, const std::vector<std::string>& options)
{
    uint32_t m = 16, efc = 64;
    for (const std::string& o : options)
    {
        const size_t eq = o.find('=');
        const uint32_t v = static_cast<uint32_t>(std::strtoul(o.c_str() + eq + 1, nullptr, 10));
        if (o.compare(0, eq, "m") == 0)
            m = v;
        else if (o.compare(0, eq, "ef_construction") == 0)
            efc = v;
    }
    return std::make_shared<hnsw_graph>(c, m, efc);
}

std::string_view entry_value(std::string_view entry)
{
    size_t at = 0;
    uint64_t len = 0;
    if (!socketley::bytes::load_uvarint(entry.data(), entry.size(), at, len) || len > entry.size() - at)
        return {};
    return entry.substr(at + len);
}

// ── the graph ───────────────────────────────────────────────────────────────

hnsw_graph::hnsw_graph(opclass c, uint32_t m, uint32_t ef_construction)
    : m_cls(c), m_m(m), m_m0(2 * m), m_efc(ef_construction), m_ml(1.0 / std::log(static_cast<double>(m))),
      m_rng(0x5eed5eed12345678ull), m_locks(new std::mutex[lock_count])
{
    const layout l = layout_for(m);
    const int fd = static_cast<int>(::syscall(SYS_memfd_create, "socketley-hnsw", MFD_CLOEXEC));
    if (fd < 0 || ::ftruncate(fd, static_cast<off_t>(l.total)) < 0 || !map_head(fd, true))
    {
        if (fd >= 0)
            ::close(fd);
        return;
    }
    head* h = m_head;
    h->magic = graph_magic;
    h->type = c.type;
    h->metric = static_cast<uint32_t>(c.m);
    h->m = m;
    h->efc = ef_construction;
    h->ep.store(pack_ep(-1, -1), std::memory_order_relaxed);
    if (!map_windows(first_nodes, first_key_bytes, first_data_bytes, first_upper_ids))
        m_full = true;
}

hnsw_graph::~hnsw_graph()
{
    if (!m_base)
        return;
    if (!m_view)
        m_head->state.store(2, std::memory_order_release);
    for (const auto& [p, len] : m_maps)
        ::munmap(p, len);
    ::munmap(m_base, page_bytes);
    ::close(m_fd);
}

bool hnsw_graph::map_head(int fd, bool writable)
{
    const size_t len = memfd_region::size_of(fd);
    if (len < page_bytes)
        return false;
    void* p = ::mmap(nullptr, page_bytes, PROT_READ | (writable ? PROT_WRITE : 0), MAP_SHARED, fd, 0);
    if (p == MAP_FAILED)
        return false;
    head* h = static_cast<head*>(p);
    if (!writable && (h->magic != graph_magic || h->m < 2 || h->m > 100 || len != layout_for(h->m).total))
    {
        ::munmap(p, page_bytes);
        return false;
    }
    m_fd = fd;
    m_base = static_cast<char*>(p);
    m_head = h;
    return true;
}

bool hnsw_graph::map_windows(uint64_t nodes, uint64_t key_bytes, uint64_t data_bytes, uint64_t upper_ids) const
{
    const windows* now = m_win.load(std::memory_order_relaxed);
    auto w = std::make_unique<windows>(now ? *now : windows{});
    const layout l = layout_for(m_m);
    const int prot = PROT_READ | (m_view ? 0 : PROT_WRITE);
    bool ok = true;
    // A window of `bytes` at the array's place, or null.
    const auto window = [&](uint64_t off, uint64_t bytes) -> char* {
        const size_t len = static_cast<size_t>((std::max<uint64_t>(bytes, 1) + page_bytes - 1) / page_bytes * page_bytes);
        void* p = ::mmap(nullptr, len, prot, MAP_SHARED | MAP_NORESERVE, m_fd, static_cast<off_t>(off));
        if (p == MAP_FAILED)
            return ok = false, nullptr;
        m_maps.emplace_back(p, len);
        return static_cast<char*>(p);
    };
    if (nodes > w->nodes)
    {
        w->nodes = nodes;
        w->data_off = reinterpret_cast<uint64_t*>(window(l.data_off, nodes * 8));
        w->keys_off = reinterpret_cast<uint64_t*>(window(l.keys_off, nodes * 8));
        w->keys_len = reinterpret_cast<uint32_t*>(window(l.keys_len, nodes * 4));
        w->level = reinterpret_cast<uint8_t*>(window(l.level, nodes));
        w->dead = reinterpret_cast<uint64_t*>(window(l.dead, nodes * 8));
        w->born = reinterpret_cast<uint64_t*>(window(l.born, nodes * 8));
        w->upper_off = reinterpret_cast<uint64_t*>(window(l.upper_off, nodes * 8));
        w->l0 = reinterpret_cast<uint32_t*>(window(l.l0, nodes * (2 * uint64_t{m_m} + 1) * 4));
    }
    if (key_bytes > w->key_bytes)
    {
        w->key_bytes = key_bytes;
        w->keys = window(l.keys, key_bytes);
    }
    if (data_bytes > w->data_bytes)
    {
        w->data_bytes = data_bytes;
        w->data = window(l.data, data_bytes);
    }
    if (upper_ids > w->upper_ids)
    {
        w->upper_ids = upper_ids;
        w->upper = reinterpret_cast<uint32_t*>(window(l.upper, upper_ids * 4));
    }
    if (!ok)
        return false;
    if (!m_view)
    {
        m_head->nodes.store(w->nodes, std::memory_order_relaxed);
        m_head->key_bytes.store(w->key_bytes, std::memory_order_relaxed);
        m_head->data_bytes.store(w->data_bytes, std::memory_order_relaxed);
        m_head->upper_ids.store(w->upper_ids, std::memory_order_relaxed);
    }
    m_win.store(w.get(), std::memory_order_release);
    m_wins.push_back(std::move(w));
    return true;
}

const hnsw_graph::windows& hnsw_graph::reach() const
{
    const windows& w = win();
    if (!m_view)
        return w;
    // Loaded after the count the walk reads below, so at least as far as that count needs.
    const uint64_t nodes = m_head->nodes.load(std::memory_order_relaxed), keys = m_head->key_bytes.load(std::memory_order_relaxed),
                   data = m_head->data_bytes.load(std::memory_order_relaxed), upper = m_head->upper_ids.load(std::memory_order_relaxed);
    if (nodes <= w.nodes && keys <= w.key_bytes && data <= w.data_bytes && upper <= w.upper_ids)
        return w;
    std::lock_guard<std::mutex> g(m_map_lock);
    map_windows(nodes, keys, data, upper);
    return win();
}

// The windows grown fourfold past what node m_n needs; false, the graph full, past what the file holds.
bool hnsw_graph::grow_for(uint64_t key_size, uint64_t data_size, uint64_t up)
{
    const windows& w = win();
    const uint64_t need_nodes = uint64_t{m_n} + 1, need_keys = m_keys_used + key_size, need_data = m_data_used + data_size,
                   need_upper = m_upper_used + up;
    if (need_nodes <= w.nodes && need_keys <= w.key_bytes && need_data <= w.data_bytes && need_upper <= w.upper_ids)
        return true;
    const layout l = layout_for(m_m);
    if (need_nodes > most_nodes || need_keys > most_key_bytes || need_data > most_data_bytes || need_upper > l.upper_cap)
        return false;
    const auto past = [](uint64_t have, uint64_t need, uint64_t most) {
        while (have < need)
            have *= 4;
        return std::min(have, most);
    };
    std::lock_guard<std::mutex> g(m_map_lock);
    return map_windows(past(w.nodes, need_nodes, most_nodes), past(w.key_bytes, need_keys, most_key_bytes),
                       past(w.data_bytes, need_data, most_data_bytes), past(w.upper_ids, need_upper, l.upper_cap));
}

std::shared_ptr<hnsw_graph> hnsw_graph::open_view(int fd)
{
    std::shared_ptr<hnsw_graph> g(new hnsw_graph());
    if (!g->map_head(fd, false))
    {
        ::close(fd);
        return nullptr;
    }
    const head* h = g->m_head;
    g->m_view = true;
    g->m_cls = {h->type, static_cast<metric>(h->metric)};
    g->m_m = h->m;
    g->m_m0 = 2 * h->m;
    g->m_efc = h->efc;
    g->m_dim = h->dim.load(std::memory_order_acquire);
    g->st = state::ready;
    if (!g->map_windows(h->nodes.load(std::memory_order_acquire), h->key_bytes.load(std::memory_order_acquire),
                        h->data_bytes.load(std::memory_order_acquire), h->upper_ids.load(std::memory_order_acquire)))
        return nullptr;
    return g;
}

bool hnsw_graph::fits(std::string_view prepared) const
{
    if (m_view)
    {
        const uint32_t d = m_head->dim.load(std::memory_order_acquire);
        return d == 0 || dims_of(prepared) == d;
    }
    return m_n == 0 || dims_of(prepared) == m_dim;
}

void hnsw_graph::publish(bool ready)
{
    if (!m_base)
        return;
    head* h = m_head;
    h->dim.store(static_cast<uint32_t>(m_dim), std::memory_order_relaxed);
    // Released after the new nodes' vectors, keys, levels and stamps (and the windows they need), which a view reads
    // only below this count; the entry after it, so an entry a view reads is below the count it reads next.
    h->count.store(m_n, std::memory_order_release);
    h->ep.store(pack_ep(m_entry, m_top), std::memory_order_release);
    if (ready && h->state.load(std::memory_order_relaxed) == 0)
        h->state.store(1, std::memory_order_release);
}

void hnsw_graph::retire()
{
    if (m_base && !m_view)
        m_head->state.store(2, std::memory_order_release);
}

// A view taken while the graph was empty knows no dimensions: it is mapped again once the first value set them.
bool hnsw_graph::current() const
{
    return m_base && m_head->state.load(std::memory_order_acquire) == 1 &&
           (!m_view || m_dim == m_head->dim.load(std::memory_order_acquire));
}

bool hnsw_graph::prepare(std::string_view datum, std::string& out) const
{
    out.clear();
    const type_oid t = m_cls.type;
    if (t == types::bit)
    {
        uint32_t bits = 0;
        return decode_bits(datum, out, bits);
    }
    if (t == types::sparsevec)
    {
        sparse_view v;
        if (!sparse_read(datum, v))
            return false;
        out.assign(datum);
        if (m_cls.m == metric::cosine)
        {
            double n = 0;
            for (uint32_t i = 0; i < v.nnz; ++i)
                n += static_cast<double>(v.value(i)) * v.value(i);
            if (n <= 0)
                return false;
            const double inv = 1.0 / std::sqrt(n);
            for (uint32_t i = 0; i < v.nnz; ++i)
                detail::put_f32(out.data() + 8 + static_cast<size_t>(v.nnz) * 4, i, static_cast<float>(v.value(i) * inv));
        }
        return true;
    }
    const size_t n = datum.size() / detail::width(t);
    out.resize(n * 4);
    float* f = reinterpret_cast<float*>(out.data());
    for (size_t i = 0; i < n; ++i)
        f[i] = detail::elem(t, datum.data(), i);
    if (m_cls.m == metric::cosine)
    {
        double s = 0;
        for (size_t i = 0; i < n; ++i)
            s += static_cast<double>(f[i]) * f[i];
        if (s <= 0)
            return false;
        const double inv = 1.0 / std::sqrt(s);
        for (size_t i = 0; i < n; ++i)
            f[i] = static_cast<float>(f[i] * inv);
    }
    return true;
}

size_t hnsw_graph::dims_of(std::string_view prepared) const
{
    if (m_cls.type == types::bit)
        return prepared.size();
    if (m_cls.type == types::sparsevec)
    {
        uint32_t d = 0;
        if (prepared.size() >= 4)
            std::memcpy(&d, prepared.data(), 4);
        return d;
    }
    return prepared.size() / 4;
}

float hnsw_graph::dist(const char* a, const char* b) const
{
    const type_oid t = m_cls.type;
    if (t == types::bit)
    {
        const auto* x = reinterpret_cast<const unsigned char*>(a);
        const auto* y = reinterpret_cast<const unsigned char*>(b);
        const size_t n = m_dim;
        uint32_t ab = 0, aa = 0, bb = 0, xr = 0;
        for (size_t i = 0; i < n; ++i)
        {
            xr += static_cast<uint32_t>(std::popcount(static_cast<unsigned>(x[i] ^ y[i])));
            if (m_cls.m == metric::jaccard)
            {
                ab += static_cast<uint32_t>(std::popcount(static_cast<unsigned>(x[i] & y[i])));
                aa += static_cast<uint32_t>(std::popcount(static_cast<unsigned>(x[i])));
                bb += static_cast<uint32_t>(std::popcount(static_cast<unsigned>(y[i])));
            }
        }
        if (m_cls.m == metric::hamming)
            return static_cast<float>(xr);
        return ab == 0 ? 1.0f : 1.0f - static_cast<float>(ab) / static_cast<float>(aa + bb - ab);
    }
    if (t == types::sparsevec)
    {
        const sparse_view x = sparse_at(a), y = sparse_at(b);
        switch (m_cls.m)
        {
        case metric::l2: return detail::sparse_l2sq(x, y);
        case metric::l1: return sparse_l1(x, y);
        default: return -detail::sparse_dot(x, y);
        }
    }
    const auto* x = reinterpret_cast<const float*>(a);
    const auto* y = reinterpret_cast<const float*>(b);
    const size_t n = m_dim;
    switch (m_cls.m)
    {
    case metric::l2: return l2_squared(x, y, n);
    case metric::l1: return l1(x, y, n);
    default: return -dot(x, y, n);   // ip, and cosine over normalized values
    }
}

uint32_t* hnsw_graph::links(const windows& w, uint32_t n, int level) const
{
    if (level == 0)
        return w.l0 + static_cast<size_t>(n) * (m_m0 + 1);
    return w.upper + w.upper_off[n] + static_cast<size_t>(level - 1) * (m_m + 1);
}

int hnsw_graph::draw_level()
{
    // splitmix64, then a uniform in (0, 1]: pgvector's -log(RandomDouble()) * ml.
    m_rng += 0x9e3779b97f4a7c15ull;
    uint64_t z = m_rng;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    z ^= z >> 31;
    const double u = (static_cast<double>(z >> 11) + 1.0) * (1.0 / 9007199254740992.0);
    return std::min(max_level, static_cast<int>(-std::log(u) * m_ml));
}

bool hnsw_graph::append(std::string_view key, std::string_view prepared)
{
    const uint32_t n = m_n;
    const int level = draw_level();
    const uint64_t up = static_cast<uint64_t>(level) * (m_m + 1);
    if (!m_base || m_full || !grow_for(key.size(), prepared.size(), up))
    {
        // Past what the file holds: the index answers by exact scan from here on, never with a row missing.
        if (m_base && !m_full)
            retire();
        m_full = true;
        return false;
    }
    if (n == 0)
        m_dim = dims_of(prepared);
    const windows& w = win();
    // A fresh node's links and stamps are the region's zeros: nothing is ever written to a slot before it is taken.
    w.data_off[n] = m_data_used;
    std::memcpy(w.data + m_data_used, prepared.data(), prepared.size());
    m_data_used += prepared.size();
    w.keys_off[n] = m_keys_used;
    w.keys_len[n] = static_cast<uint32_t>(key.size());
    std::memcpy(w.keys + m_keys_used, key.data(), key.size());
    m_keys_used += key.size();
    w.level[n] = static_cast<uint8_t>(level);
    w.upper_off[n] = m_upper_used;
    m_upper_used += up;
    m_n = n + 1;
    m_by_key.emplace(key_hash(key), n);
    ++m_live;
    return true;
}

template <bool Locked>
void hnsw_graph::layer(const windows& w, const char* q, const std::vector<uint32_t>& entry, size_t ef, int level,
                       uint32_t limit, scratch& s, std::vector<std::pair<float, uint32_t>>& out, uint64_t oldest,
                       bool filtered) const
{
    using item = walk::item;
    const auto nearer = [](const item& a, const item& b) { return a.first > b.first; };   // min-heap
    const auto farther = [](const item& a, const item& b) { return a.first < b.first; };  // max-heap
    const auto allowed = [&](uint32_t n) {
        return !filtered || ((w.dead[n] == 0 || w.dead[n] > oldest) && w.born[n] <= oldest);
    };
    s.begin(limit);
    for (const uint32_t e : entry)
    {
        if (!s.mark(e))
            continue;
        const float d = dist(q, at(w, e));
        s.near.push_back({d, e});
        std::push_heap(s.near.begin(), s.near.end(), nearer);
        if (allowed(e))
        {
            s.far.push_back({d, e});
            std::push_heap(s.far.begin(), s.far.end(), farther);
        }
    }
    const size_t wide = width(level);
    while (!s.near.empty())
    {
        const item c = s.near.front();
        if (s.far.size() >= ef && c.first > s.far.front().first)
            break;
        std::pop_heap(s.near.begin(), s.near.end(), nearer);
        s.near.pop_back();
        s.nb.clear();
        {
            std::unique_lock<std::mutex> g;
            if constexpr (Locked)
                g = std::unique_lock<std::mutex>(lock_of(c.second));
            if (level <= w.level[c.second])
            {
                const uint32_t* l = links(w, c.second, level);
                s.nb.assign(l + 1, l + 1 + std::min<size_t>(l[0], wide));
            }
        }
        for (const uint32_t nb : s.nb)
        {
            // A link the owner wrote after a view's snapshot can name a node past the count it may read.
            if (nb >= limit || !s.mark(nb))
                continue;
            const float d = dist(q, at(w, nb));
            if (s.far.size() < ef || d < s.far.front().first)
            {
                s.near.push_back({d, nb});
                std::push_heap(s.near.begin(), s.near.end(), nearer);
                if (allowed(nb))
                {
                    s.far.push_back({d, nb});
                    std::push_heap(s.far.begin(), s.far.end(), farther);
                    if (s.far.size() > ef)
                    {
                        std::pop_heap(s.far.begin(), s.far.end(), farther);
                        s.far.pop_back();
                    }
                }
            }
        }
    }
    out.assign(s.far.begin(), s.far.end());
    std::sort(out.begin(), out.end());
}

// pgvector's SelectNeighbors (the paper's algorithm 4 keeping pruned connections): nearest first, each kept when it
// is nearer the base than any kept one, then the pruned ones until `lm` are kept.  `cand` comes sorted.
void hnsw_graph::select(std::vector<std::pair<float, uint32_t>>& cand, size_t lm) const
{
    if (cand.size() <= lm)
        return;
    std::vector<std::pair<float, uint32_t>> kept, pruned;
    kept.reserve(lm);
    for (const auto& c : cand)
    {
        if (kept.size() >= lm)
            break;
        bool closer = true;
        for (const auto& k : kept)
            if (dist(at(c.second), at(k.second)) < c.first)
            {
                closer = false;
                break;
            }
        (closer ? kept : pruned).push_back(c);
    }
    for (size_t i = 0; i < pruned.size() && kept.size() < lm; ++i)
        kept.push_back(pruned[i]);
    cand.swap(kept);
}

void hnsw_graph::connect(uint32_t from, uint32_t to, float d, int level)
{
    std::lock_guard<std::mutex> g(lock_of(from));
    uint32_t* l = links(win(), from, level);
    const size_t w = width(level);
    for (uint32_t i = 1; i <= l[0]; ++i)
        if (l[i] == to)
            return;
    if (l[0] < w)
    {
        l[1 + l[0]++] = to;
        return;
    }
    std::vector<std::pair<float, uint32_t>> cand;
    cand.reserve(w + 1);
    for (uint32_t i = 1; i <= l[0]; ++i)
        cand.push_back({dist(at(from), at(l[i])), l[i]});
    cand.push_back({d, to});
    std::sort(cand.begin(), cand.end());
    select(cand, w);
    l[0] = static_cast<uint32_t>(cand.size());
    for (size_t i = 0; i < cand.size(); ++i)
        l[1 + i] = cand[i].second;
}

void hnsw_graph::link(uint32_t n)
{
    // Every node below m_n is in this set: link runs on the owner, or on build threads after the appends.
    const windows& ws = win();
    const int level = ws.level[n];
    int64_t entry;
    int top;
    {
        std::lock_guard<std::mutex> g(m_entry_lock);
        if (m_entry < 0)
        {
            m_entry = n;
            m_top = level;
            return;
        }
        entry = m_entry;
        top = m_top;
    }
    scratch& s = t_walk;
    const char* q = at(ws, n);
    std::vector<uint32_t> eps{static_cast<uint32_t>(entry)};
    std::vector<std::pair<float, uint32_t>> w;
    for (int l = top; l > level; --l)
    {
        layer<true>(ws, q, eps, 1, l, m_n, s, w);
        if (!w.empty())
            eps.assign(1, w.front().second);
    }
    for (int l = std::min(level, top); l >= 0; --l)
    {
        layer<true>(ws, q, eps, m_efc, l, m_n, s, w);
        eps.clear();
        for (const auto& x : w)
            eps.push_back(x.second);
        std::erase_if(w, [n](const auto& x) { return x.second == n; });
        select(w, width(l));
        {
            std::lock_guard<std::mutex> g(lock_of(n));
            uint32_t* lk = links(ws, n, l);
            lk[0] = static_cast<uint32_t>(w.size());
            for (size_t i = 0; i < w.size(); ++i)
                lk[1 + i] = w[i].second;
        }
        for (const auto& x : w)
            connect(x.second, n, x.first, l);
    }
    if (level > top)
    {
        std::lock_guard<std::mutex> g(m_entry_lock);
        if (level > m_top)
        {
            m_entry = n;
            m_top = level;
        }
    }
}

void hnsw_graph::link_all(socketley::file_io* io, unsigned threads, std::function<void()> done)
{
    const size_t from = m_linked, to = m_n;
    m_linked = to;
    const int fd = io && threads > 1 && to - from >= 4096 ? ::eventfd(0, EFD_CLOEXEC) : -1;
    if (fd < 0)
    {
        for (size_t i = from; i < to; ++i)
            link(static_cast<uint32_t>(i));
        return done();
    }
    // The first nodes alone, so the threads start from a graph and not each from its own entry.
    const size_t seed = from + 256;
    for (size_t i = from; i < seed; ++i)
        link(static_cast<uint32_t>(i));
    struct run
    {
        std::atomic<size_t> next;
        std::atomic<unsigned> left;
        std::vector<std::thread> threads;
        uint64_t buf{0};
        int fd{-1};
    };
    auto r = std::make_shared<run>();
    // The graph outlives its threads, whoever lets go of it meanwhile.
    auto self = shared_from_this();
    r->next = seed;
    r->left = threads;
    r->fd = fd;
    for (unsigned k = 0; k < threads; ++k)
        r->threads.emplace_back([this, rp = r.get(), to] {
            for (size_t i; (i = rp->next.fetch_add(1, std::memory_order_relaxed)) < to;)
                link(static_cast<uint32_t>(i));
            if (rp->left.fetch_sub(1, std::memory_order_acq_rel) == 1)
                socketley::eventfd_bump(rp->fd);
        });
    const auto finish = [r, self, done = std::move(done)](int64_t) {
        for (std::thread& t : r->threads)
            t.join();
        ::close(r->fd);
        done();
    };
    if (!io->pread(fd, reinterpret_cast<char*>(&r->buf), sizeof r->buf, 0, finish))
    {
        // No room on the ring: the threads are waited for here.
        finish(0);
    }
}

int64_t hnsw_graph::add_one(std::string_view key, std::string_view prepared)
{
    if (!append(key, prepared))
        return -1;
    const uint32_t n = m_n - 1;
    m_linked = m_n;
    link(n);
    return n;
}

void hnsw_graph::apply(std::string_view key, const std::optional<std::string>* entry, uint64_t ts)
{
    const uint64_t h = key_hash(key);
    int64_t old = -1;
    auto [b, e] = m_by_key.equal_range(h);
    for (auto it = b; it != e; ++it)
        if (this->key(it->second) == key)
        {
            old = it->second;
            break;
        }
    std::string p;
    const bool has = entry && *entry && prepare(entry_value(**entry), p);
    if (old >= 0)
    {
        const uint32_t o = static_cast<uint32_t>(old);
        const windows& w = win();
        const size_t len = (o + 1 < m_n ? w.data_off[o + 1] : m_data_used) - w.data_off[o];
        if (has && len == p.size() && std::memcmp(at(w, o), p.data(), len) == 0)
            return;
        w.dead[o] = ts;
        --m_live;
        for (auto it = b; it != e; ++it)
            if (it->second == o)
            {
                m_by_key.erase(it);
                break;
            }
    }
    if (const int64_t n = has ? add_one(key, p) : -1; n >= 0)
        win().born[n] = ts;
}

void hnsw_graph::walk_down(const windows& ws, const char* q, size_t ef, uint64_t oldest, int64_t entry, int top,
                           uint32_t limit, std::vector<std::pair<float, uint32_t>>& out) const
{
    out.clear();
    if (entry < 0 || static_cast<uint64_t>(entry) >= limit || top > max_level)
        return;
    scratch& s = t_walk;
    std::vector<uint32_t> eps{static_cast<uint32_t>(entry)};
    std::vector<std::pair<float, uint32_t>> w;
    for (int l = top; l > 0; --l)
    {
        layer<false>(ws, q, eps, 1, l, limit, s, w);
        if (!w.empty())
            eps.assign(1, w.front().second);
    }
    layer<false>(ws, q, eps, ef, 0, limit, s, out, oldest, true);
}

void hnsw_graph::search(std::string_view q, size_t ef, uint64_t oldest,
                        std::vector<std::pair<float, uint32_t>>& out) const
{
    // A published graph is walked as its views walk it, so the owner's searches never wait for its writer.
    if (m_base && search_view(q, ef, oldest, out))
        return;
    std::shared_lock hold(rw);
    walk_down(win(), q.data(), ef, oldest, m_entry, m_top, m_n, out);
}

bool hnsw_graph::search_view(std::string_view q, size_t ef, uint64_t oldest,
                             std::vector<std::pair<float, uint32_t>>& out) const
{
    if (m_head->state.load(std::memory_order_acquire) != 1)
        return false;
    // Nodes are only appended and stamped, so a walk beside the owner's writes reads every node below its count whole;
    // a link list it reads mid-rewrite names nodes still, and those past the count are skipped.
    // The entry first, then the count it is below, then the reach that covers the count.
    const uint64_t ep = m_head->ep.load(std::memory_order_acquire);
    const uint32_t count = m_head->count.load(std::memory_order_acquire);
    walk_down(reach(), q.data(), ef, oldest, static_cast<int64_t>(ep & 0xffffffffu) - 1, static_cast<int>(ep >> 32) - 1,
              count, out);
    return true;
}

size_t hnsw_graph::memory() const
{
    if (m_view)
        return 0;
    return m_data_used + m_keys_used + static_cast<size_t>(m_n) * (8 + 8 + 4 + 1 + 8 + 8 + 8 + (m_m0 + 1) * 4) +
           m_upper_used * 4 + m_by_key.size() * 32;
}

// ── the registry ────────────────────────────────────────────────────────────

void hnsw_registry::published(const commit& c, uint64_t ts)
{
    if (m_graphs.empty())
        return;
    for (const tree_id t : c.dropped)
        drop(t);
    // A tree loaded whole or spilled: its rows are not in `changes`, the graph is built again from it.
    for (const auto* list : {&c.loaded, &c.deltas})
        for (const loaded_tree& l : *list)
            if (const auto it = m_graphs.find(l.tree); it != m_graphs.end() && it->second->built_by != c.txid)
            {
                it->second->st = hnsw_graph::state::stale;
                it->second->retire();
                m_next.erase(l.tree);
            }
    tree_id last = 0;
    hnsw_graph* g = nullptr;
    hnsw_graph* next = nullptr;
    std::unique_lock<socketley::writer_first_lock> hold;
    // Each graph's changes are published to its views once they are all in.
    const auto done_with = [&] {
        if (g && hold.owns_lock())
        {
            g->publish(false);
            // Mostly dead nodes: a successor is built from the tree once this commit is in the versions it reads.
            if (!next && m_store && m_later && !g->view() && g->dead() > std::max<size_t>(g->live(), 4096))
                m_later([this, alive = std::weak_ptr<bool>(m_alive), t = last] {
                    if (!alive.expired())
                        rebuild(t);
                });
        }
        if (next && next->st == hnsw_graph::state::ready)
            next->publish(false);
    };
    for (const change& x : c.changes)
    {
        if (x.tree != last || !last)
        {
            done_with();
            last = x.tree;
            const auto it = m_graphs.find(x.tree);
            g = it == m_graphs.end() ? nullptr : it->second.get();
            const auto nt = m_next.find(x.tree);
            next = nt == m_next.end() ? nullptr : nt->second.get();
            hold = g && g->st == hnsw_graph::state::ready ? std::unique_lock(g->rw)
                                                           : std::unique_lock<socketley::writer_first_lock>();
        }
        if (!g)
            continue;
        if (g->st == hnsw_graph::state::building)
            g->backlog.push_back({x.key, x.row, ts});
        else if (g->st == hnsw_graph::state::ready)
            g->apply(x.key, &x.row, ts);
        // A successor nobody searches yet follows the same commits, held back while its build reads.
        if (next && next->st == hnsw_graph::state::building)
            next->backlog.push_back({x.key, x.row, ts});
        else if (next && next->st == hnsw_graph::state::ready)
            next->apply(x.key, &x.row, ts);
    }
    done_with();
    for (auto& [t, gr] : m_graphs)
        if (gr->built_by == c.txid)
            gr->built_by = 0;
    take_successors();
}

void hnsw_registry::rebuild(tree_id tree)
{
    const auto it = m_graphs.find(tree);
    if (it == m_graphs.end() || m_next.count(tree) || it->second->st != hnsw_graph::state::ready)
        return;
    auto n = it->second->fresh();
    m_next[tree] = n;
    n->waiters.push_back([this, alive = std::weak_ptr<bool>(m_alive)] {
        if (!alive.expired())
            take_successors();
    });
    build(tree, n);
}

void hnsw_registry::take_successors()
{
    for (auto it = m_next.begin(); it != m_next.end();)
    {
        const auto& n = it->second;
        if (n->st == hnsw_graph::state::stale || !n->usable())
            it = m_next.erase(it);
        else if (n->st == hnsw_graph::state::ready && m_store->all_read_from(n->base_version))
        {
            // The old graph retired: the views map the successor, searches under way finish on the old one.
            put(it->first, n);
            ++m_rebuilds;
            it = m_next.erase(it);
        }
        else
            ++it;
    }
}

unsigned build_threads() { return std::max(1u, std::min(8u, std::thread::hardware_concurrency() / 2)); }

void hnsw_registry::search(std::shared_ptr<hnsw_graph> g, std::string q, size_t ef, uint64_t oldest,
                           std::shared_ptr<neighbours> out, std::function<void()> done)
{
    if (!m_searches || !m_searches->enabled())
    {
        g->search(q, ef, oldest, *out);
        return done();
    }
    m_searches->submit(m_lane++, [g = std::move(g), q = std::move(q), ef, oldest, out] { g->search(q, ef, oldest, *out); },
                       std::move(done));
}

void hnsw_registry::drop(tree_id t)
{
    m_next.erase(t);
    if (const auto it = m_graphs.find(t); it != m_graphs.end())
    {
        it->second->retire();
        m_graphs.erase(it);
    }
}

std::shared_ptr<hnsw_graph> hnsw_registry::view(tree_id tree)
{
    const auto it = m_graphs.find(tree);
    if (it == m_graphs.end())
        return nullptr;
    if (!it->second->current())
    {
        m_graphs.erase(it);
        return nullptr;
    }
    return it->second;
}

bool hnsw_registry::attach_view(tree_id tree, int fd)
{
    auto g = hnsw_graph::open_view(fd);
    if (!g)
        return false;
    m_graphs[tree] = std::move(g);
    return true;
}

std::shared_ptr<hnsw_graph> hnsw_registry::ensure(tree_id tree, opclass c, const std::vector<std::string>& options)
{
    if (auto g = find(tree); g && g->st != hnsw_graph::state::stale)
        return g;
    auto g = new_graph(c, options);
    put(tree, g);
    if (m_store)
        build(tree, g);
    else
        g->st = hnsw_graph::state::ready;
    return g;
}

void hnsw_registry::build(tree_id tree, std::shared_ptr<hnsw_graph> g)
{
    struct run
    {
        snapshot snap;
        std::unique_ptr<cursor> cur;
        std::string prepared;
    };
    auto r = std::make_shared<run>();
    r->snap = m_store->latest();
    g->base_version = r->snap.version();
    r->cur = m_store->scan(r->snap, tree, {}, false);
    const std::weak_ptr<bool> alive = m_alive;
    auto go = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak = go;
    *go = [this, alive, g, r, weak] {
        auto self = weak.lock();
        if (alive.expired() || !self)
            return;
        // Ready with what it has: a failed read leaves it stale, and the next read builds it again.
        const auto ready = [g] {
            g->st = g->st == hnsw_graph::state::building ? hnsw_graph::state::ready : g->st;
            if (g->st == hnsw_graph::state::ready)
                g->publish(true);
            auto w = std::move(g->waiters);
            g->waiters.clear();
            for (auto& f : w)
                f();
        };
        for (;;)
        {
            std::string_view k;
            row_view row;
            const step st = r->cur->next(k, row);
            if (st == step::wait)
            {
                r->cur->when_ready([this, alive, self] {
                    if (!alive.expired())
                        m_later([self] { (*self)(); });
                });
                return;
            }
            if (st == step::error)
            {
                g->st = hnsw_graph::state::stale;
                g->backlog.clear();
                return ready();
            }
            if (st == step::end)
                break;
            if (g->prepare(entry_value(row.bytes), r->prepared) && !g->append(k, r->prepared))
                break;
        }
        r->cur.reset();
        r->snap = snapshot{};
        g->link_all(m_io, build_threads(), [g, ready] {
            for (const hnsw_graph::pending& p : g->backlog)
                g->apply(p.key, &p.entry, p.ts);
            g->backlog.clear();
            g->backlog.shrink_to_fit();
            ready();
        });
    };
    (*go)();
}

size_t hnsw_registry::nodes() const
{
    size_t n = 0;
    for (const auto& [t, g] : m_graphs)
        n += g->view() ? 0 : g->size();
    return n;
}

size_t hnsw_registry::dead() const
{
    size_t n = 0;
    for (const auto& [t, g] : m_graphs)
        n += g->view() ? 0 : g->dead();
    return n;
}

size_t hnsw_registry::memory() const
{
    size_t n = 0;
    for (const auto& [t, g] : m_graphs)
        n += g->memory();
    return n;
}

}   // namespace socketley::sql::db::vec
