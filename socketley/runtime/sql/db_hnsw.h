#pragma once
// pgvector's HNSW index (plan sqldb_P61 P3): its tree holds an entry per row (the table key, the indexed value), and
// beside it a graph in memory over those entries (Malkov and Yashunin, as pgvector's hnswutils.c builds it: m links a
// node on its upper layers, 2m on layer 0, neighbours chosen by the heuristic that keeps pruned ones).  The graph
// follows each published commit of its tree; a row's old node stays, dead from its commit on, until no snapshot
// sees it.  A graph is built on helper threads, each linking nodes under the locks of the lists it changes.
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "db_store.h"
#include "db_types.h"
#include "db_vector.h"
#include "../../shared/util/writer_first_lock.h"

namespace socketley
{
class file_io;
class hash_pool;
}

namespace socketley::sql::db::vec
{

// An operator class of hnsw (and ivfflat): its type and the distance it orders by.
struct opclass
{
    type_oid type{0};
    metric m{metric::l2};
};
// The class `name` names (empty: the default, which hnsw has none of), for a part of type `t`; false with pgvector's
// error otherwise.
bool opclass_for(std::string_view method, std::string_view name, type_oid t, const std::string& type_name, opclass& out,
                 db_error& e);
const char* opclass_name(opclass c);
// The access methods and operator classes CREATE EXTENSION vector adds to pg_am and pg_opclass, under oids of ours.
inline constexpr uint32_t ivfflat_am = 9820, hnsw_am = 9821;
struct class_entry
{
    uint32_t id;
    uint32_t am;
    const char* name;
    type_oid type;
    bool def;
};
// Each of them: hnsw's, ivfflat's and the btree classes vector_ops, halfvec_ops and sparsevec_ops.
std::vector<class_entry> catalog_classes();
// The oid of the class `name` (empty: the method's default) of `method` for `t`; 0 for none.
uint32_t class_oid(std::string_view method, std::string_view name, type_oid t);
// The distance operator of a class: <->, <#>, <=>, <+>, <~>, <%>.
const char* operator_of(metric m);
// pgvector's limits on what an index keeps: dimensions of a dense or bit value, non-zero elements of a sparse one.
bool index_dims_ok(std::string_view method, type_oid t, int32_t typmod, db_error& e);

class hnsw_graph : public std::enable_shared_from_this<hnsw_graph>
{
public:
    hnsw_graph(opclass c, uint32_t m, uint32_t ef_construction);
    ~hnsw_graph();
    hnsw_graph(const hnsw_graph&) = delete;
    hnsw_graph& operator=(const hnsw_graph&) = delete;

    opclass cls() const { return m_cls; }
    // A value of the class's type as the graph compares it (cosine: normalized); false where an index leaves it out,
    // as pgvector's HnswFormIndexValue does a zero vector of a cosine class.
    bool prepare(std::string_view datum, std::string& out) const;
    // Whether a prepared value has the dimensions of the graph's, which an empty graph takes any of.
    bool fits(std::string_view prepared) const { return m_keys_off.empty() || dims_of(prepared) == m_dim; }

    // ── building: append every value first, then link each, from any thread ─
    void append(std::string_view key, std::string_view prepared);
    size_t size() const { return m_keys_off.size(); }
    // Links node `n` into the graph; safe beside other link() calls once no append() runs.
    void link(uint32_t n);
    // The nodes appended and not linked yet, linked on `threads` helper threads, whose end an eventfd read on `io`
    // tells the loop (without `io`: here); `done` on the loop.
    void link_all(socketley::file_io* io, unsigned threads, std::function<void()> done);

    // ── following the tree ───────────────────────────────────────────────────
    // A committed entry of the index's tree: `key` holds `entry` (the varint key, the key, the value) from `ts` on,
    // or nothing when it is null.
    void apply(std::string_view key, const std::optional<std::string>* entry, uint64_t ts);

    // ── reading ──────────────────────────────────────────────────────────────
    // The `ef` nearest nodes to the prepared `q` that a snapshot after `oldest` may still see, nearest first; from any
    // thread, beside the loop's apply() (which holds `rw` for each commit).
    void search(std::string_view q, size_t ef, uint64_t oldest, std::vector<std::pair<float, uint32_t>>& out) const;
    std::string_view key(uint32_t n) const
    {
        return std::string_view(m_keys).substr(m_keys_off[n], m_keys_len[n]);
    }
    size_t live() const { return m_live; }
    size_t memory() const;

    // The transaction whose view the graph was built from where that is not the committed state (CREATE INDEX's).
    uint64_t built_by{0};
    // While it is built: the commits published meanwhile, applied once it is done.
    struct pending
    {
        std::string key;
        std::optional<std::string> entry;
        uint64_t ts{0};
    };
    std::vector<pending> backlog;
    enum class state : uint8_t { building, ready, stale };
    state st{state::building};
    // Calls waiting for it to be ready.
    std::vector<std::function<void()>> waiters;

    // A walk's scratch, one per thread.
    struct scratch;
    // Searches on helper threads share it; the loop takes it alone to apply a commit.
    mutable socketley::writer_first_lock rw;

private:
    float dist(const char* a, const char* b) const;
    size_t dims_of(std::string_view prepared) const;
    const char* at(uint32_t n) const { return m_data.data() + m_data_off[n]; }
    uint32_t* links(uint32_t n, int level);
    const uint32_t* links(uint32_t n, int level) const { return const_cast<hnsw_graph*>(this)->links(n, level); }
    size_t width(int level) const { return level == 0 ? m_m0 : m_m; }
    int draw_level();
    template <bool Locked>
    void layer(const char* q, const std::vector<uint32_t>& entry, size_t ef, int level, scratch& s,
               std::vector<std::pair<float, uint32_t>>& out, uint64_t oldest = 0, bool filtered = false) const;
    void select(std::vector<std::pair<float, uint32_t>>& cand, size_t lm) const;
    void connect(uint32_t from, uint32_t to, float d, int level);
    std::mutex& lock_of(uint32_t n) const { return m_locks[n % lock_count]; }
    uint32_t add_one(std::string_view key, std::string_view prepared);

    opclass m_cls;
    uint32_t m_m, m_m0, m_efc;
    double m_ml;
    uint64_t m_rng;
    size_t m_dim{0};   // a dense value's elements, a bit value's bytes
    // Each node's value, key, level and links: layer 0 in one array of (count, 2m ids); upper layers per node.
    std::string m_data;
    std::vector<uint64_t> m_data_off;
    std::string m_keys;
    std::vector<uint64_t> m_keys_off;
    std::vector<uint32_t> m_keys_len;
    std::vector<uint8_t> m_level;
    std::vector<uint32_t> m_l0;
    std::vector<std::vector<uint32_t>> m_upper;
    std::vector<uint64_t> m_dead;   // the commit that ended the node's row, 0 while it is live
    std::vector<uint64_t> m_born;   // the commit that made it, 0 for one the graph was built with; a snapshot before
                                    // it reads the row's older value at that value's node
    std::unordered_multimap<uint64_t, uint32_t> m_by_key;   // live nodes by their key's hash
    size_t m_live{0};
    size_t m_linked{0};
    int64_t m_entry{-1};
    int m_top{-1};
    std::mutex m_entry_lock;
    static constexpr size_t lock_count = 4096;
    std::unique_ptr<std::mutex[]> m_locks;
};

// The graphs of one database's hnsw indexes, by their tree, kept in step with its published commits.
class hnsw_registry
{
public:
    std::shared_ptr<hnsw_graph> find(tree_id t) const
    {
        const auto it = m_graphs.find(t);
        return it == m_graphs.end() ? nullptr : it->second;
    }
    void put(tree_id t, std::shared_ptr<hnsw_graph> g) { m_graphs[t] = std::move(g); }
    // Where a graph is built from: the store's committed trees, the ring its helper threads report through, and the
    // loop's later(), on which a scan that waited for a page goes on.
    void attach(store& s, socketley::file_io* io, std::function<void(std::function<void()>)> later,
                socketley::hash_pool* searches)
    {
        m_store = &s;
        m_io = io;
        m_later = std::move(later);
        m_searches = searches;
    }
    using neighbours = std::vector<std::pair<float, uint32_t>>;
    // g->search on one of the runtime's helper threads, `done` on the loop once `out` holds its answer (in line
    // where the runtime has none).
    void search(std::shared_ptr<hnsw_graph> g, std::string q, size_t ef, uint64_t oldest,
                std::shared_ptr<neighbours> out, std::function<void()> done);
    // The graph of `tree`; one being built from the committed tree where it had none or a stale one (state building,
    // its waiters called once it is ready).
    std::shared_ptr<hnsw_graph> ensure(tree_id tree, opclass c, const std::vector<std::string>& options);
    void drop(tree_id t) { m_graphs.erase(t); }
    bool empty() const { return m_graphs.empty(); }
    // The store's hook: a commit as it is published.
    void published(const commit& c, uint64_t ts);
    size_t memory() const;

private:
    void build(tree_id tree, std::shared_ptr<hnsw_graph> g);
    std::unordered_map<tree_id, std::shared_ptr<hnsw_graph>> m_graphs;
    store* m_store{nullptr};
    socketley::file_io* m_io{nullptr};
    std::function<void(std::function<void()>)> m_later;
    socketley::hash_pool* m_searches{nullptr};
    uint32_t m_lane{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

// The helper threads a graph is linked on: half the cores, at most eight.
unsigned build_threads();

// pgvector's check of a value an hnsw index takes: a sparsevec of at most 1000 non-zero elements.
bool index_value_ok(type_oid t, std::string_view v, db_error& e);
// A graph for an index of class `c` with its WITH options (m=, ef_construction=).
std::shared_ptr<hnsw_graph> new_graph(opclass c, const std::vector<std::string>& options);
// The value an hnsw entry holds after its table key.
std::string_view entry_value(std::string_view entry);

}   // namespace socketley::sql::db::vec
