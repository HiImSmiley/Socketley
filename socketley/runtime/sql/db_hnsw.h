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

// The graph's arrays live in one sparse memfd, each at a fixed place and mapped only as far as it is used, so the
// database's other shards map it too and search it themselves (a view); the owner only appends and stamps nodes and
// publishes their count after them.
class hnsw_graph : public std::enable_shared_from_this<hnsw_graph>
{
public:
    hnsw_graph(opclass c, uint32_t m, uint32_t ef_construction);
    ~hnsw_graph();
    // Another shard's graph from its memfd, read-only; null when `fd` holds none (it is closed either way).
    static std::shared_ptr<hnsw_graph> open_view(int fd);
    int fd() const { return m_fd; }
    bool view() const { return m_view; }
    // False where the memfd could not be made or an array filled up: its reads are exact scans.
    bool usable() const { return m_base && !m_full; }
    hnsw_graph(const hnsw_graph&) = delete;
    hnsw_graph& operator=(const hnsw_graph&) = delete;

    opclass cls() const { return m_cls; }
    // A value of the class's type as the graph compares it (cosine: normalized); false where an index leaves it out,
    // as pgvector's HnswFormIndexValue does a zero vector of a cosine class.
    bool prepare(std::string_view datum, std::string& out) const;
    // Whether a prepared value has the dimensions of the graph's, which an empty graph takes any of.
    bool fits(std::string_view prepared) const;

    // ── building: append every value first, then link each, from any thread ─
    // False once an array is full: the graph takes no more and usable() says so.
    bool append(std::string_view key, std::string_view prepared);
    size_t size() const { return m_n; }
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
    // The same on a view, without a lock: false where the owner changed the graph under each try, or it went.
    bool search_view(std::string_view q, size_t ef, uint64_t oldest, std::vector<std::pair<float, uint32_t>>& out) const;
    // Whether a view's graph is still the owner's one for its index.
    bool current() const;
    std::string_view key(uint32_t n) const { return key(win(), n); }
    size_t live() const { return m_live; }
    // Nodes whose rows were replaced or deleted: the graph only appends, so these are given back by a rebuild alone.
    size_t dead() const { return m_n - m_live; }
    // An empty graph of the same class and options.
    std::shared_ptr<hnsw_graph> fresh() const { return std::make_shared<hnsw_graph>(m_cls, m_m, m_efc); }
    size_t memory() const;

    // The transaction whose view the graph was built from where that is not the committed state (CREATE INDEX's).
    uint64_t built_by{0};
    // The store's version its build read: a successor replaces its graph once every reader reads this one or a later.
    uint64_t base_version{0};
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
    // The owner: its views told a change begins, and after it what they may read (count, entry, state).
    void publish(bool ready);
    // The owner: its views told the graph is no longer the index's.
    void retire();

private:
    struct head;
    // One set of mappings of the arrays, as far as each reaches; never unmapped before the graph, so a walk that took a
    // set reads it to its end while a larger one replaces it.
    struct windows
    {
        uint64_t nodes{0}, key_bytes{0}, data_bytes{0}, upper_ids{0};
        uint64_t* data_off{nullptr};
        uint64_t* keys_off{nullptr};
        uint32_t* keys_len{nullptr};
        uint8_t* level{nullptr};
        uint64_t* dead{nullptr};   // the commit that ended the node's row, 0 while it is live
        uint64_t* born{nullptr};   // the commit that made it, 0 for one the graph was built with; a snapshot before it
                                   // reads the row's older value at that value's node
        uint64_t* upper_off{nullptr};
        uint32_t* l0{nullptr};
        uint32_t* upper{nullptr};
        char* keys{nullptr};
        char* data{nullptr};
    };
    hnsw_graph() = default;
    bool map_head(int fd, bool writable);
    // The arrays mapped as far as the counts given (each at least as far as now); false where a mapping failed.
    bool map_windows(uint64_t nodes, uint64_t key_bytes, uint64_t data_bytes, uint64_t upper_ids) const;
    // The owner's current set; a view's mapped as far as the owner's reach.
    const windows& win() const { return *m_win.load(std::memory_order_acquire); }
    const windows& reach() const;
    bool grow_for(uint64_t key_size, uint64_t data_size, uint64_t up);
    float dist(const char* a, const char* b) const;
    size_t dims_of(std::string_view prepared) const;
    static const char* at(const windows& w, uint32_t n) { return w.data + w.data_off[n]; }
    const char* at(uint32_t n) const { return at(win(), n); }
    static std::string_view key(const windows& w, uint32_t n) { return std::string_view(w.keys + w.keys_off[n], w.keys_len[n]); }
    uint32_t* links(const windows& w, uint32_t n, int level) const;
    size_t width(int level) const { return level == 0 ? m_m0 : m_m; }
    int draw_level();
    template <bool Locked>
    void layer(const windows& w, const char* q, const std::vector<uint32_t>& entry, size_t ef, int level,
               uint32_t limit, scratch& s, std::vector<std::pair<float, uint32_t>>& out, uint64_t oldest = 0,
               bool filtered = false) const;
    void walk_down(const windows& w, const char* q, size_t ef, uint64_t oldest, int64_t entry, int top, uint32_t limit,
                   std::vector<std::pair<float, uint32_t>>& out) const;
    void select(std::vector<std::pair<float, uint32_t>>& cand, size_t lm) const;
    void connect(uint32_t from, uint32_t to, float d, int level);
    std::mutex& lock_of(uint32_t n) const { return m_locks[n % lock_count]; }
    int64_t add_one(std::string_view key, std::string_view prepared);

    opclass m_cls;
    uint32_t m_m{0}, m_m0{0}, m_efc{0};
    double m_ml{0};
    uint64_t m_rng{0};
    size_t m_dim{0};   // a dense value's elements, a bit value's bytes
    // The memfd: the head, then each node's value, key, level and links (layer 0 in one array of (count, 2m ids), upper
    // layers at an offset per node into one array), mapped in windows that only grow.
    int m_fd{-1};
    char* m_base{nullptr};   // the head's mapping
    bool m_view{false}, m_full{false};
    head* m_head{nullptr};
    mutable std::atomic<const windows*> m_win{nullptr};
    mutable std::vector<std::unique_ptr<windows>> m_wins;
    mutable std::vector<std::pair<void*, size_t>> m_maps;
    mutable std::mutex m_map_lock;   // a view's searches map further from helper threads
    uint32_t m_n{0};
    uint64_t m_data_used{0}, m_keys_used{0}, m_upper_used{0};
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
    void put(tree_id t, std::shared_ptr<hnsw_graph> g)
    {
        std::shared_ptr<hnsw_graph>& at = m_graphs[t];
        if (at && at != g)
            at->retire();
        at = std::move(g);
    }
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
    void drop(tree_id t);
    // A mirror's: the owner's graph of `tree` as mapped here, null where none is or it is no longer the index's.
    std::shared_ptr<hnsw_graph> view(tree_id tree);
    // The owner's graph of `tree` from its memfd; false (and `fd` closed) where it holds none.
    bool attach_view(tree_id tree, int fd);
    bool empty() const { return m_graphs.empty(); }
    // The store's hook: a commit as it is published.
    void published(const commit& c, uint64_t ts);
    size_t memory() const;
    // The owner's graphs' nodes, those of them dead, and the successors that replaced a graph.
    size_t nodes() const;
    size_t dead() const;
    size_t rebuilds() const { return m_rebuilds; }

private:
    void build(tree_id tree, std::shared_ptr<hnsw_graph> g);
    // A graph mostly dead nodes gets a successor built beside it from the tree, while it still answers.
    void rebuild(tree_id tree);
    // Successors that are ready replace their graphs, once no reader holds a version before theirs.
    void take_successors();
    std::unordered_map<tree_id, std::shared_ptr<hnsw_graph>> m_graphs;
    std::unordered_map<tree_id, std::shared_ptr<hnsw_graph>> m_next;
    store* m_store{nullptr};
    socketley::file_io* m_io{nullptr};
    std::function<void(std::function<void()>)> m_later;
    socketley::hash_pool* m_searches{nullptr};
    uint32_t m_lane{0};
    size_t m_rebuilds{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

// The graphs of a database another shard owns, which it searches for a mirror's read.
class remote_graphs
{
public:
    virtual ~remote_graphs() = default;
    // A search's answer: the table keys nearest first, as views into `bytes`; `exact` where the owner has no graph to
    // answer from (an exact scan reads instead).
    struct found
    {
        std::string bytes;
        std::vector<std::string_view> keys;
        bool exact{false};
    };
    // The `ef` nearest entries of index `tree` of table `table` to the value `q` a snapshot at `oldest` may see; `done`
    // on the loop once `out` holds them.
    virtual void search(tree_id table, tree_id tree, opclass c, const std::vector<std::string>& options,
                        std::string_view q, size_t ef, uint64_t oldest, std::shared_ptr<found> out,
                        std::function<void()> done) = 0;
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
