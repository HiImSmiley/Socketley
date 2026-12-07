#pragma once
// One database of a sql runtime (plan sqldb_P61 8.13): its store on the disk, its locks and transactions and its
// catalog, as every session of the process shares them, and the turns of the loop the sessions' parked work runs on.
#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <set>
#include <unordered_map>
#include <memory>
#include <string>
#include <vector>

#include "db_acl.h"
#include "db_catalog.h"
#include "db_changes.h"
#include "db_hnsw.h"
#include "db_logical.h"
#include "db_locks.h"
#include "db_notify.h"
#include "db_sequence.h"
#include "db_relstats.h"
#include "db_storage.h"
#include "db_txn.h"

namespace socketley
{
class file_io;
}

namespace socketley::sql::db
{

struct engine_options
{
    std::string dir;                        // --dir: the database's files
    size_t cache_bytes{256u << 20};         // --cache
    bool sync_each_commit{true};            // --fsync always (off: answers do not wait for the disk)
    uint64_t max_tx_bytes{uint64_t{1} << 30};   // --max-tx-bytes
    uint32_t max_prepared{0};               // --max-prepared-transactions
    std::string temp_dir;                   // where sorts and hashes spill
    uint64_t max_bytes{0};                  // --max-bytes: past it writes are refused (53100), 0 for no bound
    uint32_t shared_frames{0};              // the owner's frames other shards read in, 0 for none
    int mirror_pages{-1};                   // another shard's: the owner's shared pages, which open() takes
    uint32_t shard{0};                      // the shard the engine runs on, owner or mirror
    bool archived{false};                   // --archive: the log carries every row for the archive's replay
    routine_runner* routines{nullptr};      // the runtime's LANGUAGE lua, null where it has none
    replicated_log* replicated{nullptr};    // --nodes: the database's Raft group, its log
    socketley::hash_pool* searches{nullptr};   // the runtime's threads an hnsw search runs on, null for the loop
    std::shared_ptr<vec::remote_graphs> owner_graphs;   // a mirror's: its owner's hnsw graphs
};

class db_engine
{
public:
    db_engine();
    ~db_engine();
    db_engine(const db_engine&) = delete;
    db_engine& operator=(const db_engine&) = delete;

    // The store opened and recovered; the catalog is read (and made, for a new database) on the turns after, and
    // ready() says when it is there.
    bool open(const engine_options& o, socketley::file_io* io, std::string& why);
    // answered runs once the pending commits are answered, while their transactions are still here.
    void close(const std::function<void()>& answered = {});
    bool ready() const { return m_ready; }
    // Inside close(): a commit answered as failed now may still be on the disk.
    bool closing() const { return m_closing; }
    // Another shard's view of a database: it reads the owner's published pages and writes nothing (plan 13.x).
    bool mirror() const { return m_store && m_store->mirror(); }
    // A mirror whose catalog view is older than the owner's published one: read it again before a statement binds.
    bool mirror_stale() const { return mirror() && m_ready && m_store->published_gen() != m_view_gen; }
    // The owner: a DDL published whose catalog the view does not hold yet, as its read runs after the commit's answer.
    uint64_t view_schema_gen() const { return m_view_schema_gen; }
    bool catalog_behind() const { return m_ready && !mirror() && m_store->schema_gen() != m_view_schema_gen; }
    // A stale mirror's catalog read now: a mirror reads its pages at once, so the read ends inside this call.
    void mirror_refresh()
    {
        if (mirror_stale() && !m_read_queued)
        {
            m_read_queued = true;
            read_catalog();
        }
    }
    const std::string& failure() const { return m_failure; }
    // `f` once the catalog is read (at once when it is).
    void when_ready(std::function<void()> f);

    // The runtime's timer: checkpoints, early writes, lock deadlines, the version store's bound.
    void tick();
    // The runtime's loop turn: what parked statements asked to run again.
    void run_later();
    void later(std::function<void()> f)
    {
        m_later.push_back(std::move(f));
        if (m_later.size() == 1 && m_waker)
            m_waker();
    }
    // How the owner's loop is made to turn again soon when work waits for it (a no-op on the ring).
    void set_waker(std::function<void()> w) { m_waker = std::move(w); }
    bool has_later() const { return !m_later.empty(); }
    size_t later_count() const { return m_later.size(); }
    const disk_store* store_if() const { return m_store.get(); }
    // `f` after `ms` on the owner's loop (a timeout on the ring); false where the owner gives no timer.
    using timer_fn = std::function<void(uint64_t ms, std::function<void()> f)>;
    void set_timer(timer_fn t) { m_timer = std::move(t); }
    bool after(uint64_t ms, std::function<void()> f)
    {
        if (!m_timer)
            return false;
        m_timer(ms, std::move(f));
        return true;
    }

    // The catalog as last committed.
    std::shared_ptr<const catalog_view> catalog_now() const { return m_view; }
    // On a node of a cluster: told once the catalog is read again after another node's commit changed it.
    std::function<void()> on_followed;
    // Told each time the catalog has been read, the first time at open.
    std::function<void()> on_catalog;
    // A commit changed the catalog: it is read again, `done` once it is.
    void catalog_changed(std::function<void()> done);
    // Catalog rows written by a transaction of their own (socketley_global's databases), the catalog read again
    // before `done`.
    void write_catalog(std::vector<catalog_change> changes, std::function<void(db_error)> done);

    disk_store& store() { return *m_store; }
    lock_manager& locks() { return *m_locks; }
    const lock_manager* locks_if() const { return m_locks.get(); }
    txn_manager& txns() { return *m_txns; }
    catalog& cat() { return *m_catalog; }
    // Sequences' and row ids' blocks, shared by every session of the process.
    block_allocator& sequences() { return *m_sequences; }
    // LISTEN and NOTIFY between the sessions of the process.
    notify_hub& notifications() { return m_notify; }
    // The change feed of /_changes and the cdc call (db_changes.h).
    change_feed& changes() { return m_feed; }
    const change_feed& changes() const { return m_feed; }
    // Its replication slots and what they have not confirmed (db_logical.h).
    logical_log& logical() { return m_logical; }
    const engine_options& options() const { return m_opt; }
    // --max-bytes as an edit changes it while the database runs.
    void set_max_bytes(uint64_t b) { m_opt.max_bytes = b; }
    // --users' accounts: roles that sign in, the runtime's rather than the catalog's.
    void set_accounts(std::vector<account_role> a)
    {
        m_accounts = std::make_shared<const std::vector<account_role>>(std::move(a));
    }
    const std::vector<account_role>& accounts() const { return *m_accounts; }
    // A statement's context holds the list it began with, so a users file read again mid-statement frees nothing.
    std::shared_ptr<const std::vector<account_role>> accounts_held() const { return m_accounts; }
    // The ring the store and the spill files use; null for plain calls (tests).
    socketley::file_io* io() const { return m_io; }
    // The graphs of the hnsw indexes, kept in step with the store's commits.
    vec::hnsw_registry& vectors() { return m_vectors; }
    uint64_t new_session() { return ++m_sessions; }
    // The client connection a session serves (MySQL's CONNECTION_ID), for IS_USED_LOCK to name a lock's holder.
    void set_connection(uint64_t session, uint32_t connection) { m_connections[session] = connection; }
    void drop_connection(uint64_t session) { m_connections.erase(session); }
    uint32_t connection_of(uint64_t session) const
    {
        const auto it = m_connections.find(session);
        return it == m_connections.end() ? 0 : it->second;
    }
    // A number for a session's temporary schema, above every pg_temp_N the catalog held when it was first read.
    uint64_t next_temp() { return ++m_temps; }
    // The rows a transaction inserted, updated and deleted per table, at its end: pg_stat_*_tables' counters, and
    // once committed its live and dead rows and autovacuum's analyze rule; every transaction's end comes here once.
    void count_tuples(const std::unordered_map<tree_id, txn::tup_counts>& tups, bool committed);
    // pg_stat_*_tables' and _indexes' counters by tree, since the process began.
    rel_stats_maps& rel_stats() { return m_rel_stats; }
    // The tables past 50 + 10 % of their rows changed since their last analyze (autovacuum_analyze_threshold and
    // _scale_factor), their counts taken back to zero; temporary ones are the sessions' own, as autovacuum skips them.
    // A table being analyzed is not due again before analysis_done(), and at most max_auto_analyses run at once
    // (autovacuum_max_workers): a load's tables would otherwise be scanned many times over, side by side.  A table is
    // not due before nine times its last analysis has passed after it, so analyses take a tenth of the loop at most.
    std::vector<oid> due_analyses(std::chrono::steady_clock::time_point now);
    void analysis_done(oid table);
    static constexpr size_t max_auto_analyses = 3;
    uint64_t auto_analyses() const { return m_auto_analyses; }
    // The plans of the simple protocol's statements, by their full text and what their binding read (the session's
    // key); one holds for the catalog it was made under alone, so DDL and new statistics leave it behind.
    std::shared_ptr<void> cached_plan(const std::string& key, const catalog_view* at);
    void cache_plan(std::string key, std::shared_ptr<const catalog_view> at, std::shared_ptr<void> p);
    uint64_t plan_cache_hits() const { return m_plan_hits; }
    // Transactions ended committed and rolled back (pg_stat_database's xact_commit and xact_rollback).
    uint64_t xact_commit() const { return m_xact_commit; }
    uint64_t xact_rollback() const { return m_xact_rollback; }
    size_t plan_cache_size() const { return m_plans.size(); }
    static constexpr size_t plan_cache_entries = 1024;
    // A plan weighs about 150 bytes per byte of its text (a 69 KB INSERT's 10 MB), so the texts are bounded too.
    static constexpr size_t plan_cache_text_bytes = 1u << 20;
    static constexpr size_t plan_cache_max_text = 16u << 10;
    size_t plan_cache_text() const { return m_plan_text; }
    // Decisions of commits over several shards whose participants have all committed, erased with the next one (P3).
    std::vector<std::string>& part_decided() { return m_part_decided; }
    // What the engine keeps alive until it lets it go or closes (a session of its own dropping temporary schemas).
    void hold(std::shared_ptr<void> p) { m_held.push_back(std::move(p)); }
    void let_go(const void* p)
    {
        std::erase_if(m_held, [p](const std::shared_ptr<void>& h) { return h.get() == p; });
    }

private:
    std::vector<std::string> m_part_decided;
    std::shared_ptr<const std::vector<account_role>> m_accounts{std::make_shared<const std::vector<account_role>>()};
    void read_catalog();
    // A restart's prepared transactions taken back from their records, before the first session runs; false while a
    // page is on its way (read_catalog runs again then).
    bool read_prepared();
    snapshot m_prep_snap;
    std::unique_ptr<cursor> m_prep_cur;
    bool m_prepared_read{false};

    engine_options m_opt;
    socketley::file_io* m_io{nullptr};
    std::unique_ptr<disk_store> m_store;
    std::unique_ptr<lock_manager> m_locks;
    std::unordered_map<uint64_t, uint32_t> m_connections;
    std::unique_ptr<txn_manager> m_txns;
    std::unique_ptr<catalog> m_catalog;
    std::unique_ptr<block_allocator> m_sequences;
    vec::hnsw_registry m_vectors;
    notify_hub m_notify;
    change_feed m_feed{*this};
    logical_log m_logical{*this};
    std::shared_ptr<const catalog_view> m_view;
    snapshot m_reading;                     // the snapshot the catalog is being read at
    uint64_t m_view_gen{0}, m_reading_gen{0};   // a mirror: the catalog generations of the view and of m_reading
    uint64_t m_reading_schema_gen{0};          // and m_reading's schema generation
    uint64_t m_view_schema_gen{0};             // the schema generation of m_view
    bool m_ready{false}, m_read_queued{false}, m_again{false}, m_initializing{false};
    bool m_closing{false};
    std::string m_failure;
    std::vector<std::function<void()>> m_waiting, m_later, m_after_read;
    bool m_told_broken{false}, m_told_full{false};
    std::function<void()> m_waker;
    timer_fn m_timer;
    uint64_t m_sessions{0}, m_temps{0}, m_auto_analyses{0};
    std::map<tree_id, uint64_t> m_changes;
    rel_stats_maps m_rel_stats;
    std::map<oid, std::chrono::steady_clock::time_point> m_analyzing, m_analyze_after;   // since, not before
    struct cached
    {
        std::shared_ptr<const catalog_view> at;     // held, so a later view never reuses its address
        std::shared_ptr<void> plan;
        std::list<std::string>::iterator lru;
    };
    std::unordered_map<std::string, cached> m_plans;
    std::list<std::string> m_plan_lru;               // the most recently used first
    uint64_t m_plan_hits{0}, m_xact_commit{0}, m_xact_rollback{0};
    size_t m_plan_text{0};                           // the cached keys' bytes
    const catalog_view* m_plan_cat{nullptr};         // the catalog the cached plans were made under
    std::vector<std::shared_ptr<void>> m_held;
};

}   // namespace socketley::sql::db
