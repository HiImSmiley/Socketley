#include "db_engine.h"
#include "db_twophase.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>

#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql::db
{

db_engine::db_engine() = default;

db_engine::~db_engine()
{
    close();
}

bool db_engine::open(const engine_options& o, socketley::file_io* io, std::string& why)
{
    m_opt = o;
    m_io = io;
    // What a sort or hash spilled before a crash or a stop is no one's: the directory starts empty.
    if (!o.temp_dir.empty())
    {
        std::error_code ec;
        for (const auto& f : std::filesystem::directory_iterator(o.temp_dir, ec))
            std::filesystem::remove_all(f.path(), ec);
    }
    m_store = std::make_unique<disk_store>();
    disk_store::options so;
    so.dir = o.dir;
    so.cache_bytes = o.cache_bytes;
    so.sync_each_commit = o.sync_each_commit;
    so.shared_frames = o.shared_frames;
    so.shard = o.shard;
    so.archived = o.archived;
    so.replicated = o.replicated;
    so.keep_for_slots = o.mirror_pages >= 0 || o.replicated ? UINT64_MAX : logical_log::restart_of(o.dir);
    const bool opened = o.mirror_pages >= 0 ? m_store->open_mirror(o.dir, o.mirror_pages, o.shard, why)
                                            : m_store->open(so, io, why);
    m_opt.mirror_pages = -1;
    if (!opened)
    {
        m_store.reset();
        return false;
    }
    m_locks = std::make_unique<lock_manager>();
    txn_manager::options to;
    to.mirror = m_store->mirror();
    to.max_tx_bytes = o.max_tx_bytes;
    to.max_prepared = o.max_prepared;
    to.now_ms = [] { return static_cast<uint64_t>(socketley::wall::now_ms()); };
    m_txns = std::make_unique<txn_manager>(*m_store, *m_locks, to);
    m_catalog = std::make_unique<catalog>(*m_store);
    m_sequences = std::make_unique<block_allocator>(*m_store);
    // A mirror writes nothing and so has no slots: they are the owner's.
    if (!m_store->mirror() && !o.replicated)
        m_logical.open(o.dir);
    // A follower's catalog changes with the leader's commits, read again once each is published.
    m_store->on_foreign_catalog = [this] {
        later([this] {
            catalog_changed([this] {
                if (on_followed)
                    on_followed();
            });
        });
    };
    m_store->on_published = [this](const commit& c, uint64_t ts) { m_vectors.published(c, ts); };
    // A follower's prepared transactions are the leader's, with their locks, should it lead next.
    m_store->on_foreign_prepared = [this](std::string_view key, const std::optional<std::string>& row) {
        if (row)
            m_txns->recover_prepared(*row);
        else
            m_txns->forget_prepared(gid_of(key));
    };
    m_vectors.attach(*m_store, io, [this](std::function<void()> f) { later(std::move(f)); }, o.searches);
    m_read_queued = true;
    read_catalog();
    return true;
}

void db_engine::close(const std::function<void()>& answered)
{
    m_closing = true;
    // What it holds goes first: a session of its own still uses the transactions and the store.
    auto held = std::move(m_held);
    m_held.clear();
    held.clear();
    // Parked work holds snapshots and transactions, which it hands back to the store and the transactions as it goes.
    while (!m_waiting.empty() || !m_later.empty() || !m_after_read.empty())
    {
        auto parked = std::exchange(m_waiting, {});
        for (auto* v : {&m_later, &m_after_read})
            for (auto& f : std::exchange(*v, {}))
                parked.push_back(std::move(f));
    }
    m_plans.clear();
    m_plan_lru.clear();
    m_plan_text = 0;
    m_plan_cat = nullptr;
    m_prep_cur.reset();
    m_prep_snap = snapshot{};
    // A commit's answer releases its locks and its transaction's place: it runs while they are still here.
    if (m_store)
        m_store->fail_pending();
    if (answered)
        answered();
    m_txns.reset();
    m_sequences.reset();
    m_locks.reset();
    m_catalog.reset();
    m_view.reset();
    m_reading = snapshot{};
    m_vectors = vec::hnsw_registry{};
    if (m_store)
        m_store->close();
    m_store.reset();
    m_ready = false;
    m_prepared_read = false;
    m_closing = false;
}

bool db_engine::read_prepared()
{
    if (m_prepared_read)
        return true;
    if (!m_prep_cur)
    {
        m_prep_snap = m_store->latest();
        m_prep_cur = m_store->scan(m_prep_snap, catalog_tree, prepared_key({}), false);
    }
    for (;;)
    {
        std::string_view key;
        row_view row;
        const step st = m_prep_cur->next(key, row);
        if (st == step::wait)
        {
            m_prep_cur->when_ready([this] { later([this] { read_catalog(); }); });
            return false;
        }
        if (st != step::row || !is_prepared_key(key))
            break;
        m_txns->recover_prepared(row.bytes);
    }
    m_prep_cur.reset();
    m_prep_snap = snapshot{};
    m_prepared_read = true;
    return true;
}

void db_engine::when_ready(std::function<void()> f)
{
    if (m_ready)
        f();
    else
        m_waiting.push_back(std::move(f));
}

void db_engine::read_catalog()
{
    if (!m_store)
        return;
    if (!m_reading.valid())
    {
        m_reading = m_store->latest();
        m_reading_gen = m_store->taken_gen();
        m_reading_schema_gen = mirror() ? m_store->taken_schema_gen() : m_store->schema_gen();
    }
    std::shared_ptr<const catalog_view> v;
    const step st = m_catalog->view_at(m_reading, v, [this] {
        // The page came: the read goes on at the next loop turn, outside the store's completion.
        later([this] { read_catalog(); });
    });
    if (st == step::wait)
        return;
    m_reading = snapshot{};
    if (st == step::error && mirror())
    {
        // A catalog page the owner holds where this shard cannot read it, or one it is changing: read again soon.
        std::string state, message;
        m_store->failure(state, message);
        if (state == needs_owner_state)
        {
            m_reading = snapshot{};
            if (!after(10, [this] { read_catalog(); }))
                later([this] { read_catalog(); });
            return;
        }
    }
    if (st == step::error)
    {
        m_failure = "the catalog does not read: " +
                    (!m_store->broken().empty() ? m_store->broken() : m_catalog->error()) + " (the database's files are damaged)";
        // Whoever waits for this read goes on, and every statement from here on is refused with the failure.
        m_ready = false;
        m_read_queued = false;
        m_again = false;
        auto a = std::move(m_after_read);
        auto w = std::move(m_waiting);
        m_after_read.clear();
        m_waiting.clear();
        for (auto& f : a)
            f();
        for (auto& f : w)
            f();
        return;
    }
    if (!v->schema(public_namespace) && !m_initializing && !mirror())
    {
        // A new database: pg_catalog, public and information_schema written once.
        m_initializing = true;
        std::vector<catalog_change> ch;
        catalog::initial(ch);
        commit c;
        for (auto& x : ch)
            c.changes.push_back({catalog_tree, std::move(x.key), std::move(x.row)});
        std::vector<commit> v1;
        v1.push_back(std::move(c));
        m_store->commit(std::move(v1), [this](bool ok, std::vector<uint64_t>) {
            later([this, ok] {
                // On a node of a cluster only the leader writes it: the others read again until its commit is here.
                if (!ok && m_opt.replicated)
                {
                    m_initializing = false;
                    if (!after(200, [this] { read_catalog(); }))
                        later([this] { read_catalog(); });
                    return;
                }
                if (!ok)
                {
                    m_failure = "the new database's catalog could not be written";
                    // Whoever waits for the catalog goes on, to be refused with the failure.
                    auto w = std::move(m_waiting);
                    m_waiting.clear();
                    for (auto& f : w)
                        f();
                    return;
                }
                read_catalog();
            });
        });
        return;
    }
    if (!m_ready && !mirror() && !read_prepared())
        return;
    m_view = std::move(v);
    m_view_gen = m_reading_gen;
    m_view_schema_gen = m_reading_schema_gen;
    m_txns->set_view_gen(m_reading_schema_gen);
    const bool first = !m_ready;
    m_ready = true;
    if (first)
    {
        // Temporary schemas left by sessions of an earlier run keep their numbers until they are dropped.
        for (const auto& s : m_view->schemas())
            if (s.name.starts_with("pg_temp_"))
                m_temps = std::max<uint64_t>(m_temps, std::strtoull(s.name.c_str() + 8, nullptr, 10));
        auto w = std::move(m_waiting);
        m_waiting.clear();
        for (auto& f : w)
            f();
    }
    // A commit that changed the catalog while it was read: read once more, at a snapshot that holds it.
    if (m_again)
    {
        m_again = false;
        read_catalog();
        return;
    }
    auto a = std::move(m_after_read);
    m_after_read.clear();
    m_read_queued = false;
    for (auto& f : a)
        f();
    if (on_catalog)
        on_catalog();
}

void db_engine::write_catalog(std::vector<catalog_change> changes, std::function<void(db_error)> done)
{
    auto t = m_txns->begin(0, txn_options{});
    db_error e = t->statement_begin();
    for (const catalog_change& c : changes)
        if (e.sqlstate.empty())
            e = c.row ? t->put(catalog_tree, c.key, *c.row) : t->erase(catalog_tree, c.key);
    if (!e.sqlstate.empty())
    {
        t->rollback();
        return done(e);
    }
    t->commit([this, t, done = std::move(done)](db_error e, uint64_t) mutable {
        if (!e.sqlstate.empty() || t->rolled_back())
            return done(e.sqlstate.empty() ? db_error{"40001", "the catalog change did not commit"} : e);
        catalog_changed([done = std::move(done)] { done({}); });
    });
}

void db_engine::catalog_changed(std::function<void()> done)
{
    m_after_read.push_back(std::move(done));
    if (m_read_queued)
    {
        m_again = true;
        return;
    }
    m_read_queued = true;
    read_catalog();
}

void db_engine::tick()
{
    if (!m_store)
        return;
    m_store->tick();
    m_logical.tick();
    if (!m_told_broken && !m_store->broken().empty())
    {
        // Once: the store refuses every commit from here on, and the log says why.
        m_told_broken = true;
        LOG_ERROR(("sql: the database at " + m_opt.dir + " takes no more commits: " + m_store->broken()).c_str());
    }
    if (m_told_full != !m_store->read_only().empty())
    {
        m_told_full = !m_told_full;
        if (m_told_full)
            LOG_ERROR(("sql: the database at " + m_opt.dir + " is read-only until its disk has room: " +
                       m_store->read_only()).c_str());
        else
            LOG_INFO(("sql: the database at " + m_opt.dir + " takes commits again").c_str());
    }
    if (m_txns)
    {
        m_txns->tick();
        m_txns->enforce_bound();
    }
}

std::shared_ptr<void> db_engine::cached_plan(const std::string& key, const catalog_view* at)
{
    const auto it = m_plans.find(key);
    if (it == m_plans.end())
        return nullptr;
    if (it->second.at.get() != at)
    {
        m_plan_text -= key.size();
        m_plan_lru.erase(it->second.lru);
        m_plans.erase(it);
        return nullptr;
    }
    m_plan_lru.splice(m_plan_lru.begin(), m_plan_lru, it->second.lru);
    ++m_plan_hits;
    return it->second.plan;
}

void db_engine::cache_plan(std::string key, std::shared_ptr<const catalog_view> at, std::shared_ptr<void> p)
{
    // A text this long is a load's literal rows, run once.
    if (key.size() > plan_cache_max_text)
        return;
    // Plans of an older catalog are found by no later statement, and each holds its catalog.
    if (at.get() != m_plan_cat)
    {
        m_plans.clear();
        m_plan_lru.clear();
        m_plan_text = 0;
        m_plan_cat = at.get();
    }
    if (const auto it = m_plans.find(key); it != m_plans.end())
    {
        m_plan_text -= key.size();
        m_plan_lru.erase(it->second.lru);
        m_plans.erase(it);
    }
    while ((m_plans.size() >= plan_cache_entries || m_plan_text + key.size() > plan_cache_text_bytes) &&
           !m_plan_lru.empty())
    {
        m_plan_text -= m_plan_lru.back().size();
        m_plans.erase(m_plan_lru.back());
        m_plan_lru.pop_back();
    }
    m_plan_text += key.size();
    m_plan_lru.push_front(key);
    m_plans.emplace(std::move(key), cached{std::move(at), std::move(p), m_plan_lru.begin()});
}

void db_engine::count_tuples(const std::unordered_map<tree_id, txn::tup_counts>& tups, bool committed)
{
    ++(committed ? m_xact_commit : m_xact_rollback);
    for (const auto& [t, c] : tups)
    {
        auto& s = m_rel_stats.tables[t];
        s.n_tup_ins += c.ins;
        s.n_tup_upd += c.upd;
        s.n_tup_del += c.del;
        s.n_ins_since_vacuum += c.ins;   // an aborted insert's too, as Postgres counts it
        if (!committed)
        {
            // What it wrote is dead: its inserted rows and the new versions of the rows it updated.
            s.n_dead_tup += c.ins + c.upd;
            continue;
        }
        s.n_live_tup = s.n_live_tup + c.ins > c.del ? s.n_live_tup + c.ins - c.del : 0;
        s.n_dead_tup += c.upd + c.del;
        s.n_mod_since_analyze += c.ins + c.upd + c.del;
        m_changes[t] += c.ins + c.upd + c.del;
    }
}

void db_engine::analysis_done(oid table)
{
    const auto it = m_analyzing.find(table);
    if (it == m_analyzing.end())
        return;
    const auto now = std::chrono::steady_clock::now();
    m_analyze_after[table] = now + 9 * (now - it->second);
    m_analyzing.erase(it);
}

std::vector<oid> db_engine::due_analyses(std::chrono::steady_clock::time_point now)
{
    std::vector<oid> out;
    std::erase_if(m_analyze_after, [now](const auto& a) { return now >= a.second; });
    if (!m_view || m_changes.empty())
        return out;
    std::map<tree_id, const relation_desc*> by_tree;
    for (const auto& r : m_view->relations())
        if (r->k == relation_desc::kind::table && r->tree)
            by_tree[r->tree] = r.get();
    for (auto it = m_changes.begin(); it != m_changes.end();)
    {
        const auto r = by_tree.find(it->first);
        if (r == by_tree.end() || r->second->temporary)
        {
            it = m_changes.erase(it);
            continue;
        }
        const double rows = std::max(0.0, r->second->rows);
        if (static_cast<double>(it->second) > 50 + 0.1 * rows && !m_analyzing.contains(r->second->id) &&
            m_analyzing.size() < max_auto_analyses && !m_analyze_after.contains(r->second->id))
        {
            m_analyzing.emplace(r->second->id, std::chrono::steady_clock::now());
            out.push_back(r->second->id);
            ++m_auto_analyses;
            it = m_changes.erase(it);
        }
        else
            ++it;
    }
    return out;
}

void db_engine::run_later()
{
    // What runs may ask for more; that waits for the next turn.
    auto now = std::move(m_later);
    m_later.clear();
    for (auto& f : now)
        f();
}

}   // namespace socketley::sql::db
