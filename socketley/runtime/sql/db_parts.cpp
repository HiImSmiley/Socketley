// Partitions on other shards (plan sqldb_P61 P3): a session's participants there, the snapshot its statements take
// over all of them at one point, the commit prepared on each that wrote, and DDL replayed on the tables they hold.
#include "db_session.h"

#include <algorithm>

#include "db_ddl.h"
#include "db_shared.h"
#include "db_storage.h"
#include "../../shared/util/logging.h"

namespace socketley::sql::db
{

namespace
{

std::string ident(std::string_view s)
{
    std::string o = "\"";
    for (const char c : s)
    {
        if (c == '"')
            o += '"';
        o += c;
    }
    return o + '"';
}

std::string literal(std::string_view s)
{
    std::string o = "'";
    for (const char c : s)
    {
        if (c == '\'')
            o += '\'';
        o += c;
    }
    return o + '\'';
}

// How long a commit over several shards waits for the readers taking their snapshots, below the 30 s after which a
// participant in doubt is settled from the decision.
constexpr int part_quiet_ms = 5000;

const char* level_text(isolation l)
{
    switch (l)
    {
    case isolation::read_committed: return "READ COMMITTED";
    case isolation::repeatable_read: return "REPEATABLE READ";
    case isolation::serializable: return "SERIALIZABLE";
    }
    return "READ COMMITTED";
}

// Many calls to participants, `done` once with the first error after every one has answered.
struct fan_in
{
    size_t left{0};
    db_error first;
    std::function<void(db_error)> done;
    void one(const db_error& e)
    {
        if (!e.sqlstate.empty() && first.sqlstate.empty())
            first = e;
        if (--left == 0 && done)
            std::exchange(done, nullptr)(first);
    }
};

// A participant's answer as an error: one that ended its transaction quietly answers another tag than `want`.
db_error part_answer_error(db_error e, const routine_answer& a, const char* want)
{
    if (e.sqlstate.empty() && want && a.tag != want)
        e = {"40001", "a participant's transaction was rolled back before " + std::string(want)};
    return e;
}

// `sql` per slot run in session `key`'s participants, `done` with the first error once all have answered.
void part_all(cluster_host* cl, const std::string& database, uint64_t key, const std::string& user,
              std::vector<std::pair<uint32_t, std::string>> todo, std::function<void(db_error)> done,
              const char* want = nullptr)
{
    if (todo.empty())
        return done({});
    auto f = std::make_shared<fan_in>();
    f->left = todo.size();
    f->done = std::move(done);
    for (auto& [slot, sql] : todo)
        cl->part_run(database, slot, key, user, std::move(sql), {}, false,
                     [f, want](db_error e, routine_answer a) { f->one(part_answer_error(std::move(e), a, want)); });
}

// A table of the participant as `r` is: its columns by their names and types, its primary key and unique indexes.
std::string part_create(const relation_desc& r)
{
    const auto name_of = [&](int16_t attnum) -> std::string {
        for (const column_desc& c : r.columns)
            if (c.attnum == attnum)
                return ident(c.name);
        return {};
    };
    const index_desc* pk = r.primary();
    std::string sql = "CREATE TABLE " + part_table(r.id) + " (";
    bool first = true;
    for (const column_desc& c : r.columns)
    {
        if (c.dropped)
            continue;
        if (!first)
            sql += ", ";
        first = false;
        sql += ident(c.name) + " " + part_type(c.type);
    }
    if (pk)
    {
        sql += ", CONSTRAINT " + ident(pk->name) + " PRIMARY KEY (";
        for (size_t i = 0; i < pk->columns.size(); ++i)
            sql += (i ? ", " : "") + name_of(pk->columns[i]);
        sql += ")";
    }
    sql += ")";
    for (const index_desc& x : r.indexes)
        if (x.unique && !x.primary)
        {
            sql += "; CREATE UNIQUE INDEX " + ident(x.name) + " ON " + part_table(r.id) + " (";
            for (size_t i = 0; i < x.columns.size(); ++i)
                sql += (i ? ", " : "") +
                       (x.columns[i] ? name_of(x.columns[i]) : index_expression_text(i < x.exprs.size() ? x.exprs[i] : ""));
            sql += ")";
            if (x.nulls_not_distinct)
                sql += " NULLS NOT DISTINCT";
            if (x.where_sql)
                sql += " WHERE " + *x.where_sql;
        }
    return sql;
}

// What changed of table `b` (now `a`) that the participant's copy holds: columns, unique indexes, its rows' tree.
std::string part_alter(const relation_desc& b, const relation_desc& a, bool truncated)
{
    const std::string t = part_table(a.id);
    std::string sql;
    const auto add = [&](std::string s) {
        if (!sql.empty())
            sql += "; ";
        sql += std::move(s);
    };
    if (truncated)
        add("TRUNCATE " + t);
    for (const column_desc& c : a.columns)
    {
        const column_desc* o = nullptr;
        for (const column_desc& x : b.columns)
            if (x.attnum == c.attnum)
                o = &x;
        if (!o)
        {
            if (c.dropped)
                continue;
            const std::string q = ident(c.name), ty = part_type(c.type);
            // A stored generated column is a plain one there, which this shard computes for new rows; the rows there
            // compute it once, from the same columns by the same names.
            if (c.generated_sql)
            {
                add("ALTER TABLE " + t + " ADD COLUMN " + q + " " + ty);
                add("UPDATE " + t + " SET " + q + " = (" + *c.generated_sql + ")");
                continue;
            }
            // The rows there read the default the new column had when it came, as they do here.
            std::string def;
            if (c.missing_text)
                def = literal(*c.missing_text) + "::" + ty;
            else if (c.default_sql)
                def = "(" + *c.default_sql + ")";
            add("ALTER TABLE " + t + " ADD COLUMN " + q + " " + ty + (def.empty() ? "" : " DEFAULT " + def));
            if (!def.empty())
                add("ALTER TABLE " + t + " ALTER COLUMN " + q + " DROP DEFAULT");
            continue;
        }
        if (o->dropped)
            continue;
        if (c.dropped)
        {
            add("ALTER TABLE " + t + " DROP COLUMN " + ident(o->name));
            continue;
        }
        if (o->name != c.name)
            add("ALTER TABLE " + t + " RENAME COLUMN " + ident(o->name) + " TO " + ident(c.name));
        if (const std::string ty = part_type(c.type); ty != part_type(o->type))
            add("ALTER TABLE " + t + " ALTER COLUMN " + ident(c.name) + " TYPE " + ty + " USING " + ident(c.name) +
                "::" + ty);
    }
    const auto find = [](const relation_desc& r, oid id) -> const index_desc* {
        for (const index_desc& x : r.indexes)
            if (x.id == id)
                return &x;
        return nullptr;
    };
    for (const index_desc& x : b.indexes)
        if (x.unique && !find(a, x.id))
            add(x.primary ? "ALTER TABLE " + t + " DROP CONSTRAINT " + ident(x.name) : "DROP INDEX " + ident(x.name));
    for (const index_desc& x : a.indexes)
    {
        if (!x.unique)
            continue;
        const index_desc* o = find(b, x.id);
        if (o && o->name != x.name)
            add("ALTER INDEX " + ident(o->name) + " RENAME TO " + ident(x.name));
        if (o)
            continue;
        relation_desc one = a;
        one.indexes = {x};
        if (x.primary)
        {
            std::string cols;
            for (const int16_t n : x.columns)
                for (const column_desc& c : a.columns)
                    if (c.attnum == n)
                        cols += (cols.empty() ? "" : ", ") + ident(c.name);
            add("ALTER TABLE " + t + " ADD CONSTRAINT " + ident(x.name) + " PRIMARY KEY (" + cols + ")");
        }
        else
        {
            // The index alone, as part_create writes it after its table.
            one.indexes.front().primary = false;
            std::string c = part_create(one);
            add(c.substr(c.find("; ") + 2));
        }
    }
    return sql;
}

}   // namespace

void db_session::part_call(uint32_t slot, std::string sql, std::string copy, bool write,
                           std::function<void(db_error, routine_answer)> done)
{
    part_send(slot, std::move(sql), std::move(copy), write, false, std::move(done));
}

void db_session::part_send(uint32_t slot, std::string sql, std::string copy, bool write, bool fresh,
                           std::function<void(db_error, routine_answer)> done)
{
    if (!m_cluster || !m_txn)
        return done({"0A000", "a partition on another shard is reached from a transaction of the runtime"}, {});
    if (!m_part_key)
        m_part_key = m_cluster->part_key();
    auto u = std::find_if(m_parts.begin(), m_parts.end(), [&](const part_use& p) { return p.slot == slot; });
    if (u == m_parts.end())
    {
        // Its transaction begins with the first statement it is sent, at this one's level, with its savepoints.
        const txn_options& o = m_txn->options();
        std::string head = std::string("BEGIN ISOLATION LEVEL ") + level_text(o.level) + (o.read_only ? " READ ONLY" : "");
        // A wait for a lock there may close a cycle no shard sees whole: it ends after deadlock_timeout, as one.
        head += "; SET LOCAL lock_timeout = " + std::to_string(o.lock_timeout_ms ? o.lock_timeout_ms : 1000);
        for (const savepoint_mark& m : m_savepoints)
            head += "; SAVEPOINT " + ident(m.name);
        m_parts.push_back({slot, false});
        u = m_parts.end() - 1;
        if (!copy.empty())
        {
            // COPY's data goes with a statement of its own.
            m_cluster->part_run(m_database, slot, m_part_key, m_user, std::move(head), {}, false,
                                [](db_error, routine_answer) {});
        }
        else
            sql = head + "; " + sql;
    }
    u->wrote |= write;
    if (!m_txn->options().lock_timeout_ms)
        done = [done = std::move(done)](db_error e, routine_answer a) {
            if (e.sqlstate == "55P03")
            {
                e = {"40P01", "deadlock detected"};
                e.detail = "A lock on another shard was waited for longer than deadlock_timeout.";
            }
            done(std::move(e), std::move(a));
        };
    m_cluster->part_run(m_database, slot, m_part_key, m_user, std::move(sql), std::move(copy), fresh, std::move(done));
}

bool db_session::part_pending()
{
    if (m_part_snapped || m_part_held || !m_cluster || m_cluster->part_slots() <= 1 || !m_txn ||
        m_txn->options().level == isolation::read_committed || m_txn->snapshot_ts())
        return false;
    const auto cat = catalog_for_statement();
    for (const auto& r : cat->relations())
        if (r->place)
            return true;
    return false;
}

void db_session::part_statement(std::span<const uint32_t> slots, std::function<void(db_error)> go)
{
    if (!m_txn || !m_cluster)
        return go({});
    std::vector<uint32_t> want;
    if (m_txn->options().level != isolation::read_committed)
    {
        // The transaction's one snapshot: every participant's with its own, at its first statement.
        if (m_part_snapped || m_txn->snapshot_ts())
            return go({});
        m_part_snapped = true;
        const uint32_t n = m_cluster->part_slots(), home = m_cluster->home_slot(m_database);
        const auto cat = catalog_for_statement();
        std::vector<bool> used(n, false);
        for (const auto& r : cat->relations())
            if (r->place && r->place - 1 < n)
                used[r->place - 1] = true;
        for (uint32_t s = 0; s < n; ++s)
            if (used[s] && s != home)
                want.push_back(s);
    }
    else
        want.assign(slots.begin(), slots.end());
    part_hold(std::move(want), std::move(go), 0);
}

void db_session::part_hold(std::vector<uint32_t> want, std::function<void(db_error)> go, int tries)
{
    // On a node that does not lead the database (an owner or a mirror shard alike) the leader's commits over several
    // shards are held there, and this node's copy is brought up to that hold; the participants answer from their
    // leaders.
    if (tries == 0 && m_cluster)
    {
        std::weak_ptr<bool> alive = m_alive;
        return m_cluster->part_hold_leader(m_database, [this, alive, want = std::move(want), go = std::move(go)](
                                                           db_error e, std::function<void()> release) mutable {
            if (alive.expired() || !e.sqlstate.empty())
            {
                if (release)
                    release();
                if (!alive.expired())
                    go(std::move(e));
                return;
            }
            if (!release)
                return part_hold(std::move(want), std::move(go), 1);
            part_hold(std::move(want), [go = std::move(go), release = std::move(release)](db_error e) mutable {
                go(std::move(e));
                release();
            }, 1);
        });
    }
    const disk_store* st = m_engine.store_if();
    shared_pages* sh = st ? st->shared() : nullptr;
    if (sh && !sh->part_read_begin())
    {
        // A commit over several shards is between its first participant's commit and its last: its end is awaited.
        std::weak_ptr<bool> alive = m_alive;
        if (tries < 60000 && m_engine.after(1, [this, alive, want = std::move(want), go, tries]() mutable {
                if (!alive.expired())
                    part_hold(std::move(want), std::move(go), tries + 1);
            }))
            return;
        return go({"57014", "a commit over several shards did not end"});
    }
    if (want.empty())
    {
        go({});
        if (sh)
            sh->part_read_done();
        return;
    }
    auto f = std::make_shared<fan_in>();
    f->left = want.size();
    std::weak_ptr<bool> alive = m_alive;
    f->done = [this, alive, sh, go = std::move(go)](db_error e) mutable {
        // Their snapshots and then this statement's own, before the next commit over several shards may go on.
        if (!alive.expired())
            go(std::move(e));
        if (sh)
            sh->part_read_done();
    };
    for (const uint32_t s : want)
        part_send(s, "SELECT 1", {}, false, true, [f](db_error e, routine_answer) { f->one(e); });
}

void db_session::part_forward(const std::string& sql)
{
    for (const part_use& u : m_parts)
        m_cluster->part_run(m_database, u.slot, m_part_key, m_user, sql, {}, false, [](db_error, routine_answer) {});
}

void db_session::part_savepoint(const char* verb, std::string_view name)
{
    if (!m_parts.empty())
        part_forward(std::string(verb) + " " + ident(name));
}

void db_session::part_abort()
{
    if (m_parts.empty())
        return;
    part_forward("ROLLBACK");
    m_parts.clear();
    m_part_snapped = false;
}

void db_session::part_commit(std::shared_ptr<txn> t, std::function<void(db_error, uint64_t)> answer)
{
    m_part_snapped = false;
    if (m_parts.empty())
        return t->commit(std::move(answer));
    if (t->aborted() || m_failed)
    {
        part_abort();
        return t->commit(std::move(answer));
    }
    std::vector<uint32_t> writers;
    std::vector<std::pair<uint32_t, std::string>> readers;
    for (const part_use& u : m_parts)
        if (u.wrote)
            writers.push_back(u.slot);
        else
            readers.emplace_back(u.slot, "COMMIT");
    m_parts.clear();
    cluster_host* cl = m_cluster;
    const std::string db = m_database, user = m_user;
    const uint64_t key = m_part_key;
    // Who only read ends its transaction; the answers come in the order sent, before the next statement's.
    part_all(cl, db, key, user, std::move(readers), [](db_error) {});
    if (writers.empty())
        return t->commit(std::move(answer));
    if (writers.size() == 1 && !t->wrote())
    {
        // One shard wrote: its commit is the transaction's, and this one's, which wrote nothing, follows it.
        return cl->part_run(db, writers.front(), key, user, "COMMIT", {}, false,
                            [t, answer = std::move(answer)](db_error e, routine_answer a) mutable {
                                e = part_answer_error(std::move(e), a, "COMMIT");
                                if (!e.sqlstate.empty())
                                {
                                    t->rollback();
                                    return answer(e, 0);
                                }
                                t->commit(std::move(answer));
                            });
    }
    // The key and the count start again with the process; the start in the gid keeps it apart from those before.
    const std::string gid = "skl_" + std::to_string(key) + "_" + std::to_string(cl->part_boot()) + "_" +
                            std::to_string(++m_part_txns);
    const auto gid_of = [gid](uint32_t slot) { return gid + "_" + std::to_string(slot); };
    std::vector<std::pair<uint32_t, std::string>> prepare;
    for (const uint32_t s : writers)
        prepare.emplace_back(s, "PREPARE TRANSACTION " + literal(gid_of(s)));
    shared_pages* sh = m_engine.store_if() ? m_engine.store_if()->shared() : nullptr;
    db_engine* eng = &m_engine;
    // socketley.debug_part_commit: where this commit stops for a kill to find (db_session's check of the value).
    const std::string stop_at = setting("socketley.debug_part_commit");
    const bool hold = stop_at == "hold", partial = stop_at == "partial";
    if (stop_at == "prepare")
    {
        LOG_INFO(("sql: socketley.debug_part_commit holds " + gid + " prepare").c_str());
        return;
    }
    const bool prepared_only = stop_at == "prepared";
    part_all(cl, db, key, user, std::move(prepare),
             [t, cl, db, user, key, writers, gid, gid_of, sh, eng, hold, partial, prepared_only,
              answer = std::move(answer)](db_error e) mutable {
        if (prepared_only && e.sqlstate.empty())
        {
            LOG_INFO(("sql: socketley.debug_part_commit holds " + gid + " prepared").c_str());
            return;
        }
        const auto finish = [cl, db, user, key, writers, gid_of](const char* how, std::function<void(db_error)> then) {
            std::vector<std::pair<uint32_t, std::string>> todo;
            for (const uint32_t s : writers)
                todo.emplace_back(s, std::string(how) + " PREPARED " + literal(gid_of(s)));
            part_all(cl, db, key, user, std::move(todo), std::move(then));
        };
        if (!e.sqlstate.empty())
        {
            // A participant that could not prepare rolled its own back; the others' prepared ones go too.
            finish("ROLLBACK", [](db_error) {});
            t->rollback();
            return answer(e, 0);
        }
        // From here until the last participant has committed, no statement over several shards takes its snapshots.
        if (sh)
            sh->part_commit_begin();
        auto wait = std::make_shared<std::function<void(int)>>();
        std::weak_ptr<std::function<void(int)>> weak_wait = wait;
        *wait = [t, sh, eng, weak_wait, finish, gid, writers, hold, partial, cl, db, user, key, gid_of,
                 answer = std::move(answer)](int tries) mutable {
            if (sh && !sh->part_quiet())
            {
                if (auto w = weak_wait.lock(); w && tries < part_quiet_ms && eng->after(1, [w, tries] { (*w)(tries + 1); }))
                    return;
                // Readers that never let go: the commit gives way, well before a participant in doubt is settled.
                finish("ROLLBACK", [](db_error) {});
                t->rollback();
                sh->part_commit_done();
                return answer({"40001", "could not serialize access due to readers over several shards"}, 0);
            }
            // The outcome is this commit's, with its participants' slots: one in doubt after a restart reads it here.
            const std::string decided = part_decision_key(gid);
            std::string slots;
            for (const uint32_t s : writers)
                slots += (slots.empty() ? "" : ",") + std::to_string(s);
            auto erased = std::exchange(eng->part_decided(), {});
            db_error pe = t->put(catalog_tree, decided, std::move(slots));
            for (const std::string& k : erased)
                if (pe.sqlstate.empty())
                    pe = t->erase(catalog_tree, k);
            if (!pe.sqlstate.empty())
            {
                eng->part_decided() = std::move(erased);
                finish("ROLLBACK", [](db_error) {});
                t->rollback();
                if (sh)
                    sh->part_commit_done();
                return answer(pe, 0);
            }
            t->commit([t, sh, eng, finish, gid, decided, erased, hold, partial, cl, db, user, key, writers, gid_of,
                       answer](db_error e, uint64_t ts) mutable {
                const bool ok = e.sqlstate.empty() && !t->rolled_back();
                if (ok && hold)
                {
                    LOG_INFO(("sql: socketley.debug_part_commit holds " + gid + " after its decision").c_str());
                    return;
                }
                if (ok && partial)
                {
                    part_all(cl, db, key, user, {{writers.front(), "COMMIT PREPARED " + literal(gid_of(writers.front()))}},
                             [gid](db_error) {
                                 LOG_INFO(("sql: socketley.debug_part_commit holds " + gid + " partial").c_str());
                             });
                    return;
                }
                if (!ok && eng->closing())
                {
                    // The decision may be on the disk all the same: the participants stay in doubt and settle from it.
                    if (sh)
                        sh->part_commit_done();
                    return answer({"57P01", "terminating connection due to administrator command",
                                   "the commit over several shards is decided when the database starts again"}, 0);
                }
                if (!ok)
                    eng->part_decided().insert(eng->part_decided().end(), erased.begin(), erased.end());
                finish(ok ? "COMMIT" : "ROLLBACK", [sh, eng, decided, e, ts, ok, answer](db_error pe) mutable {
                    if (ok && !pe.sqlstate.empty())
                        LOG_WARN(("sql: a participant did not commit its prepared part: " + pe.message).c_str());
                    // Kept while a participant may still ask for it.
                    if (ok && pe.sqlstate.empty())
                        eng->part_decided().push_back(decided);
                    if (sh)
                        sh->part_commit_done();
                    answer(e, ts);
                });
            });
        };
        auto keep = wait;
        eng->after(0, [keep] { (*keep)(0); });
    }, "PREPARE TRANSACTION");
}

void db_session::part_ddl(const catalog_view& before, const catalog_view& after, std::span<const tree_id> truncated,
                          std::function<void(db_error)> done)
{
    std::vector<std::pair<uint32_t, std::string>> todo;
    const auto put = [&](uint32_t slot, std::string sql) {
        if (sql.empty())
            return;
        for (auto& [s, text] : todo)
            if (s == slot)
            {
                text += "; " + sql;
                return;
            }
        todo.emplace_back(slot, std::move(sql));
    };
    for (const auto& ap : after.relations())
    {
        const relation_desc& a = *ap;
        if (!a.place)
            continue;
        const relation_desc* b = before.relation(a.id);
        if (!b || b->place != a.place)
        {
            put(a.place - 1, part_create(a));
            continue;
        }
        const bool trunc = std::find(truncated.begin(), truncated.end(), a.tree) != truncated.end();
        put(a.place - 1, part_alter(*b, a, trunc));
    }
    for (const auto& bp : before.relations())
        if (bp->place && !after.relation(bp->id))
            put(bp->place - 1, "DROP TABLE " + part_table(bp->id));
    if (todo.empty())
        return done({});
    auto f = std::make_shared<fan_in>();
    f->left = todo.size();
    f->done = std::move(done);
    for (auto& [slot, sql] : todo)
        part_send(slot, std::move(sql), {}, true, false, [f](db_error e, routine_answer) { f->one(e); });
}

}   // namespace socketley::sql::db
