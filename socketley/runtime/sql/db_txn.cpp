#include "db_txn.h"

#include <algorithm>

namespace socketley::sql::db
{

namespace
{

db_error err_of(std::string state, std::string message) { return db_error{std::move(state), std::move(message)}; }

bool lower_equals(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        const char c = a[i] >= 'A' && a[i] <= 'Z' ? static_cast<char>(a[i] | 0x20) : a[i];
        if (c != b[i])
            return false;
    }
    return true;
}

}   // namespace

bool isolation_of(std::string_view name, isolation& out, db_error& err)
{
    // Postgres takes the names with blanks or underscores between their words, in any case.
    std::string n;
    for (const char c : name)
        n += c == '_' || c == '-' ? ' ' : c;
    if (lower_equals(n, "read committed") || lower_equals(n, "read uncommitted") || lower_equals(n, "default"))
    {
        out = isolation::read_committed;
        return true;
    }
    if (lower_equals(n, "repeatable read"))
    {
        out = isolation::repeatable_read;
        return true;
    }
    if (lower_equals(n, "serializable"))
    {
        // Run as REPEATABLE READ, it would let write skew through that the client chose SERIALIZABLE to prevent.
        err = err_of("0A000", "SERIALIZABLE is not supported yet; use REPEATABLE READ or READ COMMITTED");
        return false;
    }
    err = err_of("22023", "invalid value for parameter \"transaction_isolation\": \"" + std::string(name) + "\"");
    return false;
}

// ── manager ─────────────────────────────────────────────────────────────────

txn_manager::txn_manager(store& s, lock_manager& l, options o) : m_store(s), m_locks(l), m_opt(std::move(o)) {}

std::shared_ptr<txn> txn_manager::begin(uint64_t session, const txn_options& o)
{
    auto t = std::make_shared<txn>(*this, m_next++, session, o);
    m_live[t->id()] = t.get();
    return t;
}

void txn_manager::tick()
{
    m_locks.expire(now());
    enforce_bound();
}

size_t txn_manager::snapshots_open() const
{
    size_t n = 0;
    for (const auto& [id, t] : m_live)
        n += t->m_snap.valid();
    return n;
}

void txn_manager::enforce_bound()
{
    while (m_store.retained_bytes() > m_store.retained_bound())
    {
        txn* oldest = nullptr;
        for (const auto& [id, t] : m_live)
            if (t->m_snap.valid() && (!oldest || t->m_snap.at().commit_ts < oldest->m_snap.at().commit_ts))
                oldest = t;
        if (!oldest)
            return;
        // A reader outside the transactions holding the oldest state as well: ending these would free nothing.
        const uint64_t ts = oldest->m_snap.at().commit_ts;
        size_t mine = 0;
        for (const auto& [id, t] : m_live)
            mine += t->m_snap.valid() && t->m_snap.at().commit_ts == ts;
        if (ts > m_store.oldest_snapshot_ts() || m_store.oldest_snapshot_pins() > mine)
            return;
        // A snapshot younger than min_snapshot_ms stays: ending the oldest at once under a fast writer would let
        // no statement longer than a few commits finish.
        if (now() - oldest->m_snap_ms < min_snapshot_ms)
            return;
        oldest->end_snapshot();
        ++m_ended;
    }
}

// ── cursor ──────────────────────────────────────────────────────────────────

step txn_cursor::next(std::string_view& key, std::string_view& row)
{
    if (m_gone && *m_gone)
        return step::error;
    for (;;)
    {
        if (!m_have && !m_store_end && m_store)
        {
            std::string_view k;
            row_view r;
            const step st = m_store->next(k, r);
            if (st == step::wait || st == step::error)
                return st;
            if (st == step::end)
                m_store_end = true;
            else
            {
                m_key.assign(k);
                m_row.assign(r.bytes);
                m_have = true;
            }
        }
        const bool own = m_reverse ? m_rev != m_own.crend() : m_fwd != m_own.cend();
        if (!own && !m_have)
            return step::end;
        if (!own)
        {
            m_have = false;
            key = m_key;
            row = m_row;
            return step::row;
        }
        // Read only while an own change is left: the end iterator is no entry, and crend() runs off the tree.
        const auto& entry = m_reverse ? *m_rev : *m_fwd;
        // Which comes first in the scan's direction: our own change, or the store's row.
        const bool own_first = !m_have || (m_reverse ? entry.first > m_key : entry.first < m_key);
        const bool same = m_have && entry.first == m_key;
        if (own_first || same)
        {
            if (same)
                m_have = false;
            if (m_reverse)
                ++m_rev;
            else
                ++m_fwd;
            if (!entry.second)
                continue;
            key = entry.first;
            row = *entry.second;
            return step::row;
        }
        m_have = false;
        key = m_key;
        row = m_row;
        return step::row;
    }
}

void txn_cursor::when_ready(std::function<void()> ready)
{
    if (m_store)
        m_store->when_ready(std::move(ready));
}

// ── transaction ─────────────────────────────────────────────────────────────

txn::txn(txn_manager& m, uint64_t id, uint64_t session, const txn_options& o)
    : m_mgr(m), m_id(id), m_session(session), m_opt(o)
{
    m_layers.emplace_back();
}

txn::~txn()
{
    if (m_state == state::active || m_state == state::aborted)
        rollback();
    set_bytes(0);
    m_mgr.m_live.erase(m_id);
}

db_error txn::fail(std::string sqlstate, std::string message)
{
    if (m_state == state::active)
    {
        m_state = state::aborted;
        abort_level();
    }
    return err_of(std::move(sqlstate), std::move(message));
}

// Postgres undoes the failed (sub)transaction at the error, not at ROLLBACK: its changes and locks go at once.
void txn::abort_level()
{
    statement_view(false);
    layer& top = m_layers.back();
    set_bytes(m_bytes - top.bytes);
    top.rows.clear();
    top.created.clear();
    top.dropped.clear();
    top.bytes = 0;
    if (depth() == 0)
    {
        drop_snapshot();
        m_mgr.m_locks.release_transaction(m_session);
    }
    else
        m_mgr.m_locks.release_from_level(m_session, depth());
}

db_error txn::usable()
{
    if (m_state == state::active)
        return {};
    if (m_unreported)
    {
        db_error e = std::move(m_unreported);
        m_unreported = {};
        return e;
    }
    if (m_state == state::aborted)
        return err_of("25P02", "current transaction is aborted, commands ignored until end of transaction block");
    return err_of("25000", "the transaction has ended");
}

db_error txn::writable()
{
    if (db_error e = usable())
        return e;
    if (m_opt.read_only && !m_writes_checked)
        return fail("25006", "cannot execute a write in a read-only transaction");
    if (m_mgr.mirror())
        return fail(std::string(needs_owner_state), "a write");
    return {};
}

void txn::take_snapshot()
{
    m_snap = m_mgr.m_store.latest();
    m_snap_ms = m_mgr.now();
    m_snap_gone = std::make_shared<bool>(false);
}

void txn::drop_snapshot()
{
    m_snap = snapshot();
    if (m_snap_gone)
        *m_snap_gone = true;
    m_snap_gone.reset();
}

db_error txn::statement_begin()
{
    if (db_error e = usable())
        return e;
    m_began = true;
    // A snapshot a writing transaction keeps for its whole length is taken where it can write.
    if (m_mgr.mirror() && m_opt.level != isolation::read_committed && !m_opt.read_only)
        return fail(std::string(needs_owner_state), "a writing transaction's snapshot");
    if (m_opt.level == isolation::read_committed || !m_snap.valid())
    {
        take_snapshot();
        if (m_mgr.mirror())
            m_snap_gen = m_mgr.m_store.taken_schema_gen();
    }
    // A DDL the owner committed between the statement's binding and its snapshot: its plan read another catalog.
    if (m_mgr.mirror() && m_snap_gen != m_mgr.m_view_gen)
        return m_opt.level == isolation::read_committed
                   ? fail(std::string(needs_owner_state), "a catalog changed meanwhile")
                   : fail("40001", "could not serialize access due to a concurrent change of the catalog");
    return {};
}

void txn::statement_end()
{
    statement_view(false);
    m_writes_checked = false;
    if (m_opt.level == isolation::read_committed)
        drop_snapshot();
}

const std::optional<std::string>* txn::own(tree_id t, std::string_view key) const
{
    for (auto l = m_layers.rbegin(); l != m_layers.rend(); ++l)
    {
        const auto tr = l->rows.find(t);
        if (tr == l->rows.end())
            continue;
        const auto k = tr->second.find(key);
        if (k != tr->second.end())
            return &k->second;
    }
    return nullptr;
}

bool txn::created_here(tree_id t) const
{
    for (const layer& l : m_layers)
        if (std::find(l.created.begin(), l.created.end(), t) != l.created.end())
            return true;
    return false;
}

bool txn::changed(tree_id t) const
{
    for (const layer& l : m_layers)
        if (l.rows.count(t))
            return true;
    return created_here(t);
}

bool txn::dropped(tree_id t) const
{
    for (const layer& l : m_layers)
        if (std::find(l.dropped.begin(), l.dropped.end(), t) != l.dropped.end())
            return true;
    return false;
}

step txn::get(tree_id t, std::string_view key, std::string& row, std::function<void()> ready, bool as_of_statement)
{
    if (db_error e = usable())
    {
        m_read_error = std::move(e);
        return step::error;
    }
    if (dropped(t))
        return step::end;
    const std::optional<std::optional<std::string>>* before = nullptr;
    if (as_of_statement && m_stmt_view)
        if (const auto tr = m_before.find(t); tr != m_before.end())
            if (const auto k = tr->second.find(key); k != tr->second.end())
                before = &k->second;
    if (before && *before)
    {
        if (!**before)
            return step::end;
        row = ***before;
        return step::row;
    }
    if (const auto* o = before ? nullptr : own(t, key))
    {
        if (!*o)
            return step::end;
        row = **o;
        return step::row;
    }
    if (!m_snap.valid())
        take_snapshot();
    row_view rv;
    const step st = m_mgr.m_store.get(m_snap, t, key, rv, std::move(ready));
    if (st == step::row)
        row.assign(rv.bytes);
    return st;
}

std::unique_ptr<txn_cursor> txn::scan(tree_id t, std::string_view from, bool reverse, std::string_view stop,
                                      bool as_of_statement)
{
    auto c = std::make_unique<txn_cursor>();
    c->m_reverse = reverse;
    if (!dropped(t))
    {
        // The own changes the scan can reach flattened, the newest layer winning: a probe copied them all, O(n) each.
        const bool none = !stop.empty() && !from.empty() && (reverse ? stop > from : stop <= from);
        const auto in_range = [&](const auto& rows) {
            auto it = reverse ? (stop.empty() ? rows.begin() : rows.lower_bound(stop)) : rows.lower_bound(from);
            const auto end = reverse ? (from.empty() ? rows.end() : rows.upper_bound(from))
                                     : (stop.empty() ? rows.end() : rows.lower_bound(stop));
            return std::make_pair(it, end);
        };
        for (const layer& l : m_layers)
        {
            const auto tr = l.rows.find(t);
            if (none || tr == l.rows.end())
                continue;
            for (auto [it, end] = in_range(tr->second); it != end; ++it)
                c->m_own[it->first] = it->second;
        }
        // The rows this statement changed, as they were before it: its own version then, or the snapshot's.
        if (const auto tr = as_of_statement && m_stmt_view && !none ? m_before.find(t) : m_before.end();
            tr != m_before.end())
            for (auto [it, end] = in_range(tr->second); it != end; ++it)
            {
                if (it->second)
                    c->m_own[it->first] = *it->second;
                else
                    c->m_own.erase(it->first);
            }
        // A snapshot ended from outside is not taken again: the scan says what ended it.
        if (m_fatal)
            c->m_gone = std::make_shared<const bool>(true);
        else
        {
            if (!m_snap.valid())
                take_snapshot();
            c->m_store = m_mgr.m_store.scan(m_snap, t, from, reverse);
            c->m_gone = m_snap_gone;
        }
    }
    const std::string f(from);
    if (!reverse)
        c->m_fwd = c->m_own.lower_bound(f);
    else
    {
        c->m_fwd = c->m_own.cend();
        c->m_rev = f.empty() ? c->m_own.crbegin() : std::make_reverse_iterator(c->m_own.upper_bound(f));
    }
    if (!reverse)
        c->m_rev = c->m_own.crend();
    return c;
}

uint64_t txn::deadline() const { return m_opt.lock_timeout_ms ? m_mgr.now() + m_opt.lock_timeout_ms : 0; }

lock_request txn::request(lock_kind kind, tree_id t, std::string_view key, uint8_t mode, lock_wait wait) const
{
    lock_request r;
    r.owner = m_session;
    r.kind = kind;
    r.tree = t;
    r.key = key;
    r.mode = mode;
    r.level = depth();
    r.wait = wait;
    r.deadline_ms = deadline();
    return r;
}

db_error txn::lock_error(lock_status st, bool row)
{
    switch (st)
    {
    case lock_status::busy:
        return fail("55P03", row ? "could not obtain lock on row in relation" : "could not obtain lock on relation");
    case lock_status::deadlock: return fail("40P01", "deadlock detected");
    case lock_status::timeout: return fail("55P03", "canceling statement due to lock timeout");
    case lock_status::canceled: return fail("57014", "canceling statement due to user request");
    default: return {};
    }
}

void txn::read_at(snapshot& s, tree_id t, std::string key, std::function<void(step, std::string)> done)
{
    // The snapshot ended while a page was on its way.
    if (!s.valid())
        return done(step::error, std::string());
    row_view rv;
    std::weak_ptr<txn> self = weak_from_this();
    snapshot* sp = &s;
    const step st = m_mgr.m_store.get(s, t, key, rv, [self, sp, t, key, done]() mutable {
        if (auto p = self.lock())
            p->read_at(*sp, t, std::move(key), std::move(done));
    });
    if (st == step::wait)
        return;
    done(st, st == step::row ? std::string(rv.bytes) : std::string());
}

void txn::lock_row(tree_id t, std::string_view key, row_mode mode, lock_wait wait, std::function<void(lock_outcome)> done)
{
    lock_outcome out;
    if (db_error e = usable())
    {
        out.k = lock_outcome::kind::error;
        out.err = std::move(e);
        return done(std::move(out));
    }
    if (m_mgr.mirror() && m_opt.read_only && mode >= row_mode::no_key_update)
    {
        out.k = lock_outcome::kind::error;
        out.err = fail("25006", "cannot execute SELECT FOR UPDATE in a read-only transaction");
        return done(std::move(out));
    }
    if (m_mgr.mirror())
    {
        out.k = lock_outcome::kind::error;
        out.err = fail(std::string(needs_owner_state), "a row lock");
        return done(std::move(out));
    }
    if (mode >= row_mode::no_key_update && m_opt.read_only && !m_writes_checked)
    {
        out.k = lock_outcome::kind::error;
        out.err = fail("25006", "cannot execute SELECT FOR UPDATE in a read-only transaction");
        return done(std::move(out));
    }
    // A row this transaction wrote is locked already, and its own version is the one to go on with.
    if (const auto* o = own(t, key))
    {
        out.k = *o ? lock_outcome::kind::ok : lock_outcome::kind::gone;
        if (*o)
            out.row = **o;
        return done(std::move(out));
    }
    std::weak_ptr<txn> self = weak_from_this();
    std::string k(key);
    auto shared = std::make_shared<std::function<void(lock_outcome)>>(std::move(done));
    const lock_status st = m_mgr.m_locks.acquire(
        request(lock_kind::row, t, k, static_cast<uint8_t>(mode), wait), [self, t, k, wait, shared](lock_status s) {
            if (auto p = self.lock())
                p->after_row_lock(t, k, wait, s, std::move(*shared));
        });
    if (st != lock_status::waiting)
        after_row_lock(t, std::move(k), wait, st, std::move(*shared));
}

void txn::after_row_lock(tree_id t, std::string key, lock_wait wait, lock_status st, std::function<void(lock_outcome)> done)
{
    lock_outcome out;
    if (st == lock_status::granted && m_state != state::active)
        st = lock_status::canceled;
    if (st != lock_status::granted)
    {
        if (st == lock_status::busy && wait == lock_wait::skip)
        {
            out.k = lock_outcome::kind::skipped;
            return done(std::move(out));
        }
        out.k = lock_outcome::kind::error;
        out.err = m_state == state::active ? lock_error(st, true) : usable();
        return done(std::move(out));
    }
    check_row(t, std::move(key), std::move(done));
}

// The first-updater check: the newest commit of the row against the snapshot.
void txn::check_row(tree_id t, std::string key, std::function<void(lock_outcome)> done)
{
    std::weak_ptr<txn> self = weak_from_this();
    uint64_t ts = 0;
    const step st = m_mgr.m_store.newest_ts(t, key, ts, [self, t, key, done]() mutable {
        if (auto p = self.lock())
            p->check_row(t, std::move(key), std::move(done));
    });
    if (st == step::wait)
        return;
    if (db_error e = usable())
    {
        lock_outcome out;
        out.k = lock_outcome::kind::error;
        out.err = std::move(e);
        return done(std::move(out));
    }
    if (!m_snap.valid())
        take_snapshot();
    // No committed row now (the store keeps no tombstones): a row the snapshot still has was deleted since.
    if (ts == 0)
    {
        read_at(m_snap, t, key, [self, done](step s, std::string) mutable {
            auto p = self.lock();
            if (!p)
                return;
            lock_outcome out;
            if (s == step::row && p->m_opt.level == isolation::repeatable_read)
            {
                out.k = lock_outcome::kind::error;
                out.err = p->fail("40001", "could not serialize access due to concurrent delete");
            }
            else
                out.k = lock_outcome::kind::gone;
            done(std::move(out));
        });
        return;
    }
    const bool newer = ts > m_snap.at().commit_ts;
    std::optional<std::string> in_flight;
    const bool pend = newer && pending_row(t, key, in_flight);
    if (pend)
    {
        lock_outcome out;
        if (m_opt.level == isolation::repeatable_read)
        {
            out.k = lock_outcome::kind::error;
            out.err = fail("40001", in_flight ? "could not serialize access due to concurrent update"
                                              : "could not serialize access due to concurrent delete");
        }
        else if (in_flight)
        {
            out.k = lock_outcome::kind::changed;
            out.row = std::move(*in_flight);
        }
        else
            out.k = lock_outcome::kind::gone;
        return done(std::move(out));
    }
    if (newer && m_opt.level == isolation::repeatable_read)
    {
        // Whether the newer commit changed or deleted it decides the message, as in Postgres.
        auto latest = std::make_shared<snapshot>(m_mgr.m_store.latest());
        read_at(*latest, t, key, [self, latest, done](step s, std::string) mutable {
            auto p = self.lock();
            if (!p)
                return;
            lock_outcome out;
            out.k = lock_outcome::kind::error;
            out.err = p->fail("40001", s == step::row ? "could not serialize access due to concurrent update"
                                                      : "could not serialize access due to concurrent delete");
            done(std::move(out));
        });
        return;
    }
    auto at = newer ? std::make_shared<snapshot>(m_mgr.m_store.latest()) : nullptr;
    snapshot& s = at ? *at : m_snap;
    read_at(s, t, key, [newer, at, done](step st2, std::string row) mutable {
        lock_outcome out;
        if (st2 == step::row)
        {
            out.k = newer ? lock_outcome::kind::changed : lock_outcome::kind::ok;
            out.row = std::move(row);
        }
        else
            out.k = lock_outcome::kind::gone;
        done(std::move(out));
    });
}

void txn::lock_table(tree_id t, table_mode mode, lock_wait wait, std::function<void(db_error)> done)
{
    if (db_error e = usable())
        return done(std::move(e));
    std::weak_ptr<txn> self = weak_from_this();
    auto shared = std::make_shared<std::function<void(db_error)>>(std::move(done));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::table, t, {}, static_cast<uint8_t>(mode), wait),
                                                 [self, shared](lock_status s) {
                                                     if (auto p = self.lock())
                                                     {
                                                         if (s == lock_status::granted && p->m_state != state::active)
                                                             s = lock_status::canceled;
                                                         (*shared)(s == lock_status::granted ? db_error{}
                                                                   : p->m_state == state::active ? p->lock_error(s, false)
                                                                                                 : p->usable());
                                                     }
                                                 });
    if (st != lock_status::waiting)
        (*shared)(st == lock_status::granted ? db_error{} : lock_error(st, false));
}

void txn::lock_advisory(uint32_t form, std::string_view key, advisory_mode mode, bool session, lock_wait wait,
                        std::function<void(db_error, bool)> done)
{
    if (db_error e = usable())
        return done(std::move(e), false);
    lock_request r = request(lock_kind::advisory, form, key, static_cast<uint8_t>(mode), wait);
    r.session = session;
    std::weak_ptr<txn> self = weak_from_this();
    auto shared = std::make_shared<std::function<void(db_error, bool)>>(std::move(done));
    const lock_status st = m_mgr.m_locks.acquire(r, [self, shared](lock_status s) {
        if (auto p = self.lock())
        {
            if (s == lock_status::granted && p->m_state != state::active)
                s = lock_status::canceled;
            (*shared)(s == lock_status::granted ? db_error{}
                      : p->m_state == state::active ? p->lock_error(s, false)
                                                    : p->usable(),
                      s == lock_status::granted);
        }
    });
    if (st == lock_status::busy)
        (*shared)({}, false);
    else if (st != lock_status::waiting)
        (*shared)(st == lock_status::granted ? db_error{} : lock_error(st, false), st == lock_status::granted);
}

void txn::insert(tree_id t, std::string key, std::string row, std::function<void(db_error)> done, bool probe,
                 bool fresh)
{
    if (db_error e = writable())
        return done(std::move(e));
    // A key no one else can have (a new row id) needs no lock and no look for a committed row, as Postgres takes no
    // lock on an inserted tuple.
    if (fresh)
        return done(write(t, key, std::move(row)));
    const auto duplicate = [](txn& x, bool soft) {
        return soft ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                    : x.fail("23505", "duplicate key value violates unique constraint");
    };
    if (const auto* o = own(t, key))
    {
        if (*o)
            return done(duplicate(*this, probe));
        return done(write(t, key, std::move(row)));
    }
    // A tree made by this transaction holds its own rows alone: no lock, nothing committed to look for (COPY into a
    // table created or truncated in the same transaction loads at the write set's pace).
    if (created_here(t))
        return done(write(t, key, std::move(row)));
    std::weak_ptr<txn> self = weak_from_this();
    auto finish = [self, t, key, row = std::move(row), done, probe, duplicate](lock_status st) mutable {
        auto p = self.lock();
        if (!p)
            return;
        if (st == lock_status::granted && p->m_state != state::active)
            st = lock_status::canceled;
        if (st != lock_status::granted)
            return done(p->m_state == state::active ? p->lock_error(st, true) : p->usable());
        // A committed row under the key, at the newest state, makes it a duplicate: a pending one first.
        std::optional<std::string> in_flight;
        if (p->pending_row(t, key, in_flight))
            return done(in_flight ? duplicate(*p, probe) : p->write(t, key, std::move(row)));
        auto latest = std::make_shared<snapshot>(p->m_mgr.m_store.latest());
        p->read_at(*latest, t, key, [self, latest, t, key, row = std::move(row), done, probe, duplicate](step s, std::string) mutable {
            auto q = self.lock();
            if (!q)
                return;
            if (s == step::row)
                return done(duplicate(*q, probe));
            done(q->write(t, key, std::move(row)));
        });
    };
    auto shared = std::make_shared<decltype(finish)>(std::move(finish));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::row, t, key, static_cast<uint8_t>(row_mode::update),
                                                         lock_wait::block),
                                                 [shared](lock_status s) { (*shared)(s); });
    if (st != lock_status::waiting)
        (*shared)(st);
}

void txn::check_unique(tree_id index, std::string prefix, std::function<void(db_error)> done, bool probe)
{
    if (db_error e = writable())
        return done(std::move(e));
    // An own entry under the prefix that is not deleted is a duplicate already.
    std::map<std::string, std::optional<std::string>> mine;
    for (const layer& l : m_layers)
    {
        const auto tr = l.rows.find(index);
        if (tr == l.rows.end())
            continue;
        for (auto it = tr->second.lower_bound(prefix); it != tr->second.end() && it->first.starts_with(prefix); ++it)
            mine[it->first] = it->second;
    }
    for (const auto& [k, v] : mine)
        if (v)
            return done(probe ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                              : fail("23505", "duplicate key value violates unique constraint"));
    if (created_here(index))
        return done({});
    std::weak_ptr<txn> self = weak_from_this();
    auto after = [self, index, prefix, done, probe](lock_status st) mutable {
        auto p = self.lock();
        if (!p)
            return;
        if (st == lock_status::granted && p->m_state != state::active)
            st = lock_status::canceled;
        if (st != lock_status::granted)
            return done(p->m_state == state::active ? p->lock_error(st, true) : p->usable());
        size_t live = 0;
        auto skip = p->pending_under(index, prefix, live);
        if (live)
            return done(probe ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                              : p->fail("23505", "duplicate key value violates unique constraint"));
        auto latest = std::make_shared<snapshot>(p->m_mgr.m_store.latest());
        std::shared_ptr<cursor> c = p->m_mgr.m_store.scan(*latest, index, prefix, false);
        p->unique_scan(c, latest, index, prefix, std::move(skip), std::move(done), probe);
    };
    auto shared = std::make_shared<decltype(after)>(std::move(after));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::row, index, prefix,
                                                         static_cast<uint8_t>(row_mode::update), lock_wait::block),
                                                 [shared](lock_status s) { (*shared)(s); });
    if (st != lock_status::waiting)
        (*shared)(st);
}

void txn::unique_scan(std::shared_ptr<cursor> c, std::shared_ptr<snapshot> s, tree_id index, std::string prefix,
                      std::shared_ptr<std::set<std::string, std::less<>>> skip, std::function<void(db_error)> done,
                      bool probe)
{
    for (;;)
    {
        std::string_view k;
        row_view r;
        const step st = c->next(k, r);
        // Asked for only once the scan waits: a store without a ring answers at once, inside the call.
        if (st == step::wait)
        {
            std::weak_ptr<txn> self = weak_from_this();
            c->when_ready([self, c, s, index, prefix, skip, done, probe]() mutable {
                if (auto p = self.lock())
                    p->unique_scan(c, s, index, std::move(prefix), std::move(skip), std::move(done), probe);
            });
            return;
        }
        if (st != step::row || !k.starts_with(prefix))
            return done({});
        // A committed entry this transaction deleted is no duplicate; a pending one was judged before.
        const auto* o = own(index, k);
        if ((o && !*o) || skip->count(k))
            continue;
        return done(probe ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                          : fail("23505", "duplicate key value violates unique constraint"));
    }
}

db_error txn::write(tree_id t, std::string_view key, std::optional<std::string> row)
{
    // What the write set holds in memory: the bytes, and for a new key its entry and the row lock taken with it
    // (measured: a COPY of 6M rows of 42 bytes held 500 bytes a row until its commit).
    constexpr uint64_t entry_cost = 448;
    const auto& top_rows = m_layers.back().rows;
    const auto in_top = top_rows.find(t);
    const bool fresh = in_top == top_rows.end() || in_top->second.find(key) == in_top->second.end();
    const uint64_t add = (fresh ? entry_cost + key.size() : 0) + (row ? row->size() : 0);
    // The bound holds for the open transactions together, so the worker's memory is bounded, not each one's.
    if (m_mgr.m_open_bytes + add > m_mgr.m_opt.max_tx_bytes)
        return fail("54000", "the open transactions' changes exceed --max-tx-bytes (" +
                                 std::to_string(m_mgr.m_opt.max_tx_bytes) + " bytes)");
    set_bytes(m_bytes + add);
    if (m_stmt_view)
        if (auto& b = m_before[t]; b.find(key) == b.end())
        {
            const auto* o = own(t, key);
            b.emplace(std::string(key), o ? std::optional<std::optional<std::string>>(*o) : std::nullopt);
        }
    layer& top = m_layers.back();
    top.bytes += add;
    auto& rows = top.rows[t];
    const auto it = rows.find(key);
    if (it != rows.end())
        it->second = std::move(row);
    else
        rows.emplace(std::string(key), std::move(row));
    return {};
}

db_error txn::put(tree_id t, std::string_view key, std::string row)
{
    if (db_error e = writable())
        return e;
    m_schema_written = m_schema_written || t == catalog_tree;
    return write(t, key, std::move(row));
}

db_error txn::erase(tree_id t, std::string_view key)
{
    if (db_error e = writable())
        return e;
    m_schema_written = m_schema_written || t == catalog_tree;
    return write(t, key, std::nullopt);
}

db_error txn::put_statistics(std::string_view key, std::optional<std::string> row)
{
    if (db_error e = writable())
        return e;
    return write(catalog_tree, key, std::move(row));
}

tree_id txn::create_tree()
{
    const tree_id t = m_mgr.m_store.new_tree();
    m_layers.back().created.push_back(t);
    return t;
}

db_error txn::drop_tree(tree_id t)
{
    if (db_error e = writable())
        return e;
    m_layers.back().dropped.push_back(t);
    return {};
}

db_error txn::savepoint(std::string name)
{
    if (db_error e = usable())
        return e;
    m_layers.push_back(layer{std::move(name), {}, {}, {}, 0, {}});
    return {};
}

db_error txn::release(std::string_view name)
{
    if (db_error e = usable())
        return e;
    size_t i = m_layers.size();
    while (--i > 0 && m_layers[i].name != name)
    {
    }
    if (i == 0)
        return fail("3B001", "savepoint \"" + std::string(name) + "\" does not exist");
    // What the released savepoints wrote now belongs to the layer below them.
    layer& below = m_layers[i - 1];
    for (size_t k = i; k < m_layers.size(); ++k)
    {
        for (auto& [t, rows] : m_layers[k].rows)
            for (auto& [key, row] : rows)
                below.rows[t][key] = std::move(row);
        below.created.insert(below.created.end(), m_layers[k].created.begin(), m_layers[k].created.end());
        below.dropped.insert(below.dropped.end(), m_layers[k].dropped.begin(), m_layers[k].dropped.end());
        below.bytes += m_layers[k].bytes;
        for (auto& c : m_layers[k].deferred)
            below.deferred.push_back(std::move(c));
    }
    m_layers.resize(i);
    m_mgr.m_locks.relevel(m_session, static_cast<uint32_t>(i), static_cast<uint32_t>(i - 1));
    return {};
}

db_error txn::rollback_to(std::string_view name)
{
    if (m_state != state::active && m_state != state::aborted)
        return usable();
    size_t i = m_layers.size();
    while (--i > 0 && m_layers[i].name != name)
    {
    }
    if (i == 0)
        return fail("3B001", "savepoint \"" + std::string(name) + "\" does not exist");
    if (m_fatal)
        return usable();
    for (size_t k = i; k < m_layers.size(); ++k)
        set_bytes(m_bytes - m_layers[k].bytes);
    statement_view(false);
    m_layers.resize(i + 1);
    m_layers[i].rows.clear();
    m_layers[i].created.clear();
    m_layers[i].dropped.clear();
    m_layers[i].deferred.clear();
    m_layers[i].bytes = 0;
    m_mgr.m_locks.release_from_level(m_session, static_cast<uint32_t>(i));
    m_state = state::active;
    m_unreported = {};
    return {};
}

void txn::defer(deferred_check check, std::string constraint, tree_id table)
{
    m_layers.back().deferred.push_back({std::move(constraint), table, std::move(check)});
}

bool txn::pending_on(tree_id table) const
{
    for (const layer& l : m_layers)
        for (const auto& p : l.deferred)
            if (p.table == table)
                return true;
    return false;
}

bool txn::deferred(std::string_view constraint, bool deferrable, bool initially_deferred) const
{
    if (!deferrable)
        return false;
    if (const auto it = m_named_deferred.find(constraint); it != m_named_deferred.end())
        return it->second;
    return m_all_deferred.value_or(initially_deferred);
}

void txn::set_constraints(std::vector<std::string> names, bool deferred, std::function<void(db_error)> done)
{
    if (names.empty())
    {
        m_all_deferred = deferred;
        m_named_deferred.clear();
    }
    else
        for (const std::string& n : names)
            m_named_deferred[n] = deferred;
    if (deferred)
        return done({});
    // Postgres' AfterTriggerSetState: the checks pending for constraints now IMMEDIATE run at once.
    std::vector<deferred_check> now;
    for (layer& l : m_layers)
    {
        auto keep = l.deferred.begin();
        for (auto it = l.deferred.begin(); it != l.deferred.end(); ++it)
        {
            if (names.empty() || std::find(names.begin(), names.end(), it->constraint) != names.end())
                now.push_back(std::move(it->check));
            else
                *keep++ = std::move(*it);
        }
        l.deferred.erase(keep, l.deferred.end());
    }
    std::weak_ptr<txn> self = weak_from_this();
    run_checks(std::move(now), [self, done = std::move(done)](db_error e) {
        auto p = self.lock();
        if (!p)
            return;
        if (!e)
            return done({});
        db_error f = p->fail(e.sqlstate, e.message);
        f.detail = std::move(e.detail);
        done(std::move(f));
    });
}

void txn::run_checks(std::vector<deferred_check> checks, std::function<void(db_error)> done)
{
    struct run
    {
        std::vector<deferred_check> checks;
        size_t at{0};
        db_error err;
        bool looping{false}, answered{false};
        std::function<void(db_error)> done;
    };
    auto r = std::make_shared<run>();
    r->checks = std::move(checks);
    r->done = std::move(done);
    // A check that answers at once is followed by the next in this loop, not a frame deeper: thousands overflowed the stack.
    auto drive = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_drive = drive;
    std::weak_ptr<txn> self = weak_from_this();
    *drive = [r, self, weak_drive] {
        auto keep = weak_drive.lock();
        for (;;)
        {
            if (r->answered)
            {
                r->answered = false;
                if (!self.lock())
                    return;
                if (r->err)
                    return r->done(std::move(r->err));
                ++r->at;
            }
            if (r->at == r->checks.size())
                return r->done({});
            r->looping = true;
            // The answer holds the run alive while the check waits.
            r->checks[r->at]([r, keep](db_error e) {
                r->err = std::move(e);
                r->answered = true;
                if (!r->looping)
                    (*keep)();
            });
            r->looping = false;
            if (!r->answered)
                return;
        }
    };
    (*drive)();
}

void txn::recheck_unique(tree_id index, std::string prefix, std::function<void(db_error)> done)
{
    if (db_error e = usable())
        return done(std::move(e));
    // The own entries under the prefix that stand, then the committed ones this transaction did not touch.
    std::map<std::string, std::optional<std::string>> mine;
    for (const layer& l : m_layers)
    {
        const auto tr = l.rows.find(index);
        if (tr == l.rows.end())
            continue;
        for (auto it = tr->second.lower_bound(prefix); it != tr->second.end() && it->first.starts_with(prefix); ++it)
            mine[it->first] = it->second;
    }
    size_t n = 0;
    for (const auto& [k, v] : mine)
        n += v.has_value();
    if (n > 1)
        return done(db_error{"23505", "duplicate key value violates unique constraint"});
    if (created_here(index))
        return done({});
    size_t live = 0;
    auto skip = pending_under(index, prefix, live);
    if (n + live > 1)
        return done(db_error{"23505", "duplicate key value violates unique constraint"});
    auto latest = std::make_shared<snapshot>(m_mgr.m_store.latest());
    std::shared_ptr<cursor> c = m_mgr.m_store.scan(*latest, index, prefix, false);
    recheck_scan(c, latest, index, std::move(prefix), n + live, std::move(skip), std::move(done));
}

void txn::recheck_scan(std::shared_ptr<cursor> c, std::shared_ptr<snapshot> s, tree_id index, std::string prefix,
                       size_t count, std::shared_ptr<std::set<std::string, std::less<>>> skip,
                       std::function<void(db_error)> done)
{
    for (;;)
    {
        std::string_view k;
        row_view r;
        const step st = c->next(k, r);
        if (st == step::wait)
        {
            std::weak_ptr<txn> self = weak_from_this();
            c->when_ready([self, c, s, index, prefix, count, skip, done]() mutable {
                if (auto p = self.lock())
                    p->recheck_scan(c, s, index, std::move(prefix), count, std::move(skip), std::move(done));
            });
            return;
        }
        if (st != step::row || !k.starts_with(prefix))
            return done({});
        // An entry this transaction wrote or deleted was counted with its own, a pending one before the scan.
        if (own(index, k) || skip->count(k))
            continue;
        if (++count > 1)
            return done(db_error{"23505", "duplicate key value violates unique constraint"});
    }
}

void txn::commit(std::function<void(db_error, uint64_t)> done)
{
    if (m_state == state::aborted)
    {
        rollback();
        return done({}, 0);
    }
    if (m_state != state::active)
        return done(usable(), 0);
    // The deferred checks first, each in turn; the first error rolls the transaction back.
    std::vector<deferred_check> checks;
    for (layer& l : m_layers)
        for (auto& c : l.deferred)
            checks.push_back(std::move(c.check));
    for (layer& l : m_layers)
        l.deferred.clear();
    if (checks.empty())
        return commit_now(std::move(done));
    std::weak_ptr<txn> self = weak_from_this();
    run_checks(std::move(checks), [self, done = std::move(done)](db_error e) {
        auto p = self.lock();
        if (!p)
            return;
        if (e)
        {
            p->rollback();
            return done(std::move(e), 0);
        }
        p->commit_now(std::move(done));
    });
}

void txn::commit_now(std::function<void(db_error, uint64_t)> done)
{
    if (m_state != state::active)
        return done(usable(), 0);
    db::commit c;
    c.txid = m_id;
    c.statistics_only = !m_schema_written;
    // The write set moved, not copied: a load of millions of rows holds each key and row once.
    decltype(layer::rows) flat = std::move(m_layers.front().rows);
    std::vector<tree_id> created, dropped_trees;
    for (layer& l : m_layers)
    {
        for (auto& [t, rows] : l.rows)
            for (auto& [k, v] : rows)
                flat[t][k] = std::move(v);
        created.insert(created.end(), l.created.begin(), l.created.end());
        dropped_trees.insert(dropped_trees.end(), l.dropped.begin(), l.dropped.end());
    }
    const auto in = [](const std::vector<tree_id>& v, tree_id t) { return std::find(v.begin(), v.end(), t) != v.end(); };
    for (const tree_id t : created)
        if (!in(dropped_trees, t))
            c.created.push_back(t);
    for (const tree_id t : dropped_trees)
        if (!in(created, t))
            c.dropped.push_back(t);
    size_t total = 0;
    for (const auto& [t, rows] : flat)
        total += rows.size();
    c.changes.reserve(total);
    for (auto& [t, rows] : flat)
    {
        if (in(dropped_trees, t))
            continue;
        while (!rows.empty())
        {
            auto node = rows.extract(rows.begin());
            c.changes.push_back(change{t, std::move(node.key()), std::move(node.mapped())});
        }
    }
    // A change of a tree an earlier commit dropped would reach the log and break the store; this commit fails alone.
    for (const change& x : c.changes)
        if (m_mgr.m_gone.count(x.tree))
        {
            rollback();
            return done(err_of("40001", "could not serialize access: a table this transaction changed has been dropped"), 0);
        }
    m_mgr.m_gone.insert(c.dropped.begin(), c.dropped.end());
    m_layers.clear();
    m_layers.emplace_back();
    set_bytes(0);
    drop_snapshot();
    lock_manager& locks = m_mgr.m_locks;
    const uint64_t session = m_session;
    if (c.changes.empty() && c.created.empty() && c.dropped.empty())
    {
        m_state = state::committed;
        locks.release_transaction(session);
        // What it read under a lock given up at the log is answered for once it is on the disk.
        if (m_depends_lsn)
            return m_mgr.m_store.when_durable(m_depends_lsn, [done](bool ok) {
                if (ok)
                    return done({}, 0);
                done(err_of("53100", "could not write the commit: the disk is full; the database is read-only until there is space"), 0);
            });
        return done({}, 0);
    }
    m_state = state::committing;
    std::weak_ptr<txn> self = weak_from_this();
    txn_manager& mgr = m_mgr;
    std::vector<db::commit> one;
    one.push_back(std::move(c));
    auto early = std::make_shared<bool>(false);
    m_mgr.m_store.commit(std::move(one), [self, &locks, &mgr, session, done, early](bool ok, std::vector<uint64_t> ts) {
        if (auto p = self.lock())
            p->m_state = ok ? state::committed : state::rolled_back;
        if (!*early)
            locks.release_transaction(session);
        if (ok)
            done({}, ts.empty() ? 0 : ts[0]);
        else
            done(err_of("53100", "could not write the commit: the disk is full; the database is read-only until there is space"), 0);
        mgr.enforce_bound();
    });
    // In the log now (early lock release): a waiter reads these rows as pending, and its own answer, coming after
    // this bundle in the log, waits for the disk as this one's does.  The answer here still waits for the disk.
    if (auto p = self.lock(); p && p->m_state == state::committing && m_mgr.m_store.pending_at_log())
    {
        *early = true;
        locks.release_transaction(session);
    }
}

bool txn::pending_row(tree_id t, std::string_view key, std::optional<std::string>& row)
{
    bool found = false;
    m_mgr.m_store.pending(t, key, true, [&](const store::pending_row& r) {
        row = *r.row;
        m_depends_lsn = std::max(m_depends_lsn, r.lsn);
        found = true;
        return false;
    });
    return found;
}

std::shared_ptr<std::set<std::string, std::less<>>> txn::pending_under(tree_id t, std::string_view prefix, size_t& live)
{
    auto keys = std::make_shared<std::set<std::string, std::less<>>>();
    m_mgr.m_store.pending(t, prefix, false, [&](const store::pending_row& r) {
        keys->emplace(r.key);
        m_depends_lsn = std::max(m_depends_lsn, r.lsn);
        // An entry this transaction wrote or deleted since is its own, counted with its own.
        if (r.row->has_value() && !own(t, r.key))
            ++live;
        return true;
    });
    return keys;
}

void txn::rollback()
{
    if (finished() || m_state == state::committing)
        return;
    m_layers.clear();
    m_layers.emplace_back();
    set_bytes(0);
    drop_snapshot();
    m_state = state::rolled_back;
    m_mgr.m_locks.cancel(m_session);
    m_mgr.m_locks.release_transaction(m_session);
}

void txn::end_snapshot()
{
    drop_snapshot();
    m_fatal = true;
    if (m_state == state::active)
        m_unreported = err_of("72000", "snapshot too old: the version store reached its bound");
    // A statement waiting for a lock hears it now; then, as at any error, the changes and locks go.
    m_mgr.m_locks.cancel(m_session);
    m_state = state::aborted;
    while (m_layers.size() > 1)
        m_layers.pop_back();
    m_layers[0] = layer{};
    set_bytes(0);
    m_mgr.m_locks.release_transaction(m_session);
}

}   // namespace socketley::sql::db
