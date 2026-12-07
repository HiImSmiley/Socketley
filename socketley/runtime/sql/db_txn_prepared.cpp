#include "db_twophase.h"

#include <algorithm>

#include "db_txn.h"

namespace socketley::sql::db
{

namespace
{

db_error err(std::string state, std::string message, std::string hint = {})
{
    db_error e{std::move(state), std::move(message)};
    e.hint = std::move(hint);
    return e;
}

}   // namespace

// ── txn_manager's part ──────────────────────────────────────────────────────

void txn_manager::prepare(std::shared_ptr<txn> t, std::string gid, std::string owner, int64_t at_us,
                          std::shared_ptr<void> extra, std::function<void(db_error)> done)
{
    // MarkAsPreparing's refusals: a gid in use, then no slot left; a participant's count against their own bound.
    const bool participant = is_participant(gid);
    const std::string shown = participant ? gid.substr(1) : gid;
    if (m_prepared.contains(gid))
    {
        t->rollback();
        return done(err("42710", "transaction identifier \"" + shown + "\" is already in use"));
    }
    const size_t taken = static_cast<size_t>(std::count_if(m_prepared.begin(), m_prepared.end(), [&](const auto& kv) {
        return is_participant(kv.first) == participant;
    }));
    if (participant ? taken >= participants_max : taken >= m_opt.max_prepared)
    {
        t->rollback();
        return done(participant ? err("53200", "too many prepared participant transactions")
                                : err("53200", "maximum number of prepared transactions reached",
                                      "Increase \"max_prepared_transactions\" (currently " +
                                          std::to_string(m_opt.max_prepared) + ")."));
    }
    // The gid is taken now, so a second PREPARE of it while this one's checks and record run finds it in use.
    prepared_xact& slot = m_prepared[gid];
    slot.gid = gid;
    slot.txid = t->id();
    slot.at_us = at_us;
    slot.owner = std::move(owner);
    slot.t = t;
    slot.extra = std::move(extra);
    t->prepare([this, t, gid, done = std::move(done)](db_error e) {
        auto it = m_prepared.find(gid);
        const bool ours = it != m_prepared.end() && it->second.t == t;
        if (e || !t->is_prepared() || !ours)
        {
            if (ours)
                m_prepared.erase(it);
            t->rollback();
            return done(std::move(e));
        }
        prepared_xact& x = it->second;
        x.c = std::move(*t->m_prepared);
        t->m_prepared.reset();
        x.schema = !x.c.statistics_only;
        x.holder = next_holder();
        m_locks.hand_over(t->m_session, x.holder);
        t->m_session = x.holder;
        prepared_record rec;
        for (const lock_manager::held_lock& l : m_locks.list())
            if (l.owner == x.holder && l.granted && !l.session)
                rec.locks.push_back({l.kind, l.tree, l.key, l.mode});
        // A row its spilled runs answered for is locked by key now, as the record will lock it after a restart.
        for (const change& ch : x.c.changes)
            if (ch.tree != catalog_tree && !m_locks.holds(x.holder, lock_kind::row, ch.tree, ch.key, 0))
            {
                lock_request r;
                r.owner = x.holder;
                r.kind = lock_kind::row;
                r.tree = ch.tree;
                r.key = ch.key;
                r.mode = static_cast<uint8_t>(row_mode::no_key_update);
                r.wait = lock_wait::nowait;
                if (m_locks.acquire(r, nullptr) == lock_status::granted)
                    rec.locks.push_back({lock_kind::row, ch.tree, ch.key, r.mode});
            }
        rec.gid = gid;
        rec.txid = x.txid;
        rec.at_us = x.at_us;
        rec.owner = x.owner;
        rec.schema = x.schema;
        rec.c = x.c;
        commit rc;
        rc.txid = x.txid;
        rc.statistics_only = true;
        rc.changes.push_back(change{catalog_tree, prepared_key(gid), encode_prepared(rec)});
        std::vector<commit> v;
        v.push_back(std::move(rc));
        m_store.commit(std::move(v), [this, t, gid, done](bool ok, std::vector<uint64_t>) {
            if (ok)
                return done({});
            if (auto it = m_prepared.find(gid); it != m_prepared.end() && it->second.t == t)
                m_prepared.erase(it);
            t->rollback();
            std::string state, message;
            if (m_store.commit_refusal(state, message))
                return done(err(state, message));
            done(err("53100", "could not write the commit: the disk is full; the database is read-only until there is space"));
        });
    });
}

void txn_manager::finish_prepared(std::string_view gid, bool commit_it,
                                  std::function<void(db_error, uint64_t, prepared_xact)> done)
{
    const auto it = m_prepared.find(gid);
    const std::string shown(is_participant(gid) ? gid.substr(1) : gid);
    if (it == m_prepared.end() || !it->second.holder)
        return done(err("42704", "prepared transaction with identifier \"" + shown + "\" does not exist"), 0, {});
    prepared_xact& x = it->second;
    if (x.finishing)
        return done(err("55000", "prepared transaction with identifier \"" + shown + "\" is busy",
                        "Wait for the COMMIT or ROLLBACK PREPARED that runs to end."), 0, {});
    x.finishing = true;
    std::vector<commit> v;
    if (commit_it && !(x.c.changes.empty() && x.c.created.empty() && x.c.dropped.empty()))
    {
        m_gone.insert(x.c.dropped.begin(), x.c.dropped.end());
        v.push_back(x.c);
    }
    commit del;
    del.txid = x.txid;
    del.statistics_only = true;
    del.changes.push_back(change{catalog_tree, prepared_key(gid), std::nullopt});
    v.push_back(std::move(del));
    const bool with_changes = v.size() == 2;
    m_store.commit(std::move(v), [this, g = std::string(gid), commit_it, with_changes, done](bool ok, std::vector<uint64_t> ts) {
        const auto it = m_prepared.find(g);
        if (it == m_prepared.end())
            return;
        if (!ok)
        {
            it->second.finishing = false;
            std::string state, message;
            if (m_store.commit_refusal(state, message))
                return done(err(state, message), 0, {});
            return done(err("53100", "could not write the commit: the disk is full; the database is read-only until there is space"), 0, {});
        }
        prepared_xact x = std::move(it->second);
        m_prepared.erase(it);
        const uint64_t when = commit_it && with_changes && !ts.empty() ? ts[0] : 0;
        if (x.t)
        {
            if (commit_it)
            {
                x.t->serial_end(true, when ? when : m_store.latest().at().commit_ts);
                x.t->m_state = txn::state::committed;
                x.t->m_commit_lsn = m_store.answer_lsn();
            }
            else
                x.t->rollback();
        }
        m_locks.release_transaction(x.holder);
        done({}, when, std::move(x));
    });
}

void txn_manager::forget_prepared(std::string_view gid)
{
    const auto it = m_prepared.find(gid);
    // One whose own COMMIT or ROLLBACK PREPARED is on its way here ends with it.
    if (it == m_prepared.end() || it->second.finishing)
        return;
    // Prepared here while this node led: its rows come with the other node's commit, not from this transaction.
    if (it->second.t)
        it->second.t->rollback();
    m_locks.release_transaction(it->second.holder);
    m_prepared.erase(it);
}

void txn_manager::recover_prepared(std::string_view record)
{
    prepared_record rec;
    if (!decode_prepared(record, rec) || m_prepared.contains(rec.gid))
        return;
    prepared_xact& x = m_prepared[rec.gid];
    x.gid = rec.gid;
    x.txid = rec.txid;
    x.at_us = rec.at_us;
    x.owner = std::move(rec.owner);
    x.schema = rec.schema;
    x.c = std::move(rec.c);
    x.holder = next_holder();
    m_next = std::max(m_next, rec.txid + 1);
    for (const prepared_lock& l : rec.locks)
    {
        lock_request r;
        r.owner = x.holder;
        r.kind = l.kind;
        r.tree = l.tree;
        r.key = l.key;
        r.mode = l.mode;
        r.wait = lock_wait::nowait;
        if (m_locks.acquire(r, nullptr) != lock_status::granted) {}
    }
}

}   // namespace socketley::sql::db
