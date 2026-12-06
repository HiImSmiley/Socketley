#include "db_ssi.h"

#include <algorithm>

namespace socketley::sql::db
{

namespace
{

db_error serialization_failure(const std::string& reason)
{
    db_error e("40001", "could not serialize access due to read/write dependencies among transactions",
               "Reason code: " + reason);
    e.hint = "The transaction might succeed if retried.";
    return e;
}

// Whether `x` is past the point where it can still be cancelled: about to commit, or committed.
bool at_commit(const ssi_txn& x)
{
    return x.ready || x.committed;
}

}   // namespace

ssi::member* ssi::begin(uint64_t snapshot_ts, bool read_only)
{
    auto x = std::make_unique<member>();
    x->id = m_next_id++;
    x->snapshot_ts = snapshot_ts;
    x->seen_seq = m_clock;
    x->read_only = read_only;
    member* p = x.get();
    m_all.emplace(p->id, std::move(x));
    return p;
}

bool ssi::has_read(const member& r, tree_id t, std::string_view key) const
{
    const auto tr = r.reads.find(t);
    if (tr == r.reads.end())
        return false;
    // The last range starting at or before the key.
    auto it = tr->second.upper_bound(key);
    if (it == tr->second.begin())
        return false;
    --it;
    return it->second.hi_end || key <= it->second.hi;
}

db_error ssi::read(member& r, tree_id t, std::string_view lo, std::string_view hi, bool hi_end)
{
    if (r.cancel)
        return serialization_failure("Canceled on identification as a pivot, during conflict out checking.");
    // The range joins those it touches, so a scan read row by row stays one entry.
    auto& ranges = r.reads[t];
    std::string nlo(lo), nhi(hi);
    bool nend = hi_end;
    auto it = ranges.upper_bound(lo);
    if (it != ranges.begin())
    {
        auto prev = std::prev(it);
        if (prev->second.hi_end || prev->second.hi >= lo)
            it = prev;
    }
    while (it != ranges.end() && (nend || it->first <= nhi))
    {
        if (it->first < nlo)
            nlo = it->first;
        if (it->second.hi_end)
            nend = true;
        else if (!nend && it->second.hi > nhi)
            nhi = it->second.hi;
        it = ranges.erase(it);
    }
    ranges.emplace(nlo, member::range{nend ? std::string() : nhi, nend});
    // A row in it that a concurrent transaction wrote, which this snapshot does not see: a conflict out to it.
    for (auto& [id, wp] : m_all)
    {
        member& w = *wp;
        if (&w == &r || w.cancel)
            continue;
        const auto wt = w.writes.find(t);
        if (wt == w.writes.end())
            continue;
        const auto k = wt->second.lower_bound(lo);
        if (k == wt->second.end() || (!hi_end && *k > hi))
            continue;
        // Committed before the snapshot: it sees the write.
        if (w.committed && w.commit_ts <= r.snapshot_ts)
            continue;
        if (r.out.count(&w))
            continue;
        // A writer whose own edge out went to one already forgotten, which committed first at a time no longer known.
        if (w.lost_out)
        {
            if (!at_commit(w))
            {
                w.cancel = true;
                continue;
            }
            return serialization_failure("Canceled on conflict out to old pivot.");
        }
        // A read-only transaction appears to run before a committed writer with no conflict out to an older one.
        if (r.read_only && w.committed && !w.lost_out &&
            (!w.out_to_done || r.seen_seq < w.first_out_seq))
            continue;
        if (db_error e = edge(r, w, r, "during conflict out checking"))
            return e;
    }
    return {};
}

db_error ssi::write(member& w, tree_id t, std::string_view key, bool record)
{
    if (w.cancel)
        return serialization_failure("Canceled on identification as a pivot, during conflict in checking.");
    if (record)
    {
        w.wrote = true;
        auto& keys = w.writes[t];
        if (keys.find(key) == keys.end())
            keys.emplace(key);
    }
    for (auto& [id, rp] : m_all)
    {
        member& r = *rp;
        if (&r == &w || r.cancel || w.in.count(&r))
            continue;
        // A reader that committed before this one's snapshot ran before it.
        if (r.committed && r.commit_ts <= w.snapshot_ts)
            continue;
        if (!has_read(r, t, key))
            continue;
        if (db_error e = edge(r, w, w, "during write"))
            return e;
    }
    return {};
}

db_error ssi::edge(member& reader, member& writer, member& me, const char* during)
{
    reader.out.insert(&writer);
    writer.in.insert(&reader);
    bool failure = false;
    // R -> W -> T2 with W committed and T2 committed before it.
    if (writer.committed && (writer.out_to_done || writer.lost_out))
        failure = true;
    // W a pivot whose conflict out went to a T2 that reached its commit first.
    if (!failure && writer.lost_out)
        failure = true;
    else if (!failure)
        for (const member* t2 : writer.out)
            if (at_commit(*t2) && (!reader.committed || t2->ready_seq <= reader.done_seq) &&
                (!writer.committed || t2->ready_seq <= writer.done_seq) &&
                (!reader.read_only || t2->ready_seq <= reader.seen_seq))
            {
                failure = true;
                break;
            }
    // T0 -> R -> W with W at its commit already.
    if (!failure && at_commit(writer) && !reader.read_only)
    {
        if (reader.lost_in)
            failure = true;
        else
            for (const member* t0 : reader.in)
                if (!t0->cancel && (!t0->committed || t0->done_seq >= writer.ready_seq) &&
                    (!t0->read_only || t0->seen_seq >= writer.ready_seq))
                {
                    failure = true;
                    break;
                }
    }
    if (!failure)
        return {};
    // The writer goes; one at its commit already cannot, so the reader goes in its place.
    if (&me == &writer)
        return serialization_failure(std::string("Canceled on identification as a pivot, ") + during + ".");
    if (at_commit(writer))
        return serialization_failure("Canceled on conflict out to pivot " + std::to_string(writer.id) + ", " + during +
                                     ".");
    writer.cancel = true;
    return {};
}

db_error ssi::precommit(member& x)
{
    if (x.cancel)
        return serialization_failure("Canceled on identification as a pivot, during commit attempt.");
    // A reader of ours (near) that has a reader of its own (far) not committed: near would be the pivot.
    for (member* near : x.in)
    {
        if (near->committed || near->cancel)
            continue;
        for (const member* far : near->in)
            if (far == &x || (!far->committed && !far->read_only && !far->cancel))
            {
                if (at_commit(*near))
                    return serialization_failure("Canceled on commit attempt with conflict in from prepared pivot.");
                near->cancel = true;
                break;
            }
    }
    x.ready_seq = ++m_clock;
    x.ready = true;
    return {};
}

void ssi::committed(member& x, uint64_t commit_ts)
{
    x.committed = true;
    x.done_seq = ++m_clock;
    x.commit_ts = commit_ts;
    // A commit that wrote nothing was read-only all along.
    if (!x.wrote)
        x.read_only = true;
    if (!x.read_only)
        for (const member* w : x.out)
            if (w->committed)
            {
                if (!x.out_to_done || w->ready_seq < x.first_out_seq)
                    x.first_out_seq = w->ready_seq;
                x.out_to_done = true;
            }
    // A conflict out to one freed already was to one committed before anything still running.
    if (!x.read_only && x.lost_out)
    {
        x.first_out_seq = 1;
        x.out_to_done = true;
    }
    // What it wrote no later reader can miss once it is committed and freed; its reads still count until then.
    for (const auto& a : settle(x, true))
        a();
}

uint64_t ssi::await_safe(std::function<void(bool)> done)
{
    waiter w;
    for (const auto& [id, x] : m_all)
        if (!x->committed && !x->read_only)
            w.pending.insert(x.get());
    if (w.pending.empty())
        return 0;
    w.id = m_next_wait++;
    w.seen_seq = m_clock;
    w.done = std::move(done);
    m_waiters.push_back(std::move(w));
    return m_waiters.back().id;
}

void ssi::cancel_wait(uint64_t id)
{
    std::erase_if(m_waiters, [&](const waiter& w) { return w.id == id; });
}

std::vector<std::function<void()>> ssi::settle(const member& x, bool commit)
{
    std::vector<std::function<void()>> answers;
    for (auto it = m_waiters.begin(); it != m_waiters.end();)
    {
        if (!it->pending.erase(&x))
        {
            ++it;
            continue;
        }
        // Unsafe: a writer that committed with an edge out to one committed before the waiting snapshot.
        if (commit && x.out_to_done && x.first_out_seq <= it->seen_seq)
            it->unsafe = true;
        if (!it->unsafe && !it->pending.empty())
        {
            ++it;
            continue;
        }
        answers.push_back([d = std::move(it->done), safe = !it->unsafe] { d(safe); });
        it = m_waiters.erase(it);
    }
    return answers;
}

void ssi::aborted(member& x)
{
    for (member* o : x.out)
        o->in.erase(&x);
    for (member* i : x.in)
        i->out.erase(&x);
    const auto answers = settle(x, false);
    m_all.erase(x.id);
    for (const auto& a : answers)
        a();
}

void ssi::forget(member& x)
{
    // Those it had edges with keep the fact that they had one, and how early the edge out committed.
    for (member* w : x.out)
    {
        w->in.erase(&x);
        w->lost_in = true;
    }
    for (member* r : x.in)
    {
        r->out.erase(&x);
        r->lost_out = true;
        if (!r->first_out_seq || x.ready_seq < r->first_out_seq)
            r->first_out_seq = x.ready_seq;
    }
    m_all.erase(x.id);
}

void ssi::release(uint64_t oldest_snapshot_ts)
{
    // A committed one every running transaction began after overlaps none of them.
    std::vector<member*> gone;
    for (auto& [id, x] : m_all)
        if (x->committed && x->commit_ts <= oldest_snapshot_ts)
            gone.push_back(x.get());
    for (member* x : gone)
        forget(*x);
}

}   // namespace socketley::sql::db
