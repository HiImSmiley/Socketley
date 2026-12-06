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

// Whether `x` has reached its commit (Postgres' SxactIsPrepared, which a committed one is as well).
bool prepared(const ssi_xact& x)
{
    return x.prepared || x.committed;
}

}   // namespace

ssi::sxact* ssi::begin(uint64_t snapshot_ts, bool read_only)
{
    auto x = std::make_unique<sxact>();
    x->id = m_next_id++;
    x->snapshot_ts = snapshot_ts;
    x->last_commit_before_snapshot = m_seq;
    x->read_only = read_only;
    sxact* p = x.get();
    m_all.emplace(p->id, std::move(x));
    return p;
}

bool ssi::overlaps_read(const sxact& r, tree_id t, std::string_view key) const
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

db_error ssi::read(sxact& r, tree_id t, std::string_view lo, std::string_view hi, bool hi_end)
{
    if (r.doomed)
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
    ranges.emplace(nlo, sxact::range{nend ? std::string() : nhi, nend});
    // A row in it that a concurrent transaction wrote, which this snapshot does not see: a conflict out to it.
    for (auto& [id, wp] : m_all)
    {
        sxact& w = *wp;
        if (&w == &r || w.doomed)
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
        // CheckForSerializableConflictOut: a writer whose own conflict out went to one already freed, which
        // committed first at a time this one cannot place.
        if (w.summary_out)
        {
            if (!prepared(w))
            {
                w.doomed = true;
                continue;
            }
            return serialization_failure("Canceled on conflict out to old pivot.");
        }
        // A read-only transaction appears to run before a committed writer with no conflict out to an older one.
        if (r.read_only && w.committed && !w.summary_out &&
            (!w.conflict_out || r.last_commit_before_snapshot < w.earliest_out_conflict_commit))
            continue;
        if (db_error e = flag(r, w, r, "during conflict out checking"))
            return e;
    }
    return {};
}

db_error ssi::write(sxact& w, tree_id t, std::string_view key, bool record)
{
    if (w.doomed)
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
        sxact& r = *rp;
        if (&r == &w || r.doomed || w.in.count(&r))
            continue;
        // A reader that committed before this one's snapshot ran before it.
        if (r.committed && r.commit_ts <= w.snapshot_ts)
            continue;
        if (!overlaps_read(r, t, key))
            continue;
        if (db_error e = flag(r, w, w, "during write"))
            return e;
    }
    return {};
}

db_error ssi::flag(sxact& reader, sxact& writer, sxact& me, const char* during)
{
    reader.out.insert(&writer);
    writer.in.insert(&reader);
    bool failure = false;
    // R -> W -> T2 with W committed and T2 committed before it.
    if (writer.committed && (writer.conflict_out || writer.summary_out))
        failure = true;
    // W a pivot whose conflict out went to a T2 that reached its commit first.
    if (!failure && writer.summary_out)
        failure = true;
    else if (!failure)
        for (const sxact* t2 : writer.out)
            if (prepared(*t2) && (!reader.committed || t2->prepare_seq <= reader.commit_seq) &&
                (!writer.committed || t2->prepare_seq <= writer.commit_seq) &&
                (!reader.read_only || t2->prepare_seq <= reader.last_commit_before_snapshot))
            {
                failure = true;
                break;
            }
    // T0 -> R -> W with W at its commit already.
    if (!failure && prepared(writer) && !reader.read_only)
    {
        if (reader.summary_in)
            failure = true;
        else
            for (const sxact* t0 : reader.in)
                if (!t0->doomed && (!t0->committed || t0->commit_seq >= writer.prepare_seq) &&
                    (!t0->read_only || t0->last_commit_before_snapshot >= writer.prepare_seq))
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
    if (prepared(writer))
        return serialization_failure("Canceled on conflict out to pivot " + std::to_string(writer.id) + ", " + during +
                                     ".");
    writer.doomed = true;
    return {};
}

db_error ssi::precommit(sxact& x)
{
    if (x.doomed)
        return serialization_failure("Canceled on identification as a pivot, during commit attempt.");
    // A reader of ours (near) that has a reader of its own (far) not committed: near would be the pivot.
    for (sxact* near : x.in)
    {
        if (near->committed || near->doomed)
            continue;
        for (const sxact* far : near->in)
            if (far == &x || (!far->committed && !far->read_only && !far->doomed))
            {
                if (prepared(*near))
                    return serialization_failure("Canceled on commit attempt with conflict in from prepared pivot.");
                near->doomed = true;
                break;
            }
    }
    x.prepare_seq = ++m_seq;
    x.prepared = true;
    return {};
}

void ssi::committed(sxact& x, uint64_t commit_ts)
{
    x.committed = true;
    x.commit_seq = ++m_seq;
    x.commit_ts = commit_ts;
    // A commit that wrote nothing was read-only all along.
    if (!x.wrote)
        x.read_only = true;
    if (!x.read_only)
        for (const sxact* w : x.out)
            if (w->committed)
            {
                if (!x.conflict_out || w->prepare_seq < x.earliest_out_conflict_commit)
                    x.earliest_out_conflict_commit = w->prepare_seq;
                x.conflict_out = true;
            }
    // A conflict out to one freed already was to one committed before anything still running.
    if (!x.read_only && x.summary_out)
    {
        x.earliest_out_conflict_commit = 1;
        x.conflict_out = true;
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
    w.last_commit_before_snapshot = m_seq;
    w.done = std::move(done);
    m_waiters.push_back(std::move(w));
    return m_waiters.back().id;
}

void ssi::cancel_wait(uint64_t id)
{
    std::erase_if(m_waiters, [&](const waiter& w) { return w.id == id; });
}

std::vector<std::function<void()>> ssi::settle(const sxact& x, bool commit)
{
    std::vector<std::function<void()>> answers;
    for (auto it = m_waiters.begin(); it != m_waiters.end();)
    {
        if (!it->pending.erase(&x))
        {
            ++it;
            continue;
        }
        // ReleasePredicateLocks: a writer that committed with a conflict out to one committed before the snapshot.
        if (commit && x.conflict_out && x.earliest_out_conflict_commit <= it->last_commit_before_snapshot)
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

void ssi::aborted(sxact& x)
{
    for (sxact* o : x.out)
        o->in.erase(&x);
    for (sxact* i : x.in)
        i->out.erase(&x);
    const auto answers = settle(x, false);
    m_all.erase(x.id);
    for (const auto& a : answers)
        a();
}

void ssi::free(sxact& x)
{
    // Those it conflicted with keep the fact, as Postgres' summarized conflicts.
    for (sxact* w : x.out)
    {
        w->in.erase(&x);
        w->summary_in = true;
    }
    for (sxact* r : x.in)
    {
        r->out.erase(&x);
        r->summary_out = true;
        if (!r->earliest_out_conflict_commit || x.prepare_seq < r->earliest_out_conflict_commit)
            r->earliest_out_conflict_commit = x.prepare_seq;
    }
    m_all.erase(x.id);
}

void ssi::release(uint64_t oldest_snapshot_ts)
{
    // A committed one every running transaction began after overlaps none of them.
    std::vector<sxact*> gone;
    for (auto& [id, x] : m_all)
        if (x->committed && x->commit_ts <= oldest_snapshot_ts)
            gone.push_back(x.get());
    for (sxact* x : gone)
        free(*x);
}

}   // namespace socketley::sql::db
