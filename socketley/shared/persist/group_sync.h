#pragma once
// A group commit, without the file it syncs: changes counted as they are made, one sync at a time, and each waiter
// answered once a sync that began after its change is done -- the changes made while one runs go in the next, together.
// meta_journal and durable_journal sync their journal's fdatasync with it, and the storage its syncfs of what a drive
// answered before its syncs (object_store::sync_names).
//
// The owner gives the sync as a function that starts it and calls its argument with whether it held; the sync runs
// where the owner puts it (the ring, a thread), and its completion on the owner's loop. What else an owner needs is
// set with the setters below, each one's default leaving it out:
//   * ready: whether a sync may begin now (a ring to sync through, a file open, a directory sync not in the way);
//     when it may not, the changes wait for the next sync_soon or when_synced
//   * again_after_failure: whether a failed sync begins the next one for what is still pending
//   * settle: run once a sync is done and marked, before its waiters are answered, with what the answer will be; it
//     may change it (a compaction that swaps the file at that moment, durable_journal)
//   * hold: the answers stop at a change, whatever the syncs reach, until unhold (durable_journal's compaction: what
//     is committed after it began is on the disk only once the fresh journal is)
#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <utility>
#include <vector>

namespace socketley::persist
{

class group_sync
{
public:
    using start_fn = std::function<void(std::function<void(bool)> done)>;

    explicit group_sync(start_fn start) : m_start(std::move(start)) {}

    void set_ready(std::function<bool()> ready) { m_ready = std::move(ready); }
    void set_again_after_failure(bool again) { m_again_after_failure = again; }
    void set_settle(std::function<bool(bool ok)> settle) { m_settle = std::move(settle); }

    // A change made, which the next sync covers.
    void changed() { ++m_changed; }
    // Whether a change waits for its sync (or for a hold).
    bool pending() const { return synced() < m_changed; }
    // Changes made, and how far they are synced as the answers see it.
    uint64_t changes() const { return m_changed; }
    uint64_t synced() const { return std::min(m_synced, m_hold); }
    // How far the syncs reach, a hold aside.
    uint64_t synced_raw() const { return m_synced; }
    bool running() const { return m_running; }
    uint64_t syncs() const { return m_syncs; }

    // `then(ok)` once every change made so far is synced, or the sync failed; a sync is begun for it.
    void when_synced(std::function<void(bool)> then)
    {
        if (!pending() && !m_running)
        {
            then(true);
            return;
        }
        m_waiting.emplace_back(m_changed, std::move(then));
        next();
    }
    // A sync of what is changed begun now, waited for by no one (a group-commit window ending).
    void sync_soon()
    {
        if (pending())
            next();
    }

    // A sync that covered every change, made by the owner itself (no ring yet: an fdatasync where it was asked), with
    // what follows a sync: marked, settled, its waiters answered.
    void ran(bool ok)
    {
        m_upto = m_changed;
        finish(ok);
    }
    // The sync begun came to nothing (it synced a file since replaced): another is begun, and its waiters wait for it.
    void again()
    {
        m_running = false;
        next();
    }
    // The syncs taken as having reached `upto` (a compaction's snapshot holds what came before it).
    void set_synced(uint64_t upto) { m_synced = upto; }
    void hold(uint64_t at) { m_hold = at; }
    void unhold() { m_hold = std::numeric_limits<uint64_t>::max(); }

    // Every waiter answered false (the disk refused something the owner did itself).
    void fail() { answer(false); }
    // Back to nothing: every waiter answered false, the counts from zero, and a sync still under way ignored when it ends.
    void reset()
    {
        ++m_epoch;
        answer(false);
        m_changed = m_synced = m_upto = 0;
        m_running = false;
        unhold();
    }

private:
    void next()
    {
        // Against the answers' point: under a hold the syncs go on, as durable_journal's did while it compacted.
        if (m_running || !pending() || (m_ready && !m_ready()))
            return;
        m_running = true;
        m_upto = m_changed;
        const uint64_t epoch = m_epoch;
        m_start([this, epoch](bool ok)
        {
            if (epoch != m_epoch)
                return;
            m_running = false;
            finish(ok);
        });
    }

    void finish(bool ok)
    {
        ++m_syncs;
        if (ok)
            m_synced = std::max(m_synced, m_upto);
        if (m_settle)
            ok = m_settle(ok);
        answer(ok);
        if (ok || m_again_after_failure)
            next();
    }

    // Waiters whose changes are synced answered, or every one when the sync failed.
    void answer(bool ok)
    {
        std::vector<std::function<void(bool)>> due;
        for (auto it = m_waiting.begin(); it != m_waiting.end();)
            if (!ok || it->first <= synced())
            {
                due.push_back(std::move(it->second));
                it = m_waiting.erase(it);
            }
            else
                ++it;
        for (auto& f : due)
            f(ok);
    }

    start_fn m_start;
    std::function<bool()> m_ready;
    std::function<bool(bool)> m_settle;
    bool     m_again_after_failure{true};
    uint64_t m_changed{0};
    uint64_t m_synced{0};
    uint64_t m_upto{0};
    uint64_t m_hold{std::numeric_limits<uint64_t>::max()};
    uint64_t m_syncs{0};
    uint64_t m_epoch{0};
    bool     m_running{false};
    std::deque<std::pair<uint64_t, std::function<void(bool)>>> m_waiting;
};

}   // namespace socketley::persist
