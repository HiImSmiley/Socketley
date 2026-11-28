#pragma once
// A group commit, without the file it syncs: changes counted as they are made, one sync at a time, and each waiter
// answered once a sync that began after its change is done -- the changes made while one runs go in the next, together.
// The core meta_journal and durable_journal each carry for their journal's fdatasync, lifted for an owner whose sync is
// another call (the storage's syncfs of what a drive answered before its syncs: object_store::sync_names).
//
// The owner gives the sync as a function that starts it and calls its argument with whether it held; the sync runs
// where the owner puts it (the ring, a thread), and its completion on the owner's loop.
#include <cstdint>
#include <deque>
#include <functional>
#include <utility>
#include <vector>

namespace socketley::persist
{

class group_sync
{
public:
    using start_fn = std::function<void(std::function<void(bool)> done)>;

    explicit group_sync(start_fn start) : m_start(std::move(start)) {}

    // A change made, which the next sync covers.
    void changed() { ++m_changed; }
    // Whether a change waits for its sync.
    bool pending() const { return m_synced < m_changed; }
    uint64_t syncs() const { return m_syncs; }

    // `then(ok)` once every change made so far is synced, or the sync failed; a sync is begun for it.
    void when_synced(std::function<void(bool)> then)
    {
        if (m_synced >= m_changed && !m_running)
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

private:
    void next()
    {
        if (m_running || !pending())
            return;
        m_running = true;
        const uint64_t upto = m_changed;
        m_start([this, upto](bool ok)
        {
            m_running = false;
            ++m_syncs;
            if (ok)
                m_synced = std::max(m_synced, upto);
            answer(ok);
            next();
        });
    }

    // Waiters whose changes are synced answered, or every one when the sync failed.
    void answer(bool ok)
    {
        std::vector<std::function<void(bool)>> due;
        while (!m_waiting.empty() && (!ok || m_waiting.front().first <= m_synced))
        {
            due.push_back(std::move(m_waiting.front().second));
            m_waiting.pop_front();
        }
        for (auto& f : due)
            f(ok);
    }

    start_fn m_start;
    uint64_t m_changed{0};
    uint64_t m_synced{0};
    uint64_t m_syncs{0};
    bool     m_running{false};
    std::deque<std::pair<uint64_t, std::function<void(bool)>>> m_waiting;
};

}   // namespace socketley::persist
