#pragma once
// Whether a short disk call runs on the loop or goes to the ring, one rule for every writer on a ring: on the loop
// until calls there block it for more than a budget of each second, then the ring for a while that grows while it
// keeps happening and starts small again after a quiet spell.
//
// The ring hands a buffered write, an open or a rename to an io-wq thread (ext4 and btrfs take no RWF_NOWAIT buffered
// write), which costs two context switches and 8-32 us of waiting, where the call into the page cache takes a few.
#include <algorithm>
#include <chrono>
#include <cstdint>

#include "turn_clock.h"

namespace socketley
{

class inline_gate
{
public:
    // A call past this blocked the loop: dirty pages throttled, a journal or a lock waited on.
    static constexpr std::chrono::nanoseconds slow = std::chrono::milliseconds(1);
    // What slow calls may take of each second before the ring gets them: a segment's first write or a writeback that
    // blocks a few milliseconds now and then costs less than a punt for every call (stream x4: 5-6 slow writes a shard
    // in 9 s, each one handing the next 100 ms to 1.6 s of 90 % of the appends to io-wq).
    static constexpr uint64_t budget_ns = 10'000'000, window_ns = 1'000'000'000;
    // The ring's first spell once the budget is spent, the most it doubles to, and the quiet after which it starts
    // again small.
    static constexpr int64_t first_off_ns = 100'000'000, max_off_ns = 10'000'000'000, quiet_ns = 10'000'000'000;
    // The most bytes a write may carry to be tried here; a larger one costs the loop more than a punt.
    static constexpr uint64_t write_max = 64u << 10;

    // Whether the next call may run here, read off the turn's clock.
    bool open() const { return now_ns() >= m_off_until_ns; }

    // Runs `call` here, timed, and hands the ring the next spell when it was slow.
    template <class F>
    auto run(F&& call)
    {
        const uint64_t began = turn_clock::read_ns();
        auto r = call();
        took(began, turn_clock::read_ns() - began);
        return r;
    }

    // A call begun at `began_ns` that took `took_ns`; true when it was slow. Slow calls add their time to the
    // second's; the one that spends the budget closes the gate for first_off_ns after a quiet one, and each spent
    // within quiet_ns of the last doubles it up to max_off_ns.
    bool took(uint64_t began_ns, uint64_t took_ns)
    {
        ++m_inline;
        if (took_ns <= static_cast<uint64_t>(slow.count()))
            return false;
        ++m_slow;
        if (began_ns - m_window_ns >= window_ns)
        {
            m_window_ns = began_ns;
            m_blocked_ns = 0;
        }
        m_blocked_ns += took_ns;
        if (m_blocked_ns < budget_ns)
            return true;
        m_blocked_ns = 0;
        ++m_spells;
        const bool again = m_last_spell_ns != 0 && began_ns - m_last_spell_ns < quiet_ns;
        m_off_ns = again ? std::clamp<int64_t>(m_off_ns * 2, first_off_ns, max_off_ns) : first_off_ns;
        m_last_spell_ns = began_ns;
        m_off_until_ns = began_ns + static_cast<uint64_t>(m_off_ns);
        return true;
    }

    // Calls run here, those of them that were slow, and the spells the ring was given.
    uint64_t inline_calls() const { return m_inline; }
    uint64_t slow_calls() const { return m_slow; }
    uint64_t spells() const { return m_spells; }
    // The current spell's length, 0 before the first slow call.
    int64_t off_ns() const { return m_off_ns; }

    // Open again now, for a test whose machine may block a write for reasons of its own.
    void reopen() { m_off_until_ns = 0; }

private:
    // The turn's start where a loop turns on this thread, a fresh read where none does.
    static uint64_t now_ns()
    {
        const uint64_t t = turn_clock::now_ns();
        return t ? t : turn_clock::read_ns();
    }

    uint64_t m_off_until_ns{0};
    uint64_t m_last_spell_ns{0};
    int64_t  m_off_ns{0};
    // The second slow calls are summed in, from its first one's start, and what they took of it.
    uint64_t m_window_ns{0};
    uint64_t m_blocked_ns{0};
    uint64_t m_inline{0};
    uint64_t m_slow{0};
    uint64_t m_spells{0};
};

}   // namespace socketley
