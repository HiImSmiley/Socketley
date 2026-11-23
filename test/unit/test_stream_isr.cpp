// test_stream_isr: replication's decisions (runtime/stream/stream_isr.h) driven by a seeded simulation of one
// partition on three replicas -- appends at the leader, followers fetching or not, followers and the leader crashing
// and coming back, elections -- with the invariants checked at every step:
//
//   * no acknowledged record (below the high watermark) is lost by an election from the in-sync set
//   * the high watermark never passes the end of an in-sync member
//   * a member that has not caught up for longer than the lag bound is not in the in-sync set
//
// and each of the four faults stream_isr.h plants under SOCKETLEY_ISR_FAULTS caught by them within a few hundred
// seeds, so the checks are seen red.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "runtime/stream/stream_isr.h"

namespace isr = socketley::stream::isr;

namespace
{

constexpr int64_t lag_ms = 100;   // the in-sync bound, in the simulation's milliseconds (a step is 10)

struct replica
{
    int64_t end{0};        // its log's end
    bool alive{true};
    int64_t down_since{-1};
};

// What a run found wrong first, or empty.
std::string simulate(uint64_t seed, int steps = 400)
{
    std::mt19937_64 rng(seed);
    auto chance = [&](int pct) { return static_cast<int>(rng() % 100) < pct; };
    std::vector<replica> rs(3);
    const std::vector<int32_t> replicas{0, 1, 2};
    int32_t leader = 0;
    std::vector<int32_t> in_sync{0, 1, 2};
    std::map<int32_t, isr::follower> followers;
    int64_t hw = 0, acked = 0;
    for (int step = 0; step < steps; ++step)
    {
        const int64_t now = step * 10;
        replica& L = rs[static_cast<size_t>(leader)];
        // The leader takes a few records.
        if (L.alive && chance(70))
            L.end += 1 + static_cast<int64_t>(rng() % 3);
        // Each live follower fetches (or not): it copies the leader's log up to a random point and says its end.
        for (const int32_t r : replicas)
        {
            if (r == leader)
                continue;
            replica& F = rs[static_cast<size_t>(r)];
            if (!F.alive || !L.alive || !chance(60))
                continue;
            F.end = std::min(L.end, F.end + 1 + static_cast<int64_t>(rng() % 4));
            auto& f = followers[r];
            f.end = F.end;
            if (F.end >= L.end)
                f.caught_ms = now;
        }
        // Crashes and returns.
        for (const int32_t r : replicas)
        {
            replica& R = rs[static_cast<size_t>(r)];
            if (R.alive && chance(2))
            {
                R.alive = false;
                R.down_since = now;
            }
            else if (!R.alive && chance(10))
                R.alive = true;
        }
        if (L.alive)
        {
            in_sync = isr::next_in_sync(now, lag_ms, hw, leader, replicas, in_sync, followers);
            hw = isr::watermark(hw, L.end, leader, in_sync, followers);
            acked = std::max(acked, hw);
            for (const int32_t r : in_sync)
                if (r != leader && rs[static_cast<size_t>(r)].end < hw)
                    return "the high watermark " + std::to_string(hw) + " passed member " + std::to_string(r) +
                           "'s end " + std::to_string(rs[static_cast<size_t>(r)].end);
            for (const int32_t r : in_sync)
            {
                if (r == leader)
                    continue;
                const auto it = followers.find(r);
                if (it != followers.end() && it->second.caught_ms >= 0 && now - it->second.caught_ms > lag_ms)
                    return "member " + std::to_string(r) + " stayed in sync " + std::to_string(now - it->second.caught_ms) +
                           " ms after it last caught up";
            }
        }
        else
        {
            // The leader's node is gone: another is elected from the in-sync set, or the partition waits.
            const int32_t next = isr::elect(replicas, in_sync, [&](int32_t r) { return r != leader && rs[static_cast<size_t>(r)].alive; },
                                            false);
            if (next < 0)
                continue;
            const int64_t its_end = rs[static_cast<size_t>(next)].end;
            if (its_end < acked)
                return "an election lost acknowledged records: the new leader " + std::to_string(next) + " ends at " +
                       std::to_string(its_end) + ", " + std::to_string(acked) + " were acknowledged";
            leader = next;
            // The others cut back to the new leader's log, and start over as followers.
            for (auto& R : rs)
                R.end = std::min(R.end, its_end);
            followers.clear();
            in_sync.erase(std::remove_if(in_sync.begin(), in_sync.end(), [&](int32_t r) { return !rs[static_cast<size_t>(r)].alive; }),
                          in_sync.end());
            if (std::find(in_sync.begin(), in_sync.end(), leader) == in_sync.end())
                in_sync.push_back(leader);
            hw = std::min(hw, its_end);
        }
    }
    return {};
}

// The first seed of `n` whose run finds something, or 0.
uint64_t first_failing(int n)
{
    for (uint64_t seed = 1; seed <= static_cast<uint64_t>(n); ++seed)
        if (!simulate(seed).empty())
            return seed;
    return 0;
}

}   // namespace

TEST_CASE("replication's decisions keep every invariant over 300 seeded runs")
{
    isr::faults = 0;
    for (uint64_t seed = 1; seed <= 300; ++seed)
    {
        const std::string why = simulate(seed);
        INFO("seed " << seed << ": " << why);
        CHECK(why.empty());
    }
}

TEST_CASE("each planted fault is caught")
{
    for (const uint32_t f : {static_cast<uint32_t>(isr::fault_hw_past_isr), static_cast<uint32_t>(isr::fault_never_shrink),
                             static_cast<uint32_t>(isr::fault_elect_outside_isr), static_cast<uint32_t>(isr::fault_expand_behind_hw)})
    {
        isr::faults = f;
        INFO("fault " << f);
        CHECK(first_failing(300) != 0);
    }
    isr::faults = 0;
}
