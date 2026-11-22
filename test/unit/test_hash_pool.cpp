// hash_pool: each lane's work in order and never on two threads at once, and any free thread taking the next lane
// with work -- a lane is not bound to a thread, so a long piece on one lane holds up no other lane while a thread idles.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/loop/hash_pool.h"

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

using namespace socketley;
using namespace std::chrono_literals;

namespace
{

// Runs the completions until `until` holds or `limit` passes; false on the timeout.
template <class F>
bool drain_until(hash_pool& p, F until, std::chrono::milliseconds limit = 5000ms)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!until())
    {
        if (std::chrono::steady_clock::now() > end)
            return false;
        p.drain();
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

}   // namespace

TEST_CASE("a lane's pieces run in order, one at a time, with their completions in the same order")
{
    hash_pool p(4);
    constexpr int lanes = 8, per = 500;
    std::vector<std::vector<int>> ran(lanes), done(lanes);
    std::vector<std::atomic<int>> inside(lanes);
    std::atomic<bool> overlap{false};
    for (int i = 0; i < per; ++i)
        for (int l = 0; l < lanes; ++l)
            p.submit(static_cast<uint32_t>(l), [&, l, i]()
            {
                if (inside[l].fetch_add(1) != 0)
                    overlap = true;
                ran[l].push_back(i);
                inside[l].fetch_sub(1);
            }, [&, l, i]() { done[l].push_back(i); });
    REQUIRE(drain_until(p, [&] {
        for (const auto& d : done)
            if (d.size() != per)
                return false;
        return true;
    }));
    CHECK_FALSE(overlap.load());
    for (int l = 0; l < lanes; ++l)
        for (int i = 0; i < per; ++i)
        {
            CHECK(ran[l][i] == i);
            CHECK(done[l][i] == i);
        }
}

TEST_CASE("a long piece on one lane does not hold up a lane another thread is free for")
{
    // Lanes 0 and 2 met on one thread of two when a lane was bound to thread lane % threads.
    hash_pool p(2);
    std::atomic<bool> long_done{false};
    std::atomic<bool> quick_ran{false};
    p.submit(0, [&]() { std::this_thread::sleep_for(600ms); long_done = true; }, []() {});
    std::this_thread::sleep_for(20ms);
    const auto t0 = std::chrono::steady_clock::now();
    p.submit(2, [&]() { quick_ran = true; }, []() {});
    REQUIRE(drain_until(p, [&] { return quick_ran.load(); }, 2000ms));
    const auto waited = std::chrono::steady_clock::now() - t0;
    CHECK_FALSE(long_done.load());
    CHECK(waited < 300ms);
    drain_until(p, [&] { return long_done.load(); });
}

TEST_CASE("a pool of no threads runs the work and its completion in line")
{
    hash_pool p(0);
    int order = 0, w = -1, d = -1;
    p.submit(5, [&]() { w = order++; }, [&]() { d = order++; });
    CHECK(w == 0);
    CHECK(d == 1);
    CHECK_FALSE(p.enabled());
}
