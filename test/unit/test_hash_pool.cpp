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

TEST_CASE("try_submit refuses a lane at its cap, nothing queued, and takes again once a piece of it is done")
{
    // Before the pool, so its threads are joined while these are alive; the guard after it lets the blocker go
    // first, whatever check failed.
    std::atomic<bool> release{false}, started{false};
    std::atomic<int> ran{0};
    hash_pool p(2);
    struct let_go
    {
        std::atomic<bool>& r;
        ~let_go() { r = true; }
    } guard{release};
    const auto blocker = [&]()
    {
        started = true;
        while (!release.load())
            std::this_thread::sleep_for(1ms);
        ++ran;
    };
    // Three pieces on lane 4 with a cap of 3: the fourth is refused while they wait, and nothing of it runs. The
    // backlog counts a strand waiting for a thread once more, so the blocker is running before the others come.
    int done = 0;
    REQUIRE(p.try_submit(4, 3, blocker, [&]() { ++done; }));
    REQUIRE(drain_until(p, [&] { return started.load(); }));
    REQUIRE(p.try_submit(4, 3, [&]() { ++ran; }, [&]() { ++done; }));
    REQUIRE(p.try_submit(4, 3, [&]() { ++ran; }, [&]() { ++done; }));
    CHECK(p.lane_backlog(4) == 3);
    bool fourth_ran = false;
    CHECK_FALSE(p.try_submit(4, 3, [&]() { fourth_ran = true; }, [&]() { ++done; }));
    CHECK(p.lane_backlog(4) == 3);
    // Another lane is not held by this one's cap.
    std::atomic<bool> other{false};
    CHECK(p.try_submit(5, 3, [&]() { other = true; }, []() {}));
    REQUIRE(drain_until(p, [&] { return other.load(); }));
    release = true;
    REQUIRE(drain_until(p, [&] { return done == 3; }));
    CHECK(ran == 3);
    CHECK_FALSE(fourth_ran);
    CHECK(p.lane_backlog(4) == 0);
    CHECK(p.try_submit(4, 3, [&]() { ++ran; }, [&]() { ++done; }));
    REQUIRE(drain_until(p, [&] { return done == 4; }));
    // A pool of no threads has no backlog and runs it in line.
    hash_pool inline_pool(0);
    int in_line = 0;
    CHECK(inline_pool.try_submit(1, 1, [&]() { ++in_line; }, [&]() { ++in_line; }));
    CHECK(in_line == 2);
}
