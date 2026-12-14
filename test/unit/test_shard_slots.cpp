#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/ipc/shard_slots.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <sys/mman.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace
{

// The region as the daemon hands it to shards: zeroed, shared, one mapping in every process forked after it.
shard_slots::region* shared_region()
{
    void* p = ::mmap(nullptr, sizeof(shard_slots::region), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    return static_cast<shard_slots::region*>(p);
}

// Whether the child exited 0 within `ms`.
bool exits_ok(pid_t pid, int ms)
{
    for (int i = 0; i < ms; ++i)
    {
        int st = 0;
        if (::waitpid(pid, &st, WNOHANG) == pid)
            return WIFEXITED(st) && WEXITSTATUS(st) == 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ::kill(pid, SIGKILL);
    ::waitpid(pid, nullptr, 0);
    return false;
}

}   // namespace

TEST_CASE("another process waits while every slot is held, and runs once one is given back")
{
    shard_slots::region* r = shared_region();
    const uint32_t a = shard_slots::acquire(*r, 2, 0);
    const uint32_t b = shard_slots::acquire(*r, 2, 0);
    CHECK(a != b);
    const pid_t again = ::fork();
    if (again == 0)
    {
        const uint32_t got = shard_slots::acquire(*r, 2, 1);
        shard_slots::release(*r, got);
        ::_exit(got == a ? 0 : 1);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    int st = 0;
    CHECK(::waitpid(again, &st, WNOHANG) == 0);   // still waiting: both slots are this process's
    shard_slots::release(*r, a);
    CHECK(exits_ok(again, 2000));
    shard_slots::release(*r, b);
    ::munmap(r, sizeof(*r));
}

TEST_CASE("no more than n hold a slot at once across processes")
{
    shard_slots::region* r = shared_region();
    auto* inside = static_cast<std::atomic<int>*>(
        ::mmap(nullptr, 2 * sizeof(std::atomic<int>), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    std::vector<pid_t> kids;
    for (uint32_t shard = 0; shard < 4; ++shard)
    {
        const pid_t pid = ::fork();
        if (pid == 0)
        {
            std::vector<std::thread> ts;
            for (int t = 0; t < 4; ++t)
                ts.emplace_back([&] {
                    for (int k = 0; k < 50; ++k)
                    {
                        const shard_slots::held h(r, 3, shard);
                        const int now = inside[0].fetch_add(1) + 1;
                        int most = inside[1].load();
                        while (now > most && !inside[1].compare_exchange_weak(most, now)) {}
                        std::this_thread::sleep_for(std::chrono::microseconds(200));
                        inside[0].fetch_sub(1);
                    }
                });
            for (auto& t : ts)
                t.join();
            ::_exit(0);
        }
        kids.push_back(pid);
    }
    for (const pid_t pid : kids)
        CHECK(exits_ok(pid, 20000));
    CHECK(inside[1].load() == 3);
    ::munmap(inside, 2 * sizeof(std::atomic<int>));
    ::munmap(r, sizeof(*r));
}

TEST_CASE("a shard that died holding slots gets them back when it starts again")
{
    shard_slots::region* r = shared_region();
    const pid_t dead = ::fork();
    if (dead == 0)
    {
        shard_slots::acquire(*r, 2, 3);
        shard_slots::acquire(*r, 2, 3);
        ::raise(SIGKILL);
    }
    ::waitpid(dead, nullptr, 0);
    const pid_t waiter = ::fork();
    if (waiter == 0)
    {
        shard_slots::release(*r, shard_slots::acquire(*r, 2, 0));
        ::_exit(0);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    int st = 0;
    CHECK(::waitpid(waiter, &st, WNOHANG) == 0);   // both slots still name the dead shard
    shard_slots::reclaim(*r, 3);
    CHECK(exits_ok(waiter, 2000));
    ::munmap(r, sizeof(*r));
}
