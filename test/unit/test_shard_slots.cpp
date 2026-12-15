#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/ipc/shard_slots.h"
#include "../../socketley/shared/ipc/shard_batch.h"
#include "../../socketley/shared/ipc/shard_holders.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <string>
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

namespace
{

struct both
{
    shard_slots::region slots;
    shard_batch::region checks;
};

both* shared_both()
{
    void* p = ::mmap(nullptr, sizeof(both), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    return static_cast<both*>(p);
}

// Answers yes where the value is the key backwards, and counts the batches and their sizes.
struct judge
{
    std::atomic<int>* batches;
    std::atomic<int>* largest;
    void operator()(const shard_batch::region& r, const shard_batch::ref* qs, size_t k, bool* out) const
    {
        batches->fetch_add(1);
        for (int was = largest->load(); static_cast<int>(k) > was;)
            if (largest->compare_exchange_weak(was, static_cast<int>(k)))
                break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        for (size_t i = 0; i < k; ++i)
        {
            const std::string key(shard_batch::key_of(r, qs[i])), value(shard_batch::value_of(r, qs[i]));
            out[i] = std::string(key.rbegin(), key.rend()) == value;
        }
    }
};

}   // namespace

TEST_CASE("a question is posted, taken, answered and given back, and a stale answer is refused")
{
    both* b = shared_both();
    const shard_batch::ref q = shard_batch::post(b->checks, 2, "abc", "cba");
    REQUIRE(q);
    CHECK(shard_batch::state(b->checks, q) == shard_batch::st_posted);
    shard_batch::ref got[4];
    REQUIRE(shard_batch::take(b->checks, 1, {}, got, 4) == 1);
    CHECK(got[0].i == q.i);
    CHECK(shard_batch::key_of(b->checks, got[0]) == "abc");
    CHECK(shard_batch::value_of(b->checks, got[0]) == "cba");
    CHECK(shard_batch::take(b->checks, 1, {}, got + 1, 3) == 0);   // taken once
    CHECK(shard_batch::answer(b->checks, got[0], true));
    CHECK(shard_batch::state(b->checks, q) == shard_batch::st_yes);
    shard_batch::give_back(b->checks, q);
    CHECK(shard_batch::value_of(b->checks, q).find('c') == std::string_view::npos);   // the value wiped
    // The cell taken again by a new question: the old answer names an older generation and changes nothing.
    const shard_batch::ref again = shard_batch::post(b->checks, 0, "x", "y");
    REQUIRE(again);
    CHECK(again.i == q.i);
    CHECK(again.gen != q.gen);
    shard_batch::ref took[1];
    REQUIRE(shard_batch::take(b->checks, 0, again, took, 1) == 1);
    CHECK_FALSE(shard_batch::answer(b->checks, got[0], true));
    CHECK(shard_batch::state(b->checks, again) == shard_batch::st_taken);
    CHECK(shard_batch::state(b->checks, q) == shard_batch::st_free);
    ::munmap(b, sizeof(*b));
}

TEST_CASE("a question too long for a cell, or one past the last cell, is not posted")
{
    both* b = shared_both();
    CHECK_FALSE(shard_batch::post(b->checks, 0, std::string(shard_batch::key_bytes + 1, 'k'), "v"));
    CHECK_FALSE(shard_batch::post(b->checks, 0, "k", std::string(shard_batch::value_bytes + 1, 'v')));
    for (uint32_t i = 0; i < shard_batch::cell_count; ++i)
        CHECK(shard_batch::post(b->checks, 0, "k", "v"));
    CHECK_FALSE(shard_batch::post(b->checks, 0, "k", "v"));
    ::munmap(b, sizeof(*b));
}

TEST_CASE("the oldest questions are taken first, the asker's own before them")
{
    both* b = shared_both();
    shard_batch::ref q[6];
    for (int i = 0; i < 6; ++i)
        q[i] = shard_batch::post(b->checks, 0, std::to_string(i), "v");
    shard_batch::ref got[3];
    REQUIRE(shard_batch::take(b->checks, 1, q[5], got, 3) == 3);
    CHECK(got[0].i == q[5].i);
    CHECK(got[1].i == q[0].i);
    CHECK(got[2].i == q[1].i);
    ::munmap(b, sizeof(*b));
}

// A hasher in a process of its own, as a shard's, until the region says stop.
static pid_t hasher(both* b, uint32_t shard, std::atomic<int>* batches, std::atomic<int>* largest, std::atomic<bool>* stop)
{
    const pid_t pid = ::fork();
    if (pid == 0)
    {
        shard_batch::serve(b->checks, shard, 4, *stop, judge{batches, largest});
        ::_exit(0);
    }
    return pid;
}

TEST_CASE("one hasher answers the questions of four shards in batches across them, each asker given its own answer")
{
    both* b = shared_both();
    struct tally
    {
        std::atomic<int> batches, largest;
        std::atomic<bool> stop;
    };
    auto* n = static_cast<tally*>(::mmap(nullptr, sizeof(tally), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    REQUIRE(n != MAP_FAILED);
    const pid_t h = hasher(b, 0, &n->batches, &n->largest, &n->stop);
    std::vector<pid_t> shards;
    for (uint32_t s = 0; s < 4; ++s)
    {
        const pid_t pid = ::fork();
        if (pid == 0)
        {
            // Two askers on each shard, one asking what is true; none of them hashes.
            std::vector<std::thread> ts;
            std::atomic<int> wrong{0};
            for (int t = 0; t < 2; ++t)
                ts.emplace_back([&, t] {
                    const std::string key = "s" + std::to_string(s) + "t" + std::to_string(t);
                    const bool truth = t % 2 == 0;
                    const std::string value = truth ? std::string(key.rbegin(), key.rend()) : "no";
                    const shard_batch::ref q = shard_batch::post(b->checks, s, key, value);
                    std::atomic<int> none{0};
                    if (!q || shard_batch::await(b->checks, b->slots, q, 1, s, 4, judge{&none, &none}) != truth ||
                        none.load())
                        wrong.fetch_add(1);
                });
            for (auto& t : ts)
                t.join();
            ::_exit(wrong.load() == 0 ? 0 : 1);
        }
        shards.push_back(pid);
    }
    for (const pid_t pid : shards)
        CHECK(exits_ok(pid, 20000));
    n->stop.store(true);
    shard_batch::wake_hashers(b->checks);
    CHECK(exits_ok(h, 5000));
    // A batch held the questions of more than one shard, as no shard asked more than two.
    CHECK(n->batches.load() < 8);
    CHECK(n->largest.load() > 2);
    for (uint32_t i = 0; i < shard_batch::cell_count; ++i)
        CHECK(shard_batch::state_of(b->checks.cells[i].word.load()) == shard_batch::st_free);
    ::munmap(n, sizeof(tally));
    ::munmap(b, sizeof(*b));
}

TEST_CASE("a question no hasher takes is answered by its asker after a second, in a slot")
{
    both* b = shared_both();
    std::atomic<int> batches{0}, largest{0};
    const shard_batch::ref q = shard_batch::post(b->checks, 1, "abc", "cba");
    REQUIRE(q);
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(shard_batch::await(b->checks, b->slots, q, 1, 1, 4, judge{&batches, &largest}));
    CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(900));
    CHECK(batches.load() == 1);
    CHECK(b->slots.holder[0].load() == 0);
    ::munmap(b, sizeof(*b));
}

TEST_CASE("a shard that died with questions out gets its cells back, and what it had taken is asked again")
{
    both* b = shared_both();
    const shard_batch::ref mine = shard_batch::post(b->checks, 3, "dead", "daed");
    const shard_batch::ref other = shard_batch::post(b->checks, 1, "live", "evil");
    shard_batch::ref took[2];
    REQUIRE(shard_batch::take(b->checks, 3, mine, took, 2) == 2);   // shard 3 took both, then died
    shard_batch::reclaim(b->checks, 3);
    CHECK(shard_batch::state(b->checks, mine) == shard_batch::st_free);
    CHECK(shard_batch::state(b->checks, other) == shard_batch::st_posted);
    std::atomic<int> counts[2]{};
    CHECK(shard_batch::await(b->checks, b->slots, other, 1, 1, 4, judge{counts, counts + 1}));
    ::munmap(b, sizeof(*b));
}

TEST_CASE("a question its asker gives up is given back unless a hasher holds it, which still answers it alone")
{
    both* b = shared_both();
    const shard_batch::ref posted = shard_batch::post(b->checks, 2, "gone", "enog");
    const shard_batch::ref held = shard_batch::post(b->checks, 2, "held", "dleh");
    const shard_batch::ref answered = shard_batch::post(b->checks, 2, "done", "enod");
    REQUIRE((posted && held && answered));
    shard_batch::ref took[2];
    REQUIRE(shard_batch::take(b->checks, 0, held, took, 1) == 1);
    REQUIRE(shard_batch::take(b->checks, 0, answered, took + 1, 1) == 1);
    REQUIRE(shard_batch::answer(b->checks, took[1], true));
    const uint32_t rung = b->checks.cells[held.i].bell.load();
    shard_batch::withdraw(b->checks, posted);
    shard_batch::withdraw(b->checks, held);
    shard_batch::withdraw(b->checks, answered);
    CHECK(shard_batch::state(b->checks, posted) == shard_batch::st_free);      // no hasher takes it
    CHECK(shard_batch::value_of(b->checks, posted).find('e') == std::string_view::npos);
    CHECK(shard_batch::state(b->checks, answered) == shard_batch::st_free);    // its cell free again
    CHECK(shard_batch::state(b->checks, held) == shard_batch::st_taken);       // the hasher still answers into it
    CHECK(b->checks.cells[held.i].bell.load() != rung);                        // and a wait on its bell ends
    shard_batch::ref none[1];
    CHECK(shard_batch::take(b->checks, 1, {}, none, 1) == 0);
    CHECK(shard_batch::answer(b->checks, took[0], false));
    // The cells given back are posted to again, the held one reclaimed when its asker starts again.
    CHECK(shard_batch::post(b->checks, 1, "a", "a").i == posted.i);
    shard_batch::reclaim(b->checks, 2);
    CHECK(shard_batch::state(b->checks, held) == shard_batch::st_free);
    ::munmap(b, sizeof(*b));
}

TEST_CASE("an asker sleeps until its own question is answered, not at every batch")
{
    both* b = shared_both();
    struct tally
    {
        std::atomic<long> switches;
        std::atomic<int> batches, largest;
        std::atomic<bool> stop;
    };
    auto* n = static_cast<tally*>(::mmap(nullptr, sizeof(tally), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    REQUIRE(n != MAP_FAILED);
    const pid_t h = hasher(b, 0, &n->batches, &n->largest, &n->stop);
    std::vector<pid_t> shards;
    constexpr int askers = 8;
    for (uint32_t s = 0; s < 4; ++s)
    {
        const pid_t pid = ::fork();
        if (pid == 0)
        {
            // Eight askers on each shard, thirty-two for one hasher: they sleep while it makes eight batches or more.
            std::vector<std::thread> ts;
            std::atomic<int> wrong{0};
            for (int t = 0; t < askers; ++t)
                ts.emplace_back([&, t] {
                    const std::string key = "s" + std::to_string(s) + "t" + std::to_string(t);
                    const shard_batch::ref q = shard_batch::post(b->checks, s, key, std::string(key.rbegin(), key.rend()));
                    std::atomic<int> none{0};
                    if (!q || !shard_batch::await(b->checks, b->slots, q, 1, s, 4, judge{&none, &none}))
                        wrong.fetch_add(1);
                    rusage ru{};
                    ::getrusage(RUSAGE_THREAD, &ru);
                    n->switches.fetch_add(ru.ru_nvcsw);
                });
            for (auto& t : ts)
                t.join();
            ::_exit(wrong.load() == 0 ? 0 : 1);
        }
        shards.push_back(pid);
    }
    for (const pid_t pid : shards)
        CHECK(exits_ok(pid, 30000));
    n->stop.store(true);
    shard_batch::wake_hashers(b->checks);
    CHECK(exits_ok(h, 5000));
    // An asker sleeps for its answer, once; woken at every batch it slept as many times as batches came before it.
    const long switches = n->switches.load(), questions = 4 * askers;
    INFO("switches ", switches, " for ", questions, " questions in ", n->batches.load(), " batches");
    CHECK(n->batches.load() >= 8);
#ifndef __SANITIZE_ADDRESS__
    // ASan's allocator and thread hooks sleep on locks of their own, which getrusage counts beside the asker's.
    CHECK(switches < 2 * questions);
#endif
    ::munmap(n, sizeof(tally));
    ::munmap(b, sizeof(*b));
}

namespace
{

shard_holders::region* shared_holders()
{
    void* p = ::mmap(nullptr, sizeof(shard_holders::region), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    return static_cast<shard_holders::region*>(p);
}

}   // namespace

TEST_CASE("a shard writes alone only while no other shard held the key since it read it, and once another let go, after a read")
{
    shard_holders::region* r = shared_holders();
    const uint32_t i = shard_holders::slot_of("/state/mail/alice");
    shard_holders::hold(*r, i, 0);
    const uint64_t read = shard_holders::sole_epoch(*r, i, 0);
    REQUIRE(read != shard_holders::no_epoch);
    CHECK(shard_holders::begin_lone(*r, i, 0, read));
    shard_holders::end_lone(*r, i);
    // Another shard takes it: no lone write from the epoch read before, nor from none.
    shard_holders::hold(*r, i, 2);
    CHECK(shard_holders::sole_epoch(*r, i, 0) == shard_holders::no_epoch);
    CHECK_FALSE(shard_holders::begin_lone(*r, i, 0, read));
    CHECK_FALSE(shard_holders::begin_lone(*r, i, 0, shard_holders::no_epoch));
    CHECK(r->slots[i].writing.load() == 0);
    // It let go: alone again, but not from what was read before it came.
    shard_holders::let_go(*r, i, 2);
    const uint64_t again = shard_holders::sole_epoch(*r, i, 0);
    REQUIRE(again != shard_holders::no_epoch);
    CHECK(again != read);
    CHECK_FALSE(shard_holders::begin_lone(*r, i, 0, read));
    CHECK(shard_holders::begin_lone(*r, i, 0, again));
    shard_holders::end_lone(*r, i);
    ::munmap(r, sizeof(*r));
}

TEST_CASE("a shard that takes a key waits for the lone write under way in another process")
{
    shard_holders::region* r = shared_holders();
    auto* waited = static_cast<std::atomic<long>*>(
        ::mmap(nullptr, sizeof(std::atomic<long>), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    REQUIRE(waited != MAP_FAILED);
    const uint32_t i = 7;
    shard_holders::hold(*r, i, 0);
    REQUIRE(shard_holders::begin_lone(*r, i, 0, shard_holders::sole_epoch(*r, i, 0)));
    const pid_t pid = ::fork();
    if (pid == 0)
    {
        const auto t0 = std::chrono::steady_clock::now();
        shard_holders::hold(*r, i, 3);
        waited->store(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        ::_exit(0);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    shard_holders::end_lone(*r, i);
    CHECK(exits_ok(pid, 5000));
    CHECK(waited->load() >= 80);
    CHECK(shard_holders::sole_epoch(*r, i, 0) == shard_holders::no_epoch);
    ::munmap(waited, sizeof(std::atomic<long>));
    ::munmap(r, sizeof(*r));
}

TEST_CASE("a shard that died holding keys, one in a lone write, lets them go when it starts again")
{
    shard_holders::region* r = shared_holders();
    shard_holders::hold(*r, 1, 0);
    shard_holders::hold(*r, 1, 3);
    shard_holders::hold(*r, 2, 3);
    shard_holders::let_go(*r, 1, 0);
    REQUIRE(shard_holders::begin_lone(*r, 2, 3, shard_holders::sole_epoch(*r, 2, 3)));
    shard_holders::reclaim(*r, 3);   // shard 3 died in its lone write and starts again
    CHECK(static_cast<uint32_t>(r->slots[1].word.load()) == 0);
    CHECK(static_cast<uint32_t>(r->slots[2].word.load()) == 0);
    CHECK(r->slots[2].writing.load() == 0);
    ::munmap(r, sizeof(*r));
}
