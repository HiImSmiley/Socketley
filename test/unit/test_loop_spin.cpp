#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

// Every standard header event_loop.h reaches, included before private is redefined, so only the loop's own class is
// opened up.
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <vector>
#include <liburing.h>

#include "shared/loop/event_loop.h"

// The private members these checks read, through the test_access<> friend the class names.
template <>
struct test_access<event_loop>
{
    static constexpr auto SPIN_SCORE_MAX = event_loop::SPIN_SCORE_MAX;
    static auto& m_spin_score(auto& o) { return o.m_spin_score; }
    static auto& m_taskrun_flag(auto& o) { return o.m_taskrun_flag; }
};
using in_loop = test_access<event_loop>;

// ─── WHAT THIS EXISTS TO CATCH ──────────────────────────────────────────────
//
// A LOOP THAT HOLDS A CORE IT HAS NO WORK FOR.  A quiet turn may spin before it sleeps, and a spin is paid in CPU
// whether it finds anything or not: one with no bound burns a core while nobody asks anything, one that outlives its
// traffic burns it after the last answer, and one that keeps finding work just before it gives up turns a light load
// into a core held at 100 %.  Each case below is the loop's own thread, its CPU time read from the kernel, against
// what serving that traffic costs.

namespace {

constexpr uint16_t GROUP     = 0;
constexpr uint32_t BUF_COUNT = 64;
constexpr uint32_t BUF_SIZE  = 4096;

// A reader that counts the bytes it is handed and re-arms when a completion ends its receive.
struct counter : io_handler
{
    event_loop& loop;
    int         fd;
    io_request  req{};
    uint64_t    bytes{0};

    counter(event_loop& l, int f) : loop(l), fd(f)
    {
        req.owner  = this;
        req.fd     = f;
        req.length = 0;
    }

    bool arm()
    {
        return loop.submit_recv_multishot(fd, GROUP, &req) || loop.submit_read_provided(fd, GROUP, &req);
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        if (cqe->res > 0)
            loop.for_each_cqe_buf(GROUP, cqe, [&](const char*, uint32_t n) { bytes += n; });
        else if (cqe->flags & IORING_CQE_F_BUFFER)
            loop.return_cqe_buf(cqe, &req);
        if (!(cqe->flags & IORING_CQE_F_MORE) && cqe->res > 0)
            arm();
    }
};

// A loop with PEERS connections, each a socketpair whose far end a writer drives and whose near end a counter reads.
struct fixture
{
    static constexpr int PEERS = 4;
    event_loop loop{64};
    int        near[PEERS];
    int        far[PEERS];
    std::vector<std::unique_ptr<counter>> readers;

    fixture()
    {
        REQUIRE(loop.init());
        REQUIRE(loop.setup_buf_ring(GROUP, BUF_COUNT, BUF_SIZE));
        for (int i = 0; i < PEERS; i++)
        {
            int sv[2];
            REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
            near[i] = sv[0];
            far[i] = sv[1];
            readers.push_back(std::make_unique<counter>(loop, near[i]));
            REQUIRE(readers.back()->arm());
        }
    }

    ~fixture()
    {
        for (const int fd : far) ::close(fd);
        loop.shutdown_ring();
        for (const int fd : near) ::close(fd);
    }

    uint64_t bytes() const
    {
        uint64_t n = 0;
        for (const auto& r : readers)
            n += r->bytes;
        return n;
    }

    std::vector<int> ends() const { return std::vector<int>(far, far + PEERS); }
};

// The CPU time this thread has used, in microseconds.
uint64_t thread_cpu_us()
{
    struct timespec ts{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000u + static_cast<uint64_t>(ts.tv_nsec) / 1000u;
}

// Turns the loop with `timeout_ms` a turn until `seconds` have passed, and answers the CPU it took meanwhile; `spinning`
// counts the turns that began with the score saying spin, each of which spins when it finds nothing.
uint64_t turn_for(event_loop& loop, double seconds, int timeout_ms, uint64_t* spinning = nullptr)
{
    const uint64_t from = thread_cpu_us();
    const auto until = std::chrono::steady_clock::now() + std::chrono::duration<double>(seconds);
    while (std::chrono::steady_clock::now() < until)
    {
        if (spinning && in_loop::m_taskrun_flag(loop) && in_loop::m_spin_score(loop) > 0)
            ++*spinning;
        loop.poll_completions(timeout_ms);
    }
    return thread_cpu_us() - from;
}

// What the same turns cost a loop that cannot spin, before and after `measure`, the larger of the two: the wakes
// themselves, which a VM charges several times what bare metal does (1000 waits of 1 ms took 8-10 ms of CPU on one).
template <class Measure>
uint64_t against_baseline(double seconds, int timeout_ms, uint64_t& baseline, Measure&& measure)
{
    fixture quiet;
    in_loop::m_taskrun_flag(quiet.loop) = false;
    const uint64_t before = turn_for(quiet.loop, seconds, timeout_ms);
    const uint64_t used = measure();
    const uint64_t after = turn_for(quiet.loop, seconds, timeout_ms);
    baseline = std::max(before, after);
    return used;
}

// Writes 64 bytes to each of `fds` every `gap` until `stop`, busy-waiting between them so the gap is the gap and not a
// timer's.
void paced_writer(std::vector<int> fds, std::chrono::nanoseconds gap, const std::atomic<bool>& stop, uint64_t& sent)
{
    static const char line[64] = {};
    auto next = std::chrono::steady_clock::now();
    while (!stop.load(std::memory_order_relaxed))
    {
        next += gap;
        while (std::chrono::steady_clock::now() < next) {}
        for (const int fd : fds)
            if (::write(fd, line, sizeof line) == static_cast<ssize_t>(sizeof line))
                sent += sizeof line;
    }
}

bool two_cpus()
{
    cpu_set_t set;
    CPU_ZERO(&set);
    return sched_getaffinity(0, sizeof set, &set) == 0 && CPU_COUNT(&set) >= 2;
}

} // namespace

TEST_CASE("a loop nobody writes to takes no CPU")
{
    fixture f;
    // A second of turns that each wait up to 20 ms, as a worker does when a link has no notification it trusts: at
    // most the spins the score allows before it turns, and no more CPU than the waits cost a loop that cannot spin.
    uint64_t spinning = 0, baseline = 0;
    const uint64_t used = against_baseline(1.0, 20, baseline, [&] { return turn_for(f.loop, 1.0, 20, &spinning); });
    INFO("the loop thread took " << used << " us of CPU in 1 s with nothing to read, " << baseline
                                 << " us without a spin; " << spinning << " turns began spinning");
    CHECK(spinning <= static_cast<uint64_t>(in_loop::SPIN_SCORE_MAX));
    CHECK(used < 2 * baseline + 1000);
}

TEST_CASE("the spin ends within milliseconds of the last message")
{
    if (!two_cpus())
    {
        MESSAGE("one CPU: the writer would take the loop's, so a burst cannot be told from a spin");
        return;
    }
    fixture f;
    std::atomic<bool> stop{false};
    uint64_t sent = 0;
    // A burst of half a second, a message on every connection every 2 us: every turn drains several.
    std::thread burst(paced_writer, f.ends(), std::chrono::microseconds(2), std::cref(stop), std::ref(sent));
    turn_for(f.loop, 0.5, 1);
    stop = true;
    burst.join();
    for (int i = 0; i < 100 && f.bytes() < sent; i++)
        f.loop.poll_completions(1);
    REQUIRE(f.bytes() == sent);
    // The second after it with turns of 1 ms, the shortest wait a worker uses, so every wake is a chance to spin: the
    // score turns within SPIN_SCORE_MAX / SPIN_MISS spins, where a spin that nothing ended would begin all 1000 turns,
    // and the CPU stays that of the same wakes on a loop that cannot spin.
    uint64_t spinning = 0, baseline = 0;
    const uint64_t used = against_baseline(1.0, 1, baseline, [&] { return turn_for(f.loop, 1.0, 1, &spinning); });
    INFO("the loop thread took " << used << " us of CPU in the second after the last message, " << baseline
                                 << " us without a spin; " << spinning << " turns began spinning");
    CHECK(spinning <= static_cast<uint64_t>(in_loop::SPIN_SCORE_MAX));
    CHECK(used < 2 * baseline + 1000);
}

// Serves a message on each of the fixture's connections every `gap` for a second, and answers the loop thread's CPU
// time, the wall time and the messages served.
struct paced_run
{
    uint64_t cpu_us;
    double   wall_us;
    uint64_t messages;
};

paced_run serve_paced(fixture& f, std::chrono::nanoseconds gap)
{
    std::atomic<bool> stop{false};
    uint64_t sent = 0;
    const uint64_t before = f.bytes();
    std::thread writer(paced_writer, f.ends(), gap, std::cref(stop), std::ref(sent));
    const auto t0 = std::chrono::steady_clock::now();
    const uint64_t used = turn_for(f.loop, 1.0, 1);
    const double wall_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    stop = true;
    writer.join();
    for (int i = 0; i < 100 && f.bytes() - before < sent; i++)
        f.loop.poll_completions(1);
    CHECK(f.bytes() - before == sent);
    return {used, wall_us, sent / 64};
}

TEST_CASE("a spin costs no more CPU than the sleeps it saves")
{
    if (!two_cpus())
    {
        MESSAGE("one CPU: the writer would take the loop's");
        return;
    }
    // A message on each of four connections every 20 us, a gap no spin should bridge, and every 5 us, one a spin
    // could: each served by the loop as it is and by the same loop with the spin off, which only sleeps.
    for (const auto gap : {std::chrono::microseconds(20), std::chrono::microseconds(5)})
    {
        fixture spinning;
        fixture sleeping;
        in_loop::m_taskrun_flag(sleeping.loop) = false;
        const paced_run a = serve_paced(spinning, gap);
        const paced_run b = serve_paced(sleeping, gap);
        const double per_a = static_cast<double>(a.cpu_us) / static_cast<double>(a.messages);
        const double per_b = static_cast<double>(b.cpu_us) / static_cast<double>(b.messages);
        INFO("every " << gap.count() << " us: " << a.cpu_us << " us of CPU for " << a.messages << " messages spinning, "
                      << b.cpu_us << " us for " << b.messages << " only sleeping");
        CHECK(per_a < 1.25 * per_b);
        // And the spin holds no core the loop that only sleeps leaves idle, where a slower core takes the whole of it.
        const double busy_a = static_cast<double>(a.cpu_us) / a.wall_us;
        const double busy_b = static_cast<double>(b.cpu_us) / b.wall_us;
        INFO("busy " << busy_a << " spinning, " << busy_b << " only sleeping");
        CHECK(busy_a < std::max(0.9, busy_b + 0.05));
    }
}
