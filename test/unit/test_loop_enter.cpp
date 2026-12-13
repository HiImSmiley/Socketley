#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

// Every standard header event_loop.h reaches, included before private is redefined, so only the loop's own class is
// opened up.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>
#include <liburing.h>

#include "shared/loop/event_loop.h"

// The private members these checks read, through the test_access<> friend the class names.
template <>
struct test_access<event_loop>
{
    static auto& m_pending_submissions(auto& o) { return o.m_pending_submissions; }
    static auto& m_ring(auto& o) { return o.m_ring; }
};
using in_loop = test_access<event_loop>;

// ─── WHAT THIS EXISTS TO CATCH ──────────────────────────────────────────────
//
// AN ENTRY THAT LEAVES ITS SUBMISSIONS BEHIND, OR WAITS OTHER THAN ASKED.  The loop enters the ring through its own
// enter() and not through liburing's submit and wait calls, so publishing the queue's tail to the kernel, the count
// handed over, the registered ring index and the timeout argument are all its own.  A tail never published leaves a
// receive unsubmitted while the turn sleeps out its whole timeout; a timeout passed without IORING_ENTER_EXT_ARG is
// read by the kernel as a signal mask and the wait ends at once with -EINVAL, so a quiet loop turns as fast as it can.

namespace {

constexpr uint16_t GROUP     = 0;
constexpr uint32_t BUF_COUNT = 16;
constexpr uint32_t BUF_SIZE  = 4096;

// A reader that counts the bytes it is handed.
struct counter : io_handler
{
    event_loop& loop;
    io_request  req{};
    uint64_t    bytes{0};

    counter(event_loop& l, int f) : loop(l)
    {
        req.owner  = this;
        req.fd     = f;
        req.length = 0;
    }

    bool arm()
    {
        return loop.submit_recv_multishot(req.fd, GROUP, &req) || loop.submit_read_provided(req.fd, GROUP, &req);
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        if (cqe->res > 0)
            loop.for_each_cqe_buf(GROUP, cqe, [&](const char*, uint32_t n) { bytes += n; });
        else if (cqe->flags & IORING_CQE_F_BUFFER)
            loop.return_cqe_buf(cqe, &req);
    }
};

struct fixture
{
    event_loop loop{64};
    int        near{-1};
    int        far{-1};
    std::unique_ptr<counter> reader;

    fixture()
    {
        REQUIRE(loop.init());
        REQUIRE(loop.setup_buf_ring(GROUP, BUF_COUNT, BUF_SIZE));
        int sv[2];
        REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
        near = sv[0];
        far = sv[1];
        reader = std::make_unique<counter>(loop, near);
    }

    ~fixture()
    {
        ::close(far);
        loop.shutdown_ring();
        ::close(near);
    }
};

double ms_since(std::chrono::steady_clock::time_point from)
{
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - from).count();
}

} // namespace

TEST_CASE("a sleeping turn hands its queued submissions over in the entry it sleeps in")
{
    fixture f;
    REQUIRE(::write(f.far, "hello", 5) == 5);
    REQUIRE(f.reader->arm());
    REQUIRE(in_loop::m_pending_submissions(f.loop) > 0);
    const auto from = std::chrono::steady_clock::now();
    uint32_t got = 0;
    for (int i = 0; i < 4 && f.reader->bytes < 5; i++)
        got += f.loop.poll_completions(2000);
    const double took = ms_since(from);
    CHECK(f.reader->bytes == 5);
    CHECK(got >= 1);
    CHECK(took < 500.0);
}

namespace
{
// Work handed over in shared memory, as a shard ring is, which no completion reports.
struct shared_work final : idle_watch
{
    bool work{true};
    bool ready() override { return work; }
    bool sleep() override { return !work; }
    void woke() override {}
};
}   // namespace

TEST_CASE("work in shared memory alone takes no entry into the kernel; queued task work does")
{
    fixture f;
    REQUIRE(f.reader->arm());
    f.loop.flush();
    shared_work w;
    f.loop.set_idle_watch(&w);
    const uint64_t before = f.loop.entries();
    for (int i = 0; i < 4; i++)
        CHECK(f.loop.poll_completions(1000) == 0);
    CHECK(f.loop.entries() == before);
    // Bytes that came in are task work the kernel flags, which an entry runs and the reader gets.
    REQUIRE(::write(f.far, "x", 1) == 1);
    for (int i = 0; i < 50 && f.reader->bytes < 1; i++)
        f.loop.poll_completions(1000);
    CHECK(f.reader->bytes == 1);
    CHECK(f.loop.entries() > before);
    f.loop.set_idle_watch(nullptr);
}

TEST_CASE("a quiet turn sleeps as long as it was asked and no longer")
{
    fixture f;
    REQUIRE(f.reader->arm());
    f.loop.flush();
    for (int ms : {20, 60})
    {
        const auto from = std::chrono::steady_clock::now();
        const uint32_t got = f.loop.poll_completions(ms);
        const double took = ms_since(from);
        INFO("asked " << ms << " ms, slept " << took << " ms");
        CHECK(got == 0);
        CHECK(took >= ms * 0.8);
        CHECK(took < ms + 200.0);
    }
}

TEST_CASE("flush hands the queue to the kernel without waiting for its completions")
{
    fixture f;
    REQUIRE(f.reader->arm());
    const unsigned tail = in_loop::m_ring(f.loop).sq.sqe_tail;
    REQUIRE(IO_URING_READ_ONCE(*in_loop::m_ring(f.loop).sq.khead) != tail);
    const auto from = std::chrono::steady_clock::now();
    f.loop.flush();
    CHECK(ms_since(from) < 100.0);
    CHECK(in_loop::m_pending_submissions(f.loop) == 0);
    CHECK(IO_URING_READ_ONCE(*in_loop::m_ring(f.loop).sq.khead) == tail);
    // What the kernel took arrives at the next turn.
    REQUIRE(::write(f.far, "abc", 3) == 3);
    for (int i = 0; i < 4 && f.reader->bytes < 3; i++)
        f.loop.poll_completions(500);
    CHECK(f.reader->bytes == 3);
}
