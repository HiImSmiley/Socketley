#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/loop/child_process.h"
#include "shared/loop/event_loop.h"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace socketley;

namespace
{

std::string read_all(int fd)
{
    std::string out;
    char buf[4096];
    for (ssize_t n; (n = ::read(fd, buf, sizeof buf)) > 0;)
        out.append(buf, static_cast<size_t>(n));
    return out;
}

// Turns the ring until `until` or ten seconds, ticking each child as a runtime's tick would.
template <class F>
bool turn(event_loop& loop, proc::child& c, F until)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!until() && std::chrono::steady_clock::now() < end)
    {
        loop.poll_completions(1);
        c.tick();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return until();
}

}   // namespace

TEST_CASE("child_process: its output where planned, its end heard through the ring, and nothing open it was not given")
{
    event_loop loop{64};
    REQUIRE(loop.init());
    int out[2];
    REQUIRE(::pipe2(out, O_CLOEXEC) == 0);
    // A descriptor this process holds without CLOEXEC, which the child must not see.
    const int leak = ::open("/dev/null", O_RDONLY);
    REQUIRE(leak >= 0);
    proc::plan p;
    p.path = "/bin/sh";
    p.argv = {"sh", "-c", "echo hi; ls /proc/self/fd | wc -l; trap - TERM; exit 3"};
    p.fd_out = out[1];
    std::string why;
    auto c = proc::child::start(loop, p, why);
    REQUIRE_MESSAGE(c, why);
    ::close(out[1]);
    int status = -1;
    c->on_exit = [&](int st) { status = st; };
    CHECK(turn(loop, *c, [&] { return c->done(); }));
    CHECK(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 3);
    const std::string got = read_all(out[0]);
    // 0, 1, 2 and the one ls reads the directory through.
    CHECK(got == "hi\n4\n");
    ::close(out[0]);
    ::close(leak);
}

TEST_CASE("child_process: signals back to their defaults, a memory limit, and stop's SIGKILL after the grace")
{
    event_loop loop{64};
    REQUIRE(loop.init());
    // Blocked and ignored here; the child must have both back.
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGTERM);
    ::sigprocmask(SIG_BLOCK, &block, nullptr);
    ::signal(SIGINT, SIG_IGN);
    int out[2];
    REQUIRE(::pipe2(out, O_CLOEXEC) == 0);
    proc::plan p;
    p.path = "/bin/sh";
    p.argv = {"sh", "-c", "grep -E '^(SigBlk|SigIgn)' /proc/self/status; ulimit -v; exec sleep 30"};
    p.fd_out = out[1];
    p.memory_bytes = 512ull << 20;
    std::string why;
    auto c = proc::child::start(loop, p, why);
    REQUIRE_MESSAGE(c, why);
    ::close(out[1]);
    int status = -1;
    c->on_exit = [&](int st) { status = st; };
    std::string got;
    char buf[512];
    // Read until the limit's line, which comes last; sleep then holds the pipe open.
    while (got.find("524288") == std::string::npos)
    {
        const ssize_t n = ::read(out[0], buf, sizeof buf);
        if (n <= 0)
            break;
        got.append(buf, static_cast<size_t>(n));
    }
    CHECK(got.find("SigBlk:\t0000000000000000") != std::string::npos);
    CHECK(got.find("SigIgn:\t0000000000000000") != std::string::npos);
    CHECK(got.find("524288") != std::string::npos);
    // SIGTERM, back to its default, ends it before the grace.
    c->stop(5000);
    CHECK(turn(loop, *c, [&] { return c->done(); }));
    CHECK(WIFSIGNALED(status));
    CHECK(WTERMSIG(status) == SIGTERM);
    ::close(out[0]);
    ::sigprocmask(SIG_UNBLOCK, &block, nullptr);
    ::signal(SIGINT, SIG_DFL);
}

TEST_CASE("child_process: one that ignores SIGTERM is killed when the grace is up")
{
    event_loop loop{64};
    REQUIRE(loop.init());
    proc::plan p;
    p.path = "/bin/sh";
    p.argv = {"sh", "-c", "trap '' TERM; while :; do sleep 0.05; done"};
    std::string why;
    auto c = proc::child::start(loop, p, why);
    REQUIRE_MESSAGE(c, why);
    int status = -1;
    c->on_exit = [&](int st) { status = st; };
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto t0 = std::chrono::steady_clock::now();
    c->stop(300);
    CHECK(turn(loop, *c, [&] { return c->done(); }));
    CHECK(WIFSIGNALED(status));
    CHECK(WTERMSIG(status) == SIGKILL);
    CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(300));
}

TEST_CASE("child_process: a child does not outlive the process that started it, and kill_orphan ends what is left")
{
    // A middle process starts the child and dies; the child, planned to die with its parent, goes with it.
    int out[2];
    REQUIRE(::pipe(out) == 0);
    const pid_t mid = ::fork();
    REQUIRE(mid >= 0);
    if (mid == 0)
    {
        event_loop loop{16};
        if (!loop.init())
            _exit(2);
        proc::plan p;
        p.path = "/bin/sleep";
        p.argv = {"sleep", "30"};
        std::string why;
        auto c = proc::child::start(loop, p, why);
        if (!c)
            _exit(3);
        const std::string pid = std::to_string(c->pid()) + "\n";
        if (::write(out[1], pid.data(), pid.size()) < 0) {}
        _exit(0);
    }
    ::close(out[1]);
    const std::string got = read_all(out[0]);
    ::close(out[0]);
    int st = 0;
    ::waitpid(mid, &st, 0);
    REQUIRE(WIFEXITED(st));
    REQUIRE(WEXITSTATUS(st) == 0);
    const pid_t orphan = static_cast<pid_t>(std::atol(got.c_str()));
    REQUIRE(orphan > 0);
    bool gone = false;
    for (int i = 0; i < 200 && !gone; ++i)
    {
        // Where this test is the reaper of orphans (pid 1 of run_all.sh's namespace) the dead child stays a zombie until reaped here.
        gone = ::waitpid(orphan, nullptr, WNOHANG) == orphan || ::kill(orphan, 0) != 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    CHECK(gone);

    // Planned to outlive its parent, it is left; its pid file lets the next start end it.
    char dir[] = "/tmp/socketley-child-XXXXXX";
    REQUIRE(::mkdtemp(dir));
    const std::string pid_file = std::string(dir) + "/pid";
    event_loop loop{16};
    REQUIRE(loop.init());
    proc::plan p;
    p.path = "/bin/sleep";
    p.argv = {"sleep", "30"};
    p.die_with_parent = false;
    p.pid_file = pid_file;
    std::string why;
    auto c = proc::child::start(loop, p, why);
    REQUIRE_MESSAGE(c, why);
    const pid_t left = c->pid();
    // As a dead worker's child would be: long past its execve.
    char exe[256] = {};
    for (int i = 0; i < 200; ++i)
    {
        const ssize_t n = ::readlink(("/proc/" + std::to_string(left) + "/exe").c_str(), exe, sizeof exe - 1);
        if (n > 0 && std::string_view(exe, static_cast<size_t>(n)).ends_with("/sleep"))
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    proc::kill_orphan(pid_file);
    int status = -1;
    c->on_exit = [&](int s) { status = s; };
    CHECK(turn(loop, *c, [&] { return c->done(); }));
    CHECK(WIFSIGNALED(status));
    CHECK(::kill(left, 0) != 0);
    CHECK(::access(pid_file.c_str(), F_OK) != 0);
    ::rmdir(dir);
}
