// The loop's file operations (shared/loop/file_io.h) and the outbound connection kept between exchanges
// (shared/http/outbound_http.h): what each operation costs the heap, that a socket's net operations wait on a
// non-blocking socket, and that a kept connection the host closed is dialled again rather than written into.
//
// An operation that allocated would put a malloc and a free on every read a runtime serves from disk; a recv or send
// that answered -EAGAIN on a socket file_send left non-blocking would end a sync upload or a connection; a kept
// connection reused after the host closed it fails the exchange outright, since nothing tries it again.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "shared/http/outbound_http.h"
#include "shared/loop/event_loop.h"
#include "shared/loop/file_io.h"
#include "shared/loop/hash_pool.h"
#include "shared/loop/inline_gate.h"

namespace
{

std::atomic<uint64_t> g_allocs{0};

// Out of line, so the compiler does not pair a free() it can see with an operator new it can see.
[[gnu::noinline]] void* counted_alloc(size_t n)
{
    g_allocs.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(n ? n : 1))
        return p;
    throw std::bad_alloc();
}
[[gnu::noinline]] void counted_free(void* p) noexcept { std::free(p); }

}   // namespace

void* operator new(size_t n) { return counted_alloc(n); }
void* operator new[](size_t n) { return counted_alloc(n); }
void operator delete(void* p) noexcept { counted_free(p); }
void operator delete[](void* p) noexcept { counted_free(p); }
void operator delete(void* p, size_t) noexcept { counted_free(p); }
void operator delete[](void* p, size_t) noexcept { counted_free(p); }

namespace
{

struct ring : io_handler
{
    event_loop loop{256};
    std::unique_ptr<socketley::file_io> io;

    ring()
    {
        REQUIRE(loop.init());
        io = std::make_unique<socketley::file_io>(loop, this);
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (req && socketley::file_io::owns_type(req->type))
            io->on_cqe(cqe);
    }

    template <typename Done>
    bool turn_until(Done done, int ms = 3000)
    {
        for (int i = 0; i < ms && !done(); ++i)
            loop.poll_completions(1);
        return done();
    }
};

// A connected pair of TCP sockets on the loopback, the second the accepted end.
void tcp_pair(int sv[2])
{
    const int l = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(l >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof a;
    REQUIRE(::bind(l, reinterpret_cast<sockaddr*>(&a), n) == 0);
    REQUIRE(::listen(l, 1) == 0);
    REQUIRE(::getsockname(l, reinterpret_cast<sockaddr*>(&a), &n) == 0);
    sv[0] = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(::connect(sv[0], reinterpret_cast<sockaddr*>(&a), n) == 0);
    sv[1] = ::accept4(l, nullptr, nullptr, SOCK_CLOEXEC);
    REQUIRE(sv[1] >= 0);
    ::close(l);
}

}   // namespace

TEST_CASE("a read through the ring costs no allocation once the pool holds what is in flight")
{
    ring r;
    char path[] = "/tmp/file_io_ops_XXXXXX";
    const int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::unlink(path);
    std::string data(4096, 'x');
    REQUIRE(::pwrite(fd, data.data(), data.size(), 0) == static_cast<ssize_t>(data.size()));

    // A callback holding what a runtime's does: the object, a shared buffer and a generation.
    auto buf = std::make_shared<std::string>(4096, '\0');
    auto alive = std::make_shared<bool>(true);
    int done = 0;
    auto one = [&]
    {
        REQUIRE(r.io->pread(fd, buf->data(), 4096, 0, [&done, buf, alive, gen = uint64_t{7}](int64_t res)
            {
                if (*alive && gen == 7 && res == 4096)
                    ++done;
            }));
        const int want = done + 1;
        REQUIRE(r.turn_until([&] { return done == want; }));
    };
    for (int i = 0; i < 4; ++i)
        one();
    const uint64_t before = g_allocs.load();
    for (int i = 0; i < 1000; ++i)
        one();
    const uint64_t per_1000 = g_allocs.load() - before;
    MESSAGE("allocations in 1000 reads: " << per_1000);
    CHECK(per_1000 == 0);
    CHECK(r.io->inflight() == 0);
    ::close(fd);
}

TEST_CASE("operations past one chunk of the pool all complete, and a finished one is no longer owned")
{
    ring r;
    char path[] = "/tmp/file_io_ops_XXXXXX";
    const int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::unlink(path);
    REQUIRE(::pwrite(fd, "abcdefgh", 8, 0) == 8);
    std::vector<char> bufs(100);
    int done = 0;
    for (int i = 0; i < 100; ++i)
        REQUIRE(r.io->pread(fd, &bufs[static_cast<size_t>(i)], 1, static_cast<uint64_t>(i % 8),
                            [&done](int64_t res) { done += res == 1; }));
    CHECK(r.io->inflight() == 100);
    REQUIRE(r.turn_until([&] { return done == 100; }));
    CHECK(r.io->inflight() == 0);
    for (int i = 0; i < 100; ++i)
        CHECK(bufs[static_cast<size_t>(i)] == "abcdefgh"[i % 8]);

    // Not an op of the pool, and an op of it that finished, are both refused.
    io_request foreign{};
    foreign.type = op_file_read;
    char other[512];
    foreign.buffer = other;
    CHECK_FALSE(r.io->owns(&foreign));
    ::close(fd);
}

TEST_CASE("the disk gate keeps the loop for slow calls within 10 ms a second, gives the ring 100 ms once they spend it, "
          "doubles that while it recurs, and starts small after ten quiet seconds")
{
    using socketley::inline_gate;
    constexpr uint64_t ms = 1'000'000;
    inline_gate g;
    CHECK_FALSE(g.took(1000 * ms, ms / 20));
    // Slow, but within the second's budget: the loop keeps it.
    CHECK(g.took(1000 * ms, 2 * ms));
    CHECK(g.spells() == 0);
    CHECK(g.off_ns() == 0);
    // The second's slow calls past 10 ms: a spell.
    CHECK(g.took(1100 * ms, 9 * ms));
    CHECK(g.spells() == 1);
    CHECK(g.off_ns() == 100 * ms);
    CHECK(g.took(1300 * ms, 20 * ms));
    CHECK(g.spells() == 2);
    CHECK(g.off_ns() == 200 * ms);
    // A slow call a second, each under the budget, never spends it.
    for (uint64_t t = 3000; t < 9000; t += 1100)
        CHECK(g.took(t * ms, 5 * ms));
    CHECK(g.spells() == 2);
    for (uint64_t t = 9000; t < 16500; t += 500)
        g.took(t * ms, 20 * ms);
    CHECK(g.off_ns() == inline_gate::max_off_ns);
    // Ten seconds without a spell, and the next is the first again.
    CHECK(g.took(30000 * ms, 20 * ms));
    CHECK(g.off_ns() == 100 * ms);
    CHECK(g.slow_calls() == 2 + 1 + 6 + 15 + 1);
    CHECK(g.inline_calls() == g.slow_calls() + 1);
}

TEST_CASE("a write that blocks the loop sends the next ones to the ring, and after the spell the loop writes again")
{
    ring r;
    socketley::inline_gate& gate = r.loop.disk_gate();
    char path[] = "/tmp/file_io_ops_XXXXXX";
    const int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::unlink(path);

    int done = 0;
    auto write_one = [&](uint64_t off)
    {
        const int want = done + 1;
        REQUIRE(r.io->pwrite(fd, "x", 1, off, [&done](int64_t res) { done += res == 1; }));
        REQUIRE(r.turn_until([&] { return done == want; }));
    };

    // A write of its own on the loop, then one that waits on the file's lock while a thread holds it with a large
    // write: a call into the page cache that blocks, as a throttled one does, on any file system, past the budget.
    write_one(0);
    CHECK(gate.inline_calls() == 1);
    // The holder's write grows from 16 MiB until the wait spends the budget, and stays short of the spell it starts.
    const std::string big(128u << 20, 'b');
    bool closed = false;
    for (int attempt = 0; attempt < 20 && !closed; ++attempt)
    {
        gate.reopen();
        const uint64_t spells = gate.spells();
        const size_t len = std::min<size_t>(big.size(), size_t{16} << 20 << std::min(attempt, 3));
        REQUIRE(::ftruncate(fd, 0) == 0);
        std::atomic<bool> began{false};
        std::thread holder([&]
        {
            began = true;
            if (::pwrite(fd, big.data(), len, 1 << 20) < 0) {}
        });
        while (!began)
            std::this_thread::yield();
        struct stat st{};
        for (int i = 0; i < 1000000 && ::fstat(fd, &st) == 0 && st.st_size <= (1 << 20); ++i) {}
        write_one(0);
        holder.join();
        closed = gate.spells() > spells && !gate.open();
    }
    REQUIRE(closed);

    // The spell's writes go to the ring: the gate runs none of them.
    const uint64_t here = gate.inline_calls();
    for (int i = 0; i < 3; ++i)
        write_one(static_cast<uint64_t>(i));
    CHECK(gate.inline_calls() == here);

    // After the spell, and a turn that reads the clock, the loop writes again.
    std::this_thread::sleep_for(std::chrono::nanoseconds(gate.off_ns()) + std::chrono::milliseconds(50));
    bool ticked = false;
    REQUIRE(r.io->after(std::chrono::milliseconds(1), [&ticked](int64_t) { ticked = true; }));
    REQUIRE(r.turn_until([&] { return ticked; }));
    CHECK(gate.open());
    write_one(0);
    CHECK(gate.inline_calls() == here + 1);
    char c = 0;
    REQUIRE(::pread(fd, &c, 1, 0) == 1);
    CHECK(c == 'x');
    ::close(fd);
}

TEST_CASE("an open, a rename and an unlink made on the loop answer from a completion, as the ring's do")
{
    ring r;
    char dir[] = "/tmp/file_io_ops_XXXXXX";
    REQUIRE(::mkdtemp(dir));
    const int dfd = ::open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    REQUIRE(dfd >= 0);
    socketley::inline_gate& gate = r.loop.disk_gate();
    gate.reopen();
    const uint64_t before = gate.inline_calls();

    int64_t opened = -1;
    bool answered = false;
    REQUIRE(r.io->openat(dfd, "a", O_WRONLY | O_CREAT | O_EXCL, 0600,
                         [&](int64_t res) { opened = res; answered = true; }));
    // Not inside the call that queued it, though the open is already made.
    CHECK_FALSE(answered);
    REQUIRE(r.turn_until([&] { return answered; }));
    REQUIRE(opened >= 0);
    CHECK((::fcntl(static_cast<int>(opened), F_GETFL) & O_NONBLOCK) == 0);
    CHECK((::fcntl(static_cast<int>(opened), F_GETFD) & FD_CLOEXEC) != 0);
    ::close(static_cast<int>(opened));
    // One that may find a file is opened non-blocking here, and the caller's own flags are put back.
    answered = false;
    REQUIRE(r.io->openat(dfd, "c", O_WRONLY | O_CREAT | O_TRUNC, 0600, [&](int64_t res) { opened = res; answered = true; }));
    REQUIRE(r.turn_until([&] { return answered; }));
    REQUIRE(opened >= 0);
    CHECK((::fcntl(static_cast<int>(opened), F_GETFL) & O_NONBLOCK) == 0);
    ::close(static_cast<int>(opened));
    ::unlinkat(dfd, "c", 0);

    int64_t res = 1;
    answered = false;
    REQUIRE(r.io->renameat(dfd, "a", dfd, "b", [&](int64_t x) { res = x; answered = true; }));
    REQUIRE(r.turn_until([&] { return answered; }));
    CHECK(res == 0);
    answered = false;
    // An open that makes nothing stays on the ring, which tries it without waiting itself.
    const uint64_t plain = gate.inline_calls();
    REQUIRE(r.io->openat(dfd, "a", O_RDONLY, 0, [&](int64_t x) { res = x; answered = true; }));
    REQUIRE(r.turn_until([&] { return answered; }));
    CHECK(res == -ENOENT);
    CHECK(gate.inline_calls() == plain);
    answered = false;
    REQUIRE(r.io->unlinkat(dfd, "b", 0, [&](int64_t x) { res = x; answered = true; }));
    REQUIRE(r.turn_until([&] { return answered; }));
    CHECK(res == 0);
    CHECK(gate.inline_calls() == before + 4);

    // A FIFO nobody reads would hold a blocking open on the loop for good: it goes to the ring, which waits on it there.
    REQUIRE(::mkfifoat(dfd, "f", 0600) == 0);
    answered = false;
    const uint64_t at = gate.inline_calls();
    REQUIRE(r.io->openat(dfd, "f", O_WRONLY | O_CREAT, 0600, [&](int64_t x) { res = x; answered = true; }));
    CHECK(gate.inline_calls() == at + 1);
    const int reader = ::open((std::string(dir) + "/f").c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    REQUIRE(reader >= 0);
    REQUIRE(r.turn_until([&] { return answered; }));
    CHECK(res >= 0);
    if (res >= 0)
        ::close(static_cast<int>(res));
    ::close(reader);
    ::unlinkat(dfd, "f", 0);
    ::close(dfd);
    ::rmdir(dir);
}

TEST_CASE("a socket's recv and send wait on a non-blocking socket rather than answer -EAGAIN")
{
    ring r;
    int sv[2];
    tcp_pair(sv);
    REQUIRE(::fcntl(sv[1], F_SETFL, ::fcntl(sv[1], F_GETFL) | O_NONBLOCK) == 0);

    // Nothing to read yet: the recv stays in the ring until bytes come.
    char in[16] = {};
    int64_t got = 1;
    bool heard = false;
    REQUIRE(r.io->recv(sv[1], in, sizeof in, [&](int64_t res) { got = res; heard = true; }));
    r.turn_until([&] { return heard; }, 50);
    CHECK_FALSE(heard);
    REQUIRE(::send(sv[0], "hello", 5, 0) == 5);
    REQUIRE(r.turn_until([&] { return heard; }));
    CHECK(got == 5);
    CHECK(std::string(in, 5) == "hello");

    // A send larger than the socket takes at once waits for room, and is continued until all of it is out.
    const std::string out(16u << 20, 'y');
    int64_t sent = 0;
    bool sent_heard = false;
    REQUIRE(r.io->send(sv[1], out.data(), static_cast<uint32_t>(out.size()), [&](int64_t res)
                       {
                           sent = res;
                           sent_heard = true;
                       }));
    r.turn_until([&] { return sent_heard; }, 20);
    CHECK_FALSE(sent_heard);
    std::atomic<size_t> drained{0};
    std::thread reader([&]
        {
            char sink[65536];
            for (ssize_t n; drained < out.size() && (n = ::recv(sv[0], sink, sizeof sink, 0)) > 0;)
                drained += static_cast<size_t>(n);
        });
    const bool all_out = r.turn_until([&] { return sent_heard; }, 5000);
    if (!all_out)
        ::shutdown(sv[0], SHUT_RDWR);
    reader.join();
    REQUIRE(all_out);
    CHECK(sent == static_cast<int64_t>(out.size()));
    CHECK(drained == out.size());
    ::close(sv[0]);
    ::close(sv[1]);
}

namespace
{

// A host on the loopback answering each request with a short 200, keeping the connection or closing it after each
// answer, at once or a while later.
struct host
{
    int listener{-1};
    uint16_t port{0};
    bool close_after{false};
    int close_late_ms{0};
    std::atomic<int> accepted{0};
    std::thread t;

    explicit host(bool close_each, int late_ms = 0) : close_after(close_each), close_late_ms(late_ms)
    {
        listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        REQUIRE(listener >= 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t n = sizeof a;
        REQUIRE(::bind(listener, reinterpret_cast<sockaddr*>(&a), n) == 0);
        REQUIRE(::listen(listener, 8) == 0);
        REQUIRE(::getsockname(listener, reinterpret_cast<sockaddr*>(&a), &n) == 0);
        port = ntohs(a.sin_port);
        t = std::thread([this] { serve(); });
    }

    ~host()
    {
        ::shutdown(listener, SHUT_RDWR);
        ::close(listener);
        t.join();
    }

    void serve()
    {
        for (;;)
        {
            const int c = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0)
                return;
            ++accepted;
            std::string in;
            char buf[4096];
            for (;;)
            {
                const ssize_t n = ::recv(c, buf, sizeof buf, 0);
                if (n <= 0)
                    break;
                in.append(buf, static_cast<size_t>(n));
                if (in.find("\r\n\r\n") == std::string::npos)
                    continue;
                in.clear();
                static constexpr char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                if (::send(c, answer, sizeof answer - 1, MSG_NOSIGNAL) < 0)
                    break;
                if (close_after)
                {
                    if (close_late_ms)
                        std::this_thread::sleep_for(std::chrono::milliseconds(close_late_ms));
                    break;
                }
            }
            ::close(c);
        }
    }
};

struct outbound : ring
{
    socketley::hash_pool resolver{0};
    std::unique_ptr<socketley::http_peer> peer;

    explicit outbound(uint16_t port)
    {
        socketley::http_target t;
        std::string why;
        REQUIRE(socketley::parse_http_url("http://127.0.0.1:" + std::to_string(port) + "/", t, why));
        peer = std::make_unique<socketley::http_peer>(loop, *io, resolver, t, "", "test");
    }

    ~outbound()
    {
        peer.reset();
        for (int i = 0; i < 50; ++i)
            loop.poll_completions(1);
    }

    int ask()
    {
        socketley::http_request q;
        q.head = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        int status = -1;
        peer->exchange(std::move(q), [&status](socketley::http_answer a) { status = a.status; });
        turn_until([&] { return status >= 0; });
        return status;
    }
};

}   // namespace

TEST_CASE("a kept connection the host keeps is used again")
{
    host h(false);
    outbound o(h.port);
    CHECK(o.ask() == 200);
    for (int i = 0; i < 20; ++i)
        o.loop.poll_completions(1);
    CHECK(o.ask() == 200);
    CHECK(o.ask() == 200);
    CHECK(o.peer->connects() == 1);
    CHECK(o.peer->reuses() == 2);
    CHECK(h.accepted == 1);
}

TEST_CASE("a kept connection the host closed is dialled again, and the exchange is answered")
{
    host h(true);
    outbound o(h.port);
    CHECK(o.ask() == 200);
    // The host's close reaches this side before the next exchange starts.
    for (int i = 0; i < 50; ++i)
        o.loop.poll_completions(1);
    CHECK(o.ask() == 200);
    // And at once after an answer, before its turn is over: the close is asked of the socket.
    CHECK(o.ask() == 200);
    CHECK(o.peer->reuses() == 0);
    CHECK(o.peer->connects() == 3);
    CHECK(h.accepted == 3);
}

TEST_CASE("a request on a kept connection the host closes unread is sent again on a fresh one")
{
    host h(true, 30);
    outbound o(h.port);
    CHECK(o.ask() == 200);
    // At once: the host still holds the connection, so it is taken, and the host closes it with the request unread.
    CHECK(o.ask() == 200);
    CHECK(o.peer->connects() == 2);
    CHECK(o.peer->reuses() == 0);
    CHECK(h.accepted == 2);
}

TEST_CASE("a wait on a word in memory another process shares ends at that process's wake, and at once where it moved")
{
    if (!socketley::file_io::can_wait_word())
    {
        MESSAGE("the kernel has no FUTEX_WAIT on the ring (6.7)");
        return;
    }
    ring r;
    void* m = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(m != MAP_FAILED);
    auto* word = new (m) std::atomic<uint32_t>(7);

    // A word that holds another value than the one asked ends the wait at once, as a wake.
    int64_t got = -1;
    bool done = false;
    REQUIRE(r.io->wait_word(*word, 6, [&](int64_t res) { got = res; done = true; }));
    REQUIRE(r.turn_until([&] { return done; }));
    CHECK(got == 0);

    // The wait holds until the other process moves the word and wakes it: idp's hasher in another shard.
    done = false;
    got = -1;
    const uint64_t allocs = g_allocs.load();
    REQUIRE(r.io->wait_word(*word, 7, [&](int64_t res) { got = res; done = true; }));
    CHECK(g_allocs.load() == allocs);
    CHECK_FALSE(r.turn_until([&] { return done; }, 100));
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0)
    {
        word->store(8, std::memory_order_seq_cst);
        ::syscall(SYS_futex, reinterpret_cast<uint32_t*>(word), FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
        ::_exit(0);
    }
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(r.turn_until([&] { return done; }));
    CHECK(got == 0);
    CHECK(word->load() == 8);
    ::munmap(m, 4096);
}
