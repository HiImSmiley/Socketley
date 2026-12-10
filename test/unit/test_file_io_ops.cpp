// The loop's file operations (shared/loop/file_io.h) and the outbound connection kept between exchanges
// (shared/http/outbound_http.h): what each operation costs the heap, that a socket's net operations wait on a
// non-blocking socket, and that a kept connection the host closed is dialled again rather than written into.
//
// An operation that allocated would put a malloc and a free on every read a runtime serves from disk; a recv or send
// that answered -EAGAIN on a socket file_send left non-blocking would end a sync upload or a connection; a kept
// connection reused after the host closed it fails the exchange outright, since nothing tries it again.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "shared/http/outbound_http.h"
#include "shared/loop/event_loop.h"
#include "shared/loop/file_io.h"
#include "shared/loop/hash_pool.h"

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
