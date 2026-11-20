#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "shared/dns/wire.h"
#include "shared/net/async_resolver.h"
#include "shared/net/dns_client.h"

// The kernel's generator, made to fail on demand: this binary's definition is the one dns_client links against.
static bool g_random_fails = false;
extern "C" ssize_t getrandom(void* buf, size_t n, unsigned int)
{
    if (g_random_fails)
    {
        errno = ENOSYS;
        return -1;
    }
    auto* p = static_cast<unsigned char*>(buf);
    static uint32_t x = 0x9e3779b9u;
    for (size_t i = 0; i < n; ++i)
    {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        p[i] = static_cast<unsigned char>(x);
    }
    return static_cast<ssize_t>(n);
}

namespace
{

// A resolv.conf naming one nameserver on this machine; the client's own counters say what it sent.
struct fake_conf
{
    std::string path;

    explicit fake_conf(int port = 53)
    {
        char tmpl[] = "/tmp/skl-test-dns-client-XXXXXX";
        const int t = ::mkstemp(tmpl);
        REQUIRE(t >= 0);
        ::close(t);
        path = tmpl;
        std::ofstream(path) << "nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:" << port << "\n";
        ::setenv("SOCKETLEY_RESOLV_CONF", path.c_str(), 1);
    }
    ~fake_conf() { ::unlink(path.c_str()); }
};

// A nameserver on a port of its own that hands each question to the test to answer.
struct fake_server
{
    int fd{-1};
    int port{0};
    sockaddr_in peer{};

    fake_server()
    {
        fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        socklen_t l = sizeof a;
        REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &l) == 0);
        port = ntohs(a.sin_port);
    }
    ~fake_server() { ::close(fd); }

    // The next question, empty when none came within a second.
    std::string question()
    {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 1000) != 1)
            return {};
        char buf[512];
        socklen_t l = sizeof peer;
        const ssize_t n = ::recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&peer), &l);
        return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string{};
    }
    void answer(const std::string& m)
    {
        REQUIRE(::sendto(fd, m.data(), m.size(), 0, reinterpret_cast<sockaddr*>(&peer), sizeof peer) ==
                static_cast<ssize_t>(m.size()));
    }
};

// The answer to question `q` carrying `records` (each owner, type, class, ttl, rdata already in wire form).
std::string answer_to(const std::string& q, uint16_t count, const std::string& records)
{
    std::string m = q.substr(0, 12);
    m[2] = static_cast<char>(0x81);
    m[3] = static_cast<char>(0x80);
    m[6] = static_cast<char>(count >> 8);
    m[7] = static_cast<char>(count);
    m[10] = m[11] = 0;
    // The question as asked, without the OPT record that followed it.
    size_t at = 12;
    while (q[at])
        at += 1 + static_cast<uint8_t>(q[at]);
    m += q.substr(12, at + 5 - 12);
    return m + records;
}

std::string rr(const std::string& owner_wire, uint16_t type, uint32_t ttl, const std::string& rdata)
{
    std::string r = owner_wire;
    socketley::bytes::append_be16(r, type);
    socketley::bytes::append_be16(r, 1);
    socketley::bytes::append_be32(r, ttl);
    socketley::bytes::append_be16(r, static_cast<uint16_t>(rdata.size()));
    return r + rdata;
}

}   // namespace

TEST_CASE("without the kernel's randomness no question is sent, and the caller is told unsure")
{
    fake_conf conf;
    socketley::dns_client c;
    std::vector<socketley::endpoint> out;

    g_random_fails = true;
    CHECK(c.ask("www.example.test.", AF_INET, out) == socketley::dns_client::state::unsure);
    CHECK(c.counted().sent == 0);
    std::vector<socketley::dns_client::record> recs;
    bool nx = false;
    CHECK(c.ask_records("example.test.", 16, recs, nx) == socketley::dns_client::state::unsure);
    CHECK(c.counted().sent == 0);

    // The same client with randomness back sends both questions, so the zero above is the refusal and not a no-op.
    g_random_fails = false;
    CHECK(c.ask("www.example.test.", AF_UNSPEC, out) == socketley::dns_client::state::pending);
    CHECK(c.counted().sent == 2);
}

TEST_CASE("an answer's addresses come with the shortest time to live of the chain that led to them")
{
    fake_server srv;
    fake_conf conf(srv.port);
    socketley::dns_client c;
    std::vector<socketley::endpoint> out;
    uint32_t ttl = 0;
    REQUIRE(c.ask("www.example.test.", AF_INET, out, &ttl) == socketley::dns_client::state::pending);
    const std::string q = srv.question();
    REQUIRE(q.size() > 12);
    std::string www, target;
    REQUIRE(socketley::dns::host_to_wire("www.example.test", www));
    REQUIRE(socketley::dns::host_to_wire("cdn.example.test", target));
    // An alias living 30 seconds to an address living 300, a second address living 120, and then a record cut short.
    std::string recs = rr(www, socketley::dns::type::CNAME, 30, target) +
                       rr(target, socketley::dns::type::A, 300, std::string("\x0a\x00\x00\x01", 4)) +
                       rr(target, socketley::dns::type::A, 120, std::string("\x0a\x00\x00\x02", 4));
    std::string cut = rr(target, socketley::dns::type::A, 5, std::string("\x0a\x00\x00\x03", 4));
    recs += cut.substr(0, cut.size() - 2);
    srv.answer(answer_to(q, 4, recs));
    socketley::dns_client::state st = socketley::dns_client::state::pending;
    for (int i = 0; i < 100 && st == socketley::dns_client::state::pending; ++i)
    {
        ::usleep(10000);
        st = c.ask("www.example.test.", AF_INET, out, &ttl);
    }
    REQUIRE(st == socketley::dns_client::state::ready);
    CHECK(out.size() == 2);
    CHECK(ttl == 30);
}

TEST_CASE("a record set's records carry their own time to live")
{
    fake_server srv;
    fake_conf conf(srv.port);
    socketley::dns_client c;
    std::vector<socketley::dns_client::record> out;
    bool nx = false;
    REQUIRE(c.ask_records("example.test.", socketley::dns::type::MX, out, nx) == socketley::dns_client::state::pending);
    const std::string q = srv.question();
    REQUIRE(q.size() > 12);
    std::string apex, mx;
    REQUIRE(socketley::dns::host_to_wire("example.test", apex));
    REQUIRE(socketley::dns::host_to_wire("mx.example.test", mx));
    // The exchange points back at the owner's suffix, which the reader must follow from the record's own offset.
    std::string rd = std::string("\x00\x0a", 2) + std::string("\x02mx\xc0\x0c", 5);
    srv.answer(answer_to(q, 1, rr(std::string("\xc0\x0c", 2), socketley::dns::type::MX, 3600, rd)));
    socketley::dns_client::state st = socketley::dns_client::state::pending;
    for (int i = 0; i < 100 && st == socketley::dns_client::state::pending; ++i)
    {
        ::usleep(10000);
        st = c.ask_records("example.test.", socketley::dns::type::MX, out, nx);
    }
    REQUIRE(st == socketley::dns_client::state::ready);
    REQUIRE(out.size() == 1);
    CHECK(out[0].pref == 10);
    CHECK(out[0].text == "mx.example.test.");
    CHECK(out[0].ttl == 3600);
}

// ─── async_resolver ─────────────────────────────────────────────────────────

// The system's resolver, made to wait until a test lets it go: this binary's definition is the one resolve_all calls.
static std::mutex              g_gai_mu;
static std::condition_variable g_gai_cv;
static bool                    g_gai_hold = false;
static int                     g_gai_now = 0, g_gai_most = 0, g_gai_calls = 0;
extern "C" int getaddrinfo(const char*, const char*, const addrinfo*, addrinfo** res)
{
    std::unique_lock<std::mutex> lk(g_gai_mu);
    ++g_gai_calls;
    g_gai_most = std::max(g_gai_most, ++g_gai_now);
    g_gai_cv.wait(lk, [] { return !g_gai_hold; });
    --g_gai_now;
    auto* a  = new addrinfo{};
    auto* sa = new sockaddr_in{};
    sa->sin_family      = AF_INET;
    sa->sin_addr.s_addr = htonl(0x7f000009);
    a->ai_family  = AF_INET;
    a->ai_addr    = reinterpret_cast<sockaddr*>(sa);
    a->ai_addrlen = sizeof *sa;
    *res = a;
    return 0;
}
extern "C" void freeaddrinfo(addrinfo* a)
{
    delete reinterpret_cast<sockaddr_in*>(a->ai_addr);
    delete a;
}

// `fn` on a thread of its own, whose dns_client::here() is new and reads the resolv.conf this test case wrote.
template <class F> static void on_fresh_thread(F fn)
{
    std::thread t(fn);
    t.join();
}

TEST_CASE("async_resolver keeps an answer as long as its records say, not thirty seconds")
{
    fake_server srv;
    fake_conf conf(srv.port);
    on_fresh_thread([&] {
        socketley::async_resolver r;
        std::vector<socketley::endpoint> out;
        REQUIRE(r.lookup("short.example.test.", AF_INET, out) == socketley::async_resolver::state::pending);
        std::string q = srv.question();
        REQUIRE(q.size() > 12);
        std::string owner;
        REQUIRE(socketley::dns::host_to_wire("short.example.test", owner));
        srv.answer(answer_to(q, 1, rr(owner, socketley::dns::type::A, 2, std::string("\x0a\x00\x00\x07", 4))));
        auto st = socketley::async_resolver::state::pending;
        for (int i = 0; i < 100 && st == socketley::async_resolver::state::pending; ++i)
        {
            ::usleep(10000);
            st = r.lookup("short.example.test.", AF_INET, out);
        }
        REQUIRE(st == socketley::async_resolver::state::ready);
        // Within its two seconds it is answered from what is kept, and no question goes out.
        CHECK(r.lookup("short.example.test.", AF_INET, out) == socketley::async_resolver::state::ready);
        pollfd p{srv.fd, POLLIN, 0};
        CHECK(::poll(&p, 1, 200) == 0);
        // After them it is asked again.
        ::usleep(2100000);
        CHECK(r.lookup("short.example.test.", AF_INET, out) == socketley::async_resolver::state::pending);
        CHECK(srv.question().size() > 12);
    });
}

TEST_CASE("async_resolver: at most eight threads of a process wait on the system's resolver, and the rest are asked after")
{
    fake_conf conf;
    on_fresh_thread([&] {
        socketley::async_resolver r;
        std::vector<socketley::endpoint> out;
        // A label longer than 63 bytes is no name the loop's resolver can ask, so each goes to the system's.
        auto name = [](int i) { return std::string(64, 'a') + std::to_string(i) + ".test"; };
        {
            std::lock_guard<std::mutex> lk(g_gai_mu);
            g_gai_hold = true;
            g_gai_most = g_gai_calls = 0;
        }
        for (int i = 0; i < 20; ++i)
            CHECK(r.lookup(name(i), AF_INET, out) == socketley::async_resolver::state::pending);
        ::usleep(200000);
        {
            std::lock_guard<std::mutex> lk(g_gai_mu);
            CHECK(g_gai_now == 8);
            CHECK(g_gai_calls == 8);
        }
        CHECK(socketley::async_resolver::threads_waiting() == 8);
        {
            std::lock_guard<std::mutex> lk(g_gai_mu);
            g_gai_hold = false;
        }
        g_gai_cv.notify_all();
        // Asked again as a caller asks, every name is answered in the end, never more than eight at once.
        int ready = 0;
        for (int round = 0; round < 100 && ready < 20; ++round)
        {
            ::usleep(10000);
            ready = 0;
            for (int i = 0; i < 20; ++i)
                ready += r.lookup(name(i), AF_INET, out) == socketley::async_resolver::state::ready;
        }
        CHECK(ready == 20);
        std::lock_guard<std::mutex> lk(g_gai_mu);
        CHECK(g_gai_most == 8);
        CHECK(g_gai_calls == 20);
    });
}
