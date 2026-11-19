#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "shared/dns/wire.h"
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
