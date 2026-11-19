#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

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

    fake_conf()
    {
        char tmpl[] = "/tmp/skl-test-dns-client-XXXXXX";
        const int t = ::mkstemp(tmpl);
        REQUIRE(t >= 0);
        ::close(t);
        path = tmpl;
        std::ofstream(path) << "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n";
        ::setenv("SOCKETLEY_RESOLV_CONF", path.c_str(), 1);
    }
    ~fake_conf() { ::unlink(path.c_str()); }
};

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
