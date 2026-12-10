#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "../../socketley/shared/runtime/overload.h"

#include <arpa/inet.h>
#include <cstring>
#include <string>

// What a runtime admits under load, as the one gate every runtime asks: the bounds in all and per client network, the
// rates, the standing queue and the pressure signal, each refusal counted by its reason.

namespace ov = socketley::overload;

namespace {

sockaddr_storage v4(const char* ip)
{
    sockaddr_storage s{};
    auto& a = reinterpret_cast<sockaddr_in&>(s);
    a.sin_family = AF_INET;
    ::inet_pton(AF_INET, ip, &a.sin_addr);
    return s;
}

sockaddr_storage v6(const char* ip)
{
    sockaddr_storage s{};
    auto& a = reinterpret_cast<sockaddr_in6&>(s);
    a.sin6_family = AF_INET6;
    ::inet_pton(AF_INET6, ip, &a.sin6_addr);
    return s;
}

}   // namespace

TEST_CASE("no limit admits everything, as before")
{
    ov::gate g;
    ov::reason why{};
    const sockaddr_storage p = v4("10.0.0.1");
    for (size_t i = 0; i < 100000; i += 997)
        CHECK(g.admit_connection(i, &p, why));
    CHECK(g.admit_request(socketley::client_key::of(p), 1, why));
    CHECK(g.admit_queued(100000, 1, why));
    for (size_t r = 0; r < ov::reasons; ++r)
        CHECK(g.shed(static_cast<ov::reason>(r)) == 0);
}

TEST_CASE("connections in all")
{
    ov::gate g;
    g.configure({.connections = 3});
    ov::reason why{};
    CHECK(g.admit_connection(2, nullptr, why));
    CHECK_FALSE(g.admit_connection(3, nullptr, why));
    CHECK(why == ov::reason::connections);
    CHECK(g.shed(ov::reason::connections) == 1);
    CHECK(std::string(ov::reason_name(why)) == "connections");
}

TEST_CASE("connections per client network: a /24 and a /56")
{
    ov::gate g;
    g.configure({.connections = 0, .per_network = 2});
    ov::reason why{};
    const sockaddr_storage a = v4("192.0.2.10"), b = v4("192.0.2.200"), c = v4("192.0.3.1");
    CHECK(g.admit_connection(0, &a, why));
    CHECK(g.admit_connection(1, &b, why));
    // A third from the same /24 is refused, one from the next /24 is not.
    CHECK_FALSE(g.admit_connection(2, &a, why));
    CHECK(why == ov::reason::network);
    CHECK(g.admit_connection(2, &c, why));
    CHECK(g.open_from(a) == 2);
    g.leave(&b);
    CHECK(g.open_from(a) == 1);
    CHECK(g.admit_connection(2, &a, why));
    // IPv6 by its /56: the last 72 bits are one subscriber's.
    const sockaddr_storage x = v6("2001:db8:0:ab00::1"), y = v6("2001:db8:0:abff:ffff::2"), z = v6("2001:db8:0:ac00::1");
    CHECK(g.admit_connection(0, &x, why));
    CHECK(g.admit_connection(0, &y, why));
    CHECK_FALSE(g.admit_connection(0, &x, why));
    CHECK(g.admit_connection(0, &z, why));
    // An IPv4 client on a dual-stack socket is its IPv4 network.
    const sockaddr_storage mapped = v6("::ffff:192.0.2.77");
    CHECK_FALSE(g.admit_connection(0, &mapped, why));
    // A network whose last connection closed is forgotten.
    g.leave(&c);
    CHECK(g.open_from(c) == 0);
    // A unix peer has no network.
    CHECK(g.admit_connection(0, nullptr, why));
}

TEST_CASE("requests: per client and in all, refilled by time")
{
    ov::gate g;
    g.configure({.rate = 2});
    ov::reason why{};
    const auto me = socketley::client_key::of(v4("10.1.1.1")), you = socketley::client_key::of(v4("10.1.1.2"));
    CHECK(g.admit_request(me, 1000, why));
    CHECK(g.admit_request(me, 1000, why));
    CHECK_FALSE(g.admit_request(me, 1000, why));
    CHECK(why == ov::reason::rate);
    CHECK(g.admit_request(you, 1000, why));
    CHECK(g.admit_request(me, 1500, why));

    ov::gate all;
    all.configure({.global_rate = 1});
    const int64_t t = socketley::rate_clock_ms();
    CHECK(all.admit_request(me, t, why));
    CHECK_FALSE(all.admit_request(you, t, why));
    CHECK(why == ov::reason::global_rate);
    CHECK(all.admit_request(you, t + 1000, why));
}

TEST_CASE("a standing queue is shed, a draining one is not")
{
    ov::gate g;
    g.configure({.queue_target_ms = 5});
    ov::reason why{};
    // A burst that drains: some waits over the target, but one under it in every interval.
    for (int64_t t = 0; t < 1000; t += 10)
        CHECK(g.admit_queued(t % 50 == 0 ? 1 : 20, t, why));
    // Waits over the target for a whole interval: what follows is shed.
    bool shed = false;
    for (int64_t t = 1000; t < 1400; t += 10)
        shed = !g.admit_queued(20, t, why) || shed;
    CHECK(shed);
    CHECK(why == ov::reason::queue);
    CHECK(g.shed(ov::reason::queue) > 0);
    // One wait under the target and it takes work again.
    CHECK(g.admit_queued(1, 1400, why));
    CHECK(g.admit_queued(20, 1410, why));
}

TEST_CASE("memory pressure on the runtime's cgroup refuses new connections, and a kernel without PSI never does")
{
    ov::gate g;
    g.configure({});
    ov::reason why{};
    g.set_pressure(-1);
    CHECK(g.admit_connection(0, nullptr, why));
    g.set_pressure(0.05);
    CHECK(g.admit_connection(0, nullptr, why));
    g.set_pressure(0.25);
    CHECK_FALSE(g.admit_connection(0, nullptr, why));
    CHECK(why == ov::reason::pressure);
    g.configure({.pressure = 0});
    CHECK(g.admit_connection(0, nullptr, why));
}

TEST_CASE("each refusal is told in its own words: memory pressure is not a connection limit")
{
    CHECK(std::string_view(ov::reason_text(ov::reason::pressure)) == "out of memory");
    CHECK(std::string_view(ov::reason_text(ov::reason::connections)) == "too many connections");
    for (size_t r = 0; r < ov::reasons; ++r)
    {
        const std::string_view t = ov::reason_text(static_cast<ov::reason>(r));
        CHECK_FALSE(t.empty());
        if (static_cast<ov::reason>(r) != ov::reason::connections && static_cast<ov::reason>(r) != ov::reason::network)
            CHECK(t.find("connections") == std::string_view::npos);
    }
}
