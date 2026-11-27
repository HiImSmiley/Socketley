#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/net/nat_behavior.h"

#include <arpa/inet.h>
#include <cstring>
#include <vector>

using namespace socketley;

namespace
{

sockaddr_storage at(const char* host, uint16_t port)
{
    sockaddr_storage s{};
    if (std::strchr(host, ':'))
    {
        auto& in6 = reinterpret_cast<sockaddr_in6&>(s);
        in6.sin6_family = AF_INET6;
        in6.sin6_port = htons(port);
        REQUIRE(::inet_pton(AF_INET6, host, &in6.sin6_addr) == 1);
    }
    else
    {
        auto& in = reinterpret_cast<sockaddr_in&>(s);
        in.sin_family = AF_INET;
        in.sin_port = htons(port);
        REQUIRE(::inet_pton(AF_INET, host, &in.sin_addr) == 1);
    }
    return s;
}

nat::observation seen(const char* server, uint16_t sport, const char* mapped, uint16_t mport, uint16_t local = 41641)
{
    nat::observation o;
    o.server = at(server, sport);
    o.mapped = at(mapped, mport);
    o.local_port = local;
    return o;
}

}   // namespace

TEST_CASE("nat: nothing asked, one server, and no NAT at all")
{
    const std::vector<sockaddr_storage> own = {at("192.168.1.2", 0)};
    CHECK(nat::classify({}, own).map == nat::mapping::unknown);
    std::vector<nat::observation> one = {seen("203.0.113.1", 3478, "198.51.100.9", 50000)};
    const nat::verdict v = nat::classify(one, own);
    CHECK(v.map == nat::mapping::unknown);
    CHECK(v.servers == 1);
    CHECK_FALSE(v.port_preserved);
    CHECK(v.why.find("one server address") != std::string::npos);
    std::vector<nat::observation> open = {seen("203.0.113.1", 3478, "192.168.1.2", 41641)};
    const nat::verdict o = nat::classify(open, own);
    CHECK(o.map == nat::mapping::none);
    CHECK(o.port_preserved);
}

TEST_CASE("nat: two servers that see the same address and port are an endpoint-independent mapping")
{
    std::vector<nat::observation> s = {seen("203.0.113.1", 3478, "198.51.100.9", 41641),
                                       seen("203.0.113.7", 41642, "198.51.100.9", 41641)};
    const nat::verdict v = nat::classify(s, {});
    CHECK(v.map == nat::mapping::endpoint_independent);
    CHECK(v.port_preserved);
    CHECK(v.servers == 2);
    CHECK(std::string(nat::name_of(v.map)) == "endpoint-independent");
}

TEST_CASE("nat: a mapping by destination, by address or by address and port")
{
    std::vector<nat::observation> by_addr = {seen("203.0.113.1", 3478, "198.51.100.9", 50000),
                                             seen("203.0.113.7", 3478, "198.51.100.9", 50001)};
    CHECK(nat::classify(by_addr, {}).map == nat::mapping::address_dependent);
    std::vector<nat::observation> by_port = {seen("203.0.113.1", 3478, "198.51.100.9", 50000),
                                             seen("203.0.113.1", 3479, "198.51.100.9", 50002)};
    CHECK(nat::classify(by_port, {}).map == nat::mapping::address_and_port_dependent);
    std::vector<nat::observation> v6 = {seen("2001:db8::1", 3478, "2001:db8:ff::9", 41641),
                                        seen("2001:db8::7", 41642, "2001:db8:ff::9", 41641)};
    CHECK(nat::classify(v6, {}).map == nat::mapping::endpoint_independent);
}

TEST_CASE("nat: filtering from the answers to CHANGE-REQUEST, unknown without them")
{
    std::vector<nat::observation> s = {seen("203.0.113.1", 3478, "198.51.100.9", 50000)};
    CHECK(nat::classify(s, {}).filter == nat::filtering::unknown);
    s[0].filtering_asked = true;
    CHECK(nat::classify(s, {}).filter == nat::filtering::address_and_port_dependent);
    s[0].other_port_answered = true;
    CHECK(nat::classify(s, {}).filter == nat::filtering::address_dependent);
    s[0].other_address_and_port_answered = true;
    CHECK(nat::classify(s, {}).filter == nat::filtering::endpoint_independent);
}

TEST_CASE("nat: IPv4 is judged where both families were seen, an IPv6 address being no second mapping")
{
    std::vector<nat::observation> s = {seen("203.0.113.1", 3478, "198.51.100.9", 41641),
                                       seen("2001:db8::7", 41642, "2001:db8:ff::9", 41641),
                                       seen("203.0.113.7", 41642, "198.51.100.9", 41641)};
    const nat::verdict v = nat::classify(s, {});
    CHECK(v.map == nat::mapping::endpoint_independent);
    CHECK(v.family == AF_INET);
    CHECK(v.servers == 2);
}
