#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/net/portmap_natpmp.h"
#include "shared/net/portmap_pcp.h"

#include <arpa/inet.h>
#include <cstring>
#include <vector>

using namespace socketley::portmap;

namespace
{

std::vector<uint8_t> bytes(std::initializer_list<int> v)
{
    std::vector<uint8_t> out;
    for (const int b : v)
        out.push_back(static_cast<uint8_t>(b));
    return out;
}

}   // namespace

TEST_CASE("NAT-PMP: the two requests are the bytes RFC 6886 draws")
{
    uint8_t buf[16];
    REQUIRE(natpmp::write_address_request(buf, sizeof buf) == 2);
    CHECK(buf[0] == 0);
    CHECK(buf[1] == 0);
    // UDP 41641 wished as 41641 for 7200 s: version 0, opcode 1, two reserved, the ports, the lifetime.
    REQUIRE(natpmp::write_map_request(buf, sizeof buf, true, 41641, 41641, 7200) == 12);
    CHECK(std::vector<uint8_t>(buf, buf + 12) == bytes({0, 1, 0, 0, 0xa2, 0xa9, 0xa2, 0xa9, 0, 0, 0x1c, 0x20}));
    REQUIRE(natpmp::write_map_request(buf, sizeof buf, false, 80, 0, 0) == 12);
    CHECK(buf[1] == 2);
    CHECK(natpmp::write_map_request(buf, 11, true, 1, 1, 1) == 0);
    CHECK(natpmp::write_address_request(buf, 1) == 0);
}

TEST_CASE("NAT-PMP: a router's address and a router's mapping are read, and nothing else is")
{
    natpmp::answer a;
    // The address 203.0.113.9 at epoch 1000.
    REQUIRE(natpmp::parse(bytes({0, 128, 0, 0, 0, 0, 0x03, 0xe8, 203, 0, 113, 9}), a));
    CHECK(a.op == 0);
    CHECK(a.result == 0);
    CHECK(a.epoch == 1000);
    CHECK(a.external.s_addr == inet_addr("203.0.113.9"));
    // UDP 41641 mapped as 50000 for 3600 s.
    REQUIRE(natpmp::parse(bytes({0, 129, 0, 0, 0, 0, 0x03, 0xe9, 0xa2, 0xa9, 0xc3, 0x50, 0, 0, 0x0e, 0x10}), a));
    CHECK(a.op == 1);
    CHECK(a.internal == 41641);
    CHECK(a.mapped == 50000);
    CHECK(a.lifetime == 3600);
    // A refusal keeps its result code: 2, not authorised.
    REQUIRE(natpmp::parse(bytes({0, 129, 0, 2, 0, 0, 0, 1, 0xa2, 0xa9, 0, 0, 0, 0, 0, 0}), a));
    CHECK(a.result == 2);
    // Another version, a request's opcode, an opcode there is none of, and each length that is not the answer's.
    CHECK_FALSE(natpmp::parse(bytes({2, 128, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4}), a));
    CHECK_FALSE(natpmp::parse(bytes({0, 1, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4}), a));
    CHECK_FALSE(natpmp::parse(bytes({0, 131, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 0, 0, 0, 0}), a));
    CHECK_FALSE(natpmp::parse(bytes({0, 128, 0, 0, 0, 0, 0, 1, 1, 2, 3}), a));
    CHECK_FALSE(natpmp::parse(bytes({0, 128, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5}), a));
    CHECK_FALSE(natpmp::parse(bytes({0, 129, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4}), a));
    CHECK_FALSE(natpmp::parse(bytes({0, 128}), a));
    CHECK_FALSE(natpmp::parse({}, a));
}

TEST_CASE("PCP: a MAP request is sixty bytes with the client, the nonce and the ports where RFC 6887 puts them")
{
    const uint8_t v4[4] = {192, 168, 1, 2};
    const pcp::address client = pcp::mapped_v4(v4);
    pcp::nonce n{};
    for (size_t i = 0; i < n.size(); ++i)
        n[i] = static_cast<uint8_t>(0xa0 + i);
    const pcp::address none{};
    uint8_t buf[80];
    REQUIRE(pcp::write_map(buf, sizeof buf, client, n, pcp::udp, 41641, 41641, none, 7200) == 60);
    CHECK(buf[0] == 2);
    CHECK(buf[1] == 1);
    CHECK(std::vector<uint8_t>(buf + 4, buf + 8) == bytes({0, 0, 0x1c, 0x20}));
    CHECK(std::vector<uint8_t>(buf + 8, buf + 24) == bytes({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 2}));
    CHECK(std::memcmp(buf + 24, n.data(), 12) == 0);
    CHECK(buf[36] == 17);
    CHECK(std::vector<uint8_t>(buf + 40, buf + 44) == bytes({0xa2, 0xa9, 0xa2, 0xa9}));
    CHECK(pcp::write_map(buf, 59, client, n, pcp::udp, 1, 1, none, 1) == 0);
    uint8_t back[4];
    CHECK(pcp::is_v4(client, back));
    CHECK(std::memcmp(back, v4, 4) == 0);
    pcp::address six{};
    six[0] = 0x20;
    CHECK_FALSE(pcp::is_v4(six, back));
}

TEST_CASE("PCP: a router's answer is read with its nonce, and what is not an answer to a MAP is refused")
{
    std::vector<uint8_t> a(60, 0);
    a[0] = 2;
    a[1] = 0x81;
    a[3] = 0;
    a[7] = 120;                 // lifetime
    a[11] = 77;                 // epoch
    for (int i = 0; i < 12; ++i)
        a[24 + i] = static_cast<uint8_t>(0xa0 + i);
    a[36] = 17;
    a[40] = 0xa2; a[41] = 0xa9;
    a[42] = 0xc3; a[43] = 0x50;
    a[54] = a[55] = 0xff;
    a[56] = 203; a[57] = 0; a[58] = 113; a[59] = 9;
    pcp::answer r;
    REQUIRE(pcp::parse(a, r));
    CHECK(r.result == 0);
    CHECK(r.lifetime == 120);
    CHECK(r.epoch == 77);
    CHECK(r.n[0] == 0xa0);
    CHECK(r.n[11] == 0xab);
    CHECK(r.proto == 17);
    CHECK(r.internal == 41641);
    CHECK(r.external == 50000);
    uint8_t v4[4];
    REQUIRE(pcp::is_v4(r.addr, v4));
    CHECK(v4[0] == 203);
    CHECK(v4[3] == 9);
    CHECK_FALSE(pcp::unsupported_version(a));
    // A request, another opcode, another version, a short one, one that is no multiple of four.
    auto bad = a;
    bad[1] = 0x01;
    CHECK_FALSE(pcp::parse(bad, r));
    bad = a;
    bad[1] = 0x82;
    CHECK_FALSE(pcp::parse(bad, r));
    bad = a;
    bad[0] = 1;
    CHECK_FALSE(pcp::parse(bad, r));
    bad = a;
    bad.resize(56);
    CHECK_FALSE(pcp::parse(bad, r));
    bad = a;
    bad.push_back(0);
    CHECK_FALSE(pcp::parse(bad, r));
    // "Another version", as a PCP router and as a router that speaks only NAT-PMP say it.
    bad = a;
    bad[3] = 1;
    CHECK(pcp::unsupported_version(bad));
    CHECK(pcp::unsupported_version(bytes({0, 128, 0, 1, 0, 0, 0, 5})));
    CHECK_FALSE(pcp::unsupported_version(bytes({0, 128, 0, 0, 0, 0, 0, 5})));
    CHECK_FALSE(pcp::unsupported_version(bytes({0, 0})));
}
