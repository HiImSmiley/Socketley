#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <iterator>
#include <string>

#include "shared/net/peer_address.h"

using socketley::address_scope;

namespace
{

sockaddr_storage parse(const std::string& text)
{
    sockaddr_storage ss{};
    auto* v4 = reinterpret_cast<sockaddr_in*>(&ss);
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&ss);
    if (::inet_pton(AF_INET, text.c_str(), &v4->sin_addr) == 1)
        v4->sin_family = AF_INET;
    else
    {
        REQUIRE(::inet_pton(AF_INET6, text.c_str(), &v6->sin6_addr) == 1);
        v6->sin6_family = AF_INET6;
    }
    return ss;
}

bool is_public(const std::string& text)
{
    const sockaddr_storage ss = parse(text);
    return socketley::is_public_address(reinterpret_cast<const sockaddr*>(&ss));
}

address_scope scope(const std::string& text)
{
    const sockaddr_storage ss = parse(text);
    return socketley::scope_of(reinterpret_cast<const sockaddr*>(&ss));
}

}   // namespace

TEST_CASE("an IPv6 address that carries an IPv4 one is as public as that one")
{
    // NAT64 (RFC 6052): on an IPv6-only host behind a gateway these reach 127.0.0.1 and the metadata service.
    CHECK_FALSE(is_public("64:ff9b::7f00:1"));
    CHECK_FALSE(is_public("64:ff9b::a9fe:a9fe"));
    CHECK_FALSE(is_public("64:ff9b::a00:1"));
    CHECK(is_public("64:ff9b::808:808"));
    // 6to4 (RFC 3056) carries it in bytes 2 to 5.
    CHECK_FALSE(is_public("2002:7f00:1::"));
    CHECK_FALSE(is_public("2002:c0a8:101::1"));
    CHECK(is_public("2002:808:808::1"));
    // Teredo (RFC 4380) carries the client's inverted in the last four bytes: 192.0.2.45, then 8.8.8.8.
    CHECK_FALSE(is_public("2001:0:4136:e378:8000:63bf:3fff:fdd2"));
    CHECK(is_public("2001:0:4136:e378:8000:63bf:f7f7:f7f7"));
    // Mapped and the deprecated compatible form.
    CHECK_FALSE(is_public("::ffff:10.0.0.1"));
    CHECK_FALSE(is_public("::ffff:169.254.169.254"));
    CHECK(is_public("::ffff:8.8.8.8"));
    CHECK_FALSE(is_public("::127.0.0.1"));
    CHECK(scope("::ffff:127.0.0.1") == address_scope::host);
}

TEST_CASE("IPv6 outside the global unicast space or in a special block is not public")
{
    CHECK(scope("::1") == address_scope::host);
    CHECK(scope("::") == address_scope::reserved);
    for (const char* a : {"fe80::1", "fc00::1", "fd12:3456::1", "fec0::1"})
    {
        CAPTURE(a);
        CHECK(scope(a) == address_scope::local);
    }
    for (const char* a : {"ff02::1", "2001:db8::1", "3fff::1", "100::1", "5f00::1", "2001:2::1", "64:ff9b:1::808:808",
                          "4000::1", "1::1"})
    {
        CAPTURE(a);
        CHECK(scope(a) == address_scope::reserved);
    }
    for (const char* a : {"2606:4700:4700::1111", "2a00:1450:4001::1", "2001:4860:4860::8888", "2c0f:fb50::1"})
    {
        CAPTURE(a);
        CHECK(is_public(a));
    }
}

TEST_CASE("IPv4 special blocks and their edges")
{
    for (const char* a : {"10.0.0.0", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "169.254.169.254"})
    {
        CAPTURE(a);
        CHECK(scope(a) == address_scope::local);
    }
    CHECK(scope("100.64.0.1") == address_scope::shared);
    CHECK(scope("100.127.255.255") == address_scope::shared);
    CHECK(scope("127.0.0.1") == address_scope::host);
    CHECK(scope("127.255.0.2") == address_scope::host);
    for (const char* a : {"0.0.0.0", "0.1.2.3", "192.0.0.9", "192.0.2.1", "198.18.0.1", "198.19.255.255",
                          "198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255"})
    {
        CAPTURE(a);
        CHECK(scope(a) == address_scope::reserved);
    }
    for (const char* a : {"8.8.8.8", "1.1.1.1", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0",
                          "172.15.255.255", "172.32.0.0", "192.0.1.1", "192.169.0.0", "198.17.255.255", "198.20.0.0",
                          "223.255.255.255"})
    {
        CAPTURE(a);
        CHECK(is_public(a));
    }
}

TEST_CASE("no block in the table is hidden behind an earlier one that holds it")
{
    // The first block that holds an address decides, so a block listed after a wider or equal one would never decide.
    const auto& t = socketley::special_blocks;
    for (size_t i = 0; i < std::size(t); ++i)
        for (size_t j = 0; j < i; ++j)
        {
            CAPTURE(i);
            CAPTURE(j);
            CHECK_FALSE((t[j].family == t[i].family && t[j].bits <= t[i].bits &&
                         socketley::prefix_matches(t[i].net, t[j].net, t[j].bits)));
        }
}
