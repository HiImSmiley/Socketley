#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace socketley
{

// Whether a peer is on this machine: 127/8, ::1, or an IPv4 one of those on a dual-stack socket.
inline bool is_loopback(const sockaddr_storage& a)
{
    if (a.ss_family == AF_INET)
        return (ntohl(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr) >> 24) == 127;
    if (a.ss_family == AF_INET6)
    {
        const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(&v6) || (IN6_IS_ADDR_V4MAPPED(&v6) && v6.s6_addr[12] == 127);
    }
    return false;
}

// What a block of addresses is to a peer on the internet.
enum class address_scope : uint8_t
{
    global,     // reachable from anywhere: in no block below
    host,       // this machine
    local,      // a network of its own: RFC 1918, link-local, unique-local, site-local
    shared,     // a carrier's or a mesh's (RFC 6598)
    reserved,   // routed nowhere: unspecified, documentation, benchmarking, multicast, future use
    embedded,   // decided by the IPv4 address it carries
};

// One block of the special-purpose registries (RFC 6890 and its updates).
struct address_block
{
    uint8_t       family;     // AF_INET or AF_INET6
    uint8_t       bits;
    uint8_t       net[16];
    address_scope scope;
    uint8_t       v4_at{0};   // embedded: the byte the IPv4 address begins at
    uint8_t       v4_xor{0};  // and what its bytes are xored with, as Teredo hides its client's
    // A resolver answers the reverse zone of this block itself and never asks the internet (RFC 6303, 7793).
    bool          reverse_here{false};
};

// The one table every "is this address public" question reads: webhooks, git hosts, --publish, --recursion lan and the
// resolver's reverse zones. The first block that holds an address decides, so a narrower block comes before a wider.
inline constexpr address_block special_blocks[] = {
    {AF_INET, 8, {0}, address_scope::reserved, 0, 0, true},
    {AF_INET, 8, {10}, address_scope::local, 0, 0, true},
    {AF_INET, 10, {100, 64}, address_scope::shared, 0, 0, true},
    {AF_INET, 8, {127}, address_scope::host, 0, 0, true},
    {AF_INET, 16, {169, 254}, address_scope::local, 0, 0, true},
    {AF_INET, 12, {172, 16}, address_scope::local, 0, 0, true},
    {AF_INET, 24, {192, 0, 0}, address_scope::reserved},
    {AF_INET, 24, {192, 0, 2}, address_scope::reserved, 0, 0, true},
    {AF_INET, 16, {192, 168}, address_scope::local, 0, 0, true},
    {AF_INET, 15, {198, 18}, address_scope::reserved},
    {AF_INET, 24, {198, 51, 100}, address_scope::reserved, 0, 0, true},
    {AF_INET, 24, {203, 0, 113}, address_scope::reserved, 0, 0, true},
    {AF_INET, 32, {255, 255, 255, 255}, address_scope::reserved, 0, 0, true},
    {AF_INET, 3, {224}, address_scope::reserved},
    {AF_INET6, 128, {0}, address_scope::reserved, 0, 0, true},
    {AF_INET6, 128, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, address_scope::host, 0, 0, true},
    {AF_INET6, 96, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}, address_scope::embedded, 12},
    {AF_INET6, 96, {0}, address_scope::embedded, 12},
    {AF_INET6, 96, {0x00, 0x64, 0xff, 0x9b}, address_scope::embedded, 12},
    // Local-use NAT64 (RFC 8215): where the IPv4 address sits depends on a prefix length only that network knows.
    {AF_INET6, 48, {0x00, 0x64, 0xff, 0x9b, 0x00, 0x01}, address_scope::reserved},
    {AF_INET6, 64, {0x01, 0x00}, address_scope::reserved},
    {AF_INET6, 32, {0x20, 0x01}, address_scope::embedded, 12, 0xff},
    {AF_INET6, 23, {0x20, 0x01}, address_scope::reserved},
    {AF_INET6, 32, {0x20, 0x01, 0x0d, 0xb8}, address_scope::reserved, 0, 0, true},
    {AF_INET6, 16, {0x20, 0x02}, address_scope::embedded, 2},
    {AF_INET6, 20, {0x3f, 0xff}, address_scope::reserved},
    {AF_INET6, 16, {0x5f, 0x00}, address_scope::reserved},
    {AF_INET6, 8, {0xfd}, address_scope::local, 0, 0, true},
    {AF_INET6, 7, {0xfc}, address_scope::local},
    {AF_INET6, 10, {0xfe, 0x80}, address_scope::local, 0, 0, true},
    {AF_INET6, 10, {0xfe, 0xc0}, address_scope::local},
    {AF_INET6, 8, {0xff}, address_scope::reserved},
};

// Whether the `bits`-long prefix of `addr` is `net`.
inline bool prefix_matches(const uint8_t* addr, const uint8_t* net, unsigned bits)
{
    const unsigned whole = bits / 8, rest = bits % 8;
    if (std::memcmp(addr, net, whole) != 0)
        return false;
    if (rest == 0)
        return true;
    const auto mask = static_cast<uint8_t>(0xFF << (8 - rest));
    return (addr[whole] & mask) == (net[whole] & mask);
}

// The block of `special_blocks` that holds the address, null for none.
inline const address_block* special_block_of(int family, const uint8_t* addr)
{
    for (const address_block& b : special_blocks)
        if (b.family == family && prefix_matches(addr, b.net, b.bits))
            return &b;
    return nullptr;
}

// What `sa` is to a peer on the internet, the IPv4 address an IPv6 one carries looked up in its place. IPv6 outside
// 2000::/3 and in no block is unassigned, so reserved.
inline address_scope scope_of(const sockaddr* sa)
{
    if (sa->sa_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in*>(sa)->sin_addr);
        const address_block* b = special_block_of(AF_INET, a);
        return b ? b->scope : address_scope::global;
    }
    if (sa->sa_family != AF_INET6)
        return address_scope::reserved;
    const uint8_t* a = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr.s6_addr;
    const address_block* b = special_block_of(AF_INET6, a);
    if (!b)
        return (a[0] & 0xE0) == 0x20 ? address_scope::global : address_scope::reserved;
    if (b->scope != address_scope::embedded)
        return b->scope;
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    auto* to = reinterpret_cast<uint8_t*>(&v4.sin_addr);
    for (int i = 0; i < 4; ++i)
        to[i] = static_cast<uint8_t>(a[b->v4_at + i] ^ b->v4_xor);
    return scope_of(reinterpret_cast<const sockaddr*>(&v4));
}

// Whether `sa` is an address anyone may reach.
inline bool is_public_address(const sockaddr* sa)
{
    return scope_of(sa) == address_scope::global;
}

// Whether `sa` is where a cloud's instance metadata answers (169.254.0.0/16, AWS's fd00:ec2::254, Alibaba's
// 100.100.100.200), an IPv4 address an IPv6 one carries looked at in its place: a target an operator names may be in a
// private network, never there, since what answers there hands out the machine's credentials.
inline bool is_metadata_address(const sockaddr* sa)
{
    const auto v4 = [](const uint8_t* a) {
        return (a[0] == 169 && a[1] == 254) || (a[0] == 100 && a[1] == 100 && a[2] == 100 && a[3] == 200);
    };
    if (sa->sa_family == AF_INET)
        return v4(reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in*>(sa)->sin_addr));
    if (sa->sa_family != AF_INET6)
        return false;
    const uint8_t* a = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr.s6_addr;
    static constexpr uint8_t ec2[16] = {0xfd, 0, 0, 0, 0, 0, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0x02, 0x54};
    if (std::memcmp(a, ec2, 16) == 0)
        return true;
    static constexpr uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (std::memcmp(a, mapped, 12) == 0)
        return v4(a + 12);
    const address_block* b = special_block_of(AF_INET6, a);
    if (b && b->scope == address_scope::embedded)
    {
        uint8_t in[4];
        for (int i = 0; i < 4; ++i)
            in[i] = static_cast<uint8_t>(a[b->v4_at + i] ^ b->v4_xor);
        return v4(in);
    }
    return false;
}

// The same for an address as text, where none at all is a unix socket's peer and so on this machine too.
inline bool is_loopback(std::string_view ip)
{
    return ip.empty() || ip.starts_with("127.") || ip == "::1" || ip.starts_with("::ffff:127.");
}

// Whether a peer is the entrance or another of this machine's own programs, whose X-Forwarded-* fields are taken:
// 127.0.0.1 or ::1 and not all of 127/8, since a tunnel hands its TCP visitors to a service here from 127.0.0.2.
inline bool is_entrance_hop(const sockaddr_storage& a)
{
    if (a.ss_family == AF_INET)
        return ntohl(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr) == INADDR_LOOPBACK;
    if (a.ss_family != AF_INET6)
        return false;
    const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
    static constexpr uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
    return IN6_IS_ADDR_LOOPBACK(&v6) || std::memcmp(v6.s6_addr, mapped, 16) == 0;
}

// The same for an address as text, where none at all is a unix socket's peer.
inline bool is_entrance_hop(std::string_view ip)
{
    return ip.empty() || ip == "127.0.0.1" || ip == "::1" || ip == "::ffff:127.0.0.1";
}

// Whether a URL's host[:port] names this machine, the only place plain http may carry a credential to.
inline bool authority_is_this_machine(std::string_view authority)
{
    std::string_view host = authority;
    if (host.starts_with('['))
    {
        const size_t close = host.find(']');
        if (close == std::string_view::npos)
            return false;
        host = host.substr(1, close - 1);
    }
    else if (const size_t colon = host.rfind(':'); colon != std::string_view::npos)
        host = host.substr(0, colon);
    if (host == "localhost")
        return true;
    const std::string h(host);
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, h.c_str(), &v4) == 1)
        return (ntohl(v4.s_addr) >> 24) == 127;
    return ::inet_pton(AF_INET6, h.c_str(), &v6) == 1 && IN6_IS_ADDR_LOOPBACK(&v6);
}

// Whether `url` is plain http to another machine, which no sign-in, token or key is sent over.
inline bool plain_http_elsewhere(std::string_view url)
{
    if (!url.starts_with("http://"))
        return false;
    const std::string_view rest = url.substr(7);
    return !authority_is_this_machine(rest.substr(0, rest.find_first_of("/?#")));
}

} // namespace socketley
