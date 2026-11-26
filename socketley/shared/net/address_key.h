#pragma once
// What a client's failures and connections are counted under, so a host given a whole IPv6 network is one client
// and not one per address it can pick.
#include <algorithm>
#include <string>
#include <string_view>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace socketley
{

// The address, and for IPv6 its /64, which one host is given whole; an IPv4 address written as IPv6 is the IPv4 one.
inline std::string address_key(std::string_view ip)
{
    const std::string text(ip);
    unsigned char a[16];
    if (text.find(':') == std::string::npos || ::inet_pton(AF_INET6, text.c_str(), a) != 1)
        return text;
    static constexpr unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    char buf[INET6_ADDRSTRLEN] = {};
    if (std::equal(mapped, mapped + 12, a))
        return ::inet_ntop(AF_INET, a + 12, buf, sizeof buf) ? std::string(buf) : text;
    std::fill(a + 8, a + 16, 0);
    return ::inet_ntop(AF_INET6, a, buf, sizeof buf) ? std::string(buf) + "/64" : text;
}

// The same key from a socket's address, as its bytes: four of IPv4, also when written as IPv6, the eight of an IPv6
// /64, ::1 whole, and empty for a socket of no address.
inline std::string address_key(const sockaddr_storage& a)
{
    if (a.ss_family == AF_INET)
        return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(a).sin_addr), 4);
    if (a.ss_family != AF_INET6)
        return {};
    const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&v6))
        return std::string(reinterpret_cast<const char*>(v6.s6_addr + 12), 4);
    return std::string(reinterpret_cast<const char*>(v6.s6_addr), IN6_IS_ADDR_LOOPBACK(&v6) ? 16 : 8);
}

// Whether such a key is this machine's own: 127.0.0.0/8 or ::1.
inline bool address_is_loopback(std::string_view key)
{
    return (key.size() == 4 && key[0] == 127) || key.size() == 16;
}

// The IPv6 /48 a site is given, its 65536 /64s together; empty for IPv4, an IPv4 address written as IPv6, or none.
inline std::string network_key(std::string_view ip)
{
    const std::string text(ip);
    unsigned char a[16];
    static constexpr unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (text.find(':') == std::string::npos || ::inet_pton(AF_INET6, text.c_str(), a) != 1 ||
        std::equal(mapped, mapped + 12, a))
        return {};
    std::fill(a + 6, a + 16, 0);
    char buf[INET6_ADDRSTRLEN] = {};
    return ::inet_ntop(AF_INET6, a, buf, sizeof buf) ? std::string(buf) + "/48" : std::string();
}

} // namespace socketley
