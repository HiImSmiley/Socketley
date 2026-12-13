#pragma once
// --bind's value, read one way by every runtime: an IPv4 or an IPv6 address, every address, or loopback alone.
#include <cstdint>
#include <string>
#include <string_view>

#include <arpa/inet.h>
#include <netinet/in.h>

namespace socketley::net
{

// The address --bind or -p wrote, an IPv6 one in brackets or not, in the form it is kept and compared in (::ffff:a.b.c.d
// as IPv4); empty when it is no IP address.
inline std::string bind_literal(std::string_view text)
{
    if (text.size() > 2 && text.front() == '[' && text.back() == ']')
        text = text.substr(1, text.size() - 2);
    const std::string s(text);
    char out[INET6_ADDRSTRLEN] = {};
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, s.c_str(), &a4) == 1)
        return ::inet_ntop(AF_INET, &a4, out, sizeof out);
    if (::inet_pton(AF_INET6, s.c_str(), &a6) != 1)
        return {};
    if (IN6_IS_ADDR_V4MAPPED(&a6))
        return ::inet_ntop(AF_INET, a6.s6_addr + 12, out, sizeof out);
    return ::inet_ntop(AF_INET6, &a6, out, sizeof out);
}

// What --bind takes, in every refusal of one.
inline constexpr std::string_view bind_address_forms =
    "an IPv4 or IPv6 address such as 127.0.0.1, ::1 or [2001:db8::1], or mesh:<node>";

// Unset, 0.0.0.0 or ::, which take every address of the machine.
inline bool bind_every(std::string_view b)
{
    return b.empty() || b == "0.0.0.0" || b == "::";
}

// 127/8 or ::1, an address only this machine reaches.
inline bool bind_loopback(std::string_view b)
{
    const std::string s(b);
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, s.c_str(), &a4) == 1)
        return (ntohl(a4.s_addr) >> 24) == 127;
    return ::inet_pton(AF_INET6, s.c_str(), &a6) == 1 && IN6_IS_ADDR_LOOPBACK(&a6);
}

// Where a program of this machine reaches the port: loopback for every address, an IPv6 address in brackets.
inline std::string bind_authority(std::string_view b, uint16_t port)
{
    const std::string host = bind_every(b) ? std::string("127.0.0.1")
                             : b.find(':') != std::string_view::npos ? "[" + std::string(b) + "]"
                                                                      : std::string(b);
    return host + ":" + std::to_string(port);
}

// The sockets a port takes, decided once for TCP and UDP alike.
struct bind_plan
{
    sockaddr_in a4{};
    sockaddr_in6 a6{};
    bool v4{false};
    bool v6{false};
    // An IPv6 socket that cannot be bound beside the IPv4 one is left out with a line in the log, not a refusal.
    bool v6_optional{false};
};

// --bind's one address, or both families' loopback (`loopback`, the runtime's default when unset) or any address; a mesh
// node's IPv6 address (`mesh6`) beside its IPv4 one. False when `bind` is no IP address.
inline bool plan_bind(std::string_view bind, uint16_t port, bool loopback, const in6_addr* mesh6, bind_plan& out)
{
    out = bind_plan{};
    out.a4.sin_family = AF_INET;
    out.a4.sin_port = htons(port);
    out.a6.sin6_family = AF_INET6;
    out.a6.sin6_port = htons(port);
    if (bind_every(bind))
    {
        // 0.0.0.0 or :: given is every address, also where unset is loopback alone.
        const bool lo = loopback && bind.empty();
        out.a4.sin_addr.s_addr = htonl(lo ? INADDR_LOOPBACK : INADDR_ANY);
        out.a6.sin6_addr = lo ? in6addr_loopback : in6addr_any;
        out.v4 = out.v6 = out.v6_optional = true;
        return true;
    }
    const std::string b(bind);
    if (::inet_pton(AF_INET, b.c_str(), &out.a4.sin_addr) == 1)
    {
        out.v4 = true;
        if (mesh6)
        {
            out.a6.sin6_addr = *mesh6;
            out.v6 = out.v6_optional = true;
        }
        return true;
    }
    if (::inet_pton(AF_INET6, b.c_str(), &out.a6.sin6_addr) == 1)
        return out.v6 = true;
    return false;
}

}   // namespace socketley::net
