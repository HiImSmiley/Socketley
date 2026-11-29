#include "tcp_listen.h"

#include <cerrno>
#include <cstring>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include "socket_tuning.h"
#include "../runtime/runtime_instance.h"
#include "../util/logging.h"

namespace socketley::net
{

bool listen_one(runtime_instance& rt, int family, const sockaddr* a, socklen_t len, uint16_t port, bool shared,
                bool freebind, int& out, std::string& why)
{
    out = ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (out < 0)
    {
        why = std::string("no socket: ") + std::strerror(errno);
        return false;
    }
    int one = 1;
    ::setsockopt(out, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (shared)
        ::setsockopt(out, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    if (family == AF_INET6)
        ::setsockopt(out, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    rt.prepare_bind(out);
    if (freebind)
    {
        if (family == AF_INET6 ? ::setsockopt(out, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof one) < 0
                               : ::setsockopt(out, IPPROTO_IP, IP_FREEBIND, &one, sizeof one) < 0) {}
    }
    if (::bind(out, a, len) < 0 || ::listen(out, socket_tuning::listen_backlog) < 0)
    {
        why = "port " + std::to_string(port) + (family == AF_INET6 ? " over IPv6" : "") + " could not be bound: " +
              std::strerror(errno);
        ::close(out);
        out = -1;
        return false;
    }
    // Nodelay and keepalive on the listener, which every accepted socket takes from it: a client gone without a FIN
    // (a machine switched off, a cable pulled) is closed by the keepalive's probes, not left until --idle-timeout.
    socket_tuning::tcp_listener_defaults(out, 0, 0);
    if (!rt.apply_congestion(out))
    {
        why = "--congestion " + rt.get_congestion() + " was refused";
        ::close(out);
        out = -1;
        return false;
    }
    return true;
}

bool listen_dual(runtime_instance& rt, std::string_view bind, uint16_t port, bool shared, bool loopback, bool freebind,
                 int& fd4, int& fd6, std::string& why)
{
    sockaddr_in a4{};
    a4.sin_family = AF_INET;
    a4.sin_port = htons(port);
    const std::string b(bind);
    if (!b.empty())
    {
        if (::inet_pton(AF_INET, b.c_str(), &a4.sin_addr) == 1)
        {
            if (!listen_one(rt, AF_INET, reinterpret_cast<sockaddr*>(&a4), sizeof a4, port, shared, freebind, fd4, why))
                return false;
            // A mesh node's address is two, and its IPv6 one is bound beside it.
            sockaddr_in6 mesh6{};
            mesh6.sin6_family = AF_INET6;
            mesh6.sin6_port = htons(port);
            if (std::string why6; rt.bind_mesh_v6(mesh6.sin6_addr) &&
                                  !listen_one(rt, AF_INET6, reinterpret_cast<sockaddr*>(&mesh6), sizeof mesh6, port, shared, freebind, fd6, why6))
                LOG_WARN((std::string(rt.get_name()) + ": " + why6 + "; served over IPv4 alone").c_str());
            return true;
        }
        sockaddr_in6 one6{};
        one6.sin6_family = AF_INET6;
        one6.sin6_port = htons(port);
        if (::inet_pton(AF_INET6, b.c_str(), &one6.sin6_addr) == 1)
            return listen_one(rt, AF_INET6, reinterpret_cast<sockaddr*>(&one6), sizeof one6, port, shared, freebind, fd6, why);
        why = "--bind " + b + " is no IP address";
        return false;
    }
    a4.sin_addr.s_addr = htonl(loopback ? INADDR_LOOPBACK : INADDR_ANY);
    if (!listen_one(rt, AF_INET, reinterpret_cast<sockaddr*>(&a4), sizeof a4, port, shared, freebind, fd4, why))
        return false;
    sockaddr_in6 a6{};
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons(port);
    a6.sin6_addr = loopback ? in6addr_loopback : in6addr_any;
    if (std::string why6;
        !listen_one(rt, AF_INET6, reinterpret_cast<sockaddr*>(&a6), sizeof a6, port, shared, freebind, fd6, why6))
        LOG_WARN((std::string(rt.get_name()) + ": " + why6 + "; served over IPv4 alone").c_str());
    return true;
}

}   // namespace socketley::net
