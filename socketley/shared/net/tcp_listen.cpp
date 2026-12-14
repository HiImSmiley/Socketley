#include "tcp_listen.h"

#include <cerrno>
#include <cstring>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include "bind_address.h"
#include "socket_tuning.h"
#include "../runtime/runtime_instance.h"
#include "../util/logging.h"

namespace socketley::net
{

int bind_waiting(int fd, const sockaddr* a, socklen_t len)
{
    int rc = -1;
    for (int waited_ms = 0; (rc = ::bind(fd, a, len)) != 0 && errno == EADDRINUSE && waited_ms < 3000; waited_ms += 50)
        ::usleep(50000);
    return rc;
}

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
    // Waited for only while the runtime starts: a running one's bind (FTP's passive ports) is answered at once.
    const int bound = rt.get_state() == runtime_running ? ::bind(out, a, len) : bind_waiting(out, a, len);
    if (bound < 0 || ::listen(out, socket_tuning::listen_backlog) < 0)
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
    in6_addr mesh{};
    bind_plan plan;
    if (!plan_bind(bind, port, loopback, rt.bind_mesh_v6(mesh) ? &mesh : nullptr, plan))
    {
        why = "--bind " + std::string(bind) + " is no IP address";
        return false;
    }
    if (plan.v4 && !listen_one(rt, AF_INET, reinterpret_cast<sockaddr*>(&plan.a4), sizeof plan.a4, port, shared, freebind, fd4, why))
        return false;
    if (!plan.v6)
        return true;
    std::string why6;
    if (listen_one(rt, AF_INET6, reinterpret_cast<sockaddr*>(&plan.a6), sizeof plan.a6, port, shared, freebind, fd6, why6))
        return true;
    if (!plan.v6_optional)
        return why = why6, false;
    LOG_WARN((std::string(rt.get_name()) + ": " + why6 + "; served over IPv4 alone").c_str());
    return true;
}

}   // namespace socketley::net
