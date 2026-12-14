#pragma once
// A runtime's TCP listeners: IPv4 and IPv6 apart, --bind narrowing them to one address, the tuning every accepted
// socket inherits.
#include <cstdint>
#include <string>
#include <string_view>
#include <sys/socket.h>

class runtime_instance;

namespace socketley::net
{

// bind(), a port in use tried again for up to 3 s: a process killed and started again at once finds its port still held
// by the old process's ring, which the kernel tears down only after the process is gone.
int bind_waiting(int fd, const sockaddr* a, socklen_t len);

// One listening socket of `family` at `a`, with SO_REUSEPORT when `shared`; -1 in `out` and false with `why` when not.
bool listen_one(runtime_instance& rt, int family, const sockaddr* a, socklen_t len, uint16_t port, bool shared,
                bool freebind, int& out, std::string& why);

// The port where plan_bind puts it: --bind's one address, or both families' loopback or any address; an IPv6 that
// cannot be bound beside IPv4 is logged and left out.
bool listen_dual(runtime_instance& rt, std::string_view bind, uint16_t port, bool shared, bool loopback, bool freebind,
                 int& fd4, int& fd6, std::string& why);

}   // namespace socketley::net
