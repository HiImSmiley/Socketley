#pragma once
// A UDP socket with its one receive in flight on the loop, and the set of an owner's: armed again after each datagram,
// and closed only once the ring has answered the receive that was cancelled under it, so no completion lands on a
// freed port. The tunnel's service ports and flows and the mesh node's relay shims are its users.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../loop/event_loop.h"

namespace socketley::net
{

struct udp_port
{
    int fd{-1};
    io_request req{};
    msghdr msg{};
    iovec iov{};
    // Who sent the datagram `got` is given.
    sockaddr_storage from{};
    std::vector<char> buf;
    // Room for the control messages a receive brings, as UDP_GRO's segment size; none when empty.
    std::vector<char> ctrl;
    // The receive waits for a datagram before it tries, for an owner that has just drained the socket itself.
    bool poll_first{false};
    bool pending{false};
    bool dying{false};
    std::function<void(udp_port&, std::string_view)> got;
};

// A UDP socket bound to `on`, or connected to it, taking datagrams of up to `buf` bytes; null with `why`.
std::unique_ptr<udp_port> open_udp(const sockaddr_storage& on, socklen_t len, bool connect_to, size_t buf,
                                   std::string& why);

class udp_ports
{
public:
    udp_ports(event_loop& loop, io_handler& owner) : m_loop(loop), m_owner(owner) {}

    // The port's receive submitted; false when the ring took none.
    bool arm(udp_port& p);
    // Whether `req` is one of this owner's receives, handled if so: the datagram given to `got`, and the receive armed
    // again unless `stopped`.
    bool on_cqe(io_request* req, int res, bool stopped);
    // The port closed now, or once its cancelled receive is answered.
    void retire(std::unique_ptr<udp_port> p);
    bool drained() const { return m_dying.empty(); }
    // Datagrams longer than their port's buffer, dropped as a full socket drops one.
    uint64_t cut{0};

private:
    event_loop& m_loop;
    io_handler& m_owner;
    std::vector<std::unique_ptr<udp_port>> m_dying;
};

}   // namespace socketley::net
