#pragma once
// UDP datagrams to and from a port another owner holds -- the kernel's WireGuard -- through a raw IPv4 socket: a
// classic BPF filter in the kernel lets through only those to that port whose payload begins with a given magic, and
// what is sent leaves with that port as its source, so a NAT maps it as it maps the owner's own datagrams.  Needs
// CAP_NET_RAW.  One receive in flight on the ring; a send is one sendto, as few as disco makes.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <linux/filter.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "../loop/event_loop.h"
#include "../loop/event_loop_definitions.h"

namespace socketley::net
{

// The program a raw IPv4 socket filters with: UDP to `port` whose payload's first bytes are `magic` (at most 8), or
// that is STUN (the magic cookie at byte 4), which the owner of the port asks its NAT's mapping with.
std::vector<sock_filter> raw_udp_filter(uint16_t port, std::string_view magic);

class raw_udp
{
public:
    raw_udp(event_loop& loop, io_handler* owner);
    ~raw_udp();
    raw_udp(const raw_udp&) = delete;
    raw_udp& operator=(const raw_udp&) = delete;

    // Heard and sent as `port`; false with `why`, CAP_NET_RAW's absence among the reasons.
    bool open(uint16_t port, std::string_view magic, std::string& why);
    bool is_open() const { return m_fd >= 0 && !m_closing; }
    // `payload` from `port` to `to`; false when the socket refused it.
    bool send(const sockaddr_in& to, std::string_view payload);
    // The payload of each datagram the filter let through, and whence it came.
    std::function<void(const sockaddr_in& from, std::string_view payload)> got;

    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // Closed once the ring has answered the receive that is cancelled.
    void close();
    bool drained() const { return m_fd < 0 && !m_pending; }

private:
    void arm();

    event_loop& m_loop;
    io_handler* m_owner;
    int m_fd{-1};
    uint16_t m_port{0};
    bool m_closing{false};
    io_request m_req{};
    msghdr m_msg{};
    iovec m_iov{};
    sockaddr_in m_from{};
    std::vector<char> m_buf;
    bool m_pending{false};
};

}   // namespace socketley::net
