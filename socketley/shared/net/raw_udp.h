#pragma once
// UDP datagrams to and from a port another owner holds -- the kernel's WireGuard -- through raw sockets: a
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

// The program a raw socket filters with: UDP to `port` whose payload's first bytes are `magic` (at most 8), or that is
// STUN (the magic cookie at byte 4), which the owner of the port asks its NAT's mapping with. An IPv4 raw socket's
// filter sees the IP header first; an IPv6 one's begins at the UDP header (`v6`).
std::vector<sock_filter> raw_udp_filter(uint16_t port, std::string_view magic, bool v6 = false, uint16_t port_hi = 0);

class raw_udp
{
public:
    raw_udp(event_loop& loop, io_handler* owner);
    ~raw_udp();
    raw_udp(const raw_udp&) = delete;
    raw_udp& operator=(const raw_udp&) = delete;

    // Heard and sent as `port` over IPv4 and, where the machine has it, IPv6; false with `why` when neither opens,
    // CAP_NET_RAW's absence among the reasons.
    bool open(uint16_t port, std::string_view magic, std::string& why);
    // The same for every port from `port` to `port_hi`: what is sent goes from one of them, chosen with send_from.
    bool open_range(uint16_t port, uint16_t port_hi, std::string_view magic, std::string& why);
    // The mark what is sent carries (SO_MARK), for routing rules that tell it from the machine's other packets; set
    // before open.
    void set_mark(uint32_t mark) { m_mark = mark; }
    bool is_open() const { return (m_v4.fd >= 0 || m_v6.fd >= 0) && !m_closing; }
    bool has_v6() const { return m_v6.fd >= 0 && !m_closing; }
    // `payload` from `port` to `to`, IPv4 or IPv6; false when the socket refused it or there is none of its family.
    bool send(const sockaddr_storage& to, std::string_view payload);
    // With `ttl`, the datagram goes that many hops and no further (IPv4): it opens this side's NAT and is gone before
    // it reaches the far side's.
    bool send_from(uint16_t port, const sockaddr_storage& to, std::string_view payload, int ttl = 0);
    // The payload of each datagram the filter let through, and whence it came.
    std::function<void(const sockaddr_storage& from, std::string_view payload)> got;
    // The same with the port of this machine it was sent to, where several are heard; called instead of `got`.
    std::function<void(uint16_t port, const sockaddr_storage& from, std::string_view payload)> got_at;

    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // Closed once the ring has answered the receives that are cancelled.
    void close();
    bool drained() const { return m_v4.fd < 0 && m_v6.fd < 0 && !m_v4.pending && !m_v6.pending; }

private:
    struct side
    {
        int fd{-1};
        bool v6{false};
        io_request req{};
        msghdr msg{};
        iovec iov{};
        sockaddr_storage from{};
        std::vector<char> buf;
        bool pending{false};
    };
    bool open_side(side& s, std::string_view magic, std::string& why);
    uint32_t m_mark{0};
    void arm(side& s);
    void close_side(side& s);

    event_loop& m_loop;
    io_handler* m_owner;
    uint16_t m_port_hi{0};
    uint16_t m_port{0};
    bool m_closing{false};
    side m_v4, m_v6;
};

}   // namespace socketley::net
