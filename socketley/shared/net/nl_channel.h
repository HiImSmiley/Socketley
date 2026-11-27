#pragma once
// A netlink socket on the ring: requests sent one after the other, each answer matched to its request by sequence
// number, a dump's messages handed on as they come and its end told once, and the kernel's error text kept.  Nothing
// here waits; the owner passes its completions to on_cqe() and keeps the channel until drained().
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <vector>

#include <linux/netlink.h>
#include <sys/socket.h>

#include "netlink_codec.h"
#include "../loop/event_loop.h"
#include "../loop/event_loop_definitions.h"

namespace socketley::netlink
{

class nl_channel
{
public:
    // Every message answering a request, the closing ACK, DONE or error excepted.
    using each_fn = std::function<void(const header&)>;
    // The request's end: 0, or a negative errno with the kernel's extended ACK text when it gave one.
    using done_fn = std::function<void(int err, const std::string& text)>;

    nl_channel(event_loop& loop, io_handler* owner);
    ~nl_channel();
    nl_channel(const nl_channel&) = delete;
    nl_channel& operator=(const nl_channel&) = delete;

    // A socket of `protocol` (NETLINK_ROUTE, NETLINK_GENERIC...) asking for extended ACKs; false with `why`.
    bool open(int protocol, std::string& why);
    bool is_open() const { return m_fd >= 0 && !m_closing; }
    // The kernel's messages to `group` (RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR...) handed to `notified` as they come.
    bool subscribe(unsigned group, std::string& why);
    each_fn notified;
    // `m` sent once those before it are answered, its sequence number set here and an ACK asked for unless it dumps.
    void ask(message m, each_fn each, done_fn done);
    // A transaction of several messages sent as one datagram (nf_tables' batches), all under one sequence number, an
    // ACK asked for on parts[ack]: `done` once the kernel answers, with the first error it gives.
    void ask_batch(std::vector<message> parts, size_t ack, done_fn done);
    // True when the completion was the channel's, and it is taken.
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // No request waits or is in flight.
    bool idle() const { return m_queue.empty(); }
    size_t waiting() const { return m_queue.size(); }
    // Every request dropped untold and the socket closed once the ring owes it nothing.
    void close();
    bool drained() const { return m_fd < 0 && !m_send_pending && !m_recv_pending; }
    uint64_t errors() const { return m_errors; }

private:
    struct request
    {
        uint32_t seq{0};
        std::string bytes;
        bool dump{false};
        bool sent{false};
        each_fn each;
        done_fn done;
    };

    void pump();
    void arm_recv();
    void got(std::string_view datagram);
    // The front request's end told, and the next one sent.
    void finish(int err, const std::string& text);
    void maybe_close_fd();

    event_loop& m_loop;
    io_handler* m_owner;
    int m_fd{-1};
    bool m_closing{false};
    uint32_t m_seq{1};
    std::deque<request> m_queue;
    uint64_t m_errors{0};

    sockaddr_nl m_kernel{};
    io_request m_send_req{};
    msghdr m_send_msg{};
    iovec m_send_iov{};
    bool m_send_pending{false};

    io_request m_recv_req{};
    msghdr m_recv_msg{};
    iovec m_recv_iov{};
    sockaddr_nl m_from{};
    std::vector<char> m_buf;
    bool m_recv_pending{false};
};

}   // namespace socketley::netlink
