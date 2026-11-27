#include "nl_channel.h"

#include <cerrno>
#include <algorithm>
#include <cstring>

#include <unistd.h>

#include "../util/invariants.h"

namespace socketley::netlink
{

namespace
{

// A dump message of a WireGuard device with many peers is a page or two; this leaves room for any the kernel makes.
constexpr size_t recv_bytes = 64 * 1024;

}   // namespace

nl_channel::nl_channel(event_loop& loop, io_handler* owner) : m_loop(loop), m_owner(owner) {}

nl_channel::~nl_channel()
{
    // The owner waits for drained() before freeing the channel; a channel never opened or already drained has no fd.
    if (m_fd >= 0)
        ::close(m_fd);
}

bool nl_channel::open(int protocol, std::string& why)
{
    m_fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (m_fd < 0)
    {
        why = std::string("no netlink socket: ") + std::strerror(errno);
        return false;
    }
    const int one = 1;
    if (::setsockopt(m_fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one) < 0) {}
    if (::setsockopt(m_fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof one) < 0) {}
    const int rcv = 1 << 20;
    if (::setsockopt(m_fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv) < 0) {}
    sockaddr_nl self{};
    self.nl_family = AF_NETLINK;
    if (::bind(m_fd, reinterpret_cast<const sockaddr*>(&self), sizeof self) < 0)
    {
        why = std::string("the netlink socket could not be bound: ") + std::strerror(errno);
        ::close(m_fd);
        m_fd = -1;
        return false;
    }
    m_kernel.nl_family = AF_NETLINK;
    m_buf.resize(recv_bytes);
    arm_recv();
    return true;
}

bool nl_channel::subscribe(unsigned group, std::string& why)
{
    if (::setsockopt(m_fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group, sizeof group) < 0)
    {
        why = std::string("netlink group ") + std::to_string(group) + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

void nl_channel::ask(message m, each_fn each, done_fn done)
{
    if (!is_open())
    {
        if (done)
            done(-EBADF, "the netlink socket is closed");
        return;
    }
    request r;
    r.seq = m_seq++;
    if (m_seq == 0)
        m_seq = 1;
    m.set_seq(r.seq);
    r.bytes = m.bytes();
    nlmsghdr h{};
    std::memcpy(&h, r.bytes.data(), sizeof h);
    r.dump = (h.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    if (!r.dump && !(h.nlmsg_flags & NLM_F_ACK))
    {
        h.nlmsg_flags |= NLM_F_ACK;
        std::memcpy(r.bytes.data(), &h, sizeof h);
    }
    r.each = std::move(each);
    r.done = std::move(done);
    m_queue.push_back(std::move(r));
    pump();
}

void nl_channel::ask_batch(std::vector<message> parts, size_t ack, done_fn done)
{
    if (!is_open() || ack >= parts.size())
    {
        if (done)
            done(-EBADF, "the netlink socket is closed");
        return;
    }
    request r;
    r.seq = m_seq++;
    if (m_seq == 0)
        m_seq = 1;
    for (size_t i = 0; i < parts.size(); ++i)
    {
        parts[i].set_seq(r.seq);
        std::string b = parts[i].bytes();
        if (i == ack)
        {
            nlmsghdr h{};
            std::memcpy(&h, b.data(), sizeof h);
            h.nlmsg_flags |= NLM_F_ACK;
            std::memcpy(b.data(), &h, sizeof h);
        }
        r.bytes += b;
    }
    // A table's elements can pass the default 208 KiB a datagram may hold; the transaction goes whole or not at all.
    const int want = static_cast<int>(std::min<size_t>(r.bytes.size() + (64u << 10), 64u << 20));
    if (::setsockopt(m_fd, SOL_SOCKET, SO_SNDBUFFORCE, &want, sizeof want) < 0 &&
        ::setsockopt(m_fd, SOL_SOCKET, SO_SNDBUF, &want, sizeof want) < 0) {}
    r.done = std::move(done);
    m_queue.push_back(std::move(r));
    pump();
}

void nl_channel::pump()
{
    if (m_closing || m_send_pending || m_queue.empty() || m_queue.front().sent)
        return;
    request& r = m_queue.front();
    m_send_iov = iovec{r.bytes.data(), r.bytes.size()};
    m_send_msg = msghdr{};
    m_send_msg.msg_name = &m_kernel;
    m_send_msg.msg_namelen = sizeof m_kernel;
    m_send_msg.msg_iov = &m_send_iov;
    m_send_msg.msg_iovlen = 1;
    m_send_req = io_request{m_owner, nullptr, m_fd, static_cast<uint32_t>(r.bytes.size()), op_write};
    m_send_pending = m_loop.submit_sendmsg(m_fd, &m_send_msg, &m_send_req);
    if (m_send_pending)
        r.sent = true;
    else
        finish(-EAGAIN, "the ring had no room for the request");
}

void nl_channel::arm_recv()
{
    if (m_closing || m_recv_pending || m_fd < 0)
        return;
    m_recv_iov = iovec{m_buf.data(), m_buf.size()};
    m_recv_msg = msghdr{};
    m_recv_msg.msg_name = &m_from;
    m_recv_msg.msg_namelen = sizeof m_from;
    m_recv_msg.msg_iov = &m_recv_iov;
    m_recv_msg.msg_iovlen = 1;
    m_recv_req = io_request{m_owner, nullptr, m_fd, 0, op_recvmsg};
    m_recv_pending = m_loop.submit_recvmsg(m_fd, &m_recv_msg, &m_recv_req);
}

bool nl_channel::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (req == &m_send_req)
    {
        m_send_pending = false;
        if (m_closing)
            maybe_close_fd();
        else if (cqe->res < 0 && !m_queue.empty())
            finish(cqe->res, "the request could not be sent");
        return true;
    }
    if (req != &m_recv_req)
        return false;
    m_recv_pending = false;
    if (m_closing)
    {
        maybe_close_fd();
        return true;
    }
    if (cqe->res > 0 && !(m_recv_msg.msg_flags & MSG_TRUNC))
        got(std::string_view(m_buf.data(), static_cast<size_t>(cqe->res)));
    else if (cqe->res > 0 || cqe->res == -ENOBUFS)
    {
        // An answer lost to a full buffer cannot be matched again, so the request in flight ends with it.
        ++m_errors;
        if (!m_queue.empty() && m_queue.front().sent)
            finish(-ENOBUFS, "an answer was lost to a full receive buffer");
    }
    arm_recv();
    return true;
}

void nl_channel::got(std::string_view datagram)
{
    header h;
    bool bad = false;
    // A group's message, told to the subscriber: it answers no request, whatever its sequence number.
    if (m_from.nl_groups != 0)
    {
        while (next_message(datagram, h, bad))
            if (notified)
                notified(h);
        if (bad)
            ++m_errors;
        return;
    }
    while (next_message(datagram, h, bad))
    {
        if (m_queue.empty() || !m_queue.front().sent || h.seq != m_queue.front().seq)
            continue;
        request& r = m_queue.front();
        if (h.type == NLMSG_ERROR)
        {
            int err = 0;
            std::string text;
            if (!error_of(h, err, text))
                err = -EPROTO;
            finish(err, text);
            continue;
        }
        if (h.type == NLMSG_DONE)
        {
            int err = 0;
            if (h.payload.size() >= sizeof(int))
                std::memcpy(&err, h.payload.data(), sizeof err);
            finish(err, {});
            continue;
        }
        if (r.each)
            r.each(h);
    }
    if (bad)
        ++m_errors;
}

void nl_channel::finish(int err, const std::string& text)
{
    if (err < 0)
        ++m_errors;
    request r = std::move(m_queue.front());
    m_queue.pop_front();
    if (r.done)
        r.done(err, text);
    pump();
}

void nl_channel::close()
{
    if (m_fd < 0 || m_closing)
        return;
    m_closing = true;
    m_queue.clear();
    if (m_recv_pending && !m_loop.submit_cancel_request(&m_recv_req)) {}
    if (m_send_pending && !m_loop.submit_cancel_request(&m_send_req)) {}
    maybe_close_fd();
}

void nl_channel::maybe_close_fd()
{
    if (m_send_pending || m_recv_pending || m_fd < 0)
        return;
    SKL_INV_POOLABLE("nl_channel::close", m_fd, m_send_pending || m_recv_pending, false);
    ::close(m_fd);
    m_fd = -1;
}

}   // namespace socketley::netlink
