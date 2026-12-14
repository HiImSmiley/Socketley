#include "udp_port.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <unistd.h>

namespace socketley::net
{

std::unique_ptr<udp_port> open_udp(const sockaddr_storage& on, socklen_t len, bool connect_to, size_t buf,
                                   std::string& why)
{
    const int fd = ::socket(on.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    const auto* a = reinterpret_cast<const sockaddr*>(&on);
    if (fd < 0 || (connect_to ? ::connect(fd, a, len) : ::bind(fd, a, len)) < 0)
    {
        why = std::strerror(errno);
        if (fd >= 0)
            ::close(fd);
        return nullptr;
    }
    auto p = std::make_unique<udp_port>();
    p->fd = fd;
    p->buf.resize(buf);
    return p;
}

namespace
{

std::unique_ptr<udp_port> planned_socket(const sockaddr* a, socklen_t len, size_t buf,
                                         const std::function<void(int)>& prepare, std::string& why)
{
    const int fd = ::socket(a->sa_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return why = std::strerror(errno), nullptr;
    // IPv6 alone on an IPv6 socket, so an IPv4 sender is never a mapped address and the two families bind apart.
    const int one = 1;
    if (a->sa_family == AF_INET6 && ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) < 0) {}
    if (prepare)
        prepare(fd);
    if (::bind(fd, a, len) < 0)
    {
        why = std::strerror(errno);
        ::close(fd);
        return nullptr;
    }
    auto p = std::make_unique<udp_port>();
    p->fd = fd;
    p->buf.resize(buf);
    return p;
}

}   // namespace

bool open_udp_plan(const bind_plan& plan, size_t buf, const std::function<void(int)>& prepare, planned_udp& out,
                   std::string& why)
{
    out = planned_udp{};
    if (plan.v4 &&
        !(out.v4 = planned_socket(reinterpret_cast<const sockaddr*>(&plan.a4), sizeof plan.a4, buf, prepare, why)))
        return false;
    if (plan.v6 && !(out.v6 = planned_socket(reinterpret_cast<const sockaddr*>(&plan.a6), sizeof plan.a6, buf,
                                             prepare, out.v6_why)))
    {
        if (plan.v6_optional && out.v4)
            return true;
        why = out.v6_why;
        if (out.v4)
            ::close(out.v4->fd);
        out.v4.reset();
        return false;
    }
    return true;
}

bool udp_ports::arm(udp_port& p)
{
    p.iov = iovec{p.buf.data(), p.buf.size()};
    p.msg = msghdr{};
    p.msg.msg_name = &p.from;
    p.msg.msg_namelen = sizeof p.from;
    p.msg.msg_iov = &p.iov;
    p.msg.msg_iovlen = 1;
    if (!p.ctrl.empty())
    {
        p.msg.msg_control = p.ctrl.data();
        p.msg.msg_controllen = p.ctrl.size();
    }
    p.req = io_request{&m_owner, reinterpret_cast<char*>(&p), p.fd, 0, op_recvmsg};
    p.pending = m_loop.submit_recvmsg(p.fd, &p.msg, &p.req, p.poll_first);
    return p.pending;
}

bool udp_ports::on_cqe(io_request* req, int res, bool stopped)
{
    if (req->type != op_recvmsg || req->owner != &m_owner || !req->buffer)
        return false;
    auto& p = *reinterpret_cast<udp_port*>(req->buffer);
    p.pending = false;
    if (p.dying)
    {
        const auto it = std::find_if(m_dying.begin(), m_dying.end(), [&](const auto& d) { return d.get() == &p; });
        if (it != m_dying.end())
        {
            ::close(p.fd);
            m_dying.erase(it);
        }
        return true;
    }
    if (res > 0 && !(p.msg.msg_flags & MSG_TRUNC) && p.got)
        p.got(p, std::string_view(p.buf.data(), static_cast<size_t>(res)));
    else if (res > 0)
        ++cut;
    if (!p.dying && !stopped)
        arm(p);
    return true;
}

void udp_ports::retire(std::unique_ptr<udp_port> p)
{
    if (!p)
        return;
    p->got = nullptr;
    if (!p->pending)
    {
        ::close(p->fd);
        return;
    }
    p->dying = true;
    if (!m_loop.submit_cancel_request(&p->req)) {}
    m_dying.push_back(std::move(p));
}

}   // namespace socketley::net
