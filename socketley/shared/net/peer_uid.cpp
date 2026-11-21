#include "peer_uid.h"

#include "peer_address.h"

#include <arpa/inet.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <unistd.h>

#include <cstring>

namespace socketley
{

namespace
{

// An address as the 16 bytes of an IPv6 one, an IPv4 address mapped: the kernel finds a mapped pair in its IPv4
// table, where an AF_INET socket and a dual-stack one both live, so one family asks for both.
bool as_v6(const sockaddr_storage& a, uint8_t (&out)[16], uint16_t& port)
{
    if (a.ss_family == AF_INET)
    {
        const auto& v4 = reinterpret_cast<const sockaddr_in&>(a);
        std::memset(out, 0, 10);
        out[10] = out[11] = 0xff;
        std::memcpy(out + 12, &v4.sin_addr, 4);
        port = v4.sin_port;
        return true;
    }
    if (a.ss_family == AF_INET6)
    {
        const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a);
        std::memcpy(out, &v6.sin6_addr, 16);
        port = v6.sin6_port;
        return true;
    }
    return false;
}

}   // namespace

bool local_peer_uid(int fd, const sockaddr_storage& peer, uid_t& out)
{
    if (peer.ss_family == AF_UNIX)
    {
        ucred cr{};
        socklen_t len = sizeof cr;
        if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0)
            return false;
        out = cr.uid;
        return true;
    }
    if (!is_loopback(peer))
        return false;
    sockaddr_storage self{};
    socklen_t self_len = sizeof self;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&self), &self_len) != 0)
        return false;
    uint8_t src[16], dst[16];
    uint16_t sport = 0, dport = 0;
    if (!as_v6(peer, src, sport) || !as_v6(self, dst, dport))
        return false;

    const int nl = ::socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (nl < 0)
        return false;
    struct
    {
        nlmsghdr nlh;
        inet_diag_req_v2 req;
    } m{};
    m.nlh.nlmsg_len = sizeof m;
    m.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    m.nlh.nlmsg_flags = NLM_F_REQUEST;
    m.req.sdiag_family = AF_INET6;
    m.req.sdiag_protocol = IPPROTO_TCP;
    m.req.idiag_states = ~0u;
    // The peer's own socket: its local end is the peer's address, its far end ours.
    std::memcpy(m.req.id.idiag_src, src, 16);
    std::memcpy(m.req.id.idiag_dst, dst, 16);
    m.req.id.idiag_sport = sport;
    m.req.id.idiag_dport = dport;
    m.req.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
    m.req.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
    bool found = false;
    alignas(nlmsghdr) uint8_t buf[1024];
    if (::send(nl, &m, sizeof m, 0) == static_cast<ssize_t>(sizeof m))
        if (const ssize_t got = ::recv(nl, buf, sizeof buf, 0); got > 0)
        {
            const auto* h = reinterpret_cast<const nlmsghdr*>(buf);
            if (NLMSG_OK(h, static_cast<unsigned>(got)) && h->nlmsg_type == SOCK_DIAG_BY_FAMILY &&
                h->nlmsg_len >= NLMSG_LENGTH(sizeof(inet_diag_msg)))
            {
                out = reinterpret_cast<const inet_diag_msg*>(NLMSG_DATA(h))->idiag_uid;
                found = true;
            }
        }
    ::close(nl);
    return found;
}

}   // namespace socketley
