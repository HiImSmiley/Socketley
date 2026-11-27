#include "raw_udp.h"

#include <cerrno>
#include <cstring>

#include <unistd.h>

#include "stun_codec.h"

namespace socketley::net
{

namespace
{

constexpr size_t udp_header = 8;
constexpr size_t recv_bytes = 2048;

}   // namespace

std::vector<sock_filter> raw_udp_filter(uint16_t port, std::string_view magic, bool v6)
{
    magic = magic.substr(0, 8);
    // X is where the UDP header begins: past the IPv4 header's length, or 0 where the socket hands over no IP header.
    // A datagram whose payload does not begin with the magic is let through if it is STUN, its cookie at byte 4;
    // every other one is dropped by the last.
    std::vector<sock_filter> p;
    const size_t stun_at = 3 + 2 * magic.size() + 1;
    const size_t drop_at = stun_at + 3;
    const auto to = [&](size_t target) { return static_cast<uint8_t>(target - p.size() - 1); };
    if (v6)
        p.push_back(BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, 0));
    else
        p.push_back(BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0));
    p.push_back(BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2));
    p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, to(drop_at)));
    for (size_t i = 0; i < magic.size(); ++i)
    {
        p.push_back(BPF_STMT(BPF_LD | BPF_B | BPF_IND, static_cast<uint32_t>(udp_header + i)));
        p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint8_t>(magic[i]), 0, to(stun_at)));
    }
    p.push_back(BPF_STMT(BPF_RET | BPF_K, 0xffff));
    p.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IND, static_cast<uint32_t>(udp_header + 4)));
    p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, stun::magic_cookie, 0, to(drop_at)));
    p.push_back(BPF_STMT(BPF_RET | BPF_K, 0xffff));
    p.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
    return p;
}

raw_udp::raw_udp(event_loop& loop, io_handler* owner) : m_loop(loop), m_owner(owner)
{
    m_v6.v6 = true;
}

raw_udp::~raw_udp()
{
    for (side* s : {&m_v4, &m_v6})
        if (s->fd >= 0)
            ::close(s->fd);
}

bool raw_udp::open_side(side& s, std::string_view magic, std::string& why)
{
    s.fd = ::socket(s.v6 ? AF_INET6 : AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (s.fd < 0)
    {
        why = std::string("no raw socket (CAP_NET_RAW): ") + std::strerror(errno);
        return false;
    }
    std::vector<sock_filter> code = raw_udp_filter(m_port, magic, s.v6);
    sock_fprog prog{static_cast<unsigned short>(code.size()), code.data()};
    // UDP over IPv6 must carry a checksum, which the kernel writes at byte 6 of what is sent.
    const int at = 6;
    if (::setsockopt(s.fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) < 0 ||
        (m_mark && ::setsockopt(s.fd, SOL_SOCKET, SO_MARK, &m_mark, sizeof m_mark) < 0) ||
        (s.v6 && ::setsockopt(s.fd, IPPROTO_IPV6, IPV6_CHECKSUM, &at, sizeof at) < 0))
    {
        why = std::string("the raw socket's filter or mark was refused: ") + std::strerror(errno);
        ::close(s.fd);
        s.fd = -1;
        return false;
    }
    s.buf.resize(recv_bytes);
    arm(s);
    return true;
}

bool raw_udp::open(uint16_t port, std::string_view magic, std::string& why)
{
    m_port = port;
    std::string no6;
    const bool v4 = open_side(m_v4, magic, why);
    const bool v6 = open_side(m_v6, magic, no6);
    if (!v4 && v6)
        why.clear();
    return v4 || v6;
}

void raw_udp::arm(side& s)
{
    if (m_closing || s.pending || s.fd < 0)
        return;
    s.iov = iovec{s.buf.data(), s.buf.size()};
    s.msg = msghdr{};
    s.msg.msg_name = &s.from;
    s.msg.msg_namelen = sizeof s.from;
    s.msg.msg_iov = &s.iov;
    s.msg.msg_iovlen = 1;
    s.req = io_request{m_owner, nullptr, s.fd, 0, op_recvmsg};
    s.pending = m_loop.submit_recvmsg(s.fd, &s.msg, &s.req);
}

bool raw_udp::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    side* sp = req == &m_v4.req ? &m_v4 : req == &m_v6.req ? &m_v6 : nullptr;
    if (!sp)
        return false;
    side& s = *sp;
    s.pending = false;
    if (m_closing)
    {
        close_side(s);
        return true;
    }
    // A raw IPv4 socket reads the IP header first, an IPv6 one the UDP header; the payload follows.
    const int res = cqe->res;
    if (res > 0 && !(s.msg.msg_flags & MSG_TRUNC) && got)
    {
        const auto* p = reinterpret_cast<const uint8_t*>(s.buf.data());
        const size_t ihl = s.v6 ? 0 : static_cast<size_t>(p[0] & 0x0f) * 4;
        if (static_cast<size_t>(res) >= ihl + udp_header && (s.v6 || ihl >= 20))
        {
            sockaddr_storage from = s.from;
            if (s.v6)
                std::memcpy(&reinterpret_cast<sockaddr_in6&>(from).sin6_port, p, 2);
            else
                std::memcpy(&reinterpret_cast<sockaddr_in&>(from).sin_port, p + ihl, 2);
            got(from, std::string_view(s.buf.data() + ihl + udp_header, static_cast<size_t>(res) - ihl - udp_header));
        }
    }
    arm(s);
    return true;
}

bool raw_udp::send(const sockaddr_storage& to, std::string_view payload)
{
    side& s = to.ss_family == AF_INET6 ? m_v6 : m_v4;
    if (!is_open() || s.fd < 0 || payload.size() > 1400)
        return false;
    char buf[udp_header + 1400];
    const uint16_t len = static_cast<uint16_t>(udp_header + payload.size());
    buf[0] = static_cast<char>(m_port >> 8);
    buf[1] = static_cast<char>(m_port & 0xff);
    sockaddr_storage dst = to;
    socklen_t dlen = sizeof(sockaddr_in);
    if (to.ss_family == AF_INET6)
    {
        std::memcpy(buf + 2, &reinterpret_cast<const sockaddr_in6&>(to).sin6_port, 2);
        reinterpret_cast<sockaddr_in6&>(dst).sin6_port = 0;
        dlen = sizeof(sockaddr_in6);
    }
    else
    {
        std::memcpy(buf + 2, &reinterpret_cast<const sockaddr_in&>(to).sin_port, 2);
        reinterpret_cast<sockaddr_in&>(dst).sin_port = 0;
    }
    buf[4] = static_cast<char>(len >> 8);
    buf[5] = static_cast<char>(len & 0xff);
    // No checksum over IPv4, which UDP there allows; over IPv6 the kernel writes it here.
    buf[6] = 0;
    buf[7] = 0;
    std::memcpy(buf + udp_header, payload.data(), payload.size());
    return ::sendto(s.fd, buf, len, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&dst), dlen) == len;
}

void raw_udp::close_side(side& s)
{
    if (s.fd >= 0 && !s.pending)
    {
        ::close(s.fd);
        s.fd = -1;
    }
}

void raw_udp::close()
{
    if (m_closing)
        return;
    m_closing = true;
    got = nullptr;
    for (side* s : {&m_v4, &m_v6})
    {
        if (s->pending)
        {
            if (!m_loop.submit_cancel_request(&s->req)) {}
        }
        else
            close_side(*s);
    }
}

}   // namespace socketley::net
