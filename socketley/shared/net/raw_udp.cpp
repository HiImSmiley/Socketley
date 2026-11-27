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

std::vector<sock_filter> raw_udp_filter(uint16_t port, std::string_view magic)
{
    magic = magic.substr(0, 8);
    // X is the IP header's length; the UDP header and the payload follow it. A datagram whose payload does not begin
    // with the magic is let through if it is STUN, its cookie at byte 4; every other one is dropped by the last.
    std::vector<sock_filter> p;
    const size_t stun_at = 3 + 2 * magic.size() + 1;
    const size_t drop_at = stun_at + 3;
    const auto to = [&](size_t target) { return static_cast<uint8_t>(target - p.size() - 1); };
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

raw_udp::raw_udp(event_loop& loop, io_handler* owner) : m_loop(loop), m_owner(owner) {}

raw_udp::~raw_udp()
{
    if (m_fd >= 0)
        ::close(m_fd);
}

bool raw_udp::open(uint16_t port, std::string_view magic, std::string& why)
{
    m_fd = ::socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (m_fd < 0)
    {
        why = std::string("no raw socket (CAP_NET_RAW): ") + std::strerror(errno);
        return false;
    }
    std::vector<sock_filter> code = raw_udp_filter(port, magic);
    sock_fprog prog{static_cast<unsigned short>(code.size()), code.data()};
    if (::setsockopt(m_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) < 0)
    {
        why = std::string("the raw socket's filter was refused: ") + std::strerror(errno);
        ::close(m_fd);
        m_fd = -1;
        return false;
    }
    m_port = port;
    m_buf.resize(recv_bytes);
    arm();
    return true;
}

void raw_udp::arm()
{
    if (m_closing || m_pending || m_fd < 0)
        return;
    m_iov = iovec{m_buf.data(), m_buf.size()};
    m_msg = msghdr{};
    m_msg.msg_name = &m_from;
    m_msg.msg_namelen = sizeof m_from;
    m_msg.msg_iov = &m_iov;
    m_msg.msg_iovlen = 1;
    m_req = io_request{m_owner, nullptr, m_fd, 0, op_recvmsg};
    m_pending = m_loop.submit_recvmsg(m_fd, &m_msg, &m_req);
}

bool raw_udp::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (req != &m_req)
        return false;
    m_pending = false;
    if (m_closing)
    {
        if (m_fd >= 0)
            ::close(m_fd);
        m_fd = -1;
        return true;
    }
    // A raw IPv4 socket reads the IP header first; the UDP header and the payload follow it.
    const int res = cqe->res;
    if (res > 0 && !(m_msg.msg_flags & MSG_TRUNC) && got)
    {
        const auto* p = reinterpret_cast<const uint8_t*>(m_buf.data());
        const size_t ihl = static_cast<size_t>(p[0] & 0x0f) * 4;
        if (static_cast<size_t>(res) >= ihl + udp_header && ihl >= 20)
        {
            sockaddr_in from = m_from;
            std::memcpy(&from.sin_port, p + ihl, sizeof from.sin_port);
            got(from, std::string_view(m_buf.data() + ihl + udp_header, static_cast<size_t>(res) - ihl - udp_header));
        }
    }
    arm();
    return true;
}

bool raw_udp::send(const sockaddr_in& to, std::string_view payload)
{
    if (!is_open() || payload.size() > 1400)
        return false;
    char buf[udp_header + 1400];
    const uint16_t len = static_cast<uint16_t>(udp_header + payload.size());
    buf[0] = static_cast<char>(m_port >> 8);
    buf[1] = static_cast<char>(m_port & 0xff);
    std::memcpy(buf + 2, &to.sin_port, 2);
    buf[4] = static_cast<char>(len >> 8);
    buf[5] = static_cast<char>(len & 0xff);
    // No checksum, which UDP over IPv4 allows.
    buf[6] = 0;
    buf[7] = 0;
    std::memcpy(buf + udp_header, payload.data(), payload.size());
    sockaddr_in dst = to;
    dst.sin_port = 0;
    return ::sendto(m_fd, buf, len, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&dst), sizeof dst) == len;
}

void raw_udp::close()
{
    if (m_fd < 0 || m_closing)
        return;
    m_closing = true;
    got = nullptr;
    if (m_pending)
    {
        if (!m_loop.submit_cancel_request(&m_req)) {}
        return;
    }
    ::close(m_fd);
    m_fd = -1;
}

}   // namespace socketley::net
