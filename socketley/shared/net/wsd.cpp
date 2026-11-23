#include "wsd.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <unistd.h>

#include "../util/wall_clock.h"

namespace socketley::wsd
{

namespace
{

constexpr uint32_t group = 0xEFFFFFFA;   // 239.255.255.250
constexpr uint16_t udp_port = 3702, http_port = 5357;

}   // namespace

responder::responder(event_loop& loop, io_handler* owner, runtime_instance& rt)
    : m_loop(loop), m_owner(owner), m_http(loop, owner, rt, *this, 64)
{
}

responder::~responder()
{
    if (m_fd >= 0)
        ::close(m_fd);
}

std::vector<uint32_t> responder::addresses() const
{
    std::vector<uint32_t> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return out;
    for (ifaddrs* i = list; i; i = i->ifa_next)
    {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK))
            continue;
        const uint32_t a = reinterpret_cast<const sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr;
        const uint32_t h = ntohl(a);
        const bool priv = (h >> 24) == 10 || (h >> 20) == 0xAC1 || (h >> 16) == 0xC0A8 || (h >> 22) == (100u << 2 | 1) ||
                          (h >> 16) == 0xA9FE;
        if (priv && std::find(out.begin(), out.end(), a) == out.end() && out.size() < 8)
            out.push_back(a);
    }
    ::freeifaddrs(list);
    return out;
}

bool responder::start(std::string computer, std::string workgroup, std::string uuid, std::string& why)
{
    m_computer = std::move(computer);
    m_workgroup = std::move(workgroup);
    m_uuid = std::move(uuid);
    m_instance = static_cast<uint64_t>(socketley::wall::now_sec());
    m_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_fd < 0)
    {
        why = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    const int one = 1, ttl = 1;
    ::setsockopt(m_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    ::setsockopt(m_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    ::setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(udp_port);
    if (::bind(m_fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0)
    {
        why = "WS-Discovery port 3702 could not be bound: " + std::string(std::strerror(errno));
        ::close(m_fd);
        m_fd = -1;
        return false;
    }
    for (const uint32_t addr : addresses())
    {
        ip_mreq m{};
        m.imr_multiaddr.s_addr = htonl(group);
        m.imr_interface.s_addr = addr;
        ::setsockopt(m_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    }
    if (!m_http.listen_tcp(std::string_view{}, http_port, false, false, why))
    {
        why = "WS-Discovery's metadata port 5357: " + why;
        ::close(m_fd);
        m_fd = -1;
        return false;
    }
    m_http.start_accepting();
    arm_read();
    multicast(hello(m_uuid, m_instance, ++m_number));
    return true;
}

void responder::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    if (m_fd >= 0)
    {
        multicast(bye(m_uuid, m_instance, ++m_number));
        m_loop.close_fd(m_fd);
        m_fd = -1;
    }
    m_http.stop();
}

void responder::arm_read()
{
    if (m_rd_pending || m_fd < 0 || m_stopped)
        return;
    m_iov.iov_base = m_buf;
    m_iov.iov_len = sizeof m_buf;
    m_msg = msghdr{};
    m_msg.msg_name = &m_src;
    m_msg.msg_namelen = sizeof m_src;
    m_msg.msg_iov = &m_iov;
    m_msg.msg_iovlen = 1;
    m_rd = io_request{};
    m_rd.owner = m_owner;
    m_rd.type = op_recvmsg;
    m_rd.fd = m_fd;
    m_rd_pending = m_loop.submit_recvmsg(m_fd, &m_msg, &m_rd);
}

void responder::send_to(const std::string& msg, const sockaddr_in& to)
{
    if (m_fd >= 0 &&
        ::sendto(m_fd, msg.data(), msg.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&to), sizeof to) < 0) {}
}

void responder::multicast(const std::string& msg)
{
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(udp_port);
    to.sin_addr.s_addr = htonl(group);
    send_to(msg, to);
}

bool responder::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (req == &m_rd)
    {
        m_rd_pending = false;
        if (m_stopped)
            return true;
        asked q;
        if (cqe->res > 0 && parse(std::string_view(m_buf, static_cast<size_t>(cqe->res)), q))
        {
            // A Probe for a device or a computer (or for anything), and a Resolve of this endpoint, are answered to
            // their sender; a Resolve names where the metadata is, on the address the sender reached.
            if (q.action == "Probe" && (q.types.empty() || q.types.find("Device") != std::string::npos ||
                                        q.types.find("Computer") != std::string::npos))
                send_to(probe_matches(m_uuid, q.message_id, m_instance, ++m_number), m_src);
            else if (q.action == "Resolve" && q.address == m_uuid)
            {
                const std::vector<uint32_t> mine = addresses();
                uint32_t addr = mine.empty() ? 0 : mine.front();
                // The address of the interface on the sender's network, when one shares its /24.
                for (const uint32_t a : mine)
                    if ((ntohl(a) >> 8) == (ntohl(m_src.sin_addr.s_addr) >> 8))
                        addr = a;
                char ip[INET_ADDRSTRLEN] = {};
                in_addr ia{};
                ia.s_addr = addr;
                ::inet_ntop(AF_INET, &ia, ip, sizeof ip);
                const std::string xaddr = "http://" + std::string(ip) + ":" + std::to_string(http_port) + "/" +
                                          m_uuid.substr(9);
                send_to(resolve_matches(m_uuid, q.message_id, xaddr, m_instance, ++m_number), m_src);
            }
        }
        arm_read();
        return true;
    }
    return m_http.on_cqe(req, cqe);
}

std::shared_ptr<socketley::http::server_conn> responder::make_conn()
{
    return std::make_shared<socketley::http::server_conn>();
}

void responder::serve(const std::shared_ptr<socketley::http::server_conn>& c)
{
    // One SOAP POST: its head to the blank line, a Content-Length body, answered and closed.
    const std::string_view in = c->in.view();
    const size_t head_end = in.find("\r\n\r\n");
    if (head_end == std::string_view::npos)
    {
        if (in.size() > 16384)
        {
            c->keep_alive = false;
            c->in.consume(in.size());
            m_http.flush(c);
        }
        return;
    }
    size_t len = 0;
    const std::string head = std::string(in.substr(0, head_end));
    std::string lower = head;
    for (char& ch : lower)
        if (ch >= 'A' && ch <= 'Z')
            ch = static_cast<char>(ch + 32);
    if (const size_t cl = lower.find("content-length:"); cl != std::string::npos)
        len = static_cast<size_t>(std::strtoul(lower.c_str() + cl + 15, nullptr, 10));
    if (len > 65536)
    {
        c->keep_alive = false;
        c->in.consume(in.size());
        m_http.flush(c);
        return;
    }
    if (in.size() < head_end + 4 + len)
        return;
    const std::string_view body = in.substr(head_end + 4, len);
    asked q;
    std::string reply;
    if (parse(body, q) && q.action == "Get")
        reply = get_response(m_uuid, q.message_id, m_computer, m_workgroup);
    std::string out;
    if (reply.empty())
        out = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    else
        out = "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: " + std::to_string(reply.size()) +
              "\r\nConnection: close\r\n\r\n" + reply;
    c->in.consume(head_end + 4 + len);
    c->keep_alive = false;
    c->queue_out(std::move(out));
    m_http.flush(c);
}

}   // namespace socketley::wsd
