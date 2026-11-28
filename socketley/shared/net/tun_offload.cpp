#include "tun_offload.h"
#include "inet_checksum.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace socketley::tun
{

using net::inet_checksum::fold;
using net::inet_checksum::pseudo;
using net::inet_checksum::sum;

namespace
{

inline constexpr uint8_t proto_tcp = 6, proto_udp = 17;
inline constexpr uint8_t tcp_fin = 0x01, tcp_syn = 0x02, tcp_rst = 0x04, tcp_psh = 0x08, tcp_ack = 0x10, tcp_urg = 0x20,
                         tcp_ece = 0x40, tcp_cwr = 0x80;
// The flows a batch joins at once; a packet of another flow past this many writes the oldest out.
inline constexpr size_t flows_max = 64;

uint16_t be16(const uint8_t* p)
{
    return static_cast<uint16_t>(p[0] << 8 | p[1]);
}

void put16(uint8_t* p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

uint32_t be32(const uint8_t* p)
{
    return uint32_t{p[0]} << 24 | uint32_t{p[1]} << 16 | uint32_t{p[2]} << 8 | p[3];
}

void put32(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

// The IP header's length and the transport protocol of a packet; false for one this does not take (IPv4 with a
// fragment, IPv6 with an extension header before its transport).
bool ip_of(const uint8_t* p, size_t n, size_t& ip_len, uint8_t& proto, bool& v6)
{
    if (n >= 20 && (p[0] >> 4) == 4)
    {
        ip_len = size_t{p[0] & 15u} * 4;
        if (ip_len < 20 || ip_len > n || (be16(p + 6) & 0x3fff) != 0)
            return false;
        proto = p[9];
        v6 = false;
        return true;
    }
    if (n >= 40 && (p[0] >> 4) == 6)
    {
        ip_len = 40;
        proto = p[6];
        v6 = true;
        return true;
    }
    return false;
}

void ip_lengths(uint8_t* ip, bool v6, size_t ip_len, size_t total)
{
    if (v6)
        put16(ip + 4, static_cast<uint16_t>(total - 40));
    else
    {
        put16(ip + 2, static_cast<uint16_t>(total));
        put16(ip + 10, 0);
        put16(ip + 10, fold(sum(ip, ip_len)));
    }
}

}   // namespace

int open(const std::string& name, bool& udp_offload, std::string& why)
{
    const int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
    {
        why = std::string("/dev/net/tun: ") + std::strerror(errno);
        return -1;
    }
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0)
    {
        why = "TUNSETIFF " + name + ": " + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    const unsigned tcp = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
#ifdef TUN_F_USO4
    udp_offload = ::ioctl(fd, TUNSETOFFLOAD, tcp | TUN_F_USO4 | TUN_F_USO6) == 0;
#else
    udp_offload = false;
#endif
    if (!udp_offload && ::ioctl(fd, TUNSETOFFLOAD, tcp) < 0)
    {
        why = std::string("TUNSETOFFLOAD: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    return fd;
}

bool split(uint8_t* read, size_t n, std::vector<uint8_t>& scratch,
           const std::function<void(const uint8_t* packet, size_t len)>& packet)
{
    if (n < sizeof(vnet_hdr))
        return false;
    vnet_hdr h;
    std::memcpy(&h, read, sizeof h);
    uint8_t* p = read + sizeof h;
    const size_t len = n - sizeof h;
    if (h.gso_type == gso_none)
    {
        // A checksum the kernel left for this side (CHECKSUM_PARTIAL): the field holds the pseudo-header's sum.
        if (h.flags & vnet_needs_csum)
        {
            const size_t at = size_t{h.csum_start} + h.csum_offset;
            if (at + 2 > len || h.csum_start > len)
                return false;
            put16(p + at, fold(sum(p + h.csum_start, len - h.csum_start)));
        }
        packet(p, len);
        return true;
    }
    size_t ip_len = 0;
    uint8_t proto = 0;
    bool v6 = false;
    if (!ip_of(p, len, ip_len, proto, v6))
        return false;
    const bool tcp = h.gso_type == gso_tcpv4 || h.gso_type == gso_tcpv6;
    if ((tcp && proto != proto_tcp) || (h.gso_type == gso_udp_l4 && proto != proto_udp) || (!tcp && h.gso_type != gso_udp_l4))
        return false;
    const size_t l4_len = tcp ? (ip_len + 13 <= len ? static_cast<size_t>(p[ip_len + 12] >> 4) * 4 : 0) : 8;
    const size_t head = ip_len + l4_len;
    if (l4_len < (tcp ? 20u : 8u) || head > len || h.gso_size == 0)
        return false;
    const size_t payload = len - head;
    const uint32_t seq = tcp ? be32(p + ip_len + 4) : 0;
    const uint16_t id = v6 ? 0 : be16(p + 4);
    const uint8_t flags = tcp ? p[ip_len + 13] : 0;
    scratch.resize(head + h.gso_size);
    uint32_t i = 0;
    for (size_t off = 0; off < payload; off += h.gso_size, ++i)
    {
        const size_t chunk = std::min<size_t>(h.gso_size, payload - off);
        const bool last = off + chunk >= payload;
        uint8_t* q = scratch.data();
        std::memcpy(q, p, head);
        std::memcpy(q + head, p + head + off, chunk);
        if (!v6)
            put16(q + 4, static_cast<uint16_t>(id + i));
        ip_lengths(q, v6, ip_len, head + chunk);
        uint8_t* l4 = q + ip_len;
        if (tcp)
        {
            put32(l4 + 4, seq + static_cast<uint32_t>(off));
            uint8_t f = flags;
            if (!last)
                f &= static_cast<uint8_t>(~(tcp_fin | tcp_psh));
            if (i > 0)
                f &= static_cast<uint8_t>(~tcp_cwr);
            l4[13] = f;
            put16(l4 + 16, 0);
            put16(l4 + 16, fold(sum(l4, l4_len + chunk, pseudo(q, v6, proto_tcp, l4_len + chunk))));
        }
        else
        {
            put16(l4 + 4, static_cast<uint16_t>(8 + chunk));
            put16(l4 + 6, 0);
            uint16_t c = fold(sum(l4, 8 + chunk, pseudo(q, v6, proto_udp, 8 + chunk)));
            put16(l4 + 6, c == 0 ? 0xffff : c);
        }
        packet(q, head + chunk);
    }
    return true;
}

void coalescer::single(const uint8_t* packet, size_t n)
{
    if (n > 65535)
        return;
    std::vector<uint8_t> buf(sizeof(vnet_hdr) + n);
    std::memcpy(buf.data() + sizeof(vnet_hdr), packet, n);
    m_write(buf.data(), buf.size());
    ++c.single;
    ++c.written;
}

void coalescer::emit(flow& f)
{
    if (f.count > 1)
    {
        uint8_t* ip = f.buf.data() + sizeof(vnet_hdr);
        const size_t total = f.buf.size() - sizeof(vnet_hdr);
        ip_lengths(ip, f.v6, f.ip_len, total);
        // The kernel finishes the checksum (CHECKSUM_PARTIAL): the field holds the pseudo-header's sum, folded.
        uint8_t* l4 = ip + f.ip_len;
        put16(l4 + 16, net::inet_checksum::fold_only(pseudo(ip, f.v6, proto_tcp, total - f.ip_len)));
        vnet_hdr h;
        h.flags = vnet_needs_csum;
        h.gso_type = f.v6 ? gso_tcpv6 : gso_tcpv4;
        h.hdr_len = static_cast<uint16_t>(f.ip_len + f.l4_len);
        h.gso_size = static_cast<uint16_t>(f.seg);
        h.csum_start = static_cast<uint16_t>(f.ip_len);
        h.csum_offset = 16;
        std::memcpy(f.buf.data(), &h, sizeof h);
        c.joined += f.count;
    }
    else
        std::memset(f.buf.data(), 0, sizeof(vnet_hdr));
    m_write(f.buf.data(), f.buf.size());
    ++c.written;
}

void coalescer::add(const uint8_t* packet, size_t n)
{
    // No IP packet is longer than its 16-bit length says.
    if (n == 0 || n > 65535)
        return;
    size_t ip_len = 0;
    uint8_t proto = 0;
    bool v6 = false;
    const bool ip = ip_of(packet, n, ip_len, proto, v6);
    size_t l4_len = 0;
    if (ip && proto == proto_tcp && ip_len + 20 <= n)
        l4_len = static_cast<size_t>(packet[ip_len + 12] >> 4) * 4;
    const size_t head = ip_len + l4_len;
    const uint8_t flags = l4_len >= 20 && head <= n ? packet[ip_len + 13] : 0;
    const bool joinable = ip && proto == proto_tcp && l4_len >= 20 && head < n && (flags & tcp_ack) &&
                          !(flags & (tcp_syn | tcp_fin | tcp_rst | tcp_urg | tcp_ece | tcp_cwr)) &&
                          (v6 || ip_len == 20);
    // The flow this packet is of: its addresses and ports, which sit at the same offsets whatever the packet says.
    const auto same_flow = [&](const flow& f) {
        const uint8_t* q = f.buf.data() + sizeof(vnet_hdr);
        if (f.v6 != v6 || !ip || proto != proto_tcp || l4_len < 20)
            return false;
        return (v6 ? std::memcmp(q + 8, packet + 8, 32) == 0 : std::memcmp(q + 12, packet + 12, 8) == 0) &&
               std::memcmp(q + f.ip_len, packet + ip_len, 4) == 0;
    };
    auto it = std::find_if(m_flows.begin(), m_flows.end(), same_flow);
    if (!joinable)
    {
        // What cannot be joined goes after what its flow holds, so nothing of one flow is reordered.
        if (it != m_flows.end())
        {
            emit(*it);
            m_flows.erase(it);
        }
        single(packet, n);
        return;
    }
    const size_t payload = n - head;
    const uint32_t seq = be32(packet + ip_len + 4);
    if (it != m_flows.end())
    {
        flow& f = *it;
        const uint8_t* q = f.buf.data() + sizeof(vnet_hdr);
        // Joined only where nothing but the payload and the sequence differs: the same headers' length and options,
        // the same TTL and TOS (or traffic class and hop limit), and the segment right after the last.
        const bool fits = !f.closed && f.l4_len == l4_len && seq == f.next_seq && payload <= f.seg &&
                          f.buf.size() + payload <= sizeof(vnet_hdr) + 65535 &&
                          std::memcmp(q + f.ip_len + 20, packet + ip_len + 20, l4_len - 20) == 0 &&
                          (v6 ? std::memcmp(q, packet, 4) == 0 && q[7] == packet[7]
                              : q[1] == packet[1] && q[8] == packet[8]) &&
                          std::memcmp(q + f.ip_len + 8, packet + ip_len + 8, 4) == 0;   // the same ack
        if (fits)
        {
            f.buf.insert(f.buf.end(), packet + head, packet + n);
            f.next_seq = seq + static_cast<uint32_t>(payload);
            ++f.count;
            if (payload < f.seg || (flags & tcp_psh))
            {
                f.closed = true;
                f.buf[sizeof(vnet_hdr) + f.ip_len + 13] |= flags & tcp_psh;
            }
            return;
        }
        emit(f);
        m_flows.erase(it);
    }
    if (m_flows.size() >= flows_max)
    {
        emit(m_flows.front());
        m_flows.erase(m_flows.begin());
    }
    flow f;
    f.buf.reserve(sizeof(vnet_hdr) + 65535);
    f.buf.resize(sizeof(vnet_hdr));
    f.buf.insert(f.buf.end(), packet, packet + n);
    f.ip_len = ip_len;
    f.l4_len = l4_len;
    f.seg = payload;
    f.next_seq = seq + static_cast<uint32_t>(payload);
    f.count = 1;
    f.v6 = v6;
    f.closed = (flags & tcp_psh) != 0;
    m_flows.push_back(std::move(f));
}

void coalescer::flush()
{
    for (flow& f : m_flows)
        emit(f);
    m_flows.clear();
}

}   // namespace socketley::tun
