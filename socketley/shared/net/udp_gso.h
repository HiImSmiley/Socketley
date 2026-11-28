#pragma once
// UDP's segmentation offloads on a socket, the kernel's GSO and GRO for datagrams: one sendmsg that the kernel cuts
// into datagrams of one size (UDP_SEGMENT), and one receive that holds several datagrams of one size (UDP_GRO), the
// size in the control message. QUIC's endpoint and the mesh's WireGuard path are their users.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

namespace socketley::net::udp_gso
{

// What a receive on `fd` holds becomes several datagrams of one size, where the kernel joins them.
inline void enable_gro(int fd)
{
    const int one = 1;
    if (::setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof one) != 0) {}
}

// The control space one segment size takes.
inline constexpr size_t segment_space = CMSG_SPACE(sizeof(uint16_t));

// `cm` made the control message that cuts a send into datagrams of `seg` bytes (the last may be shorter); the space
// it took.
inline size_t put_segment(cmsghdr* cm, uint16_t seg)
{
    cm->cmsg_level = IPPROTO_UDP;
    cm->cmsg_type = UDP_SEGMENT;
    cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    std::memcpy(CMSG_DATA(cm), &seg, sizeof seg);
    return segment_space;
}

// The size of each datagram a receive holds where `cm` is UDP_GRO's control message, else 0.
inline size_t segment_of(const cmsghdr* cm)
{
    if (cm->cmsg_level != IPPROTO_UDP || cm->cmsg_type != UDP_GRO)
        return 0;
    int g = 0;
    std::memcpy(&g, CMSG_DATA(cm), sizeof g);
    return g > 0 ? static_cast<size_t>(g) : 0;
}

// The datagrams one receive holds, each handed to `each(data, len)`: several of one size where GRO joined them (the
// last may be shorter), or the one.
template <class F>
void each_datagram(msghdr& m, uint8_t* buf, size_t n, F&& each)
{
    size_t seg = n;
    for (cmsghdr* cm = CMSG_FIRSTHDR(&m); cm; cm = CMSG_NXTHDR(&m, cm))
        if (const size_t g = segment_of(cm))
            seg = g;
    for (size_t off = 0; off < n; off += seg)
        each(buf + off, seg < n - off ? seg : n - off);
}

// Datagrams to one destination, gathered in one buffer and sent in as few sends as their sizes allow: each run of one
// size (its last datagram may be shorter) one sendmsg the kernel cuts, as GSO lets it, up to 64 datagrams or 64 KB.
class send_batch
{
public:
    static constexpr size_t max_segments = 64;
    static constexpr size_t max_bytes = 65000;

    // Room for the next datagram of at most `n` bytes; commit() with what it took, or nothing to drop it.
    uint8_t* reserve(size_t n)
    {
        m_at = m_bytes.size();
        m_bytes.resize(m_at + n);
        return m_bytes.data() + m_at;
    }
    void commit(size_t n)
    {
        m_bytes.resize(m_at + n);
        m_sizes.push_back(static_cast<uint16_t>(n));
    }
    void cancel() { m_bytes.resize(m_at); }
    bool empty() const { return m_sizes.empty(); }
    // The bytes gathered so far, and a place in them by its offset (what reserve() gave moves as they grow).
    size_t size() const { return m_bytes.size(); }
    uint8_t* at(size_t off) { return m_bytes.data() + off; }

    struct result
    {
        uint64_t sends{0}, gso{0}, failed{0};
    };
    // Everything gathered sent to `to` on `fd` and let go.
    result flush(int fd, const sockaddr_storage& to, socklen_t len)
    {
        result r;
        size_t off = 0;
        for (size_t i = 0; i < m_sizes.size();)
        {
            const uint16_t seg = m_sizes[i];
            size_t j = i, bytes = 0;
            while (j < m_sizes.size() && j - i < max_segments && bytes + m_sizes[j] <= max_bytes &&
                   (m_sizes[j] == seg || (j > i && m_sizes[j] < seg)))
            {
                bytes += m_sizes[j];
                if (m_sizes[j++] < seg)
                    break;
            }
            iovec iov{m_bytes.data() + off, bytes};
            msghdr m{};
            m.msg_name = const_cast<sockaddr_storage*>(&to);
            m.msg_namelen = len;
            m.msg_iov = &iov;
            m.msg_iovlen = 1;
            alignas(cmsghdr) char ctl[segment_space]{};
            if (j - i > 1)
            {
                m.msg_control = ctl;
                m.msg_controllen = sizeof ctl;
                m.msg_controllen = put_segment(CMSG_FIRSTHDR(&m), seg);
                ++r.gso;
            }
            if (fd < 0 || ::sendmsg(fd, &m, MSG_DONTWAIT) < 0)
                ++r.failed;
            else
                ++r.sends;
            off += bytes;
            i = j;
        }
        m_bytes.clear();
        m_sizes.clear();
        return r;
    }

private:
    std::vector<uint8_t> m_bytes;
    std::vector<uint16_t> m_sizes;
    size_t m_at{0};
};

}   // namespace socketley::net::udp_gso
