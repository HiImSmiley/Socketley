#pragma once
// A node's WireGuard in this process instead of the kernel's: a TUN device with the segmentation offloads, a UDP
// socket on the WireGuard port with GSO and GRO, and WireGuard's protocol (shared/net/wireguard.h) between them, on
// the node's ring. The kernel's TCP hands over 64 KB at a time; it is cut into packets of the path's size, sealed one
// after the other and sent as one GSO send a peer, and what comes back, taken many datagrams a receive, is opened and
// joined into large segments again. Disco and STUN arrive on the same socket and go to the node, as what is not
// WireGuard; the node sends its own from this socket's port the same way.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../../shared/loop/event_loop.h"
#include "../../shared/net/tun_offload.h"
#include "../../shared/net/udp_gso.h"
#include "../../shared/net/wg_netlink.h"
#include "../../shared/net/wireguard.h"
#include "../../shared/util/parallel_batch.h"

namespace socketley::mesh
{

class user_path
{
public:
    user_path(event_loop& loop, io_handler* owner);
    ~user_path();
    user_path(const user_path&) = delete;
    user_path& operator=(const user_path&) = delete;

    // UDP on `port` (IPv4, and IPv6 where the machine has it) marked `mark`: disco and STUN have it from the start.
    bool open(uint16_t port, uint32_t mark, std::string& why);
    // The TUN `ifname`, once no other interface holds the name.
    bool open_tun(const std::string& ifname, std::string& why);
    bool has_tun() const { return m_tun >= 0; }
    bool has_udp() const { return m_udp4 >= 0; }
    // The key and the peers as the node wants them, the same description the kernel's device is given.
    void configure(const wg::wanted& w);
    // What the kernel's dump would say: each peer's last handshake, bytes in and out.
    wg::device snapshot() const;

    // A datagram from the WireGuard port that is not WireGuard (disco, STUN, a relay's bind).
    bool send_raw(const sockaddr_storage& to, std::string_view payload);
    // What arrives on the port and is not WireGuard.
    std::function<void(const sockaddr_storage& from, std::string_view payload)> foreign;
    bool has_v6() const { return m_udp6 >= 0; }

    void tick(int64_t now_ms);
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void close();
    bool drained() const { return !m_tun_req_pending && !m_udp4_pending && !m_udp6_pending; }

    struct counters
    {
        uint64_t tun_reads{0}, tun_packets{0}, tun_bad{0}, udp_reads{0}, udp_datagrams{0}, sends{0}, gso_sends{0},
            send_failed{0}, no_peer{0};
        // Nanoseconds in each stage: the TUN read with split and seal, the GSO sends, the receives with open and
        // join, the writes to the TUN; what a node's one core spends where.
        uint64_t ns_tun{0}, ns_send{0}, ns_udp{0}, ns_write{0};
    } c;
    const wireguard::device* device() const { return m_dev.get(); }
    const tun::coalescer::counters& joined() const { return m_gro.c; }

private:
    struct rx_socket
    {
        int fd{-1};
        io_request req{};
        msghdr msg{};
        iovec iov{};
        sockaddr_storage from{};
        alignas(cmsghdr) char ctl[64]{};
        std::vector<uint8_t> buf;
    };
    void arm_tun();
    void arm_udp(rx_socket& s, bool& pending);
    void from_tun(uint8_t* data, size_t n, int64_t now_ms);
    void from_udp(rx_socket& s, size_t n, int64_t now_ms);
    void flush_out();
    void send_queued();
    int socket_for(const sockaddr_storage& to) const;

    event_loop& m_loop;
    io_handler* m_owner;
    int m_tun{-1};
    int m_udp4{-1}, m_udp6{-1};
    bool m_closing{false};
    std::unique_ptr<wireguard::device> m_dev;
    noise::key m_priv{};
    io_request m_tun_req{};
    bool m_tun_req_pending{false};
    std::vector<uint8_t> m_tun_buf;
    std::vector<uint8_t> m_scratch;
    rx_socket m_rx4, m_rx6;
    bool m_udp4_pending{false}, m_udp6_pending{false};
    tun::coalescer m_gro;
    // Sealed datagrams of this turn by peer, sent together: one GSO send for each run of one size.
    struct batch
    {
        wireguard::peer* p{nullptr};
        net::udp_gso::send_batch out;
    };
    std::vector<batch> m_out;
    std::vector<wireguard::outgoing> m_send;
    // The AEAD of a burst spread over a few threads: the packets framed in order here, sealed or opened on any lane.
    std::unique_ptr<parallel_batch> m_pool;
    struct tx_job
    {
        size_t batch{0};
        size_t off{0};
        wireguard::session* s{nullptr};
        uint64_t counter{0};
        size_t padded{0};
    };
    std::vector<tx_job> m_tx;
    std::vector<wireguard::rx_job> m_rx;
    // Receives gathered before their messages are opened together, each in a buffer of its own.
    struct rx_buf
    {
        std::vector<uint8_t> buf;
        sockaddr_storage from{};
        socklen_t len{0};
    };
    std::vector<rx_buf> m_rxbufs;
    void collect(uint8_t* data, size_t n, const sockaddr_storage& from, socklen_t len, int64_t now_ms);
    void open_collected(int64_t now_ms);
    void seal_framed();
};

}   // namespace socketley::mesh
