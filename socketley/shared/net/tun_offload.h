#pragma once
// A TUN device with the kernel's segmentation offloads (IFF_VNET_HDR, TUNSETOFFLOAD), and the two halves a userspace
// tunnel needs around it: what the kernel hands over as one large TCP or UDP segment split into packets of the
// path's size with their checksums done, and what comes back from the far side joined into one segment again, so the
// kernel's TCP takes 64 KB at a time in both directions (what wireguard-go's tun/offload_linux.go does for tailscaled).
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::tun
{

// The header every read and write of a TUN opened with IFF_VNET_HDR carries before the packet (virtio_net_hdr).
struct vnet_hdr
{
    uint8_t flags{0};
    uint8_t gso_type{0};
    uint16_t hdr_len{0};
    uint16_t gso_size{0};
    uint16_t csum_start{0};
    uint16_t csum_offset{0};
};
static_assert(sizeof(vnet_hdr) == 10);

inline constexpr uint8_t vnet_needs_csum = 1;
inline constexpr uint8_t gso_none = 0, gso_tcpv4 = 1, gso_udp = 3, gso_tcpv6 = 4, gso_udp_l4 = 5;
// The largest packet a TUN read gives with the offloads on: a TCP segment of 64 KB and its headers.
inline constexpr size_t max_segment = 65535 + sizeof(vnet_hdr);

// /dev/net/tun opened as `name` (IFF_TUN, IFF_NO_PI, IFF_VNET_HDR, non-blocking), the offloads asked for: TSO4/TSO6
// and, where the kernel has them, USO4/USO6. -1 with `why` when it cannot be.
int open(const std::string& name, bool& udp_offload, std::string& why);

// One read of the TUN (its vnet_hdr first) as the packets it stands for: each with its checksums done, handed to
// `packet` in place (valid until the next call). False for a read that is no packet this splits (no IP, a GSO type
// it does not know, headers past the read).
bool split(uint8_t* read, size_t n, std::vector<uint8_t>& scratch,
           const std::function<void(const uint8_t* packet, size_t len)>& packet);

// The packets that came from the far side during one batch, written to the TUN: consecutive TCP segments of one
// flow joined into one segment (a vnet_hdr that says TCPV4/TCPV6 and the size), every other packet as it came.
class coalescer
{
public:
    // `write` gets each buffer to write to the TUN, its vnet_hdr first.
    explicit coalescer(std::function<void(const uint8_t* buf, size_t len)> write) : m_write(std::move(write)) {}
    void add(const uint8_t* packet, size_t n);
    // Everything held written; called at the end of each batch.
    void flush();

    struct counters
    {
        uint64_t joined{0}, written{0}, single{0};
    } c;

private:
    struct flow
    {
        std::vector<uint8_t> buf;   // vnet_hdr, headers and the payload joined so far
        size_t ip_len{0}, l4_len{0}, seg{0};
        uint32_t next_seq{0};
        uint32_t count{0};
        bool v6{false};
        bool closed{false};   // the last segment was shorter, or carried PSH: nothing more joins
    };
    void emit(flow& f);
    void single(const uint8_t* packet, size_t n);
    std::function<void(const uint8_t*, size_t)> m_write;
    std::vector<flow> m_flows;
};

}   // namespace socketley::tun
