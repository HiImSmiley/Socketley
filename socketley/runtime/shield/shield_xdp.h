#pragma once
// A shield's XDP program, built here with bpf_asm and loaded without clang or libbpf, and its maps: each packet's
// source looked up in the allow tries (passed), the ban tries (dropped, counted by the ban's reason), its packets a
// second counted against a bucket per source and CPU (dropped past it, counted, never banned), and a datagram to a
// trap port dropped. On Linux 6.0 and later a SYN to a port of this daemon's runtimes past what its bucket hands the
// kernel is answered here with the kernel's own cookie. Everything else, and every other protocol than IPv4 and IPv6,
// passes.
//
// The program hangs on each interface by a bpf_link this process holds: when the shield's worker ends, the kernel
// takes the program off, so a shield that died leaves no filter on the host. Nothing is pinned.
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "../../shared/net/ip_block.h"
#include "../../shared/net/shield_link.h"

namespace socketley::shield::libxdp
{
struct component;
}

namespace socketley::shield
{

class xdp_filter
{
public:
    // 50,000 packets a second from one source on one CPU, more than one real client sends.
    static constexpr uint64_t default_rate = 50000;
    // SYNs a second one listening port hands the kernel on one CPU, which answers them with every option; the rest
    // are answered here, with an MSS alone.
    static constexpr uint64_t syn_to_kernel = 10000;
    static constexpr uint32_t max_v4 = 2u << 20;
    static constexpr uint32_t max_v6 = 1u << 20;

    xdp_filter() = default;
    ~xdp_filter();
    xdp_filter(const xdp_filter&) = delete;
    xdp_filter& operator=(const xdp_filter&) = delete;

    // The maps made and the program loaded; false with `why` (no CAP_BPF, a kernel without what it uses).
    bool load(std::string& why);
    bool loaded() const { return m_prog >= 0; }

    struct iface
    {
        std::string name;
        int index{0};
        int link{-1};
        // native or generic, with " (libxdp)" as a component of a dispatcher, or empty when it is not attached and
        // `why` says why.
        std::string mode;
        std::string why;
        libxdp::component* joined{nullptr};
    };
    // Attached to the interface by a bpf_link: natively in its driver, or else generically; false with the reason in
    // the iface (another program on it, no rights, no such interface).
    bool attach(const std::string& name);
    const std::vector<iface>& interfaces() const { return m_ifaces; }
    void detach_all();

    void put_ban(const ip_block& p, reason why);
    void erase_ban(const ip_block& p);
    void put_allow(const ip_block& p);
    void erase_allow(const ip_block& p);
    // The ports whose datagrams are dropped.
    void set_udp_traps(const std::vector<uint16_t>& ports);
    // Packets a second from one source on one CPU.
    void set_rate(uint64_t per_second);
    uint64_t rate() const { return m_rate; }

    // The packets dropped, by reason, every CPU's added.
    std::array<uint64_t, reasons> dropped() const;

    // Whether the program has the SYN stage, and why not.
    bool has_syn_stage() const { return m_syn_ports >= 0; }
    const std::string& syn_off() const { return m_syn_off; }
    // The TCP ports this daemon's runtimes listen on, sorted, whose SYNs the stage may answer.
    void set_syn_ports(const std::vector<uint16_t>& ports);
    // Whether the kernel takes a cookie it did not send (net.ipv4.tcp_syncookies 2), without which the stage answers
    // nothing, and the interfaces' MTU, which the SYN-ACK's MSS is made from.
    void set_syn_cookies_valid(bool valid, uint32_t mtu);
    bool syn_cookies_valid() const { return m_syn_cookies_valid; }
    // SYNs answered by the stage, every CPU's added.
    uint64_t syn_cookies() const;
    // A component of a libxdp dispatcher filters for as long as its lease, which the shield renews each second.
    static constexpr uint64_t lease_ns = 5000000000ull;
    void renew_lease(bool force = false);
    // The verifier's word on a program it refused.
    const char* verifier_log() const { return m_log; }

private:
    int m_ban4{-1}, m_ban6{-1}, m_allow4{-1}, m_allow6{-1}, m_rates{-1}, m_config{-1}, m_traps{-1}, m_counts{-1};
    int m_scratch{-1};
    int m_syn_ports{-1};
    int m_prog{-1};
    uint64_t m_rate{default_rate};
    std::string m_syn_off;
    std::vector<uint16_t> m_syn_port_list;
    bool m_syn_cookies_valid{false};
    uint32_t m_mss4{1460}, m_mss6{1440};

    uint64_t m_lease_until_ns{0};

    void put_config();
    std::string refusal(int e) const;
    bool join(iface& f, std::string& mode, std::string& why);
    std::vector<uint16_t> m_udp_traps;
    std::vector<iface> m_ifaces;
    char m_log[65536]{};
};

// What `ss -ltn`/sock_diag says listens on this machine now, TCP and UDP, by port.
std::vector<uint16_t> listening_ports(bool udp);

}   // namespace socketley::shield
