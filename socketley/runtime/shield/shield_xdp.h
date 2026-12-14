#pragma once
// A shield's XDP program, built here with bpf_asm and loaded without clang or libbpf, and its maps: each packet's
// source looked up in the allow tries (passed), the ban tries (dropped, counted by the ban's reason), its packets a
// second counted against a bucket per source and CPU (dropped past it, counted, never banned), and a datagram to a
// trap port dropped. Everything else, and every other protocol than IPv4 and IPv6, passes.
//
// The program hangs on each interface by a bpf_link this process holds: when the shield's worker ends, the kernel
// takes the program off, so a shield that died leaves no filter on the host. Nothing is pinned.
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "../../shared/net/ip_block.h"
#include "../../shared/net/shield_link.h"

namespace socketley::shield
{

class xdp_filter
{
public:
    // 50,000 packets a second from one source on one CPU, more than one real client sends.
    static constexpr uint64_t default_rate = 50000;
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
        // native or generic, or empty when it is not attached and `why` says why.
        std::string mode;
        std::string why;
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
    // The verifier's word on a program it refused.
    const char* verifier_log() const { return m_log; }

private:
    int m_ban4{-1}, m_ban6{-1}, m_allow4{-1}, m_allow6{-1}, m_rates{-1}, m_config{-1}, m_traps{-1}, m_counts{-1};
    int m_scratch{-1};
    int m_prog{-1};
    uint64_t m_rate{default_rate};
    std::vector<uint16_t> m_udp_traps;
    std::vector<iface> m_ifaces;
    char m_log[65536]{};
};

// What `ss -ltn`/sock_diag says listens on this machine now, TCP and UDP, by port.
std::vector<uint16_t> listening_ports(bool udp);

}   // namespace socketley::shield
