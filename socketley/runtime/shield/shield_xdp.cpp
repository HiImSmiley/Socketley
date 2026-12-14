#include "shield_xdp.h"

#include <linux/bpf.h>
#include <linux/if_link.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>

#include "shield_libxdp.h"
#include "../../shared/net/bpf_asm.h"
#include "../../shared/net/netlink_codec.h"
#include "../../shared/net/rtnl.h"

namespace socketley::shield
{

namespace
{

using bpf::bpf_asm;

constexpr int32_t xdp_drop = 1;
constexpr int32_t xdp_pass = 2;
constexpr int32_t xdp_tx = 3;
// Linux 6.0's helpers, numbered here for headers older than the kernel the program meets.
constexpr int32_t fn_gen_syncookie_v4 = 204;
constexpr int32_t fn_gen_syncookie_v6 = 205;

// The keys and a fresh bucket are written to a per-CPU scratch value, never to the stack: the verifier fences every
// first store to a stack slot of a loader without CAP_PERFMON (Spectre v4), and three fences on a dropped packet's path
// cost it 139 ns at 8 cores where the same lookups unfenced cost 97 (S1).
constexpr int16_t K4 = 0;       // the IPv4 trie's key: prefix length, address
constexpr int16_t K6 = 8;       // the IPv6 trie's key: prefix length, 16 bytes of address
constexpr int16_t KR = 32;      // a source's bucket key: the IPv4 address, or the first 64 bits of the IPv6 one
constexpr int16_t VR = 40;      // a fresh bucket: when it was last filled, and its credit in nanoseconds
constexpr int16_t KC = 56;      // a counter's index
constexpr int16_t KP = 60;      // a trap port, or a SYN's destination port
constexpr int16_t VT = 64;      // the clock, read once before the rate's bucket
constexpr int16_t KF = 72;      // the family past the headers: 4 or 6
constexpr int16_t SL = 76;      // a SYN's TCP header length
constexpr uint32_t scratch_size = 80;

// The config array's one value: the nanoseconds of credit one packet costs, the most credit a bucket holds, a zero
// (the scratch array's key), the same two for the SYNs a listening port hands the kernel on one CPU (a cost of 0 hands
// it every one), and the MSS a SYN-ACK from here offers over IPv4 and IPv6.
struct config_val
{
    uint64_t cost_ns;
    uint64_t burst_ns;
    uint32_t zero;
    uint32_t pad;
    uint64_t syn_cost_ns;
    uint64_t syn_burst_ns;
    uint32_t mss4;
    uint32_t mss6;
    uint64_t lease_until_ns;   // a component of a libxdp dispatcher passes everything past it
};

// A listening port's SYN bucket on one CPU, as the rate's: when it was last filled, and its credit.
struct syn_bucket
{
    uint64_t filled_ns;
    uint64_t credit_ns;
};

struct lpm4
{
    uint32_t bits;
    uint8_t addr[4];
};
struct lpm6
{
    uint32_t bits;
    uint8_t addr[16];
};

int map_lpm(uint32_t key, uint32_t entries, const char* name)
{
    return bpf::map_create(BPF_MAP_TYPE_LPM_TRIE, key, 4, entries, name, BPF_F_NO_PREALLOC);
}

// The counter array's slot past the reasons: SYNs answered here.
constexpr uint32_t syn_counter = reasons;

// A SYN to a listening port of this daemon, past what its bucket hands the kernel on this CPU, answered here: the
// packet turned into a SYN-ACK in place whose sequence is the kernel's own cookie for it, sent back out of the
// interface it came in on.  The kernel takes the cookie at the ACK as its own when net.ipv4.tcp_syncookies is 2, which
// the shield checks; the SYN-ACK offers an MSS and no other option, as a cookie without timestamps can hold no more.
// Only an IPv4 header without options or an IPv6 one without extension headers, and no data behind the TCP header.
void syn_stage(bpf_asm& a, bool v6, int entry, int pass, int drop, int config, int counts, int syn_ports)
{
    constexpr uint8_t R0 = BPF_REG_0, R1 = BPF_REG_1, R2 = BPF_REG_2, R3 = BPF_REG_3, R4 = BPF_REG_4, R5 = BPF_REG_5,
                      R6 = BPF_REG_6, R7 = BPF_REG_7, R8 = BPF_REG_8, R9 = BPF_REG_9;
    const int16_t T = v6 ? 40 : 20;   // the TCP header, from the network header
    const int32_t syn_cost = offsetof(config_val, syn_cost_ns), syn_burst = offsetof(config_val, syn_burst_ns);
    a.bind(entry);
    a.ld_map_value(R5, config, syn_cost);
    a.lddw(R1, R5, 0);
    a.jeqi(R1, 0, pass);
    a.mov(R2, R9);
    a.addi(R2, T + 20);
    a.jgt(R2, R8, pass);
    if (v6)
    {
        a.ldb(R1, R9, 6);
        a.jnei(R1, IPPROTO_TCP, pass);
    }
    else
    {
        a.ldb(R1, R9, 0);
        a.jnei(R1, 0x45, pass);
        a.ldb(R1, R9, 9);
        a.jnei(R1, IPPROTO_TCP, pass);
        // Not a fragment: no more-fragments bit, no offset (the halfword as loaded, network order).
        a.ldh(R1, R9, 6);
        a.andi(R1, 0xff3f);
        a.jnei(R1, 0, pass);
    }
    // SYN alone of FIN, SYN, RST and ACK.
    a.ldb(R1, R9, T + 13);
    a.andi(R1, 0x17);
    a.jnei(R1, 0x02, pass);
    // The header's length, and nothing behind it: a SYN with data (Fast Open) is the kernel's.
    a.ldb(R2, R9, T + 12);
    a.rshi(R2, 4);
    a.lshi(R2, 2);
    a.stx4(R6, SL, R2);
    a.ldh(R1, R9, v6 ? 4 : 2);
    a.be16(R1);
    if (!v6)
        a.addi(R2, 20);
    a.jne(R1, R2, pass);
    // A port of this daemon's, and its bucket on this CPU.
    a.ldh(R1, R9, T + 2);
    a.be16(R1);
    a.stx4(R6, KP, R1);
    a.lookup_at(syn_ports, R6, KP);
    a.jeqi(R0, 0, pass);
    a.mov(R1, R0);
    a.lddw(R0, R6, VT);
    a.lddw(R2, R1, 0);
    a.lddw(R3, R1, 8);
    a.stx8(R1, 0, R0);
    a.sub(R0, R2);
    a.add(R3, R0);
    a.ld_map_value(R5, config, syn_burst);
    a.lddw(R4, R5, 0);
    {
        const int capped = a.label();
        a.jge(R4, R3, capped);
        a.mov(R3, R4);
        a.bind(capped);
    }
    a.ld_map_value(R5, config, syn_cost);
    a.lddw(R4, R5, 0);
    {
        const int over = a.label();
        a.jgt(R4, R3, over);
        a.sub(R3, R4);
        a.stx8(R1, 8, R3);
        a.jmp(pass);
        a.bind(over);
        a.stx8(R1, 8, R3);
    }

    // The cookie: the helper reads the whole TCP header, so its length is one of eleven constants here, each with the
    // packet's bounds proved for it.
    const int gen = a.label();
    a.ldw(R1, R6, SL);
    for (int32_t len = 20; len <= 60; len += 4)
    {
        const int next = a.label();
        a.jnei(R1, len, next);
        a.mov(R2, R9);
        a.addi(R2, T + len);
        a.jgt(R2, R8, pass);
        a.movi(R3, len);
        a.jmp(gen);
        a.bind(next);
    }
    a.jmp(pass);
    a.bind(gen);
    a.mov(R1, R9);
    a.mov(R2, R9);
    a.addi(R2, T);
    a.call(v6 ? fn_gen_syncookie_v6 : fn_gen_syncookie_v4);
    a.jslti(R0, 0, pass);

    // The TCP header turned around: ports swapped, the cookie as the sequence, the SYN's sequence + 1 acknowledged.
    a.mov(R4, R0);
    a.be32(R4);
    a.ldw(R2, R9, static_cast<size_t>(T + 4));
    a.be32(R2);
    a.addi(R2, 1);
    a.be32(R2);
    a.stx4(R9, T + 8, R2);
    a.stx4(R9, T + 4, R4);
    a.ldh(R2, R9, T);
    a.ldh(R3, R9, T + 2);
    a.stx2(R9, T, R3);
    a.stx2(R9, T + 2, R2);
    a.ldw(R2, R6, SL);
    a.lshi(R2, 2);
    a.stx1(R9, T + 12, R2);
    a.st1i(R9, T + 13, 0x12);
    a.st2i(R9, T + 14, -1);
    a.st4i(R9, T + 16, 0);
    // The options' room, as long as the SYN's: the MSS first, then no-ops; summed for the checksum as they are put.
    a.movi(R0, 0);
    a.ldw(R3, R6, SL);
    {
        const int done = a.label();
        for (int k = 0; k < 10; ++k)
        {
            const int16_t o = static_cast<int16_t>(T + 20 + 4 * k);
            a.jlti(R3, 24 + 4 * k, done);
            a.mov(R2, R9);
            a.addi(R2, o + 4);
            a.jgt(R2, R8, drop);
            if (k == 0)
            {
                a.ld_map_value(R5, config, v6 ? offsetof(config_val, mss6) : offsetof(config_val, mss4));
                a.ldw(R1, R5, 0);
                a.be16(R1);
                a.lshi(R1, 16);
                a.ori(R1, 0x0402);
                a.stx4(R9, o, R1);
            }
            else
                a.st4i(R9, o, 0x01010101);
            a.ldh(R1, R9, o);
            a.add(R0, R1);
            a.ldh(R1, R9, o + 2);
            a.add(R0, R1);
        }
        a.bind(done);
    }

    // The network header turned around.
    if (v6)
    {
        for (int16_t w = 0; w < 4; ++w)
        {
            a.ldw(R2, R9, static_cast<size_t>(8 + 4 * w));
            a.ldw(R4, R9, static_cast<size_t>(24 + 4 * w));
            a.stx4(R9, 8 + 4 * w, R4);
            a.stx4(R9, 24 + 4 * w, R2);
        }
        a.st1i(R9, 7, 64);
    }
    else
    {
        a.ldw(R2, R9, 12);
        a.ldw(R4, R9, 16);
        a.stx4(R9, 12, R4);
        a.stx4(R9, 16, R2);
        a.st1i(R9, 8, 64);
        a.st2i(R9, 10, 0);
    }

    // A one's complement sum of halfwords as loaded is the sum in network order, byte-swapped, so none is swapped.
    const auto fold = [&](uint8_t r) {
        for (int i = 0; i < 2; ++i)
        {
            a.mov(R1, r);
            a.rshi(R1, 16);
            a.andi(r, 0xffff);
            a.add(r, R1);
        }
        a.xori(r, 0xffff);
    };
    if (!v6)
    {
        a.movi(R4, 0);
        for (int16_t h = 0; h < 10; ++h)
        {
            a.ldh(R1, R9, 2 * h);
            a.add(R4, R1);
        }
        fold(R4);
        a.stx2(R9, 10, R4);
    }
    // The pseudo-header: both addresses, the protocol, the TCP length; then the header with a zero checksum.
    for (int16_t h = 0; h < (v6 ? 16 : 4); ++h)
    {
        a.ldh(R1, R9, (v6 ? 8 : 12) + 2 * h);
        a.add(R0, R1);
    }
    a.addi(R0, IPPROTO_TCP << 8);
    a.mov(R1, R3);
    a.be16(R1);
    a.add(R0, R1);
    for (int16_t h = 0; h < 10; ++h)
    {
        a.ldh(R1, R9, T + 2 * h);
        a.add(R0, R1);
    }
    fold(R0);
    a.stx2(R9, T + 16, R0);

    // The Ethernet header turned around.
    a.ldw(R2, R7, 0);
    a.ldh(R3, R7, 4);
    a.ldw(R4, R7, 6);
    a.ldh(R5, R7, 10);
    a.stx4(R7, 0, R4);
    a.stx2(R7, 4, R5);
    a.stx4(R7, 6, R2);
    a.stx2(R7, 10, R3);

    a.st4i(R6, KC, static_cast<int32_t>(syn_counter));
    a.mov(R1, R6);
    a.addi(R1, KC);
    a.bump_by(counts, R1);
    a.ret(xdp_tx);
}

// The program: r7 the packet's start, r8 its end, r9 its network header, r6 the scratch, throughout; `syn_ports` is
// -1 for a program without the SYN stage, which a kernel before 6.0 does not take.
bool build(bpf_asm& a, int ban4, int ban6, int allow4, int allow6, int rates, int config, int traps, int counts,
           int scratch, int syn_ports, bool lease = false)
{
    const int pass = a.label(), drop_rate = a.label(), l3 = a.label(), v4 = a.label(), v6 = a.label(),
              rate = a.label(), banned = a.label(), tag2 = a.label(), new_bucket = a.label(), capped = a.label(),
              v4_rate = a.label(), v6_rate = a.label(), syn = a.label(), drop = a.label();
    const int rated = syn_ports >= 0 ? syn : pass;

    // A datagram's destination port (r1, network order) in the trap array: dropped there, else on to `next`.
    const auto trap = [&](int next) {
        a.op(BPF_ALU | BPF_END | BPF_TO_BE, BPF_REG_1, 0, 0, 16);
        a.stx4(BPF_REG_6, KP, BPF_REG_1);
        a.lookup_at(traps, BPF_REG_6, KP);
        a.jeqi(BPF_REG_0, 0, next);
        a.ldw(BPF_REG_1, BPF_REG_0, 0);
        a.jeqi(BPF_REG_1, 0, next);
        a.st4i(BPF_REG_6, KC, static_cast<int32_t>(reason::udp_trap));
        a.mov(BPF_REG_1, BPF_REG_6);
        a.addi(BPF_REG_1, KC);
        a.bump_by(counts, BPF_REG_1);
        a.ret(xdp_drop);
    };

    if (lease)
    {
        // Pinned by libxdp, the program outlives a worker that dies: past the lease its shield stopped renewing, it
        // filters nothing.
        a.mov(BPF_REG_6, BPF_REG_1);
        a.call(BPF_FUNC_ktime_get_ns);
        a.ld_map_value(BPF_REG_5, config, offsetof(config_val, lease_until_ns));
        a.lddw(BPF_REG_1, BPF_REG_5, 0);
        a.jgt(BPF_REG_0, BPF_REG_1, pass);
        a.mov(BPF_REG_1, BPF_REG_6);
    }
    a.ldw(BPF_REG_7, BPF_REG_1, offsetof(xdp_md, data));
    a.ldw(BPF_REG_8, BPF_REG_1, offsetof(xdp_md, data_end));
    a.ld_map(BPF_REG_1, scratch);
    a.ld_map_value(BPF_REG_2, config, offsetof(config_val, zero));
    a.call(BPF_FUNC_map_lookup_elem);
    a.jeqi(BPF_REG_0, 0, pass);
    a.mov(BPF_REG_6, BPF_REG_0);
    a.mov(BPF_REG_2, BPF_REG_7);
    a.addi(BPF_REG_2, 14);
    a.jgt(BPF_REG_2, BPF_REG_8, pass);
    a.ldh(BPF_REG_3, BPF_REG_7, 12);
    a.mov(BPF_REG_9, BPF_REG_7);
    a.addi(BPF_REG_9, 14);
    // Two VLAN tags at most (802.1Q, 802.1ad), each its TCI and the type after it; the types as loaded, network order.
    for (int t = 0; t < 2; ++t)
    {
        const int is_tag = a.label();
        a.jeqi(BPF_REG_3, 0x0081, is_tag);
        a.jeqi(BPF_REG_3, 0xa888, is_tag);
        a.jmp(t == 0 ? l3 : tag2);
        a.bind(is_tag);
        a.mov(BPF_REG_2, BPF_REG_9);
        a.addi(BPF_REG_2, 4);
        a.jgt(BPF_REG_2, BPF_REG_8, pass);
        a.ldh(BPF_REG_3, BPF_REG_9, 2);
        a.addi(BPF_REG_9, 4);
    }
    a.bind(tag2);
    a.bind(l3);
    a.jeqi(BPF_REG_3, 0x0008, v4);
    a.jeqi(BPF_REG_3, 0xdd86, v6);
    a.jmp(pass);

    // IPv4: the source in the tries, then a datagram to a trap port, then the source's rate.
    a.bind(v4);
    a.mov(BPF_REG_2, BPF_REG_9);
    a.addi(BPF_REG_2, 20);
    a.jgt(BPF_REG_2, BPF_REG_8, pass);
    a.ldw(BPF_REG_4, BPF_REG_9, 12);
    a.st4i(BPF_REG_6, K4, 32);
    a.stx4(BPF_REG_6, K4 + 4, BPF_REG_4);
    a.lookup_at(allow4, BPF_REG_6, K4);
    a.jnei(BPF_REG_0, 0, pass);
    a.lookup_at(ban4, BPF_REG_6, K4);
    a.jnei(BPF_REG_0, 0, banned);
    a.ldb(BPF_REG_1, BPF_REG_9, 9);
    {
        const int not_udp = a.label();
        a.jnei(BPF_REG_1, 17, not_udp);
        // Only a header without options (IHL 5), so every offset into the packet is a constant: the verifier takes a
        // variable one only from a process with CAP_PERFMON, which a shield is not given.
        a.ldb(BPF_REG_1, BPF_REG_9, 0);
        a.andi(BPF_REG_1, 0x0f);
        a.jnei(BPF_REG_1, 5, not_udp);
        a.mov(BPF_REG_2, BPF_REG_9);
        a.addi(BPF_REG_2, 24);
        a.jgt(BPF_REG_2, BPF_REG_8, not_udp);
        a.ldh(BPF_REG_1, BPF_REG_9, 22);
        trap(not_udp);
        a.bind(not_udp);
    }
    a.bind(v4_rate);
    a.st4i(BPF_REG_6, KF, 4);
    a.ldw(BPF_REG_4, BPF_REG_9, 12);
    a.stx8(BPF_REG_6, KR, BPF_REG_4);   // the address and four zero bytes: a load of 32 bits clears the top
    a.jmp(rate);

    // IPv6, without walking extension headers: a datagram behind one is not seen as one.
    a.bind(v6);
    a.mov(BPF_REG_2, BPF_REG_9);
    a.addi(BPF_REG_2, 40);
    a.jgt(BPF_REG_2, BPF_REG_8, pass);
    a.st4i(BPF_REG_6, K6, 128);
    for (int w = 0; w < 4; ++w)
    {
        a.ldw(BPF_REG_4, BPF_REG_9, static_cast<size_t>(8 + 4 * w));
        a.stx4(BPF_REG_6, K6 + 4 + 4 * w, BPF_REG_4);
    }
    a.lookup_at(allow6, BPF_REG_6, K6);
    a.jnei(BPF_REG_0, 0, pass);
    a.lookup_at(ban6, BPF_REG_6, K6);
    a.jnei(BPF_REG_0, 0, banned);
    a.ldb(BPF_REG_1, BPF_REG_9, 6);
    {
        const int not_udp = a.label();
        a.jnei(BPF_REG_1, 17, not_udp);
        a.mov(BPF_REG_2, BPF_REG_9);
        a.addi(BPF_REG_2, 44);
        a.jgt(BPF_REG_2, BPF_REG_8, not_udp);
        a.ldh(BPF_REG_1, BPF_REG_9, 42);
        trap(not_udp);
        a.bind(not_udp);
    }
    a.bind(v6_rate);
    a.st4i(BPF_REG_6, KF, 6);
    a.ldw(BPF_REG_4, BPF_REG_9, 8);
    a.stx4(BPF_REG_6, KR, BPF_REG_4);
    a.ldw(BPF_REG_4, BPF_REG_9, 12);
    a.stx4(BPF_REG_6, KR + 4, BPF_REG_4);
    a.jmp(rate);

    // A source's bucket: credit in nanoseconds, filled by the time that passed up to the burst, a packet's cost taken.
    // The clock is read first and kept in the scratch, so no pointer has to outlive a call and r8 stays the end.
    a.bind(rate);
    a.call(BPF_FUNC_ktime_get_ns);
    a.stx8(BPF_REG_6, VT, BPF_REG_0);
    a.lookup_at(rates, BPF_REG_6, KR);
    a.jeqi(BPF_REG_0, 0, new_bucket);
    a.mov(BPF_REG_1, BPF_REG_0);
    a.lddw(BPF_REG_0, BPF_REG_6, VT);
    a.lddw(BPF_REG_2, BPF_REG_1, 0);    // filled at
    a.lddw(BPF_REG_3, BPF_REG_1, 8);    // credit
    a.stx8(BPF_REG_1, 0, BPF_REG_0);
    a.sub(BPF_REG_0, BPF_REG_2);
    a.add(BPF_REG_3, BPF_REG_0);
    a.ld_map_value(BPF_REG_5, config, 0);
    a.lddw(BPF_REG_4, BPF_REG_5, 8);    // burst
    a.jge(BPF_REG_4, BPF_REG_3, capped);
    a.mov(BPF_REG_3, BPF_REG_4);
    a.bind(capped);
    a.lddw(BPF_REG_4, BPF_REG_5, 0);    // cost
    {
        const int afford = a.label();
        a.jge(BPF_REG_3, BPF_REG_4, afford);
        a.stx8(BPF_REG_1, 8, BPF_REG_3);
        a.jmp(drop_rate);
        a.bind(afford);
    }
    a.sub(BPF_REG_3, BPF_REG_4);
    a.stx8(BPF_REG_1, 8, BPF_REG_3);
    a.jmp(rated);

    // The first packet of a source: its bucket starts full, less this packet.
    a.bind(new_bucket);
    a.lddw(BPF_REG_0, BPF_REG_6, VT);
    a.stx8(BPF_REG_6, VR, BPF_REG_0);
    a.ld_map_value(BPF_REG_5, config, 0);
    a.lddw(BPF_REG_3, BPF_REG_5, 8);
    a.lddw(BPF_REG_4, BPF_REG_5, 0);
    a.sub(BPF_REG_3, BPF_REG_4);
    a.stx8(BPF_REG_6, VR + 8, BPF_REG_3);
    a.update_at(rates, BPF_REG_6, KR, VR, BPF_ANY);
    a.jmp(rated);

    if (syn_ports >= 0)
    {
        const int syn4 = a.label(), syn6 = a.label();
        a.bind(syn);
        a.ldw(BPF_REG_1, BPF_REG_6, KF);
        a.jeqi(BPF_REG_1, 4, syn4);
        a.jeqi(BPF_REG_1, 6, syn6);
        a.jmp(pass);
        syn_stage(a, false, syn4, pass, drop, config, counts, syn_ports);
        syn_stage(a, true, syn6, pass, drop, config, counts, syn_ports);
    }

    a.bind(drop_rate);
    a.st4i(BPF_REG_6, KC, static_cast<int32_t>(reason::rate));
    a.mov(BPF_REG_1, BPF_REG_6);
    a.addi(BPF_REG_1, KC);
    a.bump_by(counts, BPF_REG_1);
    a.ret(xdp_drop);

    // A ban's value is its reason, the counter's index as it is: the counter array has none past the last reason.
    a.bind(banned);
    a.mov(BPF_REG_1, BPF_REG_0);
    a.bump_by(counts, BPF_REG_1);
    a.ret(xdp_drop);

    a.bind(drop);
    a.ret(xdp_drop);
    a.bind(pass);
    a.ret(xdp_pass);
    return a.finish();
}

int open_rtnl()
{
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -1;
    timeval tv{1, 0};
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) {}
    return fd;
}

// The id of the XDP program another holds on interface `name`, 0 for none.
uint32_t foreign_program(const std::string& name)
{
    const int fd = open_rtnl();
    if (fd < 0)
        return 0;
    netlink::message m = rtnl::get_link(name);
    const std::string& req = m.bytes();
    uint32_t id = 0;
    if (::send(fd, req.data(), req.size(), 0) == static_cast<ssize_t>(req.size()))
    {
        std::string buf(65536, '\0');
        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        std::string_view rest(buf.data(), n > 0 ? size_t(n) : 0);
        netlink::header h;
        bool bad = false;
        while (netlink::next_message(rest, h, bad))
        {
            if (h.type != RTM_NEWLINK)
                continue;
            netlink::attributes as(netlink::after_fixed(h.payload, sizeof(ifinfomsg)));
            netlink::attribute at;
            while (as.next(at))
                if (at.type == IFLA_XDP)
                {
                    netlink::attributes inner(at.value);
                    netlink::attribute b;
                    while (inner.next(b))
                        if (b.type == IFLA_XDP_PROG_ID)
                            b.as(id);
                }
        }
    }
    ::close(fd);
    return id;
}

// The name of program `id`, which needs rights to ask; empty when they are missing.
std::string program_name(uint32_t id)
{
    union bpf_attr a{};
    a.prog_id = id;
    const int fd = static_cast<int>(bpf::sys_bpf(BPF_PROG_GET_FD_BY_ID, &a));
    if (fd < 0)
        return {};
    bpf_prog_info info{};
    union bpf_attr q{};
    q.info.bpf_fd = static_cast<uint32_t>(fd);
    q.info.info_len = sizeof info;
    q.info.info = reinterpret_cast<uint64_t>(&info);
    std::string out;
    if (bpf::sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &q) == 0)
        out.assign(info.name, strnlen(info.name, sizeof info.name));
    ::close(fd);
    return out;
}

void put_lpm(int v4, int v6, const ip_block& p, const uint32_t* value)
{
    if (p.family == AF_INET)
    {
        lpm4 k{p.bits, {}};
        std::memcpy(k.addr, p.addr, 4);
        if (value)
            bpf::map_put(v4, &k, value, BPF_ANY);
        else
            bpf::map_erase(v4, &k);
    }
    else if (p.family == AF_INET6)
    {
        lpm6 k{p.bits, {}};
        std::memcpy(k.addr, p.addr, 16);
        if (value)
            bpf::map_put(v6, &k, value, BPF_ANY);
        else
            bpf::map_erase(v6, &k);
    }
}

}   // namespace

xdp_filter::~xdp_filter()
{
    detach_all();
    for (int fd : {m_prog, m_ban4, m_ban6, m_allow4, m_allow6, m_rates, m_config, m_traps, m_counts, m_scratch,
                   m_syn_ports})
        if (fd >= 0)
            ::close(fd);
}

bool xdp_filter::load(std::string& why)
{
    m_ban4 = map_lpm(sizeof(lpm4), max_v4, "skl_shield_b4");
    m_ban6 = map_lpm(sizeof(lpm6), max_v6, "skl_shield_b6");
    m_allow4 = map_lpm(sizeof(lpm4), 1u << 18, "skl_shield_a4");
    m_allow6 = map_lpm(sizeof(lpm6), 1u << 18, "skl_shield_a6");
    m_rates = bpf::map_create(BPF_MAP_TYPE_LRU_PERCPU_HASH, 8, 16, 65536, "skl_shield_rate");
    m_config = bpf::map_create(BPF_MAP_TYPE_ARRAY, 4, sizeof(config_val), 1, "skl_shield_cfg");
    m_traps = bpf::map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 65536, "skl_shield_trap");
    m_counts = bpf::map_create(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, syn_counter + 1, "skl_shield_cnt");
    m_scratch = bpf::map_create(BPF_MAP_TYPE_PERCPU_ARRAY, 4, scratch_size, 1, "skl_shield_tmp");
    if (m_ban4 < 0 || m_ban6 < 0 || m_allow4 < 0 || m_allow6 < 0 || m_rates < 0 || m_config < 0 || m_traps < 0 ||
        m_counts < 0 || m_scratch < 0)
    {
        why = errno == EPERM ? "no CAP_BPF to make its maps" : std::string("its maps could not be made: ") + std::strerror(errno);
        return false;
    }
    set_rate(m_rate);
    // The program with the SYN stage first, which only a kernel with the cookie helpers (6.0) takes, and which
    // declares a GPL-compatible license as those helpers ask; the one without it where it is refused.
    m_syn_ports = bpf::map_create(BPF_MAP_TYPE_PERCPU_HASH, 4, sizeof(syn_bucket), 1024, "skl_shield_syn");
    if (m_syn_ports >= 0)
    {
        bpf_asm a;
        if (build(a, m_ban4, m_ban6, m_allow4, m_allow6, m_rates, m_config, m_traps, m_counts, m_scratch,
                  m_syn_ports))
            m_prog = bpf::prog_load(a, BPF_PROG_TYPE_XDP, "skl_shield", m_log, sizeof m_log, 0, "Dual MIT/GPL");
        if (m_prog < 0)
        {
            m_syn_off = "the kernel took no SYN stage (bpf_tcp_raw_gen_syncookie_ipv4 is Linux 6.0): " +
                        refusal(errno);
            ::close(m_syn_ports);
            m_syn_ports = -1;
        }
    }
    else
        m_syn_off = std::string("its SYN map could not be made: ") + std::strerror(errno);
    if (m_prog < 0)
    {
        bpf_asm a;
        if (!build(a, m_ban4, m_ban6, m_allow4, m_allow6, m_rates, m_config, m_traps, m_counts, m_scratch, -1))
        {
            why = "the program has a jump to nowhere";
            return false;
        }
        m_prog = bpf::prog_load(a, BPF_PROG_TYPE_XDP, "skl_shield", m_log, sizeof m_log);
    }
    if (m_prog < 0)
    {
        const int e = errno;
        why = e == EPERM ? std::string("no CAP_BPF and CAP_NET_ADMIN to load the program")
                         : "the kernel refused the program: " + refusal(e);
        return false;
    }
    return true;
}

std::string xdp_filter::refusal(int e) const
{
    // The verifier's last word before its tally says what it refused, which strerror (EACCES) does not.
    std::string_view log(m_log, ::strnlen(m_log, sizeof m_log)), said;
    while (!log.empty())
    {
        while (!log.empty() && (log.back() == '\n' || log.back() == ' '))
            log.remove_suffix(1);
        const size_t nl = log.rfind('\n');
        said = log.substr(nl == std::string_view::npos ? 0 : nl + 1);
        if (!said.starts_with("processed ") && !said.starts_with("verification time"))
            break;
        log = log.substr(0, nl == std::string_view::npos ? 0 : nl);
        said = {};
    }
    return std::string(std::strerror(e)) + (said.empty() ? "" : " (" + std::string(said) + ")");
}

bool xdp_filter::attach(const std::string& name)
{
    iface f;
    f.name = name;
    f.index = static_cast<int>(::if_nametoindex(name.c_str()));
    if (f.index == 0)
    {
        f.why = "no interface " + name;
        m_ifaces.push_back(std::move(f));
        return false;
    }
    if (m_prog < 0)
    {
        f.why = "the program is not loaded";
        m_ifaces.push_back(std::move(f));
        return false;
    }
    int native_errno = 0;
    for (const uint32_t flags : {uint32_t(XDP_FLAGS_DRV_MODE), uint32_t(XDP_FLAGS_SKB_MODE)})
    {
        union bpf_attr l{};
        l.link_create.prog_fd = static_cast<uint32_t>(m_prog);
        l.link_create.target_ifindex = static_cast<uint32_t>(f.index);
        l.link_create.attach_type = BPF_XDP;
        l.link_create.flags = flags;
        f.link = static_cast<int>(bpf::sys_bpf(BPF_LINK_CREATE, &l));
        if (f.link >= 0)
        {
            f.mode = flags == XDP_FLAGS_DRV_MODE ? "native" : "generic";
            if (flags == XDP_FLAGS_SKB_MODE && native_errno)
                f.why = std::string("its driver took no native program: ") + std::strerror(native_errno);
            m_ifaces.push_back(std::move(f));
            return true;
        }
        const int e = errno;
        if (e == EBUSY || e == EEXIST)
        {
            // Another program holds the interface, which a shield does not replace; a libxdp dispatcher takes it in.
            const uint32_t id = foreign_program(name);
            const std::string pn = id ? program_name(id) : std::string();
            if (pn == libxdp::dispatcher_name)
            {
                std::string mode, w;
                if (join(f, mode, w))
                {
                    f.mode = mode + " (libxdp)";
                    m_ifaces.push_back(std::move(f));
                    return true;
                }
                f.why = "a libxdp dispatcher holds it (id " + std::to_string(id) + ") and " + w +
                        "; banned addresses are refused by the runtimes at accept";
                m_ifaces.push_back(std::move(f));
                return false;
            }
            f.why = "another XDP program holds it" + (id ? " (id " + std::to_string(id) + (pn.empty() ? "" : ", " + pn) + ")" : std::string()) +
                    "; banned addresses are refused by the runtimes at accept";
            m_ifaces.push_back(std::move(f));
            return false;
        }
        if (e == EPERM || e == EACCES)
        {
            f.why = "no CAP_NET_ADMIN to attach";
            m_ifaces.push_back(std::move(f));
            return false;
        }
        if (flags == XDP_FLAGS_DRV_MODE)
            native_errno = e;
        else
            f.why = std::string("it could not be attached: ") + std::strerror(e);
    }
    m_ifaces.push_back(std::move(f));
    return false;
}

void xdp_filter::detach_all()
{
    for (iface& f : m_ifaces)
    {
        if (f.link >= 0)
        {
            ::close(f.link);
            f.link = -1;
        }
        if (f.joined)
        {
            libxdp::leave(f.joined);
            f.joined = nullptr;
        }
        f.mode.clear();
    }
    m_ifaces.clear();
    m_lease_until_ns = 0;
}

bool xdp_filter::join(iface& f, std::string& mode, std::string& why)
{
    // The same program with a lease, renewed before it is added so it filters from its first packet.
    bpf_asm a;
    if (!build(a, m_ban4, m_ban6, m_allow4, m_allow6, m_rates, m_config, m_traps, m_counts, m_scratch, m_syn_ports,
               true))
    {
        why = "the program has a jump to nowhere";
        return false;
    }
    renew_lease(true);
    f.joined = libxdp::join(f.index, a.code(), m_syn_ports >= 0 ? "Dual MIT/GPL" : "Apache-2.0", mode, why);
    return f.joined != nullptr;
}

void xdp_filter::renew_lease(bool force)
{
    if (!force && std::none_of(m_ifaces.begin(), m_ifaces.end(), [](const iface& f) { return f.joined != nullptr; }))
        return;
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    m_lease_until_ns = uint64_t(ts.tv_sec) * 1000000000ull + uint64_t(ts.tv_nsec) + lease_ns;
    put_config();
}

void xdp_filter::put_ban(const ip_block& p, reason why)
{
    if (m_prog < 0)
        return;
    const uint32_t v = static_cast<uint32_t>(why);
    put_lpm(m_ban4, m_ban6, p, &v);
}

void xdp_filter::erase_ban(const ip_block& p)
{
    if (m_prog >= 0)
        put_lpm(m_ban4, m_ban6, p, nullptr);
}

void xdp_filter::put_allow(const ip_block& p)
{
    if (m_prog < 0)
        return;
    const uint32_t v = 1;
    put_lpm(m_allow4, m_allow6, p, &v);
}

void xdp_filter::erase_allow(const ip_block& p)
{
    if (m_prog >= 0)
        put_lpm(m_allow4, m_allow6, p, nullptr);
}

void xdp_filter::set_udp_traps(const std::vector<uint16_t>& ports)
{
    if (m_traps < 0)
        return;
    const uint32_t off = 0, on = 1;
    for (uint16_t p : m_udp_traps)
    {
        const uint32_t k = p;
        bpf::map_put(m_traps, &k, &off, BPF_ANY);
    }
    m_udp_traps = ports;
    for (uint16_t p : m_udp_traps)
    {
        const uint32_t k = p;
        bpf::map_put(m_traps, &k, &on, BPF_ANY);
    }
}

void xdp_filter::set_rate(uint64_t per_second)
{
    m_rate = std::max<uint64_t>(1, per_second);
    put_config();
}

void xdp_filter::put_config()
{
    if (m_config < 0)
        return;
    // A second's worth of packets may come at once, and of SYNs.
    const bool syn = m_syn_ports >= 0 && m_syn_cookies_valid;
    const config_val c{1000000000ull / m_rate, 1000000000ull, 0, 0, syn ? 1000000000ull / syn_to_kernel : 0,
                       1000000000ull, m_mss4, m_mss6, m_lease_until_ns};
    const uint32_t zero = 0;
    bpf::map_put(m_config, &zero, &c, BPF_ANY);
}

void xdp_filter::set_syn_ports(const std::vector<uint16_t>& ports)
{
    if (m_syn_ports < 0)
        return;
    const long cpus = std::max<long>(::sysconf(_SC_NPROCESSORS_CONF), 1);
    const std::vector<syn_bucket> fresh(static_cast<size_t>(cpus) + 64);
    for (uint16_t p : m_syn_port_list)
        if (!std::binary_search(ports.begin(), ports.end(), p))
        {
            const uint32_t k = p;
            bpf::map_erase(m_syn_ports, &k);
        }
    // A port already there keeps its buckets.
    for (uint16_t p : ports)
    {
        const uint32_t k = p;
        bpf::map_put(m_syn_ports, &k, fresh.data(), BPF_NOEXIST);
    }
    m_syn_port_list = ports;
}

void xdp_filter::set_syn_cookies_valid(bool valid, uint32_t mtu)
{
    // An interface's MTU less the IPv4 and TCP headers, and the IPv6 ones; 1500 where none is known.
    const uint32_t m = mtu >= 1280 ? mtu : 1500;
    if (valid == m_syn_cookies_valid && m - 40 == m_mss4)
        return;
    m_syn_cookies_valid = valid;
    m_mss4 = m - 40;
    m_mss6 = m - 60;
    put_config();
}

uint64_t xdp_filter::syn_cookies() const
{
    if (m_counts < 0)
        return 0;
    const long cpus = ::sysconf(_SC_NPROCESSORS_CONF);
    std::vector<uint64_t> per(static_cast<size_t>(std::max<long>(cpus, 1)) + 64);
    uint64_t n = 0;
    const uint32_t k = syn_counter;
    if (bpf::map_has(m_counts, &k, per.data()))
        for (long c = 0; c < cpus; ++c)
            n += per[static_cast<size_t>(c)];
    return n;
}

std::array<uint64_t, reasons> xdp_filter::dropped() const
{
    std::array<uint64_t, reasons> out{};
    if (m_counts < 0)
        return out;
    const long cpus = ::sysconf(_SC_NPROCESSORS_CONF);
    std::vector<uint64_t> per(static_cast<size_t>(std::max<long>(cpus, 1)) + 64);
    for (uint32_t r = 0; r < reasons; ++r)
        if (bpf::map_has(m_counts, &r, per.data()))
            for (long c = 0; c < cpus; ++c)
                out[r] += per[static_cast<size_t>(c)];
    return out;
}

std::vector<uint16_t> listening_ports(bool udp)
{
    std::vector<uint16_t> out;
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0)
        return out;
    timeval tv{1, 0};
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) {}
    for (const uint8_t family : {uint8_t(AF_INET), uint8_t(AF_INET6)})
    {
        struct
        {
            nlmsghdr h;
            inet_diag_req_v2 r;
        } req{};
        req.h.nlmsg_len = sizeof req;
        req.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
        req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.r.sdiag_family = family;
        req.r.sdiag_protocol = udp ? IPPROTO_UDP : IPPROTO_TCP;
        // TCP's listeners (state 10); UDP's bound sockets show as closed (7).
        req.r.idiag_states = udp ? (1u << 7) : (1u << 10);
        if (::send(fd, &req, sizeof req, 0) != static_cast<ssize_t>(sizeof req))
            continue;
        std::string buf(65536, '\0');
        for (bool more = true; more;)
        {
            const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
            if (n <= 0)
                break;
            std::string_view rest(buf.data(), size_t(n));
            netlink::header h;
            bool bad = false;
            while (netlink::next_message(rest, h, bad))
            {
                if (h.type == NLMSG_DONE || h.type == NLMSG_ERROR)
                {
                    more = false;
                    break;
                }
                if (h.payload.size() < sizeof(inet_diag_msg))
                    continue;
                inet_diag_msg m{};
                std::memcpy(&m, h.payload.data(), sizeof m);
                out.push_back(ntohs(m.id.idiag_sport));
            }
            if (bad)
                break;
        }
    }
    ::close(fd);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

}   // namespace socketley::shield
