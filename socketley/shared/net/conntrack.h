#pragma once
// The kernel's connection tracking as it tells of a connection that ended (ctnetlink's destroy event): who it was
// between, on which protocol and port, and, where the kernel counts them (nf_conntrack_acct), the bytes each way.
// Pure: a netlink message read, no socket; nl_channel subscribes to the group and hands the messages over.
#include <cstdint>

#include "ip_block.h"
#include "netlink_codec.h"

namespace socketley::ct
{

// The multicast group of NETLINK_NETFILTER that carries the events of connections that ended.
unsigned destroy_group();

struct flow
{
    // As the side that began it sent: from `src` to `dst`.
    ip_block src;
    ip_block dst;
    uint8_t proto{0};
    uint16_t sport{0};
    uint16_t dport{0};
    // What the beginner sent and what came back; zero where the kernel does not count.
    uint64_t bytes_out{0};
    uint64_t bytes_in{0};
    uint64_t packets_out{0};
    uint64_t packets_in{0};
};

// The connection a destroy event names; false for any other message, or one that names no two addresses.
bool parse_destroy(const netlink::header& h, flow& out);

// The request that makes the kernel forget the IPv4 UDP connection from `src`:`sport` to `dst`:`dport`, as that side
// began it, so the next packet of it is a new one that NAT rules see; asking for an ACK, which says ENOENT where the
// kernel holds none.
netlink::message forget_udp4(const in_addr& src, uint16_t sport, const in_addr& dst, uint16_t dport);

}   // namespace socketley::ct
