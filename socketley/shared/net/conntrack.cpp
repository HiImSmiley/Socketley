#include "conntrack.h"

#include <cstring>

#include <arpa/inet.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <netinet/in.h>

namespace socketley::ct
{

namespace
{

uint64_t be64(std::string_view v)
{
    uint64_t out = 0;
    if (v.size() != 8)
        return 0;
    for (const char c : v)
        out = (out << 8) | static_cast<uint8_t>(c);
    return out;
}

uint16_t be16(std::string_view v)
{
    return v.size() == 2 ? static_cast<uint16_t>((static_cast<uint8_t>(v[0]) << 8) | static_cast<uint8_t>(v[1])) : 0;
}

// The addresses and ports of one direction's tuple.
bool tuple(std::string_view nested, flow& out)
{
    netlink::attributes as(nested);
    netlink::attribute a;
    bool src = false, dst = false;
    while (as.next(a))
    {
        if (a.type == CTA_TUPLE_IP)
        {
            netlink::attributes ips(a.value);
            netlink::attribute ip;
            while (ips.next(ip))
            {
                const bool v4 = ip.type == CTA_IP_V4_SRC || ip.type == CTA_IP_V4_DST;
                const bool v6 = ip.type == CTA_IP_V6_SRC || ip.type == CTA_IP_V6_DST;
                if ((!v4 && !v6) || ip.value.size() != (v4 ? 4u : 16u))
                    continue;
                const bool is_src = ip.type == CTA_IP_V4_SRC || ip.type == CTA_IP_V6_SRC;
                ip_block& b = is_src ? out.src : out.dst;
                b = ip_block{};
                b.family = v4 ? AF_INET : AF_INET6;
                b.bits = v4 ? 32 : 128;
                std::memcpy(b.addr, ip.value.data(), ip.value.size());
                (is_src ? src : dst) = true;
            }
            if (ips.bad())
                return false;
        }
        else if (a.type == CTA_TUPLE_PROTO)
        {
            netlink::attributes ps(a.value);
            netlink::attribute p;
            while (ps.next(p))
            {
                if (p.type == CTA_PROTO_NUM && p.value.size() == 1)
                    out.proto = static_cast<uint8_t>(p.value[0]);
                else if (p.type == CTA_PROTO_SRC_PORT)
                    out.sport = be16(p.value);
                else if (p.type == CTA_PROTO_DST_PORT)
                    out.dport = be16(p.value);
            }
            if (ps.bad())
                return false;
        }
    }
    return !as.bad() && src && dst;
}

void counters(std::string_view nested, uint64_t& packets, uint64_t& bytes)
{
    netlink::attributes as(nested);
    netlink::attribute a;
    while (as.next(a))
    {
        if (a.type == CTA_COUNTERS_PACKETS)
            packets = be64(a.value);
        else if (a.type == CTA_COUNTERS_BYTES)
            bytes = be64(a.value);
    }
}

}   // namespace

unsigned destroy_group()
{
    return NFNLGRP_CONNTRACK_DESTROY;
}

bool parse_destroy(const netlink::header& h, flow& out)
{
    out = flow{};
    if (h.type != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE) || h.payload.size() < sizeof(nfgenmsg))
        return false;
    netlink::attributes as(netlink::after_fixed(h.payload, sizeof(nfgenmsg)));
    netlink::attribute a;
    bool named = false;
    while (as.next(a))
    {
        if (a.type == CTA_TUPLE_ORIG)
            named = tuple(a.value, out);
        else if (a.type == CTA_COUNTERS_ORIG)
            counters(a.value, out.packets_out, out.bytes_out);
        else if (a.type == CTA_COUNTERS_REPLY)
            counters(a.value, out.packets_in, out.bytes_in);
    }
    return !as.bad() && named;
}

netlink::message forget_udp4(const in_addr& src, uint16_t sport, const in_addr& dst, uint16_t dport)
{
    netlink::message m(static_cast<uint16_t>((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE), NLM_F_REQUEST | NLM_F_ACK);
    nfgenmsg g{};
    g.nfgen_family = AF_INET;
    g.version = NFNETLINK_V0;
    m.fixed(g);
    const size_t tuple = m.nest_begin(CTA_TUPLE_ORIG);
    const size_t ip = m.nest_begin(CTA_TUPLE_IP);
    m.attr(CTA_IP_V4_SRC, &src, 4);
    m.attr(CTA_IP_V4_DST, &dst, 4);
    m.nest_end(ip);
    const size_t proto = m.nest_begin(CTA_TUPLE_PROTO);
    m.attr_u8(CTA_PROTO_NUM, IPPROTO_UDP);
    m.attr_u16(CTA_PROTO_SRC_PORT, htons(sport));
    m.attr_u16(CTA_PROTO_DST_PORT, htons(dport));
    m.nest_end(proto);
    m.nest_end(tuple);
    return m;
}

}   // namespace socketley::ct
