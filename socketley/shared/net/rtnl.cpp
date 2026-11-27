#include "rtnl.h"

#include <net/if.h>

#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

namespace socketley::rtnl
{

namespace
{

constexpr uint16_t ask = NLM_F_REQUEST | NLM_F_ACK;

size_t addr_bytes(const ip_block& b)
{
    return b.family == AF_INET ? 4 : 16;
}

bool take_addr(const netlink::attribute& a, uint8_t family, ip_block& out, uint8_t bits)
{
    const size_t n = family == AF_INET ? 4 : 16;
    if (a.value.size() != n)
        return false;
    out = ip_block{};
    out.family = family;
    std::memcpy(out.addr, a.value.data(), n);
    out.bits = bits;
    return true;
}

}   // namespace

netlink::message new_wireguard(std::string_view name, uint32_t mtu)
{
    netlink::message m(RTM_NEWLINK, ask | NLM_F_CREATE | NLM_F_EXCL);
    ifinfomsg i{};
    i.ifi_family = AF_UNSPEC;
    m.fixed(i);
    m.attr_str(IFLA_IFNAME, name);
    if (mtu)
        m.attr_u32(IFLA_MTU, mtu);
    const size_t info = m.nest_begin(IFLA_LINKINFO);
    m.attr_str(IFLA_INFO_KIND, "wireguard");
    m.nest_end(info);
    return m;
}

netlink::message del_link(int index)
{
    netlink::message m(RTM_DELLINK, ask);
    ifinfomsg i{};
    i.ifi_family = AF_UNSPEC;
    i.ifi_index = index;
    m.fixed(i);
    return m;
}

netlink::message set_link(int index, bool up, uint32_t mtu)
{
    netlink::message m(RTM_NEWLINK, ask);
    ifinfomsg i{};
    i.ifi_family = AF_UNSPEC;
    i.ifi_index = index;
    i.ifi_flags = up ? static_cast<unsigned>(IFF_UP) : 0u;
    i.ifi_change = IFF_UP;
    m.fixed(i);
    if (mtu)
        m.attr_u32(IFLA_MTU, mtu);
    return m;
}

netlink::message get_link(std::string_view name)
{
    netlink::message m(RTM_GETLINK, NLM_F_REQUEST);
    ifinfomsg i{};
    i.ifi_family = AF_UNSPEC;
    m.fixed(i);
    m.attr_str(IFLA_IFNAME, name);
    m.attr_u32(IFLA_EXT_MASK, RTEXT_FILTER_SKIP_STATS);
    return m;
}

netlink::message dump_links()
{
    netlink::message m(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP);
    ifinfomsg i{};
    i.ifi_family = AF_UNSPEC;
    m.fixed(i);
    m.attr_u32(IFLA_EXT_MASK, RTEXT_FILTER_SKIP_STATS);
    return m;
}

bool parse_link(const netlink::header& h, link_info& out)
{
    if (h.type != RTM_NEWLINK || h.payload.size() < sizeof(ifinfomsg))
        return false;
    ifinfomsg i{};
    std::memcpy(&i, h.payload.data(), sizeof i);
    out = link_info{};
    out.index = i.ifi_index;
    out.up = (i.ifi_flags & IFF_UP) != 0;
    netlink::attributes as(netlink::after_fixed(h.payload, sizeof i));
    netlink::attribute a;
    while (as.next(a))
    {
        if (a.type == IFLA_IFNAME)
            out.name = std::string(a.text());
        else if (a.type == IFLA_MTU)
            a.as(out.mtu);
        else if (a.type == IFLA_LINKINFO)
        {
            netlink::attributes inner(a.value);
            netlink::attribute b;
            while (inner.next(b))
                if (b.type == IFLA_INFO_KIND)
                    out.kind = std::string(b.text());
        }
    }
    return !as.bad();
}

namespace
{

netlink::message address_message(uint16_t type, uint16_t flags, int index, const ip_block& addr)
{
    netlink::message m(type, flags);
    ifaddrmsg i{};
    i.ifa_family = addr.family;
    i.ifa_prefixlen = addr.bits;
    i.ifa_scope = RT_SCOPE_UNIVERSE;
    i.ifa_index = static_cast<uint32_t>(index);
    m.fixed(i);
    m.attr(IFA_LOCAL, addr.addr, addr_bytes(addr));
    m.attr(IFA_ADDRESS, addr.addr, addr_bytes(addr));
    if (addr.family == AF_INET6)
        m.attr_u32(IFA_FLAGS, IFA_F_NODAD);
    return m;
}

}   // namespace

netlink::message add_address(int index, const ip_block& addr)
{
    return address_message(RTM_NEWADDR, ask | NLM_F_CREATE | NLM_F_REPLACE, index, addr);
}

netlink::message del_address(int index, const ip_block& addr)
{
    return address_message(RTM_DELADDR, ask, index, addr);
}

netlink::message dump_addresses(uint8_t family)
{
    netlink::message m(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP);
    ifaddrmsg i{};
    i.ifa_family = family;
    m.fixed(i);
    return m;
}

netlink::message dump_neighbours(uint8_t family)
{
    netlink::message m(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP);
    ndmsg n{};
    n.ndm_family = family;
    m.fixed(n);
    return m;
}

bool parse_neighbour(const netlink::header& h, neigh_info& out)
{
    if (h.type != RTM_NEWNEIGH || h.payload.size() < sizeof(ndmsg))
        return false;
    ndmsg n{};
    std::memcpy(&n, h.payload.data(), sizeof n);
    if (n.ndm_family != AF_INET && n.ndm_family != AF_INET6)
        return false;
    out = neigh_info{};
    out.index = n.ndm_ifindex;
    out.state = n.ndm_state;
    netlink::attributes as(netlink::after_fixed(h.payload, sizeof n));
    netlink::attribute a;
    bool have = false;
    while (as.next(a))
    {
        if (a.type == NDA_DST)
            have = take_addr(a, n.ndm_family, out.addr, n.ndm_family == AF_INET ? 32 : 128) || have;
        else if (a.type == NDA_LLADDR)
            out.lladdr.assign(a.value);
    }
    return have && !as.bad();
}

bool parse_address(const netlink::header& h, address_info& out)
{
    if (h.type != RTM_NEWADDR || h.payload.size() < sizeof(ifaddrmsg))
        return false;
    ifaddrmsg i{};
    std::memcpy(&i, h.payload.data(), sizeof i);
    if (i.ifa_family != AF_INET && i.ifa_family != AF_INET6)
        return false;
    out = address_info{};
    out.index = static_cast<int>(i.ifa_index);
    out.scope = i.ifa_scope;
    netlink::attributes as(netlink::after_fixed(h.payload, sizeof i));
    netlink::attribute a;
    bool have = false;
    // IFA_LOCAL is the interface's own address on a point-to-point link, where IFA_ADDRESS is the far end's.
    while (as.next(a))
        if (a.type == IFA_LOCAL || (a.type == IFA_ADDRESS && !have))
            have = take_addr(a, i.ifa_family, out.addr, i.ifa_prefixlen) || have;
    return have && !as.bad();
}

namespace
{

netlink::message route_message(uint16_t type, uint16_t flags, uint32_t table, const ip_block& dst, int index)
{
    netlink::message m(type, flags);
    rtmsg r{};
    r.rtm_family = dst.family;
    r.rtm_dst_len = dst.bits;
    r.rtm_table = table < 256 ? static_cast<uint8_t>(table) : static_cast<uint8_t>(RT_TABLE_UNSPEC);
    r.rtm_protocol = RTPROT_STATIC;
    r.rtm_scope = RT_SCOPE_LINK;
    r.rtm_type = RTN_UNICAST;
    m.fixed(r);
    m.attr(RTA_DST, dst.addr, addr_bytes(dst));
    m.attr_u32(RTA_OIF, static_cast<uint32_t>(index));
    m.attr_u32(RTA_TABLE, table);
    return m;
}

}   // namespace

netlink::message add_route(uint32_t table, const ip_block& dst, int index, const ip_block& src)
{
    netlink::message m = route_message(RTM_NEWROUTE, ask | NLM_F_CREATE | NLM_F_REPLACE, table, dst, index);
    if (src.family == dst.family)
        m.attr(RTA_PREFSRC, src.addr, addr_bytes(src));
    return m;
}

netlink::message del_route(uint32_t table, const ip_block& dst, int index)
{
    return route_message(RTM_DELROUTE, ask, table, dst, index);
}

netlink::message dump_routes(uint8_t family)
{
    netlink::message m(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP);
    rtmsg r{};
    r.rtm_family = family;
    m.fixed(r);
    return m;
}

bool parse_route(const netlink::header& h, route_info& out)
{
    if (h.type != RTM_NEWROUTE || h.payload.size() < sizeof(rtmsg))
        return false;
    rtmsg r{};
    std::memcpy(&r, h.payload.data(), sizeof r);
    if (r.rtm_family != AF_INET && r.rtm_family != AF_INET6)
        return false;
    out = route_info{};
    out.table = r.rtm_table;
    out.dst.family = r.rtm_family;
    out.dst.bits = r.rtm_dst_len;
    netlink::attributes as(netlink::after_fixed(h.payload, sizeof r));
    netlink::attribute a;
    while (as.next(a))
    {
        if (a.type == RTA_TABLE)
            a.as(out.table);
        else if (a.type == RTA_DST)
            take_addr(a, r.rtm_family, out.dst, r.rtm_dst_len);
        else if (a.type == RTA_OIF)
        {
            uint32_t oif = 0;
            if (a.as(oif))
                out.oif = static_cast<int>(oif);
        }
    }
    return !as.bad();
}

namespace
{

netlink::message rule_message(uint16_t type, uint16_t flags, uint32_t table, uint32_t priority, const ip_block& to)
{
    netlink::message m(type, flags);
    fib_rule_hdr r{};
    r.family = to.family;
    r.dst_len = to.bits;
    r.table = table < 256 ? static_cast<uint8_t>(table) : static_cast<uint8_t>(RT_TABLE_UNSPEC);
    r.action = FR_ACT_TO_TBL;
    m.fixed(r);
    m.attr(FRA_DST, to.addr, addr_bytes(to));
    m.attr_u32(FRA_TABLE, table);
    m.attr_u32(FRA_PRIORITY, priority);
    return m;
}

netlink::message unmarked_rule(uint16_t type, uint16_t flags, uint32_t table, uint32_t priority, uint32_t mark,
                               uint8_t family)
{
    netlink::message m(type, flags);
    fib_rule_hdr r{};
    r.family = family;
    r.table = table < 256 ? static_cast<uint8_t>(table) : static_cast<uint8_t>(RT_TABLE_UNSPEC);
    r.action = FR_ACT_TO_TBL;
    r.flags = FIB_RULE_INVERT;
    m.fixed(r);
    m.attr_u32(FRA_FWMARK, mark);
    m.attr_u32(FRA_TABLE, table);
    m.attr_u32(FRA_PRIORITY, priority);
    return m;
}

}   // namespace

namespace
{

netlink::message main_but_default(uint16_t type, uint16_t flags, uint32_t priority, uint8_t family)
{
    netlink::message m(type, flags);
    fib_rule_hdr r{};
    r.family = family;
    r.table = RT_TABLE_MAIN;
    r.action = FR_ACT_TO_TBL;
    m.fixed(r);
    m.attr_u32(FRA_SUPPRESS_PREFIXLEN, 0);
    m.attr_u32(FRA_TABLE, RT_TABLE_MAIN);
    m.attr_u32(FRA_PRIORITY, priority);
    return m;
}

}   // namespace

netlink::message add_main_but_default_rule(uint32_t priority, uint8_t family)
{
    return main_but_default(RTM_NEWRULE, ask | NLM_F_CREATE | NLM_F_EXCL, priority, family);
}

netlink::message del_main_but_default_rule(uint32_t priority, uint8_t family)
{
    return main_but_default(RTM_DELRULE, ask, priority, family);
}

netlink::message add_unmarked_rule(uint32_t table, uint32_t priority, uint32_t mark, uint8_t family)
{
    return unmarked_rule(RTM_NEWRULE, ask | NLM_F_CREATE | NLM_F_EXCL, table, priority, mark, family);
}

netlink::message del_unmarked_rule(uint32_t table, uint32_t priority, uint32_t mark, uint8_t family)
{
    return unmarked_rule(RTM_DELRULE, ask, table, priority, mark, family);
}

netlink::message add_rule(uint32_t table, uint32_t priority, const ip_block& to)
{
    return rule_message(RTM_NEWRULE, ask | NLM_F_CREATE | NLM_F_EXCL, table, priority, to);
}

netlink::message del_rule(uint32_t table, uint32_t priority, const ip_block& to)
{
    return rule_message(RTM_DELRULE, ask, table, priority, to);
}

}   // namespace socketley::rtnl
