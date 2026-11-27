#pragma once
// rtnetlink's requests and answers for what a runtime that owns an interface asks of the kernel: a WireGuard link made,
// raised, sized and deleted; its addresses; routes in a table of its own and the rules that send a range there; and
// the machine's addresses read.  Pure, as netlink_codec.h is; nl_channel.h carries them.
#include <cstdint>
#include <string>
#include <string_view>

#include "ip_block.h"
#include "netlink_codec.h"

namespace socketley::rtnl
{

struct link_info
{
    int index{0};
    std::string name;
    // IFLA_INFO_KIND, "wireguard" for ours; empty for a plain device.
    std::string kind;
    uint32_t mtu{0};
    bool up{false};
};

struct address_info
{
    int index{0};
    ip_block addr;
    uint8_t scope{0};
};

// A neighbour the kernel knows (ARP for IPv4, NDP for IPv6): its address and its link-layer address.
struct neigh_info
{
    int index{0};
    ip_block addr;
    std::string lladdr;   // 6 bytes for Ethernet and Wi-Fi; empty while it is unresolved
    uint16_t state{0};
};

// A WireGuard interface named `name` with `mtu`, refused with EEXIST when one of that name is there.
netlink::message new_wireguard(std::string_view name, uint32_t mtu);
netlink::message del_link(int index);
// The link raised and given `mtu` (0 leaves it).
netlink::message set_link(int index, bool up, uint32_t mtu);
// The link of that name, answered with one RTM_NEWLINK or ENODEV.
netlink::message get_link(std::string_view name);
// Every link of the machine.
netlink::message dump_links();
bool parse_link(const netlink::header& h, link_info& out);

// `addr` (its bits the prefix length) on the link, replacing it if it is there; IPv6 without duplicate detection.
netlink::message add_address(int index, const ip_block& addr);
netlink::message del_address(int index, const ip_block& addr);
// Every address of the machine, of one family or AF_UNSPEC for both.
netlink::message dump_addresses(uint8_t family);
bool parse_address(const netlink::header& h, address_info& out);

// The neighbour tables, for a resolver that knows a client by its MAC.
netlink::message dump_neighbours(uint8_t family);
bool parse_neighbour(const netlink::header& h, neigh_info& out);

// A route to `dst` over the link in `table`, from `src` when it has a family, replacing one that is there.
netlink::message add_route(uint32_t table, const ip_block& dst, int index, const ip_block& src);
netlink::message del_route(uint32_t table, const ip_block& dst, int index);
// What a table holds, dumped; the answer's routes name their table in RTA_TABLE.
netlink::message dump_routes(uint8_t family);
struct route_info
{
    uint32_t table{0};
    ip_block dst;
    int oif{0};
};
bool parse_route(const netlink::header& h, route_info& out);

// A rule sending what goes to `to` to `table` at `priority`; refused with EEXIST when that rule is there.
netlink::message add_rule(uint32_t table, uint32_t priority, const ip_block& to);
netlink::message del_rule(uint32_t table, uint32_t priority, const ip_block& to);
// A rule sending every packet of `family` that does not carry `mark` to `table`: what an interface that takes
// everything needs, its own encrypted packets, which carry the mark, going the way they went before.
netlink::message add_unmarked_rule(uint32_t table, uint32_t priority, uint32_t mark, uint8_t family);
netlink::message del_unmarked_rule(uint32_t table, uint32_t priority, uint32_t mark, uint8_t family);
// A rule that asks the main table first for every route in it but its default: the machine's own networks keep their
// own way beside an interface that takes everything else.
netlink::message add_main_but_default_rule(uint32_t priority, uint8_t family);
netlink::message del_main_but_default_rule(uint32_t priority, uint8_t family);

}   // namespace socketley::rtnl
