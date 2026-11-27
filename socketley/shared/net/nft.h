#pragma once
// nf_tables over netlink, the part a mesh node holds its interface to: one table of the inet family with one chain
// on prerouting, which takes what an interface lets in by one lookup of a concatenated interval set per address
// family, (source address . protocol . port), new connections only. Each change is one transaction that replaces
// the table whole (made if missing, deleted, made again), so the kernel never holds half of a policy. Pure: messages
// built and read, no socket; nl_channel::ask_batch sends them.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <netinet/in.h>

#include "ip_block.h"
#include "netlink_codec.h"

namespace socketley::nft
{

// Packets from `src` on protocol `proto` to ports lo..hi are let in.
struct allow
{
    ip_block src;
    uint8_t proto{0};
    uint16_t lo{0};
    uint16_t hi{65535};
};

// A static member the interface forwards to, and what it lets in: its hub holds that for it.
struct forwarded
{
    ip_block v4;
    ip_block v6;
    std::vector<allow> allowed;
};

// A range of addresses the interface carries on to, behind a router or, for the range that is everything, beyond an
// exit node, and what is let through to it.
struct routed
{
    ip_block prefix;
    std::vector<allow> allowed;
};

// The prerouting priority the chain takes: after conntrack (-200), before DNAT (-100), so it sees the address and
// port a member asked for, before Docker turns them into a container's.
inline constexpr int32_t chain_priority = -150;

// The transaction that makes `table` hold exactly the chain for `ifname`: established and related traffic let in,
// new connections only when a set holds their source, protocol and port, everything else from the interface dropped,
// every other interface left alone. `parts[ack]` is the message to ask an ACK on.
//
// A hub gives its `members` and its own addresses: what goes to a member is let through by the member's sets alone,
// and what a member sends to another node is let through to it, which holds its own rules.
//
// A router gives the ranges behind it, each with what is let through to it: a range's set is looked at for what goes
// to its addresses and nothing else is, the narrowest range first; what goes to the node itself is then asked of the
// node's own sets by its own addresses, so a source let in at the node is not thereby let through it.
std::vector<netlink::message> replace_table(std::string_view table, std::string_view ifname,
                                            const std::vector<allow>& allowed, size_t& ack,
                                            const std::vector<forwarded>& members = {}, const ip_block& self4 = {},
                                            const ip_block& self6 = {}, const std::vector<routed>& routes = {});
// The transaction that makes `table` hold one chain on postrouting that gives what came in over `ifname` and leaves by
// another interface the address of that interface (masquerade): a subnet router's, whose LAN knows no way back.
std::vector<netlink::message> replace_nat(std::string_view table, std::string_view ifname, size_t& ack);
// The transaction that makes `table` hold one chain on prerouting whose one rule looks at the connection state of what
// comes in over `ifname` and lets it on: nothing is filtered, but the kernel tracks connections once a rule asks for
// their state, which is what a node that logs its flows needs where no policy asks already.
std::vector<netlink::message> replace_tracking(std::string_view table, std::string_view ifname, size_t& ack);
// A port of the machine a peer behind a NAT that maps each destination its own way is reached through: what WireGuard
// sends from `wg_port` to `peer` leaves from `local_port`, whose mapping at that NAT is the one the peer found, and
// what the peer sends to `local_port` reaches `wg_port`.
struct pin
{
    sockaddr_in peer{};
    uint16_t local_port{0};
    uint16_t wg_port{0};
};
// The transaction that makes `table` hold, for packets marked `mark`, no connection tracking (the probes that open a
// NAT's mappings leave none behind that a pin's first packet would collide with), and each pin's two rules: source
// NAT on postrouting, a redirect on prerouting.
std::vector<netlink::message> replace_pins(std::string_view table, uint32_t mark, const std::vector<pin>& pins, size_t& ack);

// A relay's session carried by the kernel: what `a` sends to the relay's `port_a` leaves from `port_b` to `b`, and the
// other way, each from the relay's address toward the node it goes to.
struct relay_flow
{
    sockaddr_in a{};
    uint16_t port_a{0};
    in_addr local_a{};
    sockaddr_in b{};
    uint16_t port_b{0};
    in_addr local_b{};
};
// The transaction that makes `table` hold each flow's two destination NAT rules on prerouting, its two source NAT
// rules on postrouting, and a counter on the forwarding hook for each direction.
std::vector<netlink::message> replace_relays(std::string_view table, const std::vector<relay_flow>& flows, size_t& ack);
// The dump of `table`'s rules, whose counters add_counters adds up.
netlink::message dump_rules(std::string_view table);
void add_counters(const netlink::header& h, uint64_t& packets, uint64_t& bytes);

// The transaction that removes `table` where it is, and is no error where it is not.
std::vector<netlink::message> delete_table(std::string_view table, size_t& ack);

// A base chain as a dump of the kernel's chains tells it: a foreign table's chain at the input or forwarding hooks
// whose policy drops is what holds mesh traffic back however our table lets it in.
struct chain_info
{
    uint8_t family{0};
    std::string table;
    std::string name;
    bool base{false};
    uint32_t hook{0};
    int32_t priority{0};
    uint32_t policy{1};   // NF_ACCEPT
};
netlink::message dump_chains();
bool parse_chain(const netlink::header& h, chain_info& out);

}   // namespace socketley::nft
