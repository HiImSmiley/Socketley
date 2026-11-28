#pragma once
// A mesh's access rules in Tailscale's policy format (HuJSON): who may reach which device on which protocol and
// port. The coordination reads the file and gives each node what it lets in, as source prefixes, protocols and port
// ranges; the node holds its interface to them in nftables. Pure: text and devices in, allowances out.
//
//   acls           {"action": "accept", "src": [...], "dst": ["<selector>:<ports>"], "proto": "tcp"}
//   grants         {"src": [...], "dst": ["<selector>"], "ip": ["tcp:443", "udp:3478", "*"]}
//   groups         "group:<g>": ["alice@", ...]; the idp's groups name themselves where the file has none of the name
//   tagOwners      "tag:<t>": [who may give a node that tag]
//   hosts          "<name>": "<address or prefix>"
//   tests          {"src": "alice@", "accept": ["tag:nas:443"], "deny": ["tag:nas:22"]}, run before a file is taken
//   autoApprovers, ssh, nodeAttrs   read and kept for what comes later
//   socketley:join who may join at all; everyone the idp signs in where it is not said
//
// Selectors: `*`, `alice@` or an e-mail, `group:<g>`, `tag:<t>`, a host's name, an address or prefix, and
// `autogroup:member`, `autogroup:tagged`, `autogroup:admin`, `autogroup:self` (a destination: the source's own devices).
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/json/json_doc.h"
#include "../../shared/net/ip_block.h"

namespace socketley::mesh
{

// A protocol and a port range a rule lets through; protocol 0 is TCP, UDP, SCTP and ICMP, as a rule without one means.
struct port_range
{
    uint8_t proto{0};
    uint16_t lo{0};
    uint16_t hi{65535};
};

// A device as the rules see it: a node, or a static member behind its hub.
struct device
{
    uint32_t id{0};
    std::string name;
    std::string user;
    std::vector<std::string> tags;
    ip_block v4;
    ip_block v6;
};

// What the idp knows of a user that the file does not say: the groups it is in, and whether it is an admin.
struct identities
{
    std::function<bool(std::string_view user, std::string_view group)> in_group;
    std::function<bool(std::string_view user)> admin;
};

// What a device lets in: from a source prefix, on a protocol and port range.
struct allowance
{
    ip_block src;
    port_range ports;
    // For what a router carries on: the addresses behind it the rule lets its source reach; no family for a rule
    // about a device itself.
    ip_block dst{};
};

class policy
{
public:
    // The rules of `text`; false with `why`, a syntax error with its line and column, any other with its place.
    bool parse(std::string_view text, std::string& why);
    // Whether any rule is in force: without a file every device reaches every other, as Tailscale's default.
    bool in_force() const { return m_in_force; }

    // The network's own ranges: where they are set, a source of `*` lets in from them, a rule each, not from every
    // device by its addresses, so a node joining changes no device's filter.
    void set_network(const ip_block& v4, const ip_block& v6)
    {
        m_net4 = v4;
        m_net6 = v6;
    }
    // What `dst` lets in from the devices `all` and the prefixes the rules name.
    std::vector<allowance> inbound(const device& dst, const std::vector<device>& all, const identities& ids) const;
    // What a router lets through to `prefix`, a range behind it: the rules whose destination names addresses of it
    // (a CIDR, a host of the file, `*`), and for the range that is everything, an exit node's, also
    // autogroup:internet. Each allowance carries the part of the prefix its rule names.
    // `internet` reads a rule for autogroup:internet as one for the prefix too: an app connector's addresses.
    std::vector<allowance> routed(const ip_block& prefix, const std::vector<device>& all, const identities& ids,
                                  bool internet = false) const;
    // An app connector of nodeAttrs ("tailscale.com/app-connectors", Tailscale's shape): the names whose addresses
    // are reached through the nodes its selectors name.
    struct app
    {
        std::string name;
        std::vector<std::string> connectors;
        std::vector<std::string> domains;
    };
    std::vector<app> apps() const;
    // Whether `d` is one a selector of a rule's sources names.
    bool names(std::string_view selector, const device& d, const identities& ids) const { return matches(selector, d, ids); }
    // Whether `from` reaches `to` on some protocol and port.
    bool reaches(const device& from, const device& to, const std::vector<device>& all, const identities& ids) const;

    // The file's tests, each a source that must reach or not reach a destination; false with the first that fails.
    bool run_tests(const std::vector<device>& all, const identities& ids, std::string& why) const;
    // Why `src` may or may not reach `dst_port` ("tag:nas:443"), by TCP unless `proto` says: the rule, or that none does.
    std::string explain(std::string_view src, std::string_view dst_port, uint8_t proto, const std::vector<device>& all,
                        const identities& ids) const;

    // Whether `user` may join (socketley:join), and give a node `tag` (tagOwners); both always without a file.
    bool may_join(std::string_view user, const identities& ids) const;
    // The groups of the file `user` is in, each as group:<name>.
    std::vector<std::string> groups_of(std::string_view user, const identities& ids) const;
    bool may_own(std::string_view tag, std::string_view user, const identities& ids) const;
    // Whether autoApprovers.routes lets a node of `user` with `tags` have `route` in use without an admin: a prefix
    // named there that holds the route, one of whose approvers the node is (a tag it has, or its user).
    bool auto_approves(const ip_block& route, std::string_view user, std::string_view tags, const identities& ids) const;

private:
    struct target
    {
        std::string sel;
        std::vector<port_range> ports;
    };
    struct rule
    {
        std::vector<std::string> src;
        std::vector<target> dst;
        std::string where;   // "acls[2]", for an explanation
    };
    struct test
    {
        std::string src;
        uint8_t proto{6};
        std::vector<std::string> accept, deny;
        std::string where;
    };

    bool matches(std::string_view sel, const device& d, const identities& ids) const;
    bool user_in(std::string_view sel, std::string_view user, const identities& ids) const;
    // A selector that names addresses rather than devices: a host's prefix or a prefix itself.
    bool prefix_of(std::string_view sel, ip_block& out) const;
    // A test's or an explanation's side as a device: a user's, a tag's, a host's or an address's.
    device hypothetical(std::string_view sel, const std::vector<device>& all) const;
    // The rule that lets `from` reach `to` on `proto` and `port`, or null.
    const rule* allowing(const device& from, const device& to, uint8_t proto, uint16_t port, const identities& ids) const;

    bool m_in_force{false};
    std::vector<rule> m_rules;
    std::map<std::string, std::vector<std::string>> m_groups;
    std::map<std::string, std::vector<std::string>> m_tag_owners;
    std::map<std::string, ip_block> m_hosts;
    std::vector<test> m_tests;
    std::vector<std::string> m_join;
    bool m_join_said{false};
    json::jvalue m_auto_approvers, m_ssh, m_node_attrs;
    ip_block m_net4, m_net6;
};

// A protocol's number from its name (tcp, udp, sctp, icmp, ipv6-icmp) or its number; false for one that is neither.
bool proto_of(std::string_view name, uint8_t& out);
// "22", "80,443", "1000-2000", "*" as ranges of `proto`; false for anything else.
bool ports_of(std::string_view text, uint8_t proto, std::vector<port_range>& out);

}   // namespace socketley::mesh
