#pragma once
// A resolver's policy file (--policy): who its clients are, what each group of them is given, and the names it
// answers itself. A line a statement, # to the end of a line a comment:
//
//   group <name> [log=full|hash|none] [block-answer=<null|nxdomain|nodata|refused|address>]
//         [forward=<target>] [rebinding=block|allow] [aaaa=off]
//                                              forward=: the group's questions asked of that server alone, never
//                                              answered from or kept in the cache; rebinding=block: a public name
//                                              answered with a private or loopback address is not given on;
//                                              aaaa=off: AAAA questions answered empty (an IPv4-only network)
//   client <address or block> <group>          the longest block that holds a client names its group
//   client <aa:bb:cc:dd:ee:ff> <group>         a device of the LAN by its MAC (the kernel's neighbour table), which
//                                              wins over any block
//   record <name> <type> <value> [ttl=<seconds>] [clients=<group|local|lan|block>,...]
//   hosts <file>                               every line of a hosts file, a record for each name
//   allow <name> [group=<g>] [until=<unix s>]  the name and every name below it never blocked
//   deny <name> [group=<g>] [until=<unix s>]   ... always blocked
//   rewrite <name> <address or name> [group=<g>] answered with the address, or as an alias of the name
//   pause [group=<g>] [until=<unix s>]         nothing blocked for the group, or for everyone
//   device <name> <id> [group=<g>]             a client that names the id (DoT's SNI, DoH's path) is this device
//   private <name>                             the name and those below it may answer with private addresses
//   dns64-exclude <name>                       no AAAA synthesized for the name and those below it (--dns64)
//   ecs <zone>                                 names in the zone asked of their servers with the client's /24 or /56
//                                              (RFC 7871), for a client with a public address; never cached
//   trust <list>                               a list (as --blocklist names it) whose answers may redirect: its
//                                              $dnsrewrite addresses and RPZ local data are taken; any other list
//                                              only blocks and allows
//
// Of allow and deny the longest name that holds the question decides, allow when both name it; a line past its
// until= is no longer in force. A device's id is the first label of the name a DoT client asks for and the path's
// last segment of a DoH one (/dns-query/<id>), and puts it in its group whatever its address.
//
// A record's name may start with "*." for every name below it; A and AAAA records give their PTR too. A record with
// clients= is answered only to those (a view, for split horizon); a name the policy holds is answered from it alone,
// so a type it does not hold is NODATA. Clients no line names are the group "default".
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../net/ip_block.h"

namespace socketley::dns
{

enum class log_level : uint8_t
{
    full,   // the client's address
    hash,   // a keyed hash of it, a new key every day
    none,   // no line at all
};

struct policy_group
{
    std::string name;
    log_level log{log_level::full};
    std::string block_answer;   // empty for the runtime's --block-answer
    std::string forward;        // a target as --forward writes one; empty for the resolver's own way
    bool rebinding_block{false};
    bool aaaa_off{false};
};

struct policy_view
{
    bool local{false}, lan{false};
    std::vector<ip_block> blocks;
    std::vector<size_t> groups;
};

// An allow or deny line.
struct policy_rule
{
    std::string name;           // lower case wire form
    bool allow{false};
    long group{-1};             // -1 for every client
    int64_t until{0};           // unix seconds, 0 for ever
    int line{0};
};

struct policy_rewrite
{
    std::string name;           // lower case wire form, without the "*." of a wildcard
    bool wildcard{false};
    std::string target;         // wire form of the alias, empty when it is an address
    long group{-1};
    int line{0};
};

struct policy_device
{
    std::string name;
    std::string id;
    size_t group{0};
};

struct policy_record
{
    std::string owner;          // lower case wire form, without the "*." of a wildcard
    bool wildcard{false};
    uint16_t type{0};
    std::string rdata;          // wire form
    uint32_t ttl{300};
    bool has_view{false};
    policy_view view;
    int line{0};
};

class policy
{
public:
    // `text` read into this policy; false with why ("line N: ...") and this policy as it was. A `hosts` line's file
    // is read relative to `dir` unless absolute.
    bool parse(std::string_view text, const std::string& dir, std::string& why);

    // The group a client is in: the longest client block that holds it, else 0 ("default").
    size_t group_of(const sockaddr_storage& client) const;
    // The group a MAC (6 bytes) is given, or `otherwise`; whether any line names a MAC.
    size_t group_of_mac(std::string_view mac, size_t otherwise) const;
    bool has_macs() const { return !m_mac_clients.empty(); }
    // `text` as six bytes; false when it is no MAC.
    static bool mac_of(std::string_view text, std::string& out);
    const policy_group& group(size_t i) const { return m_groups[i]; }
    size_t groups() const { return m_groups.size(); }
    size_t records() const { return m_records.size(); }

    // What allow and deny say of `qname` for a client of `group` at `now_s`: the deciding line, or nullptr.
    const policy_rule* rule_for(std::string_view qname, size_t group, int64_t now_s) const;
    // Whether blocking is paused for `group` at `now_s`.
    bool paused(size_t group, int64_t now_s) const;
    // The rewrite of `qname` for `group`, or nullptr; an address rewrite is held as records and is not one of these.
    const policy_rewrite* rewrite_for(std::string_view qname, size_t group) const;
    // The device whose id is `id`, compared in constant time; nullptr for none.
    const policy_device* device(std::string_view id) const;
    size_t devices() const { return m_devices.size(); }
    const std::vector<policy_device>& device_list() const { return m_devices; }
    size_t rules() const { return m_rules.size() + m_rewrites.size() + m_pauses.size(); }
    // Whether the list `source` (a file or URL as --blocklist names it) is trusted to redirect.
    bool trusts(std::string_view source) const
    {
        for (const auto& t : m_trusted)
            if (t == source)
                return true;
        return false;
    }
    const std::vector<std::string>& trusted() const { return m_trusted; }
    // Whether `qname` (lower case wire) is, or is below, a name of a `private` line.
    bool private_ok(std::string_view qname) const { return under(m_private, qname); }
    bool dns64_excluded(std::string_view qname) const { return under(m_dns64_exclude, qname); }
    bool ecs_zone(std::string_view qname) const { return under(m_ecs, qname); }
    // Whether `qname` is one of `names` or below one.
    static bool under(const std::vector<std::string>& names, std::string_view qname);

    // The records for `qname` (lower case wire form) of `qtype` a client of `group` is given, a CNAME for any type;
    // `held` says whether the policy answers the name at all for that client, so a type it lacks is NODATA.
    void find(std::string_view qname, uint16_t qtype, size_t group, const sockaddr_storage& client,
              std::vector<const policy_record*>& out, bool& held) const;

private:
    bool add_record(std::string_view name, std::string_view type, std::string_view value, uint32_t ttl,
                    const policy_view* view, int line, std::string& why, bool with_ptr = true);
    bool view_admits(const policy_view& v, size_t group, const sockaddr_storage& client) const;

    std::vector<policy_group> m_groups{policy_group{"default", log_level::full, {}, {}, false, false}};
    std::vector<std::pair<ip_block, size_t>> m_clients;
    std::vector<std::pair<std::string, size_t>> m_mac_clients;
    std::vector<policy_record> m_records;
    std::vector<policy_rule> m_rules;
    std::vector<policy_rewrite> m_rewrites;
    std::vector<std::pair<long, int64_t>> m_pauses;   // group (-1 every one), until
    std::vector<policy_device> m_devices;
    std::vector<std::string> m_trusted;
    std::vector<std::string> m_private;   // lower case wire forms
    std::vector<std::string> m_dns64_exclude;
    std::vector<std::string> m_ecs;
};

}   // namespace socketley::dns
