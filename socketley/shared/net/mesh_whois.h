#pragma once
// Who a mesh address is, for a runtime of this daemon that takes connections over the mesh: a mesh node keeps
// <state>/mesh/<node>/whois, every address of its network with the node or member it is, that one's user, tags and
// network, and the network's ranges; a reader (proxy --auth mesh:, cache's TLS refusal, --bind mesh:, Lua
// socketley.mesh.whois) looks it up. The file is read again when it changes, looked at once a turn and never per
// request, and one that does not read leaves the identities before it.
//
//   socketley-mesh-whois 1
//   range <prefix>                                  the network's ranges, IPv4 and IPv6
//   <address> <name> <user|-> <tags|-> [groups=<a>,<b>] [member]     one line per address
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>

#include "ip_block.h"
#include "../persist/watched_file.h"

namespace socketley::net
{

struct mesh_identity
{
    std::string name;
    std::string user;
    std::string tags;
    bool member{false};
    // The groups its user is in as the coordination knows them, a comma between each: group:<name> of the policy or
    // the idp, and autogroup:admin.
    std::string groups;

    // Whether this identity is one `selector` names, as a policy names its sources: tag:<name>, group:<name>,
    // autogroup:admin, autogroup:member, autogroup:tagged, a user as alice@ or alice, or with none anyone.
    bool is(std::string_view selector) const;
};

struct whois_table
{
    std::vector<ip_block> ranges;
    // By the address's bytes: four for IPv4, sixteen for IPv6.
    std::unordered_map<std::string, mesh_identity> by_address;
};

// The file's text of a table, and the table of a text; false with `why` naming the line.
std::string render_whois(const whois_table& t);
bool parse_whois(std::string_view text, whois_table& out, std::string& why);
// <state>/mesh/<node>/whois.
std::string whois_path(std::string_view node_runtime);

// A node's own mesh addresses, which it keeps in <state>/mesh/<node>/addresses from its first registration on, over
// its stops and the machine's starts: what a runtime with --bind mesh:<node> binds, whether the node runs yet or not.
std::string addresses_path(std::string_view node_runtime);
std::string render_addresses(const ip_block& v4, const ip_block& v6);
// False where the node never registered, or the file does not read.
bool node_addresses(std::string_view node_runtime, ip_block& v4, ip_block& v6);

// Whether an address is in the range of a mesh node that runs on this machine now, whichever node: what is sent
// there leaves through WireGuard, encrypted and from a peer whose address is its identity. Read from the nodes' whois
// files, which each keeps while it runs, at most once a second.
bool on_running_mesh(const sockaddr* a);
// The same for `host`, an address as text; a name is none.
bool on_running_mesh(std::string_view host);
// A cache's replication target as its TLS rule is to see it: none where the leader is reached over a running mesh,
// since that leg is encrypted by the mesh, else the target as given.
std::string_view outside_mesh(std::string_view host_port);

class mesh_whois
{
public:
    explicit mesh_whois(std::string_view node_runtime) { m_file.set_path(whois_path(node_runtime)); }
    // Read again if the file changed; false with `why` once for a change that does not read.
    bool refresh(std::string& why);
    // Who `a` is; null for an address no member of the network has.
    const mesh_identity* lookup(const sockaddr* a) const;
    const mesh_identity* lookup(const ip_block& a) const;
    // Whether `a` is in the network's ranges, a member's or not.
    bool is_mesh_address(const sockaddr* a) const;
    const whois_table& table() const { return m_file.value(); }

private:
    watched<whois_table> m_file;
};

}   // namespace socketley::net
