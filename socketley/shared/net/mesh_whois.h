#pragma once
// Who a mesh address is, for a runtime of this daemon that takes connections over the mesh: a mesh node keeps
// <state>/mesh/<node>/whois, every address of its network with the node or member it is, that one's user, tags and
// network, and the network's ranges; a reader (proxy --auth mesh:, cache's TLS refusal, --bind mesh:, Lua
// socketley.mesh.whois) looks it up. The file is read again when it changes, looked at once a turn and never per
// request, and one that does not read leaves the identities before it.
//
//   socketley-mesh-whois 1
//   range <prefix>                                  the network's ranges, IPv4 and IPv6
//   <address> <name> <user|-> <tags|-> [member]     one line per address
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
