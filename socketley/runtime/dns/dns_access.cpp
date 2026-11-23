#include "dns_access.h"

#include "../../shared/net/peer_address.h"
#include "../../shared/util/text_list.h"

namespace socketley::dns
{

bool recursion_access::admits(const sockaddr_storage& peer) const
{
    // A unix socket's peer is a process of this machine, which only this user's may reach.
    if (peer.ss_family == AF_UNIX)
        return local || lan;
    // This machine is 127.0.0.1 and ::1: the rest of 127/8 is where a tunnel hands on its visitors, strangers from
    // anywhere, and neither local nor lan says to answer them.
    if (local && is_entrance_hop(peer))
        return true;
    if (lan && !(is_loopback(peer) && !is_entrance_hop(peer)))
    {
        const address_scope s = scope_of(reinterpret_cast<const sockaddr*>(&peer));
        if (s == address_scope::host || s == address_scope::local || s == address_scope::shared)
            return true;
    }
    return ip_block::any_contains(blocks, reinterpret_cast<const sockaddr*>(&peer)) ||
           (mesh && ip_block::any_contains(mesh_blocks, reinterpret_cast<const sockaddr*>(&peer)));
}

bool parse_recursion(std::string_view text, recursion_access& out, std::string& why)
{
    out = recursion_access{};
    for (std::string_view rest = text; !rest.empty();)
    {
        const std::string_view item = trim_blanks(take_item(rest));
        if (item.empty())
            continue;
        if (item == "local")
        {
            out.local = true;
            continue;
        }
        if (item == "lan")
        {
            out.local = out.lan = true;
            continue;
        }
        if (item == "mesh")
        {
            out.mesh = true;
            continue;
        }
        ip_block b;
        if (item == "all" || item == "any" || item == "*" || !ip_block::parse(item, b))
        {
            why = "--recursion requires local, lan, or addresses and blocks such as 192.168.1.0/24, not '" +
                  std::string(item) + "'";
            return false;
        }
        // A block wider than this answers strangers: a resolver open to the internet is a weapon against others.
        if ((b.family == AF_INET && b.bits < 8) || (b.family == AF_INET6 && b.bits < 16))
        {
            why = "--recursion refuses '" + std::string(item) +
                  "': a block wider than /8 (IPv4) or /16 (IPv6) opens the resolver to the internet, and an open "
                  "resolver answers forged sources; name the networks that use it";
            return false;
        }
        out.blocks.push_back(b);
    }
    if (!out.any())
    {
        why = "--recursion requires local, lan, or addresses and blocks such as 192.168.1.0/24";
        return false;
    }
    return true;
}

}   // namespace socketley::dns
