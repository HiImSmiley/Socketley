#pragma once
// What --smb says, read in one place for the flag's check, the runtime's start and its listen addresses: a list
// split at commas of at most one TCP place -- a port, an IPv4 address or a bracketed IPv6 one and a port, or
// mesh:<node>:<port> for the two addresses a mesh node of this machine has in its network --,
// `quic` for SMB on the runtime's QUIC endpoint (its -p over UDP, with --tls), and `seal` for every session sealed.
// One of a place or quic is there; nothing is named twice.
#include <arpa/inet.h>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::storage::smb
{

struct smb_flag
{
    uint16_t    port{0};
    // The address without its brackets, empty for every one of --bind's.
    std::string host;
    // mesh:<node>: the mesh node whose addresses the port is bound on (shared/net/mesh_whois node_addresses).
    std::string mesh;
    bool        quic{false};
    bool        seal{false};
};

inline bool parse_smb_flag(std::string_view whole, smb_flag& out)
{
    out = {};
    bool place = false;
    for (size_t at = 0; at <= whole.size();)
    {
        const size_t comma = std::min(whole.find(',', at), whole.size());
        const std::string_view v = whole.substr(at, comma - at);
        at = comma + 1;
        if (v == "seal" || v == "quic")
        {
            bool& b = v == "seal" ? out.seal : out.quic;
            if (b)
                return false;
            b = true;
            continue;
        }
        if (place || v.empty())
            return false;
        place = true;
        const size_t colon = v.rfind(':');
        const std::string_view p = colon == std::string_view::npos ? v : v.substr(colon + 1);
        uint32_t n = 0;
        const auto r = std::from_chars(p.data(), p.data() + p.size(), n);
        if (p.empty() || r.ec != std::errc() || r.ptr != p.data() + p.size() || n < 1 || n > 65535)
            return false;
        out.port = static_cast<uint16_t>(n);
        if (colon == std::string_view::npos)
            continue;
        std::string_view host = v.substr(0, colon);
        // A mesh node's name, as --bind mesh:<node> takes it: a runtime's name of this machine.
        if (host.starts_with("mesh:"))
        {
            const std::string_view node = host.substr(5);
            if (node.empty() || node.find("..") != std::string_view::npos ||
                node.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") !=
                    std::string_view::npos)
                return false;
            out.mesh = std::string(node);
            continue;
        }
        in_addr a{};
        in6_addr a6{};
        if (host.size() > 2 && host.front() == '[' && host.back() == ']')
        {
            host = host.substr(1, host.size() - 2);
            if (::inet_pton(AF_INET6, std::string(host).c_str(), &a6) != 1)
                return false;
        }
        else if (::inet_pton(AF_INET, std::string(host).c_str(), &a) != 1)
            return false;
        out.host = std::string(host);
    }
    return place || out.quic;
}

// What --nfs says: one TCP place as --smb's, and nothing else (no QUIC, no sealing: NFS's own is TLS, P2).
inline bool parse_nfs_flag(std::string_view whole, smb_flag& out)
{
    return parse_smb_flag(whole, out) && !out.quic && !out.seal && out.mesh.empty() && out.port != 0;
}

}   // namespace socketley::storage::smb
