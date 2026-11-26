#include "mesh_whois.h"

#include <netinet/in.h>

#include "../persist/paths.h"

namespace socketley::net
{

namespace
{

constexpr std::string_view header = "socketley-mesh-whois 1\n";

std::string key_of(const ip_block& a)
{
    return std::string(reinterpret_cast<const char*>(a.addr), a.family == AF_INET ? 4 : 16);
}

bool block_of(const sockaddr* sa, ip_block& out)
{
    out = ip_block{};
    if (sa->sa_family == AF_INET)
    {
        out.family = AF_INET;
        out.bits = 32;
        std::memcpy(out.addr, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
        return true;
    }
    if (sa->sa_family == AF_INET6)
    {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(sa);
        // An IPv4 peer of an IPv6 socket is its IPv4 address.
        static constexpr uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (std::memcmp(&in6->sin6_addr, mapped, sizeof mapped) == 0)
        {
            out.family = AF_INET;
            out.bits = 32;
            std::memcpy(out.addr, reinterpret_cast<const uint8_t*>(&in6->sin6_addr) + 12, 4);
            return true;
        }
        out.family = AF_INET6;
        out.bits = 128;
        std::memcpy(out.addr, &in6->sin6_addr, 16);
        return true;
    }
    return false;
}

std::string text_of(const ip_block& b)
{
    char buf[INET6_ADDRSTRLEN] = {};
    ::inet_ntop(b.family, b.addr, buf, sizeof buf);
    return buf;
}

std::string word(const std::string& s)
{
    return s.empty() ? std::string("-") : s;
}

}   // namespace

std::string whois_path(std::string_view node_runtime)
{
    return (socketley_paths::resolve().state_dir / "mesh" / std::string(node_runtime) / "whois").string();
}

std::string render_whois(const whois_table& t)
{
    std::string out(header);
    for (const ip_block& r : t.ranges)
        out += "range " + text_of(r) + "/" + std::to_string(r.bits) + "\n";
    for (const auto& [k, id] : t.by_address)
    {
        ip_block a;
        a.family = k.size() == 4 ? AF_INET : AF_INET6;
        std::memcpy(a.addr, k.data(), k.size());
        out += text_of(a) + " " + word(id.name) + " " + word(id.user) + " " + word(id.tags) + (id.member ? " member" : "") + "\n";
    }
    return out;
}

bool parse_whois(std::string_view text, whois_table& out, std::string& why)
{
    if (!text.starts_with(header))
    {
        why = "not a whois file of this build";
        return false;
    }
    text.remove_prefix(header.size());
    whois_table t;
    for (size_t n = 2; !text.empty(); ++n)
    {
        const size_t nl = text.find('\n');
        if (nl == std::string_view::npos)
        {
            why = "line " + std::to_string(n) + " is cut short";
            return false;
        }
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl + 1);
        std::vector<std::string_view> w;
        while (!line.empty())
        {
            const size_t sp = line.find(' ');
            w.push_back(line.substr(0, sp));
            line.remove_prefix(sp == std::string_view::npos ? line.size() : sp + 1);
        }
        ip_block b;
        if (w.size() == 2 && w[0] == "range" && ip_block::parse(w[1], b))
        {
            t.ranges.push_back(b);
            continue;
        }
        if ((w.size() != 4 && !(w.size() == 5 && w[4] == "member")) || !ip_block::parse(w[0], b) ||
            b.bits != (b.family == AF_INET ? 32 : 128))
        {
            why = "line " + std::to_string(n) + " is no address of the network";
            return false;
        }
        const auto un = [](std::string_view x) { return x == "-" ? std::string() : std::string(x); };
        t.by_address[key_of(b)] = mesh_identity{un(w[1]), un(w[2]), un(w[3]), w.size() == 5};
    }
    out = std::move(t);
    return true;
}

bool mesh_whois::refresh(std::string& why)
{
    return m_file.refresh([](whois_table& t, std::string_view text, std::string& w) { return parse_whois(text, t, w); }, why);
}

const mesh_identity* mesh_whois::lookup(const ip_block& a) const
{
    const auto& m = m_file.value().by_address;
    const auto it = m.find(key_of(a));
    return it == m.end() ? nullptr : &it->second;
}

const mesh_identity* mesh_whois::lookup(const sockaddr* sa) const
{
    ip_block a;
    return block_of(sa, a) ? lookup(a) : nullptr;
}

bool mesh_whois::is_mesh_address(const sockaddr* sa) const
{
    for (const ip_block& r : m_file.value().ranges)
        if (r.contains(sa))
            return true;
    return false;
}

}   // namespace socketley::net
