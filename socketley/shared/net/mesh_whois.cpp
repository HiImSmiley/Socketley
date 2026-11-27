#include "mesh_whois.h"

#include <netinet/in.h>

#include <chrono>
#include <filesystem>

#include "../persist/paths.h"
#include "../persist/read_file.h"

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

namespace
{

// Every running node's ranges, read again when a second has passed.
const std::vector<ip_block>& running_ranges()
{
    static thread_local std::vector<ip_block> ranges;
    static thread_local std::chrono::steady_clock::time_point read_at{};
    const auto now = std::chrono::steady_clock::now();
    if (read_at.time_since_epoch().count() != 0 && now - read_at < std::chrono::seconds(1))
        return ranges;
    read_at = now;
    ranges.clear();
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(socketley_paths::resolve().state_dir / "mesh", ec))
    {
        std::string text, why;
        whois_table t;
        if (read_file((e.path() / "whois").string(), text, {.missing_ok = true}, nullptr) && !text.empty() &&
            parse_whois(text, t, why))
            ranges.insert(ranges.end(), t.ranges.begin(), t.ranges.end());
    }
    return ranges;
}

bool in_ranges(const ip_block& a)
{
    for (const ip_block& r : running_ranges())
    {
        if (r.family != a.family)
            continue;
        bool in = true;
        for (int i = 0; i < r.bits && in; ++i)
            in = !((r.addr[i / 8] ^ a.addr[i / 8]) & (0x80 >> (i % 8)));
        if (in)
            return true;
    }
    return false;
}

}   // namespace

bool on_running_mesh(const sockaddr* a)
{
    ip_block b;
    return block_of(a, b) && in_ranges(b);
}

bool on_running_mesh(std::string_view host)
{
    if (host.size() > 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    ip_block b;
    return ip_block::parse(host, b) && b.bits == (b.family == AF_INET ? 32 : 128) && in_ranges(b);
}

std::string_view outside_mesh(std::string_view host_port)
{
    const size_t colon = host_port.rfind(':');
    return colon != std::string_view::npos && on_running_mesh(host_port.substr(0, colon)) ? std::string_view{} : host_port;
}

bool mesh_identity::is(std::string_view selector) const
{
    const auto among = [](std::string_view list, std::string_view one) {
        while (!list.empty())
        {
            const size_t comma = list.find(',');
            if (list.substr(0, comma) == one)
                return true;
            list.remove_prefix(comma == std::string_view::npos ? list.size() : comma + 1);
        }
        return false;
    };
    if (selector.empty() || selector == "*")
        return true;
    if (selector.starts_with("tag:"))
        return among(tags, selector);
    if (selector == "autogroup:tagged")
        return !tags.empty();
    // A tagged node is a server's and nobody's person: no user, no group.
    if (!tags.empty() || user.empty())
        return false;
    if (selector == "autogroup:member")
        return true;
    if (selector.starts_with("group:") || selector == "autogroup:admin")
        return among(groups, selector);
    // alice@ and alice are the user alice.
    std::string_view s = selector, u = user;
    if (!s.empty() && s.back() == '@')
        s.remove_suffix(1);
    if (!u.empty() && u.back() == '@')
        u.remove_suffix(1);
    return s == u;
}

std::string addresses_path(std::string_view node_runtime)
{
    return (socketley_paths::resolve().state_dir / "mesh" / std::string(node_runtime) / "addresses").string();
}

std::string render_addresses(const ip_block& v4, const ip_block& v6)
{
    return (v4.family ? text_of(v4) : std::string("-")) + " " + (v6.family ? text_of(v6) : std::string("-")) + "\n";
}

bool node_addresses(std::string_view node_runtime, ip_block& v4, ip_block& v6)
{
    v4 = v6 = ip_block{};
    // A runtime's name is no path: nothing with a slash or a dot-dot names a node.
    if (node_runtime.empty() || node_runtime.find('/') != std::string_view::npos || node_runtime.find("..") != std::string_view::npos)
        return false;
    std::string text;
    if (!read_file(addresses_path(node_runtime), text, {.missing_ok = true}, nullptr) || text.empty())
        return false;
    std::string_view line = text;
    line = line.substr(0, line.find('\n'));
    const size_t blank = line.find(' ');
    if (blank == std::string_view::npos)
        return false;
    const std::string_view a = line.substr(0, blank), b = line.substr(blank + 1);
    if (a != "-" && (!ip_block::parse(a, v4) || v4.family != AF_INET))
        return false;
    if (b != "-" && (!ip_block::parse(b, v6) || v6.family != AF_INET6))
        return false;
    return v4.family != 0;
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
        out += text_of(a) + " " + word(id.name) + " " + word(id.user) + " " + word(id.tags) +
               (id.groups.empty() ? std::string() : " groups=" + id.groups) + (id.member ? " member" : "") + "\n";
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
        bool shaped = w.size() >= 4 && w.size() <= 6 && ip_block::parse(w[0], b) && b.bits == (b.family == AF_INET ? 32 : 128);
        mesh_identity id;
        for (size_t i = 4; shaped && i < w.size(); ++i)
        {
            if (w[i] == "member" && i + 1 == w.size())
                id.member = true;
            else if (w[i].starts_with("groups=") && i == 4)
                id.groups = std::string(w[i].substr(7));
            else
                shaped = false;
        }
        if (!shaped)
        {
            why = "line " + std::to_string(n) + " is no address of the network";
            return false;
        }
        const auto un = [](std::string_view x) { return x == "-" ? std::string() : std::string(x); };
        id.name = un(w[1]);
        id.user = un(w[2]);
        id.tags = un(w[3]);
        t.by_address[key_of(b)] = std::move(id);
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
