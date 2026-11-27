#include "forward.h"

#include <algorithm>
#include <charconv>

#include "wire.h"
#include "../net/endpoint.h"
#include "../util/text_list.h"

namespace socketley::dns
{

namespace
{

// host:port, [v6]:port or a bare address, `port` when none is given; literal addresses only, since a forwarder named
// by a name would need a resolver to be found.
bool parse_address(std::string_view s, uint16_t port, server& out)
{
    std::string host(s);
    if (!s.empty() && s.front() == '[')
    {
        const size_t close = s.find(']');
        if (close == std::string_view::npos)
            return false;
        host = std::string(s.substr(1, close - 1));
        std::string_view rest = s.substr(close + 1);
        if (!rest.empty())
        {
            if (rest.front() != ':')
                return false;
            rest.remove_prefix(1);
            const auto [e, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), port);
            if (ec != std::errc{} || e != rest.data() + rest.size() || port == 0)
                return false;
        }
    }
    else if (std::count(s.begin(), s.end(), ':') == 1)
    {
        const size_t colon = s.find(':');
        host = std::string(s.substr(0, colon));
        const std::string_view p = s.substr(colon + 1);
        const auto [e, ec] = std::from_chars(p.data(), p.data() + p.size(), port);
        if (ec != std::errc{} || e != p.data() + p.size() || port == 0)
            return false;
    }
    endpoint e;
    if (!literal_endpoint(host, port, e))
        return false;
    out.addr = e.addr;
    out.len = e.len;
    return true;
}

}   // namespace

bool parse_server_address(std::string_view s, uint16_t port, server& out)
{
    return parse_address(s, port, out);
}

bool parse_forward(std::string_view text, uint16_t default_port, std::vector<forward_rule>& out, std::string& why)
{
    out.clear();
    std::string zone(1, '\0');
    for (std::string_view rest = text; !rest.empty();)
    {
        std::string_view item = trim_blanks(take_item(rest));
        if (item.empty())
            continue;
        if (const size_t eq = item.find('='); eq != std::string_view::npos)
        {
            const std::string_view z = trim_blanks(item.substr(0, eq));
            std::string w;
            const std::string zt = z.empty() || z.back() == '.' ? std::string(z) : std::string(z) + ".";
            if (z.empty() || !name_from_text(zt, {}, w))
            {
                why = "--forward: '" + std::string(z) + "' is not a zone's name";
                return false;
            }
            zone = w;
            item = trim_blanks(item.substr(eq + 1));
        }
        bool recursive = true;
        if (item.starts_with("ns://"))
        {
            recursive = false;
            item.remove_prefix(5);
        }
        server s;
        // tls://address[:port]#name, https://address[:port][/path]#name, quic://address[:port]#name and
        // h3://address[:port][/path]#name: the certificate is checked against the name, which the address cannot give.
        const bool tls = item.starts_with("tls://"), https = item.starts_with("https://");
        const bool quic = item.starts_with("quic://"), h3 = item.starts_with("h3://");
        if (tls || https || quic || h3)
        {
            const std::string_view whole = item;
            item.remove_prefix(tls ? 6 : https ? 8 : quic ? 7 : 5);
            const size_t hash = item.find('#');
            if (hash == std::string_view::npos || hash + 1 == item.size())
            {
                why = "--forward: '" + std::string(whole) + "' needs the name its certificate is for after '#', as " +
                      (tls ? "tls://9.9.9.9#dns.quad9.net" : quic ? "quic://94.140.14.14#dns.adguard-dns.com"
                       : h3 ? "h3://1.1.1.1/dns-query#cloudflare-dns.com" : "https://9.9.9.9/dns-query#dns.quad9.net");
                return false;
            }
            s.name = std::string(item.substr(hash + 1));
            item = item.substr(0, hash);
            if (https || h3)
            {
                const size_t slash = item.find('/');
                s.path = slash == std::string_view::npos ? std::string("/dns-query") : std::string(item.substr(slash));
                item = item.substr(0, slash);
            }
            s.kind = tls ? upstream_kind::tls : https ? upstream_kind::https : quic ? upstream_kind::quic : upstream_kind::h3;
        }
        else if (item.find("://") != std::string_view::npos)
        {
            why = "--forward: '" + std::string(item) +
                  "' is no target; give host[:port], ns://, tls://, https://, quic:// or h3://";
            return false;
        }
        if (!parse_address(item, tls || quic ? 853 : https || h3 ? 443 : default_port, s))
        {
            why = "--forward requires [zone=]host[:port], ns://, tls://, https://, quic:// or h3:// with an address, not '" +
                  std::string(item) + "'";
            return false;
        }
        auto it = std::find_if(out.begin(), out.end(),
                               [&](const forward_rule& f) { return f.zone == zone && f.recursive == recursive; });
        if (it == out.end())
        {
            out.push_back(forward_rule{zone, {}, recursive});
            it = out.end() - 1;
        }
        it->to.push_back(s);
    }
    if (out.empty())
    {
        why = "--forward requires [zone=]host[:port], comma-separated";
        return false;
    }
    return true;
}

}   // namespace socketley::dns
