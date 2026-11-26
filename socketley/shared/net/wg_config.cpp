#include "wg_config.h"

#include <charconv>

#include <arpa/inet.h>

#include "../util/ascii.h"
#include "../util/base64.h"

namespace socketley::wg
{

namespace
{

std::string block_text(const ip_block& b)
{
    char buf[INET6_ADDRSTRLEN];
    if (!::inet_ntop(b.family, b.addr, buf, sizeof buf))
        return {};
    return std::string(buf) + "/" + std::to_string(b.bits);
}

std::string join(const std::vector<ip_block>& bs)
{
    std::string out;
    for (const ip_block& b : bs)
        out += (out.empty() ? "" : ", ") + block_text(b);
    return out;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

bool number(std::string_view s, uint32_t max, uint32_t& out)
{
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return !s.empty() && ec == std::errc{} && end == s.data() + s.size() && out <= max;
}

std::string lowered(std::string_view s)
{
    std::string out(s);
    ascii::lower_in_place(out);
    return out;
}

bool name_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

bool dns_name(std::string_view s)
{
    if (s.empty() || s.size() > 253)
        return false;
    for (const char c : s)
        if (!name_char(c))
            return false;
    return s.front() != '.' && s.front() != '-';
}

}   // namespace

bool is_key(std::string_view b64)
{
    std::string raw;
    return b64.size() == 44 && base64::decode(b64, raw) && raw.size() == 32;
}

bool is_endpoint(std::string_view e)
{
    // inet_pton reads up to the first NUL, so what followed one went unread: only what an address or a name is made of.
    for (const char c : e)
        if (!name_char(c) && c != ':' && c != '[' && c != ']')
            return false;
    const size_t colon = e.rfind(':');
    if (colon == std::string_view::npos || colon == 0)
        return false;
    uint32_t port = 0;
    if (!number(e.substr(colon + 1), 65535, port) || port == 0)
        return false;
    std::string_view host = e.substr(0, colon);
    if (host.front() == '[')
    {
        if (host.size() < 3 || host.back() != ']')
            return false;
        const std::string h(host.substr(1, host.size() - 2));
        in6_addr a{};
        return ::inet_pton(AF_INET6, h.c_str(), &a) == 1;
    }
    if (host.find(':') != std::string_view::npos)
        return false;
    const std::string h(host);
    in_addr a{};
    return ::inet_pton(AF_INET, h.c_str(), &a) == 1 || dns_name(host);
}

std::string write(const config& c, std::string_view comment)
{
    std::string out;
    if (!comment.empty())
        out += "# " + std::string(comment) + "\n";
    out += "[Interface]\n";
    if (!c.private_key.empty())
        out += "PrivateKey = " + c.private_key + "\n";
    if (!c.addresses.empty())
        out += "Address = " + join(c.addresses) + "\n";
    if (!c.dns.empty())
    {
        out += "DNS = ";
        for (size_t i = 0; i < c.dns.size(); ++i)
            out += (i ? ", " : "") + c.dns[i];
        out += "\n";
    }
    if (c.mtu)
        out += "MTU = " + std::to_string(c.mtu) + "\n";
    if (c.listen_port)
        out += "ListenPort = " + std::to_string(c.listen_port) + "\n";
    for (const config_peer& p : c.peers)
    {
        out += "\n[Peer]\nPublicKey = " + p.public_key + "\n";
        if (!p.preshared_key.empty())
            out += "PresharedKey = " + p.preshared_key + "\n";
        if (!p.allowed.empty())
            out += "AllowedIPs = " + join(p.allowed) + "\n";
        if (!p.endpoint.empty())
            out += "Endpoint = " + p.endpoint + "\n";
        if (p.keepalive)
            out += "PersistentKeepalive = " + std::to_string(p.keepalive) + "\n";
    }
    return out;
}

bool read(std::string_view text, config& out, std::string& why)
{
    out = config{};
    enum class in_section { none, interface, peer } section = in_section::none;
    bool had_interface = false;
    // The single-valued keys set in the current section, so a second is refused.
    std::vector<std::string> seen;
    size_t line_no = 0;
    const auto fail = [&](const std::string& what) {
        why = "line " + std::to_string(line_no) + ": " + what;
        return false;
    };
    while (!text.empty())
    {
        ++line_no;
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        line = trim(line);
        if (line.empty())
            continue;
        if (line.front() == '[')
        {
            const std::string name = lowered(line);
            if (name == "[interface]")
            {
                if (had_interface)
                    return fail("a second [Interface]");
                if (section == in_section::peer)
                    return fail("[Interface] after a [Peer]");
                had_interface = true;
                section = in_section::interface;
            }
            else if (name == "[peer]")
            {
                if (section == in_section::peer && out.peers.back().public_key.empty())
                    return fail("a [Peer] without a PublicKey before it");
                out.peers.emplace_back();
                section = in_section::peer;
            }
            else
                return fail("an unknown section " + std::string(line));
            seen.clear();
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string_view::npos)
            return fail("not key = value");
        const std::string key = lowered(trim(line.substr(0, eq)));
        const std::string_view value = trim(line.substr(eq + 1));
        if (section == in_section::none)
            return fail("a key before any section");
        const bool list = key == "address" || key == "dns" || key == "allowedips";
        if (!list)
        {
            for (const std::string& k : seen)
                if (k == key)
                    return fail(key + " twice in one section");
            seen.push_back(key);
        }
        uint32_t n = 0;
        if (section == in_section::interface)
        {
            if (key == "privatekey")
            {
                if (!is_key(value))
                    return fail("PrivateKey is not 32 bytes of Base64");
                out.private_key = std::string(value);
            }
            else if (key == "listenport")
            {
                if (!number(value, 65535, n))
                    return fail("ListenPort is not a port");
                out.listen_port = static_cast<uint16_t>(n);
            }
            else if (key == "mtu")
            {
                if (!number(value, 65535, n) || n < 68)
                    return fail("MTU is not one from 68 to 65535");
                out.mtu = static_cast<uint16_t>(n);
            }
            else if (key == "address")
            {
                std::vector<ip_block> bs;
                std::string bad;
                if (!ip_block::parse_list(value, bs, bad))
                    return fail("Address holds " + bad + ", which is not an address");
                out.addresses.insert(out.addresses.end(), bs.begin(), bs.end());
            }
            else if (key == "dns")
            {
                std::string_view rest = value;
                while (!rest.empty())
                {
                    const size_t comma = rest.find(',');
                    const std::string_view item = trim(rest.substr(0, comma));
                    rest.remove_prefix(comma == std::string_view::npos ? rest.size() : comma + 1);
                    ip_block b;
                    if (item.empty() || (!ip_block::parse(item, b) && !dns_name(item)))
                        return fail("DNS holds " + std::string(item) + ", neither an address nor a name");
                    out.dns.emplace_back(item);
                }
            }
            else if (key == "fwmark" || key == "table")
            {
                // wg-quick's own, taken as written: nothing here applies them.
            }
            else if (key == "preup" || key == "postup" || key == "predown" || key == "postdown" || key == "saveconfig")
                return fail(key + " runs a command, which a configuration read here never does");
            else
                return fail("an unknown key " + key + " in [Interface]");
            continue;
        }
        config_peer& p = out.peers.back();
        if (key == "publickey")
        {
            if (!is_key(value))
                return fail("PublicKey is not 32 bytes of Base64");
            for (const config_peer& o : out.peers)
                if (&o != &p && o.public_key == value)
                    return fail("a second [Peer] with the same PublicKey");
            p.public_key = std::string(value);
        }
        else if (key == "presharedkey")
        {
            if (!is_key(value))
                return fail("PresharedKey is not 32 bytes of Base64");
            p.preshared_key = std::string(value);
        }
        else if (key == "allowedips")
        {
            std::vector<ip_block> bs;
            std::string bad;
            if (!ip_block::parse_list(value, bs, bad))
                return fail("AllowedIPs holds " + bad + ", which is not an address");
            p.allowed.insert(p.allowed.end(), bs.begin(), bs.end());
        }
        else if (key == "endpoint")
        {
            if (!is_endpoint(value))
                return fail("Endpoint is not host:port");
            p.endpoint = std::string(value);
        }
        else if (key == "persistentkeepalive")
        {
            if (value == "off")
                p.keepalive = 0;
            else if (!number(value, 65535, n))
                return fail("PersistentKeepalive is not off or a number of seconds");
            else
                p.keepalive = static_cast<uint16_t>(n);
        }
        else
            return fail("an unknown key " + key + " in [Peer]");
    }
    ++line_no;
    if (!had_interface)
        return fail("no [Interface]");
    if (!out.peers.empty() && out.peers.back().public_key.empty())
        return fail("a [Peer] without a PublicKey");
    return true;
}

}   // namespace socketley::wg
