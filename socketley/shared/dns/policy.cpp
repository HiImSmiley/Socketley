#include "policy.h"
#include "wire.h"

#include "../crypto/mac.h"
#include "../net/peer_address.h"
#include "../persist/read_file.h"

#include <arpa/inet.h>
#include <algorithm>
#include <charconv>

namespace socketley::dns
{

namespace
{

std::string_view next_word(std::string_view& s)
{
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
        ++i;
    size_t j = i;
    while (j < s.size() && s[j] != ' ' && s[j] != '\t')
        ++j;
    const std::string_view w = s.substr(i, j - i);
    s.remove_prefix(j);
    return w;
}

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c | 0x20);
    return o;
}

bool to_wire(std::string_view text, std::string& out)
{
    std::string t = lower(text);
    if (t.empty() || t.back() != '.')
        t += '.';
    return name_from_text(t, {}, out);
}

// The reverse name of an address in wire form: 1.0.18.198.in-addr.arpa for 198.18.0.1.
std::string reverse_of(const uint8_t* a, bool v6)
{
    std::string text;
    if (!v6)
        for (int i = 3; i >= 0; --i)
            text += std::to_string(a[i]) + ".";
    else
        for (int i = 15; i >= 0; --i)
        {
            static constexpr char hex[] = "0123456789abcdef";
            text += hex[a[i] & 15];
            text += '.';
            text += hex[a[i] >> 4];
            text += '.';
        }
    text += v6 ? "ip6.arpa." : "in-addr.arpa.";
    std::string w;
    name_from_text(text, {}, w);
    return w;
}

}   // namespace

bool policy::view_admits(const policy_view& v, size_t group, const sockaddr_storage& client) const
{
    const auto* sa = reinterpret_cast<const sockaddr*>(&client);
    if (client.ss_family == AF_UNIX)
        return v.local || v.lan;
    // 127.0.0.1 and ::1, not the rest of 127/8, from which a tunnel hands on its visitors (recursion_access's rule).
    if (v.local && is_entrance_hop(client))
        return true;
    if (v.lan && !(is_loopback(client) && !is_entrance_hop(client)))
        if (const address_scope s = scope_of(sa); s == address_scope::host || s == address_scope::local ||
                                                  s == address_scope::shared)
            return true;
    for (size_t g : v.groups)
        if (g == group)
            return true;
    return ip_block::any_contains(v.blocks, sa);
}

bool policy::add_record(std::string_view name, std::string_view type, std::string_view value, uint32_t ttl,
                        const policy_view* view, int line, std::string& why, bool with_ptr)
{
    policy_record r;
    r.line = line;
    r.ttl = ttl;
    if (view)
    {
        r.has_view = true;
        r.view = *view;
    }
    if (name.starts_with("*."))
    {
        r.wildcard = true;
        name.remove_prefix(2);
    }
    if (!to_wire(name, r.owner))
    {
        why = "'" + std::string(name) + "' is not a name";
        return false;
    }
    const std::string t = lower(type);
    const std::string v(value);
    if (t == "a" || t == "aaaa")
    {
        uint8_t a[16];
        const bool v6 = t == "aaaa";
        if (::inet_pton(v6 ? AF_INET6 : AF_INET, v.c_str(), a) != 1)
        {
            why = "'" + v + "' is not an " + (v6 ? "IPv6" : "IPv4") + " address";
            return false;
        }
        r.type = v6 ? type::AAAA : type::A;
        r.rdata.assign(reinterpret_cast<const char*>(a), v6 ? 16 : 4);
        if (!r.wildcard && with_ptr)
        {
            // Its address's name says this one, as a hosts file's line does.
            policy_record ptr = r;
            ptr.owner = reverse_of(a, v6);
            ptr.type = type::PTR;
            ptr.rdata = r.owner;
            m_records.push_back(std::move(ptr));
        }
    }
    else if (t == "cname" || t == "ptr")
    {
        r.type = t == "cname" ? type::CNAME : type::PTR;
        if (!to_wire(v, r.rdata))
        {
            why = "'" + v + "' is not a name";
            return false;
        }
    }
    else if (t == "txt")
    {
        r.type = type::TXT;
        std::string_view s = value;
        if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
            s = s.substr(1, s.size() - 2);
        do
        {
            const std::string_view part = s.substr(0, 255);
            r.rdata += static_cast<char>(part.size());
            r.rdata.append(part);
            s.remove_prefix(part.size());
        } while (!s.empty());
    }
    else
    {
        why = "a record's type is A, AAAA, CNAME, PTR or TXT, not '" + std::string(type) + "'";
        return false;
    }
    m_records.push_back(std::move(r));
    return true;
}

bool policy::parse(std::string_view text, const std::string& dir, std::string& why)
{
    policy next;
    int line_no = 0;
    // Groups are named before the lines that use them, in any order: read in two passes.
    for (int pass = 0; pass < 2; ++pass)
    {
        line_no = 0;
        for (std::string_view rest = text; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            ++line_no;
            // A comment: '#' at the line's start or after a blank, outside quotes -- a forwarder's tls://addr#name and
            // a TXT record's "#1" are no comments.
            {
                bool quoted = false;
                for (size_t i = 0; i < line.size(); ++i)
                {
                    if (line[i] == '"')
                        quoted = !quoted;
                    else if (line[i] == '#' && !quoted && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t'))
                    {
                        line = line.substr(0, i);
                        break;
                    }
                }
            }
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
                line.remove_suffix(1);
            std::string_view words = line;
            const std::string_view kw = next_word(words);
            if (kw.empty())
                continue;
            const auto fail = [&](const std::string& what) {
                why = "line " + std::to_string(line_no) + ": " + what;
                return false;
            };
            if (kw == "group")
            {
                if (pass == 1)
                    continue;
                policy_group g;
                g.name = std::string(next_word(words));
                if (g.name.empty())
                    return fail("group needs a name");
                for (std::string_view w = next_word(words); !w.empty(); w = next_word(words))
                {
                    if (w.starts_with("log="))
                    {
                        const std::string_view v = w.substr(4);
                        if (v == "full")
                            g.log = log_level::full;
                        else if (v == "hash")
                            g.log = log_level::hash;
                        else if (v == "none")
                            g.log = log_level::none;
                        else
                            return fail("log= is full, hash or none, not '" + std::string(v) + "'");
                    }
                    else if (w.starts_with("block-answer="))
                        g.block_answer = std::string(w.substr(13));
                    else if (w.starts_with("forward=") && w.size() > 8)
                        g.forward = std::string(w.substr(8));
                    // Switches are bare words, each the departure from what a group does without it.
                    else if (w == "block-rebinding")
                        g.rebinding_block = true;
                    else if (w == "no-aaaa")
                        g.aaaa_off = true;
                    else
                        return fail("a group takes log=, block-answer=, forward=, block-rebinding and no-aaaa, not '" +
                                    std::string(w) + "'");
                }
                if (g.name == "default")
                    next.m_groups[0] = std::move(g);
                else
                {
                    for (const auto& o : next.m_groups)
                        if (o.name == g.name)
                            return fail("group " + g.name + " is named twice");
                    next.m_groups.push_back(std::move(g));
                }
                continue;
            }
            if (pass == 0)
            {
                if (kw != "client" && kw != "record" && kw != "hosts" && kw != "allow" && kw != "deny" &&
                    kw != "rewrite" && kw != "pause" && kw != "device" && kw != "trust" && kw != "private" &&
                    kw != "dns64-exclude" && kw != "ecs")
                    return fail("'" + std::string(kw) + "' is not one of group, client, record, hosts, allow, deny, "
                                                        "rewrite, pause, device, trust, private, dns64-exclude, ecs");
                continue;
            }
            if (kw == "private" || kw == "dns64-exclude" || kw == "ecs")
            {
                const std::string_view name = next_word(words);
                std::string w;
                if (name.empty() || !next_word(words).empty() || !to_wire(name, w))
                    return fail(std::string(kw) + " needs one name, not '" + std::string(name) + "'");
                (kw == "private" ? next.m_private : kw == "ecs" ? next.m_ecs : next.m_dns64_exclude).push_back(std::move(w));
                continue;
            }
            if (kw == "trust")
            {
                const std::string_view source = next_word(words);
                if (source.empty() || !next_word(words).empty())
                    return fail("trust needs one list, as --blocklist or --allowlist names it");
                next.m_trusted.emplace_back(source);
                continue;
            }
            const auto group_index = [&](std::string_view n) -> long {
                for (size_t i = 0; i < next.m_groups.size(); ++i)
                    if (next.m_groups[i].name == n)
                        return static_cast<long>(i);
                return -1;
            };
            // The group= and until= a line of allow, deny, rewrite, pause or device may end in.
            long group = -1;
            int64_t until = 0;
            const auto options = [&](std::string_view rest, bool takes_until) {
                for (std::string_view w = next_word(rest); !w.empty(); w = next_word(rest))
                {
                    if (w.starts_with("group="))
                    {
                        if ((group = group_index(w.substr(6))) < 0)
                            return fail("no group is called '" + std::string(w.substr(6)) + "'");
                    }
                    else if (takes_until && w.starts_with("until="))
                    {
                        const std::string_view v = w.substr(6);
                        if (std::from_chars(v.data(), v.data() + v.size(), until).ec != std::errc{} || until <= 0)
                            return fail("until= is a time in unix seconds, not '" + std::string(v) + "'");
                    }
                    else
                        return fail(std::string(kw) + " takes group=" + (takes_until ? " and until=" : "") + ", not '" +
                                    std::string(w) + "'");
                }
                return true;
            };
            if (kw == "allow" || kw == "deny")
            {
                policy_rule r;
                r.allow = kw == "allow";
                r.line = line_no;
                const std::string_view name = next_word(words);
                if (name.empty() || !to_wire(name.starts_with("*.") ? name.substr(2) : name, r.name))
                    return fail(std::string(kw) + " needs a name, not '" + std::string(name) + "'");
                if (!options(words, true))
                    return false;
                r.group = group;
                r.until = until;
                next.m_rules.push_back(std::move(r));
                continue;
            }
            if (kw == "pause")
            {
                if (!options(words, true))
                    return false;
                next.m_pauses.emplace_back(group, until);
                continue;
            }
            if (kw == "rewrite")
            {
                const std::string_view name = next_word(words), to = next_word(words);
                if (name.empty() || to.empty())
                    return fail("rewrite needs a name and an address or a name");
                if (!options(words, false))
                    return false;
                uint8_t a[16];
                const std::string addr(to);
                const bool v6 = ::inet_pton(AF_INET6, addr.c_str(), a) == 1;
                if (v6 || ::inet_pton(AF_INET, addr.c_str(), a) == 1)
                {
                    // An address is a record the group alone is given, with no PTR of its own.
                    policy_view view;
                    if (group >= 0)
                        view.groups.push_back(static_cast<size_t>(group));
                    if (std::string e; !next.add_record(name, v6 ? "AAAA" : "A", to, 300, group >= 0 ? &view : nullptr,
                                                        line_no, e, false))
                        return fail(e);
                    continue;
                }
                policy_rewrite r;
                r.line = line_no;
                r.group = group;
                r.wildcard = name.starts_with("*.");
                if (!to_wire(r.wildcard ? name.substr(2) : name, r.name))
                    return fail("'" + std::string(name) + "' is not a name");
                if (!to_wire(to, r.target) || r.target == r.name)
                    return fail("'" + std::string(to) + "' is neither an address nor another name");
                next.m_rewrites.push_back(std::move(r));
                continue;
            }
            if (kw == "device")
            {
                policy_device d;
                d.name = std::string(next_word(words));
                d.id = lower(next_word(words));
                const bool label = !d.id.empty() && d.id.size() <= 63 &&
                                   std::all_of(d.id.begin(), d.id.end(), [](char c) {
                                       return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                                   });
                if (d.name.empty() || !label)
                    return fail("device needs a name and an id of letters, digits and hyphens, at most 63");
                if (!options(words, false))
                    return false;
                d.group = group < 0 ? 0 : static_cast<size_t>(group);
                for (const auto& o : next.m_devices)
                    if (o.name == d.name || o.id == d.id)
                        return fail("device " + d.name + " or its id is named twice");
                next.m_devices.push_back(std::move(d));
                continue;
            }
            if (kw == "client")
            {
                const std::string_view who = next_word(words), g = next_word(words);
                const long gi = group_index(g);
                // A device of the LAN by its MAC (aa:bb:cc:dd:ee:ff), which a lease that changes its address keeps.
                if (std::string mac; mac_of(who, mac))
                {
                    if (gi < 0)
                        return fail("no group is called '" + std::string(g) + "'");
                    next.m_mac_clients.emplace_back(std::move(mac), static_cast<size_t>(gi));
                    continue;
                }
                ip_block b;
                if (!ip_block::parse(who, b))
                    return fail("'" + std::string(who) + "' is not an address, a block or a MAC");
                if (gi < 0)
                    return fail("no group is called '" + std::string(g) + "'");
                next.m_clients.emplace_back(b, static_cast<size_t>(gi));
                continue;
            }
            if (kw == "record")
            {
                const std::string_view name = next_word(words), type = next_word(words);
                // A TXT value may be quoted and hold spaces: the rest of the line up to its options.
                std::string_view value = words;
                while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                    value.remove_prefix(1);
                uint32_t ttl = 300;
                policy_view view;
                bool has_view = false;
                if (!(value.size() >= 2 && value.front() == '"'))
                    value = next_word(words);
                else
                {
                    const size_t close = value.find('"', 1);
                    if (close == std::string_view::npos)
                        return fail("a quoted value is not closed");
                    words = value.substr(close + 1);
                    value = value.substr(0, close + 1);
                }
                for (std::string_view w = next_word(words); !w.empty(); w = next_word(words))
                {
                    if (w.starts_with("ttl="))
                    {
                        const std::string_view v = w.substr(4);
                        if (std::from_chars(v.data(), v.data() + v.size(), ttl).ec != std::errc{} || ttl > 604800)
                            return fail("ttl= is seconds, up to a week, not '" + std::string(v) + "'");
                    }
                    else if (w.starts_with("clients="))
                    {
                        has_view = true;
                        std::string_view list = w.substr(8);
                        while (!list.empty())
                        {
                            const size_t comma = list.find(',');
                            const std::string_view item = list.substr(0, comma);
                            list = comma == std::string_view::npos ? std::string_view{} : list.substr(comma + 1);
                            // A group of the name first: "lan" is then that group, not every private network.
                            ip_block b;
                            if (const long gi = group_index(item); gi >= 0)
                                view.groups.push_back(static_cast<size_t>(gi));
                            else if (item == "local")
                                view.local = true;
                            else if (item == "lan")
                                view.lan = true;
                            else if (ip_block::parse(item, b))
                                view.blocks.push_back(b);
                            else
                                return fail("clients= takes groups, local, lan or blocks, not '" + std::string(item) +
                                            "'");
                        }
                    }
                    else
                        return fail("a record takes ttl= and clients=, not '" + std::string(w) + "'");
                }
                if (name.empty() || type.empty() || value.empty())
                    return fail("record needs a name, a type and a value");
                if (std::string e; !next.add_record(name, type, value, ttl, has_view ? &view : nullptr, line_no, e))
                    return fail(e);
                continue;
            }
            if (kw == "hosts")
            {
                std::string path(next_word(words));
                if (path.empty())
                    return fail("hosts needs a file");
                if (path.front() != '/')
                    path = dir + "/" + path;
                std::string body;
                if (!socketley::read_file(path, body, socketley::read_options{false, size_t(64) << 20, false}))
                    return fail(path + " could not be read");
                for (std::string_view hr = body; !hr.empty();)
                {
                    const size_t e = hr.find('\n');
                    std::string_view hl = hr.substr(0, e);
                    hr = e == std::string_view::npos ? std::string_view{} : hr.substr(e + 1);
                    if (const size_t c = hl.find('#'); c != std::string_view::npos)
                        hl = hl.substr(0, c);
                    const std::string addr(next_word(hl));
                    if (addr.empty())
                        continue;
                    const bool v6 = addr.find(':') != std::string::npos;
                    // The first name is the address's own, whose PTR it gives; the rest are aliases.
                    bool first = true;
                    for (std::string_view n = next_word(hl); !n.empty(); n = next_word(hl), first = false)
                    {
                        std::string ignored;
                        next.add_record(n, v6 ? "AAAA" : "A", addr, 300, nullptr, line_no, ignored, first);
                    }
                }
                continue;
            }
        }
    }
    *this = std::move(next);
    return true;
}

bool policy::mac_of(std::string_view text, std::string& out)
{
    // Six bytes in hex, colons or hyphens between them.
    out.clear();
    if (text.size() != 17)
        return false;
    const auto hexval = [](char c) -> int {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    };
    for (size_t i = 0; i < 17; i += 3)
    {
        const int hi = hexval(text[i]), lo = hexval(text[i + 1]);
        if (hi < 0 || lo < 0 || (i + 2 < 17 && text[i + 2] != ':' && text[i + 2] != '-'))
            return false;
        out.push_back(static_cast<char>(hi * 16 + lo));
    }
    return true;
}

size_t policy::group_of_mac(std::string_view mac, size_t otherwise) const
{
    for (const auto& [m, g] : m_mac_clients)
        if (m == mac)
            return g;
    return otherwise;
}

size_t policy::group_of(const sockaddr_storage& client) const
{
    size_t best = 0;
    int bits = -1;
    for (const auto& [b, g] : m_clients)
        if (b.bits > bits && b.contains(reinterpret_cast<const sockaddr*>(&client)))
        {
            best = g;
            bits = b.bits;
        }
    return best;
}

const policy_rule* policy::rule_for(std::string_view qname, size_t group, int64_t now_s) const
{
    const policy_rule* best = nullptr;
    for (const auto& r : m_rules)
    {
        if ((r.group >= 0 && static_cast<size_t>(r.group) != group) || (r.until && r.until <= now_s) ||
            !is_subdomain(qname, r.name))
            continue;
        if (!best || r.name.size() > best->name.size() || (r.name.size() == best->name.size() && r.allow))
            best = &r;
    }
    return best;
}

bool policy::paused(size_t group, int64_t now_s) const
{
    for (const auto& [g, until] : m_pauses)
        if ((g < 0 || static_cast<size_t>(g) == group) && (!until || until > now_s))
            return true;
    return false;
}

const policy_rewrite* policy::rewrite_for(std::string_view qname, size_t group) const
{
    const policy_rewrite* best = nullptr;
    for (const auto& r : m_rewrites)
    {
        if (r.group >= 0 && static_cast<size_t>(r.group) != group)
            continue;
        const bool hit = r.wildcard ? qname.size() > r.name.size() && is_subdomain(qname, r.name) : qname == r.name;
        if (hit && (!best || (best->wildcard && !r.wildcard) || (best->wildcard == r.wildcard && r.name.size() > best->name.size())))
            best = &r;
    }
    return best;
}

const policy_device* policy::device(std::string_view id) const
{
    const policy_device* found = nullptr;
    // Every id compared, so how long it takes says nothing of which one matched or how far.
    for (const auto& d : m_devices)
        if (crypto::secure_equal(d.id, id) && !found)
            found = &d;
    return found;
}

void policy::find(std::string_view qname, uint16_t qtype, size_t group, const sockaddr_storage& client,
                  std::vector<const policy_record*>& out, bool& held) const
{
    out.clear();
    held = false;
    // The name's own records first; a wildcard's only for a name none of its own holds.
    for (int pass = 0; pass < 2 && !held; ++pass)
        for (const auto& r : m_records)
        {
            const bool matches = pass == 0 ? !r.wildcard && r.owner == qname
                                           : r.wildcard && qname.size() > r.owner.size() && is_subdomain(qname, r.owner);
            if (!matches || (r.has_view && !view_admits(r.view, group, client)))
                continue;
            held = true;
            if (r.type == qtype || r.type == type::CNAME)
                out.push_back(&r);
        }
}

bool policy::under(const std::vector<std::string>& names, std::string_view qname)
{
    for (const auto& p : names)
    {
        if (qname.size() < p.size() || qname.substr(qname.size() - p.size()) != p)
            continue;
        if (qname.size() == p.size())
            return true;
        for (size_t at = 0; at < qname.size() && qname[at];)
        {
            at += 1 + static_cast<uint8_t>(qname[at]);
            if (qname.size() - at == p.size())
                return true;
        }
    }
    return false;
}

}   // namespace socketley::dns
