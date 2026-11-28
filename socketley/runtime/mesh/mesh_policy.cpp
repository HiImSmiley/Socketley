#include "mesh_policy.h"

#include <algorithm>
#include <charconv>
#include <cstring>

#include "../../shared/json/hujson.h"

namespace socketley::mesh
{

namespace
{

using json::jvalue;

// Whether `p` holds `a` whole: the same family, `a` at least as long, their first p.bits bits alike.
bool covers(const ip_block& p, const ip_block& a)
{
    if (!p.family || p.family != a.family || a.bits < p.bits)
        return false;
    const int full = p.bits / 8, rest = p.bits % 8;
    if (std::memcmp(p.addr, a.addr, static_cast<size_t>(full)) != 0)
        return false;
    if (rest == 0)
        return true;
    const uint8_t mask = static_cast<uint8_t>(0xff << (8 - rest));
    return (p.addr[full] & mask) == (a.addr[full] & mask);
}

bool strings(const jvalue* v, std::vector<std::string>& out, std::string& why, const std::string& where)
{
    out.clear();
    if (!v)
        return true;
    if (v->k != jvalue::kind::array)
    {
        why = where + " is a list of strings";
        return false;
    }
    for (const jvalue& x : v->items)
    {
        if (x.k != jvalue::kind::string || x.s.empty())
        {
            why = where + " holds something that is no selector";
            return false;
        }
        out.push_back(x.s);
    }
    return true;
}

std::string at(std::string_view section, size_t i)
{
    return std::string(section) + "[" + std::to_string(i) + "]";
}

std::string_view trim_at(std::string_view s)
{
    while (!s.empty() && s.back() == '@')
        s.remove_suffix(1);
    return s;
}

}   // namespace

bool proto_of(std::string_view name, uint8_t& out)
{
    static constexpr std::pair<std::string_view, uint8_t> names[] = {
        {"tcp", 6}, {"udp", 17}, {"sctp", 132}, {"icmp", 1}, {"ipv6-icmp", 58}, {"icmpv6", 58}};
    for (const auto& [n, v] : names)
        if (name == n)
        {
            out = v;
            return true;
        }
    unsigned v = 0;
    const auto [end, ec] = std::from_chars(name.data(), name.data() + name.size(), v);
    if (name.empty() || ec != std::errc{} || end != name.data() + name.size() || v > 255)
        return false;
    out = static_cast<uint8_t>(v);
    return true;
}

bool ports_of(std::string_view text, uint8_t proto, std::vector<port_range>& out)
{
    if (text == "*")
    {
        out.push_back({proto, 0, 65535});
        return true;
    }
    while (!text.empty())
    {
        const size_t comma = text.find(',');
        const std::string_view item = text.substr(0, comma);
        text.remove_prefix(comma == std::string_view::npos ? text.size() : comma + 1);
        const size_t dash = item.find('-');
        const std::string_view a = item.substr(0, dash), b = dash == std::string_view::npos ? a : item.substr(dash + 1);
        unsigned lo = 0, hi = 0;
        const auto r1 = std::from_chars(a.data(), a.data() + a.size(), lo);
        const auto r2 = std::from_chars(b.data(), b.data() + b.size(), hi);
        if (a.empty() || b.empty() || r1.ec != std::errc{} || r1.ptr != a.data() + a.size() || r2.ec != std::errc{} ||
            r2.ptr != b.data() + b.size() || lo > hi || hi > 65535)
            return false;
        out.push_back({proto, static_cast<uint16_t>(lo), static_cast<uint16_t>(hi)});
    }
    return !out.empty();
}

bool policy::parse(std::string_view text, std::string& why)
{
    *this = policy{};
    jvalue doc;
    json::hujson_error err;
    if (!json::read_hujson(text, doc, err, json::json_policy{json::json_max_depth, true, true, true}))
    {
        why = err.text();
        return false;
    }
    static constexpr std::string_view known[] = {"acls",  "grants", "groups",    "tagOwners", "hosts",
                                                 "tests", "ssh",    "nodeAttrs", "autoApprovers", "socketley:join"};
    for (const auto& [name, v] : doc.members)
        if (std::find(std::begin(known), std::end(known), name) == std::end(known))
        {
            why = "\"" + name + "\" is no section of a policy this coordination reads";
            return false;
        }
    if (const jvalue* g = json::member(doc, "groups"))
    {
        if (g->k != jvalue::kind::object)
        {
            why = "groups is an object of \"group:<name>\": [members]";
            return false;
        }
        for (const auto& [name, members] : g->members)
        {
            if (!name.starts_with("group:") || name.size() == 6)
            {
                why = "groups: \"" + name + "\" is not group:<name>";
                return false;
            }
            if (!strings(&members, m_groups[name], why, "groups." + name))
                return false;
        }
    }
    if (const jvalue* t = json::member(doc, "tagOwners"))
    {
        if (t->k != jvalue::kind::object)
        {
            why = "tagOwners is an object of \"tag:<name>\": [owners]";
            return false;
        }
        for (const auto& [name, owners] : t->members)
        {
            if (!name.starts_with("tag:") || name.size() == 4)
            {
                why = "tagOwners: \"" + name + "\" is not tag:<name>";
                return false;
            }
            if (!strings(&owners, m_tag_owners[name], why, "tagOwners." + name))
                return false;
        }
    }
    if (const jvalue* h = json::member(doc, "hosts"))
    {
        if (h->k != jvalue::kind::object)
        {
            why = "hosts is an object of \"<name>\": \"<address or prefix>\"";
            return false;
        }
        for (const auto& [name, addr] : h->members)
        {
            ip_block b;
            if (addr.k != jvalue::kind::string || !ip_block::parse(addr.s, b))
            {
                why = "hosts." + name + " is not an address or prefix";
                return false;
            }
            m_hosts[name] = b;
        }
    }
    const auto read_src = [&](const jvalue& r, rule& out, const std::string& where) {
        if (!strings(json::member(r, "src"), out.src, why, where + ".src"))
            return false;
        if (out.src.empty())
        {
            why = where + " has no src";
            return false;
        }
        return true;
    };
    if (const jvalue* a = json::member(doc, "acls"))
    {
        if (a->k != jvalue::kind::array)
        {
            why = "acls is a list of rules";
            return false;
        }
        for (size_t i = 0; i < a->items.size(); ++i)
        {
            const jvalue& r = a->items[i];
            const std::string where = at("acls", i);
            const jvalue* act = json::member(r, "action");
            if (r.k != jvalue::kind::object || !act || act->k != jvalue::kind::string || act->s != "accept")
            {
                why = where + " is not {\"action\": \"accept\", ...}";
                return false;
            }
            for (const auto& [name, v] : r.members)
                if (name != "action" && name != "src" && name != "dst" && name != "proto")
                {
                    why = where + ": \"" + name + "\" is not a field of a rule";
                    return false;
                }
            rule out;
            out.where = where;
            if (!read_src(r, out, where))
                return false;
            uint8_t proto = 0;
            if (const jvalue* p = json::member(r, "proto"); p && !(p->k == jvalue::kind::string && proto_of(p->s, proto)))
            {
                why = where + ".proto is not a protocol";
                return false;
            }
            std::vector<std::string> dst;
            if (!strings(json::member(r, "dst"), dst, why, where + ".dst"))
                return false;
            if (dst.empty())
            {
                why = where + " has no dst";
                return false;
            }
            for (const std::string& d : dst)
            {
                const size_t colon = d.rfind(':');
                target t;
                if (colon == std::string::npos || colon == 0 || !ports_of(std::string_view(d).substr(colon + 1), proto, t.ports))
                {
                    why = where + ".dst: \"" + d + "\" is not <selector>:<ports>";
                    return false;
                }
                t.sel = d.substr(0, colon);
                out.dst.push_back(std::move(t));
            }
            m_rules.push_back(std::move(out));
        }
    }
    if (const jvalue* g = json::member(doc, "grants"))
    {
        if (g->k != jvalue::kind::array)
        {
            why = "grants is a list of grants";
            return false;
        }
        for (size_t i = 0; i < g->items.size(); ++i)
        {
            const jvalue& r = g->items[i];
            const std::string where = at("grants", i);
            if (r.k != jvalue::kind::object)
            {
                why = where + " is not an object";
                return false;
            }
            for (const auto& [name, v] : r.members)
                if (name != "src" && name != "dst" && name != "ip" && name != "app")
                {
                    why = where + ": \"" + name + "\" is not a field of a grant";
                    return false;
                }
            rule out;
            out.where = where;
            if (!read_src(r, out, where))
                return false;
            std::vector<std::string> dst, ip;
            if (!strings(json::member(r, "dst"), dst, why, where + ".dst") ||
                !strings(json::member(r, "ip"), ip, why, where + ".ip"))
                return false;
            if (dst.empty())
            {
                why = where + " has no dst";
                return false;
            }
            std::vector<port_range> ports;
            for (const std::string& x : ip)
            {
                const size_t colon = x.find(':');
                uint8_t proto = 0;
                const bool ok = colon == std::string::npos
                                    ? ports_of(x, 0, ports)
                                    : proto_of(std::string_view(x).substr(0, colon), proto) &&
                                          ports_of(std::string_view(x).substr(colon + 1), proto, ports);
                if (!ok)
                {
                    why = where + ".ip: \"" + x + "\" is not \"<proto>:<ports>\", \"<ports>\" or \"*\"";
                    return false;
                }
            }
            for (const std::string& d : dst)
                out.dst.push_back({d, ports});
            m_rules.push_back(std::move(out));
        }
    }
    if (const jvalue* t = json::member(doc, "tests"))
    {
        if (t->k != jvalue::kind::array)
        {
            why = "tests is a list of tests";
            return false;
        }
        for (size_t i = 0; i < t->items.size(); ++i)
        {
            const jvalue& x = t->items[i];
            test out;
            out.where = at("tests", i);
            const jvalue* src = json::member(x, "src");
            if (x.k != jvalue::kind::object || !src || src->k != jvalue::kind::string)
            {
                why = out.where + " has no src";
                return false;
            }
            out.src = src->s;
            if (const jvalue* p = json::member(x, "proto"); p && !(p->k == jvalue::kind::string && proto_of(p->s, out.proto)))
            {
                why = out.where + ".proto is not a protocol";
                return false;
            }
            if (!strings(json::member(x, "accept"), out.accept, why, out.where + ".accept") ||
                !strings(json::member(x, "deny"), out.deny, why, out.where + ".deny"))
                return false;
            m_tests.push_back(std::move(out));
        }
    }
    if (const jvalue* j = json::member(doc, "socketley:join"))
    {
        m_join_said = true;
        if (!strings(j, m_join, why, "socketley:join"))
            return false;
    }
    for (const auto& [name, keep] : {std::pair<const char*, jvalue*>{"autoApprovers", &m_auto_approvers},
                                     {"ssh", &m_ssh}, {"nodeAttrs", &m_node_attrs}})
        if (const jvalue* v = json::member(doc, name))
        {
            if (v->k != jvalue::kind::object && v->k != jvalue::kind::array)
            {
                why = std::string(name) + " is not an object or a list";
                return false;
            }
            *keep = *v;
        }
    m_in_force = true;
    return true;
}

bool policy::user_in(std::string_view sel, std::string_view user, const identities& ids) const
{
    if (user.empty())
        return false;
    if (sel == "*")
        return true;
    if (sel.starts_with("group:"))
    {
        // A group of the file is the file's alone; one it does not name is the idp's.
        if (const auto it = m_groups.find(std::string(sel)); it != m_groups.end())
            return std::any_of(it->second.begin(), it->second.end(),
                               [&](const std::string& m) { return !m.starts_with("group:") && user_in(m, user, ids); });
        return ids.in_group && ids.in_group(user, sel.substr(6));
    }
    if (sel == "autogroup:admin")
        return ids.admin && ids.admin(user);
    if (sel == "autogroup:member")
        return true;
    if (sel.find('@') == std::string_view::npos)
        return false;
    // alice@ is the user alice, alice@example.com that address or the user alice where the idp names no domain.
    const std::string_view s = trim_at(sel);
    const std::string_view u = trim_at(user);
    return s == u || (u.find('@') == std::string_view::npos && s.substr(0, s.find('@')) == u && sel.back() != '@');
}

std::vector<std::string> policy::groups_of(std::string_view user, const identities& ids) const
{
    std::vector<std::string> out;
    if (m_in_force)
        for (const auto& [name, members] : m_groups)
            if (user_in(name, user, ids))
                out.push_back(name);
    return out;
}

bool policy::prefix_of(std::string_view sel, ip_block& out) const
{
    if (const auto it = m_hosts.find(std::string(sel)); it != m_hosts.end())
    {
        out = it->second;
        return true;
    }
    return ip_block::parse(sel, out);
}

bool policy::matches(std::string_view sel, const device& d, const identities& ids) const
{
    if (sel == "*")
        return true;
    const bool tagged = !d.tags.empty();
    if (sel.starts_with("tag:"))
        return std::find(d.tags.begin(), d.tags.end(), sel) != d.tags.end();
    if (sel == "autogroup:tagged")
        return tagged;
    if (sel == "autogroup:member" || sel == "autogroup:admin" || sel.starts_with("group:") ||
        sel.find('@') != std::string_view::npos)
        return !tagged && user_in(sel, d.user, ids);
    ip_block p;
    if (prefix_of(sel, p))
        return covers(p, d.v4) || covers(p, d.v6);
    return false;
}

std::vector<allowance> policy::inbound(const device& dst, const std::vector<device>& all, const identities& ids) const
{
    std::vector<allowance> out;
    for (const rule& r : m_rules)
        for (const target& t : r.dst)
        {
            const bool self = t.sel == "autogroup:self";
            if (!self && !matches(t.sel, dst, ids))
                continue;
            if (self && (!dst.tags.empty() || dst.user.empty()))
                continue;
            for (const std::string& s : r.src)
            {
                ip_block p;
                // A source that names addresses lets them in as they are written, a LAN behind a router as much as a node.
                if (!self && !s.starts_with("tag:") && !s.starts_with("group:") && !s.starts_with("autogroup:") &&
                    s != "*" && s.find('@') == std::string::npos && prefix_of(s, p))
                {
                    for (const port_range& pr : t.ports)
                        out.push_back({p, pr, {}});
                    continue;
                }
                if (!self && s == "*" && (m_net4.family || m_net6.family))
                {
                    for (const port_range& pr : t.ports)
                        for (const ip_block* net : {&m_net4, &m_net6})
                            if (net->family)
                                out.push_back({*net, pr, {}});
                    continue;
                }
                for (const device& d : all)
                {
                    if (d.id == dst.id || !matches(s, d, ids))
                        continue;
                    if (self && (d.user != dst.user || !d.tags.empty()))
                        continue;
                    for (const port_range& pr : t.ports)
                        for (const ip_block* a : {&d.v4, &d.v6})
                            if (a->family)
                                out.push_back({*a, pr, {}});
                }
            }
        }
    return out;
}

std::vector<policy::app> policy::apps() const
{
    std::vector<app> out;
    if (!m_in_force || m_node_attrs.k != jvalue::kind::array)
        return out;
    for (const jvalue& attr : m_node_attrs.items)
    {
        const jvalue* held = json::member(attr, "app");
        const jvalue* list = held ? json::member(*held, "tailscale.com/app-connectors") : nullptr;
        if (!list || list->k != jvalue::kind::array)
            continue;
        for (const jvalue& one : list->items)
        {
            app a;
            if (const jvalue* n = json::member(one, "name"); n && n->k == jvalue::kind::string)
                a.name = n->s;
            for (const auto& [key, into] : {std::pair<const char*, std::vector<std::string>*>{"connectors", &a.connectors},
                                            {"domains", &a.domains}})
                if (const jvalue* v = json::member(one, key); v && v->k == jvalue::kind::array)
                    for (const jvalue& s : v->items)
                        if (s.k == jvalue::kind::string && !s.s.empty() && into->size() < 256)
                            into->push_back(s.s);
            if (!a.connectors.empty() && !a.domains.empty() && out.size() < 64)
                out.push_back(std::move(a));
        }
    }
    return out;
}

std::vector<allowance> policy::routed(const ip_block& prefix, const std::vector<device>& all, const identities& ids,
                                      bool internet) const
{
    std::vector<allowance> out;
    for (const rule& r : m_rules)
        for (const target& t : r.dst)
        {
            // The part of the prefix this target names: all of it, or the narrower of the two where one holds the other.
            ip_block to = prefix, named;
            if (t.sel == "*" || ((prefix.bits == 0 || internet) && t.sel == "autogroup:internet"))
                to = prefix;
            else if (t.sel.starts_with("tag:") || t.sel.starts_with("group:") || t.sel.starts_with("autogroup:") ||
                     t.sel.find('@') != std::string::npos || !prefix_of(t.sel, named) || named.family != prefix.family)
                continue;
            else if (covers(prefix, named))
                to = named;
            else if (!covers(named, prefix))
                continue;
            for (const std::string& s : r.src)
            {
                ip_block p;
                if (!s.starts_with("tag:") && !s.starts_with("group:") && !s.starts_with("autogroup:") && s != "*" &&
                    s.find('@') == std::string::npos && prefix_of(s, p))
                {
                    if (p.family == to.family)
                        for (const port_range& pr : t.ports)
                            out.push_back({p, pr, to});
                    continue;
                }
                for (const device& d : all)
                {
                    if (!matches(s, d, ids))
                        continue;
                    const ip_block& a = to.family == AF_INET ? d.v4 : d.v6;
                    if (a.family)
                        for (const port_range& pr : t.ports)
                            out.push_back({a, pr, to});
                }
            }
        }
    return out;
}

bool policy::reaches(const device& from, const device& to, const std::vector<device>&, const identities& ids) const
{
    if (!m_in_force)
        return true;
    // What inbound(to) lets in, asked of `from` alone: the rules once, not every device a source names.
    const bool addressed = from.v4.family || from.v6.family;
    for (const rule& r : m_rules)
        for (const target& t : r.dst)
        {
            if (t.ports.empty())
                continue;
            const bool self = t.sel == "autogroup:self";
            if (!self && !matches(t.sel, to, ids))
                continue;
            if (self && (!to.tags.empty() || to.user.empty()))
                continue;
            for (const std::string& s : r.src)
            {
                ip_block p;
                if (!self && !s.starts_with("tag:") && !s.starts_with("group:") && !s.starts_with("autogroup:") &&
                    s != "*" && s.find('@') == std::string::npos && prefix_of(s, p))
                {
                    if (covers(p, from.v4) || covers(p, from.v6))
                        return true;
                    continue;
                }
                if (!addressed || from.id == to.id || !matches(s, from, ids))
                    continue;
                if (self && (from.user != to.user || !from.tags.empty()))
                    continue;
                return true;
            }
        }
    return false;
}

device policy::hypothetical(std::string_view sel, const std::vector<device>& all) const
{
    device d;
    d.id = 0xffffffffu;
    ip_block p;
    if (sel.starts_with("tag:"))
        d.tags.emplace_back(sel);
    else if (sel.find('@') != std::string_view::npos)
        d.user = std::string(trim_at(sel));   // alice@ is the user alice
    else if (prefix_of(sel, p))
    {
        (p.family == AF_INET ? d.v4 : d.v6) = p;
        // An address of a device is that device, with its user and tags.
        for (const device& x : all)
            if ((p.family == AF_INET && covers(p, x.v4) && p.bits == 32) || (p.family == AF_INET6 && covers(p, x.v6) && p.bits == 128))
                return x;
    }
    else
        for (const device& x : all)
            if (x.name == sel)
                return x;
    return d;
}

const policy::rule* policy::allowing(const device& from, const device& to, uint8_t proto, uint16_t port,
                                     const identities& ids) const
{
    const auto proto_fits = [&](uint8_t p) { return p == 0 ? proto == 6 || proto == 17 || proto == 132 || proto == 1 || proto == 58 : p == proto; };
    for (const rule& r : m_rules)
        for (const target& t : r.dst)
        {
            const bool self = t.sel == "autogroup:self";
            if (self ? (to.user.empty() || !to.tags.empty() || to.user != from.user || !from.tags.empty())
                     : !matches(t.sel, to, ids))
                continue;
            if (!std::any_of(t.ports.begin(), t.ports.end(),
                             [&](const port_range& pr) { return proto_fits(pr.proto) && port >= pr.lo && port <= pr.hi; }))
                continue;
            for (const std::string& s : r.src)
            {
                ip_block p;
                if (matches(s, from, ids) ||
                    (!s.starts_with("tag:") && !s.starts_with("group:") && prefix_of(s, p) && (covers(p, from.v4) || covers(p, from.v6))))
                    return &r;
            }
        }
    return nullptr;
}

bool policy::run_tests(const std::vector<device>& all, const identities& ids, std::string& why) const
{
    for (const test& t : m_tests)
    {
        const device from = hypothetical(t.src, all);
        for (int want = 1; want >= 0; --want)
            for (const std::string& d : want ? t.accept : t.deny)
            {
                const size_t colon = d.rfind(':');
                unsigned port = 0;
                const std::string_view ps = colon == std::string::npos ? std::string_view{} : std::string_view(d).substr(colon + 1);
                const auto r = std::from_chars(ps.data(), ps.data() + ps.size(), port);
                if (colon == std::string::npos || r.ec != std::errc{} || r.ptr != ps.data() + ps.size() || port > 65535)
                {
                    why = t.where + ": \"" + d + "\" is not <destination>:<port>";
                    return false;
                }
                const device to = hypothetical(std::string_view(d).substr(0, colon), all);
                const rule* by = allowing(from, to, t.proto, static_cast<uint16_t>(port), ids);
                if (want && !by)
                {
                    why = t.where + ": " + t.src + " should reach " + d + ", and no rule lets it";
                    return false;
                }
                if (!want && by)
                {
                    why = t.where + ": " + t.src + " should not reach " + d + ", and " + by->where + " lets it";
                    return false;
                }
            }
    }
    return true;
}

std::string policy::explain(std::string_view src, std::string_view dst_port, uint8_t proto,
                            const std::vector<device>& all, const identities& ids) const
{
    if (!m_in_force)
        return "allowed: no policy is in force, so every device reaches every other";
    const size_t colon = dst_port.rfind(':');
    unsigned port = 0;
    const std::string_view ps = colon == std::string_view::npos ? std::string_view{} : dst_port.substr(colon + 1);
    const auto r = std::from_chars(ps.data(), ps.data() + ps.size(), port);
    if (colon == std::string_view::npos || r.ec != std::errc{} || r.ptr != ps.data() + ps.size() || port > 65535)
        return "refused: \"" + std::string(dst_port) + "\" is not <destination>:<port>";
    const rule* by = allowing(hypothetical(src, all), hypothetical(dst_port.substr(0, colon), all), proto,
                              static_cast<uint16_t>(port), ids);
    return by ? "allowed by " + by->where : std::string("denied: no rule lets it");
}

bool policy::may_join(std::string_view user, const identities& ids) const
{
    if (!m_in_force || !m_join_said)
        return true;
    return std::any_of(m_join.begin(), m_join.end(), [&](const std::string& s) { return user_in(s, user, ids); });
}

bool policy::may_own(std::string_view tag, std::string_view user, const identities& ids) const
{
    if (!m_in_force)
        return true;
    const auto it = m_tag_owners.find(std::string(tag));
    return it != m_tag_owners.end() &&
           std::any_of(it->second.begin(), it->second.end(), [&](const std::string& s) { return user_in(s, user, ids); });
}

bool policy::auto_approves(const ip_block& route, std::string_view user, std::string_view tags, const identities& ids) const
{
    const auto named = [&](const json::jvalue& who) {
        for (const json::jvalue& a : who.items)
            if (a.k == json::jvalue::kind::string &&
                (a.s.starts_with("tag:") ? ("," + std::string(tags) + ",").find("," + a.s + ",") != std::string::npos
                                         : (tags.empty() && user_in(a.s, user, ids))))
                return true;
        return false;
    };
    // Everything is an exit node's offer, which "exitNode" names the approved of.
    if (route.bits == 0)
    {
        const json::jvalue* who = m_in_force ? json::member(m_auto_approvers, "exitNode") : nullptr;
        return who && who->k == json::jvalue::kind::array && named(*who);
    }
    const json::jvalue* routes = m_in_force ? json::member(m_auto_approvers, "routes") : nullptr;
    if (!routes || routes->k != json::jvalue::kind::object)
        return false;
    for (const auto& [prefix, who] : routes->members)
    {
        ip_block p;
        if (!ip_block::parse(prefix, p) || p.family != route.family || route.bits < p.bits || who.k != json::jvalue::kind::array)
            continue;
        bool inside = true;
        for (int i = 0; i < p.bits && inside; ++i)
            inside = !((p.addr[i / 8] ^ route.addr[i / 8]) & (0x80 >> (i % 8)));
        if (!inside)
            continue;
        if (named(who))
            return true;
    }
    return false;
}

}   // namespace socketley::mesh
