#include "mesh_registry.h"

#include <iterator>

#include <algorithm>
#include <charconv>
#include <cstring>

#include <arpa/inet.h>
#include <sys/stat.h>

#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"

namespace socketley::mesh
{

namespace
{

constexpr std::string_view version_line = "socketley-mesh-registry 1";

// The space of 100.64.0.0/10 a network's /16 is chosen from, and the /48 its /64 is.
bool in_cgnat(const ip_block& b)
{
    return b.family == AF_INET && b.bits >= 10 && b.addr[0] == 100 && (b.addr[1] & 0xc0) == 64;
}

bool in_ula(const ip_block& b)
{
    return b.family == AF_INET6 && b.bits >= 48 && (b.addr[0] & 0xfe) == 0xfc;
}

bool host_bits_zero(const ip_block& b)
{
    const size_t n = b.family == AF_INET ? 4 : 16;
    for (size_t i = 0; i < n; ++i)
    {
        const int keep = std::clamp(static_cast<int>(b.bits) - static_cast<int>(8 * i), 0, 8);
        if (b.addr[i] & static_cast<uint8_t>(~(0xff << (8 - keep)) & 0xff))
            return false;
    }
    return true;
}

bool same_addr(const ip_block& a, const ip_block& b)
{
    const size_t n = a.family == AF_INET ? 4 : 16;
    return a.family == b.family && std::memcmp(a.addr, b.addr, n) == 0;
}

bool contains(const ip_block& prefix, const ip_block& a)
{
    if (prefix.family != a.family)
        return false;
    for (size_t i = 0; i * 8 < prefix.bits; ++i)
    {
        const int keep = std::min(8, static_cast<int>(prefix.bits) - static_cast<int>(8 * i));
        const uint8_t mask = static_cast<uint8_t>(0xff << (8 - keep));
        if ((prefix.addr[i] & mask) != (a.addr[i] & mask))
            return false;
    }
    return true;
}

std::string field(std::string_view s)
{
    // A blank or control byte would end the word or the line; no such value is written, the field is kept empty.
    if (s.empty() || std::any_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f; }))
        return std::string("-");
    return std::string(s);
}

std::string_view unfield(std::string_view s)
{
    return s == "-" ? std::string_view{} : s;
}

std::vector<std::string_view> words(std::string_view line)
{
    std::vector<std::string_view> out;
    size_t at = 0;
    while (at < line.size())
    {
        const size_t sp = line.find(' ', at);
        const size_t end = sp == std::string_view::npos ? line.size() : sp;
        if (end > at)
            out.push_back(line.substr(at, end - at));
        at = end + 1;
    }
    return out;
}

template <class T>
bool num(std::string_view s, T& out)
{
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return !s.empty() && ec == std::errc{} && end == s.data() + s.size();
}

bool addr_of(std::string_view s, uint8_t family, ip_block& out)
{
    if (!ip_block::parse(s, out) || out.family != family)
        return false;
    return true;
}

// An address in `prefix` whose host part is `host`, counting from the range's end.
ip_block host_in(const ip_block& prefix, uint32_t host)
{
    ip_block a = prefix;
    const size_t n = prefix.family == AF_INET ? 4 : 16;
    for (size_t i = 0; i < 4; ++i)
        a.addr[n - 1 - i] = static_cast<uint8_t>(a.addr[n - 1 - i] | ((host >> (8 * i)) & 0xff));
    a.bits = prefix.family == AF_INET ? 32 : 128;
    return a;
}

}   // namespace

std::string block_text(const ip_block& b, bool with_bits)
{
    char buf[INET6_ADDRSTRLEN];
    if (b.family != AF_INET && b.family != AF_INET6)
        return {};
    if (!::inet_ntop(b.family, b.addr, buf, sizeof buf))
        return {};
    return with_bits ? std::string(buf) + "/" + std::to_string(b.bits) : std::string(buf);
}

std::string key_text(const noise::key& k)
{
    return base64::encode(std::string_view(reinterpret_cast<const char*>(k.data()), k.size()));
}

bool key_of_text(std::string_view b64, noise::key& out)
{
    std::string raw;
    if (!base64::decode(b64, raw) || raw.size() != out.size())
        return false;
    std::memcpy(out.data(), raw.data(), out.size());
    return true;
}

std::string label_of(std::string_view s)
{
    std::string out;
    for (const char c : s)
    {
        if (out.size() >= 63)
            break;
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            out += c;
        else if (c >= 'A' && c <= 'Z')
            out += static_cast<char>(c - 'A' + 'a');
        else if (!out.empty() && out.back() != '-')
            out += '-';
    }
    while (!out.empty() && out.back() == '-')
        out.pop_back();
    return out.empty() ? std::string("node") : out;
}

bool registry::create(std::string_view prefixes, std::string& why)
{
    prefix4 = ip_block{};
    prefix6 = ip_block{};
    if (!prefixes.empty())
    {
        std::vector<ip_block> bs;
        std::string bad;
        if (!ip_block::parse_list(prefixes, bs, bad))
        {
            why = "--prefixes holds " + bad + ", which is not a range";
            return false;
        }
        for (const ip_block& b : bs)
        {
            if (!host_bits_zero(b))
            {
                why = "--prefixes: " + block_text(b) + " has bits set past its length";
                return false;
            }
            if (b.family == AF_INET && in_cgnat(b) && b.bits <= 24 && !prefix4.family)
                prefix4 = b;
            else if (b.family == AF_INET6 && in_ula(b) && b.bits <= 120 && !prefix6.family)
                prefix6 = b;
            else
            {
                why = "--prefixes takes one range of 100.64.0.0/10 no smaller than a /24 and one unique local IPv6 "
                      "range (fc00::/7) no smaller than a /120: " + block_text(b);
                return false;
            }
        }
    }
    if (!prefix4.family)
    {
        uint8_t second = 0;
        do
            second = static_cast<uint8_t>(64 + random_u64() % 64);
        while (second == 100 || second == 115);
        ip_block::parse("100." + std::to_string(second) + ".0.0/16", prefix4);
    }
    if (!prefix6.family)
    {
        ip_block::parse("fd7a:115c:a1e0::/64", prefix6);
        uint8_t r[2];
        if (!random_bytes(r, sizeof r))
        {
            why = "no random bytes for the network's range";
            return false;
        }
        prefix6.addr[6] = r[0];
        prefix6.addr[7] = r[1];
    }
    next_id = 1;
    return true;
}

bool registry::allocate(ip_block& v4, ip_block& v6, int64_t now) const
{
    // Host 0 is the range's own address and the last its broadcast, which no node is given.
    const uint32_t hosts = prefix4.bits >= 31 ? 0 : (uint32_t{1} << (32 - prefix4.bits)) - 1;
    for (uint32_t h = 1; h < hosts; ++h)
    {
        const ip_block a = host_in(prefix4, h);
        if (!address_free(a, 0))
            continue;
        bool held = false;
        for (const released_address& r : released)
            held = held || (same_addr(r.addr, a) && r.until > now);
        if (held)
            continue;
        v4 = a;
        v6 = host_in(prefix6, h);
        return true;
    }
    return false;
}

bool registry::address_free(const ip_block& a, uint32_t except_id) const
{
    const ip_block& range = a.family == AF_INET ? prefix4 : prefix6;
    if (!contains(range, a))
        return false;
    for (const node_record& n : nodes)
        if (n.id != except_id && (same_addr(n.v4, a) || same_addr(n.v6, a)))
            return false;
    for (const member_record& m : members)
        if (m.id != except_id && (same_addr(m.v4, a) || same_addr(m.v6, a)))
            return false;
    for (const service_record& s : services)
        if (s.id != except_id && (same_addr(s.v4, a) || same_addr(s.v6, a)))
            return false;
    return true;
}

std::string registry::free_name(std::string_view want, uint32_t except_id) const
{
    const std::string base = label_of(want);
    const auto taken = [&](const std::string& n) {
        for (const node_record& x : nodes)
            if (x.id != except_id && x.name == n)
                return true;
        for (const member_record& x : members)
            if (x.id != except_id && x.name == n)
                return true;
        for (const relay_record& x : relays)
            if (x.id != except_id && x.name == n)
                return true;
        for (const name_record& x : names)
            if (x.name == n)
                return true;
        for (const service_record& x : services)
            if (x.id != except_id && x.name == n)
                return true;
        return false;
    };
    if (!taken(base))
        return base;
    for (int i = 2;; ++i)
    {
        const std::string suffix = "-" + std::to_string(i);
        const std::string n = base.substr(0, 63 - suffix.size()) + suffix;
        if (!taken(n))
            return n;
    }
}

node_record* registry::node_by_id(uint32_t id)
{
    for (node_record& n : nodes)
        if (n.id == id)
            return &n;
    return nullptr;
}

node_record* registry::node_by_machine(const noise::key& machine)
{
    for (node_record& n : nodes)
        if (n.machine == machine)
            return &n;
    return nullptr;
}

relay_record* registry::relay_by_machine(const noise::key& machine)
{
    for (relay_record& r : relays)
        if (r.machine == machine)
            return &r;
    return nullptr;
}

const relay_record* registry::relay_by_id(uint32_t id) const
{
    for (const relay_record& r : relays)
        if (r.id == id)
            return &r;
    return nullptr;
}

node_record* registry::node_by_name(std::string_view name)
{
    for (node_record& n : nodes)
        if (n.name == name)
            return &n;
    return nullptr;
}

member_record* registry::member_by_name(std::string_view name)
{
    for (member_record& m : members)
        if (m.name == name)
            return &m;
    return nullptr;
}

bool registry::remove_node(std::string_view name, int64_t now)
{
    const auto it = std::find_if(nodes.begin(), nodes.end(), [&](const node_record& n) { return n.name == name; });
    if (it == nodes.end())
        return false;
    released.push_back({it->v4, now + release_hold_s});
    released.push_back({it->v6, now + release_hold_s});
    // A hub's members lose their hub with it.
    for (member_record& m : members)
        if (m.hub == it->id)
            m.hub = 0;
    std::erase_if(routes, [&](const route_record& r) { return r.node == it->id; });
    std::erase(ephemeral, it->id);
    nodes.erase(it);
    return true;
}

bool registry::remove_member(std::string_view name, int64_t now)
{
    const auto it = std::find_if(members.begin(), members.end(), [&](const member_record& m) { return m.name == name; });
    if (it == members.end())
        return false;
    released.push_back({it->v4, now + release_hold_s});
    released.push_back({it->v6, now + release_hold_s});
    members.erase(it);
    return true;
}

void registry::prune(int64_t now)
{
    std::erase_if(joins, [&](const join_token& j) { return j.expires <= now; });
    std::erase_if(released, [&](const released_address& r) { return r.until <= now; });
    std::erase_if(keys, [&](const preauth_key& k) { return (k.used && !k.reusable) || (k.expires && k.expires <= now); });
}

namespace
{

// A member's routes as one more word of its line, a comma between each; nothing for none.
std::string routes_word(const std::vector<ip_block>& routes)
{
    std::string o;
    for (const ip_block& r : routes)
        o += (o.empty() ? " " : ",") + block_text(r);
    return o;
}

}   // namespace

std::string registry::render() const
{
    std::string o(version_line);
    o += "\nnetwork " + block_text(prefix4) + " " + block_text(prefix6) + " " + std::to_string(next_id) + "\n";
    for (const node_record& n : nodes)
        o += "node " + std::to_string(n.id) + " " + n.name + " " + field(n.user) + " " + key_text(n.machine) + " " +
             key_text(n.node) + " " + block_text(n.v4, false) + " " + block_text(n.v6, false) + " " +
             std::to_string(n.created) + " " + std::to_string(n.expires) + " " + (n.approved ? "approved" : "pending") +
             " " + field(n.tags) + " " + field(n.hub) + (n.sub.empty() ? std::string() : " " + field(n.sub) + " " + std::to_string(n.signed_in_ms)) + "\n";
    for (const member_record& m : members)
        o += "member " + std::to_string(m.id) + " " + m.name + " " + field(m.user) + " " + key_text(m.pub) + " " +
             block_text(m.v4, false) + " " + block_text(m.v6, false) + " " + std::to_string(m.hub) + " " +
             std::to_string(m.keepalive) + " " + std::to_string(m.created) + " " + field(m.tags) + routes_word(m.routes) + (m.exit ? " exit" : "") + "\n";
    for (const preauth_key& k : keys)
        o += "key " + k.id + " " + k.hash + " " + (k.reusable ? "1" : "0") + " " + std::to_string(k.expires) + " " +
             field(k.tags) + " " + field(k.user) + " " + (k.used ? "1" : "0") + " " + (k.preapproved ? "1" : "0") +
             (k.control ? " control" : k.ephemeral ? " 1" : "") + "\n";
    for (const join_token& j : joins)
        o += "join " + j.id + " " + j.hash + " " + field(j.user) + " " + std::to_string(j.expires) +
             (j.sub.empty() ? std::string() : " " + field(j.sub) + " " + std::to_string(j.signed_in_ms)) + "\n";
    for (const released_address& r : released)
        o += "released " + block_text(r.addr, false) + " " + std::to_string(r.until) + "\n";
    for (const uint32_t id : ephemeral)
        o += "ephemeral " + std::to_string(id) + "\n";
    for (const relay_record& r : relays)
        o += "relay " + std::to_string(r.id) + " " + r.name + " " + key_text(r.machine) + " " + field(r.region) + " " +
             field(r.url) + " " + std::to_string(r.created) + "\n";
    for (const service_record& s : services)
        o += "service " + std::to_string(s.id) + " " + s.name + " " + std::to_string(s.host) + " " + std::to_string(s.port) +
             " " + block_text(s.v4, false) + " " + block_text(s.v6, false) + " " + field(s.tags) + "\n";
    for (const replica_record& r : replicas)
        o += "replica " + std::to_string(r.id) + " " + r.url + "\n";
    for (const name_record& r : names)
        o += "record " + r.name + " " + block_text(r.addr, false) + "\n";
    for (const route_record& r : routes)
        o += "route " + std::to_string(r.node) + " " + block_text(r.prefix) + " " + (r.approved ? "approved" : "pending") +
             (r.app ? " app" : "") + "\n";
    return o;
}

bool registry::parse(std::string_view text, std::string& why)
{
    *this = registry{};
    size_t line_no = 0;
    bool network = false;
    const auto fail = [&](const std::string& what) {
        why = "line " + std::to_string(line_no) + ": " + what;
        return false;
    };
    while (!text.empty())
    {
        ++line_no;
        const size_t nl = text.find('\n');
        const std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (line_no == 1)
        {
            if (line.starts_with("socketley-mesh-registry ") && line != version_line)
                return fail("a registry of a newer socketley (" + std::string(line) + "), which this one does not read");
            if (line != version_line)
                return fail("not a mesh registry");
            continue;
        }
        if (line.empty())
            continue;
        std::vector<std::string_view> w = words(line);
        if (w.empty())
            continue;
        if (w[0] == "network" && w.size() == 4)
        {
            if (!ip_block::parse(w[1], prefix4) || prefix4.family != AF_INET || !ip_block::parse(w[2], prefix6) ||
                prefix6.family != AF_INET6 || !num(w[3], next_id))
                return fail("a network line that cannot be read");
            network = true;
        }
        else if (w[0] == "node" && (w.size() == 13 || w.size() == 15))
        {
            node_record n;
            if (!num(w[1], n.id) || !key_of_text(w[4], n.machine) || !key_of_text(w[5], n.node) ||
                !addr_of(w[6], AF_INET, n.v4) || !addr_of(w[7], AF_INET6, n.v6) || !num(w[8], n.created) ||
                !num(w[9], n.expires) || (w[10] != "approved" && w[10] != "pending"))
                return fail("a node line that cannot be read");
            n.name = std::string(w[2]);
            n.user = std::string(unfield(w[3]));
            n.approved = w[10] == "approved";
            n.tags = std::string(unfield(w[11]));
            n.hub = std::string(unfield(w[12]));
            if (w.size() == 15)
            {
                n.sub = std::string(unfield(w[13]));
                if (!num(w[14], n.signed_in_ms))
                    return fail("a node line that cannot be read");
            }
            nodes.push_back(std::move(n));
        }
        else if (w[0] == "member" && w.size() >= 11 && w.size() <= 13)
        {
            member_record m;
            // The last word of a member that sends everything through its hub.
            m.exit = w.back() == "exit" && w.size() > 11;
            if (m.exit)
                w.pop_back();
            if (w.size() == 13)
                return fail("a member line that cannot be read");
            if (!num(w[1], m.id) || !key_of_text(w[4], m.pub) || !addr_of(w[5], AF_INET, m.v4) ||
                !addr_of(w[6], AF_INET6, m.v6) || !num(w[7], m.hub) || !num(w[8], m.keepalive) || !num(w[9], m.created))
                return fail("a member line that cannot be read");
            m.name = std::string(w[2]);
            m.user = std::string(unfield(w[3]));
            m.tags = std::string(unfield(w[10]));
            std::string bad;
            if (w.size() == 12 && !ip_block::parse_list(w[11], m.routes, bad))
                return fail("a member line that cannot be read");
            members.push_back(std::move(m));
        }
        else if (w[0] == "key" && (w.size() == 9 || (w.size() == 10 && (w[9] == "1" || w[9] == "control"))))
        {
            preauth_key k;
            k.id = std::string(w[1]);
            k.hash = std::string(w[2]);
            if ((w[3] != "0" && w[3] != "1") || !num(w[4], k.expires) || (w[7] != "0" && w[7] != "1") ||
                (w[8] != "0" && w[8] != "1") || k.hash.size() != 64)
                return fail("a key line that cannot be read");
            k.reusable = w[3] == "1";
            k.tags = std::string(unfield(w[5]));
            k.user = std::string(unfield(w[6]));
            k.used = w[7] == "1";
            k.preapproved = w[8] == "1";
            k.ephemeral = w.size() == 10 && w[9] == "1";
            k.control = w.size() == 10 && w[9] == "control";
            keys.push_back(std::move(k));
        }
        else if (w[0] == "join" && (w.size() == 5 || w.size() == 7))
        {
            join_token j;
            j.id = std::string(w[1]);
            j.hash = std::string(w[2]);
            j.user = std::string(unfield(w[3]));
            if (!num(w[4], j.expires) || j.hash.size() != 64)
                return fail("a join line that cannot be read");
            if (w.size() == 7)
            {
                j.sub = std::string(unfield(w[5]));
                if (!num(w[6], j.signed_in_ms))
                    return fail("a join line that cannot be read");
            }
            joins.push_back(std::move(j));
        }
        else if (w[0] == "relay" && w.size() == 7)
        {
            relay_record r;
            if (!num(w[1], r.id) || !key_of_text(w[3], r.machine) || !num(w[6], r.created))
                return fail("a relay line that cannot be read");
            r.name = std::string(w[2]);
            r.region = std::string(unfield(w[4]));
            r.url = std::string(unfield(w[5]));
            relays.push_back(std::move(r));
        }
        else if (w[0] == "released" && w.size() == 3)
        {
            released_address r;
            if (!ip_block::parse(w[1], r.addr) || !num(w[2], r.until))
                return fail("a released line that cannot be read");
            released.push_back(r);
        }
        else if (w[0] == "ephemeral" && w.size() == 2)
        {
            uint32_t id = 0;
            if (!num(w[1], id))
                return fail("an ephemeral line that cannot be read");
            ephemeral.push_back(id);
        }
        else if (w[0] == "service" && w.size() == 8)
        {
            service_record s;
            if (!num(w[1], s.id) || !num(w[3], s.host) || !num(w[4], s.port) || !addr_of(w[5], AF_INET, s.v4) ||
                !addr_of(w[6], AF_INET6, s.v6) || s.port == 0)
                return fail("a service line that cannot be read");
            s.name = std::string(w[2]);
            s.tags = std::string(unfield(w[7]));
            services.push_back(std::move(s));
        }
        else if (w[0] == "replica" && w.size() == 3)
        {
            replica_record r;
            r.url = std::string(w[2]);
            if (!num(w[1], r.id) || r.id == 0 || (!r.url.starts_with("http://") && !r.url.starts_with("https://")))
                return fail("a replica line that cannot be read");
            replicas.push_back(std::move(r));
        }
        else if (w[0] == "record" && w.size() == 3)
        {
            name_record r;
            r.name = std::string(w[1]);
            if (!ip_block::parse(w[2], r.addr) || r.addr.bits != (r.addr.family == AF_INET ? 32 : 128) || label_of(r.name) != r.name)
                return fail("a record line that cannot be read");
            names.push_back(std::move(r));
        }
        else if (w[0] == "route" && (w.size() == 4 || (w.size() == 5 && w[4] == "app")))
        {
            route_record r;
            r.app = w.size() == 5;
            if (!num(w[1], r.node) || !ip_block::parse(w[2], r.prefix) || (w[3] != "approved" && w[3] != "pending"))
                return fail("a route line that cannot be read");
            r.approved = w[3] == "approved";
            routes.push_back(r);
        }
        else
            return fail("a line this registry does not know: " + std::string(w[0]));
    }
    if (!network)
    {
        ++line_no;
        return fail("no network line");
    }
    return true;
}

bool registry::load(const std::string& path, bool& existed, std::string& why)
{
    struct stat st{};
    existed = ::lstat(path.c_str(), &st) == 0;
    if (!existed)
        return true;
    std::string text;
    if (!read_file(path, text, {.max_bytes = 64u << 20}, &why))
        return false;
    if (!parse(text, why))
    {
        why = path + ": " + why;
        return false;
    }
    return true;
}

bool registry::save(const std::string& path, std::string& why) const
{
    return replace_file(path, render(), durability::data_and_dir, &why, 0600);
}

// ─── on the disk ─────────────────────────────────────────────────────────────

namespace
{

constexpr std::string_view journal_owner = "socketley-mesh-registry";

// A registry's lines but its first, sorted, each once.
std::vector<std::string> lines_of(std::string_view text)
{
    std::vector<std::string> out;
    bool first = true;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        const std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (!first && !line.empty())
            out.emplace_back(line);
        first = false;
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

}   // namespace

std::vector<std::string> registry_store::lines_in(std::string_view text)
{
    return lines_of(text);
}

std::string registry_store::text_of(const std::vector<std::string>& lines)
{
    std::string o(version_line);
    o += '\n';
    for (const std::string& l : lines)
        o += l + "\n";
    return o;
}

void registry_store::lay(std::vector<std::string>& lines, std::string_view record)
{
    while (!record.empty())
    {
        const size_t nl = record.find('\n');
        const std::string_view rec = record.substr(0, nl);
        record.remove_prefix(nl == std::string_view::npos ? record.size() : nl + 1);
        if (rec.size() < 2)
            continue;
        const std::string line(rec.substr(1));
        const auto at = std::lower_bound(lines.begin(), lines.end(), line);
        const bool have = at != lines.end() && *at == line;
        if (rec[0] == '+' && !have)
            lines.insert(at, line);
        else if (rec[0] == '-' && have)
            lines.erase(at);
    }
}

bool registry_store::read(const std::vector<std::string>& lines, registry& out, std::string& why)
{
    registry r;
    if (!r.parse(text_of(lines), why))
        return false;
    // The lines are kept sorted as text; the nodes and members are listed in the order they joined.
    std::sort(r.nodes.begin(), r.nodes.end(), [](const node_record& a, const node_record& b) { return a.id < b.id; });
    std::sort(r.members.begin(), r.members.end(),
              [](const member_record& a, const member_record& b) { return a.id < b.id; });
    out = std::move(r);
    return true;
}

std::string registry_store::text() const
{
    return text_of(m_lines);
}

bool registry_store::begin(const std::string& dir, uint64_t records, std::string& why)
{
    durable_journal::snapshot_source src;
    src.whole = [this] { return text(); };
    m_journal.configure(dir, "registry.journal", "registry", std::string(journal_owner), compact_after, std::move(src));
    return m_journal.open(records, why);
}

bool registry_store::open(const std::string& dir, registry& out, bool& existed, std::string& why)
{
    const std::string path = dir + "/registry", jpath = dir + "/registry.journal";
    struct stat st{};
    existed = ::lstat(path.c_str(), &st) == 0;
    if (!existed)
        return true;
    std::string snapshot;
    if (!read_file(path, snapshot, {.max_bytes = 64u << 20}, &why))
        return false;
    // The version is judged before a journal is laid over it.
    registry probe_only;
    if (!probe_only.parse(snapshot, why))
    {
        why = path + ": " + why;
        return false;
    }
    m_lines = lines_of(snapshot);
    std::string owner;
    const auto probe = mutation_journal::probe(jpath, owner);
    if (probe == mutation_journal::probe_result::not_a_journal || probe == mutation_journal::probe_result::unreadable ||
        (probe == mutation_journal::probe_result::has_records && owner != journal_owner))
    {
        why = jpath + " is not this registry's journal";
        return false;
    }
    uint64_t records = 0;
    if (probe == mutation_journal::probe_result::has_records)
    {
        mutation_journal::replay_stats stats;
        mutation_journal::replay(jpath, [&](std::string_view rec) {
            ++records;
            lay(m_lines, rec);
        }, stats);
    }
    if (!read(m_lines, out, why))
    {
        why = jpath + " over " + path + ": " + why;
        return false;
    }
    return begin(dir, records, why);
}

bool registry_store::create(const std::string& dir, const registry& r, std::string& why)
{
    const std::string whole = r.render();
    if (!replace_file(dir + "/registry", whole, durability::data_and_dir, &why, 0600))
        return false;
    // A journal of a registry that was here before is not this one's.
    ::unlink((dir + "/registry.journal").c_str());
    m_lines = lines_of(whole);
    return begin(dir, 0, why);
}

bool registry_store::save(const registry& r, std::string& why, std::string* record)
{
    if (record)
        record->clear();
    std::vector<std::string> now = lines_of(r.render());
    std::vector<std::string> gone, come, records;
    std::set_difference(m_lines.begin(), m_lines.end(), now.begin(), now.end(), std::back_inserter(gone));
    std::set_difference(now.begin(), now.end(), m_lines.begin(), m_lines.end(), std::back_inserter(come));
    if (gone.empty() && come.empty())
        return true;
    for (const std::string& l : gone)
        records.push_back("-" + l);
    for (const std::string& l : come)
        records.push_back("+" + l);
    if (record)
        for (const std::string& l : records)
            *record += l + "\n";
    // With no ring given, the journal syncs each commit in itself: on the disk when this returns.
    if (!m_journal.commit_many(records, [&] { m_lines = std::move(now); }, why))
        return false;
    if (m_journal.broken())
    {
        why = "the disk refused the change";
        return false;
    }
    std::string no;
    if (m_journal.records() >= compact_after && !m_journal.compact(no)) {}
    return true;
}

}   // namespace socketley::mesh
