#include "mesh_tailscale.h"

#include "../../shared/crypto/noise_handshake.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/util/zstd_frame.h"

#include <algorithm>
#include <ctime>
#include <functional>

namespace socketley::mesh::ts
{

namespace
{

constexpr uint8_t type_initiation = 1, type_response = 2, type_record = 4;
constexpr std::string_view prologue_prefix = "Tailscale Control Protocol v";
constexpr std::string_view no_time = "0001-01-01T00:00:00Z";

std::string time_text(int64_t at)
{
    if (at <= 0)
        return std::string(no_time);
    const time_t t = static_cast<time_t>(at);
    struct tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// A number a person's name stands for in a map: the same for the same name in every map, and never 0.
uint32_t user_number(std::string_view user)
{
    uint64_t h = 1469598103934665603ull;
    for (const char c : user)
        h = (h ^ static_cast<uint8_t>(c)) * 1099511628211ull;
    return static_cast<uint32_t>(h & 0x3fffffff) | 1u;
}

bool number_of(const json::jvalue& obj, std::string_view name, uint32_t& out)
{
    const json::jvalue* v = json::member(obj, name);
    return v && v->k == json::jvalue::kind::number && parse_whole(std::string_view(v->s), out);
}

bool flag_of(const json::jvalue& obj, std::string_view name)
{
    const json::jvalue* v = json::member(obj, name);
    return v && v->k == json::jvalue::kind::boolean && v->b;
}

void blocks_of(const json::jvalue& obj, std::string_view name, std::vector<ip_block>& out)
{
    const json::jvalue* v = json::member(obj, name);
    if (!v || v->k != json::jvalue::kind::array)
        return;
    for (const json::jvalue& i : v->items)
        if (ip_block b; i.k == json::jvalue::kind::string && out.size() < 64 && ip_block::parse(i.s, b))
            out.push_back(b);
}

void strings_of(const json::jvalue& obj, std::string_view name, std::vector<std::string>& out, size_t most, size_t longest)
{
    const json::jvalue* v = json::member(obj, name);
    if (!v || v->k != json::jvalue::kind::array)
        return;
    for (const json::jvalue& i : v->items)
        if (i.k == json::jvalue::kind::string && out.size() < most && i.s.size() <= longest)
            out.push_back(i.s);
}

void put_list(std::string& o, std::string_view name, const std::vector<std::string>& items)
{
    o += ",\"" + std::string(name) + "\":[";
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (i)
            o += ',';
        json::quote_into(o, items[i]);
    }
    o += ']';
}

void put_node(std::string& o, const map_node& n, std::string_view domain, bool self)
{
    const std::string user = n.tags.empty() ? n.user : std::string("tagged-devices");
    o += "{\"ID\":" + std::to_string(n.id) + ",\"StableID\":\"n" + std::to_string(n.id) + "\",\"Name\":";
    json::quote_into(o, n.name + (domain.empty() ? "" : "." + std::string(domain)) + ".");
    o += ",\"User\":" + std::to_string(user_number(user)) + ",\"Key\":\"" + key_text("nodekey:", n.key) +
         "\",\"KeyExpiry\":\"" + time_text(static_cast<int64_t>(n.expires)) + "\",\"Machine\":\"" +
         key_text("mkey:", n.machine) + "\",\"DiscoKey\":\"" + key_text("discokey:", n.disco) + "\"";
    std::vector<std::string> own;
    if (n.v4.family)
        own.push_back(block_text(n.v4, false) + "/32");
    if (n.v6.family)
        own.push_back(block_text(n.v6, false) + "/128");
    put_list(o, "Addresses", own);
    std::vector<std::string> allowed = own;
    for (const ip_block& r : n.routes)
        allowed.push_back(block_text(r));
    if (n.exit && !self)
    {
        allowed.push_back("0.0.0.0/0");
        allowed.push_back("::/0");
    }
    put_list(o, "AllowedIPs", allowed);
    if (!n.endpoints.empty())
        put_list(o, "Endpoints", n.endpoints);
    o += ",\"Hostinfo\":{\"Hostname\":";
    json::quote_into(o, n.name);
    o += "},\"Created\":\"" + time_text(n.created) + "\",\"Cap\":" + std::to_string(oldest_capability);
    if (!n.tags.empty())
        put_list(o, "Tags", n.tags);
    if (n.home_relay)
        o += ",\"HomeDERP\":" + std::to_string(n.home_relay);
    o += std::string(",\"Online\":") + (n.online ? "true" : "false") + ",\"MachineAuthorized\":true}";
}

}   // namespace

std::string key_text(std::string_view prefix, const noise::key& k)
{
    return std::string(prefix) + hex_encode(k.data(), k.size());
}

bool key_of(std::string_view text, std::string_view prefix, noise::key& out)
{
    if (!text.starts_with(prefix) || text.size() != prefix.size() + 2 * out.size())
        return false;
    text.remove_prefix(prefix.size());
    for (size_t i = 0; i < out.size(); ++i)
    {
        const int hi = hex_digit(text[2 * i]), lo = hex_digit(text[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = static_cast<uint8_t>(hi << 4 | lo);
    }
    return true;
}

std::string key_answer(const noise::key& control)
{
    return "{\"legacyPublicKey\":\"" + key_text("mkey:", noise::key{}) + "\",\"publicKey\":\"" +
           key_text("mkey:", control) + "\"}\n";
}

bool accept(const noise::keypair& control, std::string_view init, accepted& out)
{
    // Version, type, length, then Noise IK's first message with no payload: e, the sealed machine key, a tag.
    if (init.size() != 101 || static_cast<uint8_t>(init[2]) != type_initiation ||
        (static_cast<uint8_t>(init[3]) << 8 | static_cast<uint8_t>(init[4])) != 96)
        return false;
    out.version = static_cast<uint16_t>(static_cast<uint8_t>(init[0]) << 8 | static_cast<uint8_t>(init[1]));
    noise::ik_handshake hs = noise::ik_handshake::responder(control, std::string(prologue_prefix) + std::to_string(out.version));
    std::string payload, msg2;
    if (!hs.read_message(init.substr(5), payload) || !payload.empty() || !hs.write_message({}, msg2) || msg2.size() != 48 ||
        !hs.split(out.send, out.recv))
        return false;
    out.send.counter_big_endian();
    out.recv.counter_big_endian();
    out.machine = hs.remote_static();
    out.answer.assign(1, static_cast<char>(type_response));
    out.answer.push_back(0);
    out.answer.push_back(48);
    out.answer += msg2;
    return true;
}

records::records(noise::cipher_state send, noise::cipher_state recv) : m_send(std::move(send)), m_recv(std::move(recv)) {}

bool records::open(std::string_view bytes, std::string& plain)
{
    if (m_broken)
        return false;
    m_in.append(bytes);
    size_t at = 0;
    while (m_in.size() - at >= 3)
    {
        const size_t len = static_cast<size_t>(static_cast<uint8_t>(m_in[at + 1])) << 8 | static_cast<uint8_t>(m_in[at + 2]);
        if (static_cast<uint8_t>(m_in[at]) != type_record || len < noise::tag_bytes || len > max_frame - 3)
            return m_broken = true, false;
        if (m_in.size() - at - 3 < len)
            break;
        if (!m_recv.decrypt({}, std::string_view(m_in).substr(at + 3, len), plain))
            return m_broken = true, false;
        at += 3 + len;
    }
    m_in.erase(0, at);
    return true;
}

bool records::seal(std::string_view plain, std::string& out)
{
    while (!plain.empty() && !m_broken)
    {
        const std::string_view part = plain.substr(0, max_plain);
        plain.remove_prefix(part.size());
        const size_t len = part.size() + noise::tag_bytes;
        out.push_back(static_cast<char>(type_record));
        out.push_back(static_cast<char>(len >> 8));
        out.push_back(static_cast<char>(len & 0xff));
        if (!m_send.encrypt({}, part, out))
            m_broken = true;
    }
    return !m_broken;
}

bool parse(std::string_view text, register_request& out)
{
    json::jvalue d;
    if (!json::json_reader(text, {.max_depth = 12, .unique_names = false}).document(d))
        return false;
    out = register_request{};
    number_of(d, "Version", out.version);
    if (!key_of(json::string_of(d, "NodeKey"), "nodekey:", out.node_key))
        return false;
    key_of(json::string_of(d, "OldNodeKey"), "nodekey:", out.old_node_key);
    if (const json::jvalue* a = json::member(d, "Auth"); a && a->k == json::jvalue::kind::object)
        out.auth_key = std::string(json::string_of(*a, "AuthKey").substr(0, 512));
    out.followup = std::string(json::string_of(d, "Followup").substr(0, 512));
    out.ephemeral = flag_of(d, "Ephemeral");
    // A client that logs out sends an expiry long past; one that registers sends none, which reads as year 1.
    const std::string_view expiry = json::string_of(d, "Expiry");
    out.logout = expiry.size() >= 4 && !expiry.starts_with("0001") && expiry.substr(0, 4) < "2000";
    if (const json::jvalue* h = json::member(d, "Hostinfo"); h && h->k == json::jvalue::kind::object)
    {
        out.hostname = std::string(json::string_of(*h, "Hostname").substr(0, 255));
        out.os = std::string(json::string_of(*h, "OS").substr(0, 64));
        strings_of(*h, "RequestTags", out.tags, 32, 64);
        blocks_of(*h, "RoutableIPs", out.routes);
    }
    return true;
}

bool parse(std::string_view text, map_request& out)
{
    json::jvalue d;
    if (!json::json_reader(text, {.max_depth = 12, .unique_names = false}).document(d))
        return false;
    out = map_request{};
    number_of(d, "Version", out.version);
    if (!key_of(json::string_of(d, "NodeKey"), "nodekey:", out.node_key))
        return false;
    key_of(json::string_of(d, "DiscoKey"), "discokey:", out.disco_key);
    out.stream = flag_of(d, "Stream");
    out.omit_peers = flag_of(d, "OmitPeers");
    out.zstd = json::string_of(d, "Compress") == "zstd";
    strings_of(d, "Endpoints", out.endpoints, 32, 64);
    if (const json::jvalue* h = json::member(d, "Hostinfo"); h && h->k == json::jvalue::kind::object)
    {
        out.has_hostinfo = true;
        out.hostname = std::string(json::string_of(*h, "Hostname").substr(0, 255));
        blocks_of(*h, "RoutableIPs", out.routes);
        if (const json::jvalue* n = json::member(*h, "NetInfo"); n && n->k == json::jvalue::kind::object)
            number_of(*n, "PreferredDERP", out.home_relay);
    }
    return true;
}

std::string encode(const register_answer& a)
{
    const uint32_t uid = a.user_id ? a.user_id : user_number(a.user);
    std::string o = "{\"User\":{\"ID\":" + std::to_string(uid) + ",\"DisplayName\":";
    json::quote_into(o, a.user);
    o += "},\"Login\":{\"ID\":" + std::to_string(uid) + ",\"Provider\":\"socketley\",\"LoginName\":";
    json::quote_into(o, a.user);
    o += ",\"DisplayName\":";
    json::quote_into(o, a.user);
    o += std::string("},\"NodeKeyExpired\":") + (a.expired ? "true" : "false") + ",\"MachineAuthorized\":" +
         (a.authorized ? "true" : "false") + ",\"AuthURL\":";
    json::quote_into(o, a.auth_url);
    o += ",\"Error\":";
    json::quote_into(o, a.error);
    o += "}";
    return o;
}

namespace
{

// The parts of a map, each as the JSON value its field takes.
void put_self(std::string& o, const map_answer& m)
{
    put_node(o, m.self, m.domain, true);
}

void put_relays(std::string& o, const map_answer& m)
{
    o += "{\"Regions\":{";
    // The relays of one region side by side (the coordination sorts them so): one region, a node each.
    for (size_t i = 0; i < m.relays.size();)
    {
        const map_relay& r = m.relays[i];
        const std::string id = std::to_string(r.region);
        o += (i ? ",\"" : "\"") + id + "\":{\"RegionID\":" + id + ",\"RegionCode\":";
        json::quote_into(o, r.code);
        o += ",\"RegionName\":";
        json::quote_into(o, r.name);
        o += ",\"Nodes\":[";
        for (size_t k = 0; i < m.relays.size() && m.relays[i].region == r.region && k < 26; ++i, ++k)
        {
            o += (k ? ",{\"Name\":\"" : "{\"Name\":\"") + id + static_cast<char>('a' + k) + "\",\"RegionID\":" + id +
                 ",\"HostName\":";
            json::quote_into(o, m.relays[i].host);
            // A relay answers no STUN of Tailscale's on its own name; the coordination's is asked.
            o += ",\"DERPPort\":" + std::to_string(m.relays[i].port) + ",\"STUNPort\":-1}";
        }
        while (i < m.relays.size() && m.relays[i].region == r.region)
            ++i;
        o += "]}";
    }
    o += "},\"omitDefaultRegions\":true}";
}

// DNSConfig and Domain together, as one part.
void put_dns(std::string& o, const map_answer& m)
{
    o += "\"DNSConfig\":{\"Proxied\":true";
    if (!m.domain.empty())
        put_list(o, "Domains", {m.domain});
    if (!m.records.empty())
    {
        o += ",\"ExtraRecords\":[";
        for (size_t i = 0; i < m.records.size(); ++i)
        {
            o += i ? ",{\"Name\":" : "{\"Name\":";
            json::quote_into(o, m.records[i].first + (m.domain.empty() ? "" : "." + m.domain) + ".");
            o += ",\"Value\":\"" + block_text(m.records[i].second, false) + "\"}";
        }
        o += ']';
    }
    o += "},\"Domain\":";
    json::quote_into(o, m.domain);
}

void put_filter(std::string& o, const map_answer& m)
{
    o += '[';
    if (!m.filtered)
        o += "{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}";
    else
    {
        bool first = true;
        for (const inbound_rule& r : m.inbound)
        {
            // A rule for a hub's member or a router's range is none of a client's own.
            if (r.member || r.dst.family)
                continue;
            o += first ? "{\"SrcIPs\":[\"" : ",{\"SrcIPs\":[\"";
            first = false;
            o += block_text(r.src) + "\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":" + std::to_string(r.lo) +
                 ",\"Last\":" + std::to_string(r.hi) + "}}]";
            if (r.proto)
                o += ",\"IPProto\":[" + std::to_string(r.proto) + "]";
            o += '}';
        }
    }
    o += ']';
}

std::string profile_of(const map_node& n)
{
    return n.tags.empty() ? n.user : std::string("tagged-devices");
}

void put_users(std::string& o, const std::vector<std::string>& users)
{
    o += "\"UserProfiles\":[";
    for (size_t i = 0; i < users.size(); ++i)
    {
        o += (i ? ",{\"ID\":" : "{\"ID\":") + std::to_string(user_number(users[i])) + ",\"LoginName\":";
        json::quote_into(o, users[i]);
        o += ",\"DisplayName\":";
        json::quote_into(o, users[i]);
        o += '}';
    }
    o += ']';
}

uint64_t hash_of(std::string_view bytes)
{
    return std::hash<std::string_view>{}(bytes);
}

// A peer as the bytes its entry is made of, so an unchanged one is known without writing its JSON: every field
// put_node reads, each length-prefixed, and the domain its name ends in.
uint64_t fingerprint(const map_node& n, std::string_view domain, std::string& scratch)
{
    scratch.clear();
    const auto raw = [&](const void* p, size_t len) { scratch.append(static_cast<const char*>(p), len); };
    const auto text = [&](std::string_view t) {
        const uint32_t len = static_cast<uint32_t>(t.size());
        raw(&len, sizeof len);
        scratch.append(t);
    };
    const auto block = [&](const ip_block& b) {
        raw(&b.family, 1);
        raw(b.addr, sizeof b.addr);
        raw(&b.bits, 1);
    };
    raw(&n.id, sizeof n.id);
    text(n.name);
    text(n.user);
    text(domain);
    raw(n.key.data(), n.key.size());
    raw(n.machine.data(), n.machine.size());
    raw(n.disco.data(), n.disco.size());
    block(n.v4);
    block(n.v6);
    const uint32_t routes = static_cast<uint32_t>(n.routes.size());
    raw(&routes, sizeof routes);
    for (const ip_block& r : n.routes)
        block(r);
    const uint32_t endpoints = static_cast<uint32_t>(n.endpoints.size());
    raw(&endpoints, sizeof endpoints);
    for (const std::string& e : n.endpoints)
        text(e);
    const uint32_t tags = static_cast<uint32_t>(n.tags.size());
    raw(&tags, sizeof tags);
    for (const std::string& t : n.tags)
        text(t);
    raw(&n.expires, sizeof n.expires);
    raw(&n.created, sizeof n.created);
    const uint8_t flags = static_cast<uint8_t>((n.online ? 1 : 0) | (n.exit ? 2 : 0));
    raw(&flags, 1);
    raw(&n.home_relay, sizeof n.home_relay);
    // 0 is the mark a patched peer carries, so no fingerprint is 0.
    return hash_of(scratch) | 1;
}

}   // namespace

std::string encode(const map_answer& m)
{
    map_memory fresh;
    return encode_delta(m, fresh);
}

std::string encode_delta(const map_answer& m, map_memory& mem)
{
    const bool whole = !mem.sent;
    mem.whole = whole;
    mem.changed = 0;
    std::string o = "{\"KeepAlive\":false";
    bool changed = whole;
    std::string part;
    const auto field = [&](std::string_view name, uint64_t& kept, auto put) {
        part.clear();
        put(part);
        const uint64_t h = hash_of(part);
        if (whole || h != kept)
        {
            if (!name.empty())
                o += ",\"" + std::string(name) + "\":";
            else
                o += ',';
            o += part;
            changed = true;
        }
        kept = h;
    };
    field("Node", mem.self, [&](std::string& x) { put_self(x, m); });
    field("DERPMap", mem.relays, [&](std::string& x) { put_relays(x, m); });

    // The peers: the whole list the first time, then the new and changed ones and the ones gone.
    std::unordered_map<uint32_t, uint64_t> now;
    now.reserve(m.peers.size());
    std::string peers, scratch;
    for (const map_node& p : m.peers)
    {
        const uint64_t h = fingerprint(p, m.domain, scratch);
        now.emplace(p.id, h);
        if (!whole)
            if (const auto was = mem.peers.find(p.id); was != mem.peers.end() && was->second == h)
                continue;
        if (!peers.empty())
            peers += ',';
        put_node(peers, p, m.domain, false);
        ++mem.changed;
    }
    if (whole)
        o += ",\"Peers\":[" + peers + "]";
    else
    {
        if (!peers.empty())
        {
            o += ",\"PeersChanged\":[" + peers + "]";
            changed = true;
        }
        std::string gone;
        for (const auto& [id, h] : mem.peers)
            if (!now.contains(id))
                gone += (gone.empty() ? "" : ",") + std::to_string(id);
        if (!gone.empty())
        {
            o += ",\"PeersRemoved\":[" + gone + "]";
            changed = true;
        }
    }
    mem.peers = std::move(now);

    field("", mem.dns, [&](std::string& x) { put_dns(x, m); });
    field("PacketFilter", mem.filter, [&](std::string& x) { put_filter(x, m); });

    // The profiles of the users its nodes belong to: all the first time, after that the ones it has not had.
    if (whole)
        mem.users.clear();
    std::vector<std::string> fresh;
    const auto seen = [&](const map_node& n) {
        std::string u = profile_of(n);
        if (std::find(mem.users.begin(), mem.users.end(), u) == mem.users.end())
        {
            mem.users.push_back(u);
            fresh.push_back(std::move(u));
        }
    };
    seen(m.self);
    for (const map_node& p : m.peers)
        seen(p);
    if (whole || !fresh.empty())
    {
        o += ',';
        put_users(o, fresh);
        changed = true;
    }
    mem.sent = true;
    if (!changed)
        return {};
    o += '}';
    return o;
}

std::string encode_moved(const std::vector<std::pair<uint32_t, std::vector<std::string>>>& moved, map_memory& mem)
{
    mem.whole = false;
    mem.changed = 0;
    std::string o;
    for (const auto& [id, endpoints] : moved)
    {
        const auto held = mem.peers.find(id);
        if (held == mem.peers.end() || endpoints.empty())
            continue;
        o += o.empty() ? "{\"KeepAlive\":false,\"PeersChangedPatch\":[{\"NodeID\":" : ",{\"NodeID\":";
        o += std::to_string(id);
        put_list(o, "Endpoints", endpoints);
        o += '}';
        held->second = 0;
        ++mem.changed;
    }
    if (!o.empty())
        o += "]}";
    return o;
}

std::string keep_alive()
{
    return "{\"KeepAlive\":true}";
}

void frame_map(std::string& out, std::string_view json, bool zstd)
{
    std::string body;
    if (zstd)
        zstd_raw_frame(body, json);
    const std::string_view bytes = zstd ? std::string_view(body) : json;
    const uint32_t n = static_cast<uint32_t>(bytes.size());
    for (int i = 0; i < 4; ++i)
        out.push_back(static_cast<char>((n >> (8 * i)) & 0xff));
    out.append(bytes);
}

}   // namespace socketley::mesh::ts
