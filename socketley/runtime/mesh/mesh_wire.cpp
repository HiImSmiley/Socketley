#include "mesh_wire.h"

#include <cstring>

namespace socketley::mesh
{

namespace
{

// ─── fields ───

void put_u16(std::string& o, uint16_t v)
{
    o += static_cast<char>(v >> 8);
    o += static_cast<char>(v & 0xff);
}

void put_u32(std::string& o, uint32_t v)
{
    for (int s = 24; s >= 0; s -= 8)
        o += static_cast<char>((v >> s) & 0xff);
}

uint32_t get_u32(std::string_view b, size_t at)
{
    uint32_t v = 0;
    for (size_t i = 0; i < 4; ++i)
        v = (v << 8) | static_cast<uint8_t>(b[at + i]);
    return v;
}

class writer
{
public:
    explicit writer(std::string& o) : m_o(o) {}
    void bytes(uint16_t f, std::string_view v)
    {
        put_u16(m_o, f);
        put_u32(m_o, static_cast<uint32_t>(v.size()));
        m_o.append(v);
    }
    void str(uint16_t f, std::string_view v)
    {
        if (!v.empty())
            bytes(f, v);
    }
    void u8(uint16_t f, uint8_t v) { bytes(f, std::string_view(reinterpret_cast<const char*>(&v), 1)); }
    void u16(uint16_t f, uint16_t v)
    {
        std::string s;
        put_u16(s, v);
        bytes(f, s);
    }
    void u32(uint16_t f, uint32_t v)
    {
        std::string s;
        put_u32(s, v);
        bytes(f, s);
    }
    void u64(uint16_t f, uint64_t v)
    {
        std::string s;
        put_u32(s, static_cast<uint32_t>(v >> 32));
        put_u32(s, static_cast<uint32_t>(v));
        bytes(f, s);
    }
    void key(uint16_t f, const noise::key& k) { bytes(f, std::string_view(reinterpret_cast<const char*>(k.data()), k.size())); }
    // An address or prefix: its bytes and then its length in bits.
    void block(uint16_t f, const ip_block& b)
    {
        if (b.family != AF_INET && b.family != AF_INET6)
            return;
        std::string s(reinterpret_cast<const char*>(b.addr), b.family == AF_INET ? 4 : 16);
        s += static_cast<char>(b.bits);
        bytes(f, s);
    }

private:
    std::string& m_o;
};

class reader
{
public:
    explicit reader(std::string_view b) : m_b(b) {}
    bool next(uint16_t& f, std::string_view& v)
    {
        if (m_b.empty())
            return false;
        if (m_b.size() < 6)
            return fail();
        f = static_cast<uint16_t>((static_cast<uint8_t>(m_b[0]) << 8) | static_cast<uint8_t>(m_b[1]));
        const uint32_t len = get_u32(m_b, 2);
        if (len > m_b.size() - 6)
            return fail();
        v = m_b.substr(6, len);
        m_b.remove_prefix(6 + len);
        return true;
    }
    bool bad() const { return m_bad; }
    bool fail()
    {
        m_bad = true;
        m_b = {};
        return false;
    }

private:
    std::string_view m_b;
    bool m_bad{false};
};

bool take_u8(std::string_view v, uint8_t& out)
{
    if (v.size() != 1)
        return false;
    out = static_cast<uint8_t>(v[0]);
    return true;
}

bool take_u16(std::string_view v, uint16_t& out)
{
    if (v.size() != 2)
        return false;
    out = static_cast<uint16_t>((static_cast<uint8_t>(v[0]) << 8) | static_cast<uint8_t>(v[1]));
    return true;
}

bool take_u32(std::string_view v, uint32_t& out)
{
    if (v.size() != 4)
        return false;
    out = get_u32(v, 0);
    return true;
}

bool take_u64(std::string_view v, uint64_t& out)
{
    if (v.size() != 8)
        return false;
    out = (uint64_t{get_u32(v, 0)} << 32) | get_u32(v, 4);
    return true;
}

bool take_key(std::string_view v, noise::key& out)
{
    if (v.size() != out.size())
        return false;
    std::memcpy(out.data(), v.data(), out.size());
    return true;
}

bool take_block(std::string_view v, ip_block& out)
{
    out = ip_block{};
    if (v.size() == 5)
        out.family = AF_INET;
    else if (v.size() == 17)
        out.family = AF_INET6;
    else
        return false;
    const size_t n = v.size() - 1;
    std::memcpy(out.addr, v.data(), n);
    out.bits = static_cast<uint8_t>(v[n]);
    return out.bits <= (out.family == AF_INET ? 32 : 128);
}

// Strings bounded so a field of a megabyte is not a name.
bool take_str(std::string_view v, std::string& out, size_t max = 255)
{
    if (v.size() > max)
        return false;
    out = std::string(v);
    return true;
}

// ─── the messages' fields ───

enum hello_field : uint16_t
{
    h_version = 1, h_credential, h_node_key, h_hostname, h_os, h_tags, h_hub, h_wg_port, h_disco_key, h_route, h_sets,
    h_relay, h_region, h_url, h_udp_first, h_udp_last, h_control, h_replica
};
enum welcome_field : uint16_t
{
    w_status = 1, w_reason, w_id, w_v4, w_v6, w_name, w_prefix4, w_prefix6, w_network, w_stun, w_expires, w_key_life,
    w_secret, w_replica
};
enum netmap_field : uint16_t { n_serial = 1, n_domain, n_peer, n_filtered, n_inbound, n_relay, n_forward, n_record, n_service, n_app, n_control };
enum record_field : uint16_t { d_name = 1, d_addr };
enum service_field : uint16_t { v_id = 1, v_v4, v_v6, v_port };
enum app_field : uint16_t { p_app_domain = 1, p_app_connector, p_app_self };
enum addresses_field : uint16_t { x_address = 1 };
enum cert_field : uint16_t { c_name = 1, c_cert, c_key, c_refusal };
enum relay_field : uint16_t { y_id = 1, y_name, y_region, y_url, y_key, y_udp };
enum sessions_field : uint16_t { s_session = 1 };
enum session_field : uint16_t { ss_id = 1, ss_port_a, ss_port_b, ss_disco_a, ss_disco_b, ss_expires };
enum offer_field : uint16_t { f_peer = 1, f_relay, f_port, f_id, f_expires };
enum members_field : uint16_t { m_member = 1 };
enum member_field : uint16_t { mm_id = 1, mm_machine, mm_node };
enum home_field : uint16_t { o_relay = 1 };
enum inbound_field : uint16_t { i_src = 1, i_proto, i_lo, i_hi, i_member, i_dst };
enum peer_field : uint16_t
{
    p_id = 1, p_name, p_key, p_v4, p_v6, p_endpoint, p_route, p_hub, p_user, p_tags, p_member, p_online, p_keepalive,
    p_disco, p_exit, p_home, p_groups
};

bool zero(const noise::key& k)
{
    uint8_t any = 0;
    for (const uint8_t b : k)
        any |= b;
    return any == 0;
}
enum report_field : uint16_t { r_endpoint = 1 };

}   // namespace

std::string encode(const hello& h)
{
    std::string o;
    writer w(o);
    w.u8(h_version, h.version);
    w.str(h_credential, h.credential);
    w.key(h_node_key, h.node_key);
    w.str(h_hostname, h.hostname);
    w.str(h_os, h.os);
    w.str(h_tags, h.tags);
    w.str(h_hub, h.hub);
    w.u16(h_wg_port, h.wg_port);
    if (!zero(h.disco_key))
        w.key(h_disco_key, h.disco_key);
    for (const ip_block& r : h.routes)
        w.block(h_route, r);
    if (h.sets)
        w.u8(h_sets, h.sets);
    if (h.control)
    {
        w.u8(h_control, 1);
        w.u32(h_replica, h.replica);
    }
    if (h.relay)
        w.u8(h_relay, 1);
    w.str(h_region, h.region);
    w.str(h_url, h.url);
    if (h.udp_first)
    {
        w.u16(h_udp_first, h.udp_first);
        w.u16(h_udp_last, h.udp_last);
    }
    return o;
}

bool decode(std::string_view b, hello& out)
{
    out = hello{};
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    bool key = false;
    while (r.next(f, v))
    {
        bool ok = true;
        switch (f)
        {
            case h_version: ok = take_u8(v, out.version); break;
            case h_credential: ok = take_str(v, out.credential, 512); break;
            case h_node_key: ok = key = take_key(v, out.node_key); break;
            case h_hostname: ok = take_str(v, out.hostname); break;
            case h_os: ok = take_str(v, out.os); break;
            case h_tags: ok = take_str(v, out.tags, 1024); break;
            case h_hub: ok = take_str(v, out.hub); break;
            case h_wg_port: ok = take_u16(v, out.wg_port); break;
            case h_disco_key: ok = take_key(v, out.disco_key); break;
            case h_sets: ok = take_u8(v, out.sets); break;
            case h_relay:
            {
                uint8_t flag = 0;
                ok = take_u8(v, flag);
                out.relay = flag != 0;
                break;
            }
            case h_control:
            {
                uint8_t flag = 0;
                ok = take_u8(v, flag);
                out.control = flag != 0;
                break;
            }
            case h_replica: ok = take_u32(v, out.replica); break;
            case h_region: ok = take_str(v, out.region, 64); break;
            case h_url: ok = take_str(v, out.url, 512); break;
            case h_udp_first: ok = take_u16(v, out.udp_first); break;
            case h_udp_last: ok = take_u16(v, out.udp_last); break;
            case h_route:
            {
                ip_block r;
                ok = take_block(v, r) && out.routes.size() < 32;
                out.routes.push_back(r);
                break;
            }
            default: break;
        }
        if (!ok)
            return false;
    }
    return !r.bad() && key;
}

std::string encode(const welcome& w)
{
    std::string o;
    writer x(o);
    x.u8(w_status, static_cast<uint8_t>(w.st));
    x.str(w_reason, w.reason);
    x.u32(w_id, w.id);
    x.block(w_v4, w.v4);
    x.block(w_v6, w.v6);
    x.str(w_name, w.name);
    x.block(w_prefix4, w.prefix4);
    x.block(w_prefix6, w.prefix6);
    x.str(w_network, w.network);
    if (w.stun)
        x.u16(w_stun, w.stun);
    if (w.expires)
    {
        x.u64(w_expires, w.expires);
        x.u64(w_key_life, w.key_life);
    }
    if (!w.replicas.empty())
    {
        x.key(w_secret, w.secret);
        for (const std::string& r : w.replicas)
            x.str(w_replica, r);
    }
    return o;
}

bool decode(std::string_view b, welcome& out)
{
    out = welcome{};
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    bool st = false;
    while (r.next(f, v))
    {
        bool ok = true;
        uint8_t s = 0;
        switch (f)
        {
            case w_status:
                ok = take_u8(v, s) && s <= static_cast<uint8_t>(status::refused);
                out.st = static_cast<status>(s);
                st = ok;
                break;
            case w_reason: ok = take_str(v, out.reason, 1024); break;
            case w_id: ok = take_u32(v, out.id); break;
            case w_v4: ok = take_block(v, out.v4) && out.v4.family == AF_INET; break;
            case w_v6: ok = take_block(v, out.v6) && out.v6.family == AF_INET6; break;
            case w_name: ok = take_str(v, out.name); break;
            case w_prefix4: ok = take_block(v, out.prefix4) && out.prefix4.family == AF_INET; break;
            case w_prefix6: ok = take_block(v, out.prefix6) && out.prefix6.family == AF_INET6; break;
            case w_network: ok = take_str(v, out.network); break;
            case w_stun: ok = take_u16(v, out.stun); break;
            case w_expires: ok = take_u64(v, out.expires); break;
            case w_key_life: ok = take_u64(v, out.key_life); break;
            case w_secret: ok = take_key(v, out.secret); break;
            case w_replica:
            {
                std::string r;
                ok = out.replicas.size() < 16 && take_str(v, r, 600);
                out.replicas.push_back(std::move(r));
                break;
            }
            default: break;
        }
        if (!ok)
            return false;
    }
    return !r.bad() && st;
}

std::string encode(const netmap& m)
{
    std::string o;
    writer w(o);
    w.u64(n_serial, m.serial);
    w.str(n_domain, m.domain);
    for (const peer_info& p : m.peers)
    {
        std::string inner;
        writer x(inner);
        x.u32(p_id, p.id);
        x.str(p_name, p.name);
        x.key(p_key, p.key);
        x.block(p_v4, p.v4);
        x.block(p_v6, p.v6);
        for (const std::string& e : p.endpoints)
            x.str(p_endpoint, e);
        for (const ip_block& r : p.routes)
            x.block(p_route, r);
        x.str(p_hub, p.hub);
        x.str(p_user, p.user);
        x.str(p_tags, p.tags);
        if (p.member)
            x.u8(p_member, 1);
        x.u8(p_online, p.online ? 1 : 0);
        if (p.keepalive)
            x.u16(p_keepalive, p.keepalive);
        if (!zero(p.disco))
            x.key(p_disco, p.disco);
        if (p.exit)
            x.u8(p_exit, 1);
        if (p.home)
            x.u32(p_home, p.home);
        x.str(p_groups, p.groups);
        w.bytes(n_peer, inner);
    }
    for (const relay_info& y : m.relays)
    {
        std::string inner;
        writer x(inner);
        x.u32(y_id, y.id);
        x.str(y_name, y.name);
        x.str(y_region, y.region);
        x.str(y_url, y.url);
        x.key(y_key, y.key);
        if (y.udp)
            x.u8(y_udp, 1);
        w.bytes(n_relay, inner);
    }
    w.str(n_forward, m.forward);
    for (const std::string& c : m.controls)
        w.str(n_control, c);
    for (const netmap::app& a : m.apps)
    {
        std::string inner;
        writer x(inner);
        for (const std::string& d : a.domains)
            x.str(p_app_domain, d);
        for (const ip_block& c : a.connectors)
            x.block(p_app_connector, c);
        if (a.self)
            x.u8(p_app_self, 1);
        w.bytes(n_app, inner);
    }
    for (const netmap::service& s : m.services)
    {
        std::string inner;
        writer x(inner);
        x.u32(v_id, s.id);
        x.block(v_v4, s.v4);
        x.block(v_v6, s.v6);
        x.u16(v_port, s.port);
        w.bytes(n_service, inner);
    }
    for (const auto& [name, addr] : m.records)
    {
        std::string inner;
        writer x(inner);
        x.str(d_name, name);
        x.block(d_addr, addr);
        w.bytes(n_record, inner);
    }
    if (m.filtered)
        w.u8(n_filtered, 1);
    for (const inbound_rule& a : m.inbound)
    {
        std::string inner;
        writer x(inner);
        x.block(i_src, a.src);
        x.u8(i_proto, a.proto);
        x.u16(i_lo, a.lo);
        x.u16(i_hi, a.hi);
        if (a.member)
            x.u32(i_member, a.member);
        x.block(i_dst, a.dst);
        w.bytes(n_inbound, inner);
    }
    return o;
}

bool decode(std::string_view b, netmap& out)
{
    out = netmap{};
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
    {
        if (f == n_serial)
        {
            if (!take_u64(v, out.serial))
                return false;
        }
        else if (f == n_domain)
        {
            if (!take_str(v, out.domain))
                return false;
        }
        else if (f == n_peer)
        {
            peer_info p;
            reader x(v);
            uint16_t g = 0;
            std::string_view u;
            bool key = false;
            while (x.next(g, u))
            {
                bool ok = true;
                uint8_t flag = 0;
                switch (g)
                {
                    case p_id: ok = take_u32(u, p.id); break;
                    case p_name: ok = take_str(u, p.name); break;
                    case p_key: ok = key = take_key(u, p.key); break;
                    case p_v4: ok = take_block(u, p.v4) && p.v4.family == AF_INET; break;
                    case p_v6: ok = take_block(u, p.v6) && p.v6.family == AF_INET6; break;
                    case p_endpoint:
                    {
                        std::string e;
                        ok = take_str(u, e) && p.endpoints.size() < 64;
                        p.endpoints.push_back(std::move(e));
                        break;
                    }
                    case p_route:
                    {
                        ip_block blk;
                        ok = take_block(u, blk) && p.routes.size() < 4096;
                        p.routes.push_back(blk);
                        break;
                    }
                    case p_hub: ok = take_str(u, p.hub); break;
                    case p_user: ok = take_str(u, p.user); break;
                    case p_tags: ok = take_str(u, p.tags, 1024); break;
                    case p_member: ok = take_u8(u, flag); p.member = flag != 0; break;
                    case p_online: ok = take_u8(u, flag); p.online = flag != 0; break;
                    case p_keepalive: ok = take_u16(u, p.keepalive); break;
                    case p_disco: ok = take_key(u, p.disco); break;
                    case p_exit: ok = take_u8(u, flag); p.exit = flag != 0; break;
                    case p_home: ok = take_u32(u, p.home); break;
                    case p_groups: ok = take_str(u, p.groups, 4096); break;
                    default: break;
                }
                if (!ok)
                    return false;
            }
            if (x.bad() || !key || p.id == 0)
                return false;
            out.peers.push_back(std::move(p));
        }
        else if (f == n_app)
        {
            netmap::app a;
            reader x(v);
            uint16_t g = 0;
            std::string_view u;
            while (x.next(g, u))
            {
                bool ok = true;
                if (g == p_app_domain)
                {
                    std::string d;
                    ok = take_str(u, d) && a.domains.size() < 256;
                    a.domains.push_back(std::move(d));
                }
                else if (g == p_app_connector)
                {
                    ip_block c;
                    ok = take_block(u, c) && a.connectors.size() < 64;
                    a.connectors.push_back(c);
                }
                else if (g == p_app_self)
                {
                    uint8_t flag = 0;
                    ok = take_u8(u, flag);
                    a.self = flag != 0;
                }
                if (!ok)
                    return false;
            }
            if (x.bad() || out.apps.size() >= 64)
                return false;
            out.apps.push_back(std::move(a));
        }
        else if (f == n_service)
        {
            netmap::service s;
            reader x(v);
            uint16_t g = 0;
            std::string_view u;
            while (x.next(g, u))
            {
                bool ok = true;
                switch (g)
                {
                    case v_id: ok = take_u32(u, s.id); break;
                    case v_v4: ok = take_block(u, s.v4) && s.v4.family == AF_INET; break;
                    case v_v6: ok = take_block(u, s.v6) && s.v6.family == AF_INET6; break;
                    case v_port: ok = take_u16(u, s.port); break;
                    default: break;
                }
                if (!ok)
                    return false;
            }
            if (x.bad() || s.id == 0 || out.services.size() >= 256)
                return false;
            out.services.push_back(s);
        }
        else if (f == n_record)
        {
            std::string name;
            ip_block addr;
            reader x(v);
            uint16_t g = 0;
            std::string_view u;
            while (x.next(g, u))
                if ((g == d_name && !take_str(u, name)) || (g == d_addr && !take_block(u, addr)))
                    return false;
            if (x.bad() || name.empty() || !addr.family || out.records.size() >= 4096)
                return false;
            out.records.emplace_back(std::move(name), addr);
        }
        else if (f == n_control)
        {
            std::string c;
            if (out.controls.size() >= 16 || !take_str(v, c, 512))
                return false;
            out.controls.push_back(std::move(c));
        }
        else if (f == n_forward)
        {
            if (!take_str(v, out.forward, 4096))
                return false;
        }
        else if (f == n_relay)
        {
            relay_info y;
            reader x(v);
            uint16_t g = 0;
            std::string_view u;
            bool key = false;
            while (x.next(g, u))
            {
                bool ok = true;
                switch (g)
                {
                    case y_id: ok = take_u32(u, y.id); break;
                    case y_name: ok = take_str(u, y.name); break;
                    case y_region: ok = take_str(u, y.region, 64); break;
                    case y_url: ok = take_str(u, y.url, 512); break;
                    case y_key: ok = key = take_key(u, y.key); break;
                    case y_udp:
                    {
                        uint8_t flag = 0;
                        ok = take_u8(u, flag);
                        y.udp = flag != 0;
                        break;
                    }
                    default: break;
                }
                if (!ok)
                    return false;
            }
            if (x.bad() || !key || y.id == 0 || out.relays.size() >= 256)
                return false;
            out.relays.push_back(std::move(y));
        }
        else if (f == n_filtered)
        {
            uint8_t flag = 0;
            if (!take_u8(v, flag))
                return false;
            out.filtered = flag != 0;
        }
        else if (f == n_inbound)
        {
            inbound_rule a;
            reader x(v);
            uint16_t g = 0;
            std::string_view u;
            bool src = false;
            while (x.next(g, u))
            {
                bool ok = true;
                switch (g)
                {
                    case i_src: ok = src = take_block(u, a.src); break;
                    case i_proto: ok = take_u8(u, a.proto); break;
                    case i_lo: ok = take_u16(u, a.lo); break;
                    case i_hi: ok = take_u16(u, a.hi); break;
                    case i_member: ok = take_u32(u, a.member); break;
                    case i_dst: ok = take_block(u, a.dst); break;
                    default: break;
                }
                if (!ok)
                    return false;
            }
            // A rule is a source and a range that is one; a node keeps at most what a netmap of its size holds.
            if (x.bad() || !src || a.lo > a.hi || out.inbound.size() >= 65536)
                return false;
            out.inbound.push_back(a);
        }
    }
    return !r.bad();
}

std::string encode(const report& rep)
{
    std::string o;
    writer w(o);
    for (const std::string& e : rep.endpoints)
        w.str(r_endpoint, e);
    return o;
}

bool decode(std::string_view b, report& out)
{
    out = report{};
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
        if (f == r_endpoint)
        {
            std::string e;
            if (!take_str(v, e) || out.endpoints.size() >= 64)
                return false;
            out.endpoints.push_back(std::move(e));
        }
    return !r.bad();
}

std::string encode(const std::vector<relay_member>& members)
{
    std::string o;
    writer w(o);
    for (const relay_member& m : members)
    {
        std::string inner;
        writer x(inner);
        x.u32(mm_id, m.id);
        x.key(mm_machine, m.machine);
        x.key(mm_node, m.node);
        w.bytes(m_member, inner);
    }
    return o;
}

bool decode(std::string_view b, std::vector<relay_member>& out)
{
    out.clear();
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
    {
        if (f != m_member)
            continue;
        relay_member m;
        reader x(v);
        uint16_t g = 0;
        std::string_view u;
        bool key = false;
        while (x.next(g, u))
            if ((g == mm_id && !take_u32(u, m.id)) || (g == mm_machine && !(key = take_key(u, m.machine))) ||
                (g == mm_node && !take_key(u, m.node)))
                return false;
        if (x.bad() || !key || m.id == 0)
            return false;
        out.push_back(m);
    }
    return !r.bad();
}

namespace
{

bool take_id(std::string_view v, session_id& out)
{
    if (v.size() != out.size())
        return false;
    std::memcpy(out.data(), v.data(), out.size());
    return true;
}

std::string_view id_view(const session_id& id)
{
    return {reinterpret_cast<const char*>(id.data()), id.size()};
}

}   // namespace

std::string encode(const std::vector<udp_session>& sessions)
{
    std::string o;
    writer w(o);
    for (const udp_session& s : sessions)
    {
        std::string inner;
        writer x(inner);
        x.bytes(ss_id, id_view(s.id));
        x.u16(ss_port_a, s.port_a);
        x.u16(ss_port_b, s.port_b);
        x.key(ss_disco_a, s.disco_a);
        x.key(ss_disco_b, s.disco_b);
        x.u64(ss_expires, s.expires);
        w.bytes(s_session, inner);
    }
    return o;
}

bool decode(std::string_view b, std::vector<udp_session>& out)
{
    out.clear();
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
    {
        if (f != s_session)
            continue;
        udp_session s;
        reader x(v);
        uint16_t g = 0;
        std::string_view u;
        bool id = false;
        while (x.next(g, u))
        {
            bool ok = true;
            switch (g)
            {
                case ss_id: ok = id = take_id(u, s.id); break;
                case ss_port_a: ok = take_u16(u, s.port_a); break;
                case ss_port_b: ok = take_u16(u, s.port_b); break;
                case ss_disco_a: ok = take_key(u, s.disco_a); break;
                case ss_disco_b: ok = take_key(u, s.disco_b); break;
                case ss_expires: ok = take_u64(u, s.expires); break;
                default: break;
            }
            if (!ok)
                return false;
        }
        if (x.bad() || !id || !s.port_a || !s.port_b || out.size() >= 65536)
            return false;
        out.push_back(s);
    }
    return !r.bad();
}

std::string encode(const session_offer& o)
{
    std::string out;
    writer w(out);
    w.u32(f_peer, o.peer);
    w.u32(f_relay, o.relay);
    w.u16(f_port, o.port);
    w.bytes(f_id, id_view(o.id));
    w.u64(f_expires, o.expires);
    return out;
}

bool decode(std::string_view b, session_offer& out)
{
    out = session_offer{};
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
    {
        bool ok = true;
        switch (f)
        {
            case f_peer: ok = take_u32(v, out.peer); break;
            case f_relay: ok = take_u32(v, out.relay); break;
            case f_port: ok = take_u16(v, out.port); break;
            case f_id: ok = take_id(v, out.id); break;
            case f_expires: ok = take_u64(v, out.expires); break;
            default: break;
        }
        if (!ok)
            return false;
    }
    return !r.bad() && out.peer != 0;
}

std::string encode(const std::vector<ip_block>& addresses)
{
    std::string o;
    writer w(o);
    for (const ip_block& a : addresses)
        w.block(x_address, a);
    return o;
}

bool decode(std::string_view b, std::vector<ip_block>& addresses)
{
    addresses.clear();
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
    {
        ip_block a;
        if (f != x_address)
            continue;
        if (!take_block(v, a) || addresses.size() >= 256)
            return false;
        addresses.push_back(a);
    }
    return !r.bad();
}

std::string encode(const member_cert& c)
{
    std::string o;
    writer w(o);
    w.str(c_name, c.name);
    w.str(c_cert, c.cert);
    w.str(c_key, c.key);
    w.str(c_refusal, c.refusal);
    return o;
}

bool decode(std::string_view b, member_cert& out)
{
    out = member_cert{};
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
    {
        // A chain and its key are a few kilobytes; anything past 64 KiB is no certificate.
        if (v.size() > 64 * 1024)
            return false;
        if (f == c_name)
            out.name = std::string(v);
        else if (f == c_cert)
            out.cert = std::string(v);
        else if (f == c_key)
            out.key = std::string(v);
        else if (f == c_refusal)
            out.refusal = std::string(v);
    }
    return !r.bad() && (out.refusal.empty() ? !out.name.empty() && !out.cert.empty() && !out.key.empty() : true);
}

std::string encode_ask(uint32_t peer)
{
    return encode_home(peer);
}

bool decode_ask(std::string_view b, uint32_t& peer)
{
    return decode_home(b, peer) && peer != 0;
}

std::string encode_home(uint32_t relay)
{
    std::string o;
    writer w(o);
    w.u32(o_relay, relay);
    return o;
}

bool decode_home(std::string_view b, uint32_t& relay)
{
    relay = 0;
    reader r(b);
    uint16_t f = 0;
    std::string_view v;
    while (r.next(f, v))
        if (f == o_relay && !take_u32(v, relay))
            return false;
    return !r.bad();
}

std::string frame(kind k, std::string_view body)
{
    std::string o;
    put_u32(o, static_cast<uint32_t>(body.size() + 1));
    o += static_cast<char>(k);
    o.append(body);
    return o;
}

bool message_reader::feed(std::string_view bytes)
{
    if (m_bad)
        return false;
    if (m_at > 0 && m_at == m_in.size())
    {
        m_in.clear();
        m_at = 0;
    }
    m_in.append(bytes);
    if (m_in.size() - m_at >= 4 && get_u32(m_in, m_at) > max_message)
    {
        m_bad = true;
        m_in.clear();
        m_at = 0;
        return false;
    }
    return true;
}

bool message_reader::next(kind& k, std::string& body)
{
    if (m_bad || m_in.size() - m_at < 4)
        return false;
    const uint32_t len = get_u32(m_in, m_at);
    if (len == 0 || len > max_message)
    {
        m_bad = true;
        return false;
    }
    if (m_in.size() - m_at - 4 < len)
        return false;
    k = static_cast<kind>(static_cast<uint8_t>(m_in[m_at + 4]));
    body.assign(m_in, m_at + 5, len - 1);
    m_at += 4 + len;
    if (m_at == m_in.size())
    {
        m_in.clear();
        m_at = 0;
    }
    else if (m_at > (1u << 16) && m_at * 2 > m_in.size())
    {
        m_in.erase(0, m_at);
        m_at = 0;
    }
    // The next length is checked as soon as it is whole.
    if (m_in.size() - m_at >= 4 && get_u32(m_in, m_at) > max_message)
        m_bad = true;
    return true;
}

}   // namespace socketley::mesh
