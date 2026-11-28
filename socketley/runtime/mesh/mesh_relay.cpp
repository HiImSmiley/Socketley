#include "mesh_relay.h"
#include "mesh_instance.h"
#include "mesh_registry.h"

#include <algorithm>
#include <filesystem>
#include <cstring>

#include <linux/netfilter.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../shared/net/conntrack.h"
#include "../../shared/persist/private_dir.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/version.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::mesh
{

namespace
{

constexpr size_t max_head = 16 * 1024;

// How often a DERP client is sent a frame when nothing else is, as derper does.
constexpr int64_t derp_keepalive_s = 60;

struct relay_conn : http::server_conn
{
    std::shared_ptr<link> l;
    std::unique_ptr<derp::server_session> derp;
    int64_t derp_sent{0};
};

std::string key_bytes(const noise::key& k)
{
    return std::string(reinterpret_cast<const char*>(k.data()), k.size());
}

}   // namespace

relay_front::relay_front(relay_run& r)
    : run(r), srv(r.m_loop, &r, r.m_owner, *this, r.m_owner.get_max_connections() ? r.m_owner.get_max_connections() : 4096)
{
}

std::shared_ptr<http::server_conn> relay_front::make_conn()
{
    return std::make_shared<relay_conn>();
}

void relay_front::serve(const std::shared_ptr<http::server_conn>& c)
{
    if (static_cast<relay_conn&>(*c).l)
        run.link_bytes(c);
    else if (static_cast<relay_conn&>(*c).derp)
        run.derp_bytes(c);
    else
        run.request(c);
}

bool relay_front::keeps_open(const http::server_conn& c) const
{
    return static_cast<const relay_conn&>(c).l != nullptr || static_cast<const relay_conn&>(c).derp != nullptr;
}

void relay_front::closing(const std::shared_ptr<http::server_conn>& c)
{
    auto& f = static_cast<relay_conn&>(*c);
    if (f.l)
    {
        std::shared_ptr<link> l = std::move(f.l);
        run.link_gone(*l);
    }
    if (f.derp)
        run.derp_gone(*c);
}

relay_run::relay_run(mesh_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_udp_ports(loop, *this), m_udp(m_udp_ports, m_machine), m_netfilter(loop, this)
{
}

relay_run::~relay_run()
{
    m_loop.deregister_owner(this);
}

std::string relay_run::url() const
{
    // Under its first --domain on 443: through the entrance, which passes it through when it ends its own TLS, or on
    // its own port 443. With none, on --bind and its port, in TLS with --tls.
    const std::string port = ":" + std::to_string(m_owner.get_port());
    std::string_view all = m_owner.get_domains();
    const std::string domain(trim_blanks(all.substr(0, all.find(','))));
    if (!domain.empty())
        return "https://" + domain;
    return (m_owner.get_tls() ? "https://" : "http://") + std::string(m_owner.get_bind_address()) + port;
}

bool relay_run::start(std::string& why)
{
    m_loop.register_owner(this);
    m_dir = state_dir(m_owner.get_name());
    if (!private_dir(m_dir, false))
    {
        why = m_dir + " is not a directory of this user's alone";
        return false;
    }
    // A sibling waits for the key shard 0 makes, so the shards never make two.
    if (first_shard() || std::filesystem::exists(m_dir + "/machine.key"))
    {
        if (!load_pair(m_dir + "/machine.key", "the relay's machine key", m_machine, why))
            return false;
        m_have_key = true;
    }
    if (first_shard() && !load_pin(m_dir, m_owner.joins_with(), m_owner.joins_to(), m_pin, why))
        return false;
    // The nodes as the coordination last named them, so a relay that starts while it is away still carries for them.
    std::string saved;
    std::vector<relay_member> members;
    if (read_file(m_dir + "/members", saved, {.missing_ok = true}, nullptr) && decode(saved, members))
        take_members(std::move(members));
    if (!first_shard() || !mesh_instance::udp_range(m_owner.get_udp_relay(), m_udp_first, m_udp_last))
        m_udp_first = m_udp_last = 0;
    m_derp_open = settings::flag("SOCKETLEY_MESH_DERP_OPEN", false);
    if (m_udp_first && settings::flag("SOCKETLEY_MESH_UDP_KERNEL", true))
        kernel_start();
    if (first_shard())
    {
        m_dial = std::make_unique<net::upgrade_dial>(m_loop, this, m_owner, *this);
        if (!m_dial->target(m_pin.to, why))
            return false;
    }
    m_front = std::make_unique<relay_front>(*this);
    if (m_owner.get_tls())
    {
        if (!m_tls.init_server(m_owner.get_cert_path(), m_owner.get_key_path(), m_owner.get_ca_path()))
        {
            why = "--cert " + std::string(m_owner.get_cert_path()) + " and --key " + std::string(m_owner.get_key_path()) +
                  " do not make a certificate to present";
            return false;
        }
        m_front->srv.use_tls(&m_tls);
        m_front->srv.use_kernel_tls(64u << 10);
    }
    if (m_have_key && !open_front(why))
        return false;
    if (m_dial)
        dial();
    arm_tick();
    return true;
}

bool relay_run::sharded() const
{
    return m_owner.get_shards() > 1;
}

bool relay_run::first_shard() const
{
    return m_owner.get_shard_index() == 0;
}

bool relay_run::open_front(std::string& why)
{
    // Behind the entrance where a --domain names it, which ends TLS before it; on --bind where none does; with its own
    // --tls it is the entrance, on every address unless --bind names one.
    if (!m_front->srv.listen_tcp(m_owner.get_bind_address(), m_owner.get_port(), sharded(), /*loopback=*/!m_owner.get_tls(),
                                 why))
        return false;
    m_front->srv.start_accepting();
    return true;
}

void relay_run::follow_shard_zero()
{
    if (!m_have_key)
    {
        std::string why;
        if (!std::filesystem::exists(m_dir + "/machine.key"))
            return;
        if (!load_pair(m_dir + "/machine.key", "the relay's machine key", m_machine, why) || !open_front(why))
        {
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": shard " + std::to_string(m_owner.get_shard_index()) +
                      " does not listen: " + why).c_str());
            m_stopped = true;
            return;
        }
        m_have_key = true;
    }
    // The members as shard 0 last wrote them.
    std::error_code ec;
    const auto at = std::filesystem::last_write_time(m_dir + "/members", ec);
    const int64_t stamp = ec ? 0 : static_cast<int64_t>(at.time_since_epoch().count());
    if (stamp == m_members_stamp)
        return;
    m_members_stamp = stamp;
    std::string saved;
    std::vector<relay_member> members;
    if (read_file(m_dir + "/members", saved, {.missing_ok = true}, nullptr) && decode(saved, members))
        take_members(std::move(members));
}

void relay_run::announce()
{
    m_announce_due = false;
    m_announced = wall::now_sec();
    // To the siblings what this shard holds and, from shard 0, what its peers hold; to the peers what all shards do.
    if (sharded() && !m_owner.note_shard(UINT32_MAX, held(false, true)))
        m_announce_due = true;
    if (!m_peers.empty())
    {
        const std::string mine = held(true, false);
        for (const auto& [id, p] : m_peers)
            if (!peer_send(id, mine))
                m_announce_due = true;
    }
}

std::string relay_run::held(bool with_siblings, bool with_peers) const
{
    std::vector<uint32_t> ids;
    std::vector<std::string> keys;
    for (const auto& [id, weak] : m_links)
        ids.push_back(id);
    for (const auto& [key, weak] : m_derp)
        keys.push_back(key);
    if (with_siblings)
    {
        for (const auto& [id, shard] : m_sibling_links)
            ids.push_back(id);
        for (const auto& [key, shard] : m_sibling_derp)
            keys.push_back(key);
    }
    if (with_peers)
    {
        for (const auto& [id, relay] : m_peer_links)
            ids.push_back(id);
        for (const auto& [key, relay] : m_peer_derp)
            keys.push_back(key);
    }
    std::string out = "H";
    bytes::append32(out, m_owner.get_shard_index());
    bytes::append32(out, static_cast<uint32_t>(ids.size()));
    for (const uint32_t id : ids)
        bytes::append32(out, id);
    bytes::append32(out, static_cast<uint32_t>(keys.size()));
    for (const std::string& key : keys)
        out += key;
    return out;
}

bool relay_run::to_sibling(uint32_t to_id, const std::string& to_key, uint32_t from_id, const noise::key& from_key,
                           std::string_view payload)
{
    uint32_t shard = UINT32_MAX;
    if (const auto it = m_sibling_links.find(to_id); to_id && it != m_sibling_links.end())
        shard = it->second;
    else if (const auto d = m_sibling_derp.find(to_key); to_key.size() == 32 && d != m_sibling_derp.end())
        shard = d->second;
    if (shard == UINT32_MAX)
        return to_peer(to_id, to_key, from_id, from_key, payload);
    std::string out = "P";
    bytes::append32(out, to_id);
    out += to_key.size() == 32 ? to_key : std::string(32, '\0');
    bytes::append32(out, from_id);
    out += key_bytes(from_key);
    out += payload;
    if (m_owner.note_shard(shard, out))
        ++m_shard_c.out;
    else
        ++m_shard_c.lost;
    return true;
}

void relay_run::shard_note(std::string_view payload)
{
    if (payload.empty())
        return;
    // What follows the kind: numbers of four bytes as byte_codec writes them, keys of 32.
    struct
    {
        std::string_view s;
        bool u32(uint32_t& v)
        {
            if (s.size() < 4)
                return false;
            v = bytes::load32(s.data());
            s.remove_prefix(4);
            return true;
        }
        bool take(size_t n, std::string_view& v)
        {
            if (s.size() < n)
                return false;
            v = s.substr(0, n);
            s.remove_prefix(n);
            return true;
        }
    } r{payload.substr(1)};
    if (payload[0] == 'H')
    {
        uint32_t shard = 0, links = 0, derps = 0;
        if (!r.u32(shard) || shard == m_owner.get_shard_index() || !r.u32(links))
            return;
        std::erase_if(m_sibling_links, [&](const auto& e) { return e.second == shard; });
        std::erase_if(m_sibling_derp, [&](const auto& e) { return e.second == shard; });
        for (uint32_t i = 0, id = 0; i < links && r.u32(id); ++i)
            m_sibling_links[id] = shard;
        std::string_view key;
        if (r.u32(derps))
            for (uint32_t i = 0; i < derps && r.take(32, key); ++i)
                m_sibling_derp[std::string(key)] = shard;
        return;
    }
    uint32_t to_id = 0, from_id = 0;
    std::string_view to_key, from_key;
    if (payload[0] != 'P' || !r.u32(to_id) || !r.take(32, to_key) || !r.u32(from_id) || !r.take(32, from_key))
        return;
    const std::string_view packet = r.s;
    ++m_shard_c.in;
    if (deliver_here(to_id, to_key, from_id, from_key, packet))
        return;
    // Shard 0 told its siblings what its peers hold: a packet for one of those goes on to that peer.
    noise::key from{};
    std::memcpy(from.data(), from_key.data(), from.size());
    if (first_shard() && to_peer(to_id, std::string(to_key), from_id, from, packet))
        return;
    ++m_c.unknown;
}

bool relay_run::deliver_here(uint32_t to_id, std::string_view to_key, uint32_t from_id, std::string_view from_key,
                             std::string_view packet)
{
    if (to_id && from_id)
        if (const auto it = m_links.find(to_id); it != m_links.end())
            if (const auto c = it->second.lock(); c && static_cast<relay_conn&>(*c).l)
            {
                if (static_cast<relay_conn&>(*c).l->send_datagram(from_id, packet, c->unsent()))
                {
                    ++m_c.packets;
                    m_c.bytes += packet.size();
                    flush(c);
                }
                else
                    ++m_c.dropped;
                return true;
            }
    if (to_key.size() != 32 || from_key.size() != 32)
        return false;
    if (const auto d = m_derp.find(std::string(to_key)); d != m_derp.end())
        if (const auto dc = d->second.lock(); dc && !dc->dead)
        {
            noise::key from{};
            std::memcpy(from.data(), from_key.data(), from.size());
            derp_deliver(dc, from, packet);
            return true;
        }
    return false;
}

// ─── the relays of this one's region ────────────────────────────────────────

void relay_run::take_peers(std::vector<relay_info> peers)
{
    for (auto it = m_peers.begin(); it != m_peers.end();)
        if (std::none_of(peers.begin(), peers.end(), [&](const relay_info& y) { return y.id == it->first; }))
        {
            if (it->second->dial)
                it->second->dial->stop();
            if (const auto c = it->second->conn.lock(); c && m_front)
                m_front->srv.close_conn(c);
            const uint32_t gone = it->first;
            std::erase_if(m_peer_links, [&](const auto& e) { return e.second == gone; });
            std::erase_if(m_peer_derp, [&](const auto& e) { return e.second == gone; });
            it = m_peers.erase(it);
        }
        else
            ++it;
    m_peer_keys.clear();
    for (relay_info& y : peers)
    {
        m_peer_keys[key_bytes(y.key)] = y.id;
        auto& p = m_peers[y.id];
        if (!p)
            p = std::make_unique<peer>();
        // A peer that comes back under another address or key is dialled there anew.
        if (p->info.url != y.url || p->info.key != y.key)
        {
            if (p->dial)
                p->dial->close();
            p->l.reset();
            p->dial.reset();
        }
        p->info = std::move(y);
    }
    m_announce_due = true;
}

void relay_run::peer_dial(uint32_t id, peer& p)
{
    if (m_stopped || !m_self.id || id <= m_self.id || wall::now_ms() < p.next_ms)
        return;
    std::string why;
    if (!p.dial)
    {
        p.ev = std::make_unique<peer_events>(*this, id);
        p.dial = std::make_unique<net::upgrade_dial>(m_loop, this, m_owner, *p.ev);
        if (!p.dial->target(p.info.url, why))
        {
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the relay " + p.info.name + " of its region is not "
                      "to be dialled at " + p.info.url + ": " + why).c_str());
            p.dial.reset();
            p.next_ms = wall::now_ms() + p.backoff.next();
            return;
        }
    }
    if (!p.dial->idle())
        return;
    p.hs = std::make_unique<noise::ik_handshake>(noise::ik_handshake::initiator(m_machine, p.info.key, upgrade_token));
    hello h;
    h.node_key = m_machine.pub;
    h.hostname = std::string(m_owner.get_hostname().empty() ? m_owner.get_name() : m_owner.get_hostname());
    h.relay = true;
    h.region = std::string(m_owner.get_region());
    std::string msg1;
    if (!p.hs->write_message(encode(h), msg1))
        return;
    p.dial->dial("GET /.mesh/relay HTTP/1.1\r\nUpgrade: " + std::string(upgrade_token) +
                 "\r\nConnection: Upgrade\r\nUser-Agent: socketley/" + std::string(SOCKETLEY_VERSION) +
                 "\r\nMesh-Handshake: " + base64::encode(msg1) + "\r\n");
}

void relay_run::peer_upgraded(uint32_t id, std::string_view head, std::string_view rest)
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end())
        return;
    peer& p = *it->second;
    std::string msg2, payload;
    welcome w;
    noise::cipher_state send, recv;
    if (!p.hs || !base64::decode(header_of(head, "mesh-handshake"), msg2) || !p.hs->read_message(msg2, payload) ||
        !decode(payload, w) || !p.hs->split(send, recv))
    {
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the relay " + p.info.name +
                  "'s answer is not the one its key makes").c_str());
        p.dial->close();
        return;
    }
    p.hs.reset();
    p.l = std::make_unique<link>(true, noise::transport(std::move(send), std::move(recv)), *this);
    p.l->relay_id = id;
    p.l->last_heard = wall::now_sec();
    p.backoff.reset();
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": linked to " + p.info.name + ", a relay of its region").c_str());
    m_announce_due = true;
    if (!rest.empty())
        peer_data(id, rest);
    peer_flush(p);
}

void relay_run::peer_data(uint32_t id, std::string_view bytes)
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end() || !it->second->l)
        return;
    peer& p = *it->second;
    p.l->last_heard = wall::now_sec();
    if (!p.l->feed(bytes))
    {
        p.dial->close();
        return;
    }
    peer_flush(p);
}

void relay_run::peer_gone(uint32_t id, std::string_view why)
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end())
        return;
    peer& p = *it->second;
    if (p.l)
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the link to " + p.info.name + " ended: " +
                  std::string(why)).c_str());
    p.l.reset();
    p.hs.reset();
    std::erase_if(m_peer_links, [&](const auto& e) { return e.second == id; });
    std::erase_if(m_peer_derp, [&](const auto& e) { return e.second == id; });
    p.next_ms = wall::now_ms() + p.backoff.next();
}

void relay_run::peer_flush(peer& p)
{
    if (!p.l || !p.dial || !p.dial->is_upgraded() || !p.l->has_output())
        return;
    std::string out;
    if (!p.l->take(out))
    {
        p.dial->close();
        return;
    }
    p.dial->send(out);
}

bool relay_run::peer_send(uint32_t id, std::string_view note)
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end())
        return false;
    peer& p = *it->second;
    if (p.l)
    {
        p.l->send(kind::relay_note, note);
        peer_flush(p);
        return true;
    }
    if (const auto c = p.conn.lock(); c && !c->dead && static_cast<relay_conn&>(*c).l)
    {
        static_cast<relay_conn&>(*c).l->send(kind::relay_note, note);
        flush(c);
        return true;
    }
    return false;
}

bool relay_run::to_peer(uint32_t to_id, const std::string& to_key, uint32_t from_id, const noise::key& from_key,
                        std::string_view payload)
{
    uint32_t relay = 0;
    if (const auto it = m_peer_links.find(to_id); to_id && it != m_peer_links.end())
        relay = it->second;
    else if (const auto d = m_peer_derp.find(to_key); to_key.size() == 32 && d != m_peer_derp.end())
        relay = d->second;
    if (!relay)
        return false;
    std::string out = "P";
    bytes::append32(out, to_id);
    out += to_key.size() == 32 ? to_key : std::string(32, '\0');
    bytes::append32(out, from_id);
    out += key_bytes(from_key);
    out += payload;
    if (peer_send(relay, out))
        ++m_peer_c.out;
    else
        ++m_peer_c.lost;
    return true;
}

void relay_run::peer_note(uint32_t from, std::string_view payload)
{
    if (payload.empty())
        return;
    const auto u32 = [](std::string_view& s, uint32_t& v) {
        if (s.size() < 4)
            return false;
        v = bytes::load32(s.data());
        s.remove_prefix(4);
        return true;
    };
    std::string_view r = payload.substr(1);
    if (payload[0] == 'H')
    {
        uint32_t ignored = 0, ids = 0, keys = 0;
        if (!u32(r, ignored) || !u32(r, ids))
            return;
        std::erase_if(m_peer_links, [&](const auto& e) { return e.second == from; });
        std::erase_if(m_peer_derp, [&](const auto& e) { return e.second == from; });
        for (uint32_t i = 0, id = 0; i < ids && u32(r, id); ++i)
            if (!m_links.contains(id))
                m_peer_links[id] = from;
        if (u32(r, keys))
            for (uint32_t i = 0; i < keys && r.size() >= 32; ++i, r.remove_prefix(32))
                if (!m_derp.contains(std::string(r.substr(0, 32))))
                    m_peer_derp[std::string(r.substr(0, 32))] = from;
        // The siblings learn what the peer holds from shard 0's next word.
        m_announce_due = m_announce_due || sharded();
        return;
    }
    uint32_t to_id = 0, from_id = 0;
    if (payload[0] != 'P' || !u32(r, to_id) || r.size() < 32)
        return;
    const std::string_view to_key = r.substr(0, 32);
    r.remove_prefix(32);
    if (!u32(r, from_id) || r.size() < 32)
        return;
    const std::string_view from_key = r.substr(0, 32);
    r.remove_prefix(32);
    ++m_peer_c.in;
    if (deliver_here(to_id, to_key, from_id, from_key, r))
        return;
    // Held by a sibling shard: there, and no further.
    noise::key fk{};
    std::memcpy(fk.data(), from_key.data(), fk.size());
    const std::string tk(to_key);
    uint32_t shard = UINT32_MAX;
    if (const auto it = m_sibling_links.find(to_id); to_id && it != m_sibling_links.end())
        shard = it->second;
    else if (const auto d = m_sibling_derp.find(tk); d != m_sibling_derp.end())
        shard = d->second;
    if (shard != UINT32_MAX)
    {
        std::string out = "P";
        bytes::append32(out, to_id);
        out += tk;
        bytes::append32(out, from_id);
        out += key_bytes(fk);
        out += r;
        if (m_owner.note_shard(shard, out))
            ++m_shard_c.out;
        else
            ++m_shard_c.lost;
        return;
    }
    ++m_c.unknown;
}

void relay_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    if (m_dial)
        m_dial->stop();
    for (auto& [id, p] : m_peers)
        if (p->dial)
            p->dial->stop();
    if (m_front)
        m_front->srv.stop();
    m_udp.close();
    if (m_netfilter.is_open())
    {
        size_t ack = 0;
        std::vector<netlink::message> parts = nft::delete_table(m_kernel_table, ack);
        for (const nft::relay_flow& f : m_kernel_flows)
        {
            m_netfilter.ask(ct::forget_udp4(f.a.sin_addr, ntohs(f.a.sin_port), f.local_a, f.port_a), nullptr, nullptr);
            m_netfilter.ask(ct::forget_udp4(f.b.sin_addr, ntohs(f.b.sin_port), f.local_b, f.port_b), nullptr, nullptr);
        }
        m_netfilter.ask_batch(std::move(parts), ack, [this](int, const std::string&) { m_netfilter.close(); });
    }
}

bool relay_run::drained() const
{
    return m_loop.owner_drained(this) && m_udp_ports.drained() && m_netfilter.drained();
}

namespace
{

// The address of this machine a packet toward `to` leaves from, which is the one a node there reached it at.
bool local_toward(const sockaddr_in& to, in_addr& out)
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    sockaddr_in self{};
    socklen_t len = sizeof self;
    const bool ok = ::connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof to) == 0 &&
                    ::getsockname(fd, reinterpret_cast<sockaddr*>(&self), &len) == 0;
    ::close(fd);
    out = self.sin_addr;
    return ok;
}

bool same_flow(const nft::relay_flow& x, const nft::relay_flow& y)
{
    return x.a.sin_addr.s_addr == y.a.sin_addr.s_addr && x.a.sin_port == y.a.sin_port && x.port_a == y.port_a &&
           x.b.sin_addr.s_addr == y.b.sin_addr.s_addr && x.b.sin_port == y.b.sin_port && x.port_b == y.port_b;
}

}   // namespace

void relay_run::kernel_start()
{
    const std::string name(m_owner.get_name());
    std::string forwarding, why;
    if (!read_file("/proc/sys/net/ipv4/ip_forward", forwarding, {.missing_ok = true}, nullptr) || !forwarding.starts_with("1"))
    {
        LOG_INFO(("mesh " + name + ": the process carries every UDP session: this machine does not forward IPv4 "
                  "(net.ipv4.ip_forward), which the kernel's way needs").c_str());
        return;
    }
    if (!m_netfilter.open(NETLINK_NETFILTER, why))
    {
        LOG_INFO(("mesh " + name + ": the process carries every UDP session: " + why).c_str());
        return;
    }
    m_kernel_table = "socketley_mesh_" + name + "_udp";
    auto drops = std::make_shared<std::string>();
    m_kernel_busy = true;
    m_netfilter.ask(nft::dump_chains(),
                    [drops, this](const netlink::header& h) {
                        nft::chain_info c;
                        if (nft::parse_chain(h, c) && c.base && c.policy == 0 /* NF_DROP */ && c.hook == NF_INET_FORWARD &&
                            c.table != m_kernel_table)
                            *drops += (drops->empty() ? "" : ", ") + c.table + " " + c.name;
                    },
                    [drops, name, this](int err, const std::string& text) {
                        m_kernel_busy = false;
                        if (err < 0 || !drops->empty())
                        {
                            LOG_INFO(("mesh " + name + ": the process carries every UDP session: " +
                                      (err < 0 ? "the kernel's tables are not to be read: " + std::string(std::strerror(-err)) +
                                                     (text.empty() ? "" : " (" + text + ")")
                                               : "what the kernel forwards is dropped by " + *drops)).c_str());
                            m_netfilter.close();
                            return;
                        }
                        m_kernel = true;
                    });
}

void relay_run::kernel_tick()
{
    if (!m_kernel || m_kernel_busy || m_stopped)
        return;
    if (m_udp.generation() == m_kernel_generation)
    {
        // The counters, a second old at most when stats are asked.
        auto packets = std::make_shared<uint64_t>(0), bytes = std::make_shared<uint64_t>(0);
        m_kernel_busy = true;
        m_netfilter.ask(nft::dump_rules(m_kernel_table),
                        [packets, bytes](const netlink::header& h) { nft::add_counters(h, *packets, *bytes); },
                        [packets, bytes, this](int err, const std::string&) {
                            m_kernel_busy = false;
                            if (err >= 0)
                            {
                                m_kernel_packets = *packets;
                                m_kernel_bytes = *bytes;
                            }
                        });
        return;
    }
    const uint64_t generation = m_udp.generation();
    std::vector<nft::relay_flow> flows;
    for (const udp_relay::bound_pair& p : m_udp.bound_v4())
    {
        nft::relay_flow f;
        f.a = p.a;
        f.b = p.b;
        f.port_a = p.port_a;
        f.port_b = p.port_b;
        if (local_toward(p.a, f.local_a) && local_toward(p.b, f.local_b))
            flows.push_back(f);
    }
    size_t ack = 0;
    std::vector<netlink::message> parts = nft::replace_relays(m_kernel_table, flows, ack);
    m_kernel_busy = true;
    m_netfilter.ask_batch(std::move(parts), ack, [flows, generation, this](int err, const std::string& text) {
        m_kernel_busy = false;
        if (err < 0)
        {
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the process carries every UDP session from now: the "
                      "kernel took no NAT rules: " + std::strerror(-err) + (text.empty() ? "" : " (" + text + ")")).c_str());
            m_kernel = false;
            return;
        }
        m_kernel_generation = generation;
        m_kernel_before_packets += m_kernel_packets;
        m_kernel_before_bytes += m_kernel_bytes;
        m_kernel_packets = m_kernel_bytes = 0;
        // What the kernel tracks of a flow from before its rules it delivers to the process still; what it tracks of
        // one whose rules are gone it still forwards. Both forgotten, the next packet of each meets the rules as they are.
        const auto forget = [this](const nft::relay_flow& f) {
            m_netfilter.ask(ct::forget_udp4(f.a.sin_addr, ntohs(f.a.sin_port), f.local_a, f.port_a), nullptr, nullptr);
            m_netfilter.ask(ct::forget_udp4(f.b.sin_addr, ntohs(f.b.sin_port), f.local_b, f.port_b), nullptr, nullptr);
            m_netfilter.ask(ct::forget_udp4(f.local_a, f.port_a, f.a.sin_addr, ntohs(f.a.sin_port)), nullptr, nullptr);
            m_netfilter.ask(ct::forget_udp4(f.local_b, f.port_b, f.b.sin_addr, ntohs(f.b.sin_port)), nullptr, nullptr);
        };
        for (const nft::relay_flow& f : flows)
            if (std::none_of(m_kernel_flows.begin(), m_kernel_flows.end(), [&](const auto& o) { return same_flow(o, f); }))
                forget(f);
        for (const nft::relay_flow& o : m_kernel_flows)
            if (std::none_of(flows.begin(), flows.end(), [&](const auto& f) { return same_flow(o, f); }))
                forget(o);
        m_kernel_flows = flows;
    });
}

void relay_run::on_loop_turn()
{
    if (m_dial)
        m_dial->on_loop_turn();
    for (auto& [id, p] : m_peers)
        if (p->dial)
            p->dial->on_loop_turn();
    if (m_announce_due)
        announce();
    if (m_front)
        m_front->srv.on_loop_turn();
    flush_up();
}

void relay_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        tick();
        return;
    }
    if (m_udp_ports.on_cqe(req, cqe->res, m_stopped))
        return;
    if (m_netfilter.on_cqe(req, cqe))
        return;
    if (m_dial && m_dial->on_cqe(req, cqe))
        return;
    for (auto& [id, p] : m_peers)
        if (p->dial && p->dial->on_cqe(req, cqe))
            return;
    if (m_front)
        m_front->srv.on_cqe(req, cqe);
}

void relay_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {1, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void relay_run::tick()
{
    if (m_stopped)
        return;
    const int64_t now = wall::now_sec();
    if (m_up)
    {
        if (now - m_up->last_heard > silent_limit_s)
            m_dial->close();
        else if (now - m_up->last_ping >= ping_every_s)
        {
            m_up->last_ping = now;
            m_up->ping();
            flush_up();
        }
    }
    else if (m_dial && m_dial->idle() && wall::now_ms() >= m_next_dial_ms)
        dial();
    if (m_dial)
        m_dial->trim(now);
    if (!first_shard())
        follow_shard_zero();
    for (auto& [id, p] : m_peers)
    {
        if (p->l)
        {
            if (now - p->l->last_heard > silent_limit_s)
                p->dial->close();
            else if (now - p->l->last_ping >= ping_every_s)
            {
                p->l->last_ping = now;
                p->l->ping();
                peer_flush(*p);
            }
        }
        else
            peer_dial(id, *p);
        if (p->dial)
            p->dial->trim(now);
    }
    if ((sharded() || !m_peers.empty()) && (m_announce_due || now - m_announced >= 5))
        announce();
    m_udp.tick(now);
    kernel_tick();
    std::vector<std::shared_ptr<http::server_conn>> conns;
    m_front->srv.for_each([&](const std::shared_ptr<http::server_conn>& c) {
        if (static_cast<relay_conn&>(*c).l)
            conns.push_back(c);
    });
    for (const auto& c : conns)
    {
        link& l = *static_cast<relay_conn&>(*c).l;
        if (now - l.last_heard > silent_limit_s)
        {
            m_front->srv.close_conn(c);
            continue;
        }
        if (now - l.last_ping >= ping_every_s)
        {
            l.last_ping = now;
            l.ping();
            flush(c);
        }
    }
    for (const auto& [key, weak] : m_derp)
        if (const auto c = weak.lock())
            if (auto& f = static_cast<relay_conn&>(*c); f.derp && now - f.derp_sent >= derp_keepalive_s)
            {
                f.derp_sent = now;
                f.derp->keep_alive(c->out);
                m_front->srv.flush(c);
            }
    m_front->srv.sweep(now, 30);
    m_front->srv.trim(now);
    arm_tick();
}

// ─── the link to the coordination ───────────────────────────────────────────

void relay_run::dial()
{
    if (m_stopped || !m_dial->idle())
        return;
    m_hs = std::make_unique<noise::ik_handshake>(noise::ik_handshake::initiator(m_machine, m_pin.control, upgrade_token));
    hello h;
    h.credential = m_pin.credential;
    // A relay has no WireGuard key; the field every hello carries holds the key it is known by.
    h.node_key = m_machine.pub;
    h.hostname = std::string(m_owner.get_hostname().empty() ? m_owner.get_name() : m_owner.get_hostname());
    h.relay = true;
    h.region = std::string(m_owner.get_region());
    h.url = url();
    h.udp_first = m_udp_first;
    h.udp_last = m_udp_last;
    std::string msg1;
    if (!m_hs->write_message(encode(h), msg1))
    {
        m_why = "the handshake could not be written";
        return;
    }
    m_dial->dial("GET /.mesh HTTP/1.1\r\nUpgrade: " + std::string(upgrade_token) +
                 "\r\nConnection: Upgrade\r\nUser-Agent: socketley/" + std::string(SOCKETLEY_VERSION) +
                 "\r\nMesh-Handshake: " + base64::encode(msg1) + "\r\n");
}

void relay_run::upgraded(std::string_view head, std::string_view rest)
{
    std::string msg2, payload;
    welcome w;
    noise::cipher_state send, recv;
    if (!m_hs || !base64::decode(header_of(head, "mesh-handshake"), msg2) || !m_hs->read_message(msg2, payload) ||
        !decode(payload, w) || !m_hs->split(send, recv))
    {
        m_why = "the coordination's answer is not the one its key makes";
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": " + m_why).c_str());
        m_dial->close();
        return;
    }
    m_hs.reset();
    m_up = std::make_unique<link>(true, noise::transport(std::move(send), std::move(recv)), *this);
    m_up->last_heard = wall::now_sec();
    m_backoff.reset();
    m_self = w;
    m_joined = true;
    m_why.clear();
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a relay of " + w.network + " as " + w.name).c_str());
    // The credential is spent; from here the machine key is what the coordination knows this relay by.
    if (!m_pin.credential.empty())
    {
        std::string why;
        m_pin.spent = m_pin.credential.substr(0, m_pin.credential.find('.'));
        if (save_pin(m_dir, m_pin, why))
            m_pin.credential.clear();
        else
            LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the coordination could not be kept: " + why).c_str());
    }
    if (!rest.empty())
        data(rest);
    flush_up();
}

void relay_run::data(std::string_view bytes)
{
    if (!m_up)
        return;
    m_up->last_heard = wall::now_sec();
    if (!m_up->feed(bytes))
    {
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the coordination broke the protocol: " + m_up->error()).c_str());
        m_dial->close();
        return;
    }
    flush_up();
}

void relay_run::refused(std::string_view status_line, std::string_view body)
{
    const std::string text = std::string(trim_blanks(body.substr(0, body.find('\n'))));
    const std::string why = std::string(status_line) + (text.empty() ? "" : ": " + text);
    // A coordination that follows another says which one answers: that one is dialled next.
    if (std::string no; text.starts_with("follows http") && m_dial->target(text.substr(8), no))
    {
        m_pin.to = text.substr(8);
        m_why = why;
        return;
    }
    if (why != m_why)
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the coordination refused this relay: " + why).c_str());
    m_why = why;
    m_joined = false;
}

void relay_run::gone(std::string_view why)
{
    const bool was = m_up != nullptr;
    m_up.reset();
    m_hs.reset();
    if (m_stopped)
        return;
    if (was)
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the link to the coordination ended: " + std::string(why) +
                  "; the nodes it named are carried for as before").c_str());
    if (m_why.empty() || was)
        m_why = std::string(why);
    m_next_dial_ms = wall::now_ms() + m_backoff.next();
}

void relay_run::goaway(link& l, std::string_view why)
{
    if (&l == m_up.get())
        m_why = std::string(why);
}

void relay_run::flush_up()
{
    if (!m_up || !m_dial || !m_dial->is_upgraded() || !m_up->has_output())
        return;
    std::string out;
    if (!m_up->take(out))
    {
        m_dial->close();
        return;
    }
    m_dial->send(out);
}

void relay_run::message(link& l, kind k, std::string& body)
{
    // A relay of the region says what it holds and sends the packets for what this one holds.
    if (l.relay_id)
    {
        if (k == kind::relay_note)
            peer_note(l.relay_id, body);
        return;
    }
    // Only the coordination names the members and the sessions; a node's link carries packets and nothing else.
    if (&l != m_up.get())
        return;
    if (k == kind::relay_peers)
    {
        netmap m;
        if (first_shard() && decode(body, m))
            take_peers(std::move(m.relays));
        return;
    }
    if (k == kind::sessions)
    {
        std::vector<udp_session> sessions;
        if (decode(body, sessions))
            m_udp.take(sessions, m_udp_first, m_udp_last);
        return;
    }
    if (k != kind::members)
        return;
    std::vector<relay_member> members;
    if (!decode(body, members))
    {
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": a list of members that cannot be read").c_str());
        return;
    }
    if (!replace_file(m_dir + "/members", body, durability::none, nullptr, 0600)) {}
    take_members(std::move(members));
}

void relay_run::take_members(std::vector<relay_member> members)
{
    std::unordered_map<std::string, uint32_t> next;
    m_node_of.clear();
    m_by_node.clear();
    for (const relay_member& m : members)
    {
        next[key_bytes(m.machine)] = m.id;
        m_node_of[m.id] = m.node;
        m_by_node[key_bytes(m.node)] = m.id;
    }
    m_members = std::move(next);
    // A node the coordination no longer names is carried for no longer.
    std::vector<std::shared_ptr<http::server_conn>> out;
    for (const auto& [id, weak] : m_links)
        if (std::none_of(members.begin(), members.end(), [&](const relay_member& m) { return m.id == id; }))
            if (const auto c = weak.lock())
                out.push_back(c);
    if (!m_derp_open)
        for (const auto& [key, weak] : m_derp)
            if (!m_by_node.contains(key))
                if (const auto c = weak.lock())
                    out.push_back(c);
    if (m_front)
        for (const auto& c : out)
            m_front->srv.close_conn(c);
}

// ─── the nodes' links ───────────────────────────────────────────────────────

void relay_run::request(const std::shared_ptr<http::server_conn>& c)
{
    const size_t end = c->in.find("\r\n\r\n");
    if (end == std::string::npos)
    {
        if (c->in.size() > max_head)
            http_answer(*c, 400, "text/plain", "the request head is too long\n");
        return;
    }
    const std::string head(c->in.view(0, end + 2));
    c->in.consume(end + 4);
    const std::string_view line = std::string_view(head).substr(0, head.find("\r\n"));
    if (line.starts_with("GET /.mesh/relay "))
    {
        upgrade(c, head);
        return;
    }
    if (line.starts_with("GET /derp "))
    {
        derp_upgrade(c, head);
        return;
    }
    // What a DERP client asks to learn whether the relay is there and how far: an answer with nothing in it.
    for (const std::string_view path : {"/derp/probe ", "/derp/latency-check "})
        if (line.starts_with("GET " + std::string(path)) || line.starts_with("HEAD " + std::string(path)))
        {
            http_answer(*c, 200, "text/plain", "", "Access-Control-Allow-Origin: *\r\n");
            return;
        }
    http_answer(*c, 404, "text/plain", "this is a socketley mesh relay: nodes of its network link at /.mesh/relay\n");
}

void relay_run::upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head)
{
    if (header_of(head, "upgrade") != upgrade_token)
    {
        http_answer(*c, 426, "text/plain", "a node upgrades to " + std::string(upgrade_token) + "\n");
        return;
    }
    std::string msg1;
    if (!base64::decode(header_of(head, "mesh-handshake"), msg1))
    {
        http_answer(*c, 400, "text/plain", "no Noise handshake in Mesh-Handshake\n");
        return;
    }
    noise::ik_handshake hs = noise::ik_handshake::responder(m_machine, upgrade_token);
    std::string payload;
    hello h;
    if (!hs.read_message(msg1, payload) || !decode(payload, h) || h.version != protocol_version)
    {
        ++m_c.handshakes_failed;
        http_answer(*c, 401, "text/plain", "the handshake is not one this relay takes\n");
        return;
    }
    const auto member = m_members.find(key_bytes(hs.remote_static()));
    // A relay of this one's region dials in under its machine key.
    if (const auto pk = h.relay ? m_peer_keys.find(key_bytes(hs.remote_static())) : m_peer_keys.end();
        member == m_members.end() && pk != m_peer_keys.end())
    {
        welcome w;
        w.st = status::registered;
        w.id = m_self.id;
        w.network = m_self.network;
        std::string msg2;
        noise::cipher_state send, recv;
        if (!hs.write_message(encode(w), msg2) || !hs.split(send, recv))
        {
            http_answer(*c, 500, "text/plain", "the handshake could not be answered\n");
            return;
        }
        auto& f = static_cast<relay_conn&>(*c);
        c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + std::string(upgrade_token) +
                  "\r\nConnection: Upgrade\r\nMesh-Handshake: " + base64::encode(msg2) + "\r\n\r\n";
        m_front->srv.want_kernel_tls(*c);
        f.l = std::make_shared<link>(false, noise::transport(std::move(send), std::move(recv)), *this);
        f.l->relay_id = pk->second;
        f.l->last_heard = wall::now_sec();
        if (auto& p = m_peers[pk->second]; p)
        {
            if (const auto old = p->conn.lock(); old && old != c)
                m_front->srv.close_conn(old);
            p->conn = c;
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": " + p->info.name +
                      ", a relay of its region, linked").c_str());
        }
        m_announce_due = true;
        if (!c->in.empty())
            link_bytes(c);
        return;
    }
    if (member == m_members.end())
    {
        ++m_c.refused;
        http_answer(*c, 403, "text/plain", "this machine is no node of the relay's network\n");
        return;
    }
    welcome w;
    w.st = status::registered;
    w.id = member->second;
    w.network = m_self.network;
    std::string msg2;
    noise::cipher_state send, recv;
    if (!hs.write_message(encode(w), msg2) || !hs.split(send, recv))
    {
        http_answer(*c, 500, "text/plain", "the handshake could not be answered\n");
        return;
    }
    ++m_c.links;
    auto& f = static_cast<relay_conn&>(*c);
    c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + std::string(upgrade_token) +
              "\r\nConnection: Upgrade\r\nMesh-Handshake: " + base64::encode(msg2) + "\r\n\r\n";
    // A link carries packets for as long as the node stays: its send key goes to the kernel at once.
    m_front->srv.want_kernel_tls(*c);
    f.l = std::make_shared<link>(false, noise::transport(std::move(send), std::move(recv)), *this);
    f.l->node_id = w.id;
    f.l->last_heard = wall::now_sec();
    // A second link of the same node takes over; the first is closed.
    if (const auto old = m_links[w.id].lock(); old && old != c)
        m_front->srv.close_conn(old);
    m_links[w.id] = c;
    m_announce_due = sharded() || !m_peers.empty();
    if (!c->in.empty())
        link_bytes(c);
}

void relay_run::link_bytes(const std::shared_ptr<http::server_conn>& c)
{
    std::shared_ptr<link> l = static_cast<relay_conn&>(*c).l;
    l->last_heard = wall::now_sec();
    if (!l->feed(c->in))
    {
        c->in.clear();
        m_front->srv.close_conn(c);
        return;
    }
    c->in.clear();
    flush(c);
}

void relay_run::flush(const std::shared_ptr<http::server_conn>& c)
{
    auto& l = static_cast<relay_conn&>(*c).l;
    if (!l || c->dead || !l->has_output())
        return;
    if (!l->take(c->out))
    {
        m_front->srv.close_conn(c);
        return;
    }
    m_front->srv.flush(c);
}

void relay_run::link_gone(link& l)
{
    if (l.relay_id)
    {
        if (const auto it = m_peers.find(l.relay_id); it != m_peers.end())
        {
            const auto c = it->second->conn.lock();
            if (!c || static_cast<relay_conn&>(*c).l.get() == &l)
            {
                it->second->conn.reset();
                std::erase_if(m_peer_links, [&](const auto& e) { return e.second == l.relay_id; });
                std::erase_if(m_peer_derp, [&](const auto& e) { return e.second == l.relay_id; });
            }
        }
        return;
    }
    const auto it = m_links.find(l.node_id);
    if (it == m_links.end())
        return;
    const auto c = it->second.lock();
    if (!c || static_cast<relay_conn&>(*c).l.get() == &l || static_cast<relay_conn&>(*c).l == nullptr)
    {
        m_links.erase(it);
        m_announce_due = sharded() || !m_peers.empty();
    }
}

// ─── DERP ───────────────────────────────────────────────────────────────────

void relay_run::derp_upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head)
{
    if (!ascii::iequals(header_of(head, "upgrade"), "derp"))
    {
        http_answer(*c, 426, "text/plain", "DERP requires connection upgrade\n");
        return;
    }
    auto& f = static_cast<relay_conn&>(*c);
    // A client that says it needs no answer to its request gets none, and the server's key at once.
    if (header_of(head, "derp-fast-start") != "1")
        c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: " +
                  std::to_string(derp::protocol_version) + "\r\nDerp-Public-Key: " +
                  hex_encode(m_machine.pub.data(), m_machine.pub.size()) + "\r\n\r\n";
    m_front->srv.want_kernel_tls(*c);
    f.derp = std::make_unique<derp::server_session>(m_machine, *this);
    f.derp_sent = wall::now_sec();
    f.derp->begin(c->out);
    if (!c->in.empty())
        derp_bytes(c);
}

void relay_run::derp_bytes(const std::shared_ptr<http::server_conn>& c)
{
    auto& f = static_cast<relay_conn&>(*c);
    m_derp_now = c;
    const bool ok = f.derp->feed(c->in, c->out);
    m_derp_now.reset();
    c->in.clear();
    if (!ok)
    {
        m_front->srv.close_conn(c);
        return;
    }
    m_front->srv.flush(c);
}

bool relay_run::derp_admit(derp::server_session& s)
{
    const std::string key = key_bytes(s.client());
    if (!m_derp_open && !m_by_node.contains(key))
    {
        ++m_c.derp_refused;
        return false;
    }
    // A second connection under the same key takes over, as a second link of a node does.
    if (const auto old = m_derp[key].lock(); old && old != m_derp_now)
        m_front->srv.close_conn(old);
    m_derp[key] = m_derp_now;
    ++m_c.derp_clients;
    m_announce_due = sharded() || !m_peers.empty();
    return true;
}

void relay_run::derp_deliver(const std::shared_ptr<http::server_conn>& c, const noise::key& from, std::string_view bytes,
                             bool flush)
{
    if (c->unsent() > mux::datagram_queue_limit)
    {
        ++m_c.derp_dropped;
        return;
    }
    static_cast<relay_conn&>(*c).derp->deliver(from, bytes, c->out);
    if (flush)
        m_front->srv.flush(c);
    ++m_c.derp_packets;
    m_c.bytes += bytes.size();
}

void relay_run::derp_gone(http::server_conn& c)
{
    auto& f = static_cast<relay_conn&>(c);
    if (!f.derp || !f.derp->ready())
        return;
    const auto it = m_derp.find(key_bytes(f.derp->client()));
    if (it == m_derp.end())
        return;
    const auto held = it->second.lock();
    if (!held || held.get() == &c)
    {
        m_derp.erase(it);
        m_announce_due = sharded() || !m_peers.empty();
    }
}

void relay_run::derp_packet(derp::server_session& s, const noise::key& to, std::string_view bytes)
{
    const std::string key = key_bytes(to);
    // To another DERP client under the sender's key; or to a linked node, under the sender's id as the node knows it.
    if (const auto it = m_derp.find(key); it != m_derp.end())
        if (const auto c = it->second.lock(); c && !c->dead)
        {
            derp_deliver(c, s.client(), bytes, c != m_derp_now);
            return;
        }
    const auto dest = m_by_node.find(key);
    const auto from = m_by_node.find(key_bytes(s.client()));
    if (dest != m_by_node.end() && from != m_by_node.end())
        if (const auto it = m_links.find(dest->second); it != m_links.end())
            if (const auto c = it->second.lock(); c && static_cast<relay_conn&>(*c).l)
            {
                if (static_cast<relay_conn&>(*c).l->send_datagram(from->second, bytes, c->unsent()))
                {
                    ++m_c.derp_packets;
                    m_c.bytes += bytes.size();
                    flush(c);
                }
                else
                    ++m_c.dropped;
                return;
            }
    if ((sharded() || !m_peers.empty()) && to_sibling(dest != m_by_node.end() ? dest->second : 0, key,
                                from != m_by_node.end() ? from->second : 0, s.client(), bytes))
        return;
    ++m_c.unknown;
    if (m_derp_now)
        s.peer_gone(to, derp::gone_not_here, m_derp_now->out);
}

void relay_run::datagram(link& l, uint32_t flow, std::string_view bytes)
{
    if (&l == m_up.get() || l.relay_id)
        return;
    const auto it = m_links.find(flow);
    const auto c = it == m_links.end() ? nullptr : it->second.lock();
    auto* to = c ? static_cast<relay_conn&>(*c).l.get() : nullptr;
    if (!to)
    {
        // A node that is here as a DERP client is given the packet under the sender's WireGuard key.
        const auto node = m_node_of.find(flow), sender = m_node_of.find(l.node_id);
        if (node != m_node_of.end() && sender != m_node_of.end())
            if (const auto d = m_derp.find(key_bytes(node->second)); d != m_derp.end())
                if (const auto dc = d->second.lock(); dc && !dc->dead)
                {
                    derp_deliver(dc, sender->second, bytes);
                    return;
                }
        // A node a sibling shard holds, sent there.
        if ((sharded() || !m_peers.empty()) &&
            to_sibling(flow, node != m_node_of.end() ? key_bytes(node->second) : std::string(), l.node_id,
                                    sender != m_node_of.end() ? sender->second : noise::key{}, bytes))
            return;
        // A node that does not listen here: its home is another relay, or it went.
        ++m_c.unknown;
        return;
    }
    if (!to->send_datagram(l.node_id, bytes, c->unsent()))
    {
        ++m_c.dropped;
        return;
    }
    ++m_c.packets;
    m_c.bytes += bytes.size();
    if (to != &l)
        flush(c);
}

// ─── what it says ───────────────────────────────────────────────────────────

size_t relay_run::conn_count() const
{
    return m_front ? m_front->srv.size() : 0;
}

std::string relay_run::stats() const
{
    return "mesh_mode:relay\nstate:" +
           std::string(!first_shard() ? (m_have_key ? "shard" : "waiting for shard 0") : m_up ? "linked" : m_joined ? "connecting"
                       : m_why.empty() ? "joining" : "refused") +
           (sharded() ? "\nshard_out:" + std::to_string(m_shard_c.out) + "\nshard_in:" + std::to_string(m_shard_c.in) +
                            "\nshard_lost:" + std::to_string(m_shard_c.lost) +
                            "\nsibling_clients:" + std::to_string(m_sibling_links.size() + m_sibling_derp.size())
                      : std::string()) +
           (m_why.empty() ? std::string() : "\nwhy:" + m_why) + "\nnetwork:" + m_self.network + "\nname:" + m_self.name +
           "\nregion:" + std::string(m_owner.get_region()) + "\nurl:" + url() + "\nmembers:" + std::to_string(m_members.size()) +
           "\nrelay_clients:" + std::to_string(m_links.size()) + "\nrelay_links:" + std::to_string(m_c.links) +
           "\nrelay_refused:" + std::to_string(m_c.refused) + "\nhandshakes_failed:" + std::to_string(m_c.handshakes_failed) +
           "\nrelay_packets:" + std::to_string(m_c.packets) + "\nrelay_bytes:" + std::to_string(m_c.bytes) +
           "\nrelay_dropped:" + std::to_string(m_c.dropped) + "\nrelay_unknown:" + std::to_string(m_c.unknown) +
           "\nderp_clients:" + std::to_string(m_derp.size()) + "\nderp_refused:" + std::to_string(m_c.derp_refused) +
           "\nderp_packets:" + std::to_string(m_c.derp_packets) + "\nderp_dropped:" + std::to_string(m_c.derp_dropped) + "\nudp_relay:" +
           (m_udp_first ? std::to_string(m_udp_first) + "-" + std::to_string(m_udp_last) : std::string("off")) +
           "\nudp_sessions:" + std::to_string(m_udp.sessions()) + "\nudp_binds:" + std::to_string(m_udp.c.binds) +
           "\nudp_packets:" + std::to_string(m_udp.c.packets + m_kernel_before_packets + m_kernel_packets) +
           "\nudp_bytes:" + std::to_string(m_udp.c.bytes + m_kernel_before_bytes + m_kernel_bytes) +
           "\nudp_foreign:" + std::to_string(m_udp.c.foreign) + "\nudp_unbound:" + std::to_string(m_udp.c.unbound) +
           "\nudp_refused:" + std::to_string(m_udp.c.refused + m_udp.c.not_opened) +
           "\nudp_kernel:" + (m_kernel ? std::to_string(m_kernel_flows.size()) : std::string("off")) +
           "\nregion_peers:" + std::to_string(m_peers.size()) + "\nregion_linked:" +
           std::to_string(std::count_if(m_peers.begin(), m_peers.end(), [](const auto& e) {
               return e.second->l != nullptr || !e.second->conn.expired();
           })) +
           "\npeer_out:" + std::to_string(m_peer_c.out) + "\npeer_in:" + std::to_string(m_peer_c.in) +
           "\npeer_lost:" + std::to_string(m_peer_c.lost) + "\n";
}

void relay_run::call(uint64_t ticket, std::string_view)
{
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(ticket, request_status::ok,
                                          "1\na relay takes no verbs: socketley stats shows what it carries, and its "
                                          "coordination lists it under `relays`\n");
}

}   // namespace socketley::mesh
