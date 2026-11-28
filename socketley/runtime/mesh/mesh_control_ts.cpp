// A coordination's side of an unchanged Tailscale client: its handshake taken at POST /ts2021, the HTTP/2 it speaks
// inside the records after it, and its two requests -- to register, answered from the same admission a node's hello
// goes through, and for its map, which is the netmap a node of ours is sent, written as Tailscale's JSON.
#include "mesh_control.h"
#include "mesh_control_conn.h"
#include "mesh_instance.h"
#include "mesh_lua.h"
#include "mesh_tailscale.h"

#include "../../shared/http/h2_driver.h"
#include "../../shared/http/hpack.h"
#include "../../shared/net/wg_config.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/keyed_hash.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/wall_clock.h"

#include <algorithm>
#include <chrono>
#include <charconv>

namespace socketley::mesh
{

namespace
{

constexpr size_t ts_max_head = 16 * 1024;
constexpr size_t ts_max_body = 1024 * 1024;
// A map stream that was sent nothing for this long is sent a keep-alive, so the client knows the coordination is there.
constexpr int64_t ts_keep_alive_s = 50;

bool zero_key(const noise::key& k)
{
    for (const uint8_t b : k)
        if (b)
            return false;
    return true;
}

}   // namespace

void control_run::ts_upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head)
{
    const std::string client = client_of(*c, head);
    if (!may_try(c, client, true))
        return;
    std::string init;
    ts::accepted a;
    if (header_of(head, "upgrade") != ts::upgrade_name || !base64::decode(header_of(head, ts::handshake_header), init) ||
        !ts::accept(m_key, init, a))
    {
        ++m_c.handshakes_failed;
        missed(client, "a Tailscale client's handshake that is not one of this network's");
        answer(c, 401, "text/plain", "the handshake is not one this coordination takes: is the client told the right "
                                     "--login-server?\n");
        return;
    }
    if (a.version < ts::oldest_capability)
    {
        answer(c, 400, "text/plain", "this coordination serves Tailscale clients from 1.80 on (capability version " +
                                         std::to_string(ts::oldest_capability) + "); this one speaks " +
                                         std::to_string(a.version) + "\n");
        return;
    }
    auto& f = static_cast<front_conn&>(*c);
    c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + std::string(ts::upgrade_name) +
              "\r\nConnection: upgrade\r\n\r\n" + a.answer;
    f.ts = std::make_unique<ts_session>();
    f.ts->rec = ts::records(std::move(a.send), std::move(a.recv));
    f.ts->machine = a.machine;
    f.ts->version = a.version;
    namespace h2 = socketley::h2;
    auto& s = f.ts->s;
    h2::fit_to_path(s, c->fd);
    s.began = s.window_start = std::chrono::steady_clock::now();
    h2::put_settings(s.ctl, {{h2::MAX_CONCURRENT_STREAMS, s.max_live},
                             {h2::MAX_HEADER_LIST_SIZE, static_cast<uint32_t>(ts_max_head)},
                             {h2::ENABLE_PUSH, 0}});
    h2::put_window_update(s.ctl, 0, h2::conn_window - h2::default_window);
    ++m_c.ts_clients;
    if (!c->in.empty())
        ts_bytes(c);
    else
        ts_schedule(c);
}

void control_run::ts_bytes(const std::shared_ptr<http::server_conn>& c)
{
    namespace h2 = socketley::h2;
    auto& f = static_cast<front_conn&>(*c);
    std::string plain;
    const bool ok = f.ts->rec.open(c->in.view(), plain);
    c->in.clear();
    if (!ok)
    {
        m_front->srv.close_conn(c);
        return;
    }
    struct host
    {
        control_run* run;
        const std::shared_ptr<http::server_conn>& c;
        ts_session& t;

        bool gone() const { return c->dead || !static_cast<front_conn&>(*c).ts; }
        void close_now()
        {
            t.s.dying = true;
            t.s.close_when_flushed = true;
            c->keep_alive = false;
        }
        void want_more() {}
        void conn_error(uint32_t code)
        {
            if (!t.s.goaway_sent)
                h2::put_goaway(t.s.ctl, t.s.last_sid, code);
            t.s.goaway_sent = true;
            close_now();
        }
        void stream_gone(ts_stream* h) { run->ts_forget(c, h->h2s->sid); }
        void body(ts_stream* h, std::string_view d)
        {
            h2::give_back(t.s, static_cast<uint32_t>(d.size()));
            if (h->asked)
                return;
            if (h->body.size() + d.size() > ts_max_body)
            {
                h->asked = true;
                run->ts_answer(c, h->h2s->sid, 413, "text/plain", "a request is at most a megabyte\n", true);
                return;
            }
            h->body.append(d);
            if (h->h2s->remote_closed)
                run->ts_request(c, h->h2s->sid);
        }
        void body_end(ts_stream* h)
        {
            if (!h->asked)
                run->ts_request(c, h->h2s->sid);
        }
        ts_stream* make(uint32_t sid)
        {
            auto& slot = t.owned[sid];
            slot = std::make_unique<ts_stream>();
            return slot.get();
        }
        void start(ts_stream* h, socketley::mux::request& mr, int answer_status)
        {
            if (answer_status != 0)
            {
                h->asked = true;
                run->ts_answer(c, h->h2s->sid, answer_status, "text/plain", "the request could not be read\n", true);
                return;
            }
            h->head = std::move(mr.line);
            if (h->h2s->remote_closed)
                run->ts_request(c, h->h2s->sid);
        }
        void count(h2::event) {}
    } h{this, c, *f.ts};
    f.ts->in_serve = true;
    h2::feed(f.ts->s, f.ts->frag, plain.data(), plain.size(), ts_max_head, h);
    if (!c->dead && f.ts)
    {
        f.ts->in_serve = false;
        ts_schedule(c);
    }
}

void control_run::ts_schedule(const std::shared_ptr<http::server_conn>& c)
{
    namespace h2 = socketley::h2;
    auto& f = static_cast<front_conn&>(*c);
    if (!f.ts || c->dead)
        return;
    auto& s = f.ts->s;
    std::string frames;
    std::vector<uint32_t> ended;
    h2::drain(s, frames, c->unsent(), s.out_high, [](ts_stream*) {}, [&](ts_stream* h) { ended.push_back(h->h2s->sid); },
              [](ts_stream*) {});
    for (const uint32_t sid : ended)
        ts_forget(c, sid);
    if (!frames.empty() && !f.ts->rec.seal(frames, c->out))
    {
        m_front->srv.close_conn(c);
        return;
    }
    if (!c->out.empty())
        m_front->srv.flush(c);
}

void control_run::ts_forget(const std::shared_ptr<http::server_conn>& c, uint32_t sid)
{
    auto& f = static_cast<front_conn&>(*c);
    if (!f.ts)
        return;
    f.ts->s.streams.erase(sid);
    f.ts->owned.erase(sid);
    // The stream its maps went out on ended: the client is gone from the network until it asks again.
    if (f.ts->map_sid == sid)
    {
        f.ts->map_sid = 0;
        ts_offline(c);
    }
}

void control_run::ts_offline(const std::shared_ptr<http::server_conn>& c)
{
    auto& f = static_cast<front_conn&>(*c);
    const uint32_t id = f.ts ? f.ts->node_id : 0;
    const auto it = m_links.find(id);
    if (!id || it == m_links.end())
        return;
    if (const auto held = it->second.lock(); held && held != c)
        return;
    m_links.erase(it);
    m_gone_at[id] = wall::now_sec();
    m_netmap_due = true;
    if (const node_record* off = m_reg.node_by_id(id); off && !m_stopped)
        hook_event(m_owner, "on_mesh_node", off->name, "offline");
}

void control_run::ts_answer(const std::shared_ptr<http::server_conn>& c, uint32_t sid, int status, std::string_view type,
                            std::string_view body, bool end)
{
    namespace h2 = socketley::h2;
    auto& f = static_cast<front_conn&>(*c);
    if (!f.ts)
        return;
    const auto it = f.ts->owned.find(sid);
    if (it == f.ts->owned.end())
        return;
    auto& s = f.ts->s;
    h2::stream& st = *it->second->h2s;
    std::string block;
    if (s.first_block)
    {
        // The table this side's blocks could use is set to nothing, so the peer's needs no tracking.
        block += '\x20';
        s.first_block = false;
    }
    char num[24];
    const auto number = [&](uint64_t v) {
        const auto r = std::to_chars(num, num + sizeof num, v);
        return std::string_view(num, static_cast<size_t>(r.ptr - num));
    };
    socketley::hpack::encode(block, ":status", number(static_cast<uint64_t>(status)));
    socketley::hpack::encode(block, "content-type", type);
    if (end)
        socketley::hpack::encode(block, "content-length", number(body.size()));
    h2::put_header_block(st.hdr, st.sid, block, false, s.peer_max_frame);
    st.os = h2::stream::out_state::body;
    st.tx.assign(body);
    st.tx_off = 0;
    st.end_pending = end;
    h2::enqueue(s, st);
    if (!f.ts->in_serve)
        ts_schedule(c);
}

void control_run::ts_request(const std::shared_ptr<http::server_conn>& c, uint32_t sid)
{
    auto& f = static_cast<front_conn&>(*c);
    const auto it = f.ts->owned.find(sid);
    if (it == f.ts->owned.end())
        return;
    ts_stream& st = *it->second;
    st.asked = true;
    // "POST /machine/map HTTP/1.1", as the driver writes the stream's pseudo-headers.
    const size_t sp1 = st.head.find(' ');
    const size_t sp2 = sp1 == std::string::npos ? sp1 : st.head.find(' ', sp1 + 1);
    const std::string_view path = sp2 == std::string::npos ? std::string_view()
                                                           : std::string_view(st.head).substr(sp1 + 1, sp2 - sp1 - 1);
    if (!serving())
    {
        ts_answer(c, sid, 503, "text/plain", "follows " + leader_url() + "\n", true);
        return;
    }
    if (path == "/machine/register")
        ts_register(c, sid, st.body);
    else if (path == "/machine/map")
        ts_map(c, sid, st.body);
    else
        ts_answer(c, sid, 404, "text/plain", "a Tailscale client registers at /machine/register and asks its map at "
                                             "/machine/map\n", true);
}

void control_run::ts_register(const std::shared_ptr<http::server_conn>& c, uint32_t sid, std::string_view body)
{
    auto& f = static_cast<front_conn&>(*c);
    ts::register_request r;
    if (!ts::parse(body, r))
    {
        ts_answer(c, sid, 400, "text/plain", "the registration is not JSON this coordination reads\n", true);
        return;
    }
    ts::register_answer a;
    const int64_t now = wall::now_sec();
    node_record* known = m_reg.node_by_machine(f.ts->machine);
    if (r.logout)
    {
        // `tailscale logout`: the node's key ends now, and the machine signs in again to come back.
        if (known && !(known->expires && known->expires <= now))
        {
            known->expires = now;
            std::string why;
            if (save(why))
                m_netmap_due = true;
            audit("node.expire", {{"node", known->name}, {"by", known->name}});
        }
        a.expired = true;
        a.user = known ? known->user : std::string();
        ts_answer(c, sid, 200, "application/json", ts::encode(a), true);
        return;
    }
    if (!known && r.auth_key.empty())
    {
        a.error = "this coordination lets a Tailscale client in with a key: tailscale up --login-server <this address> "
                  "--authkey <a key `key create` printed>";
        ts_answer(c, sid, 200, "application/json", ts::encode(a), true);
        return;
    }
    hello h;
    h.credential = r.auth_key;
    h.node_key = r.node_key;
    h.hostname = r.hostname;
    h.os = r.os;
    for (const std::string& t : r.tags)
        h.tags += (h.tags.empty() ? "" : ",") + t;
    h.routes = r.routes;
    // What the client says of its name and tags is taken anew each time it registers, as an edit of a node's is.
    h.sets = known && !r.auth_key.empty() ? 3 : 0;
    std::string refusal;
    const welcome w = admit(h, f.ts->machine, refusal);
    if (!refusal.empty())
    {
        ++m_c.refused;
        missed(client_of(*c, {}), "a Tailscale client's registration of \"" + label_of(r.hostname) + "\" (" + refusal + ")");
        a.error = refusal;
        ts_answer(c, sid, 200, "application/json", ts::encode(a), true);
        return;
    }
    ++m_c.registrations;
    const node_record* n = m_reg.node_by_id(w.id);
    a.authorized = w.st == status::registered;
    a.user = n && !n->user.empty() ? n->user : std::string("tagged-devices");
    a.expired = n && n->expires && n->expires <= now;
    m_netmap_due = true;
    ts_answer(c, sid, 200, "application/json", ts::encode(a), true);
}

void control_run::ts_map(const std::shared_ptr<http::server_conn>& c, uint32_t sid, std::string_view body)
{
    auto& f = static_cast<front_conn&>(*c);
    ts::map_request r;
    if (!ts::parse(body, r))
    {
        ts_answer(c, sid, 400, "text/plain", "the map request is not JSON this coordination reads\n", true);
        return;
    }
    const int64_t now = wall::now_sec();
    node_record* n = m_reg.node_by_machine(f.ts->machine);
    if (!n || n->node != r.node_key || !node_live(*n, now))
    {
        // A machine that is not registered, whose key is another or ran out: it registers again.
        ts_answer(c, sid, 401, "text/plain", "this machine is not registered with the key it names\n", true);
        return;
    }
    f.ts->node_id = n->id;
    if (!zero_key(r.disco_key) && m_disco[n->id] != r.disco_key)
    {
        m_disco[n->id] = r.disco_key;
        m_netmap_due = true;
    }
    if (r.home_relay && m_ts_home[n->id] != r.home_relay)
    {
        m_ts_home[n->id] = r.home_relay;
        m_netmap_due = true;
    }
    if (!r.endpoints.empty() || r.stream)
    {
        std::vector<std::string> eps;
        for (const std::string& e : r.endpoints)
            if (wg::is_endpoint(e) && eps.size() < 16)
                eps.push_back(e);
        auto& have = m_endpoints[n->id];
        if (have != eps)
        {
            have = std::move(eps);
            m_endpoints_due = true;
            m_endpoints_moved.push_back(n->id);
        }
    }
    // What it offers to route (`tailscale set --advertise-routes`, `--advertise-exit-node`) is taken as a node's
    // hello has it taken: through the same admission, where it differs from what the coordination holds.
    if (r.has_hostinfo)
    {
        std::vector<std::string> have, offered;
        for (const route_record& x : m_reg.routes)
            if (x.node == n->id && !x.app)
                have.push_back(block_text(x.prefix));
        for (const ip_block& x : r.routes)
            offered.push_back(block_text(x));
        std::sort(have.begin(), have.end());
        std::sort(offered.begin(), offered.end());
        offered.erase(std::unique(offered.begin(), offered.end()), offered.end());
        if (have != offered)
        {
            hello h;
            h.node_key = n->node;
            h.tags = n->tags;
            h.hub = n->hub;
            h.routes = r.routes;
            std::string refusal;
            const uint32_t id = n->id;
            admit(h, f.ts->machine, refusal);
            n = m_reg.node_by_id(id);
            if (!n)
            {
                ts_answer(c, sid, 401, "text/plain", "this machine is not registered\n", true);
                return;
            }
            m_netmap_due = true;
        }
    }
    if (!r.stream)
    {
        // What it had to say is taken; its map goes out on the stream it holds open.
        ts_answer(c, sid, 200, "application/json", {}, true);
        return;
    }
    // A second connection of the same machine takes over, as a node's second link does.
    if (const auto old = m_links[n->id].lock(); old && old != c)
        m_front->srv.close_conn(old);
    m_links[n->id] = c;
    m_gone_at.erase(n->id);
    f.ts->owned[sid]->map = true;
    f.ts->map_sid = sid;
    f.ts->zstd = r.zstd;
    f.ts->map = {};
    ts_answer(c, sid, 200, "application/json", {}, false);
    hook_event(m_owner, "on_mesh_node", n->name, "online");
    m_netmap_due = true;
    ts_send_map(c, *n);
}

void control_run::ts_send_map(const std::shared_ptr<http::server_conn>& c, const node_record& n)
{
    auto& f = static_cast<front_conn&>(*c);
    if (!f.ts || !f.ts->map_sid || !f.ts->owned.contains(f.ts->map_sid))
        return;
    const auto began = std::chrono::steady_clock::now();
    const int64_t now = wall::now_sec();
    const netmap m = node_live(n, now) ? netmap_for(n) : netmap{};
    ts::map_answer a;
    a.domain = m.domain;
    a.filtered = m.filtered;
    a.inbound = m.inbound;
    a.records = m.records;
    const auto tags_of = [](std::string_view list) {
        std::vector<std::string> out;
        while (!list.empty())
            if (const std::string_view t = trim_blanks(take_item(list)); !t.empty())
                out.emplace_back(t);
        return out;
    };
    a.self.id = n.id;
    a.self.name = n.name;
    a.self.user = n.user;
    a.self.key = n.node;
    a.self.machine = n.machine;
    if (const auto d = m_disco.find(n.id); d != m_disco.end())
        a.self.disco = d->second;
    a.self.v4 = n.v4;
    a.self.v6 = n.v6;
    a.self.tags = tags_of(n.tags);
    a.self.expires = static_cast<uint64_t>(std::max<int64_t>(0, n.expires));
    a.self.created = n.created;
    a.self.online = true;
    if (const auto h = m_ts_home.find(n.id); h != m_ts_home.end())
        a.self.home_relay = h->second;
    // A relay behind an entrance that ends TLS is one a Tailscale client can use; its region is its number here.
    const bool plain = settings::flag("SOCKETLEY_MESH_DERP_PLAIN", false);
    // The relays of one --region are one region of the map, numbered by the first of them, each a node of it: a
    // client takes any one, and the relays forward between them.
    const auto region_of = [&](const relay_info& y) {
        uint32_t first = y.id;
        if (!y.region.empty())
            for (const relay_info& o : m.relays)
                if (o.region == y.region)
                    first = std::min(first, o.id);
        return ts::first_region + first;
    };
    for (const relay_info& y : m.relays)
    {
        const bool tls = y.url.starts_with("https://");
        if (!tls && !(plain && y.url.starts_with("http://")))
            continue;
        ts::map_relay r;
        r.region = region_of(y);
        r.code = y.region.empty() ? y.name : y.region;
        r.name = y.name;
        std::string_view host = std::string_view(y.url).substr(tls ? 8 : 7);
        host = host.substr(0, host.find('/'));
        if (const size_t colon = host.rfind(':'); colon != std::string_view::npos && host.find(']') == std::string_view::npos)
        {
            uint16_t port = 0;
            if (parse_whole(host.substr(colon + 1), port))
                r.port = port;
            host = host.substr(0, colon);
        }
        r.host = std::string(host);
        a.relays.push_back(std::move(r));
    }
    std::stable_sort(a.relays.begin(), a.relays.end(), [](const auto& x, const auto& y) { return x.region < y.region; });
    if (const auto e = m_endpoints.find(n.id); e != m_endpoints.end())
        a.self.endpoints = e->second;
    // What it offered to route and an admin or the rules approved: a client routes what its own node is allowed.
    for (const route_record& x : m_reg.routes)
        if (x.node == n.id && x.approved && !x.app)
            a.self.routes.push_back(x.prefix);
    // The registry's nodes by id, found once for the peers rather than searched for each.
    std::unordered_map<uint32_t, const node_record*> by_id;
    by_id.reserve(m_reg.nodes.size());
    for (const node_record& r : m_reg.nodes)
        by_id.emplace(r.id, &r);
    for (const peer_info& p : m.peers)
    {
        // A static member is its hub's to carry, and no peer a client could reach by itself.
        if (p.member)
            continue;
        ts::map_node x;
        x.id = p.id;
        x.name = p.name;
        x.user = p.user;
        x.key = p.key;
        x.disco = p.disco;
        x.v4 = p.v4;
        x.v6 = p.v6;
        x.routes = p.routes;
        x.endpoints = p.endpoints;
        x.tags = tags_of(p.tags);
        x.online = p.online;
        x.exit = p.exit;
        if (const auto h = m_ts_home.find(p.id); h != m_ts_home.end())
            x.home_relay = h->second;
        if (const auto at = by_id.find(p.id); at != by_id.end())
        {
            const node_record* r = at->second;
            x.machine = r->machine;
            x.created = r->created;
            x.expires = static_cast<uint64_t>(std::max<int64_t>(0, r->expires));
        }
        a.peers.push_back(std::move(x));
    }
    const auto built = std::chrono::steady_clock::now();
    const std::string json = ts::encode_delta(a, f.ts->map);
    const auto us = [](auto d) { return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(d).count()); };
    m_c.map_build_us += us(built - began);
    m_c.map_encode_us += us(std::chrono::steady_clock::now() - built);
    if (json.empty())
    {
        ++m_c.netmaps_unchanged;
        return;
    }
    ts_push(c, json);
}

void control_run::ts_push(const std::shared_ptr<http::server_conn>& c, const std::string& json)
{
    namespace h2 = socketley::h2;
    auto& f = static_cast<front_conn&>(*c);
    if (!f.ts || !f.ts->map_sid)
        return;
    const auto it = f.ts->owned.find(f.ts->map_sid);
    if (it == f.ts->owned.end())
        return;
    f.ts->last_sent = wall::now_sec();
    h2::stream& st = *it->second->h2s;
    if (st.tx_off == st.tx.size())
    {
        st.tx.clear();
        st.tx_off = 0;
    }
    ts::frame_map(st.tx, json, f.ts->zstd);
    h2::enqueue(f.ts->s, st);
    ++m_c.netmaps;
    m_c.netmap_bytes += json.size();
    if (f.ts->map.whole)
    {
        ++m_c.ts_whole;
        m_c.ts_whole_bytes += json.size();
    }
    m_c.ts_peers_changed += f.ts->map.changed;
    if (!f.ts->in_serve)
        ts_schedule(c);
}

void control_run::ts_tick(const std::shared_ptr<http::server_conn>& c, int64_t now)
{
    namespace h2 = socketley::h2;
    auto& f = static_cast<front_conn&>(*c);
    if (!f.ts || !f.ts->map_sid || now - f.ts->last_sent < ts_keep_alive_s)
        return;
    const auto it = f.ts->owned.find(f.ts->map_sid);
    if (it == f.ts->owned.end())
        return;
    f.ts->last_sent = now;
    h2::stream& st = *it->second->h2s;
    if (st.tx_off == st.tx.size())
    {
        st.tx.clear();
        st.tx_off = 0;
    }
    ts::frame_map(st.tx, ts::keep_alive(), f.ts->zstd);
    h2::enqueue(f.ts->s, st);
    ts_schedule(c);
}

}   // namespace socketley::mesh
