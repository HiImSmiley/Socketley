#include "smb_listener.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <time.h>

#include <deque>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_set>

#include "../../../shared/net/conn_handover.h"
#include "../../../shared/net/peer_address.h"
#include "../../../shared/net/quic_relay.h"
#include "../../../shared/util/logging.h"
#if SOCKETLEY_HTTP3
#include "../../../shared/net/quic_conn.h"
#include "../../../shared/net/quic_streams.h"
#endif

namespace socketley::storage::smb
{

namespace
{

std::string peer_text(const sockaddr_storage& ss)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&ss);
        ::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf);
        return std::string(buf) + ":" + std::to_string(ntohs(a->sin_port));
    }
    if (ss.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&ss);
        ::inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf);
        return "[" + std::string(buf) + "]:" + std::to_string(ntohs(a->sin6_port));
    }
    return "local";
}

uint64_t filetime_now()
{
    timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    return 116444736000000000ull + static_cast<uint64_t>(ts.tv_sec) * 10000000ull + static_cast<uint64_t>(ts.tv_nsec) / 100;
}

}   // namespace

#if SOCKETLEY_HTTP3

// ─── SMB over QUIC ──────────────────────────────────────────────────────────
//
// The client opens one stream both ways and sends on it the frames it would send on TCP, each behind its 4-byte length
// (MS-SMB2 2.1). Any other stream it opens is stopped. What a frame waits on holds the stream's window: bytes taken in
// while the connection is busy are not given back until it takes frames again, so a client is held as a TCP one is by
// the reads it is not given. An answer stays here until QUIC has it acknowledged, since a lost packet is sent again.
// No 0-RTT: the endpoint never takes early data, and SMB's requests are not safe to replay (share_P76 5.3).
//
// TLS 1.3 under QUIC has the server prove its name and hides the sign-in from whoever records it, which is why a peer
// on the internet is served here and refused on the TCP port. A share's `from` still holds, by the peer's address.

class quic_side final : public quic::stream_user
{
public:
    explicit quic_side(listener& l) : m_l(l), m_streams(*this, options()) {}

    quic::app& app() { return m_streams; }

    bool opened(quic::conn& qc) override
    {
        auto c = std::make_unique<qconn>();
        c->qc = &qc;
        qconn* raw = c.get();
        std::weak_ptr<bool> alive = c->alive;
        auto send = [this, raw, alive](std::string frame)
        {
            if (alive.expired())
                return;
            queue(*raw, std::move(frame));
        };
        quic::streams::set_state(qc, std::move(c));
        raw->smb = m_l.open_connection(peer_text(qc.remote), send, send, [this, raw, alive]()
        {
            if (!alive.expired())
                serve(*raw);
        });
        // The state is the connection's now (set_state took it): `raw` is what names it.
        raw->smb->set_wan(is_public_address(reinterpret_cast<const sockaddr*>(&qc.remote)));
        // Bound as a channel of another connection's session: from its next frame on, that connection takes them.
        raw->smb->set_on_bound([raw, alive](std::shared_ptr<connection> primary, uint32_t channel)
        {
            if (alive.expired())
                return;
            raw->bound_to = std::move(primary);
            raw->bound_channel = channel;
        });
        if (m_l.m_on_accept)
            m_l.m_on_accept();
        m_all.insert(raw);
        return true;
    }

    size_t data(quic::conn& qc, int64_t sid, const uint8_t* d, size_t n, bool fin) override
    {
        qconn* c = of(qc);
        if (!c)
            return n;
        // The client's first stream both ways is the conversation (the options take no other).
        c->sid = sid;
        if (!c->held.empty())
        {
            // Answers given before the stream was known go first.
            for (std::string& f : c->held)
                m_streams.write(qc, sid, std::move(f));
            c->held.clear();
        }
        // Relayed: the bytes go to the client's shard as they came, the window given back while the pair keeps up.
        if (auto p = c->pump.lock())
        {
            p->queue_out(std::string(reinterpret_cast<const char*>(d), n));
            m_l.m_pumps->flush(p);
            if (p->unsent() <= pump_window)
                return n;
            c->owed += n;
            return 0;
        }
        c->in.append(reinterpret_cast<const char*>(d), n);
        c->owed += n;
        if (fin)
            c->fin = true;
        serve(*c, false);
        if (!c->pump.expired())
            return static_cast<size_t>(std::exchange(c->owed, 0));
        // The window is given back now for what was taken while frames are taken; a busy connection keeps it owed.
        if (c->smb && c->smb->busy())
            return 0;
        return static_cast<size_t>(std::exchange(c->owed, 0));
    }

    void drained(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid)
        {
            resume_pump(*c);
            maybe_end(*c);
        }
    }

    void writable(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid)
            resume_pump(*c);
    }

    void stream_closed(quic::conn& qc, int64_t sid) override
    {
        // The conversation's stream over both ways is the connection over.
        if (qconn* c = of(qc); c && sid == c->sid && !qc.closing)
            quic::close(qc, 0);
    }

    void reset(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid && !qc.closing)
            quic::close(qc, 0);
    }

    void closed(quic::conn& qc) override
    {
        qconn* c = of(qc);
        if (!c)
            return;
        m_all.erase(c);
        *c->alive = false;
        // A relayed one's pair closed, which ends it at its shard as a lost connection would.
        if (auto p = c->pump.lock(); p && m_l.m_pumps)
            m_l.m_pumps->close_conn(p);
        // Every open file's writes committed as a close would, then nothing more of it answered; a channel's going
        // leaves the session to the others, and the connection's own too while a channel is left.
        if (auto smb = std::move(c->smb))
        {
            if (c->channel)
                smb->channel_gone(c->channel);
            else if (!smb->primary_gone())
                smb->closing();
        }
        c->held.clear();
    }

    size_t connections() const { return m_all.size(); }
    size_t sessions() const
    {
        size_t n = 0;
        // A channel's connection is its session's, counted where it began unless that one is gone.
        for (const qconn* c : m_all)
            if (c->smb && (!c->channel || !c->smb->primary_alive()))
                n += c->smb->sessions();
        return n;
    }
    void tick()
    {
        // Taken first: a tick may end its connection.
        const std::vector<qconn*> all(m_all.begin(), m_all.end());
        for (qconn* c : all)
            if (m_all.count(c) && c->smb && (!c->channel || !c->smb->primary_alive()))
                c->smb->tick();
    }

private:
    // An application code that stops a stream the conversation is not on.
    static constexpr uint64_t stream_refused = 1;
    // What a relayed connection may hold unsent either way before the other side waits for it.
    static constexpr size_t pump_window = 8u << 20;
    // The unparsed bytes kept at the front of `in` before they are moved down.
    static constexpr size_t compact_at = 1u << 20;

    static quic::stream_options options()
    {
        quic::stream_options o;
        o.alpn = "smb";
        o.max_peer_bidi = 1;
        o.peer_uni = false;
        o.refuse_code = stream_refused;
        o.no_error = 0;
        return o;
    }

    struct qconn final : quic::app_conn
    {
        quic::conn* qc{nullptr};
        std::shared_ptr<connection> smb;
        int64_t sid{-1};
        // What came in on the stream from `off` on, and the bytes taken whose window is not given back yet.
        std::string in;
        size_t off{0};
        uint64_t owed{0};
        bool fin{false};
        // Answers given before the client's stream was there to carry them.
        std::deque<std::string> held;
        // Whether its shard is decided (by its first SMB2 NEGOTIATE), and, when another shard's, the local end of the
        // pair its bytes go by.
        bool decided{false};
        std::weak_ptr<http::server_conn> pump;
        // Bound to another connection's session (multichannel): its channel there, and the binding that finished.
        uint32_t channel{0};
        std::shared_ptr<connection> bound_to;
        uint32_t bound_channel{0};
        bool ending{false};
        // Cleared when the connection goes, so an answer the store gives later finds nothing to write to.
        std::shared_ptr<bool> alive = std::make_shared<bool>(true);
        ~qconn() override { *alive = false; }
    };

    static qconn* of(quic::conn& qc) { return static_cast<qconn*>(quic::streams::state_of(qc)); }

    void queue(qconn& c, std::string frame)
    {
        // An empty frame is a conversation that cannot go on: what was answered goes, then the connection. An answer
        // stays with the stream until QUIC has it acknowledged, since a lost packet is sent again.
        if (frame.empty())
            c.ending = true;
        else if (c.sid < 0)
            c.held.push_back(std::move(frame));
        else
            m_streams.write(*c.qc, c.sid, std::move(frame));
        maybe_end(c);
    }

    // A relay held back while QUIC had its answers unacknowledged reads its shard's again once they are back under
    // the pump's window.
    void resume_pump(qconn& c)
    {
        if (auto p = c.pump.lock(); p && p->waiting && c.sid >= 0 && m_streams.unacked(*c.qc, c.sid) <= pump_window)
        {
            p->waiting = false;
            m_l.m_pumps->resume(p);
        }
    }

    void maybe_end(qconn& c)
    {
        const bool answered = c.held.empty() && (c.sid < 0 || m_streams.unacked(*c.qc, c.sid) == 0);
        if ((c.ending || (c.fin && c.off == c.in.size() && c.smb && !c.smb->busy() && c.smb->pending() == 0)) &&
            answered && !c.qc->closing && !c.qc->dead)
            quic::close(*c.qc, 0);
    }

    // The frames that came, handed on while the connection takes them; `give` when the window owed is given back
    // here, which data() does by its answer instead.
    void serve(qconn& c, bool give = true)
    {
        // The first SMB2 NEGOTIATE decides the shard, as on the TCP port: a client another shard serves is relayed
        // there, so its sessions -- and every channel bound to one -- are found where they are.
        if (!c.decided && m_l.m_box)
        {
            const std::string_view rest = std::string_view(c.in).substr(c.off);
            size_t len = 0;
            const frame_status f = frame_length(rest, connection::max_frame_signing_in, len);
            if (f == frame_status::need_more || (f == frame_status::ok && rest.size() < 4 + len))
                return;
            const std::string_view fr = f == frame_status::ok ? rest.substr(4, len) : std::string_view{};
            if (!(fr.size() >= 4 && fr.substr(0, 4) == std::string_view("\xFFSMB", 4)))
            {
                c.decided = true;
                if (const auto to = m_l.owner_of(fr); to && *to != m_l.m_shard && relay(c, *to))
                    return;
            }
        }
        while (c.smb && !c.ending && !c.smb->busy())
        {
            if (c.bound_to)
            {
                c.smb = std::move(c.bound_to);
                c.channel = c.bound_channel;
            }
            const std::string_view rest = std::string_view(c.in).substr(c.off);
            size_t len = 0;
            const frame_status f = frame_length(rest, c.smb->frame_max(), len);
            if (f == frame_status::need_more || (f == frame_status::ok && rest.size() < 4 + len))
                break;
            if (f == frame_status::bad)
            {
                c.ending = true;
                break;
            }
            std::string frame;
            size_t at = 0;
            if (c.off == 0 && rest.size() == 4 + len)
            {
                // The bytes hold the one frame: moved on whole rather than copied.
                frame = std::move(c.in);
                c.in.clear();
                at = 4;
            }
            else
            {
                frame.assign(rest.substr(4, len));
                c.off += 4 + len;
            }
            if (c.off == c.in.size())
            {
                c.in.clear();
                c.off = 0;
            }
            if (c.channel)
                c.smb->take_on(c.channel, std::move(frame), at);
            else
                c.smb->take(std::move(frame), at);
            // take() may have ended the connection, whose state then is gone.
            if (!c.smb)
                return;
        }
        if (c.off >= compact_at)
        {
            c.in.erase(0, c.off);
            c.off = 0;
        }
        maybe_end(c);
        if (give && c.owed && c.smb && !c.smb->busy() && !c.qc->dead && c.sid >= 0)
            m_streams.give(*c.qc, c.sid, static_cast<size_t>(std::exchange(c.owed, 0)));
    }

    // The local end of a relayed connection's pair: what its shard answers goes onto the QUIC stream.
    struct pump_conn final : http::server_conn
    {
        qconn* q{nullptr};
        std::weak_ptr<bool> q_alive;
    };
    class pump_hooks final : public http::conn_hooks
    {
    public:
        explicit pump_hooks(quic_side& s) : m_s(s) {}
        std::shared_ptr<http::server_conn> make_conn() override { return std::make_shared<pump_conn>(); }
        void accepted(const std::shared_ptr<http::server_conn>& c) override
        {
            auto* p = static_cast<pump_conn*>(c.get());
            if (qconn* q = std::exchange(m_s.m_binding, nullptr))
            {
                p->q = q;
                p->q_alive = q->alive;
                q->pump = c;
            }
        }
        void serve(const std::shared_ptr<http::server_conn>& c) override
        {
            auto* p = static_cast<pump_conn*>(c.get());
            if (p->q_alive.expired() || p->in.empty())
            {
                p->in.clear();
                return;
            }
            qconn& q = *p->q;
            std::string bytes(p->in.view());
            p->in.clear();
            if (q.sid < 0)
                q.held.push_back(std::move(bytes));
            else
                m_s.m_streams.write(*q.qc, q.sid, std::move(bytes));
            // Read no more of the shard's answers while QUIC has this many unacknowledged.
            if (q.sid >= 0 && m_s.m_streams.unacked(*q.qc, q.sid) > pump_window)
                p->waiting = true;
            if (!q.qc->dead)
                quic::touch(*q.qc);
        }
        bool written(const std::shared_ptr<http::server_conn>& c) override
        {
            // The client's bytes drained into the pair: the window held back for them given now.
            auto* p = static_cast<pump_conn*>(c.get());
            if (p->q_alive.expired())
                return false;
            qconn& q = *p->q;
            if (q.owed && p->unsent() <= pump_window && !q.qc->dead && q.sid >= 0)
                m_s.m_streams.give(*q.qc, q.sid, static_cast<size_t>(std::exchange(q.owed, 0)));
            return false;
        }
        void closing(const std::shared_ptr<http::server_conn>& c) override
        {
            // Its shard ended it: so ends the QUIC connection, once what it answered is out.
            auto* p = static_cast<pump_conn*>(c.get());
            if (p->q_alive.expired())
                return;
            qconn& q = *p->q;
            q.ending = true;
            m_s.maybe_end(q);
        }
    private:
        quic_side& m_s;
    };

    // `c` relayed to shard `to`: one end of a socket pair handed there with the preamble and every byte the client
    // sent (its NEGOTIATE first), the other end pumped against the stream here. False, nothing changed, when the
    // shard cannot take it, and the client is served here.
    bool relay(qconn& c, uint32_t to)
    {
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0)
            return false;
        const std::string backlog = quic::relay_preamble(peer_text(c.qc->remote), "smb") + c.in.substr(c.off);
        const bool given = backlog.size() <= handover_box::max_backlog && m_l.m_box->give(m_l.m_box_path(to), sv[0], backlog);
        ::close(sv[0]);
        if (!given)
        {
            ::close(sv[1]);
            return false;
        }
        if (!m_l.m_pumps)
        {
            m_l.m_pump_hooks = std::make_unique<pump_hooks>(*this);
            m_l.m_pumps = std::make_unique<http::conn_server>(m_l.m_loop, &m_l, m_l.m_rt, *m_l.m_pump_hooks, m_l.m_max_conns);
        }
        m_binding = &c;
        m_l.m_pumps->adopt(sv[1], {});
        m_binding = nullptr;
        if (c.pump.expired())
        {
            // The client's shard has its bytes and this side no pair to answer by: the connection cannot go on.
            c.ending = true;
            maybe_end(c);
            return true;
        }
        // Nothing reached this shard's own connection, which goes; the client's bytes are its shard's from here on.
        c.smb.reset();
        c.in.clear();
        c.off = 0;
        if (m_l.m_cfg.counters)
            ++m_l.m_cfg.counters->relayed_to_shard;
        return true;
    }

    listener& m_l;
    quic::streams m_streams;
    std::unordered_set<qconn*> m_all;
    qconn* m_binding{nullptr};
};

quic::app& listener::quic_app()
{
    if (!m_quic)
        m_quic = std::make_unique<quic_side>(*this);
    return m_quic->app();
}

#else

class quic_side
{
public:
    size_t connections() const { return 0; }
    size_t sessions() const { return 0; }
    void tick() {}
};

#endif   // SOCKETLEY_HTTP3

listener::listener(event_loop& loop, runtime_instance& rt, fs::backing& store, server_config cfg, size_t max_conns)
    : m_loop(loop), m_rt(rt), m_store(store), m_cfg(std::move(cfg)), m_max_conns(max_conns),
      m_server(loop, this, rt, *this, max_conns)
{
    // The shard's sessions, which a second connection of a client binds to (multichannel).
    if (!m_cfg.sessions)
        m_cfg.sessions = std::make_shared<session_registry>();
}

listener::~listener()
{
    stop();
    m_loop.deregister_owner(this);
}

void listener::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req || m_server.on_cqe(req, cqe) || (m_relay && m_relay->on_cqe(req, cqe)) || (m_pumps && m_pumps->on_cqe(req, cqe)))
        return;
    // A buffer the ring lent to a completion nobody can take is still the ring's.
    m_loop.return_cqe_buf(cqe, req);
}

http::conn_server& listener::relay_server()
{
    if (!m_relay)
    {
        m_relay_hooks = std::make_unique<relay_hooks>(*this);
        m_relay = std::make_unique<http::conn_server>(m_loop, this, m_rt, *m_relay_hooks, m_max_conns);
    }
    return *m_relay;
}

bool listener::listen_relay(const std::string& path, std::string& why)
{
    relay_server();
    if (!m_relay->listen_unix(path, why))
        return false;
    m_relay->start_accepting();
    return true;
}

bool listener::listen(const std::string& host, uint16_t port, std::string& why)
{
    m_cfg.bound = host;
    if (!m_server.listen_tcp(host, port, true, false, why))
        return false;
    m_server.start_accepting();
    return true;
}

bool listener::listen_mesh(const std::string& v4, const std::string& v6, uint16_t port, std::string& why)
{
    m_cfg.bound = v4;
    m_server.set_freebind(true);
    if (!m_server.listen_tcp(v4, port, true, false, why))
        return false;
    if (std::string why6; !v6.empty() && !m_server.listen_tcp(v6, port, true, false, why6))
        LOG_WARN(("SMB on the mesh node's IPv6 address: " + why6 + "; served over IPv4 alone").c_str());
    m_server.start_accepting();
    return true;
}

bool listener::listen_handover(uint32_t shard, uint32_t shards, std::function<std::string(uint32_t)> path_of,
                               std::string& why)
{
    if (shards <= 1)
        return true;
    m_box = std::make_unique<handover_box>(m_loop);
    m_shard = shard;
    m_shards = shards;
    m_box_path = std::move(path_of);
    return m_box->open(m_box_path(shard), [this](int fd, std::string backlog)
    {
        // A relayed connection (its preamble first: the entrance's, or another shard's own QUIC client's) is the relay
        // server's; adopt() closes a descriptor it does not keep, so it is not closed here again.
        m_adopting = true;
        (backlog.starts_with("QUIC-RELAY ") ? relay_server() : m_server).adopt(fd, backlog);
        m_adopting = false;
    }, why);
}

std::optional<uint32_t> listener::owner_of(std::string_view fr) const
{
    // An SMB2 NEGOTIATE (command 0): its ClientGuid (body offset 12) names the client's shard.
    if (m_shards <= 1 || fr.size() < 64 + 28 || fr.substr(0, 4) != std::string_view("\xFESMB", 4) || fr[12] != 0 ||
        fr[13] != 0)
        return std::nullopt;
    uint32_t h = 2166136261u;
    for (const char ch : fr.substr(64 + 12, 16))
        h = (h ^ static_cast<uint8_t>(ch)) * 16777619u;
    return h % m_shards;
}

bool listener::route(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    size_t len = 0;
    const frame_status f = frame_length(c->in, connection::max_frame_signing_in, len);
    if (f == frame_status::need_more || (f == frame_status::ok && c->in.size() < 4 + len))
        return false;
    const std::string_view fr = f == frame_status::ok ? c->in.view(4, len) : std::string_view{};
    // SMB1's multi-protocol NEGOTIATE is answered here first; the SMB2 NEGOTIATE that follows decides.
    if (fr.size() >= 4 && fr.substr(0, 4) == std::string_view("\xFFSMB", 4))
        return false;
    c->routed = true;
    const std::optional<uint32_t> to = owner_of(fr);
    if (!to || *to == m_shard || c->unsent() != 0 || c->in_held)
        return false;
    // A relayed connection goes with its preamble ahead, so the shard it reaches knows it as the relay's.
    const std::string backlog = c->preamble + std::string(c->in.view());
    if (!m_box->give(m_box_path(*to), c->fd, backlog))
        return false;
    server_of(*c).give_away(sc);
    return true;
}

size_t listener::drain_step()
{
    return m_server.close_answered() + (m_relay ? m_relay->close_answered() : 0);
}

void listener::stop()
{
    if (m_box)
        m_box->close();
    m_server.stop();
    // The persistent opens as the connections just closed left them, for the worker that comes next.
    if (m_cfg.durable)
        if (std::string why; !m_cfg.durable->save(why))
            LOG_WARN(("storage: the persistent opens are not written: " + why).c_str());
    if (m_relay)
        m_relay->stop();
}


size_t listener::connections() const
{
    return m_server.size() + (m_relay ? m_relay->size() : 0) + (m_quic ? m_quic->connections() : 0);
}
bool listener::drained() const
{
    return m_server.empty() && (!m_relay || m_relay->empty()) && (!m_quic || m_quic->connections() == 0);
}

void listener::sweep(int64_t now, int64_t idle_secs)
{
    // Durable opens whose clients did not come back in their time.
    if (m_cfg.durable)
    {
        m_cfg.durable->expire(static_cast<uint64_t>(now) * 1000);
        if (std::string why; !m_cfg.durable->save(why))
            LOG_WARN(("storage: the persistent opens are not written: " + why).c_str());
    }
    m_server.sweep(now, idle_secs);
    if (m_relay)
        m_relay->sweep(now, idle_secs);
    if (m_quic)
        m_quic->tick();
    // Taken first: a tick may end its connection, which leaves the server's set of them.
    std::vector<std::shared_ptr<http::server_conn>> all;
    m_server.for_each([&all](const std::shared_ptr<http::server_conn>& c) { all.push_back(c); });
    if (m_relay)
        m_relay->for_each([&all](const std::shared_ptr<http::server_conn>& c) { all.push_back(c); });
    // A connection with channels is ticked once, by its own transport, or by a channel when that is gone.
    for (const auto& c : all)
        if (auto* s = static_cast<conn*>(c.get()); s->smb && !c->dead && (!s->channel || !s->smb->primary_alive()))
            s->smb->tick();
}

size_t listener::sessions() const
{
    size_t n = m_quic ? m_quic->sessions() : 0;
    const auto count = [&n](const std::shared_ptr<http::server_conn>& c)
    {
        const auto* s = static_cast<const conn*>(c.get());
        if (s->smb && (!s->channel || !s->smb->primary_alive()))
            n += s->smb->sessions();
    };
    m_server.for_each(count);
    if (m_relay)
        m_relay->for_each(count);
    return n;
}

// SMB states what invariant (1b) needs: the client's FIN, and whether a request it sent is still to be answered.
bool listener::exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const
{
    const auto* s = static_cast<const conn*>(&c);
    if (!s->smb)
        return false;
    half_closed = c.read_eof || c.eof_seen;
    answer_owed = s->smb->owes_answers();
    return true;
}

void listener::describe(std::vector<session_view>& sessions, std::vector<open_view>& opens) const
{
    const auto each = [&](const std::shared_ptr<http::server_conn>& c)
    {
        const auto* s = static_cast<const conn*>(c.get());
        if (s->smb && !c->dead && (!s->channel || !s->smb->primary_alive()))
            s->smb->describe(sessions, opens);
    };
    m_server.for_each(each);
    if (m_relay)
        m_relay->for_each(each);
}

void listener::gauges(smb_gauges& g) const
{
    const auto each = [&](const std::shared_ptr<http::server_conn>& c)
    {
        const auto* s = static_cast<const conn*>(c.get());
        if (s->smb && !c->dead && (!s->channel || !s->smb->primary_alive()))
            s->smb->gauges(g);
    };
    m_server.for_each(each);
    if (m_relay)
        m_relay->for_each(each);
}

size_t listener::disconnect(std::string_view who)
{
    std::vector<std::shared_ptr<http::server_conn>> all;
    m_server.for_each([&all](const std::shared_ptr<http::server_conn>& c) { all.push_back(c); });
    if (m_relay)
        m_relay->for_each([&all](const std::shared_ptr<http::server_conn>& c) { all.push_back(c); });
    size_t n = 0;
    for (const auto& c : all)
        if (auto* s = static_cast<conn*>(c.get());
            s->smb && !c->dead && (!s->channel || !s->smb->primary_alive()) && s->smb->matches(who))
        {
            // The connection's end closes the socket, whose closing() lets s->smb go while disconnect() runs.
            const auto keep = s->smb;
            keep->disconnect();
            ++n;
        }
    return n;
}

namespace
{

// An answer after what is queued before it, a large one (a READ's) moved rather than copied behind a send in flight.
void send_out(http::server_conn& c, std::string frame)
{
    c.queue_out(std::move(frame));
}

}   // namespace

std::shared_ptr<http::server_conn> listener::make_conn()
{
    return std::make_shared<conn>();
}

bool listener::admits(const sockaddr_storage& peer)
{
    return !is_public_address(reinterpret_cast<const sockaddr*>(&peer));
}

void listener::accepted(const std::shared_ptr<http::server_conn>& sc)
{
    if (m_on_accept)
        m_on_accept();
    auto* c = static_cast<conn*>(sc.get());
    // One another shard handed over is this shard's client's: served here, never handed on.
    if (m_adopting)
        c->routed = true;
    // A connection an entrance relays from QUIC is its client's once the preamble names it (serve()), and only a
    // process of this runtime's own user may hand one over: the node is in the daemon's 0700 directory, and the peer
    // is asked besides.
    if (c->relayed)
    {
        ucred cred{};
        socklen_t len = sizeof cred;
        if (::getsockopt(c->fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0 || cred.uid != ::getuid())
        {
            c->refused = true;
            m_relay->close_conn(sc);
        }
        return;
    }
    // NTLM's exchange can be cracked offline by whoever records it, so a peer on the internet is closed before it
    // negotiates (share_P76 9.1).
    if (!admits(c->peer))
    {
        if (m_refused++ == 0)
            LOG_WARN(("storage: SMB refused a connection from " + peer_text(c->peer) +
                      ", an address on the internet; SMB is served to this machine and private networks only").c_str());
        c->refused = true;
        m_server.close_conn(sc);
        return;
    }
    start_smb(sc, peer_text(c->peer));
}

http::conn_server& listener::server_of(const http::server_conn& c)
{
    return static_cast<const conn&>(c).relayed ? *m_relay : m_server;
}

void listener::start_smb(const std::shared_ptr<http::server_conn>& sc, std::string peer)
{
    auto* c = static_cast<conn*>(sc.get());
    std::weak_ptr<http::server_conn> weak = sc;
    c->smb = open_connection(std::move(peer),
        [weak](std::string frame)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            // An empty frame is a conversation that cannot go on: what was answered goes, then the connection.
            if (frame.empty())
                cc->keep_alive = false;
            else
                send_out(*cc, std::move(frame));
        },
        // An asynchronous answer comes on a turn of its own, so it is sent as it is made.
        [this, weak](std::string frame)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            // An empty frame ends the connection once what was answered has gone, here as within a read.
            if (frame.empty())
                cc->keep_alive = false;
            else
                send_out(*cc, std::move(frame));
            server_of(*cc).flush(cc);
        },
        [this, weak]()
        {
            auto cc = weak.lock();
            if (!cc || cc->dead || !cc->waiting)
                return;
            server_of(*cc).resume(cc);
        });
    // Bound as a channel of another connection's session: from the next frame on, that connection takes this one's.
    c->smb->set_on_bound([weak](std::shared_ptr<connection> primary, uint32_t channel)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        auto* x = static_cast<conn*>(cc.get());
        x->bound_to = std::move(primary);
        x->bound_channel = channel;
    });
}

std::shared_ptr<connection> listener::open_connection(std::string peer, connection::send_fn send,
                                                      connection::send_fn push, std::function<void()> idle)
{
    auto smb = std::make_shared<smb::connection>(m_cfg, m_store, std::move(peer), std::move(send), filetime_now);
    if (m_offload)
        smb->set_offload(m_offload);
    if (m_check_offload)
        smb->set_check_offload(m_check_offload);
    smb->set_work_gate({[this]() { return m_work >= m_store.request_budget() || m_store.congested(); },
                        [this](int by) { work_changed(by); },
                        [this](std::function<void()> fn) { when_open(std::move(fn)); }});
    smb->set_push(std::move(push));
    smb->set_idle_listener(std::move(idle));
    return smb;
}

void listener::serve(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    if (c->refused || c->dead)
        return;
    if (!c->smb && !c->relayed)
        accepted(sc);
    if (!c->smb && c->relayed)
    {
        // `QUIC-RELAY <client> <server name>`, then the client's stream as it came.
        size_t len = 0;
        std::string client, name;
        const auto st = quic::parse_relay_preamble(c->in.view(), len, client, name);
        if (st == quic::preamble_status::need_more)
            return;
        if (st == quic::preamble_status::bad)
        {
            c->keep_alive = false;
            c->in.clear();
            return;
        }
        c->preamble.assign(c->in.view().substr(0, len));
        c->in.consume(len);
        start_smb(sc, client);
    }
    if (!c->smb)
        return;
    // A connection of another shard's client goes there before anything of it is answered here.
    if (m_box && !c->routed && route(sc))
        return;
    // A binding finished: this connection is a channel of the session's now (its own object goes, nothing of it on
    // the stack here).
    if (c->bound_to)
    {
        c->smb = std::move(c->bound_to);
        c->channel = c->bound_channel;
    }
    while (http::conn_server::takes_more(*c) && !c->smb->busy())
    {
        size_t len = 0;
        const frame_status f = frame_length(c->in, c->smb->frame_max(), len);
        if (f == frame_status::need_more || (f == frame_status::ok && c->in.size() < 4 + len))
            break;
        if (f == frame_status::bad)
        {
            c->keep_alive = false;
            c->in.clear();
            break;
        }
        // The frame is handed on in the bytes it was read into when they hold no more than it, or when what follows
        // it is the shorter to copy; a read of a large frame is given room for the next.
        std::string frame;
        size_t off = 0;
        const size_t whole = 4 + len, rest = c->in.size() - whole;
        if (!c->in_held && rest < len)
        {
            std::string next(c->in.view(whole));
            const size_t keep = c->in.capacity();
            size_t front = 0;
            frame = c->in.take_whole(front);
            frame.resize(front + whole);
            c->in = std::move(next);
            if (len >= (1u << 20))
                c->in.reserve(keep);
            off = front + 4;
        }
        else
        {
            frame.assign(c->in.view(4, len));
            c->in.consume(whole);
        }
        if (c->channel)
            c->smb->take_on(c->channel, std::move(frame), off);
        else
            c->smb->take(std::move(frame), off);
    }
    // An answer the store has yet to give holds the connection's reading until it is sent.
    c->waiting = c->smb->busy();
}

void listener::work_changed(int by)
{
    m_work = static_cast<size_t>(static_cast<int64_t>(m_work) + by);
    if (by < 0)
        reopen();
}

void listener::when_open(std::function<void()> fn)
{
    m_open_waiters.push_back(std::move(fn));
    reopen();
}

void listener::reopen()
{
    // Work that ends calls this again; a store without room says when it has some.
    if (m_open_waiters.empty() || m_work >= m_store.request_budget())
        return;
    if (m_store.congested())
    {
        if (!m_room_asked)
        {
            m_room_asked = true;
            m_store.when_uncongested([this]()
            {
                m_room_asked = false;
                reopen();
            });
        }
        return;
    }
    for (auto& fn : std::exchange(m_open_waiters, {}))
        fn();
}

void listener::closing(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    auto smb = std::move(c->smb);
    if (!smb)
        return;
    // A channel's going leaves the session to the others; the connection's own, too, while a channel is left.
    if (c->channel)
        smb->channel_gone(c->channel);
    else if (!smb->primary_gone())
        smb->closing();
}

}   // namespace socketley::storage::smb
