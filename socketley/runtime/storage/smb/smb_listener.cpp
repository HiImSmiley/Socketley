#include "smb_listener.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <time.h>

#include <deque>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_set>

#include "../../../shared/net/peer_address.h"
#include "../../../shared/net/quic_relay.h"
#include "../../../shared/util/logging.h"
#if SOCKETLEY_HTTP3
#include "../../../shared/net/quic_conn.h"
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

class quic_side final : public quic::app
{
public:
    explicit quic_side(listener& l) : m_l(l) {}

    std::string_view alpn() const override { return "smb"; }

    bool ready(quic::conn& qc) override
    {
        if (qc.app)
            return true;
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
        c->smb = m_l.open_connection(peer_text(qc.remote), send, send, [this, raw, alive]()
        {
            if (!alive.expired())
                serve(*raw);
        });
        if (m_l.m_on_accept)
            m_l.m_on_accept();
        m_all.insert(raw);
        qc.app = std::move(c);
        return true;
    }

    int64_t data(quic::conn& qc, int64_t sid, const uint8_t* d, size_t n, bool fin) override
    {
        qconn* c = of(qc);
        if (!c || qc.closing)
            return static_cast<int64_t>(n);
        // The client's first stream both ways is the conversation; a second, or one of its own one way, is stopped.
        if ((sid & 0x3) != 0 || (c->sid >= 0 && sid != c->sid))
        {
            ngtcp2_conn_shutdown_stream(qc.q, 0, sid, stream_refused);
            quic::touch(qc);
            return static_cast<int64_t>(n);
        }
        c->sid = sid;
        c->in.append(reinterpret_cast<const char*>(d), n);
        c->owed += n;
        if (fin)
            c->fin = true;
        serve(*c, false);
        // The window is given back now for what was taken while frames are taken; a busy connection keeps it owed.
        if (c->smb && c->smb->busy())
            return 0;
        return static_cast<int64_t>(std::exchange(c->owed, 0));
    }

    int acked(quic::conn& qc, int64_t sid, uint64_t n) override
    {
        qconn* c = of(qc);
        if (!c || sid != c->sid)
            return 0;
        c->acked += n;
        while (!c->tx.empty() && c->acked >= c->tx.front().size())
        {
            const size_t len = c->tx.front().size();
            c->acked -= len;
            c->given -= len;
            c->tx.pop_front();
        }
        maybe_end(*c);
        return 0;
    }

    int closed(quic::conn& qc, int64_t sid, bool, uint64_t, bool, uint64_t) override
    {
        // The conversation's stream over both ways is the connection over.
        if (qconn* c = of(qc); c && sid == c->sid && !qc.closing)
            quic::close(qc, no_error());
        return 0;
    }

    int stopped(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid && !qc.closing)
            quic::close(qc, no_error());
        return 0;
    }

    int unblocked(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid)
            c->blocked = false;
        return 0;
    }

    int64_t next(quic::conn& qc, int64_t& sid, bool& fin, quic::vec* v, size_t n) override
    {
        qconn* c = of(qc);
        if (!c || c->sid < 0 || c->blocked || c->shut || n == 0)
            return 0;
        // What has not been handed to QUIC yet: from `given` bytes into the queue, as many frames as there are vectors.
        size_t skip = c->given, cnt = 0;
        for (std::string& f : c->tx)
        {
            if (skip >= f.size())
            {
                skip -= f.size();
                continue;
            }
            v[cnt].base = reinterpret_cast<uint8_t*>(f.data()) + skip;
            v[cnt].len = f.size() - skip;
            skip = 0;
            if (++cnt == n)
                break;
        }
        if (cnt == 0)
            return 0;
        sid = c->sid;
        fin = false;
        return static_cast<int64_t>(cnt);
    }

    void blocked(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid)
            c->blocked = true;
    }

    void shut_write(quic::conn& qc, int64_t sid) override
    {
        if (qconn* c = of(qc); c && sid == c->sid)
            c->shut = true;
    }

    int wrote(quic::conn& qc, int64_t sid, uint64_t n) override
    {
        if (qconn* c = of(qc); c && sid == c->sid)
            c->given += n;
        return 0;
    }

    bool open_streams(const quic::conn& qc) const override
    {
        const auto* c = static_cast<const qconn*>(qc.app.get());
        return c && c->sid >= 0;
    }

    void gone(quic::conn& qc) override
    {
        qconn* c = of(qc);
        if (!c)
            return;
        m_all.erase(c);
        *c->alive = false;
        // Every open file's writes committed as a close would, then nothing more of it answered.
        if (auto smb = std::move(c->smb))
            smb->closing();
        c->tx.clear();
    }

    uint64_t no_error() const override { return 0; }

    size_t connections() const { return m_all.size(); }
    size_t sessions() const
    {
        size_t n = 0;
        for (const qconn* c : m_all)
            if (c->smb)
                n += c->smb->sessions();
        return n;
    }
    void tick()
    {
        // Taken first: a tick may end its connection.
        const std::vector<qconn*> all(m_all.begin(), m_all.end());
        for (qconn* c : all)
            if (m_all.count(c) && c->smb)
                c->smb->tick();
    }

private:
    // An application code that stops a stream the conversation is not on.
    static constexpr uint64_t stream_refused = 1;
    // The unparsed bytes kept at the front of `in` before they are moved down.
    static constexpr size_t compact_at = 1u << 20;

    struct qconn final : quic::app_conn
    {
        quic::conn* qc{nullptr};
        std::unique_ptr<connection> smb;
        int64_t sid{-1};
        // What came in on the stream from `off` on, and the bytes taken whose window is not given back yet.
        std::string in;
        size_t off{0};
        uint64_t owed{0};
        bool fin{false};
        // Answers, whole frames: `given` bytes of them handed to QUIC, `acked` of the front one acknowledged.
        std::deque<std::string> tx;
        uint64_t given{0}, acked{0};
        bool blocked{false}, shut{false}, ending{false};
        // Cleared when the connection goes, so an answer the store gives later finds nothing to write to.
        std::shared_ptr<bool> alive = std::make_shared<bool>(true);
        ~qconn() override { *alive = false; }
    };

    static qconn* of(quic::conn& qc) { return static_cast<qconn*>(qc.app.get()); }

    void queue(qconn& c, std::string frame)
    {
        // An empty frame is a conversation that cannot go on: what was answered goes, then the connection.
        if (frame.empty())
            c.ending = true;
        else
            c.tx.push_back(std::move(frame));
        maybe_end(c);
        if (!c.qc->dead)
            quic::touch(*c.qc);
    }

    void maybe_end(qconn& c)
    {
        if ((c.ending || (c.fin && c.off == c.in.size() && c.smb && !c.smb->busy() && c.smb->pending() == 0)) &&
            c.tx.empty() && !c.qc->closing && !c.qc->dead)
            quic::close(*c.qc, no_error());
    }

    // The frames that came, handed on while the connection takes them; `give` when the window owed is given back
    // here, which data() does by its answer instead.
    void serve(qconn& c, bool give = true)
    {
        while (c.smb && !c.ending && !c.smb->busy())
        {
            const std::string_view rest = std::string_view(c.in).substr(c.off);
            size_t len = 0;
            const frame_status f = frame_length(rest, max_frame, len);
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
        {
            ngtcp2_conn_extend_max_stream_offset(c.qc->q, c.sid, c.owed);
            ngtcp2_conn_extend_max_offset(c.qc->q, c.owed);
            c.owed = 0;
            quic::touch(*c.qc);
        }
    }

    listener& m_l;
    std::unordered_set<qconn*> m_all;
};

quic::app& listener::quic_app()
{
    if (!m_quic)
        m_quic = std::make_unique<quic_side>(*this);
    return *m_quic;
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
}

listener::~listener()
{
    stop();
    m_loop.deregister_owner(this);
}

void listener::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req || m_server.on_cqe(req, cqe) || (m_relay && m_relay->on_cqe(req, cqe)))
        return;
    // A buffer the ring lent to a completion nobody can take is still the ring's.
    m_loop.return_cqe_buf(cqe, req);
}

bool listener::listen_relay(const std::string& path, std::string& why)
{
    if (!m_relay)
    {
        m_relay_hooks = std::make_unique<relay_hooks>(*this);
        m_relay = std::make_unique<http::conn_server>(m_loop, this, m_rt, *m_relay_hooks, m_max_conns);
    }
    if (!m_relay->listen_unix(path, why))
        return false;
    m_relay->start_accepting();
    return true;
}

bool listener::listen(const std::string& host, uint16_t port, std::string& why)
{
    if (!m_server.listen_tcp(host, port, true, false, why))
        return false;
    m_server.start_accepting();
    return true;
}

void listener::stop()
{
    m_server.stop();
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
    for (const auto& c : all)
        if (auto* s = static_cast<conn*>(c.get()); s->smb && !c->dead)
            s->smb->tick();
}

size_t listener::sessions() const
{
    size_t n = m_quic ? m_quic->sessions() : 0;
    const auto count = [&n](const std::shared_ptr<http::server_conn>& c)
    {
        const auto* s = static_cast<const conn*>(c.get());
        if (s->smb)
            n += s->smb->sessions();
    };
    m_server.for_each(count);
    if (m_relay)
        m_relay->for_each(count);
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
}

std::unique_ptr<connection> listener::open_connection(std::string peer, connection::send_fn send,
                                                      connection::send_fn push, std::function<void()> idle)
{
    auto smb = std::make_unique<smb::connection>(m_cfg, m_store, std::move(peer), std::move(send), filetime_now);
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
        c->in.consume(len);
        start_smb(sc, client);
    }
    if (!c->smb)
        return;
    while (http::conn_server::takes_more(*c) && !c->smb->busy())
    {
        size_t len = 0;
        const frame_status f = frame_length(c->in, max_frame, len);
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
    if (c->smb)
        c->smb->closing();
}

}   // namespace socketley::storage::smb
