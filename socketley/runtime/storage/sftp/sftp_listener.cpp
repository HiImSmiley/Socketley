#include "sftp_listener.h"

#include "../../../shared/net/conn_handover.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include "rsync_server.h"
#include "scp.h"
#include "sftp_server.h"
#include "../../../shared/util/settings.h"
#include "../../../shared/util/wall_clock.h"

namespace socketley::storage::sftp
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

// How long a connection may take to sign in, as sshd's LoginGraceTime: a client that never does holds no slot longer.
int64_t login_grace_sec()
{
    static const int64_t v = settings::number<int64_t>("SOCKETLEY_SSH_LOGIN_GRACE").value_or(120);
    return v;
}

}   // namespace

// One SSH connection: its transport, its sign-in, and once signed in its channels.
struct listener::session
{
    session(const ssh::transport_config& cfg, users& u, const sockaddr_storage& peer, int64_t now_ms)
        : t(cfg, now_ms), auth(t, u, peer), born_ms(now_ms)
    {
    }
    ssh::transport t;
    ssh::userauth auth;
    std::unique_ptr<ssh::connection_layer> channels;
    std::string peer;
    // When it was accepted, which the grace to sign in counts from.
    int64_t born_ms;
};

listener::listener(event_loop& loop, runtime_instance& rt, fs::backing& store, users& u, ssh::transport_config cfg,
                   size_t max_conns)
    : m_loop(loop), m_rt(rt), m_store(store), m_users(u), m_cfg(std::move(cfg)),
      m_server(loop, this, rt, *this, max_conns)
{
}

listener::~listener() = default;

void listener::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req || m_server.on_cqe(req, cqe))
        return;
    m_loop.return_cqe_buf(cqe, req);
}

bool listener::listen(const std::string& host, uint16_t port, std::string& why)
{
    if (!m_server.listen_tcp(host, port, true, false, why))
        return false;
    m_server.start_accepting();
    return true;
}

size_t listener::drain_step()
{
    return m_server.close_answered();
}

void listener::stop()
{
    m_server.stop();
}

void listener::sweep(int64_t now, int64_t idle_secs)
{
    m_server.sweep(now, idle_secs);
    // Keys an hour old renewed, on a connection that is quiet as well.
    std::vector<std::shared_ptr<http::server_conn>> all;
    m_server.for_each([&all](const std::shared_ptr<http::server_conn>& c) { all.push_back(c); });
    const int64_t now_ms = wall::now_ms();
    for (const auto& c : all)
        if (auto* s = static_cast<conn*>(c.get()); s->ssh && !c->dead)
        {
            if (!s->ssh->auth.done() && !s->ssh->t.closed() && now_ms - s->ssh->born_ms > login_grace_sec() * 1000)
                s->ssh->t.disconnect(ssh::disconnect_by_application, "the sign-in took too long");
            s->ssh->t.tick(now_ms);
            pump(c);
        }
}

std::shared_ptr<http::server_conn> listener::make_conn()
{
    return std::make_shared<conn>();
}

bool listener::listen_handover(uint32_t shard, uint32_t shards, std::function<std::string(uint32_t)> path_of,
                               std::string& why)
{
    if (shards <= 1)
        return true;
    m_box = std::make_unique<handover_box>(m_loop);
    m_shard = shard;
    m_shards = shards;
    m_turn = shard;
    m_box_path = std::move(path_of);
    return m_box->open(m_box_path(shard), [this](int fd, std::string backlog)
    {
        // adopt() closes a descriptor it does not keep: closing it here too would close whatever took its number.
        m_adopting = true;
        m_server.adopt(fd, backlog);
        m_adopting = false;
    }, why);
}

void listener::accepted(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    // The next shard's turn: one that goes elsewhere is handed over at once, before anything is read or sent. Its first
    // read was the moment before, which a client waiting for the server's banner first (ssh-keyscan) never gave: it
    // and this shard waited on each other until the client gave up. serve() still hands over one the mailbox refused
    // here, at its first read, with what was read.
    if (c->route_to < 0)
    {
        c->route_to = m_shard;
        if (m_box && !m_adopting)
        {
            c->route_to = m_turn;
            m_turn = (m_turn + 1) % m_shards;
        }
        if (c->route_to != m_shard)
        {
            if (c->unsent() == 0 && !c->rd.pending && m_box->give(m_box_path(static_cast<uint32_t>(c->route_to)), c->fd, {}))
            {
                m_server.give_away(sc);
                return;
            }
            c->route_to = m_shard;
        }
    }
    if (m_on_accept)
        m_on_accept();
    c->ssh = std::make_unique<session>(m_cfg, m_users, c->peer, wall::now_ms());
    c->ssh->peer = peer_text(c->peer);
    std::weak_ptr<http::server_conn> weak = sc;
    c->ssh->auth.set_ready([this, weak]()
    {
        auto cc = weak.lock();
        if (cc && !cc->dead)
            pump(cc);
    });
}

void listener::run(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    session* s = c->ssh.get();
    if (!s)
        return;
    const int64_t now_sec = wall::now_sec();
    // The messages the transport opened, while the sign-in is not waiting on a check.
    std::string payload;
    uint32_t seq = 0;
    const auto signed_in = [&]()
    {
        if (!s->auth.done() || s->channels)
            return;
        // Signed in: the channels are this user's from here on.
        const std::string user = s->auth.user();
        const std::string peer = s->peer;
        std::weak_ptr<http::server_conn> weak = sc;
        s->channels = std::make_unique<ssh::connection_layer>(
            s->t, [this, weak, user, peer](std::string_view kind, std::string_view arg,
                                            ssh::channel_out& out) -> std::unique_ptr<ssh::channel_app>
        {
            fs::who who = m_users.who_of(user, peer);
            // A certificate's name that is no user here, or a user removed since, opens no channel.
            if (!m_store.still_signed_in(who))
                return nullptr;
            uint32_t uid = 1000, gid = 1000;
            m_users.ids_of(user, uid, gid);
            auto kick = [this, weak]()
            {
                auto cc = weak.lock();
                if (cc && !cc->dead)
                    pump(cc);
            };
            if (kind == "subsystem" && arg == "sftp")
                return std::make_unique<sftp::session>(m_store, std::move(who), uid, gid, out, kick);
            if (kind == "exec")
            {
                if (auto r = rsync_server::make(m_store, who, uid, gid, arg, out, kick))
                    return r;
                return scp::make(m_store, std::move(who), arg, out, kick);
            }
            return nullptr;
        });
    };
    while (!s->t.closed() && !s->auth.busy() && s->t.next(payload, seq))
    {
        const uint8_t type = static_cast<uint8_t>(payload[0]);
        if (type < ssh::msg_global_request)
        {
            if (!s->auth.take(payload, now_sec))
                break;
            signed_in();
            continue;
        }
        // A sign-in a check answered later (an idp's) is done by the time its client's first channel comes.
        signed_in();
        // The connection protocol only for a user signed in (RFC 4252 5).
        if (!s->channels)
        {
            s->t.disconnect(ssh::disconnect_protocol_error, "not signed in");
            break;
        }
        if (!s->channels->take(payload))
            break;
    }
}

void listener::pump(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    session* s = c->ssh.get();
    if (!s)
        return;
    if (s->channels)
        s->channels->pump();
    run(sc);
    if (!s->t.out().empty())
        c->queue_out(std::move(s->t.out()));
    s->t.out().clear();
    if (s->t.closed())
        c->keep_alive = false;
    // Inside serve() the read's flush sends it; an answer made on a later turn goes at the end of that turn, with every
    // other answer its completions made (16 transfers of small files: one send each before).
    if (!c->serving && !c->flush_due)
    {
        c->flush_due = true;
        std::weak_ptr<http::server_conn> weak = sc;
        m_loop.after_batch([this, weak]()
        {
            auto cc = weak.lock();
            if (!cc)
                return;
            static_cast<conn*>(cc.get())->flush_due = false;
            if (!cc->dead)
                m_server.flush(cc);
        });
    }
}

void listener::serve(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    if (c->dead)
        return;
    if (!c->ssh && c->route_to >= 0 && c->route_to != m_shard)
    {
        const auto to = static_cast<uint32_t>(c->route_to);
        if (c->unsent() == 0 && !c->in_held && m_box->give(m_box_path(to), c->fd, c->in.view()))
        {
            m_server.give_away(sc);
            return;
        }
        // The mailbox would not take it: served here.
        c->route_to = m_shard;
    }
    if (!c->ssh)
        accepted(sc);
    c->serving = true;
    if (!c->in.empty())
    {
        const std::string_view in = c->in.view();
        const bool alive = c->ssh->t.feed(in, wall::now_ms());
        c->in.consume(in.size());
        if (!alive)
            c->keep_alive = false;
    }
    pump(sc);
    c->serving = false;
}

void listener::closing(const std::shared_ptr<http::server_conn>& sc)
{
    // The channels' programs go first: an open file's writes are committed as its close would.
    auto* c = static_cast<conn*>(sc.get());
    if (c->ssh)
        c->ssh->channels.reset();
    c->ssh.reset();
}

bool listener::owes_answer(const http::server_conn& c) const
{
    // An SFTP request at work, or bytes of a channel still to go (connection_layer::owes).
    const auto* s = static_cast<const conn*>(&c);
    return s->ssh && s->ssh->channels && s->ssh->channels->owes();
}

bool listener::exchange_of(const http::server_conn&, bool&, bool&) const
{
    // SSH has no request an answer is owed for at the transport: nothing for invariant (1b) to hold it to.
    return false;
}

}   // namespace socketley::storage::sftp
