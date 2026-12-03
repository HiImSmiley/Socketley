#include "nfs_listener.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>

#include "nfs4_proto.h"
#include "../../../shared/net/conn_handover.h"
#include "../../../shared/crypto/tls_context.h"
#include "../../../shared/loop/file_io.h"
#include "../../../shared/net/file_send.h"
#include "../../../shared/net/oncrpc.h"
#include "../../../shared/runtime/runtime_instance.h"
#include "../../../shared/util/wall_clock.h"

namespace socketley::storage::nfs
{

// The waits for a socket's room under an owner of their own, as the mailbox's are.
struct listener::io_pump final : io_handler
{
    explicit io_pump(event_loop& l) : io(l, this) {}
    void on_cqe(struct io_uring_cqe* cqe) override { io.on_cqe(cqe); }
    socketley::file_io io;
};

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

}   // namespace

listener::listener(event_loop& loop, runtime_instance& rt, fs::backing& store, nfs_config cfg, size_t max_conns,
                   const tls_context* tls)
    : m_loop(loop), m_rt(rt), m_store(store), m_cfg(std::move(cfg)), m_tls(tls),
      m_server(loop, this, rt, *this, max_conns)
{
    m_state.boot = static_cast<uint32_t>(socketley::wall::now_sec());
    m_state.load(m_cfg.records_path, socketley::wall::now_ms(), m_cfg.lease_secs);
    // A READ's MiB is sealed by the kernel once the connection speaks TLS.
    if (m_tls)
        m_server.use_kernel_tls(64u << 10);
}

listener::~listener()
{
    // A wait still owed names the pump, which is kept for the process's life then, as the DoH mailbox keeps its own.
    if (m_io)
    {
        m_loop.deregister_owner(m_io.get());
        if (m_io->io.inflight() > 0)
        {
            static auto* const kept = new std::vector<std::unique_ptr<io_pump>>();
            kept->push_back(std::move(m_io));
        }
    }
}

bool listener::pump(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    while (!c->pieces.empty() && !c->dead)
    {
        conn::piece& p = c->pieces.front();
        if (p.fd < 0 && p.len == 0)
        {
            // Bytes: after what conn_server holds, which written() is told of once they went.
            c->out.append(p.mem);
            c->pieces.pop_front();
            m_server.flush(sc);
            return true;
        }
        if (p.fd < 0)
        {
            // A run of zeros (a hole) goes as bytes.
            c->out.append(static_cast<size_t>(p.len), '\0');
            c->pieces.pop_front();
            m_server.flush(sc);
            return true;
        }
        // The file's own bytes, in the clear or once the kernel holds a TLS connection's key.
        if (c->ssl && !http::conn_server::kernel_sends(*c))
        {
            m_server.close_conn(sc);
            return true;
        }
        uint64_t sent = 0;
        const auto r = file_send::send(c->fd, c->sock_flags, p.fd, p.from, p.len, sent);
        runtime_instance::stat_add(m_rt.m_stat_bytes_out, sent);
        if (r == file_send::burst::failed)
        {
            m_server.close_conn(sc);
            return true;
        }
        if (r == file_send::burst::more)
        {
            pump_later(sc);
            return true;
        }
        ::close(p.fd);
        c->pieces.pop_front();
    }
    return false;
}

void listener::pump_later(const std::shared_ptr<http::server_conn>& sc)
{
    if (!m_io)
        m_io = std::make_unique<io_pump>(m_loop);
    std::weak_ptr<http::server_conn> weak = sc;
    if (!m_io->io.poll(sc->fd, POLLOUT, [this, weak](int64_t res)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (res < 0 || (res & (POLLERR | POLLHUP)) != 0)
            {
                m_server.close_conn(cc);
                return;
            }
            written(cc);
        }))
        m_server.close_conn(sc);
}

bool listener::written(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    if (!c->pumping)
        return false;
    if (pump(sc))
        return true;
    c->pumping = false;
    // Reading goes on unless the records taken are still many.
    c->waiting = c->nfs && c->nfs->queued() >= max_queued;
    if (!c->waiting)
        m_server.resume(sc);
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
        // adopt() closes a descriptor it does not keep: closing it here too would close whatever took its number.
        m_adopting = true;
        m_server.adopt(fd, backlog);
        m_adopting = false;
    }, why);
}

bool listener::shard_of(std::string_view in, uint32_t& to) const
{
    to = m_shard;
    size_t used = 0;
    bool bad = false;
    std::string record;
    if (!oncrpc::take_record(in, used, record, bad))
        return bad;
    oncrpc::call call;
    if (!oncrpc::parse_call(record, call) || call.prog != nfs_program)
        return true;
    // RPC-over-TLS's probe: TLS clients are shard 0's.
    if (call.proc == proc_null)
    {
        if (call.cred_flavor == oncrpc::auth_tls)
            to = 0;
        return true;
    }
    if (call.proc != proc_compound)
        return true;
    xdr::reader r(call.args);
    r.opaque(64);
    r.u32();
    if (r.u32() == 0)
        return true;
    const uint32_t op = r.u32();
    uint32_t named = m_shard;
    if (op == op_exchange_id)
    {
        r.fixed(8);
        const std::string_view owner = r.opaque(1024);
        uint32_t h = 2166136261u;
        for (const char ch : owner)
            h = (h ^ static_cast<uint8_t>(ch)) * 16777619u;
        named = h % m_shards;
    }
    else if (op == op_sequence || op == op_bind_conn_to_session || op == op_destroy_session)
    {
        const std::string_view sid = r.fixed(16);
        named = sid.empty() ? m_shard : static_cast<uint8_t>(sid[0]);
    }
    else if (op == op_create_session || op == op_destroy_clientid)
        named = static_cast<uint32_t>(r.u64() >> 56);
    // State of a start with other shards is no shard's now: answered here, which says it is stale.
    if (r.ok() && named < m_shards)
        to = named;
    return true;
}

bool listener::route(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    uint32_t to = m_shard;
    if (!shard_of(c->in.view(), to))
        return false;
    c->routed = true;
    if (to == m_shard || c->unsent() != 0 || c->in_held || !m_box->give(m_box_path(to), c->fd, c->in.view()))
        return false;
    m_server.give_away(sc);
    return true;
}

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
    if (m_box)
        m_box->close();
    m_server.stop();
}

void listener::sweep(int64_t now, int64_t idle_secs)
{
    m_server.sweep(now, idle_secs);
    m_state.expire(socketley::wall::now_ms(), m_cfg.lease_secs);
}

std::shared_ptr<http::server_conn> listener::make_conn()
{
    return std::make_shared<conn>();
}

void listener::accepted(const std::shared_ptr<http::server_conn>& sc)
{
    if (m_on_accept)
        m_on_accept();
    auto* c = static_cast<conn*>(sc.get());
    if (m_adopting)
        c->routed = true;
    std::weak_ptr<http::server_conn> weak = sc;
    c->nfs = std::make_unique<nfs::connection>(m_cfg, m_state, m_store, peer_text(c->peer), [this, weak](std::string body)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        auto* k = static_cast<conn*>(cc.get());
        // Behind a file's run still going out, a reply waits its turn.
        if (!k->pieces.empty())
        {
            k->pieces.push_back({oncrpc::frame(body), -1, 0, 0});
            return;
        }
        cc->queue_out(oncrpc::frame(body));
        // A reply the store gave on a later turn goes out as it is made.
        if (!k->serving)
            m_server.flush(cc);
    });
    // A READ's bytes from their file, by sendfile, on a connection in the clear (or under kernel TLS).
    c->nfs->set_send_file([this, weak](std::string head, std::vector<fs::file_piece> pieces, std::string tail)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead || (cc->ssl && !http::conn_server::kernel_sends(*cc)))
            return false;
        auto* k = static_cast<conn*>(cc.get());
        k->pieces.push_back({std::move(head), -1, 0, 0});
        for (fs::file_piece& p : pieces)
            k->pieces.push_back({{}, std::exchange(p.fd, -1), p.from, p.len});
        if (!tail.empty())
            k->pieces.push_back({std::move(tail), -1, 0, 0});
        if (!k->pumping)
        {
            k->pumping = true;
            // What conn_server holds goes first; written() takes up the pieces once it went.
            if (cc->unsent() == 0)
                written(cc);
            else if (!k->serving)
                m_server.flush(cc);
        }
        return true;
    });
    if (m_tls)
        c->nfs->set_tls([this, weak](uint32_t xid)
        {
            auto cc = weak.lock();
            // A client certificate names its client (tls_user); one without is only from `from`, as `squash`.
            return cc && !cc->dead &&
                   m_server.start_tls(cc, *m_tls, oncrpc::frame(oncrpc::tls_probe_reply(xid)), true);
        },
        [weak]() -> std::string
        {
            auto cc = weak.lock();
            return cc && cc->ssl && cc->handshaken ? tls_context::peer_principal(cc->ssl) : std::string();
        });
    c->nfs->set_idle([this, weak]()
    {
        auto cc = weak.lock();
        if (!cc || cc->dead || !cc->waiting)
            return;
        m_server.resume(cc);
    });
}

void listener::serve(const std::shared_ptr<http::server_conn>& sc)
{
    auto* c = static_cast<conn*>(sc.get());
    if (c->dead)
        return;
    if (!c->nfs)
        accepted(sc);
    // A connection whose client another shard keeps goes there before anything of it is answered here.
    if (m_box && !c->routed)
    {
        if (route(sc))
            return;
        if (!c->routed)
            return;
    }
    c->serving = true;
    while (http::conn_server::takes_more(*c) && c->nfs->queued() < max_queued)
    {
        size_t used = 0;
        bool bad = false;
        std::string record;
        if (!oncrpc::take_record(c->in.view(), used, record, bad))
        {
            if (bad)
            {
                c->keep_alive = false;
                c->in.clear();
            }
            break;
        }
        c->in.consume(used);
        c->nfs->take(std::move(record));
        if (c->dead)
            break;
    }
    c->serving = false;
    // Reading waits while the records taken are many; the connection's idle callback resumes it.
    c->waiting = c->nfs->queued() >= max_queued;
}

void listener::closing(const std::shared_ptr<http::server_conn>& sc)
{
    // The client's state stays in the table for its next connection; only this one's work is let go.
    static_cast<conn*>(sc.get())->nfs.reset();
}

bool listener::exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const
{
    const auto* s = static_cast<const conn*>(&c);
    if (!s->nfs)
        return false;
    half_closed = c.read_eof || c.eof_seen;
    answer_owed = s->nfs->queued() != 0;
    return true;
}

}   // namespace socketley::storage::nfs
