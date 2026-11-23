#include "nfs_listener.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include "../../../shared/crypto/tls_context.h"
#include "../../../shared/net/oncrpc.h"
#include "../../../shared/util/wall_clock.h"

namespace socketley::storage::nfs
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

}   // namespace

listener::listener(event_loop& loop, runtime_instance& rt, fs::backing& store, nfs_config cfg, size_t max_conns,
                   const tls_context* tls)
    : m_loop(loop), m_rt(rt), m_store(store), m_cfg(std::move(cfg)), m_tls(tls),
      m_server(loop, this, rt, *this, max_conns)
{
    m_state.boot = static_cast<uint32_t>(socketley::wall::now_sec());
    // A READ's MiB is sealed by the kernel once the connection speaks TLS.
    if (m_tls)
        m_server.use_kernel_tls(64u << 10);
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

void listener::stop()
{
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
    std::weak_ptr<http::server_conn> weak = sc;
    c->nfs = std::make_unique<nfs::connection>(m_cfg, m_state, m_store, peer_text(c->peer), [this, weak](std::string body)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->queue_out(oncrpc::frame(body));
        // A reply the store gave on a later turn goes out as it is made.
        if (!static_cast<conn*>(cc.get())->serving)
            m_server.flush(cc);
    });
    if (m_tls)
        c->nfs->set_tls([this, weak](uint32_t xid)
        {
            auto cc = weak.lock();
            return cc && !cc->dead && m_server.start_tls(cc, *m_tls, oncrpc::frame(oncrpc::tls_probe_reply(xid)));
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
