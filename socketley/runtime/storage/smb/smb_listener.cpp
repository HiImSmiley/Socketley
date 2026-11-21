#include "smb_listener.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <time.h>

#include "../../../shared/net/peer_address.h"
#include "../../../shared/util/logging.h"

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

listener::listener(event_loop& loop, runtime_instance& rt, fs::backing& store, server_config cfg, size_t max_conns)
    : m_loop(loop), m_store(store), m_cfg(std::move(cfg)), m_server(loop, this, rt, *this, max_conns)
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
    if (!req || m_server.on_cqe(req, cqe))
        return;
    // A buffer the ring lent to a completion nobody can take is still the ring's.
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
    // Taken first: a tick may end its connection, which leaves the server's set of them.
    std::vector<std::shared_ptr<http::server_conn>> all;
    m_server.for_each([&all](const std::shared_ptr<http::server_conn>& c) { all.push_back(c); });
    for (const auto& c : all)
        if (auto* s = static_cast<conn*>(c.get()); s->smb && !c->dead)
            s->smb->tick();
}

size_t listener::sessions() const
{
    size_t n = 0;
    m_server.for_each([&n](const std::shared_ptr<http::server_conn>& c)
    {
        const auto* s = static_cast<const conn*>(c.get());
        if (s->smb)
            n += s->smb->sessions();
    });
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
    std::weak_ptr<http::server_conn> weak = sc;
    c->smb = std::make_unique<smb::connection>(m_cfg, m_store, peer_text(c->peer),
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
        filetime_now);
    if (m_offload)
        c->smb->set_offload(m_offload);
    if (m_check_offload)
        c->smb->set_check_offload(m_check_offload);
    c->smb->set_work_gate({[this]() { return m_work >= m_store.request_budget() || m_store.congested(); },
                           [this](int by) { work_changed(by); },
                           [this](std::function<void()> fn) { when_open(std::move(fn)); }});
    // An asynchronous answer comes on a turn of its own, so it is sent as it is made.
    c->smb->set_push([this, weak](std::string frame)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        // An empty frame ends the connection once what was answered has gone, here as within a read.
        if (frame.empty())
            cc->keep_alive = false;
        else
            send_out(*cc, std::move(frame));
        m_server.flush(cc);
    });
    c->smb->set_idle_listener([this, weak]()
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
    if (c->refused || c->dead)
        return;
    if (!c->smb)
        accepted(sc);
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
            std::string next(c->in, whole);
            const size_t keep = c->in.capacity();
            frame = std::move(c->in);
            frame.resize(whole);
            c->in = std::move(next);
            if (len >= (1u << 20))
                c->in.reserve(keep);
            off = 4;
        }
        else
        {
            frame = c->in.substr(4, len);
            c->in.erase(0, whole);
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
