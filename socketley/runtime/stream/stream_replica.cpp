#include "stream_replica.h"

#include <cstring>

#include <netinet/tcp.h>
#include <unistd.h>

#include "stream_run.h"
#include "kafka/kafka_messages.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/net/socket_tuning.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;

// The fetch version a follower speaks: 12, the first flexible one, names topics, so no topic ids are needed.
constexpr int16_t fetch_version = 12;

std::string replica_password(std::string_view secret, std::string_view node)
{
    return socketley::hex_encode(socketley::crypto::hmac_sha256(secret, "socketley-stream-replica|" + std::string(node)));
}

replica_fetcher::replica_fetcher(stream_run& run, event_loop& loop, int32_t leader, const sockaddr_storage& addr,
                                 socklen_t len, tls_context* tls, std::string tls_name, std::string user,
                                 std::string password, int32_t self_broker)
    : m_run(run), m_loop(loop), m_leader(leader), m_addr(addr), m_addr_len(len), m_tls(tls), m_tls_name(std::move(tls_name)),
      m_user(std::move(user)), m_password(std::move(password)), m_self_broker(self_broker)
{
}

replica_fetcher::~replica_fetcher()
{
    tls_context::free_ssl(m_ssl);
    if (m_fd >= 0)
        ::close(m_fd);
}

bool replica_fetcher::idle_for_ring() const
{
    return m_loop.owner_drained(this);
}

void replica_fetcher::start()
{
    m_fd = ::socket(m_addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (m_fd < 0)
        return fail("no socket");
    int on = 1;
    if (::setsockopt(m_fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
    socket_tuning::keepalive_dead_peer(m_fd);
    m_token = m_loop.register_owner(this);
    m_conn_req = io_request{this, nullptr, m_fd, 0, op_connect};
    m_asked_ms = socketley::wall::now_ms_coarse();
    if (!m_loop.submit_connect(m_fd, reinterpret_cast<sockaddr*>(&m_addr), m_addr_len, &m_conn_req))
        fail("could not queue a connect");
}

void replica_fetcher::stop()
{
    m_stopped = true;
    fail("stopping");
}

void replica_fetcher::fail(const std::string& why)
{
    if (m_phase == phase::dead)
        return;
    m_phase = phase::dead;
    last_error = why;
    if (m_fd >= 0)
        ::shutdown(m_fd, SHUT_RDWR);
}

void replica_fetcher::begin()
{
    if (m_tls)
    {
        m_ssl = m_tls->create_ssl_client(m_tls_name);
        if (!m_ssl)
            return fail("could not set up TLS");
        m_phase = phase::tls;
        if (tls_context::do_handshake(m_ssl) < 0)
            return fail("TLS handshake failed");
    }
    else
        m_phase = phase::sasl_handshake;
    start_read();
    // SaslHandshake v1 for PLAIN, its answer then followed by the token.
    k::writer w;
    w.string("PLAIN", false);
    send_request(17, 1, w.out());
    if (!m_tls)
        flush();
    else
        flush();
}

void replica_fetcher::send_request(int16_t api, int16_t v, const std::string& body)
{
    k::writer h;
    h.i16(api);
    h.i16(v);
    h.i32(++m_corr);
    h.string("socketley-replica", false);
    // Request header v2 for flexible versions: the tagged fields.
    if ((api == 1 && v >= 12) || (api == 36 && v >= 2))
        h.uvarint(0);
    const std::string head = h.out();
    const uint32_t len = static_cast<uint32_t>(head.size() + body.size());
    char b[4] = {static_cast<char>(len >> 24), static_cast<char>(len >> 16), static_cast<char>(len >> 8),
                 static_cast<char>(len)};
    m_queue.append(b, 4);
    m_queue += head;
    m_queue += body;
    m_asked_ms = socketley::wall::now_ms_coarse();
}

void replica_fetcher::fetch()
{
    if (m_phase != phase::fetching || m_waiting || m_stopped)
        return;
    bool syncing = false;
    const std::string body = m_run.build_replica_fetch(m_leader, m_self_broker, fetch_version, syncing);
    // Records still going to this disk: the fetch waits for them (their sync kicks it, within a fsync), since one sent
    // now would leave their partition out and park at the leader for its whole wait, and the leader would hear of
    // them, and move its high watermark, only after it (500 ms for each acks=all write). Not past 200 ms, for a sync
    // that never comes.
    const int64_t now = wall::now_ms_coarse();
    if (syncing && (m_syncing_since_ms == 0 || now - m_syncing_since_ms < 200))
    {
        if (m_syncing_since_ms == 0)
            m_syncing_since_ms = now;
        return;
    }
    m_syncing_since_ms = 0;
    if (body.empty())
        return;
    m_waiting = true;
    ++fetches;
    send_request(1, fetch_version, body);
    flush();
}

void replica_fetcher::flush()
{
    if (m_write_pending || m_phase == phase::dead || m_phase == phase::connecting)
        return;
    if (m_wire_off == m_wire.size())
    {
        m_wire.clear();
        m_wire_off = 0;
    }
    if (m_ssl)
    {
        size_t taken = 0;
        while (m_phase != phase::tls && taken < m_queue.size())
        {
            const int n = tls_context::ssl_write(m_ssl, m_queue.data() + taken,
                                                 static_cast<int>(std::min<size_t>(m_queue.size() - taken, 65536)));
            if (n < 0)
                return fail("TLS write failed");
            if (n == 0)
                break;
            taken += static_cast<size_t>(n);
        }
        m_queue.erase(0, taken);
        tls_context::take_out(m_ssl, m_wire);
    }
    else
    {
        m_wire += m_queue;
        m_queue.clear();
    }
    if (m_wire_off == m_wire.size())
        return;
    const uint32_t len = static_cast<uint32_t>(std::min<size_t>(m_wire.size() - m_wire_off, 1u << 20));
    m_write_req = io_request{this, m_wire.data() + m_wire_off, m_fd, len, op_write};
    if (!m_loop.submit_write(m_fd, m_wire.data() + m_wire_off, len, &m_write_req))
        return fail("could not queue a write");
    m_write_pending = true;
}

void replica_fetcher::start_read()
{
    if (m_read_pending || m_phase == phase::dead)
        return;
    m_read_req = io_request{this, m_rbuf, m_fd, sizeof m_rbuf, op_read};
    if (!m_loop.submit_read(m_fd, m_rbuf, sizeof m_rbuf, &m_read_req))
        return fail("could not queue a read");
    m_read_pending = true;
}

void replica_fetcher::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (req == &m_read_req)
        m_read_pending = false;
    else if (req == &m_write_req)
        m_write_pending = false;
    if (m_phase == phase::dead)
        return;
    if (req == &m_conn_req)
    {
        if (cqe->res < 0)
            return fail(std::string("connect: ") + std::strerror(-cqe->res));
        begin();
    }
    else if (req == &m_read_req)
    {
        if (cqe->res <= 0)
            return fail(cqe->res == 0 ? "closed by the leader" : std::string("read: ") + std::strerror(-cqe->res));
        on_bytes(m_rbuf, static_cast<size_t>(cqe->res));
        start_read();
    }
    else if (req == &m_write_req)
    {
        if (cqe->res <= 0)
            return fail(std::string("write: ") + std::strerror(-cqe->res));
        m_wire_off += static_cast<size_t>(cqe->res);
        flush();
    }
}

void replica_fetcher::on_bytes(const char* p, size_t n)
{
    if (m_ssl)
    {
        if (tls_context::bio_write_in(m_ssl, p, static_cast<int>(n)) < 0)
            return fail("TLS input overflow");
        if (m_phase == phase::tls)
        {
            const int r = tls_context::do_handshake(m_ssl);
            if (r < 0)
                return fail("TLS handshake failed");
            if (r == 1)
                m_phase = phase::sasl_handshake;
        }
        if (m_phase != phase::tls)
        {
            char buf[65536];
            for (;;)
            {
                const int k = tls_context::ssl_read(m_ssl, buf, sizeof buf);
                if (k < 0)
                    return fail("TLS stream closed");
                if (k == 0)
                    break;
                m_in.append(buf, static_cast<size_t>(k));
            }
        }
        flush();
    }
    else
        m_in.append(p, n);
    size_t off = 0;
    while (m_phase != phase::dead && m_in.size() - off >= 4)
    {
        const auto* b = reinterpret_cast<const unsigned char*>(m_in.data() + off);
        const uint32_t len = (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3];
        if (len > (256u << 20))
            return fail("an answer past 256 MiB");
        if (m_in.size() - off - 4 < len)
            break;
        on_frame(std::string_view(m_in.data() + off + 4, len));
        off += 4 + len;
    }
    m_in.erase(0, off);
}

void replica_fetcher::on_frame(std::string_view frame)
{
    if (frame.size() < 4)
        return fail("a short answer");
    switch (m_phase)
    {
        case phase::sasl_handshake:
        {
            // corr(4), error_code(2), mechanisms.
            if (frame.size() < 6 || frame[4] != 0 || frame[5] != 0)
                return fail("the leader does not take PLAIN for a node");
            m_phase = phase::sasl_auth;
            std::string token;
            token += '\0';
            token += m_user;
            token += '\0';
            token += m_password;
            k::writer w;
            w.compact_bytes(token, false);
            w.uvarint(0);
            send_request(36, 2, w.out());
            flush();
            return;
        }
        case phase::sasl_auth:
        {
            // corr(4), tagged(1), error_code(2), ...
            if (frame.size() < 7 || frame[5] != 0 || frame[6] != 0)
                return fail("the leader refused this node's sign-in (another key in its nodes file?)");
            m_phase = phase::fetching;
            fetch();
            return;
        }
        case phase::fetching:
        {
            m_waiting = false;
            bytes += frame.size();
            // corr(4), tagged fields (flexible response header), then the body.
            if (frame.size() < 5)
                return fail("a short answer");
            m_run.apply_replica_fetch(m_leader, frame.substr(5), fetch_version);
            fetch();
            return;
        }
        default:
            return;
    }
}

void replica_fetcher::tick(int64_t now_ms)
{
    if (m_phase == phase::dead)
        return;
    if (now_ms - m_asked_ms > 30000 && (m_waiting || m_phase != phase::fetching))
        return fail("no answer in 30 seconds");
    // A fetch that found nothing to ask for (no partition yet) asked again here.
    fetch();
}

}   // namespace socketley::stream
