#include "stream_kafka_client.h"

#include <cstring>

#include <netinet/tcp.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "kafka/kafka_messages.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/net/socket_tuning.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;

namespace
{
int16_t first_flexible_of(int16_t api)
{
    for (const auto& s : k::api_specs)
        if (s.key == api)
            return s.first_flexible;
    return -1;
}

// SCRAM's saslname: ',' and '=' escaped.
std::string sasl_name(std::string_view s)
{
    std::string out;
    for (const char c : s)
        out += c == ',' ? std::string("=2C") : c == '=' ? std::string("=3D") : std::string(1, c);
    return out;
}

std::string attr(std::string_view msg, char key)
{
    for (size_t at = 0; at < msg.size();)
    {
        const size_t comma = std::min(msg.find(',', at), msg.size());
        if (comma - at >= 2 && msg[at] == key && msg[at + 1] == '=')
            return std::string(msg.substr(at + 2, comma - at - 2));
        at = comma + 1;
    }
    return {};
}
}   // namespace

kafka_client::kafka_client(event_loop& loop, const sockaddr_storage& addr, socklen_t len, tls_context* tls,
                           std::string server_name, kafka_client_auth auth, std::string client_id)
    : m_loop(loop), m_addr(addr), m_addr_len(len), m_tls(tls), m_server_name(std::move(server_name)),
      m_auth(std::move(auth)), m_client_id(std::move(client_id))
{
}

kafka_client::~kafka_client()
{
    // Freed once the ring owes it nothing (its owner waits for that); its slot let go here.
    m_loop.deregister_owner(this);
    tls_context::free_ssl(m_ssl);
    if (m_fd >= 0)
        ::close(m_fd);
}

bool kafka_client::idle_for_ring() const
{
    return m_loop.owner_drained(this);
}

void kafka_client::start()
{
    m_fd = ::socket(m_addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (m_fd < 0)
        return fail("no socket");
    int on = 1;
    if (::setsockopt(m_fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
    socket_tuning::keepalive_dead_peer(m_fd);
    m_token = m_loop.register_owner(this);
    m_conn_req = io_request{this, nullptr, m_fd, 0, op_connect};
    if (!m_loop.submit_connect(m_fd, reinterpret_cast<sockaddr*>(&m_addr), m_addr_len, &m_conn_req))
        fail("could not queue a connect");
}

void kafka_client::stop()
{
    fail("stopping");
}

void kafka_client::fail(const std::string& why)
{
    if (m_phase == phase::dead)
        return;
    m_phase = phase::dead;
    last_error = why;
    if (m_fd >= 0)
        ::shutdown(m_fd, SHUT_RDWR);
    auto waiting = std::move(m_waiting);
    m_waiting.clear();
    for (auto& [c, w] : waiting)
        if (w.done)
            w.done(false, {});
    auto later = std::move(m_later);
    m_later.clear();
    for (auto& l : later)
        if (l.done)
            l.done(false, {});
}

void kafka_client::begin()
{
    if (m_tls)
    {
        m_ssl = m_tls->create_ssl_client(m_server_name);
        if (!m_ssl)
            return fail("could not set up TLS");
        m_phase = phase::tls;
        if (tls_context::do_handshake(m_ssl) < 0)
            return fail("TLS handshake failed");
        start_read();
        flush();
        return;
    }
    start_read();
    sign_in();
}

void kafka_client::sign_in()
{
    if (m_auth.mechanism.empty())
    {
        m_phase = phase::ready;
        auto later = std::move(m_later);
        m_later.clear();
        for (auto& l : later)
            send_raw(l.api, l.version, l.body, std::move(l.done));
        return flush();
    }
    m_phase = phase::handshake;
    k::writer w;
    w.string(m_auth.mechanism, false);
    send_raw(17, 1, w.out(), [this](bool ok, std::string_view body) {
        // error_code, mechanisms
        if (!ok || body.size() < 2 || body[0] != 0 || body[1] != 0)
            return fail("the source does not take SASL " + m_auth.mechanism);
        m_phase = phase::auth;
        std::string token;
        if (m_auth.mechanism == "PLAIN")
        {
            token += '\0';
            token += m_auth.user;
            token += '\0';
            token += m_auth.password;
        }
        else
        {
            m_nonce = socketley::random_hex(24);
            m_first_bare = "n=" + sasl_name(m_auth.user) + ",r=" + m_nonce;
            token = "n,," + m_first_bare;
            m_scram_round = 1;
        }
        // SaslAuthenticate v2 (flexible): the token, then tagged fields.
        const auto send_token = [this](std::string t) {
            k::writer a;
            a.compact_bytes(t, false);
            a.uvarint(0);
            send_raw(36, 2, a.out(), [this](bool ok2, std::string_view b) {
                // error_code, error_message (compact nullable string), auth_bytes (compact bytes), session lifetime
                k::reader r(b);
                const int16_t err = r.i16();
                bool msg_null = true, bytes_null = false;
                const std::string_view msg = r.compact_string(msg_null);
                const std::string_view bytes = r.compact_bytes(bytes_null);
                if (!ok2 || !r.ok() || err != 0)
                    return fail("the source refused the sign-in" + (msg_null ? std::string() : ": " + std::string(msg)));
                if (m_auth.mechanism == "PLAIN" || m_scram_round == 0)
                    return sign_in_done();
                return scram_step(bytes);
            });
        };
        send_token(std::move(token));
    });
    flush();
}

void kafka_client::sign_in_done()
{
    m_phase = phase::ready;
    auto later = std::move(m_later);
    m_later.clear();
    for (auto& l : later)
        send_raw(l.api, l.version, l.body, std::move(l.done));
    flush();
}

void kafka_client::scram_step(std::string_view server)
{
    const EVP_MD* md = m_auth.mechanism == "SCRAM-SHA-512" ? EVP_sha512() : EVP_sha256();
    const size_t hlen = m_auth.mechanism == "SCRAM-SHA-512" ? 64 : 32;
    if (m_scram_round == 1)
    {
        const std::string nonce = attr(server, 'r'), salt64 = attr(server, 's'), iters = attr(server, 'i');
        std::string salt;
        const int i = std::atoi(iters.c_str());
        // Kafka's client takes 4096 to 16384 rounds; more would hold this loop in PBKDF2 at the source's word.
        if (!nonce.starts_with(m_nonce) || nonce.size() <= m_nonce.size() || !socketley::base64::decode(salt64, salt) ||
            i < 4096 || i > 16384)
            return fail("the source's SCRAM challenge does not read");
        const std::string salted = socketley::crypto::pbkdf2(md, m_auth.password, salt, i, hlen);
        const std::string client_key = socketley::crypto::hmac(md, salted, "Client Key");
        const std::string stored = socketley::crypto::digest(md, client_key);
        const std::string without_proof = "c=biws,r=" + nonce;
        const std::string auth_message = m_first_bare + "," + std::string(server) + "," + without_proof;
        const std::string signature = socketley::crypto::hmac(md, stored, auth_message);
        std::string proof = client_key;
        for (size_t n = 0; n < proof.size() && n < signature.size(); ++n)
            proof[n] = static_cast<char>(proof[n] ^ signature[n]);
        const std::string server_key = socketley::crypto::hmac(md, salted, "Server Key");
        m_server_signature = socketley::crypto::hmac(md, server_key, auth_message);
        m_scram_round = 2;
        k::writer a;
        a.compact_bytes(without_proof + ",p=" + socketley::base64::encode(proof), false);
        a.uvarint(0);
        send_raw(36, 2, a.out(), [this](bool ok, std::string_view b) {
            k::reader r(b);
            const int16_t err = r.i16();
            bool msg_null = true, bytes_null = false;
            r.compact_string(msg_null);
            const std::string_view bytes = r.compact_bytes(bytes_null);
            if (!ok || !r.ok() || err != 0)
                return fail("the source refused the SCRAM proof");
            return scram_step(bytes);
        });
        return flush();
    }
    // The server's signature, which proves it held the credentials too.
    std::string got;
    if (!socketley::base64::decode(attr(server, 'v'), got) || got != m_server_signature)
        return fail("the source's SCRAM signature does not match: it is not the server the credentials are for");
    m_scram_round = 0;
    sign_in_done();
}

void kafka_client::request(int16_t api, int16_t version, std::string body, answer_fn done)
{
    if (m_phase == phase::dead)
        return done(false, {});
    if (m_phase != phase::ready)
    {
        m_later.push_back({api, version, std::move(body), std::move(done)});
        return;
    }
    send_raw(api, version, body, std::move(done));
    flush();
}

void kafka_client::send_raw(int16_t api, int16_t v, const std::string& body, answer_fn done)
{
    k::writer h;
    h.i16(api);
    h.i16(v);
    const int32_t corr = ++m_corr;
    h.i32(corr);
    h.string(m_client_id, false);
    const int16_t flex = first_flexible_of(api);
    if (flex >= 0 && v >= flex)
        h.uvarint(0);
    const std::string head = h.out();
    const uint32_t len = static_cast<uint32_t>(head.size() + body.size());
    const char b[4] = {static_cast<char>(len >> 24), static_cast<char>(len >> 16), static_cast<char>(len >> 8),
                       static_cast<char>(len)};
    m_queue.append(b, 4);
    m_queue += head;
    m_queue += body;
    m_waiting[corr] = {api, v, std::move(done), socketley::wall::now_ms_coarse()};
}

void kafka_client::flush()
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

void kafka_client::start_read()
{
    if (m_read_pending || m_phase == phase::dead)
        return;
    m_read_req = io_request{this, m_rbuf, m_fd, sizeof m_rbuf, op_read};
    if (!m_loop.submit_read(m_fd, m_rbuf, sizeof m_rbuf, &m_read_req))
        return fail("could not queue a read");
    m_read_pending = true;
}

void kafka_client::on_cqe(struct io_uring_cqe* cqe)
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
            return fail(cqe->res == 0 ? "closed by the source" : std::string("read: ") + std::strerror(-cqe->res));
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

void kafka_client::on_bytes(const char* p, size_t n)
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
                sign_in();
        }
        if (m_phase != phase::tls)
        {
            char buf[65536];
            for (;;)
            {
                const int got = tls_context::ssl_read(m_ssl, buf, sizeof buf);
                if (got < 0)
                    return fail("TLS stream closed");
                if (got == 0)
                    break;
                m_in.append(buf, static_cast<size_t>(got));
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
        // Handled from a copy: a callback may send, and the buffer must not move under the frame being read.
        const std::string frame(m_in.data() + off + 4, len);
        off += 4 + len;
        on_frame(frame);
    }
    if (m_phase != phase::dead)
        m_in.erase(0, off);
}

void kafka_client::on_frame(std::string_view frame)
{
    if (frame.size() < 4)
        return fail("a short answer");
    const auto* b = reinterpret_cast<const unsigned char*>(frame.data());
    const int32_t corr = static_cast<int32_t>((uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3]);
    auto it = m_waiting.find(corr);
    if (it == m_waiting.end())
        return fail("an answer to no request");
    waiting w = std::move(it->second);
    m_waiting.erase(it);
    size_t at = 4;
    // A flexible response's header has tagged fields; ApiVersions' never does.
    const int16_t flex = first_flexible_of(w.api);
    if (flex >= 0 && w.version >= flex && w.api != 18)
    {
        k::reader r(frame.substr(4));
        const uint64_t n = r.uvarint();
        for (uint64_t i = 0; i < n && r.ok(); ++i)
        {
            r.uvarint();
            const uint64_t size = r.uvarint();
            if (size > r.left())
                return fail("a tagged field past the answer");
            for (uint64_t s = 0; s < size; ++s)
                r.i8();
        }
        if (!r.ok())
            return fail("an answer's header does not read");
        at = 4 + r.offset();
    }
    if (w.done)
        w.done(true, frame.substr(at));
    flush();
}

void kafka_client::tick(int64_t now_ms)
{
    if (m_phase == phase::dead)
        return;
    for (const auto& [c, w] : m_waiting)
        if (now_ms - w.asked_ms > 60000)
            return fail("no answer in 60 seconds");
}

}   // namespace socketley::stream
