#include "sql_client.h"

#include <sys/stat.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "my_auth.h"
#include "my_wire.h"
#include "pg_auth.h"
#include "pg_repl.h"
#include "pg_wire.h"
#include "../crypto/tls_context.h"
#include "../loop/event_loop.h"
#include "../net/async_resolver.h"
#include "../net/socket_tuning.h"
#include "../util/byte_codec.h"

namespace socketley::sql
{

namespace
{
using clock = std::chrono::steady_clock;

// The longest message the client takes whole: rows of socketley.sql and the exporter are small.
constexpr size_t max_message = 64u << 20;
// How long the server gets to answer a cancel of a statement past its deadline before the connection is ended.
constexpr auto cancel_grace = std::chrono::seconds(5);
constexpr auto connect_bound = std::chrono::seconds(10);
constexpr auto standby_every = std::chrono::seconds(10);

async_resolver& resolver()
{
    static thread_local async_resolver r;
    return r;
}

// One client context per process for verifying servers against the system's roots.
tls_context* client_tls()
{
    static tls_context* t = [] {
        auto* c = new tls_context();
        if (!c->init_client())
        {
            delete c;
            return static_cast<tls_context*>(nullptr);
        }
        return c;
    }();
    return t;
}
}   // namespace

// One connection to one server and everything owed on it; kept alive past its sql_client until the ring owes it
// nothing.
class pg_conn final : public io_handler, public std::enable_shared_from_this<pg_conn>
{
public:
    pg_conn(event_loop& loop, target t) : m_loop(loop), m_t(std::move(t)) {}
    ~pg_conn() override
    {
        tls_context::free_ssl(m_ssl);
        if (m_fd >= 0)
            ::close(m_fd);
        if (m_cancel_fd >= 0)
            ::close(m_cancel_fd);
        if (m_registered)
            m_loop.deregister_owner(this);
    }

    struct pending
    {
        std::string sql;
        std::vector<std::string> values;
        std::vector<bool> nulls;
        columns_fn on_columns;
        row_fn on_row;
        done_fn on_done;
        tag_fn on_tag;
        uint32_t timeout_ms{0};
        // A replication start: its CopyData goes to on_xlog.
        bool replication{false};
        pg::slot_spec spec;
        uint64_t from{0};
        xlog_fn on_xlog;
    };

    void begin();
    void enqueue(pending p);
    void cancel();
    void close(bool call_back);
    void confirm(uint64_t lsn);
    bool connected() const { return m_phase == phase::ready || m_phase == phase::busy || m_phase == phase::copy_both; }
    bool idle() const { return m_phase == phase::ready && m_queue.empty(); }
    std::string_view server_param(std::string_view name) const
    {
        const auto it = m_params.find(std::string(name));
        return it == m_params.end() ? std::string_view{} : std::string_view(it->second);
    }
    // The owner is gone: nothing is called back from here on, and the connection lives until the ring is done.
    void orphan();

    void on_cqe(struct io_uring_cqe* cqe) override;

private:
    enum class phase : uint8_t { resolving, connecting, ssl_answer, tls, auth, ready, busy, copy_both, closing, dead };

    void resolve();
    void dial(const sockaddr_storage& a, socklen_t len);
    void connected_now();
    void send_startup();
    void fail(std::string_view sqlstate, std::string_view why);
    void finish_current(bool ok);
    void next();
    void send(std::string_view bytes);
    void flush();
    void read();
    void arm_tick();
    void tick();
    void on_bytes(const char* p, size_t n);
    void on_plain();
    bool on_message(char type, std::string_view body);
    bool auth_message(char type, std::string_view body);
    bool my() const { return m_t.p == proto::mysql; }
    void my_plain();
    bool my_auth(uint8_t seq, std::string_view payload);
    bool my_greeting(std::string_view payload);
    std::string my_answer(std::string_view plugin, std::string_view nonce);
    void my_send(std::string_view payload, uint8_t seq);
    bool my_result(std::string_view payload);
    void my_finish(bool ok);
    void send_standby(bool reply_now);
    void maybe_free();

    event_loop& m_loop;
    target m_t;
    phase m_phase{phase::resolving};
    int m_fd{-1};
    bool m_registered{false};
    SSL* m_ssl{nullptr};
    io_request m_conn_req{}, m_read_req{}, m_write_req{}, m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_read_pending{false}, m_write_pending{false}, m_tick_pending{false}, m_conn_pending{false};
    std::unique_ptr<char[]> m_rbuf;
    std::string m_in, m_plain, m_queue_out, m_wire;
    size_t m_wire_off{0};
    sockaddr_storage m_addr{};
    socklen_t m_addr_len{0};
    clock::time_point m_born{clock::now()};

    std::unique_ptr<pg::scram_client> m_scram;
    bool m_scram_final{false};
    std::map<std::string, std::string> m_params;
    uint32_t m_pid{0};
    std::string m_secret;

    std::deque<pending> m_queue;
    // The statement the server runs now and what it has said of it.
    pending m_cur;
    bool m_has_cur{false};
    clock::time_point m_deadline{}, m_hard_deadline{};
    bool m_canceled_late{false};
    std::vector<std::string> m_col_names;
    std::vector<column_desc> m_cols;
    result m_res;

    // MySQL: the greeting's capabilities and nonce, the plugin signing in, and where a result set stands.
    enum class rs : uint8_t { head, columns, eof, rows };
    uint64_t m_my_caps{0};
    bool m_greeted{false};
    std::string m_nonce, m_plugin;
    rs m_rs{rs::head};
    uint64_t m_cols_left{0};
    std::string m_scratch;
    uint8_t m_my_seq{1};

    // Replication: the last WAL position received and the one the owner confirmed.
    uint64_t m_received{0}, m_confirmed{0};
    clock::time_point m_last_status{};

    // A CancelRequest on a connection of its own.
    int m_cancel_fd{-1};
    io_request m_cancel_conn{}, m_cancel_write{};
    std::string m_cancel_bytes;
    bool m_cancel_pending{false};

    bool m_orphan{false};
    std::shared_ptr<pg_conn> m_self;

    friend class sql_client;
};

void pg_conn::begin()
{
    m_registered = true;
    m_loop.register_owner(this);
    m_rbuf.reset(new char[65536]);
    arm_tick();
    resolve();
}

void pg_conn::resolve()
{
    m_phase = phase::resolving;
    std::memset(&m_addr, 0, sizeof m_addr);
    const std::string& h = m_t.host_or_path;
    if (!h.empty() && h[0] == '/')
    {
        // A directory as libpq takes it: the socket inside is .s.PGSQL.<port>; a path to the socket itself too.
        std::string path = h;
        // MySQL's socket is named as it is, mysqld.sock or any other name.
        struct stat st{};
        const bool socket_itself = ::stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
        if (!my() && !socket_itself && path.find(".s.PGSQL.") == std::string::npos)
            path += (path.back() == '/' ? "" : "/") + std::string(".s.PGSQL.") + std::to_string(m_t.port);
        sockaddr_un u{};
        if (path.size() >= sizeof u.sun_path)
            return fail("08006", "the socket path is too long");
        u.sun_family = AF_UNIX;
        std::memcpy(u.sun_path, path.c_str(), path.size() + 1);
        std::memcpy(&m_addr, &u, sizeof u);
        m_addr_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
        return dial(m_addr, m_addr_len);
    }
    std::vector<async_resolver::address> out;
    const auto st = resolver().lookup(h.empty() ? std::string("127.0.0.1") : h, AF_UNSPEC, out);
    if (st == async_resolver::state::pending)
        return;   // the tick asks again
    if (st == async_resolver::state::failed || out.empty())
        return fail("08006", "the server's name does not resolve");
    async_resolver::set_port(out[0], m_t.port);
    m_addr = out[0].addr;
    m_addr_len = out[0].len;
    dial(m_addr, m_addr_len);
}

void pg_conn::dial(const sockaddr_storage& a, socklen_t len)
{
    m_phase = phase::connecting;
    m_fd = ::socket(a.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (m_fd < 0)
        return fail("08006", std::string("no socket: ") + std::strerror(errno));
    if (a.ss_family != AF_UNIX)
    {
        int on = 1;
        if (::setsockopt(m_fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
        socket_tuning::keepalive_dead_peer(m_fd);
    }
    m_conn_req = io_request{this, nullptr, m_fd, 0, op_connect};
    m_conn_pending = m_loop.submit_connect(m_fd, reinterpret_cast<const sockaddr*>(&a), len, &m_conn_req);
    if (!m_conn_pending)
        fail("08006", "the ring is full");
}

void pg_conn::connected_now()
{
    read();
    // A MySQL server speaks first, with its greeting.
    if (my())
    {
        m_phase = phase::auth;
        return;
    }
    // TLS is asked for over TCP; a local socket is private already.
    if (m_t.tls != tls_mode::off && m_addr.ss_family != AF_UNIX)
    {
        m_phase = phase::ssl_answer;
        std::string out;
        pg::build_ssl_request(out);
        m_wire += out;
        return flush();
    }
    send_startup();
}

void pg_conn::send_startup()
{
    m_phase = phase::auth;
    if (my())
    {
        my::handshake_response r;
        r.caps = my::cap::protocol_41 | my::cap::secure_connection | my::cap::plugin_auth | my::cap::plugin_auth_lenenc |
                 my::cap::long_password | my::cap::transactions | my::cap::multi_results | (m_ssl ? my::cap::ssl : 0) |
                 (m_t.db.empty() ? 0 : my::cap::connect_with_db);
        r.caps &= m_my_caps | my::cap::ssl;
        r.max_packet = static_cast<uint32_t>(max_message);
        r.charset = 45;   // utf8mb4_general_ci, known to MySQL 5.5+ and every MariaDB
        r.user = m_t.user;
        r.database = m_t.db;
        m_my_caps = r.caps;
        const std::string auth = my_answer(m_plugin, m_nonce);
        r.auth = auth;
        r.plugin = m_plugin;
        std::string payload;
        my::build_handshake_response(payload, r);
        return my_send(payload, m_my_seq);
    }
    std::vector<pg::kv> params = {{"user", m_t.user}, {"database", m_t.db.empty() ? m_t.user : m_t.db}};
    if (!m_t.application_name.empty())
        params.push_back({"application_name", m_t.application_name});
    if (m_t.replication)
        params.push_back({"replication", "database"});
    for (const auto& [k, v] : m_t.startup)
        params.push_back({k, v});
    std::string out;
    pg::build_startup(out, pg::version_3_0, params.data(), params.size());
    send(out);
}

void pg_conn::send(std::string_view bytes)
{
    m_queue_out.append(bytes);
    flush();
}

void pg_conn::flush()
{
    if (m_write_pending || m_phase == phase::dead || m_phase == phase::connecting || m_phase == phase::resolving)
        return;
    if (m_wire_off == m_wire.size())
    {
        m_wire.clear();
        m_wire_off = 0;
    }
    if (m_ssl)
    {
        size_t taken = 0;
        while (m_phase != phase::tls && taken < m_queue_out.size())
        {
            const int n = tls_context::ssl_write(m_ssl, m_queue_out.data() + taken,
                                                 static_cast<int>(std::min<size_t>(m_queue_out.size() - taken, 65536)));
            if (n < 0)
                return fail("08006", "TLS write failed");
            if (n == 0)
                break;
            taken += static_cast<size_t>(n);
        }
        m_queue_out.erase(0, taken);
        tls_context::take_out(m_ssl, m_wire);
    }
    else if (m_phase != phase::ssl_answer)
    {
        m_wire += m_queue_out;
        m_queue_out.clear();
    }
    if (m_wire_off == m_wire.size())
        return;
    const uint32_t len = static_cast<uint32_t>(std::min<size_t>(m_wire.size() - m_wire_off, 1u << 20));
    m_write_req = io_request{this, m_wire.data() + m_wire_off, m_fd, len, op_write};
    m_write_pending = m_loop.submit_write(m_fd, m_wire.data() + m_wire_off, len, &m_write_req);
    if (!m_write_pending)
        fail("08006", "the ring is full");
}

void pg_conn::read()
{
    if (m_read_pending || m_phase == phase::dead || m_fd < 0)
        return;
    m_read_req = io_request{this, m_rbuf.get(), m_fd, 65536, op_read};
    m_read_pending = m_loop.submit_read(m_fd, m_rbuf.get(), 65536, &m_read_req);
    if (!m_read_pending)
        fail("08006", "the ring is full");
}

void pg_conn::arm_tick()
{
    if (m_tick_pending || m_phase == phase::dead)
        return;
    m_tick_ts.tv_sec = 0;
    m_tick_ts.tv_nsec = 100 * 1000 * 1000;
    m_tick_req = io_request{this, nullptr, -1, 0, op_timeout};
    m_tick_pending = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void pg_conn::tick()
{
    const auto now = clock::now();
    if (m_phase == phase::resolving)
    {
        if (now - m_born > connect_bound)
            return fail("08006", "the server's name did not resolve in time");
        resolve();
    }
    else if (m_phase == phase::connecting || m_phase == phase::ssl_answer || m_phase == phase::tls ||
             m_phase == phase::auth)
    {
        if (now - m_born > connect_bound)
            return fail("08006", "the server did not sign us in in time");
    }
    else if (m_phase == phase::busy && m_has_cur && m_cur.timeout_ms)
    {
        // MySQL has no cancel key: ending the connection is what stops the statement there.
        if (my() && now >= m_deadline)
            return fail("57014", "the statement passed its deadline");
        if (!m_canceled_late && now >= m_deadline)
        {
            m_canceled_late = true;
            m_hard_deadline = now + cancel_grace;
            cancel();
        }
        else if (m_canceled_late && now >= m_hard_deadline)
            return fail("57014", "the statement passed its deadline and the server did not stop it");
    }
    else if (m_phase == phase::copy_both && now - m_last_status >= standby_every)
        send_standby(false);
}

void pg_conn::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    const int res = cqe->res;
    if (req == &m_tick_req)
    {
        m_tick_pending = false;
        if (m_phase != phase::dead)
        {
            tick();
            arm_tick();
        }
    }
    else if (req == &m_conn_req)
    {
        m_conn_pending = false;
        if (m_phase == phase::connecting)
        {
            if (res < 0)
                fail("08006", std::string("cannot connect: ") + std::strerror(-res));
            else
                connected_now();
        }
    }
    else if (req == &m_read_req)
    {
        m_read_pending = false;
        if (m_phase != phase::dead)
        {
            if (res <= 0)
                fail("08006", res == 0 ? "the server closed the connection" : std::strerror(-res));
            else
            {
                on_bytes(m_rbuf.get(), static_cast<size_t>(res));
                read();
            }
        }
    }
    else if (req == &m_write_req)
    {
        m_write_pending = false;
        if (m_phase != phase::dead)
        {
            if (res <= 0)
                fail("08006", "the write to the server failed");
            else
            {
                m_wire_off += static_cast<size_t>(res);
                flush();
                if (m_phase == phase::closing && m_wire_off == m_wire.size())
                {
                    ::shutdown(m_fd, SHUT_RDWR);
                    m_phase = phase::dead;
                }
            }
        }
    }
    else if (req == &m_cancel_conn)
    {
        if (res < 0)
        {
            m_cancel_pending = false;
            ::close(m_cancel_fd);
            m_cancel_fd = -1;
        }
        else
        {
            m_cancel_write = io_request{this, m_cancel_bytes.data(), m_cancel_fd,
                                        static_cast<uint32_t>(m_cancel_bytes.size()), op_write};
            if (!m_loop.submit_write(m_cancel_fd, m_cancel_bytes.data(), static_cast<uint32_t>(m_cancel_bytes.size()),
                                     &m_cancel_write))
            {
                m_cancel_pending = false;
                ::close(m_cancel_fd);
                m_cancel_fd = -1;
            }
        }
    }
    else if (req == &m_cancel_write)
    {
        // The server reads the request and closes; nothing comes back.
        m_cancel_pending = false;
        ::close(m_cancel_fd);
        m_cancel_fd = -1;
    }
    maybe_free();
}

void pg_conn::maybe_free()
{
    if (!m_self || m_read_pending || m_write_pending || m_tick_pending || m_conn_pending || m_cancel_pending)
        return;
    // Freed after this batch, never inside the call the ring made into it.
    m_loop.after_batch([s = std::move(m_self)] {});
}

void pg_conn::orphan()
{
    m_orphan = true;
    m_queue.clear();
    m_has_cur = false;
    if (m_phase != phase::dead)
    {
        m_phase = phase::dead;
        if (m_fd >= 0)
            ::shutdown(m_fd, SHUT_RDWR);
    }
    if (m_tick_pending)
        m_loop.submit_timeout_remove(&m_tick_req);
    m_self = shared_from_this();
    maybe_free();
}

void pg_conn::on_bytes(const char* p, size_t n)
{
    if (m_phase == phase::ssl_answer)
    {
        const char answer = p[0];
        if (answer == 'S')
        {
            tls_context* tls = client_tls();
            if (!tls)
                return fail("08006", "no TLS client context");
            // verify checks the certificate against the system's roots and the name; require only encrypts.
            m_ssl = m_t.tls == tls_mode::verify ? tls->create_ssl_client(m_t.host_or_path) : tls->create_ssl_unauthenticated();
            if (!m_ssl)
                return fail("08006", "TLS could not be set up");
            m_phase = phase::tls;
            if (tls_context::do_handshake(m_ssl) < 0)
                return fail("08006", "TLS handshake failed");
            flush();
            if (n > 1)
                on_bytes(p + 1, n - 1);
            return;
        }
        if (answer == 'N' && m_t.tls == tls_mode::prefer)
        {
            send_startup();
            if (n > 1)
                on_bytes(p + 1, n - 1);
            return;
        }
        return fail("08006", "the server does not speak TLS, which this connection requires");
    }
    if (m_ssl)
    {
        if (tls_context::bio_write_in(m_ssl, p, static_cast<int>(n)) < 0)
            return fail("08006", "TLS input overflow");
        if (m_phase == phase::tls)
        {
            const int r = tls_context::do_handshake(m_ssl);
            if (r < 0)
                return fail("08006", "TLS handshake failed");
            if (r == 1)
                send_startup();
        }
        if (m_phase != phase::tls)
        {
            char buf[65536];
            for (;;)
            {
                const int got = tls_context::ssl_read(m_ssl, buf, sizeof buf);
                if (got < 0)
                    return fail("08006", "the TLS stream closed");
                if (got == 0)
                    break;
                m_plain.append(buf, static_cast<size_t>(got));
            }
        }
        flush();
    }
    else
        m_plain.append(p, n);
    on_plain();
}

void pg_conn::on_plain()
{
    if (my())
        return my_plain();
    size_t off = 0;
    while (m_phase != phase::dead)
    {
        const auto h = pg::peek(std::string_view(m_plain).substr(off));
        if (!h)
            break;
        if (h->len < 4 || h->total() > max_message)
            return fail("08P01", "the server sent a message with a broken length");
        if (m_plain.size() - off < h->total())
            break;
        // Handled from a copy: a callback may enqueue, and the buffer must not move under the message being read.
        const std::string body = m_plain.substr(off + pg::head_size, h->len - 4);
        off += h->total();
        if (!on_message(h->type, body))
            break;
    }
    if (m_phase != phase::dead)
        m_plain.erase(0, off);
}

bool pg_conn::auth_message(char type, std::string_view body)
{
    if (type == 'E')
    {
        pg::error_view e;
        pg::read_error(body, e);
        fail(e.sqlstate.empty() ? std::string_view("08006") : e.sqlstate, e.message);
        return false;
    }
    if (type == 'N' || type == 'v')
        return true;
    if (type == 'S')
    {
        std::string_view n, v;
        if (pg::read_param_status(body, n, v))
            m_params[std::string(n)] = std::string(v);
        return true;
    }
    if (type == 'K')
    {
        std::string_view secret;
        if (pg::read_backend_key(body, m_pid, secret))
            m_secret.assign(secret);
        return true;
    }
    if (type == 'Z')
    {
        m_t.password.clear();
        m_phase = phase::ready;
        next();
        return m_phase != phase::dead;
    }
    if (type != 'R')
    {
        fail("08P01", "an unexpected message while signing in");
        return false;
    }
    uint32_t code = 0;
    std::string_view data;
    if (!pg::read_auth(body, code, data))
    {
        fail("08P01", "a malformed authentication request");
        return false;
    }
    std::string out, why;
    switch (code)
    {
    case 0:
        if (m_scram && !m_scram_final)
        {
            fail("28000", "the server ended SCRAM without proving it holds the credential");
            return false;
        }
        m_scram.reset();
        return true;
    case 3:
        pg::build_password(out, m_t.password);
        break;
    case 5:
        pg::build_password(out, pg::md5_response(m_t.user, m_t.password, data));
        break;
    case 10:
    {
        const std::string cbind = m_ssl ? tls_context::peer_end_point_hash(m_ssl) : std::string();
        m_scram = std::make_unique<pg::scram_client>(m_t.password, cbind);
        const std::string_view mech = m_scram->choose(data);
        if (mech.empty())
        {
            fail("28000", "the server offers no SASL mechanism this client speaks");
            return false;
        }
        pg::build_sasl_initial(out, mech, m_scram->client_first());
        break;
    }
    case 11:
    {
        std::string fin;
        if (!m_scram || !m_scram->server_first(data, fin, why))
        {
            fail("28000", why.empty() ? "an unexpected SASL continue" : why);
            return false;
        }
        pg::build_sasl_response(out, fin);
        break;
    }
    case 12:
        if (!m_scram || m_scram_final || !m_scram->server_final(data, why))
        {
            fail("28000", why.empty() ? "an unexpected SASL final" : why);
            return false;
        }
        m_scram_final = true;
        return true;
    default:
        fail("28000", "the server asks for GSSAPI, SSPI or Kerberos, which this client does not speak");
        return false;
    }
    send(out);
    return true;
}

bool pg_conn::on_message(char type, std::string_view body)
{
    if (m_phase == phase::auth)
        return auth_message(type, body);
    switch (type)
    {
    case 'S':
    {
        std::string_view n, v;
        if (pg::read_param_status(body, n, v))
            m_params[std::string(n)] = std::string(v);
        return true;
    }
    case 'N':
    case 'A':
        return true;
    case 'T':
    {
        uint16_t count = 0;
        if (!bytes::load_be16(body, 0, count))
            break;
        m_col_names.clear();
        m_cols.clear();
        size_t at = 2;
        for (uint16_t i = 0; i < count; ++i)
        {
            const size_t nul = body.find('\0', at);
            uint32_t oid = 0;
            if (nul == std::string_view::npos || !bytes::load_be32(body, nul + 7, oid) || body.size() < nul + 19)
                return fail("08P01", "a malformed RowDescription"), false;
            m_col_names.emplace_back(body.substr(at, nul - at));
            m_cols.push_back({{}, oid});
            at = nul + 19;
        }
        for (size_t i = 0; i < m_cols.size(); ++i)
            m_cols[i].name = m_col_names[i];
        if (m_has_cur && m_cur.on_columns)
            m_cur.on_columns(m_cols);
        return true;
    }
    case 'D':
    {
        uint16_t count = 0;
        if (!bytes::load_be16(body, 0, count))
            break;
        std::vector<std::string_view> values(count);
        std::unique_ptr<bool[]> nulls(new bool[count ? count : 1]());
        size_t at = 2;
        for (uint16_t i = 0; i < count; ++i)
        {
            uint32_t len = 0;
            if (!bytes::load_be32(body, at, len))
                return fail("08P01", "a malformed DataRow"), false;
            at += 4;
            if (len == 0xffffffffu)
            {
                nulls[i] = true;
                continue;
            }
            if (len > body.size() - at)
                return fail("08P01", "a malformed DataRow"), false;
            values[i] = body.substr(at, len);
            at += len;
        }
        if (m_has_cur && m_cur.on_row)
            m_cur.on_row(row_view{values.data(), nulls.get(), count});
        return true;
    }
    case 'C':
    {
        std::string_view tag;
        uint64_t rows = 0;
        if (pg::read_command_complete(body, tag, rows))
        {
            m_res.tag.assign(tag);
            m_res.rows = rows;
            if (m_has_cur && m_cur.on_tag)
                m_cur.on_tag(tag);
        }
        return true;
    }
    case 'E':
    {
        pg::error_view e;
        pg::read_error(body, e);
        // The first error is the statement's; a cancel's after it changes nothing.
        if (m_res.sqlstate.empty())
        {
            m_res.sqlstate.assign(e.sqlstate);
            m_res.message.assign(e.message);
            m_res.detail.assign(e.detail);
            m_res.hint.assign(e.hint);
            uint32_t at = 0;
            const auto r = std::from_chars(e.position.data(), e.position.data() + e.position.size(), at);
            m_res.position = r.ec == std::errc() ? at : 0;
        }
        if (m_phase == phase::copy_both)
        {
            m_phase = phase::busy;
            m_res.ok = false;
        }
        return true;
    }
    case 'I':
        // EmptyQueryResponse: a statement of nothing but space or comments, which a reader counts as one all the same.
        if (m_has_cur && m_cur.on_tag)
            m_cur.on_tag({});
        return true;
    case '1':
    case '2':
    case 'n':
    case 's':
        return true;
    case 'W':
        // CopyBothResponse: the replication stream begins.
        if (m_has_cur && m_cur.replication)
        {
            m_phase = phase::copy_both;
            m_last_status = clock::now();
            return true;
        }
        break;
    case 'd':
    {
        if (m_phase != phase::copy_both || !m_has_cur)
            return true;
        pg::repl_msg r;
        if (!pg::read_repl(body, r))
            return fail("08P01", "a malformed replication message"), false;
        if (r.type == 'w')
        {
            if (r.wal_end > m_received)
                m_received = r.wal_end;
            if (m_cur.on_xlog)
                m_cur.on_xlog(r.wal_start, r.wal_end, r.data);
        }
        else if (r.type == 'k')
        {
            if (r.wal_end > m_received)
                m_received = r.wal_end;
            if (r.reply_now)
                send_standby(false);
        }
        return m_phase != phase::dead;
    }
    case 'c':
        // The server ended the copy; it answers CommandComplete and ReadyForQuery after it.
        if (m_phase == phase::copy_both)
        {
            std::string done;
            done += 'c';
            bytes::append_be32(done, 4);
            send(done);
            m_phase = phase::busy;
        }
        return true;
    case 'G':
    case 'H':
        // A COPY this client never asked for: it is ended.
        {
            static constexpr std::string_view why = "COPY is not served";
            std::string f;
            f += 'f';
            bytes::append_be32(f, static_cast<uint32_t>(4 + why.size() + 1));
            f.append(why);
            f += '\0';
            send(f);
        }
        return true;
    case 'Z':
        if (m_phase == phase::busy || m_phase == phase::copy_both)
        {
            finish_current(m_res.sqlstate.empty());
            m_phase = phase::ready;
            next();
        }
        return m_phase != phase::dead;
    default:
        break;
    }
    fail("08P01", "an unexpected message from the server");
    return false;
}

void pg_conn::send_standby(bool reply_now)
{
    const int64_t now_us =
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const uint64_t done = m_confirmed;
    const std::string body = pg::build_standby_status(m_received, done, done, now_us - pg::pg_epoch_offset_us, reply_now);
    std::string out;
    out += 'd';
    bytes::append_be32(out, static_cast<uint32_t>(4 + body.size()));
    out += body;
    send(out);
    m_last_status = clock::now();
}

void pg_conn::confirm(uint64_t lsn)
{
    if (lsn > m_confirmed)
        m_confirmed = lsn;
    if (m_phase == phase::copy_both)
        send_standby(false);
}

void pg_conn::enqueue(pending p)
{
    if (m_phase == phase::dead || m_phase == phase::closing)
    {
        result r;
        r.sqlstate = "08006";
        r.message = "the connection is closed";
        if (p.on_done)
            p.on_done(r);
        return;
    }
    m_queue.push_back(std::move(p));
    if (m_phase == phase::ready)
        next();
}

void pg_conn::next()
{
    if (m_phase != phase::ready || m_queue.empty())
        return;
    m_cur = std::move(m_queue.front());
    m_queue.pop_front();
    m_has_cur = true;
    m_res = result{};
    m_canceled_late = false;
    if (m_cur.timeout_ms)
        m_deadline = clock::now() + std::chrono::milliseconds(m_cur.timeout_ms);
    m_phase = phase::busy;
    std::string out;
    if (my())
    {
        m_rs = rs::head;
        std::string payload(1, static_cast<char>(my::command::query));
        payload += m_cur.sql;
        return my_send(payload, 0);
    }
    socketley::arena a;
    if (m_cur.replication)
        out.append(pg::build_query(a, pg::start_command(m_cur.spec, m_cur.from)));
    else if (m_cur.values.empty())
        out.append(pg::build_query(a, m_cur.sql));
    else
    {
        // The unnamed statement with text parameters: Parse, Bind, Describe, Execute, Sync in one write.
        out.append(pg::build_parse(a, {}, m_cur.sql, {}, 0));
        std::vector<std::string_view> values(m_cur.values.begin(), m_cur.values.end());
        std::unique_ptr<bool[]> nulls(new bool[values.size()]());
        for (size_t i = 0; i < values.size(); ++i)
            nulls[i] = m_cur.nulls[i];
        pg::build_bind_text(out, {}, {}, values.data(), nulls.get(), values.size());
        out.append(pg::build_describe(a, 'P', {}));
        pg::build_execute(out, {}, 0);
        out.append(pg::build_sync(a));
    }
    send(out);
}

void pg_conn::finish_current(bool ok)
{
    if (!m_has_cur)
        return;
    m_has_cur = false;
    m_res.ok = ok;
    pending done = std::move(m_cur);
    m_cur = pending{};
    if (done.on_done && !m_orphan)
        done.on_done(m_res);
}

void pg_conn::fail(std::string_view sqlstate, std::string_view why)
{
    if (m_phase == phase::dead)
        return;
    m_phase = phase::dead;
    if (m_fd >= 0)
        ::shutdown(m_fd, SHUT_RDWR);
    result r;
    r.sqlstate = std::string(sqlstate);
    r.message = std::string(why);
    std::vector<done_fn> owed;
    if (m_has_cur && m_cur.on_done)
        owed.push_back(std::move(m_cur.on_done));
    m_has_cur = false;
    for (auto& p : m_queue)
        if (p.on_done)
            owed.push_back(std::move(p.on_done));
    m_queue.clear();
    if (m_orphan)
        return;
    for (auto& d : owed)
        d(r);
}

void pg_conn::cancel()
{
    if (!m_has_cur || m_cancel_pending || m_secret.empty() || m_addr_len == 0)
        return;
    m_cancel_fd = ::socket(m_addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (m_cancel_fd < 0)
        return;
    m_cancel_bytes.clear();
    pg::build_cancel(m_cancel_bytes, m_pid, m_secret);
    m_cancel_conn = io_request{this, nullptr, m_cancel_fd, 0, op_connect};
    m_cancel_pending = m_loop.submit_connect(m_cancel_fd, reinterpret_cast<const sockaddr*>(&m_addr), m_addr_len,
                                             &m_cancel_conn);
    if (!m_cancel_pending)
    {
        ::close(m_cancel_fd);
        m_cancel_fd = -1;
    }
}

void pg_conn::close(bool call_back)
{
    if (m_phase == phase::dead || m_phase == phase::closing)
        return;
    std::vector<done_fn> owed;
    for (auto& p : m_queue)
        if (p.on_done)
            owed.push_back(std::move(p.on_done));
    m_queue.clear();
    if (m_has_cur && m_cur.on_done)
        owed.push_back(std::move(m_cur.on_done));
    m_has_cur = false;
    const bool signed_in = connected();
    if (signed_in)
    {
        std::string out;
        if (my())
            my::append_packet(out, std::string_view("\x01", 1), 0);
        else
            pg::build_terminate(out);
        m_phase = phase::closing;
        send(out);
    }
    else
    {
        m_phase = phase::dead;
        if (m_fd >= 0)
            ::shutdown(m_fd, SHUT_RDWR);
    }
    if (!call_back)
        return;
    result r;
    r.sqlstate = "08006";
    r.message = "the connection was closed";
    for (auto& d : owed)
        d(r);
}

// ── MySQL and MariaDB ───────────────────────────────────────────────────────

void pg_conn::my_send(std::string_view payload, uint8_t seq)
{
    std::string out;
    my::append_packet(out, payload, seq);
    send(out);
}

void pg_conn::my_plain()
{
    size_t off = 0;
    while (m_phase != phase::dead)
    {
        const std::string_view in = std::string_view(m_plain).substr(off);
        size_t len = 0;
        uint8_t seq = 0;
        my::head h;
        if (my::peek(in, h) && h.len > max_message)
            return fail("08P01", "the server sent a packet past the client's bound");
        const size_t whole = my::whole_packet(in, len, seq);
        if (whole == 0)
            break;
        if (len > max_message)
            return fail("08P01", "the server sent a packet past the client's bound");
        // Handled from a copy: a callback may enqueue, and the buffer must not move under the packet being read.
        const std::string payload(my::payload_of(in, m_scratch));
        off += whole;
        if (!(m_phase == phase::auth ? my_auth(seq, payload) : my_result(payload)))
            break;
    }
    if (m_phase != phase::dead)
        m_plain.erase(0, off);
}

std::string pg_conn::my_answer(std::string_view plugin, std::string_view nonce)
{
    const bool secure = m_ssl || m_addr.ss_family == AF_UNIX;
    if (plugin == my::auth::native_password)
        return my::auth::native_scramble(m_t.password, nonce);
    if (plugin == my::auth::caching_sha2_password)
        return my::auth::sha2_scramble(m_t.password, nonce);
    if (plugin == my::auth::client_ed25519)
        return my::auth::ed25519_signature(m_t.password, nonce);
    if (plugin == my::auth::clear_password || plugin == my::auth::sha256_password)
    {
        // In clear only where the channel is private; otherwise sha256_password asks for the server's key first.
        if (secure)
            return my::auth::clear_text(m_t.password);
        return plugin == my::auth::sha256_password ? std::string(1, my::auth::sha256_request_key) : std::string();
    }
    return {};
}

bool pg_conn::my_greeting(std::string_view payload)
{
    if (my::is_err(payload))
    {
        my::err_packet e;
        my::read_err(payload, my::cap::protocol_41, e);
        fail(e.sqlstate.empty() ? std::string_view("08004") : e.sqlstate, e.message);
        return false;
    }
    my::handshake h;
    std::string why;
    if (!my::read_handshake(payload, h, why))
    {
        fail("08P01", why.empty() ? "a malformed greeting" : why);
        return false;
    }
    if (!(h.caps & my::cap::protocol_41))
    {
        fail("08004", "the server is older than MySQL 4.1");
        return false;
    }
    m_greeted = true;
    m_my_caps = h.caps;
    m_nonce.assign(h.nonce());
    m_plugin.assign(h.plugin.empty() ? my::auth::native_password : h.plugin);
    m_params["server_version"] = std::string(h.server_version);
    m_pid = h.connection_id;
    // An unknown plugin is answered as mysql_native_password; the server switches to its own if it must.
    if (m_plugin != my::auth::native_password && m_plugin != my::auth::caching_sha2_password &&
        m_plugin != my::auth::client_ed25519 && m_plugin != my::auth::sha256_password)
        m_plugin.assign(my::auth::native_password);
    if (m_t.tls != tls_mode::off && m_addr.ss_family != AF_UNIX)
    {
        if (!(h.caps & my::cap::ssl))
        {
            if (m_t.tls != tls_mode::prefer)
            {
                fail("08006", "the server does not speak TLS, which this connection requires");
                return false;
            }
        }
        else
        {
            tls_context* tls = client_tls();
            if (!tls)
            {
                fail("08006", "no TLS client context");
                return false;
            }
            std::string req;
            my::build_ssl_request(req, (my::cap::protocol_41 | my::cap::secure_connection | my::cap::plugin_auth |
                                        my::cap::plugin_auth_lenenc | my::cap::ssl) & h.caps,
                                  static_cast<uint32_t>(max_message), 45);
            my_send(req, 1);
            m_my_seq = 2;
            m_ssl = m_t.tls == tls_mode::verify ? tls->create_ssl_client(m_t.host_or_path)
                                                : tls->create_ssl_unauthenticated();
            if (!m_ssl)
            {
                fail("08006", "TLS could not be set up");
                return false;
            }
            m_phase = phase::tls;
            if (tls_context::do_handshake(m_ssl) < 0)
            {
                fail("08006", "TLS handshake failed");
                return false;
            }
            flush();
            return true;
        }
    }
    send_startup();
    return m_phase != phase::dead;
}

bool pg_conn::my_auth(uint8_t seq, std::string_view payload)
{
    if (!m_greeted)
        return my_greeting(payload);
    if (payload.empty())
    {
        fail("08P01", "an empty packet while signing in");
        return false;
    }
    const auto head = static_cast<uint8_t>(payload[0]);
    const uint8_t reply = static_cast<uint8_t>(seq + 1);
    if (head == 0x00)
    {
        m_t.password.clear();
        m_phase = phase::ready;
        next();
        return m_phase != phase::dead;
    }
    if (head == 0xff)
    {
        my::err_packet e;
        my::read_err(payload, m_my_caps, e);
        fail(e.sqlstate.empty() || e.sqlstate == "HY000" ? std::string_view("28000") : e.sqlstate, e.message);
        return false;
    }
    if (head == 0xfe)
    {
        my::auth_switch sw;
        if (!my::read_auth_switch(payload, sw))
        {
            fail("08P01", "a malformed AuthSwitchRequest");
            return false;
        }
        // The nonce ends with a NUL where the server writes it as a string.
        std::string_view nonce = sw.data;
        if (!nonce.empty() && nonce.back() == '\0')
            nonce.remove_suffix(1);
        m_plugin.assign(sw.plugin);
        m_nonce.assign(nonce);
        if (m_plugin != my::auth::native_password && m_plugin != my::auth::caching_sha2_password &&
            m_plugin != my::auth::client_ed25519 && m_plugin != my::auth::sha256_password &&
            m_plugin != my::auth::clear_password)
        {
            fail("28000", "the server asks for the sign-in plugin " + m_plugin + ", which this client does not speak");
            return false;
        }
        if (m_plugin == my::auth::clear_password && !m_ssl && m_addr.ss_family != AF_UNIX)
        {
            fail("28000", "the server asks for the password in clear over a connection without TLS");
            return false;
        }
        my_send(my_answer(m_plugin, m_nonce), reply);
        return true;
    }
    if (head == 0x01)
    {
        std::string_view data;
        if (!my::read_auth_more(payload, data) || data.empty())
        {
            fail("08P01", "a malformed AuthMoreData");
            return false;
        }
        if (m_plugin == my::auth::caching_sha2_password && data.size() == 1)
        {
            if (data[0] == my::auth::sha2_fast_ok)
                return true;   // OK follows
            if (data[0] != my::auth::sha2_full)
            {
                fail("08P01", "an unknown caching_sha2_password step");
                return false;
            }
            if (m_ssl || m_addr.ss_family == AF_UNIX)
                my_send(my::auth::clear_text(m_t.password), reply);
            else
                my_send(std::string_view(&my::auth::sha2_request_key, 1), reply);
            return true;
        }
        // The server's public key: the password goes encrypted under it.
        std::string cipher, why;
        if (!my::auth::encrypt_password(data, m_t.password, m_nonce, cipher, why))
        {
            fail("28000", why.empty() ? "the server's public key is not usable" : why);
            return false;
        }
        my_send(cipher, reply);
        return true;
    }
    fail("08P01", "an unexpected packet while signing in");
    return false;
}

namespace
{
// The Postgres type a MySQL column's values read as: numbers as numbers, everything else as text.
uint32_t pg_oid_of(my::field_type t)
{
    switch (t)
    {
    case my::field_type::tiny:
    case my::field_type::short_:
    case my::field_type::long_:
    case my::field_type::longlong:
    case my::field_type::int24:
    case my::field_type::year:
        return 20;
    case my::field_type::float_:
        return 700;
    case my::field_type::double_:
        return 701;
    case my::field_type::decimal:
    case my::field_type::newdecimal:
        return 1700;
    default:
        return 25;
    }
}
}   // namespace

void pg_conn::my_finish(bool ok)
{
    finish_current(ok);
    if (m_phase == phase::dead)
        return;
    m_phase = phase::ready;
    next();
}

bool pg_conn::my_result(std::string_view payload)
{
    if (m_phase != phase::busy || payload.empty())
    {
        fail("08P01", "a packet from the server nobody asked for");
        return false;
    }
    if (my::is_err(payload))
    {
        my::err_packet e;
        my::read_err(payload, m_my_caps, e);
        if (m_res.sqlstate.empty())
        {
            m_res.sqlstate.assign(e.sqlstate.empty() ? std::string_view("HY000") : e.sqlstate);
            m_res.message.assign(e.message);
        }
        my_finish(false);
        return m_phase != phase::dead;
    }
    switch (m_rs)
    {
    case rs::head:
    {
        if (my::is_ok(payload))
        {
            my::ok_packet ok;
            if (!my::read_ok(payload, m_my_caps, ok))
                return fail("08P01", "a malformed OK"), false;
            m_res.rows = ok.affected_rows;
            m_res.tag = "OK " + std::to_string(ok.affected_rows);
            if (ok.status & my::status::more_results)
                return true;
            my_finish(m_res.sqlstate.empty());
            return m_phase != phase::dead;
        }
        uint64_t n = 0;
        bool meta = true;
        if (static_cast<uint8_t>(payload[0]) == 0xfb || !my::read_column_count(payload, m_my_caps, n, meta))
            return fail("08P01", "a malformed result set head"), false;
        m_cols_left = n;
        m_col_names.clear();
        m_cols.clear();
        m_res.rows = 0;
        m_rs = rs::columns;
        return true;
    }
    case rs::columns:
    {
        my::column_def c;
        if (!my::read_column_def(payload, m_my_caps, c))
            return fail("08P01", "a malformed column definition"), false;
        m_col_names.emplace_back(c.name);
        m_cols.push_back({{}, pg_oid_of(c.type)});
        if (--m_cols_left == 0)
        {
            for (size_t i = 0; i < m_cols.size(); ++i)
                m_cols[i].name = m_col_names[i];
            if (m_has_cur && m_cur.on_columns)
                m_cur.on_columns(m_cols);
            m_rs = (m_my_caps & my::cap::deprecate_eof) ? rs::rows : rs::eof;
        }
        return m_phase != phase::dead;
    }
    case rs::eof:
        m_rs = rs::rows;
        return true;
    case rs::rows:
    {
        if (my::ends_rows(payload, m_my_caps))
        {
            uint16_t warnings = 0, st = 0;
            if (m_my_caps & my::cap::deprecate_eof)
            {
                my::ok_packet ok;
                my::read_ok(payload, m_my_caps, ok);
                st = ok.status;
            }
            else
                my::read_eof(payload, warnings, st);
            m_res.tag = "SELECT " + std::to_string(m_res.rows);
            if (st & my::status::more_results)
            {
                m_rs = rs::head;
                return true;
            }
            my_finish(m_res.sqlstate.empty());
            return m_phase != phase::dead;
        }
        const size_t count = m_cols.size();
        std::vector<std::string_view> values(count);
        std::unique_ptr<bool[]> nulls(new bool[count ? count : 1]());
        size_t at = 0;
        for (size_t i = 0; i < count; ++i)
        {
            if (at < payload.size() && static_cast<uint8_t>(payload[at]) == 0xfb)
            {
                nulls[i] = true;
                ++at;
                continue;
            }
            if (!my::read_lenenc_str(payload, at, values[i]))
                return fail("08P01", "a malformed row"), false;
        }
        ++m_res.rows;
        if (m_has_cur && m_cur.on_row)
            m_cur.on_row(row_view{values.data(), nulls.get(), count});
        return m_phase != phase::dead;
    }
    }
    return true;
}

// ── sql_client ──────────────────────────────────────────────────────────────

struct sql_client::impl
{
    std::shared_ptr<pg_conn> c;
};

sql_client::sql_client(event_loop& loop, target t) : m(std::make_unique<impl>())
{
    m->c = std::make_shared<pg_conn>(loop, std::move(t));
    m->c->begin();
}

std::weak_ptr<const void> sql_client::lifetime() const
{
    return m->c;
}

sql_client::~sql_client()
{
    if (m && m->c)
        m->c->orphan();
}

void sql_client::query(std::string_view sql, std::span<const param> params, columns_fn on_columns, row_fn on_row,
                       done_fn on_done, uint32_t timeout_ms, tag_fn on_tag)
{
    if (m->c->my() && !params.empty())
    {
        // The text protocol has no parameters; a statement prepared on the server would be one round trip more.
        result r;
        r.sqlstate = "0A000";
        r.message = "a MySQL connection takes its values written into the statement, not as parameters";
        if (on_done)
            on_done(r);
        return;
    }
    pg_conn::pending p;
    p.sql = std::string(sql);
    for (const auto& x : params)
    {
        p.values.emplace_back(x.text);
        p.nulls.push_back(x.null);
    }
    p.on_columns = std::move(on_columns);
    p.on_row = std::move(on_row);
    p.on_done = std::move(on_done);
    p.on_tag = std::move(on_tag);
    p.timeout_ms = timeout_ms;
    m->c->enqueue(std::move(p));
}

void sql_client::start_replication(const pg::slot_spec& spec, uint64_t from_lsn, xlog_fn on_xlog, done_fn on_end)
{
    if (m->c->my())
    {
        result r;
        r.sqlstate = "0A000";
        r.message = "replication is a Postgres connection's";
        if (on_end)
            on_end(r);
        return;
    }
    pg_conn::pending p;
    p.replication = true;
    p.spec = spec;
    p.from = from_lsn;
    p.on_xlog = std::move(on_xlog);
    p.on_done = std::move(on_end);
    m->c->enqueue(std::move(p));
}

void sql_client::confirm(uint64_t lsn) { m->c->confirm(lsn); }
void sql_client::cancel() { m->c->cancel(); }
void sql_client::close() { m->c->close(true); }
bool sql_client::connected() const { return m->c->connected(); }
bool sql_client::idle() const { return m->c->idle(); }
std::string_view sql_client::server_param(std::string_view name) const { return m->c->server_param(name); }

}   // namespace socketley::sql
