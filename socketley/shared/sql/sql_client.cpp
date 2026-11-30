#include "sql_client.h"

#include <cerrno>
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
        if (path.find(".s.PGSQL.") == std::string::npos)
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
    std::vector<pg::kv> params = {{"user", m_t.user}, {"database", m_t.db.empty() ? m_t.user : m_t.db}};
    if (!m_t.application_name.empty())
        params.push_back({"application_name", m_t.application_name});
    if (m_t.replication)
        params.push_back({"replication", "database"});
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
        }
        if (m_phase == phase::copy_both)
        {
            m_phase = phase::busy;
            m_res.ok = false;
        }
        return true;
    }
    case 'I':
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

// ── sql_client ──────────────────────────────────────────────────────────────

struct sql_client::impl
{
    std::shared_ptr<pg_conn> c;
};

sql_client::sql_client(event_loop& loop, target t) : m(std::make_unique<impl>())
{
    m->c = std::make_shared<pg_conn>(loop, std::move(t));
    if (m->c->m_t.p != proto::postgres)
    {
        m->c->m_phase = pg_conn::phase::dead;
        return;
    }
    m->c->begin();
}

sql_client::~sql_client()
{
    if (m && m->c)
        m->c->orphan();
}

void sql_client::query(std::string_view sql, std::span<const param> params, columns_fn on_columns, row_fn on_row,
                       done_fn on_done, uint32_t timeout_ms)
{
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
    p.timeout_ms = timeout_ms;
    m->c->enqueue(std::move(p));
}

void sql_client::start_replication(const pg::slot_spec& spec, uint64_t from_lsn, xlog_fn on_xlog, done_fn on_end)
{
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
