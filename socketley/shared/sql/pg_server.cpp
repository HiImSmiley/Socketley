#include "pg_server.h"

#include <algorithm>
#include <cstring>

#include "pg_format.h"
#include "pg_wire.h"
#include "../util/byte_codec.h"
#include "../util/random_id.h"
#include "../util/version.h"

namespace socketley::sql::pg
{

namespace
{

// A process-wide secret the stand-in credential of an unknown user is made from.
const std::string& stand_in_secret()
{
    static const std::string s = socketley::random_b64url(32);
    return s;
}

// Physical replication (a standby, pg_basebackup): logical replication alone is served, on replication=database.
bool physical_asked(std::string_view v)
{
    return v == "true" || v == "on" || v == "yes" || v == "1";
}

// A message of `type` with an empty body.
void empty_message(std::string& out, char type)
{
    out += type;
    socketley::bytes::append_be32(out, 4);
}

void begin_message(std::string& out, char type, size_t& at)
{
    at = out.size();
    out += type;
    out.append(4, '\0');
}

void end_message(std::string& out, size_t at)
{
    socketley::bytes::store_be32(out.data() + at + 1, static_cast<uint32_t>(out.size() - at - 1));
}

void cstr(std::string& out, std::string_view s)
{
    out.append(s);
    out += '\0';
}

// ErrorResponse or NoticeResponse with every field the error carries.
void error_message(std::string& out, char type, std::string_view severity, const sql_error& e)
{
    size_t at;
    begin_message(out, type, at);
    out += 'S';
    cstr(out, severity);
    out += 'V';
    cstr(out, severity);
    out += 'C';
    cstr(out, e.sqlstate);
    out += 'M';
    cstr(out, e.message);
    if (!e.detail.empty())
    {
        out += 'D';
        cstr(out, e.detail);
    }
    if (!e.hint.empty())
    {
        out += 'H';
        cstr(out, e.hint);
    }
    if (e.position)
    {
        out += e.internal_query.empty() ? 'P' : 'p';
        cstr(out, std::to_string(e.position));
    }
    if (!e.internal_query.empty())
    {
        out += 'q';
        cstr(out, e.internal_query);
    }
    if (!e.context.empty())
    {
        out += 'W';
        cstr(out, e.context);
    }
    out += '\0';
    end_message(out, at);
}

sql_error err(std::string_view sqlstate, std::string message)
{
    sql_error e;
    e.sqlstate = std::string(sqlstate);
    e.message = std::move(message);
    return e;
}

// A Bind read whole: its formats, values and result formats as views.
struct bind_parts
{
    std::string_view portal, statement;
    std::vector<uint16_t> formats;
    std::vector<std::string_view> values;
    std::vector<bool> nulls;
    std::vector<uint16_t> result_formats;
};

bool read_bind_parts(std::string_view body, bind_parts& out)
{
    size_t at = 0;
    const auto cstring = [&](std::string_view& v) {
        const size_t nul = body.find('\0', at);
        if (nul == std::string_view::npos)
            return false;
        v = body.substr(at, nul - at);
        at = nul + 1;
        return true;
    };
    const auto u16 = [&](uint16_t& v) { return socketley::bytes::load_be16(body, at, v) && (at += 2, true); };
    uint16_t n = 0;
    if (!cstring(out.portal) || !cstring(out.statement) || !u16(n))
        return false;
    for (uint16_t i = 0; i < n; ++i)
    {
        uint16_t f = 0;
        if (!u16(f) || f > 1)
            return false;
        out.formats.push_back(f);
    }
    uint16_t np = 0;
    if (!u16(np))
        return false;
    for (uint16_t i = 0; i < np; ++i)
    {
        uint32_t len = 0;
        if (!socketley::bytes::load_be32(body, at, len))
            return false;
        at += 4;
        if (len == 0xffffffffu)
        {
            out.values.emplace_back();
            out.nulls.push_back(true);
            continue;
        }
        if (len > body.size() - at)
            return false;
        out.values.push_back(body.substr(at, len));
        out.nulls.push_back(false);
        at += len;
    }
    uint16_t nr = 0;
    if (!u16(nr))
        return false;
    for (uint16_t i = 0; i < nr; ++i)
    {
        uint16_t f = 0;
        if (!u16(f) || f > 1)
            return false;
        out.result_formats.push_back(f);
    }
    return at == body.size() && (out.formats.size() <= 1 || out.formats.size() == out.values.size());
}

void row_description(std::string& out, std::span<const column> cols, std::span<const uint16_t> formats)
{
    size_t at;
    begin_message(out, 'T', at);
    socketley::bytes::append_be16(out, static_cast<uint16_t>(cols.size()));
    for (size_t i = 0; i < cols.size(); ++i)
    {
        const column& c = cols[i];
        cstr(out, c.name);
        socketley::bytes::append_be32(out, c.table_oid);
        socketley::bytes::append_be16(out, c.table_column);
        socketley::bytes::append_be32(out, c.type_oid);
        socketley::bytes::append_be16(out, static_cast<uint16_t>(c.type_len));
        socketley::bytes::append_be32(out, static_cast<uint32_t>(c.type_mod));
        const uint16_t f = formats.empty() ? 0 : formats.size() == 1 ? formats[0] : i < formats.size() ? formats[i] : 0;
        socketley::bytes::append_be16(out, f);
    }
    end_message(out, at);
}

}   // namespace

server_session::server_session(server_io& io) : m_io(io) {}

server_session::~server_session()
{
    *m_alive = false;
}

// ── the startup ─────────────────────────────────────────────────────────────

size_t server_session::feed(std::string_view bytes)
{
    size_t used = 0;
    while (m_phase == phase::startup && used < bytes.size())
    {
        const size_t n = startup_bytes(bytes.substr(used));
        if (n == 0)
            return used;
        used += n;
    }
    while (used < bytes.size())
    {
        if (m_phase == phase::closed)
            return bytes.size();
        // While a statement runs or a password is checked, the client's next messages wait where they are.
        if (m_phase == phase::running || m_phase == phase::checking || m_phase == phase::startup ||
            m_phase == phase::moved)
            return used;
        const std::string_view rest = bytes.substr(used);
        const auto h = peek(rest);
        if (!h)
            return used;
        if (h->len < 4 || h->total() > max_message)
        {
            send_error(err("08P01", "invalid message length"), true);
            m_phase = phase::closed;
            m_io.close();
            return bytes.size();
        }
        if (rest.size() < h->total())
            return used;
        used += h->total();
        if (m_keep && m_phase != phase::auth)
            m_pipeline.append(rest.substr(0, h->total()));
        if (!message(h->type, rest.substr(head_size, h->len - 4)))
            return m_phase == phase::closed ? bytes.size() : used;
    }
    return used;
}

size_t server_session::startup_bytes(std::string_view in)
{
    const first_packet kind = classify(in);
    if (kind == first_packet::direct_tls)
    {
        // Postgres 17's sslnegotiation=direct: the ClientHello stays where it is and becomes the handshake.
        m_direct_tls = true;
        if (m_io.is_tls() || !m_io.tls_available() || !m_io.start_tls({}))
        {
            m_phase = phase::closed;
            m_io.close();
            return in.size();
        }
        return 0;
    }
    if (kind == first_packet::need_more)
        return 0;
    if (kind == first_packet::bad)
    {
        m_phase = phase::closed;
        m_io.close();
        return in.size();
    }
    const uint32_t len = startup_length(in);
    if (in.size() < len)
        return 0;
    const std::string_view packet = in.substr(0, len);
    switch (kind)
    {
    case first_packet::ssl_request:
        // CVE-2021-23214: bytes behind an SSLRequest were sent before the handshake and are no one's to trust.
        if (in.size() > len)
        {
            m_phase = phase::closed;
            m_io.close();
            return in.size();
        }
        if (m_io.is_tls() || !m_io.tls_available())
        {
            m_io.send("N");
            return len;
        }
        if (!m_io.start_tls("S"))
        {
            m_phase = phase::closed;
            m_io.close();
            return in.size();
        }
        return len;
    case first_packet::gssenc_request:
        m_io.send("N");
        return len;
    case first_packet::cancel:
    {
        cancel_view c;
        if (read_cancel(packet, c))
            m_io.cancel(c.pid, c.secret);
        m_phase = phase::closed;
        m_io.close();
        return in.size();
    }
    case first_packet::startup:
        startup_packet(packet);
        if (m_handed)
            return 0;
        return m_phase == phase::closed ? in.size() : len;
    default:
        break;
    }
    return in.size();
}

bool server_session::startup_packet(std::string_view packet)
{
    startup_view v;
    std::string why;
    const auto refuse = [&](std::string_view sqlstate, std::string message) {
        send_error(err(sqlstate, std::move(message)), true);
        m_phase = phase::closed;
        m_io.close();
        return false;
    };
    if (!read_startup(packet, v, why))
        return refuse("08P01", why);
    m_startup_raw.assign(packet);
    if (const sql_error* e = m_io.turned_away())
    {
        send_error(*e, true);
        m_phase = phase::closed;
        m_io.close();
        return false;
    }
    if (m_direct_tls && m_io.alpn() != "postgresql")
        return refuse("08P01", "direct TLS without the ALPN protocol postgresql");
    if (physical_asked(v.get("replication")))
        return refuse("0A000", "physical replication is not served: connect with replication=database");
    m_replication = v.get("replication") == "database";
    m_user = std::string(v.get("user"));
    if (m_user.empty())
        return refuse("28000", "no PostgreSQL user name specified in startup packet");
    m_database = std::string(v.get("database"));
    if (m_database.empty())
        m_database = m_user;
    if (!m_resuming && m_io.hand_over(m_database))
    {
        m_handed = true;
        m_phase = phase::closed;
        return false;
    }
    m_application = std::string(v.get("application_name"));
    for (size_t i = 0; i < v.count; ++i)
        if (!v.params[i].key.starts_with("_pq_.") && v.params[i].key != "user" && v.params[i].key != "database")
            m_startup[std::string(v.params[i].key)] = std::string(v.params[i].value);
    // 3.2 is the newest this server speaks; a newer minor or a _pq_ option is answered as Postgres answers it.
    const uint32_t minor = v.version & 0xffff;
    std::string unknown;
    uint32_t unknown_count = 0;
    for (size_t i = 0; i < v.count; ++i)
        if (v.params[i].key.starts_with("_pq_."))
        {
            unknown.append(v.params[i].key);
            unknown += '\0';
            ++unknown_count;
        }
    m_version = minor >= 2 ? version_3_2 : version_3_0;
    m_out.clear();
    if (minor > 2 || unknown_count)
        // The whole version goes in it, 3 << 16 | minor, as Postgres sends it and libpq reads it.
        build_negotiate_version(m_out, version_3_0 | (minor > 2 ? 2 : minor), unknown, unknown_count);
    if (!m_out.empty())
        m_io.send(m_out);
    if (m_resuming)
    {
        signed_in_as(m_method);
        return m_phase != phase::closed;
    }
    m_phase = phase::auth;
    begin_auth();
    return m_phase != phase::closed;
}

void server_session::resume(std::string_view startup_packet_bytes, std::string_view method)
{
    m_resuming = true;
    m_method = std::string(method);
    startup_packet(startup_packet_bytes);
}

void server_session::pipeline(std::string& parsed, std::string& answered, std::string& live) const
{
    for (const auto& [name, bytes] : m_parsed)
        parsed += bytes;
    answered.append(m_pipeline, 0, m_flushed);
    live.append(m_pipeline, m_flushed, std::string::npos);
}

void server_session::begin_auth()
{
    if (!m_io.may_sign_in())
    {
        send_error(err("28000", "too many failed sign-ins from this address"), true);
        m_phase = phase::closed;
        m_io.close();
        return;
    }
    // A client certificate verified against --ca whose name is the user signs it in (Postgres' cert method).
    if (m_io.is_tls())
    {
        const std::string cert = m_io.certificate_user();
        if (!cert.empty() && cert == m_user)
            return signed_in_as("cert");
    }
    const account a = m_io.account_of(m_user);
    if (a.trust)
        return signed_in_as("trust");
    m_out.clear();
    // A name the runtime holds no password for, under an idp: its token by OAUTHBEARER, only where no one can read it.
    if (a.oauth)
    {
        if (!m_io.is_tls() && !m_io.is_local())
        {
            send_error(err("28000", "OAUTHBEARER sends a bearer token: connect over TLS"), true);
            m_io.sign_in_failed(m_user, "oauth");
            m_phase = phase::closed;
            m_io.close();
            return;
        }
        m_method = "oauth";
        m_auth.start_oauth(m_user, m_io.oauth_error(), m_out);
        m_io.send(m_out);
        return;
    }
    sasl::scram_credential scram;
    const bool has_scram = a.known && !a.scram_sha256.empty() && sasl::scram_parse(a.scram_sha256, scram);
    if (has_scram)
    {
        m_method = "scram-sha-256";
        m_auth.start_scram(m_user, scram, std::string(m_io.channel_binding()), m_out);
    }
    else if (m_io.is_tls() || m_io.is_local())
    {
        // A password checked by the runtime (a scrypt line, an idp token), only where no one can read it.
        m_method = "password";
        m_auth.start_cleartext(m_user, m_out);
    }
    else if (a.known && a.password_hash)
    {
        send_error(err("28P01", "the account has no SCRAM credential and the connection is not private: write one "
                                "with `socketley sql passwd`, or connect over TLS"),
                   true);
        m_io.sign_in_failed(m_user, "scram-sha-256");
        m_phase = phase::closed;
        m_io.close();
        return;
    }
    else
    {
        // An unknown user meets a SCRAM exchange that cannot succeed, so the answer says nothing of who exists.
        m_method = "scram-sha-256";
        m_auth.start_scram(m_user, sasl::scram_server::stand_in(sasl::scram_hash::sha256, stand_in_secret(), m_user),
                           std::string(m_io.channel_binding()), m_out);
    }
    m_io.send(m_out);
}

void server_session::auth_step(auth_server::step s, std::string& out)
{
    switch (s)
    {
    case auth_server::step::more:
        m_io.send(out);
        return;
    case auth_server::step::check:
    {
        m_phase = phase::checking;
        std::weak_ptr<bool> alive = m_alive;
        auto verdict = [this, alive](bool ok) {
            const auto a = alive.lock();
            if (!a || !*a || m_phase != phase::checking)
                return;
            m_phase = phase::auth;
            m_out.clear();
            const auto step = m_auth.finish(ok, m_out);
            if (step == auth_server::step::ok)
                signed_in_as(m_method);
            else
                auth_step(step, m_out);
            // A refusal may have closed the connection, and this session with it.
            if (*a)
                m_io.wake();
        };
        if (m_method == "oauth")
            m_io.check_token(m_user, m_auth.password(), std::move(verdict));
        else
            m_io.check_password(m_user, m_auth.password(), std::move(verdict));
        return;
    }
    case auth_server::step::ok:
        if (!out.empty())
            m_io.send(out);
        return signed_in_as(m_auth.bound() ? "scram-sha-256-plus" : "scram-sha-256");
    case auth_server::step::fail:
        m_io.sign_in_failed(m_user, m_method);
        m_io.send(out);
        m_phase = phase::closed;
        m_io.close();
        return;
    }
}

void server_session::signed_in_as(std::string_view method)
{
    m_method = std::string(method);
    m_phase = phase::checking;
    std::weak_ptr<bool> alive = m_alive;
    m_io.open(m_user, m_database, m_method, [this, alive](std::unique_ptr<executor> exec, sql_error refusal) {
        const auto a = alive.lock();
        if (!a || !*a || m_phase != phase::checking)
            return;
        opened(std::move(exec), refusal);
    });
}

void server_session::opened(std::unique_ptr<executor> exec, const sql_error& refusal)
{
    m_exec = std::move(exec);
    if (!m_exec)
    {
        sql_error e = refusal;
        if (e.message.empty())
            e = err("3D000", "database \"" + m_database + "\" does not exist");
        send_error(e, true);
        m_phase = phase::closed;
        m_io.close();
        return;
    }
    m_phase = phase::ready;
    m_out.clear();
    build_auth_ok(m_out);
    const auto param = [&](std::string_view name, std::string_view fallback) {
        const auto it = m_startup.find(std::string(name));
        const std::string_view v = it == m_startup.end() ? fallback : std::string_view(it->second);
        build_param_status(m_out, name, v);
        *last_reported(name) = v;
    };
    // Clients read the leading number as the Postgres version whose features they may use.
    build_param_status(m_out, "server_version", "19.0 (socketley " SOCKETLEY_VERSION ")");
    build_param_status(m_out, "server_encoding", "UTF8");
    param("client_encoding", "UTF8");
    param("DateStyle", "ISO, MDY");
    param("IntervalStyle", "postgres");
    param("TimeZone", "UTC");
    build_param_status(m_out, "integer_datetimes", "on");
    param("standard_conforming_strings", "on");
    param("application_name", "");
    build_param_status(m_out, "session_authorization", m_user);
    // The rest of what the executor reports (is_superuser, search_path ...); the startup's own settings stand.
    std::vector<std::pair<std::string_view, std::string_view>> own;
    if (m_exec)
        m_exec->reported(own);
    if (std::none_of(own.begin(), own.end(), [](const auto& x) { return x.first == "is_superuser"; }))
        own.emplace_back("is_superuser", "off");
    if (std::none_of(own.begin(), own.end(), [](const auto& x) { return x.first == "in_hot_standby"; }))
        own.emplace_back("in_hot_standby", "off");
    for (const auto& [name, value] : own)
        if (std::none_of(m_reported.begin(), m_reported.end(), [&](const auto& r) { return r.first == name; }))
        {
            build_param_status(m_out, name, value);
            *last_reported(name) = value;
        }
    for (const sql_error& w : m_io.sign_in_warnings())
        error_message(m_out, 'N', w.warning ? "WARNING" : "NOTICE", w);
    std::string_view secret = m_io.secret();
    // 3.0 keys carry four bytes of secret, 3.2's up to 256.
    if (m_version < version_3_2)
        secret = secret.substr(0, 4);
    build_backend_key(m_out, m_io.process_id(), secret);
    build_ready(m_out, 'I');
    m_io.send(m_out);
    m_io.wake();
}

// ── messages ────────────────────────────────────────────────────────────────

bool server_session::message(char type, std::string_view body)
{
    if (m_phase == phase::auth)
    {
        if (type != 'p')
        {
            send_error(err("08P01", "expected a password message"), true);
            m_phase = phase::closed;
            m_io.close();
            return false;
        }
        m_out.clear();
        auth_step(m_auth.take(body, m_out), m_out);
        return m_phase == phase::auth || m_phase == phase::ready;
    }
    if (m_phase == phase::copy)
    {
        switch (type)
        {
        case 'd':
            m_exec->copy_data(body);
            // The client waits in its socket while the statement works through what it holds.
            m_copy_paused = m_exec->copy_full();
            return !m_copy_paused;
        case 'c':
            m_phase = phase::running;
            m_exec->copy_done(false, {});
            return false;
        case 'f':
        {
            std::string_view why;
            const size_t nul = body.find('\0');
            why = body.substr(0, nul);
            m_phase = phase::running;
            m_exec->copy_done(true, why);
            return false;
        }
        case 'H':
        case 'S':
            // Flush and Sync are ignored during COPY IN, as Postgres does.
            return true;
        case 'X':
            if (!m_copy_both)
                break;
            m_phase = phase::closed;
            m_io.close();
            return false;
        default:
            break;
        }
        send_error(err("08P01", "unexpected message type during COPY from stdin"));
        m_phase = phase::running;
        m_exec->copy_done(true, "the client sent another message during COPY");
        return false;
    }
    if (type == 'X')
    {
        m_phase = phase::closed;
        m_io.close();
        return false;
    }
    if (m_skip_to_sync && type != 'S')
        return true;
    switch (type)
    {
    case 'Q':
    {
        std::string_view text;
        if (!read_query(body, text))
            break;
        return simple_query(text);
    }
    case 'P':
        return parse(body);
    case 'B':
        return bind(body);
    case 'D':
        return describe(body);
    case 'E':
        return execute(body);
    case 'C':
        return close_target(body);
    case 'S':
        sync();
        return true;
    case 'H':
        // What was answered so far goes out now; a pipeline run again elsewhere answers it no more.
        if (m_keep)
        {
            m_flushed = m_pipeline.size();
            m_io.pipeline_flushed();
        }
        return true;
    case 'd':
    case 'c':
    case 'f':
        // The rest of a COPY that failed while the client still sent it, ignored as Postgres does.
        return true;
    case 'F':
        fail_extended(err("0A000", "the fastpath function call protocol is not supported"));
        return true;
    default:
        break;
    }
    send_error(err("08P01", std::string("invalid frontend message type ") + std::to_string(static_cast<int>(type))), true);
    m_phase = phase::closed;
    m_io.close();
    return false;
}

bool server_session::simple_query(std::string_view text)
{
    // A simple query ends the unnamed portal, whose formats go with it.
    m_portals.erase("");
    m_simple = true;
    m_running = nullptr;
    m_cols.clear();
    m_phase = phase::running;
    m_exec->run(text, *this);
    return m_phase != phase::running && m_phase != phase::closed;
}

bool server_session::parse(std::string_view body)
{
    parse_view pv;
    if (!read_parse(body, pv))
    {
        fail_extended(err("08P01", "invalid Parse message"));
        return true;
    }
    std::vector<uint32_t> types(pv.param_count);
    for (uint16_t i = 0; i < pv.param_count; ++i)
        types[i] = socketley::bytes::load_be32(pv.param_types.data() + 4 * i);
    statement_shape shape;
    sql_error e;
    if (!m_exec->prepare(pv.name, pv.query, types, shape, e))
    {
        fail_extended(e);
        return true;
    }
    if (m_keep)
    {
        std::string raw(1, 'P');
        socketley::bytes::append_be32(raw, static_cast<uint32_t>(body.size() + 4));
        raw.append(body);
        m_parsed_now.emplace_back(std::string(pv.name), std::move(raw));
    }
    m_out.clear();
    empty_message(m_out, '1');
    m_io.send(m_out);
    return true;
}

bool server_session::bind(std::string_view body)
{
    bind_parts b;
    if (!read_bind_parts(body, b))
    {
        fail_extended(err("08P01", "invalid Bind message"));
        return true;
    }
    statement_shape shape;
    if (!m_exec->statement(b.statement, shape))
    {
        fail_extended(b.statement.empty() ? err("26000", "unnamed prepared statement does not exist")
                                          : err("26000", "prepared statement \"" + std::string(b.statement) +
                                                             "\" does not exist"));
        return true;
    }
    if (b.values.size() != shape.param_types.size())
    {
        fail_extended(err("08P01", "bind message supplies " + std::to_string(b.values.size()) +
                                       " parameters, but prepared statement \"" + std::string(b.statement) +
                                       "\" requires " + std::to_string(shape.param_types.size())));
        return true;
    }
    if (b.result_formats.size() > 1 && b.result_formats.size() != shape.columns.size())
    {
        fail_extended(err("08P01", "bind message has " + std::to_string(b.result_formats.size()) +
                                       " result formats but query has " + std::to_string(shape.columns.size()) +
                                       " columns"));
        return true;
    }
    const std::string pname(b.portal);
    if (m_portals.size() >= max_portals && !m_portals.count(pname))
    {
        fail_extended(err("53400", "too many portals"));
        return true;
    }
    // Binary parameters in their text form, which is what crosses to the engine.
    std::vector<std::string> owned(b.values.size());
    std::vector<text_value> params(b.values.size());
    for (size_t i = 0; i < b.values.size(); ++i)
    {
        if (b.nulls[i])
            continue;
        const uint16_t f = b.formats.empty() ? 0 : b.formats.size() == 1 ? b.formats[0] : b.formats[i];
        if (f == 0)
        {
            params[i] = {false, b.values[i]};
            continue;
        }
        uint32_t element = 0;
        if (!binary_to_text(shape.param_types[i], b.values[i], owned[i]) &&
            !(m_exec->text_binary(shape.param_types[i], element) &&
              text_type_to_text(element, b.values[i], owned[i])))
        {
            fail_extended(err("22P03", "incorrect binary data format in bind parameter " + std::to_string(i + 1)));
            return true;
        }
        params[i] = {false, owned[i]};
    }
    sql_error e;
    if (!m_exec->bind(b.portal, b.statement, params, e))
    {
        fail_extended(e);
        return true;
    }
    wire_portal wp;
    wp.formats = b.result_formats;
    for (const auto& c : shape.columns)
        wp.types.push_back(c.type_oid);
    m_portals[pname] = std::move(wp);
    m_out.clear();
    empty_message(m_out, '2');
    m_io.send(m_out);
    return true;
}

bool server_session::describe(std::string_view body)
{
    target_view t;
    if (!read_describe(body, t))
    {
        fail_extended(err("08P01", "invalid Describe message"));
        return true;
    }
    m_out.clear();
    if (t.kind == 'S')
    {
        statement_shape s;
        if (!m_exec->statement(t.name, s))
        {
            fail_extended(err("26000", "prepared statement \"" + std::string(t.name) + "\" does not exist"));
            return true;
        }
        size_t at;
        begin_message(m_out, 't', at);
        socketley::bytes::append_be16(m_out, static_cast<uint16_t>(s.param_types.size()));
        for (const uint32_t oid : s.param_types)
            socketley::bytes::append_be32(m_out, oid ? oid : 25);
        end_message(m_out, at);
        if (s.columns.empty() && !s.rows)
            empty_message(m_out, 'n');
        else
            row_description(m_out, s.columns, {});
    }
    else
    {
        statement_shape s;
        // A portal Bind made, or a cursor DECLARE made, which is a portal of the same name in Postgres: its rows text.
        const auto wp = m_portals.find(std::string(t.name));
        if (!m_exec->portal(t.name, s))
        {
            fail_extended(err("34000", "portal \"" + std::string(t.name) + "\" does not exist"));
            return true;
        }
        if (s.columns.empty() && !s.rows)
            empty_message(m_out, 'n');
        else if (wp == m_portals.end())
            row_description(m_out, s.columns, {});
        else
            row_description(m_out, s.columns, wp->second.formats);
    }
    m_io.send(m_out);
    return true;
}

bool server_session::execute(std::string_view body)
{
    std::string_view name;
    uint32_t max_rows = 0;
    if (!read_execute(body, name, max_rows))
    {
        fail_extended(err("08P01", "invalid Execute message"));
        return true;
    }
    const auto it = m_portals.find(std::string(name));
    if (it == m_portals.end())
    {
        fail_extended(err("34000", "portal \"" + std::string(name) + "\" does not exist"));
        return true;
    }
    m_simple = false;
    m_running = &it->second;
    m_cols.clear();
    for (const uint32_t oid : it->second.types)
    {
        column c;
        c.type_oid = oid;
        m_cols.push_back(c);
    }
    m_phase = phase::running;
    m_exec->execute(name, max_rows, *this);
    return m_phase != phase::running && m_phase != phase::closed;
}

bool server_session::close_target(std::string_view body)
{
    target_view t;
    if (!read_close(body, t))
    {
        fail_extended(err("08P01", "invalid Close message"));
        return true;
    }
    m_exec->close(t.kind, t.name);
    if (t.kind == 'P')
        m_portals.erase(std::string(t.name));
    else if (m_keep)
        m_parsed_now.emplace_back(std::string(t.name), std::nullopt);
    m_out.clear();
    empty_message(m_out, '3');
    m_io.send(m_out);
    return true;
}

void server_session::sync()
{
    m_skip_to_sync = false;
    m_exec->sync();
    // The unnamed portal lives until the transaction ends; outside one, Sync ends it.
    if (m_exec->tx_status() == 'I')
        m_portals.erase("");
    send_ready();
}

std::string* server_session::last_reported(std::string_view name)
{
    for (auto& [n, v] : m_reported)
        if (n == name)
            return &v;
    return &m_reported.emplace_back(std::string(name), std::string()).second;
}

void server_session::send_ready()
{
    const char status = m_exec ? m_exec->tx_status() : 'I';
    m_out.clear();
    if (status == 'I')
        flush_notifications();
    if (m_exec && m_exec->take_report_pending())
    {
        m_reported_now.clear();
        m_exec->reported(m_reported_now);
        for (const auto& [name, value] : m_reported_now)
            if (std::string& last = *last_reported(name); last != value)
            {
                build_param_status(m_out, name, value);
                last = value;
            }
    }
    build_ready(m_out, status);
    m_io.send(m_out);
    if (m_keep)
    {
        m_pipeline.clear();
        m_flushed = 0;
        for (auto& [name, bytes] : m_parsed_now)
            if (bytes)
                m_parsed[name] = std::move(*bytes);
            else
                m_parsed.erase(name);
        m_parsed_now.clear();
        m_io.pipeline_done();
    }
}

void server_session::flush_notifications()
{
    for (const auto& n : m_notifications)
    {
        size_t at;
        begin_message(m_out, 'A', at);
        socketley::bytes::append_be32(m_out, n.pid);
        cstr(m_out, n.channel);
        cstr(m_out, n.payload);
        end_message(m_out, at);
    }
    m_notifications.clear();
}

void server_session::notify(uint32_t pid, std::string_view channel, std::string_view payload)
{
    m_notifications.push_back({pid, std::string(channel), std::string(payload)});
    // An idle session hears it now; one in a transaction or running hears it at its next ReadyForQuery.
    if (m_phase == phase::ready && m_exec && m_exec->tx_status() == 'I')
    {
        m_out.clear();
        flush_notifications();
        m_io.send(m_out);
    }
}

void server_session::cancel()
{
    if (m_exec && (m_phase == phase::running || m_phase == phase::copy))
        m_exec->cancel();
}

void server_session::terminate(const sql_error& why)
{
    if (m_phase == phase::closed)
        return;
    cancel();
    send_error(why, true);
    m_phase = phase::closed;
    m_io.close();
}

void server_session::fail_extended(const sql_error& e)
{
    send_error(e);
    m_skip_to_sync = true;
}

void server_session::send_error(const sql_error& e, bool fatal)
{
    std::string out;
    error_message(out, 'E', fatal ? "FATAL" : "ERROR", e);
    m_io.send(out);
}

uint16_t server_session::format_of(size_t column) const
{
    if (!m_running)
        return 0;
    const auto& f = m_running->formats;
    return f.empty() ? 0 : f.size() == 1 ? f[0] : column < f.size() ? f[column] : 0;
}

void server_session::send_row(std::span<const text_value> values)
{
    size_t at;
    begin_message(m_out, 'D', at);
    socketley::bytes::append_be16(m_out, static_cast<uint16_t>(values.size()));
    for (size_t i = 0; i < values.size(); ++i)
    {
        if (values[i].null)
        {
            socketley::bytes::append_be32(m_out, 0xffffffffu);
            continue;
        }
        if (format_of(i) == 1 && !values[i].binary.empty())
        {
            socketley::bytes::append_be32(m_out, static_cast<uint32_t>(values[i].binary.size()));
            m_out.append(values[i].binary);
            continue;
        }
        if (format_of(i) == 1 && i < m_cols.size())
        {
            const size_t len_at = m_out.size();
            m_out.append(4, '\0');
            uint32_t element = 0;
            if (!text_to_binary(m_cols[i].type_oid, values[i].text, m_out) &&
                !(m_exec->text_binary(m_cols[i].type_oid, element) &&
                  text_type_to_binary(element, values[i].text, m_out)))
            {
                // A value the binary encoder cannot take goes as its text bytes, which is what text-typed columns are.
                m_out.resize(len_at + 4);
                m_out.append(values[i].text);
            }
            socketley::bytes::store_be32(m_out.data() + len_at, static_cast<uint32_t>(m_out.size() - len_at - 4));
            continue;
        }
        socketley::bytes::append_be32(m_out, static_cast<uint32_t>(values[i].text.size()));
        m_out.append(values[i].text);
    }
    end_message(m_out, at);
}

// ── what the executor reports ───────────────────────────────────────────────

void server_session::columns(std::span<const column> cols)
{
    // The engine's types decide a binary column's encoding; an Execute's formats are the portal's.
    m_cols.assign(cols.begin(), cols.end());
    // RowDescription goes out for a simple query; the extended protocol has it from Describe.
    if (m_simple)
    {
        m_out.clear();
        row_description(m_out, cols, {});
        m_io.send(m_out);
    }
}

void server_session::row(std::span<const text_value> values)
{
    m_out.clear();
    send_row(values);
    m_io.send(m_out);
}

void server_session::complete(std::string_view tag)
{
    m_out.clear();
    if (m_copy_out)
        empty_message(m_out, 'c');
    m_copy_out = m_copy_both = false;
    build_command_complete(m_out, tag);
    m_io.send(m_out);
}

void server_session::suspended()
{
    m_out.clear();
    empty_message(m_out, 's');
    m_io.send(m_out);
}

void server_session::empty()
{
    m_out.clear();
    empty_message(m_out, 'I');
    m_io.send(m_out);
}

void server_session::notice(const sql_error& n)
{
    std::string out;
    error_message(out, 'N', n.warning ? "WARNING" : "NOTICE", n);
    m_io.send(out);
}

void server_session::error(const sql_error& e)
{
    sql_error sent = e;
    m_copy_out = m_copy_both = false;
    if (m_keep && m_phase == phase::running && m_io.redirect(sent))
    {
        m_phase = phase::moved;
        return;
    }
    send_error(sent);
    if (!m_simple)
        m_skip_to_sync = true;
}

void server_session::copy_in(uint16_t columns, bool binary)
{
    m_out.clear();
    size_t at;
    begin_message(m_out, 'G', at);
    m_out += binary ? '\1' : '\0';
    socketley::bytes::append_be16(m_out, columns);
    for (uint16_t i = 0; i < columns; ++i)
        socketley::bytes::append_be16(m_out, binary ? 1 : 0);
    end_message(m_out, at);
    m_io.send(m_out);
    m_phase = phase::copy;
    m_io.wake();
}

void server_session::copy_out(uint16_t columns, bool binary)
{
    m_out.clear();
    size_t at;
    begin_message(m_out, 'H', at);
    m_out += binary ? '\1' : '\0';
    socketley::bytes::append_be16(m_out, columns);
    for (uint16_t i = 0; i < columns; ++i)
        socketley::bytes::append_be16(m_out, binary ? 1 : 0);
    end_message(m_out, at);
    m_io.send(m_out);
    m_copy_out = true;
}

void server_session::copy_both()
{
    m_out.clear();
    size_t at;
    begin_message(m_out, 'W', at);
    m_out += '\0';
    socketley::bytes::append_be16(m_out, 0);
    end_message(m_out, at);
    m_io.send(m_out);
    m_copy_out = m_copy_both = true;
    m_phase = phase::copy;
    m_io.wake();
}

void server_session::copy_data(std::string_view bytes)
{
    m_out.clear();
    size_t at;
    begin_message(m_out, 'd', at);
    m_out.append(bytes);
    end_message(m_out, at);
    m_io.send(m_out);
}

void server_session::copy_drained()
{
    if (std::exchange(m_copy_paused, false))
        m_io.wake();
}

void server_session::finished()
{
    m_copy_paused = false;
    if (m_phase == phase::closed || m_phase == phase::moved)
        return;
    const bool simple = m_simple;
    m_running = nullptr;
    m_simple = false;
    m_phase = phase::ready;
    if (simple)
        send_ready();
    m_io.wake();
}

}   // namespace socketley::sql::pg
