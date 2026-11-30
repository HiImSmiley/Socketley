// The Postgres adapter (sql-h1): its client and server sessions over shared/sql/pg_wire and pg_auth.
#include "sql_pg_adapter.h"

#include <cstring>
#include <vector>

#include "../../shared/sql/pg_types.h"
#include "../../shared/sql/pg_wire.h"
#include "../../shared/sql/sql_lex.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/xxhash.h"

namespace socketley::sql
{

namespace
{

// The SQLSTATE and words Postgres answers each failure with.
struct failure_text
{
    std::string_view sqlstate, message;
};
failure_text text_of(failure f)
{
    switch (f)
    {
    case failure::too_many_connections: return {pg::sqlstate::too_many_connections, "sorry, too many clients already"};
    case failure::auth_failed: return {pg::sqlstate::invalid_password, "password authentication failed"};
    case failure::not_authorized: return {pg::sqlstate::invalid_authorization, "permission denied"};
    case failure::no_database: return {pg::sqlstate::invalid_catalog, "database does not exist"};
    case failure::canceled: return {pg::sqlstate::query_canceled, "canceling statement due to user request"};
    case failure::timeout: return {pg::sqlstate::query_canceled, "canceling statement due to statement timeout"};
    case failure::shutting_down: return {pg::sqlstate::admin_shutdown, "the pooler is shutting down"};
    case failure::server_lost: return {pg::sqlstate::connection_failure, "server closed the connection unexpectedly"};
    case failure::no_server: return {pg::sqlstate::connection_failure, "no server connection could be had"};
    case failure::not_supported: return {pg::sqlstate::feature_not_supported, "not supported by the pooler"};
    case failure::refused: return {pg::sqlstate::insufficient_privilege, "refused by the pooler's rules"};
    case failure::protocol_violation: return {pg::sqlstate::protocol_violation, "protocol violation"};
    case failure::blocked: return {pg::sqlstate::invalid_authorization, "too many failed sign-ins from this address"};
    }
    return {pg::sqlstate::protocol_violation, "protocol violation"};
}

session_change change_of(pin p)
{
    switch (p)
    {
    case pin::temp_table: return session_change::temp_table;
    case pin::advisory_lock: return session_change::advisory_lock;
    case pin::with_hold: return session_change::with_hold;
    case pin::load: return session_change::load;
    case pin::set_role: return session_change::role;
    case pin::listen: return session_change::listen;
    case pin::prepare_sql: return session_change::prepared_sql;
    default: break;
    }
    return session_change::other;
}

// A GUC name the pooler writes into a SET of its own: letters, digits, '_' and '.', lower-cased.
bool guc_name(std::string_view in, std::string& out)
{
    out.clear();
    if (in.empty() || in.size() > pg::max_name)
        return false;
    for (const char c : in)
    {
        const char l = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        if (!((l >= 'a' && l <= 'z') || (l >= '0' && l <= '9') || l == '_' || l == '.'))
            return false;
        out += l;
    }
    return true;
}

// A value as a SQL string literal.
std::string quoted(std::string_view v)
{
    std::string out = "'";
    for (const char c : v)
    {
        if (c == '\'')
            out += '\'';
        out += c;
    }
    out += '\'';
    return out;
}

// replication=true|on|yes|1|database, as libpq's replication parameter may say.
bool replication_asked(std::string_view v)
{
    return v == "true" || v == "on" || v == "yes" || v == "1" || v == "database";
}

// The -c name=value (or --name=value) settings of a startup's options, backslash escaping a space.
template <class F>
void each_option(std::string_view options, F&& f)
{
    std::string word;
    std::string pending_c;
    bool after_c = false;
    const auto flush = [&] {
        if (word.empty())
            return;
        std::string_view w(word);
        if (after_c)
        {
            after_c = false;
            const size_t eq = w.find('=');
            if (eq != w.npos)
                f(w.substr(0, eq), w.substr(eq + 1));
        }
        else if (w == "-c")
            after_c = true;
        else if (w.starts_with("-c"))
        {
            const std::string_view kv = w.substr(2);
            const size_t eq = kv.find('=');
            if (eq != kv.npos)
                f(kv.substr(0, eq), kv.substr(eq + 1));
        }
        else if (w.starts_with("--"))
        {
            const std::string_view kv = w.substr(2);
            const size_t eq = kv.find('=');
            if (eq != kv.npos)
                f(kv.substr(0, eq), kv.substr(eq + 1));
        }
        word.clear();
    };
    for (size_t i = 0; i < options.size(); ++i)
    {
        const char c = options[i];
        if (c == '\\' && i + 1 < options.size())
            word += options[++i];
        else if (c == ' ' || c == '\t')
            flush();
        else
            word += c;
    }
    flush();
}

// The kind letters a Describe or Close names.
bool statement_kind(char k) { return k == 'S'; }

}   // namespace

// ── framing ─────────────────────────────────────────────────────────────────

void pg_framer::clear()
{
    m_stream_left = 0;
}

size_t pg_framer::feed(std::string_view in, sink& s, bool& bad)
{
    // DataRow and CopyData may be large and are never looked into whole.
    const auto streamed = [](char t) { return t == 'D' || t == 'd'; };
    bad = false;
    size_t used = 0;
    while (used < in.size())
    {
        const std::string_view rest = in.substr(used);
        if (m_stream_left)
        {
            const size_t take = rest.size() < m_stream_left ? rest.size() : m_stream_left;
            m_stream_left -= take;
            used += take;
            if (!s.piece(m_stream_type, rest.substr(0, take), false, m_stream_left == 0))
                return used;
            continue;
        }
        if (rest.size() < pg::head_size)
            return used;
        const auto h = pg::peek(rest);
        if (!h || h->len < 4)
        {
            bad = true;
            return used;
        }
        if (rest.size() >= h->total())
        {
            used += h->total();
            if (!s.message(h->type, rest.substr(0, h->total())))
                return used;
            continue;
        }
        if (streamed(h->type))
        {
            m_stream_type = h->type;
            m_stream_left = h->total() - rest.size();
            used += rest.size();
            s.piece(h->type, rest, true, false);
            return used;
        }
        // The rest of the message is the core's to keep until more arrives.
        if (h->total() > pg_max_message)
            bad = true;
        return used;
    }
    return used;
}

// ── the client's side ───────────────────────────────────────────────────────

pg_client_session::pg_client_session(pg_adapter& a, client_core& core) : m_adapter(a), m_core(core) {}

pg_client_session::~pg_client_session()
{
    *m_alive = false;
    if (m_server)
        m_server->detach();
}

size_t pg_client_session::client_bytes(std::string_view bytes)
{
    pg_adapter::call guard(m_adapter);
    size_t used = 0;
    while (m_phase == phase::startup && used < bytes.size())
    {
        const size_t n = startup_bytes(bytes.substr(used));
        if (n == 0)
            return used;
        used += n;
    }
    if (m_phase == phase::closed)
        return bytes.size();
    if (used == bytes.size() || m_phase == phase::startup)
        return used;
    bool bad = false;
    used += m_framer.feed(bytes.substr(used), *this, bad);
    if (bad && m_phase != phase::closed)
    {
        send_error(failure::protocol_violation, "a message with a broken length", true);
        m_phase = phase::closed;
        m_core.violation("a message with a broken length");
    }
    return m_phase == phase::closed ? bytes.size() : used;
}

size_t pg_client_session::startup_bytes(std::string_view in)
{
    const pg::first_packet kind = pg::classify(in);
    if (kind == pg::first_packet::direct_tls)
    {
        // Postgres 17's sslnegotiation=direct: the ClientHello stays where it is and becomes the handshake.
        m_direct_tls = true;
        if (m_core.is_tls() || !m_core.tls_available() || !m_core.start_tls({}))
        {
            m_phase = phase::closed;
            m_core.violation("direct TLS on a runtime without TLS");
            return in.size();
        }
        return 0;
    }
    if (kind == pg::first_packet::need_more)
        return 0;
    if (kind == pg::first_packet::bad)
    {
        m_phase = phase::closed;
        m_core.violation("not a Postgres startup packet");
        return in.size();
    }
    const uint32_t len = pg::startup_length(in);
    if (in.size() < len)
        return 0;
    const std::string_view packet = in.substr(0, len);
    const std::string_view after = in.substr(len);
    switch (kind)
    {
    case pg::first_packet::ssl_request:
        // CVE-2021-23214: bytes behind an SSLRequest were sent before the handshake and are no one's to trust.
        if (!after.empty())
        {
            m_phase = phase::closed;
            m_core.violation("bytes after an SSLRequest");
            return in.size();
        }
        if (m_core.is_tls() || !m_core.tls_available())
        {
            m_core.to_client("N");
            return len;
        }
        if (!m_core.start_tls("S"))
        {
            m_phase = phase::closed;
            m_core.violation("TLS could not begin");
            return in.size();
        }
        return len;
    case pg::first_packet::gssenc_request:
        // No GSSAPI encryption here: the client falls back to TLS or the clear.
        m_core.to_client("N");
        return len;
    case pg::first_packet::cancel:
    {
        pg::cancel_view c;
        if (pg::read_cancel(packet, c))
        {
            std::string key;
            bytes::append_be32(key, c.pid);
            key.append(c.secret);
            m_core.cancel(key);
        }
        m_phase = phase::closed;
        m_core.quit();
        return in.size();
    }
    case pg::first_packet::startup:
        startup_packet(packet);
        return m_phase == phase::closed ? in.size() : len;
    default:
        break;
    }
    return in.size();
}

bool pg_client_session::startup_packet(std::string_view packet)
{
    pg::startup_view v;
    std::string why;
    if (!pg::read_startup(packet, v, why))
    {
        send_error(failure::protocol_violation, why, true);
        m_phase = phase::closed;
        m_core.violation(why);
        return false;
    }
    // Direct TLS speaks only to a client that asked for "postgresql" by ALPN, as Postgres 17 does.
    if (m_direct_tls && m_core.alpn() != "postgresql")
    {
        send_error(failure::protocol_violation, "direct TLS without the ALPN protocol postgresql", true);
        m_phase = phase::closed;
        m_core.violation("direct TLS without ALPN postgresql");
        return false;
    }
    m_user = std::string(v.get("user"));
    if (m_user.empty())
    {
        send_error(failure::protocol_violation, "no PostgreSQL user name specified in startup packet", true);
        m_phase = phase::closed;
        m_core.violation("no user");
        return false;
    }
    m_database = std::string(v.get("database"));
    if (m_database.empty())
        m_database = m_user;
    m_application = std::string(v.get("application_name"));
    m_replication = replication_asked(v.get("replication"));
    // 3.2 is the newest this pooler speaks; a newer minor or a _pq_ option is answered as Postgres answers it.
    const uint32_t minor = v.version & 0xffff;
    std::string unknown;
    uint32_t unknown_count = 0;
    for (size_t i = 0; i < v.count; ++i)
    {
        const pg::kv& p = v.params[i];
        if (p.key.starts_with("_pq_."))
        {
            unknown.append(p.key);
            unknown += '\0';
            ++unknown_count;
            continue;
        }
        if (p.key == "user" || p.key == "database" || p.key == "replication" || p.key == "options")
            continue;
        std::string name;
        if (guc_name(p.key, name) && m_startup_params.size() < pg_max_params)
            m_startup_params[name] = quoted(p.value);
    }
    each_option(v.get("options"), [&](std::string_view n, std::string_view val) {
        std::string name;
        if (guc_name(n, name) && m_startup_params.size() < pg_max_params)
            m_startup_params[name] = quoted(val);
    });
    m_params = m_startup_params;
    m_snapshot = m_params;
    m_version = minor >= 2 ? pg::version_3_2 : pg::version_3_0;
    m_out.clear();
    if (minor > 2 || unknown_count)
        pg::build_negotiate_version(m_out, minor > 2 ? 2 : minor, unknown, unknown_count);
    if (!m_out.empty())
        m_core.to_client(m_out);
    m_phase = phase::auth;
    begin_auth();
    return m_phase != phase::closed;
}

void pg_client_session::begin_auth()
{
    if (!m_core.may_sign_in())
    {
        m_phase = phase::closed;
        send_error(failure::blocked, {}, true);
        return m_core.quit();
    }
    // A client certificate verified against --ca whose name is the user signs it in (Postgres' cert method).
    if (m_core.is_tls())
    {
        const std::string cert = m_core.certificate_user();
        if (!cert.empty() && cert == m_user)
            return finish_sign_in("cert", {});
    }
    const client_credential cred = m_core.credential_of(m_user);
    const bool private_path = m_core.is_tls() || m_core.is_local();
    sasl::scram_credential scram;
    const bool has_scram = cred.known && !cred.scram_sha256.empty() && sasl::scram_parse(cred.scram_sha256, scram);
    m_out.clear();
    if (has_scram)
    {
        m_method = m_core.channel_binding().empty() ? "scram-sha-256" : "scram-sha-256-plus";
        m_auth.start_scram(m_user, scram, std::string(m_core.channel_binding()), m_out);
    }
    else if (private_path)
    {
        // A scrypt line or an idp token: the password goes in the clear, only where no one can read it.
        m_method = "password";
        m_auth.start_cleartext(m_user, m_out);
    }
    else if (cred.known && cred.password_hash)
    {
        m_phase = phase::closed;
        send_error(failure::auth_failed,
                   "the account has no SCRAM credential and the connection is not private: write one with "
                   "`socketley sql passwd`, or connect over TLS",
                   true);
        m_core.sign_in_failed(m_user, "scram-sha-256");
        return m_core.quit();
    }
    else
    {
        // An unknown user meets a SCRAM exchange that cannot succeed, so the answer says nothing of who exists.
        m_method = "scram-sha-256";
        m_auth.start_scram(m_user, sasl::scram_server::stand_in(sasl::scram_hash::sha256, m_adapter.stand_in_secret(), m_user),
                           std::string(m_core.channel_binding()), m_out);
    }
    m_core.to_client(m_out);
}

void pg_client_session::auth_message(std::string_view body)
{
    m_out.clear();
    auth_step(m_auth.take(body, m_out), m_out);
}

void pg_client_session::auth_step(pg::auth_server::step s, std::string& out)
{
    switch (s)
    {
    case pg::auth_server::step::more:
        m_core.to_client(out);
        return;
    case pg::auth_server::step::check:
    {
        m_phase = phase::checking;
        std::weak_ptr<bool> alive = m_alive;
        m_core.check_password(m_user, m_auth.password(), [this, alive](bool ok, std::string groups) {
            const auto a = alive.lock();
            if (!a || !*a || m_phase != phase::checking)
                return;
            pg_adapter::call guard(m_adapter);
            m_out.clear();
            const auto step = m_auth.finish(ok, m_out);
            // An idp token names its groups, a password none.
            const std::string_view method = groups.empty() ? "password" : "token";
            if (step == pg::auth_server::step::ok)
                return finish_sign_in(method, std::move(groups));
            auth_step(step, m_out);
        });
        return;
    }
    case pg::auth_server::step::ok:
        if (!out.empty())
            m_core.to_client(out);
        return finish_sign_in(m_auth.bound() ? "scram-sha-256-plus" : "scram-sha-256", {});
    case pg::auth_server::step::fail:
        m_phase = phase::closed;
        m_core.sign_in_failed(m_user, m_method);
        m_core.to_client(out);
        return m_core.quit();
    }
}

void pg_client_session::finish_sign_in(std::string_view method, std::string groups)
{
    m_phase = phase::accepting;
    sign_in who;
    who.user = m_user;
    who.database = m_database;
    who.application = m_application;
    who.method = std::string(method);
    who.replication = m_replication;
    who.groups = std::move(groups);
    m_core.signed_in(std::move(who));
}

void pg_client_session::accepted(std::string_view cancel_key)
{
    pg_adapter::call guard(m_adapter);
    if (m_phase != phase::accepting)
        return;
    m_phase = phase::ready;
    m_out.clear();
    pg::build_auth_ok(m_out);
    m_out.append(m_adapter.server_parameters());
    // The parameters a client reads before its first statement, as it asked for them.
    for (const char* name : {"application_name", "client_encoding"})
    {
        const auto it = m_startup_params.find(name);
        if (it != m_startup_params.end() && it->second.size() >= 2)
            pg::build_param_status(m_out, name, std::string_view(it->second).substr(1, it->second.size() - 2));
    }
    // The key's secret is 32 bytes; a 3.0 client takes four.
    if (cancel_key.size() >= 8)
    {
        const uint32_t pid = bytes::load_be32(cancel_key.data());
        std::string_view secret = cancel_key.substr(4);
        if (m_version < pg::version_3_2)
            secret = secret.substr(0, 4);
        pg::build_backend_key(m_out, pid, secret);
    }
    pg::build_ready(m_out, 'I');
    m_core.to_client(m_out);
}

void pg_client_session::refuse(failure f, std::string_view detail)
{
    send_error(f, detail, true);
    m_phase = phase::closed;
    m_core.quit();
}

void pg_client_session::send_error(failure f, std::string_view detail, bool fatal)
{
    const failure_text t = text_of(f);
    std::string out;
    pg::build_error(out, fatal ? "FATAL" : "ERROR", t.sqlstate, detail.empty() ? t.message : detail,
                    detail.empty() ? std::string_view{} : t.message);
    m_core.to_client(out);
}

void pg_client_session::fail(failure f, std::string_view detail, bool fatal)
{
    pg_adapter::call guard(m_adapter);
    if (m_phase == phase::closed)
        return;
    if (fatal || m_phase != phase::ready)
        return refuse(f, detail);
    // A statement that found no server: the messages kept for it are dropped, as Postgres drops what follows an
    // error up to the next Sync.
    send_error(f, detail, false);
    m_waiting = false;
    const bool ended = m_held_tx_end;
    m_held.clear();
    m_held_tx_end = false;
    if (ended)
    {
        m_out.clear();
        pg::build_ready(m_out, m_tx == tx_state::failed ? 'E' : m_tx == tx_state::in_tx ? 'T' : 'I');
        m_core.to_client(m_out);
    }
    else
        m_skip_to_sync = true;
}

void pg_client_session::answer_rows(const std::string_view* names, size_t columns, const std::string_view* cells,
                                    size_t rows, std::string_view tag)
{
    pg_adapter::call guard(m_adapter);
    if (m_phase != phase::ready)
        return;
    // The core answered the kept statement itself: what was kept for it is no server's.
    m_waiting = false;
    const bool ended = m_held_tx_end;
    m_held.clear();
    m_held_tx_end = false;
    m_noted_held = false;
    m_out.clear();
    if (columns)
    {
        pg::build_row_desc_text(m_out, names, columns);
        const std::unique_ptr<bool[]> nulls(new bool[columns]());
        for (size_t r = 0; r < rows; ++r)
            pg::build_data_row(m_out, cells + r * columns, nulls.get(), columns);
    }
    pg::build_command_complete(m_out, tag);
    if (ended)
        pg::build_ready(m_out, m_tx == tx_state::failed ? 'E' : m_tx == tx_state::in_tx ? 'T' : 'I');
    else
        m_skip_to_sync = true;
    m_core.to_client(m_out);
}

bool pg_client_session::piece(char type, std::string_view bytes, bool first, bool last)
{
    // CopyData of a COPY FROM STDIN, streamed straight to the bound server.
    if (m_phase != phase::ready)
        return false;
    (void)first;
    (void)last;
    if (m_server && !m_waiting)
    {
        m_core.to_server(bytes);
        return true;
    }
    if (m_skip_to_sync)
        return true;
    if (type == 'd' && m_held.size() + bytes.size() <= pg_max_message)
    {
        m_held.append(bytes);
        return true;
    }
    send_error(failure::protocol_violation, "a large message with no server to take it", true);
    m_phase = phase::closed;
    m_core.violation("a large message unbound");
    return false;
}

bool pg_client_session::message(char type, std::string_view whole)
{
    const std::string_view body = whole.substr(pg::head_size);
    if (m_phase == phase::auth)
    {
        if (type != 'p')
        {
            refuse(failure::protocol_violation, "expected a password message");
            return false;
        }
        auth_message(body);
        return m_phase != phase::closed;
    }
    if (m_phase != phase::ready)
    {
        // Nothing is owed between the password and the core's word.
        refuse(failure::protocol_violation, "a message before the sign-in ended");
        return false;
    }
    return statement_message(type, whole);
}

void pg_client_session::hold(std::string_view whole)
{
    m_held.append(whole);
}

void pg_client_session::answer_locally(char type)
{
    // A Sync with nothing pending, while no server is bound: ReadyForQuery from the pooler.
    if (type == 'S')
    {
        m_out.clear();
        pg::build_ready(m_out, m_tx == tx_state::failed ? 'E' : m_tx == tx_state::in_tx ? 'T' : 'I');
        m_core.to_client(m_out);
    }
}

bool pg_client_session::statement_message(char type, std::string_view whole)
{
    if (type == 'X')
    {
        m_phase = phase::closed;
        m_core.quit();
        return false;
    }
    // A refused statement's server answers the Sync already: up to it and with it, nothing goes on.
    if (m_drop_to_sync)
    {
        if (type == 'S')
            m_drop_to_sync = false;
        return true;
    }
    if (m_skip_to_sync)
    {
        if (type == 'S' || type == 'Q')
        {
            m_skip_to_sync = false;
            if (type == 'S')
            {
                answer_locally('S');
                return true;
            }
        }
        else
            return true;
    }
    if (m_server && !m_waiting)
    {
        forward(type, whole);
        return m_phase != phase::closed;
    }
    if (m_waiting)
    {
        hold(whole);
        if (type == 'S' || type == 'Q')
            m_held_tx_end = true;
        return true;
    }
    // No server: a lone Sync or Flush is answered here, anything else wants one.
    if (type == 'S' || type == 'H')
    {
        if (type == 'S')
            answer_locally('S');
        return true;
    }
    const std::string_view body = whole.substr(pg::head_size);
    // A Close of a named statement while idle needs no server: the name map forgets it, the pooler answers.
    if (type == 'C')
    {
        pg::target_view t;
        if (pg::read_close(body, t) && statement_kind(t.kind) && !t.name.empty())
        {
            m_statements.erase(std::string(t.name));
            m_out.clear();
            m_out += '3';
            bytes::append_be32(m_out, 4);
            m_core.to_client(m_out);
            return true;
        }
    }
    std::string_view text;
    pg::parse_view p;
    pg::bind_view b;
    statement_facts f;
    statement_info info;
    bool judged = false;
    if (type == 'Q' && pg::read_query(body, text))
    {
        facts_of(text, f, info);
        judged = true;
    }
    else if (type == 'P' && pg::read_parse(body, p))
    {
        facts_of(p.query, f, info);
        judged = true;
    }
    else if (type == 'B' && pg::read_bind(body, b))
    {
        if (const auto it = m_statements.find(std::string(b.statement)); it != m_statements.end())
        {
            f = it->second.facts();
            judged = true;
        }
    }
    if (judged)
    {
        const judgement j = m_core.judge(f);
        if (j.refuse)
        {
            refuse_unbound(type, j.text);
            return m_phase != phase::closed;
        }
    }
    hold(whole);
    if (type == 'Q')
        m_held_tx_end = true;
    // The first kept statement is told the core by want_server, and not again when it is forwarded.
    m_noted_held = true;
    m_waiting = true;
    m_core.want_server(f);
    return m_phase != phase::closed;
}

pg_client_session::noted pg_client_session::facts_of(std::string_view text, statement_facts& f, statement_info& info)
{
    analyze(text, dialect::postgres, info);
    noted n;
    n.fingerprint = info.fingerprint;
    n.kind = static_cast<uint8_t>(info.first);
    n.read_only = (info.read_only_candidate && !info.has_volatile_call) || info.begin_read_only;
    n.begins_tx = info.first == kind::begin;
    f = statement_facts{};
    f.fingerprint = n.fingerprint;
    f.text = text;
    f.kind = n.kind;
    f.read_only = n.read_only;
    f.begins_tx = n.begins_tx;
    f.unanalysed = info.unanalysed;
    f.statements = info.statements;
    m_tables.clear();
    for (size_t i = 0; i < info.table_count; ++i)
    {
        if (!m_tables.empty())
            m_tables += ',';
        if (!info.tables[i].schema.empty())
        {
            m_tables.append(info.tables[i].schema);
            m_tables += '.';
        }
        m_tables.append(info.tables[i].name);
    }
    f.tables = m_tables;
    f.hint = info.hint;
    m_normalized = info.unanalysed ? std::string() : normalize(text, dialect::postgres);
    f.normalized = m_normalized;
    return n;
}

bool pg_client_session::judged_forward(std::string_view text, bool drop_to_sync, noted& n, statement_info& info)
{
    statement_facts f;
    n = facts_of(text, f, info);
    // The first kept statement was judged and told the core with want_server already.
    if (m_noted_held)
    {
        m_noted_held = false;
        apply_sets(info);
        return true;
    }
    const judgement j = m_core.judge(f);
    if (j.refuse)
    {
        refuse_bound(j.text, drop_to_sync);
        return false;
    }
    apply_sets(info);
    m_core.statement(f);
    return true;
}

void pg_client_session::refuse_unbound(char type, std::string_view text)
{
    // No server is bound and nothing is owed: the pooler answers, and for an extended message at the next Sync.
    m_out.clear();
    pg::build_error(m_out, "ERROR", pg::sqlstate::insufficient_privilege, text.empty() ? "refused by the pooler's rules" : text);
    if (type == 'Q')
        pg::build_ready(m_out, m_tx == tx_state::failed ? 'E' : m_tx == tx_state::in_tx ? 'T' : 'I');
    else
        m_skip_to_sync = true;
    m_core.to_client(m_out);
}

void pg_client_session::refuse_bound(std::string_view text, bool drop_to_sync)
{
    // The server must stand where the client does after the error: it runs a statement that surely fails, whose
    // error the pooler rewords as the rule's.
    m_server->expect(pg_server_session::what::query, pg_server_session::purpose::client, {}, false,
                     text.empty() ? std::string("refused by the pooler's rules") : std::string(text));
    m_core.to_server(pg::build_query(m_adapter.scratch(),
                                     "DO $$BEGIN RAISE EXCEPTION 'socketley refused' USING ERRCODE = '42501'; END$$"));
    m_drop_to_sync = drop_to_sync;
}

void pg_client_session::apply_sets(const statement_info& info)
{
    if (info.first == kind::rollback)
        m_group_rollback = true;
    if (info.pins != pin::none)
        m_core.session_changed(change_of(info.pins));
    for (size_t i = 0; i < info.set_count; ++i)
    {
        const set_stmt& s = info.sets[i];
        if (s.reset && s.all)
        {
            m_params = m_startup_params;
            continue;
        }
        std::string name;
        if (!guc_name(s.name, name))
            continue;
        // A GUC only the pooler reads never reaches a server, and none other is touched by the pooler's own SETs.
        if (name.starts_with("socketley."))
            continue;
        std::string value(s.value);
        for (auto& c : value)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        if (s.reset || value == "default")
        {
            const auto st = m_startup_params.find(name);
            if (st != m_startup_params.end())
                m_params[name] = st->second;
            else
                m_params.erase(name);
            continue;
        }
        if (m_params.size() < pg_max_params || m_params.count(name))
            m_params[name] = std::string(s.value);
    }
}

void pg_client_session::forward(char type, std::string_view whole)
{
    pg_server_session& srv = *m_server;
    socketley::arena& a = m_adapter.scratch();
    const std::string_view body = whole.substr(pg::head_size);
    using w = pg_server_session::what;
    using p = pg_server_session::purpose;
    // The server's name of a client's statement; one the server lacks is parsed there first, its ParseComplete
    // swallowed.
    const auto ensure = [&](const statement& st) {
        bool present = false;
        const std::string name = srv.name_for(m_adapter.statement_hash(st.query, st.types), st.query, st.types, present);
        if (present)
            return name;
        const std::string evict = srv.add_prepared(name, st.query, st.types);
        if (!evict.empty())
        {
            srv.expect(w::close, p::evict, evict);
            m_core.to_server(pg::build_close(a, 'S', evict));
        }
        srv.expect(w::parse, p::prepend, name);
        m_core.to_server(pg::build_parse(a, name, st.query, st.types, st.type_count));
        return name;
    };
    switch (type)
    {
    case 'Q':
    {
        std::string_view text;
        noted n;
        statement_info info;
        if (pg::read_query(body, text) && !judged_forward(text, false, n, info))
            return;
        srv.expect(w::query, p::client);
        m_core.to_server(whole);
        return;
    }
    case 'P':
    {
        pg::parse_view pv;
        if (!pg::read_parse(body, pv))
            break;
        noted n;
        statement_info info;
        if (!judged_forward(pv.query, true, n, info))
            return;
        if (pv.name.empty())
        {
            srv.expect(w::parse, p::client);
            m_core.to_server(whole);
            return;
        }
        if (m_statements.size() >= pg_max_client_statements && !m_statements.count(std::string(pv.name)))
        {
            send_error(failure::not_supported, "too many prepared statements on one connection", true);
            m_phase = phase::closed;
            m_core.quit();
            return;
        }
        statement st;
        st.query = std::string(pv.query);
        st.types = std::string(pv.param_types);
        st.type_count = pv.param_count;
        st.info = n;
        st.normalized = m_normalized;
        m_statements[std::string(pv.name)] = std::move(st);
        bool present = false;
        const std::string sk =
            srv.name_for(m_adapter.statement_hash(pv.query, pv.param_types), pv.query, pv.param_types, present);
        if (present)
        {
            // The server has it from this or another client: the ParseComplete is made here, in its turn.
            srv.expect(w::parse, p::client, {}, true);
            return;
        }
        const std::string evict = srv.add_prepared(sk, pv.query, pv.param_types);
        if (!evict.empty())
        {
            srv.expect(w::close, p::evict, evict);
            m_core.to_server(pg::build_close(a, 'S', evict));
        }
        srv.expect(w::parse, p::client, sk);
        m_core.to_server(pg::build_parse(a, sk, pv.query, pv.param_types, pv.param_count));
        return;
    }
    case 'B':
    {
        pg::bind_view bv;
        if (!pg::read_bind(body, bv))
            break;
        if (bv.statement.empty())
        {
            srv.expect(w::bind, p::client);
            m_core.to_server(whole);
            return;
        }
        const auto it = m_statements.find(std::string(bv.statement));
        if (it != m_statements.end())
        {
            if (!m_noted_held)
            {
                const judgement j = m_core.judge(it->second.facts());
                if (j.refuse)
                    return refuse_bound(j.text, true);
                m_core.statement(it->second.facts());
            }
            m_noted_held = false;
        }
        // A name this client never prepared is sent as one no server holds, never as another client's.
        const std::string sk = it == m_statements.end() ? std::string("sk_unknown") : ensure(it->second);
        srv.expect(w::bind, p::client);
        const std::string_view rest = body.substr(bv.rest_at);
        m_core.to_server(pg::build_bind_head(a, bv.portal, sk, rest.size()));
        m_core.to_server(rest);
        return;
    }
    case 'D':
    case 'C':
    {
        pg::target_view t;
        if (!(type == 'D' ? pg::read_describe(body, t) : pg::read_close(body, t)))
            break;
        if (!statement_kind(t.kind) || t.name.empty())
        {
            srv.expect(type == 'C' ? w::close : statement_kind(t.kind) ? w::describe_s : w::describe_p, p::client);
            m_core.to_server(whole);
            return;
        }
        const auto it = m_statements.find(std::string(t.name));
        if (type == 'C')
        {
            // Another client may use the same statement on this server: the name map forgets it, the server keeps it.
            if (it != m_statements.end())
                m_statements.erase(it);
            srv.expect(w::close, p::client, {}, true);
            return;
        }
        const std::string sk = it == m_statements.end() ? std::string("sk_unknown") : ensure(it->second);
        srv.expect(w::describe_s, p::client);
        m_core.to_server(pg::build_describe(a, 'S', sk));
        return;
    }
    case 'E':
        srv.expect(w::execute, p::client);
        m_core.to_server(whole);
        return;
    case 'S':
        srv.expect(w::sync, p::client);
        m_core.to_server(whole);
        return;
    case 'H':
        m_core.to_server(whole);
        return;
    case 'F':
        srv.expect(w::function, p::client);
        m_core.to_server(whole);
        return;
    case 'd':
    case 'c':
    case 'f':
        m_core.to_server(whole);
        return;
    default:
        break;
    }
    send_error(failure::protocol_violation, "a malformed or unknown message", true);
    m_phase = phase::closed;
    m_core.violation("a malformed or unknown message");
}

void pg_client_session::bound(server_session& server)
{
    pg_adapter::call guard(m_adapter);
    m_server = static_cast<pg_server_session*>(&server);
    m_server->attach(this);
    m_waiting = false;
    // The server's session brought up to the client's in one Query, its answers swallowed.
    std::map<std::string, std::string>& on_server = m_server->params();
    std::string sets;
    for (const auto& [name, value] : on_server)
        if (!m_params.count(name))
            sets += "RESET " + name + ";";
    for (const auto& [name, value] : m_params)
    {
        const auto it = on_server.find(name);
        if (it == on_server.end() || it->second != value)
            sets += "SET " + name + " = " + value + ";";
    }
    if (!sets.empty())
    {
        m_server->expect(pg_server_session::what::query, pg_server_session::purpose::catch_up);
        m_core.to_server(pg::build_query(m_adapter.scratch(), sets));
        on_server = m_params;
    }
    std::string held = std::move(m_held);
    m_held.clear();
    // m_noted_held stays as want_server left it, so the first kept statement is not told twice.
    m_held_tx_end = false;
    // The kept messages are whole, so the framer takes them as they are.
    pg_framer replay;
    bool bad = false;
    replay.feed(held, *this, bad);
    if (bad)
        m_core.violation("kept bytes did not frame");
}

void pg_client_session::unbound()
{
    if (m_server)
        m_server->detach();
    m_server = nullptr;
}

void pg_client_session::server_ready(char status)
{
    const tx_state before = m_tx;
    m_tx = status == 'T' ? tx_state::in_tx : status == 'E' ? tx_state::failed : tx_state::idle;
    if (m_tx != tx_state::idle)
        return;
    // A group that ended in an error or a rollback took its SETs back, as the server did.
    if (m_group_error || m_group_rollback || before == tx_state::failed)
        m_params = m_snapshot;
    m_snapshot = m_params;
    m_group_error = m_group_rollback = false;
    if (m_server)
        m_server->params() = m_params;
}

// ── the server's side ───────────────────────────────────────────────────────

pg_server_session::pg_server_session(pg_adapter& a, server_core& core) : m_adapter(a), m_core(core) {}

pg_server_session::~pg_server_session()
{
    if (m_client)
        m_client->server_gone();
}

void pg_server_session::start(std::string_view user, std::string_view database, std::string_view password,
                              std::string_view variant)
{
    pg_adapter::call guard(m_adapter);
    (void)variant;
    m_user = std::string(user);
    m_database = std::string(database);
    m_password = std::string(password);
    // TLS to a server comes with --databases' sslmode (P2); until then tls_wanted() says no.
    if (m_core.tls_wanted())
    {
        m_phase = phase::ssl;
        std::string out;
        pg::build_ssl_request(out);
        m_core.to_server(out);
        return;
    }
    send_startup();
}

void pg_server_session::send_startup()
{
    m_phase = phase::auth;
    const pg::kv params[] = {{"user", m_user}, {"database", m_database}};
    std::string out;
    pg::build_startup(out, pg::version_3_0, params, 2);
    m_core.to_server(out);
}

void pg_server_session::fail(failure f, std::string_view why)
{
    m_phase = phase::failed;
    m_core.failed(f, why);
}

size_t pg_server_session::server_bytes(std::string_view bytes)
{
    pg_adapter::call guard(m_adapter);
    if (m_phase == phase::failed)
        return bytes.size();
    size_t used = 0;
    if (m_phase == phase::ssl)
    {
        if (bytes.empty())
            return 0;
        used = 1;
        if (bytes[0] != 'S')
        {
            fail(failure::no_server, "the server does not speak TLS, which this pooler requires of it");
            return bytes.size();
        }
        if (!m_core.start_tls())
        {
            fail(failure::no_server, "TLS to the server could not begin");
            return bytes.size();
        }
        send_startup();
        // What follows the 'S' is the handshake, the core's.
        return used;
    }
    bool bad = false;
    used += m_framer.feed(bytes, *this, bad);
    if (bad)
        fail(failure::protocol_violation, "the server sent a message with a broken length");
    return m_phase == phase::failed ? bytes.size() : used;
}

bool pg_server_session::auth_message(char type, std::string_view body)
{
    if (type == 'E')
    {
        pg::error_view e;
        pg::read_error(body, e);
        const bool busy = e.sqlstate == pg::sqlstate::too_many_connections || e.sqlstate == pg::sqlstate::cannot_connect_now;
        const bool auth = e.sqlstate.starts_with("28");
        fail(busy ? failure::no_server : auth ? failure::auth_failed : failure::server_lost, e.message);
        return false;
    }
    if (type == 'v' || type == 'N')
        return true;
    if (m_phase == phase::params)
    {
        if (type == 'S')
        {
            // Kept for clients that sign in before they are bound: what the server reported, as it wrote it.
            std::string_view n, v;
            if (pg::read_param_status(body, n, v))
                pg::build_param_status(m_param_bytes, n, v);
            return true;
        }
        if (type == 'K')
        {
            uint32_t pid = 0;
            std::string_view secret;
            if (!pg::read_backend_key(body, pid, secret))
            {
                fail(failure::protocol_violation, "a malformed BackendKeyData");
                return false;
            }
            m_key.clear();
            bytes::append_be32(m_key, pid);
            m_key.append(secret);
            return true;
        }
        if (type == 'Z')
        {
            m_phase = phase::idle;
            m_adapter.remember_parameters(m_param_bytes);
            m_param_bytes.clear();
            m_param_bytes.shrink_to_fit();
            m_password.clear();
            m_core.ready(m_key);
            return true;
        }
        fail(failure::protocol_violation, "an unexpected message while the server sent its parameters");
        return false;
    }
    if (type != 'R')
    {
        fail(failure::protocol_violation, "an unexpected message while signing in");
        return false;
    }
    uint32_t code = 0;
    std::string_view data;
    if (!pg::read_auth(body, code, data))
    {
        fail(failure::protocol_violation, "a malformed authentication request");
        return false;
    }
    std::string out, why;
    switch (code)
    {
    case 0:
        if (m_scram && !m_scram_final)
        {
            fail(failure::auth_failed, "the server ended SCRAM without proving it holds the credential");
            return false;
        }
        m_scram.reset();
        m_phase = phase::params;
        return true;
    case 3:
        pg::build_password(out, m_password);
        break;
    case 5:
        pg::build_password(out, pg::md5_response(m_user, m_password, data));
        break;
    case 10:
    {
        m_scram = std::make_unique<pg::scram_client>(m_password, m_core.channel_binding());
        const std::string_view mech = m_scram->choose(data);
        if (mech.empty())
        {
            fail(failure::auth_failed, "the server offers no SASL mechanism the pooler speaks");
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
            fail(failure::auth_failed, why.empty() ? "an unexpected SASL continue" : why);
            return false;
        }
        pg::build_sasl_response(out, fin);
        break;
    }
    case 12:
        if (!m_scram || m_scram_final || !m_scram->server_final(data, why))
        {
            fail(failure::auth_failed, why.empty() ? "an unexpected SASL final" : why);
            return false;
        }
        m_scram_final = true;
        return true;
    default:
        fail(failure::auth_failed, "the server asks for GSSAPI, SSPI or Kerberos, which the pooler does not speak");
        return false;
    }
    m_core.to_server(out);
    return true;
}

void pg_server_session::expect(what w, purpose p, std::string name, bool synth, std::string rewrite)
{
    m_expect.push_back({w, p, synth, 0, std::move(name), std::move(rewrite)});
    if (synth && m_expect.size() == 1)
        drain_synth();
}

std::string pg_server_session::name_for(uint64_t hash, std::string_view query, std::string_view types, bool& present)
{
    // sk_<hash>, and sk_<hash>_<n> for another text with the same hash: the hash groups, the text decides.
    char base[3 + 16 + 1];
    std::memcpy(base, "sk_", 3);
    for (int i = 0; i < 16; ++i)
        base[3 + i] = "0123456789abcdef"[(hash >> (60 - 4 * i)) & 0xf];
    base[19] = 0;
    for (unsigned n = 0;; ++n)
    {
        std::string name = n == 0 ? std::string(base) : std::string(base) + "_" + std::to_string(n);
        const auto it = m_prepared.find(name);
        if (it == m_prepared.end())
        {
            present = false;
            return name;
        }
        if (it->second.query == query && it->second.types == types)
        {
            m_lru.splice(m_lru.begin(), m_lru, it->second.at);
            present = true;
            return name;
        }
    }
}

std::string pg_server_session::add_prepared(const std::string& name, std::string_view query, std::string_view types)
{
    std::string evict;
    if (m_prepared.size() >= pg_max_prepared && !m_lru.empty())
    {
        evict = m_lru.back();
        m_prepared.erase(evict);
        m_lru.pop_back();
    }
    m_lru.push_front(name);
    m_prepared[name] = prepared{m_lru.begin(), std::string(query), std::string(types)};
    return evict;
}

void pg_server_session::forget_prepared(const std::string& name)
{
    const auto it = m_prepared.find(name);
    if (it == m_prepared.end())
        return;
    m_lru.erase(it->second.at);
    m_prepared.erase(it);
}

void pg_server_session::pass(std::string_view bytes, bool swallowed)
{
    if (swallowed || !m_client)
        return;
    m_core.to_client(bytes);
}

void pg_server_session::drain_synth()
{
    while (!m_expect.empty() && m_expect.front().synth)
    {
        const expected e = m_expect.front();
        m_expect.pop_front();
        if (m_client && e.p == purpose::client)
        {
            std::string out;
            out += e.w == what::close ? '3' : '1';
            bytes::append_be32(out, 4);
            m_core.to_client(out);
        }
    }
}

void pg_server_session::pop()
{
    m_expect.pop_front();
    drain_synth();
}

void pg_server_session::after_error()
{
    // An extended-protocol error: the server skips everything up to the next Sync, and so is owed nothing for it.
    while (!m_expect.empty() && m_expect.front().w != what::sync && m_expect.front().w != what::query &&
           m_expect.front().w != what::function)
    {
        const expected& e = m_expect.front();
        if (e.w == what::parse && !e.name.empty() && !e.synth)
            forget_prepared(e.name);
        m_expect.pop_front();
    }
}

bool pg_server_session::piece(char type, std::string_view bytes, bool first, bool last)
{
    // A DataRow or CopyData across buffers: passed on as it comes.
    (void)type;
    (void)last;
    if (first)
    {
        m_streaming_pass = !m_expect.empty() && m_expect.front().p == purpose::client && m_client;
        m_streaming_core = !m_expect.empty() && m_expect.front().p == purpose::core;
        m_row.clear();
    }
    if (m_streaming_pass)
        m_core.to_client(bytes);
    // A row the core's own query asked for is read whole.
    if (m_streaming_core)
    {
        m_row.append(bytes);
        if (last)
        {
            sink_message(type, std::string_view(m_row).substr(pg::head_size));
            m_row.clear();
            m_row.shrink_to_fit();
        }
    }
    return true;
}

bool pg_server_session::message(char type, std::string_view whole)
{
    if (m_phase == phase::auth || m_phase == phase::params)
        return auth_message(type, whole.substr(pg::head_size));
    return answer(type, whole);
}

bool pg_server_session::answer(char type, std::string_view whole)
{
    const std::string_view body = whole.substr(pg::head_size);
    // What the server may say at any time: a notice or a parameter's new value goes to the bound client (none is
    // anyone's while the pooler's own statement runs or no client is bound), a notification to whoever listens.
    if (type == 'N' || type == 'S')
    {
        const bool own = !m_expect.empty() && m_expect.front().p != purpose::client;
        if (m_client && !(type == 'N' && own))
            m_core.to_client(whole);
        return true;
    }
    if (type == 'A')
    {
        if (m_client)
            m_core.to_client(whole);
        else
            m_core.async_to_client(whole);
        return true;
    }
    if (m_expect.empty())
    {
        if (type == 'E')
        {
            pg::error_view e;
            pg::read_error(body, e);
            fail(e.sqlstate == pg::sqlstate::admin_shutdown ? failure::shutting_down : failure::server_lost, e.message);
            return false;
        }
        fail(failure::protocol_violation, "the server answered what no one asked");
        return false;
    }
    expected& e = m_expect.front();
    const bool own = e.p != purpose::client;
    if (e.p == purpose::core)
        sink_message(type, body);
    if (type == 'E')
    {
        pg::error_view ev;
        pg::read_error(body, ev);
        if (!own)
            m_core.statement_done(0, ev.sqlstate.substr(0, 2));
        // The pooler's own statement failing for the client's sake (a catch-up SET, a prepended Parse) is the
        // client's error to read; a reset's or a rollback's is no one's.
        const bool for_client = e.p == purpose::client || e.p == purpose::catch_up || e.p == purpose::prepend;
        if (!e.rewrite.empty() && for_client && m_client)
        {
            // The statement the pooler sent for a refused one failed as meant: the client reads the rule's words.
            std::string out;
            pg::build_error(out, "ERROR", pg::sqlstate::insufficient_privilege, e.rewrite);
            m_core.to_client(out);
        }
        else
            pass(whole, !for_client);
        if (m_client && for_client)
            m_client->group_error();
        if (e.w == what::query || e.w == what::function || e.w == what::sync)
            return true;
        if (e.w == what::parse && !e.name.empty())
            forget_prepared(e.name);
        m_expect.pop_front();
        after_error();
        drain_synth();
        return true;
    }
    switch (e.w)
    {
    case what::parse:
        if (type != '1')
            break;
        pass(whole, own);
        pop();
        return true;
    case what::bind:
        if (type != '2')
            break;
        pass(whole, own);
        pop();
        return true;
    case what::close:
        if (type != '3')
            break;
        pass(whole, own);
        pop();
        return true;
    case what::describe_s:
        if (e.stage == 0 && type == 't')
        {
            e.stage = 1;
            pass(whole, own);
            return true;
        }
        if (e.stage == 1 && (type == 'T' || type == 'n'))
        {
            pass(whole, own);
            pop();
            return true;
        }
        break;
    case what::describe_p:
        if (type != 'T' && type != 'n')
            break;
        pass(whole, own);
        pop();
        return true;
    case what::execute:
        if (type == 'D' || type == 'd' || type == 'G' || type == 'H' || type == 'W')
        {
            m_copy = type == 'G' || (m_copy && type != 'c');
            pass(whole, own);
            return true;
        }
        if (type == 'c')
        {
            pass(whole, own);
            return true;
        }
        if (type == 'C' || type == 'I' || type == 's')
        {
            m_copy = false;
            if (type == 'C' && !own)
            {
                std::string_view tag;
                uint64_t rows = 0;
                pg::read_command_complete(body, tag, rows);
                m_core.statement_done(rows, {});
            }
            pass(whole, own);
            pop();
            return true;
        }
        break;
    case what::flush:
        break;
    case what::query:
    case what::function:
    case what::sync:
        if (type == 'Z')
        {
            char status = 'I';
            pg::read_ready(body, status);
            m_copy = false;
            const purpose p = e.p;
            pass(whole, own);
            m_expect.pop_front();
            if (p == purpose::client && m_client)
                m_client->server_ready(status);
            drain_synth();
            if (p == purpose::core)
            {
                sink_done();
                if (m_expect.empty())
                    m_core.tx_end(tx_state::idle);
                return true;
            }
            if (p == purpose::discard)
            {
                m_set.clear();
                m_lru.clear();
                m_prepared.clear();
                if (m_expect.empty())
                    m_core.reset_done();
                return true;
            }
            if (m_expect.empty() && (p == purpose::client || p == purpose::rollback))
                m_core.tx_end(status == 'T' ? tx_state::in_tx : status == 'E' ? tx_state::failed : tx_state::idle);
            return true;
        }
        if (e.w == what::sync)
            break;
        m_copy = type == 'G' ? true : type == 'c' || type == 'C' ? false : m_copy;
        if (type == 'C' && !own)
        {
            std::string_view tag;
            uint64_t rows = 0;
            pg::read_command_complete(body, tag, rows);
            m_core.statement_done(rows, {});
        }
        pass(whole, own);
        return true;
    }
    fail(failure::protocol_violation, "the server's answer does not fit what was asked");
    return false;
}

void pg_server_session::query(std::string_view sql, const query_param* params, size_t n, query_sink& sink)
{
    pg_adapter::call guard(m_adapter);
    m_sink = &sink;
    m_sink_ok = true;
    m_sink_tag.clear();
    m_sink_code.clear();
    m_sink_message.clear();
    m_sink_rows = 0;
    socketley::arena& a = m_adapter.scratch();
    if (n == 0)
    {
        expect(what::query, purpose::core);
        m_core.to_server(pg::build_query(a, sql));
        return;
    }
    // The unnamed statement, its parameters as text, its rows described and fetched, then Sync.
    std::string out;
    m_core.to_server(pg::build_parse(a, {}, sql, {}, 0));
    expect(what::parse, purpose::core);
    out.clear();
    std::vector<std::string_view> values(n);
    std::unique_ptr<bool[]> nulls(new bool[n]());
    for (size_t i = 0; i < n; ++i)
    {
        values[i] = params[i].text;
        nulls[i] = params[i].null;
    }
    pg::build_bind_text(out, {}, {}, values.data(), nulls.get(), n);
    m_core.to_server(out);
    expect(what::bind, purpose::core);
    m_core.to_server(pg::build_describe(a, 'P', {}));
    expect(what::describe_p, purpose::core);
    out.clear();
    pg::build_execute(out, {}, 0);
    m_core.to_server(out);
    expect(what::execute, purpose::core);
    m_core.to_server(pg::build_sync(a));
    expect(what::sync, purpose::core);
}

void pg_server_session::sink_message(char type, std::string_view body)
{
    if (!m_sink)
        return;
    if (type == 'T')
    {
        // RowDescription: per column its name, then table, column, type, length, modifier and format.
        uint16_t count = 0;
        size_t at = 0;
        if (!bytes::load_be16(body, 0, count))
            return;
        at = 2;
        std::vector<std::string_view> names;
        std::vector<uint32_t> oids;
        for (uint16_t i = 0; i < count; ++i)
        {
            const size_t nul = body.find('\0', at);
            uint32_t oid = 0;
            if (nul == std::string_view::npos || !bytes::load_be32(body, nul + 7, oid) || body.size() < nul + 19)
                return;
            names.push_back(body.substr(at, nul - at));
            oids.push_back(oid);
            at = nul + 19;
        }
        m_sink->columns(names.data(), oids.data(), names.size());
        return;
    }
    if (type == 'D')
    {
        uint16_t count = 0;
        if (!bytes::load_be16(body, 0, count))
            return;
        size_t at = 2;
        std::vector<std::string_view> values(count);
        std::unique_ptr<bool[]> nulls(new bool[count ? count : 1]());
        for (uint16_t i = 0; i < count; ++i)
        {
            uint32_t len = 0;
            if (!bytes::load_be32(body, at, len))
                return;
            at += 4;
            if (len == 0xffffffffu)
            {
                nulls[i] = true;
                continue;
            }
            if (len > body.size() - at)
                return;
            values[i] = body.substr(at, len);
            at += len;
        }
        m_sink->row(values.data(), nulls.get(), count);
        return;
    }
    if (type == 'C')
    {
        std::string_view tag;
        uint64_t rows = 0;
        if (pg::read_command_complete(body, tag, rows))
        {
            m_sink_tag.assign(tag);
            m_sink_rows = rows;
        }
        return;
    }
    if (type == 'E')
    {
        pg::error_view e;
        pg::read_error(body, e);
        m_sink_ok = false;
        m_sink_code.assign(e.sqlstate);
        m_sink_message.assign(e.message);
    }
}

void pg_server_session::sink_done()
{
    query_sink* sink = m_sink;
    m_sink = nullptr;
    if (sink)
        sink->done(m_sink_ok, m_sink_tag, m_sink_rows, m_sink_code, m_sink_message);
}

void pg_server_session::reset()
{
    pg_adapter::call guard(m_adapter);
    m_client = nullptr;
    expect(what::query, purpose::discard);
    m_core.to_server(pg::build_query(m_adapter.scratch(), "DISCARD ALL"));
}

void pg_server_session::abort_tx()
{
    pg_adapter::call guard(m_adapter);
    if (m_client)
        m_client->server_gone();
    m_client = nullptr;
    // Every answer still owed is no one's now.
    for (auto& e : m_expect)
        if (e.p == purpose::client)
            e.p = purpose::sync_after_abort;
    socketley::arena& a = m_adapter.scratch();
    // A COPY FROM STDIN waits for data: CopyFail ends it.
    if (m_copy)
    {
        static constexpr char copy_fail[] = "f\0\0\0\x15" "client went away";
        m_core.to_server(std::string_view(copy_fail, sizeof copy_fail));
    }
    // An extended pipeline cut off before its Sync waits for one.
    expect(what::sync, purpose::sync_after_abort);
    m_core.to_server(pg::build_sync(a));
    expect(what::query, purpose::rollback);
    m_core.to_server(pg::build_query(a, "ROLLBACK"));
}

std::string pg_server_session::cancel_request(std::string_view key) const
{
    std::string out;
    if (key.size() >= 8)
        pg::build_cancel(out, bytes::load_be32(key.data()), key.substr(4));
    return out;
}

// ── the adapter ─────────────────────────────────────────────────────────────

uint64_t pg_adapter::statement_hash(std::string_view query, std::string_view types) const
{
    if (m_hash_override)
        return m_hash_override(query, types);
    return socketley::xxhash::xxh64(query.data(), query.size(), types.size()) ^
           socketley::xxhash::xxh64(types.data(), types.size(), 0x736b);
}

void pg_adapter::value_json(uint32_t type, std::string_view text, std::string& out) const
{
    pg::to_json(type, text, out);
}

std::string_view pg_adapter::type_name(uint32_t type) const
{
    auto it = m_type_names.find(type);
    if (it == m_type_names.end())
        it = m_type_names.emplace(type, pg::type_name(type)).first;
    return it->second;
}

std::string pg_adapter::unix_name(uint16_t port) const
{
    return ".s.PGSQL." + std::to_string(port);
}

bool pg_adapter::is_console(std::string_view database) const
{
    return database == "socketley" || database == "pgbouncer";
}

std::unique_ptr<client_session> pg_adapter::open_client(client_core& core)
{
    return std::make_unique<pg_client_session>(*this, core);
}

std::unique_ptr<server_session> pg_adapter::open_server(server_core& core)
{
    return std::make_unique<pg_server_session>(*this, core);
}

pg_adapter::pg_adapter() : m_stand_in(socketley::random_b64url(32))
{
    if (const auto h = socketley::settings::number<int64_t>("SOCKETLEY_SQL_STATEMENT_HASH"); h && *h)
        m_hash_override = [v = uint64_t(*h)](std::string_view, std::string_view) { return v; };
}

std::unique_ptr<adapter> make_postgres_adapter()
{
    return std::make_unique<pg_adapter>();
}

}   // namespace socketley::sql
