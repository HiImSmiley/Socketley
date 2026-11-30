#include "sql_run.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sstream>

#include "sql_instance.h"
#include "../../shared/sql/sql_lex.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/net/address_key.h"
#include "../../shared/net/socket_tuning.h"
#include "../../shared/net/unix_listener.h"
#include "../../shared/persist/secret_file.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace http = socketley::http;

namespace
{

// A write queue toward one side past this holds the other side's reading until it drains.
constexpr size_t window = 1u << 20;
// Ten failed sign-ins from an address in fifteen minutes bar it for the rest of them (plan 6.2, as mqtt and db).
constexpr uint32_t bar_failures = 10;
constexpr auto bar_window = std::chrono::minutes(15);
// A server connection idle this long is closed, and none lives longer than its lifetime (plan 6.3).
constexpr auto server_idle_timeout = std::chrono::minutes(10);
constexpr auto server_lifetime = std::chrono::hours(1);
constexpr uint64_t tick_ms = 100;

uint64_t us_since(clock::time_point t, clock::time_point now)
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now - t).count());
}

bool loopback(const sockaddr_storage& a)
{
    if (a.ss_family == AF_INET)
        return (ntohl(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr) >> 24) == 127;
    if (a.ss_family == AF_INET6)
    {
        const auto& a6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(&a6) ||
               (IN6_IS_ADDR_V4MAPPED(&a6) && a6.s6_addr[12] == 127);
    }
    return a.ss_family == AF_UNIX;
}

// host:port with a numeric address (IPv4, or [IPv6]:port), or unix:/path; false for anything else for now.
bool parse_backend(const std::string& spec, sockaddr_storage& out, socklen_t& len)
{
    out = {};
    if (spec.rfind("unix:", 0) == 0)
    {
        auto& un = reinterpret_cast<sockaddr_un&>(out);
        const std::string path = spec.substr(5);
        if (path.empty() || path.size() >= sizeof un.sun_path)
            return false;
        un.sun_family = AF_UNIX;
        std::memcpy(un.sun_path, path.data(), path.size());
        len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
        return true;
    }
    std::string host, port;
    if (!spec.empty() && spec[0] == '[')
    {
        const size_t close = spec.find(']');
        if (close == std::string::npos || close + 2 > spec.size() || spec[close + 1] != ':')
            return false;
        host = spec.substr(1, close - 1);
        port = spec.substr(close + 2);
    }
    else
    {
        const size_t colon = spec.rfind(':');
        if (colon == std::string::npos)
            return false;
        host = spec.substr(0, colon);
        port = spec.substr(colon + 1);
    }
    char* end = nullptr;
    const unsigned long p = std::strtoul(port.c_str(), &end, 10);
    if (port.empty() || *end || p == 0 || p > 65535)
        return false;
    if (host == "localhost")
        host = "127.0.0.1";
    auto& a4 = reinterpret_cast<sockaddr_in&>(out);
    if (::inet_pton(AF_INET, host.c_str(), &a4.sin_addr) == 1)
    {
        a4.sin_family = AF_INET;
        a4.sin_port = htons(static_cast<uint16_t>(p));
        len = sizeof(sockaddr_in);
        return true;
    }
    auto& a6 = reinterpret_cast<sockaddr_in6&>(out);
    if (::inet_pton(AF_INET6, host.c_str(), &a6.sin6_addr) == 1)
    {
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(static_cast<uint16_t>(p));
        len = sizeof(sockaddr_in6);
        return true;
    }
    return false;
}

}   // namespace

uint32_t shard_budget(uint32_t size, uint32_t shards, uint32_t shard)
{
    const uint32_t n = std::max<uint32_t>(1, shards);
    return std::max<uint32_t>(1, size / n + (shard < size % n ? 1 : 0));
}

// ── client_core ──────────────────────────────────────────────────────────────

void client_link::to_client(std::string_view bytes)
{
    if (dead || bytes.empty())
        return;
    out.append(bytes);
    run.flush_later(*this, true);
}

bool client_link::tls_available() const
{
    return run.m_tls != nullptr;
}

bool client_link::start_tls(std::string_view plain_answer)
{
    if (!run.m_tls)
        return false;
    auto me = run.shared_of(*this, true);
    // With --ca a certificate is asked for and checked, but a client without one may still sign in by password.
    return me && run.m_front.start_tls(me, *run.m_tls, plain_answer, !run.m_owner.get_ca_path().empty());
}

std::string client_link::certificate_user() const
{
    return ssl && handshaken ? tls_context::peer_principal(ssl) : std::string();
}

std::string_view client_link::alpn() const
{
    return ssl && handshaken ? tls_context::negotiated_alpn(ssl) : std::string_view{};
}

client_credential client_link::credential_of(std::string_view user)
{
    client_credential c;
    const std::string* hash = run.m_users.hash_of(user);
    const std::string* scram = run.m_users.scram_of(user, false);
    c.known = hash || scram;
    c.password_hash = hash != nullptr;
    if (scram)
        c.scram_sha256 = *scram;
    if (const std::string* native = run.m_users.mysql_native_of(user))
        c.mysql_native = *native;
    return c;
}

void client_link::check_password(std::string_view user, std::string_view password,
                                 std::function<void(bool, std::string)> done)
{
    const std::string* hash = run.m_users.hash_of(user);
    // An unknown name costs the same scrypt as a known one, so the time says nothing of who exists.
    auto h = std::make_shared<std::string>(hash ? *hash : std::string());
    auto ok = std::make_shared<bool>(false);
    run.m_hash.submit(
        0, [h, pw = std::string(password), ok] { *ok = !h->empty() && socketley::crypto::password_matches(*h, pw); },
        [alive = run.m_alive, ok, done = std::move(done)] {
            if (*alive)
                done(*ok, std::string());
        });
}

bool client_link::may_sign_in()
{
    return local || net.empty() || run.m_bar.barred_for(net, clock::now()) == 0;
}

void client_link::sign_in_failed(std::string_view user, std::string_view method)
{
    ++run.m_c.auth_failures;
    LOG_WARN(("sql " + std::string(run.m_owner.get_name()) + ": sign-in of " + std::string(user) + " by " +
              std::string(method) + " failed").c_str());
    if (!local && !net.empty())
        run.m_bar.missed(net, clock::now());
}

void client_link::signed_in(sign_in w)
{
    // on_auth has the last word, now or when it answers; the connection may be gone by then.
    if (!run.m_lua.wants_auth())
    {
        admit(std::move(w));
        return;
    }
    auto me = std::weak_ptr<http::server_conn>(run.shared_of(*this, true));
    const std::string user = w.user, method = w.method;
    run.m_lua.auth(user, method, net.empty() ? std::string_view("local") : std::string_view(net), true,
                   [me, w = std::move(w)](bool ok) mutable {
                       auto c = std::static_pointer_cast<client_link>(me.lock());
                       if (!c || c->dead || !c->s)
                           return;
                       if (!ok)
                       {
                           c->sign_in_failed(w.user, "on_auth");
                           c->s->fail(failure::auth_failed, "refused by on_auth", true);
                           return;
                       }
                       c->admit(std::move(w));
                   });
}

void client_link::admit(sign_in w)
{
    who = std::move(w);
    if (who.database.empty())
        who.database = who.user;
    // The console is for the users its line names, or with no --databases for this machine's connections.
    if (run.m_adapter->is_console(who.database))
    {
        const databases& d = run.m_databases.value();
        if (d.configured() ? !d.console_user(who.user) : !local)
        {
            s->fail(failure::not_authorized, "not allowed to use the admin console", true);
            return;
        }
        console = true;
        signed_in_ok = true;
        ++run.m_c.signed_in;
        s->accepted(run.cancel_key(*this));
        return;
    }
    // An alias of --databases names the server's database and the pool's settings; one it does not name is refused.
    const database_entry* e = run.m_databases.configured() ? run.m_databases.value().find(who.database) : nullptr;
    if (run.m_databases.configured() && !e)
    {
        s->fail(failure::no_database, "no such database: " + who.database, true);
        return;
    }
    p = &run.pool_of(who.database, who.user, who.variant, e);
    if (e && e->max_client_conn && p->active_clients >= e->max_client_conn)
    {
        p = nullptr;
        s->fail(failure::too_many_connections, "too many clients for database " + who.database, true);
        return;
    }
    ++p->active_clients;
    signed_in_ok = true;
    ++run.m_c.signed_in;
    // A replication connection is a session's for good, to the primary (plan 6.1).
    if (who.replication)
    {
        pinned = true;
        pin_reason = session_change::other;
    }
    s->accepted(run.cancel_key(*this));
}

judgement client_link::judge(const statement_facts& facts)
{
    rule_input in;
    in.fingerprint = facts.fingerprint;
    in.text = facts.text;
    in.normalized = facts.normalized;
    in.tables = facts.tables;
    in.user = who.user;
    in.database = who.database;
    in.application = who.application;
    in.kind = facts.kind;
    in.statements = facts.statements;
    in.client = peer.ss_family == AF_INET || peer.ss_family == AF_INET6 ? reinterpret_cast<const sockaddr*>(&peer)
                                                                        : nullptr;
    verdict v = run.m_rules.value().judge(in);
    // The script's on_query decides what no rule refused; a field it leaves unset keeps the rule's.
    if (!v.refuse && run.m_lua.wants_query())
    {
        query_ask q;
        q.fingerprint = facts.fingerprint;
        q.text = facts.text;
        q.normalized = facts.normalized;
        q.kind = kind_name(static_cast<kind>(facts.kind));
        q.tables = facts.tables;
        q.user = who.user;
        q.database = who.database;
        q.application = who.application;
        q.client = net.empty() ? std::string_view("local") : std::string_view(net);
        q.hint = facts.hint;
        q.in_tx = srv != nullptr;
        const verdict h = run.m_lua.query(q, run.m_rules.value().hook_error_refuses());
        if (h.refuse)
        {
            v.refuse = true;
            v.text = h.text.empty() ? std::string("refused by on_query") : h.text;
        }
        if (h.to != route::any)
            v.to = h.to;
        if (h.timeout_ms)
            v.timeout_ms = h.timeout_ms;
        if (h.log != log_level::slow)
            v.log = h.log;
    }
    timeout_ms = v.timeout_ms;
    log = static_cast<uint8_t>(v.log);
    judgement j;
    if (v.refuse)
    {
        ++run.m_c.rule_refusals;
        j.refuse = true;
        j.text = v.text.empty() ? std::string("refused by rule on line ") + std::to_string(v.rule) : v.text;
    }
    return j;
}

void client_link::want_server(const statement_facts& facts)
{
    if (console && !dead)
    {
        run.console(*this, facts.text);
        return;
    }
    if (dead || !p)
        return;
    statement(facts);
    if (srv)
    {
        s->bound(*srv->s);
        return;
    }
    run.give_server(*this);
}

void client_link::statement(const statement_facts& facts)
{
    if (!p)
        return;
    fingerprint = facts.fingerprint;
    last_text.assign((facts.normalized.empty() ? facts.text : facts.normalized).substr(0, 1024));
    stmt_since = clock::now();
    cancel_asked = false;
    running = true;
    ++p->queries;
    ++run.m_c.queries;
}

void client_link::to_server(std::string_view bytes)
{
    if (srv && !srv->dead && !bytes.empty())
    {
        srv->out.append(bytes);
        run.flush_later(*srv, false);
    }
}

void client_link::session_changed(session_change c)
{
    if (!pins(c) || pinned)
        return;
    pinned = true;
    pin_reason = c;
    ++run.m_c.pinned;
}

void client_link::cancel(std::string_view key)
{
    ++run.m_c.cancels;
    // The key is the core's own: the connection's number (the shard in its top byte) and four bytes of secret.
    if (key.size() == 8)
    {
        const uint32_t num = socketley::bytes::load_be32(key.data());
        const uint32_t sec = socketley::bytes::load_be32(key.data() + 4);
        // Another shard's goes over the shard mesh with sql_cancel; here only this shard's.
        if (const auto it = run.m_clients.find(num); it != run.m_clients.end() && it->second->signed_in_ok &&
                                                      socketley::crypto::secure_equal(&it->second->secret, &sec, 4) &&
                                                      it->second->srv)
            run.send_cancel(*it->second->srv);
    }
    quit();
}

bool client_link::kill(uint32_t id, bool whole)
{
    const auto it = run.m_clients.find(id);
    if (it == run.m_clients.end() || !it->second->signed_in_ok || it->second->who.user != who.user)
        return false;
    ++run.m_c.kills;
    client_link& t = *it->second;
    if (whole)
    {
        if (t.s)
            t.s->fail(failure::shutting_down, "killed", true);
        run.close_client(t);
    }
    else if (t.srv)
        run.send_cancel(*t.srv);
    return true;
}

void client_link::quit()
{
    run.close_client(*this);
}

void client_link::violation(std::string_view why)
{
    ++run.m_c.violations;
    LOG_DEBUG(("sql " + std::string(run.m_owner.get_name()) + ": " + std::string(why)).c_str());
    // What the adapter wrote goes first; conn_server closes once it is sent.
    keep_alive = false;
    run.flush_later(*this, true);
}

// ── server_core ──────────────────────────────────────────────────────────────

void server_link::to_server(std::string_view bytes)
{
    if (dead || bytes.empty())
        return;
    out.append(bytes);
    run.flush_later(*this, false);
}

void server_link::ready(std::string_view k)
{
    key.assign(k);
    st = state::idle;
    run.server_free(*this);
}

void server_link::failed(failure f, std::string_view why)
{
    ++run.m_c.server_failures;
    LOG_WARN(("sql " + std::string(run.m_owner.get_name()) + ": server " + run.m_backends[backend].spec + ": " +
              std::string(why)).c_str());
    if (p && run.m_backends[backend].probe == p)
        run.checked(backend, false, false);
    if (client_link* c = client)
    {
        client = nullptr;
        c->srv = nullptr;
        if (c->s)
        {
            c->s->fail(f, why, true);
            c->s->unbound();
        }
    }
    pool* pl = p;
    const bool signing = st == state::connecting || st == state::signing_in;
    run.close_server(*this);
    run.begin_accepting();
    // A server that cannot be had answers those waiting for it now rather than at their deadline.
    if (pl && signing && pl->open == 0)
        run.fail_waiters(*pl, failure::no_server, why);
}

void server_link::to_client(std::string_view bytes)
{
    if (client && !client->dead && !bytes.empty())
    {
        client->out.append(bytes);
        run.flush_later(*client, true);
    }
}

void server_link::tx_end(tx_state t)
{
    last_tx = t;
    if (st == state::aborting)
    {
        if (t == tx_state::idle)
        {
            st = state::busy;
            if (reset_after)
            {
                reset_after = false;
                st = state::resetting;
                s->reset();
            }
            else
                run.server_free(*this);
        }
        return;
    }
    if (core_query)
    {
        core_query = false;
        st = state::busy;
        if (call)
            run.call_next(*call);
        else
            run.server_free(*this);
        return;
    }
    client_link* c = client;
    if (!c)
        return;
    c->running = false;
    if (t == tx_state::idle)
    {
        ++run.m_c.transactions;
        if (p)
            ++p->transactions;
    }
    const auto mode = p ? static_cast<sql_instance::pool_mode>(p->mode) : sql_instance::pool_mode::session;
    if (t == tx_state::idle && !c->pinned && mode != sql_instance::pool_mode::session)
        run.release(*c);
}

void server_link::statement_done(uint64_t rows, std::string_view error_class)
{
    client_link* c = client;
    if (!c)
        return;
    const auto now = clock::now();
    const uint64_t took = us_since(c->stmt_since, now);
    run.m_stmts.record(c->last_text, c->fingerprint, took, rows, !error_class.empty());
    const uint32_t slow = run.m_owner.get_slow_ms();
    const auto lvl = static_cast<log_level>(c->log);
    if (lvl == log_level::none ||
        !(lvl == log_level::all || lvl == log_level::full || (slow && took >= uint64_t(slow) * 1000)))
        return;
    ++run.m_c.slow;
    char fp[17];
    std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(c->fingerprint));
    // The normalized text only: a statement's literals are its users' data (plan 9.5).
    LOG_INFO(("sql " + std::string(run.m_owner.get_name()) + " slow: " + std::to_string(took / 1000) + "ms rows=" +
              std::to_string(rows) + " user=" + c->who.user + " db=" + c->who.database + " app=" +
              c->who.application + " client=" + (c->net.empty() ? std::string("local") : c->net) + " server=" +
              run.m_backends[backend].spec + " fingerprint=" + fp + " " + c->last_text).c_str());
    slow_entry e;
    e.at_ms = wall::now_ms_coarse();
    e.took_us = took;
    e.rows = rows;
    e.fingerprint = c->fingerprint;
    e.text = c->last_text;
    e.user = c->who.user;
    e.database = c->who.database;
    e.application = c->who.application;
    e.client = c->net;
    run.m_stmts.slow(std::move(e));
}

void server_link::session_changed(session_change c)
{
    if (client)
        client->session_changed(c);
}

void server_link::async_to_client(std::string_view bytes)
{
    to_client(bytes);
}

void server_link::reset_done()
{
    st = state::busy;
    run.server_free(*this);
}

// ── the run ──────────────────────────────────────────────────────────────────

sql_run::sql_run(sql_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_fio(loop, this),
      m_front(loop, this, owner, m_front_hooks, owner.get_max_connections() ? owner.get_max_connections() : 100000),
      m_back(loop, this, owner, m_back_hooks, 100000), m_bar(bar_failures, bar_window), m_lua(owner)
{
}

sql_run::~sql_run()
{
    *m_alive = false;
    m_hash.stop();
    stop();
    m_loop.deregister_owner(this);
}

bool sql_run::load_files(std::string& why)
{
    if (!m_owner.get_users_path().empty())
    {
        std::string text;
        if (!socketley::persist::read_secret_file(std::string(m_owner.get_users_path()), text, why) ||
            !m_users.parse(text, why))
            return false;
    }
    if (!m_owner.get_credentials_path().empty())
    {
        std::string text;
        if (!socketley::persist::read_secret_file(std::string(m_owner.get_credentials_path()), text, why))
            return false;
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line))
        {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.empty() || line[0] == '#')
                continue;
            const size_t colon = line.find(':');
            if (colon == std::string::npos || colon == 0)
            {
                why = std::string(m_owner.get_credentials_path()) + ": a line is user:password";
                return false;
            }
            if (m_first_user.empty())
                m_first_user = line.substr(0, colon);
            m_credentials[line.substr(0, colon)] = line.substr(colon + 1);
        }
    }
    return true;
}

std::string_view sql_run::password_for(std::string_view user) const
{
    const auto it = m_credentials.find(std::string(user));
    return it == m_credentials.end() ? std::string_view{} : std::string_view(it->second);
}

bool sql_run::start(std::string& why)
{
    m_loop.register_owner(this);
    m_adapter = make_adapter(sql_instance::protocol_name(m_owner.get_protocol()));
    if (!m_adapter)
    {
        why = std::string("--protocol ") + sql_instance::protocol_name(m_owner.get_protocol()) +
              " is not served by this build";
        return false;
    }
    for (const auto& spec : m_owner.get_backends())
    {
        backend b;
        b.spec = spec;
        if (!parse_backend(spec, b.addr, b.len))
        {
            why = "--backend " + spec + " is no host:port or unix:/path this build reaches";
            return false;
        }
        m_backends.push_back(std::move(b));
    }
    if (!load_files(why))
        return false;
    if (!m_owner.get_rules_path().empty())
    {
        m_rules.set_path(std::string(m_owner.get_rules_path()));
        if (!m_rules.refresh([](rules& r, std::string_view text, std::string& w) { return r.parse(text, w); }, why))
            return false;
    }
    if (!m_owner.get_databases_path().empty())
    {
        m_databases.set_path(std::string(m_owner.get_databases_path()));
        if (!m_databases.refresh([](databases& d, std::string_view text, std::string& w) { return d.parse(text, w); },
                                 why))
            return false;
    }
    if (m_owner.get_tls())
    {
        m_tls = std::make_unique<tls_context>();
        if (!m_tls->init_server(m_owner.get_cert_path(), m_owner.get_key_path(), m_owner.get_ca_path()))
        {
            why = "the certificate or key could not be loaded";
            return false;
        }
        m_front.use_kernel_tls(64u << 10);
    }
    if (!m_hash.attach(m_fio))
        m_hash.stop();
    // Without TLS the port answers this machine alone unless --bind says otherwise, as data and passwords go in the clear;
    // --bind 0.0.0.0 is kept as given for this, and means every address of both families.
    const std::string bind(m_owner.get_bind_address());
    const bool any = bind == "0.0.0.0";
    const bool lo = !m_owner.get_tls() && bind.empty();
    const uint16_t port = m_owner.get_port() ? m_owner.get_port() : m_adapter->default_port();
    if (!m_front.listen_tcp(any ? std::string_view{} : std::string_view(bind), port, true, lo, why))
        return false;
    if (!m_owner.get_listen_path().empty() && !listen_unix(port, why))
        return false;
    arm_tick();
    // One server connection first, so an adapter that repeats the server's greeting has it, and the pool is warm.
    if (m_first_user.empty())
        begin_accepting();
    else
    {
        m_warm_until = clock::now() + std::chrono::seconds(std::max(1, m_owner.get_backend_timeout()));
        open_server(pool_of(m_first_user, m_first_user, {}));
    }
    return true;
}

void sql_run::begin_accepting()
{
    if (m_accepting || m_stopped)
        return;
    m_accepting = true;
    m_front.start_accepting();
}

bool sql_run::listen_unix(uint16_t port, std::string& why)
{
    std::string path(m_owner.get_listen_path());
    // A directory takes the protocol's own name in it, which is where its clients look (psql -h <dir>); with shards,
    // shard 0 binds that name and shard i the name#i, so libpq finds one shard and every shard is reachable.
    struct stat st{};
    const std::string name = m_adapter->unix_name(port);
    if (!name.empty() && ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
    {
        path += "/" + name;
        if (m_owner.get_shard_index() > 0)
            path += "#" + std::to_string(m_owner.get_shard_index());
    }
    else if (m_owner.get_shards() > 1)
        path = socketley::unix_sock::shard_listen_path(path, m_owner.get_shard_index(), m_owner.get_shards());
    if (!m_front.listen_unix(path, why))
        return false;
    // Readable and writable by every local user, as Postgres' socket is: each connection signs in all the same,
    // where 0660 would keep out the web server's PHP the socket is for.
    if (::chmod(path.c_str(), 0666) < 0) {}
    m_unix_path = path;
    return true;
}

void sql_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    for (auto& [num, c] : m_clients)
        if (c->s && !c->dead)
            c->s->fail(failure::shutting_down, {}, true);
    m_front.stop();
    m_back.stop();
    m_clients.clear();
    m_servers.clear();
    if (!m_unix_path.empty() && ::unlink(m_unix_path.c_str()) < 0) {}
    if (m_tick_armed)
        m_loop.submit_timeout_remove(&m_tick_req);
}

bool sql_run::drained() const
{
    return m_loop.owner_drained(this);
}

void sql_run::on_loop_turn()
{
    m_front.on_loop_turn();
    m_back.on_loop_turn();
    std::vector<std::pair<std::weak_ptr<http::server_conn>, bool>> now;
    now.swap(m_resume);
    for (auto& [w, front] : now)
        if (auto c = w.lock(); c && !c->dead && c->waiting)
            (front ? m_front : m_back).resume(c);
}

std::shared_ptr<http::server_conn> sql_run::shared_of(http::server_conn& c, bool front)
{
    if (front)
    {
        auto& l = static_cast<client_link&>(c);
        const auto it = m_clients.find(l.number);
        return it != m_clients.end() && it->second.get() == &l ? it->second : nullptr;
    }
    const auto it = m_servers.find(&static_cast<server_link&>(c));
    return it != m_servers.end() ? it->second : nullptr;
}

void sql_run::flush_later(http::server_conn& c, bool front)
{
    // Written once the completions of this turn are handled, so the answers of a turn go out in one write.
    const auto queued = [front](http::server_conn& x) -> bool& {
        return front ? static_cast<client_link&>(x).flush_queued : static_cast<server_link&>(x).flush_queued;
    };
    if (c.dead || queued(c))
        return;
    auto sp = shared_of(c, front);
    if (!sp)
        return;
    queued(c) = true;
    m_loop.after_batch([this, w = std::weak_ptr<http::server_conn>(sp), front, queued] {
        if (auto x = w.lock())
        {
            queued(*x) = false;
            if (!x->dead)
                (front ? m_front : m_back).flush(x);
        }
    });
}

void sql_run::later_resume(http::server_conn& c, bool front)
{
    if (auto sp = shared_of(c, front))
        m_resume.emplace_back(sp, front);
}

void sql_run::close_client(client_link& c)
{
    if (auto sp = shared_of(c, true); sp && !c.dead)
        m_front.close_conn(sp);
}

void sql_run::close_server(server_link& s)
{
    if (auto sp = shared_of(s, false); sp && !s.dead)
        m_back.close_conn(sp);
    else
        server_gone(s);
}

// ── the clients' side ───────────────────────────────────────────────────────

std::shared_ptr<http::server_conn> sql_run::front_hooks::make_conn()
{
    return std::make_shared<client_link>(run);
}

void sql_run::front_hooks::accepted(const std::shared_ptr<http::server_conn>& c)
{
    auto l = std::static_pointer_cast<client_link>(c);
    ++run.m_c.accepted;
    l->local = loopback(l->peer);
    l->net = l->peer.ss_family == AF_INET || l->peer.ss_family == AF_INET6 ? socketley::address_key(l->peer)
                                                                           : std::string();
    l->since = clock::now();
    // A number no client of this shard has, the shard in its top byte.
    do
        l->number = (run.m_owner.get_shard_index() << 24) | (run.m_next_number++ & 0xffffff);
    while ((l->number & 0xffffff) == 0 || run.m_clients.contains(l->number));
    if (!socketley::random_bytes(&l->secret, sizeof l->secret))
        l->secret = static_cast<uint32_t>(socketley::random_u64());
    run.m_clients[l->number] = l;
    // on_connect may turn it away before a byte is read.
    if (!run.m_lua.connect(l->net.empty() ? std::string_view("local") : std::string_view(l->net), l->local, false))
    {
        run.close_client(*l);
        return;
    }
    l->s = run.m_adapter->open_client(*l);
}

void sql_run::front_hooks::serve(const std::shared_ptr<http::server_conn>& c)
{
    auto* l = static_cast<client_link*>(c.get());
    if (!l->s || l->dead)
        return;
    // While its server's queue is past the window, or it waits for a server, nothing more is taken from it.
    if (l->queued || (l->srv && l->srv->unsent() > window))
    {
        l->waiting = true;
        return;
    }
    const size_t used = l->s->client_bytes(c->in.view());
    if (!l->dead)
        c->in.consume(std::min(used, c->in.size()));
    if (l->queued)
        l->waiting = true;
}

bool sql_run::front_hooks::written(const std::shared_ptr<http::server_conn>& c)
{
    auto* l = static_cast<client_link*>(c.get());
    // The server held back while this client's queue was full reads again.
    if (l->srv && l->srv->waiting)
        run.later_resume(*l->srv, false);
    return false;
}

bool sql_run::front_hooks::closes_idle(const http::server_conn& c) const
{
    // --idle-timeout ends a client that holds no server connection and waits for none.
    const auto& l = static_cast<const client_link&>(c);
    return !l.srv && !l.queued;
}

bool sql_run::front_hooks::exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const
{
    const auto& l = static_cast<const client_link&>(c);
    half_closed = c.read_eof;
    answer_owed = l.running || l.queued;
    return true;
}

void sql_run::front_hooks::closing(const std::shared_ptr<http::server_conn>& c)
{
    run.client_gone(*static_cast<client_link*>(c.get()));
}

void sql_run::client_gone(client_link& c)
{
    // A client gone while it held a server leaves it to roll back (and in session mode to reset) before another takes
    // it, since an answer may still be on its way (plan 6.6).
    if (server_link* s = c.srv)
    {
        c.srv = nullptr;
        s->client = nullptr;
        if (!s->dead && s->s)
        {
            const auto mode = s->p ? static_cast<sql_instance::pool_mode>(s->p->mode) : sql_instance::pool_mode::session;
            s->reset_after = c.pinned || mode == sql_instance::pool_mode::session;
            s->st = server_link::state::aborting;
            s->s->abort_tx();
        }
    }
    dequeue(c);
    if (c.p && c.signed_in_ok && c.p->active_clients)
        --c.p->active_clients;
    c.p = nullptr;
    m_clients.erase(c.number);
}

// ── the servers' side ───────────────────────────────────────────────────────

std::shared_ptr<http::server_conn> sql_run::back_hooks::make_conn()
{
    return std::make_shared<server_link>(run);
}

void sql_run::back_hooks::connected(const std::shared_ptr<http::server_conn>& c, int res)
{
    auto* s = static_cast<server_link*>(c.get());
    if (res < 0)
    {
        s->failed(failure::no_server, std::string("cannot connect: ") + std::strerror(-res));
        return;
    }
    s->st = server_link::state::signing_in;
    s->s = run.m_adapter->open_server(*s);
    s->s->start(s->p->user, s->p->database, run.password_for(s->p->user), s->p->variant);
}

void sql_run::back_hooks::serve(const std::shared_ptr<http::server_conn>& c)
{
    auto* s = static_cast<server_link*>(c.get());
    if (!s->s || s->dead)
        return;
    // A client that does not read keeps its server's answers in the socket, and so the server, until it does.
    if (s->client && s->client->unsent() > window)
    {
        s->waiting = true;
        return;
    }
    const size_t used = s->s->server_bytes(c->in.view());
    if (!s->dead)
        c->in.consume(std::min(used, c->in.size()));
}

bool sql_run::back_hooks::written(const std::shared_ptr<http::server_conn>& c)
{
    auto* s = static_cast<server_link*>(c.get());
    if (s->client && s->client->waiting && !s->client->queued)
        run.later_resume(*s->client, true);
    return false;
}

void sql_run::back_hooks::closing(const std::shared_ptr<http::server_conn>& c)
{
    run.server_gone(*static_cast<server_link*>(c.get()));
}

void sql_run::server_gone(server_link& s)
{
    if (core_call* c = s.call)
    {
        s.call = nullptr;
        c->s = nullptr;
        c->failed = true;
        c->code = "08006";
        c->message = "the server connection was lost";
        finish_call(*c);
    }
    if (s.p)
    {
        if (s.p->open)
            --s.p->open;
        std::erase(s.p->idle, &s);
        s.p = nullptr;
    }
    if (client_link* c = s.client)
    {
        s.client = nullptr;
        c->srv = nullptr;
        if (c->s && !c->dead)
        {
            c->s->fail(failure::server_lost, "the server connection was lost", true);
            c->s->unbound();
        }
    }
    m_servers.erase(&s);
}

// ── pools ────────────────────────────────────────────────────────────────────

pool& sql_run::pool_of(const std::string& db, const std::string& user, const std::string& variant,
                       const database_entry* e)
{
    std::string key = db;
    key.push_back('\0');
    key += user;
    key.push_back('\0');
    key += variant;
    auto& slot = m_pools[key];
    if (!slot)
    {
        slot = std::make_unique<pool>();
        slot->alias = db;
        slot->database = e && !e->db.empty() && e->db != "*" ? e->db : db;
        slot->user = user;
        slot->variant = variant;
        slot->mode = static_cast<uint8_t>(e && e->pool >= 0 ? static_cast<sql_instance::pool_mode>(e->pool)
                                                            : m_owner.get_pool());
        slot->budget = shard_budget(e && e->pool_size ? e->pool_size : m_owner.get_pool_size(), m_owner.get_shards(),
                                    m_owner.get_shard_index());
    }
    return *slot;
}

void sql_run::give_server(client_link& c)
{
    pool& p = *c.p;
    while (!paused(p) && !p.idle.empty())
    {
        server_link* s = p.idle.back();
        p.idle.pop_back();
        if (s->dead)
            continue;
        s->st = server_link::state::busy;
        s->client = &c;
        c.srv = s;
        c.s->bound(*s->s);
        return;
    }
    if (!c.queued)
    {
        c.queued = true;
        c.wait_since = clock::now();
        ++p.waits;
        ++m_c.waits;
        p.waiters.push_back(&c);
    }
    if (!paused(p) && p.open < p.budget)
        open_server(p);
}

void sql_run::open_server(pool& p, size_t backend_index)
{
    if (m_backends.empty() || m_stopped)
        return;
    const size_t bi = backend_index < m_backends.size() ? backend_index : m_primary < m_backends.size() ? m_primary : 0;
    const backend& b = m_backends[bi];
    std::string why;
    auto c = m_back.dial(b.addr, b.len, why);
    if (!c)
    {
        fail_waiters(p, failure::no_server, why);
        return;
    }
    if (b.addr.ss_family != AF_UNIX)
        socket_tuning::keepalive_dead_peer(c->fd);
    auto s = std::static_pointer_cast<server_link>(c);
    s->p = &p;
    s->backend = bi;
    s->born = clock::now();
    s->sid = m_next_server++;
    // A lifetime spread by up to a tenth either way, so the connections of one burst do not all end at once.
    const auto spread = std::chrono::duration_cast<clock::duration>(server_lifetime) / 10;
    s->lifetime = server_lifetime - spread +
                  clock::duration(static_cast<int64_t>(socketley::random_u64() % uint64_t(2 * spread.count() + 1)));
    m_servers[s.get()] = s;
    ++p.open;
    ++m_c.server_connects;
}

void sql_run::server_free(server_link& s)
{
    begin_accepting();
    if (s.dead)
        return;
    s.client = nullptr;
    const auto now = clock::now();
    // Past its lifetime it ends here, between two sessions, and a new one takes its place if anybody waits.
    if (now - s.born > s.lifetime || !s.p)
    {
        pool* p = s.p;
        close_server(s);
        if (p && !p->waiters.empty() && p->open < p->budget)
            open_server(*p);
        return;
    }
    pool& p = *s.p;
    while (!paused(p) && !p.waiters.empty())
    {
        client_link* c = p.waiters.front();
        p.waiters.pop_front();
        c->queued = false;
        if (c->dead)
            continue;
        const uint64_t waited = us_since(c->wait_since, now);
        p.wait_us += waited;
        p.max_wait_us = std::max(p.max_wait_us, waited);
        s.st = server_link::state::busy;
        s.client = c;
        c->srv = &s;
        c->s->bound(*s.s);
        // What it sent while it waited is read now.
        later_resume(*c, true);
        return;
    }
    // socketley.sql's calls after the clients waiting.
    if (!paused(p) && !p.calls.empty())
    {
        core_call* c = p.calls.front();
        p.calls.pop_front();
        start_call(s, *c);
        return;
    }
    s.st = server_link::state::idle;
    s.idle_since = now;
    p.idle.push_back(&s);
}

void sql_run::release(client_link& c)
{
    server_link* s = c.srv;
    if (!s)
        return;
    c.srv = nullptr;
    c.s->unbound();
    server_free(*s);
}

void sql_run::dequeue(client_link& c)
{
    if (!c.queued || !c.p)
        return;
    std::erase(c.p->waiters, &c);
    c.queued = false;
}

void sql_run::fail_waiters(pool& p, failure f, std::string_view why)
{
    std::deque<client_link*> all;
    all.swap(p.waiters);
    for (client_link* c : all)
    {
        c->queued = false;
        if (!c->dead && c->s)
        {
            c->s->fail(f, why, false);
            later_resume(*c, true);
        }
    }
}

void sql_run::send_cancel(server_link& s)
{
    if (s.backend >= m_backends.size() || !s.s)
        return;
    if (s.s->cancel_is_query())
        return;   // MySQL's KILL QUERY goes over a pooled connection: with the MySQL adapter
    const std::string bytes = s.s->cancel_request(s.key);
    if (bytes.empty())
        return;
    const backend& b = m_backends[s.backend];
    const int fd = ::socket(b.addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    auto msg = std::make_shared<std::string>(bytes);
    if (!m_fio.connect(fd, reinterpret_cast<const sockaddr*>(&b.addr), b.len,
                       [this, alive = m_alive, fd, msg](int64_t res) {
                           if (!*alive)
                               return;
                           if (res >= 0 && ::send(fd, msg->data(), msg->size(), MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {}
                           m_loop.close_fd(fd);
                       }))
        ::close(fd);
}

std::string sql_run::cancel_key(const client_link& c) const
{
    std::string k;
    socketley::bytes::append_be32(k, c.number);
    socketley::bytes::append_be32(k, c.secret);
    return k;
}

// ── roles ────────────────────────────────────────────────────────────────────

namespace
{

// What a role check reads off its one row.
struct role_sink final : query_sink
{
    sql_run* run{nullptr};
    std::function<void(bool ok, bool primary)> done_fn;
    const adapter* a{nullptr};
    bool got{false}, primary{false};
    void columns(const std::string_view*, const uint32_t*, size_t) override {}
    void row(const std::string_view* values, const bool* nulls, size_t n) override
    {
        if (!got && n > 0 && !nulls[0])
        {
            got = true;
            primary = a->is_primary(values[0]);
        }
    }
    void done(bool ok, std::string_view, uint64_t, std::string_view, std::string_view) override
    {
        auto fn = std::move(done_fn);
        fn(ok && got, primary);
    }
};

}   // namespace

void sql_run::check_backends(clock::time_point now)
{
    const bool by_query = m_owner.get_health_check() == sql_instance::health::query && !m_first_user.empty();
    const auto every = std::chrono::seconds(std::max(1, m_owner.get_health_interval()));
    for (size_t bi = 0; bi < m_backends.size(); ++bi)
    {
        backend& b = m_backends[bi];
        if (b.checking || now < b.next_check)
            continue;
        b.next_check = now + every;
        if (!by_query)
        {
            // By connecting: a server that takes the connection is up, and the first of them takes the writes.
            const int fd = ::socket(b.addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0)
                continue;
            b.checking = true;
            if (!m_fio.connect(fd, reinterpret_cast<const sockaddr*>(&b.addr), b.len,
                               [this, alive = m_alive, fd, bi](int64_t res) {
                                   if (!*alive)
                                       return;
                                   m_loop.close_fd(fd);
                                   checked(bi, res >= 0, bi == first_up());
                               }))
            {
                ::close(fd);
                b.checking = false;
            }
            continue;
        }
        if (!b.probe)
        {
            std::string key = "\x01check:" + std::to_string(bi);
            auto& slot = m_pools[key];
            slot = std::make_unique<pool>();
            slot->database = m_first_user;
            slot->user = m_first_user;
            slot->budget = 1;
            slot->probe = true;
            b.probe = slot.get();
        }
        pool& p = *b.probe;
        if (p.idle.empty())
        {
            if (p.open == 0)
                open_server(p, bi);
            continue;
        }
        server_link* s = p.idle.back();
        p.idle.pop_back();
        s->st = server_link::state::busy;
        s->core_query = true;
        b.checking = true;
        auto sink = std::make_shared<role_sink>();
        sink->a = m_adapter.get();
        sink->done_fn = [this, alive = m_alive, bi, sink](bool ok, bool primary) {
            if (*alive)
                checked(bi, ok, primary);
        };
        s->s->query(m_adapter->role_query(), nullptr, 0, *sink);
    }
}

size_t sql_run::first_up() const
{
    for (size_t i = 0; i < m_backends.size(); ++i)
        if (m_backends[i].health.healthy)
            return i;
    return 0;
}

void sql_run::checked(size_t bi, bool ok, bool primary)
{
    backend& b = m_backends[bi];
    b.checking = false;
    if (ok)
    {
        if (b.health.note(true, m_owner.get_health_threshold()))
            LOG_INFO(("sql " + std::string(m_owner.get_name()) + ": server " + b.spec + " is up").c_str());
        b.known = true;
        b.primary = primary;
    }
    else if (b.health.note(false, m_owner.get_health_threshold()))
    {
        b.primary = false;
        LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": server " + b.spec + " is down").c_str());
    }
    // Writes go to the one that is up and no replica; until a check has said so, to the first that is up.
    size_t chosen = SIZE_MAX;
    for (size_t i = 0; i < m_backends.size() && chosen == SIZE_MAX; ++i)
        if (m_backends[i].health.healthy && m_backends[i].known && m_backends[i].primary)
            chosen = i;
    if (chosen == SIZE_MAX)
        chosen = first_up();
    if (chosen != m_primary)
    {
        LOG_INFO(("sql " + std::string(m_owner.get_name()) + ": primary is " + m_backends[chosen].spec).c_str());
        m_primary = chosen;
    }
}

// ── verbs ────────────────────────────────────────────────────────────────────

bool sql_run::is_verb(std::string_view v)
{
    return v == "pools" || v == "clients" || v == "servers" || v == "pause" || v == "resume" || v == "reconnect" ||
           v == "kill-client" || v == "top" || v == "slow";
}

std::string sql_run::verb_header(std::string_view v)
{
    if (v == "pools")
        return "database\tuser\tcl_active\tcl_waiting\tsv_active\tsv_idle\tsv_open\tbudget\tmaxwait_us\t"
               "pool_mode\ttransactions\tqueries\n";
    if (v == "clients")
        return "id\tuser\tdatabase\tapplication\tstate\taddress\tpinned\tage_s\n";
    if (v == "servers")
        return "id\tuser\tdatabase\tstate\tbackend\tclient\tage_s\n";
    if (v == "top")
        return "fingerprint\tcalls\ttotal_ms\tmean_us\tp99_us\tmax_us\trows\terrors\tstatement\n";
    if (v == "slow")
        return "at\ttook_ms\trows\tuser\tdatabase\tapplication\tclient\tfingerprint\tstatement\n";
    return {};
}

bool sql_run::paused(const pool& p) const
{
    for (const auto& d : m_paused)
        if (d.empty() || d == p.alias)
            return true;
    return false;
}

std::string sql_run::verb(const std::vector<std::string>& words)
{
    const std::string& v = words.front();
    const std::string arg = words.size() > 1 ? words[1] : std::string();
    const auto now = clock::now();
    const auto secs = [&](clock::time_point t) {
        return std::to_string(std::chrono::duration_cast<std::chrono::seconds>(now - t).count());
    };
    const std::string shard = std::to_string(m_owner.get_shard_index());
    std::string o;
    if (v == "pools")
    {
        for (const auto& [k, p] : m_pools)
        {
            if (p->probe)
                continue;
            uint32_t active = 0, sv_active = 0;
            for (const auto& [id, c] : m_clients)
                if (c->p == p.get())
                    active += c->srv != nullptr;
            for (const auto& [id, s] : m_servers)
                if (s->p == p.get() && s->client)
                    ++sv_active;
            o += p->alias + "\t" + p->user + "\t" + std::to_string(active) + "\t" +
                 std::to_string(p->waiters.size()) + "\t" + std::to_string(sv_active) + "\t" +
                 std::to_string(p->idle.size()) + "\t" + std::to_string(p->open) + "\t" + std::to_string(p->budget) +
                 "\t" + std::to_string(p->max_wait_us) + "\t" +
                 sql_instance::pool_name(static_cast<sql_instance::pool_mode>(p->mode)) + "\t" +
                 std::to_string(p->transactions) + "\t" + std::to_string(p->queries) + "\n";
        }
        return o;
    }
    if (v == "clients")
    {
        for (const auto& [id, c] : m_clients)
        {
            const char* st = !c->signed_in_ok ? "login" : c->queued ? "waiting" : c->srv ? "active" : "idle";
            o += std::to_string(id) + "\t" + c->who.user + "\t" + c->who.database + "\t" +
                 c->who.application + "\t" + st + "\t" + (c->net.empty() ? std::string("unix") : c->net) + "\t" +
                 (c->pinned ? session_change_name(c->pin_reason) : "-") + "\t" + secs(c->since) + "\n";
        }
        return o;
    }
    if (v == "servers")
    {
        for (const auto& [ptr, s] : m_servers)
        {
            static constexpr const char* names[] = {"connecting", "login", "idle", "active", "reset", "abort", "closing"};
            o += shard + "." + std::to_string(s->sid) + "\t" + (s->p ? s->p->user : "") + "\t" +
                 (s->p ? s->p->database : "") + "\t" + names[static_cast<int>(s->st)] + "\t" +
                 m_backends[s->backend].spec + "\t" +
                 (s->client ? std::to_string(s->client->number) : std::string("-")) + "\t" + secs(s->born) +
                 "\n";
        }
        return o;
    }
    if (v == "top")
    {
        // top [--by time|calls|p99|errors] [n]; each shard its own, the join under one header.
        stmt_stats::order by = stmt_stats::order::time;
        size_t n = 20;
        for (size_t i = 1; i < words.size(); ++i)
        {
            if (words[i] == "--by" && i + 1 < words.size())
            {
                const std::string& b = words[++i];
                if (b == "time")
                    by = stmt_stats::order::time;
                else if (b == "calls")
                    by = stmt_stats::order::calls;
                else if (b == "p99")
                    by = stmt_stats::order::p99;
                else if (b == "errors")
                    by = stmt_stats::order::errors;
                else
                    return "error: top --by takes time, calls, p99 or errors\n";
            }
            else
            {
                char* end = nullptr;
                const unsigned long k = std::strtoul(words[i].c_str(), &end, 10);
                if (words[i].empty() || *end || k == 0 || k > stmt_stats::capacity)
                    return "error: top takes [--by time|calls|p99|errors] [n]\n";
                n = k;
            }
        }
        for (const auto& [text, f] : m_stmts.top(by, n))
        {
            char fp[17];
            std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(f->fingerprint));
            o += std::string(fp) + "\t" + std::to_string(f->calls) + "\t" + std::to_string(f->total_us / 1000) + "\t" +
                 std::to_string(f->calls ? f->total_us / f->calls : 0) + "\t" + std::to_string(f->p99_us()) + "\t" +
                 std::to_string(f->max_us) + "\t" + std::to_string(f->rows) + "\t" + std::to_string(f->errors) +
                 "\t" + *text + "\n";
        }
        return o;
    }
    if (v == "slow")
    {
        for (const slow_entry& e : m_stmts.slow_log())
        {
            char fp[17];
            std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(e.fingerprint));
            o += std::to_string(e.at_ms) + "\t" + std::to_string(e.took_us / 1000) + "\t" + std::to_string(e.rows) +
                 "\t" + e.user + "\t" + e.database + "\t" + e.application + "\t" +
                 (e.client.empty() ? std::string("local") : e.client) + "\t" + fp + "\t" + e.text + "\n";
        }
        return o;
    }
    if (v == "pause")
    {
        if (std::find(m_paused.begin(), m_paused.end(), arg) == m_paused.end())
            m_paused.push_back(arg);
        return {};
    }
    if (v == "resume")
    {
        if (arg.empty())
            m_paused.clear();
        else
            std::erase(m_paused, arg);
        // Those that waited meanwhile get the idle connections now, as when a connection comes free.
        for (auto& [k, p] : m_pools)
            while (!paused(*p) && !p->waiters.empty() && !p->idle.empty())
            {
                server_link* s = p->idle.back();
                p->idle.pop_back();
                server_free(*s);
            }
        for (auto& [k, p] : m_pools)
            if (!paused(*p) && !p->waiters.empty() && p->open < p->budget)
                open_server(*p);
        return {};
    }
    if (v == "reconnect")
    {
        // Each server connection ends when it is next free, the idle ones now.
        std::vector<server_link*> idle;
        for (auto& [ptr, s] : m_servers)
            if (!s->p || arg.empty() || s->p->alias == arg)
            {
                s->lifetime = clock::duration::zero();
                if (s->st == server_link::state::idle)
                    idle.push_back(s.get());
            }
        for (server_link* s : idle)
            close_server(*s);
        return {};
    }
    if (v == "kill-client")
    {
        char* end = nullptr;
        const unsigned long id = std::strtoul(arg.c_str(), &end, 10);
        if (arg.empty() || *end || id > UINT32_MAX)
            return "error: kill-client takes a client's id as `clients` lists it\n";
        const auto it = m_clients.find(static_cast<uint32_t>(id));
        if (it == m_clients.end())
            return {};
        it->second->s->fail(failure::shutting_down, "killed by the administrator", true);
        close_client(*it->second);
        return {};
    }
    return "error: no such verb\n";
}

// ── deadlines ────────────────────────────────────────────────────────────────

void sql_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {0, static_cast<long long>(tick_ms * 1000000)};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void sql_run::refresh_files()
{
    // Read again when it changed; a refused file keeps the old rules, and stats says why.
    std::string why;
    if (!m_rules.refresh([](rules& r, std::string_view text, std::string& w) { return r.parse(text, w); }, why))
    {
        m_rules_error = why;
        LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": --rules kept as they were: " + why).c_str());
    }
    else
        m_rules_error.clear();
    if (!m_databases.refresh([](databases& d, std::string_view text, std::string& w) { return d.parse(text, w); }, why))
    {
        m_databases_error = why;
        LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": --databases kept as it was: " + why).c_str());
    }
    else
        m_databases_error.clear();
}

void sql_run::tick()
{
    const auto now = clock::now();
    if (!m_accepting && now > m_warm_until)
        begin_accepting();
    if (now >= m_next_refresh)
    {
        m_next_refresh = now + std::chrono::seconds(1);
        refresh_files();
        if (const uint32_t idle = m_owner.get_idle_timeout())
            m_front.sweep(wall::now_sec_coarse(), idle);
    }
    check_backends(now);
    const uint64_t qt_ms = uint64_t(m_owner.get_query_timeout()) * 1000;
    std::vector<client_link*> late;
    for (auto& [num, c] : m_clients)
    {
        if (c->dead)
            continue;
        if (qt_ms && c->queued && now - c->wait_since > std::chrono::milliseconds(qt_ms))
            late.push_back(c.get());
        else if (c->srv && c->running && !c->cancel_asked)
        {
            const uint64_t limit = c->timeout_ms ? c->timeout_ms : qt_ms;
            if (limit && now - c->stmt_since > std::chrono::milliseconds(limit))
            {
                c->cancel_asked = true;
                ++m_c.query_timeouts;
                send_cancel(*c->srv);
            }
        }
    }
    // socketley.sql's calls past their deadline: those waiting answered, those running cancelled once.
    std::vector<core_call*> overdue;
    for (auto& [ptr, c] : m_calls)
        if (now > c->deadline)
        {
            if (!c->s)
                overdue.push_back(c.get());
            else if (!c->cancel_asked)
            {
                c->cancel_asked = true;
                send_cancel(*c->s);
            }
        }
    for (core_call* c : overdue)
        answer_call(*c, "{\"ok\":false,\"code\":\"57014\",\"message\":\"no server connection within the call's timeout\"}");
    for (client_link* c : late)
    {
        dequeue(*c);
        ++m_c.wait_timeouts;
        c->s->fail(failure::no_server, "no server connection within --query-timeout", false);
        later_resume(*c, true);
    }
    // Servers idle too long, or past their lifetime while idle, end.
    std::vector<server_link*> old;
    for (auto& [ptr, s] : m_servers)
        if (s->st == server_link::state::idle &&
            (now - s->idle_since > server_idle_timeout || now - s->born > s->lifetime))
            old.push_back(s.get());
    for (server_link* s : old)
        close_server(*s);
}

// ── completions ──────────────────────────────────────────────────────────────

void sql_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        if (!m_stopped)
        {
            tick();
            arm_tick();
        }
        return;
    }
    // file_io's own operations only: the server connections' op_connect is conn_server's.
    if (m_fio.owns(req))
    {
        m_fio.on_cqe(cqe);
        return;
    }
    if (m_front.on_cqe(req, cqe))
        return;
    m_back.on_cqe(req, cqe);
}

// ── figures ──────────────────────────────────────────────────────────────────

std::string sql_run::stats() const
{
    const auto line = [](std::string& o, const char* k, uint64_t v) {
        o.append(k).append(":").append(std::to_string(v)).append("\n");
    };
    std::string o;
    o += "protocol:";
    o += m_adapter ? m_adapter->name() : "none";
    o += "\npool:";
    o += sql_instance::pool_name(m_owner.get_pool());
    o += "\n";
    line(o, "pool_size", m_owner.get_pool_size());
    line(o, "clients", m_clients.size());
    uint64_t waiting = 0, idle = 0, active = 0, pinned = 0;
    for (const auto& [num, c] : m_clients)
    {
        waiting += c->queued;
        active += c->srv != nullptr;
        pinned += c->pinned;
    }
    for (const auto& [k, p] : m_pools)
        if (!p->probe)
            idle += p->idle.size();
    line(o, "clients_waiting", waiting);
    line(o, "clients_active", active);
    line(o, "clients_pinned", pinned);
    line(o, "servers", m_servers.size());
    line(o, "servers_idle", idle);
    line(o, "pools", m_pools.size());
    line(o, "accepted", m_c.accepted);
    line(o, "signed_in", m_c.signed_in);
    line(o, "auth_failures", m_c.auth_failures);
    line(o, "transactions", m_c.transactions);
    line(o, "queries", m_c.queries);
    line(o, "server_connects", m_c.server_connects);
    line(o, "server_failures", m_c.server_failures);
    line(o, "waits", m_c.waits);
    line(o, "wait_timeouts", m_c.wait_timeouts);
    line(o, "query_timeouts", m_c.query_timeouts);
    line(o, "cancels", m_c.cancels);
    line(o, "kills", m_c.kills);
    line(o, "pinned", m_c.pinned);
    line(o, "slow", m_c.slow);
    line(o, "violations", m_c.violations);
    line(o, "rule_refusals", m_c.rule_refusals);
    line(o, "rules", m_rules.value().size());
    if (!m_rules_error.empty())
        o += "rules_error:" + m_rules_error + "\n";
    line(o, "databases", m_databases.value().size());
    if (!m_databases_error.empty())
        o += "databases_error:" + m_databases_error + "\n";
    line(o, "statements", m_stmts.size());
    line(o, "lua_calls", m_lua.calls());
    line(o, "lua_cached", m_lua.cached());
    line(o, "lua_errors", m_lua.errors());
    return o;
}

}   // namespace socketley::sql
