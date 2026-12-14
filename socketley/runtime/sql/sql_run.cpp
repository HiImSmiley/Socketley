#include "sql_run.h"
#include "sql_nodes.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <optional>
#include <utility>

#include "sql_calls.h"
#include "sql_changes.h"
#include "sql_instance.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/sql/pg_auth.h"
#include "db_checkpoint.h"
#include "../../shared/persist/replaced_file_ring.h"
#include "db_datetime.h"
#include "../../shared/net/address_key.h"
#include "../../shared/ipc/shard_call.h"
#include "../../shared/net/unix_listener.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/secret_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace http = socketley::http;

// The console's own name for its session executor, defined in sql_console.cpp.
std::unique_ptr<pg::executor> make_console(sql_run& run, client_link& c);

namespace
{

// Ten failed sign-ins from an address in fifteen minutes bar it for the rest of them (as mqtt and db).
constexpr uint32_t bar_failures = 10;
constexpr auto bar_window = std::chrono::minutes(15);
constexpr uint64_t tick_ms = 100;
constexpr uint16_t default_port = 5432;
constexpr size_t secret_bytes = 32;

// The unix socket, 127.0.0.1 and ::1: where the entrance's connections come from, and nobody else's.
bool loopback(const sockaddr_storage& a)
{
    if (a.ss_family == AF_INET)
        return ntohl(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr) == INADDR_LOOPBACK;
    if (a.ss_family == AF_INET6)
    {
        const auto& a6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
        static constexpr uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
        return IN6_IS_ADDR_LOOPBACK(&a6) || std::memcmp(a6.s6_addr, mapped, 16) == 0;
    }
    return a.ss_family == AF_UNIX;
}

std::string peer_text(const sockaddr_storage& a)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (a.ss_family == AF_INET)
        return ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, buf, sizeof buf) ? buf : "";
    if (a.ss_family != AF_INET6)
        return "local";
    const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&v6))
        return ::inet_ntop(AF_INET, v6.s6_addr + 12, buf, sizeof buf) ? buf : "";
    return ::inet_ntop(AF_INET6, &v6, buf, sizeof buf) ? buf : "";
}


}   // namespace

pg::sql_error refusal(std::string_view sqlstate, std::string message)
{
    pg::sql_error e;
    e.sqlstate = std::string(sqlstate);
    e.message = std::move(message);
    return e;
}

// ── the connection the protocol's session runs on ───────────────────────────

void client_link::send(std::string_view bytes)
{
    if (dead || bytes.empty() || muted)
        return;
    if (on_mirror)
    {
        // Held until the pipeline ends, so a pipeline that must write runs again on the owner unanswered here.
        held.append(bytes);
        if (held.size() <= held_max)
            return;
        held_lost = true;
        out.append(held);
        held.clear();
    }
    else
        out.append(bytes);
    if (bytes[0] == 'N' || bytes[0] == 'A' || bytes[0] == 'E')
        urgent = true;
    run.flush_later(*this);
}

void client_link::pipeline_done()
{
    tx_at_start = exec ? exec->tx_status() : 'I';
    carried.reset();
    if (on_mirror && exec && tx_at_start == 'T' && !exec->carry(carried.emplace()))
        carried.reset();
    pipeline_flushed();
}

void client_link::pipeline_flushed()
{
    held_lost = false;
    if (held.empty())
        return;
    out.append(held);
    held.clear();
    run.flush_later(*this);
}

bool client_link::redirect(pg::sql_error& e)
{
    if (e.sqlstate != db::needs_owner_state)
        return false;
    const auto g = run.global_view();
    const db::database_desc* d = g ? g->database(database) : nullptr;
    if (!on_mirror || held_lost || !exec || (!s && !my) || relaying || !d || !run.m_box)
    {
        ++run.m_c.move_refused;
        e = held_lost ? refusal("0A000", "this statement writes after its rows began to go out from a reading shard; "
                                         "run it in a transaction that writes first")
                      : refusal("57P03", "database \"" + database + "\" is written on shard " +
                                             std::to_string(d ? run.owner_of(*d) : 0) + ", which this connection could not reach");
        return false;
    }
    // A block whose earlier statements read here reads on at the same state on the owner; SERIALIZABLE's reads here
    // were never tracked there, so it ends as a serialization failure, which its client retries.
    std::optional<carried_snapshot> carry = tx_at_start == 'T' ? std::move(carried) : std::nullopt;
    carried.reset();
    if (carry)
        exec->debug_carry(*carry);
    if (carry && carry->lost)
    {
        e = refusal("40001", "could not serialize access: this transaction's snapshot on a reading shard is gone and "
                             "cannot go on at the owning shard");
        return false;
    }
    if (carry && carry->serializable)
    {
        e = refusal("40001", "could not serialize access: this transaction read on a reading shard and must go on at "
                             "the owning shard");
        return false;
    }
    // The snapshot after the silent part's length; this shard's pin keeps its pages on the owner until it has them.
    const auto carry_fields = [&](socketley::bytes::writer& w) {
        w.u64(carry ? carry->version : 0);
        w.u32(carry ? carry->at.catalog_page : 0);
        w.u64(carry ? carry->at.commit_ts : 0);
        w.u64(carry ? carry->at.lsn : 0);
        w.u64(carry ? carry->gen : 0);
        if (carry)
            run.keep_carried(std::move(*carry));
    };
    if (my)
    {
        // MySQL's session moves as its own state, its block begun again there, and the command runs again.
        my_moved = my->move_state();
        socketley::bytes::writer w;
        w.u64(0);
        carry_fields(w);
        move_state = w.take() + my->command_bytes();
        held.clear();
        moving = true;
        hand_to = static_cast<int>(run.owner_of(*d));
        wake();
        return true;
    }
    // The owner gets the session as it stood when this pipeline began, unanswered: its prepared statements, a Sync,
    // its settings and transaction block, what a Flush answered of the pipeline, and then the rest of it.
    std::string parsed, answered, live;
    s->pipeline(parsed, answered, live);
    std::string silent = std::move(parsed);
    silent.append("S\0\0\0\4", 5);
    for (const std::string& q : exec->replay_state(tx_at_start))
    {
        silent += 'Q';
        socketley::bytes::append_be32(silent, static_cast<uint32_t>(q.size() + 5));
        silent += q;
        silent += '\0';
    }
    silent += answered;
    socketley::bytes::writer w;
    w.u64(silent.size());
    carry_fields(w);
    move_state = w.take() + silent + live;
    held.clear();
    moving = true;
    hand_to = static_cast<int>(run.owner_of(*d));
    wake();
    return true;
}

void sql_run::keep_carried(carried_snapshot c)
{
    const uint64_t id = ++m_carried_next;
    m_carried.emplace(id, std::move(c));
    after(carried_hold_ms, [this, id] { m_carried.erase(id); });
}

bool client_link::tls_available() const
{
    return run.m_tls != nullptr;
}

bool client_link::start_tls(std::string_view plain_answer)
{
    // Begun by serve() once the session's bytes before it are consumed, so none of them is read as the handshake.
    if (!run.m_tls)
        return false;
    tls_asked = true;
    tls_plain.assign(plain_answer);
    return true;
}

std::string client_link::certificate_user() const
{
    if (relayed_tls)
        return relayed_user;
    return ssl && handshaken ? tls_context::peer_principal(ssl) : std::string();
}

std::string_view client_link::channel_binding() const
{
    if (binding.empty() && ssl && handshaken)
        binding = tls_context::server_end_point_hash(ssl);
    return binding;
}

std::string_view client_link::alpn() const
{
    if (relayed_tls)
        return relayed_alpn;
    return ssl && handshaken ? tls_context::negotiated_alpn(ssl) : std::string_view{};
}

namespace
{

// A role CREATE ROLE made, kept by socketley_global: null for a name --users has, or one the catalog does not keep.
const db::role_desc* catalog_role(sql_run& run, std::string_view u, std::shared_ptr<const db::catalog_view>& hold)
{
    if (run.users().hash_of(u) || run.users().scram_of(u, false))
        return nullptr;
    hold = run.global_view();
    return hold ? hold->role(u) : nullptr;
}

// The microseconds left until a role's VALID UNTIL, none without one; negative once it passed (or unreadable).
std::optional<int64_t> valid_for(const db::role_desc& r)
{
    if (!r.valid_until || *r.valid_until == "infinity")
        return std::nullopt;
    db::zone utc;
    int64_t at = 0;
    db::db_error e;
    const int64_t now = socketley::wall::now_ms() * 1000 - 946684800000000LL;
    if (!db::dt::zone_by_name("UTC", nullptr, utc, e) ||
        !db::dt::parse(*r.valid_until, db::dt::what::timestamptz, &utc, now, -1, at, e))
        return -1;
    return at - now;
}

bool expired(const db::role_desc& r)
{
    const std::optional<int64_t> left = valid_for(r);
    return left && *left < 0;
}

// Postgres 19's warning for a password that a sign-in checked and that ends within password_expiration_warning_threshold
// (its default, a week): the time left in days, else hours, else minutes.
std::optional<pg::sql_error> expiry_warning(const db::role_desc& r, std::string_view user)
{
    const std::optional<int64_t> left = valid_for(r);
    if (!left || *left < 0 || *left / 1000000 >= 604800)
        return std::nullopt;
    const int64_t days = *left / 86400000000LL, hours = *left % 86400000000LL / 3600000000LL,
                  minutes = *left % 3600000000LL / 60000000LL;
    const auto in = [](int64_t n, const char* unit) {
        return std::to_string(n) + " " + unit + (n == 1 ? "" : "s");
    };
    pg::sql_error w;
    w.sqlstate = "01000";
    w.warning = true;
    w.message = "role password will expire soon";
    w.detail = "The password for role \"" + std::string(user) + "\" will expire in " +
               (days ? in(days, "day") : hours ? in(hours, "hour") : minutes ? in(minutes, "minute") : "less than 1 minute") +
               ".";
    return w;
}

}   // namespace

void client_link::take_studio_hop()
{
    if (!s || studio_hop)
        return;
    const auto& p = s->startup_params();
    const auto it = p.find(std::string(studio_hop_param));
    if (it == p.end())
        return;
    // The studio's connections come from this machine for a browser elsewhere and act with that browser's rights, never
    // with this machine's: no --anonymous trust, no console without admin, no admin of an anonymous runtime. Their
    // channel is still this machine's, so a password may go over it. Any client may give up being local.
    studio_hop = true;
    addr = it->second.empty() ? std::string("studio") : "studio:" + it->second.substr(0, 64);
}

pg::account client_link::account_of(std::string_view u)
{
    take_studio_hop();
    pg::account a;
    // An account added a moment ago signs in now rather than at the next tick's look at the file.
    if (!run.m_users.hash_of(u) && !run.m_users.scram_of(u, false))
        run.refresh_users();
    const std::string* hash = run.m_users.hash_of(u);
    const std::string* scram = run.m_users.scram_of(u, false);
    a.known = hash || scram;
    a.password_hash = hash != nullptr;
    // A role of the catalog signs in by its SCRAM verifier, or its password checked against it.
    std::shared_ptr<const db::catalog_view> hold;
    if (const db::role_desc* r = catalog_role(run, u, hold); r && r->login && !expired(*r))
    {
        socketley::sasl::scram_credential c;
        if (!r->password.empty() && pg::parse_verifier(r->password, c))
        {
            a.known = true;
            a.scram_sha256 = socketley::sasl::scram_text(c);
            a.password_hash = true;
        }
    }
    // --anonymous: this machine's connections need no password, as Postgres' trust method lets them in.
    a.trust = run.m_owner.get_anonymous() && trusted_local();
    if (scram)
        a.scram_sha256 = *scram;
    if (const std::string* ed = run.m_users.ed25519_of(u))
        a.ed25519 = *ed;
    // A name with no password here signs in by the idp's token, whether the idp holds it or not, so the answer says
    // nothing of who exists.
    a.oauth = run.m_idp && !a.known && !a.trust;
    return a;
}

bool client_link::took_token(std::string_view u, std::string_view token)
{
    socketley::idp::session_verifier::who who;
    // By its username alone, a role's name, so the tick and another shard find the account by the session's name.
    if (!run.m_idp || !run.m_idp->check_bearer(token, who) || u != who.username)
        return false;
    idp = true;
    idp_sub = who.sub;
    idp_sid = who.sid;
    idp_ms = who.issued_ms;
    idp_admin = who.admin;
    idp_groups = who.groups;
    return true;
}

void client_link::check_token(std::string_view u, std::string_view token, std::function<void(bool)> done)
{
    done(took_token(u, token));
}

std::string client_link::oauth_error()
{
    // Postgres' answer to a client without a token: where its issuer's discovery document is, and the scope to ask.
    const std::string issuer = run.m_idp ? run.m_idp->issuer() : std::string();
    return "{ \"status\": \"invalid_token\", \"openid-configuration\": " +
           socketley::json::quote(issuer + "/.well-known/openid-configuration") + ", \"scope\": \"openid\" }";
}

void client_link::check_password(std::string_view u, std::string_view password, std::function<void(bool)> done)
{
    std::shared_ptr<const db::catalog_view> hold;
    if (const db::role_desc* r = catalog_role(run, u, hold); r && r->login && !r->password.empty())
    {
        auto cred = std::make_shared<socketley::sasl::scram_credential>();
        auto ok = std::make_shared<bool>(false);
        if (!pg::parse_verifier(r->password, *cred))
            return done(false);
        run.m_hash.submit(
            0,
            [cred, pw = std::string(password), ok] {
                const auto c = socketley::sasl::scram_make(socketley::sasl::scram_hash::sha256, pw, cred->salt,
                                                           cred->iterations);
                *ok = !c.stored_key.empty() && socketley::crypto::secure_equal(c.stored_key, cred->stored_key) &&
                      socketley::crypto::secure_equal(c.server_key, cred->server_key);
            },
            [alive = run.m_alive, ok, done = std::move(done)] {
                if (*alive)
                    done(*ok);
            });
        return;
    }
    // An idp's token is as good as the password of the --users name of its account, as mail and mqtt take it.
    if (took_token(u, password))
        return done(true);
    const std::string* hash = run.m_users.hash_of(u);
    // An unknown name costs the same scrypt as a known one, so the time says nothing of who exists.
    auto h = std::make_shared<std::string>(hash ? *hash : std::string());
    auto ok = std::make_shared<bool>(false);
    run.m_hash.submit(
        0, [h, pw = std::string(password), ok] { *ok = !h->empty() && socketley::crypto::password_matches(*h, pw); },
        [alive = run.m_alive, ok, done = std::move(done)] {
            if (*alive)
                done(*ok);
        });
}

// What an account's password is checked against now: a --users line or a role's verifier.
static std::string password_form(sql_run& run, std::string_view u)
{
    std::string f;
    if (const std::string* h = run.users().hash_of(u))
        f = "h:" + *h;
    else if (const std::string* sc = run.users().scram_of(u, false))
        f = "s:" + *sc;
    std::shared_ptr<const db::catalog_view> hold;
    if (const db::role_desc* r = catalog_role(run, u, hold); r && !r->password.empty())
        f = "r:" + r->password;
    return f;
}

const std::string* client_link::sha2_cached(std::string_view u)
{
    const auto it = run.m_sha2.find(std::string(u));
    if (it == run.m_sha2.end())
        return nullptr;
    if (it->second.form != password_form(run, u))
    {
        run.m_sha2.erase(it);
        return nullptr;
    }
    return &it->second.verifier;
}

void client_link::sha2_cache(std::string_view u, std::string verifier)
{
    std::string form = password_form(run, u);
    // An idp token stood in for the password: nothing to remember it by.
    if (form.empty())
        return;
    run.share_sha2(u, form, verifier);
    run.m_sha2[std::string(u)] = {std::move(form), std::move(verifier)};
}

const my::auth::rsa_key* client_link::rsa()
{
    return run.m_rsa.get();
}

void client_link::open(std::string_view u, std::string_view schema,
                       std::function<void(std::unique_ptr<my::executor>, pg::sql_error)> done)
{
    // MySQL's databases are the schemas of database postgres: one database, so a statement joins across them.
    open(u, "postgres", "caching_sha2_password",
         [this, schema = std::string(schema), done = std::move(done)](std::unique_ptr<pg::executor> e,
                                                                        pg::sql_error why) {
             if (!e || !exec)
                 return done(nullptr, why.message.empty() ? refusal("3D000", "database \"postgres\" does not exist")
                                                          : why);
             e.release();
             std::unique_ptr<sql_session> me(exec);
             me->mysql(true);
             if (!schema.empty() && !me->use(schema, why))
                 return done(nullptr, why);
             done(std::move(me), {});
         });
}

void client_link::kill(uint32_t id, bool query_only, std::function<void(bool found)> done)
{
    run.kill_anywhere(id, user, query_only, std::move(done));
}

bool sql_run::kill_client(uint32_t id, std::string_view user, bool query_only)
{
    const auto it = m_clients.find(id);
    if (it == m_clients.end() || !it->second->signed_in_ok)
        return false;
    client_link& c = *it->second;
    // A connection of another account takes an admin to kill it, as MySQL asks for CONNECTION_ADMIN.
    if (c.user != user && !m_users.is_admin(user))
        return false;
    if (query_only)
        c.cancel_statement();
    else if (c.my)
        c.my->kill();
    else
        c.terminate(refusal("57P01", "terminating connection due to administrator command"));
    return true;
}

bool sql_run::client_room(uint32_t id) const
{
    const auto it = m_clients.find(id);
    return it != m_clients.end() && !it->second->dead && it->second->out.size() < (4u << 20);
}

bool client_link::may_sign_in()
{
    return local || net.empty() || run.m_bar.barred_for(net, clock::now()) == 0;
}

void client_link::sign_in_failed(std::string_view u, std::string_view method)
{
    ++run.m_c.auth_failures;
    LOG_WARN(("sql " + std::string(run.m_owner.get_name()) + ": sign-in of " + std::string(u) + " by " +
              std::string(method) + " failed").c_str());
    if (!local && !net.empty())
        run.m_bar.missed(net, clock::now());
}

void client_link::open(std::string_view u, std::string_view db, std::string_view method,
                       std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done)
{
    sign_in_method.assign(method);
    // on_auth has the last word, now or when it answers; the connection may be gone by then.  A session moved from
    // another shard had it there.
    if (!run.m_lua.wants_auth() || resumed)
    {
        pg::sql_error why;
        auto e = executor_for(u, db, why);
        opened(std::move(e), std::move(why), std::move(done));
        return;
    }
    auto me = std::weak_ptr<client_link>(run.shared_of(*this));
    run.m_lua.auth(u, method, addr, true,
                   [me, u = std::string(u), db = std::string(db), m = std::string(method),
                    done = std::move(done)](bool ok) {
                       auto c = me.lock();
                       if (!c || c->dead)
                           return;
                       if (!ok)
                       {
                           c->sign_in_failed(u, "on_auth");
                           done(nullptr, refusal("28P01", "password authentication failed for user \"" + u + "\""));
                           return;
                       }
                       pg::sql_error why;
                       auto e = c->executor_for(u, db, why);
                       c->opened(std::move(e), std::move(why), std::move(done));
                   });
}

void client_link::opened(std::unique_ptr<pg::executor> e, pg::sql_error why,
                         std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done)
{
    // Signed in once the database's catalog is read, as Parse and Describe answer at once and need it.
    db::db_engine* eng = e && exec && static_cast<pg::executor*>(exec) == e.get() ? &exec->engine() : nullptr;
    if (!eng || eng->ready() || !eng->failure().empty())
        return done(std::move(e), std::move(why));
    opening = std::move(e);
    auto me = std::weak_ptr<client_link>(run.shared_of(*this));
    eng->when_ready([me, done = std::move(done)] {
        auto c = me.lock();
        if (!c || c->dead || !c->opening)
            return;
        done(std::move(c->opening), {});
        c->wake();
    });
}
// The startup packet's settings: every parameter but the ones that name the connection, and options' -c name=value
// and --name=value as pg_split_opts reads them (blanks split, a backslash keeps the next character).
static std::vector<std::pair<std::string, std::string>> startup_settings(const std::unordered_map<std::string, std::string>& p)
{
    std::vector<std::pair<std::string, std::string>> out;
    const auto lower = [](std::string v) {
        for (char& c : v)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    for (const auto& [k, v] : p)
    {
        const std::string n = lower(k);
        if (n != "user" && n != "database" && n != "options" && n != "replication" && n != studio_hop_param &&
            n.rfind("_pq_.", 0) != 0)
            out.emplace_back(n, v);
    }
    if (const auto it = p.find("options"); it != p.end())
    {
        std::vector<std::string> words;
        std::string w;
        bool any = false;
        const std::string& o = it->second;
        for (size_t i = 0; i < o.size(); ++i)
        {
            if (std::isspace(static_cast<unsigned char>(o[i])))
            {
                if (any)
                    words.push_back(w);
                w.clear();
                any = false;
                continue;
            }
            if (o[i] == '\\' && i + 1 < o.size())
                ++i;
            w += o[i];
            any = true;
        }
        if (any)
            words.push_back(w);
        for (size_t i = 0; i < words.size(); ++i)
        {
            std::string kv;
            if (words[i] == "-c" && i + 1 < words.size())
                kv = words[++i];
            else if (words[i].rfind("-c", 0) == 0 && words[i].size() > 2)
                kv = words[i].substr(2);
            else if (words[i].rfind("--", 0) == 0)
                kv = words[i].substr(2);
            const size_t eq = kv.find('=');
            if (eq == std::string::npos || eq == 0)
                continue;
            std::string name = lower(kv.substr(0, eq));
            for (char& c : name)
                if (c == '-')
                    c = '_';
            out.emplace_back(name, kv.substr(eq + 1));
        }
    }
    return out;
}


std::unique_ptr<pg::executor> client_link::executor_for(std::string_view u, std::string_view db,
                                                        pg::sql_error& why)
{
    user.assign(u);
    database.assign(db);
    // Another client encoding is refused as SET refuses it: its bytes would be read as UTF8 all the same.
    if (s)
        for (const auto& [k, v] : startup_settings(s->startup_params()))
            if (k == "client_encoding" && !db::utf8_encoding(v))
            {
                why = refusal("0A000", "only the UTF8 client encoding is supported");
                return nullptr;
            }
    // The console is for the accounts --users marks admin, or for this machine's connections.
    if (db == "socketley")
    {
        if (!trusted_local() && !run.m_users.is_admin(u))
        {
            why = refusal("42501", "only an admin account or a local connection may use the console");
            return nullptr;
        }
        signed_in_ok = true;
        ++run.m_c.signed_in;
        return make_console(run, *this);
    }
    // A role of the catalog without LOGIN, or past VALID UNTIL, is refused even where no password was asked.
    std::shared_ptr<const db::catalog_view> hold;
    if (const db::role_desc* r = catalog_role(run, u, hold))
    {
        if (!r->login)
        {
            why = refusal("28000", "role \"" + std::string(u) + "\" is not permitted to log in");
            return nullptr;
        }
        if (expired(*r))
        {
            why = refusal("28P01", "password authentication failed for user \"" + std::string(u) + "\"");
            return nullptr;
        }
        if (sign_in_method == "scram-sha-256" || sign_in_method == "password")
            if (auto w = expiry_warning(*r, u))
                warnings.push_back(std::move(*w));
    }
    auto engine = run.engine_of(
        db, run.m_users.is_admin(u) || (run.m_owner.get_anonymous() && trusted_local() && run.m_owner.get_users_path().empty()),
        why);
    if (!engine)
        return nullptr;
    // CONNECT on the database: PUBLIC holds it until a REVOKE, as in Postgres.
    if (!run.m_users.is_admin(u))
        if (auto g = run.global_view(); g && g->database(db))
        {
            const db::database_desc& d = *g->database(db);
            const db::principal p = db::principal_of(*g, std::string(u), false, &engine->accounts());
            if (!p.superuser && !(db::rights_of(*g, d.id, db::acl::object::database, d.owner, p) & db::acl::connect))
            {
                why = refusal("42501", "permission denied for database \"" + std::string(db) + "\"");
                why.detail = "User does not have CONNECT privilege.";
                return nullptr;
            }
        }
    session_who w;
    w.user.assign(u);
    w.database.assign(db);
    if (s)
    {
        if (const auto it = s->startup_params().find("application_name"); it != s->startup_params().end())
            w.application = it->second;
        w.settings = startup_settings(s->startup_params());
        w.replication = s->replication();
    }
    w.client = addr;
    w.peer = peer;
    w.local = trusted_local();
    // Without --users an anonymous runtime has no accounts to tell admins by: its local sessions are all admins.
    w.admin = run.m_users.is_admin(u) || (run.m_owner.get_anonymous() && trusted_local() && run.m_owner.get_users_path().empty());
    // A session moved from another shard was signed in there by its token: its groups are read here as they are now.
    if (resumed && sign_in_method == "oauth" && run.m_idp)
        idp = run.m_idp->groups_of(u, idp_admin, idp_groups);
    // An idp account's admin is the database's superuser, as the idp's admins administer every runtime that trusts it.
    w.admin = w.admin || (idp && idp_admin);
    w.id = number;
    auto e = std::make_unique<sql_session>(run, std::move(w), std::move(engine));
    if (idp)
        e->database().set_groups(idp_groups);
    if (e->on_mirror())
        mirror_pending = true;
    if (resumed && adopt_version)
        e->database().adopt_snapshot(adopt_at, adopt_version, adopt_gen);
    // A notification reaches the protocol's session of this connection while it lives.
    std::weak_ptr<client_link> me = run.shared_of(*this);
    e->database().listen_through(number, [me](const db::notification& n) {
        if (auto c = me.lock(); c && !c->dead && c->s)
            c->s->notify(n.sender_pid, n.channel, n.payload);
    });
    exec = e.get();
    signed_in_ok = true;
    ++run.m_c.signed_in;
    return e;
}

void client_link::cancel(uint32_t pid, std::string_view sec)
{
    ++run.m_c.cancels;
    run.cancel_here(pid, sec);
}

bool client_link::hand_over(std::string_view db)
{
    if (!run.sharded() || hand_to == -2 || db == "socketley")
        return false;
    const auto g = run.global_view();
    const db::database_desc* d = g ? g->database(db) : nullptr;
    if (!d || db::row_only(*d) || run.owner_of(*d) == run.m_shard)
        return false;
    // Read here, on a mirror of the owner's pages, until a statement must write; a walsender's slots are the owner's.
    if (const auto it = run.m_mirrors.find(db);
        it != run.m_mirrors.end() && it->second->ready() && !(s && s->replication()))
    {
        // Its keys go to the kernel now, idle as it is, so a move at its first write hands the descriptor, not a relay.
        if (ssl && handshaken && !in_held)
            if (auto me = run.shared_of(*this))
            {
                std::string user = certificate_user(), proto(alpn());
                if (channel_binding().empty()) {}   // kept for SCRAM-PLUS once the keys are gone
                if (run.m_front.kernel_tls_both(me))
                {
                    relayed_tls = true;
                    relayed_user = std::move(user);
                    relayed_alpn = std::move(proto);
                }
            }
        return false;
    }
    run.ask_mirror(*d);
    hand_to = static_cast<int>(run.owner_of(*d));
    hand_db.assign(db);
    return true;
}

void client_link::wake()
{
    if (auto me = run.shared_of(*this))
        run.m_resume.push_back(me);
    // Its statement ended or it waits on the client: what send() held goes out.
    if (!out.empty())
        run.flush_later(*this);
}

void client_link::close()
{
    // A session ending on a mirror runs nowhere else: what it held, its FATAL among it, is the client's.
    out.append(held);
    held.clear();
    run.end_client(*this);
}

// ── the runtime ─────────────────────────────────────────────────────────────

sql_run::sql_run(sql_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_fio(loop, this),
      m_front(loop, this, owner, m_front_hooks, owner.get_max_connections() ? owner.get_max_connections() : 100000),
      m_bar(bar_failures, bar_window), m_lua(owner)
{
}

sql_run::~sql_run()
{
    *m_alive = false;
    m_hash.stop();
    m_search.stop();
    stop();
    m_loop.deregister_owner(this);
}

bool sql_run::load_users(std::string& why)
{
    if (m_owner.get_users_path().empty())
        return true;
    const std::string path(m_owner.get_users_path());
    m_users_stamp = socketley::file_stamp::of(path);
    std::string text;
    user_table fresh;
    if (!socketley::persist::read_secret_file(path, text, why) || !fresh.parse(text, why))
        return false;
    m_users = std::move(fresh);
    ++m_users_gen;
    return true;
}

bool sql_run::start(std::string& why)
{
    m_loop.register_owner(this);
    // An address barred for failed sign-ins is told to the runtime's --shield.
    m_bar.reports_to(m_owner.shield_link());
    // --nodes speaks on its node port plus the shard, so the shard is known before the links start.
    m_shard = m_owner.get_shard_index();
    m_nshards = std::max<uint32_t>(1, m_owner.get_shards());
    if (!load_users(why))
        return false;
    if (!m_owner.get_idp().empty())
    {
        m_idp = std::make_unique<socketley::idp::session_verifier>();
        m_idp->configure(m_owner.get_idp(), m_owner.get_idp_audience());
    }
    if (!m_owner.get_keys_path().empty())
    {
        m_keys.set_path(std::string(m_owner.get_keys_path()));
        std::string w;
        refresh_keys(&w);
        if (!w.empty())
            return why = w, false;
    }
    if (!m_owner.get_rules_path().empty())
    {
        m_rules.set_path(std::string(m_owner.get_rules_path()));
        if (!m_rules.refresh([](rules& r, std::string_view text, std::string& w) { return r.parse(text, w); }, why))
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
        m_tls->check_names(m_owner.name_gate());
        // libpq 17 offers postgresql by ALPN and direct TLS requires it; an older client offers none and is let in.
        if (!m_tls->set_alpn({"postgresql"}))
        {
            why = "ALPN postgresql could not be set";
            return false;
        }
        m_front.use_kernel_tls(64u << 10);
        // A connection may go to its database's shard with both keys in the kernel rather than through a relay here.
        if (m_owner.get_shards() > 1 && !m_tls->keep_receive_keys()) {}
    }
    // caching_sha2_password's key for a client without TLS, made once at start: a few tens of milliseconds.
    if (m_owner.get_protocol() == sql_instance::protocol::mysql)
    {
        m_rsa = std::make_unique<my::auth::rsa_key>();
        if (!m_rsa->generate(why))
            return false;
    }
    if (!m_hash.attach(m_fio))
        m_hash.stop();
    m_search.name("sql-search");
    if (!m_search.attach(m_fio))
        m_search.stop();
    // Without TLS the port answers this machine alone unless --bind says otherwise, as data and passwords go in the
    // clear; --bind 0.0.0.0 or :: is kept as given for this, and means every address of both families (plan_bind).
    const std::string bind(m_owner.get_bind_address());
    const bool lo = !m_owner.get_tls();
    const uint16_t port = m_owner.get_port() ? m_owner.get_port() : default_port;
    // --listen unix: is the runtime's listener instead of the port, as on every runtime.
    if (!m_owner.get_listen_path().empty() ? !listen_unix(port, why)
                                            : !m_front.listen_tcp(bind, port, true, lo, why))
        return false;
    if (const uint16_t web = m_owner.get_web_port())
    {
        m_web = std::make_unique<changes_front>(*this);
        if (!m_web->start(web, m_owner.get_shards() > 1, why))
            return why = "--web: " + why, false;
    }
    // The databases: socketley_global under <dir>/global names them, each under <dir>/db/<oid>; clients are taken
    // once every one is opened.
    m_eo.dir = m_owner.data_dir();
    m_eo.sync_each_commit = m_owner.get_fsync() == "always";
    if (m_owner.get_cache_bytes())
        m_eo.cache_bytes = m_owner.get_cache_bytes();
    // Half the machine's memory unless given: a load as large as pgbench -i at scale 100 commits, a larger one ends
    // with 54000 before the worker runs out.
    const auto phys = static_cast<uint64_t>(sysconf(_SC_PHYS_PAGES)) * static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
    m_eo.max_tx_bytes = m_owner.get_max_tx_bytes() ? m_owner.get_max_tx_bytes() : std::max(uint64_t{1} << 30, phys / 2);
    m_eo.max_bytes = m_owner.get_max_bytes();
    m_eo.max_prepared = m_owner.get_max_prepared();
#ifndef SOCKETLEY_NO_LUA
    m_lua_fns.set_ffi(m_owner.get_lua_ffi());
    m_eo.routines = &m_lua_fns;
    db::set_type_routines(&m_lua_fns);
#endif
    m_eo.searches = &m_search;
    m_eo.temp_dir = m_eo.dir + "/tmp";
    std::error_code ec;
    std::filesystem::create_directories(m_eo.temp_dir, ec);
    if (!ec)
        std::filesystem::create_directories(m_eo.dir + "/db", ec);
    if (ec)
    {
        why = "the database directory " + m_eo.dir + " could not be made: " + ec.message();
        return false;
    }
    m_eo.archived = !m_owner.get_archive().empty();
    if (!m_owner.get_nodes().empty())
    {
        if (m_eo.archived)
            return why = "--nodes and --archive do not go together yet: a node's log is its Raft group's", false;
        if (!m_eo.sync_each_commit)
            return why = "--nodes answers a commit once most nodes have it on their disks; --fsync " +
                         std::string(m_owner.get_fsync()) + " does not go with it", false;
        cluster::nodes_config nodes;
        if (!cluster::load_nodes(std::string(m_owner.get_nodes()), nodes, why))
            return why = "--nodes " + why, false;
        m_nodes = std::make_unique<sql_nodes>(*this, m_loop, nodes, m_shard);
        if (!m_nodes->start(why))
            return why = "--nodes: " + why, false;
        // A bulk load's pages are no entry of the log: its rows go into it, as --archive has them.
        m_eo.archived = true;
        m_nodes->on_call = [this](uint32_t from, uint64_t request, std::string_view payload) {
            node_call(from, request, payload);
        };
        m_nodes->on_leadership = [this](uint64_t key, bool leader) {
            if (!leader || m_stopped)
                return;
            // The new leader writes what a database's leader owes it: its own row types, no sessions' leftovers.
            db::db_engine* e = key == 0 ? m_global.get() : nullptr;
            if (!e)
                for (auto& [name, d] : m_dbs)
                    if (const auto v = global_view(); v && v->database(name) && v->database(name)->id == key)
                        e = d.get();
            if (!e || e->mirror())
                return;
            e->when_ready([this, e, key] {
                db::drop_leftover_temp_schemas(*e);
                if (key)
                    db::own_row_types(*e, key);
            });
        };
    }
    if (const std::string path(m_owner.get_notify_targets()); !path.empty())
    {
        std::vector<socketley::notify_target> targets;
        if (!socketley::load_notify_targets(path, targets, why))
            return why = "--notify-targets: " + why, false;
        for (const auto& t : targets)
            m_notify_names.push_back(t.name);
        m_notify = std::make_unique<socketley::notifier>(m_loop, m_fio, this, "sql " + std::string(m_owner.get_name()));
        m_notify->set_targets(std::move(targets));
        m_notify->set_runtimes(m_owner.get_runtime_manager(), std::string(m_owner.get_name()));
        if (!m_notify->open(m_eo.dir, ".notify", m_owner.get_shard_index(), [](std::string_view) { return true; }, why))
            return why = "--notify-targets: " + why, false;
    }
    if (m_eo.archived && !m_nodes)
    {
        m_archive = std::make_unique<db::archive>(m_loop, m_fio, m_hash, std::string(m_owner.get_name()));
        if (!m_archive->configure(m_owner.get_archive(), std::string(m_owner.get_archive_credentials()), why))
            return why = "--archive: " + why, false;
    }
    if (!start_shards(why))
        return false;
    arm_tick();
    // Shard 0 alone keeps socketley_global; the others ask it for its rows and open the databases they own.
    if (m_shard > 0)
    {
        ask_rows();
        return true;
    }
    std::error_code rq;
    if (std::filesystem::exists(m_eo.dir + "/restore.request", rq))
        return start_restore(why);
    db::engine_options go = m_eo;
    go.dir = m_eo.dir + "/global";
    go.cache_bytes = 4u << 20;
    go.max_bytes = 0;
    if (m_nodes && !(go.replicated = m_nodes->open_group(0, "socketley_global", go.dir, why)))
        return why = "socketley_global's log: " + why, false;
    m_global = std::make_unique<db::db_engine>();
    if (!open_engine(*m_global, go, why))
        return false;
    if (m_nodes)
    {
        m_nodes->attach(0, &m_global->store());
        // The leader's changes to the databases are followed here: new ones opened, dropped ones closed.
        m_global->on_followed = [this] { databases_ready(); };
    }
    m_global->when_ready([this] { databases_ready(); });
    return true;
}

bool sql_run::start_restore(std::string& why)
{
    std::string text;
    if (!socketley::read_file(m_eo.dir + "/restore.request", text, {}, &why))
        return why = m_eo.dir + "/restore.request: " + why, false;
    std::string url;
    uint64_t at = 0;
    for (size_t i = 0; i < text.size();)
    {
        const size_t nl = std::min(text.find('\n', i), text.size());
        const std::string_view line = std::string_view(text).substr(i, nl - i);
        i = nl + 1;
        if (line.starts_with("url "))
            url = std::string(line.substr(4));
        else if (line.starts_with("at "))
            std::from_chars(line.data() + 3, line.data() + line.size(), at);
    }
    if (url.empty())
        return why = m_eo.dir + "/restore.request names no archive", false;
    // What an earlier try left goes first: the restore begins from an empty directory each time.
    std::error_code ec;
    std::filesystem::remove_all(m_eo.dir + "/global", ec);
    for (const auto& f : std::filesystem::directory_iterator(m_eo.dir + "/db", ec))
    {
        std::error_code rc;
        std::filesystem::remove_all(f.path(), rc);
    }
    m_restore = std::make_unique<db::restore>(m_loop, m_fio, m_hash, std::string(m_owner.get_name()));
    m_restore->start(url, std::string(m_owner.get_archive_credentials()), at, m_eo.dir, [this](bool ok, std::string w) {
        if (m_stopped)
            return;
        if (!ok)
            return restore_failed(std::move(w));
        m_restored = true;
        open_global();
    });
    return true;
}

void sql_run::restore_failed(std::string why)
{
    // As a Postgres whose recovery fails stops: the runtime failed and its port closed, so no client waits on it.
    m_restore_error = std::move(why);
    LOG_ERROR(("sql " + std::string(m_owner.get_name()) + ": the restore failed: " + m_restore_error).c_str());
    m_front.stop();
    m_owner.mark_failed();
}

void sql_run::open_global()
{
    db::engine_options go = m_eo;
    go.dir = m_eo.dir + "/global";
    go.cache_bytes = 4u << 20;
    go.max_bytes = 0;
    m_global = std::make_unique<db::db_engine>();
    std::string why;
    if (!open_engine(*m_global, go, why))
    {
        m_global.reset();
        return restore_failed("the restored databases did not open: " + why);
    }
    m_global->when_ready([this] { databases_ready(); });
}

void sql_run::arm_later()
{
    if (m_later_armed || m_stopped)
        return;
    m_later_req = io_request{};
    m_later_req.owner = this;
    m_later_req.type = op_nop;
    m_later_armed = m_loop.submit_nop(&m_later_req);
}

bool sql_run::open_engine(db::db_engine& e, const db::engine_options& o, std::string& why)
{
    std::vector<db::account_role> accounts;
    m_users.each([&](const std::string& name, bool admin) { accounts.push_back({name, admin}); });
    e.set_accounts(std::move(accounts));
    e.set_waker([this] { arm_later(); });
    // The engine holds the token its timers check, and lets go of it when it closes.
    auto token = std::make_shared<bool>(true);
    e.hold(token);
    e.set_timer([this, alive = std::weak_ptr<bool>(token)](uint64_t ms, std::function<void()> f) {
        after(ms, [alive, f = std::move(f)] {
            if (alive.lock())
                f();
        });
    });
    if (!e.open(o, &m_fio, why))
        return false;
    // Temporary schemas a killed run left go first, before any client's session asks for its own; on a node of a
    // cluster its leader does that when it begins to lead.
    if (!e.mirror() && !o.replicated)
        e.when_ready([&e] { db::drop_leftover_temp_schemas(e); });
    return true;
}

void sql_run::after(uint64_t ms, std::function<void()> f)
{
    auto t = std::make_unique<timer>();
    t->req.owner = this;
    t->req.type = op_timeout;
    t->ts.tv_sec = static_cast<long long>(ms / 1000);
    t->ts.tv_nsec = static_cast<long long>((ms % 1000) * 1000000);
    t->f = std::move(f);
    io_request* key = &t->req;
    if (m_loop.submit_timeout(&t->ts, key))
        m_timers.emplace(key, std::move(t));
    else
        t->f();
}

std::shared_ptr<db::db_engine> sql_run::open_database(const db::database_desc& d, std::string& why)
{
    db::engine_options o = m_eo;
    o.dir = m_eo.dir + "/db/" + std::to_string(d.id);
    o.shard = m_shard;
    // The other shards read its pages in shared frames, twice --cache's so a frame they may still read waits.
    if (sharded())
        o.shared_frames = static_cast<uint32_t>(std::min<uint64_t>(2 * (o.cache_bytes / db::page_size) + 65536,
                                                                   UINT32_MAX - 1));
    if (m_nodes)
    {
        if (!(o.replicated = m_nodes->open_group(group_key(d), d.name, o.dir, why)))
            return nullptr;
    }
    auto dropped = std::make_shared<bool>(false);
    std::shared_ptr<db::db_engine> e(new db::db_engine, [g = m_retired, dir = o.dir, dropped](db::db_engine* p) {
        g->push_back(retired_db{std::unique_ptr<db::db_engine>(p), dir, dropped});
    });
    if (!open_engine(*e, o, why))
    {
        e->close();
        if (m_nodes)
            m_nodes->close_group(group_key(d));
        return nullptr;
    }
    if (m_nodes)
        m_nodes->attach(group_key(d), &e->store());
    if (!e->mirror() && !m_nodes)
        e->when_ready([p = e.get(), id = d.id] { db::own_row_types(*p, id); });
    // What its objects hold of each role goes to socketley_global, where a DROP ROLE in another database reads it.
    if (!e->mirror())
        e->on_catalog = [this, alive = m_alive, id = d.id] {
            if (*alive)
                count_refs(id);
        };
    m_dbs[d.name] = e;
    m_dropped[d.name] = dropped;
    return e;
}

void sql_run::count_refs(uint32_t id, std::function<void()> done)
{
    refs_write& st = m_refs_writes[id];
    if (done)
        st.waiters.push_back(std::move(done));
    if (st.busy)
    {
        st.again = true;
        return;
    }
    const auto finish = [this, id] {
        auto w = std::move(m_refs_writes[id].waiters);
        m_refs_writes.erase(id);
        for (auto& f : w)
            f();
    };
    const auto g = global_view();
    const db::database_desc* d = nullptr;
    if (g)
        for (const db::database_desc& x : g->databases())
            if (x.id == id)
                d = &x;
    const auto it = d && !m_stopped ? m_dbs.find(d->name) : m_dbs.end();
    // On a node of a cluster the database's leader writes them.
    const auto v = it != m_dbs.end() && !(m_nodes && !m_nodes->leads(group_key(*d))) ? it->second->catalog_now() : nullptr;
    if (!v)
        return finish();
    const db::catalog_view::role_refs refs = db::role_refs_in(*v);
    const db::catalog_view::role_refs* had = g->refs_of(id);
    if (had ? *had == refs : refs.empty())
        return finish();
    std::vector<db::catalog_change> ch;
    db::catalog::put_refs(id, refs, ch);
    st.busy = true;
    // A write refused (a node not leading the catalog) is tried again at the database's next catalog change.
    write_global(std::move(ch), [this, alive = m_alive, id, finish](db::db_error) {
        if (!*alive)
            return;
        refs_write& w = m_refs_writes[id];
        w.busy = false;
        if (std::exchange(w.again, false))
            return count_refs(id);
        finish();
    });
}

void sql_run::refs_changed(const std::string& database, std::function<void()> done)
{
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(database) : nullptr;
    if (!d)
        return done();
    count_refs(d->id, std::move(done));
}

void sql_run::free_closed()
{
    // Moved out first: a session's end can close another link, which adds to them.
    auto gone = std::move(m_closed);
    m_closed.clear();
    for (const auto& l : gone)
    {
        l->s.reset();
        l->my.reset();
    }
}

void sql_run::free_retired()
{
    auto gone = std::move(*m_retired);
    m_retired->clear();
    for (retired_db& r : gone)
    {
        r.e.reset();
        std::error_code ec;
        if (*r.dropped)
            std::filesystem::remove_all(r.dir, ec);
        else if (m_installs.count(r.dir))
            finish_install(r.dir);
    }
}

bool sql_run::installing(std::string_view name) const
{
    for (const auto& [dir, c] : m_installs)
        if (c.name == name)
            return true;
    return false;
}

void sql_run::install_copy(uint64_t key, const std::string& dir, std::string control, uint64_t cookie)
{
    const auto v = global_view();
    const db::database_desc* d = nullptr;
    if (v)
        for (const db::database_desc& x : v->databases())
            if (x.id == key)
                d = &x;
    // Dropped meanwhile: nothing to install.
    if (!d || m_stopped)
        return m_stopped ? void() : m_nodes->copy_installed(key, cookie, false);
    const std::string name = d->name;
    m_installs[dir] = copy_install{name, key, cookie, std::move(control)};
    // Readers on the other shards' mirrors go too: the pages they map are the engine's that goes.
    unmirror_peers(name, true, [this, name, key, dir](size_t) {
        if (m_stopped || !m_installs.count(dir))
            return;
        bool asker = false;
        for (client_link* c : sessions_on(name, 0, asker))
            if (c->s || c->my)
                c->terminate(refusal("57P01", "terminating connection: this node takes its leader's copy of "
                                                 "database \"" + name + "\", being too far behind its log"));
        m_nodes->attach(key, nullptr);
        m_dropped.erase(name);
        // The last session that lets go of the engine retires it; with none, that is now.
        if (m_dbs.erase(name) == 0)
            after(0, [this, dir] {
                if (m_installs.count(dir))
                    finish_install(dir);
            });
    });
}

void sql_run::finish_install(const std::string& dir)
{
    const auto it = m_installs.find(dir);
    if (it->second.writing)
        return;
    if (m_stopped)
        return void(m_installs.erase(it));
    const auto done = [this, alive = m_alive, dir](bool ok, const std::string& why) {
        const auto at = *alive ? m_installs.find(dir) : m_installs.end();
        if (!*alive || at == m_installs.end())
            return;
        const copy_install c = std::move(at->second);
        m_installs.erase(at);
        if (m_stopped)
            return;
        if (!ok)
            LOG_ERROR(("sql " + std::string(m_owner.get_name()) + ": database " + c.name +
                       "'s copy of its leader's checkpoint could not be put in place: " + why).c_str());
        m_nodes->copy_installed(c.key, c.cookie, ok);
        // Opened again either way: on its old files a failed copy is asked for again.
        open_owned();
    };
    std::string why;
    db::control ctl;
    bool ok = db::decode_control(it->second.control, ctl, why);
    if (ok && ::rename((dir + "/copy.data").c_str(), (dir + "/data").c_str()) != 0)
        ok = false, why = std::string("data: ") + std::strerror(errno);
    // The control file's syncs on the ring, as a checkpoint's are: the loop serves on while the journal commits them.
    if (ok && socketley::replace_file_on_ring(m_fio, dir + "/control", db::encode_control(ctl), nullptr,
                                              [done, dir](int r) {
                                                  done(r == 0, r == 0 ? std::string()
                                                                      : dir + "/control: " + std::strerror(-r));
                                              }))
        return void(it->second.writing = true);
    if (ok)
        ok = db::write_control(dir + "/control", ctl, why);
    done(ok, why);
}

void sql_run::databases_ready()
{
    if (m_stopped)
        return;
    const auto v = m_global->catalog_now();
    if (v->databases().empty())
    {
        // The first start: Postgres' three databases, template0 and template1 as rows alone.
        std::vector<db::catalog_change> ch;
        db::database_desc t1;
        t1.id = 1;
        t1.name = "template1";
        t1.owner = "postgres";
        t1.is_template = true;
        db::database_desc t0 = t1;
        t0.id = 4;
        t0.name = "template0";
        t0.allow_connections = false;
        db::database_desc pg = t1;
        pg.id = 5;
        pg.name = "postgres";
        pg.is_template = false;
        for (const auto* d : {&t1, &t0, &pg})
            db::catalog::put_database(*d, ch);
        m_global->write_catalog(std::move(ch), [this](db::db_error e) {
            // On a node of a cluster the leader writes them, the others get them by its log: asked again until here.
            if (!e.sqlstate.empty() && m_nodes)
                return after(300, [this] { databases_ready(); });
            if (!e.sqlstate.empty())
            {
                LOG_ERROR(("sql " + std::string(m_owner.get_name()) + ": the databases could not be written: " +
                           e.message).c_str());
                return;
            }
            databases_ready();
        });
        return;
    }
    std::set<std::string> keep;
    for (const db::database_desc& d : v->databases())
        // template1 and template0 are rows alone: a database made from them starts empty.
        if (!db::row_only(d))
            keep.insert(std::to_string(d.id));
    if (m_restored)
    {
        // A database the restored catalog names whose files the archive did not hold would open empty: refused.
        std::error_code ec;
        for (const db::database_desc& d : v->databases())
            if (!db::row_only(d) && !std::filesystem::exists(m_eo.dir + "/db/" + std::to_string(d.id) + "/control", ec))
                return restore_failed("database " + d.name +
                                      " has no base backup in the archive at or before the time asked for");
        m_restored = false;
        if (::unlink((m_eo.dir + "/restore.request").c_str()) != 0) {}
        LOG_INFO(("sql " + std::string(m_owner.get_name()) + ": restored from the archive").c_str());
    }
    // A directory no row names is a database whose DROP or CREATE a stop cut short; shard 0 knows every row.
    std::error_code ec;
    for (const auto& f : std::filesystem::directory_iterator(m_eo.dir + "/db", ec))
        if (!keep.count(f.path().filename().string()))
        {
            std::error_code rc;
            std::filesystem::remove_all(f.path(), rc);
        }
    open_owned();
    send_rows([] {});
}

void sql_run::close_gone(const db::catalog_view& v)
{
    std::vector<std::string> gone;
    for (const auto& [name, e] : m_dbs)
        if (!v.database(name))
            gone.push_back(name);
    for (const std::string& name : gone)
    {
        bool asker = false;
        for (client_link* c : sessions_on(name, 0, asker))
            if (c->s || c->my)
                c->terminate(refusal("57P01", "terminating connection due to administrator command"));
        const auto e = m_dbs.find(name);
        // Its group first, so no committed entry reaches the store it is letting go of.
        const std::string id = std::filesystem::path(e->second->options().dir).filename().string();
        m_nodes->close_group(std::strtoull(id.c_str(), nullptr, 10));
        // Its files go once the last session lets go of its engine.
        if (const auto it = m_dropped.find(name); it != m_dropped.end())
        {
            *it->second = true;
            m_dropped.erase(it);
        }
        m_dbs.erase(e);
    }
}

void sql_run::open_owned()
{
    const auto v = global_view();
    if (!v || m_stopped)
        return;
    if (m_nodes)
        close_gone(*v);
    for (const db::database_desc& d : v->databases())
    {
        if (db::row_only(d) || owner_of(d) != m_shard)
            continue;
        std::string why;
        if (!m_dbs.count(d.name) && !installing(d.name) && !open_database(d, why))
            LOG_ERROR(("sql " + std::string(m_owner.get_name()) + ": database " + d.name + " did not open: " + why)
                          .c_str());
    }
    if (!m_accepting)
    {
        m_accepting = true;
        m_front.start_accepting();
        for (auto& [ticket, payload] : std::exchange(m_early_calls, {}))
            serve_deferred(ticket, {}, payload);
        for (auto& [fd, backlog] : std::exchange(m_early_handed, {}))
            take_handed(fd, std::move(backlog));
    }
}

std::shared_ptr<db::db_engine> sql_run::engine_of(std::string_view name, bool superuser, pg::sql_error& out)
{
    if (!m_restore_error.empty())
    {
        out = refusal("57P03", "the database system is not accepting connections: the restore failed: " + m_restore_error);
        return nullptr;
    }
    if (!m_accepting || m_stopped)
    {
        out = refusal("57P03", "the database system is starting up");
        return nullptr;
    }
    // A participant database is reached by its database's sessions alone, never by a client's name.
    if (!name.empty() && name.front() == '\x1f')
    {
        out = refusal("3D000", "database \"" + std::string(name) + "\" does not exist");
        return nullptr;
    }
    const auto g = global_view();
    if (const auto it = m_dbs.find(name); it != m_dbs.end())
    {
        const db::database_desc* d = g ? g->database(name) : nullptr;
        // The map holds one reference, each session one more.
        if (d && !superuser && d->connection_limit >= 0 && it->second.use_count() - 1 >= d->connection_limit)
        {
            out = refusal("53300", "too many connections for database \"" + std::string(name) + "\"");
            return nullptr;
        }
        if (d && !d->allow_connections)
        {
            out = refusal("55000", "database \"" + std::string(name) + "\" is not currently accepting connections");
            return nullptr;
        }
        return it->second;
    }
    if (const auto it = m_mirrors.find(name); it != m_mirrors.end() && it->second->ready())
    {
        const db::database_desc* d = g ? g->database(name) : nullptr;
        if (d && !d->allow_connections)
        {
            out = refusal("55000", "database \"" + std::string(name) + "\" is not currently accepting connections");
            return nullptr;
        }
        return it->second;
    }
    const db::database_desc* d = g ? g->database(name) : nullptr;
    if (d && installing(name))
        out = refusal("57P03", "database \"" + std::string(name) + "\" is being brought up to its leader's checkpoint "
                                   "on this node; try again in a moment");
    else if (d && !db::row_only(*d) && owner_of(*d) != m_shard)
        out = refusal("57P03", "database \"" + std::string(name) + "\" is served by shard " +
                                   std::to_string(owner_of(*d)) + ", which could not take this connection");
    else if (d && !m_making.count(name))
        out = refusal("55000", "database \"" + std::string(name) + "\" is not currently accepting connections");
    else
        out = refusal("3D000", "database \"" + std::string(name) + "\" does not exist");
    return nullptr;
}

std::shared_ptr<const db::catalog_view> sql_run::global_view() const
{
    return m_global ? m_global->catalog_now() : m_rows;
}

std::vector<client_link*> sql_run::sessions_on(std::string_view name, uint32_t pid, bool& asker) const
{
    std::vector<client_link*> out;
    // A session of another shard asks through it and is still there to be answered; one moved away keeps its number.
    asker = (pid >> 24) != m_shard || m_peer_askers.count(pid);
    for (const auto& [num, c] : m_clients)
    {
        if (c->dead)
            continue;
        if (c->number == pid)
            asker = true;
        else if (c->exec && c->database == name)
            out.push_back(c.get());
    }
    return out;
}

db::db_error sql_run::in_use(std::string message, size_t n)
{
    db::db_error e{"55006", std::move(message)};
    e.detail = n == 1 ? "There is 1 other session using the database."
                      : "There are " + std::to_string(n) + " other sessions using the database.";
    return e;
}

void sql_run::create_database(db::database_desc d, const std::string& from, uint32_t pid,
                              std::function<void(db::db_error)> done)
{
    // A participant's name (plan P3) is no name a client gives.
    if (!d.part_of && !d.name.empty() && d.name.front() == '\x1f')
        return done({"42602", "invalid database name \"" + d.name + "\""});
    if (m_shard > 0)
        return ask_shard(0, encode_create(d, from, pid), std::move(done));
    const auto v = global_view();
    if (!v || m_making.count(d.name) || v->database(d.name))
        return done({"42P04", "database \"" + d.name + "\" already exists"});
    d.id = m_global->cat().new_oid();
    // Its owner is the shard of its template, which copies it, or the one with the fewest databases, a hash of the
    // name among those that tie.
    const db::database_desc* src = from.empty() ? nullptr : v->database(from);
    if (!from.empty() && !src)
        return done({"3D000", "template database \"" + from + "\" does not exist"});
    // A copy of the template's files would be made on this node alone, outside the log the other nodes follow.
    if (src && m_nodes && !db::row_only(*src))
        return done({"0A000", "CREATE DATABASE with TEMPLATE " + from + " is not supported on a node of a cluster "
                              "(--nodes): a database starts there from template0 or template1"});
    std::vector<uint32_t> owned(m_nshards, 0);
    for (const db::database_desc& o : v->databases())
        if (!db::row_only(o))
            ++owned[owner_of(o)];
    const uint32_t least = *std::min_element(owned.begin(), owned.end());
    std::vector<uint32_t> tied;
    for (uint32_t i = 0; i < m_nshards; ++i)
        if (owned[i] == least)
            tied.push_back(i);
    // A participant's shard is its slot.
    if (!d.part_of)
        d.shard = src ? owner_of(*src) : tied[std::hash<std::string>{}(d.name) % tied.size()];
    m_making.insert(d.name);
    if (from.empty())
        return finish_create(std::move(d), false, std::move(done));
    if (owner_of(d) == m_shard)
        return copy_attempt(std::move(d), from, pid, 0, true, std::move(done));
    // The template's shard copies its files; the row is written here after.
    ask_shard(owner_of(d), encode_copy(d, from, pid), [this, d, done = std::move(done)](db::db_error e) mutable {
        if (!e.sqlstate.empty())
        {
            m_making.erase(d.name);
            return done(e);
        }
        finish_create(std::move(d), true, std::move(done));
    });
}

void sql_run::copy_attempt(db::database_desc d, const std::string& from, uint32_t pid, int tries, bool finish,
                           std::function<void(db::db_error)> done)
{
    if (m_stopped)
        return;
    const auto it = m_dbs.find(from);
    if (it == m_dbs.end())
    {
        m_making.erase(d.name);
        return done({"3D000", "template database \"" + from + "\" does not exist"});
    }
    bool asker = false;
    const auto others = sessions_on(from, pid, asker);
    db::disk_store* st = it->second->ready() ? &it->second->store() : nullptr;
    if (!others.empty() || !st || st->checkpointing())
    {
        // Postgres gives the other sessions five seconds to go; a checkpoint under way or a recovery is waited out.
        if (asker && (tries < 50 || others.empty()) && tries < 3000)
        {
            after(others.empty() ? 10 : 100, [this, d, from, pid, tries, finish, done]() mutable {
                copy_attempt(std::move(d), from, pid, tries + 1, finish, std::move(done));
            });
            return;
        }
        m_making.erase(d.name);
        if (!asker)
            return;
        if (!others.empty())
            return done(in_use("source database \"" + from + "\" is being accessed by other users", others.size()));
        return done({"55000", "source database \"" + from + "\" is not ready to be copied"});
    }
    // A checkpoint makes the files whole; nobody else uses the database, so they stay so while they are copied.  After
    // the one running, if any: a paced one or the first after its open would otherwise refuse the copy.
    const std::string src = it->second->options().dir;
    st->checkpoint_after([this, keep = it->second, src, d, finish, done = std::move(done)](bool ok) mutable {
        const std::string dst = m_eo.dir + "/db/" + std::to_string(d.id);
        std::error_code ec;
        if (ok)
            std::filesystem::copy(src, dst, std::filesystem::copy_options::recursive, ec);
        if (!ok || ec)
        {
            std::filesystem::remove_all(dst, ec);
            m_making.erase(d.name);
            return done({"58030", "could not copy database \"" + d.name + "\" from its template" +
                                      (ok ? ": " + ec.message() : std::string())});
        }
        if (!finish)
            return done({});
        finish_create(std::move(d), true, std::move(done));
    });
}

void sql_run::finish_create(db::database_desc d, bool made, std::function<void(db::db_error)> done)
{
    std::vector<db::catalog_change> ch;
    db::catalog::put_database(d, ch);
    commit_global(std::move(ch), [this, d, made, done = std::move(done)](db::db_error e) {
        m_making.erase(d.name);
        if (!e.sqlstate.empty())
        {
            std::error_code ec;
            if (made)
                std::filesystem::remove_all(m_eo.dir + "/db/" + std::to_string(d.id), ec);
            return done(e);
        }
        if (!m_stopped && owner_of(d) == m_shard && !m_dbs.count(d.name))
            return done({"58000", "database \"" + d.name + "\" could not be made"});
        done({});
    });
}

std::vector<db::backend_activity> sql_run::backends() const
{
    using namespace std::chrono;
    const int64_t wall = duration_cast<microseconds>(system_clock::now().time_since_epoch()).count() -
                         int64_t{946684800} * 1000000;
    const clock::time_point now = clock::now();
    std::vector<db::backend_activity> out;
    for (const auto& [number, c] : m_clients)
    {
        if (!c->signed_in_ok || !c->exec || !c->s)
            continue;
        db::backend_activity a = c->exec->database().activity();
        a.pid = number;
        a.user = c->user;
        a.database = c->database;
        if (c->peer.ss_family == AF_INET || c->peer.ss_family == AF_INET6)
        {
            a.client_addr = c->addr;
            a.client_port = ntohs(c->peer.ss_family == AF_INET
                                      ? reinterpret_cast<const sockaddr_in&>(c->peer).sin_port
                                      : reinterpret_cast<const sockaddr_in6&>(c->peer).sin6_port);
        }
        a.backend_start = wall - duration_cast<microseconds>(now - c->since).count();
        const char tx = c->exec->tx_status();
        a.state = c->session_busy() ? "active"
                  : tx == 'T'  ? "idle in transaction"
                  : tx == 'E'  ? "idle in transaction (aborted)"
                               : "idle";
        out.push_back(std::move(a));
    }
    return out;
}

std::vector<db::database_activity> sql_run::database_stats() const
{
    std::vector<db::database_activity> out;
    for (const auto& [name, e] : m_dbs)
        out.push_back(db::activity_of(name, *e));
    return out;
}

std::vector<db::system_row> sql_run::lock_rows() const
{
    std::vector<db::system_row> out;
    const auto g = global_view();
    for (const auto& [name, e] : m_dbs)
    {
        std::unordered_map<uint64_t, uint32_t> pid_of;
        for (const auto& [id, c] : m_clients)
            if (c->exec && c->database == name)
                pid_of[c->exec->database().id()] = id;
        const db::database_desc* d = g ? g->database(name) : nullptr;
        db::lock_rows_of(*e, d ? d->id : 16384, pid_of, out);
    }
    return out;
}

int sql_run::signal_backend(uint32_t pid, bool terminate, const std::string& user, bool superuser)
{
    const auto it = m_clients.find(pid);
    if (it == m_clients.end() || !it->second->signed_in_ok || !it->second->exec || !it->second->s)
        return 0;
    if (!superuser && it->second->user != user)
        return -1;
    // After this statement's answer, since the session signalled can be the one asking.
    after(0, [this, pid, terminate] {
        const auto c = m_clients.find(pid);
        if (c == m_clients.end() || (!c->second->s && !c->second->my))
            return;
        if (terminate)
            c->second->terminate(refusal("57P01", "terminating connection due to administrator command"));
        else
            c->second->cancel_statement();
    });
    return 1;
}

void sql_run::write_global(std::vector<db::catalog_change> changes, std::function<void(db::db_error)> done)
{
    if (m_stopped)
        return done({"57P03", "the database system is shutting down"});
    if (m_shard > 0)
        return ask_shard(0, encode_write(changes), std::move(done));
    commit_global(std::move(changes), std::move(done));
}

void sql_run::drop_database(const std::string& name, bool force, uint32_t pid, std::function<void(db::db_error)> done)
{
    const auto v = global_view();
    const db::database_desc* d = v ? v->database(name) : nullptr;
    // The shard that owns it counts its sessions and lets go of its files.
    if (d && !db::row_only(*d) && owner_of(*d) != m_shard)
        return ask_shard(owner_of(*d), encode_drop(name, force, pid), std::move(done));
    drop_attempt(name, force, pid, 0, std::move(done));
}

void sql_run::drop_attempt(const std::string& name, bool force, uint32_t pid, int tries,
                           std::function<void(db::db_error)> done)
{
    if (m_stopped)
        return;
    const auto v = global_view();
    const db::database_desc* d = v ? v->database(name) : nullptr;
    if (!d)
        return done({"3D000", "database \"" + name + "\" does not exist"});
    // Sessions reading it on other shards' mirrors count as Postgres counts every backend on it.
    unmirror_peers(name, force && tries == 0, [this, name, force, pid, tries, done](size_t remote) mutable {
        if (!m_stopped)
            drop_counted(name, force, pid, tries, remote, std::move(done));
    });
}

void sql_run::drop_counted(const std::string& name, bool force, uint32_t pid, int tries, size_t remote,
                           std::function<void(db::db_error)> done)
{
    const auto v = global_view();
    const db::database_desc* d = v ? v->database(name) : nullptr;
    if (!d)
        return done({"3D000", "database \"" + name + "\" does not exist"});
    bool asker = false;
    const auto others = sessions_on(name, pid, asker);
    if (!others.empty() || remote)
    {
        if (force && tries == 0)
            for (client_link* c : others)
                if (c->s || c->my)
                    c->terminate(refusal("57P01", "terminating connection due to administrator command"));
        // Postgres gives them five seconds to go, while the session that asks is still there to be answered.
        if (asker && tries < 50)
        {
            after(100, [this, name, force, pid, tries, done]() mutable {
                drop_attempt(name, force, pid, tries + 1, std::move(done));
            });
            return;
        }
        return done(in_use("database \"" + name + "\" is being accessed by other users", others.size() + remote));
    }
    std::vector<db::catalog_change> ch;
    db::catalog::drop_database(d->id, ch);
    write_global(std::move(ch), [this, name, id = d->id, done = std::move(done)](db::db_error e) {
        if (!e.sqlstate.empty())
            return done(e);
        // Its files go once the last session lets go of its engine; one never opened goes now.
        if (const auto it = m_dropped.find(name); it != m_dropped.end())
        {
            *it->second = true;
            m_dropped.erase(it);
            m_dbs.erase(name);
        }
        else
        {
            std::error_code ec;
            std::filesystem::remove_all(m_eo.dir + "/db/" + std::to_string(id), ec);
        }
        // Its participants on the other shards (plan P3) go with it.
        if (const auto g = global_view())
            for (const db::database_desc& p : g->databases())
                if (p.part_of == id)
                    drop_database(p.name, true, 0, [](db::db_error) {});
        done({});
    });
}

bool sql_run::listen_unix(uint16_t port, std::string& why)
{
    std::string path(m_owner.get_listen_path());
    // A directory takes Postgres' own name in it, which is where its clients look (psql -h <dir>); with shards,
    // shard 0 binds that name and shard i the name#i, so libpq finds one shard and every shard is reachable.
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
    {
        path += "/.s.PGSQL." + std::to_string(port);
        if (m_owner.get_shard_index() > 0)
            path += "#" + std::to_string(m_owner.get_shard_index());
    }
    else if (m_owner.get_shards() > 1)
        path = socketley::unix_sock::shard_listen_path(path, m_owner.get_shard_index(), m_owner.get_shards());
    if (!m_front.listen_unix(path, why))
        return false;
    // Readable and writable by every local user, as Postgres' socket is: each connection signs in all the same.
    if (::chmod(path.c_str(), 0666) < 0) {}
    m_unix_path = path;
    return true;
}

void sql_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    // Copied first: a session ended here can close at once and leave m_clients.
    std::vector<std::shared_ptr<client_link>> all;
    all.reserve(m_clients.size());
    for (auto& [num, c] : m_clients)
        all.push_back(c);
    for (auto& c : all)
        if ((c->s || c->my) && !c->dead)
            c->terminate(refusal("57P01", "terminating connection due to administrator command"));
    m_front.stop();
    if (m_notify)
        m_notify->stop();
    if (m_nodes)
        m_nodes->stop();
    if (m_pumps)
        m_pumps->stop();
    if (m_web)
        m_web->stop();
    stop_shards();
    if (m_archive)
        m_archive->stop();
    m_restore.reset();
    m_clients.clear();
    free_closed();
    // A pinned snapshot goes before the store it pins, which the engines' close takes along.
    for (auto& c : all)
        c->carried.reset();
    m_carried.clear();
    m_calls.clear();
    for (const auto& [ticket, payload] : std::exchange(m_early_calls, {}))
        answer_ticket(ticket, R"({"ok":false,"code":"57P03","message":"the database system is shutting down"})");
    for (const auto& [fd, backlog] : std::exchange(m_early_handed, {}))
        ::close(fd);
    // Sessions run here for other shards' ranges and participants hold transactions of the engines the close takes.
    {
        // Declared before the sessions, so a participant's sink outlives the session that writes into it.
        std::vector<std::shared_ptr<void>> sinks;
        // Moved out first: an ending session can reach part_end, which erases from m_part_sessions.
        const auto ranges = std::exchange(m_ranges, {});
        const auto parts = std::exchange(m_part_sessions, {});
        for (const auto& [key, ps] : parts)
        {
            if (ps.pinned && m_nodes)
                m_nodes->pin_lead(ps.pinned, false);
            if (ps.unhook)
                sinks.push_back(ps.unhook());
        }
    }
    // Calls put off to a later turn hold sessions too, and one ending can put off another; their timers find none.
    const auto drop_put_off = [this] {
        for (bool more = true; more;)
        {
            std::vector<std::function<void()>> put_off;
            for (auto& [req, t] : m_timers)
                if (t->f)
                    put_off.push_back(std::exchange(t->f, nullptr));
            more = !put_off.empty();
        }
    };
    drop_put_off();
    // A commit failed by the close puts off its session's answer, which goes before the transactions do.
    each_engine([&](db::db_engine& e) { e.close(drop_put_off); });
    m_dbs.clear();
    m_mirrors.clear();
    free_retired();
    if (!m_unix_path.empty() && ::unlink(m_unix_path.c_str()) < 0) {}
    if (m_tick_armed)
        m_loop.submit_timeout_remove(&m_tick_req);
}

bool sql_run::drained() const
{
    return m_loop.owner_drained(this) && (!m_nodes || m_nodes->drained());
}

void sql_run::on_loop_turn()
{
    free_closed();
    each_engine([](db::db_engine& e) { e.run_later(); });
    if (!m_retired->empty())
        free_retired();
    m_front.on_loop_turn();
    if (m_pumps)
        m_pumps->on_loop_turn();
    if (m_web)
        m_web->on_loop_turn();
    std::vector<std::weak_ptr<client_link>> now;
    now.swap(m_resume);
    for (auto& w : now)
        if (auto c = w.lock(); c && !c->dead && c->waiting)
            m_front.resume(c);
}

std::shared_ptr<client_link> sql_run::shared_of(client_link& c)
{
    const auto it = m_clients.find(c.number);
    return it != m_clients.end() && it->second.get() == &c ? it->second : nullptr;
}

void sql_run::flush_later(client_link& c)
{
    // Written once the completions of this turn are handled, so the answers of a turn go out in one write.
    if (c.dead || c.flush_queued)
        return;
    auto sp = shared_of(c);
    if (!sp)
        return;
    c.flush_queued = true;
    m_loop.after_batch([this, w = std::weak_ptr<client_link>(sp)] {
        if (auto x = w.lock())
        {
            x->flush_queued = false;
            if (!x->dead && !x->holds_output())
            {
                x->urgent = false;
                m_front.flush(x);
            }
        }
    });
}

void sql_run::end_client(client_link& c)
{
    if (c.dead || c.ending)
        return;
    // conn_server closes a connection neither kept alive nor kept open once its answers are sent.
    c.ending = true;
    c.keep_alive = false;
    c.waiting = false;
    if (auto sp = shared_of(c))
        m_front.flush(sp);
}

void sql_run::close_client(client_link& c)
{
    if (auto sp = shared_of(c); sp && !c.dead)
        m_front.close_conn(sp);
}

// ── conn_server's word on the clients ───────────────────────────────────────

std::shared_ptr<http::server_conn> sql_run::front_hooks::make_conn()
{
    return std::make_shared<client_link>(run);
}

void sql_run::front_hooks::accepted(const std::shared_ptr<http::server_conn>& c)
{
    auto l = std::static_pointer_cast<client_link>(c);
    // One another shard handed over is its client's, as that shard took it: its address and its TLS.
    handed_meta* const m = run.m_incoming;
    if (m)
    {
        l->peer = m->peer;
        l->relayed_tls = m->tls;
        l->relayed_user = m->user;
        l->binding = m->binding;
        l->relayed_alpn = m->alpn;
        // One handed for the balance still goes where its database is; one handed so has arrived.
        l->hand_to = m->balanced ? -1 : -2;
        m->taken = true;
        ++(m->resumed ? run.m_c.moved_in : m->balanced ? run.m_c.balanced_in : run.m_c.handed_in);
    }
    else
        ++run.m_c.accepted;
    l->local = loopback(l->peer);
    l->net = l->peer.ss_family == AF_INET || l->peer.ss_family == AF_INET6 ? socketley::address_key(l->peer)
                                                                           : std::string();
    l->addr = peer_text(l->peer);
    l->since = clock::now();
    // A moved session keeps the number and key its client holds: a cancel finds it here from its shard's byte.
    if (m && m->resumed && m->number && !run.m_clients.contains(m->number))
    {
        l->number = m->number;
        l->key_secret = m->key;
    }
    else
    {
        // A number no client of this shard has, the shard in its top byte.
        do
            l->number = (run.m_owner.get_shard_index() << 24) | (run.m_next_number++ & 0xffffff);
        while ((l->number & 0xffffff) == 0 || run.m_clients.contains(l->number));
        l->key_secret.resize(secret_bytes);
    }
    if (!(m && m->resumed) && !socketley::random_bytes(l->key_secret.data(), l->key_secret.size()))
        for (size_t i = 0; i < l->key_secret.size(); i += 8)
        {
            const uint64_t r = socketley::random_u64();
            std::memcpy(l->key_secret.data() + i, &r, std::min<size_t>(8, l->key_secret.size() - i));
        }
    run.m_clients[l->number] = l;
    // A moved session is where its database is, not where the hash put it; a balanced one its giver counted here.
    if (run.sharded() && !(m && m->resumed))
    {
        l->placed = true;
        if (!(m && m->balanced))
            run.placed_add(run.m_shard, 1);
    }
    // Turned away by the runtime's limits: told so as Postgres tells a client it cannot take, not by a silent close.
    if (c->refused >= 0)
    {
        if (c->refused == static_cast<int8_t>(socketley::overload::reason::pressure))
        {
            l->shed = refusal("53200", "out of memory");
            l->shed->detail = "The server is short of memory and takes no new connection until it has more.";
        }
        else
            l->shed = refusal("53300", "sorry, too many clients already");
        if (run.m_owner.get_protocol() == sql_instance::protocol::mysql)
        {
            l->my = std::make_unique<my::server_session>(*l);
            l->my->refuse(*l->shed);
        }
        else
            l->s = std::make_unique<pg::server_session>(*l);
        return;
    }
    // on_connect may turn it away before a byte is read; a handed one it saw on the shard that took it.
    if (!m && !run.m_lua.connect(l->addr, l->local, false))
    {
        run.close_client(*l);
        return;
    }
    if (m && m->resumed)
    {
        // The snapshot its block read where it came from, which its block reads on at here.
        l->adopt_at = m->at;
        l->adopt_version = m->version;
        l->adopt_gen = m->gen;
    }
    if (!m && run.balance(l))
        return;
    if (run.m_owner.get_protocol() == sql_instance::protocol::mysql)
        return run.start_mysql(l, m && m->resumed ? &m->startup : nullptr);
    l->s = std::make_unique<pg::server_session>(*l);
    if (m && m->resumed)
    {
        // Signed in as on the shard it came from; its state is replayed unanswered before its client is heard.
        l->resumed = true;
        l->muted = true;
        l->silent_left = m->silent;
        l->s->resume(m->startup, m->method);
    }
}

void sql_run::front_hooks::serve(const std::shared_ptr<http::server_conn>& c)
{
    auto* l = static_cast<client_link*>(c.get());
    if (l->relaying)
        return run.relay(*l);
    if (l->moving)
    {
        // Asked for inside a statement that ended on a later turn: the move begins here, once.
        if (!std::exchange(l->move_begun, true))
            run.move(std::static_pointer_cast<client_link>(c));
        return;
    }
    if (l->my)
    {
        if (l->dead || l->ending)
            return;
        if (l->mirror_pending && l->my->signed_in())
        {
            l->mirror_pending = false;
            l->on_mirror = true;
            l->my->keep_commands();
            ++run.m_c.mirror_sessions;
        }
        const size_t n = l->my->feed(c->in.view());
        if (l->dead)
            return;
        c->in.consume(std::min(n, c->in.size()));
        if (l->moving && !std::exchange(l->move_begun, true))
            return run.move(std::static_pointer_cast<client_link>(c));
        if (l->tls_asked)
        {
            l->tls_asked = false;
            if (!run.m_front.start_tls(c, *run.m_tls, {}, !run.m_owner.get_ca_path().empty()))
                run.close_client(*l);
            return;
        }
        if (l->my->busy() && !l->ending)
            l->waiting = true;
        return;
    }
    if (!l->s || l->dead || l->ending)
        return;
    if (l->muted)
    {
        if (l->silent_left)
        {
            const size_t used = l->s->feed(c->in.view().substr(0, std::min(l->silent_left, c->in.size())));
            if (l->dead)
                return;
            c->in.consume(std::min(used, c->in.size()));
            l->silent_left -= std::min(used, l->silent_left);
        }
        if (l->silent_left || !l->s->signed_in() || l->s->busy())
        {
            if (l->s->busy())
                l->waiting = true;
            return;
        }
        l->muted = false;
    }
    if (l->mirror_pending && l->s->signed_in())
    {
        l->mirror_pending = false;
        l->on_mirror = true;
        l->s->keep_pipeline();
        ++run.m_c.mirror_sessions;
    }
    const size_t used = l->s->feed(c->in.view());
    if (l->dead)
        return;
    c->in.consume(std::min(used, c->in.size()));
    if (l->moving && !std::exchange(l->move_begun, true))
        return run.move(std::static_pointer_cast<client_link>(c));
    if (l->hand_to >= 0)
    {
        // A mirror asked for here is a moment away: a reader that went to the owner now would stay there for good.
        if (!l->mirror_waited && run.mirror_coming(l->hand_db))
        {
            l->mirror_waited = true;
            run.wait_mirror(l->hand_db, std::static_pointer_cast<client_link>(c));
            return;
        }
        if (run.hand(std::static_pointer_cast<client_link>(c)))
            return;
        // In the first moment of a start the owner's mailbox may not be open yet: tried again, for a second at most.
        if (++l->hand_tries < 50)
            return run.hand_later(std::static_pointer_cast<client_link>(c));
        // The owner could not take it: a session here answers, which refuses the database with 57P03.
        l->hand_to = -2;
        l->s = std::make_unique<pg::server_session>(*l);
        return serve(c);
    }
    if (l->tls_asked)
    {
        l->tls_asked = false;
        // With --ca a certificate is asked for and checked, but a client without one may still sign in by password.
        if (!run.m_front.start_tls(c, *run.m_tls, l->tls_plain, !run.m_owner.get_ca_path().empty()))
            run.close_client(*l);
        return;
    }
    // A statement that answers on a later turn holds the client's next messages where they are.
    if (l->s->busy() && !l->ending)
        l->waiting = true;
}

bool sql_run::front_hooks::keeps_open(const http::server_conn& c) const
{
    return !static_cast<const client_link&>(c).ending;
}

bool sql_run::front_hooks::closes_idle(const http::server_conn& c) const
{
    // --idle-timeout ends a client with no statement running; a relayed one's shard decides that.
    const auto& l = static_cast<const client_link&>(c);
    return !l.relaying && !l.session_busy();
}

bool sql_run::front_hooks::exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const
{
    const auto& l = static_cast<const client_link&>(c);
    if (l.relaying)
        return false;
    half_closed = c.read_eof;
    answer_owed = l.session_busy();
    return true;
}

void sql_run::front_hooks::closing(const std::shared_ptr<http::server_conn>& c)
{
    auto* l = static_cast<client_link*>(c.get());
    // The session goes first, so its executor's running statement is cancelled while the link still stands.
    l->cancel_statement();
    l->exec = nullptr;
    l->carried.reset();
    if (l->s || l->my)
        run.m_closed.push_back(std::static_pointer_cast<client_link>(c));
    run.m_clients.erase(l->number);
    if (std::exchange(l->placed, false))
        run.placed_add(run.m_shard, -1);
    if (auto p = l->pump.lock(); p && run.m_pumps)
        run.m_pumps->close_conn(p);
}

// ── verbs ───────────────────────────────────────────────────────────────────

bool sql_run::is_verb(std::string_view v)
{
    return v == "sessions" || v == "kill-session" || v == "top" || v == "slow" || v == "databases" || v == "checkpoint" ||
           v == "locks" || v == "backup" || v == "backups" || v == "nodes";
}

std::string sql_run::verb_header(std::string_view v)
{
    if (v == "sessions")
        return "id\tuser\tdatabase\tapplication\tstate\taddress\ttls\tage_s\n";
    if (v == "top")
        return "fingerprint\tcalls\ttotal_ms\tmean_us\tp99_us\tmax_us\trows\terrors\tstatement\n";
    if (v == "slow")
        return "at\ttook_ms\trows\tuser\tdatabase\tapplication\tclient\tfingerprint\tstatement\n";
    if (v == "databases")
        return "database\tshard\tsessions\tfile_bytes\tcached_bytes\tdirty_bytes\twal_bytes\tcommits\tcheckpoints\tstate\n";
    if (v == "locks")
        return "database\tsession\tkind\trelation\tmode\tstate\n";
    if (v == "backups")
        return "database\tkey\tbase\tstate\tarchived_to\tdurable\terror\n";
    if (v == "nodes")
        return "database\tterm\trole\tleader\tcommit\tapplied\n";
    return {};
}

std::string sql_run::verb(const std::vector<std::string>& words)
{
    const std::string& v = words.front();
    const std::string arg = words.size() > 1 ? words[1] : std::string();
    const auto now = clock::now();
    std::string o;
    if (v == "sessions")
    {
        for (const auto& [id, c] : m_clients)
        {
            const char* st = !c->signed_in_ok ? "login" : c->session_busy() ? "active" : "idle";
            std::string app;
            if (c->exec)
                app = c->exec->who().application;
            o += std::to_string(id) + "\t" + c->user + "\t" + c->database + "\t" + app + "\t" + st + "\t" +
                 c->addr + "\t" + (c->is_tls() ? "tls" : "-") + "\t" +
                 std::to_string(std::chrono::duration_cast<std::chrono::seconds>(now - c->since).count()) + "\n";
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
                 e.client + "\t" + fp + "\t" + e.text + "\n";
        }
        return o;
    }
    if (v == "databases")
    {
        // The databases this shard owns; each shard lists its own under one header.
        for (const auto& [name, e] : m_dbs)
        {
            if (!e->store_if() || e->mirror())
                continue;
            const db::disk_store& st = *e->store_if();
            size_t sessions = 0;
            for (const auto& [id, c] : m_clients)
                sessions += c->database == name;
            const std::string state = !st.broken().empty()      ? "broken: " + st.broken()
                                      : !st.read_only().empty() ? "read-only: " + st.read_only()
                                                                : "ok";
            o += name + "\t" + std::to_string(m_shard) + "\t" + std::to_string(sessions) + "\t" +
                 std::to_string(uint64_t(st.pool().file_pages()) * db::page_size) + "\t" +
                 std::to_string(uint64_t(st.pool().resident()) * db::page_size) + "\t" +
                 std::to_string(uint64_t(st.pool().dirty_count()) * db::page_size) + "\t" +
                 std::to_string(st.wal_end()) + "\t" + std::to_string(st.commits()) + "\t" +
                 std::to_string(st.checkpoints()) + "\t" + state + "\n";
        }
        return o;
    }
    if (v == "locks")
    {
        // Every lock held or waited for, as pg_locks lists them, its session as `sessions` numbers it.
        static constexpr const char* row_modes[] = {"ForKeyShare", "ForShare", "ForNoKeyUpdate", "ForUpdate"};
        static constexpr const char* table_modes[] = {"AccessShare", "RowShare", "RowExclusive", "ShareUpdateExclusive",
                                                      "Share", "ShareRowExclusive", "Exclusive", "AccessExclusive"};
        static constexpr const char* advisory_modes[] = {"Share", "Exclusive"};
        for (const auto& [name, e] : m_dbs)
        {
            const db::lock_manager* lm = e->locks_if();
            if (!lm || e->mirror())
                continue;
            std::unordered_map<uint64_t, uint32_t> client_of;
            for (const auto& [id, c] : m_clients)
                if (c->exec && c->database == name)
                    client_of[c->exec->database().id()] = id;
            const auto cat = e->catalog_now();
            for (const db::lock_manager::held_lock& l : lm->list())
            {
                const auto who = client_of.find(l.owner);
                std::string rel = "-";
                if (l.kind != db::lock_kind::advisory)
                {
                    const db::relation_desc* r = cat ? cat->by_tree(l.tree) : nullptr;
                    rel = r ? r->name : "tree " + std::to_string(l.tree);
                }
                const char* mode = l.kind == db::lock_kind::row     ? (l.mode < 4 ? row_modes[l.mode] : "?")
                                   : l.kind == db::lock_kind::table ? (l.mode < 8 ? table_modes[l.mode] : "?")
                                                                    : (l.mode < 2 ? advisory_modes[l.mode] : "?");
                o += name + "\t" + (who == client_of.end() ? "-" : std::to_string(who->second)) + "\t" +
                     (l.kind == db::lock_kind::row ? "row" : l.kind == db::lock_kind::table ? "table" : "advisory") +
                     "\t" + rel + "\t" + mode + "Lock\t" + (l.granted ? "granted" : "waiting") + "\n";
            }
        }
        return o;
    }
    if (v == "checkpoint")
    {
        // checkpoint [database]: started on each database this shard owns (a name is the owner's to find), and
        // CHECKPOINT over `query` waits for it.
        for (auto& [name, e] : m_dbs)
            if ((arg.empty() || name == arg) && e->store_if() && !e->mirror())
                e->store().checkpoint_after([](bool) {});
        return {};
    }
    if (v == "nodes")
        return m_nodes ? m_nodes->describe() : std::string("error: sql: this runtime is no node of a cluster (--nodes)\n");
    if (v == "backup" || v == "backups")
    {
        // backup [database]: a base of each database this shard writes (global on shard 0) begun on its next tick.
        if (v == "backup" && !m_archive)
            return "error: sql: a backup needs --archive, the bucket it goes to\n";
        if (v == "backups" && m_restore)
            o += "-\trestore\t-\t" + (m_restore_error.empty() ? m_restore->step() : "failed: " + m_restore_error) + "\t0\t0\t-\n";
        if (!m_archive)
            return o;
        const auto one = [&](const std::string& name, db::db_engine& e) {
            if (!e.store_if() || e.mirror())
                return;
            const std::string key = archive_key(e);
            if (v == "backup")
                m_archive->ask_base(key);
            else
                o += name + "\t" + m_archive->row(key, e.store());
        };
        if (m_global && (arg.empty() || arg == "global"))
            one("-", *m_global);
        for (auto& [name, e] : m_dbs)
            if (arg.empty() || name == arg)
                one(name, *e);
        return o;
    }
    if (v == "kill-session")
    {
        char* end = nullptr;
        const unsigned long id = std::strtoul(arg.c_str(), &end, 10);
        if (arg.empty() || *end || id > UINT32_MAX)
            return "error: kill-session takes a session's id as `sessions` lists it\n";
        const auto it = m_clients.find(static_cast<uint32_t>(id));
        if (it == m_clients.end())
            return {};
        ++m_c.kills;
        if (it->second->s || it->second->my)
            it->second->terminate(refusal("57P01", "terminating connection due to administrator command"));
        else
            close_client(*it->second);
        return {};
    }
    return "error: no such verb\n";
}

// ── the archive ─────────────────────────────────────────────────────────────

std::string sql_run::archive_key(const db::db_engine& e) const
{
    const std::string& d = e.options().dir;
    return d.size() > m_eo.dir.size() + 1 && d.starts_with(m_eo.dir) ? d.substr(m_eo.dir.size() + 1) : d;
}

void sql_run::archive_tick()
{
    if (!m_archive)
        return;
    std::set<std::string> live;
    const auto one = [&](db::db_engine& e) {
        if (!e.ready() || !e.store_if() || e.mirror())
            return;
        const std::string key = archive_key(e);
        live.insert(key);
        m_archive->tick(key, e.store());
    };
    if (m_global)
        one(*m_global);
    for (auto& [name, e] : m_dbs)
        one(*e);
    m_archive->keep_only(live);
}

// ── the tick: files, idle clients, deadlines ────────────────────────────────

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
    else if (m_rules.just_read())
        m_rules_error.clear();
    refresh_users();
    refresh_keys(nullptr);
}

void sql_run::refresh_users()
{
    // `sql passwd` on a running runtime: the accounts are read again, and a refused file keeps the ones before.
    if (m_owner.get_users_path().empty() ||
        socketley::file_stamp::of(std::string(m_owner.get_users_path())) == m_users_stamp)
        return;
    std::string why;
    if (!load_users(why))
    {
        LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": --users kept as they were: " + why).c_str());
        return;
    }
    std::vector<db::account_role> accounts;
    m_users.each([&](const std::string& name, bool admin) { accounts.push_back({name, admin}); });
    each_engine([&](db::db_engine& e) { e.set_accounts(accounts); });
}

void sql_run::tick()
{
    for (auto& [name, e] : m_dbs)
        e->set_max_bytes(m_owner.get_max_bytes());
    if (m_nodes)
    {
        m_nodes->tick();
        // Told again now and then, so a shard that missed it while it started has it.
        if (const uint32_t l = m_nodes->global_leader(); m_shard == 0 && (l != m_told_leader || ++m_told_ticks >= 20))
        {
            m_told_leader = l;
            m_told_ticks = 0;
            send_node_leader(l);
        }
    }
    each_engine([](db::db_engine& e) { e.tick(); });
    part_resolve_tick();
    part_sweep_tick(socketley::wall::now_ms());
    archive_tick();
    // --web: every database this shard owns keeps its changes from its open on, for /_changes.
    const int64_t now_ms = wall::now_ms();
    for (auto& [name, e] : m_dbs)
    {
        if (m_web && e->ready())
            e->changes().enable(name);
        e->changes().tick(now_ms / 1000);
    }
    if (m_web)
        m_web->tick(now_ms);
    send_warm();
    const auto now = clock::now();
    if (now >= m_next_refresh)
    {
        m_next_refresh = now + std::chrono::seconds(1);
        refresh_files();
        // Tables changed past autovacuum's rule are analyzed again, once a second at most.
        for (auto& [name, e] : m_dbs)
            db::run_due_analyses(*e);
        if (const uint32_t idle = m_owner.get_idle_timeout())
            m_front.sweep(wall::now_sec_coarse(), idle);
    }
    // A statement past its deadline is cancelled, once: the session's cancel() ends it with 57014.
    const uint64_t qt_ms = uint64_t(m_owner.get_query_timeout()) * 1000;
    // A session an idp token signed in ends once the account's standing no longer holds it, and follows its groups.
    if (m_idp && now >= m_next_standing)
    {
        m_next_standing = now + std::chrono::seconds(1);
        // A session ended here can close at once and leave m_clients, so the ones to end are ended after the walk.
        std::vector<std::pair<std::shared_ptr<client_link>, pg::sql_error>> ending;
        for (auto& [num, c] : m_clients)
        {
            if (c->dead || !c->idp || !c->s || !c->exec)
                continue;
            bool admin = false, admin_now = false;
            std::vector<std::string> groups;
            const bool holds = c->idp_sub.empty() ? m_idp->groups_of(c->user, admin, groups)
                                                  : m_idp->holds(c->idp_sub, c->idp_ms, c->idp_sid, admin);
            // An admin no more is a superuser no more: the session it opened as one ends.
            if (!holds || (c->idp_admin && !admin))
            {
                pg::sql_error why;
                why.sqlstate = "28000";
                why.message = "the idp no longer holds the sign-in of \"" + c->user + "\"";
                ending.emplace_back(c, std::move(why));
                continue;
            }
            if (!c->idp_sub.empty() && !m_idp->groups_of(c->user, admin_now, groups))
                continue;
            if (groups != c->idp_groups)
            {
                c->idp_groups = groups;
                c->exec->database().set_groups(std::move(groups));
            }
        }
        for (auto& [c, why] : ending)
            if ((c->s || c->my) && !c->dead)
                c->terminate(why);
    }
    for (auto& [num, c] : m_clients)
    {
        if (c->dead || !c->exec || !c->exec->running())
            continue;
        const uint64_t limit = c->exec->timeout_ms() ? c->exec->timeout_ms() : qt_ms;
        if (limit && now - c->exec->running_since() > std::chrono::milliseconds(limit))
        {
            ++m_c.query_timeouts;
            c->exec->time_out();
        }
    }
}

// ── completions ─────────────────────────────────────────────────────────────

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
    if (const auto t = m_timers.find(req); t != m_timers.end())
    {
        auto f = std::move(t->second->f);
        m_timers.erase(t);
        if (!m_stopped && f)
            f();
        return;
    }
    if (req == &m_later_req)
    {
        m_later_armed = false;
        if (!m_stopped)
        {
            for (core_call* c : std::exchange(m_call_steps, {}))
                if (m_calls.contains(c))
                    next_call_step(*c);
            bool more = !m_call_steps.empty();
            each_engine([&more](db::db_engine& e) {
                e.run_later();
                more = more || e.has_later();
            });
            // What ran asked for more: another turn soon.
            if (more)
                arm_later();
        }
        return;
    }
    if (m_notify && m_notify->owns(req))
    {
        m_notify->on_timer();
        return;
    }
    if (m_fio.owns(req))
    {
        m_fio.on_cqe(cqe);
        return;
    }
    if (m_pumps && m_pumps->on_cqe(req, cqe))
        return;
    if (m_web && m_web->on_cqe(req, cqe))
        return;
    m_front.on_cqe(req, cqe);
}

// ── figures ─────────────────────────────────────────────────────────────────

std::string sql_run::stats() const
{
    const auto line = [](std::string& o, const char* k, uint64_t v) {
        o.append(k).append(":").append(std::to_string(v)).append("\n");
    };
    std::string o = m_owner.get_protocol() == sql_instance::protocol::mysql ? "protocol:mysql\n" : "protocol:postgres\n";
    uint64_t active = 0;
    for (const auto& [num, c] : m_clients)
        active += c->session_busy();
    line(o, "clients", m_clients.size());
    line(o, "clients_active", active);
    line(o, "accepted", m_c.accepted);
    line(o, "signed_in", m_c.signed_in);
    line(o, "auth_failures", m_c.auth_failures);
    line(o, "transactions", m_c.transactions);
    line(o, "queries", m_c.queries);
    line(o, "query_timeouts", m_c.query_timeouts);
    line(o, "cdc_calls", m_c.cdc_calls);
    line(o, "feed_streams", m_web ? m_web->streams() : 0);
    uint64_t resets = 0, kept = 0;
    for (const auto& [name, e] : m_dbs)
    {
        resets += e->changes().resets();
        kept += e->changes().kept_bytes();
    }
    line(o, "feed_resets", resets);
    line(o, "feed_kept_bytes", kept);
    size_t gn = 0, gd = 0, gr = 0;
    for (const auto& [name, e] : m_dbs)
    {
        gn += e->vectors().nodes();
        gd += e->vectors().dead();
        gr += e->vectors().rebuilds();
    }
    line(o, "graph_nodes", gn);
    line(o, "graph_dead", gd);
    line(o, "graph_rebuilds", gr);
    line(o, "cancels", m_c.cancels);
    line(o, "kills", m_c.kills);
    line(o, "slow", m_c.slow);
    line(o, "violations", m_c.violations);
    line(o, "rule_refusals", m_c.rule_refusals);
    line(o, "calls", m_c.calls);
    if (sharded())
    {
        line(o, "handed_out", m_c.handed_out);
        line(o, "handed_in", m_c.handed_in);
        line(o, "balanced_out", m_c.balanced_out);
        line(o, "balanced_in", m_c.balanced_in);
        line(o, "placed", static_cast<uint64_t>(placed_at(m_shard)));
        line(o, "handed_tls", m_c.handed_tls);
        line(o, "relayed", m_c.relayed);
        line(o, "mirrors", m_mirrors.size());
        line(o, "mirror_sessions", m_c.mirror_sessions);
        line(o, "moved_out", m_c.moved_out);
        line(o, "moved_in", m_c.moved_in);
        line(o, "move_refused", m_c.move_refused);
        line(o, "graph_views", m_c.graph_views);
        line(o, "graph_asks", m_c.graph_asks);
        // Reads are served on every shard, so a session's shard no longer says which one owns its database.
        std::string owns = std::to_string(m_shard) + " ";
        for (const auto& [name, e] : m_dbs)
            owns.append(owns.back() == ' ' ? "" : ",").append(name);
        o += "owns:" + owns + "\n";
        // The databases this shard reads on a ready mirror, which another shard's split can send its ranges to.
        std::string reads = std::to_string(m_shard) + " ";
        for (const auto& [name, e] : m_mirrors)
            if (e->ready())
                reads.append(reads.back() == ' ' ? "" : ",").append(name);
        o += "mirrors_ready:" + reads + "\n";
        uint64_t file_reads = 0;
        for (const auto& [name, e] : m_mirrors)
            if (e->store_if() && e->store_if()->reader())
                file_reads += e->store_if()->reader()->file_reads();
        line(o, "mirror_file_reads", file_reads);
    }
    line(o, "rules", m_rules.value().size());
    if (!m_rules_error.empty())
        o += "rules_error:" + m_rules_error + "\n";
    line(o, "statements", m_stmts.size());
    line(o, "lua_calls", m_lua.calls());
    line(o, "lua_cached", m_lua.cached());
    line(o, "lua_errors", m_lua.errors());
    // The database's own state: what the cache holds and what is on its way, so a wait shows what it waits on.
    // Summed over the databases (socketley_global's own engine among them).
    uint64_t cached = 0, dirty = 0, reads = 0, reads_waiting = 0, commits = 0, checkpoints = 0, analyzes = 0,
             hits = 0, plans = 0, plan_text = 0, wal = 0, writes = 0, writes_waiting = 0, parked = 0, lock_waits = 0,
             lock_wait_us = 0, file_pages = 0, free_pages = 0, retained = 0, ended = 0, pins = 0, open_snaps = 0, queued = 0,
             not_durable = 0, apply_waiting = 0, wal_syncing = 0, backlog_peak = 0, spill_runs = 0,
             spill_rows = 0, delta_rows = 0;
    db::disk_store::timing ct{};
    std::string broken, read_only;
    each_engine([&](db::db_engine& e) {
        spill_runs += e.txns().spill_runs();
        spill_rows += e.txns().spill_rows();
        if (const db::lock_manager* lm = e.locks_if())
        {
            lock_waits += lm->waits();
            lock_wait_us += lm->wait_us();
        }
        const db::disk_store* st = e.store_if();
        // A mirror's pages are the owner's, counted there.
        if (!st || st->mirror())
            return;
        const db::disk_store::timing t = st->commit_timing();
        ct.bundles += t.bundles;
        ct.log_to_durable_us += t.log_to_durable_us;
        ct.log_to_answer_us += t.log_to_answer_us;
        ct.apply_waits += t.apply_waits;
        ct.apply_tries += t.apply_tries;
        ct.syncs += t.syncs;
        ct.sync_us += t.sync_us;
        const db::disk_store::queue q = st->commit_queue();
        queued += q.jobs;
        not_durable += q.not_durable;
        apply_waiting += q.apply_waiting;
        wal_syncing += q.wal_syncing;
        backlog_peak = std::max<uint64_t>(backlog_peak, st->apply_backlog_peak());
        delta_rows += st->delta_rows_read();
        cached += st->pool().resident();
        retained += st->retained_bytes();
        ended += e.txns().snapshots_ended();
        pins += st->snapshot_pins();
        open_snaps += e.txns().snapshots_open();
        dirty += st->pool().dirty_count();
        reads += st->pool().reads();
        reads_waiting += st->pool().loading();
        commits += st->commits();
        checkpoints += st->checkpoints();
        analyzes += e.auto_analyses();
        hits += e.plan_cache_hits();
        plans += e.plan_cache_size();
        plan_text += e.plan_cache_text();
        wal += st->wal_end();
        file_pages += st->pool().file_pages();
        free_pages += st->pool().free_count();
        writes += st->pool().writes_out();
        writes_waiting += st->pool().writes_waiting();
        parked += e.later_count();
        if (broken.empty() && !st->broken().empty())
            broken = st->broken();
        if (read_only.empty() && !st->read_only().empty())
            read_only = st->read_only();
    });
    {
        line(o, "databases", m_dbs.size());
        line(o, "db_pages_cached", cached);
        line(o, "db_pages_dirty", dirty);
        line(o, "db_page_reads", reads);
        line(o, "db_page_reads_waiting", reads_waiting);
        line(o, "db_commits", commits);
        line(o, "db_syncs", m_fio.syncs());
        line(o, "db_bundles", ct.bundles);
        line(o, "db_log_to_durable_us", ct.log_to_durable_us);
        line(o, "db_log_to_answer_us", ct.log_to_answer_us);
        line(o, "db_apply_waits", ct.apply_waits);
        line(o, "db_apply_tries", ct.apply_tries);
        line(o, "db_apply_backlog_peak", backlog_peak);
        line(o, "db_spill_runs", spill_runs);
        line(o, "db_spill_rows", spill_rows);
        line(o, "db_delta_rows_read", delta_rows);
        line(o, "db_wal_syncs", ct.syncs);
        line(o, "db_wal_sync_us", ct.sync_us);
        line(o, "db_lock_waits", lock_waits);
        line(o, "db_lock_wait_us", lock_wait_us);
        line(o, "db_checkpoints", checkpoints);
        line(o, "db_versions_retained_bytes", retained);
        line(o, "db_snapshots_ended", ended);
        line(o, "db_snapshot_pins", pins);
        line(o, "db_snapshots_open", open_snaps);
        line(o, "db_auto_analyzes", analyzes);
        line(o, "db_plan_cache_hits", hits);
        line(o, "db_plan_cache_entries", plans);
        line(o, "db_point_statements", db::point_statements_run());
        line(o, "db_ranges_run_elsewhere", db::ranges_run_elsewhere());
        line(o, "db_ranges_run_for_others", db::ranges_run_for_others());
        line(o, "db_splits", db::splits_run());
        line(o, "db_ranges_refused", db::ranges_refused());
        if (!db::ranges_refused_why().empty())
            o.append("db_ranges_refused_last:").append(db::ranges_refused_why()).append("\n");
        line(o, "db_plan_cache_text_bytes", plan_text);
        line(o, "db_wal_bytes", wal);
        line(o, "db_file_pages", file_pages);
        line(o, "db_free_pages", free_pages);
        line(o, "db_io_in_flight", m_fio.inflight());
        line(o, "db_commits_queued", queued);
        line(o, "db_commits_not_durable", not_durable);
        line(o, "db_apply_waiting", apply_waiting);
        line(o, "db_wal_syncing", wal_syncing);
        line(o, "db_page_writes", writes);
        line(o, "db_page_writes_waiting", writes_waiting);
        line(o, "db_parked", parked);
        line(o, "db_parked_armed", m_later_armed);
        line(o, "db_timers", m_timers.size());
        if (!broken.empty())
            o += "db_broken:" + broken + "\n";
        if (!read_only.empty())
            o += "db_read_only:" + read_only + "\n";
    }
    return o;
}

bool sql_run::audits(bool refused) const
{
    const auto a = m_owner.get_audit();
    return m_notify && (a == sql_instance::audit::all || (refused && a == sql_instance::audit::refused));
}

void sql_run::audit(const session_who& w, uint64_t fingerprint, std::string_view statement, std::string_view result,
                    uint64_t rows, uint64_t took_us)
{
    char fp[17];
    std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(fingerprint));
    std::string j = "{\"event\":\"statement\",\"sql\":";
    socketley::json::quote_into(j, m_owner.get_name());
    j += ",\"at_ms\":" + std::to_string(socketley::wall::now_ms_coarse());
    j += ",\"user\":";
    socketley::json::quote_into(j, w.user);
    j += ",\"database\":";
    socketley::json::quote_into(j, w.database);
    j += ",\"application\":";
    socketley::json::quote_into(j, w.application);
    j += ",\"client\":";
    socketley::json::quote_into(j, w.client);
    j += ",\"fingerprint\":\"";
    j += fp;
    j += "\",\"statement\":";
    socketley::json::quote_into(j, statement);
    j += ",\"result\":";
    socketley::json::quote_into(j, result);
    j += ",\"rows\":" + std::to_string(rows) + ",\"took_us\":" + std::to_string(took_us) + '}';
    for (const auto& n : m_notify_names)
        m_notify->add(n, j);
}

}   // namespace socketley::sql
