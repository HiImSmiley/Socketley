#include "sql_studio.h"
#include "../../shared/net/bind_address.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/sha.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <span>
#include <vector>

#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/http/cookie.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/sql/pg_types.h"
#include "../../shared/sql/sql_client.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/deflate.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../storage/storage_ui_kit.h"

namespace socketley::sql
{

namespace js = socketley::json;

namespace
{

#include "sql_studio_page.inc"

int64_t steady_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

int64_t wall_s()
{
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string sha256_of(std::string_view s)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

std::string hex_of(std::string_view s, size_t bytes)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < std::min(bytes, s.size()); ++i)
    {
        out += hex[static_cast<unsigned char>(s[i]) >> 4];
        out += hex[static_cast<unsigned char>(s[i]) & 15];
    }
    return out;
}

struct built_page
{
    std::string html, gz, etag, gz_etag, csp;
};

// The page whole, once: the storage interface's stylesheet and helpers where it marks them, so it looks as theirs does.
const built_page& studio_page()
{
    static const built_page p = [] {
        built_page w;
        w.html = std::string(sql_studio_page);
        for (const auto& [mark, text] :
             {std::pair<std::string_view, std::string>{"/*STYLE*/", std::string(socketley::storage::storage_ui_style())},
              {"/*KIT*/", socketley::storage::storage_ui_kit()}})
            if (const size_t at = w.html.find(mark); at != std::string::npos)
                w.html.replace(at, mark.size(), text);
        w.etag = "\"" + hex_of(sha256_of(w.html), 8) + "\"";
        w.gz = socketley::gzip_of(w.html);
        w.gz_etag = w.etag.substr(0, w.etag.size() - 1) + "-gz\"";
        const size_t from = w.html.find("<script>") + 8, to = w.html.find("</script>", from);
        // Its one script runs by its hash, and it reaches nothing but this origin.
        w.csp = "default-src 'none'; script-src 'sha256-" +
                socketley::base64::encode(sha256_of(std::string_view(w.html).substr(from, to - from))) +
                "'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        return w;
    }();
    return p;
}

std::string error_json(std::string_view code, std::string_view message)
{
    std::string out = "{\"error\":";
    js::quote_into(out, code);
    out += ",\"message\":";
    js::quote_into(out, message);
    out += "}";
    return out;
}

studio::reply json_reply(int status, std::string body)
{
    studio::reply r;
    r.status = status;
    r.body = std::move(body);
    r.extra = "Cache-Control: no-store\r\n";
    return r;
}

bool valid_name(std::string_view s)
{
    return !s.empty() && s.size() <= 63 &&
           std::none_of(s.begin(), s.end(), [](char c) { return c == '\0' || c == '\n' || c == '\r'; });
}

// A sign-in the server refused for the account or its password, as against one it could not take at all.
bool refused_sign_in(std::string_view sqlstate)
{
    return sqlstate == "28P01" || sqlstate == "28000";
}

// The connection is gone or no longer of use: a later call makes another.
bool link_lost(std::string_view sqlstate)
{
    return sqlstate.starts_with("08") || sqlstate.starts_with("28") || sqlstate == "57P01" || sqlstate == "57P02" ||
           sqlstate == "57P03" || sqlstate == "3D000";
}

void error_into(std::string& out, const result& r)
{
    out += "{\"sqlstate\":";
    js::quote_into(out, r.sqlstate);
    out += ",\"message\":";
    js::quote_into(out, r.message);
    if (!r.detail.empty())
    {
        out += ",\"detail\":";
        js::quote_into(out, r.detail);
    }
    if (!r.hint.empty())
    {
        out += ",\"hint\":";
        js::quote_into(out, r.hint);
    }
    if (r.position)
        out += ",\"position\":" + std::to_string(r.position);
    out += "}";
}

}   // namespace

struct studio::link
{
    std::unique_ptr<sql_client> c;
    int64_t used_ms{0};
    uint32_t busy{0};
    bool dead{false};
    uint64_t users_gen{0};   // the --users it signed in under
};

studio::studio(sql_run& run) : m_run(run)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_bar.reports_to(m_run.owner().shield_link());
}

studio::~studio() = default;

bool studio::owns(std::string_view path)
{
    return path == "/" || path == "/index.html" || path.starts_with("/_studio/");
}

void studio::stop()
{
    // A new token first, so the callbacks the closes below make find theirs expired and answer nothing.
    m_alive = std::make_shared<bool>(true);
    for (auto& [k, l] : m_links)
        if (l->c)
            l->c->close();
    m_links.clear();
    for (auto& l : m_retired)
        l->c->close();
    m_retired.clear();
}

void studio::tick(int64_t)
{
    const int64_t now = steady_ms();
    std::erase_if(m_retired, [](const std::unique_ptr<link>& l) {
        if (l->busy)
            return false;
        l->c->close();
        return true;
    });
    for (auto it = m_links.begin(); it != m_links.end();)
    {
        link& l = *it->second;
        if (l.busy == 0 && (l.dead || now - l.used_ms > idle_ms))
        {
            if (l.c)
                l.c->close();
            it = m_links.erase(it);
        }
        else
            ++it;
    }
}

bool studio::https(const request& r)
{
    return socketley::ascii::iequals(r.forwarded_proto, "https");
}

std::string studio::cookie_name(const request& r)
{
    // Behind the entrance's TLS the cookie is bound to the host and its scheme, as the storage interface's is.
    return https(r) ? "__Host-sl_sql" : "sl_sql";
}

void studio::handle(request r, std::function<void(reply)> done)
{
    if (r.method == "GET" && (r.path == "/" || r.path == "/index.html"))
        return page(r, done);
    if (!r.path.starts_with("/_studio/"))
        return done(json_reply(404, error_json("not_found", "no such page")));
    const std::string_view call = std::string_view(r.path).substr(9);
    const bool post = r.method == "POST";
    if (post)
    {
        // Another site's page cannot set this field without asking first, which this origin never allows, and a
        // browser names the page's origin: either refuses a request a page elsewhere made.
        if (r.studio_header != "1")
            return done(json_reply(403, error_json("forbidden", "a call of the studio's own page is asked for")));
        if (!r.origin.empty())
        {
            const size_t at = r.origin.find("://");
            if (at == std::string::npos || r.origin.substr(at + 3) != r.host)
                return done(json_reply(403, error_json("forbidden", "the call came from another origin")));
        }
    }
    if (call == "login" && post)
        return sign_in(r, done);
    if (call == "logout" && post)
        return sign_out(r, done);
    session s;
    if (call == "me" || call == "query" || call == "cancel")
    {
        if (!session_of(r, s))
            return done(json_reply(401, error_json("unauthorized", "not signed in")));
        if (call == "me" && r.method == "GET")
            return me(s, r, done);
        if (call == "query" && post)
            return query(s, r, done);
        if (call == "cancel" && post)
            return cancel(s, r, done);
        return done(json_reply(405, error_json("method_not_allowed", "not with this method")));
    }
    done(json_reply(404, error_json("not_found", "no such call")));
}

void studio::page(const request& r, const std::function<void(reply)>& done)
{
    const built_page& p = studio_page();
    const bool gz = r.accept_encoding.find("gzip") != std::string::npos;
    const std::string& etag = gz ? p.gz_etag : p.etag;
    reply out;
    out.type = "text/html; charset=utf-8";
    out.extra = "ETag: " + etag + "\r\nCache-Control: no-cache\r\nVary: Accept-Encoding\r\nContent-Security-Policy: " + p.csp +
                "\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n";
    if (r.if_none_match == etag)
    {
        out.status = 304;
        return done(std::move(out));
    }
    if (gz)
    {
        out.body = p.gz;
        out.extra += "Content-Encoding: gzip\r\n";
    }
    else
        out.body = p.html;
    done(std::move(out));
}

// ── the session ──────────────────────────────────────────────────────────────────────────────────────────────────

bool studio::key_ready()
{
    if (m_key.size() == noise::key_bytes)
        return true;
    const std::string dir = m_run.owner().data_dir();
    const std::string path = dir + "/studio.key";
    auto read_key = [&]() {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return false;
        std::string k(noise::key_bytes, '\0');
        const ssize_t got = ::read(fd, k.data(), k.size());
        ::close(fd);
        if (got != static_cast<ssize_t>(k.size()))
            return false;
        m_key = std::move(k);
        return true;
    };
    if (read_key())
        return true;
    // Made whole beside it and linked in, so a shard reading it at the same moment sees all of it or none; a shard
    // that linked first wins, and the others read that one.
    std::string k(noise::key_bytes, '\0');
    if (!socketley::random_bytes(k.data(), k.size()))
        return false;
    const std::string tmp = path + "." + socketley::random_hex(8);
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    const bool wrote = ::write(fd, k.data(), k.size()) == static_cast<ssize_t>(k.size()) && ::fsync(fd) == 0;
    ::close(fd);
    const bool linked = wrote && ::link(tmp.c_str(), path.c_str()) == 0;
    ::unlink(tmp.c_str());
    if (linked)
    {
        m_key = std::move(k);
        return true;
    }
    return read_key();
}

std::string studio::seal(const session& s)
{
    if (!key_ready())
        return {};
    uint8_t nonce[24];
    if (!socketley::random_bytes(nonce, sizeof nonce))
        return {};
    const std::string plain = "1\n" + std::to_string(s.expires) + "\n" + s.user + "\n" + s.password;
    const std::string ad = "socketley-sql-studio\n" + std::string(m_run.owner().get_name());
    std::string sealed;
    if (!noise::xaead_seal(reinterpret_cast<const uint8_t*>(m_key.data()), nonce, ad, plain, sealed))
        return {};
    return socketley::base64url::encode(std::string(reinterpret_cast<const char*>(nonce), sizeof nonce) + sealed);
}

bool studio::open_token(std::string_view token, session& out)
{
    std::string raw, plain;
    if (token.size() > 4096 || !socketley::base64url::decode(token, raw) || raw.size() <= 24 || !key_ready())
        return false;
    const std::string ad = "socketley-sql-studio\n" + std::string(m_run.owner().get_name());
    if (!noise::xaead_open(reinterpret_cast<const uint8_t*>(m_key.data()), reinterpret_cast<const uint8_t*>(raw.data()), ad,
                           std::string_view(raw).substr(24), plain))
        return false;
    // "1\n<expires>\n<user>\n<password>", the password last since it may hold anything.
    std::string_view rest = plain;
    auto field = [&](std::string_view& f) {
        const size_t nl = rest.find('\n');
        if (nl == std::string_view::npos)
            return false;
        f = rest.substr(0, nl);
        rest.remove_prefix(nl + 1);
        return true;
    };
    std::string_view version, expires, user;
    if (!field(version) || version != "1" || !field(expires) || !field(user))
        return false;
    out.expires = 0;
    for (char c : expires)
    {
        if (c < '0' || c > '9')
            return false;
        out.expires = out.expires * 10 + (c - '0');
    }
    out.user.assign(user);
    out.password.assign(rest);
    out.token.assign(token);
    return out.expires > wall_s();
}

std::string studio::revoked_path(std::string_view token) const
{
    return m_run.owner().data_dir() + "/studio-revoked/" + hex_of(sha256_of(token), 16);
}

bool studio::session_of(const request& r, session& out)
{
    return socketley::http::for_each_cookie(r.cookie, cookie_name(r), [&](std::string_view v) {
        return open_token(v, out) && ::access(revoked_path(v).c_str(), F_OK) != 0;
    });
}

// ── connections ──────────────────────────────────────────────────────────────────────────────────────────────────

std::string studio::client_of(const request& r)
{
    // The browser's address as text: behind the entrance (this machine) the hop it names last, else the peer's. Only
    // the characters of an address go on, since it is a startup parameter and a forwarded field is the client's to write.
    char buf[INET6_ADDRSTRLEN] = {};
    if (r.peer.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(r.peer).sin_addr, buf, sizeof buf);
    else if (r.peer.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(r.peer).sin6_addr, buf, sizeof buf);
    const std::string peer(buf);
    const bool here = peer.empty() || peer == "127.0.0.1" || peer == "::1" || peer == "::ffff:127.0.0.1";
    std::string out;
    for (char ch : here ? std::string(::http_last_forwarded_hop(r.forwarded_for)) : peer)
        if (out.size() < 45 && (std::isxdigit(static_cast<unsigned char>(ch)) || ch == '.' || ch == ':'))
            out += ch;
    return out.empty() ? std::string("local") : out;
}

std::unique_ptr<sql_client> studio::dial(const std::string& user, const std::string& password, const std::string& db,
                                         const std::string& client)
{
    target t;
    t.startup.emplace_back(std::string(studio_hop_param), client);
    t.p = proto::postgres;
    t.user = user;
    t.password = password;
    t.db = db;
    t.application_name = "socketley studio";
    sql_instance& o = m_run.owner();
    t.port = o.get_port() ? o.get_port() : 5432;
    if (!m_run.m_unix_path.empty())
        t.host_or_path = m_run.m_unix_path;
    else
    {
        // The runtime's own port on this machine: its loopback unless --bind names one address alone.
        const std::string bind(o.get_bind_address());
        t.host_or_path = socketley::net::bind_every(bind) ? std::string("127.0.0.1") : bind;
        t.tls = o.get_tls() ? tls_mode::prefer : tls_mode::off;
    }
    return std::make_unique<sql_client>(m_run.loop(), std::move(t));
}

studio::link& studio::link_for(const session& s, const std::string& db, const std::string& client)
{
    const std::string key = hex_of(sha256_of(s.token), 16) + "/" + db;
    const uint64_t gen = m_run.users_generation();
    auto& slot = m_links[key];
    // A link signed in under an older --users, or ended, is made anew; one a call still waits on is let go after it.
    if (slot && (slot->dead || slot->users_gen != gen))
    {
        if (slot->busy)
            m_retired.push_back(std::move(slot));
        else
            slot->c->close();
        slot.reset();
    }
    if (!slot)
    {
        slot = std::make_unique<link>();
        slot->c = dial(s.user, s.password, db, client);
        slot->users_gen = gen;
    }
    slot->used_ms = steady_ms();
    return *slot;
}

// ── calls ────────────────────────────────────────────────────────────────────────────────────────────────────────

namespace
{

constexpr std::string_view me_sql =
    "SELECT current_user, coalesce((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false), "
    "current_setting('server_version'), current_database()";

struct me_answer
{
    std::string user, super, version, db;
    bool got{false};
};

std::string me_json(const me_answer& a)
{
    std::string out = "{\"user\":";
    js::quote_into(out, a.user);
    out += ",\"super\":";
    out += a.super == "t" ? "true" : "false";
    out += ",\"version\":";
    js::quote_into(out, a.version);
    out += ",\"db\":";
    js::quote_into(out, a.db);
    out += "}";
    return out;
}

void take_me(me_answer& a, const row_view& r)
{
    if (r.count < 4)
        return;
    a.user.assign(r.values[0]);
    a.super.assign(r.values[1]);
    a.version.assign(r.values[2]);
    a.db.assign(r.values[3]);
    a.got = true;
}

}   // namespace

void studio::sign_in(const request& r, const std::function<void(reply)>& done)
{
    const std::string who = socketley::http::key_bar::client(r.peer, r.forwarded_for);
    if (const int64_t left = m_bar.barred_for(who))
    {
        auto out = json_reply(429, error_json("too_many_attempts", "too many failed sign-ins from here; try again later"));
        out.extra += "Retry-After: " + std::to_string(left) + "\r\n";
        return done(std::move(out));
    }
    js::jvalue v;
    if (!js::json_reader(r.body).document(v))
        return done(json_reply(400, error_json("bad_request", "the body is no JSON object")));
    session s;
    s.user = std::string(js::string_of(v, "user"));
    s.password = std::string(js::string_of(v, "password"));
    std::string db(js::string_of(v, "db"));
    if (db.empty())
        db = "postgres";
    if (!valid_name(s.user) || !valid_name(db) || s.password.size() > 1024)
        return done(json_reply(400, error_json("bad_request", "a user name and its password are asked for")));
    s.expires = wall_s() + session_s;
    auto c = std::shared_ptr<sql_client>(dial(s.user, s.password, db, client_of(r)));
    auto answer = std::make_shared<me_answer>();
    std::weak_ptr<bool> alive = m_alive;
    const bool secure = https(r);
    const std::string name = cookie_name(r);
    c->query(
        me_sql, {}, {}, [answer](const row_view& row) { take_me(*answer, row); },
        [this, alive, c, answer, s, db, who, secure, name, done](const result& res) mutable {
            if (alive.expired())
                return;
            // The client goes with this callback, the one thing holding it; the connection outlives it while the
            // ring still owes it (sql_client::lifetime).
            if (!res.ok || !answer->got)
            {
                if (refused_sign_in(res.sqlstate))
                {
                    m_bar.missed(who);
                    LOG_WARN(("sql " + std::string(m_run.owner().get_name()) + ": studio sign-in of " + s.user +
                              (who.empty() ? std::string() : " from " + who) + " refused")
                                 .c_str());
                    return done(json_reply(401, error_json("refused", "the user name or the password is wrong")));
                }
                return done(json_reply(502, error_json(res.sqlstate.empty() ? "unavailable" : res.sqlstate, res.message)));
            }
            s.token = seal(s);
            if (s.token.empty())
                return done(json_reply(500, error_json("no_key", "the studio's key could not be read or made")));
            LOG_INFO(("sql " + std::string(m_run.owner().get_name()) + ": studio sign-in of " + s.user +
                      (who.empty() ? std::string() : " from " + who))
                         .c_str());
            auto out = json_reply(200, me_json(*answer));
            out.extra += "Set-Cookie: " + name + "=" + s.token + "; Path=/; Max-Age=" + std::to_string(session_s) +
                         "; HttpOnly; SameSite=Strict" + (secure ? "; Secure" : "") + "\r\n";
            done(std::move(out));
        },
        15000);
}

void studio::sign_out(const request& r, const std::function<void(reply)>& done)
{
    // Marked revoked, so a copy of the cookie is no session either; a mark outlives the cookie by a day at most.
    socketley::http::for_each_cookie(r.cookie, cookie_name(r), [&](std::string_view v) {
        session s;
        if (!open_token(v, s))
            return false;
        const std::string dir = m_run.owner().data_dir() + "/studio-revoked";
        if (::mkdir(dir.c_str(), 0700) == 0 || errno == EEXIST)
        {
            const int fd = ::open(revoked_path(v).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            if (fd >= 0)
                ::close(fd);
        }
        const std::string prefix = hex_of(sha256_of(v), 16) + "/";
        for (auto it = m_links.lower_bound(prefix); it != m_links.end() && it->first.starts_with(prefix); ++it)
            it->second->dead = true;
        return false;
    });
    // Marks older than a session are of no more use.
    const std::string dir = m_run.owner().data_dir() + "/studio-revoked";
    if (DIR* d = ::opendir(dir.c_str()))
    {
        const auto old = wall_s() - session_s - 3600;
        while (dirent* e = ::readdir(d))
        {
            if (e->d_name[0] == '.')
                continue;
            const std::string p = dir + "/" + e->d_name;
            struct stat st{};
            if (::stat(p.c_str(), &st) == 0 && st.st_mtime < old)
                ::unlink(p.c_str());
        }
        ::closedir(d);
    }
    auto out = json_reply(200, "{}");
    out.extra += "Set-Cookie: " + cookie_name(r) + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" +
                 (https(r) ? "; Secure" : "") + "\r\n";
    done(std::move(out));
}

void studio::me(const session& s, const request& r, const std::function<void(reply)>& done)
{
    link& l = link_for(s, "postgres", client_of(r));
    ++l.busy;
    auto answer = std::make_shared<me_answer>();
    std::weak_ptr<bool> alive = m_alive;
    link* lp = &l;
    l.c->query(
        me_sql, {}, {}, [answer](const row_view& row) { take_me(*answer, row); },
        [alive, lp, answer, done](const result& res) {
            if (alive.expired())
                return;
            --lp->busy;
            if (!res.ok || !answer->got)
            {
                lp->dead = lp->dead || link_lost(res.sqlstate);
                if (refused_sign_in(res.sqlstate))
                    return done(json_reply(401, error_json("unauthorized", "the account's password changed or it is gone")));
                return done(json_reply(502, error_json(res.sqlstate.empty() ? "unavailable" : res.sqlstate, res.message)));
            }
            done(json_reply(200, me_json(*answer)));
        },
        15000);
}

namespace
{

struct result_set
{
    std::string columns;   // a JSON array
    std::string rows;      // the rows as JSON arrays, joined by commas
    size_t count{0};
    std::string tag;
    bool has_columns{false}, has_tag{false}, truncated{false};
};

struct query_run
{
    std::vector<result_set> sets;
    size_t limit{1000};
    size_t bytes{0};
    int64_t began{0};
};

}   // namespace

void studio::query(const session& s, const request& r, const std::function<void(reply)>& done)
{
    js::jvalue v;
    if (!js::json_reader(r.body).document(v))
        return done(json_reply(400, error_json("bad_request", "the body is no JSON object")));
    std::string db(js::string_of(v, "db"));
    if (db.empty())
        db = "postgres";
    const js::jvalue* sql = js::member(v, "sql");
    if (!valid_name(db) || !sql || sql->k != js::jvalue::kind::string || sql->s.empty())
        return done(json_reply(400, error_json("bad_request", "{\"db\", \"sql\"} is asked for")));
    // Parameters make it one statement of the extended protocol, each a string or null.
    std::vector<std::string> texts;
    std::vector<bool> nulls;
    const js::jvalue* ps = js::member(v, "params");
    const bool extended = ps && ps->k == js::jvalue::kind::array;
    if (extended)
        for (const js::jvalue& p : ps->items)
        {
            if (p.k == js::jvalue::kind::null)
            {
                texts.emplace_back();
                nulls.push_back(true);
                continue;
            }
            if (p.k == js::jvalue::kind::boolean)
                texts.emplace_back(p.b ? "true" : "false");
            else if (p.k == js::jvalue::kind::string || p.k == js::jvalue::kind::number)
                texts.push_back(p.s);
            else
                texts.push_back(js::written(p));
            nulls.push_back(false);
        }
    auto run = std::make_shared<query_run>();
    run->limit = static_cast<size_t>(std::clamp<int64_t>(js::int_of(v, "limit", 1000), 1, static_cast<int64_t>(max_rows_cap)));
    run->began = steady_ms();
    const auto timeout = static_cast<uint32_t>(std::clamp<int64_t>(js::int_of(v, "timeout_ms", 60000), 1000, 3600000));

    link& l = link_for(s, db, client_of(r));
    ++l.busy;
    link* lp = &l;
    std::weak_ptr<bool> alive = m_alive;
    std::vector<param> params;
    for (size_t i = 0; i < texts.size(); ++i)
        params.push_back(param{texts[i], nulls[i]});
    // A statement without parameters goes as a simple query, which may hold several; with them, as one statement.
    std::vector<param> none;
    l.c->query(
        sql->s, extended ? std::span<const param>(params) : std::span<const param>(none),
        [run](std::span<const column_desc> cols) {
            result_set rs;
            rs.has_columns = true;
            rs.columns = "[";
            for (size_t i = 0; i < cols.size(); ++i)
            {
                if (i)
                    rs.columns += ",";
                rs.columns += "{\"name\":";
                js::quote_into(rs.columns, cols[i].name);
                rs.columns += ",\"type\":" + std::to_string(cols[i].type_oid) + ",\"tname\":";
                js::quote_into(rs.columns, pg::type_name(cols[i].type_oid));
                rs.columns += "}";
            }
            rs.columns += "]";
            run->sets.push_back(std::move(rs));
        },
        [run](const row_view& row) {
            if (run->sets.empty())
                return;
            result_set& rs = run->sets.back();
            if (rs.count >= run->limit || run->bytes >= max_answer_bytes)
            {
                rs.truncated = true;
                return;
            }
            const size_t before = rs.rows.size();
            rs.rows += rs.count ? ",[" : "[";
            for (size_t i = 0; i < row.count; ++i)
            {
                if (i)
                    rs.rows += ",";
                if (row.nulls[i])
                    rs.rows += "null";
                else
                    js::quote_into(rs.rows, row.values[i]);
            }
            rs.rows += "]";
            ++rs.count;
            run->bytes += rs.rows.size() - before;
        },
        [alive, lp, run, done](const result& res) {
            if (alive.expired())
                return;
            --lp->busy;
            lp->used_ms = steady_ms();
            if (!res.ok && link_lost(res.sqlstate))
                lp->dead = true;
            if (!res.ok && refused_sign_in(res.sqlstate))
                return done(json_reply(401, error_json("unauthorized", "the account's password changed or it is gone")));
            std::string out = "{\"ok\":";
            out += res.ok ? "true" : "false";
            out += ",\"ms\":" + std::to_string(steady_ms() - run->began) + ",\"results\":[";
            for (size_t i = 0; i < run->sets.size(); ++i)
            {
                const result_set& rs = run->sets[i];
                out += i ? ",{" : "{";
                out += "\"columns\":" + (rs.has_columns ? rs.columns : std::string("null"));
                if (rs.has_columns)
                    out += ",\"rows\":[" + rs.rows + "],\"truncated\":" + (rs.truncated ? "true" : "false");
                out += ",\"tag\":";
                if (rs.has_tag)
                    js::quote_into(out, rs.tag);
                else
                    out += "null";
                out += "}";
            }
            out += "],\"error\":";
            if (res.ok)
                out += "null";
            else
                error_into(out, res);
            out += "}";
            done(json_reply(200, std::move(out)));
        },
        timeout,
        [run](std::string_view tag) {
            // A statement's end: its rows' set takes the tag, or one that returned none is a set of its tag alone.
            if (run->sets.empty() || run->sets.back().has_tag || !run->sets.back().has_columns)
                run->sets.emplace_back();
            result_set& rs = run->sets.back();
            rs.tag.assign(tag);
            rs.has_tag = true;
        });
}

void studio::cancel(const session& s, const request& r, const std::function<void(reply)>& done)
{
    js::jvalue v;
    std::string db = "postgres";
    if (js::json_reader(r.body).document(v) && !js::string_of(v, "db").empty())
        db = std::string(js::string_of(v, "db"));
    const std::string key = hex_of(sha256_of(s.token), 16) + "/" + db;
    const auto it = m_links.find(key);
    const bool running = it != m_links.end() && it->second->busy > 0;
    if (running)
        it->second->c->cancel();
    done(json_reply(200, running ? "{\"cancelled\":true}" : "{\"cancelled\":false}"));
}

}   // namespace socketley::sql
