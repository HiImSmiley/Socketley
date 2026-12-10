#include "dashboard.h"
#include "../shared/util/deflate.h"
#include "../shared/http/encoding.h"
#include "../shared/ipc/ipc_framing.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <set>

#include "runtime_schema.h"
#include "ipc_client.h"
#include "../shared/http/request_auth.h"
#include "../runtime/storage/storage_ui_kit.h"
#include "../shared/json/json_doc.h"
#include "../shared/loop/blocking_write.h"
#include "../shared/persist/replaced_file.h"
#include "../shared/util/logging.h"
#include "../shared/util/log_ring.h"
#include "../shared/crypto/cert_keeper.h"
#include "../shared/net/dns_feed.h"
#include "../shared/runtime/runtime_instance.h"
#include "../shared/runtime/runtime_manager.h"
#include "../shared/runtime/runtime_definitions.h"
#include "../runtime/dns/dns_instance.h"
#include "../runtime/dns/dns_zone.h"
#include "../shared/dns/wire.h"
#include "../runtime/mail/mail_instance.h"
#include "../shared/json/json_escape.h"
#include "../shared/http/url.h"
#include "../shared/http/status.h"
#include "../shared/util/base64.h"
#include "../shared/crypto/mac.h"
#include "../shared/util/hex.h"
#include "../shared/util/ascii.h"
#include "../shared/util/random_id.h"
#include "../shared/http/http_framing.h"
#include "../shared/http/cookie.h"
#include "../shared/net/peer_address.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <shared_mutex>
#include <sstream>

namespace dashboard
{

namespace
{

#include "dashboard_page.inc"

constexpr int64_t session_seconds = 12 * 3600;
constexpr std::string_view cookie_name = "skl_dash";
// The name over HTTPS, a cookie of this host alone: a page on another name under the same domain can set a skl_dash of
// its own that a browser sends here first, at a longer path, but no other host can set a __Host- cookie of this one's.
constexpr std::string_view host_cookie_name = "__Host-skl_dash";

// Whether the browser reached the dashboard over HTTPS, which it does only through an entrance that says so; a browser
// cannot write that field, so a client that does gets a Secure cookie only it misuses.
bool browser_https(const request& r)
{
    return socketley::ascii::iequals(r.header("x-forwarded-proto"), "https");
}

std::string lower(std::string_view s)
{
    std::string o(s);
    std::transform(o.begin(), o.end(), o.begin(), [](unsigned char c) { return std::tolower(c); });
    return o;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

// The page with the storage interface's look, which it shares rather than copies.
const std::string& page()
{
    static const std::string p = [] {
        std::string s(dashboard_page);
        const std::string mark = "/*STYLE*/";
        if (const size_t at = s.find(mark); at != std::string::npos)
            s.replace(at, mark.size(), socketley::storage::storage_ui_style());
        const std::string kit = "/*KIT*/";
        if (const size_t at = s.find(kit); at != std::string::npos)
            s.replace(at, kit.size(), socketley::storage::storage_ui_kit());
        return s;
    }();
    return p;
}

// The commands the page may send; anything else is the CLI's alone.
const std::set<std::string_view> verbs = {"create", "edit", "import", "start", "stop", "restart", "remove", "reload",
                                          "reload-lua", "show", "stats", "ls", "ps", "tunnel", "stream", "mesh", "verb",
                                          "cluster-drain", "cluster-undrain", "cluster-scale", "cluster-create", "cluster-edit",
                                          "cluster-remove", "cluster-rebalance", "cluster-plan"};

}   // namespace

std::string_view request::header(std::string_view name) const
{
    const auto it = headers.find(std::string(name));
    return it == headers.end() ? std::string_view{} : std::string_view(it->second);
}

std::string request::client() const
{
    if (peer.empty())
        return "local";
    // Only the entrance on 127.0.0.1 or ::1 names the client, and only by an address, or a guesser picks its own key.
    if (peer != "127.0.0.1" && peer != "::1")
        return peer;
    const std::string hop(http_last_forwarded_hop(header("x-forwarded-for")));
    in_addr v4{};
    in6_addr v6{};
    const bool address = ::inet_pton(AF_INET, hop.c_str(), &v4) == 1 || ::inet_pton(AF_INET6, hop.c_str(), &v6) == 1;
    return address ? hop : peer;
}

parse_state parse_request(std::string_view in, request& out, size_t max_body)
{
    const size_t end = in.find("\r\n\r\n");
    if (end == std::string_view::npos)
        return in.size() > 16384 ? parse_state::bad : parse_state::more;
    // Read afresh each time, since a field already taken would count as sent twice.
    request r;
    r.peer = out.peer;
    const std::string_view head(in.data(), end);
    const size_t line_end = head.find("\r\n");
    const std::string_view line = head.substr(0, line_end);
    const size_t sp1 = line.find(' '), sp2 = line.rfind(' ');
    if (sp1 == std::string_view::npos || sp2 == sp1)
        return parse_state::bad;
    r.method.assign(line.substr(0, sp1));
    std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    if (const size_t q = target.find('?'); q != std::string_view::npos)
    {
        r.query.assign(target.substr(q + 1));
        target = target.substr(0, q);
    }
    r.path.assign(target);
    for (size_t p = line_end == std::string_view::npos ? head.size() : line_end + 2; p < head.size();)
    {
        size_t nl = head.find("\r\n", p);
        if (nl == std::string_view::npos)
            nl = head.size();
        const std::string_view h = head.substr(p, nl - p);
        p = nl + 2;
        // A control byte other than a tab, a bare CR or LF among them, is no field's, and would end a log line early.
        if (std::any_of(h.begin(), h.end(), [](unsigned char c) { return (c < 0x20 && c != '\t') || c == 0x7f; }))
            return parse_state::bad;
        const size_t colon = h.find(':');
        if (colon == std::string_view::npos)
            continue;
        std::string name = lower(h.substr(0, colon));
        // A field sent twice is refused rather than one of them taken.
        if (r.headers.count(name))
            return parse_state::bad;
        r.headers.emplace(std::move(name), std::string(trim(h.substr(colon + 1))));
    }
    if (!r.header("transfer-encoding").empty())
        return parse_state::bad;
    const std::string_view cl = r.header("content-length");
    const size_t want = cl.empty() ? 0 : std::strtoull(std::string(cl).c_str(), nullptr, 10);
    if (want > max_body)
        return parse_state::too_large;
    if (in.size() - (end + 4) < want)
        return parse_state::more;
    r.body.assign(in.substr(end + 4, want));
    out = std::move(r);
    return parse_state::done;
}

void send(int fd, int status, std::string_view type, std::string_view body, std::string_view extra_headers)
{
    const char* reason = socketley::http::status_text(status);
    std::string out = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
    if (!type.empty())
        out += "Content-Type: " + std::string(type) + "\r\n";
    out += "X-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
           "Cache-Control: no-store\r\nConnection: close\r\n";
    out += extra_headers;
    out += "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
    out += body;
    // A peer that reads slowly holds the endpoint's one thread this long at most.
    socketley::write_all_until(fd, out.data(), out.size(), std::chrono::steady_clock::now() + std::chrono::seconds(3));
}

void send_json(int fd, const request& r, std::string_view body)
{
    if (body.size() < 512 || !socketley::http::accepts_coding(r.header("accept-encoding"), "gzip"))
    {
        send(fd, 200, "application/json", body, "Vary: Accept-Encoding\r\n");
        return;
    }
    send(fd, 200, "application/json", socketley::gzip_of(body, socketley::deflater::effort::fast),
         "Vary: Accept-Encoding\r\nContent-Encoding: gzip\r\n");
}

server::server(std::string credentials, std::string idp, runtime_manager& manager)
    : m_credentials(std::move(credentials)), m_manager(manager)
{
    m_idp.configure(idp);
    unsigned char k[32];
    if (RAND_bytes(k, sizeof k) == 1)
        m_key.assign(reinterpret_cast<char*>(k), sizeof k);
    if (!m_credentials.empty())
    {
        m_auth = std::make_unique<request_auth>();
        m_auth->configure("basic:" + m_credentials, "dashboard");
    }
}

server::~server() = default;

std::string server::seal(std::string_view user, std::string_view sid, int64_t expires) const
{
    const std::string msg = std::string(user) + "." + std::string(sid) + "." + std::to_string(expires);
    // No MAC is no seal, or a cookie without one would be checked against one without one.
    const std::string mac = socketley::crypto::hmac_sha256(m_key, msg);
    return mac.empty() ? std::string{} : msg + "." + socketley::hex_encode(mac);
}

std::string server::session_of(const request& r) const
{
    if (!configured())
        return {};
    std::string_view cookies = r.header("cookie");
    // An admin the idp runtime signed in, by the account's username.
    if (socketley::idp::session_verifier::who w; m_idp.check(cookies, w) && w.admin)
        return w.username;
    if (m_key.size() != 32)
        return {};
    // Over HTTPS __Host-skl_dash alone, which no other name can set. Every one sent is looked at, so one a sibling
    // domain set does not shut the session out; two whose seals hold for different users are one planted beside the
    // other (an admin's own session, set at a longer path the browser sends first), and neither is taken.
    std::string user;
    bool two = false;
    socketley::http::for_each_cookie(cookies, browser_https(r) ? host_cookie_name : cookie_name, [&](std::string_view v) {
        std::string who, sid;
        if (!unseal(v, who, sid) || !live(sid))
            return false;
        if (!user.empty() && who != user)
        {
            two = true;
            return true;
        }
        user = who;
        return false;
    });
    return two ? std::string() : user;
}

bool server::unseal(std::string_view v, std::string& user, std::string& sid) const
{
    const size_t d3 = v.rfind('.');
    const size_t d2 = d3 == std::string_view::npos || d3 == 0 ? std::string_view::npos : v.rfind('.', d3 - 1);
    const size_t d1 = d2 == std::string_view::npos || d2 == 0 ? std::string_view::npos : v.rfind('.', d2 - 1);
    if (d1 == std::string_view::npos || d1 == 0)
        return false;
    const std::string who(v.substr(0, d1)), id(v.substr(d1 + 1, d2 - d1 - 1));
    const int64_t expires = std::strtoll(std::string(v.substr(d2 + 1, d3 - d2 - 1)).c_str(), nullptr, 10);
    if (expires < static_cast<int64_t>(std::time(nullptr)))
        return false;
    const std::string want = seal(who, id, expires);
    if (want.empty() || !socketley::crypto::secure_equal(want, v))
        return false;
    user = who;
    sid = id;
    return true;
}

bool server::live(const std::string& sid) const
{
    std::lock_guard lock(m_sessions_mutex);
    const auto it = m_sessions.find(sid);
    if (it == m_sessions.end())
        return false;
    const std::string secret = m_auth ? m_auth->admin_secret(it->second.key) : std::string();
    if (secret.empty() || !socketley::crypto::secure_equal(socketley::crypto::hmac_sha256(m_key, secret), it->second.mark))
    {
        m_sessions.erase(it);
        return false;
    }
    return true;
}

bool server::handle(int fd, const request& r)
{
    if (r.path == "/" || r.path == "/dashboard")
    {
        static const std::string gz = socketley::gzip_of(page());
        const bool packed = socketley::http::accepts_coding(r.header("accept-encoding"), "gzip");
        send(fd, 200, "text/html; charset=utf-8", packed ? std::string_view(gz) : std::string_view(page()),
             std::string("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' "
                         "'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'\r\nVary: Accept-Encoding\r\n") +
                 (packed ? "Content-Encoding: gzip\r\n" : ""));
        return true;
    }
    if (r.path == "/api/session")
    {
        session(fd, r);
        return true;
    }
    if (r.path == "/api/schema")
    {
        if (!may_read(r))
            send(fd, 401, "text/plain; charset=utf-8", "Sign in first.\n");
        else
            send(fd, 200, "application/json", runtime_schema::json());
        return true;
    }
    if (r.path == "/api/run")
    {
        run(fd, r);
        return true;
    }
    if (r.path == "/api/logs")
    {
        logs(fd, r);
        return true;
    }
    if (r.path == "/api/edge")
    {
        edge(fd, r);
        return true;
    }
    if (r.path == "/api/zone")
    {
        zone(fd, r);
        return true;
    }
    // The fleet as the node serving this page has applied its log, asked of the daemon as any command is.
    if (r.path == "/api/fleet")
    {
        if (!may_read(r))
        {
            send(fd, 401, "text/plain; charset=utf-8", "Sign in first.\n");
            return true;
        }
        std::string out;
        if (ipc_send("cluster-fleet", out) != 0)
            out = "{\"enabled\":false}";
        send_json(fd, r, out);
        return true;
    }
    return false;
}

void server::session(int fd, const request& r)
{
    if (r.method == "GET")
    {
        const std::string who = session_of(r);
        // Where the idp signs an admin in and back here, and out again, built from the address this page was asked at.
        std::string idp;
        if (m_idp.enabled())
            if (const std::string_view host = r.header("host"); !host.empty() &&
                host.find_first_of("\r\n\"\\ /") == std::string_view::npos)
            {
                const std::string back =
                    std::string(browser_https(r) ? "https://" : "http://") + std::string(host) + "/";
                idp = ",\"idp_login\":" + socketley::json::quote(m_idp.login_url(back)) + ",\"idp_logout\":" +
                      socketley::json::quote(m_idp.logout_url(back));
            }
        send(fd, 200, "application/json",
             "{\"configured\":" + std::string(configured() ? "true" : "false") + ",\"user\":" +
                 (who.empty() ? std::string("null") : socketley::json::quote(who)) + idp + "}");
        return;
    }
    const bool https = browser_https(r);
    const std::string_view name = https ? host_cookie_name : cookie_name;
    if (r.method == "DELETE")
    {
        // The session ends here, not only in this browser, so a copy of its cookie is no session either; one kept under
        // the other name, from before the dashboard was reached over HTTPS, ends with it.
        for (const std::string_view n : {cookie_name, host_cookie_name})
            socketley::http::for_each_cookie(r.header("cookie"), n, [&](std::string_view v) {
                if (std::string who, sid; unseal(v, who, sid))
                {
                    std::lock_guard lock(m_sessions_mutex);
                    m_sessions.erase(sid);
                }
                return false;
            });
        std::string clear = "Set-Cookie: " + std::string(name) + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" +
                            (https ? "; Secure" : "") + "\r\n";
        if (https)
            clear += "Set-Cookie: " + std::string(cookie_name) + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure\r\n";
        send(fd, 204, {}, {}, clear);
        return;
    }
    if (r.method != "POST")
    {
        send(fd, 405, "text/plain; charset=utf-8", "Signed in with POST, asked with GET, out with DELETE.\n");
        return;
    }
    // Without its key a sealed cookie could never be read back, so no sign-in is answered as though it took.
    if (m_key.size() != 32)
    {
        send(fd, 503, "text/plain; charset=utf-8", "The dashboard has no session key; no random bytes were to be had.\n");
        return;
    }
    if (!configured())
    {
        send(fd, 403, "text/plain; charset=utf-8",
             "Signing in needs daemon.dashboard_credentials in the daemon's configuration.\n");
        return;
    }
    if (!m_auth)
    {
        send(fd, 403, "text/plain; charset=utf-8", "This dashboard is signed in to through its identity provider.\n");
        return;
    }
    int64_t retry = 0;
    const std::string_view authorization = r.header("authorization");
    const auto v = m_auth->check(authorization, r.client(), retry);
    if (v == request_auth::verdict::barred)
    {
        send(fd, 429, "text/plain; charset=utf-8", "Too many failed sign-ins from this address; try again later.\n",
             "Retry-After: " + std::to_string(retry) + "\r\n");
        return;
    }
    if (v != request_auth::verdict::pass)
    {
        send(fd, 401, "text/plain; charset=utf-8", "That access key and secret are no admin's.\n");
        return;
    }
    // The access key, from the field the check just decoded, so it decodes here too.
    std::string pair;
    if (std::string_view cred; http_auth_credentials(authorization, "basic", cred))
        socketley::base64::decode(cred, pair);
    // Named as the credentials file names its section, and by the key for a key outside any.
    const size_t colon = pair.find(':');
    const std::string key = pair.substr(0, colon);
    const std::string named = m_auth->user_of(key);
    const std::string user = named.empty() ? key : named;
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const int64_t expires = now + session_seconds;
    const std::string sid = socketley::random_hex(16);
    const std::string mark = colon == std::string::npos ? std::string() : socketley::crypto::hmac_sha256(m_key, pair.substr(colon + 1));
    const std::string sealed = sid.empty() || mark.empty() ? std::string() : seal(user, sid, expires);
    if (sealed.empty())
    {
        send(fd, 503, "application/json", "{\"error\":\"the session could not be sealed\"}");
        return;
    }
    {
        std::lock_guard lock(m_sessions_mutex);
        std::erase_if(m_sessions, [&](const auto& e) { return e.second.expires < now; });
        // Bounded by sign-ins, which take an admin's secret; past this many the one that ends first gives way.
        if (m_sessions.size() >= 4096)
            m_sessions.erase(std::min_element(m_sessions.begin(), m_sessions.end(), [](const auto& a, const auto& b) {
                                 return a.second.expires < b.second.expires;
                             }));
        m_sessions[sid] = open_session{key, mark, expires};
    }
    LOG_INFO(("dashboard: " + user + " signed in from " + r.client()).c_str());
    send(fd, 200, "application/json", "{\"user\":" + socketley::json::quote(user) + "}",
         "Set-Cookie: " + std::string(name) + "=" + sealed + "; Path=/; Max-Age=" + std::to_string(session_seconds) +
             "; HttpOnly; SameSite=Strict" + (https ? "; Secure" : "") + "\r\n");
}

std::string query_field(std::string_view q, std::string_view name)
{
    // The first of the name, empty when its escape spells nothing.
    std::string out;
    bool found = false;
    socketley::http::for_each_pair(q, [&](std::string_view k, std::string_view v) {
        if (found || k != name)
            return;
        found = true;
        if (!socketley::http::percent_decode(v, out, true))
            out.clear();
    });
    return out;
}

void server::logs(int fd, const request& r)
{
    // The log says what runtimes do and with what, which is no figure, so only a session reads it.
    if (!configured())
    {
        send(fd, 403, "text/plain; charset=utf-8", "Reading the log needs daemon.dashboard_credentials and a sign-in.\n");
        return;
    }
    if (session_of(r).empty())
    {
        send(fd, 401, "text/plain; charset=utf-8", "Sign in first.\n");
        return;
    }
    const uint64_t since = std::strtoull(query_field(r.query, "since").c_str(), nullptr, 10);
    size_t max = std::strtoul(query_field(r.query, "max").c_str(), nullptr, 10);
    if (max == 0 || max > 2000)
        max = 500;
    uint64_t next = 0;
    const auto lines = log_ring::since(since, max, query_field(r.query, "runtime"), query_field(r.query, "level"), next);
    std::string o = "{\"next\":" + std::to_string(next) + ",\"lines\":[";
    for (size_t i = 0; i < lines.size(); ++i)
    {
        const auto& e = lines[i];
        o += (i ? ",{" : "{") + std::string("\"seq\":") + std::to_string(e.seq) + ",\"at\":" + std::to_string(e.at_ms) +
             ",\"rt\":" + socketley::json::quote(e.runtime) + ",\"lv\":\"" + e.level + "\",\"text\":" + socketley::json::quote(e.text) + "}";
    }
    o += "]}";
    send_json(fd, r, o);
}

namespace
{

// At most a megabyte, since the page asks every half minute and a file it reads may have grown without end.
std::string read_text(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    std::string out(1 << 20, '\0');
    f.read(out.data(), static_cast<std::streamsize>(out.size()));
    out.resize(static_cast<size_t>(f.gcount()));
    return out;
}

// From the file's last 8 KiB, so a log that only grows is not read whole for its last line.
std::string last_line_of(const std::string& path)
{
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f)
        return {};
    const std::streamoff size = f.tellg();
    const std::streamoff from = size > 8192 ? size - 8192 : 0;
    f.seekg(from);
    std::string tail(static_cast<size_t>(size - from), '\0');
    f.read(tail.data(), static_cast<std::streamsize>(tail.size()));
    tail.resize(static_cast<size_t>(f.gcount()));
    while (!tail.empty() && (tail.back() == '\n' || tail.back() == '\r'))
        tail.pop_back();
    const size_t nl = tail.rfind('\n');
    return nl == std::string::npos ? tail : tail.substr(nl + 1);
}

// What a certificate file says of itself, as JSON members after `{`; empty when it is no certificate.
std::string cert_json(const std::string& path)
{
    cert_keeper::cert_facts c;
    if (!cert_keeper::read_cert(path, c))
        return {};
    std::string names;
    for (const std::string& n : c.names)
    {
        if (!names.empty())
            names += ',';
        names += socketley::json::quote(n);
    }
    return "\"names\":[" + names + "],\"expires_in\":" + std::to_string(c.expires_in) + ",\"issuer\":" +
           socketley::json::quote(c.issuer) + ",\"self_signed\":" + (c.self_signed ? "true" : "false");
}

}   // namespace

std::string served_cert(const runtime_instance& rt)
{
    const auto held = rt.config_lock();
    std::string cert(rt.get_cert_path());
    if (cert.empty() && !rt.get_acme_domains().empty())
        cert = cert_keeper::acme_cert_path(rt.get_acme_domains().front());
    return cert;
}

void server::edge(int fd, const request& r)
{
    if (!may_read(r))
    {
        send(fd, 401, "text/plain; charset=utf-8", "Sign in first.\n");
        return;
    }
    struct rt_info
    {
        std::string name, type, cert, address, proxy;
        bool tls{false}, entrance{false}, acme{false};
        std::vector<std::string> zones;
    };
    std::vector<rt_info> all;
    {
        std::shared_lock lock(m_manager.mutex);
        for (const auto& [name, rt] : m_manager.list())
        {
            rt_info i;
            i.name = name;
            i.type = type_to_string(rt->get_type());
            i.tls = rt->get_tls();
            i.cert = served_cert(*rt);
            const auto held = rt->config_lock();
            i.acme = !rt->get_acme_domains().empty();
            const std::string bind(rt->get_bind_spec());
            i.address = !rt->get_listen_path().empty() ? "unix:" + std::string(rt->get_listen_path())
                        : (bind.empty() || bind == "0.0.0.0" ? std::string("127.0.0.1") : bind) + ":" +
                              std::to_string(rt->effective_port());
            i.entrance = i.cert == cert_keeper::entrance_cert_path(name);
            if (rt->get_type() == runtime_dns)
            {
                const auto* d = static_cast<const dns_instance*>(rt.get());
                i.zones = d->zone_paths();
                i.proxy.assign(d->get_proxy());
            }
            all.push_back(std::move(i));
        }
    }
    std::map<std::string, std::string> by_address;
    for (const auto& i : all)
        by_address[i.address] = i.name;

    std::string o = "{\"entrances\":[";
    bool first = true;
    for (const auto& i : all)
    {
        const std::string table = read_text(dns_feed::routes_path(i.name));
        if (table.empty() && !i.entrance)
            continue;
        o += std::string(first ? "" : ",") + "{\"name\":" + socketley::json::quote(i.name) + ",\"zones\":[";
        first = false;
        std::string zones, routes;
        std::istringstream lines(table);
        for (std::string line; std::getline(lines, line);)
        {
            // Appended piece by piece: gcc 12 takes a chain of + here for a copy past the largest object.
            if (line.starts_with("zone "))
            {
                if (!zones.empty())
                    zones += ',';
                zones += socketley::json::quote(line.substr(5));
            }
            else if (line.starts_with("route "))
            {
                std::istringstream w(line.substr(6));
                std::string name, addr, to;
                w >> name;
                while (w >> addr)
                {
                    if (!to.empty())
                        to += ',';
                    to += "{\"address\":";
                    to += socketley::json::quote(addr);
                    to += ",\"runtime\":";
                    to += socketley::json::quote(by_address.count(addr) ? by_address[addr] : std::string{});
                    to += '}';
                }
                if (!routes.empty())
                    routes += ',';
                routes += "{\"name\":";
                routes += socketley::json::quote(name);
                routes += ",\"to\":[";
                routes += to;
                routes += "]}";
            }
        }
        o += zones + "],\"routes\":[" + routes + "]}";
    }
    o += "],\"certs\":[";
    first = true;
    for (const auto& i : all)
    {
        if (i.cert.empty())
            continue;
        const std::string c = cert_json(i.cert);
        struct stat st{};
        const bool partial = ::stat((i.cert + ".partial").c_str(), &st) == 0;
        const std::string log = i.acme || i.entrance ? last_line_of(i.cert + ".log") : std::string{};
        o += std::string(first ? "" : ",") + "{\"runtime\":" + socketley::json::quote(i.name) + ",\"path\":" + socketley::json::quote(i.cert) +
             ",\"auto\":" + (i.acme || i.entrance ? "true" : "false") + ",\"partial\":" + (partial ? "true" : "false") +
             ",\"acme_log\":" + socketley::json::quote(log) + (c.empty() ? ",\"missing\":true" : "," + c) + "}";
        first = false;
    }
    o += "],\"zones\":[";
    first = true;
    for (const auto& i : all)
        for (const std::string& p : i.zones)
        {
            socketley::dns::zone z;
            std::string why;
            const bool ok = socketley::dns::load_zone(p, {}, z, why);
            o += std::string(first ? "" : ",") + "{\"runtime\":" + socketley::json::quote(i.name) + ",\"path\":" + socketley::json::quote(p) +
                 ",\"origin\":" + socketley::json::quote(ok ? socketley::dns::to_text(z.origin) : std::string{}) +
                 ",\"serial\":" + std::to_string(ok ? z.serial : 0) + ",\"error\":" + socketley::json::quote(ok ? std::string{} : why) +
                 ",\"proxy\":" + socketley::json::quote(i.proxy) + "}";
            first = false;
        }
    o += "]}";
    send_json(fd, r, o);
}

void server::zone(int fd, const request& r)
{
    // A zone's text is no figure either, and the file is one only the daemon's user may read.
    if (!configured())
    {
        send(fd, 403, "text/plain; charset=utf-8", "Reading a zone needs daemon.dashboard_credentials and a sign-in.\n");
        return;
    }
    if (session_of(r).empty())
    {
        send(fd, 401, "text/plain; charset=utf-8", "Sign in first.\n");
        return;
    }
    std::string runtime, path, text;
    if (r.method == "GET")
    {
        runtime = query_field(r.query, "runtime");
        path = query_field(r.query, "path");
    }
    else if (r.method == "PUT")
    {
        if (r.header("x-socketley-dashboard") != "1")
        {
            send(fd, 403, "text/plain; charset=utf-8", "A change comes from the dashboard's own page.\n");
            return;
        }
        socketley::json::jvalue doc;
        if (socketley::json::json_reader(r.body).document(doc))
            for (const auto& [k, v] : doc.members)
            {
                if (v.k != socketley::json::jvalue::kind::string)
                    continue;
                if (k == "runtime")
                    runtime = v.s;
                else if (k == "path")
                    path = v.s;
                else if (k == "text")
                    text = v.s;
            }
    }
    else
    {
        send(fd, 405, "text/plain; charset=utf-8", "A zone is read with GET and written with PUT.\n");
        return;
    }
    // Only a file a dns runtime serves, so the page writes nothing else on this machine.
    bool served = false;
    {
        // Found in the list under the lock already held, since get() would take the shared lock a second time.
        std::shared_lock lock(m_manager.mutex);
        const auto& listed = m_manager.list();
        const auto it = listed.find(runtime);
        if (const runtime_instance* rt = it == listed.end() ? nullptr : it->second.get(); rt && rt->get_type() == runtime_dns)
        {
            const auto held = rt->config_lock();
            for (const std::string& p : static_cast<const dns_instance*>(rt)->zone_paths())
                served = served || p == path;
        }
    }
    if (!served)
    {
        send(fd, 404, "text/plain; charset=utf-8", "No dns runtime " + runtime + " serves " + path + ".\n");
        return;
    }
    if (r.method == "GET")
    {
        // Whole or not at all, since the editor saves back what it was given.
        struct stat st{};
        if (::stat(path.c_str(), &st) == 0 && st.st_size >= (1 << 20))
        {
            send(fd, 413, "text/plain; charset=utf-8", path + " is larger than the editor takes; edit it on the machine.\n");
            return;
        }
        send(fd, 200, "text/plain; charset=utf-8", read_text(path));
        return;
    }
    socketley::dns::zone z;
    std::string why;
    if (text.size() > (4u << 20) || !socketley::dns::parse_zone(text, {}, z, why))
    {
        send(fd, 400, "text/plain; charset=utf-8", why.empty() ? std::string("The zone is too large.\n") : why + "\n");
        return;
    }
    // The zone keeps the mode and owner it had, which the dns runtime's group reads it by, before it takes the name:
    // a moment unreadable would be a reload that fails and is not tried again until the file changes.
    struct stat old{};
    const bool had = ::stat(path.c_str(), &old) == 0;
    if (!socketley::replace_file(path, text, socketley::durability::data, nullptr, had ? old.st_mode & 07777 : 0644,
                                 had ? old.st_uid : static_cast<uid_t>(-1), had ? old.st_gid : static_cast<gid_t>(-1)))
    {
        send(fd, 500, "text/plain; charset=utf-8", "The zone could not be written.\n");
        return;
    }
    LOG_INFO(("dashboard: " + session_of(r) + " wrote the zone " + path + ", serial " + std::to_string(z.serial)).c_str());
    send(fd, 204, {}, {});
}

void server::run(int fd, const request& r)
{
    if (r.method != "POST")
    {
        send(fd, 405, "text/plain; charset=utf-8", "A command is sent with POST.\n");
        return;
    }
    if (!configured())
    {
        send(fd, 403, "text/plain; charset=utf-8",
             "Changing anything needs daemon.dashboard_credentials in the daemon's configuration.\n");
        return;
    }
    const std::string who = session_of(r);
    if (who.empty())
    {
        send(fd, 401, "text/plain; charset=utf-8", "Sign in first.\n");
        return;
    }
    // Only the page sends it, since no other site's request can carry it.
    if (r.header("x-socketley-dashboard") != "1")
    {
        send(fd, 403, "text/plain; charset=utf-8", "A command comes from the dashboard's own page.\n");
        return;
    }
    socketley::json::jvalue doc;
    const socketley::json::jvalue* args = nullptr;
    if (socketley::json::json_reader(r.body).document(doc))
        for (const auto& [k, v] : doc.members)
            if (k == "args" && v.k == socketley::json::jvalue::kind::array)
                args = &v;
    if (!args || args->items.empty())
    {
        send(fd, 400, "text/plain; charset=utf-8", "The body is {\"args\": [the command's words]}.\n");
        return;
    }
    std::string command;
    for (size_t i = 0; i < args->items.size(); ++i)
    {
        const auto& a = args->items[i];
        if (a.k != socketley::json::jvalue::kind::string || a.s.empty() ||
            a.s.find_first_of("\r\n\0", 0, 3) != std::string::npos)
        {
            send(fd, 400, "text/plain; charset=utf-8", "Each word is a string of one line.\n");
            return;
        }
        if (i == 0 && !verbs.count(a.s))
        {
            send(fd, 403, "text/plain; charset=utf-8", "The dashboard does not send " + a.s + ".\n");
            return;
        }
        // What show hides it hides from a browser too.
        if (i && args->items[0].s == "show" && a.s == "--secrets")
        {
            send(fd, 403, "text/plain; charset=utf-8", "The dashboard shows no password.\n");
            return;
        }
        // A space travels inside its word as the CLI sends one; a tab has no stand-in, and an import's document is
        // the rest of the line as it is.
        const bool document = args->items[0].s == "import" && i == 2;
        if (!document && a.s.find('\t') != std::string::npos)
        {
            send(fd, 400, "text/plain; charset=utf-8", "\"" + a.s + "\" holds a tab, which no word may.\n");
            return;
        }
        command += i ? " " : "";
        if (i && !document)
            ipc_frame::append_arg(command, a.s);
        else
            command += a.s;
    }
    std::string out;
    const int rc = ipc_send(command, out);
    if (args->items[0].s != "show" && args->items[0].s != "stats" && args->items[0].s != "ls" &&
        args->items[0].s != "ps" && args->items[0].s != "cluster-plan")
    {
        // What was run, without what it was run with where that is a secret: the value after a flag that holds
        // one, and an import's whole document, which may hold any of them.
        std::string said;
        // `idp <name> user add --password` is a verb's, not create's.
        const auto secret_flag = [](std::string_view f) { return runtime_schema::is_secret_flag(f) || f == "--password"; };
        // `stream <name> user set|add <account> <password>`: the account's password is its last word.
        const bool account = args->items[0].s == "stream" && args->items.size() == 6 && args->items[2].s == "user" &&
                             (args->items[3].s == "set" || args->items[3].s == "add");
        bool hide_next = false, relay_next = false;
        for (size_t i = 0; i < args->items.size(); ++i)
        {
            const std::string& w = args->items[i].s;
            said += i ? " " : "";
            const size_t eq = w.find('=');
            const std::string_view flag = std::string_view(w).substr(0, eq);
            if (args->items[0].s == "import" && i == 2)
                said += "<document>";
            else if (eq != std::string::npos && secret_flag(flag))
                said += w.substr(0, eq + 1) + "***";
            // A mail relay's URL keeps its host and user readable, as show gives it, and loses its password.
            else if (eq != std::string::npos && flag == "--relay")
                said += w.substr(0, eq + 1) + mail_redacted_relay(std::string_view(w).substr(eq + 1));
            else if (hide_next || (account && i == 5))
                said += "***";
            else
                said += relay_next ? mail_redacted_relay(w) : w;
            hide_next = secret_flag(w);
            relay_next = w == "--relay";
        }
        LOG_INFO(("dashboard: " + who + " ran " + said.substr(0, 200) + " (" + std::to_string(rc) + ")").c_str());
    }
    if (rc < 0)
    {
        send(fd, 502, "text/plain; charset=utf-8",
             rc == ipc_no_answer ? "The daemon is still at it; look again in a moment.\n"
             : rc == ipc_cut_short ? "The daemon closed the connection before its answer was whole.\n"
                                   : "The daemon's control socket did not answer.\n");
        return;
    }
    send(fd, 200, "application/json", "{\"code\":" + std::to_string(rc) + ",\"out\":" + socketley::json::quote(out) + "}");
}

}   // namespace dashboard
