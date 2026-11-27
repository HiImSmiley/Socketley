#include "request_auth.h"

#include <arpa/inet.h>
#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <fstream>
#include <sstream>

#include <openssl/crypto.h>

#include "../util/logging.h"
#include "../../runtime/storage/s3_sigv4_auth.h"
#include "session_verifier.h"
#include "../persist/read_file.h"
#include "../util/base64.h"
#include "../crypto/mac.h"
#include "http_framing.h"
#include "../net/mesh_whois.h"
#include "../net/peer_address.h"

namespace
{


std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

bool equal_secret(std::string_view a, std::string_view b)
{
    return !a.empty() && socketley::crypto::secure_equal(a, b);
}

// One holder of an IPv6 network has its whole /64, so that is what counts as one address.
std::string miss_key(std::string_view client)
{
    char text[INET6_ADDRSTRLEN]{};
    if (client.size() >= sizeof text)
        return std::string(client);
    std::memcpy(text, client.data(), client.size());
    in6_addr a{};
    if (::inet_pton(AF_INET6, text, &a) != 1)
        return std::string(client);
    // An IPv4 peer on a dual-stack socket is its own address, as it is on an IPv4 one, and not ::ffff:0:0/64.
    if (IN6_IS_ADDR_V4MAPPED(&a))
    {
        char v4[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &a.s6_addr[12], v4, sizeof v4))
            return v4;
    }
    // Led by a byte no address text has, so the raw bytes of a /64 can never equal an IPv4 peer's text.
    static constexpr unsigned char zero[8]{};
    const size_t n = std::memcmp(a.s6_addr, zero, 8) == 0 ? 16 : 8;
    return '\x06' + std::string(reinterpret_cast<const char*>(a.s6_addr), n);
}

}   // namespace

request_auth::request_auth() = default;
request_auth::~request_auth() = default;

std::string request_auth::spec_error(std::string_view spec)
{
    if (spec.starts_with("idp:"))
    {
        const std::string_view name = spec.substr(4);
        if (name.empty() || name.find_first_of("/ ") != std::string_view::npos)
            return "--auth: idp: takes the name of an idp runtime of this daemon, not '" + std::string(name) + "'";
        return {};
    }
    if (spec.starts_with("mesh:"))
    {
        const std::string_view rest = spec.substr(5);
        const std::string_view node = rest.substr(0, rest.find('/'));
        const std::string_view selector = node.size() == rest.size() ? std::string_view{} : rest.substr(node.size() + 1);
        if (node.empty() || node.find_first_of(" \t") != std::string_view::npos || node.find("..") != std::string_view::npos)
            return "--auth: mesh: takes the name of a mesh node of this daemon, not '" + std::string(node) + "'";
        if (node.size() != rest.size() && (selector.empty() || selector.find_first_of(" \t/") != std::string_view::npos))
            return "--auth: mesh:<node>/<selector> takes tag:<name>, group:<name>, autogroup:admin or a user as alice@, not '" +
                   std::string(selector) + "'";
        return {};
    }
    const bool bearer = spec.starts_with("bearer:"), basic = spec.starts_with("basic:");
    if (!bearer && !basic)
        return "--auth takes bearer:<file of tokens>, basic:<credentials file of a storage runtime>, "
               "idp:<idp runtime> or mesh:<mesh node>, not '" +
               std::string(spec) + "'";
    const std::string file(spec.substr(bearer ? 7 : 6));
    if (file.empty() || file.front() != '/')
        return "--auth: the file is given by its absolute path, not '" + file + "'";
    return {};
}

void request_auth::configure(std::string_view spec, std::string_view runtime)
{
    // A spec that is none of the three, from saved state or an archive the flag never judged, is a bearer
    // --auth with no file, which refuses everybody where none would let everybody through.
    const bool unknown = !spec.empty() && !spec.starts_with("bearer:") && !spec.starts_with("basic:") &&
                         !spec.starts_with("idp:") && !spec.starts_with("mesh:");
    m_kind = spec.starts_with("bearer:")  ? kind::bearer
           : spec.starts_with("basic:") ? kind::basic
           : spec.starts_with("idp:")   ? kind::idp
           : spec.starts_with("mesh:")  ? kind::mesh
           : unknown                    ? kind::bearer
                                        : kind::none;
    m_file.assign(m_kind == kind::none || m_kind == kind::idp || m_kind == kind::mesh || unknown
                      ? std::string_view{}
                      : spec.substr(m_kind == kind::bearer ? 7 : 6));
    m_whois.reset();
    m_selector.clear();
    if (m_kind == kind::mesh)
    {
        const std::string_view rest = spec.substr(5);
        const size_t slash = rest.find('/');
        m_whois = std::make_unique<socketley::net::mesh_whois>(rest.substr(0, slash));
        if (slash != std::string_view::npos)
            m_selector = std::string(rest.substr(slash + 1));
    }
    if (m_kind != kind::none && m_kind != kind::idp && m_kind != kind::mesh && m_file.empty())
        LOG_ERROR(("proxy " + std::string(runtime) + ": " + spec_error(spec) + "; every request is refused").c_str());
    m_sessions.reset();
    if (m_kind == kind::idp)
    {
        m_sessions = std::make_unique<socketley::idp::session_verifier>();
        m_sessions->configure(spec.substr(4));
    }
    m_runtime.assign(runtime);
    m_challenge = m_kind == kind::basic ? "WWW-Authenticate: Basic realm=\"" + m_runtime + "\", charset=\"UTF-8\"\r\n"
                                        : "WWW-Authenticate: Bearer realm=\"" + m_runtime + "\"\r\n";
    m_stamp.reset();
    m_loaded = false;
    m_tokens.clear();
    m_keys.reset();
    m_misses.clear();
}

void request_auth::reload(std::chrono::steady_clock::time_point now)
{
    // No file refuses everybody, which configure has already said.
    if (m_file.empty())
        return;
    if (m_stamp && now - m_checked < std::chrono::seconds(1))
        return;
    m_checked = now;
    const socketley::file_stamp stamp = socketley::file_stamp::of(m_file);
    if (stamp == m_stamp)
        return;
    m_stamp = stamp;
    m_loaded = false;
    m_tokens.clear();
    m_keys.reset();

    std::string text;
    if (!socketley::read_whole_file(m_file, text))
    {
        LOG_ERROR(("proxy " + m_runtime + ": --auth: " + m_file + " cannot be read; every request is refused").c_str());
        return;
    }
    if (m_kind == kind::bearer)
    {
        for (size_t p = 0; p < text.size();)
        {
            const size_t nl = std::min(text.find('\n', p), text.size());
            const std::string_view line = trim(std::string_view(text).substr(p, nl - p));
            if (!line.empty() && line.front() != '#')
                m_tokens.emplace_back(line);
            p = nl + 1;
        }
        m_loaded = !m_tokens.empty();
        if (!m_loaded)
            LOG_ERROR(("proxy " + m_runtime + ": --auth: " + m_file + " holds no token; every request is refused").c_str());
        return;
    }
    auto keys = std::make_unique<socketley::storage::credential_set>();
    std::string err;
    const std::string dir = m_file.substr(0, m_file.rfind('/'));
    if (!socketley::storage::parse_credentials(text, *keys, err, dir))
    {
        LOG_ERROR(("proxy " + m_runtime + ": --auth: " + m_file + ": " + err + "; every request is refused").c_str());
        return;
    }
    m_keys = std::move(keys);
    m_loaded = true;
}

std::string request_auth::user_of(std::string_view access_key) const
{
    if (!m_loaded || !m_keys)
        return {};
    const auto u = m_keys->user_of(access_key);
    return u ? u->id : std::string();
}

std::string request_auth::admin_secret(std::string_view access_key)
{
    if (m_kind != kind::basic)
        return {};
    reload(std::chrono::steady_clock::now());
    if (!m_loaded || !m_keys)
        return {};
    const auto user = m_keys->user_of(access_key);
    return user && !user->admin ? std::string() : std::string(m_keys->secret(access_key));
}

bool request_auth::admit(std::string_view authorization) const
{
    // An idp's sessions are cookies, which check_session answers.
    if (!m_loaded || m_kind == kind::idp)
        return false;
    std::string_view value;
    if (m_kind == kind::bearer)
    {
        if (!http_auth_credentials(authorization, "bearer", value))
            return false;
        // Every token is compared, so how long a refusal takes says nothing about which came close.
        bool ok = false;
        for (const std::string& t : m_tokens)
            ok = equal_secret(t, value) || ok;
        return ok;
    }
    std::string pair;
    if (!http_auth_credentials(authorization, "basic", value) || !socketley::base64::decode(value, pair))
        return false;
    const size_t colon = pair.find(':');
    if (colon == std::string::npos)
        return false;
    const std::string_view key = std::string_view(pair).substr(0, colon);
    const std::string_view secret = std::string_view(pair).substr(colon + 1);
    if (!equal_secret(m_keys->secret(key), secret))
        return false;
    // A key outside any [user] signs for the default owner, who is an admin.
    const auto user = m_keys->user_of(key);
    return !user || user->admin;
}

request_auth::verdict request_auth::check_session(std::string_view cookies, std::string& sub, std::string& username,
                                              std::string& email)
{
    socketley::idp::session_verifier::who w;
    if (!m_sessions || !m_sessions->check(cookies, w))
        return verdict::refuse;
    sub = std::move(w.sub);
    username = std::move(w.username);
    email = std::move(w.email);
    return verdict::pass;
}

bool request_auth::still_admits(std::string_view proof)
{
    // A member's address is its identity for as long as WireGuard lets its packets in.
    if (m_kind == kind::mesh)
        return proof == "mesh";
    if (m_kind == kind::none)
        return true;
    if (m_kind == kind::idp)
    {
        std::string sub, username, email;
        return check_session(proof, sub, username, email) == verdict::pass;
    }
    reload(std::chrono::steady_clock::now());
    return admit(proof);
}

std::string request_auth::login_url(std::string_view return_to)
{
    return m_sessions ? m_sessions->login_url(return_to) : std::string();
}

request_auth::verdict request_auth::check(std::string_view authorization, std::string_view client, int64_t& retry_after)
{
    if (m_kind == kind::none)
        return verdict::pass;
    const auto now = std::chrono::steady_clock::now();
    reload(now);
    const std::string key = miss_key(client);
    if (const int64_t left = m_misses.barred_for(key, now))
    {
        retry_after = left;
        return verdict::barred;
    }
    if (admit(authorization))
        return verdict::pass;
    // A request that offered nothing is a browser asking what to offer, not a guess.
    if (authorization.empty())
        return verdict::refuse;
    m_misses.missed(key, now);
    LOG_WARN(("proxy " + m_runtime + ": authorization refused from " + std::string(client)).c_str());
    return verdict::refuse;
}

request_auth::request_verdict request_auth::decide(std::string_view head, std::string_view peer, bool tls,
                                               std::string_view method, std::string_view path, std::string_view host)
{
    request_verdict v;
    int fields = 0;
    const std::string_view authorization = http_request_field(head, "authorization", fields);
    // Behind the entrance, a hop on this machine, the client is who it says it heard from last.
    std::string client(peer);
    if (socketley::is_entrance_hop(client))
    {
        int xff_fields = 0;
        const std::string_view xff = http_last_forwarded_hop(http_request_field(head, "x-forwarded-for", xff_fields));
        if (xff_fields == 1 && !xff.empty())
            client.assign(xff);
    }
    if (client.empty())
        client = "local";
    if (mesh())
    {
        // Who the address is in the node's network, as the node wrote it down; looked at again once a second.
        const auto now = std::chrono::steady_clock::now();
        if (now - m_checked >= std::chrono::seconds(1))
        {
            m_checked = now;
            std::string why;
            if (!m_whois->refresh(why) && !why.empty())
                LOG_WARN(("proxy " + m_runtime + ": --auth mesh: " + why).c_str());
        }
        const std::string key = miss_key(client);
        if (const int64_t left = m_misses.barred_for(key, now))
        {
            v.status = "429 Too Many Requests";
            v.body = "Too many refused requests from this address; try again later.\n";
            v.headers = "Retry-After: " + std::to_string(left) + "\r\n";
            return v;
        }
        socketley::ip_block at;
        const socketley::net::mesh_identity* who = socketley::ip_block::parse(client, at) ? m_whois->lookup(at) : nullptr;
        if (who && who->is(m_selector))
        {
            v.pass = true;
            v.proof = "mesh";
            v.mesh_node = who->name;
            v.mesh_user = who->user;
            v.mesh_tags = who->tags;
            return v;
        }
        m_misses.missed(key, now);
        v.status = "403 Forbidden";
        v.body = who ? "This member of the network is not among those let in here.\n"
                     : "Only members of the network are let in here, and this address is none.\n";
        return v;
    }
    if (!idp())
    {
        int64_t retry_after = 0;
        const verdict r = check(fields > 1 ? std::string_view("-") : authorization, client, retry_after);
        v.pass = r == verdict::pass;
        if (v.pass)
            v.proof.assign(authorization);
        if (r == verdict::barred)
        {
            v.status = "429 Too Many Requests";
            v.body = "Too many failed authorizations from this address; try again later.\n";
            v.headers = "Retry-After: " + std::to_string(retry_after) + "\r\n";
        }
        else if (!v.pass)
        {
            v.status = "401 Unauthorized";
            v.body = "Unauthorized\n";
            v.headers = m_challenge;
        }
        return v;
    }

    // A sign-in an idp keeps: the cookie verified here, a browser without one sent to sign in and back, and anything
    // else told 401.
    std::string cookies;
    for (size_t pos = head.find("\r\n"); pos != std::string_view::npos && pos + 2 < head.size();)
    {
        const size_t nl = head.find("\r\n", pos + 2);
        const std::string_view line = head.substr(pos + 2, (nl == std::string_view::npos ? head.size() : nl) - pos - 2);
        pos = nl;
        if (header_name_equals(line, "cookie", 6))
        {
            if (!cookies.empty())
                cookies += "; ";
            cookies.append(http_trim_ows(line.substr(7)));
        }
    }
    if (check_session(cookies, v.sub, v.username, v.email) == verdict::pass)
    {
        v.pass = true;
        v.proof = std::move(cookies);
        return v;
    }
    int accept_fields = 0, proto_fields = 0, host_fields = 0;
    const std::string_view accept = http_request_field(head, "accept", accept_fields);
    // The Host field whole, its port too, which the name a caller keeps for routing has lost.
    const std::string_view whole_host = http_trim_ows(http_request_field(head, "host", host_fields));
    const bool browser = (method == "GET" || method == "HEAD") && accept.find("text/html") != std::string_view::npos &&
                         host_fields == 1 && !host.empty();
    if (browser)
    {
        // The scheme the browser used: this hop's own, or what the entrance in front of it says it was.
        std::string_view scheme = tls ? "https" : "http";
        if (socketley::is_entrance_hop(peer))
            if (const std::string_view p = http_trim_ows(http_request_field(head, "x-forwarded-proto", proto_fields));
                proto_fields == 1 && (p == "https" || p == "http"))
                scheme = p;
        const bool host_ok = !whole_host.empty() && std::all_of(whole_host.begin(), whole_host.end(), [](char ch) {
            return std::isalnum(static_cast<unsigned char>(ch)) || ch == '.' || ch == '-' || ch == ':' || ch == '[' ||
                   ch == ']';
        });
        const std::string back = std::string(scheme) + "://" + std::string(host_ok ? whole_host : host) +
                                 std::string(path);
        if (const std::string to = login_url(back); !to.empty())
        {
            v.status = "302 Found";
            v.headers = "Location: " + to + "\r\nCache-Control: no-store\r\n";
            return v;
        }
    }
    v.status = "401 Unauthorized";
    v.body = "Sign in first.\n";
    v.headers = "WWW-Authenticate: Bearer realm=\"" + m_runtime + "\"\r\n";
    return v;
}
