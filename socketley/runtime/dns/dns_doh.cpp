#include "dns_doh.h"
#include "dns_instance.h"
#include "dns_resolve.h"

#include "../../shared/dns/wire.h"
#include "../../shared/http/doh.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/status.h"
#include "../../shared/ipc/daemon_client.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/peer_uid.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/resource.h>

#include <algorithm>

namespace socketley::dns
{

namespace
{

constexpr size_t max_head = 8192;
// A GET's query string and a POST's body: a DNS message of 65535 bytes, in base64url for a GET.
constexpr size_t max_body = 65535;
constexpr int64_t idle_secs = 30;

// The address the entrance last put in X-Forwarded-For, the one it saw the client connect from.
bool forwarded_client(std::string_view xff, sockaddr_storage& out)
{
    const std::string_view last = http_last_forwarded_hop(xff);
    if (last.empty() || last.size() >= INET6_ADDRSTRLEN)
        return false;
    const std::string s(last);
    out = sockaddr_storage{};
    if (auto* a4 = reinterpret_cast<sockaddr_in*>(&out); ::inet_pton(AF_INET, s.c_str(), &a4->sin_addr) == 1)
    {
        a4->sin_family = AF_INET;
        return true;
    }
    if (auto* a6 = reinterpret_cast<sockaddr_in6*>(&out); ::inet_pton(AF_INET6, s.c_str(), &a6->sin6_addr) == 1)
    {
        a6->sin6_family = AF_INET6;
        return true;
    }
    return false;
}

}   // namespace

struct doh_server::conn : socketley::http::server_conn
{
    // Inside serve(), where an answer found at once is written in order and the loop goes on.
    bool in_serve{false};
    // Whether the far end is the entrance, or another process of this user, root or the daemon's account, whose
    // X-Forwarded-For is believed: -1 until a request carries the field, then learnt once for the connection.
    int8_t forwards{-1};

    // Any local user may connect to a DoH port on 127.0.0.1 and name any address in the field, and with it another
    // group's views and rules; the peer's own socket says whose process it is (peer_uid.h), as the mailbox's does.
    bool believes_forwarded()
    {
        if (forwards < 0)
        {
            uid_t uid = 0;
            forwards = socketley::local_peer_uid(fd, peer, uid) && socketley::peer_trusted(uid) ? 1 : 0;
        }
        return forwards == 1;
    }
};

namespace
{

// The connections the DoH listener takes: as many as its client, the entrance, opens -- one a request under way, and
// those it keeps pooled -- up to half the descriptors the process may open. A fixed 256 was passed by 128 HTTP/2
// clients, and a connection past it was accepted and closed at once, which the entrance did not answer for.
size_t doh_connections()
{
    rlimit nofile{};
    if (::getrlimit(RLIMIT_NOFILE, &nofile) != 0 || nofile.rlim_cur == RLIM_INFINITY)
        return 16384;
    return std::max<size_t>(256, nofile.rlim_cur / 2);
}

}   // namespace

doh_server::doh_server(dns_instance& owner, event_loop& loop, io_handler* handler, resolve_role& role)
    : m_owner(owner), m_role(role), m_http(loop, handler, owner, *this, doh_connections())
{
}

doh_server::~doh_server() = default;

bool doh_server::start(uint16_t port, uint32_t shards, std::string& why)
{
    // Loopback alone: the entrance reaches it there, and only a client of this machine may speak to it unencrypted.
    const bool ok = port ? m_http.listen_tcp(htonl(INADDR_LOOPBACK), port, shards > 1, why)
                         : m_http.listen_unix(dns_instance::doh_socket(m_owner.get_name()), why);
    if (!ok)
    {
        why = "--doh: " + why;
        return false;
    }
    m_http.start_accepting();
    return true;
}

void doh_server::stop()
{
    m_http.stop();
}

bool doh_server::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    return m_http.on_cqe(req, cqe);
}

void doh_server::tick(int64_t now_sec)
{
    m_http.sweep(now_sec, idle_secs);
}

std::shared_ptr<socketley::http::server_conn> doh_server::make_conn()
{
    return std::make_shared<conn>();
}

void doh_server::respond(conn& c, int status, std::string_view type, std::string_view body, uint32_t max_age)
{
    std::string& o = c.out;
    o += "HTTP/1.1 ";
    o += std::to_string(status);
    o += ' ';
    o += socketley::http::status_text(status);
    o += "\r\nContent-Type: ";
    o += type;
    o += "\r\nContent-Length: ";
    o += std::to_string(body.size());
    if (status == 200)
    {
        // RFC 8484 5.1: an HTTP cache keeps the answer no longer than its records' smallest TTL.
        o += "\r\nCache-Control: max-age=";
        o += std::to_string(max_age);
    }
    else
        o += "\r\nCache-Control: no-store";
    if (!c.keep_alive)
        o += "\r\nConnection: close";
    o += "\r\n\r\n";
    o += body;
}

void doh_server::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<conn>(sc);
    c->in_serve = true;
    struct leaving
    {
        conn& c;
        ~leaving() { c.in_serve = false; }
    } left{*c};
    while (socketley::http::conn_server::takes_more(*c))
    {
        socketley::http::request_view v;
        int refusal = 400;
        std::string content_type, xff;
        const int r = socketley::http::take_request(c->in, max_head, max_body, v, refusal,
                                                    [&](std::string_view f, std::string_view value) {
            if (header_name_equals(f, "content-type", 12))
                content_type.assign(value);
            else if (header_name_equals(f, "x-forwarded-for", 15))
                xff.assign(value);
        });
        if (r == 0)
            return;
        if (r < 0)
        {
            c->keep_alive = false;
            respond(*c, refusal, "text/plain", "the request could not be read\n");
            return;
        }
        ++m_c.requests;
        const std::string method(v.method), query(v.query);
        const std::string body = c->in.substr(v.head_len, v.body_len);
        const bool ours = v.path == socketley::http::doh::path ||
                          (v.path.size() > socketley::http::doh::path.size() &&
                           v.path.substr(0, socketley::http::doh::path.size() + 1) == "/dns-query/");
        c->in.erase(0, v.head_len + v.body_len);
        c->keep_alive = !v.close;
        if (!ours)
        {
            respond(*c, 404, "text/plain", "DNS is asked at /dns-query\n");
            continue;
        }
        std::string msg;
        if (const int status = socketley::http::doh::take_query(method, query, content_type, body, msg); status != 0)
        {
            ++m_c.refused;
            respond(*c, status, "text/plain",
                    status == 415 ? "a POST carries application/dns-message\n"
                    : status == 405 ? "DNS is asked by GET or POST\n"
                                    : "the request carries no DNS message\n");
            continue;
        }
        (method == "GET" ? m_c.get : m_c.post) += 1;
        // The client is the one the entrance saw, when it is the entrance that asks: 127.0.0.1 or ::1, and not the
        // rest of 127/8, from which a tunnel hands its visitors on, or the socket of --doh unix, which is this user's.
        sockaddr_storage client = c->peer;
        if (!xff.empty() && (c->peer.ss_family == AF_UNIX || is_entrance_hop(c->peer)) && c->believes_forwarded())
            if (sockaddr_storage f; forwarded_client(xff, f))
                client = f;
        // /dns-query/<id> names a device of the policy.
        const std::string device(v.path.size() > socketley::http::doh::path.size() + 1
                                     ? v.path.substr(socketley::http::doh::path.size() + 1)
                                     : std::string_view{});
        if (!m_role.admits(client, device))
        {
            ++m_c.forbidden;
            respond(*c, 403, "text/plain", "this resolver does not answer this client\n");
            continue;
        }
        const auto* q = reinterpret_cast<const uint8_t*>(msg.data());
        std::string out(max_message, '\0');
        size_t n = 0;
        const auto o = m_role.serve(q, msg.size(), client, transport::doh, reinterpret_cast<uint8_t*>(out.data()),
                                    out.size(), n, device);
        if (o == resolve_role::outcome::answered && n > 0)
        {
            out.resize(n);
            respond(*c, 200, socketley::http::doh::media_type, out,
                    socketley::http::doh::max_age(reinterpret_cast<const uint8_t*>(out.data()), n));
            continue;
        }
        if (o != resolve_role::outcome::miss)
        {
            respond(*c, 400, "text/plain", "the DNS message is not a query\n");
            continue;
        }
        // Found later: this connection's next request waits behind it, as HTTP/1.1 answers in order.
        c->waiting = true;
        std::weak_ptr<conn> weak = c;
        m_role.resolve(q, msg.size(), client, transport::doh, [this, weak](const uint8_t* m, size_t len) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (len > 0)
                respond(*cc, 200, socketley::http::doh::media_type,
                        std::string_view(reinterpret_cast<const char*>(m), len),
                        socketley::http::doh::max_age(m, len));
            else
                respond(*cc, 502, "text/plain", "no answer was found\n");
            cc->waiting = false;
            if (!cc->in_serve)
                m_http.resume(cc);
        }, device);
        if (c->waiting)
            return;
    }
}

}   // namespace socketley::dns
