#include "stream_web.h"
#include "stream_web_parse.h"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <ctime>
#include <map>
#include <set>

#include "stream_instance.h"
#include "stream_partitioner.h"
#include "stream_run.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/http/cookie.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/ws_protocol.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/http/key_bar.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/sse.h"
#include "../../shared/http/status.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/utf8.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace
{
namespace json = socketley::json;
namespace sse = socketley::http::sse;

constexpr size_t max_head = 16u << 10;
// A connection with no request and no stream is closed after this long, as the other HTTP runtimes close theirs.
constexpr int64_t idle_secs = 120;
constexpr size_t max_body = 8u << 20;
constexpr size_t max_conns = 4096;



std::string iso_time(int64_t ms)
{
    const time_t s = static_cast<time_t>(ms / 1000);
    struct tm tm{};
    gmtime_r(&s, &tm);
    char buf[96];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>(ms % 1000));
    return buf;
}

std::string q(std::string_view s)
{
    std::string out;
    json::quote_into(out, s);
    return out;
}


// A record's key or value given to v3 as {"type": BINARY|JSON|STRING, "data": ...}: its bytes, or false with `why`.
bool v3_data(const json::jvalue* v, std::string& out, bool& is_null, std::string& why)
{
    is_null = true;
    if (!v || v->k == json::jvalue::kind::null)
        return true;
    const std::string_view type = json::string_of(*v, "type");
    const json::jvalue* data = json::member(*v, "data");
    if (!data || data->k == json::jvalue::kind::null)
        return true;
    is_null = false;
    if (type == "BINARY")
    {
        if (data->k != json::jvalue::kind::string || !socketley::base64::decode(data->s, out))
        {
            why = "a BINARY key or value is base64";
            return false;
        }
        return true;
    }
    if (type == "STRING")
    {
        if (data->k != json::jvalue::kind::string)
        {
            why = "a STRING key or value is a JSON string";
            return false;
        }
        out = data->s;
        return true;
    }
    if (type.empty() || type == "JSON")
    {
        out.clear();
        json::write_into(out, *data);
        return true;
    }
    why = "the key or value type " + std::string(type) + " needs a schema registry; BINARY, JSON and STRING are taken";
    return false;
}

std::string data_json(std::string_view bytes)
{
    // JSON as it is, a UTF-8 string as a string, and other bytes as base64.
    json::jvalue v;
    json::json_policy any;
    any.object_root = false;
    if (!bytes.empty() && json::json_reader(bytes, any).document(v))
        return std::string(bytes);
    const bool text = socketley::utf8::valid(bytes) &&
                      std::none_of(bytes.begin(), bytes.end(), [](char ch) {
                          const auto u = static_cast<unsigned char>(ch);
                          return u < 0x20 && u != '\t' && u != '\n' && u != '\r';
                      });
    if (text)
        return q(bytes);
    return "{\"base64\":" + q(socketley::base64::encode(bytes)) + "}";
}
}   // namespace

web_front::web_front(stream_run& run)
    : m_run(run), m_http(run.m_loop, &run, run.m_owner, *this, max_conns)
{
}

web_front::~web_front()
{
    *m_alive = false;
}

bool web_front::start(uint16_t port, std::string& why)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_bar.reports_to(m_run.m_owner.shield_link());
    m_origins = socketley::http::cors::origins::parse(m_run.m_owner.get_origins());
    m_http.bound_requests();
    if (!m_http.listen_tcp(std::string_view(), port, m_run.m_shards > 1, true, why))
        return false;
    m_http.start_accepting();
    return true;
}

void web_front::stop() { m_http.stop(); }

bool web_front::on_cqe(io_request* req, struct io_uring_cqe* cqe) { return m_http.on_cqe(req, cqe); }

void web_front::on_loop_turn() { m_http.on_loop_turn(); }

size_t web_front::size() const { return m_http.size(); }

std::shared_ptr<socketley::http::server_conn> web_front::make_conn() { return std::make_shared<wconn>(); }

bool web_front::keeps_open(const socketley::http::server_conn& c) const
{
    const auto& w = static_cast<const wconn&>(c);
    return w.sse || (w.nats_ws && w.keep_alive);
}

void web_front::closing(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<wconn>(sc);
    if (!c->nats_ws)
        return;
    c->nats_ws = false;
    for (auto it = m_nats_ws.begin(); it != m_nats_ws.end(); ++it)
        if (it->second.lock() == c)
        {
            m_run.nats_ws_in(3, it->first, {}, nullptr);
            m_nats_ws.erase(it);
            break;
        }
}

void web_front::open_nats(const std::shared_ptr<wconn>& c, const web_request& rq)
{
    std::string up = rq.header("upgrade");
    std::transform(up.begin(), up.end(), up.begin(), [](unsigned char ch) { return std::tolower(ch); });
    const std::string key = rq.header("sec-websocket-key");
    if (up != "websocket" || key.empty())
        return respond(c, 426, R"({"error_code":426,"message":"/~nats is NATS over a WebSocket"})", "application/json",
                       "Upgrade: websocket\r\n");
    if (!m_run.m_owner.get_nats_port())
        return respond(c, 404, R"x({"error_code":404,"message":"the stream serves no NATS (--nats)"})x");
    const uint64_t id = m_next_ws++;
    m_nats_ws[id] = c;
    c->nats_ws = true;
    c->keep_alive = true;
    std::string o;
    ::ws_handshake_response_into(o, key);
    c->out += o;
    m_http.flush(c);
    m_run.nats_ws_in(1, id, {}, &c->acl_peer);
}

void web_front::nats_read(const std::shared_ptr<wconn>& c)
{
    uint64_t id = 0;
    for (const auto& [i, w] : m_nats_ws)
        if (w.lock() == c)
            id = i;
    std::string buf(std::string_view(c->in));
    size_t used = 0;
    std::string bytes;
    while (used < buf.size())
    {
        ::ws_frame_view f{};
        const auto r = ::ws_parse_frame_inplace(buf.data() + used, buf.size() - used, f);
        if (r == ::ws_parse::incomplete)
            break;
        if (r == ::ws_parse::invalid || !f.masked)
        {
            c->keep_alive = false;
            used = buf.size();
            break;
        }
        used += f.consumed;
        if (f.opcode == ::WS_OP_CLOSE)
        {
            ::ws_frame_close_into(c->out);
            c->keep_alive = false;
            used = buf.size();
            break;
        }
        if (f.opcode == ::WS_OP_PING)
            ::ws_frame_pong_into(c->out, std::string_view(f.payload_ptr, f.payload_len));
        else if (f.opcode <= ::WS_OP_BINARY)
            bytes.append(f.payload_ptr, f.payload_len);
    }
    c->in.consume(used);
    if (!bytes.empty() && id)
        m_run.nats_ws_in(2, id, bytes, nullptr);
    m_http.flush(c);
}

void web_front::nats_out(uint64_t id, std::string_view bytes, bool close)
{
    auto it = m_nats_ws.find(id);
    auto c = it == m_nats_ws.end() ? nullptr : it->second.lock();
    if (!c || c->dead)
        return;
    // A NATS client over the WebSocket that reads nothing is let go past nats_max_pending, as one on --nats is
    // (closing() tells shard 0's NATS front).
    if (!bytes.empty() && c->unsent() + bytes.size() > nats_max_pending)
    {
        m_http.close_conn(c);
        return;
    }
    if (!bytes.empty())
        ::ws_frame_binary_into(c->out, bytes);
    if (close)
    {
        ::ws_frame_close_into(c->out);
        c->keep_alive = false;
        c->nats_ws = false;
        m_nats_ws.erase(it);
    }
    m_http.flush(c);
}

bool web_front::written(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<wconn>(sc);
    if (!c->sse)
        return false;
    pump_sse(c);
    return true;
}

void web_front::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<wconn>(sc);
    if (c->nats_ws)
        return nats_read(c);
    while (socketley::http::conn_server::takes_more(*c))
    {
        if (c->nats_ws)
            return nats_read(c);
        socketley::http::request_view v;
        int status = 400;
        web_request rq;
        const int r = socketley::http::take_request(*c, max_head, max_body, v, status, [&](std::string_view f, std::string_view value) {
            const size_t colon = f.find(':');
            if (rq.fields.size() < 100)
                rq.fields.emplace_back(std::string(f.substr(0, colon)), std::string(value));
        }, [] { return true; });
        if (r == 0)
            break;
        if (r < 0)
        {
            c->keep_alive = false;
            respond(c, status, R"({"error_code":400,"message":"the request could not be read"})");
            break;
        }
        rq.method = std::string(v.method);
        rq.path = std::string(v.path);
        rq.query = std::string(v.query);
        rq.body = std::string(c->in.view(v.head_len, v.body_len));
        c->keep_alive = !v.close;
        c->in.consume(v.head_len + v.body_len);
        handle(c, std::move(rq));
    }
}

void web_front::respond(const std::shared_ptr<wconn>& c, int status, std::string_view body, std::string_view type,
                        std::string_view extra)
{
    std::string& o = c->out;
    o += "HTTP/1.1 " + std::to_string(status) + " " + socketley::http::status_text(status) + "\r\n";
    const auto relayed = [&] {
        if (!c->relayed)
            return false;
        auto done = std::move(c->relayed);
        c->relayed = nullptr;
        std::string all = std::move(o);
        o.clear();
        done(std::move(all));
        return true;
    };
    if (!body.empty() || status != 204)
        o.append("Content-Type: ").append(type).append("\r\n");
    o += "Content-Length: " + std::to_string(status == 204 ? 0 : body.size()) + "\r\n";
    o += c->cors;
    o.append(extra);
    o += c->keep_alive ? "\r\n" : "Connection: close\r\n\r\n";
    if (status != 204)
        o.append(body);
    if (relayed())
        return;
    m_http.flush(c);
}

void web_front::finish(const std::shared_ptr<wconn>& c)
{
    c->waiting = false;
    // A relayed request has no connection here to resume.
    if (c->fd < 0)
        return;
    m_http.resume(c);
}

void web_front::handle(const std::shared_ptr<wconn>& c, web_request rq)
{
    const std::string origin = rq.header("origin");
    const auto decided = socketley::http::cors::decide(m_origins, origin, true, {});
    c->cors = decided.headers;
    if (!decided.allowed)
    {
        respond(c, 403, R"({"error_code":403,"message":"this origin may not call the stream; --origins names those that may"})");
        return;
    }
    if (rq.method == "OPTIONS")
    {
        respond(c, 204, {}, {}, socketley::http::cors::preflight("GET, POST, DELETE", "Authorization, Content-Type, Last-Event-ID"));
        return;
    }
    // A webhook is let in by its signature, and nothing else of it signs in.
    if (rq.path.starts_with("/~in/"))
    {
        inbox(c, rq, rq.path.substr(5));
        return;
    }
    std::string_view cred;
    c->idp_sub.clear();
    c->groups.clear();
    // Wrong passwords, keys and tokens are counted per client, as every other sign-in's: ten in fifteen minutes bar it.
    c->client = socketley::http::key_bar::client(c->peer, rq.header("x-forwarded-for"));
    c->acl_peer = c->peer;
    c->admin = false;
    if (socketley::is_entrance_hop(c->peer))
    {
        // Behind the entrance the client is the hop it names last, which an ACL rule naming an address means.
        const std::string hop(http_last_forwarded_hop(rq.header("x-forwarded-for")));
        sockaddr_storage named{};
        if (::inet_pton(AF_INET, hop.c_str(), &reinterpret_cast<sockaddr_in*>(&named)->sin_addr) == 1)
            named.ss_family = AF_INET;
        else if (::inet_pton(AF_INET6, hop.c_str(), &reinterpret_cast<sockaddr_in6*>(&named)->sin6_addr) == 1)
            named.ss_family = AF_INET6;
        if (named.ss_family)
            c->acl_peer = named;
    }
    // NATS over a WebSocket signs in by its CONNECT, as on --nats, from the address found above.
    if (rq.path == "/~nats" && rq.method == "GET")
        return open_nats(c, rq);
    const std::string auth = rq.header("authorization");
    if (!auth.empty())
        if (const int64_t wait = m_bar.barred_for(c->client); wait > 0)
        {
            respond(c, 429, R"({"error_code":429,"message":"too many failed sign-ins from this address; wait"})",
                    "application/json", "Retry-After: " + std::to_string(wait) + "\r\n");
            return;
        }
    // A --keys key, as Bearer or as Basic name:secret, compared in constant time.
    const auto key_of = [this](std::string_view name, std::string_view secret) -> const socketley::service_key* {
        for (const auto& [n, k] : m_run.m_keys)
            if ((name.empty() || n == name) && socketley::crypto::secure_equal(k.secret, secret))
                return &k;
        return nullptr;
    };
    if (http_auth_credentials(auth, "bearer", cred) && !m_run.m_keys.empty())
        if (const socketley::service_key* k = key_of({}, cred))
        {
            c->principal = "User:" + k->name;
            c->admin = k->admin;
            return route(c, rq);
        }
    if (http_auth_credentials(auth, "bearer", cred) && (m_run.m_idp || !m_run.m_keys.empty()))
    {
        socketley::idp::session_verifier::who who;
        if (!m_run.m_idp || !m_run.m_idp->check_bearer(cred, who, true))
        {
            m_bar.missed(c->client);
            ++m_run.m_c.auth_failed;
            respond(c, 401, R"({"error_code":401,"message":"the token is not a key of --keys or one the idp gave a client of --idp-audience"})",
                    "application/json", "WWW-Authenticate: Bearer\r\n");
            return;
        }
        c->principal = "User:" + (who.service || who.username.empty() ? who.sub : who.username);
        c->admin = !who.service && who.admin;
        if (!who.service)
        {
            c->idp_sub = who.sub;
            c->idp_sid = who.sid;
            c->idp_signed_in_ms = who.issued_ms;
            c->groups = who.groups;
        }
        return route(c, rq);
    }
    if (http_auth_credentials(auth, "basic", cred) && (!m_run.m_owner.get_users().empty() || !m_run.m_keys.empty()))
    {
        std::string decoded;
        const size_t colon = socketley::base64::decode(cred, decoded) ? decoded.find(':') : std::string::npos;
        if (colon != std::string::npos && m_run.m_keys.contains(decoded.substr(0, colon)))
        {
            if (const socketley::service_key* k = key_of(decoded.substr(0, colon), std::string_view(decoded).substr(colon + 1)))
            {
                c->principal = "User:" + k->name;
                c->admin = k->admin;
                return route(c, rq);
            }
            m_bar.missed(c->client);
            ++m_run.m_c.auth_failed;
            respond(c, 401, R"({"error_code":401,"message":"the user or the password is not right"})", "application/json",
                    "WWW-Authenticate: Basic realm=\"stream\"\r\n");
            return;
        }
        if (colon == std::string::npos || !m_run.m_pool.enabled() || m_run.m_owner.get_users().empty())
        {
            m_bar.missed(c->client);
            ++m_run.m_c.auth_failed;
            respond(c, 401, R"({"error_code":401,"message":"Basic credentials are user:password"})", "application/json",
                    "WWW-Authenticate: Basic realm=\"stream\"\r\n");
            return;
        }
        const std::string user = decoded.substr(0, colon), password = decoded.substr(colon + 1);
        const std::string* hash = m_run.m_users.hash_of(user);
        auto matched = std::make_shared<bool>(false);
        c->waiting = true;
        socketley::http::conn_server::hold_in(*c);
        std::weak_ptr<wconn> weak = c;
        // scrypt costs tens of milliseconds, which the loop does not spend; a name nobody has costs the same.
        m_run.m_pool.submit(m_run.m_pool.next_lane(),
                            [h = hash ? *hash : m_run.m_stand_in_hash, password, matched] {
                                *matched = socketley::crypto::password_matches(h, password);
                            },
                            [this, alive = m_alive, weak, matched, known = hash != nullptr, user, rq = std::move(rq)] {
                                if (!*alive)
                                    return;
                                m_run.later([this, alive, weak, matched, known, user, rq] {
                                    auto cc = weak.lock();
                                    if (!*alive || !cc || cc->dead)
                                        return;
                                    socketley::http::conn_server::release_in(*cc);
                                    if (*matched && known)
                                    {
                                        cc->principal = "User:" + user;
                                        cc->admin = m_run.m_users.is_admin(user);
                                        route(cc, rq);
                                    }
                                    else
                                    {
                                        m_bar.missed(cc->client);
                                        ++m_run.m_c.auth_failed;
                                        respond(cc, 401, R"({"error_code":401,"message":"the user or the password is not right"})",
                                                "application/json", "WWW-Authenticate: Basic realm=\"stream\"\r\n");
                                    }
                                    if (!cc->sse)
                                        finish(cc);
                                });
                            });
        return;
    }
    if (m_run.m_idp)
    {
        socketley::idp::session_verifier::who who;
        if (const std::string cookies = rq.header("cookie"); !cookies.empty() && m_run.m_idp->check(cookies, who))
        {
            c->principal = "User:" + (who.username.empty() ? who.sub : who.username);
            c->admin = who.admin;
            c->idp_sub = who.sub;
            c->idp_sid = who.sid;
            c->idp_signed_in_ms = who.issued_ms;
            c->groups = who.groups;
            return route(c, rq);
        }
    }
    if (m_run.m_owner.get_anonymous())
    {
        c->principal = "User:ANONYMOUS";
        return route(c, rq);
    }
    respond(c, 401, R"({"error_code":401,"message":"sign in: Basic with a --users account, or a Bearer token of --idp"})",
            "application/json",
            !m_run.m_owner.get_users().empty() ? "WWW-Authenticate: Basic realm=\"stream\"\r\n" : "WWW-Authenticate: Bearer\r\n");
}

bool web_front::permits(const wconn& c, acl_op op, acl_resource kind, std::string_view name) const
{
    return m_run.may_as(c.principal, c.acl_peer, op, kind, name, c.groups.empty() ? nullptr : &c.groups);
}

void web_front::route(const std::shared_ptr<wconn>& c, const web_request& rq)
{
    const std::string_view path = rq.path;
    if (path.starts_with("/~sse/") && rq.method == "GET")
        return open_sse(c, rq, std::string(path.substr(6)));
    if (path == "/v3" || path.starts_with("/v3/"))
        return v3(c, rq, path.substr(3));
    if (path == "/topics" || path.starts_with("/topics/"))
        return v2_topics(c, rq, path.substr(7));
    if (path.starts_with("/consumers/"))
        return v2_consumers(c, rq, path.substr(11));
    if (path == "/brokers" && rq.method == "GET")
    {
        std::string body = "{\"brokers\":[";
        const uint32_t n = m_run.m_one_broker ? 1 : m_run.m_shards;
        for (uint32_t s = 0; s < n; ++s)
            body += (s ? "," : "") + std::to_string(m_run.broker_id(s));
        return respond(c, 200, body + "]}", "application/vnd.kafka.v2+json");
    }
    if (path == "/" && rq.method == "GET")
        return respond(c, 200, "{}", "application/vnd.kafka.v2+json");
    respond(c, 404, R"({"error_code":404,"message":"HTTP 404 Not Found"})");
}

// ─── REST Proxy ─────────────────────────────────────────────────────────────

std::string web_front::v3_cluster() const
{
    const std::string id = m_run.m_cluster_id;
    const std::string base = "/v3/clusters/" + id;
    std::string o = "{\"kind\":\"KafkaCluster\",\"metadata\":{\"self\":" + q(base) + ",\"resource_name\":" +
                    q("crn:///kafka=" + id) + "},\"cluster_id\":" + q(id);
    o += ",\"controller\":{\"related\":" + q(base + "/brokers/0") + "}";
    for (const char* rel : {"acls", "brokers", "broker_configs", "consumer_groups", "topics", "partition_reassignments"})
        o += ",\"" + std::string(rel) + "\":{\"related\":" + q(base + "/" + (std::string(rel) == "partition_reassignments" ? "topics/-/partitions/-/reassignment" : rel)) + "}";
    return o + "}";
}

std::string web_front::v3_topic(std::string_view name) const
{
    const topic_meta* t = m_run.m_topics.find(name);
    const std::string id = m_run.m_cluster_id;
    const std::string self = "/v3/clusters/" + id + "/topics/" + std::string(name);
    std::string o = "{\"kind\":\"KafkaTopic\",\"metadata\":{\"self\":" + q(self) + ",\"resource_name\":" +
                    q("crn:///kafka=" + id + "/topic=" + std::string(name)) + "},\"cluster_id\":" + q(id) +
                    ",\"topic_name\":" + q(name) + ",\"is_internal\":" + (t && t->internal ? "true" : "false") +
                    ",\"replication_factor\":1,\"partitions_count\":" + std::to_string(t ? t->owners.size() : 0);
    o += ",\"partitions\":{\"related\":" + q(self + "/partitions") + "},\"configs\":{\"related\":" + q(self + "/configs") +
         "},\"partition_reassignments\":{\"related\":" + q(self + "/partitions/-/reassignment") +
         "},\"authorized_operations\":[]}";
    return o;
}

void web_front::v3(const std::shared_ptr<wconn>& c, const web_request& rq, std::string_view rest)
{
    const auto not_found = [&](std::string msg) {
        respond(c, 404, "{\"error_code\":404,\"message\":" + q(msg) + "}");
    };
    const auto may = [&](acl_op op, acl_resource kind, std::string_view name) {
        return permits(*c, op, kind, name);
    };
    if (rest == "/clusters" || rest == "/clusters/")
    {
        if (rq.method != "GET")
            return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})");
        return respond(c, 200, "{\"kind\":\"KafkaClusterList\",\"metadata\":{\"self\":\"/v3/clusters\",\"next\":null},\"data\":[" +
                                   v3_cluster() + "]}");
    }
    if (!rest.starts_with("/clusters/"))
        return not_found("HTTP 404 Not Found");
    rest.remove_prefix(10);
    const size_t slash = rest.find('/');
    const std::string_view id = rest.substr(0, slash);
    rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash);
    if (id != m_run.m_cluster_id)
        return not_found("Cluster " + std::string(id) + " cannot be found.");
    if (rest.empty() || rest == "/")
        return respond(c, 200, v3_cluster());
    if (rest == "/topics" || rest == "/topics/")
    {
        if (rq.method == "GET")
        {
            std::string body = "{\"kind\":\"KafkaTopicList\",\"metadata\":{\"self\":" +
                               q("/v3/clusters/" + std::string(id) + "/topics") + ",\"next\":null},\"data\":[";
            bool first = true;
            for (const auto& [name, t] : m_run.m_topics.all())
            {
                if (t.internal || !may(acl_op::describe, acl_resource::topic, name))
                    continue;
                body += (first ? "" : ",") + v3_topic(name);
                first = false;
            }
            return respond(c, 200, body + "]}");
        }
        if (rq.method != "POST")
            return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})");
        json::jvalue doc;
        if (!json::json_reader(rq.body).document(doc) || json::string_of(doc, "topic_name").empty())
            return respond(c, 400, R"({"error_code":400,"message":"a topic is {\"topic_name\": ..., \"partitions_count\": ...}"})");
        const std::string name(json::string_of(doc, "topic_name"));
        if (!may(acl_op::create, acl_resource::topic, name) && !may(acl_op::create, acl_resource::cluster, "kafka-cluster"))
            return respond(c, 403, R"({"error_code":40301,"message":"not authorized to create the topic"})");
        if (topic_is_daemons(name))
            return respond(c, 400, R"({"error_code":40002,"message":"a topic named __ or socketley. is the broker's own"})");
        const int64_t parts = json::int_of(doc, "partitions_count", -1);
        std::string lines;
        if (const json::jvalue* cfg = json::member(doc, "configs"); cfg && cfg->k == json::jvalue::kind::array)
            for (const auto& e : cfg->items)
            {
                // The settings go to shard 0 a line each, so a name or value holding a line end would be two of them.
                const auto one_line = [](std::string_view s) {
                    return std::none_of(s.begin(), s.end(), [](char ch) { return static_cast<unsigned char>(ch) < 0x20; });
                };
                if (json::string_of(e, "name").empty() || json::string_of(e, "name").find('=') != std::string_view::npos ||
                    !one_line(json::string_of(e, "name")) || !one_line(json::string_of(e, "value")))
                    return respond(c, 400, R"({"error_code":40002,"message":"a setting's name and value hold no control character, its name no ="})");
                // A source or an inbox names an address, a file or a secret: the operator's, set with the CLI.
                if (config_is_operators(json::string_of(e, "name")))
                    return respond(c, 403, "{\"error_code\":40301,\"message\":" +
                                               q(std::string(json::string_of(e, "name")) + " is the operator's: socketley <stream> topic create --config") + "}");
                lines += std::string(json::string_of(e, "name")) + "=" + std::string(json::string_of(e, "value")) + "\n";
            }
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::topic_create));
        w.bytes(name);
        w.u32(static_cast<uint32_t>(parts < 0 ? 0 : parts));
        w.bytes(lines);
        c->waiting = true;
        std::weak_ptr<wconn> weak = c;
        m_run.ask(0, w.take(), [this, weak, name](bool ok, std::string_view reply) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (!ok)
                respond(cc, 503, R"({"error_code":503,"message":"shard 0, which makes topics, did not answer"})");
            else if (reply.starts_with("error: "))
                respond(cc, reply.find("exists") != std::string_view::npos ? 409 : 400,
                        "{\"error_code\":" + std::string(reply.find("exists") != std::string_view::npos ? "40002" : "400") +
                            ",\"message\":" + q(reply.substr(7)) + "}");
            else
            {
                // The topics file has the topic now; this shard reads it again if shard 0 told it already.
                m_run.topics_changed();
                respond(cc, 201, v3_topic(name));
            }
            finish(cc);
        });
        return;
    }
    if (!rest.starts_with("/topics/"))
        return not_found("HTTP 404 Not Found");
    rest.remove_prefix(8);
    const size_t s2 = rest.find('/');
    const std::string topic(rest.substr(0, s2));
    rest = s2 == std::string_view::npos ? std::string_view{} : rest.substr(s2);
    const topic_meta* t = m_run.m_topics.find(topic);
    if (!t || t->internal || !may(acl_op::describe, acl_resource::topic, topic))
        return respond(c, 404, R"({"error_code":40403,"message":"This server does not host this topic-partition."})");
    if (rest.empty() || rest == "/")
    {
        if (rq.method == "GET")
            return respond(c, 200, v3_topic(topic));
        if (rq.method != "DELETE")
            return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})");
        // Deleting is an administrator's, as over Kafka: the ACL file's say, or without one an admin account's.
        if (m_run.m_owner.get_acl().empty() ? !c->admin : !may(acl_op::del, acl_resource::topic, topic))
            return respond(c, 403, R"({"error_code":40301,"message":"not authorized to delete the topic"})");
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::topic_delete));
        w.bytes(topic);
        c->waiting = true;
        std::weak_ptr<wconn> weak = c;
        m_run.ask(0, w.take(), [this, weak](bool ok, std::string_view reply) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (!ok || reply.starts_with("error: "))
                respond(cc, ok ? 400 : 503, "{\"error_code\":400,\"message\":" + q(ok ? reply.substr(7) : "shard 0 did not answer") + "}");
            else
            {
                m_run.topics_changed();
                respond(cc, 204, {});
            }
            finish(cc);
        });
        return;
    }
    if (rest == "/partitions" && rq.method == "GET")
    {
        const std::string base = "/v3/clusters/" + m_run.m_cluster_id + "/topics/" + topic + "/partitions";
        std::string body = "{\"kind\":\"KafkaPartitionList\",\"metadata\":{\"self\":" + q(base) + ",\"next\":null},\"data\":[";
        for (size_t p = 0; p < t->owners.size(); ++p)
        {
            const std::string self = base + "/" + std::to_string(p);
            const int32_t leader = m_run.leader_broker(t->owners[p]);
            body += (p ? "," : "") + std::string("{\"kind\":\"KafkaPartition\",\"metadata\":{\"self\":") + q(self) +
                    "},\"cluster_id\":" + q(m_run.m_cluster_id) + ",\"topic_name\":" + q(topic) +
                    ",\"partition_id\":" + std::to_string(p) + ",\"leader\":{\"related\":" +
                    q("/v3/clusters/" + m_run.m_cluster_id + "/brokers/" + std::to_string(leader)) +
                    "},\"replicas\":{\"related\":" + q(self + "/replicas") + "},\"reassignment\":{\"related\":" +
                    q(self + "/reassignment") + "}}";
        }
        return respond(c, 200, body + "]}");
    }
    if (rest == "/records" && rq.method == "POST")
    {
        // One record, or several one after another (the streaming mode), each answered in its turn.
        std::vector<to_produce> recs;
        for (const std::string_view one : json_records(rq.body))
        {
            auto& r = recs.emplace_back();
            json::jvalue doc;
            if (!json::json_reader(one).document(doc))
            {
                r.refused = "a record is a JSON object";
                continue;
            }
            r.partition = static_cast<int32_t>(json::int_of(doc, "partition_id", -1));
            std::string why;
            if (!v3_data(json::member(doc, "key"), r.key, r.key_null, why) ||
                !v3_data(json::member(doc, "value"), r.value, r.value_null, why))
                r.refused = why;
            if (const json::jvalue* hs = json::member(doc, "headers"); hs && hs->k == json::jvalue::kind::array)
                for (const auto& h : hs->items)
                {
                    std::string v;
                    if (!socketley::base64::decode(json::string_of(h, "value"), v))
                        r.refused = "a header's value is base64";
                    r.headers.emplace_back(std::string(json::string_of(h, "name")), std::move(v));
                }
        }
        if (recs.empty())
            return respond(c, 400, R"({"error_code":400,"message":"no record was sent"})");
        const std::string cluster = m_run.m_cluster_id;
        produce(c, topic, std::move(recs), [this, topic, cluster](const std::shared_ptr<wconn>& cc, const std::vector<produced>& out) {
            std::string body;
            for (const auto& p : out)
            {
                if (!body.empty())
                    body += "\n";
                if (p.error)
                    body += "{\"error_code\":" + std::to_string(p.error) + ",\"message\":" + q(p.message) + "}";
                else
                    body += "{\"error_code\":200,\"cluster_id\":" + q(cluster) + ",\"topic_name\":" + q(topic) +
                            ",\"partition_id\":" + std::to_string(p.partition) + ",\"offset\":" + std::to_string(p.offset) +
                            ",\"timestamp\":" + q(iso_time(p.timestamp)) + "}";
            }
            respond(cc, out.size() == 1 && out[0].error ? out[0].error : 200, body);
        });
        return;
    }
    not_found("HTTP 404 Not Found");
}

void web_front::v2_topics(const std::shared_ptr<wconn>& c, const web_request& rq, std::string_view rest)
{
    const std::string type = "application/vnd.kafka.v2+json";
    const auto may = [&](acl_op op, acl_resource kind, std::string_view name) {
        return permits(*c, op, kind, name);
    };
    if (rest.empty() || rest == "/")
    {
        std::string body = "[";
        bool first = true;
        for (const auto& [name, t] : m_run.m_topics.all())
            if (!t.internal && may(acl_op::describe, acl_resource::topic, name))
            {
                body += (first ? "" : ",") + q(name);
                first = false;
            }
        return respond(c, 200, body + "]", type);
    }
    rest.remove_prefix(1);
    const size_t slash = rest.find('/');
    const std::string topic(rest.substr(0, slash));
    rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash);
    const topic_meta* t = m_run.m_topics.find(topic);
    if (!t || t->internal || !may(acl_op::describe, acl_resource::topic, topic))
        return respond(c, 404, R"({"error_code":40401,"message":"Topic not found."})", type);
    // A partition as the REST Proxy writes one: its leader and its replicas.
    const auto partition_json = [&](size_t p) {
        const int32_t b = m_run.leader_broker(t->owners[p]);
        return "{\"partition\":" + std::to_string(p) + ",\"leader\":" + std::to_string(b) + ",\"replicas\":[{\"broker\":" +
               std::to_string(b) + ",\"leader\":true,\"in_sync\":true}]}";
    };
    // GET /topics/<t>/partitions: every partition, as the REST Proxy lists them.
    if (rest == "/partitions")
    {
        if (rq.method != "GET")
            return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})", type);
        std::string body = "[";
        for (size_t p = 0; p < t->owners.size(); ++p)
            body += (p ? "," : "") + partition_json(p);
        return respond(c, 200, body + "]", type);
    }
    int32_t fixed = -1;
    bool offsets = false;
    if (rest.starts_with("/partitions/"))
    {
        std::string_view p = rest.substr(12);
        if (p.ends_with("/offsets"))
        {
            p.remove_suffix(8);
            offsets = true;
        }
        int32_t v = -1;
        const auto [end, ec] = std::from_chars(p.data(), p.data() + p.size(), v);
        if (ec != std::errc() || end != p.data() + p.size() || v < 0 || static_cast<size_t>(v) >= t->owners.size())
            return respond(c, 404, R"({"error_code":40402,"message":"Partition not found."})", type);
        fixed = v;
        rest = {};
    }
    if (!rest.empty())
        return respond(c, 404, R"({"error_code":404,"message":"HTTP 404 Not Found"})", type);
    // GET /topics/<t>/partitions/<p>: the one partition; .../offsets: its first offset and the next one to be written,
    // asked of the shard that leads it.
    if (fixed >= 0 && rq.method == "GET" && !offsets)
        return respond(c, 200, partition_json(static_cast<size_t>(fixed)), type);
    if (offsets)
    {
        if (rq.method != "GET")
            return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})", type);
        const auto answer_offsets = [this, type](const std::shared_ptr<wconn>& cc, int64_t begin, int64_t end) {
            respond(cc, 200, "{\"beginning_offset\":" + std::to_string(begin) + ",\"end_offset\":" + std::to_string(end) + "}",
                    type);
        };
        const uint32_t owner = m_run.shard_of_owner(t->owners[static_cast<size_t>(fixed)]);
        if (owner == m_run.m_shard)
        {
            partition* local = m_run.local(topic, fixed);
            if (!local || !local->log)
                return respond(c, 404, R"({"error_code":40402,"message":"Partition not found."})", type);
            return answer_offsets(c, local->log->start(), local->log->high_watermark());
        }
        std::weak_ptr<wconn> weak = c;
        m_run.ask(owner, socketley::stream::command(verb::partitions),
                  [this, weak, topic, fixed, type, answer_offsets](bool ok, std::string_view reply) {
                      auto cc = weak.lock();
                      if (!cc || cc->dead)
                          return;
                      const std::string head = topic + "\t" + std::to_string(fixed) + "\t";
                      for (size_t at = 0; ok && at < reply.size();)
                      {
                          size_t nl = reply.find('\n', at);
                          if (nl == std::string_view::npos)
                              nl = reply.size();
                          const std::string_view line = reply.substr(at, nl - at);
                          at = nl + 1;
                          if (!line.starts_with(head))
                              continue;
                          // topic, partition, shard, start, high watermark, ...
                          std::vector<std::string_view> f;
                          for (size_t a = 0; a <= line.size();)
                          {
                              size_t tab = line.find('\t', a);
                              if (tab == std::string_view::npos)
                                  tab = line.size();
                              f.push_back(line.substr(a, tab - a));
                              a = tab + 1;
                          }
                          int64_t b = -1, e = -1;
                          if (f.size() > 4)
                          {
                              std::from_chars(f[3].data(), f[3].data() + f[3].size(), b);
                              std::from_chars(f[4].data(), f[4].data() + f[4].size(), e);
                          }
                          if (b >= 0 && e >= 0)
                              return answer_offsets(cc, b, e);
                          break;
                      }
                      respond(cc, 503, R"({"error_code":50302,"message":"the partition's leader did not answer"})", type);
                  });
        return;
    }
    if (rq.method == "GET")
    {
        // Every setting the topic has in effect, its defaults among them, as the REST Proxy gives Kafka's (and as
        // DescribeConfigs gives them here); then the stream's own settings beside them. A secret is not told.
        std::string body = "{\"name\":" + q(topic) + ",\"configs\":{";
        bool first = true;
        std::set<std::string_view> told;
        for (const auto& key : topic_config_keys())
        {
            if (config_is_secret(key.name))
                continue;
            body += (first ? "" : ",") + q(key.name) + ":" + q(config_value(*t, m_run.m_defaults, key));
            first = false;
            told.insert(key.name);
        }
        for (const auto& [k, v] : t->configs)
        {
            if (config_is_secret(k) || told.contains(k))
                continue;
            body += (first ? "" : ",") + q(k) + ":" + q(v);
            first = false;
        }
        body += "},\"partitions\":[";
        for (size_t p = 0; p < t->owners.size(); ++p)
        {
            const int32_t b = m_run.leader_broker(t->owners[p]);
            body += std::string(body.back() == '[' ? "" : ",") + "{\"partition\":" + std::to_string(p) + ",\"leader\":" +
                    std::to_string(b) + ",\"replicas\":[{\"broker\":" + std::to_string(b) + ",\"leader\":true,\"in_sync\":true}]}";
        }
        return respond(c, 200, body + "]}", type);
    }
    if (rq.method != "POST")
        return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})", type);
    const std::string ctype = rq.header("content-type");
    const bool binary = ctype.find("vnd.kafka.binary") != std::string::npos;
    if (ctype.find("avro") != std::string::npos || ctype.find("protobuf") != std::string::npos ||
        ctype.find("jsonschema") != std::string::npos)
        return respond(c, 415, R"({"error_code":415,"message":"a format with a schema needs a schema registry; json and binary are taken"})", type);
    json::jvalue doc;
    const json::jvalue* records = nullptr;
    if (!json::json_reader(rq.body).document(doc) || !(records = json::member(doc, "records")) ||
        records->k != json::jvalue::kind::array)
        return respond(c, 422, R"({"error_code":42201,"message":"the body is {\"records\": [...]}"})", type);
    std::vector<to_produce> recs;
    for (const auto& one : records->items)
    {
        auto& r = recs.emplace_back();
        r.partition = fixed >= 0 ? fixed : static_cast<int32_t>(json::int_of(one, "partition", -1));
        const auto take = [&](std::string_view name, std::string& out, bool& is_null) {
            const json::jvalue* v = json::member(one, name);
            is_null = !v || v->k == json::jvalue::kind::null;
            if (is_null)
                return;
            if (binary)
            {
                if (v->k != json::jvalue::kind::string || !socketley::base64::decode(v->s, out))
                    r.refused = "a binary key or value is base64";
            }
            else
                json::write_into(out, *v);
        };
        take("key", r.key, r.key_null);
        take("value", r.value, r.value_null);
    }
    produce(c, topic, std::move(recs), [this, type](const std::shared_ptr<wconn>& cc, const std::vector<produced>& out) {
        std::string body = "{\"key_schema_id\":null,\"value_schema_id\":null,\"offsets\":[";
        for (size_t i = 0; i < out.size(); ++i)
        {
            const auto& p = out[i];
            body += (i ? "," : "") + std::string("{\"partition\":") + (p.error ? "null" : std::to_string(p.partition)) +
                    ",\"offset\":" + (p.error ? "null" : std::to_string(p.offset)) + ",\"error_code\":" +
                    (p.error ? std::to_string(p.error) : "null") + ",\"error\":" + (p.error ? q(p.message) : "null") + "}";
        }
        respond(cc, 200, body + "]}", type);
    });
}

void web_front::serve_relayed(std::string principal, bool admin, const sockaddr_storage& peer, web_request rq,
                              bool keep_alive, std::string cors, std::function<void(std::string)> done)
{
    auto c = std::make_shared<wconn>();
    c->fd = -1;
    c->principal = std::move(principal);
    stream_run::split_groups(c->principal, c->groups);
    c->admin = admin;
    c->acl_peer = peer;
    c->keep_alive = keep_alive;
    c->cors = std::move(cors);
    c->relayed = std::move(done);
    m_relayed.push_back(c);
    std::erase_if(m_relayed, [](const auto& w) { return !w->relayed; });
    v2_consumers(c, rq, std::string_view(rq.path).substr(11));
}

void web_front::v2_consumers(const std::shared_ptr<wconn>& c, const web_request& in, std::string_view rest)
{
    const std::string type = "application/vnd.kafka.v2+json";
    web_request rq = in;
    const std::string path_copy(rest);
    rest = path_copy;
    const size_t slash = rest.find('/');
    const std::string group(rest.substr(0, slash));
    rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash);
    if (group.empty() || !permits(*c, acl_op::read, acl_resource::group, group))
        return respond(c, 403, R"({"error_code":40301,"message":"Not authorized to access group."})", type);
    // An instance lives on one shard, the one its group and name hash to, whichever shard its requests come to (the
    // shards share the --web port): a request for another's is passed on and its answer passed back.
    if (m_run.m_shards > 1 && c->fd >= 0)
    {
        std::string id;
        if (rest.empty() || rest == "/")
        {
            json::jvalue d;
            if (!rq.body.empty() && json::json_reader(rq.body).document(d))
                id = std::string(json::string_of(d, "name"));
            if (id.empty())
            {
                // Named here, so the shard it hashes to is known before it is made.
                id = "rest-consumer-" + socketley::random_hex(8);
                const size_t brace = rq.body.find('{');
                const bool empty_obj = rq.body.find_first_not_of(" \t\r\n{}") == std::string::npos;
                rq.body = brace == std::string::npos || empty_obj ? "{\"name\":" + q(id) + "}"
                                                                 : rq.body.substr(0, brace + 1) + "\"name\":" + q(id) + "," +
                                                                       rq.body.substr(brace + 1);
            }
        }
        else if (rest.starts_with("/instances/"))
            id = std::string(rest.substr(11, rest.find('/', 11) == std::string_view::npos ? std::string_view::npos
                                                                                          : rest.find('/', 11) - 11));
        const auto owner = static_cast<uint32_t>(internal_partition_of(group + "/" + id, m_run.m_shards));
        if (!id.empty() && owner != m_run.m_shard)
        {
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::web_consumer));
            w.bytes(stream_run::with_groups(c->principal, c->groups));
            w.flag(c->admin);
            w.bytes(std::string_view(reinterpret_cast<const char*>(&c->acl_peer), sizeof c->acl_peer));
            w.bytes(rq.method);
            w.bytes("/consumers/" + group + std::string(rest));
            w.bytes(rq.query);
            w.bytes(rq.body);
            w.bytes(rq.header("accept"));
            w.bytes(rq.header("content-type"));
            w.flag(c->keep_alive);
            w.bytes(c->cors);
            c->waiting = true;
            std::weak_ptr<wconn> weak = c;
            m_run.ask(owner, w.take(), [this, weak](bool ok, std::string_view reply) {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                if (!ok || !reply.starts_with("HTTP/1.1 "))
                    respond(cc, 503, R"({"error_code":50301,"message":"the shard that keeps this consumer instance did not answer"})",
                            "application/vnd.kafka.v2+json");
                else
                {
                    cc->out.append(reply);
                    m_http.flush(cc);
                }
                finish(cc);
            });
            return;
        }
    }
    json::jvalue doc;
    const bool has_body = !rq.body.empty() && json::json_reader(rq.body).document(doc);
    if (rest.empty() || rest == "/")
    {
        if (rq.method != "POST")
            return respond(c, 405, R"({"error_code":405,"message":"HTTP 405 Method Not Allowed"})", type);
        rest_consumer rc;
        rc.group = group;
        rc.principal = c->principal;
        if (has_body)
        {
            if (const auto n = json::string_of(doc, "name"); !n.empty())
                rc.id = std::string(n);
            if (const auto f = json::string_of(doc, "format"); !f.empty())
                rc.format = std::string(f);
            if (const auto r = json::string_of(doc, "auto.offset.reset"); r == "earliest" || r == "latest")
                rc.reset = std::string(r);
            if (const auto a = json::string_of(doc, "auto.commit.enable"); a == "false")
                rc.auto_commit = false;
        }
        if (rc.format != "binary" && rc.format != "json")
            return respond(c, 422, R"({"error_code":42204,"message":"format is binary or json; one with a schema needs a schema registry"})", type);
        if (rc.id.empty())
            rc.id = "rest-consumer-" + socketley::random_hex(8);
        const std::string key = group + "/" + rc.id;
        if (m_consumers.contains(key))
            return respond(c, 409, R"({"error_code":40902,"message":"Consumer with specified consumer ID already exists in the specified consumer group."})", type);
        if (m_consumers.size() >= 1000)
            return respond(c, 429, R"({"error_code":42901,"message":"too many consumer instances on this shard"})", type);
        rc.last_used_ms = wall::now_ms_coarse();
        const std::string base = "/consumers/" + group + "/instances/" + rc.id;
        const std::string id = rc.id;
        m_consumers.emplace(key, std::move(rc));
        return respond(c, 200, "{\"instance_id\":" + q(id) + ",\"base_uri\":" + q(base) + "}", type);
    }
    if (!rest.starts_with("/instances/"))
        return respond(c, 404, R"({"error_code":404,"message":"HTTP 404 Not Found"})", type);
    rest.remove_prefix(11);
    const size_t s2 = rest.find('/');
    const std::string id(rest.substr(0, s2));
    rest = s2 == std::string_view::npos ? std::string_view{} : rest.substr(s2);
    auto it = m_consumers.find(group + "/" + id);
    if (it == m_consumers.end() || it->second.principal != c->principal)
        return respond(c, 404, R"({"error_code":40403,"message":"Consumer instance not found."})", type);
    rest_consumer& rc = it->second;
    rc.last_used_ms = wall::now_ms_coarse();
    if (rest.empty() && rq.method == "DELETE")
    {
        m_consumers.erase(it);
        return respond(c, 204, "", type);
    }
    if (rest == "/subscription")
    {
        if (rq.method == "GET")
        {
            std::string body = "{\"topics\":[";
            for (size_t i = 0; i < rc.topics.size(); ++i)
                body += (i ? "," : "") + q(rc.topics[i]);
            return respond(c, 200, body + "]}", type);
        }
        if (rq.method == "DELETE")
        {
            rc.topics.clear();
            rc.pos.clear();
            return respond(c, 204, "", type);
        }
        const json::jvalue* topics = has_body ? json::member(doc, "topics") : nullptr;
        if (rq.method != "POST" || !topics || topics->k != json::jvalue::kind::array)
            return respond(c, 422, R"({"error_code":42201,"message":"the body is {\"topics\": [...]}"})", type);
        rc.topics.clear();
        for (const auto& t : topics->items)
            if (t.k == json::jvalue::kind::string)
            {
                if (!m_run.m_topics.find(t.s))
                    return respond(c, 404, R"({"error_code":40401,"message":"Topic not found."})", type);
                if (!permits(*c, acl_op::read, acl_resource::topic, t.s))
                    return respond(c, 403, R"({"error_code":40301,"message":"Not authorized to access topics."})", type);
                rc.topics.push_back(t.s);
            }
        return respond(c, 204, "", type);
    }
    if (rest == "/records" && rq.method == "GET")
    {
        size_t max_bytes = 64u << 10;
        if (const std::string mb = query_param(rq.query, "max_bytes"); !mb.empty())
            max_bytes = std::clamp<size_t>(std::strtoull(mb.c_str(), nullptr, 10), 1024, 64u << 20);
        return v2_records(c, rc, max_bytes);
    }
    // Commits: what a body names (each offset the last consumed, as the REST Proxy takes it), or every position read.
    if (rest == "/offsets" && rq.method == "POST")
    {
        std::vector<std::tuple<std::string, int32_t, int64_t>> commits;
        const json::jvalue* offs = has_body ? json::member(doc, "offsets") : nullptr;
        // Only for what the instance subscribed, whose topics its principal was let read then: a commit for any
        // other name would write the group's offsets for a topic it may not read, or one that is none.
        const auto subscribed = [&](std::string_view topic, int64_t part) {
            const topic_meta* tm = m_run.m_topics.find(topic);
            return tm && part >= 0 && static_cast<size_t>(part) < tm->owners.size() &&
                   std::find(rc.topics.begin(), rc.topics.end(), topic) != rc.topics.end();
        };
        if (offs && offs->k == json::jvalue::kind::array)
        {
            for (const auto& o : offs->items)
            {
                const int64_t part = json::int_of(o, "partition", 0), off = json::int_of(o, "offset", -1);
                if (!subscribed(json::string_of(o, "topic"), part) || off < 0 || off == INT64_MAX)
                    return respond(c, 422, R"({"error_code":42202,"message":"an offset is committed for a partition of a topic the instance subscribed"})", type);
                commits.emplace_back(std::string(json::string_of(o, "topic")), static_cast<int32_t>(part), off + 1);
            }
        }
        else
            for (const auto& [tp, next] : rc.pos)
                if (next >= 0)
                    commits.emplace_back(tp.first, tp.second, next);
        // Answered once every commit is in, so a client that commits and then asks its offsets reads what it committed:
        // as Confluent's REST Proxy, whose commitOffsets commits synchronously and answers 200 with {"offsets":[]}
        // (kafka-rest c975951357b3, v2/ConsumersResource.commitOffsets, v2/KafkaConsumerState.commitOffsets). A
        // commit a shard refused, or did not answer within the channel's time, is an error, not that answer.
        if (commits.empty())
            return respond(c, 200, R"({"offsets":[]})", type);
        struct waiting
        {
            size_t left;
            bool failed{false};
        };
        auto left = std::make_shared<waiting>(waiting{commits.size()});
        std::weak_ptr<wconn> weak = c;
        for (const auto& [t, p, off] : commits)
        {
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::commit));
            w.bytes(rc.group);
            w.bytes(t);
            w.u32(static_cast<uint32_t>(p));
            w.u64(static_cast<uint64_t>(off));
            w.bytes(std::string());
            m_run.ask(m_run.m_shard, w.take(), [this, weak, left, type](bool ok, std::string_view reply) {
                left->failed = left->failed || !ok || reply.starts_with("error");
                if (--left->left > 0)
                    return;
                if (auto cc = weak.lock(); cc && !cc->dead)
                    respond(cc, left->failed ? 500 : 200,
                            left->failed ? R"({"error_code":50002,"message":"the offsets were not committed"})"
                                         : R"({"offsets":[]})",
                            type);
            });
        }
        return;
    }
    // The group's committed offsets of the partitions a body names (GET with a body, as the REST Proxy has it), asked of
    // the group's coordinator; -1001 for a partition with none.
    if (rest == "/offsets" && rq.method == "GET")
    {
        const json::jvalue* list = has_body ? json::member(doc, "partitions") : nullptr;
        if (!list || list->k != json::jvalue::kind::array)
            return respond(c, 422, R"({"error_code":42201,"message":"the body names the partitions"})", type);
        std::vector<std::pair<std::string, int32_t>> want;
        for (const auto& o : list->items)
        {
            const std::string topic(json::string_of(o, "topic"));
            const int64_t part = json::int_of(o, "partition", -1);
            const topic_meta* tm = m_run.m_topics.find(topic);
            if (!tm || part < 0 || static_cast<size_t>(part) >= tm->owners.size() ||
                std::find(rc.topics.begin(), rc.topics.end(), topic) == rc.topics.end())
                return respond(c, 422, R"({"error_code":42202,"message":"offsets are asked for partitions of a topic the instance subscribed"})", type);
            want.emplace_back(topic, static_cast<int32_t>(part));
        }
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::lag));
        w.bytes(rc.group);
        std::weak_ptr<wconn> weak = c;
        m_run.ask(m_run.coordinator_shard(rc.group), w.take(),
                  [this, weak, want = std::move(want), group = rc.group, type](bool ok, std::string_view reply) {
                      auto cc = weak.lock();
                      if (!cc || cc->dead)
                          return;
                      // group, topic, partition, committed, end: a line each.
                      std::map<std::pair<std::string, int32_t>, int64_t> committed;
                      for (size_t at = 0; ok && at < reply.size();)
                      {
                          size_t nl = reply.find('\n', at);
                          if (nl == std::string_view::npos)
                              nl = reply.size();
                          const std::string_view line = reply.substr(at, nl - at);
                          at = nl + 1;
                          std::vector<std::string_view> f;
                          for (size_t a = 0; a <= line.size();)
                          {
                              size_t tab = line.find('\t', a);
                              if (tab == std::string_view::npos)
                                  tab = line.size();
                              f.push_back(line.substr(a, tab - a));
                              a = tab + 1;
                          }
                          int32_t part = -1;
                          int64_t off = -1;
                          if (f.size() >= 4 && f[0] == group && std::from_chars(f[2].data(), f[2].data() + f[2].size(), part).ec ==
                                  std::errc() && std::from_chars(f[3].data(), f[3].data() + f[3].size(), off).ec == std::errc())
                              committed[{std::string(f[1]), part}] = off;
                      }
                      std::string body = "{\"offsets\":[";
                      for (size_t i = 0; i < want.size(); ++i)
                      {
                          const auto it = committed.find(want[i]);
                          body += std::string(i ? "," : "") + "{\"topic\":" + q(want[i].first) + ",\"partition\":" +
                                  std::to_string(want[i].second) + ",\"offset\":" +
                                  std::to_string(it == committed.end() || it->second < 0 ? -1001 : it->second) +
                                  ",\"metadata\":\"\"}";
                      }
                      respond(cc, 200, body + "]}", type);
                  });
        return;
    }
    // Seeks: to given offsets, or to each named partition's beginning or end.
    if ((rest == "/positions" || rest == "/positions/beginning" || rest == "/positions/end") && rq.method == "POST")
    {
        const json::jvalue* list = has_body ? json::member(doc, rest == "/positions" ? "offsets" : "partitions") : nullptr;
        if (!list || list->k != json::jvalue::kind::array)
            return respond(c, 422, R"({"error_code":42201,"message":"the body names the partitions"})", type);
        for (const auto& o : list->items)
        {
            // A position is kept for a partition the instance reads, so what it keeps is bounded by what there is.
            const topic_meta* tm = m_run.m_topics.find(json::string_of(o, "topic"));
            const int64_t part = json::int_of(o, "partition", 0);
            if (!tm || part < 0 || static_cast<size_t>(part) >= tm->owners.size() ||
                std::find(rc.topics.begin(), rc.topics.end(), json::string_of(o, "topic")) == rc.topics.end())
                return respond(c, 422, R"({"error_code":42202,"message":"a position is set for a partition of a topic the instance subscribed"})", type);
            const std::pair<std::string, int32_t> tp{std::string(json::string_of(o, "topic")),
                                                     static_cast<int32_t>(json::int_of(o, "partition", 0))};
            rc.pos[tp] = rest == "/positions" ? json::int_of(o, "offset", 0) : rest == "/positions/beginning" ? -1 : -2;
        }
        return respond(c, 204, "", type);
    }
    respond(c, 404, R"({"error_code":404,"message":"HTTP 404 Not Found"})", type);
}

void web_front::v2_records(const std::shared_ptr<wconn>& c, rest_consumer& rc, size_t max_bytes)
{
    // Each subscribed partition read once from its position, here or where it is led, the answers gathered.
    struct gather
    {
        std::weak_ptr<wconn> conn;
        std::string key, body{"["}, format;
        size_t pending{1}, bytes{0}, max_bytes{0};
        bool first{true};
    };
    auto g = std::make_shared<gather>();
    g->conn = c;
    g->key = rc.group + "/" + rc.id;
    g->format = rc.format;
    g->max_bytes = max_bytes;
    const auto take = [this, g](const std::string& topic, int32_t p, std::string_view reply) {
        socketley::bytes::reader r(reply);
        uint32_t n = 0;
        uint64_t next = 0;
        if (reply.starts_with("error: ") || !r.u32(n) || !r.u64(next))
            return;
        auto it = m_consumers.find(g->key);
        int64_t last = -1;
        for (uint32_t k = 0; k < n && g->bytes < g->max_bytes; ++k)
        {
            uint64_t off = 0, ts = 0;
            std::string key, value;
            if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 30) || !r.bytes(value, 1u << 30))
                break;
            std::string one = std::string(g->first ? "" : ",") + "{\"topic\":" + q(topic) + ",\"key\":";
            const auto put = [&](const std::string& v) {
                if (g->format == "binary")
                    one += v.empty() ? std::string("null") : q(socketley::base64::encode(v));
                else
                {
                    // Any JSON value as the record's key or value, a string or a number too: a key produced as
                    // "k0" is read back as "k0", not as the text "\"k0\"".
                    json::jvalue probe;
                    json::json_policy any;
                    any.object_root = false;
                    one += !v.empty() && json::json_reader(v, any).document(probe) ? v : q(v);
                }
            };
            put(key);
            one += ",\"value\":";
            put(value);
            // The record's time as well, which Karapace and Kafka's consumers give and no client is hurt by.
            one += ",\"partition\":" + std::to_string(p) + ",\"offset\":" + std::to_string(off) + ",\"timestamp\":" +
                   std::to_string(ts) + "}";
            g->body += one;
            g->bytes += one.size();
            g->first = false;
            last = static_cast<int64_t>(off);
        }
        // Where the read stopped is where the next goes on, a read that found nothing included, so a "latest" the
        // first read resolved is not resolved again past what came meanwhile.
        if (it != m_consumers.end())
        {
            if (last >= 0)
                it->second.pos[{topic, p}] = last + 1;
            else if (auto pit = it->second.pos.find({topic, p}); pit == it->second.pos.end() || pit->second < 0)
                it->second.pos[{topic, p}] = static_cast<int64_t>(next);
        }
    };
    const auto done = [this, g] {
        if (--g->pending > 0)
            return;
        auto cc = g->conn.lock();
        if (!cc || cc->dead)
            return;
        auto it = m_consumers.find(g->key);
        // auto.commit.enable: what was handed out is committed as the group's.
        if (it != m_consumers.end() && it->second.auto_commit)
            for (const auto& [tp, next] : it->second.pos)
                if (next >= 0)
                {
                    socketley::bytes::writer w(command_prefix);
                    w.u8(static_cast<uint8_t>(verb::commit));
                    w.bytes(it->second.group);
                    w.bytes(tp.first);
                    w.u32(static_cast<uint32_t>(tp.second));
                    w.u64(static_cast<uint64_t>(next));
                    w.bytes(std::string());
                    m_run.ask(m_run.m_shard, w.take(), [](bool, std::string_view) {});
                }
        respond(cc, 200, g->body + "]",
                g->format == "binary" ? "application/vnd.kafka.binary.v2+json" : "application/vnd.kafka.json.v2+json");
        if (cc->waiting)
            finish(cc);
    };
    const group* grp = m_run.m_groups.find(rc.group);
    for (const auto& topic : rc.topics)
    {
        const topic_meta* t = m_run.m_topics.find(topic);
        if (!t)
            continue;
        for (size_t p = 0; p < t->owners.size(); ++p)
        {
            const std::pair<std::string, int32_t> tp{topic, static_cast<int32_t>(p)};
            int64_t at = -3;
            if (auto pit = rc.pos.find(tp); pit != rc.pos.end())
                at = pit->second;
            else if (grp)
                if (auto ot = grp->offsets.find(topic); ot != grp->offsets.end())
                    if (auto pc = ot->second.find(static_cast<int32_t>(p)); pc != ot->second.end())
                        at = pc->second.offset;
            const std::string from = at >= 0 ? std::to_string(at) : at == -1 ? "earliest" : at == -2 ? "latest" : rc.reset;
            const uint32_t owner = m_run.shard_of_owner(t->owners[p]);
            if (owner == m_run.m_shard)
            {
                partition* local = m_run.local(topic, static_cast<int32_t>(p));
                if (!local)
                    continue;
                int64_t off = from == "earliest" ? local->log->start()
                            : from == "latest"   ? stream_run::readable_end(*local)
                                                 : std::clamp<int64_t>(std::strtoll(from.c_str(), nullptr, 10),
                                                                       local->log->start(), stream_run::readable_end(*local));
                if (at < 0)
                    rc.pos[tp] = off;
                uint32_t got = 0;
                int64_t next = off;
                take(topic, static_cast<int32_t>(p), m_run.consume_records(*local, off, 500, got, next));
                continue;
            }
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::consume));
            w.bytes(topic);
            w.u32(static_cast<uint32_t>(p));
            w.bytes(from);
            w.u32(500);
            ++g->pending;
            m_run.ask(owner, w.take(), [take, done, topic, p](bool ok, std::string_view reply) {
                if (ok)
                    take(topic, static_cast<int32_t>(p), reply);
                done();
            });
        }
    }
    done();
}

void web_front::produce(const std::shared_ptr<wconn>& c, const std::string& topic, std::vector<to_produce> records,
                        std::function<void(const std::shared_ptr<wconn>&, const std::vector<produced>&)> all)
{
    struct op
    {
        std::weak_ptr<wconn> conn;
        std::vector<produced> out;
        size_t pending{0};
        std::function<void(const std::shared_ptr<wconn>&, const std::vector<produced>&)> all;
    };
    auto o = std::make_shared<op>();
    o->conn = c;
    o->all = std::move(all);
    o->out.resize(records.size());
    o->pending = records.size();
    const auto done = [this, o](size_t) {
        if (--o->pending > 0)
            return;
        auto cc = o->conn.lock();
        if (!cc || cc->dead)
            return;
        o->all(cc, o->out);
        if (cc->waiting)
            finish(cc);
    };
    const topic_meta* t = m_run.m_topics.find(topic);
    const bool allowed = !topic_is_daemons(topic) && permits(*c, acl_op::write, acl_resource::topic, topic);
    c->waiting = true;
    for (size_t i = 0; i < records.size(); ++i)
    {
        to_produce& r = records[i];
        produced& p = o->out[i];
        const auto refuse = [&](int16_t e, std::string why) {
            p.error = e;
            p.message = std::move(why);
            m_run.later([done, i] { done(i); });
        };
        if (!t)
        {
            refuse(404, "the topic is gone");
            continue;
        }
        if (!allowed)
        {
            refuse(403, "not authorized to write to " + topic);
            continue;
        }
        if (!r.refused.empty())
        {
            refuse(400, r.refused);
            continue;
        }
        if (r.value_null)
        {
            refuse(400, "a null value (a tombstone) is produced with a Kafka client, not here");
            continue;
        }
        const auto n = static_cast<uint32_t>(t->owners.size());
        if (r.partition >= 0 && static_cast<uint32_t>(r.partition) >= n)
        {
            refuse(404, "the topic has no partition " + std::to_string(r.partition));
            continue;
        }
        std::string lines;
        bool bad = false;
        for (const auto& [k, v] : r.headers)
        {
            if (k.empty() || k.find_first_of("=\n") != std::string::npos || v.find('\n') != std::string::npos)
                bad = true;
            lines += k + "=" + v + "\n";
        }
        if (bad)
        {
            refuse(400, "a header's name has no = or newline, and its value no newline");
            continue;
        }
        const uint32_t part = r.partition >= 0 ? static_cast<uint32_t>(r.partition)
                              : r.key_null      ? static_cast<uint32_t>(m_run.m_round_robin++ % n)
                                                : partition_for_key(r.key, n);
        p.partition = static_cast<int32_t>(part);
        p.timestamp = socketley::wall::now_ms();
        const auto answered = [o, done, i](std::string_view reply) {
            produced& pp = o->out[i];
            if (reply.starts_with("error: "))
            {
                pp.error = 500;
                pp.message = std::string(reply.substr(7));
            }
            else if (const size_t sp = reply.find(' '); sp != std::string_view::npos)
                std::from_chars(reply.data() + sp + 1, reply.data() + reply.size(), pp.offset);
            done(i);
        };
        const uint32_t owner = m_run.shard_of_owner(t->owners[part]);
        if (owner == m_run.m_shard)
        {
            partition* local = m_run.local(topic, static_cast<int32_t>(part));
            if (!local)
            {
                refuse(503, "the partition is not open here");
                continue;
            }
            m_run.append_one(*local, r.key, r.key_null, r.value, lines, [answered](std::string reply) { answered(reply); });
            continue;
        }
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::produce));
        w.bytes(topic);
        w.u32(part);
        w.bytes(r.key);
        w.flag(r.key_null);
        w.bytes(r.value);
        w.bytes(lines);
        m_run.ask(owner, w.take(), [answered](bool ok, std::string_view reply) {
            answered(ok ? reply : std::string_view("error: the shard leading the partition did not answer"));
        });
    }
}

// ─── server-sent events ─────────────────────────────────────────────────────

void web_front::open_sse(const std::shared_ptr<wconn>& c, const web_request& rq, const std::string& topic)
{
    const topic_meta* t = m_run.m_topics.find(topic);
    if (!t || t->internal || !permits(*c, acl_op::read, acl_resource::topic, topic))
        return respond(c, 404, R"({"error_code":40401,"message":"Topic not found."})");
    // One address holds a few streams at once, as the db's feed has it.
    c->client = socketley::http::key_bar::client(c->peer, rq.header("x-forwarded-for"));
    size_t mine = 0;
    std::erase_if(m_streams, [](const std::weak_ptr<wconn>& w) { return w.expired(); });
    for (const auto& w : m_streams)
        if (auto s = w.lock(); s && !s->dead && s->client == c->client)
            ++mine;
    if (!c->client.empty() && mine >= sse::max_per_client)
        return respond(c, 429, "{\"error_code\":429,\"message\":\"an address holds at most " + std::to_string(sse::max_per_client) +
                                   " streams at once\"}", "application/json", "Retry-After: 10\r\n");
    const size_t n = t->owners.size();
    c->topic = topic;
    c->next.assign(n, -1);
    c->asking.assign(n, 0);
    // Where it starts: after the positions its Last-Event-ID names, or from= earliest, latest (the default) or a time.
    const std::string from = query_param(rq.query, "from");
    int64_t at_ms = 0;
    const bool by_time = !from.empty() && from != "earliest" && from != "latest" &&
                         std::from_chars(from.data(), from.data() + from.size(), at_ms).ec == std::errc();
    for (size_t p = 0; p < n; ++p)
        c->next[p] = from == "earliest" ? -1 : by_time ? -3 - at_ms : -2;
    std::string last = rq.header("last-event-id");
    if (last.empty())
        last = query_param(rq.query, "last_event_id");
    for (std::string_view rest = last; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        const std::string_view one = rest.substr(0, comma);
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
        const size_t dash = one.find('-');
        uint32_t p = 0;
        int64_t off = 0;
        if (dash != std::string_view::npos && std::from_chars(one.data(), one.data() + dash, p).ec == std::errc() &&
            std::from_chars(one.data() + dash + 1, one.data() + one.size(), off).ec == std::errc() && p < n && off >= 0)
            c->next[p] = off;
    }
    c->key_given = rq.query.find("key=") != std::string::npos;
    c->key_filter = query_param(rq.query, "key");
    c->sse = true;
    c->keep_alive = false;
    c->last_sent_s = socketley::wall::now_sec_coarse();
    c->out += sse::head(c->cors);
    m_http.flush(c);
    m_streams.push_back(c);
    pump_sse(c);
}

void web_front::pump_sse(const std::shared_ptr<wconn>& c)
{
    if (c->dead || !c->sse || c->unsent() >= sse::window)
        return;
    const topic_meta* t = m_run.m_topics.find(c->topic);
    if (!t)
    {
        c->out += "event: gone\ndata: {}\n\n";
        m_http.flush(c);
        m_http.close_conn(c);
        return;
    }
    for (size_t p = 0; p < c->next.size() && p < t->owners.size(); ++p)
    {
        if (c->asking[p])
            continue;
        const int64_t at = c->next[p];
        const std::string from = at >= 0 ? std::to_string(at) : at == -1 ? "earliest" : at == -2 ? "latest" : "@" + std::to_string(-3 - at);
        const uint32_t owner = m_run.shard_of_owner(t->owners[p]);
        if (owner == m_run.m_shard)
        {
            partition* local = m_run.local(c->topic, static_cast<int32_t>(p));
            if (!local)
                continue;
            int64_t off = local->log->start();
            if (at == -2)
                off = stream_run::readable_end(*local);
            else if (at <= -3)
                off = local->log->offset_for_time(-3 - at);
            else if (at >= 0)
                off = std::clamp(at, local->log->start(), stream_run::readable_end(*local));
            uint32_t got = 0;
            int64_t next = off;
            const std::string reply = m_run.consume_records(*local, off, 500, got, next);
            took_records(c, static_cast<uint32_t>(p), reply);
            continue;
        }
        // Another shard's partition is read where it is led, its read waiting there up to ten seconds for records.
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::consume));
        w.bytes(c->topic);
        w.u32(static_cast<uint32_t>(p));
        w.bytes(from);
        w.u32(500);
        w.u32(10000);
        c->asking[p] = 1;
        std::weak_ptr<wconn> weak = c;
        m_run.ask(owner, w.take(), [this, weak, p](bool ok, std::string_view reply) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->asking[p] = 0;
            if (ok)
                took_records(cc, static_cast<uint32_t>(p), reply);
            pump_sse(cc);
        });
    }
}

void web_front::took_records(const std::shared_ptr<wconn>& c, uint32_t part, std::string_view reply)
{
    if (reply.starts_with("error: "))
        return;
    socketley::bytes::reader r(reply);
    uint32_t n = 0;
    uint64_t next = 0;
    if (!r.u32(n) || !r.u64(next))
        return;
    bool any = false;
    for (uint32_t i = 0; i < n; ++i)
    {
        uint64_t off = 0, ts = 0;
        std::string key, value;
        if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 20) || !r.bytes(value, 64u << 20))
            break;
        c->next[part] = static_cast<int64_t>(off) + 1;
        if (c->key_given && key != c->key_filter)
            continue;
        // The id is every partition's next position, so a stream resumed with it misses nothing and repeats nothing.
        std::string id;
        for (size_t p = 0; p < c->next.size(); ++p)
            if (c->next[p] >= 0)
                id += (id.empty() ? "" : ",") + std::to_string(p) + "-" + std::to_string(c->next[p]);
        sse::event(c->out, id, "record",
                   "{\"topic\":" + q(c->topic) + ",\"partition\":" + std::to_string(part) + ",\"offset\":" + std::to_string(off) +
                       ",\"timestamp\":" + std::to_string(ts) + ",\"key\":" + (key.empty() ? "null" : data_json(key)) +
                       ",\"value\":" + data_json(value) + "}");
        any = true;
    }
    c->next[part] = std::max<int64_t>(c->next[part], static_cast<int64_t>(next));
    if (any)
    {
        c->last_sent_s = socketley::wall::now_sec_coarse();
        m_http.flush(c);
    }
}

void web_front::tick(int64_t now_ms)
{
    // consumer.instance.timeout.ms: an instance not asked for five minutes is let go.
    std::erase_if(m_consumers, [&](const auto& kv) { return now_ms - kv.second.last_used_ms > 300000; });
    const int64_t now_s = now_ms / 1000;
    if (now_s != m_swept_s)
    {
        m_swept_s = now_s;
        m_http.sweep(now_s, idle_secs);
    }
    std::vector<std::shared_ptr<wconn>> live;
    std::erase_if(m_streams, [&](const std::weak_ptr<wconn>& w) {
        auto c = w.lock();
        if (!c || c->dead)
            return true;
        live.push_back(std::move(c));
        return false;
    });
    for (const auto& c : live)
    {
        // A stream a person opened ends with their sign-in, as every request would.
        bool admin = false;
        if (!c->idp_sub.empty() && m_run.m_idp && !m_run.m_idp->holds(c->idp_sub, c->idp_signed_in_ms, c->idp_sid, admin))
        {
            m_http.close_conn(c);
            continue;
        }
        if (c->unsent() == 0 && now_s - c->last_sent_s >= sse::keepalive_secs)
        {
            c->last_sent_s = now_s;
            sse::comment(c->out);
            m_http.flush(c);
        }
        pump_sse(c);
    }
}

// ─── the webhook inbox ──────────────────────────────────────────────────────


void web_front::inbox(const std::shared_ptr<wconn>& c, const web_request& rq, const std::string& topic)
{
    const topic_meta* t = m_run.m_topics.find(topic);
    if (rq.method != "POST")
        return respond(c, 405, R"({"error_code":405,"message":"a webhook is a POST"})");
    if (!t || t->internal)
        return respond(c, 404, R"({"error_code":40401,"message":"Topic not found."})");
    const auto settings = [t](std::string_view k) {
        auto it = t->configs.find(std::string(k));
        return it == t->configs.end() ? std::string() : it->second;
    };
    std::string why;
    const int64_t now_s = socketley::wall::now_sec();
    if (!inbox_signature_ok(settings, rq, now_s, why))
    {
        ++m_run.m_c.auth_failed;
        return respond(c, settings("inbox").empty() ? 404 : 401, "{\"error_code\":401,\"message\":" + q(why) + "}");
    }
    // The signature names one delivery: it is kept while its time may still be taken (a day where none is signed).
    while (!m_delivered_order.empty() &&
           (m_delivered_order.front().first < now_s || m_delivered_order.size() > max_delivered))
    {
        if (auto it = m_delivered.find(m_delivered_order.front().second);
            it != m_delivered.end() && it->second == m_delivered_order.front().first)
            m_delivered.erase(it);
        m_delivered_order.pop_front();
    }
    const bool standard = settings("inbox") == "standard";
    const std::string seen = topic + '\0' + rq.header(standard ? std::string("webhook-signature") : settings("inbox.header"));
    if (m_delivered.contains(seen))
        return respond(c, 200, R"({"duplicate":true})");
    const bool timed = standard || !settings("inbox.fields").empty();
    const int64_t until = now_s + (timed ? inbox_tolerance(settings) : 86400);
    m_delivered[seen] = until;
    m_delivered_order.emplace_back(until, seen);
    to_produce r;
    r.value = rq.body;
    r.value_null = false;
    std::string key = query_param(rq.query, "key");
    if (const std::string kh = settings("inbox.key-header"); key.empty() && !kh.empty())
        key = rq.header(kh);
    r.key_null = key.empty();
    r.key = std::move(key);
    for (const char* h : {"content-type", "webhook-id", "x-github-event", "x-github-delivery", "x-shopify-topic"})
        if (std::string v = rq.header(h); !v.empty() && v.find('\n') == std::string::npos)
            r.headers.emplace_back(h, std::move(v));
    // The inbox writes as the broker itself; its signature, not a principal, let it in.
    c->principal = "Runtime:socketley";
    std::vector<to_produce> one;
    one.push_back(std::move(r));
    produce(c, topic, std::move(one), [this, seen](const std::shared_ptr<wconn>& cc, const std::vector<produced>& out) {
        const auto& p = out[0];
        // Not written: the sender's next try is taken.
        if (p.error)
            m_delivered.erase(seen);
        if (p.error && p.error != 403)
            respond(cc, p.error, "{\"error_code\":" + std::to_string(p.error) + ",\"message\":" + q(p.message) + "}");
        else if (p.error)
            respond(cc, 403, R"({"error_code":403,"message":"the ACL file lets Runtime:socketley not write the topic"})");
        else
            respond(cc, 200, "{\"partition\":" + std::to_string(p.partition) + ",\"offset\":" + std::to_string(p.offset) + "}");
    });
}

}   // namespace socketley::stream
