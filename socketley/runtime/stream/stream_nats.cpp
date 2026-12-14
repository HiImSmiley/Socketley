#include "stream_nats.h"
#include "stream_nats_wire.h"

#include <algorithm>
#include <charconv>
#include <cstring>

#include <unistd.h>

#include "stream_instance.h"
#include "stream_run.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/civil_time.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace
{
constexpr size_t max_conns = 10000;
constexpr size_t max_payload = 1u << 20;
constexpr size_t max_line = 4096;
constexpr size_t max_waiting = 512;
constexpr size_t max_subs = 10000;
// Consumers a JetStream stream keeps (each persisted beside its partition): a client's to make, so a bound.
constexpr size_t max_consumers = 1000;

using jv = socketley::json::jvalue;

const jv* field(const jv& o, std::string_view name)
{
    for (const auto& [k, v] : o.members)
        if (k == name)
            return &v;
    return nullptr;
}
std::string str_of(const jv& o, std::string_view name, std::string fallback = {})
{
    const jv* f = field(o, name);
    return f && f->k == jv::kind::string ? f->s : fallback;
}
int64_t num_of(const jv& o, std::string_view name, int64_t fallback)
{
    const jv* f = field(o, name);
    if (!f || f->k != jv::kind::number)
        return fallback;
    int64_t n = fallback;
    std::from_chars(f->s.data(), f->s.data() + f->s.size(), n);
    return n;
}
// A limit or a wait a client gives as 0 (or below) is its default, as nats-server reads it: nats-py sends ack_wait and
// duplicate_window as 0 when they are not set, nats.go max_msgs, max_bytes and max_msg_size.
int64_t set_or(const jv& o, std::string_view name, int64_t fallback)
{
    const int64_t n = num_of(o, name, fallback);
    return n > 0 ? n : fallback;
}
bool bool_of(const jv& o, std::string_view name, bool fallback)
{
    const jv* f = field(o, name);
    return f && f->k == jv::kind::boolean ? f->b : fallback;
}
std::vector<std::string> strings_of(const jv& o, std::string_view name)
{
    std::vector<std::string> out;
    if (const jv* f = field(o, name); f && f->k == jv::kind::array)
        for (const auto& i : f->items)
            if (i.k == jv::kind::string)
                out.push_back(i.s);
    return out;
}
std::string q(std::string_view s)
{
    std::string o;
    socketley::json::quote_into(o, s);
    return o;
}
using nats_wire::split_ws;
using nats_wire::to_u64;
using nats_wire::tokens;
std::string rfc3339(int64_t ms)
{
    std::time_t t = static_cast<std::time_t>(ms / 1000);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[96];
    std::snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>(ms % 1000));
    return b;
}
// JetStream's error answer.
std::string js_error(std::string_view type, int code, int err_code, std::string_view description)
{
    return "{\"type\":" + q(type) + ",\"error\":{\"code\":" + std::to_string(code) + ",\"err_code\":" +
           std::to_string(err_code) + ",\"description\":" + q(description) + "}}";
}
// A publish's error ack as nats-server sends it: the error, the stream it was for, sequence 0, and no type.
std::string pub_ack_error(std::string_view stream, int code, int err_code, std::string_view description)
{
    return "{\"error\":{\"code\":" + std::to_string(code) + ",\"err_code\":" + std::to_string(err_code) +
           ",\"description\":" + q(description) + "},\"stream\":" + q(stream) + ",\"seq\":0}";
}
// "NATS/1.0\r\nK: V\r\n\r\n" from a record's headers, or none.
std::string nats_headers(const std::vector<std::pair<std::string, std::string>>& h)
{
    if (h.empty())
        return {};
    std::string o = "NATS/1.0\r\n";
    for (const auto& [k, v] : h)
        o += k + ": " + v + "\r\n";
    o += "\r\n";
    return o;
}
// The header lines of an HPUB's header block, with its status line taken off.
std::vector<std::pair<std::string, std::string>> parse_headers(std::string_view hdr)
{
    std::vector<std::pair<std::string, std::string>> out;
    size_t at = hdr.find("\r\n");
    if (at == std::string_view::npos)
        return out;
    at += 2;
    while (at < hdr.size())
    {
        const size_t nl = hdr.find("\r\n", at);
        if (nl == std::string_view::npos || nl == at)
            break;
        const std::string_view line = hdr.substr(at, nl - at);
        at = nl + 2;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos)
            continue;
        std::string_view v = line.substr(colon + 1);
        while (!v.empty() && v.front() == ' ')
            v.remove_prefix(1);
        out.emplace_back(std::string(line.substr(0, colon)), std::string(v));
    }
    return out;
}
std::string header_value(const std::vector<std::pair<std::string, std::string>>& h, std::string_view name)
{
    for (const auto& [k, v] : h)
        if (k.size() == name.size() && std::equal(k.begin(), k.end(), name.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
            }))
            return v;
    return {};
}
}   // namespace

// ─── JetStream's state ──────────────────────────────────────────────────────

struct nats_front::js_consumer
{
    std::string name;
    bool durable{false};
    std::string deliver_subject, deliver_group;
    std::string deliver_policy{"all"};   // all, last, new, by_start_sequence, by_start_time, last_per_subject
    uint64_t opt_start_seq{0};
    int64_t opt_start_time_ms{0};
    std::string ack_policy{"explicit"};   // none, all, explicit
    int64_t ack_wait_ms{30000};
    int64_t max_deliver{-1};
    std::vector<int64_t> backoff_ms;
    std::vector<std::string> filters;
    int64_t max_ack_pending{1000};
    int64_t idle_heartbeat_ms{0};
    std::string config_json;
    int64_t created_ms{0};
    // The next stream sequence to look at, the consumer sequence counter, and what is out unacknowledged.
    uint64_t next_seq{1}, cseq{0};
    uint64_t ack_floor_sseq{0}, ack_floor_cseq{0}, delivered_sseq{0};
    struct pending
    {
        uint64_t cseq;
        uint32_t deliveries;
        int64_t due_ms;
    };
    std::map<uint64_t, pending> out;
    std::deque<uint64_t> redeliver;
    std::map<uint64_t, uint32_t> deliveries;   // stream seq → how often it was delivered, for those redelivered
    struct pull
    {
        std::string reply;
        int64_t batch, expires_ms;
        bool no_wait;
    };
    std::deque<pull> waiting;
    int64_t last_sent_ms{0};
    bool dirty{false};
    // deliver_policy last_per_subject: the newest message of each subject it filters, sent before what comes next.
    std::deque<uint64_t> first_seqs;
    // headers_only: the message's headers and its size, not its data (a KV's keys listed).
    bool headers_only{false};
};

struct nats_front::js_stream
{
    std::string name, topic;
    std::vector<std::string> subjects;
    std::string retention{"limits"};   // limits, interest, workqueue
    int64_t max_msgs{-1}, max_bytes{-1}, max_age_ms{0}, max_msg_size{-1}, max_msgs_per_subject{-1};
    std::string discard{"old"};
    int64_t duplicate_window_ms{120000};
    std::string config_json;
    int64_t created_ms{0};
    // Nats-Msg-Id → (sequence, when), within the duplicate window.
    std::unordered_map<std::string, std::pair<uint64_t, int64_t>> dedup;
    std::deque<std::pair<int64_t, std::string>> dedup_order;
    std::set<uint64_t> deleted;
    std::map<std::string, std::unique_ptr<js_consumer>> consumers;
    int64_t saved_ms{0};
    bool allow_rollup{false}, allow_direct{false}, deny_delete{false}, deny_purge{false}, discard_new_per_subject{false};
    // Each subject's sequences, oldest first, for a stream that needs them (a KV bucket, an object store).
    bool indexed{false};
    std::map<std::string, std::vector<uint64_t>> by_subject;
    std::unordered_map<uint64_t, std::string> subject_of;
};

// ─── the server ─────────────────────────────────────────────────────────────

nats_front::nats_front(stream_run& run) : m_run(run), m_server(run.m_loop, &run, run.m_owner, *this, max_conns) {}

nats_front::~nats_front()
{
    *m_alive = false;
}

bool nats_front::start(uint16_t port, std::string& why)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_bar.reports_to(m_run.m_owner.shield_link());
    if (m_run.m_owner.get_tls())
        m_server.use_tls(&m_run.m_tls);
    if (!m_server.listen_tcp(m_run.m_owner.get_bind_address(), port, false, false, why))
        return false;
    m_server.start_accepting();
    load_streams();
    return true;
}

void nats_front::stop()
{
    for (auto& [n, s] : m_streams)
        save_consumers(*s);
    m_server.stop();
}

bool nats_front::on_cqe(io_request* req, struct io_uring_cqe* cqe) { return m_server.on_cqe(req, cqe); }
void nats_front::on_loop_turn() { m_server.on_loop_turn(); }
size_t nats_front::size() const { return m_server.size(); }

std::shared_ptr<socketley::http::server_conn> nats_front::make_conn() { return std::make_shared<nconn>(); }

std::string nats_front::info(const nconn& c) const
{
    const bool auth = !m_run.m_owner.get_users().empty() || !m_run.m_keys.empty();
    std::string o = "INFO {\"server_id\":" + q(m_run.m_cluster_id) + ",\"server_name\":" +
                    q(std::string(m_run.m_owner.get_name())) +
                    ",\"version\":\"2.11.0\",\"proto\":1,\"go\":\"socketley\",\"host\":\"0.0.0.0\",\"port\":" +
                    std::to_string(m_run.m_owner.get_nats_port()) + ",\"headers\":true,\"max_payload\":" +
                    std::to_string(max_payload) + ",\"jetstream\":true,\"client_id\":" + std::to_string(c.serial) +
                    ",\"client_ip\":" + q(c.client);
    if (auth)
        o += ",\"auth_required\":true";
    // TLS from the first byte (a client's TLS-handshake-first), as the Kafka port speaks it.
    if (m_run.m_owner.get_tls() && !c.bridge)
        o += ",\"tls_required\":true,\"tls_available\":true,\"tls_handshake_first\":true";
    o += "}\r\n";
    return o;
}

void nats_front::accepted(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<nconn>(sc);
    c->client = socketley::http::key_bar::client(c->peer, {});
    c->serial = m_next_conn++;
    c->last_ping_ms = c->opened_ms = socketley::wall::now_ms_coarse();
    m_conns.push_back(c);
    c->queue_out(info(*c));
    flush_conn(c);
}

void nats_front::flush_conn(const std::shared_ptr<nconn>& c)
{
    if (c->bridge)
        c->bridge(*c);
    else
        m_server.flush(c);
}

void nats_front::bridge_open(uint32_t shard, uint64_t id, const sockaddr_storage& peer)
{
    if (m_bridged.size() >= max_conns)
    {
        m_run.nats_ws_out(shard, id, {}, true);
        return;
    }
    auto c = std::make_shared<nconn>();
    c->peer = peer;
    c->client = socketley::http::key_bar::client(c->peer, {});
    c->serial = m_next_conn++;
    c->last_ping_ms = c->opened_ms = socketley::wall::now_ms_coarse();
    c->bridge = [this, shard, id](nconn& nc) {
        // Whatever it was answered goes to the web port's connection, and its end when it is closed.
        std::string bytes = std::move(nc.out);
        nc.out.clear();
        while (!nc.out_more.empty())
        {
            bytes += nc.out_more.front();
            nc.out_more.pop_front();
        }
        nc.out_more_bytes = 0;
        const bool end = !nc.keep_alive;
        if (!bytes.empty() || end)
            m_run.nats_ws_out(shard, id, bytes, end);
        if (end)
            nc.dead = true;
    };
    m_bridged[{shard, id}] = c;
    m_conns.push_back(c);
    c->queue_out(info(*c));
    flush_conn(c);
}

void nats_front::bridge_in(uint32_t shard, uint64_t id, std::string_view bytes)
{
    auto it = m_bridged.find({shard, id});
    if (it == m_bridged.end())
        return m_run.nats_ws_out(shard, id, {}, true);
    auto c = it->second;
    if (c->dead)
        return;
    c->in.append(bytes);
    if (!c->waiting)
        serve(c);
    if (c->dead)
        bridge_closed(shard, id);
}

void nats_front::bridge_closed(uint32_t shard, uint64_t id)
{
    auto it = m_bridged.find({shard, id});
    if (it == m_bridged.end())
        return;
    auto c = it->second;
    m_bridged.erase(it);
    c->dead = true;
    c->subs.clear();
}

void nats_front::closing(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<nconn>(sc);
    c->subs.clear();
}

void nats_front::err(const std::shared_ptr<nconn>& c, std::string_view why, bool close)
{
    c->queue_out("-ERR '" + std::string(why) + "'\r\n");
    if (close)
    {
        c->keep_alive = false;
        c->closing = true;
    }
}

void nats_front::ok(const std::shared_ptr<nconn>& c)
{
    if (c->verbose)
        c->queue_out("+OK\r\n");
}

bool nats_front::valid_subject(std::string_view s, bool wildcards) { return nats_wire::valid_subject(s, wildcards); }

bool nats_front::matches(std::string_view pattern, std::string_view subject) { return nats_wire::matches(pattern, subject); }

bool nats_front::allowed(const nconn& c, bool write, std::string_view subject) const
{
    // A subject is judged as the topic of the same name, when the stream has an --acl.
    if (c.admin)
        return true;
    const acl_op op = write ? acl_op::write : acl_op::read;
    if (!m_run.may_as(c.principal, c.peer, op, acl_resource::topic, subject, nullptr))
        return false;
    if (m_run.m_owner.get_acl().empty())
        return true;
    // A pattern reaches every subject it matches, so one a deny names for this principal refuses the pattern whole.
    size_t head = std::string_view::npos;
    for (size_t at = 0; at <= subject.size() && head == std::string_view::npos;)
    {
        const size_t dot = std::min(subject.find('.', at), subject.size());
        if (const std::string_view tok = subject.substr(at, dot - at); tok == "*" || tok == ">")
            head = at;
        at = dot + 1;
    }
    if (head == std::string_view::npos)
        return true;
    const std::string_view fixed = subject.substr(0, head);
    return !m_run.m_acl_all.denies_within(c.principal, op, acl_resource::topic, reinterpret_cast<const sockaddr*>(&c.peer),
                                          [&](const acl_rule& r) {
                                              if (!r.prefixed)
                                                  return r.name == "*" || matches(subject, r.name);
                                              return fixed.starts_with(r.name) || std::string_view(r.name).starts_with(fixed);
                                          });
}

void nats_front::connect(const std::shared_ptr<nconn>& c, std::string_view json)
{
    jv doc;
    socketley::json::json_reader rd(json);
    if (!rd.document(doc))
        return err(c, "Invalid CONNECT", true);
    c->verbose = bool_of(doc, "verbose", false);
    c->pedantic = bool_of(doc, "pedantic", false);
    c->headers = bool_of(doc, "headers", false);
    c->no_responders = bool_of(doc, "no_responders", false);
    c->echo = bool_of(doc, "echo", true);
    const bool auth = !m_run.m_owner.get_users().empty() || !m_run.m_keys.empty();
    if (!auth && !m_run.m_owner.get_anonymous())
    {
        // Without --users, --keys or --anonymous a stream takes no client, as its Kafka port takes none.
        return err(c, "Authorization Violation", true);
    }
    if (!auth)
    {
        c->principal = "User:ANONYMOUS";
        c->connected = true;
        return ok(c);
    }
    if (const int64_t wait = m_bar.barred_for(c->client); wait > 0)
        return err(c, "Authorization Violation", true);
    const std::string token = str_of(doc, "auth_token"), user = str_of(doc, "user"), pass = str_of(doc, "pass");
    // A --keys key: as a token, or as user and password.
    for (const auto& [n, k] : m_run.m_keys)
        if ((!token.empty() && socketley::crypto::secure_equal(k.secret, token)) ||
            (!user.empty() && n == user && socketley::crypto::secure_equal(k.secret, pass)))
        {
            c->principal = "User:" + k.name;
            c->admin = k.admin;
            c->account_from = stream_run::from_keys;
            c->account_print = m_run.account_print(k.name, stream_run::from_keys);
            c->connected = true;
            return ok(c);
        }
    if (user.empty() || m_run.m_owner.get_users().empty() || !m_run.m_pool.enabled())
    {
        m_bar.missed(c->client);
        ++m_run.m_c.auth_failed;
        return err(c, "Authorization Violation", true);
    }
    // scrypt is not the loop's to spend: the connection reads nothing more until it is decided.
    const std::string* hash = m_run.m_users.hash_of(user);
    auto matched = std::make_shared<bool>(false);
    c->waiting = true;
    std::weak_ptr<nconn> weak = c;
    m_run.m_pool.submit(m_run.m_pool.next_lane(),
                        [h = hash ? *hash : m_run.m_stand_in_hash, pass, matched] {
                            *matched = socketley::crypto::password_matches(h, pass);
                        },
                        [this, alive = m_alive, weak, matched, known = hash != nullptr, user] {
                            if (!*alive)
                                return;
                            auto cc = weak.lock();
                            if (!cc || cc->dead)
                                return;
                            cc->waiting = false;
                            if (*matched && known)
                            {
                                cc->principal = "User:" + user;
                                cc->admin = m_run.m_users.is_admin(user);
                                cc->account_from = stream_run::from_users;
                                cc->account_print = m_run.account_print(user, stream_run::from_users);
                                cc->connected = true;
                                ok(cc);
                            }
                            else
                            {
                                m_bar.missed(cc->client);
                                ++m_run.m_c.auth_failed;
                                err(cc, "Authorization Violation", true);
                            }
                            flush_conn(cc);
                            if (cc->bridge)
                                serve(cc);
                            else
                                m_server.resume(cc);
                        });
}

void nats_front::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<nconn>(sc);
    while (socketley::http::conn_server::takes_more(*c))
    {
        std::string_view in(c->in);
        const size_t before = in.size();
        if (!op(c, in))
            break;
        c->in.consume(before - in.size());
    }
    if (c->in.size() > max_payload + max_line + 64)
    {
        err(c, "Maximum Payload Violation", true);
        c->in.clear();
    }
    flush_conn(c);
}

bool nats_front::op(const std::shared_ptr<nconn>& c, std::string_view& in)
{
    using nats_wire::kind;
    const nats_wire::op o = nats_wire::next(in, max_line, max_payload);
    switch (o.k)
    {
    case kind::need_more:
        // A whole line with its payload still to come is a PUB: refused at once to one not signed in, as before.
        if (c->connected || in.find("\r\n") == std::string_view::npos)
            return false;
        break;
    case kind::line_too_long:
        err(c, "Maximum Control Line Exceeded", true);
        in = {};
        return true;
    case kind::empty:
        in.remove_prefix(o.used);
        return true;
    case kind::ping:
        in.remove_prefix(o.used);
        c->queue_out("PONG\r\n");
        return true;
    case kind::pong:
        in.remove_prefix(o.used);
        c->pings_out = 0;
        return true;
    case kind::connect:
    {
        const std::string json(o.json);
        in.remove_prefix(o.used);
        connect(c, json);
        return true;
    }
    default:
        break;
    }
    if (!c->connected)
    {
        in = {};
        err(c, "Authorization Violation", true);
        return true;
    }
    if (o.k == kind::payload_too_large)
    {
        in = {};
        err(c, "Maximum Payload Violation", true);
        return true;
    }
    // An operation nats-server does not know ends the connection after the -ERR, as its parser's error does; a known
    // one with the wrong number of fields is answered and the connection kept.
    if (o.k == kind::bad_args || o.k == kind::unknown)
    {
        in.remove_prefix(o.used);
        err(c, "Unknown Protocol Operation", o.k == kind::unknown);
        return true;
    }
    if (o.k == kind::pub)
    {
        const std::string subject(o.subject), reply(o.reply);
        // Views of the connection's buffer, which taking the operation off `in` leaves in place.
        const std::string_view hdr = o.header, body = o.payload;
        in.remove_prefix(o.used);
        // A wildcard in a published subject is refused only to a pedantic client, as nats-server does: nats.go and
        // nats-py publish $JS.API.CONSUMER.CREATE.<stream>.<name>.<filter> with the filter's wildcards in it.
        if (!valid_subject(subject, !c->pedantic))
        {
            err(c, "Invalid Publish Subject", false);
            return true;
        }
        if (!allowed(*c, true, subject))
        {
            err(c, "Permissions Violation for Publish to \"" + subject + "\"", false);
            return true;
        }
        ok(c);
        ++messages_in;
        publish(c, subject, reply, hdr, body);
        return true;
    }
    if (o.k == kind::sub)
    {
        const std::string subject(o.subject), queue(o.queue), sid(o.sid);
        in.remove_prefix(o.used);
        if (!valid_subject(subject, true))
        {
            err(c, "Invalid Subject", false);
            return true;
        }
        if (!allowed(*c, false, subject))
        {
            err(c, "Permissions Violation for Subscription to \"" + subject + "\"", false);
            return true;
        }
        if (c->subs.size() >= max_subs)
        {
            err(c, "Maximum Subscriptions Exceeded", false);
            return true;
        }
        c->subs[sid] = {subject, queue, 0, 0};
        ok(c);
        // A push consumer whose subject this is begins to deliver now.
        for (auto& [sn, st] : m_streams)
            for (auto& [kn, k] : st->consumers)
                if (!k->deliver_subject.empty() && matches(subject, k->deliver_subject))
                {
                    pump(*st);
                    break;
                }
        return true;
    }
    // UNSUB
    const std::string sid(o.sid);
    in.remove_prefix(o.used);
    if (auto it = c->subs.find(sid); it != c->subs.end())
    {
        if (o.max && o.max_ok && it->second.got < o.max)
            it->second.max = o.max;
        else
            c->subs.erase(it);
    }
    ok(c);
    return true;
}

void nats_front::send_msg(const std::shared_ptr<nconn>& c, const std::string& sid, const std::string& subject,
                          const std::string& reply, std::string_view hdr, std::string_view payload)
{
    std::string o;
    if (!hdr.empty() && c->headers)
    {
        o = "HMSG " + subject + " " + sid + (reply.empty() ? "" : " " + reply) + " " + std::to_string(hdr.size()) + " " +
            std::to_string(hdr.size() + payload.size()) + "\r\n";
        o.append(hdr);
    }
    else
        o = "MSG " + subject + " " + sid + (reply.empty() ? "" : " " + reply) + " " + std::to_string(payload.size()) + "\r\n";
    o.append(payload);
    o += "\r\n";
    // A slow consumer is let go, as nats-server lets it go: sent nothing more, and closed (its subscriptions with it)
    // once the delivery that found it is done -- closing it here would clear the subscriptions deliver() is walking.
    // (A client over --web's WebSocket owes nothing here, its bytes going on at once; the web port bounds it.)
    if (c->slow)
        return;
    if (!c->bridge && c->unsent() + o.size() > nats_max_pending)
    {
        c->slow = true;
        m_slow.push_back(c);
        return;
    }
    c->queue_out(std::move(o));
    flush_conn(c);
    ++messages_out;
}

void nats_front::let_go_slow()
{
    auto slow = std::move(m_slow);
    m_slow.clear();
    for (const auto& c : slow)
    {
        ++slow_consumers;
        m_server.close_conn(c);
    }
}

void nats_front::deliver(const std::string& subject, const std::string& reply, std::string_view hdr,
                         std::string_view payload, const nconn* skip)
{
    // Each plain subscription gets it; each queue group once, its members in turn.
    std::map<std::string, std::vector<std::pair<std::shared_ptr<nconn>, std::string>>> groups;
    std::erase_if(m_conns, [](const std::weak_ptr<nconn>& w) {
        const auto c = w.lock();
        return !c || c->dead;
    });
    for (const auto& w : m_conns)
    {
        auto c = w.lock();
        if (!c || !c->connected || (skip == c.get() && !c->echo))
            continue;
        for (auto it = c->subs.begin(); it != c->subs.end();)
        {
            auto& s = it->second;
            if (!matches(s.subject, subject))
            {
                ++it;
                continue;
            }
            if (!s.queue.empty())
            {
                groups[s.subject + " " + s.queue].emplace_back(c, it->first);
                ++it;
                continue;
            }
            send_msg(c, it->first, subject, reply, hdr, payload);
            if (s.max && ++s.got >= s.max)
                it = c->subs.erase(it);
            else
                ++it;
        }
    }
    for (auto& [g, members] : groups)
    {
        size_t& rr = m_queue_rr[g];
        auto& [c, sid] = members[rr++ % members.size()];
        send_msg(c, sid, subject, reply, hdr, payload);
        if (auto it = c->subs.find(sid); it != c->subs.end() && it->second.max && ++it->second.got >= it->second.max)
            c->subs.erase(it);
    }
    let_go_slow();
}

void nats_front::publish(const std::shared_ptr<nconn>& from, const std::string& subject, const std::string& reply,
                         std::string_view hdr, std::string_view payload)
{
    if (subject.starts_with("$JS.API."))
        return js_api(from, subject, reply, payload);
    if (subject.starts_with("$JS.ACK."))
        return js_ack(subject, reply, payload);
    // A subject a JetStream stream takes is stored first; its acknowledgement goes to the reply.
    if (js_stream* s = stream_for(subject))
        return js_store(*s, from, subject, reply, hdr, payload);
    bool heard = false;
    for (const auto& w : m_conns)
        if (auto c = w.lock(); c && c->connected)
            for (const auto& [sid, s] : c->subs)
                heard = heard || matches(s.subject, subject);
    deliver(subject, reply, hdr, payload, from.get());
    // No responders: a request nobody can answer is told so at once (NATS 2.2's 503), naming the subject asked, as
    // nats-server's does.
    if (!heard && !reply.empty() && from->no_responders && from->headers)
        for (const auto& [sid, s] : from->subs)
            if (matches(s.subject, reply))
            {
                send_msg(from, sid, reply, {}, "NATS/1.0 503\r\nNats-Subject: " + subject + "\r\n\r\n", {});
                break;
            }
}

void nats_front::reply_json(const std::string& reply, const std::string& json)
{
    if (!reply.empty())
        deliver(reply, {}, {}, json, nullptr);
}

// ─── JetStream ──────────────────────────────────────────────────────────────

nats_front::js_stream* nats_front::stream_named(const std::string& name)
{
    auto it = m_streams.find(name);
    return it == m_streams.end() ? nullptr : it->second.get();
}

nats_front::js_stream* nats_front::stream_for(std::string_view subject)
{
    for (auto& [n, s] : m_streams)
        for (const auto& p : s->subjects)
            if (matches(p, subject))
                return s.get();
    return nullptr;
}

void nats_front::load_streams()
{
    // Every nats.<stream> topic with its JetStream configuration, and its consumers from their file.
    std::set<std::string> seen;
    for (const auto& [name, t] : m_run.m_topics.all())
    {
        const auto cfg = t.configs.find("nats");
        if (!name.starts_with("nats.") || cfg == t.configs.end())
            continue;
        const std::string sname = name.substr(5);
        seen.insert(sname);
        if (m_streams.contains(sname))
            continue;
        jv doc;
        socketley::json::json_reader rd(cfg->second);
        if (!rd.document(doc))
            continue;
        auto s = std::make_unique<js_stream>();
        s->name = sname;
        s->topic = name;
        s->config_json = cfg->second;
        s->subjects = strings_of(doc, "subjects");
        if (s->subjects.empty())
            s->subjects = {sname};
        s->retention = str_of(doc, "retention", "limits");
        s->max_msgs = set_or(doc, "max_msgs", -1);
        s->max_bytes = set_or(doc, "max_bytes", -1);
        s->max_age_ms = num_of(doc, "max_age", 0) / 1000000;
        s->max_msg_size = set_or(doc, "max_msg_size", -1);
        s->max_msgs_per_subject = set_or(doc, "max_msgs_per_subject", -1);
        s->discard = str_of(doc, "discard", "old");
        s->duplicate_window_ms = set_or(doc, "duplicate_window", 120000000000) / 1000000;
        s->allow_rollup = bool_of(doc, "allow_rollup_hdrs", false);
        s->allow_direct = bool_of(doc, "allow_direct", false);
        s->deny_delete = bool_of(doc, "deny_delete", false);
        s->deny_purge = bool_of(doc, "deny_purge", false);
        s->discard_new_per_subject = bool_of(doc, "discard_new_per_subject", false);
        s->indexed = s->max_msgs_per_subject > 0 || s->allow_rollup || s->allow_direct || sname.starts_with("KV_") ||
                     sname.starts_with("OBJ_");
        s->created_ms = num_of(doc, "created_ms", socketley::wall::now_ms());
        // The deleted messages and the consumers, kept beside the partition.
        if (partition* p = m_run.local(name, 0); p && p->log)
        {
            std::string text;
            if (socketley::read_file(p->log->dir() + "/nats-deleted", text))
                for (size_t at = 0; at < text.size();)
                {
                    const size_t e = std::min(text.find('\n', at), text.size());
                    bool okn = true;
                    const uint64_t seq = to_u64(text.substr(at, e - at), okn);
                    if (okn)
                        s->deleted.insert(seq);
                    at = e + 1;
                }
            if (socketley::read_file(p->log->dir() + "/nats-consumers", text))
                for (size_t at = 0; at < text.size();)
                {
                    const size_t e = std::min(text.find('\n', at), text.size());
                    const std::string line = text.substr(at, e - at);
                    at = e + 1;
                    jv k;
                    socketley::json::json_reader kr(line);
                    if (!kr.document(k))
                        continue;
                    auto c = std::make_unique<js_consumer>();
                    c->name = str_of(k, "name");
                    c->durable = true;
                    c->config_json = str_of(k, "config");
                    c->next_seq = static_cast<uint64_t>(num_of(k, "next_seq", 1));
                    c->cseq = static_cast<uint64_t>(num_of(k, "cseq", 0));
                    c->ack_floor_sseq = static_cast<uint64_t>(num_of(k, "ack_floor_sseq", 0));
                    c->ack_floor_cseq = static_cast<uint64_t>(num_of(k, "ack_floor_cseq", 0));
                    c->created_ms = num_of(k, "created_ms", 0);
                    jv cfgj;
                    socketley::json::json_reader cr(c->config_json);
                    if (c->name.empty() || !cr.document(cfgj))
                        continue;
                    c->deliver_subject = str_of(cfgj, "deliver_subject");
                    c->deliver_group = str_of(cfgj, "deliver_group");
                    c->deliver_policy = str_of(cfgj, "deliver_policy", "all");
                    c->ack_policy = str_of(cfgj, "ack_policy", "explicit");
                    c->ack_wait_ms = set_or(cfgj, "ack_wait", 30000000000) / 1000000;
                    c->max_deliver = num_of(cfgj, "max_deliver", -1);
                    c->max_ack_pending = set_or(cfgj, "max_ack_pending", 1000);
                    c->idle_heartbeat_ms = num_of(cfgj, "idle_heartbeat", 0) / 1000000;
                    if (const std::string fs = str_of(cfgj, "filter_subject"); !fs.empty())
                        c->filters.push_back(fs);
                    for (const auto& fs : strings_of(cfgj, "filter_subjects"))
                        c->filters.push_back(fs);
                    if (const jv* b = field(cfgj, "backoff"); b && b->k == jv::kind::array)
                        for (const auto& i : b->items)
                        {
                            int64_t ns = 0;
                            std::from_chars(i.s.data(), i.s.data() + i.s.size(), ns);
                            c->backoff_ms.push_back(ns / 1000000);
                        }
                    // What was out unacknowledged at the stop is sent again.
                    c->next_seq = std::max<uint64_t>(c->ack_floor_sseq + 1, std::min(c->next_seq, c->ack_floor_sseq + 1));
                    s->consumers[c->name] = std::move(c);
                }
        }
        if (s->indexed)
            build_index(*s);
        m_streams[sname] = std::move(s);
    }
    std::erase_if(m_streams, [&](const auto& kv) { return !seen.contains(kv.first); });
}

void nats_front::save_consumers(js_stream& s)
{
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log)
        return;
    std::string text;
    for (const auto& [n, k] : s.consumers)
    {
        if (!k->durable)
            continue;
        text += "{\"name\":" + q(n) + ",\"config\":" + q(k->config_json) + ",\"next_seq\":" + std::to_string(k->next_seq) +
                ",\"cseq\":" + std::to_string(k->cseq) + ",\"ack_floor_sseq\":" + std::to_string(k->ack_floor_sseq) +
                ",\"ack_floor_cseq\":" + std::to_string(k->ack_floor_cseq) + ",\"created_ms\":" +
                std::to_string(k->created_ms) + "}\n";
        k->dirty = false;
    }
    socketley::replace_file(p->log->dir() + "/nats-consumers", text, socketley::durability::data, nullptr);
    s.saved_ms = socketley::wall::now_ms_coarse();
}

bool nats_front::read_at(js_stream& s, uint64_t seq, std::string& subject, std::string& hdr, std::string& data,
                         int64_t& ts, uint64_t& got_seq)
{
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log || seq == 0)
        return false;
    int64_t off = static_cast<int64_t>(seq - 1);
    const int64_t end = stream_run::readable_end(*p);
    if (off < p->log->start())
        off = p->log->start();
    while (off < end)
    {
        seglog::span sp;
        if (p->log->read(off, 1u << 20, sp) != seglog::read_status::ok || sp.len == 0)
            return false;
        std::string buf(sp.len, '\0');
        if (::pread(sp.fd, buf.data(), sp.len, static_cast<off_t>(sp.pos)) != static_cast<ssize_t>(sp.len))
            return false;
        std::string opened;
        bool found = false;
        int64_t next = off;
        for (size_t at = 0; at + seglog::batch_prefix <= buf.size() && !found;)
        {
            seglog::batch_view b;
            const char* bad = nullptr;
            if (!seglog::batch_view::parse(buf.data() + at, buf.size() - at, b, bad))
                break;
            if (!b.control())
                seglog::for_each_record_opened(buf.data() + at, b, opened, [&](const seglog::record_view& r) {
                    if (found || r.offset < off || s.deleted.contains(static_cast<uint64_t>(r.offset) + 1))
                        return;
                    found = true;
                    got_seq = static_cast<uint64_t>(r.offset) + 1;
                    subject.assign(r.key);
                    data.assign(r.value);
                    ts = r.timestamp;
                    std::vector<std::pair<std::string, std::string>> h;
                    for (const auto& hv : r.headers)
                        h.emplace_back(std::string(hv.key), std::string(hv.value));
                    hdr = nats_headers(h);
                }, bad);
            next = std::max(next, b.last_offset() + 1);
            at += b.size();
        }
        if (found)
            return true;
        if (next <= off)
            return false;
        off = next;
    }
    return false;
}

void nats_front::enforce_limits(js_stream& s)
{
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log)
        return;
    if (s.max_msgs > 0 && s.discard == "old")
    {
        const int64_t keep_from = p->log->end() - s.max_msgs;
        if (keep_from > p->log->start())
            p->log->delete_before(std::min(keep_from, p->log->high_watermark()));
    }
    std::erase_if(s.deleted, [&](uint64_t seq) { return static_cast<int64_t>(seq) <= p->log->start(); });
    if (s.indexed)
        for (auto it = s.by_subject.begin(); it != s.by_subject.end();)
        {
            auto& seqs = it->second;
            const auto cut = std::upper_bound(seqs.begin(), seqs.end(), static_cast<uint64_t>(p->log->start()));
            for (auto x = seqs.begin(); x != cut; ++x)
                s.subject_of.erase(*x);
            seqs.erase(seqs.begin(), cut);
            it = seqs.empty() ? s.by_subject.erase(it) : std::next(it);
        }
}

void nats_front::build_index(js_stream& s)
{
    s.by_subject.clear();
    s.subject_of.clear();
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log)
        return;
    std::string opened;
    p->log->replay([&](const char* bp, const seglog::batch_view& b) {
        if (b.control())
            return;
        const char* bad = nullptr;
        seglog::for_each_record_opened(bp, b, opened, [&](const seglog::record_view& r) {
            const uint64_t seq = static_cast<uint64_t>(r.offset) + 1;
            if (s.deleted.contains(seq))
                return;
            std::string subject(r.key);
            s.by_subject[subject].push_back(seq);
            s.subject_of[seq] = std::move(subject);
        }, bad);
    });
}

uint64_t nats_front::last_of(const js_stream& s, const std::string& subject) const
{
    const auto it = s.by_subject.find(subject);
    return it == s.by_subject.end() || it->second.empty() ? 0 : it->second.back();
}

void nats_front::save_deleted(js_stream& s)
{
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log)
        return;
    std::string text;
    for (const uint64_t d : s.deleted)
        text += std::to_string(d) + "\n";
    socketley::replace_file(p->log->dir() + "/nats-deleted", text, socketley::durability::data, nullptr);
}

void nats_front::forget_seq(js_stream& s, uint64_t seq)
{
    s.deleted.insert(seq);
    if (auto it = s.subject_of.find(seq); it != s.subject_of.end())
    {
        if (auto bs = s.by_subject.find(it->second); bs != s.by_subject.end())
        {
            std::erase(bs->second, seq);
            if (bs->second.empty())
                s.by_subject.erase(bs);
        }
        s.subject_of.erase(it);
    }
}

bool nats_front::find_msg(js_stream& s, uint64_t seq, const std::string& last_by_subj, const std::string& next_by_subj,
                          std::string& subject, std::string& hdr, std::string& data, int64_t& ts, uint64_t& got)
{
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log)
        return false;
    if (!last_by_subj.empty())
    {
        if (s.indexed)
        {
            // The newest of the subjects the filter names.
            uint64_t best = 0;
            for (const auto& [sj, seqs] : s.by_subject)
                if (!seqs.empty() && matches(last_by_subj, sj))
                    best = std::max(best, seqs.back());
            return best && read_at(s, best, subject, hdr, data, ts, got) && got == best;
        }
        // The newest of the subject: looked for from the end, a batch at a time backwards by offsets.
        for (int64_t at = p->log->end(); at > p->log->start(); --at)
            if (read_at(s, static_cast<uint64_t>(at), subject, hdr, data, ts, got) && got == static_cast<uint64_t>(at) &&
                matches(last_by_subj, subject))
                return true;
        return false;
    }
    if (!next_by_subj.empty())
    {
        if (s.indexed)
        {
            uint64_t best = UINT64_MAX;
            for (const auto& [sj, seqs] : s.by_subject)
                if (matches(next_by_subj, sj))
                    if (auto it = std::lower_bound(seqs.begin(), seqs.end(), std::max<uint64_t>(seq, 1)); it != seqs.end())
                        best = std::min(best, *it);
            return best != UINT64_MAX && read_at(s, best, subject, hdr, data, ts, got) && got == best;
        }
        for (uint64_t at = std::max<uint64_t>(seq, 1); at <= static_cast<uint64_t>(p->log->end()); at = got + 1)
        {
            if (!read_at(s, at, subject, hdr, data, ts, got))
                return false;
            if (matches(next_by_subj, subject))
                return true;
        }
        return false;
    }
    return seq > 0 && read_at(s, seq, subject, hdr, data, ts, got) && got == seq;
}

void nats_front::direct_get(const std::shared_ptr<nconn>& c, const std::string& subject, const std::string& reply,
                            std::string_view body)
{
    // $JS.API.DIRECT.GET.<stream> with a request, or $JS.API.DIRECT.GET.<stream>.<subject> for the subject's newest.
    const auto t = tokens(subject);
    if (t.size() < 5 || reply.empty())
        return;
    const std::string sname(t[4]);
    std::string last;
    for (size_t i = 5; i < t.size(); ++i)
        last += (last.empty() ? "" : ".") + std::string(t[i]);
    js_stream* s = stream_named(sname);
    const auto status = [&](std::string_view line) { deliver(reply, {}, "NATS/1.0 " + std::string(line) + "\r\n\r\n", {}, nullptr); };
    if (!s || !s->allow_direct)
        return status("404 Message Not Found");
    if (!c->admin && !m_run.may_as(c->principal, c->peer, acl_op::read, acl_resource::topic, s->topic, nullptr))
        return status("408 Permissions Violation");
    uint64_t seq = 0;
    std::string next;
    if (last.empty())
    {
        jv doc;
        socketley::json::json_reader rd(body);
        if (!rd.document(doc))
            return status("408 Bad Request");
        seq = static_cast<uint64_t>(std::max<int64_t>(0, num_of(doc, "seq", 0)));
        last = str_of(doc, "last_by_subj");
        next = str_of(doc, "next_by_subj");
    }
    std::string sj, hdr, data;
    int64_t ts = 0;
    uint64_t got = 0;
    if (!find_msg(*s, seq, last, next, sj, hdr, data, ts, got))
        return status("404 Message Not Found");
    // The message with the stream's own headers before its own, as nats-server answers a direct get.
    std::string h = "NATS/1.0\r\nNats-Stream: " + s->name + "\r\nNats-Subject: " + sj + "\r\nNats-Sequence: " +
                    std::to_string(got) + "\r\nNats-Time-Stamp: " + rfc3339(ts) + "\r\n";
    if (const size_t first = hdr.find("\r\n"); first != std::string::npos && hdr.size() > first + 2)
        h += hdr.substr(first + 2);
    else
        h += "\r\n";
    deliver(reply, {}, h, data, nullptr);
}

void nats_front::js_store(js_stream& s, const std::shared_ptr<nconn>& from, const std::string& subject,
                          const std::string& reply, std::string_view hdr, std::string_view payload)
{
    (void)from;
    const auto headers = parse_headers(hdr);
    const auto ack_error = [&](int code, int err_code, std::string_view why) {
        reply_json(reply, pub_ack_error(s.name, code, err_code, why));
    };
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log || !p->leader)
        return ack_error(503, 10008, "JetStream stream is led by another node");
    if (s.max_msg_size >= 0 && static_cast<int64_t>(payload.size()) > s.max_msg_size)
        return ack_error(400, 10054, "message size exceeds maximum allowed");
    const int64_t now = socketley::wall::now_ms();
    // Nats-Expected-Stream and Nats-Expected-Last-Sequence, as JetStream checks them.
    if (const std::string es = header_value(headers, "Nats-Expected-Stream"); !es.empty() && es != s.name)
        return ack_error(400, 10060, "expected stream does not match");
    if (const std::string el = header_value(headers, "Nats-Expected-Last-Sequence"); !el.empty())
    {
        bool okn = true;
        const uint64_t want = to_u64(el, okn);
        if (!okn || want != static_cast<uint64_t>(p->log->end()))
            return ack_error(400, 10071, "wrong last sequence: " + std::to_string(p->log->end()));
    }
    // A KV's optimistic writes: the subject's newest sequence must be the one named (0: the subject has none).
    if (const std::string el = header_value(headers, "Nats-Expected-Last-Subject-Sequence"); !el.empty())
    {
        bool okn = true;
        const uint64_t want = to_u64(el, okn);
        if (!s.indexed)
            build_index(s), s.indexed = true;
        if (!okn || want != last_of(s, subject))
            return ack_error(400, 10071, "wrong last sequence: " + std::to_string(last_of(s, subject)));
    }
    const std::string rollup = header_value(headers, "Nats-Rollup");
    if (!rollup.empty() && (!s.allow_rollup || (rollup != "sub" && rollup != "all")))
        return ack_error(400, 10115, "rollup not permitted");
    if (s.discard == "new" && s.discard_new_per_subject && s.max_msgs_per_subject > 0 && s.indexed)
        if (auto it = s.by_subject.find(subject);
            it != s.by_subject.end() && static_cast<int64_t>(it->second.size()) >= s.max_msgs_per_subject)
            return ack_error(503, 10077, "maximum messages per subject exceeded");
    // The duplicate window by Nats-Msg-Id.
    const std::string msg_id = header_value(headers, "Nats-Msg-Id");
    while (!s.dedup_order.empty() && now - s.dedup_order.front().first > s.duplicate_window_ms)
    {
        s.dedup.erase(s.dedup_order.front().second);
        s.dedup_order.pop_front();
    }
    if (!msg_id.empty())
        if (auto d = s.dedup.find(msg_id); d != s.dedup.end())
            return reply_json(reply, "{\"stream\":" + q(s.name) + ",\"seq\":" + std::to_string(d->second.first) +
                                         ",\"duplicate\":true}");
    if (s.discard == "new" && ((s.max_msgs > 0 && p->log->end() - p->log->start() >= s.max_msgs) ||
                               (s.max_bytes > 0 && static_cast<int64_t>(p->log->bytes()) >= s.max_bytes)))
        return ack_error(503, 10077, "maximum messages exceeded");
    std::vector<std::pair<std::string_view, std::string_view>> rh;
    for (const auto& [k, v] : headers)
        rh.emplace_back(k, v);
    seglog::batch_builder bb(now);
    bb.add(now, subject, false, payload, false, rh);
    auto batch = std::make_shared<std::string>(bb.finish());
    const topic_meta* t = m_run.m_topics.find(s.topic);
    seglog::log::appended a;
    if (!p->log->append(batch->data(), static_cast<uint32_t>(batch->size()), t ? epoch_of(*t, 0) : 0, now, false, batch, a))
        return ack_error(503, 10077, "the stream could not store the message");
    ++js_stored;
    const uint64_t seq = static_cast<uint64_t>(a.base) + 1;
    if (s.indexed)
    {
        bool dropped = false;
        // A rollup keeps this message alone of its subject, or of the stream.
        if (rollup == "sub")
            if (auto it = s.by_subject.find(subject); it != s.by_subject.end())
                for (const uint64_t old : std::vector<uint64_t>(it->second))
                {
                    forget_seq(s, old);
                    dropped = true;
                }
        if (rollup == "all")
            for (const auto& [sj, seqs] : std::map<std::string, std::vector<uint64_t>>(s.by_subject))
                for (const uint64_t old : seqs)
                {
                    forget_seq(s, old);
                    dropped = true;
                }
        s.by_subject[subject].push_back(seq);
        s.subject_of[seq] = subject;
        // max_msgs_per_subject: the subject's oldest let go (a KV's history).
        if (s.max_msgs_per_subject > 0)
            while (static_cast<int64_t>(s.by_subject[subject].size()) > s.max_msgs_per_subject)
            {
                forget_seq(s, s.by_subject[subject].front());
                dropped = true;
            }
        if (dropped)
            save_deleted(s);
    }
    if (!msg_id.empty())
    {
        s.dedup[msg_id] = {seq, now};
        s.dedup_order.emplace_back(now, msg_id);
    }
    const std::string name = s.name;
    p->log->when_durable(a.last + 1, [this, alive = m_alive, reply, name, seq](bool okd) {
        if (!*alive)
            return;
        if (!okd)
            return reply_json(reply, pub_ack_error(name, 503, 10077, "storage failed"));
        reply_json(reply, "{\"stream\":" + q(name) + ",\"seq\":" + std::to_string(seq) + "}");
        if (js_stream* st = stream_named(name))
        {
            enforce_limits(*st);
            if (partition* pp = m_run.local(st->topic, 0))
                m_run.wake_fetches(*pp);
            pump(*st);
        }
    });
}

std::string nats_front::stream_info(const js_stream& s) const
{
    partition* p = const_cast<stream_run&>(m_run).local(s.topic, 0);
    const int64_t start = p && p->log ? p->log->start() + 1 : 0, last = p && p->log ? p->log->end() : 0;
    const uint64_t bytes = p && p->log ? p->log->bytes() : 0;
    const int64_t msgs = std::max<int64_t>(0, last - start + 1 - static_cast<int64_t>(s.deleted.size()));
    // A stream nothing was ever stored in starts at sequence 0, as nats-server says; one purged at the one after its
    // last.
    const int64_t first = last == 0 ? 0 : start;
    return "{\"config\":" + s.config_json + ",\"created\":" + q(rfc3339(s.created_ms)) + ",\"state\":{\"messages\":" +
           std::to_string(msgs) + ",\"bytes\":" + std::to_string(bytes) + ",\"first_seq\":" + std::to_string(first) +
           ",\"last_seq\":" + std::to_string(last) + ",\"num_deleted\":" + std::to_string(s.deleted.size()) +
           ",\"num_subjects\":" + std::to_string(s.by_subject.size()) + ",\"consumer_count\":" +
           std::to_string(s.consumers.size()) + "}}";
}

std::string nats_front::consumer_info(const js_stream& s, const js_consumer& k) const
{
    partition* p = const_cast<stream_run&>(m_run).local(s.topic, 0);
    const int64_t last = p && p->log ? p->log->end() : 0;
    uint64_t pending = last > static_cast<int64_t>(k.next_seq) - 1 ? static_cast<uint64_t>(last) - (k.next_seq - 1) : 0;
    // Messages deleted (MSG.DELETE) at or past the consumer's next are none it has pending, as nats-server counts.
    const uint64_t top = static_cast<uint64_t>(std::max<int64_t>(last, 0));
    pending -= std::min<uint64_t>(
        pending, static_cast<uint64_t>(std::distance(s.deleted.lower_bound(k.next_seq), s.deleted.upper_bound(top))));
    // A filtered consumer of an indexed stream counts only its subjects' messages, as nats-server does.
    if (s.indexed && !k.filters.empty())
    {
        pending = k.first_seqs.size();
        for (const auto& [sj, seqs] : s.by_subject)
            if (std::any_of(k.filters.begin(), k.filters.end(), [&](const std::string& f) { return matches(f, sj); }))
                pending += static_cast<uint64_t>(seqs.end() - std::lower_bound(seqs.begin(), seqs.end(), k.next_seq));
    }
    // Redelivered: the messages delivered more than once, not every one delivered (`deliveries` counts each's).
    const auto redelivered =
        std::count_if(k.deliveries.begin(), k.deliveries.end(), [](const auto& d) { return d.second > 1; });
    return "{\"stream_name\":" + q(s.name) + ",\"name\":" + q(k.name) + ",\"created\":" + q(rfc3339(k.created_ms)) +
           ",\"config\":" + k.config_json + ",\"delivered\":{\"consumer_seq\":" + std::to_string(k.cseq) +
           ",\"stream_seq\":" + std::to_string(k.delivered_sseq) + "},\"ack_floor\":{\"consumer_seq\":" +
           std::to_string(k.ack_floor_cseq) + ",\"stream_seq\":" + std::to_string(k.ack_floor_sseq) +
           "},\"num_ack_pending\":" + std::to_string(k.out.size()) + ",\"num_redelivered\":" +
           std::to_string(redelivered) + ",\"num_waiting\":" + std::to_string(k.waiting.size()) +
           ",\"num_pending\":" + std::to_string(pending) + "}";
}

void nats_front::js_api(const std::shared_ptr<nconn>& c, const std::string& subject, const std::string& reply,
                        std::string_view body)
{
    const auto t = tokens(subject);   // $JS API <OP> ...
    std::string op;
    for (size_t i = 2; i < t.size(); ++i)
        op += (op.empty() ? "" : ".") + std::string(t[i]);
    jv doc;
    if (!body.empty())
    {
        socketley::json::json_reader rd(body);
        if (!rd.document(doc))
            doc = jv{};
    }
    const auto fail = [&](std::string_view type, int code, int err_code, std::string_view why) {
        reply_json(reply, js_error(type, code, err_code, why));
    };
    if (t.size() >= 5 && t[2] == "DIRECT" && t[3] == "GET")
        return direct_get(c, subject, reply, body);
    if (op == "INFO")
    {
        size_t consumers = 0;
        for (const auto& [n, s] : m_streams)
            consumers += s->consumers.size();
        return reply_json(reply, "{\"type\":\"io.nats.jetstream.api.v1.account_info_response\",\"memory\":0,"
                                 "\"storage\":0,\"streams\":" + std::to_string(m_streams.size()) + ",\"consumers\":" +
                                     std::to_string(consumers) +
                                     ",\"limits\":{\"max_memory\":-1,\"max_storage\":-1,\"max_streams\":-1,"
                                     "\"max_consumers\":" + std::to_string(max_consumers) +
                                     "},\"api\":{\"total\":0,\"errors\":0}}");
    }
    // STREAM.CREATE.<name>, UPDATE, INFO, DELETE, PURGE, MSG.GET, MSG.DELETE; STREAM.LIST, STREAM.NAMES
    if (op == "STREAM.LIST" || op == "STREAM.NAMES")
    {
        const bool names = op == "STREAM.NAMES";
        std::string items;
        size_t n = 0;
        const int64_t offset = num_of(doc, "offset", 0);
        for (const auto& [name, s] : m_streams)
        {
            // A stream is listed to who may see it, as STREAM.INFO tells it.
            if (!c->admin && !m_run.may_as(c->principal, c->peer, acl_op::describe, acl_resource::topic, s->topic, nullptr))
                continue;
            if (static_cast<int64_t>(n++) < offset)
                continue;
            items += (items.empty() ? "" : ",") + (names ? q(name) : stream_info(*s));
        }
        return reply_json(reply, std::string("{\"type\":\"io.nats.jetstream.api.v1.stream_") +
                                     (names ? "names" : "list") + "_response\",\"total\":" + std::to_string(n) +
                                     ",\"offset\":" + std::to_string(offset) + ",\"limit\":1024,\"" +
                                     (names ? "streams" : "streams") + "\":[" + items + "]}");
    }
    if (t.size() >= 5 && t[2] == "STREAM")
    {
        const std::string action(t[3]);
        const bool msg_op = action == "MSG" && t.size() >= 6;
        const std::string name(msg_op ? t[5] : t[4]);
        const std::string type = "io.nats.jetstream.api.v1.stream_" +
                                 std::string(msg_op ? (t[4] == "GET" ? "msg_get" : "msg_delete") : action == "CREATE" ? "create"
                                             : action == "UPDATE" ? "update" : action == "INFO" ? "info"
                                             : action == "DELETE" ? "delete" : action == "PURGE" ? "purge" : "unknown") +
                                 "_response";
        if (!c->admin && !m_run.may_as(c->principal, c->peer, action == "INFO" || (msg_op && t[4] == "GET") ? acl_op::describe
                                                                                                         : acl_op::alter,
                                         acl_resource::topic, "nats." + name, nullptr))
            return fail(type, 403, 10003, "authorization violation");
        if (action == "CREATE" || action == "UPDATE")
        {
            // nats-server's codes: 10056 for a body naming another stream than the subject, 10052 (an invalid
            // configuration, which it answers 500) for a name it cannot be: empty, or with '.', '*', '>', '\\', '/'
            // or white space anywhere in it.
            // A body that is no JSON would be kept as the topic's setting and never read back as a stream.
            if (!body.empty() && doc.k != jv::kind::object)
                return fail(type, 400, 10025, "invalid JSON");
            if (str_of(doc, "name", name) != name)
                return fail(type, 400, 10056, "stream name in subject does not match request");
            if (!valid_subject(name, false) || name.find_first_of(".*>\\/ \t\r\n") != std::string::npos)
                return fail(type, 500, 10052, "stream name is required and can not contain '.', '*', '>', '\\', '/'");
            js_stream* had = stream_named(name);
            // The same stream asked again is had again; another configuration under its name is refused, as
            // nats-server refuses it: every setting the stream keeps compared with its default where unnamed.
            if (action == "CREATE" && had)
            {
                jv kept;
                socketley::json::json_reader rd(had->config_json);
                if (!rd.document(kept))
                    kept = jv{};
                auto subjects = strings_of(doc, "subjects");
                if (subjects.empty())
                    subjects = {name};
                const bool same =
                    subjects == had->subjects && str_of(doc, "retention", "limits") == had->retention &&
                    set_or(doc, "max_msgs", -1) == had->max_msgs && set_or(doc, "max_bytes", -1) == had->max_bytes &&
                    num_of(doc, "max_age", 0) / 1000000 == had->max_age_ms &&
                    set_or(doc, "max_msg_size", -1) == had->max_msg_size &&
                    set_or(doc, "max_msgs_per_subject", -1) == had->max_msgs_per_subject &&
                    str_of(doc, "discard", "old") == had->discard &&
                    set_or(doc, "duplicate_window", 120000000000) / 1000000 == had->duplicate_window_ms &&
                    str_of(doc, "storage", "file") == str_of(kept, "storage", "file") &&
                    set_or(doc, "num_replicas", 1) == set_or(kept, "num_replicas", 1);
                if (!same)
                    return fail(type, 400, 10058, "stream name already in use with a different configuration");
                return reply_json(reply, "{\"type\":" + q(type) + "," + stream_info(*had).substr(1));
            }
            if (action == "UPDATE" && !had)
                return fail(type, 404, 10059, "stream not found");
            auto subjects = strings_of(doc, "subjects");
            if (subjects.empty())
                subjects = {name};
            for (const auto& sj : subjects)
            {
                if (!valid_subject(sj, true) || sj.starts_with("$JS."))
                    return fail(type, 400, 10052, "invalid subject " + sj);
                // The stream takes every message of its subjects to itself: its maker must be one who may read them.
                if (!allowed(*c, false, sj))
                    return fail(type, 403, 10003, "authorization violation: subject " + sj);
                for (const auto& [on, os] : m_streams)
                    if (on != name)
                        for (const auto& osj : os->subjects)
                            if (matches(osj, sj) || matches(sj, osj))
                                return fail(type, 400, 10065, "subjects overlap with an existing stream");
            }
            if (str_of(doc, "storage", "file") == "memory")
                {}   // kept on the disk all the same, as every topic is
            // The config as the client gave it, with the stream's created time kept.
            std::string config(body.empty() ? std::string("{\"name\":" + q(name) + "}") : std::string(body));
            const int64_t created = had ? had->created_ms : socketley::wall::now_ms();
            if (!config.empty() && config.back() == '}' && config.find("\"created_ms\"") == std::string::npos)
                config.insert(config.size() - 1, ",\"created_ms\":" + std::to_string(created));
            const std::string topic = "nats." + name;
            std::map<std::string, std::string> tc;
            tc["nats"] = config;
            // A JetStream mirror of a stream at another site: the topic mirrors nats.<name> of the --replicate source
            // its "domain" names, with the same sequences.
            if (const jv* m = field(doc, "mirror"); m && m->k == jv::kind::object)
            {
                const std::string from = str_of(*m, "name"), site = str_of(*m, "domain");
                if (from.empty() || site.empty() || !m_run.m_mirror || !m_run.m_mirror->has_source(site))
                    return fail(type, 400, 10029, "a mirror names its stream and, as domain, a --replicate source");
                tc["mirror"] = site + ":nats." + from;
            }
            if (const int64_t age = num_of(doc, "max_age", 0); age > 0)
                tc["retention.ms"] = std::to_string(age / 1000000);
            else
                tc["retention.ms"] = "-1";
            tc["retention.bytes"] = std::to_string(set_or(doc, "max_bytes", -1));
            if (had)
            {
                topic_meta* tm = m_run.m_topics.find_mut(topic);
                if (!tm)
                    return fail(type, 500, 10049, "the stream's topic is gone");
                for (auto& [k, v] : tc)
                    tm->configs[k] = v;
                m_streams.erase(name);
            }
            else
            {
                // A topic as any other is: its name one a topic may have, and room for its partition.
                std::string no = topic_store::name_refusal(topic);
                if (no.empty())
                    m_run.partitions_fit(1, no);
                if (!no.empty())
                    return fail(type, 400, 10052, no);
                // One partition, led by this shard, where NATS is served.
                topic_meta tm;
                tm.name = topic;
                tm.id = topic_store::new_id();
                tm.configs = tc;
                tm.owners.push_back(m_run.owner_of_shard(m_run.m_shard));
                m_run.m_topics.put(std::move(tm));
            }
            std::string why;
            m_run.topics_saved();
            if (!m_run.open_partitions(why))
                LOG_ERROR(("stream " + std::string(m_run.m_owner.get_name()) + ": " + why).c_str());
            load_streams();
            js_stream* s = stream_named(name);
            if (!s)
                return fail(type, 500, 10049, "the stream could not be made");
            return reply_json(reply, "{\"type\":" + q(type) + "," + stream_info(*s).substr(1));
        }
        js_stream* s = stream_named(name);
        if (!s)
            return fail(type, 404, 10059, "stream not found");
        partition* p = m_run.local(s->topic, 0);
        if (action == "INFO")
        {
            std::string info = stream_info(*s);
            // subjects_filter: each matching subject's message count in the state (a KV's keys, an object list).
            if (const std::string sf = str_of(doc, "subjects_filter"); !sf.empty() && s->indexed && info.size() > 2)
            {
                std::string subjects;
                for (const auto& [sj, seqs] : s->by_subject)
                    if (matches(sf, sj))
                        subjects += (subjects.empty() ? "" : ",") + q(sj) + ":" + std::to_string(seqs.size());
                info.insert(info.size() - 2, ",\"subjects\":{" + subjects + "}");
            }
            return reply_json(reply, "{\"type\":" + q(type) + "," + info.substr(1));
        }
        if (action == "DELETE")
        {
            std::string why;
            m_run.delete_topic(s->topic, why);
            m_streams.erase(name);
            return reply_json(reply, "{\"type\":" + q(type) + ",\"success\":true}");
        }
        if (action == "PURGE")
        {
            if (!p || !p->log)
                return fail(type, 503, 10008, "stream is led elsewhere");
            if (s->deny_purge)
                return fail(type, 400, 10011, "stream purge is not permitted");
            // A purge of the subjects a filter names, each keeping its newest `keep`, below `seq` when given.
            if (const std::string filter = str_of(doc, "filter"); !filter.empty())
            {
                if (!s->indexed)
                {
                    build_index(*s);
                    s->indexed = true;
                }
                const int64_t keep = std::max<int64_t>(0, num_of(doc, "keep", 0));
                const int64_t below = num_of(doc, "seq", 0);
                std::vector<uint64_t> gone;
                for (const auto& [sj, seqs] : s->by_subject)
                {
                    if (!matches(filter, sj))
                        continue;
                    const size_t until = seqs.size() > static_cast<size_t>(keep) ? seqs.size() - static_cast<size_t>(keep) : 0;
                    for (size_t i = 0; i < until; ++i)
                        if (below <= 0 || seqs[i] < static_cast<uint64_t>(below))
                            gone.push_back(seqs[i]);
                }
                for (const uint64_t g : gone)
                    forget_seq(*s, g);
                save_deleted(*s);
                return reply_json(reply, "{\"type\":" + q(type) + ",\"success\":true,\"purged\":" +
                                             std::to_string(gone.size()) + "}");
            }
            const int64_t was = p->log->start();
            int64_t upto = p->log->high_watermark();
            if (const int64_t seq = num_of(doc, "seq", 0); seq > 0)
                upto = std::min<int64_t>(upto, seq - 1);
            if (const int64_t keep = num_of(doc, "keep", -1); keep >= 0)
                upto = std::min<int64_t>(upto, p->log->end() - keep);
            p->log->delete_before(std::max(upto, was));
            // Purged: the messages there were among the sequences let go, not the ones deleted or purged before.
            const int64_t now_start = p->log->start();
            const auto gone_before = std::distance(s->deleted.upper_bound(static_cast<uint64_t>(was)),
                                                   s->deleted.upper_bound(static_cast<uint64_t>(now_start)));
            const int64_t purged = std::max<int64_t>(0, now_start - was - static_cast<int64_t>(gone_before));
            enforce_limits(*s);
            return reply_json(reply, "{\"type\":" + q(type) + ",\"success\":true,\"purged\":" +
                                         std::to_string(purged) + "}");
        }
        if (msg_op && t[4] == "GET")
        {
            std::string sj, hdr, data;
            int64_t ts = 0;
            uint64_t got = 0;
            bool found = false;
            found = find_msg(*s, static_cast<uint64_t>(std::max<int64_t>(0, num_of(doc, "seq", 0))),
                             str_of(doc, "last_by_subj"), str_of(doc, "next_by_subj"), sj, hdr, data, ts, got);
            if (!found)
                return fail(type, 404, 10037, "no message found");
            return reply_json(reply, "{\"type\":" + q(type) + ",\"message\":{\"subject\":" + q(sj) + ",\"seq\":" +
                                         std::to_string(got) + ",\"hdrs\":" + q(socketley::base64::encode(hdr)) +
                                         ",\"data\":" + q(socketley::base64::encode(data)) + ",\"time\":" +
                                         q(rfc3339(ts)) + "}}");
        }
        if (msg_op && t[4] == "DELETE")
        {
            const int64_t seq = num_of(doc, "seq", 0);
            if (s->deny_delete)
                return fail(type, 400, 10010, "message delete not permitted");
            if (!p || !p->log || seq <= p->log->start() || seq > p->log->end())
                return fail(type, 400, 10057, "no message found");
            // One deleted already, or purged by subject, is no message to delete (nats-server's 10043).
            if (s->deleted.contains(static_cast<uint64_t>(seq)))
                return fail(type, 400, 10043, "sequence " + std::to_string(seq) + " not found");
            forget_seq(*s, static_cast<uint64_t>(seq));
            save_deleted(*s);
            return reply_json(reply, "{\"type\":" + q(type) + ",\"success\":true}");
        }
        return fail(type, 400, 10003, "unknown stream operation");
    }
    // CONSUMER.CREATE.<stream>[.<name>[.<filter>]], DURABLE.CREATE.<stream>.<name>, INFO, LIST, NAMES, DELETE, MSG.NEXT
    if (t.size() >= 5 && (t[2] == "CONSUMER" || (t[2] == "CONSUMER" && t[3] == "DURABLE")))
    {
        const std::string action(t[3]);
        const bool durable_create = action == "DURABLE";
        const bool next_op = action == "MSG" && t.size() >= 7;
        const std::string sname(durable_create ? t[5] : next_op ? t[5] : t[4]);
        const std::string type = "io.nats.jetstream.api.v1.consumer_" +
                                 std::string(durable_create || action == "CREATE" ? "create" : action == "INFO" ? "info"
                                             : action == "DELETE" ? "delete" : action == "LIST" ? "list"
                                             : action == "NAMES" ? "names" : "msg_next") +
                                 "_response";
        js_stream* s = stream_named(sname);
        if (!s)
            return fail(type, 404, 10059, "stream not found");
        if (!c->admin && !m_run.may_as(c->principal, c->peer, acl_op::read, acl_resource::topic, s->topic, nullptr))
            return fail(type, 403, 10003, "authorization violation");
        if (action == "LIST" || action == "NAMES")
        {
            std::string items;
            for (const auto& [n, k] : s->consumers)
                items += (items.empty() ? "" : ",") + (action == "NAMES" ? q(n) : consumer_info(*s, *k));
            return reply_json(reply, "{\"type\":" + q(type) + ",\"total\":" + std::to_string(s->consumers.size()) +
                                         ",\"offset\":0,\"limit\":1024,\"consumers\":[" + items + "]}");
        }
        if (action == "CREATE" || durable_create)
        {
            const jv* cfg = field(doc, "config");
            if (!cfg || cfg->k != jv::kind::object)
                return fail(type, 400, 10025, "consumer config required");
            // DURABLE.CREATE.<stream>.<name>, or CREATE.<stream>[.<name>[.<filter>]].
            std::string name = durable_create ? (t.size() >= 7 ? std::string(t[6]) : std::string())
                                              : (t.size() >= 6 ? std::string(t[5]) : std::string());
            if (name.empty())
                name = str_of(*cfg, "name", str_of(*cfg, "durable_name"));
            const bool durable = !str_of(*cfg, "durable_name").empty() || durable_create || !name.empty();
            if (name.empty())
                name = socketley::random_hex(8);
            if (auto had = s->consumers.find(name); had != s->consumers.end())
                return reply_json(reply, "{\"type\":" + q(type) + "," + consumer_info(*s, *had->second).substr(1));
            auto k = std::make_unique<js_consumer>();
            k->name = name;
            k->durable = durable;
            k->created_ms = socketley::wall::now_ms();
            // The config text as given, its name filled in.
            const size_t start = body.find("\"config\"");
            const size_t brace = start == std::string_view::npos ? std::string_view::npos : body.find('{', start);
            std::string cj;
            if (brace != std::string_view::npos)
            {
                int depth = 0;
                bool in_str = false;
                for (size_t i = brace; i < body.size(); ++i)
                {
                    const char ch = body[i];
                    if (in_str)
                    {
                        if (ch == '\\')
                            ++i;
                        else if (ch == '"')
                            in_str = false;
                        continue;
                    }
                    if (ch == '"')
                        in_str = true;
                    else if (ch == '{')
                        ++depth;
                    else if (ch == '}' && --depth == 0)
                    {
                        cj = std::string(body.substr(brace, i - brace + 1));
                        break;
                    }
                }
            }
            if (cj.empty())
                cj = "{}";
            if (cj.find("\"name\"") == std::string::npos)
                cj.insert(1, "\"name\":" + q(name) + (cj.size() > 2 ? "," : ""));
            k->config_json = cj;
            k->deliver_subject = str_of(*cfg, "deliver_subject");
            // A push consumer's messages are published to its subject by the broker: its maker must be one who may.
            if (!k->deliver_subject.empty() && (!valid_subject(k->deliver_subject, false) || !allowed(*c, true, k->deliver_subject)))
                return fail(type, 403, 10003, "authorization violation: deliver_subject " + k->deliver_subject);
            k->deliver_group = str_of(*cfg, "deliver_group");
            k->deliver_policy = str_of(*cfg, "deliver_policy", "all");
            k->ack_policy = str_of(*cfg, "ack_policy", "explicit");
            k->ack_wait_ms = set_or(*cfg, "ack_wait", 30000000000) / 1000000;
            k->max_deliver = num_of(*cfg, "max_deliver", -1);
            k->max_ack_pending = set_or(*cfg, "max_ack_pending", 1000);
            k->idle_heartbeat_ms = num_of(*cfg, "idle_heartbeat", 0) / 1000000;
            k->headers_only = bool_of(*cfg, "headers_only", false);
            if (const std::string fs = str_of(*cfg, "filter_subject"); !fs.empty())
                k->filters.push_back(fs);
            for (const auto& fs : strings_of(*cfg, "filter_subjects"))
                k->filters.push_back(fs);
            if (t.size() >= 7 && action == "CREATE")
            {
                const std::string head = "$JS.API.CONSUMER.CREATE." + sname + "." + name + ".";
                if (subject.starts_with(head) && subject.size() > head.size())
                    k->filters.push_back(subject.substr(head.size()));
            }
            if (const jv* b = field(*cfg, "backoff"); b && b->k == jv::kind::array)
                for (const auto& i : b->items)
                {
                    int64_t ns = 0;
                    std::from_chars(i.s.data(), i.s.data() + i.s.size(), ns);
                    k->backoff_ms.push_back(ns / 1000000);
                }
            // Where it begins.
            partition* p = m_run.local(s->topic, 0);
            const uint64_t first = p && p->log ? static_cast<uint64_t>(p->log->start()) + 1 : 1;
            const uint64_t last = p && p->log ? static_cast<uint64_t>(p->log->end()) : 0;
            if (k->deliver_policy == "new")
                k->next_seq = last + 1;
            else if (k->deliver_policy == "last_per_subject")
            {
                // The newest of each subject the consumer filters, oldest first, then what comes after.
                if (!s->indexed)
                {
                    build_index(*s);
                    s->indexed = true;
                }
                std::vector<uint64_t> newest;
                for (const auto& [sj, seqs] : s->by_subject)
                    if (!seqs.empty() &&
                        (k->filters.empty() || std::any_of(k->filters.begin(), k->filters.end(),
                                                           [&](const std::string& f) { return matches(f, sj); })))
                        newest.push_back(seqs.back());
                std::sort(newest.begin(), newest.end());
                k->first_seqs.assign(newest.begin(), newest.end());
                k->next_seq = last + 1;
            }
            else if (k->deliver_policy == "last")
                k->next_seq = std::max<uint64_t>(first, last);
            else if (k->deliver_policy == "by_start_sequence")
                k->next_seq = std::max<uint64_t>(first, static_cast<uint64_t>(num_of(*cfg, "opt_start_seq", 1)));
            else if (k->deliver_policy == "by_start_time" && p && p->log)
            {
                const std::string when = str_of(*cfg, "opt_start_time");
                int64_t ms = 0;
                bool midnight = false;
                if (socketley::civil::parse_iso8601(when, ms, midnight))
                    k->next_seq = static_cast<uint64_t>(p->log->offset_for_time(ms)) + 1;
                else
                    k->next_seq = first;
            }
            else
                k->next_seq = first;
            k->ack_floor_sseq = k->next_seq - 1;
            if (!s->consumers.contains(name) && s->consumers.size() >= max_consumers)
                return reply_json(reply, js_error(type, 400, 10026, "maximum consumers limit reached"));
            const std::string info = consumer_info(*s, *k);
            s->consumers[name] = std::move(k);
            save_consumers(*s);
            // Answered before the first delivery, as nats-server does: a client asks the consumer's info next and
            // reads what came before that answer as delivered.
            reply_json(reply, "{\"type\":" + q(type) + "," + info.substr(1));
            pump(*s);
            return;
        }
        const std::string cname(next_op ? t[6] : (t.size() >= 6 ? t[5] : std::string_view()));
        auto kit = s->consumers.find(cname);
        if (kit == s->consumers.end())
            return fail(type, 404, 10014, "consumer not found");
        js_consumer& k = *kit->second;
        if (action == "INFO")
            return reply_json(reply, "{\"type\":" + q(type) + "," + consumer_info(*s, k).substr(1));
        if (action == "DELETE")
        {
            s->consumers.erase(kit);
            save_consumers(*s);
            return reply_json(reply, "{\"type\":" + q(type) + ",\"success\":true}");
        }
        if (next_op)
        {
            // A pull: a count, or {"batch","expires","no_wait"}.
            js_consumer::pull pl{reply, 1, 0, false};
            if (doc.k == jv::kind::object)
            {
                pl.batch = std::max<int64_t>(1, num_of(doc, "batch", 1));
                if (const int64_t exp = num_of(doc, "expires", 0); exp > 0)
                    pl.expires_ms = socketley::wall::now_ms_coarse() + exp / 1000000;
                pl.no_wait = bool_of(doc, "no_wait", false);
            }
            else if (!body.empty())
            {
                bool okn = true;
                const uint64_t n = to_u64(body, okn);
                if (okn && n > 0)
                    pl.batch = static_cast<int64_t>(n);
            }
            if (reply.empty())
                return;
            // nats-server's max_waiting: a consumer keeps 512 pulls waiting, and the next is told so.
            if (k.waiting.size() >= max_waiting)
                return deliver(reply, {}, "NATS/1.0 409 Exceeded MaxWaiting\r\n\r\n", {}, nullptr);
            k.waiting.push_back(pl);
            pump_consumer(*s, k, socketley::wall::now_ms_coarse());
            return;
        }
        return fail(type, 400, 10003, "unknown consumer operation");
    }
    fail("io.nats.jetstream.api.v1.error", 400, 10003, "unknown JetStream API");
}

void nats_front::pump(js_stream& s)
{
    const int64_t now = socketley::wall::now_ms_coarse();
    for (auto& [n, k] : s.consumers)
        pump_consumer(s, *k, now);
}

void nats_front::pump_consumer(js_stream& s, js_consumer& k, int64_t now_ms)
{
    // Acks past their wait come back to be sent again (backoff, then ack_wait), as long as max_deliver allows.
    for (auto it = k.out.begin(); it != k.out.end();)
    {
        if (it->second.due_ms > now_ms)
        {
            ++it;
            continue;
        }
        if (k.max_deliver > 0 && static_cast<int64_t>(it->second.deliveries) >= k.max_deliver)
        {
            it = k.out.erase(it);
            continue;
        }
        k.redeliver.push_back(it->first);
        it = k.out.erase(it);
    }
    // Pull requests that ran out.
    while (!k.waiting.empty() && k.waiting.front().expires_ms && k.waiting.front().expires_ms <= now_ms)
    {
        deliver(k.waiting.front().reply, {}, "NATS/1.0 408 Request Timeout\r\n\r\n", {}, nullptr);
        k.waiting.pop_front();
    }
    const bool push = !k.deliver_subject.empty();
    partition* p = m_run.local(s.topic, 0);
    if (!p || !p->log)
        return;
    // A push consumer delivers only while someone listens on its subject, as nats-server's does: a client may make
    // the consumer before it subscribes, and what came before would be lost.
    if (push)
    {
        bool heard = false;
        for (const auto& w : m_conns)
            if (auto c = w.lock(); c && c->connected && !c->dead)
                for (const auto& [sid, sub] : c->subs)
                    heard = heard || matches(sub.subject, k.deliver_subject);
        if (!heard)
            return;
    }
    const uint64_t last = static_cast<uint64_t>(stream_run::readable_end(*p));
    for (;;)
    {
        if (!push && k.waiting.empty())
            break;
        if (k.ack_policy != "none" && static_cast<int64_t>(k.out.size()) >= k.max_ack_pending)
            break;
        uint64_t seq = 0;
        bool again = false;
        if (!k.redeliver.empty())
        {
            seq = k.redeliver.front();
            k.redeliver.pop_front();
            again = true;
        }
        else if (!k.first_seqs.empty())
        {
            seq = k.first_seqs.front();
            k.first_seqs.pop_front();
            again = true;
        }
        else if (k.next_seq <= last)
            seq = k.next_seq;
        else
        {
            if (!push && !k.waiting.empty() && k.waiting.front().no_wait)
            {
                deliver(k.waiting.front().reply, {}, "NATS/1.0 404 No Messages\r\n\r\n", {}, nullptr);
                k.waiting.pop_front();
                continue;
            }
            break;
        }
        std::string subject, hdr, data;
        int64_t ts = 0;
        uint64_t got = 0;
        if (!read_at(s, seq, subject, hdr, data, ts, got))
        {
            if (!again)
                k.next_seq = last + 1;
            break;
        }
        if (!again)
            k.next_seq = got + 1;
        else if (got != seq)
            continue;
        if (!k.filters.empty() &&
            std::none_of(k.filters.begin(), k.filters.end(), [&](const std::string& f) { return matches(f, subject); }))
        {
            if (k.ack_floor_sseq + 1 == got)
                k.ack_floor_sseq = got;
            continue;
        }
        const uint32_t deliveries = ++k.deliveries[got];
        const uint64_t cseq = ++k.cseq;
        k.delivered_sseq = std::max(k.delivered_sseq, got);
        uint64_t pending = last > got ? last - got : 0;
        pending -= std::min<uint64_t>(pending, static_cast<uint64_t>(
            std::distance(s.deleted.upper_bound(got), s.deleted.upper_bound(last))));
        if (s.indexed && !k.filters.empty())
        {
            pending = k.first_seqs.size();
            for (const auto& [sj, seqs] : s.by_subject)
                if (std::any_of(k.filters.begin(), k.filters.end(), [&](const std::string& f) { return matches(f, sj); }))
                    pending += static_cast<uint64_t>(seqs.end() - std::lower_bound(seqs.begin(), seqs.end(), k.next_seq));
        }
        const std::string ack = "$JS.ACK." + s.name + "." + k.name + "." + std::to_string(deliveries) + "." +
                                std::to_string(got) + "." + std::to_string(cseq) + "." + std::to_string(ts * 1000000) +
                                "." + std::to_string(pending);
        const std::string to = push ? k.deliver_subject : k.waiting.front().reply;
        if (k.headers_only)
        {
            // Its headers and its size alone.
            const std::string size_line = "Nats-Msg-Size: " + std::to_string(data.size()) + "\r\n";
            if (const size_t first = hdr.find("\r\n"); first != std::string::npos)
                hdr.insert(first + 2, size_line);
            else
                hdr = "NATS/1.0\r\n" + size_line + "\r\n";
            data.clear();
        }
        // The message to its consumer, its subject the original, its reply the ack subject.
        {
            std::erase_if(m_conns, [](const std::weak_ptr<nconn>& w) {
                const auto c = w.lock();
                return !c || c->dead;
            });
            bool sent = false;
            std::vector<std::pair<std::shared_ptr<nconn>, std::string>> group;
            for (const auto& w : m_conns)
            {
                auto c = w.lock();
                if (!c || !c->connected)
                    continue;
                for (const auto& [sid, sub] : c->subs)
                    if (matches(sub.subject, to))
                    {
                        if (push && !k.deliver_group.empty() && sub.queue != k.deliver_group)
                            continue;
                        if (!sub.queue.empty())
                            group.emplace_back(c, sid);
                        else
                        {
                            send_msg(c, sid, subject, ack, hdr, data);
                            sent = true;
                        }
                    }
            }
            if (!group.empty())
            {
                size_t& rr = m_queue_rr["$js " + s.name + " " + k.name];
                auto& [c, sid] = group[rr++ % group.size()];
                send_msg(c, sid, subject, ack, hdr, data);
                sent = true;
            }
            (void)sent;
        }
        k.last_sent_ms = now_ms;
        if (k.ack_policy == "none")
        {
            k.ack_floor_sseq = got;
            k.ack_floor_cseq = cseq;
            k.deliveries.erase(got);
        }
        else
        {
            const size_t step = std::min<size_t>(deliveries - 1, k.backoff_ms.size() ? k.backoff_ms.size() - 1 : 0);
            const int64_t wait = !k.backoff_ms.empty() ? k.backoff_ms[step] : k.ack_wait_ms;
            k.out[got] = {cseq, deliveries, now_ms + wait};
        }
        k.dirty = true;
        if (!push)
        {
            auto& pl = k.waiting.front();
            if (--pl.batch <= 0)
                k.waiting.pop_front();
        }
    }
    // An idle heartbeat to a push consumer.
    if (push && k.idle_heartbeat_ms > 0 && now_ms - k.last_sent_ms >= k.idle_heartbeat_ms)
    {
        k.last_sent_ms = now_ms;
        deliver(k.deliver_subject, {}, "NATS/1.0 100 Idle Heartbeat\r\n\r\n", {}, nullptr);
    }
}

void nats_front::js_ack(const std::string& subject, const std::string& reply, std::string_view body)
{
    // $JS.ACK.<stream>.<consumer>.<delivered>.<stream seq>.<consumer seq>.<time>.<pending>
    const auto t = tokens(subject);
    if (t.size() < 9)
        return;
    js_stream* s = stream_named(std::string(t[2]));
    if (!s)
        return;
    auto kit = s->consumers.find(std::string(t[3]));
    if (kit == s->consumers.end())
        return;
    js_consumer& k = *kit->second;
    bool okn = true;
    const uint64_t sseq = to_u64(t[5], okn);
    if (!okn)
        return;
    ++js_acks;
    const int64_t now = socketley::wall::now_ms_coarse();
    const std::string_view kind = body.empty() ? std::string_view("+ACK") : body.substr(0, std::min<size_t>(body.size(), 5));
    const auto acked = [&](uint64_t seq) {
        k.out.erase(seq);
        k.deliveries.erase(seq);
        // The floor moves over every sequence below that nothing waits for.
        while (k.ack_floor_sseq + 1 < k.next_seq && !k.out.contains(k.ack_floor_sseq + 1) &&
               std::find(k.redeliver.begin(), k.redeliver.end(), k.ack_floor_sseq + 1) == k.redeliver.end())
            ++k.ack_floor_sseq;
        k.ack_floor_cseq = k.cseq - k.out.size();
        k.dirty = true;
    };
    if (kind.starts_with("+ACK") || kind.starts_with("+NXT"))
    {
        if (k.ack_policy == "all")
        {
            for (auto it = k.out.begin(); it != k.out.end() && it->first <= sseq;)
            {
                k.deliveries.erase(it->first);
                it = k.out.erase(it);
            }
        }
        acked(sseq);
        if (kind.starts_with("+NXT") && !reply.empty())
            k.waiting.push_back({reply, 1, 0, false});
    }
    else if (kind.starts_with("-NAK"))
    {
        int64_t delay = 0;
        if (body.size() > 5)
        {
            jv d;
            socketley::json::json_reader rd(body.substr(5));
            if (rd.document(d))
                delay = num_of(d, "delay", 0) / 1000000;
        }
        if (auto it = k.out.find(sseq); it != k.out.end())
            it->second.due_ms = now + delay;
    }
    else if (kind.starts_with("+WPI"))
    {
        if (auto it = k.out.find(sseq); it != k.out.end())
            it->second.due_ms = now + k.ack_wait_ms;
    }
    else if (kind.starts_with("+TERM"))
        acked(sseq);
    // Work-queue and interest streams let go of what every consumer has acknowledged.
    if (s->retention == "workqueue" || s->retention == "interest")
    {
        uint64_t floor = UINT64_MAX;
        for (const auto& [n, kk] : s->consumers)
            floor = std::min(floor, kk->ack_floor_sseq);
        if (partition* p = m_run.local(s->topic, 0); p && p->log && floor != UINT64_MAX)
            p->log->delete_before(std::min<int64_t>(static_cast<int64_t>(floor), p->log->high_watermark()));
    }
    pump_consumer(*s, k, now);
    if (!reply.empty() && !kind.starts_with("+NXT"))
        deliver(reply, {}, {}, {}, nullptr);
}

void nats_front::appended(const partition& p)
{
    if (!p.topic.starts_with("nats."))
        return;
    if (js_stream* s = stream_named(p.topic.substr(5)))
        pump(*s);
}

void nats_front::tick(int64_t now_ms)
{
    let_go_slow();
    // Streams made or gone by others (the CLI, a Kafka client's CreateTopics with a nats config), seen each second.
    if (now_ms - m_last_streams_ms >= 1000)
    {
        m_last_streams_ms = now_ms;
        load_streams();
        for (auto& [n, s] : m_streams)
        {
            pump(*s);
            bool dirty = false;
            for (const auto& [kn, k] : s->consumers)
                dirty = dirty || k->dirty;
            if (dirty)
                save_consumers(*s);
        }
    }
    // A client that answers no PING in two minutes is gone.
    std::erase_if(m_conns, [](const std::weak_ptr<nconn>& w) {
        const auto c = w.lock();
        return !c || c->dead;
    });
    for (const auto& w : m_conns)
    {
        auto c = w.lock();
        if (!c || c->closing)
            continue;
        // A client that says no CONNECT in ten seconds is let go, as nats-server's authentication timeout does; one
        // whose --users or --keys line went or changed since it signed in is too.
        const bool late = !c->connected && !c->waiting && now_ms - c->opened_ms >= 10000;
        const bool lapsed = c->connected && c->account_from && c->principal.starts_with("User:") &&
                            m_run.account_print(std::string_view(c->principal).substr(5), c->account_from) != c->account_print;
        if (late || lapsed)
        {
            err(c, late ? "Authentication Timeout" : "Authorization Violation", true);
            c->connected = false;
            c->subs.clear();
            flush_conn(c);
        }
    }
    for (const auto& w : m_conns)
        if (auto c = w.lock(); c && !c->closing && now_ms - c->last_ping_ms >= 60000)
        {
            c->last_ping_ms = now_ms;
            if (++c->pings_out > 2)
            {
                err(c, "Stale Connection", true);
                flush_conn(c);
                continue;
            }
            c->queue_out("PING\r\n");
            flush_conn(c);
        }
}

}   // namespace socketley::stream

// ─── NATS over --web's WebSocket (P4) ───────────────────────────────────────

namespace socketley::stream
{

void stream_run::nats_ws_in(uint8_t op, uint64_t id, std::string_view bytes, const sockaddr_storage* peer)
{
    // Shard 0 holds the NATS front: here at once, from another shard over the channel.
    if (m_shard == 0)
    {
        if (!m_nats)
            return nats_ws_out(m_shard, id, {}, true);
        if (op == 1)
            m_nats->bridge_open(m_shard, id, peer ? *peer : sockaddr_storage{});
        else if (op == 2)
            m_nats->bridge_in(m_shard, id, bytes);
        else
            m_nats->bridge_closed(m_shard, id);
        return;
    }
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::nats_ws));
    w.u8(op);
    w.u32(m_shard);
    w.u64(id);
    w.bytes(op == 1 && peer ? std::string_view(reinterpret_cast<const char*>(peer), sizeof *peer) : bytes);
    ask(0, w.take(), [](bool, std::string_view) {});
}

void stream_run::nats_ws_out(uint32_t shard, uint64_t id, std::string_view bytes, bool close)
{
    if (shard == m_shard)
    {
        if (m_web)
            m_web->nats_out(id, bytes, close);
        return;
    }
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::nats_ws));
    w.u8(close ? 5 : 4);
    w.u32(shard);
    w.u64(id);
    w.bytes(bytes);
    ask(shard, w.take(), [](bool, std::string_view) {});
}

void stream_run::nats_ws_verb(uint64_t ticket, std::string_view payload)
{
    // Only the stream's own shards speak this, as the channel stamps them: no other runtime opens NATS clients here.
    if (request_channel::serving().from != m_owner.get_name())
        return complete(ticket, "error: only the stream's own shards");
    socketley::bytes::reader r(payload);
    uint8_t vb = 0, op = 0;
    uint32_t shard = 0;
    uint64_t id = 0;
    std::string bytes;
    if (!r.marker(command_prefix) || !r.u8(vb) || !r.u8(op) || !r.u32(shard) || !r.u64(id) || !r.bytes(bytes, 64u << 20))
        return complete(ticket, "error: the command is cut off");
    complete(ticket, "ok");
    if (op >= 4)
    {
        if (m_web)
            m_web->nats_out(id, bytes, op == 5);
        return;
    }
    if (m_shard != 0 || !m_nats)
        return nats_ws_out(shard, id, {}, true);
    if (op == 1)
    {
        sockaddr_storage peer{};
        if (bytes.size() == sizeof peer)
            std::memcpy(&peer, bytes.data(), sizeof peer);
        m_nats->bridge_open(shard, id, peer);
    }
    else if (op == 2)
        m_nats->bridge_in(shard, id, bytes);
    else
        m_nats->bridge_closed(shard, id);
}

}   // namespace socketley::stream
