#include "stream_amqp.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <limits>

#include <unistd.h>

#include "stream_amqp10.h"
#include "stream_instance.h"
#include "stream_run.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace a = socketley::amqp;

namespace
{
constexpr size_t max_conns = 10000;
constexpr uint32_t our_frame_max = 131072;
constexpr uint16_t our_channel_max = 2047;
constexpr uint16_t our_heartbeat = 60;
constexpr uint64_t max_message = 16u << 20;
// What the queues keep of their messages in memory beside the log, and what one read of the log brings in.
constexpr size_t cache_budget = 128u << 20;
constexpr size_t fill_bytes = 1u << 20;
// RabbitMQ's consumer_timeout: a delivery unacknowledged this long closes its channel.
constexpr int64_t consumer_timeout_ms = 30 * 60 * 1000;
constexpr int max_route_depth = 8;
// What one client can make the broker hold: consumers a channel, exchanges and bindings in all, a transaction's
// publishes and their bytes, direct reply-to tokens.
constexpr size_t max_consumers_per_channel = 1000, max_exchanges = 10000, max_bindings = 100000;
constexpr size_t max_tx_publishes = 10000, max_tx_bytes = 64u << 20;
constexpr std::string_view reply_to_queue = "amq.rabbitmq.reply-to";
constexpr std::string_view amqp10_header{"AMQP\0\1\0\0", 8};
constexpr std::string_view amqp10_sasl_header{"AMQP\3\1\0\0", 8};

std::string b64(std::string_view s) { return s.empty() ? std::string("-") : socketley::base64::encode(s); }
bool unb64(std::string_view s, std::string& out)
{
    if (s == "-")
    {
        out.clear();
        return true;
    }
    return socketley::base64::decode(s, out);
}

std::vector<std::string_view> words(std::string_view line)
{
    std::vector<std::string_view> out;
    size_t at = 0;
    while (at < line.size())
    {
        while (at < line.size() && line[at] == ' ')
            ++at;
        const size_t end = std::min(line.find(' ', at), line.size());
        if (end > at)
            out.push_back(line.substr(at, end - at));
        at = end;
    }
    return out;
}

std::string encode_table(const a::table& t)
{
    a::writer w;
    w.put_table(t);
    std::string o = w.take();
    return o.substr(4);
}

bool decode_table(std::string_view bytes, a::table& t)
{
    a::writer w;
    w.raw_table(bytes);
    a::reader r(w.out());
    return r.read_table(t);
}

// "1h", "30m", "7D", "10s", "2M", "1Y" as milliseconds, RabbitMQ's x-max-age and x-stream-offset intervals; -1 when not.
int64_t interval_ms(std::string_view s)
{
    if (s.size() < 2)
        return -1;
    int64_t n = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size() - 1, n);
    if (ec != std::errc() || p != s.data() + s.size() - 1 || n < 0)
        return -1;
    switch (s.back())
    {
        case 's': return n * 1000;
        case 'm': return n * 60000;
        case 'h': return n * 3600000;
        case 'D': return n * 86400000;
        case 'M': return n * 2592000000;
        case 'Y': return n * 31536000000;
        default: return -1;
    }
}

struct confirm_ref
{
    std::function<void(bool)> done;
    size_t left{0};
    bool failed{false};
    void one(bool ok)
    {
        if (!ok)
            failed = true;
        if (left && --left == 0 && done)
            done(!failed);
    }
};

std::string arg_text(const a::value* v)
{
    if (!v)
        return "none";
    if (v->type == 'S' || v->type == 'x')
        return v->s;
    if (v->numeric() || v->type == 't')
        return std::to_string(v->i);
    return std::string(1, v->type);
}
}   // namespace

struct amqp_front::queue
{
    std::string key, vhost, name, topic;
    bool durable{true}, auto_delete{false}, exclusive{false};
    uint64_t owner{0};
    a::table args;
    bool stream{false};
    int64_t ttl_ms{-1}, expires_ms{-1}, max_length{-1}, max_bytes{-1};
    std::string overflow{"drop-head"};
    std::string dlx, dlrk;
    bool has_dlx{false}, has_dlrk{false}, sac{false};
    // Who declared it: its dead letters go only where that account may write, as a publish of its own would, so a
    // queue's x-dead-letter-exchange is no way into a queue its declarer may not write. None for a queue saved before
    // it was kept, whose dead letters then go nowhere.
    std::string declarer;
    bool declarer_admin{false};
    sockaddr_storage declarer_peer{};
    std::vector<std::weak_ptr<aconsumer>> consumers;
    size_t rr{0};
    bool had_consumer{false};
    int64_t last_used_ms{0}, last_trim_ms{0};
    std::map<int64_t, std::shared_ptr<const stored>> cache;
    size_t cache_bytes{0};
};

struct amqp_front::exchange
{
    std::string vhost, name, type;
    bool durable{true}, auto_delete{false}, internal{false};
    a::table args;
    std::string alternate;
};

struct amqp_front::binding
{
    std::string vhost, source, dest;
    bool to_queue{true};
    std::string key;
    a::table args;
};

struct amqp_front::pending_rec
{
    std::shared_ptr<const stored> msg;
    std::shared_ptr<confirm_ref> ref;
};

aconn::~aconn() = default;

int64_t amqp_front::deliver_end(const partition& p)
{
    return p.hw >= 0 ? stream_run::readable_end(p) : p.log->end();
}

// ─── names ──────────────────────────────────────────────────────────────────

std::string amqp_front::escape(std::string_view s, bool dots)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string o;
    o.reserve(s.size());
    for (const char ch : s)
    {
        const auto u = static_cast<unsigned char>(ch);
        if (std::isalnum(u) || ch == '-' || (ch == '.' && !dots))
            o += ch;
        else
        {
            o += '_';
            o += hex[u >> 4];
            o += hex[u & 15];
        }
    }
    return o;
}

std::string amqp_front::topic_of(std::string_view vhost, std::string_view queue)
{
    return "amqp." + escape(vhost, true) + "." + escape(queue, false);
}

std::string amqp_front::queue_key(std::string_view vhost, std::string_view name) const
{
    std::string k(vhost);
    k += '\0';
    k += name;
    return k;
}

std::string amqp_front::exchange_key(std::string_view vhost, std::string_view name) const { return queue_key(vhost, name); }

bool amqp_front::exchange_exists(const std::string& vhost, const std::string& name) const
{
    return name.empty() || m_exchanges.contains(exchange_key(vhost, name));
}

// ─── the server ─────────────────────────────────────────────────────────────

amqp_front::amqp_front(stream_run& run) : m_run(run), m_server(run.m_loop, &run, run.m_owner, *this, max_conns) {}

amqp_front::~amqp_front() { *m_alive = false; }

bool amqp_front::start(uint16_t port, std::string& why)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_bar.reports_to(m_run.m_owner.shield_link());
    if (m_run.m_owner.get_tls())
        m_server.use_tls(&m_run.m_tls);
    if (!m_server.listen_tcp(m_run.m_owner.get_bind_address(), port, false, false, why))
        return false;
    load_definitions();
    m_server.start_accepting();
    return true;
}

void amqp_front::stop()
{
    if (m_defs_dirty)
        save_definitions(true);
    for (auto& [k, q] : m_queues)
        save_state(*q);
    m_server.stop();
}

bool amqp_front::on_cqe(io_request* req, struct io_uring_cqe* cqe) { return m_server.on_cqe(req, cqe); }

void amqp_front::on_loop_turn()
{
    m_server.on_loop_turn();
    flush_pending();
    flush_touched();
}

size_t amqp_front::size() const { return m_server.size(); }

size_t amqp_front::channel_count() const
{
    size_t n = 0;
    for (const auto& w : m_conns)
        if (const auto c = w.lock())
            n += c->channels.size();
    return n;
}

std::shared_ptr<socketley::http::server_conn> amqp_front::make_conn() { return std::make_shared<aconn>(); }

void amqp_front::accepted(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<aconn>(sc);
    c->client = socketley::http::key_bar::client(c->peer, {});
    c->serial = m_next_conn++;
    c->last_in_ms = c->last_out_ms = socketley::wall::now_ms_coarse();
    std::erase_if(m_conns, [](const std::weak_ptr<aconn>& w) { return w.expired(); });
    m_conns.push_back(c);
}

bool amqp_front::written(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    // The client read what it was sent: its consumers deliver on where the buffer held them back.
    auto c = std::static_pointer_cast<aconn>(sc);
    std::set<std::string> queues;
    for (const auto& [id, ch] : c->channels)
        for (const auto& [tag, k] : ch->consumers)
            queues.insert(k->queue);
    for (const auto& key : queues)
        if (auto it = m_queues.find(key); it != m_queues.end())
            pump(*it->second);
    flush_touched();
    return false;
}

void amqp_front::closing(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<aconn>(sc);
    if (c->v10)
        c->v10->closed();
    for (auto& [id, ch] : c->channels)
        drop_channel(c, *ch);
    c->channels.clear();
    // Its exclusive queues go with it.
    std::vector<std::string> mine;
    for (const auto& [k, q] : m_queues)
        if (q->exclusive && q->owner == c->serial)
            mine.push_back(k);
    for (const auto& k : mine)
        delete_queue(k, false);
}

void amqp_front::flush_touched()
{
    auto touched = std::move(m_touched);
    m_touched.clear();
    for (const auto& c : touched)
        if (!c->dead)
            m_server.flush(c);
}

void amqp_front::send(const std::shared_ptr<aconn>& c, uint16_t ch, uint32_t id, std::string_view args)
{
    std::string f;
    a::put_frame(f, a::frame_method, ch, a::method_payload(id, args));
    c->queue_out(std::move(f));
    c->last_out_ms = socketley::wall::now_ms_coarse();
    m_touched.insert(c);
}

void amqp_front::close_connection(const std::shared_ptr<aconn>& c, uint16_t code, std::string_view text, uint32_t cause)
{
    if (c->ph == aconn::phase::closing)
        return;
    a::writer w;
    w.u16(code).shortstr(text).u16(static_cast<uint16_t>(cause >> 16)).u16(static_cast<uint16_t>(cause & 0xffff));
    send(c, 0, a::m::connection_close, w.out());
    c->ph = aconn::phase::closing;
    c->closing_since_ms = socketley::wall::now_ms_coarse();
    for (auto& [id, ch] : c->channels)
        drop_channel(c, *ch);
    c->channels.clear();
}

void amqp_front::close_channel(const std::shared_ptr<aconn>& c, achannel& ch, uint16_t code, std::string_view text,
                               uint32_t cause)
{
    if (ch.closing)
        return;
    a::writer w;
    w.u16(code).shortstr(text).u16(static_cast<uint16_t>(cause >> 16)).u16(static_cast<uint16_t>(cause & 0xffff));
    send(c, ch.id, a::m::channel_close, w.out());
    ch.closing = true;
    // What it held is handed back now; its close-ok only takes the number out of use.
    drop_channel(c, ch);
}

void amqp_front::drop_channel(const std::shared_ptr<aconn>& c, achannel& ch)
{
    // Cancelling one may delete an auto-delete queue, which takes its other consumers off this channel too.
    std::vector<std::string> tags;
    for (const auto& [tag, k] : ch.consumers)
        tags.push_back(tag);
    for (const auto& tag : tags)
        cancel(c, ch, tag, false);
    // Every delivery not acknowledged is available again, the queue's by its member.
    std::map<std::pair<std::string, std::string>, std::vector<std::pair<int64_t, int8_t>>> back;
    for (const auto& [tag, u] : ch.pending)
        if (!u.stream)
            back[{u.queue, u.member}].emplace_back(u.offset, int8_t{2});
    ch.pending.clear();
    for (auto& [qm, offs] : back)
        if (auto it = m_queues.find(qm.first); it != m_queues.end())
            settle_offsets(*it->second, qm.second, offs, "rejected");
    if (!ch.reply_token.empty())
        m_reply_to.erase(ch.reply_token);
    ch.in = {};
    ch.tx_publishes.clear();
    ch.tx_acks.clear();
}

// ─── reading ────────────────────────────────────────────────────────────────

void amqp_front::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<aconn>(sc);
    c->last_in_ms = socketley::wall::now_ms_coarse();
    if (c->v10)
    {
        c->v10->serve();
        flush_pending();
        flush_touched();
        m_server.flush(c);
        return;
    }
    while (socketley::http::conn_server::takes_more(*c))
    {
        std::string_view in(c->in);
        if (in.empty())
            break;
        if (c->ph == aconn::phase::header)
        {
            if (in.size() < 8)
                break;
            const std::string h(in.substr(0, 8));
            c->in.consume(8);
            if (h == amqp10_header || h == amqp10_sasl_header)
            {
                // AMQP 1.0 (P5) on the same port, as RabbitMQ 4 serves both.
                c->ph = aconn::phase::open;
                c->heartbeat = 0;
                c->v10 = std::make_unique<amqp10_session>(*this, c, h == amqp10_sasl_header);
                c->v10->start();
                c->v10->serve();
                break;
            }
            if (h != a::protocol_header)
            {
                // Any other protocol or version is told the one spoken here, as the specification says, and closed.
                c->queue_out(std::string(a::protocol_header));
                c->keep_alive = false;
                c->in.clear();
                m_touched.insert(c);
                break;
            }
            a::writer w;
            a::table caps{{"publisher_confirms", a::value::boolean(true)},
                          {"exchange_exchange_bindings", a::value::boolean(true)},
                          {"basic.nack", a::value::boolean(true)},
                          {"consumer_cancel_notify", a::value::boolean(true)},
                          {"connection.blocked", a::value::boolean(false)},
                          {"authentication_failure_close", a::value::boolean(true)},
                          {"per_consumer_qos", a::value::boolean(true)},
                          {"direct_reply_to", a::value::boolean(true)}};
            a::table props{{"product", a::value::str("socketley")},
                           {"version", a::value::str("4.0.0")},
                           {"platform", a::value::str("socketley stream")},
                           {"cluster_name", a::value::str(m_run.m_owner.get_name())},
                           {"capabilities", a::value::of(std::move(caps))}};
            std::string mechs = "PLAIN AMQPLAIN";
            const bool auth = !m_run.m_owner.get_users().empty() || !m_run.m_keys.empty();
            if (!auth && m_run.m_owner.get_anonymous())
                mechs += " ANONYMOUS";
            w.octet(0).octet(9).put_table(props).longstr(mechs).longstr("en_US");
            send(c, 0, a::m::connection_start, w.out());
            c->ph = aconn::phase::start;
            continue;
        }
        const size_t before = in.size();
        if (!frame(c, in))
            break;
        c->in.consume(before - in.size());
    }
    flush_pending();
    flush_touched();
    m_server.flush(c);
}

bool amqp_front::frame(const std::shared_ptr<aconn>& c, std::string_view& in)
{
    a::frame f;
    size_t used = 0;
    const int got = a::read_frame(in, c->ph == aconn::phase::open ? c->frame_max : our_frame_max, f, used);
    if (got == 0)
        return false;
    if (got < 0)
    {
        close_connection(c, a::code::frame_error, "FRAME_ERROR - frame too large or not ended by frame-end", 0);
        c->keep_alive = false;
        in = {};
        return true;
    }
    in.remove_prefix(used);
    if (c->ph == aconn::phase::closing)
    {
        // Only the other side's close and its answer to ours are read now.
        uint32_t id = 0;
        std::string_view args;
        if (f.type == a::frame_method && f.channel == 0 && a::method_of(f.payload, id, args))
        {
            if (id == a::m::connection_close)
                send(c, 0, a::m::connection_close_ok, {});
            if (id == a::m::connection_close || id == a::m::connection_close_ok)
                c->keep_alive = false;
        }
        return true;
    }
    switch (f.type)
    {
        case a::frame_heartbeat:
            if (f.channel != 0)
                close_connection(c, a::code::command_invalid, "COMMAND_INVALID - heartbeat on a channel", 0);
            return true;
        case a::frame_method:
        {
            uint32_t id = 0;
            std::string_view args;
            if (!a::method_of(f.payload, id, args))
            {
                close_connection(c, a::code::frame_error, "FRAME_ERROR - method frame too short", 0);
                return true;
            }
            method(c, f.channel, id, args);
            return true;
        }
        case a::frame_header:
        case a::frame_body:
        {
            auto it = c->channels.find(f.channel);
            if (it == c->channels.end() || c->ph != aconn::phase::open)
            {
                close_connection(c, a::code::unexpected_frame, "UNEXPECTED_FRAME - content on a channel not open", 0);
                return true;
            }
            content(c, *it->second, f.type, f.payload);
            return true;
        }
        default:
            close_connection(c, a::code::frame_error, "FRAME_ERROR - unknown frame type", 0);
            return true;
    }
}

void amqp_front::method(const std::shared_ptr<aconn>& c, uint16_t chno, uint32_t id, std::string_view args)
{
    a::reader r(args);
    if (chno == 0)
    {
        switch (id)
        {
            case a::m::connection_start_ok:
                if (c->ph != aconn::phase::start)
                    return close_connection(c, a::code::command_invalid, "COMMAND_INVALID - start-ok out of turn", id);
                return start_ok(c, args);
            case a::m::connection_secure_ok:
                return close_connection(c, a::code::command_invalid, "COMMAND_INVALID - no challenge was sent", id);
            case a::m::connection_tune_ok:
            {
                if (c->ph != aconn::phase::tune)
                    return close_connection(c, a::code::command_invalid, "COMMAND_INVALID - tune-ok out of turn", id);
                const uint16_t cm = r.u16();
                const uint32_t fm = r.u32();
                const uint16_t hb = r.u16();
                if (!r.ok())
                    return close_connection(c, a::code::syntax_error, "SYNTAX_ERROR - tune-ok", id);
                c->channel_max = cm == 0 ? our_channel_max : std::min(cm, our_channel_max);
                c->frame_max = fm == 0 ? our_frame_max : std::min(fm, our_frame_max);
                if (c->frame_max < a::frame_min)
                    return close_connection(c, a::code::syntax_error, "SYNTAX_ERROR - frame_max below 4096", id);
                c->heartbeat = hb;
                return;
            }
            case a::m::connection_open:
            {
                if (c->ph != aconn::phase::tune)
                    return close_connection(c, a::code::command_invalid, "COMMAND_INVALID - open out of turn", id);
                const std::string vhost(r.shortstr());
                if (!r.ok() || vhost.empty())
                    return close_connection(c, a::code::invalid_path, "INVALID_PATH - no vhost", id);
                c->vhost = vhost;
                // A vhost's standard exchanges, made when it is first opened.
                for (const auto& [n, t] : {std::pair<const char*, const char*>{"amq.direct", "direct"},
                                           {"amq.fanout", "fanout"}, {"amq.topic", "topic"},
                                           {"amq.headers", "headers"}, {"amq.match", "headers"}})
                    if (!m_exchanges.contains(exchange_key(vhost, n)))
                    {
                        auto e = std::make_unique<exchange>();
                        e->vhost = vhost;
                        e->name = n;
                        e->type = t;
                        m_exchanges[exchange_key(vhost, n)] = std::move(e);
                    }
                a::writer w;
                w.shortstr("");
                send(c, 0, a::m::connection_open_ok, w.out());
                c->ph = aconn::phase::open;
                return;
            }
            case a::m::connection_close:
                send(c, 0, a::m::connection_close_ok, {});
                for (auto& [n, ch] : c->channels)
                    drop_channel(c, *ch);
                c->channels.clear();
                c->ph = aconn::phase::closing;
                c->keep_alive = false;
                return;
            case a::m::connection_close_ok:
                c->keep_alive = false;
                return;
            case a::m::connection_update_secret:
                send(c, 0, a::m::connection_update_secret_ok, {});
                return;
            case a::m::connection_blocked:
            case a::m::connection_unblocked:
                return;
            default:
                return close_connection(c, a::code::command_invalid, "COMMAND_INVALID - not a method of channel 0", id);
        }
    }
    if (c->ph != aconn::phase::open)
        return close_connection(c, a::code::channel_error, "CHANNEL_ERROR - the connection is not open", id);
    if (chno > c->channel_max)
        return close_connection(c, a::code::channel_error, "CHANNEL_ERROR - channel number above channel_max", id);
    auto it = c->channels.find(chno);
    if (id == a::m::channel_open)
    {
        if (it != c->channels.end())
            return close_connection(c, a::code::channel_error, "CHANNEL_ERROR - second 'channel.open' seen", id);
        auto ch = std::make_unique<achannel>();
        ch->id = chno;
        c->channels[chno] = std::move(ch);
        a::writer w;
        w.longstr("");
        send(c, chno, a::m::channel_open_ok, w.out());
        return;
    }
    if (it == c->channels.end())
        return close_connection(c, a::code::channel_error, "CHANNEL_ERROR - expected 'channel.open'", id);
    achannel& ch = *it->second;
    if (ch.closing)
    {
        // A closed channel reads only the close handshake.
        if (id == a::m::channel_close_ok || id == a::m::channel_close)
        {
            if (id == a::m::channel_close)
                send(c, chno, a::m::channel_close_ok, {});
            c->channels.erase(it);
        }
        return;
    }
    if (ch.in.on)
        return close_connection(c, a::code::unexpected_frame, "UNEXPECTED_FRAME - a method where content was due", id);
    channel_method(c, ch, id, args);
}

void amqp_front::start_ok(const std::shared_ptr<aconn>& c, std::string_view args)
{
    a::reader r(args);
    a::table client;
    r.read_table(client);
    const std::string mech(r.shortstr());
    const std::string resp(r.longstr());
    r.shortstr();
    if (!r.ok())
        return close_connection(c, a::code::syntax_error, "SYNTAX_ERROR - start-ok", a::m::connection_start_ok);
    if (const a::value* caps = a::find(client, "capabilities"); caps && caps->type == 'F')
    {
        if (const a::value* v = a::find(caps->fields, "consumer_cancel_notify"))
            c->cancel_notify = v->i != 0;
        if (const a::value* v = a::find(caps->fields, "authentication_failure_close"))
            c->auth_failure_close = v->i != 0;
    }
    c->name = a::text_of(client, "connection_name");
    const bool auth = !m_run.m_owner.get_users().empty() || !m_run.m_keys.empty();
    if (!auth)
    {
        // Without --users, --keys or --anonymous a stream takes no client, as its Kafka port takes none.
        if (!m_run.m_owner.get_anonymous())
            return refuse_login(c, mech);
        return signed_in(c, "User:ANONYMOUS", false, "guest");
    }
    if (m_bar.barred_for(c->client) > 0)
        return refuse_login(c, mech);
    std::string user, pass;
    if (mech == "PLAIN")
    {
        // authzid NUL authcid NUL password; an authzid other than the user is not taken.
        const size_t a1 = resp.find('\0'), a2 = a1 == std::string::npos ? a1 : resp.find('\0', a1 + 1);
        if (a1 == std::string::npos || a2 == std::string::npos || resp.find('\0', a2 + 1) != std::string::npos)
            return refuse_login(c, mech);
        const std::string authz = resp.substr(0, a1);
        user = resp.substr(a1 + 1, a2 - a1 - 1);
        pass = resp.substr(a2 + 1);
        if (!authz.empty() && authz != user)
            return refuse_login(c, mech);
    }
    else if (mech == "AMQPLAIN")
    {
        // A table's fields without its length, as RabbitMQ's clients send it.
        a::table t;
        if (!decode_table(resp, t))
            return refuse_login(c, mech);
        user = a::text_of(t, "LOGIN");
        pass = a::text_of(t, "PASSWORD");
    }
    else
        return refuse_login(c, mech);
    if (user.empty())
        return refuse_login(c, mech);
    std::weak_ptr<aconn> weak = c;
    authenticate(c, user, pass, [this, weak, mech](bool ok) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (ok)
            signed_in(cc, cc->principal, cc->admin, cc->user);
        else
            refuse_login(cc, mech);
    });
}

void amqp_front::authenticate(const std::shared_ptr<aconn>& c, const std::string& user, const std::string& pass,
                              std::function<void(bool)> done)
{
    for (const auto& [n, k] : m_run.m_keys)
        if (n == user && socketley::crypto::secure_equal(k.secret, pass))
        {
            c->principal = "User:" + k.name;
            c->admin = k.admin;
            c->user = user;
            return done(true);
        }
    if (m_run.m_owner.get_users().empty() || !m_run.m_pool.enabled())
    {
        m_bar.missed(c->client);
        ++m_run.m_c.auth_failed;
        return done(false);
    }
    // scrypt is not the loop's to spend: the connection reads nothing more until it is decided.
    const std::string* hash = m_run.m_users.hash_of(user);
    auto matched = std::make_shared<bool>(false);
    c->waiting = true;
    std::weak_ptr<aconn> weak = c;
    m_run.m_pool.submit(m_run.m_pool.next_lane(),
                        [h = hash ? *hash : m_run.m_stand_in_hash, pass, matched] {
                            *matched = socketley::crypto::password_matches(h, pass);
                        },
                        [this, alive = m_alive, weak, matched, known = hash != nullptr, user, done] {
                            if (!*alive)
                                return;
                            auto cc = weak.lock();
                            if (!cc || cc->dead)
                                return;
                            cc->waiting = false;
                            const bool ok = *matched && known;
                            if (ok)
                            {
                                cc->principal = "User:" + user;
                                cc->admin = m_run.m_users.is_admin(user);
                                cc->user = user;
                            }
                            else
                            {
                                m_bar.missed(cc->client);
                                ++m_run.m_c.auth_failed;
                            }
                            done(ok);
                            flush_touched();
                            m_server.flush(cc);
                            m_server.resume(cc);
                        });
}

bool amqp_front::ensure_queue(const std::shared_ptr<aconn>& c, const std::string& name, bool exclusive, std::string& why)
{
    const std::string key = queue_key(c->vhost, name);
    if (m_queues.contains(key))
        return true;
    auto q = std::make_unique<queue>();
    q->key = key;
    q->vhost = c->vhost;
    q->name = name;
    q->topic = topic_of(c->vhost, name);
    q->durable = !exclusive;
    q->exclusive = exclusive;
    q->auto_delete = false;
    q->owner = exclusive ? c->serial : 0;
    q->declarer = c->principal;
    q->declarer_admin = c->admin;
    q->declarer_peer = c->peer;
    q->last_used_ms = socketley::wall::now_ms_coarse();
    if (q->topic.size() > 249)
    {
        why = "the queue's name makes a topic name longer than 249 bytes";
        return false;
    }
    if (!may_conn(*c, acl_op::create, q->topic))
    {
        why = "access to queue '" + name + "' in vhost '" + c->vhost + "' refused";
        return false;
    }
    if (!make_queue_topic(*q, why))
        return false;
    share::limits l;
    l.lock_ms = consumer_timeout_ms;
    l.max_inflight = 1u << 20;
    l.delivery_limit = std::numeric_limits<int16_t>::max();
    m_limits[q->topic] = l;
    m_queue_by_topic[q->topic] = key;
    if (q->durable)
        m_defs_dirty = true;
    queue& made = *q;
    m_queues[key] = std::move(q);
    if (partition* p = m_run.local(made.topic, 0))
        state(made, *p);
    return true;
}

void amqp_front::signed_in(const std::shared_ptr<aconn>& c, std::string principal, bool admin, std::string user)
{
    c->principal = std::move(principal);
    c->admin = admin;
    c->user = std::move(user);
    a::writer w;
    w.u16(our_channel_max).u32(our_frame_max).u16(our_heartbeat);
    send(c, 0, a::m::connection_tune, w.out());
    c->ph = aconn::phase::tune;
}

void amqp_front::refuse_login(const std::shared_ptr<aconn>& c, std::string_view mechanism)
{
    m_bar.missed(c->client);
    ++m_run.m_c.auth_failed;
    if (c->auth_failure_close)
        close_connection(c, a::code::access_refused,
                         "ACCESS_REFUSED - Login was refused using authentication mechanism " + std::string(mechanism),
                         a::m::connection_start_ok);
    c->ph = aconn::phase::closing;
    c->keep_alive = false;
    m_touched.insert(c);
}

bool amqp_front::may(const std::string& principal, bool admin, const sockaddr_storage& peer, acl_op op,
                     std::string_view topic) const
{
    return admin || m_run.may_as(principal, peer, op, acl_resource::topic, topic, nullptr);
}

bool amqp_front::may_conn(const aconn& c, acl_op op, std::string_view topic) const
{
    return may(c.principal, c.admin, c.peer, op, topic);
}

// ─── channel methods ────────────────────────────────────────────────────────

void amqp_front::channel_method(const std::shared_ptr<aconn>& c, achannel& ch, uint32_t id, std::string_view args)
{
    a::reader r(args);
    switch (id)
    {
        case a::m::channel_close:
            send(c, ch.id, a::m::channel_close_ok, {});
            drop_channel(c, ch);
            c->channels.erase(ch.id);
            return;
        case a::m::channel_close_ok:
            return;
        case a::m::channel_flow:
        {
            const uint8_t bits = r.octet();
            ch.flow = (bits & 1) != 0;
            a::writer w;
            w.bits({ch.flow});
            send(c, ch.id, a::m::channel_flow_ok, w.out());
            if (ch.flow)
                for (const auto& [tag, k] : ch.consumers)
                    if (auto it = m_queues.find(k->queue); it != m_queues.end())
                        pump(*it->second);
            return;
        }
        case a::m::channel_flow_ok:
            return;
        case a::m::exchange_declare:
            return exchange_declare(c, ch, r);
        case a::m::exchange_delete:
            return exchange_delete(c, ch, r);
        case a::m::exchange_bind:
            return exchange_bind(c, ch, r, true);
        case a::m::exchange_unbind:
            return exchange_bind(c, ch, r, false);
        case a::m::queue_declare:
            return queue_declare(c, ch, r);
        case a::m::queue_bind:
            return queue_bind(c, ch, r, true);
        case a::m::queue_unbind:
            return queue_bind(c, ch, r, false);
        case a::m::queue_purge:
            return queue_purge(c, ch, r);
        case a::m::queue_delete:
            return queue_delete(c, ch, r);
        case a::m::basic_qos:
        {
            r.u32();   // prefetch-size: counted in messages only, as RabbitMQ does
            const uint16_t count = r.u16();
            const bool global = (r.octet() & 1) != 0;
            if (!r.ok())
                return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - basic.qos", id);
            (global ? ch.prefetch_channel : ch.prefetch_consumer) = count;
            send(c, ch.id, a::m::basic_qos_ok, {});
            for (const auto& [tag, k] : ch.consumers)
                if (auto it = m_queues.find(k->queue); it != m_queues.end())
                    pump(*it->second);
            return;
        }
        case a::m::basic_consume:
            return consume(c, ch, r);
        case a::m::basic_cancel:
        {
            const std::string tag(r.shortstr());
            const bool nowait = (r.octet() & 1) != 0;
            cancel(c, ch, tag, false);
            if (!nowait)
            {
                a::writer w;
                w.shortstr(tag);
                send(c, ch.id, a::m::basic_cancel_ok, w.out());
            }
            return;
        }
        case a::m::basic_publish:
        {
            r.u16();
            ch.in = {};
            ch.in.exchange = std::string(r.shortstr());
            ch.in.rk = std::string(r.shortstr());
            const uint8_t bits = r.octet();
            if (!r.ok())
                return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - basic.publish", id);
            if (bits & 2)
                return close_connection(c, a::code::not_implemented, "NOT_IMPLEMENTED - immediate=true", id);
            ch.in.mandatory = (bits & 1) != 0;
            ch.in.on = true;
            return;
        }
        case a::m::basic_get:
            return get(c, ch, r);
        case a::m::basic_ack:
        {
            const uint64_t tag = r.u64();
            const bool multiple = (r.octet() & 1) != 0;
            return ack(c, ch, id, tag, multiple, false);
        }
        case a::m::basic_reject:
        {
            const uint64_t tag = r.u64();
            const bool requeue = (r.octet() & 1) != 0;
            return ack(c, ch, id, tag, false, requeue);
        }
        case a::m::basic_nack:
        {
            const uint64_t tag = r.u64();
            const uint8_t bits = r.octet();
            return ack(c, ch, id, tag, (bits & 1) != 0, (bits & 2) != 0);
        }
        case a::m::basic_recover:
        case a::m::basic_recover_async:
        {
            // Every delivery not acknowledged goes back to its queue, to be delivered again (requeue=false too).
            std::map<std::pair<std::string, std::string>, std::vector<std::pair<int64_t, int8_t>>> back;
            for (const auto& [tag, u] : ch.pending)
                if (!u.stream)
                    back[{u.queue, u.member}].emplace_back(u.offset, int8_t{2});
            for (auto& [tag, k] : ch.consumers)
                k->out = 0;
            ch.pending.clear();
            for (auto& [qm, offs] : back)
                if (auto it = m_queues.find(qm.first); it != m_queues.end())
                    settle_offsets(*it->second, qm.second, offs, "rejected");
            if (id == a::m::basic_recover)
                send(c, ch.id, a::m::basic_recover_ok, {});
            return;
        }
        case a::m::confirm_select:
        {
            const bool nowait = (r.octet() & 1) != 0;
            if (ch.tx)
                return close_channel(c, ch, a::code::precondition_failed,
                                     "PRECONDITION_FAILED - cannot switch from tx to confirm mode", id);
            ch.confirm = true;
            if (!nowait)
                send(c, ch.id, a::m::confirm_select_ok, {});
            return;
        }
        case a::m::tx_select:
            if (ch.confirm)
                return close_channel(c, ch, a::code::precondition_failed,
                                     "PRECONDITION_FAILED - cannot switch from confirm to tx mode", id);
            ch.tx = true;
            send(c, ch.id, a::m::tx_select_ok, {});
            return;
        case a::m::tx_commit:
        {
            if (!ch.tx)
                return close_channel(c, ch, a::code::precondition_failed, "PRECONDITION_FAILED - channel is not transactional", id);
            auto pubs = std::move(ch.tx_publishes);
            auto acks = std::move(ch.tx_acks);
            ch.tx_publishes.clear();
            ch.tx_acks.clear();
            ch.tx = false;   // applied as if outside the transaction, then the channel is transactional again
            for (const auto& s : acks)
                ack(c, ch, s.method, s.tag, s.multiple, s.requeue);
            ch.tx = true;
            if (pubs.empty())
            {
                send(c, ch.id, a::m::tx_commit_ok, {});
                return;
            }
            // commit-ok once every publish of it is on the disk; the channel reads nothing more meanwhile.
            auto ref = std::make_shared<confirm_ref>();
            ref->left = pubs.size();
            const uint16_t chid = ch.id;
            std::weak_ptr<aconn> weak = c;
            // Answered on a later turn, never from inside the serve() that read the commit.
            ref->done = [this, alive = m_alive, weak, chid](bool) {
                m_run.m_later.push_back([this, alive, weak, chid] {
                    if (!*alive)
                        return;
                    auto cc = weak.lock();
                    if (!cc || cc->dead)
                        return;
                    if (cc->channels.contains(chid))
                        send(cc, chid, a::m::tx_commit_ok, {});
                    flush_touched();
                    m_server.resume(cc);
                });
            };
            c->waiting = true;
            for (auto& s : pubs)
                if (!publish_one(c, ch, s.exchange, s.rk, std::move(s.props), std::move(s.body), s.mandatory,
                                 [ref](bool ok) { ref->one(ok); }))
                    ref->one(false);
            return;
        }
        case a::m::tx_rollback:
            if (!ch.tx)
                return close_channel(c, ch, a::code::precondition_failed, "PRECONDITION_FAILED - channel is not transactional", id);
            ch.tx_publishes.clear();
            ch.tx_acks.clear();
            send(c, ch.id, a::m::tx_rollback_ok, {});
            return;
        default:
            return close_connection(c, a::code::not_implemented, "NOT_IMPLEMENTED - unknown method", id);
    }
}

// ─── exchanges ──────────────────────────────────────────────────────────────

void amqp_front::exchange_declare(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::exchange_declare;
    r.u16();
    const std::string name(r.shortstr()), type(r.shortstr());
    const uint8_t bits = r.octet();
    a::table args;
    r.read_table(args);
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - exchange.declare", id);
    const bool passive = bits & 1, durable = bits & 2, auto_delete = bits & 4, internal = bits & 8, nowait = bits & 16;
    const std::string where = "exchange '" + name + "' in vhost '" + c->vhost + "'";
    if (name.empty())
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - operation not permitted on the default exchange", id);
    const std::string key = exchange_key(c->vhost, name);
    auto it = m_exchanges.find(key);
    if (passive)
    {
        if (it == m_exchanges.end())
            return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no " + where, id);
    }
    else if (it == m_exchanges.end())
    {
        if (name.starts_with("amq."))
            return close_channel(c, ch, a::code::access_refused,
                                 "ACCESS_REFUSED - exchange name '" + name + "' contains reserved prefix 'amq.*'", id);
        if (type != "direct" && type != "fanout" && type != "topic" && type != "headers")
            return close_channel(c, ch, a::code::command_invalid, "COMMAND_INVALID - invalid exchange type '" + type + "'", id);
        if (!may_conn(*c, acl_op::create, topic_of(c->vhost, name)))
            return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to " + where + " refused", id);
        if (m_exchanges.size() >= max_exchanges)
            return close_channel(c, ch, a::code::resource_error, "RESOURCE_ERROR - the broker holds as many exchanges as it takes", id);
        auto e = std::make_unique<exchange>();
        e->vhost = c->vhost;
        e->name = name;
        e->type = type;
        e->durable = durable;
        e->auto_delete = auto_delete;
        e->internal = internal;
        e->alternate = a::text_of(args, "alternate-exchange");
        e->args = std::move(args);
        if (e->durable)
            m_defs_dirty = true;
        m_exchanges[key] = std::move(e);
    }
    else
    {
        const exchange& e = *it->second;
        if (e.type != type)
            return close_channel(c, ch, a::code::precondition_failed,
                                 "PRECONDITION_FAILED - inequivalent arg 'type' for " + where + ": received '" + type +
                                     "' but current is '" + e.type + "'", id);
        if (e.durable != durable)
            return close_channel(c, ch, a::code::precondition_failed,
                                 std::string("PRECONDITION_FAILED - inequivalent arg 'durable' for ") + where +
                                     ": received '" + (durable ? "true" : "false") + "' but current is '" +
                                     (e.durable ? "true" : "false") + "'", id);
    }
    if (!nowait)
        send(c, ch.id, a::m::exchange_declare_ok, {});
}

void amqp_front::exchange_delete(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::exchange_delete;
    r.u16();
    const std::string name(r.shortstr());
    const uint8_t bits = r.octet();
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - exchange.delete", id);
    const bool if_unused = bits & 1, nowait = bits & 2;
    if (name.empty() || name.starts_with("amq."))
        return close_channel(c, ch, a::code::access_refused,
                             "ACCESS_REFUSED - operation not permitted on exchange '" + name + "'", id);
    const std::string key = exchange_key(c->vhost, name);
    if (auto it = m_exchanges.find(key); it != m_exchanges.end())
    {
        if (!may_conn(*c, acl_op::del, topic_of(c->vhost, name)))
            return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to exchange '" + name + "' refused", id);
        const bool used = std::any_of(m_bindings.begin(), m_bindings.end(), [&](const binding& b) {
            return b.vhost == c->vhost && b.source == name;
        });
        if (if_unused && used)
            return close_channel(c, ch, a::code::precondition_failed,
                                 "PRECONDITION_FAILED - exchange '" + name + "' in vhost '" + c->vhost + "' in use", id);
        std::erase_if(m_bindings, [&](const binding& b) {
            return b.vhost == c->vhost && (b.source == name || (!b.to_queue && b.dest == name));
        });
        if (it->second->durable)
            m_defs_dirty = true;
        m_exchanges.erase(it);
    }
    if (!nowait)
        send(c, ch.id, a::m::exchange_delete_ok, {});
}

void amqp_front::exchange_bind(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r, bool bind)
{
    const uint32_t id = bind ? a::m::exchange_bind : a::m::exchange_unbind;
    r.u16();
    const std::string dest(r.shortstr()), source(r.shortstr()), rk(r.shortstr());
    const bool nowait = (r.octet() & 1) != 0;
    a::table args;
    r.read_table(args);
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - exchange.bind", id);
    if (dest.empty() || source.empty())
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - operation not permitted on the default exchange", id);
    for (const auto& n : {source, dest})
        if (!m_exchanges.contains(exchange_key(c->vhost, n)))
            return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no exchange '" + n + "' in vhost '" + c->vhost + "'", id);
    if (!may_conn(*c, acl_op::write, topic_of(c->vhost, dest)) || !may_conn(*c, acl_op::read, topic_of(c->vhost, source)))
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to exchange '" + dest + "' refused", id);
    const auto same_binding = [&](const binding& b) {
        if (b.vhost != c->vhost || b.source != source || b.dest != dest || b.to_queue || b.key != rk ||
            b.args.size() != args.size())
            return false;
        for (size_t i = 0; i < args.size(); ++i)
            if (b.args[i].name != args[i].name || !a::same(b.args[i].v, args[i].v))
                return false;
        return true;
    };
    const bool durable = m_exchanges[exchange_key(c->vhost, source)]->durable && m_exchanges[exchange_key(c->vhost, dest)]->durable;
    if (bind)
    {
        if (m_bindings.size() >= max_bindings)
            return close_channel(c, ch, a::code::resource_error, "RESOURCE_ERROR - the broker holds as many bindings as it takes", id);
        if (std::none_of(m_bindings.begin(), m_bindings.end(), same_binding))
            m_bindings.push_back({c->vhost, source, dest, false, rk, std::move(args)});
    }
    else
        std::erase_if(m_bindings, same_binding);
    if (durable)
        m_defs_dirty = true;
    if (!nowait)
        send(c, ch.id, bind ? a::m::exchange_bind_ok : a::m::exchange_unbind_ok, {});
}

// ─── queues ─────────────────────────────────────────────────────────────────

bool amqp_front::make_queue_topic(queue& q, std::string& why)
{
    std::map<std::string, std::string> tc;
    tc["amqp"] = q.vhost + "/" + q.name;
    tc["max.message.bytes"] = std::to_string(max_message + 4096);
    if (q.stream)
    {
        const std::string age = a::text_of(q.args, "x-max-age");
        const int64_t age_ms = age.empty() ? -1 : interval_ms(age);
        tc["retention.ms"] = std::to_string(age_ms);
        tc["retention.bytes"] = std::to_string(a::int_of(q.args, "x-max-length-bytes", -1));
        if (const int64_t seg = a::int_of(q.args, "x-stream-max-segment-size-bytes", -1); seg > 0)
            tc["segment.bytes"] = std::to_string(std::max<int64_t>(seg, 1 << 20));
    }
    else
    {
        // A queue keeps what it holds until it is acknowledged, and lets go of the log below that itself.
        tc["retention.ms"] = "-1";
        tc["retention.bytes"] = "-1";
    }
    if (const topic_meta* t = m_run.m_topics.find(q.topic))
    {
        if (!t->configs.contains("amqp"))
        {
            why = "a topic named " + q.topic + " is not a queue's";
            return false;
        }
        return true;
    }
    std::string fits;
    if (!m_run.partitions_fit(1, fits))
    {
        why = fits;
        return false;
    }
    topic_meta tm;
    tm.name = q.topic;
    tm.id = topic_store::new_id();
    tm.configs = std::move(tc);
    tm.owners.push_back(m_run.owner_of_shard(m_run.m_shard));
    m_run.m_topics.put(std::move(tm));
    m_run.topics_saved();
    if (!m_run.open_partitions(why))
    {
        LOG_ERROR(("stream " + std::string(m_run.m_owner.get_name()) + ": " + why).c_str());
        return false;
    }
    return m_run.local(q.topic, 0) != nullptr;
}

void amqp_front::queue_declare(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::queue_declare;
    r.u16();
    std::string name(r.shortstr());
    const uint8_t bits = r.octet();
    a::table args;
    r.read_table(args);
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - queue.declare", id);
    const bool passive = bits & 1, durable = bits & 2, exclusive = bits & 4, auto_delete = bits & 8, nowait = bits & 16;
    bool generated = false;
    if (name.empty() && !passive)
    {
        name = "amq.gen-" + socketley::random_b64url(16);
        generated = true;
    }
    else if (name.empty())
        name = ch.last_queue;
    const std::string where = "queue '" + name + "' in vhost '" + c->vhost + "'";
    const std::string key = queue_key(c->vhost, name);
    auto it = m_queues.find(key);
    const auto answer = [&](queue& q) {
        ch.last_queue = q.name;
        q.last_used_ms = socketley::wall::now_ms_coarse();
        if (nowait)
            return;
        int64_t ready = 0;
        if (partition* p = m_run.local(q.topic, 0); p && p->log)
        {
            if (q.stream)
                ready = p->log->end() - p->log->start();
            else if (share::partition_state* st = state(q, *p))
                ready = share::ready(*st, deliver_end(*p));
        }
        size_t consumers = 0;
        for (const auto& w : q.consumers)
            consumers += !w.expired();
        a::writer w;
        w.shortstr(q.name).u32(static_cast<uint32_t>(std::max<int64_t>(0, ready))).u32(static_cast<uint32_t>(consumers));
        send(c, ch.id, a::m::queue_declare_ok, w.out());
    };
    if (it != m_queues.end())
    {
        queue& q = *it->second;
        if (q.exclusive && q.owner != c->serial)
            return close_channel(c, ch, a::code::resource_locked,
                                 "RESOURCE_LOCKED - cannot obtain exclusive access to locked " + where, id);
        if (!may_conn(*c, acl_op::describe, q.topic))
            return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to " + where + " refused", id);
        if (!passive)
        {
            const auto differs = [&](std::string_view what, std::string_view got, std::string_view now) {
                close_channel(c, ch, a::code::precondition_failed,
                              "PRECONDITION_FAILED - inequivalent arg '" + std::string(what) + "' for " + where +
                                  ": received '" + std::string(got) + "' but current is '" + std::string(now) + "'", id);
            };
            if (q.durable != durable)
                return differs("durable", durable ? "true" : "false", q.durable ? "true" : "false");
            if (q.auto_delete != auto_delete)
                return differs("auto_delete", auto_delete ? "true" : "false", q.auto_delete ? "true" : "false");
            for (const char* k : {"x-queue-type", "x-message-ttl", "x-max-length", "x-max-length-bytes", "x-overflow",
                                  "x-dead-letter-exchange", "x-dead-letter-routing-key", "x-expires",
                                  "x-single-active-consumer", "x-delivery-limit", "x-max-age"})
            {
                const a::value *got = a::find(args, k), *now = a::find(q.args, k);
                if (std::string_view(k) == "x-queue-type" && (!got || !now))
                    continue;   // a declare without a type takes the queue as it is
                if ((got == nullptr) != (now == nullptr) || (got && !a::same(*got, *now)))
                    return differs(k, arg_text(got), arg_text(now));
            }
        }
        return answer(q);
    }
    if (passive)
        return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no " + where, id);
    if (name.starts_with("amq.") && !generated)
        return close_channel(c, ch, a::code::access_refused,
                             "ACCESS_REFUSED - queue name '" + name + "' contains reserved prefix 'amq.*'", id);
    auto q = std::make_unique<queue>();
    q->key = key;
    q->vhost = c->vhost;
    q->name = name;
    q->topic = topic_of(c->vhost, name);
    q->durable = durable;
    q->exclusive = exclusive;
    q->owner = exclusive ? c->serial : 0;
    q->auto_delete = auto_delete;
    q->declarer = c->principal;
    q->declarer_admin = c->admin;
    q->declarer_peer = c->peer;
    const std::string type = a::text_of(args, "x-queue-type");
    if (!type.empty() && type != "classic" && type != "quorum" && type != "stream")
        return close_channel(c, ch, a::code::precondition_failed,
                             "PRECONDITION_FAILED - invalid arg 'x-queue-type' for " + where + ": '" + type + "'", id);
    q->stream = type == "stream";
    if ((type == "stream" || type == "quorum") && (!durable || exclusive || auto_delete))
        return close_channel(c, ch, a::code::precondition_failed,
                             "PRECONDITION_FAILED - a " + type + " queue is durable, not exclusive and not auto-delete", id);
    q->ttl_ms = a::int_of(args, "x-message-ttl", -1);
    q->expires_ms = a::int_of(args, "x-expires", -1);
    q->max_length = a::int_of(args, "x-max-length", -1);
    q->max_bytes = a::int_of(args, "x-max-length-bytes", -1);
    if (const std::string o = a::text_of(args, "x-overflow"); !o.empty())
    {
        if (o != "drop-head" && o != "reject-publish" && o != "reject-publish-dlx")
            return close_channel(c, ch, a::code::precondition_failed,
                                 "PRECONDITION_FAILED - invalid arg 'x-overflow' for " + where + ": '" + o + "'", id);
        q->overflow = o;
    }
    q->has_dlx = a::find(args, "x-dead-letter-exchange") != nullptr;
    q->dlx = a::text_of(args, "x-dead-letter-exchange");
    q->has_dlrk = a::find(args, "x-dead-letter-routing-key") != nullptr;
    q->dlrk = a::text_of(args, "x-dead-letter-routing-key");
    if (const a::value* s = a::find(args, "x-single-active-consumer"))
        q->sac = s->i != 0;
    if (q->ttl_ms < -1 || q->max_length < -1 || q->max_bytes < -1 || q->expires_ms == 0 || q->expires_ms < -1)
        return close_channel(c, ch, a::code::precondition_failed, "PRECONDITION_FAILED - a negative or zero argument for " + where, id);
    if (q->topic.size() > 249)
        return close_channel(c, ch, a::code::precondition_failed,
                             "PRECONDITION_FAILED - " + where + " makes a topic name longer than 249 bytes", id);
    if (!may_conn(*c, acl_op::create, q->topic))
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to " + where + " refused", id);
    q->args = std::move(args);
    std::string why;
    if (!make_queue_topic(*q, why))
        return close_channel(c, ch, a::code::resource_error, "RESOURCE_ERROR - " + why, id);
    share::limits l;
    l.lock_ms = consumer_timeout_ms;
    l.max_inflight = 1u << 20;
    const int64_t dl = a::int_of(q->args, "x-delivery-limit", type == "quorum" ? 20 : -1);
    l.delivery_limit = dl < 0 ? std::numeric_limits<int16_t>::max()
                              : static_cast<int16_t>(std::clamp<int64_t>(dl + 1, 1, std::numeric_limits<int16_t>::max()));
    m_limits[q->topic] = l;
    m_queue_by_topic[q->topic] = key;
    if (q->durable)
        m_defs_dirty = true;
    queue& made = *q;
    m_queues[key] = std::move(q);
    if (partition* p = m_run.local(made.topic, 0); p && !made.stream)
        state(made, *p);
    answer(made);
}

void amqp_front::queue_bind(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r, bool bind)
{
    const uint32_t id = bind ? a::m::queue_bind : a::m::queue_unbind;
    r.u16();
    std::string qname(r.shortstr());
    const std::string ex(r.shortstr()), rk(r.shortstr());
    const bool nowait = bind ? (r.octet() & 1) != 0 : false;
    a::table args;
    r.read_table(args);
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - queue.bind", id);
    if (qname.empty())
        qname = ch.last_queue;
    if (ex.empty())
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - operation not permitted on the default exchange", id);
    auto e = m_exchanges.find(exchange_key(c->vhost, ex));
    if (e == m_exchanges.end())
        return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no exchange '" + ex + "' in vhost '" + c->vhost + "'", id);
    auto q = m_queues.find(queue_key(c->vhost, qname));
    if (q == m_queues.end())
        return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no queue '" + qname + "' in vhost '" + c->vhost + "'", id);
    if (q->second->exclusive && q->second->owner != c->serial)
        return close_channel(c, ch, a::code::resource_locked, "RESOURCE_LOCKED - cannot obtain exclusive access to locked queue '" + qname + "'", id);
    if (!may_conn(*c, acl_op::write, q->second->topic) || !may_conn(*c, acl_op::read, topic_of(c->vhost, ex)))
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to queue '" + qname + "' refused", id);
    const auto same_binding = [&](const binding& b) {
        if (b.vhost != c->vhost || b.source != ex || b.dest != qname || !b.to_queue || b.key != rk ||
            b.args.size() != args.size())
            return false;
        for (size_t i = 0; i < args.size(); ++i)
            if (b.args[i].name != args[i].name || !a::same(b.args[i].v, args[i].v))
                return false;
        return true;
    };
    if (bind)
    {
        if (m_bindings.size() >= max_bindings)
            return close_channel(c, ch, a::code::resource_error, "RESOURCE_ERROR - the broker holds as many bindings as it takes", id);
        if (std::none_of(m_bindings.begin(), m_bindings.end(), same_binding))
            m_bindings.push_back({c->vhost, ex, qname, true, rk, std::move(args)});
    }
    else
        std::erase_if(m_bindings, same_binding);
    if (e->second->durable && q->second->durable)
        m_defs_dirty = true;
    if (!nowait)
        send(c, ch.id, bind ? a::m::queue_bind_ok : a::m::queue_unbind_ok, {});
}

void amqp_front::queue_purge(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::queue_purge;
    r.u16();
    std::string qname(r.shortstr());
    const bool nowait = (r.octet() & 1) != 0;
    if (qname.empty())
        qname = ch.last_queue;
    auto it = m_queues.find(queue_key(c->vhost, qname));
    if (it == m_queues.end())
        return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no queue '" + qname + "' in vhost '" + c->vhost + "'", id);
    queue& q = *it->second;
    if (!may_conn(*c, acl_op::del, q.topic))
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to queue '" + qname + "' refused", id);
    int64_t n = 0;
    if (partition* p = m_run.local(q.topic, 0); p && p->log)
    {
        if (q.stream)
        {
            n = p->log->end() - p->log->start();
            p->log->delete_before(p->log->high_watermark());
        }
        else if (share::partition_state* st = state(q, *p))
        {
            std::vector<int64_t> gone;
            n = static_cast<int64_t>(share::archive_ready(*st, SIZE_MAX, p->log->end(), gone));
            for (const int64_t off : gone)
                uncache(q, off, off);
            share::advance(*st, p->log->start());
            save_state(q);
            trim(q, *p);
        }
    }
    if (!nowait)
    {
        a::writer w;
        w.u32(static_cast<uint32_t>(std::max<int64_t>(0, n)));
        send(c, ch.id, a::m::queue_purge_ok, w.out());
    }
}

void amqp_front::queue_delete(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::queue_delete;
    r.u16();
    std::string qname(r.shortstr());
    const uint8_t bits = r.octet();
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - queue.delete", id);
    const bool if_unused = bits & 1, if_empty = bits & 2, nowait = bits & 4;
    if (qname.empty())
        qname = ch.last_queue;
    const std::string key = queue_key(c->vhost, qname);
    int64_t n = 0;
    if (auto it = m_queues.find(key); it != m_queues.end())
    {
        queue& q = *it->second;
        if (q.exclusive && q.owner != c->serial)
            return close_channel(c, ch, a::code::resource_locked, "RESOURCE_LOCKED - cannot obtain exclusive access to locked queue '" + qname + "'", id);
        if (!may_conn(*c, acl_op::del, q.topic))
            return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to queue '" + qname + "' refused", id);
        const bool used = std::any_of(q.consumers.begin(), q.consumers.end(), [](const auto& w) { return !w.expired(); });
        if (partition* p = m_run.local(q.topic, 0); p && p->log)
        {
            if (q.stream)
                n = p->log->end() - p->log->start();
            else if (share::partition_state* st = state(q, *p))
                n = share::ready(*st, p->log->end());
        }
        if (if_unused && used)
            return close_channel(c, ch, a::code::precondition_failed, "PRECONDITION_FAILED - queue '" + qname + "' in use", id);
        if (if_empty && n > 0)
            return close_channel(c, ch, a::code::precondition_failed, "PRECONDITION_FAILED - queue '" + qname + "' not empty", id);
        delete_queue(key, true);
    }
    if (!nowait)
    {
        a::writer w;
        w.u32(static_cast<uint32_t>(std::max<int64_t>(0, n)));
        send(c, ch.id, a::m::queue_delete_ok, w.out());
    }
}

void amqp_front::delete_queue(const std::string& key, bool tell_consumers)
{
    auto it = m_queues.find(key);
    if (it == m_queues.end())
        return;
    std::unique_ptr<queue> q = std::move(it->second);
    m_queues.erase(it);
    m_queue_by_topic.erase(q->topic);
    m_limits.erase(q->topic);
    // Its consumers are told (consumer_cancel_notify) and let go.
    for (const auto& w : q->consumers)
        if (auto k = w.lock())
            if (auto c = k->conn.lock(); c && !c->dead)
                if (auto chit = c->channels.find(k->channel); chit != c->channels.end())
                {
                    if (tell_consumers && c->cancel_notify)
                    {
                        a::writer wr;
                        wr.shortstr(k->tag).bits({true});
                        send(c, k->channel, a::m::basic_cancel, wr.out());
                    }
                    chit->second->consumers.erase(k->tag);
                }
    std::erase_if(m_bindings, [&](const binding& b) { return b.vhost == q->vhost && b.to_queue && b.dest == q->name; });
    m_cache_bytes -= std::min(m_cache_bytes, q->cache_bytes);
    // Its share state goes with its topic, so a queue declared again by the name begins empty.
    const std::string sk = share::state_key(q->topic, q->topic, 0);
    m_run.m_share_parts.erase(sk);
    m_run.share_state_write(sk, {}, [](bool) {});
    std::string why;
    m_run.delete_topic(q->topic, why);
    if (q->durable)
        m_defs_dirty = true;
}

// ─── definitions ────────────────────────────────────────────────────────────

void amqp_front::save_definitions(bool now)
{
    m_defs_dirty = false;
    std::string o = "amqp-definitions 1\n";
    std::set<std::pair<std::string, std::string>> durable_x, durable_q;
    for (const auto& [k, e] : m_exchanges)
        if (e->durable && !e->name.starts_with("amq."))
        {
            durable_x.insert({e->vhost, e->name});
            o += "e " + b64(e->vhost) + " " + b64(e->name) + " " + e->type + " " + (e->auto_delete ? "1" : "0") +
                 (e->internal ? "1" : "0") + " " + b64(encode_table(e->args)) + "\n";
        }
    for (const auto& [k, q] : m_queues)
        if (q->durable)
        {
            durable_q.insert({q->vhost, q->name});
            o += "q " + b64(q->vhost) + " " + b64(q->name) + " " + (q->auto_delete ? "1" : "0") + " " +
                 b64(encode_table(q->args)) + " " + b64(q->declarer) + " " + (q->declarer_admin ? "1" : "0") + " " +
                 b64(std::string_view(reinterpret_cast<const char*>(&q->declarer_peer), sizeof q->declarer_peer)) + "\n";
        }
    for (const auto& b : m_bindings)
    {
        const bool src = b.source.starts_with("amq.") || durable_x.contains({b.vhost, b.source});
        const bool dst = b.to_queue ? durable_q.contains({b.vhost, b.dest})
                                    : b.dest.starts_with("amq.") || durable_x.contains({b.vhost, b.dest});
        if (src && dst)
            o += "b " + b64(b.vhost) + " " + b64(b.source) + " " + b64(b.dest) + " " + (b.to_queue ? "q" : "e") + " " +
                 b64(b.key) + " " + b64(encode_table(b.args)) + "\n";
    }
    // Written off the loop, one write after another in the order they were asked; at the stop at once, before the
    // process goes.
    const std::string path = m_run.m_state_dir + "/amqp-definitions";
    if (now)
    {
        std::string why;
        if (!socketley::replace_file(path, o, socketley::durability::data, &why))
            LOG_ERROR(("stream: " + path + ": " + why).c_str());
        return;
    }
    m_run.m_cleaner.submit(0, [path, o] {
        std::string why;
        if (!socketley::replace_file(path, o, socketley::durability::data, &why))
            LOG_ERROR(("stream: " + path + ": " + why).c_str());
    }, [] {});
}

void amqp_front::load_definitions()
{
    std::string text;
    socketley::read_file(m_run.m_state_dir + "/amqp-definitions", text);
    std::set<std::string> kept_topics;
    for (size_t at = 0; at < text.size();)
    {
        const size_t e = std::min(text.find('\n', at), text.size());
        const auto w = words(std::string_view(text).substr(at, e - at));
        at = e + 1;
        if (w.empty())
            continue;
        if (w[0] == "e" && w.size() == 6)
        {
            auto x = std::make_unique<exchange>();
            std::string args;
            if (!unb64(w[1], x->vhost) || !unb64(w[2], x->name) || !unb64(w[5], args) || !decode_table(args, x->args))
                continue;
            x->type = std::string(w[3]);
            x->auto_delete = w[4].size() == 2 && w[4][0] == '1';
            x->internal = w[4].size() == 2 && w[4][1] == '1';
            x->alternate = a::text_of(x->args, "alternate-exchange");
            m_exchanges[exchange_key(x->vhost, x->name)] = std::move(x);
        }
        else if (w[0] == "q" && (w.size() == 5 || w.size() == 8))
        {
            auto q = std::make_unique<queue>();
            std::string args, peer;
            if (!unb64(w[1], q->vhost) || !unb64(w[2], q->name) || !unb64(w[4], args) || !decode_table(args, q->args))
                continue;
            if (w.size() == 8 && unb64(w[5], q->declarer) && unb64(w[7], peer) && peer.size() == sizeof q->declarer_peer)
            {
                q->declarer_admin = w[6] == "1";
                std::memcpy(&q->declarer_peer, peer.data(), sizeof q->declarer_peer);
            }
            else
                q->declarer.clear();
            q->key = queue_key(q->vhost, q->name);
            q->topic = topic_of(q->vhost, q->name);
            q->auto_delete = w[3] == "1";
            const std::string type = a::text_of(q->args, "x-queue-type");
            q->stream = type == "stream";
            q->ttl_ms = a::int_of(q->args, "x-message-ttl", -1);
            q->expires_ms = a::int_of(q->args, "x-expires", -1);
            q->max_length = a::int_of(q->args, "x-max-length", -1);
            q->max_bytes = a::int_of(q->args, "x-max-length-bytes", -1);
            if (const std::string o = a::text_of(q->args, "x-overflow"); !o.empty())
                q->overflow = o;
            q->has_dlx = a::find(q->args, "x-dead-letter-exchange") != nullptr;
            q->dlx = a::text_of(q->args, "x-dead-letter-exchange");
            q->has_dlrk = a::find(q->args, "x-dead-letter-routing-key") != nullptr;
            q->dlrk = a::text_of(q->args, "x-dead-letter-routing-key");
            if (const a::value* s = a::find(q->args, "x-single-active-consumer"))
                q->sac = s->i != 0;
            q->last_used_ms = socketley::wall::now_ms_coarse();
            std::string why;
            if (!make_queue_topic(*q, why))
            {
                LOG_ERROR(("stream " + std::string(m_run.m_owner.get_name()) + ": queue " + q->name + ": " + why).c_str());
                continue;
            }
            share::limits l;
            l.lock_ms = consumer_timeout_ms;
            l.max_inflight = 1u << 20;
            const int64_t dl = a::int_of(q->args, "x-delivery-limit", type == "quorum" ? 20 : -1);
            l.delivery_limit = dl < 0 ? std::numeric_limits<int16_t>::max()
                                      : static_cast<int16_t>(std::clamp<int64_t>(dl + 1, 1, std::numeric_limits<int16_t>::max()));
            m_limits[q->topic] = l;
            m_queue_by_topic[q->topic] = q->key;
            kept_topics.insert(q->topic);
            m_queues[q->key] = std::move(q);
        }
        else if (w[0] == "b" && w.size() == 7)
        {
            binding b;
            std::string args;
            if (!unb64(w[1], b.vhost) || !unb64(w[2], b.source) || !unb64(w[3], b.dest) || !unb64(w[5], b.key) ||
                !unb64(w[6], args) || !decode_table(args, b.args))
                continue;
            b.to_queue = w[4] == "q";
            m_bindings.push_back(std::move(b));
        }
    }
    // The vhosts named keep their standard exchanges.
    std::set<std::string> vhosts;
    for (const auto& [k, q] : m_queues)
        vhosts.insert(q->vhost);
    for (const auto& [k, x] : m_exchanges)
        vhosts.insert(x->vhost);
    for (const auto& v : vhosts)
        for (const auto& [n, t] : {std::pair<const char*, const char*>{"amq.direct", "direct"}, {"amq.fanout", "fanout"},
                                   {"amq.topic", "topic"}, {"amq.headers", "headers"}, {"amq.match", "headers"}})
            if (!m_exchanges.contains(exchange_key(v, n)))
            {
                auto e = std::make_unique<exchange>();
                e->vhost = v;
                e->name = n;
                e->type = t;
                m_exchanges[exchange_key(v, n)] = std::move(e);
            }
    // Queues that were not durable went with the stop: their topics are deleted.
    std::vector<std::string> gone;
    for (const auto& [name, t] : m_run.m_topics.all())
        if (t.configs.contains("amqp") && !kept_topics.contains(name))
            gone.push_back(name);
    for (const auto& name : gone)
    {
        std::string why;
        const std::string sk = share::state_key(name, name, 0);
        m_run.share_state_write(sk, {}, [](bool) {});
        m_run.delete_topic(name, why);
    }
}

// ─── routing ────────────────────────────────────────────────────────────────

amqp_front::route_result amqp_front::route(const std::string& vhost, const std::string& ex, const std::string& rk,
                                           const a::properties& props)
{
    std::set<std::string> queues, seen;
    route_into(vhost, ex, rk, props, queues, seen, 0);
    // An exchange that routed nowhere hands the message to its alternate exchange.
    if (queues.empty() && !ex.empty())
        if (auto it = m_exchanges.find(exchange_key(vhost, ex)); it != m_exchanges.end() && !it->second->alternate.empty())
            route_into(vhost, it->second->alternate, rk, props, queues, seen, 1);
    route_result r;
    r.queues.assign(queues.begin(), queues.end());
    r.routed = !r.queues.empty();
    return r;
}

void amqp_front::route_into(const std::string& vhost, const std::string& ex, const std::string& rk,
                            const a::properties& props, std::set<std::string>& queues, std::set<std::string>& seen,
                            int depth)
{
    if (depth > max_route_depth || !seen.insert(ex).second)
        return;
    if (ex.empty())
    {
        // The default exchange: every queue by its own name.
        if (const std::string k = queue_key(vhost, rk); m_queues.contains(k))
            queues.insert(k);
        return;
    }
    auto it = m_exchanges.find(exchange_key(vhost, ex));
    if (it == m_exchanges.end())
        return;
    const exchange& e = *it->second;
    // CC and BCC headers route to more keys, as RabbitMQ's sender-selected distribution does.
    std::vector<std::string> keys{rk};
    for (const char* h : {"CC", "BCC"})
        if (const a::value* v = a::find(props.headers, h); v && v->type == 'A')
            for (const auto& item : v->array)
                if (item.type == 'S')
                    keys.push_back(item.s);
    for (const auto& b : m_bindings)
    {
        if (b.vhost != vhost || b.source != ex)
            continue;
        bool hit = false;
        if (e.type == "fanout")
            hit = true;
        else if (e.type == "direct")
            hit = std::find(keys.begin(), keys.end(), b.key) != keys.end();
        else if (e.type == "topic")
            hit = std::any_of(keys.begin(), keys.end(), [&](const std::string& k) { return a::topic_matches(b.key, k); });
        else if (e.type == "headers")
        {
            std::string mode = a::text_of(b.args, "x-match");
            if (mode.empty())
                mode = "all";
            const bool all = mode.starts_with("all"), with_x = mode.ends_with("-with-x");
            size_t wanted = 0, matched = 0;
            for (const auto& f : b.args)
            {
                if (f.name == "x-match" || (!with_x && f.name.starts_with("x-")))
                    continue;
                ++wanted;
                const a::value* got = a::find(props.headers, f.name);
                if (got && (f.v.type == 'V' || a::same(f.v, *got)))
                    ++matched;
            }
            hit = all ? matched == wanted : matched > 0;
        }
        if (!hit)
            continue;
        if (b.to_queue)
        {
            if (const std::string k = queue_key(vhost, b.dest); m_queues.contains(k))
                queues.insert(k);
        }
        else
            route_into(vhost, b.dest, rk, props, queues, seen, depth + 1);
    }
}

// ─── publishing ─────────────────────────────────────────────────────────────

void amqp_front::content(const std::shared_ptr<aconn>& c, achannel& ch, uint8_t type, std::string_view payload)
{
    if (ch.closing)
        return;
    if (!ch.in.on)
        return close_connection(c, a::code::unexpected_frame, "UNEXPECTED_FRAME - content without basic.publish", 0);
    if (type == a::frame_header)
    {
        a::content_header h;
        if (ch.in.have_header || !a::read_content_header(payload, h) || h.cls != 60)
            return close_connection(c, a::code::unexpected_frame, "UNEXPECTED_FRAME - a content header out of turn", 0);
        if (h.body_size > max_message)
        {
            ch.in = {};
            return close_channel(c, ch, a::code::precondition_failed,
                                 "PRECONDITION_FAILED - message size " + std::to_string(h.body_size) +
                                     " is larger than configured max size " + std::to_string(max_message),
                                 a::m::basic_publish);
        }
        ch.in.have_header = true;
        ch.in.size = h.body_size;
        ch.in.props = std::string(h.props);
        // A frame's worth, not the size the header says: the rest is reserved as it comes, so a header alone (2047
        // channels of them on a connection) holds no 16 MiB of the broker's for bytes not sent.
        ch.in.body.reserve(std::min<uint64_t>(h.body_size, c->frame_max));
    }
    else
    {
        if (!ch.in.have_header || ch.in.body.size() + payload.size() > ch.in.size)
            return close_connection(c, a::code::unexpected_frame, "UNEXPECTED_FRAME - a body frame out of turn", 0);
        ch.in.body.append(payload);
    }
    if (ch.in.have_header && ch.in.body.size() == ch.in.size)
        publish(c, ch);
}

void amqp_front::publish(const std::shared_ptr<aconn>& c, achannel& ch)
{
    auto in = std::move(ch.in);
    ch.in = {};
    if (ch.tx)
    {
        size_t bytes = in.body.size();
        for (const auto& t : ch.tx_publishes)
            bytes += t.body.size();
        if (ch.tx_publishes.size() >= max_tx_publishes || bytes > max_tx_bytes)
            return close_channel(c, ch, a::code::resource_error,
                                 "RESOURCE_ERROR - a transaction holds at most 10000 messages and 64 MiB", a::m::basic_publish);
        ch.tx_publishes.push_back({std::move(in.exchange), std::move(in.rk), std::move(in.props), std::move(in.body),
                                   in.mandatory});
        return;
    }
    std::function<void(bool)> done;
    uint64_t seq = 0;
    if (ch.confirm)
    {
        seq = ch.next_seq++;
        ch.outstanding.insert(seq);
        done = [this, weak = std::weak_ptr<aconn>(c), chid = ch.id, seq](bool ok) { confirmed(weak, chid, seq, ok); };
    }
    if (!publish_one(c, ch, in.exchange, in.rk, std::move(in.props), std::move(in.body), in.mandatory, done) && seq)
        ch.outstanding.erase(seq);
}

bool amqp_front::publish_one(const std::shared_ptr<aconn>& c, achannel& ch, const std::string& ex, const std::string& rk,
                             std::string props, std::string body, bool mandatory, std::function<void(bool)> done)
{
    constexpr uint32_t id = a::m::basic_publish;
    if (!ex.empty())
    {
        auto it = m_exchanges.find(exchange_key(c->vhost, ex));
        if (it == m_exchanges.end())
        {
            close_channel(c, ch, a::code::not_found, "NOT_FOUND - no exchange '" + ex + "' in vhost '" + c->vhost + "'", id);
            return false;
        }
        if (it->second->internal)
        {
            close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - cannot publish to internal exchange '" + ex + "'", id);
            return false;
        }
    }
    a::properties pr;
    if (props.size() > 2 && !a::decode_properties(props, pr))
    {
        close_connection(c, a::code::syntax_error, "SYNTAX_ERROR - the content header's properties", id);
        return false;
    }
    if (pr.has(a::properties::f_user_id) && pr.user_id != c->user)
    {
        close_channel(c, ch, a::code::precondition_failed,
                      "PRECONDITION_FAILED - user_id property set to '" + pr.user_id + "' but authenticated user was '" +
                          c->user + "'", id);
        return false;
    }
    // Direct reply-to: the reply address names this channel's consumer, and a reply to one goes to it at once.
    if (pr.has(a::properties::f_reply_to) && pr.reply_to == reply_to_queue)
    {
        if (ch.reply_token.empty())
        {
            close_channel(c, ch, a::code::precondition_failed,
                          "PRECONDITION_FAILED - fast reply consumer does not exist", id);
            return false;
        }
        pr.reply_to = std::string(reply_to_queue) + "." + ch.reply_token;
        props = a::encode_properties(pr);
    }
    ++published;
    if (ex.empty() && rk.starts_with(std::string(reply_to_queue) + "."))
    {
        const std::string token = rk.substr(reply_to_queue.size() + 1);
        if (auto it = m_reply_to.find(token); it != m_reply_to.end())
            if (auto k = it->second.lock())
                if (auto rc = k->conn.lock(); rc && !rc->dead)
                {
                    stored m{socketley::wall::now_ms(), ex, rk, props, body, {}};
                    auto chit = rc->channels.find(k->channel);
                    if (chit != rc->channels.end())
                    {
                        rc->queue_out(deliver_frames(*rc, k->channel, k->tag, chit->second->next_tag++, false, m));
                        m_touched.insert(rc);
                        ++delivered;
                    }
                }
        if (done)
            done(true);
        return true;
    }
    const route_result routed = route(c->vhost, ex, rk, pr);
    std::vector<std::string> into;
    for (const auto& key : routed.queues)
    {
        queue& q = *m_queues[key];
        if (!may_conn(*c, acl_op::write, q.topic))
        {
            close_channel(c, ch, a::code::access_refused,
                          "ACCESS_REFUSED - access to queue '" + q.name + "' in vhost '" + c->vhost + "' refused for user '" +
                              c->user + "'", id);
            return false;
        }
        // x-overflow=reject-publish: a full queue refuses the message (a nack under confirms).
        if (!q.stream && q.max_length >= 0 && q.overflow != "drop-head")
            if (partition* p = m_run.local(q.topic, 0); p && p->log)
                if (share::partition_state* st = state(q, *p))
                {
                    const auto pend = m_pending.find(key);
                    const int64_t queued = pend == m_pending.end() ? 0 : static_cast<int64_t>(pend->second.size());
                    if (share::ready(*st, p->log->end()) + queued >= q.max_length)
                    {
                        ++refused;
                        if (done)
                        {
                            auto d = std::move(done);
                            done = nullptr;
                            d(false);
                        }
                        continue;
                    }
                }
        into.push_back(key);
    }
    if (into.empty())
    {
        if (!routed.routed && mandatory)
        {
            a::writer w;
            w.u16(a::code::no_route).shortstr("NO_ROUTE").shortstr(ex).shortstr(rk);
            std::string f;
            a::put_frame(f, a::frame_method, ch.id, a::method_payload(a::m::basic_return, w.out()));
            a::put_frame(f, a::frame_header, ch.id, a::content_header_payload(body.size(), props));
            for (size_t at = 0; at < body.size(); at += c->frame_max - 8)
                a::put_frame(f, a::frame_body, ch.id, std::string_view(body).substr(at, c->frame_max - 8));
            c->queue_out(std::move(f));
            m_touched.insert(c);
            ++returned;
        }
        if (done)
            done(true);
        return true;
    }
    enqueue(into, ex, rk, std::move(props), std::move(body), std::move(done));
    return true;
}

void amqp_front::enqueue(const std::vector<std::string>& queues, const std::string& ex, const std::string& rk,
                         std::string props, std::string body, std::function<void(bool)> done, std::string v10)
{
    auto msg = std::make_shared<stored>();
    msg->v10 = std::move(v10);
    msg->ts = socketley::wall::now_ms();
    msg->exchange = ex;
    msg->rk = rk;
    msg->props = std::move(props);
    msg->body = std::move(body);
    auto ref = std::make_shared<confirm_ref>();
    ref->done = std::move(done);
    ref->left = queues.size();
    for (const auto& key : queues)
        m_pending[key].push_back({msg, ref});
}

void amqp_front::flush_pending()
{
    if (m_pending.empty())
        return;
    auto pending = std::move(m_pending);
    m_pending.clear();
    const int64_t now = socketley::wall::now_ms();
    for (auto& [key, recs] : pending)
    {
        auto qit = m_queues.find(key);
        partition* p = qit == m_queues.end() ? nullptr : m_run.local(qit->second->topic, 0);
        if (!p || !p->log || !p->leader)
        {
            for (auto& r : recs)
                r.ref->one(false);
            continue;
        }
        queue& q = *qit->second;
        seglog::batch_builder bb(now);
        for (const auto& r : recs)
        {
            std::vector<std::pair<std::string_view, std::string_view>> h;
            h.emplace_back("amqp.exchange", r.msg->exchange);
            if (r.msg->props.size() > 2)
                h.emplace_back("amqp.properties", r.msg->props);
            if (!r.msg->v10.empty())
                h.emplace_back("amqp10", r.msg->v10);
            bb.add(r.msg->ts, r.msg->rk, false, r.msg->body, false, h);
        }
        auto batch = std::make_shared<std::string>(bb.finish());
        const topic_meta* t = m_run.m_topics.find(q.topic);
        seglog::log::appended ap;
        if (!p->log->append(batch->data(), static_cast<uint32_t>(batch->size()), t ? epoch_of(*t, 0) : 0, now, false,
                            batch, ap))
        {
            for (auto& r : recs)
                r.ref->one(false);
            continue;
        }
        p->bytes_in += batch->size();
        for (size_t i = 0; i < recs.size(); ++i)
        {
            const size_t bytes = recs[i].msg->body.size() + recs[i].msg->props.size() + 64;
            if (m_cache_bytes + bytes <= cache_budget)
            {
                q.cache[ap.base + static_cast<int64_t>(i)] = recs[i].msg;
                q.cache_bytes += bytes;
                m_cache_bytes += bytes;
            }
        }
        std::vector<std::shared_ptr<confirm_ref>> refs;
        refs.reserve(recs.size());
        for (auto& r : recs)
            refs.push_back(std::move(r.ref));
        p->log->when_durable(ap.last + 1, [this, alive = m_alive, refs = std::move(refs), key](bool ok) {
            if (!*alive)
                return;
            for (const auto& r : refs)
                r->one(ok);
            if (auto it = m_queues.find(key); it != m_queues.end())
            {
                // Kafka consumers of the queue's topic, and in a cluster its followers, wait on the partition: told
                // now rather than at their max wait (looked up again, as it may have gone meanwhile).
                if (partition* pp = m_run.local(it->second->topic, 0))
                    m_run.wake_fetches(*pp);
                pump(*it->second);
            }
            flush_touched();
        });
        if (q.max_length >= 0 || q.max_bytes >= 0)
            drop_head(q, *p);
        pump(q);
    }
    flush_touched();
}

void amqp_front::confirmed(const std::weak_ptr<aconn>& wc, uint16_t chid, uint64_t seq, bool ok)
{
    auto c = wc.lock();
    if (!c || c->dead || c->ph != aconn::phase::open)
        return;
    auto it = c->channels.find(chid);
    if (it == c->channels.end() || it->second->closing)
        return;
    achannel& ch = *it->second;
    if (!ch.outstanding.erase(seq))
        return;
    if (!ok)
    {
        a::writer w;
        w.u64(seq).bits({false, false});
        send(c, ch.id, a::m::basic_nack, w.out());
    }
    else
        ch.done_early.insert(seq);
    // The acknowledgements in turn: everything below the first still outstanding, as one multiple ack.
    const uint64_t upto = ch.outstanding.empty() ? ch.next_seq - 1 : *ch.outstanding.begin() - 1;
    if (upto <= ch.confirmed_upto)
        return;
    // The highest of them that was acknowledged rather than refused.
    auto last = ch.done_early.upper_bound(upto);
    if (last != ch.done_early.begin())
    {
        --last;
        if (*last > ch.confirmed_upto)
        {
            a::writer w;
            const uint64_t tag = *last;
            const bool multiple = std::distance(ch.done_early.begin(), std::next(last)) > 1 || tag - ch.confirmed_upto > 1;
            w.u64(tag).bits({multiple});
            send(c, ch.id, a::m::basic_ack, w.out());
        }
    }
    ch.done_early.erase(ch.done_early.begin(), ch.done_early.upper_bound(upto));
    ch.confirmed_upto = upto;
}

// ─── the queue's state ──────────────────────────────────────────────────────

share::partition_state* amqp_front::state(queue& q, partition& p)
{
    auto* sp = m_run.share_part_of(q.topic, q.topic, 0, p);
    return sp ? &sp->st : nullptr;
}

void amqp_front::save_state(queue& q)
{
    if (!q.stream)
        m_run.save_share_part(share::state_key(q.topic, q.topic, 0), nullptr);
}

const share::limits* amqp_front::limits_for(std::string_view group) const
{
    const auto it = m_limits.find(std::string(group));
    return it == m_limits.end() ? nullptr : &it->second;
}

int64_t amqp_front::ready_count(const std::string& key)
{
    auto it = m_queues.find(key);
    if (it == m_queues.end())
        return -1;
    partition* p = m_run.local(it->second->topic, 0);
    if (!p || !p->log)
        return -1;
    share::partition_state* st = state(*it->second, *p);
    return st ? share::ready(*st, deliver_end(*p)) : -1;
}

std::vector<share::batch_span> amqp_front::spans(queue& q, partition& p, int64_t from, int64_t end, size_t max)
{
    std::vector<share::batch_span> out;
    // What was published here is known a record at a time without reading the log.
    for (auto it = q.cache.lower_bound(from); it != q.cache.end() && it->first == from && from < end && out.size() < max;
         ++it, ++from)
        out.push_back({from, from, false});
    if (out.empty() && from < std::min(end, stream_run::readable_end(p)))
        out = m_run.share_batches(p, from, std::min(end, stream_run::readable_end(p)), 64u << 10);
    return out;
}

void amqp_front::uncache(queue& q, int64_t below_or_at, int64_t only)
{
    const auto drop = [&](std::map<int64_t, std::shared_ptr<const stored>>::iterator it) {
        const size_t bytes = it->second->body.size() + it->second->props.size() + 64;
        q.cache_bytes -= std::min(q.cache_bytes, bytes);
        m_cache_bytes -= std::min(m_cache_bytes, bytes);
        return q.cache.erase(it);
    };
    if (only >= 0)
    {
        if (auto it = q.cache.find(only); it != q.cache.end())
            drop(it);
        return;
    }
    for (auto it = q.cache.begin(); it != q.cache.end() && it->first <= below_or_at;)
        it = drop(it);
}

void amqp_front::fill_cache(queue& q, partition& p, int64_t from)
{
    seglog::span sp;
    if (p.log->read(from, static_cast<uint32_t>(fill_bytes), sp) != seglog::read_status::ok || sp.len == 0)
        return;
    std::string buf(sp.len, '\0');
    if (::pread(sp.fd, buf.data(), sp.len, static_cast<off_t>(sp.pos)) != static_cast<ssize_t>(sp.len))
        return;
    std::string opened;
    size_t added = 0;
    for (size_t at = 0; at + seglog::batch_prefix <= buf.size();)
    {
        seglog::batch_view b;
        const char* bad = nullptr;
        if (!seglog::batch_view::parse(buf.data() + at, buf.size() - at, b, bad))
            break;
        if (!b.control())
            seglog::for_each_record_opened(buf.data() + at, b, opened, [&](const seglog::record_view& r) {
                if (r.offset < from || q.cache.contains(r.offset))
                    return;
                // Past the budget only the record asked for is kept.
                if (m_cache_bytes > cache_budget && r.offset != from)
                    return;
                auto m = std::make_shared<stored>();
                m->ts = r.timestamp;
                m->rk = std::string(r.key);
                m->body = std::string(r.value);
                bool had_props = false;
                a::table h;
                for (const auto& hv : r.headers)
                {
                    if (hv.key == "amqp.exchange")
                        m->exchange = std::string(hv.value);
                    else if (hv.key == "amqp.properties")
                    {
                        m->props = std::string(hv.value);
                        had_props = true;
                    }
                    else if (hv.key == "amqp10")
                        m->v10 = std::string(hv.value);
                    else
                        h.push_back({std::string(hv.key), a::value::str(hv.value)});
                }
                // A record a Kafka client wrote: its headers become the message's.
                if (!had_props && !h.empty())
                {
                    a::properties pr;
                    pr.flags = a::properties::f_headers;
                    pr.headers = std::move(h);
                    m->props = a::encode_properties(pr);
                }
                const size_t bytes = m->body.size() + m->props.size() + 64;
                q.cache[r.offset] = std::move(m);
                q.cache_bytes += bytes;
                m_cache_bytes += bytes;
                ++added;
            }, bad);
        at += b.size();
    }
    (void)added;
}

std::shared_ptr<const amqp_front::stored> amqp_front::message(queue& q, partition& p, int64_t offset)
{
    if (auto it = q.cache.find(offset); it != q.cache.end())
        return it->second;
    fill_cache(q, p, offset);
    if (auto it = q.cache.find(offset); it != q.cache.end())
        return it->second;
    return nullptr;
}

bool amqp_front::expired(const queue& q, const stored& m, int64_t now_ms) const
{
    if (q.ttl_ms >= 0 && m.ts + q.ttl_ms <= now_ms)
        return true;
    // The message's own expiration, in milliseconds as text.
    if (m.props.size() > 2 && (static_cast<uint8_t>(m.props[0]) & 0x01))
    {
        a::properties pr;
        if (a::decode_properties(m.props, pr) && pr.has(a::properties::f_expiration))
        {
            int64_t ms = 0;
            const auto [ptr, ec] = std::from_chars(pr.expiration.data(), pr.expiration.data() + pr.expiration.size(), ms);
            if (ec == std::errc() && m.ts + ms <= now_ms)
                return true;
        }
    }
    return false;
}

void amqp_front::dead_letter(queue& q, partition& p, const std::vector<int64_t>& offsets, std::string_view reason)
{
    for (const int64_t off : offsets)
    {
        auto m = message(q, p, off);
        uncache(q, off, off);
        if (!m || !q.has_dlx)
            continue;
        a::properties pr;
        if (m->props.size() > 2)
            a::decode_properties(m->props, pr);
        // x-death: one entry a queue and reason, counted, the newest first, as RabbitMQ keeps it.
        a::value* deaths = nullptr;
        for (auto& f : pr.headers)
            if (f.name == "x-death" && f.v.type == 'A')
                deaths = &f.v;
        bool cycle = false;
        a::value entry;
        int64_t count = 1;
        if (deaths)
            for (size_t i = 0; i < deaths->array.size(); ++i)
            {
                const a::value& d = deaths->array[i];
                if (d.type != 'F' || a::text_of(d.fields, "queue") != q.name || a::text_of(d.fields, "reason") != reason)
                    continue;
                // The same queue and reason seen before without a rejection between: a cycle, and the message is let go.
                if (reason != "rejected" && i == 0)
                    cycle = true;
                count = a::int_of(d.fields, "count", 0) + 1;
                deaths->array.erase(deaths->array.begin() + static_cast<std::ptrdiff_t>(i));
                break;
            }
        if (cycle)
            continue;
        a::value keys;
        keys.type = 'A';
        keys.array.push_back(a::value::str(m->rk));
        a::table e{{"count", a::value::i64(count)},
                   {"reason", a::value::str(reason)},
                   {"queue", a::value::str(q.name)},
                   {"time", a::value::stamp(socketley::wall::now_ms() / 1000)},
                   {"exchange", a::value::str(m->exchange)},
                   {"routing-keys", keys}};
        if (pr.has(a::properties::f_expiration))
        {
            e.push_back({"original-expiration", a::value::str(pr.expiration)});
            pr.flags &= static_cast<uint16_t>(~a::properties::f_expiration);
            pr.expiration.clear();
        }
        if (!deaths)
        {
            a::value arr;
            arr.type = 'A';
            pr.headers.push_back({"x-death", std::move(arr)});
            deaths = &pr.headers.back().v;
        }
        deaths->array.insert(deaths->array.begin(), a::value::of(std::move(e)));
        const auto set_first = [&](const char* name, std::string_view v) {
            if (!a::find(pr.headers, name))
                pr.headers.push_back({name, a::value::str(v)});
        };
        set_first("x-first-death-reason", reason);
        set_first("x-first-death-queue", q.name);
        set_first("x-first-death-exchange", m->exchange);
        pr.flags |= a::properties::f_headers;
        const std::string rk = q.has_dlrk ? q.dlrk : m->rk;
        const route_result r = route(q.vhost, q.dlx, rk, pr);
        if (!r.routed)
            continue;
        // Only into the queues the declarer may write, as its own publish to the exchange would be judged.
        std::vector<std::string> into;
        for (const auto& key : r.queues)
            if (const auto t = m_queues.find(key); t != m_queues.end() && !q.declarer.empty() &&
                may(q.declarer, q.declarer_admin, q.declarer_peer, acl_op::write, t->second->topic))
                into.push_back(key);
        if (into.empty())
            continue;
        ++dead_lettered;
        enqueue(into, q.dlx, rk, a::encode_properties(pr), m->body, nullptr);
    }
}

void amqp_front::settle_offsets(queue& q, const std::string& member, const std::vector<std::pair<int64_t, int8_t>>& offs,
                                std::string_view reason)
{
    partition* p = m_run.local(q.topic, 0);
    if (!p || !p->log)
        return;
    share::partition_state* st = state(q, *p);
    if (!st)
        return;
    const share::limits& l = m_limits[q.topic];
    const int64_t now = socketley::wall::now_ms();
    std::vector<int64_t> rejected, limited;
    for (const auto& [off, how] : offs)
    {
        std::vector<int64_t> archived;
        share::acknowledge(*st, member, off, off, {how}, now, l, archived);
        if (how == 1 || how == 0)
            uncache(q, off, off);
        for (const int64_t x : archived)
            (how == 3 ? rejected : limited).push_back(x);
        if (how == 1)
            ++acknowledged;
    }
    dead_letter(q, *p, rejected, reason);
    dead_letter(q, *p, limited, "delivery_limit");
    share::advance(*st, p->log->start());
    save_state(q);
    pump(q);
}

void amqp_front::drop_head(queue& q, partition& p)
{
    if (q.stream || q.overflow != "drop-head")
        return;
    share::partition_state* st = state(q, p);
    if (!st)
        return;
    const int64_t end = p.log->end();
    const int64_t ready = share::ready(*st, end);
    int64_t over = q.max_length >= 0 ? ready - q.max_length : 0;
    // x-max-length-bytes by the log's bytes a record, which is what a queue that lets go of its acknowledged head holds.
    if (q.max_bytes >= 0 && ready > 0)
    {
        const int64_t span = std::max<int64_t>(1, end - p.log->start());
        const int64_t per = std::max<int64_t>(1, static_cast<int64_t>(p.log->bytes()) / span);
        over = std::max(over, ready - q.max_bytes / per);
    }
    if (over <= 0)
        return;
    std::vector<int64_t> gone;
    share::archive_ready(*st, static_cast<size_t>(over), end, gone);
    dead_letter(q, p, gone, "maxlen");
    share::advance(*st, p.log->start());
    save_state(q);
}

void amqp_front::expire_head(queue& q, partition& p, int64_t now_ms)
{
    share::partition_state* st = state(q, p);
    if (!st)
        return;
    const int64_t end = stream_run::readable_end(p);
    // The head in the order delivery takes it: the records available again, then those not yet looked at.
    std::vector<int64_t> head(st->available.begin(), st->available.end());
    for (int64_t o = std::max(st->seen_end, st->start); o < end && head.size() < 10000; ++o)
        head.push_back(o);
    size_t n = 0;
    for (const int64_t off : head)
    {
        auto m = message(q, p, off);
        if (m && !expired(q, *m, now_ms))
            break;
        ++n;
    }
    if (n == 0)
        return;
    std::vector<int64_t> gone;
    share::archive_ready(*st, n, end, gone);
    dead_letter(q, p, gone, "expired");
    share::advance(*st, p.log->start());
    save_state(q);
}

void amqp_front::trim(queue& q, partition& p)
{
    if (q.stream)
        return;
    share::partition_state* st = state(q, p);
    if (!st)
        return;
    uncache(q, st->start - 1);
    // The log below what the queue holds is let go: retention takes the segments.
    const int64_t to = std::min(st->start, p.log->high_watermark());
    if (to > p.log->start())
        p.log->delete_before(to);
}

// ─── consuming ──────────────────────────────────────────────────────────────

void amqp_front::consume(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::basic_consume;
    r.u16();
    std::string qname(r.shortstr()), tag(r.shortstr());
    const uint8_t bits = r.octet();
    a::table args;
    r.read_table(args);
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - basic.consume", id);
    const bool no_ack = bits & 2, exclusive = bits & 4, nowait = bits & 8;
    if (qname.empty())
        qname = ch.last_queue;
    if (tag.empty())
        tag = "amq.ctag-" + socketley::random_b64url(16);
    if (ch.consumers.contains(tag))
        return close_connection(c, a::code::not_allowed, "NOT_ALLOWED - attempt to reuse consumer tag '" + tag + "'", id);
    if (ch.consumers.size() >= max_consumers_per_channel)
        return close_channel(c, ch, a::code::resource_error, "RESOURCE_ERROR - a channel takes 1000 consumers", id);
    auto k = std::make_shared<aconsumer>();
    k->tag = tag;
    k->conn = c;
    k->channel = ch.id;
    k->no_ack = no_ack;
    k->exclusive = exclusive;
    k->prefetch = ch.prefetch_consumer;
    k->member = "amqp-" + std::to_string(c->serial) + "-" + std::to_string(ch.id) + "-" + tag;
    const auto ok = [&] {
        if (nowait)
            return;
        a::writer w;
        w.shortstr(tag);
        send(c, ch.id, a::m::basic_consume_ok, w.out());
    };
    if (qname == reply_to_queue)
    {
        if (!no_ack)
            return close_channel(c, ch, a::code::precondition_failed,
                                 "PRECONDITION_FAILED - reply consumer cannot acknowledge", id);
        k->reply_to = true;
        if (ch.reply_token.empty())
            ch.reply_token = socketley::random_b64url(18);
        m_reply_to[ch.reply_token] = k;
        ch.consumers[tag] = k;
        return ok();
    }
    auto it = m_queues.find(queue_key(c->vhost, qname));
    if (it == m_queues.end())
        return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no queue '" + qname + "' in vhost '" + c->vhost + "'", id);
    queue& q = *it->second;
    if (q.exclusive && q.owner != c->serial)
        return close_channel(c, ch, a::code::resource_locked, "RESOURCE_LOCKED - cannot obtain exclusive access to locked queue '" + qname + "'", id);
    if (!may_conn(*c, acl_op::read, q.topic) ||
        (!c->admin && !m_run.may_as(c->principal, c->peer, acl_op::read, acl_resource::group, q.topic, nullptr)))
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to queue '" + qname + "' refused", id);
    std::erase_if(q.consumers, [](const auto& w) { return w.expired(); });
    const bool taken_exclusively = std::any_of(q.consumers.begin(), q.consumers.end(), [](const auto& w) {
        const auto x = w.lock();
        return x && x->exclusive;
    });
    if (taken_exclusively || (exclusive && !q.consumers.empty()))
        return close_channel(c, ch, a::code::access_refused,
                             "ACCESS_REFUSED - queue '" + qname + "' in vhost '" + c->vhost + "' in exclusive use", id);
    k->queue = q.key;
    if (q.stream)
    {
        if (!ch.prefetch_consumer && !ch.prefetch_channel && !no_ack)
            return close_channel(c, ch, a::code::precondition_failed,
                                 "PRECONDITION_FAILED - consumer prefetch count is not set for stream queue '" + qname + "'", id);
        k->stream = true;
        partition* p = m_run.local(q.topic, 0);
        const int64_t end = p && p->log ? stream_run::readable_end(*p) : 0;
        const int64_t start = p && p->log ? p->log->start() : 0;
        k->next = end;
        if (const a::value* v = a::find(args, "x-stream-offset"))
        {
            if (v->type == 'S' && v->s == "first")
                k->next = start;
            else if (v->type == 'S' && v->s == "last")
                k->next = std::max(start, end - 1);
            else if (v->type == 'S' && v->s == "next")
                k->next = end;
            else if (v->type == 'T' && p && p->log)
                k->next = p->log->offset_for_time(v->i * 1000);
            else if (v->type == 'S' && interval_ms(v->s) >= 0 && p && p->log)
                k->next = p->log->offset_for_time(socketley::wall::now_ms() - interval_ms(v->s));
            else if (v->numeric())
                k->next = std::clamp<int64_t>(v->i, start, end);
            else
                return close_channel(c, ch, a::code::precondition_failed,
                                     "PRECONDITION_FAILED - invalid arg 'x-stream-offset'", id);
        }
    }
    q.consumers.push_back(k);
    q.had_consumer = true;
    q.last_used_ms = socketley::wall::now_ms_coarse();
    ch.consumers[tag] = k;
    ok();
    pump(q);
}

void amqp_front::cancel(const std::shared_ptr<aconn>& c, achannel& ch, const std::string& tag, bool tell)
{
    (void)tell;
    auto it = ch.consumers.find(tag);
    if (it == ch.consumers.end())
        return;
    std::shared_ptr<aconsumer> k = it->second;
    ch.consumers.erase(it);
    if (k->reply_to)
    {
        if (!ch.reply_token.empty())
            m_reply_to.erase(ch.reply_token);
        ch.reply_token.clear();
        return;
    }
    auto qit = m_queues.find(k->queue);
    if (qit == m_queues.end())
        return;
    queue& q = *qit->second;
    std::erase_if(q.consumers, [&](const auto& w) {
        const auto x = w.lock();
        return !x || x == k;
    });
    q.last_used_ms = socketley::wall::now_ms_coarse();
    (void)c;
    // An auto-delete queue goes with its last consumer.
    if (q.auto_delete && q.had_consumer && q.consumers.empty())
        delete_queue(q.key, false);
    else if (q.sac)
        pump(q);
}

void amqp_front::get(const std::shared_ptr<aconn>& c, achannel& ch, a::reader& r)
{
    constexpr uint32_t id = a::m::basic_get;
    r.u16();
    std::string qname(r.shortstr());
    const bool no_ack = (r.octet() & 1) != 0;
    if (!r.ok())
        return close_channel(c, ch, a::code::syntax_error, "SYNTAX_ERROR - basic.get", id);
    if (qname.empty())
        qname = ch.last_queue;
    // What this connection published before the get is in the queue for it, as on one channel of RabbitMQ.
    flush_pending();
    auto it = m_queues.find(queue_key(c->vhost, qname));
    if (it == m_queues.end())
        return close_channel(c, ch, a::code::not_found, "NOT_FOUND - no queue '" + qname + "' in vhost '" + c->vhost + "'", id);
    queue& q = *it->second;
    if (q.exclusive && q.owner != c->serial)
        return close_channel(c, ch, a::code::resource_locked, "RESOURCE_LOCKED - cannot obtain exclusive access to locked queue '" + qname + "'", id);
    if (q.stream)
        return close_channel(c, ch, a::code::precondition_failed, "PRECONDITION_FAILED - basic.get is not served by stream queues", id);
    if (!may_conn(*c, acl_op::read, q.topic))
        return close_channel(c, ch, a::code::access_refused, "ACCESS_REFUSED - access to queue '" + qname + "' refused", id);
    q.last_used_ms = socketley::wall::now_ms_coarse();
    const auto empty = [&] {
        a::writer w;
        w.shortstr("");
        send(c, ch.id, a::m::basic_get_empty, w.out());
    };
    partition* p = m_run.local(q.topic, 0);
    share::partition_state* st = p && p->log ? state(q, *p) : nullptr;
    if (!st)
        return empty();
    const std::string member = "amqp-" + std::to_string(c->serial) + "-" + std::to_string(ch.id);
    const int64_t now = socketley::wall::now_ms();
    const int64_t end = deliver_end(*p);
    const share::limits& l = m_limits[q.topic];
    while (share::ready(*st, end) > 0)
    {
        const auto acq = share::acquire(*st, spans(q, *p, st->seen_end, end, 4), member, now, l, 1, false);
        if (acq.empty())
            break;
        const int64_t off = acq.front().first;
        auto m = message(q, *p, off);
        if (!m)
        {
            settle_offsets(q, member, {{off, int8_t{0}}}, "");
            continue;
        }
        if (expired(q, *m, now))
        {
            settle_offsets(q, member, {{off, int8_t{3}}}, "expired");
            continue;
        }
        const uint64_t tag = ch.next_tag++;
        a::writer w;
        const int64_t left = std::max<int64_t>(0, share::ready(*st, end));
        w.u64(tag).bits({acq.front().deliveries > 1}).shortstr(m->exchange).shortstr(m->rk).u32(static_cast<uint32_t>(left));
        std::string f;
        a::put_frame(f, a::frame_method, ch.id, a::method_payload(a::m::basic_get_ok, w.out()));
        a::put_frame(f, a::frame_header, ch.id, a::content_header_payload(m->body.size(), m->props));
        for (size_t at = 0; at < m->body.size(); at += c->frame_max - 8)
            a::put_frame(f, a::frame_body, ch.id, std::string_view(m->body).substr(at, c->frame_max - 8));
        c->queue_out(std::move(f));
        m_touched.insert(c);
        ++delivered;
        if (no_ack)
            settle_offsets(q, member, {{off, int8_t{1}}}, "");
        else
            ch.pending[tag] = {q.key, off, {}, member, false, socketley::wall::now_ms_coarse()};
        return;
    }
    empty();
}

void amqp_front::ack(const std::shared_ptr<aconn>& c, achannel& ch, uint32_t method, uint64_t tag, bool multiple,
                     bool requeue)
{
    if (ch.tx)
    {
        if (ch.tx_acks.size() >= max_tx_publishes)
            return close_channel(c, ch, a::code::resource_error, "RESOURCE_ERROR - a transaction holds at most 10000 acknowledgements", method);
        ch.tx_acks.push_back({method, tag, multiple, requeue});
        return;
    }
    std::vector<std::pair<uint64_t, achannel::unacked>> hit;
    if (multiple)
    {
        const auto end = tag == 0 ? ch.pending.end() : ch.pending.upper_bound(tag);
        for (auto it = ch.pending.begin(); it != end; ++it)
            hit.emplace_back(it->first, std::move(it->second));
        ch.pending.erase(ch.pending.begin(), end);
    }
    else if (auto it = ch.pending.find(tag); it != ch.pending.end())
    {
        hit.emplace_back(it->first, std::move(it->second));
        ch.pending.erase(it);
    }
    else
        return close_channel(c, ch, a::code::precondition_failed,
                             "PRECONDITION_FAILED - unknown delivery tag " + std::to_string(tag), method);
    const int8_t how = method == a::m::basic_ack ? 1 : requeue ? 2 : 3;
    std::map<std::pair<std::string, std::string>, std::vector<std::pair<int64_t, int8_t>>> by;
    std::set<std::string> streams;
    for (auto& [t, u] : hit)
    {
        if (auto k = ch.consumers.find(u.ctag); k != ch.consumers.end() && k->second->out)
            --k->second->out;
        if (u.stream)
        {
            streams.insert(u.queue);
            continue;
        }
        by[{u.queue, u.member}].emplace_back(u.offset, how);
    }
    for (auto& [qm, offs] : by)
        if (auto it = m_queues.find(qm.first); it != m_queues.end())
            settle_offsets(*it->second, qm.second, offs, "rejected");
    for (const auto& key : streams)
        if (auto it = m_queues.find(key); it != m_queues.end())
            pump(*it->second);
}

std::string amqp_front::deliver_frames(const aconn& c, uint16_t ch, const std::string& ctag, uint64_t tag,
                                       bool redelivered, const stored& m, std::string_view extra_props)
{
    a::writer w;
    w.shortstr(ctag).u64(tag).bits({redelivered}).shortstr(m.exchange).shortstr(m.rk);
    std::string f;
    f.reserve(m.body.size() + m.props.size() + 128);
    a::put_frame(f, a::frame_method, ch, a::method_payload(a::m::basic_deliver, w.out()));
    const std::string_view props = extra_props.empty() ? std::string_view(m.props) : extra_props;
    a::put_frame(f, a::frame_header, ch, a::content_header_payload(m.body.size(), props));
    const size_t chunk = c.frame_max - 8;
    for (size_t at = 0; at < m.body.size(); at += chunk)
        a::put_frame(f, a::frame_body, ch, std::string_view(m.body).substr(at, chunk));
    return f;
}

bool amqp_front::deliver(const std::shared_ptr<aconn>& c, achannel& ch, aconsumer& k, queue& q, int64_t offset,
                         int16_t deliveries, const stored& m, bool stream)
{
    const uint64_t tag = ch.next_tag++;
    std::string extra;
    if (stream)
    {
        // A stream queue's message says its offset, which a consumer starts from again.
        a::properties pr;
        if (m.props.size() > 2)
            a::decode_properties(m.props, pr);
        pr.flags |= a::properties::f_headers;
        pr.headers.push_back({"x-stream-offset", a::value::i64(offset)});
        extra = a::encode_properties(pr);
    }
    c->queue_out(deliver_frames(*c, ch.id, k.tag, tag, deliveries > 1, m, extra));
    m_touched.insert(c);
    ++delivered;
    if (!k.no_ack)
    {
        ch.pending[tag] = {q.key, offset, k.tag, k.member, stream, socketley::wall::now_ms_coarse()};
        ++k.out;
    }
    return true;
}

void amqp_front::pump(queue& q)
{
    partition* p = m_run.local(q.topic, 0);
    if (!p || !p->log || !p->leader)
        return;
    if (q.stream)
        return pump_stream(q, *p);
    share::partition_state* st = state(q, *p);
    if (!st)
        return;
    std::erase_if(q.consumers, [](const auto& w) { return w.expired(); });
    struct live
    {
        std::shared_ptr<aconn> c;
        achannel* ch;
        aconsumer* k;
    };
    std::vector<live> list;
    for (const auto& w : q.consumers)
    {
        auto k = w.lock();
        auto c = k ? k->conn.lock() : nullptr;
        if (!c || c->dead || c->ph != aconn::phase::open)
            continue;
        auto chit = c->channels.find(k->channel);
        if (chit == c->channels.end() || chit->second->closing)
            continue;
        list.push_back({c, chit->second.get(), k.get()});
        if (q.sac)
            break;   // a single active consumer: the first alone
    }
    const int64_t now = socketley::wall::now_ms();
    const int64_t end = deliver_end(*p);
    const share::limits& l = m_limits[q.topic];
    std::vector<std::pair<int64_t, int8_t>> settle_now;
    std::string auto_member;
    const auto capacity = [](const live& x) -> uint32_t {
        if (!x.ch->flow || x.c->unsent() > socketley::http::conn_server::out_max)
            return 0;
        if (x.k->no_ack)
            return 1;
        uint32_t cap = UINT32_MAX;
        if (x.k->prefetch)
            cap = x.k->prefetch > x.k->out ? x.k->prefetch - x.k->out : 0;
        if (x.ch->prefetch_channel)
        {
            const size_t held = x.ch->pending.size();
            cap = std::min<uint32_t>(cap, held < x.ch->prefetch_channel ? static_cast<uint32_t>(x.ch->prefetch_channel - held) : 0);
        }
        return cap;
    };
    bool changed = false;
    for (bool progress = !list.empty(); progress && share::ready(*st, end) > 0;)
    {
        progress = false;
        for (size_t i = 0; i < list.size() && share::ready(*st, end) > 0; ++i)
        {
            live& x = list[(q.rr + i) % list.size()];
            if (!capacity(x))
                continue;
            const auto acq = share::acquire(*st, spans(q, *p, std::max(st->seen_end, st->start), end, 4), x.k->member,
                                            now, l, 1, false);
            if (acq.empty())
                break;
            changed = true;
            progress = true;
            for (const auto& r : acq)
                for (int64_t off = r.first; off <= r.last; ++off)
                {
                    auto m = message(q, *p, off);
                    std::vector<int64_t> archived;
                    if (!m)
                    {
                        share::acknowledge(*st, x.k->member, off, off, {0}, now, l, archived);
                        continue;
                    }
                    if (expired(q, *m, now))
                    {
                        share::acknowledge(*st, x.k->member, off, off, {3}, now, l, archived);
                        dead_letter(q, *p, archived, "expired");
                        continue;
                    }
                    deliver(x.c, *x.ch, *x.k, q, off, r.deliveries, *m, false);
                    if (x.k->no_ack)
                    {
                        share::acknowledge(*st, x.k->member, off, off, {1}, now, l, archived);
                        uncache(q, off, off);
                        ++acknowledged;
                    }
                }
        }
        if (!list.empty())
            q.rr = (q.rr + 1) % list.size();
    }
    if (changed)
    {
        share::advance(*st, p->log->start());
        save_state(q);
    }
    // Other readers of the queue (AMQP 1.0's links) take what is left.
    if (share::ready(*st, end) > 0)
    {
        auto [b, e] = m_watchers.equal_range(q.key);
        std::vector<std::function<void()>> fns;
        for (auto it = b; it != e; ++it)
            fns.push_back(it->second.second);
        for (const auto& fn : fns)
            fn();
    }
}

void amqp_front::pump_stream(queue& q, partition& p)
{
    std::erase_if(q.consumers, [](const auto& w) { return w.expired(); });
    const int64_t end = stream_run::readable_end(p);
    int64_t least = end;
    for (const auto& w : q.consumers)
    {
        auto k = w.lock();
        auto c = k ? k->conn.lock() : nullptr;
        if (!c || c->dead || c->ph != aconn::phase::open)
            continue;
        auto chit = c->channels.find(k->channel);
        if (chit == c->channels.end() || chit->second->closing)
            continue;
        achannel& ch = *chit->second;
        k->next = std::max(k->next, p.log->start());
        while (k->next < end && ch.flow && c->unsent() <= socketley::http::conn_server::out_max)
        {
            if (!k->no_ack && ((k->prefetch && k->out >= k->prefetch) ||
                               (ch.prefetch_channel && ch.pending.size() >= ch.prefetch_channel)))
                break;
            auto m = message(q, p, k->next);
            if (!m)
            {
                // No record there (a gap, a control batch): on to the next the cache holds, or the next offset.
                auto it = q.cache.upper_bound(k->next);
                k->next = it != q.cache.end() && it->first < end ? it->first : k->next + 1;
                continue;
            }
            deliver(c, ch, *k, q, k->next, 1, *m, true);
            ++k->next;
        }
        least = std::min(least, k->next);
    }
    // What every reader has passed leaves the memory.
    uncache(q, least - 1);
}

// ─── for AMQP 1.0 ───────────────────────────────────────────────────────────

std::vector<amqp_front::taken> amqp_front::take(const std::string& key, const std::string& member, uint32_t n)
{
    std::vector<taken> out;
    auto it = m_queues.find(key);
    if (it == m_queues.end() || it->second->stream)
        return out;
    queue& q = *it->second;
    partition* p = m_run.local(q.topic, 0);
    if (!p || !p->log || !p->leader)
        return out;
    share::partition_state* st = state(q, *p);
    if (!st)
        return out;
    const int64_t now = socketley::wall::now_ms();
    const int64_t end = deliver_end(*p);
    const share::limits& l = m_limits[q.topic];
    while (out.size() < n && share::ready(*st, end) > 0)
    {
        const auto acq = share::acquire(*st, spans(q, *p, std::max(st->seen_end, st->start), end, 4), member, now, l,
                                        1, false);
        if (acq.empty())
            break;
        for (const auto& r : acq)
            for (int64_t off = r.first; off <= r.last; ++off)
            {
                auto m = message(q, *p, off);
                std::vector<int64_t> archived;
                if (!m)
                {
                    share::acknowledge(*st, member, off, off, {0}, now, l, archived);
                    continue;
                }
                if (expired(q, *m, now))
                {
                    share::acknowledge(*st, member, off, off, {3}, now, l, archived);
                    dead_letter(q, *p, archived, "expired");
                    continue;
                }
                out.push_back({off, r.deliveries, m});
                ++delivered;
            }
    }
    share::advance(*st, p->log->start());
    save_state(q);
    return out;
}

bool amqp_front::settle(const std::string& key, const std::string& member, int64_t offset, int8_t how)
{
    auto it = m_queues.find(key);
    if (it == m_queues.end())
        return false;
    settle_offsets(*it->second, member, {{offset, how}}, "rejected");
    return true;
}

void amqp_front::release_member(const std::string& key, const std::string& member)
{
    auto it = m_queues.find(key);
    if (it == m_queues.end())
        return;
    partition* p = m_run.local(it->second->topic, 0);
    share::partition_state* st = p && p->log ? state(*it->second, *p) : nullptr;
    if (!st)
        return;
    std::vector<int64_t> archived;
    share::release_member(*st, member, m_limits[it->second->topic], archived);
    dead_letter(*it->second, *p, archived, "delivery_limit");
    share::advance(*st, p->log->start());
    save_state(*it->second);
    pump(*it->second);
}

void amqp_front::watch(const std::string& key, const void* who, std::function<void()> fn)
{
    m_watchers.emplace(key, std::make_pair(who, std::move(fn)));
}

void amqp_front::unwatch(const void* who)
{
    std::erase_if(m_watchers, [&](const auto& kv) { return kv.second.first == who; });
}

// ─── time ───────────────────────────────────────────────────────────────────

void amqp_front::appended(const partition& p)
{
    if (!p.topic.starts_with("amqp."))
        return;
    auto it = m_queue_by_topic.find(p.topic);
    if (it == m_queue_by_topic.end())
        return;
    if (auto q = m_queues.find(it->second); q != m_queues.end())
        pump(*q->second);
    flush_touched();
}

void amqp_front::tick(int64_t now_ms)
{
    std::erase_if(m_conns, [](const std::weak_ptr<aconn>& w) { return w.expired(); });
    for (const auto& w : m_conns)
    {
        auto c = w.lock();
        if (!c || c->dead)
            continue;
        if (c->v10)
        {
            c->v10->tick(now_ms);
            continue;
        }
        // A handshake not done in 10 s, a close not answered in 5 s, a peer silent past two heartbeats: let go.
        if ((c->ph != aconn::phase::open && c->ph != aconn::phase::closing && now_ms - c->last_in_ms > 10000) ||
            (c->ph == aconn::phase::closing && now_ms - c->closing_since_ms > 5000) ||
            (c->heartbeat && now_ms - c->last_in_ms > 2000ll * c->heartbeat))
        {
            m_server.close_conn(c);
            continue;
        }
        if (c->ph == aconn::phase::open && c->heartbeat && now_ms - c->last_out_ms >= 500ll * c->heartbeat)
        {
            std::string f;
            a::put_frame(f, a::frame_heartbeat, 0, {});
            c->queue_out(std::move(f));
            c->last_out_ms = now_ms;
            m_touched.insert(c);
        }
        // A delivery unacknowledged past the consumer timeout closes its channel, as RabbitMQ does.
        for (auto& [n, ch] : c->channels)
            if (!ch->closing && !ch->pending.empty())
                for (const auto& [tag, u] : ch->pending)
                    if (!u.stream && now_ms - u.since_ms > consumer_timeout_ms)
                    {
                        close_channel(c, *ch, a::code::precondition_failed,
                                      "PRECONDITION_FAILED - delivery acknowledgement on channel " + std::to_string(n) +
                                          " timed out", 0);
                        break;
                    }
    }
    std::vector<std::string> unused;
    for (auto& [key, q] : m_queues)
    {
        partition* p = m_run.local(q->topic, 0);
        if (!p || !p->log)
            continue;
        if (q->ttl_ms >= 0 && !q->stream)
            expire_head(*q, *p, now_ms);
        if (now_ms - q->last_trim_ms >= 1000)
        {
            q->last_trim_ms = now_ms;
            trim(*q, *p);
        }
        // x-expires: a queue nobody used for so long goes.
        if (q->expires_ms > 0 && now_ms - q->last_used_ms > q->expires_ms &&
            std::none_of(q->consumers.begin(), q->consumers.end(), [](const auto& w) { return !w.expired(); }))
            unused.push_back(key);
    }
    for (const auto& key : unused)
        delete_queue(key, true);
    if (m_defs_dirty)
        save_definitions();
    flush_touched();
}

}   // namespace socketley::stream
