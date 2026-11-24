#include "stream_amqp10.h"
#include "amqp/amqp10_credit.h"

#include <algorithm>

#include "stream_amqp.h"
#include "stream_instance.h"
#include "stream_run.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace v = socketley::amqp10;
using val = socketley::amqp10::value;

namespace
{
constexpr uint32_t our_max_frame = 131072;
constexpr uint32_t window = 65535;
constexpr uint32_t sender_credit = 1000;
constexpr int64_t our_idle_ms = 60000;

std::string pct_decode(std::string_view s)
{
    const auto hex = [](char ch) -> int {
        if (ch >= '0' && ch <= '9')
            return ch - '0';
        if (ch >= 'a' && ch <= 'f')
            return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F')
            return ch - 'A' + 10;
        return -1;
    };
    std::string o;
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] == '%' && i + 2 < s.size() && hex(s[i + 1]) >= 0 && hex(s[i + 2]) >= 0)
        {
            o += static_cast<char>(hex(s[i + 1]) * 16 + hex(s[i + 2]));
            i += 2;
            continue;
        }
        o += s[i];
    }
    return o;
}

val error(const std::string& condition, const std::string& why)
{
    return val::described(v::code::error, val::list({val::sym(condition), val::str(why)}));
}

// A message's AMQP 1.0 sections read into what AMQP 0-9-1 and Kafka see of it: properties, headers, the body.
struct converted
{
    socketley::amqp::properties props;
    std::string body, to, subject;
    std::string bare;   // the sections after the header and delivery annotations, as sent
};

bool convert(std::string_view msg, converted& out)
{
    size_t at = 0;
    bool body_seen = false;
    size_t bare_from = std::string_view::npos;
    namespace a = socketley::amqp;
    while (at < msg.size())
    {
        const size_t start = at;
        val sec;
        if (!v::decode(msg, at, sec) || sec.k != val::kind::described)
            return false;
        const uint64_t c = sec.descriptor();
        if (c != v::code::header && c != v::code::delivery_annotations && bare_from == std::string_view::npos)
            bare_from = start;
        const val& in = sec.inner();
        switch (c)
        {
            case v::code::header:
                if (in.field(0).truthy())
                {
                    out.props.flags |= a::properties::f_delivery_mode;
                    out.props.delivery_mode = 2;
                }
                if (in.field(1).numeric())
                {
                    out.props.flags |= a::properties::f_priority;
                    out.props.priority = static_cast<uint8_t>(in.field(1).as_u());
                }
                if (in.field(2).numeric())
                {
                    out.props.flags |= a::properties::f_expiration;
                    out.props.expiration = std::to_string(in.field(2).as_u());
                }
                break;
            case v::code::properties:
            {
                const auto text = [](const val& x) -> std::string {
                    if (x.k == val::kind::string || x.k == val::kind::symbol || x.k == val::kind::binary)
                        return x.s;
                    if (x.numeric())
                        return std::to_string(x.as_u());
                    return {};
                };
                if (const std::string id = text(in.field(0)); !id.empty())
                {
                    out.props.flags |= a::properties::f_message_id;
                    out.props.message_id = id;
                }
                if (const std::string uid = text(in.field(1)); !uid.empty())
                {
                    out.props.flags |= a::properties::f_user_id;
                    out.props.user_id = uid;
                }
                out.to = text(in.field(2));
                out.subject = text(in.field(3));
                if (const std::string r = text(in.field(4)); !r.empty())
                {
                    out.props.flags |= a::properties::f_reply_to;
                    out.props.reply_to = r;
                }
                if (const std::string cid = text(in.field(5)); !cid.empty())
                {
                    out.props.flags |= a::properties::f_correlation_id;
                    out.props.correlation_id = cid;
                }
                if (const std::string ct = text(in.field(6)); !ct.empty())
                {
                    out.props.flags |= a::properties::f_content_type;
                    out.props.content_type = ct;
                }
                if (const std::string ce = text(in.field(7)); !ce.empty())
                {
                    out.props.flags |= a::properties::f_content_encoding;
                    out.props.content_encoding = ce;
                }
                if (in.field(9).k == val::kind::timestamp)
                {
                    out.props.flags |= a::properties::f_timestamp;
                    out.props.timestamp = static_cast<uint64_t>(in.field(9).i / 1000);
                }
                break;
            }
            case v::code::application_properties:
                if (in.k == val::kind::map)
                    for (size_t i = 0; i + 1 < in.items.size(); i += 2)
                    {
                        const val& key = in.items[i];
                        const val& x = in.items[i + 1];
                        if (key.k != val::kind::string && key.k != val::kind::symbol)
                            continue;
                        a::value hv;
                        if (x.k == val::kind::string || x.k == val::kind::symbol)
                            hv = a::value::str(x.s);
                        else if (x.k == val::kind::boolean)
                            hv = a::value::boolean(x.u != 0);
                        else if (x.numeric())
                            hv = a::value::i64(x.as_i());
                        else if (x.k == val::kind::binary)
                        {
                            hv.type = 'x';
                            hv.s = x.s;
                        }
                        else
                            continue;
                        out.props.headers.push_back({key.s, std::move(hv)});
                    }
                if (!out.props.headers.empty())
                    out.props.flags |= a::properties::f_headers;
                break;
            case v::code::data:
                if (in.k == val::kind::binary)
                    out.body += in.s;
                body_seen = true;
                break;
            case v::code::amqp_value:
                // A string or a binary is the body as it is; any other value the section's bytes.
                if (in.k == val::kind::string || in.k == val::kind::binary || in.k == val::kind::symbol)
                    out.body += in.s;
                else
                    out.body += std::string(msg.substr(start, at - start));
                body_seen = true;
                break;
            case v::code::amqp_sequence:
                out.body += std::string(msg.substr(start, at - start));
                body_seen = true;
                break;
            default:
                break;
        }
    }
    (void)body_seen;
    out.bare = bare_from == std::string_view::npos ? std::string() : std::string(msg.substr(bare_from));
    return true;
}

// What AMQP 0-9-1 or Kafka put on a queue, as AMQP 1.0's sections after the header.
std::string sections_of(const amqp_front::stored& m)
{
    namespace a = socketley::amqp;
    a::properties p;
    if (m.props.size() > 2)
        a::decode_properties(m.props, p);
    std::string o;
    std::vector<val> ma{val::sym("x-exchange"), val::str(m.exchange), val::sym("x-routing-key"), val::str(m.rk)};
    v::encode(o, val::described(v::code::message_annotations, val::map(std::move(ma))));
    std::vector<val> pf(10);
    if (p.has(a::properties::f_message_id))
        pf[0] = val::str(p.message_id);
    if (p.has(a::properties::f_user_id))
        pf[1] = val::bin(p.user_id);
    if (p.has(a::properties::f_reply_to))
        pf[4] = val::str(p.reply_to);
    if (p.has(a::properties::f_correlation_id))
        pf[5] = val::str(p.correlation_id);
    if (p.has(a::properties::f_content_type))
        pf[6] = val::sym(p.content_type);
    if (p.has(a::properties::f_content_encoding))
        pf[7] = val::sym(p.content_encoding);
    if (p.has(a::properties::f_timestamp))
        pf[9] = val::timestamp(static_cast<int64_t>(p.timestamp) * 1000);
    while (!pf.empty() && pf.back().is_null())
        pf.pop_back();
    if (!pf.empty())
        v::encode(o, val::described(v::code::properties, val::list(std::move(pf))));
    std::vector<val> ap;
    for (const auto& f : p.headers)
    {
        if (f.v.type == 'S' || f.v.type == 'x')
            ap.push_back(val::str(f.name)), ap.push_back(f.v.type == 'S' ? val::str(f.v.s) : val::bin(f.v.s));
        else if (f.v.type == 't')
            ap.push_back(val::str(f.name)), ap.push_back(val::boolean(f.v.i != 0));
        else if (f.v.numeric())
            ap.push_back(val::str(f.name)), ap.push_back(val::long_v(f.v.i));
    }
    if (!ap.empty())
        v::encode(o, val::described(v::code::application_properties, val::map(std::move(ap))));
    v::encode(o, val::described(v::code::data, val::bin(m.body)));
    return o;
}
}   // namespace

amqp10_session::amqp10_session(amqp_front& front, const std::shared_ptr<aconn>& c, bool sasl)
    : m_front(front), m_conn(c), m_phase(sasl ? phase::sasl : phase::amqp_header), m_sasl(sasl)
{
}

amqp10_session::~amqp10_session()
{
    *m_alive = false;
}

void amqp10_session::start()
{
    auto c = m_conn.lock();
    if (!c)
        return;
    m_last_in_ms = m_last_out_ms = socketley::wall::now_ms_coarse();
    if (m_sasl)
    {
        c->queue_out(std::string(v::header_sasl));
        std::vector<val> mechs{val::sym("PLAIN")};
        const bool auth = !m_front.m_run.m_owner.get_users().empty() || !m_front.m_run.m_keys.empty();
        if (!auth && m_front.m_run.m_owner.get_anonymous())
            mechs.push_back(val::sym("ANONYMOUS"));
        val arr;
        arr.k = val::kind::array;
        arr.items = std::move(mechs);
        std::string f;
        v::put_frame(f, v::frame_sasl, 0, v::encode(val::described(v::code::sasl_mechanisms, val::list({arr}))));
        c->queue_out(std::move(f));
        m_phase = phase::sasl;
    }
    else
    {
        // Without SASL only an open stream takes the client, as nobody.
        const bool auth = !m_front.m_run.m_owner.get_users().empty() || !m_front.m_run.m_keys.empty();
        if (auth || !m_front.m_run.m_owner.get_anonymous())
        {
            c->queue_out(std::string(v::header_sasl));
            c->keep_alive = false;
            m_phase = phase::closed;
            return;
        }
        c->principal = "User:ANONYMOUS";
        c->user = "guest";
        c->queue_out(std::string(v::header_amqp));
        m_phase = phase::open;
    }
    m_front.m_touched.insert(c);
}

void amqp10_session::serve()
{
    auto c = m_conn.lock();
    if (!c)
        return;
    m_last_in_ms = socketley::wall::now_ms_coarse();
    while (socketley::http::conn_server::takes_more(*c) && m_phase != phase::closed)
    {
        std::string_view in(c->in);
        if (m_phase == phase::amqp_header)
        {
            // After SASL the client says AMQP 1.0's own header again.
            if (in.size() < 8)
                break;
            const std::string h(in.substr(0, 8));
            c->in.consume(8);
            if (h != v::header_amqp)
            {
                c->keep_alive = false;
                break;
            }
            c->queue_out(std::string(v::header_amqp));
            m_phase = phase::open;
            continue;
        }
        v::frame f;
        size_t used = 0;
        const int got = v::read_frame(in, our_max_frame, f, used);
        if (got == 0)
            break;
        if (got < 0)
        {
            close("amqp:connection:framing-error", "a frame larger than max-frame-size or not one");
            c->in.clear();
            break;
        }
        // The frame's body is copied out: what it is answered with may reach the buffer it lies in.
        const std::string body(f.body);
        const uint8_t type = f.type;
        const uint16_t channel = f.channel;
        c->in.consume(used);
        frame(type, channel, body);
    }
    m_front.m_touched.insert(c);
}

void amqp10_session::frame(uint8_t type, uint16_t channel, std::string_view body)
{
    if (body.empty())
        return;   // an empty frame keeps the connection alive
    size_t at = 0;
    val p;
    if (!v::decode(body, at, p) || p.k != val::kind::described)
        return close("amqp:decode-error", "a frame's performative does not read");
    if (type == v::frame_sasl)
    {
        if (m_phase != phase::sasl)
            return close("amqp:connection:framing-error", "a SASL frame after SASL");
        return sasl(p);
    }
    if (m_phase != phase::open)
        return close("amqp:connection:framing-error", "an AMQP frame before SASL is done");
    performative(channel, p, body.substr(at));
}

void amqp10_session::sasl(const val& p)
{
    auto c = m_conn.lock();
    if (!c || p.descriptor() != v::code::sasl_init)
        return close("amqp:not-allowed", "sasl-init was expected");
    const std::string mech = p.field(0).s;
    const std::string resp = p.field(1).s;
    const auto outcome = [this](bool ok) {
        auto cc = m_conn.lock();
        if (!cc)
            return;
        std::string f;
        v::put_frame(f, v::frame_sasl, 0,
                     v::encode(val::described(v::code::sasl_outcome, val::list({val::ubyte(ok ? 0 : 1)}))));
        cc->queue_out(std::move(f));
        m_front.m_touched.insert(cc);
        if (ok)
            m_phase = phase::amqp_header;
        else
        {
            m_phase = phase::closed;
            cc->keep_alive = false;
        }
    };
    const bool auth = !m_front.m_run.m_owner.get_users().empty() || !m_front.m_run.m_keys.empty();
    if (mech == "ANONYMOUS")
    {
        if (auth || !m_front.m_run.m_owner.get_anonymous())
            return outcome(false);
        c->principal = "User:ANONYMOUS";
        c->user = "guest";
        return outcome(true);
    }
    if (mech != "PLAIN")
        return outcome(false);
    const size_t a1 = resp.find('\0'), a2 = a1 == std::string::npos ? a1 : resp.find('\0', a1 + 1);
    if (a1 == std::string::npos || a2 == std::string::npos)
        return outcome(false);
    const std::string authz = resp.substr(0, a1), user = resp.substr(a1 + 1, a2 - a1 - 1), pass = resp.substr(a2 + 1);
    if (!authz.empty() && authz != user)
        return outcome(false);
    if (!auth)
    {
        // An open stream takes any PLAIN as nobody, as RabbitMQ's guest.
        if (!m_front.m_run.m_owner.get_anonymous())
            return outcome(false);
        c->principal = "User:ANONYMOUS";
        c->user = user;
        return outcome(true);
    }
    m_front.authenticate(c, user, pass, [this, alive = m_alive, outcome](bool ok) {
        if (*alive)
            outcome(ok);
    });
}

void amqp10_session::send(uint16_t channel, const val& performative, std::string_view payload)
{
    auto c = m_conn.lock();
    if (!c)
        return;
    std::string body = v::encode(performative);
    body.append(payload);
    std::string f;
    v::put_frame(f, v::frame_amqp, channel, body);
    c->queue_out(std::move(f));
    m_last_out_ms = socketley::wall::now_ms_coarse();
    m_front.m_touched.insert(c);
}

void amqp10_session::close(const std::string& condition, const std::string& why)
{
    auto c = m_conn.lock();
    if (!c || m_phase == phase::closed)
        return;
    if (m_phase == phase::open)
        send(0, val::described(v::code::close, val::list({error(condition, why)})));
    m_phase = phase::closed;
    c->keep_alive = false;
    closed();
}

void amqp10_session::closed()
{
    for (auto& [ch, s] : m_sessions)
        for (auto& [h, l] : s.links)
        {
            m_front.unwatch(&l);
            if (l.we_send && !l.queue.empty())
                m_front.release_member(l.queue, l.member);
        }
    m_sessions.clear();
}

void amqp10_session::tick(int64_t now_ms)
{
    auto c = m_conn.lock();
    if (!c || m_phase != phase::open)
        return;
    // An empty frame within half the peer's idle-time-out; a peer silent past twice ours is let go.
    if (m_peer_idle_ms > 0 && now_ms - m_last_out_ms >= m_peer_idle_ms / 2)
    {
        std::string f;
        v::put_frame(f, v::frame_amqp, 0, {});
        c->queue_out(std::move(f));
        m_last_out_ms = now_ms;
        m_front.m_touched.insert(c);
    }
    if (now_ms - m_last_in_ms > 2 * our_idle_ms)
        close("amqp:resource-limit-exceeded", "local-idle-timeout expired");
}

void amqp10_session::performative(uint16_t channel, const val& p, std::string_view payload)
{
    auto c = m_conn.lock();
    if (!c)
        return;
    switch (p.descriptor())
    {
        case v::code::open:
        {
            // hostname "vhost:<name>" names the vhost, as RabbitMQ 4 reads it.
            const std::string host = p.field(1).s;
            if (host.starts_with("vhost:"))
                m_vhost = host.substr(6);
            c->vhost = m_vhost;
            if (p.field(2).numeric())
                m_max_frame = static_cast<uint32_t>(std::clamp<uint64_t>(p.field(2).as_u(), 512, our_max_frame));
            if (p.field(4).numeric())
                m_peer_idle_ms = static_cast<int64_t>(p.field(4).as_u());
            c->ph = aconn::phase::open;
            c->heartbeat = 0;
            std::vector<val> props{val::sym("product"), val::str("socketley"), val::sym("version"), val::str("4.0.0")};
            send(0, val::described(v::code::open,
                                   val::list({val::str("socketley-" + std::string(m_front.m_run.m_owner.get_name())),
                                              val::null_v(), val::uint_v(m_max_frame), val::ushort(255),
                                              val::uint_v(static_cast<uint32_t>(our_idle_ms)), val::null_v(),
                                              val::null_v(), val::null_v(), val::null_v(), val::map(std::move(props))})));
            return;
        }
        case v::code::begin:
        {
            if (m_sessions.contains(channel) || m_sessions.size() >= 255)
                return close("amqp:connection:framing-error", "a second begin on a channel");
            session& s = m_sessions[channel];
            s.channel = channel;
            s.next_in = static_cast<uint32_t>(p.field(1).as_u());
            send(channel, val::described(v::code::begin,
                                         val::list({val::ushort(channel), val::uint_v(0), val::uint_v(window),
                                                    val::uint_v(window), val::uint_v(255)})));
            return;
        }
        case v::code::end:
        {
            if (auto it = m_sessions.find(channel); it != m_sessions.end())
            {
                std::vector<uint32_t> handles;
                for (const auto& [h, l] : it->second.links)
                    handles.push_back(h);
                for (const uint32_t h : handles)
                    detach(it->second, h, false);
                m_sessions.erase(it);
            }
            send(channel, val::described(v::code::end, val::list({})));
            return;
        }
        case v::code::close:
            send(0, val::described(v::code::close, val::list({})));
            m_phase = phase::closed;
            c->keep_alive = false;
            closed();
            return;
        default:
            break;
    }
    auto it = m_sessions.find(channel);
    if (it == m_sessions.end())
        return close("amqp:connection:framing-error", "a frame on a channel without a session");
    session& s = it->second;
    switch (p.descriptor())
    {
        case v::code::attach:
            return attach(s, p);
        case v::code::flow:
            return flow(s, p);
        case v::code::transfer:
            return transfer(s, p, payload);
        case v::code::disposition:
            return disposition(s, p);
        case v::code::detach:
            return detach(s, static_cast<uint32_t>(p.field(0).as_u()), true);
        default:
            return close("amqp:not-implemented", "an unknown performative");
    }
}

bool amqp10_session::queue_named(const std::string& name, bool make, std::string& key, std::string& condition,
                                 std::string& why)
{
    key = m_front.queue_key(m_vhost, name);
    if (m_front.queue_exists(key))
        return true;
    if (!make)
    {
        condition = "amqp:not-found";
        why = "no queue '" + name + "' in vhost '" + m_vhost + "'";
        return false;
    }
    auto c = m_conn.lock();
    if (!c || !m_front.ensure_queue(c, name, false, why))
    {
        condition = "amqp:unauthorized-access";
        return false;
    }
    return true;
}

bool amqp10_session::resolve_source(const val& source, std::string& queue, std::string& condition, std::string& why)
{
    const val& addr = source.field(0);
    // A dynamic source: a queue of this connection's own, named by the broker (a request's reply queue).
    if (source.field(4).truthy())
    {
        auto c = m_conn.lock();
        const std::string name = "amq.gen-" + socketley::random_b64url(16);
        if (!c || !m_front.ensure_queue(c, name, true, why))
        {
            condition = "amqp:unauthorized-access";
            return false;
        }
        queue = m_front.queue_key(m_vhost, name);
        return true;
    }
    if (addr.k != val::kind::string && addr.k != val::kind::symbol)
    {
        condition = "amqp:invalid-field";
        why = "a source names an address";
        return false;
    }
    const std::string_view a(addr.s);
    if (a.starts_with("/queues/"))
        return queue_named(pct_decode(a.substr(8)), false, queue, condition, why);
    if (a.starts_with("/queue/"))
        return queue_named(std::string(a.substr(7)), true, queue, condition, why);
    if (a.starts_with("/amq/queue/"))
        return queue_named(std::string(a.substr(11)), false, queue, condition, why);
    if (a.starts_with("/"))
    {
        condition = "amqp:invalid-field";
        why = "a source is a queue: /queues/<name>";
        return false;
    }
    return queue_named(std::string(a), true, queue, condition, why);
}

bool amqp10_session::resolve_target(std::string_view a, link& l, std::string& condition, std::string& why)
{
    l.exchange.clear();
    l.rk.clear();
    l.by_subject = false;
    const auto split = [&](std::string_view rest, bool decode) {
        const size_t slash = rest.find('/');
        l.exchange = decode ? pct_decode(rest.substr(0, slash)) : std::string(rest.substr(0, slash));
        if (slash == std::string_view::npos)
            l.by_subject = true;
        else
            l.rk = decode ? pct_decode(rest.substr(slash + 1)) : std::string(rest.substr(slash + 1));
    };
    std::string key;
    if (a.starts_with("/queues/"))
    {
        l.rk = pct_decode(a.substr(8));
        return queue_named(l.rk, false, key, condition, why);
    }
    if (a.starts_with("/exchanges/"))
        split(a.substr(11), true);
    else if (a.starts_with("/exchange/"))
        split(a.substr(10), false);
    else if (a.starts_with("/topic/"))
    {
        l.exchange = "amq.topic";
        l.rk = std::string(a.substr(7));
    }
    else if (a.starts_with("/queue/"))
    {
        l.rk = std::string(a.substr(7));
        return queue_named(l.rk, true, key, condition, why);
    }
    else if (a.starts_with("/amq/queue/"))
    {
        l.rk = std::string(a.substr(11));
        return queue_named(l.rk, false, key, condition, why);
    }
    else if (a.starts_with("/"))
    {
        condition = "amqp:invalid-field";
        why = "a target is /queues/<name> or /exchanges/<name>[/<key>]";
        return false;
    }
    else
    {
        l.rk = std::string(a);
        return queue_named(l.rk, true, key, condition, why);
    }
    if (!l.exchange.empty() && !m_front.exchange_exists(m_vhost, l.exchange))
    {
        condition = "amqp:not-found";
        why = "no exchange '" + l.exchange + "' in vhost '" + m_vhost + "'";
        return false;
    }
    return true;
}

void amqp10_session::attach(session& s, const val& p)
{
    const std::string name = p.field(0).s;
    const uint32_t handle = static_cast<uint32_t>(p.field(1).as_u());
    const bool client_receives = p.field(2).truthy();
    if (s.links.contains(handle))
        return close("amqp:session:handle-in-use", "a second attach on a handle");
    // handle-max as begin said it.
    if (handle > 255 || s.links.size() >= 256)
        return close("amqp:connection:framing-error", "a handle above handle-max");
    link& l = s.links[handle];
    l.handle = handle;
    l.name = name;
    l.we_send = client_receives;
    l.snd_settle = static_cast<uint8_t>(p.field(3).as_u());
    const val& source = p.field(5);
    const val& target = p.field(6);
    std::string condition, why;
    auto c = m_conn.lock();
    if (client_receives)
    {
        // We send: the source is a queue.
        if (!resolve_source(source, l.queue, condition, why))
        {
            send(s.channel, val::described(v::code::attach,
                                           val::list({val::str(name), val::uint_v(handle), val::boolean(false),
                                                      val::ubyte(l.snd_settle), val::ubyte(0), val::null_v(),
                                                      target.is_null() ? val::null_v() : target})));
            return detach(s, handle, true, condition, why);
        }
        const std::string queue_name = l.queue.substr(l.queue.find('\0') + 1);
        if (c && !m_front.may(c->principal, c->admin, c->peer, acl_op::read, amqp_front::topic_of(m_vhost, queue_name)))
        {
            send(s.channel, val::described(v::code::attach,
                                           val::list({val::str(name), val::uint_v(handle), val::boolean(false),
                                                      val::ubyte(l.snd_settle), val::ubyte(0), val::null_v(), target})));
            return detach(s, handle, true, "amqp:unauthorized-access", "access to queue '" + queue_name + "' refused");
        }
        l.member = "amqp10-" + std::to_string(c ? c->serial : 0) + "-" + std::to_string(s.channel) + "-" +
                   std::to_string(handle);
        val src = source;
        if (source.field(4).truthy())
        {
            // The dynamic queue's address told back.
            val inner = source.inner();
            if (inner.k != val::kind::list)
                inner = val::list({});
            if (inner.items.empty())
                inner.items.resize(1);
            inner.items[0] = val::str("/queues/" + queue_name);
            src = val::described(v::code::source, inner);
        }
        send(s.channel, val::described(v::code::attach,
                                       val::list({val::str(name), val::uint_v(handle), val::boolean(false),
                                                  val::ubyte(l.snd_settle), val::ubyte(0), src, target,
                                                  val::null_v(), val::null_v(), val::uint_v(0)})));
        m_front.watch(l.queue, &l, [this, alive = m_alive, ch = s.channel, handle] {
            if (!*alive)
                return;
            auto si = m_sessions.find(ch);
            if (si == m_sessions.end())
                return;
            auto li = si->second.links.find(handle);
            if (li != si->second.links.end())
                pump(si->second, li->second);
        });
        return;
    }
    // We receive: the target is where its messages go; a null address takes each message's `to`.
    const val& taddr = target.field(0);
    if (target.is_null() || taddr.is_null())
        l.anonymous = true;
    else if (!resolve_target(taddr.s, l, condition, why))
    {
        send(s.channel, val::described(v::code::attach,
                                       val::list({val::str(name), val::uint_v(handle), val::boolean(true),
                                                  val::ubyte(l.snd_settle), val::ubyte(0), source, val::null_v()})));
        return detach(s, handle, true, condition, why);
    }
    l.delivery_count = static_cast<uint32_t>(p.field(9).as_u());
    send(s.channel, val::described(v::code::attach,
                                   val::list({val::str(name), val::uint_v(handle), val::boolean(true),
                                              val::ubyte(l.snd_settle), val::ubyte(0), source, target})));
    l.granted = sender_credit;
    send(s.channel, val::described(v::code::flow,
                                   val::list({val::uint_v(s.next_in), val::uint_v(window), val::uint_v(s.next_out),
                                              val::uint_v(window), val::uint_v(handle), val::uint_v(l.delivery_count),
                                              val::uint_v(l.granted)})));
}

void amqp10_session::detach(session& s, uint32_t handle, bool tell, const std::string& condition, const std::string& why)
{
    auto it = s.links.find(handle);
    if (it != s.links.end())
    {
        m_front.unwatch(&it->second);
        if (it->second.we_send && !it->second.queue.empty())
        {
            // Its deliveries not settled go back to the queue.
            std::erase_if(s.out, [&](const auto& kv) { return kv.second.handle == handle; });
            m_front.release_member(it->second.queue, it->second.member);
        }
        s.links.erase(it);
    }
    if (tell)
    {
        std::vector<val> f{val::uint_v(handle), val::boolean(true)};
        if (!condition.empty())
            f.push_back(error(condition, why));
        send(s.channel, val::described(v::code::detach, val::list(std::move(f))));
    }
}

void amqp10_session::flow(session& s, const val& p)
{
    if (p.field(4).is_null())
        return;   // a session's window alone
    const uint32_t handle = static_cast<uint32_t>(p.field(4).as_u());
    auto it = s.links.find(handle);
    if (it == s.links.end())
        return;
    link& l = it->second;
    if (!l.we_send)
        return;
    // The credit as the receiver counts it: what it offers past the deliveries it has seen.
    const uint32_t their_count = p.field(5).is_null() ? 0 : static_cast<uint32_t>(p.field(5).as_u());
    const uint32_t credit = static_cast<uint32_t>(p.field(6).as_u());
    // Sequence numbers, which wrap after 2^32 deliveries: compared as such, or a link stalls for good once its count
    // wraps (about 71 minutes at a million deliveries a second).
    l.credit = socketley::amqp::link_credit(their_count, credit, l.delivery_count);
    l.drain = p.field(8).truthy();
    pump(s, l);
}

void amqp10_session::pump(session& s, link& l)
{
    auto c = m_conn.lock();
    if (!c || m_phase != phase::open || !l.we_send)
        return;
    while (l.credit > 0 && c->unsent() <= socketley::http::conn_server::out_max)
    {
        const auto got = m_front.take(l.queue, l.member, std::min<uint32_t>(l.credit, 64));
        if (got.empty())
            break;
        for (const auto& t : got)
        {
            std::string payload;
            // The header: durable, and how often it was delivered before.
            v::encode(payload, val::described(v::code::header,
                                              val::list({val::boolean(true), val::null_v(), val::null_v(),
                                                         val::null_v(), val::uint_v(static_cast<uint32_t>(
                                                                            std::max<int16_t>(0, t.deliveries - 1)))})));
            payload += t.msg->v10.empty() ? sections_of(*t.msg) : t.msg->v10;
            const uint32_t id = s.delivery_id++;
            std::string tag(4, '\0');
            for (int k = 0; k < 4; ++k)
                tag[static_cast<size_t>(k)] = static_cast<char>((id >> (8 * (3 - k))) & 0xff);
            const bool settled = l.snd_settle == 1;
            // Split to the peer's frame size, every frame but the last saying more.
            const size_t room = m_max_frame > 256 ? m_max_frame - 256 : 256;
            for (size_t at = 0; at < payload.size() || at == 0;)
            {
                const size_t n = std::min(room, payload.size() - at);
                const bool more = at + n < payload.size();
                std::vector<val> f{val::uint_v(l.handle)};
                if (at == 0)
                {
                    f.push_back(val::uint_v(id));
                    f.push_back(val::bin(tag));
                    f.push_back(val::uint_v(0));
                    f.push_back(val::boolean(settled));
                }
                else
                    f.resize(5);
                f.push_back(val::boolean(more));
                send(s.channel, val::described(v::code::transfer, val::list(std::move(f))),
                     std::string_view(payload).substr(at, n));
                ++s.next_out;
                at += n;
                if (!more)
                    break;
            }
            --l.credit;
            ++l.delivery_count;
            if (settled)
                m_front.settle(l.queue, l.member, t.offset, 1);
            else
                s.out[id] = {l.handle, l.queue, t.offset, l.member};
        }
    }
    // Drain: no more to send, so the credit is used up and the receiver told.
    if (l.drain && l.credit > 0)
    {
        l.delivery_count += l.credit;
        l.credit = 0;
        l.drain = false;
        send(s.channel, val::described(v::code::flow,
                                       val::list({val::uint_v(s.next_in), val::uint_v(window), val::uint_v(s.next_out),
                                                  val::uint_v(window), val::uint_v(l.handle),
                                                  val::uint_v(l.delivery_count), val::uint_v(0), val::uint_v(0),
                                                  val::boolean(true)})));
    }
}

void amqp10_session::disposition(session& s, const val& p)
{
    if (!p.field(0).truthy())
        return;   // a sender's disposition: ours were settled when we sent them
    const uint32_t first = static_cast<uint32_t>(p.field(1).as_u());
    const uint32_t last = p.field(2).is_null() ? first : static_cast<uint32_t>(p.field(2).as_u());
    const bool settled = p.field(3).truthy();
    const val& state = p.field(4);
    int8_t how = 1;
    switch (state.descriptor())
    {
        case v::code::accepted: how = 1; break;
        case v::code::released: how = 2; break;
        case v::code::rejected: how = 3; break;
        case v::code::modified: how = state.field(1).truthy() ? 3 : 2; break;
        default: return;   // received: a state on the way, nothing settled
    }
    if (last < first || last - first > 100000)
        return;
    for (uint32_t id = first;; ++id)
    {
        if (auto it = s.out.find(id); it != s.out.end())
        {
            m_front.settle(it->second.queue, it->second.member, it->second.offset, how);
            s.out.erase(it);
        }
        if (id == last)
            break;
    }
    if (!settled)
        send(s.channel, val::described(v::code::disposition,
                                       val::list({val::boolean(false), val::uint_v(first), val::uint_v(last),
                                                  val::boolean(true), state})));
}

void amqp10_session::transfer(session& s, const val& p, std::string_view payload)
{
    ++s.next_in;
    const uint32_t handle = static_cast<uint32_t>(p.field(0).as_u());
    auto it = s.links.find(handle);
    if (it == s.links.end() || it->second.we_send)
        return close("amqp:session:unattached-handle", "a transfer on a link not attached for it");
    link& l = it->second;
    if (!l.gathering)
    {
        l.gathering = true;
        l.gather_id = static_cast<uint32_t>(p.field(1).as_u());
        l.gather_settled = p.field(4).truthy();
        l.gathered.clear();
    }
    if (l.gathered.size() + payload.size() > (16u << 20))
        return close("amqp:link:message-size-exceeded", "a message larger than 16 MiB");
    l.gathered.append(payload);
    if (p.field(9).truthy())
    {
        // Aborted: what came is let go.
        l.gathering = false;
        l.gathered.clear();
        return;
    }
    if (p.field(5).truthy())
        return;   // more frames of the same delivery
    l.gathering = false;
    ++l.delivery_count;
    if (l.granted)
        --l.granted;
    received(s, l, l.gather_id, l.gather_settled, std::move(l.gathered));
    l.gathered.clear();
    // Credit given again once half was used.
    if (l.granted < sender_credit / 2)
    {
        l.granted = sender_credit;
        send(s.channel, val::described(v::code::flow,
                                       val::list({val::uint_v(s.next_in), val::uint_v(window), val::uint_v(s.next_out),
                                                  val::uint_v(window), val::uint_v(l.handle),
                                                  val::uint_v(l.delivery_count), val::uint_v(l.granted)})));
    }
}

void amqp10_session::received(session& s, link& l, uint32_t delivery_id, bool settled, std::string message)
{
    auto c = m_conn.lock();
    if (!c)
        return;
    const uint16_t ch = s.channel;
    const auto outcome = [this, alive = m_alive, ch, delivery_id, settled](uint64_t state) {
        if (!*alive || settled)
            return;
        send(ch, val::described(v::code::disposition,
                                val::list({val::boolean(true), val::uint_v(delivery_id), val::uint_v(delivery_id),
                                           val::boolean(true), val::described(state, val::list({}))})));
    };
    converted m;
    if (!convert(message, m))
        return outcome(v::code::rejected);
    std::string exchange = l.exchange, rk = l.rk;
    if (l.anonymous)
    {
        // An anonymous terminus: each message says where it goes.
        link to;
        std::string condition, why;
        if (m.to.empty() || !resolve_target(m.to, to, condition, why))
            return outcome(v::code::released);
        exchange = to.exchange;
        rk = to.by_subject ? m.subject : to.rk;
    }
    else if (l.by_subject)
        rk = m.subject;
    // The user id a message names is the one it signed in as, as AMQP 0-9-1's is.
    if (m.props.has(socketley::amqp::properties::f_user_id) && m.props.user_id != c->user)
        return outcome(v::code::rejected);
    const auto routed = m_front.route(m_vhost, exchange, rk, m.props);
    std::vector<std::string> into;
    for (const auto& key : routed.queues)
    {
        const std::string qname = key.substr(key.find('\0') + 1);
        if (!m_front.may(c->principal, c->admin, c->peer, acl_op::write, amqp_front::topic_of(m_vhost, qname)))
            return outcome(v::code::rejected);
        into.push_back(key);
    }
    if (into.empty())
        return outcome(v::code::released);
    ++m_front.published;
    m_front.enqueue(into, exchange, rk, socketley::amqp::encode_properties(m.props), std::move(m.body),
                    [outcome](bool ok) { outcome(ok ? v::code::accepted : v::code::released); }, std::move(m.bare));
}

}   // namespace socketley::stream
