#include "doq.h"

#if SOCKETLEY_HTTP3

#include <deque>
#include <map>
#include <unordered_map>

#include "../crypto/tls_context.h"
#include "../net/quic_conn.h"
#include "../util/logging.h"

namespace socketley::dns
{

namespace
{

// RFC 9250 4.3: the application codes a DoQ connection or stream is ended with.
constexpr uint64_t doq_no_error = 0, doq_protocol_error = 2, doq_request_cancelled = 3;
// A DNS message is at most 65535 bytes after its two-byte length.
constexpr size_t max_query = 2 + 65535;

struct dstream
{
    std::string in;
    // The answer with its length, kept until the peer has it, since QUIC sends a lost packet's bytes again.
    std::string out;
    uint64_t given{0};
    bool asked{false}, answered{false}, fin_sent{false}, blocked{false}, cancelled{false};
};

struct dconn final : quic::app_conn
{
    quic::conn* qc{nullptr};
    std::unordered_map<int64_t, dstream> streams;
    std::string device;
    // Cleared when the connection goes, so an answer that comes later finds nothing to write to.
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);
    ~dconn() override { *alive = false; }
};

dconn* doq_of(quic::conn& c) { return static_cast<dconn*>(c.app.get()); }

}   // namespace

struct doq_server::impl final : quic::app
{
    ask_fn ask;
    quic::endpoint_ptr ep;
    counters c;

    std::string_view alpn() const override { return "doq"; }

    bool ready(quic::conn& qc) override
    {
        if (qc.app)
            return true;
        auto d = std::make_unique<dconn>();
        d->qc = &qc;
        if (const char* sni = qc.ssl ? tls_context::server_name(qc.ssl) : nullptr)
        {
            const std::string_view name(sni);
            if (const size_t dot = name.find('.'); dot != std::string_view::npos && dot > 0)
                d->device = std::string(name.substr(0, dot));
        }
        qc.app = std::move(d);
        ++c.conns;
        return true;
    }

    // The connection closed with DOQ_PROTOCOL_ERROR (RFC 9250 4.3), which the endpoint writes once ngtcp2's read is
    // over; nothing more of it is read meanwhile.
    int64_t protocol_error(quic::conn& qc)
    {
        ++c.protocol_errors;
        quic::close(qc, doq_protocol_error);
        return 0;
    }

    int64_t data(quic::conn& qc, int64_t sid, const uint8_t* d, size_t n, bool fin) override
    {
        dconn* dc = doq_of(qc);
        if (!dc || qc.closing)
            return 0;
        // Queries come on streams the client opens both ways (RFC 9250 4.2); any other is a protocol error.
        if ((sid & 0x3) != 0)
            {
                return protocol_error(qc);
            }
        dstream& st = dc->streams[sid];
        if (st.asked)
        {
            if (n)
                {
                return protocol_error(qc);
            }
            return 0;
        }
        st.in.append(reinterpret_cast<const char*>(d), n);
        if (st.in.size() > max_query)
            {
                return protocol_error(qc);
            }
        if (st.in.size() >= 2)
        {
            const size_t len = (static_cast<uint8_t>(st.in[0]) << 8) | static_cast<uint8_t>(st.in[1]);
            if (st.in.size() > 2 + len)
                {
                return protocol_error(qc);
            }
            if (st.in.size() == 2 + len)
            {
                // The ID of a DoQ message is 0 (RFC 9250 4.2.1).
                if (len < 12 || st.in[2] != 0 || st.in[3] != 0)
                    {
                return protocol_error(qc);
            }
                st.asked = true;
                ++c.queries;
                const std::string q = st.in.substr(2);
                st.in.clear();
                question qn{reinterpret_cast<const uint8_t*>(q.data()), q.size(), &qc.remote, dc->device};
                std::weak_ptr<bool> alive = dc->alive;
                quic::conn* qp = &qc;
                ask(qn, [this, alive, qp, sid](const uint8_t* m, size_t mlen) {
                    if (alive.expired() || !*alive.lock())
                        return;
                    dconn* dd = doq_of(*qp);
                    if (!dd || qp->dead)
                        return;
                    const auto it = dd->streams.find(sid);
                    if (it == dd->streams.end() || it->second.cancelled)
                        return;
                    dstream& s = it->second;
                    if (mlen == 0)
                    {
                        ++c.cancelled;
                        s.cancelled = true;
                        ngtcp2_conn_shutdown_stream(qp->q, 0, sid, doq_request_cancelled);
                        quic::touch(*qp);
                        return;
                    }
                    s.out.reserve(2 + mlen);
                    s.out += static_cast<char>(mlen >> 8);
                    s.out += static_cast<char>(mlen);
                    s.out.append(reinterpret_cast<const char*>(m), mlen);
                    // The answer carries the query's ID, which is 0.
                    s.out[2] = s.out[3] = 0;
                    s.answered = true;
                    quic::touch(*qp);
                });
                return static_cast<int64_t>(n);
            }
        }
        if (fin)
            {
                return protocol_error(qc);
            }
        return static_cast<int64_t>(n);
    }

    int acked(quic::conn&, int64_t, uint64_t) override { return 0; }

    int closed(quic::conn& qc, int64_t sid, bool, uint64_t, bool, uint64_t) override
    {
        if (dconn* dc = doq_of(qc))
            dc->streams.erase(sid);
        // A query done is one more stream the client may open.
        if ((sid & 0x3) == 0)
            ngtcp2_conn_extend_max_streams_bidi(qc.q, 1);
        return 0;
    }

    int stopped(quic::conn& qc, int64_t sid) override
    {
        if (dconn* dc = doq_of(qc))
            if (const auto it = dc->streams.find(sid); it != dc->streams.end())
                it->second.cancelled = true;
        return 0;
    }

    int unblocked(quic::conn& qc, int64_t sid) override
    {
        if (dconn* dc = doq_of(qc))
            if (const auto it = dc->streams.find(sid); it != dc->streams.end())
                it->second.blocked = false;
        return 0;
    }

    int64_t next(quic::conn& qc, int64_t& sid, bool& fin, quic::vec* v, size_t n) override
    {
        dconn* dc = doq_of(qc);
        if (!dc || n == 0)
            return 0;
        for (auto& [id, st] : dc->streams)
        {
            if (!st.answered || st.fin_sent || st.blocked || st.cancelled)
                continue;
            sid = id;
            fin = true;
            if (st.given >= st.out.size())
                return 0;
            v[0].base = reinterpret_cast<uint8_t*>(st.out.data()) + st.given;
            v[0].len = st.out.size() - st.given;
            return 1;
        }
        return 0;
    }

    void blocked(quic::conn& qc, int64_t sid) override
    {
        if (dconn* dc = doq_of(qc))
            if (const auto it = dc->streams.find(sid); it != dc->streams.end())
                it->second.blocked = true;
    }

    void shut_write(quic::conn& qc, int64_t sid) override
    {
        if (dconn* dc = doq_of(qc))
            if (const auto it = dc->streams.find(sid); it != dc->streams.end())
                it->second.fin_sent = true;
    }

    int wrote(quic::conn& qc, int64_t sid, uint64_t n) override
    {
        if (dconn* dc = doq_of(qc))
            if (const auto it = dc->streams.find(sid); it != dc->streams.end())
            {
                it->second.given += n;
                if (it->second.given >= it->second.out.size())
                    it->second.fin_sent = true;
            }
        return 0;
    }

    bool open_streams(const quic::conn& qc) const override
    {
        const auto* dc = static_cast<const dconn*>(qc.app.get());
        return dc && !dc->streams.empty();
    }

    void gone(quic::conn& qc) override
    {
        if (dconn* dc = doq_of(qc))
        {
            *dc->alive = false;
            dc->streams.clear();
        }
    }

    uint64_t no_error() const override { return doq_no_error; }
};

doq_server::doq_server(ask_fn ask) : m(std::make_unique<impl>())
{
    m->ask = std::move(ask);
}

doq_server::~doq_server()
{
    // The endpoint first: its stop tells every connection, and so this application, that it goes.
    if (m)
        m->ep.reset();
}

bool doq_server::open(const quic::options& o, event_loop& loop, std::string& why)
{
    m->ep = quic::open(o, *m, loop, why);
    return m->ep != nullptr;
}

bool doq_server::owns(const io_request* req) const { return m->ep && quic::owns(*m->ep, req); }
void doq_server::completion(io_request* req, int res)
{
    if (m->ep)
        quic::completion(*m->ep, req, res);
}
void doq_server::flush()
{
    if (m->ep)
        quic::flush(*m->ep);
}
void doq_server::stop()
{
    if (m->ep)
        quic::stop(*m->ep);
}
const doq_server::counters& doq_server::counted() const { return m->c; }
size_t doq_server::open_conns() const { return m->ep ? quic::open_conns(*m->ep) : 0; }
quic::counters doq_server::quic_counted() const { return m->ep ? quic::counted(*m->ep) : quic::counters{}; }


// ─── The client ─────────────────────────────────────────────────────────────

namespace
{

// A question on its way: the bytes it goes as, what QUIC has taken of them, and what has come back.
struct cquery
{
    uint64_t ticket{0};
    uint16_t id{0};
    std::string out;
    uint64_t given{0};
    bool fin_sent{false};
    std::string in;
};

// The connections a client keeps to servers at once, as dns_upstream's TCP and TLS ones are bounded.
constexpr size_t max_links = 256;

struct cconn final : quic::app_conn
{
    std::string key;
    bool ready{false};
    std::map<int64_t, cquery> streams;
    // Asked before the handshake was done, or past the streams the server allows.
    std::deque<cquery> waiting;
    int64_t last_ms{0};
};

cconn* cl_of(quic::conn& c) { return static_cast<cconn*>(c.app.get()); }

}   // namespace

struct doq_client::impl final : quic::app
{
    event_loop* loop{nullptr};
    io_handler* owner{nullptr};
    answer_fn answer;
    std::string ca;
    quic::endpoint_ptr ep;
    bool tried{false};
    std::unordered_map<std::string, std::shared_ptr<quic::conn>> links;
    std::unordered_map<uint64_t, std::string> by_ticket;
    // Answers and failures found while QUIC reads, handed on at the turn's flush.
    std::deque<std::pair<uint64_t, std::string>> ready_answers;
    counters c;

    std::string_view alpn() const override { return "doq"; }

    void done(uint64_t ticket, std::string msg)
    {
        if (by_ticket.erase(ticket))
        {
            if (msg.empty())
                ++c.failed;
            ready_answers.emplace_back(ticket, std::move(msg));
        }
    }

    // As many waiting questions as the server lets streams be opened for.
    void open_waiting(quic::conn& qc)
    {
        cconn* cc = cl_of(qc);
        if (!cc || !cc->ready)
            return;
        while (!cc->waiting.empty())
        {
            int64_t sid = -1;
            if (ngtcp2_conn_open_bidi_stream(qc.q, &sid, nullptr) != 0)
                break;
            cc->streams.emplace(sid, std::move(cc->waiting.front()));
            cc->waiting.pop_front();
        }
        quic::touch(qc);
    }

    bool ready(quic::conn& qc) override
    {
        if (cconn* cc = cl_of(qc))
        {
            cc->ready = true;
            open_waiting(qc);
        }
        return true;
    }

    int64_t data(quic::conn& qc, int64_t sid, const uint8_t* d, size_t n, bool) override
    {
        cconn* cc = cl_of(qc);
        if (!cc)
            return static_cast<int64_t>(n);
        const auto it = cc->streams.find(sid);
        if (it == cc->streams.end())
            return static_cast<int64_t>(n);
        cquery& q = it->second;
        q.in.append(reinterpret_cast<const char*>(d), n);
        if (q.in.size() > 2 + 65535)
        {
            done(q.ticket, {});
            cc->streams.erase(it);
            ngtcp2_conn_shutdown_stream(qc.q, 0, sid, doq_protocol_error);
            return static_cast<int64_t>(n);
        }
        if (q.in.size() >= 2)
        {
            const size_t len = (static_cast<uint8_t>(q.in[0]) << 8) | static_cast<uint8_t>(q.in[1]);
            if (q.in.size() >= 2 + len && len >= 12)
            {
                std::string msg = q.in.substr(2, len);
                // Handed back under the ID it was asked with.
                msg[0] = static_cast<char>(q.id >> 8);
                msg[1] = static_cast<char>(q.id);
                done(q.ticket, std::move(msg));
            }
        }
        cc->last_ms = static_cast<int64_t>(quic::now_ns() / 1000000);
        return static_cast<int64_t>(n);
    }

    int acked(quic::conn&, int64_t, uint64_t) override { return 0; }

    int closed(quic::conn& qc, int64_t sid, bool, uint64_t, bool, uint64_t) override
    {
        if (cconn* cc = cl_of(qc))
            if (const auto it = cc->streams.find(sid); it != cc->streams.end())
            {
                done(it->second.ticket, {});
                cc->streams.erase(it);
            }
        return 0;
    }

    int stopped(quic::conn& qc, int64_t sid) override { return closed(qc, sid, false, 0, false, 0); }

    void more_streams(quic::conn& qc, uint64_t) override { open_waiting(qc); }

    int unblocked(quic::conn&, int64_t) override { return 0; }

    int64_t next(quic::conn& qc, int64_t& sid, bool& fin, quic::vec* v, size_t n) override
    {
        cconn* cc = cl_of(qc);
        if (!cc || n == 0)
            return 0;
        for (auto& [id, q] : cc->streams)
        {
            if (q.fin_sent)
                continue;
            sid = id;
            fin = true;
            v[0].base = reinterpret_cast<uint8_t*>(q.out.data()) + q.given;
            v[0].len = q.out.size() - q.given;
            return v[0].len ? 1 : 0;
        }
        return 0;
    }

    void blocked(quic::conn&, int64_t) override {}
    void shut_write(quic::conn& qc, int64_t sid) override { closed(qc, sid, false, 0, false, 0); }

    int wrote(quic::conn& qc, int64_t sid, uint64_t n) override
    {
        if (cconn* cc = cl_of(qc))
            if (const auto it = cc->streams.find(sid); it != cc->streams.end())
            {
                it->second.given += n;
                if (it->second.given >= it->second.out.size())
                    it->second.fin_sent = true;
            }
        return 0;
    }

    bool open_streams(const quic::conn& qc) const override
    {
        const auto* cc = static_cast<const cconn*>(qc.app.get());
        return cc && !cc->streams.empty();
    }

    void gone(quic::conn& qc) override
    {
        cconn* cc = cl_of(qc);
        if (!cc)
            return;
        for (auto& [sid, q] : cc->streams)
            done(q.ticket, {});
        for (auto& q : cc->waiting)
            done(q.ticket, {});
        cc->streams.clear();
        cc->waiting.clear();
        if (const auto it = links.find(cc->key); it != links.end() && it->second.get() == &qc)
            links.erase(it);
    }

    uint64_t no_error() const override { return doq_no_error; }
    void opened() override { ++c.connects; }
};

doq_client::doq_client(event_loop& loop, io_handler* owner, answer_fn answer, std::string ca)
    : m(std::make_unique<impl>())
{
    m->loop = &loop;
    m->owner = owner;
    m->answer = std::move(answer);
    m->ca = std::move(ca);
}

doq_client::~doq_client()
{
    if (m)
    {
        m->links.clear();
        m->ep.reset();
    }
}

bool doq_client::send(uint64_t ticket, const sockaddr_storage& to, socklen_t to_len, const std::string& name,
                      const uint8_t* query, size_t len, bool unauthenticated)
{
    if (len < 12 || len > 65535)
        return false;
    if (!m->ep && !m->tried)
    {
        m->tried = true;
        quic::options o;
        o.owner = m->owner;
        o.ca = m->ca;
        o.who = "dns";
        o.what = "DNS over QUIC";
        o.max_streams = 0;
        o.max_uni_streams = 0;
        std::string why;
        m->ep = quic::open_client(o, *m, *m->loop, why);
        if (!m->ep)
            LOG_WARN(("dns: --forward quic:// cannot be used: " + why).c_str());
    }
    if (!m->ep)
        return false;
    std::string key(reinterpret_cast<const char*>(&to), to_len);
    key += name;
    key += unauthenticated ? '?' : '!';
    auto it = m->links.find(key);
    // At the bound, the connection longest without a question and with none out gives its place; where every one is
    // waited on, the question is not asked this way.
    if (it == m->links.end() && m->links.size() >= max_links)
    {
        auto oldest = m->links.end();
        for (auto l = m->links.begin(); l != m->links.end(); ++l)
            if (const cconn* c = cl_of(*l->second); c && c->streams.empty() && c->waiting.empty() &&
                (oldest == m->links.end() || c->last_ms < cl_of(*oldest->second)->last_ms))
                oldest = l;
        if (oldest == m->links.end())
            return false;
        const std::shared_ptr<quic::conn> out = oldest->second;
        m->links.erase(oldest);
        quic::close(*out, doq_no_error);
        it = m->links.end();
    }
    if (it == m->links.end() || it->second->dead)
    {
        std::string why;
        auto qc = unauthenticated ? quic::dial_unauthenticated(*m->ep, to, to_len, why)
                                  : quic::dial(*m->ep, to, to_len, name, why);
        if (!qc)
            return false;
        auto cc = std::make_unique<cconn>();
        cc->key = key;
        qc->app = std::move(cc);
        it = m->links.insert_or_assign(key, std::move(qc)).first;
    }
    quic::conn& qc = *it->second;
    cquery q;
    q.ticket = ticket;
    q.id = static_cast<uint16_t>((query[0] << 8) | query[1]);
    q.out.reserve(2 + len);
    q.out += static_cast<char>(len >> 8);
    q.out += static_cast<char>(len);
    q.out.append(reinterpret_cast<const char*>(query), len);
    q.out[2] = q.out[3] = 0;
    cconn* cc = cl_of(qc);
    cc->waiting.push_back(std::move(q));
    cc->last_ms = static_cast<int64_t>(quic::now_ns() / 1000000);
    m->by_ticket[ticket] = key;
    ++m->c.sent;
    m->open_waiting(qc);
    quic::touch(qc);
    return true;
}

void doq_client::cancel(uint64_t ticket)
{
    const auto t = m->by_ticket.find(ticket);
    if (t == m->by_ticket.end())
        return;
    const auto l = m->links.find(t->second);
    m->by_ticket.erase(t);
    if (l == m->links.end())
        return;
    quic::conn& qc = *l->second;
    cconn* cc = cl_of(qc);
    for (auto it = cc->streams.begin(); it != cc->streams.end(); ++it)
        if (it->second.ticket == ticket)
        {
            ngtcp2_conn_shutdown_stream(qc.q, 0, it->first, doq_request_cancelled);
            cc->streams.erase(it);
            quic::touch(qc);
            return;
        }
    std::erase_if(cc->waiting, [&](const cquery& q) { return q.ticket == ticket; });
}

bool doq_client::owns(const io_request* req) const { return m->ep && quic::owns(*m->ep, req); }
void doq_client::completion(io_request* req, int res)
{
    if (m->ep)
        quic::completion(*m->ep, req, res);
}

void doq_client::flush()
{
    // Handed on outside QUIC's read, since the resolver may ask again from inside its answer.
    while (!m->ready_answers.empty())
    {
        auto [ticket, msg] = std::move(m->ready_answers.front());
        m->ready_answers.pop_front();
        m->answer(ticket, msg);
    }
    if (m->ep)
        quic::flush(*m->ep);
}

void doq_client::tick(int64_t now_ms)
{
    std::vector<std::shared_ptr<quic::conn>> idle;
    for (auto& [key, qc] : m->links)
        if (const cconn* cc = cl_of(*qc); cc && cc->streams.empty() && cc->waiting.empty() && now_ms - cc->last_ms > 30000)
            idle.push_back(qc);
    for (auto& qc : idle)
        quic::close(*qc, doq_no_error);
}

void doq_client::stop()
{
    if (m->ep)
        quic::stop(*m->ep);
}

const doq_client::counters& doq_client::counted() const { return m->c; }
size_t doq_client::links() const { return m->links.size(); }
quic::counters doq_client::quic_counted() const { return m->ep ? quic::counted(*m->ep) : quic::counters{}; }

}   // namespace socketley::dns

#else

namespace socketley::dns
{

// Without QUIC built in there is no DoQ: the runtime refuses --doq before it gets here.
struct doq_server::impl
{
    counters c;
};
doq_server::doq_server(ask_fn) : m(std::make_unique<impl>()) {}
doq_server::~doq_server() = default;
bool doq_server::open(const quic::options&, event_loop&, std::string& why)
{
    why = "this build has no QUIC";
    return false;
}
bool doq_server::owns(const io_request*) const { return false; }
void doq_server::completion(io_request*, int) {}
void doq_server::flush() {}
void doq_server::stop() {}
const doq_server::counters& doq_server::counted() const { return m->c; }
size_t doq_server::open_conns() const { return 0; }
quic::counters doq_server::quic_counted() const { return {}; }


struct doq_client::impl
{
    counters c;
};
doq_client::doq_client(event_loop&, io_handler*, answer_fn, std::string) : m(std::make_unique<impl>()) {}
doq_client::~doq_client() = default;
bool doq_client::send(uint64_t, const sockaddr_storage&, socklen_t, const std::string&, const uint8_t*, size_t, bool)
{
    return false;
}
void doq_client::cancel(uint64_t) {}
bool doq_client::owns(const io_request*) const { return false; }
void doq_client::completion(io_request*, int) {}
void doq_client::flush() {}
void doq_client::tick(int64_t) {}
void doq_client::stop() {}
const doq_client::counters& doq_client::counted() const { return m->c; }
size_t doq_client::links() const { return 0; }
quic::counters doq_client::quic_counted() const { return {}; }

}   // namespace socketley::dns

#endif   // SOCKETLEY_HTTP3
