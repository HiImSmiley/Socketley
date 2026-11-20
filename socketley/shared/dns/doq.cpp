#include "doq.h"

#if SOCKETLEY_HTTP3

#include <unordered_map>

#include "../crypto/tls_context.h"
#include "../net/quic_conn.h"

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

    int protocol_error(quic::conn& qc)
    {
        ++c.protocol_errors;
        return quic::fail(qc, doq_protocol_error);
    }

    int64_t data(quic::conn& qc, int64_t sid, const uint8_t* d, size_t n, bool fin) override
    {
        dconn* dc = doq_of(qc);
        if (!dc)
            return 0;
        // Queries come on streams the client opens both ways (RFC 9250 4.2); any other is a protocol error.
        if ((sid & 0x3) != 0)
            {
                protocol_error(qc);
                return -1;
            }
        dstream& st = dc->streams[sid];
        if (st.asked)
        {
            if (n)
                {
                protocol_error(qc);
                return -1;
            }
            return 0;
        }
        st.in.append(reinterpret_cast<const char*>(d), n);
        if (st.in.size() > max_query)
            {
                protocol_error(qc);
                return -1;
            }
        if (st.in.size() >= 2)
        {
            const size_t len = (static_cast<uint8_t>(st.in[0]) << 8) | static_cast<uint8_t>(st.in[1]);
            if (st.in.size() > 2 + len)
                {
                protocol_error(qc);
                return -1;
            }
            if (st.in.size() == 2 + len)
            {
                // The ID of a DoQ message is 0 (RFC 9250 4.2.1).
                if (len < 12 || st.in[2] != 0 || st.in[3] != 0)
                    {
                protocol_error(qc);
                return -1;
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
                protocol_error(qc);
                return -1;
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

}   // namespace socketley::dns

#endif   // SOCKETLEY_HTTP3
