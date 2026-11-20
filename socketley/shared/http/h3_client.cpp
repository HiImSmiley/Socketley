#include "h3_client.h"

#if SOCKETLEY_HTTP3

#include <deque>
#include <map>
#include <unordered_map>

#include <nghttp3/nghttp3.h>

#include "../net/quic_conn.h"
#include "../net/quic_endpoint.h"
#include "../util/logging.h"

namespace socketley::h3
{

namespace
{

struct request
{
    uint64_t ticket{0};
    std::string path, type, body;
    int status{0};
    std::string answer;
    bool given{false};
};

struct hconn final : quic::app_conn
{
    client::impl* owner{nullptr};
    quic::conn* qc{nullptr};
    nghttp3_conn* h{nullptr};
    std::string key, authority;
    std::map<int64_t, request> streams;
    std::deque<request> waiting;
    int64_t last_ms{0};
    ~hconn() override
    {
        if (h)
            nghttp3_conn_del(h);
    }
};

hconn* hc_of(quic::conn& c) { return static_cast<hconn*>(c.app.get()); }

int verdict(hconn& hc, int rv)
{
    return rv == 0 ? 0 : quic::fail(*hc.qc, nghttp3_err_infer_quic_app_error_code(rv));
}

int64_t now_ms() { return static_cast<int64_t>(quic::now_ns() / 1000000); }

}   // namespace

struct client::impl final : quic::app
{
    event_loop* loop{nullptr};
    io_handler* owner{nullptr};
    answer_fn answer;
    std::string ca;
    quic::endpoint_ptr ep;
    bool tried{false};
    std::unordered_map<std::string, std::shared_ptr<quic::conn>> links;
    std::unordered_map<uint64_t, std::string> by_ticket;
    struct found
    {
        uint64_t ticket;
        int status;
        std::string body;
    };
    std::deque<found> ready_answers;
    counters c;

    std::string_view alpn() const override { return "h3"; }

    void done(uint64_t ticket, int status, std::string body)
    {
        if (by_ticket.erase(ticket))
        {
            if (status == 0)
                ++c.failed;
            ready_answers.push_back({ticket, status, std::move(body)});
        }
    }

    static nghttp3_ssize read_body(nghttp3_conn*, int64_t, nghttp3_vec* vec, size_t veccnt, uint32_t* flags, void*,
                                   void* sud)
    {
        auto* r = static_cast<request*>(sud);
        *flags |= NGHTTP3_DATA_FLAG_EOF;
        if (!r || r->given || veccnt == 0 || r->body.empty())
            return 0;
        r->given = true;
        vec[0].base = reinterpret_cast<uint8_t*>(r->body.data());
        vec[0].len = r->body.size();
        return 1;
    }

    void submit(hconn& hc)
    {
        while (hc.h && !hc.waiting.empty())
        {
            int64_t sid = -1;
            if (ngtcp2_conn_open_bidi_stream(hc.qc->q, &sid, nullptr) != 0)
                break;
            auto [it, fresh] = hc.streams.emplace(sid, std::move(hc.waiting.front()));
            hc.waiting.pop_front();
            request& r = it->second;
            const std::string len = std::to_string(r.body.size());
            const auto nv = [](std::string_view n, std::string_view v) {
                return nghttp3_nv{reinterpret_cast<uint8_t*>(const_cast<char*>(n.data())),
                                  reinterpret_cast<uint8_t*>(const_cast<char*>(v.data())), n.size(), v.size(),
                                  NGHTTP3_NV_FLAG_NONE};
            };
            const nghttp3_nv nva[] = {nv(":method", "POST"), nv(":scheme", "https"), nv(":authority", hc.authority),
                                      nv(":path", r.path), nv("content-type", r.type), nv("accept", r.type),
                                      nv("content-length", len)};
            static const nghttp3_data_reader dr{read_body};
            if (nghttp3_conn_submit_request(hc.h, sid, nva, sizeof nva / sizeof nva[0], &dr, &r) != 0)
            {
                done(r.ticket, 0, {});
                hc.streams.erase(it);
            }
        }
        quic::touch(*hc.qc);
    }

    bool ready(quic::conn& qc) override
    {
        hconn* hc = hc_of(qc);
        if (!hc || hc->h)
            return true;
        static const nghttp3_callbacks cb = [] {
            nghttp3_callbacks k{};
            k.rand = [](uint8_t* d, size_t n) { quic::random(d, n); };
            k.stream_close = [](nghttp3_conn*, int64_t sid, uint64_t, void* ud, void*) -> int {
                auto* hc = static_cast<hconn*>(ud);
                if (const auto it = hc->streams.find(sid); it != hc->streams.end())
                {
                    hc->owner->done(it->second.ticket, 0, {});
                    hc->streams.erase(it);
                }
                return 0;
            };
            k.recv_data = [](nghttp3_conn*, int64_t sid, const uint8_t* d, size_t n, void* ud, void* sud) -> int {
                auto* hc = static_cast<hconn*>(ud);
                if (auto* r = static_cast<request*>(sud); r && r->answer.size() + n <= 1u << 20)
                    r->answer.append(reinterpret_cast<const char*>(d), n);
                ngtcp2_conn_extend_max_stream_offset(hc->qc->q, sid, n);
                ngtcp2_conn_extend_max_offset(hc->qc->q, n);
                return 0;
            };
            k.deferred_consume = [](nghttp3_conn*, int64_t sid, size_t n, void* ud, void*) -> int {
                auto* hc = static_cast<hconn*>(ud);
                ngtcp2_conn_extend_max_stream_offset(hc->qc->q, sid, n);
                ngtcp2_conn_extend_max_offset(hc->qc->q, n);
                return 0;
            };
            k.recv_header = [](nghttp3_conn*, int64_t, int32_t token, nghttp3_rcbuf*, nghttp3_rcbuf* value, uint8_t,
                               void*, void* sud) -> int {
                auto* r = static_cast<request*>(sud);
                if (r && token == NGHTTP3_QPACK_TOKEN__STATUS)
                {
                    const nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
                    int st = 0;
                    for (size_t i = 0; i < v.len && v.base[i] >= '0' && v.base[i] <= '9'; ++i)
                        st = st * 10 + (v.base[i] - '0');
                    r->status = st;
                }
                return 0;
            };
            k.end_stream = [](nghttp3_conn*, int64_t sid, void* ud, void*) -> int {
                auto* hc = static_cast<hconn*>(ud);
                if (const auto it = hc->streams.find(sid); it != hc->streams.end())
                {
                    request& r = it->second;
                    hc->owner->done(r.ticket, r.status, std::move(r.answer));
                    hc->last_ms = now_ms();
                }
                return 0;
            };
            k.stop_sending = [](nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) -> int {
                ngtcp2_conn_shutdown_stream_write(static_cast<hconn*>(ud)->qc->q, 0, sid, code);
                return 0;
            };
            k.reset_stream = [](nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) -> int {
                ngtcp2_conn_shutdown_stream_write(static_cast<hconn*>(ud)->qc->q, 0, sid, code);
                return 0;
            };
            return k;
        }();
        nghttp3_settings settings;
        nghttp3_settings_default(&settings);
        if (nghttp3_conn_client_new(&hc->h, &cb, &settings, nghttp3_mem_default(), hc) != 0)
            return false;
        int64_t ctrl = 0, enc = 0, dec = 0;
        if (ngtcp2_conn_open_uni_stream(qc.q, &ctrl, nullptr) != 0 || nghttp3_conn_bind_control_stream(hc->h, ctrl) != 0 ||
            ngtcp2_conn_open_uni_stream(qc.q, &enc, nullptr) != 0 || ngtcp2_conn_open_uni_stream(qc.q, &dec, nullptr) != 0 ||
            nghttp3_conn_bind_qpack_streams(hc->h, enc, dec) != 0)
            return false;
        submit(*hc);
        return true;
    }

    int64_t data(quic::conn& qc, int64_t sid, const uint8_t* d, size_t n, bool fin) override
    {
        hconn* hc = hc_of(qc);
        if (!hc || !hc->h)
            return static_cast<int64_t>(n);
        const nghttp3_ssize r = nghttp3_conn_read_stream2(hc->h, sid, d, n, fin, quic::now_ns());
        if (r < 0)
        {
            quic::fail(qc, nghttp3_err_infer_quic_app_error_code(static_cast<int>(r)));
            return -1;
        }
        return r;
    }

    int acked(quic::conn& qc, int64_t sid, uint64_t n) override
    {
        hconn* hc = hc_of(qc);
        return hc && hc->h ? verdict(*hc, nghttp3_conn_add_ack_offset(hc->h, sid, n)) : 0;
    }

    int closed(quic::conn& qc, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx) override
    {
        hconn* hc = hc_of(qc);
        if (!hc || !hc->h)
            return 0;
        uint32_t f = NGHTTP3_STREAM_CLOSE_FLAG_NONE;
        if (rx_set)
            f |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
        if (tx_set)
            f |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
        const int rv = nghttp3_conn_close_stream2(hc->h, f, sid, rx, tx);
        return rv == NGHTTP3_ERR_STREAM_NOT_FOUND ? 0 : verdict(*hc, rv);
    }

    int stopped(quic::conn& qc, int64_t sid) override
    {
        hconn* hc = hc_of(qc);
        return hc && hc->h ? verdict(*hc, nghttp3_conn_shutdown_stream_read(hc->h, sid)) : 0;
    }

    void more_streams(quic::conn& qc, uint64_t) override
    {
        if (hconn* hc = hc_of(qc))
            submit(*hc);
    }

    int unblocked(quic::conn& qc, int64_t sid) override
    {
        hconn* hc = hc_of(qc);
        return hc && hc->h ? verdict(*hc, nghttp3_conn_unblock_stream(hc->h, sid)) : 0;
    }

    int64_t next(quic::conn& qc, int64_t& sid, bool& fin, quic::vec* v, size_t n) override
    {
        hconn* hc = hc_of(qc);
        if (!hc || !hc->h)
            return 0;
        int f = 0;
        const nghttp3_ssize cnt = nghttp3_conn_writev_stream(hc->h, &sid, &f, reinterpret_cast<nghttp3_vec*>(v), n);
        if (cnt < 0)
        {
            quic::fail(qc, nghttp3_err_infer_quic_app_error_code(static_cast<int>(cnt)));
            return -1;
        }
        fin = f != 0;
        return cnt;
    }

    void blocked(quic::conn& qc, int64_t sid) override
    {
        if (hconn* hc = hc_of(qc); hc && hc->h)
            nghttp3_conn_block_stream(hc->h, sid);
    }

    void shut_write(quic::conn& qc, int64_t sid) override
    {
        if (hconn* hc = hc_of(qc); hc && hc->h)
            nghttp3_conn_shutdown_stream_write(hc->h, sid);
    }

    int wrote(quic::conn& qc, int64_t sid, uint64_t n) override
    {
        hconn* hc = hc_of(qc);
        return hc && hc->h ? nghttp3_conn_add_write_offset(hc->h, sid, n) : 0;
    }

    bool open_streams(const quic::conn& qc) const override
    {
        const auto* hc = static_cast<const hconn*>(qc.app.get());
        return hc && !hc->streams.empty();
    }

    void gone(quic::conn& qc) override
    {
        hconn* hc = hc_of(qc);
        if (!hc)
            return;
        for (auto& [sid, r] : hc->streams)
            done(r.ticket, 0, {});
        for (auto& r : hc->waiting)
            done(r.ticket, 0, {});
        hc->streams.clear();
        hc->waiting.clear();
        if (const auto it = links.find(hc->key); it != links.end() && it->second.get() == &qc)
            links.erase(it);
    }

    uint64_t no_error() const override { return NGHTTP3_H3_NO_ERROR; }
    void opened() override { ++c.connects; }
};

client::client(event_loop& loop, io_handler* owner, answer_fn answer, std::string ca) : m(std::make_unique<impl>())
{
    m->loop = &loop;
    m->owner = owner;
    m->answer = std::move(answer);
    m->ca = std::move(ca);
}

client::~client()
{
    if (m)
    {
        m->links.clear();
        m->ep.reset();
    }
}

bool client::post(uint64_t ticket, const sockaddr_storage& to, socklen_t to_len, const std::string& name,
                  const std::string& path, std::string_view type, std::string body)
{
    if (!m->ep && !m->tried)
    {
        m->tried = true;
        quic::options o;
        o.owner = m->owner;
        o.ca = m->ca;
        o.who = "http3 client";
        o.what = "HTTP/3";
        o.max_streams = 0;
        o.max_uni_streams = 3;
        std::string why;
        m->ep = quic::open_client(o, *m, *m->loop, why);
        if (!m->ep)
            LOG_WARN(("HTTP/3 requests cannot be made: " + why).c_str());
    }
    if (!m->ep)
        return false;
    std::string key(reinterpret_cast<const char*>(&to), to_len);
    key += name;
    auto it = m->links.find(key);
    if (it == m->links.end() || it->second->dead)
    {
        std::string why;
        auto qc = quic::dial(*m->ep, to, to_len, name, why);
        if (!qc)
            return false;
        auto hc = std::make_unique<hconn>();
        hc->owner = m.get();
        hc->qc = qc.get();
        hc->key = key;
        hc->authority = name;
        qc->app = std::move(hc);
        it = m->links.insert_or_assign(key, std::move(qc)).first;
    }
    hconn* hc = hc_of(*it->second);
    request r;
    r.ticket = ticket;
    r.path = path;
    r.type = std::string(type);
    r.body = std::move(body);
    hc->waiting.push_back(std::move(r));
    hc->last_ms = now_ms();
    m->by_ticket[ticket] = key;
    ++m->c.sent;
    m->submit(*hc);
    return true;
}

void client::cancel(uint64_t ticket)
{
    const auto t = m->by_ticket.find(ticket);
    if (t == m->by_ticket.end())
        return;
    const auto l = m->links.find(t->second);
    m->by_ticket.erase(t);
    if (l == m->links.end())
        return;
    hconn* hc = hc_of(*l->second);
    for (auto it = hc->streams.begin(); it != hc->streams.end(); ++it)
        if (it->second.ticket == ticket)
        {
            ngtcp2_conn_shutdown_stream(hc->qc->q, 0, it->first, NGHTTP3_H3_REQUEST_CANCELLED);
            if (hc->h)
                nghttp3_conn_set_stream_user_data(hc->h, it->first, nullptr);
            hc->streams.erase(it);
            quic::touch(*hc->qc);
            return;
        }
    std::erase_if(hc->waiting, [&](const request& r) { return r.ticket == ticket; });
}

bool client::owns(const io_request* req) const { return m->ep && quic::owns(*m->ep, req); }
void client::completion(io_request* req, int res)
{
    if (m->ep)
        quic::completion(*m->ep, req, res);
}

void client::flush()
{
    // Handed on outside QUIC's read, since the caller may ask again from inside its answer.
    while (!m->ready_answers.empty())
    {
        auto f = std::move(m->ready_answers.front());
        m->ready_answers.pop_front();
        m->answer(f.ticket, f.status, std::move(f.body));
    }
    if (m->ep)
        quic::flush(*m->ep);
}

void client::tick(int64_t now)
{
    std::vector<std::shared_ptr<quic::conn>> idle;
    for (auto& [key, qc] : m->links)
        if (const hconn* hc = hc_of(*qc); hc && hc->streams.empty() && hc->waiting.empty() && now - hc->last_ms > 30000)
            idle.push_back(qc);
    for (auto& qc : idle)
        quic::close(*qc, NGHTTP3_H3_NO_ERROR);
}

void client::stop()
{
    if (m->ep)
        quic::stop(*m->ep);
}

const client::counters& client::counted() const { return m->c; }
quic::counters client::quic_counted() const { return m->ep ? quic::counted(*m->ep) : quic::counters{}; }

}   // namespace socketley::h3

#else

namespace socketley::h3
{

struct client::impl
{
    counters c;
};
client::client(event_loop&, io_handler*, answer_fn, std::string) : m(std::make_unique<impl>()) {}
client::~client() = default;
bool client::post(uint64_t, const sockaddr_storage&, socklen_t, const std::string&, const std::string&, std::string_view,
                  std::string)
{
    return false;
}
void client::cancel(uint64_t) {}
bool client::owns(const io_request*) const { return false; }
void client::completion(io_request*, int) {}
void client::flush() {}
void client::tick(int64_t) {}
void client::stop() {}
const client::counters& client::counted() const { return m->c; }
quic::counters client::quic_counted() const { return {}; }

}   // namespace socketley::h3

#endif   // SOCKETLEY_HTTP3
