// HTTP/3, RFC 9114, as an application of QUIC (shared/net/quic_endpoint): the streams of a connection, their heads
// and bodies, QPACK, and what a runtime does with a stream, which it says through h3::host. HTTP/3 and QPACK are
// nghttp3's; the packets, the handshakes and the timers are the QUIC endpoint's, and this file never reaches them.
//
// Lifted out of the storage runtime, which was the only thing that spoke HTTP/3 and had every line of this inside
// it, and then split from the QUIC it ran on, which DNS over QUIC and SMB over QUIC speak too.
#include "h3_endpoint.h"

#if SOCKETLEY_HTTP3

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <unordered_map>
#include <nghttp3/nghttp3.h>
#include "../net/quic_conn.h"
#include "../net/quic_endpoint.h"
#include "../net/quic_mux.h"
#include "../util/logging.h"

namespace socketley::h3
{

namespace
{

// The field section a request's head may be, as RFC 9114 4.2.2 counts it and as SETTINGS_MAX_FIELD_SECTION_SIZE tells
// the client; one larger is answered 431.
constexpr size_t   max_field_section = 64 * 1024;
constexpr size_t   pull_slice      = 64 * 1024;

void h3_rand(uint8_t* dest, size_t len)
{
    quic::random(dest, len);
}

}   // namespace

// HTTP/3's state of one QUIC connection: nghttp3's connection and the request streams on it.
struct conn final : quic::app_conn
{
    endpoint*      ep{nullptr};
    quic::conn*    qc{nullptr};
    ngtcp2_conn*   q{nullptr};
    nghttp3_conn*  h{nullptr};
    std::unordered_map<int64_t, std::unique_ptr<stream>> streams;

    bool dead() const { return qc->dead; }
    ~conn() override
    {
        if (h)
            nghttp3_conn_del(h);
    }
};

conn* h3_of(quic::conn& c) { return static_cast<conn*>(c.app.get()); }

// What a call into nghttp3 from one of ngtcp2's callbacks answered, as that callback's own answer: an error ends
// the connection with the HTTP/3 code nghttp3 means by it -- H3_CLOSED_CRITICAL_STREAM for a control or QPACK stream
// the peer reset, or one it asked this side to stop sending on (RFC 9114 6.2.1, RFC 9204 4.2).  Without the code the
// connection was still closed, but as a transport INTERNAL_ERROR, which tells the peer this side failed.
static int h3_verdict(conn& hc, int rv)
{
    return rv == 0 ? 0 : quic::fail(*hc.qc, nghttp3_err_infer_quic_app_error_code(rv));
}

struct endpoint final : quic::app
{
    host*       h{nullptr};
    options     o{};
    // The Alt-Svc value every answer over TCP carries, which names the port a browser should try.
    std::string alt;
    // HTTP/3 and the application beside it, when there is one; before `qe`, which tells it of every connection as
    // it stops.
    std::unique_ptr<quic::mux> mx;
    quic::endpoint_ptr qe;
    // Streams let go of while pull() was handing them a body, kept until that pull() is done with them.
    std::vector<std::unique_ptr<stream>> doomed;

    // quic::app
    std::string_view alpn() const override { return "h3"; }
    bool ready(quic::conn& c) override;
    int64_t data(quic::conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin) override;
    int acked(quic::conn& c, int64_t sid, uint64_t n) override;
    int closed(quic::conn& c, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx) override;
    int stopped(quic::conn& c, int64_t sid) override;
    void more_streams(quic::conn& c, uint64_t max) override;
    int unblocked(quic::conn& c, int64_t sid) override;
    int64_t next(quic::conn& c, int64_t& sid, bool& fin, quic::vec* v, size_t n) override;
    void blocked(quic::conn& c, int64_t sid) override;
    void shut_write(quic::conn& c, int64_t sid) override;
    int wrote(quic::conn& c, int64_t sid, uint64_t n) override;
    void written(quic::conn& c) override;
    bool open_streams(const quic::conn& c) const override;
    void gone(quic::conn& c) override;
    uint64_t no_error() const override { return NGHTTP3_H3_NO_ERROR; }
    void opened() override { h->count(event::conn_opened); }
    void retry_sent() override { h->count(event::retry_sent); }
    void forwarded() override { h->count(event::forwarded); }
    void sent(size_t n) override { h->sent(n); }

    void stream_closed(conn& hc, int64_t sid);
    // The stream goes from its connection's table: freed, or kept in `doomed` while a pull() still holds it.
    void forget(conn& hc, int64_t sid);
    void forget(std::unique_ptr<stream> st);
    // A stream the peer opened, and its head once complete.
    void begin(conn& hc, int64_t sid);
    void deliver_head(stream& st, bool fin);
};

namespace
{

// Bytes QUIC handed over that no phase will take: the connection's window gets them back, as it does by itself only
// for what it never handed over.
void give_back_raw(conn* hc, uint64_t n)
{
    if (n && hc && hc->q && !hc->dead())
        ngtcp2_conn_extend_max_offset(hc->q, n);
}

void give_back_raw(conn* hc, uint64_t n);

void drop_rx(stream& st)
{
    uint64_t left = 0;
    for (const auto& piece : st.rxq)
        left += piece.size();
    left -= std::min<uint64_t>(left, st.rx_head);
    st.rxq.clear();
    st.rx_head = 0;
    give_back_raw(st.owner, left);
}


}   // namespace

// ─── The application on a connection ───────────────────────────────────────

// The handshake's keys for application data are in: HTTP/3's control and QPACK streams are opened.
bool endpoint::ready(quic::conn& qc)
{
    if (qc.app)
        return true;
    if (ngtcp2_conn_get_streams_uni_left2(qc.q) < 3)
        return false;
    auto made = std::make_unique<conn>();
    made->ep = this;
    made->qc = &qc;
    made->q = qc.q;
    conn& hc = *made;
    qc.app = std::move(made);
    static const nghttp3_callbacks cb = []
    {
        nghttp3_callbacks c{};
        c.rand = h3_rand;
        // nghttp3's per-stream user data is the stream itself; a runtime's own object hangs off its `user`, and
        // this side never follows that pointer.
        c.acked_stream_data = [](nghttp3_conn*, int64_t, uint64_t len, void*, void* sud) -> int
        {
            if (auto* st = static_cast<stream*>(sud))
                h3::acked(*st, len);
            return 0;
        };
        c.stream_close = [](nghttp3_conn*, int64_t sid, uint64_t, void* ud, void*) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            // A request stream done is one more the client may open: ngtcp2 does not give it back by itself.
            if (ngtcp2_is_bidi_stream(sid) && !ngtcp2_conn_is_local_stream(hc->q, sid))
                ngtcp2_conn_extend_max_streams_bidi(hc->q, 1);
            hc->ep->stream_closed(*hc, sid);
            return 0;
        };
        c.recv_data = [](nghttp3_conn*, int64_t, const uint8_t* data, size_t len, void* ud, void* sud) -> int
        {
            if (auto* st = static_cast<stream*>(sud))
                pull(*st, std::string_view(reinterpret_cast<const char*>(data), len));
            else
                give_back_raw(static_cast<conn*>(ud), len);
            return 0;
        };
        c.deferred_consume = [](nghttp3_conn*, int64_t sid, size_t n, void* ud, void*) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            ngtcp2_conn_extend_max_stream_offset(hc->q, sid, n);
            ngtcp2_conn_extend_max_offset(hc->q, n);
            return 0;
        };
        c.begin_headers = [](nghttp3_conn*, int64_t sid, void* ud, void*) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            hc->ep->begin(*hc, sid);
            return 0;
        };
        c.recv_header = [](nghttp3_conn*, int64_t, int32_t, nghttp3_rcbuf* name, nghttp3_rcbuf* value, uint8_t, void* ud,
                           void* sud) -> int
        {
            auto* st = static_cast<stream*>(sud);
            // Trailers are read and dropped, so nothing of them is kept either.
            if (!st || st->opened || st->head_over)
                return 0;
            const nghttp3_vec n = nghttp3_rcbuf_get_buf(name), v = nghttp3_rcbuf_get_buf(value);
            // QPACK names a field of its dynamic table in a byte, so the fields a header block decodes to may be
            // thousands of times its size, and gathering them all before request_head judged the head let 200 KB of
            // a block take gigabytes.  Counted as at least what each adds to the HTTP/1.1 head request_head builds and
            // bounds by max_head -- a value with the space or ": " and CRLF around it, a regular field's name, a
            // cookie crumb's "; " -- so a head this stops was answered 431 already, give or take the few bytes of
            // :scheme; the rest of its fields are not kept.
            const bool pseudo = n.len > 0 && n.base[0] == ':';
            const bool crumb = n.len == 6 && std::memcmp(n.base, "cookie", 6) == 0;
            st->head_bytes += v.len + (pseudo ? 1 : crumb ? 2 : n.len + 4);
            // And as RFC 9114 counts a field section, which is the size this side announced it takes: every field
            // costs 32 however short, so a block of empty ones is bounded by their number too.
            st->section_bytes += n.len + v.len + 32;
            if (st->head_bytes > static_cast<conn*>(ud)->ep->o.max_head || st->section_bytes > max_field_section)
            {
                st->head_over = true;
                std::vector<std::pair<std::string, std::string>>().swap(st->fields);
                return 0;
            }
            st->fields.emplace_back(std::string(reinterpret_cast<const char*>(n.base), n.len),
                                    std::string(reinterpret_cast<const char*>(v.base), v.len));
            return 0;
        };
        c.end_headers = [](nghttp3_conn*, int64_t, int fin, void* ud, void* sud) -> int
        {
            if (auto* st = static_cast<stream*>(sud))
                static_cast<conn*>(ud)->ep->deliver_head(*st, fin != 0);
            return 0;
        };
        c.end_stream = [](nghttp3_conn*, int64_t, void*, void* sud) -> int
        {
            if (auto* st = static_cast<stream*>(sud))
            {
                st->remote_closed = true;
                pull(*st, {});
            }
            return 0;
        };
        c.stop_sending = [](nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            ngtcp2_conn_shutdown_stream_read(hc->q, 0, sid, code);
            return 0;
        };
        c.reset_stream = [](nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            ngtcp2_conn_shutdown_stream_write(hc->q, 0, sid, code);
            return 0;
        };
        return c;
    }();
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 100;
    settings.max_field_section_size = max_field_section;
    if (nghttp3_conn_server_new(&hc.h, &cb, &settings, nghttp3_mem_default(), &hc) != 0)
        return false;
    nghttp3_conn_set_max_client_streams_bidi(hc.h, ngtcp2_conn_get_local_transport_params2(hc.q)->initial_max_streams_bidi);
    int64_t ctrl = 0, enc = 0, dec = 0;
    if (ngtcp2_conn_open_uni_stream(hc.q, &ctrl, nullptr) != 0 || nghttp3_conn_bind_control_stream(hc.h, ctrl) != 0 ||
        ngtcp2_conn_open_uni_stream(hc.q, &enc, nullptr) != 0 || ngtcp2_conn_open_uni_stream(hc.q, &dec, nullptr) != 0 ||
        nghttp3_conn_bind_qpack_streams(hc.h, enc, dec) != 0)
        return false;
    return true;
}
// ─── A stream's request in ──────────────────────────────────────────────────

void acked(stream& st, uint64_t len)
{
    // Acknowledged bytes are let go from the front; a chunk goes when the whole of it is.
    st.tx_acked_front += len;
    st.tx_acked += len;
    while (!st.tx.empty() && st.tx_given_chunks > 0 && st.tx_acked_front >= st.tx.front().size())
    {
        st.tx_acked_front -= st.tx.front().size();
        st.tx.pop_front();
        --st.tx_given_chunks;
    }
}

void endpoint::stream_closed(conn& hc, int64_t sid)
{
    auto it = hc.streams.find(sid);
    if (it == hc.streams.end())
        return;
    stream& st = *it->second;
    drop_rx(st);
    st.gone = true;
    h->stream_gone(st);
    forget(hc, sid);
}

// A stream is freed here and nowhere else.  pull() hands a body to the host a slice at a time and reads the stream
// between slices, and a host may let go of the stream inside a take -- the entrance closes the pair when the backend
// leg cannot take the body (a Lua on_proxy_request that refuses it, a backend that went away); gone() with no head
// framed and nothing lent then erased it, and pull() went on in freed memory.  A stream pull() is running on is kept
// here instead, and pull() frees it as it returns.
void endpoint::forget(conn& hc, int64_t sid)
{
    const auto it = hc.streams.find(sid);
    if (it == hc.streams.end())
        return;
    std::unique_ptr<stream> st = std::move(it->second);
    hc.streams.erase(it);
    forget(std::move(st));
}

void endpoint::forget(std::unique_ptr<stream> st)
{
    if (st && st->pulling)
        doomed.push_back(std::move(st));
}



// ─── What QUIC says of a connection's streams ──────────────────────────────

int64_t endpoint::data(quic::conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin)
{
    conn* hc = h3_of(c);
    if (!hc || !hc->h)
        return 0;
    const nghttp3_ssize r = nghttp3_conn_read_stream2(hc->h, sid, d, n, fin, quic::now_ns());
    if (r < 0)
    {
        quic::fail(c, nghttp3_err_infer_quic_app_error_code(static_cast<int>(r)));
        return -1;
    }
    return r;
}

int endpoint::acked(quic::conn& c, int64_t sid, uint64_t n)
{
    conn* hc = h3_of(c);
    return hc && hc->h ? h3_verdict(*hc, nghttp3_conn_add_ack_offset(hc->h, sid, n)) : 0;
}

int endpoint::closed(quic::conn& c, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx)
{
    conn* hc = h3_of(c);
    if (!hc || !hc->h)
        return 0;
    uint32_t f = NGHTTP3_STREAM_CLOSE_FLAG_NONE;
    if (rx_set)
        f |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
    if (tx_set)
        f |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
    const int rv = nghttp3_conn_close_stream2(hc->h, f, sid, rx, tx);
    return rv == NGHTTP3_ERR_STREAM_NOT_FOUND ? 0 : h3_verdict(*hc, rv);
}

int endpoint::stopped(quic::conn& c, int64_t sid)
{
    conn* hc = h3_of(c);
    return hc && hc->h ? h3_verdict(*hc, nghttp3_conn_shutdown_stream_read(hc->h, sid)) : 0;
}

void endpoint::more_streams(quic::conn& c, uint64_t max)
{
    if (conn* hc = h3_of(c); hc && hc->h)
        nghttp3_conn_set_max_client_streams_bidi(hc->h, max);
}

int endpoint::unblocked(quic::conn& c, int64_t sid)
{
    conn* hc = h3_of(c);
    return hc && hc->h ? h3_verdict(*hc, nghttp3_conn_unblock_stream(hc->h, sid)) : 0;
}

int64_t endpoint::next(quic::conn& c, int64_t& sid, bool& fin, quic::vec* v, size_t n)
{
    conn* hc = h3_of(c);
    if (!hc || !hc->h)
        return 0;
    int f = 0;
    const nghttp3_ssize cnt = nghttp3_conn_writev_stream(hc->h, &sid, &f, reinterpret_cast<nghttp3_vec*>(v), n);
    if (cnt < 0)
    {
        quic::fail(c, nghttp3_err_infer_quic_app_error_code(static_cast<int>(cnt)));
        return -1;
    }
    fin = f != 0;
    return cnt;
}

void endpoint::blocked(quic::conn& c, int64_t sid)
{
    if (conn* hc = h3_of(c); hc && hc->h)
        nghttp3_conn_block_stream(hc->h, sid);
}

void endpoint::shut_write(quic::conn& c, int64_t sid)
{
    if (conn* hc = h3_of(c); hc && hc->h)
        nghttp3_conn_shutdown_stream_write(hc->h, sid);
}

int endpoint::wrote(quic::conn& c, int64_t sid, uint64_t n)
{
    conn* hc = h3_of(c);
    return hc && hc->h ? nghttp3_conn_add_write_offset(hc->h, sid, n) : 0;
}

// Streams whose bytes nghttp3 has all taken are told their write is done at the end of the turn.
void endpoint::written(quic::conn& c)
{
    if (conn* hc = h3_of(c))
        for (auto& [sid, st] : hc->streams)
            if (st && st->drained())
                h->write_done(*st);
}

bool endpoint::open_streams(const quic::conn& c) const
{
    const auto* hc = static_cast<const conn*>(c.app.get());
    return hc && !hc->streams.empty();
}

void endpoint::gone(quic::conn& c)
{
    conn* hc = h3_of(c);
    if (!hc)
        return;
    // The streams are taken out of the table before the host is told, because what it does with one -- closing its
    // own object, which may ask this side for the stream again -- must not find the table it is walking.
    std::vector<std::unique_ptr<stream>> all;
    all.reserve(hc->streams.size());
    for (auto& [sid, st] : hc->streams)
        all.push_back(std::move(st));
    hc->streams.clear();
    for (auto& st : all)
    {
        st->gone = true;
        // The connection goes with this; a host object kept a little longer by an operation in flight must not
        // reach it, which is what clearing the owner says.
        st->owner = nullptr;
        h->stream_gone(*st);
    }
    // A connection dropped from inside a take -- a flush the host asked for there found it dead -- leaves the
    // stream that take was for to its pull().
    for (auto& st : all)
        forget(std::move(st));
    // And one the host let go of earlier in that take is in `doomed` already, out of the table walked above, still
    // naming this connection: pull() gives its window back through the owner, which is freed once the caller lets go.
    for (auto& st : doomed)
        if (st->owner == hc)
            st->owner = nullptr;
}

// ─── A stream, and its request ──────────────────────────────────────────────

// A stream the peer opened: its state is this side's, and what the host keeps beside it is the host's.
void endpoint::begin(conn& hc, int64_t sid)
{
    auto st = std::make_unique<stream>();
    st->sid   = sid;
    st->owner = &hc;
    st->user  = h->make_stream(*st);
    if (st->user == 0)
    {
        if (hc.q && !hc.dead())
            ngtcp2_conn_shutdown_stream(hc.q, 0, sid, NGHTTP3_H3_REQUEST_REJECTED);
        return;
    }
    stream* raw = st.get();
    hc.streams[sid] = std::move(st);
    h->count(event::stream_opened);
    nghttp3_conn_set_stream_user_data(hc.h, sid, raw);
}

// The head is complete: written back as the HTTP/1.1 head a runtime's own parser reads, and handed over -- or the
// status it earned instead, which the host answers on the stream.
void endpoint::deliver_head(stream& st, bool fin)
{
    if (st.opened)
        return;   // trailers: read, and dropped
    st.opened = true;
    st.remote_closed = fin;
    mux::request mr;
    const mux::verdict v = st.head_over ? mux::verdict::too_large : mux::request_head(st.fields, fin, o.max_head, mr);
    std::vector<std::pair<std::string, std::string>>().swap(st.fields);
    if (v == mux::verdict::malformed)
    {
        if (st.owner && st.owner->q && !st.owner->dead())
            ngtcp2_conn_shutdown_stream(st.owner->q, 0, st.sid, NGHTTP3_H3_MESSAGE_ERROR);
        h->stream_gone(st);
        // nghttp3 may still call back for this stream in the same read, and is to find nothing there.
        if (st.owner && st.owner->h)
            nghttp3_conn_set_stream_user_data(st.owner->h, st.sid, nullptr);
        if (st.owner)
            forget(*st.owner, st.sid);
        return;
    }
    st.synth_chunked = mr.synth_chunked;
    h->start_stream(st, mr, v == mux::verdict::too_large ? 431 : 0);
}

// ─── A stream's body in ─────────────────────────────────────────────────────

void pull(stream& st, std::string_view fresh)
{
    conn* hc = st.owner;
    if (!hc || !hc->ep)
        return;
    // What outlives a take that lets go of the stream or of its connection: the endpoint, and the stream itself,
    // which forget() keeps while `pulling` is set and which is freed below.  `hc` is not read after a take; the
    // stream's owner is, which drop() clears.
    endpoint& ep = *hc->ep;
    host& h = *ep.h;
    // The answer is done and the rest of the body is not read.
    if (st.end_pending || st.gone)
    {
        give_back_raw(hc, fresh.size());
        return;
    }
    if (st.pulling)
    {
        if (!fresh.empty())
            st.rxq.emplace_back(fresh);
        return;
    }
    st.pulling = true;
    uint64_t given = 0;
    auto open_for = [&] { return !st.gone && h.can_take(st); };
    auto give = [&](const char* d, size_t n)
    {
        given += n;
        if (!st.synth_chunked)
        {
            h.take(st, d, n);
            return;
        }
        char hex[20];
        const auto r = std::to_chars(hex, hex + sizeof hex, n, 16);
        std::string framed;
        framed.reserve(n + 32);
        framed.append(hex, r.ptr);
        framed += "\r\n";
        framed.append(d, n);
        framed += "\r\n";
        h.take(st, framed.data(), framed.size());
    };
    while (open_for() && !st.rxq.empty())
    {
        std::string front = std::move(st.rxq.front());
        st.rxq.pop_front();
        size_t at = std::exchange(st.rx_head, 0);
        while (at < front.size() && open_for())
        {
            const size_t n = std::min(pull_slice, front.size() - at);
            at += n;
            give(front.data() + at - n, n);
        }
        if (st.gone)
        {
            give_back_raw(st.owner, front.size() - at);
            break;
        }
        if (at < front.size())
        {
            st.rx_head = at;
            st.rxq.push_front(std::move(front));
        }
    }
    while (!fresh.empty())
    {
        // Let go of inside a take: the rest is never read, and is the connection's window again.
        if (st.gone)
        {
            give_back_raw(st.owner, fresh.size());
            break;
        }
        if (!open_for() || !st.rxq.empty())
        {
            st.rxq.emplace_back(fresh);
            break;
        }
        const size_t n = std::min(pull_slice, fresh.size());
        const char* d = fresh.data();
        fresh.remove_prefix(n);
        give(d, n);
    }
    if (st.synth_chunked && st.remote_closed && !st.chunk_end_given && st.rxq.empty() && open_for())
    {
        st.chunk_end_given = true;
        static const char end[] = "0\r\n\r\n";
        h.take(st, end, sizeof end - 1);
    }
    st.pulling = false;
    if (given && !st.gone && st.owner && st.owner->q)
    {
        ngtcp2_conn_extend_max_stream_offset(st.owner->q, st.sid, given);
        ngtcp2_conn_extend_max_offset(st.owner->q, given);
        quic::touch(*st.owner->qc);
    }
    else if (given && st.gone)
        give_back_raw(st.owner, given);
    // Last, since nothing of the stream is read after it: one let go of during this pull is freed now.
    if (!ep.doomed.empty())
    {
        const auto it = std::find_if(ep.doomed.begin(), ep.doomed.end(),
                                     [&st](const std::unique_ptr<stream>& d) { return d.get() == &st; });
        if (it != ep.doomed.end())
            ep.doomed.erase(it);
    }
}

// ─── A stream's answer out ──────────────────────────────────────────────────

namespace
{

// What nghttp3 is handed of a stream's answer when it asks: the chunks it does not have yet,
// from where the last call left off. The bytes stay until the peer acknowledges them, because QUIC may
// have to send them again.
nghttp3_ssize read_data(nghttp3_conn*, int64_t, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags, void*, void* sud)
{
    auto* sp = static_cast<stream*>(sud);
    if (!sp)
    {
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    stream& st = *sp;
    size_t n = 0;
    // The chunks not yet given, from where the last call left off.
    size_t i = st.tx_given_chunks;
    size_t off = st.tx_given_front;
    while (n < veccnt && i < st.tx.size())
    {
        const std::string& ch = st.tx[i];
        if (off < ch.size())
        {
            vec[n].base = reinterpret_cast<uint8_t*>(const_cast<char*>(ch.data())) + off;
            vec[n].len = ch.size() - off;
            st.tx_given += vec[n].len;
            ++n;
        }
        ++i;
        off = 0;
    }
    st.tx_given_chunks = i;
    st.tx_given_front = 0;
    if (st.tx_given == st.tx_total)
    {
        if (st.end_pending)
        {
            *pflags |= NGHTTP3_DATA_FLAG_EOF;
            st.ended = true;
        }
        else if (n == 0)
        {
            st.blocked = true;
            return NGHTTP3_ERR_WOULDBLOCK;
        }
    }
    return static_cast<nghttp3_ssize>(n);
}

}   // namespace

void answer(stream& st, std::string data, bool finish)
{
    if (st.gone || !st.owner || !st.owner->h)
        return;
    conn& hc = *st.owner;
    std::string_view rest = data;
    while (!rest.empty())
    {
        if (st.os == stream::out_state::head)
        {
            st.head_acc.append(rest);
            rest = {};
            const size_t end = st.head_acc.find("\r\n\r\n");
            if (end == std::string::npos)
                break;
            mux::response mr;
            mux::response_head(std::string_view(st.head_acc.data(), end + 2), mr);
            const std::string after = st.head_acc.substr(end + 4);
            st.head_acc.clear();
            std::vector<nghttp3_nv> nva;
            nva.reserve(mr.fields.size() + 1);
            auto nv = [](std::string_view n, std::string_view v)
            {
                return nghttp3_nv{reinterpret_cast<uint8_t*>(const_cast<char*>(n.data())),
                                  reinterpret_cast<uint8_t*>(const_cast<char*>(v.data())), n.size(), v.size(),
                                  NGHTTP3_NV_FLAG_NONE};
            };
            nva.push_back(nv(":status", mr.status));
            for (const auto& [n, v] : mr.fields)
                nva.push_back(nv(n, v));
            if (mr.interim)
                nghttp3_conn_submit_info(hc.h, st.sid, nva.data(), nva.size());
            else
            {
                st.os = mr.chunked ? stream::out_state::dechunk : stream::out_state::body;
                static const nghttp3_data_reader dr{read_data};
                nghttp3_conn_submit_response(hc.h, st.sid, nva.data(), nva.size(), &dr);
                st.submitted = true;
            }
            if (!after.empty())
            {
                data = after;
                rest = data;
            }
            continue;
        }
        if (st.os == stream::out_state::body)
        {
            const size_t n = rest.size();
            if (rest.data() == data.data() && n == data.size())
                st.tx.push_back(std::move(data));
            else
                st.tx.emplace_back(rest);
            st.tx_total += n;
            rest = {};
            break;
        }
        st.dechunk_in.append(rest);
        rest = {};
        std::string_view view = st.dechunk_in;
        std::string out;
        bool unreadable = false;
        for (;;)
        {
            std::string_view piece;
            const chunk_step step = http_chunked_next(st.dechunk, view, piece);
            unreadable = step == chunk_step::bad;
            if (step != chunk_step::payload)
                break;
            out.append(piece);
        }
        // An answer whose chunks cannot be found again is cut off, rather than held while it grows without end.
        if (unreadable)
        {
            st.dechunk_in.clear();
            if (hc.q && !hc.dead())
                ngtcp2_conn_shutdown_stream(hc.q, 0, st.sid, NGHTTP3_H3_INTERNAL_ERROR);
            quic::touch(*hc.qc);
            return;
        }
        st.dechunk_in.erase(0, st.dechunk_in.size() - view.size());
        if (!out.empty())
        {
            st.tx_total += out.size();
            st.tx.push_back(std::move(out));
        }
    }
    // An answer handed over whole -- send_response's, whose end is already decided -- carries the stream's end with
    // its last bytes, in the same packet, instead of in one of its own a turn later; finish_request still follows
    // for the rest. A chunked one ends with its last chunk, which the stream cannot see coming.
    if (finish && st.submitted && st.os == stream::out_state::body)
        st.end_pending = true;
    if (st.submitted && st.blocked)
    {
        st.blocked = false;
        nghttp3_conn_resume_stream(hc.h, st.sid);
    }
    quic::touch(*hc.qc);
}

// The answer is over: the stream carries its end, and a body still coming that it did not need
// is not read.  False when the stream cannot be ended and the host must let go of it instead.
bool answer_end(stream& st)
{
    if (st.gone || !st.owner || !st.owner->h)
        return false;
    conn& hc = *st.owner;
    // An answer with no head cannot end; the host lets go of the stream instead, and gone() resets it as a request
    // cancelled -- HTTP/2's CANCEL.  It was reset here with H3_INTERNAL_ERROR first, whose code won, so a client
    // whose own body stalled past the entrance's --backend-timeout was told the server had failed; and the end is
    // not marked pending, or gone() would take the stream for a whole answer and reset nothing at all.
    if (!st.submitted)
        return false;
    st.end_pending = true;
    // A body still coming that the answer did not need is not read.
    if (!st.remote_closed)
        ngtcp2_conn_shutdown_stream_read(hc.q, 0, st.sid, NGHTTP3_H3_NO_ERROR);
    drop_rx(st);
    if (st.blocked)
    {
        st.blocked = false;
        nghttp3_conn_resume_stream(hc.h, st.sid);
    }
    quic::touch(*hc.qc);
    return true;
}

// The host has let go of its object: the stream is ended toward the client, and forgotten once nothing of its answer
// can be asked for again.
void gone(stream& st)
{
    if (st.gone || !st.owner)
        return;
    conn& hc = *st.owner;
    drop_rx(st);
    st.gone = true;
    // The host's object is gone, so the stream_gone() QUIC's own end of the stream brings resolves to nothing.
    st.user = 0;
    // Bytes nghttp3 was given are read where they lie until the peer acknowledges them, a lost packet's again.
    const bool lent = st.tx_given > st.tx_acked;
    // Ended before its answer did: the client is told the request was cancelled.  An answer whose end was asked for
    // and whose every byte the peer has is no cancel; one the host gives up with bytes still to go is, since nothing
    // hands the rest on and the peer would read an answer cut short as a whole one.
    const bool whole = (st.ended || st.end_pending) && st.tx_acked >= st.tx_total;
    if (!whole && hc.q && !hc.dead())
        ngtcp2_conn_shutdown_stream(hc.q, 0, st.sid, NGHTTP3_H3_REQUEST_CANCELLED);
    // The reset, or the window its unread body gave back, goes out.
    quic::touch(*hc.qc);
    // While they are lent the stream keeps them: QUIC closing the stream, or the connection going, lets it go.
    if (lent)
        return;
    if (hc.h)
        nghttp3_conn_set_stream_user_data(hc.h, st.sid, nullptr);
    if (hc.ep)
        hc.ep->forget(hc, st.sid);
}

// ─── The endpoint a runtime holds ───────────────────────────────────────────

void endpoint_free::operator()(endpoint* e) const
{
    if (!e)
        return;
    // The QUIC endpoint first: its stop tells every connection, and so this application, that it goes.
    e->qe.reset();
    delete e;
}

bool owns_retired(const io_request* req) { return quic::owns_retired(req); }
void completion_retired(io_request* req, int res) { quic::completion_retired(req, res); }

endpoint_ptr open(const options& o, host& h, event_loop& loop, std::string& err)
{
    auto e = endpoint_ptr(new endpoint);
    e->h = &h;
    e->o = o;
    e->o.max_streams = std::max<uint64_t>(o.max_streams, 1);
    e->o.max_conns = std::max<size_t>(o.max_conns, 1);
    quic::options q;
    q.owner = o.owner;
    q.port = o.port;
    q.shard = o.shard;
    q.shards = o.shards;
    q.cert = o.cert;
    q.key = o.key;
    q.ca = o.ca;
    q.bind = o.bind;
    q.who = o.who;
    q.what = "HTTP/3";
    q.max_streams = e->o.max_streams;
    q.max_uni_streams = 3;
    q.max_conns = e->o.max_conns;
    q.max_head = o.max_head;
    q.retry_after = o.retry_after;
    q.cc = o.cc;
    q.inbox_tag = "socketley-h3";
    q.names = o.names;
    q.turned_away = o.turned_away;
    if (o.beside)
    {
        e->mx = std::make_unique<quic::mux>(*e, *o.beside);
        q.what = "HTTP/3 and " + std::string(o.beside->alpn());
    }
    e->qe = quic::open(q, e->mx ? static_cast<quic::app&>(*e->mx) : *e, loop, err);
    if (!e->qe)
        return {};
    // Behind a proxy the port a browser reaches may not be this one; 0 offers HTTP/3 to no one who was not told.
    if (o.advertise)
        e->alt = "h3=\":" + std::to_string(o.advertise) + "\"; ma=86400";
    return e;
}

bool owns(const endpoint& e, const io_request* req) { return e.qe && quic::owns(*e.qe, req); }
void completion(endpoint& e, io_request* req, int res)
{
    if (e.qe)
        quic::completion(*e.qe, req, res);
}
void flush(endpoint& e)
{
    if (e.qe)
        quic::flush(*e.qe);
}
size_t open_conns(const endpoint& e) { return e.qe ? quic::open_conns(*e.qe) : 0; }
quic::counters quic_counted(const endpoint& e) { return e.qe ? quic::counted(*e.qe) : quic::counters{}; }
std::string alt_svc(const endpoint& e) { return e.alt; }
void release(stream& st) { st.user = 0; }

void stop(endpoint& e)
{
    if (e.qe)
        quic::stop(*e.qe);
}

const sockaddr_storage* peer_of(const stream& st) { return st.owner ? &st.owner->qc->remote : nullptr; }
std::string peer_text_of(const stream& st) { return st.owner ? st.owner->qc->peer : std::string(); }

uint64_t room(const stream& st)
{
    if (st.gone || !st.owner || !st.owner->q || st.owner->dead())
        return 0;
    ngtcp2_conn_info ci;
    ngtcp2_conn_get_conn_info(st.owner->q, &ci);
    const uint64_t credit = ngtcp2_conn_get_max_stream_data_left(st.owner->q, st.sid);
    return ci.cwnd + std::min<uint64_t>(ci.cwnd, credit);
}
ssl_st* tls_of(const stream& st) { return st.owner ? st.owner->qc->ssl : nullptr; }

}   // namespace socketley::h3

#else

namespace socketley::h3
{

// What a runtime holds of HTTP/3 whether or not it is built in: an endpoint never opened, a stream never made.
void endpoint_free::operator()(endpoint*) const {}
ssl_st* tls_of(const stream&) { return nullptr; }
uint64_t room(const stream&) { return 0; }
bool owns_retired(const io_request*) { return false; }
void completion_retired(io_request*, int) {}
quic::counters quic_counted(const endpoint&) { return {}; }

}   // namespace socketley::h3

#endif   // SOCKETLEY_HTTP3
