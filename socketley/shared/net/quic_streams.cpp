#include "quic_streams.h"

#if SOCKETLEY_HTTP3

namespace socketley::quic
{

struct streams::sconn final : app_conn
{
    std::map<int64_t, stream> streams;
    size_t peer_bidi{0};
    // Where next() starts, so one busy stream does not keep the others waiting.
    int64_t turn{-1};
    // The user's own, freed first.
    std::unique_ptr<app_conn> user;
    ~sconn() override { user.reset(); }
};

streams::streams(stream_user& u, stream_options o) : m_u(u), m_o(std::move(o)) {}

streams::sconn* streams::of(const conn& c)
{
    return static_cast<sconn*>(c.app.get());
}

streams::stream* streams::find(const conn& c, int64_t sid) const
{
    sconn* s = of(c);
    if (!s)
        return nullptr;
    const auto it = s->streams.find(sid);
    return it == s->streams.end() ? nullptr : &it->second;
}

bool streams::peer_stream(const conn& c, int64_t sid)
{
    // RFC 9000 2.1: the low bit says who opened a stream (0 the client), the next whether it is one way.
    const bool server = ngtcp2_conn_is_server(c.q) != 0;
    return ((sid & 0x1) == 0) == server;
}

void streams::set_state(conn& c, std::unique_ptr<app_conn> s)
{
    if (sconn* sc = of(c))
        sc->user = std::move(s);
}

app_conn* streams::state_of(const conn& c)
{
    sconn* sc = of(c);
    return sc ? sc->user.get() : nullptr;
}

bool streams::ready(conn& c)
{
    if (c.app)
        return true;
    c.app = std::make_unique<sconn>();
    ++m_c.conns;
    return m_u.opened(c);
}

int64_t streams::data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin)
{
    sconn* s = of(c);
    if (!s || c.closing)
        return static_cast<int64_t>(n);
    auto it = s->streams.find(sid);
    if (it == s->streams.end())
    {
        // A stream of the peer's seen for the first time: taken by the options, or stopped.
        const bool uni = (sid & 0x2) != 0;
        const bool take = peer_stream(c, sid) && (uni ? m_o.peer_uni
                                                      : (m_o.max_peer_bidi == 0 || s->peer_bidi < m_o.max_peer_bidi));
        if (!take)
        {
            ++m_c.refused;
            ngtcp2_conn_shutdown_stream(c.q, 0, sid, m_o.refuse_code);
            touch(c);
            return static_cast<int64_t>(n);
        }
        it = s->streams.emplace(sid, stream{}).first;
        it->second.peer = true;
        // One way: nothing of this side's is ever written on it.
        it->second.shut = uni;
        if (!uni)
            ++s->peer_bidi;
        ++m_c.streams;
    }
    m_c.bytes_in += n;
    if (it->second.stopped)
        return static_cast<int64_t>(n);
    // What the user gives back now may be more than these bytes: what it kept owed before, given with them.
    return static_cast<int64_t>(m_u.data(c, sid, d, n, fin));
}

int streams::acked(conn& c, int64_t sid, uint64_t n)
{
    stream* st = find(c, sid);
    if (!st)
        return 0;
    st->acked += n;
    while (!st->tx.empty() && st->acked >= st->tx.front().size())
    {
        const size_t len = st->tx.front().size();
        st->acked -= len;
        st->given -= len;
        st->queued -= len;
        st->tx.pop_front();
    }
    const size_t left = st->queued - st->acked;
    if (st->was_full && left < m_o.high_water / 2)
    {
        st->was_full = false;
        m_u.writable(c, sid);
    }
    // The user may have ended the stream meanwhile; it is looked up again.
    if (left == 0 && find(c, sid))
        m_u.drained(c, sid);
    return 0;
}

int streams::closed(conn& c, int64_t sid, bool, uint64_t, bool, uint64_t)
{
    sconn* s = of(c);
    if (!s)
        return 0;
    const auto it = s->streams.find(sid);
    if (it == s->streams.end())
    {
        // A refused one of the peer's both ways: one more it may open, as a finished one is.
        if (peer_stream(c, sid) && (sid & 0x2) == 0 && ngtcp2_conn_is_server(c.q))
            ngtcp2_conn_extend_max_streams_bidi(c.q, 1);
        return 0;
    }
    const bool peer_bidi = it->second.peer && (sid & 0x2) == 0;
    s->streams.erase(it);
    if (peer_bidi)
    {
        --s->peer_bidi;
        ngtcp2_conn_extend_max_streams_bidi(c.q, 1);
    }
    else if (peer_stream(c, sid))
        ngtcp2_conn_extend_max_streams_uni(c.q, 1);
    m_u.stream_closed(c, sid);
    return 0;
}

int streams::stopped(conn& c, int64_t sid)
{
    stream* st = find(c, sid);
    if (!st || st->stopped)
        return 0;
    st->stopped = true;
    ++m_c.resets;
    m_u.reset(c, sid);
    return 0;
}

void streams::more_streams(conn& c, uint64_t)
{
    if (of(c))
        m_u.more_streams(c);
}

int streams::unblocked(conn& c, int64_t sid)
{
    if (stream* st = find(c, sid))
        st->blocked = false;
    return 0;
}

int64_t streams::next(conn& c, int64_t& sid, bool& fin, vec* v, size_t n)
{
    sconn* s = of(c);
    if (!s || n == 0 || s->streams.empty())
        return 0;
    // From the stream after the one served last, round the map.
    auto start = s->streams.upper_bound(s->turn);
    for (size_t k = 0; k < s->streams.size(); ++k, ++start)
    {
        if (start == s->streams.end())
            start = s->streams.begin();
        stream& st = start->second;
        if (st.blocked || st.shut || st.stopped || st.fin_sent)
            continue;
        const bool more = st.given < st.queued;
        if (!more && !st.fin_queued)
            continue;
        size_t skip = static_cast<size_t>(st.given), cnt = 0;
        bool all = true;
        for (std::string& b : st.tx)
        {
            if (skip >= b.size())
            {
                skip -= b.size();
                continue;
            }
            if (cnt == n)
            {
                all = false;
                break;
            }
            v[cnt].base = reinterpret_cast<uint8_t*>(b.data()) + skip;
            v[cnt].len = b.size() - skip;
            skip = 0;
            ++cnt;
        }
        sid = start->first;
        fin = st.fin_queued && all;
        s->turn = start->first;
        return static_cast<int64_t>(cnt);
    }
    return 0;
}

void streams::blocked(conn& c, int64_t sid)
{
    if (stream* st = find(c, sid))
        st->blocked = true;
}

void streams::shut_write(conn& c, int64_t sid)
{
    if (stream* st = find(c, sid))
        st->shut = true;
}

int streams::wrote(conn& c, int64_t sid, uint64_t n)
{
    stream* st = find(c, sid);
    if (!st)
        return 0;
    st->given += n;
    m_c.bytes_out += n;
    // The FIN went with the last byte (or alone after it).
    if (st->fin_queued && st->given >= st->queued)
        st->fin_sent = true;
    return 0;
}

bool streams::open_streams(const conn& c) const
{
    const sconn* s = of(c);
    return s && !s->streams.empty();
}

void streams::gone(conn& c)
{
    sconn* s = of(c);
    if (!s)
        return;
    m_u.closed(c);
    s->streams.clear();
    s->user.reset();
}

bool streams::write(conn& c, int64_t sid, std::string bytes)
{
    stream* st = find(c, sid);
    if (!st || st->shut || st->stopped || st->fin_queued || c.dead)
        return false;
    if (bytes.empty())
        return true;
    st->queued += bytes.size();
    st->tx.push_back(std::move(bytes));
    if (st->queued - st->acked >= m_o.high_water)
        st->was_full = true;
    touch(c);
    return true;
}

bool streams::full(const conn& c, int64_t sid) const
{
    const stream* st = find(c, sid);
    return st && st->queued - st->acked >= m_o.high_water;
}

size_t streams::unacked(const conn& c, int64_t sid) const
{
    const stream* st = find(c, sid);
    return st ? static_cast<size_t>(st->queued - st->acked) : 0;
}

void streams::finish(conn& c, int64_t sid)
{
    stream* st = find(c, sid);
    if (!st || st->fin_queued || st->shut || st->stopped || c.dead)
        return;
    st->fin_queued = true;
    touch(c);
}

void streams::reset(conn& c, int64_t sid, uint64_t code)
{
    stream* st = find(c, sid);
    if (!st || c.dead)
        return;
    st->stopped = true;
    st->tx.clear();
    st->queued = st->given = st->acked = 0;
    ngtcp2_conn_shutdown_stream(c.q, 0, sid, code);
    touch(c);
}

void streams::give(conn& c, int64_t sid, size_t n)
{
    if (n == 0 || c.dead || !find(c, sid))
        return;
    ngtcp2_conn_extend_max_stream_offset(c.q, sid, n);
    ngtcp2_conn_extend_max_offset(c.q, n);
    touch(c);
}

int64_t streams::open(conn& c)
{
    sconn* s = of(c);
    if (!s || c.dead || c.closing)
        return -1;
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c.q, &sid, nullptr) != 0)
        return -1;
    s->streams.emplace(sid, stream{});
    ++m_c.streams;
    return sid;
}

size_t streams::open_count(const conn& c) const
{
    const sconn* s = of(c);
    return s ? s->streams.size() : 0;
}

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
