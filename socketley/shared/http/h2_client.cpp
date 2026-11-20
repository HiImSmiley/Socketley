#include "h2_client.h"

#include <algorithm>
#include <charconv>

namespace socketley::h2
{

namespace
{

// The window this side gives each stream and the connection: a DNS answer is at most 65535 bytes.
constexpr uint32_t client_stream_window = 1u << 20;

}   // namespace

client::client()
{
    m_out.append(preface);
    put_settings(m_out, {{ENABLE_PUSH, 0}, {INITIAL_WINDOW_SIZE, client_stream_window}, {MAX_CONCURRENT_STREAMS, 0}});
    // The connection's window raised to what the streams together may bring.
    put_window_update(m_out, 0, conn_window - default_window);
    m_s.recv_avail = conn_window;
}

bool client::open_for_more() const
{
    return !m_dead && !m_s.peer_goaway && m_next_sid < 0x7fffffff && m_s.streams.size() < m_peer_max_streams;
}

uint32_t client::request(std::string_view method, std::string_view authority, std::string_view path,
                         const std::vector<std::pair<std::string_view, std::string_view>>& headers,
                         std::string_view body)
{
    if (!open_for_more())
        return 0;
    const uint32_t sid = m_next_sid;
    m_next_sid += 2;
    std::string block;
    hpack::encode(block, ":method", method);
    hpack::encode(block, ":scheme", "https");
    hpack::encode(block, ":authority", authority);
    hpack::encode(block, ":path", path);
    for (const auto& [n, v] : headers)
        hpack::encode(block, n, v);
    client_stream& cs = m_s.streams[sid];
    cs.st.sid = sid;
    cs.st.send_win = m_s.peer_init_win;
    cs.st.recv_avail = client_stream_window;
    put_header_block(cs.st.hdr, sid, block, body.empty(), m_s.peer_max_frame);
    cs.st.tx.assign(body);
    cs.st.end_pending = !body.empty();
    enqueue(m_s, cs.st);
    pump();
    return sid;
}

void client::cancel(uint32_t sid)
{
    const auto it = m_s.streams.find(sid);
    if (it == m_s.streams.end())
        return;
    if (!it->second.st.reset)
        put_rst(m_s.ctl, sid, CANCEL);
    m_s.streams.erase(it);
    pump();
}

// Each stream's head, then as much of its body as the windows allow, in turn.
void client::pump()
{
    m_out += m_s.ctl;
    m_s.ctl.clear();
    while (!m_s.rr.empty())
    {
        const uint32_t sid = m_s.rr.front();
        m_s.rr.pop_front();
        const auto it = m_s.streams.find(sid);
        if (it == m_s.streams.end())
            continue;
        stream& st = it->second.st;
        st.queued = false;
        if (!st.hdr.empty())
        {
            m_out += st.hdr;
            st.hdr.clear();
        }
        while (st.tx_left() > 0 && st.send_win > 0 && m_s.send_win > 0)
        {
            const size_t n = std::min<size_t>({st.tx_left(), static_cast<size_t>(st.send_win),
                                               static_cast<size_t>(m_s.send_win), m_s.peer_max_frame});
            const bool last = n == st.tx_left();
            put_data(m_out, sid, std::string_view(st.tx).substr(st.tx_off, n), last);
            st.tx_off += n;
            st.send_win -= static_cast<int64_t>(n);
            m_s.send_win -= static_cast<int64_t>(n);
        }
        if (st.tx_left() > 0)
            m_blocked.push_back(sid);
        else
        {
            st.local_closed = true;
            st.end_pending = false;
        }
    }
}

std::string client::take_out()
{
    std::string o;
    o.swap(m_out);
    return o;
}

std::vector<client::done> client::take_done()
{
    std::vector<done> d;
    d.swap(m_done);
    return d;
}

void client::finish(uint32_t sid, bool ok)
{
    const auto it = m_s.streams.find(sid);
    if (it == m_s.streams.end())
        return;
    done d;
    d.sid = sid;
    d.status = ok ? it->second.status : 0;
    if (ok)
        d.body = std::move(it->second.body);
    m_done.push_back(std::move(d));
    m_s.streams.erase(it);
}

void client::fail_all()
{
    std::vector<uint32_t> ids;
    for (const auto& [sid, e] : m_s.streams)
        ids.push_back(sid);
    std::sort(ids.begin(), ids.end());
    for (uint32_t sid : ids)
        finish(sid, false);
    m_dead = true;
}

bool client::feed(std::string_view in)
{
    if (m_dead)
        return false;
    m_in.append(in);
    size_t at = 0;
    while (m_in.size() - at >= head_len)
    {
        const frame_head h = parse_head(m_in.data() + at);
        // This side announced no larger frame than the default.
        if (h.len > default_frame)
        {
            fail_all();
            return false;
        }
        if (m_in.size() - at - head_len < h.len)
            break;
        const std::string_view payload(m_in.data() + at + head_len, h.len);
        at += head_len + h.len;
        if (!frame(h, payload))
        {
            put_goaway(m_out, 0, PROTOCOL_ERROR);
            fail_all();
            return false;
        }
    }
    m_in.erase(0, at);
    pump();
    return true;
}

bool client::headers_done(uint32_t sid, std::string_view block, bool end_stream)
{
    std::vector<hpack::header> fields;
    // The table is the connection's, so a block is decoded even for a stream no longer wanted.
    const auto r = m_s.dec.decode(block, fields, header_list_max);
    if (r == hpack::decoder::result::error)
        return false;
    const auto it = m_s.streams.find(sid);
    if (it == m_s.streams.end())
        return true;
    client_stream& cs = it->second;
    if (!cs.head_done)
    {
        for (const auto& f : fields)
            if (f.name == ":status")
            {
                int st = 0;
                std::from_chars(f.value.data(), f.value.data() + f.value.size(), st);
                cs.status = st;
            }
        // An informational answer (1xx) is followed by the real one.
        if (cs.status >= 200)
            cs.head_done = true;
        else
            cs.status = 0;
    }
    if (end_stream)
        finish(sid, cs.head_done);
    return true;
}

bool client::frame(const frame_head& h, std::string_view payload)
{
    // Nothing may come between a header block's frames.
    if (m_cont_sid && (h.type != CONTINUATION || h.sid != m_cont_sid))
        return false;
    switch (h.type)
    {
        case SETTINGS:
        {
            if (h.sid != 0 || (h.flags & ACK ? h.len != 0 : h.len % 6 != 0))
                return false;
            if (h.flags & ACK)
                return true;
            for (size_t i = 0; i + 6 <= payload.size(); i += 6)
            {
                const uint16_t id = static_cast<uint16_t>(static_cast<uint8_t>(payload[i]) << 8 | static_cast<uint8_t>(payload[i + 1]));
                const uint32_t v = rd32(payload.data() + i + 2);
                if (id == INITIAL_WINDOW_SIZE)
                {
                    if (v > max_window)
                        return false;
                    const int64_t delta = static_cast<int64_t>(v) - m_s.peer_init_win;
                    for (auto& [sid, e] : m_s.streams)
                        e.st.send_win += delta;
                    m_s.peer_init_win = v;
                }
                else if (id == MAX_FRAME_SIZE)
                {
                    if (v < default_frame || v > 0xffffff)
                        return false;
                    m_s.peer_max_frame = v;
                }
                else if (id == MAX_CONCURRENT_STREAMS)
                    m_peer_max_streams = std::min<uint32_t>(v, 1000);
            }
            m_s.got_settings = true;
            put_settings_ack(m_s.ctl);
            for (uint32_t sid : std::exchange(m_blocked, {}))
                if (auto it = m_s.streams.find(sid); it != m_s.streams.end())
                    enqueue(m_s, it->second.st);
            return true;
        }
        case PING:
            if (h.len != 8 || h.sid != 0)
                return false;
            if (!(h.flags & ACK))
                put_ping_ack(m_s.ctl, payload);
            return true;
        case WINDOW_UPDATE:
        {
            if (h.len != 4)
                return false;
            const uint32_t inc = rd32(payload.data()) & 0x7fffffffu;
            if (inc == 0)
                return h.sid != 0;
            if (h.sid == 0)
            {
                m_s.send_win += inc;
                if (m_s.send_win > max_window)
                    return false;
            }
            else if (auto it = m_s.streams.find(h.sid); it != m_s.streams.end())
                it->second.st.send_win += inc;
            for (uint32_t sid : std::exchange(m_blocked, {}))
                if (auto it = m_s.streams.find(sid); it != m_s.streams.end())
                    enqueue(m_s, it->second.st);
            return true;
        }
        case GOAWAY:
        {
            if (h.len < 8)
                return false;
            const uint32_t last = rd32(payload.data()) & 0x7fffffffu;
            m_s.peer_goaway = true;
            // Streams the server never took fail now; the ones it took are still answered.
            std::vector<uint32_t> gone;
            for (const auto& [sid, e] : m_s.streams)
                if (sid > last)
                    gone.push_back(sid);
            for (uint32_t sid : gone)
                finish(sid, false);
            return true;
        }
        case RST_STREAM:
            if (h.len != 4 || h.sid == 0)
                return false;
            finish(h.sid, false);
            return true;
        case HEADERS:
        {
            if (h.sid == 0 || (h.sid & 1) == 0)
                return false;
            std::string_view p = payload;
            if (!unpad(h, p))
                return false;
            if (!(h.flags & END_HEADERS))
            {
                m_cont_sid = h.sid;
                m_cont_end = h.flags & END_STREAM;
                m_cont.assign(p);
                return true;
            }
            return headers_done(h.sid, p, h.flags & END_STREAM);
        }
        case CONTINUATION:
        {
            if (!m_cont_sid || h.sid != m_cont_sid)
                return false;
            m_cont.append(payload);
            if (m_cont.size() > block_max)
                return false;
            if (!(h.flags & END_HEADERS))
                return true;
            const uint32_t sid = std::exchange(m_cont_sid, 0);
            const std::string block = std::move(m_cont);
            m_cont.clear();
            return headers_done(sid, block, m_cont_end);
        }
        case DATA:
        {
            if (h.sid == 0)
                return false;
            std::string_view p = payload;
            if (!unpad(h, p))
                return false;
            // The whole frame counts against the windows, padding and all, and is given back at once: a DNS answer
            // is taken whole by the caller.
            m_s.recv_avail -= h.len;
            if (m_s.recv_avail < 0)
                return false;
            if (h.len)
            {
                put_window_update(m_s.ctl, 0, h.len);
                m_s.recv_avail += h.len;
            }
            const auto it = m_s.streams.find(h.sid);
            if (it == m_s.streams.end())
                return true;
            client_stream& cs = it->second;
            if (!cs.head_done || cs.body.size() + p.size() > body_max)
            {
                put_rst(m_s.ctl, h.sid, PROTOCOL_ERROR);
                cs.st.reset = true;
                finish(h.sid, false);
                return true;
            }
            cs.body.append(p);
            if (h.flags & END_STREAM)
                finish(h.sid, true);
            else if (h.len)
                put_window_update(m_s.ctl, h.sid, h.len);
            return true;
        }
        case PUSH_PROMISE:
            // Push was turned off in this side's SETTINGS.
            return false;
        default:
            // PRIORITY and types this side does not know are ignored (RFC 9113 4.1).
            return true;
    }
}

}   // namespace socketley::h2
