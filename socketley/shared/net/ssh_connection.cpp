#include "ssh_connection.h"

#include <algorithm>

#include "../util/byte_codec.h"

namespace socketley::ssh
{

namespace
{

// What a client may send before the window is given back, and the most one data message carries.
constexpr uint32_t local_window = 2u << 20;
constexpr uint32_t local_max_packet = 256u << 10;
// The window is given back once this much of it was taken.
constexpr uint32_t give_back_at = 512u << 10;
constexpr size_t max_channels = 10;

}   // namespace

void channel_out::send(std::string_view data)
{
    const auto it = m_c.m_channels.find(m_id);
    if (it == m_c.m_channels.end() || it->second.exit_pending || data.empty())
        return;
    auto& ch = it->second;
    // With nothing ahead of it, what the window takes is sealed from the program's own bytes, not kept first.
    if (ch.waiting.empty() && ch.waiting_err.empty() && !ch.closed_sent)
        data.remove_prefix(m_c.put(ch, false, data));
    if (!data.empty())
        ch.waiting.append(data);
    m_c.flush(m_id, ch);
}

void channel_out::send_stderr(std::string_view data)
{
    const auto it = m_c.m_channels.find(m_id);
    if (it == m_c.m_channels.end() || it->second.exit_pending || data.empty())
        return;
    it->second.waiting_err.append(data);
    m_c.flush(m_id, it->second);
}

void channel_out::exit(uint32_t status)
{
    const auto it = m_c.m_channels.find(m_id);
    if (it == m_c.m_channels.end() || it->second.exit_pending)
        return;
    it->second.exit_pending = true;
    it->second.ended = true;
    it->second.exit_status = status;
    m_c.flush(m_id, it->second);
}

size_t channel_out::pending() const
{
    const auto it = m_c.m_channels.find(m_id);
    return it == m_c.m_channels.end() ? 0 : it->second.waiting.size() + it->second.waiting_err.size();
}

connection_layer::connection_layer(transport& t, app_maker make) : m_t(t), m_make(std::move(make))
{
}

connection_layer::~connection_layer()
{
    // The programs go before what they write to.
    for (auto& [id, ch] : m_channels)
        ch.app.reset();
}

size_t connection_layer::put(channel& ch, bool err, std::string_view data)
{
    size_t at = 0;
    while (at < data.size() && ch.remote_window > 0)
    {
        const size_t n = std::min<size_t>({data.size() - at, ch.remote_window, ch.remote_max});
        // The message's type, channel, stderr's code and the data's length; the data itself is sealed where it lies.
        char head[13];
        head[0] = static_cast<char>(err ? msg_channel_extended_data : msg_channel_data);
        bytes::store_be32(head + 1, ch.remote);
        size_t h = 5;
        if (err)
        {
            bytes::store_be32(head + h, 1);
            h += 4;
        }
        bytes::store_be32(head + h, static_cast<uint32_t>(n));
        h += 4;
        m_t.send(std::string_view(head, h), data.substr(at, n));
        ch.remote_window -= static_cast<uint32_t>(n);
        at += n;
    }
    return at;
}

void connection_layer::flush(uint32_t id, channel& ch)
{
    if (ch.closed_sent)
        return;
    // stderr first: it is short (a refusal), and says why before the end.
    for (in_buffer* buf : {&ch.waiting_err, &ch.waiting})
    {
        // Taken by an offset: a program's MiB backlog sent a window at a time was moved down once per window.
        buf->consume(put(ch, buf == &ch.waiting_err, buf->view()));
    }
    if (ch.exit_pending && ch.waiting.empty() && ch.waiting_err.empty() && !ch.eof_sent)
    {
        wire_writer s;
        s.byte(msg_channel_request);
        s.u32(ch.remote);
        s.string("exit-status");
        s.boolean(false);
        s.u32(ch.exit_status);
        m_t.send(s.out());
        wire_writer e;
        e.byte(msg_channel_eof);
        e.u32(ch.remote);
        m_t.send(e.out());
        ch.eof_sent = true;
        close(id, ch);
    }
}

void connection_layer::close(uint32_t, channel& ch)
{
    if (ch.closed_sent)
        return;
    wire_writer w;
    w.byte(msg_channel_close);
    w.u32(ch.remote);
    m_t.send(w.out());
    ch.closed_sent = true;
}

void connection_layer::pump()
{
    for (auto& [id, ch] : m_channels)
    {
        if (ch.closed_sent || ch.consumed < give_back_at || (ch.app && ch.app->busy()))
            continue;
        wire_writer w;
        w.byte(msg_channel_window_adjust);
        w.u32(ch.remote);
        w.u32(ch.consumed);
        m_t.send(w.out());
        ch.local_window += ch.consumed;
        ch.consumed = 0;
    }
}

bool connection_layer::take(std::string_view payload)
{
    if (payload.empty())
        return false;
    const uint8_t type = static_cast<uint8_t>(payload[0]);
    wire_reader r(payload.substr(1));
    const auto bad = [this](std::string_view why)
    {
        m_t.disconnect(disconnect_protocol_error, why);
        return false;
    };
    switch (type)
    {
        case msg_global_request:
        {
            r.string(256);
            const bool want = r.boolean();
            // Forwarding, keepalives and the rest: none taken.
            if (want)
            {
                const char f = static_cast<char>(msg_request_failure);
                m_t.send(std::string_view(&f, 1));
            }
            return true;
        }
        case msg_channel_open:
        {
            const std::string_view kind = r.string(64);
            const uint32_t sender = r.u32();
            const uint32_t window = r.u32();
            const uint32_t max = r.u32();
            if (!r.ok())
                return bad("malformed channel open");
            if (kind != "session" || m_channels.size() >= max_channels || max == 0)
            {
                wire_writer w;
                w.byte(msg_channel_open_failure);
                w.u32(sender);
                w.u32(kind != "session" ? 1u : 4u);   // administratively prohibited, resource shortage
                w.string(kind != "session" ? "only session channels are served" : "too many channels");
                w.string("");
                m_t.send(w.out());
                return true;
            }
            const uint32_t id = m_next++;
            channel& ch = m_channels[id];
            ch.remote = sender;
            ch.remote_window = window;
            ch.remote_max = std::min(max, local_max_packet);
            ch.local_window = local_window;
            ch.out = std::make_unique<channel_out>(*this, id);
            wire_writer w;
            w.byte(msg_channel_open_confirmation);
            w.u32(sender);
            w.u32(id);
            w.u32(local_window);
            w.u32(local_max_packet);
            m_t.send(w.out());
            return true;
        }
        default:
            break;
    }
    if (type < msg_channel_window_adjust || type > msg_channel_failure)
    {
        m_t.unimplemented(0);
        return true;
    }
    const uint32_t id = r.u32();
    const auto it = m_channels.find(id);
    if (!r.ok() || it == m_channels.end())
        return bad("no such channel");
    auto& ch = it->second;
    switch (type)
    {
        case msg_channel_window_adjust:
        {
            const uint64_t grown = static_cast<uint64_t>(ch.remote_window) + r.u32();
            ch.remote_window = static_cast<uint32_t>(std::min<uint64_t>(grown, 0xFFFFFFFFu));
            flush(id, ch);
            if (ch.app && ch.waiting.size() < (1u << 20))
                ch.app->drained();
            return r.ok() || bad("malformed window adjust");
        }
        case msg_channel_data:
        case msg_channel_extended_data:
        {
            if (type == msg_channel_extended_data)
                r.u32();
            const std::string_view data = r.string(local_max_packet);
            if (!r.ok() || data.size() > ch.local_window)
                return bad("channel data past its window");
            ch.local_window -= static_cast<uint32_t>(data.size());
            ch.consumed += static_cast<uint32_t>(data.size());
            if (type == msg_channel_data && ch.ended)
                ++m_data_after_end;
            else if (type == msg_channel_data && ch.app && !ch.eof_sent)
                ch.app->data(data);
            pump();
            return true;
        }
        case msg_channel_eof:
            if (ch.app && !ch.ended)
                ch.app->eof();
            return true;
        case msg_channel_close:
            close(id, ch);
            ch.app.reset();
            m_channels.erase(id);
            return true;
        case msg_channel_request:
            return request(id, ch, r.rest());
        default:
            // SUCCESS and FAILURE to requests of the server's: it sends none that wants a reply.
            return true;
    }
}

bool connection_layer::request(uint32_t id, channel& ch, std::string_view rest)
{
    wire_reader r(rest);
    const std::string_view kind = r.string(64);
    const bool want = r.boolean();
    std::string arg;
    if (kind == "subsystem" || kind == "exec")
        arg.assign(r.string(4096));
    if (!r.ok())
    {
        m_t.disconnect(disconnect_protocol_error, "malformed channel request");
        return false;
    }
    bool ok = false;
    bool shell = false;
    if ((kind == "subsystem" || kind == "exec") && !ch.app)
    {
        ch.app = m_make(kind, arg, *ch.out);
        ok = ch.app != nullptr;
    }
    else if (kind == "shell" && !ch.app)
        ok = shell = true;
    if (want)
    {
        wire_writer w;
        w.byte(ok ? msg_channel_success : msg_channel_failure);
        w.u32(ch.remote);
        m_t.send(w.out());
    }
    if (shell)
    {
        ch.out->send_stderr("This server offers file transfer (SFTP and SCP) only, and no shell.\r\n");
        ch.out->exit(1);
    }
    (void)id;
    return true;
}

}   // namespace socketley::ssh
