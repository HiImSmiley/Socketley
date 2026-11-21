#include "mesh_link.h"

namespace socketley::mesh
{

link::link(bool dialled, noise::transport t, link_events& ev)
    : m_noise(std::move(t)), m_ev(ev), m_mux(dialled, *this, 4)
{
    m_mux.hello({{"mesh", std::string(upgrade_token)}}, m_plain_out);
    m_stream = m_mux.open("mesh", {}, m_plain_out);
}

bool link::feed(std::string_view cipher)
{
    if (!m_error.empty())
        return false;
    m_plain_in.clear();
    if (!m_noise.open(cipher, m_plain_in))
    {
        m_error = m_noise.error();
        return false;
    }
    if (!m_plain_in.empty() && !m_mux.feed(m_plain_in, m_plain_out))
    {
        m_error = m_mux.error();
        return false;
    }
    return m_error.empty();
}

bool link::take(std::string& out)
{
    if (m_plain_out.empty())
        return true;
    const bool ok = m_noise.seal(m_plain_out, out);
    m_plain_out.clear();
    if (!ok)
        m_error = "the link's keys are used up";
    return ok;
}

void link::send(kind k, std::string_view body)
{
    m_pending += frame(k, body);
    pump();
}

void link::pump()
{
    if (!m_stream || m_pending.empty())
        return;
    const size_t n = m_mux.send(m_stream, m_pending, m_plain_out);
    m_pending.erase(0, n);
}

bool link::send_datagram(uint32_t flow, std::string_view bytes, size_t backlog)
{
    if (backlog + m_plain_out.size() > datagram_queue_limit ||
        !m_mux.datagram(flow, relay_service, bytes, m_plain_out))
    {
        ++datagrams_dropped;
        return false;
    }
    ++datagrams_out;
    return true;
}

void link::ping()
{
    m_mux.ping("mesh....", m_plain_out);
}

void link::goaway(std::string_view why)
{
    m_mux.goaway(why, m_plain_out);
}

void link::on_hello(const tunnel::fields&) {}

void link::on_open(uint32_t stream, std::string_view target, std::string_view)
{
    // One stream of messages from the far side; a second, or one for anything else, is refused.
    if (target != "mesh" || m_their_stream)
    {
        m_mux.reset(stream, tunnel::reset_code::refused, m_plain_out);
        return;
    }
    m_their_stream = stream;
}

void link::on_data(uint32_t stream, std::string_view bytes)
{
    if (stream != m_their_stream)
        return;
    if (!m_reader.feed(bytes))
    {
        m_error = "a message past the largest one taken";
        return;
    }
    m_mux.consumed(stream, bytes.size(), m_plain_out);
    kind k{};
    std::string body;
    while (m_error.empty() && m_reader.next(k, body))
        m_ev.message(*this, k, body);
}

void link::on_close(uint32_t stream)
{
    if (stream == m_their_stream)
        m_mux.close(stream, m_plain_out);
}

void link::on_reset(uint32_t stream, tunnel::reset_code)
{
    if (stream == m_stream)
    {
        m_error = "the far side refused this side's messages";
        m_stream = 0;
    }
}

void link::on_window(uint32_t stream)
{
    if (stream == m_stream)
        pump();
}

void link::on_pong(std::string_view) {}

void link::on_goaway(std::string_view why)
{
    m_ev.goaway(*this, why);
}

void link::on_datagram(uint32_t flow, std::string_view service, std::string_view bytes)
{
    if (service != relay_service)
        return;
    ++datagrams_in;
    m_ev.datagram(*this, flow, bytes);
}

}   // namespace socketley::mesh
