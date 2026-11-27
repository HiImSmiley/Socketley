#include "derp_server.h"

#include <cstring>

#include "../crypto/nacl_box.h"
#include "../util/random_id.h"

namespace socketley::derp
{

void server_session::begin(std::string& out)
{
    write_frame(out, frame::server_key, magic, key_view(m_server.pub));
}

bool server_session::feed(std::string_view in, std::string& out)
{
    // A session that refused a frame stays refused, so nothing after it is taken while its connection closes.
    if (m_broken || !m_reader.feed(in))
        return m_broken = true, false;
    frame t{};
    std::string_view p;
    while (m_reader.next(t, p))
        if (!frame_in(t, p, out))
            return m_broken = true, false;
    if (m_reader.bad())
        m_broken = true;
    return !m_broken;
}

bool server_session::frame_in(frame t, std::string_view p, std::string& out)
{
    if (!m_ready)
    {
        // Nothing before the client's info: its key, a nonce, and a box of this server's that holds JSON.
        if (t != frame::client_info || p.size() < noise::key{}.size() + crypto::nacl::nonce_bytes + crypto::nacl::overhead)
            return false;
        std::memcpy(m_client.data(), p.data(), m_client.size());
        crypto::nacl::nonce n{};
        std::memcpy(n.data(), p.data() + m_client.size(), n.size());
        std::string info;
        if (!crypto::nacl::box_open(m_server.priv, m_client, n, p.substr(m_client.size() + n.size()), info))
            return false;
        // The two words of it this server acts on; the rest is the client's own.
        m_acks_pings = info.find("\"CanAckPings\":true") != std::string::npos;
        if (!m_ev.derp_admit(*this))
            return false;
        m_ready = true;
        crypto::nacl::nonce mine{};
        std::string sealed;
        if (!random_bytes(mine.data(), mine.size()) ||
            !crypto::nacl::box(m_server.priv, m_client, mine, "{\"version\":2}", sealed))
            return false;
        write_frame(out, frame::server_info, std::string_view(reinterpret_cast<const char*>(mine.data()), mine.size()), sealed);
        return true;
    }
    switch (t)
    {
        case frame::send_packet:
        {
            noise::key to{};
            if (p.size() < to.size() || p.size() - to.size() > max_packet)
                return false;
            std::memcpy(to.data(), p.data(), to.size());
            m_ev.derp_packet(*this, to, p.substr(to.size()));
            return true;
        }
        case frame::ping:
            if (p.size() != 8)
                return false;
            write_frame(out, frame::pong, p);
            return true;
        case frame::note_preferred:
            if (p.size() != 1)
                return false;
            m_preferred = p[0] != 0;
            return true;
        // A relay among relays, which this server is to no client: asked for, the session ends.
        case frame::watch_conns:
        case frame::close_peer:
        case frame::forward_packet:
            return false;
        // Anything else is a frame of a later version, passed over.
        default:
            return true;
    }
}

void server_session::deliver(const noise::key& from, std::string_view bytes, std::string& out) const
{
    write_frame(out, frame::recv_packet, key_view(from), bytes);
}

void server_session::peer_gone(const noise::key& peer, uint8_t why, std::string& out) const
{
    const char reason = static_cast<char>(why);
    write_frame(out, frame::peer_gone, key_view(peer), std::string_view(&reason, 1));
}

void server_session::keep_alive(std::string& out) const
{
    write_frame(out, frame::keep_alive, {});
}

}   // namespace socketley::derp
