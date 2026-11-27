#include "derp_client.h"

#include <cstring>

#include "../crypto/nacl_box.h"
#include "../util/random_id.h"

namespace socketley::derp
{

bool client_session::feed(std::string_view in, std::string& out)
{
    if (!m_reader.feed(in))
        return false;
    frame t{};
    std::string_view p;
    while (m_reader.next(t, p))
    {
        if (!m_keyed)
        {
            // The server's key behind the magic, answered with this client's info in a box for that key.
            if (t != frame::server_key || p.size() < magic.size() + m_server.size() || !p.starts_with(magic))
                return false;
            std::memcpy(m_server.data(), p.data() + magic.size(), m_server.size());
            m_keyed = true;
            crypto::nacl::nonce n{};
            std::string sealed;
            if (!random_bytes(n.data(), n.size()) ||
                !crypto::nacl::box(m_self.priv, m_server, n, "{\"version\":2,\"CanAckPings\":true}", sealed))
                return false;
            std::string body(key_view(m_self.pub));
            body.append(reinterpret_cast<const char*>(n.data()), n.size());
            write_frame(out, frame::client_info, body, sealed);
            continue;
        }
        switch (t)
        {
            case frame::server_info:
            {
                crypto::nacl::nonce n{};
                std::string info;
                if (p.size() < n.size() + crypto::nacl::overhead)
                    return false;
                std::memcpy(n.data(), p.data(), n.size());
                if (!crypto::nacl::box_open(m_self.priv, m_server, n, p.substr(n.size()), info))
                    return false;
                m_ready = true;
                break;
            }
            case frame::recv_packet:
            {
                noise::key from{};
                if (p.size() < from.size())
                    return false;
                std::memcpy(from.data(), p.data(), from.size());
                m_ev.derp_received(from, p.substr(from.size()));
                break;
            }
            case frame::peer_gone:
            {
                noise::key peer{};
                if (p.size() < peer.size())
                    return false;
                std::memcpy(peer.data(), p.data(), peer.size());
                m_ev.derp_peer_gone(peer, p.size() > peer.size() ? static_cast<uint8_t>(p[peer.size()]) : gone_disconnected);
                break;
            }
            case frame::ping:
                if (p.size() != 8)
                    return false;
                write_frame(out, frame::pong, p);
                break;
            case frame::pong:
                ++m_pongs;
                break;
            default:
                break;
        }
    }
    return !m_reader.bad();
}

bool client_session::send(const noise::key& to, std::string_view bytes, std::string& out) const
{
    if (!m_keyed || bytes.size() > max_packet)
        return false;
    write_frame(out, frame::send_packet, key_view(to), bytes);
    return true;
}

void client_session::ping(std::string_view eight, std::string& out) const
{
    write_frame(out, frame::ping, eight.substr(0, 8));
}

}   // namespace socketley::derp
