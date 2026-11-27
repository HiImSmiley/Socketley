#pragma once
// One DERP client as its server sees it: the server's key sent, the client's info opened, and from there its frames
// taken and written.  Pure: the connection's bytes in, events and bytes out; who a packet is for and whether the
// client may be here at all is the owner's to say.
#include <cstdint>
#include <string>
#include <string_view>

#include "derp_codec.h"

namespace socketley::derp
{

class server_session;

class server_events
{
public:
    virtual ~server_events() = default;
    // The client proved its key and said its info; false refuses it, and the session ends.
    virtual bool derp_admit(server_session& s) = 0;
    // A packet the client sends to the holder of `to`.
    virtual void derp_packet(server_session& s, const noise::key& to, std::string_view bytes) = 0;
};

class server_session
{
public:
    server_session(const noise::keypair& server, server_events& ev) : m_server(server), m_ev(ev) {}

    // The server's first frame, its key, appended to `out`.
    void begin(std::string& out);
    // Bytes the client sent, what answers them appended to `out`; false once it broke the protocol or was refused.
    bool feed(std::string_view in, std::string& out);
    // A packet for this client from the holder of `from`.
    void deliver(const noise::key& from, std::string_view bytes, std::string& out) const;
    // The holder of `peer` is not at this server, or left it.
    void peer_gone(const noise::key& peer, uint8_t why, std::string& out) const;
    void keep_alive(std::string& out) const;

    bool ready() const { return m_ready; }
    const noise::key& client() const { return m_client; }
    // What the client said of itself: that this server is its home, and that it answers pings.
    bool preferred() const { return m_preferred; }
    bool acks_pings() const { return m_acks_pings; }

private:
    bool frame_in(frame t, std::string_view p, std::string& out);

    const noise::keypair& m_server;
    server_events& m_ev;
    frame_reader m_reader;
    noise::key m_client{};
    bool m_ready{false};
    bool m_preferred{false};
    bool m_acks_pings{false};
    bool m_broken{false};
};

}   // namespace socketley::derp
