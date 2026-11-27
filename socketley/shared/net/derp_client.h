#pragma once
// A DERP client's side of one connection: the server's key taken, this client's info sealed for it, and packets sent
// to keys and taken from keys.  Pure: the connection's bytes in, events and bytes out.  A test's and a bridge's.
#include <cstdint>
#include <string>
#include <string_view>

#include "derp_codec.h"

namespace socketley::derp
{

class client_events
{
public:
    virtual ~client_events() = default;
    virtual void derp_received(const noise::key& from, std::string_view bytes) = 0;
    virtual void derp_peer_gone(const noise::key&, uint8_t) {}
};

class client_session
{
public:
    client_session(const noise::keypair& self, client_events& ev) : m_self(self), m_ev(ev) {}

    // Bytes the server sent, what answers them appended to `out`; false once the server broke the protocol.
    bool feed(std::string_view in, std::string& out);
    // A packet for the holder of `to`; false before the server's key is known.
    bool send(const noise::key& to, std::string_view bytes, std::string& out) const;
    void ping(std::string_view eight, std::string& out) const;

    // The server took this client: its info came back.
    bool ready() const { return m_ready; }
    const noise::key& server() const { return m_server; }
    uint64_t pongs() const { return m_pongs; }

private:
    const noise::keypair& m_self;
    client_events& m_ev;
    frame_reader m_reader;
    noise::key m_server{};
    bool m_keyed{false};
    bool m_ready{false};
    uint64_t m_pongs{0};
};

}   // namespace socketley::derp
