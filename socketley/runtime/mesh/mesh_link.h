#pragma once
// One socketley-mesh/1 connection after its Noise handshake, the same at a coordination and at a node: Noise
// transport records on the connection, inside them the multiplexed frames of link_mux.h, and on those one stream of
// mesh_wire messages each way and the relay's datagrams.  Pure: ciphertext in, events and ciphertext out.
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

#include "mesh_wire.h"
#include "../../shared/crypto/noise_transport.h"
#include "../../shared/net/link_mux.h"

namespace socketley::mesh
{

class link;

class link_events
{
public:
    virtual ~link_events() = default;
    // A whole stream message from the far side.
    virtual void message(link& l, kind k, std::string& body) = 0;
    // A datagram the relay carries: at a coordination `flow` is the node it is for, at a node the node it is from.
    virtual void datagram(link& l, uint32_t flow, std::string_view bytes) = 0;
    virtual void goaway(link&, std::string_view) {}
};

// A relay datagram's service name on the link, the only one there is.
inline constexpr std::string_view relay_service = "wg";
using mux::datagram_queue_limit;
using mux::ping_every_s;
using mux::silent_limit_s;

class link : public mux::events
{
public:
    link(bool dialled, noise::transport t, link_events& ev);

    // Ciphertext read from the connection; false, with error() set, once the far side broke Noise or the protocol.
    bool feed(std::string_view cipher);
    const std::string& error() const { return m_error; }
    // What is to be written on the connection, sealed and appended to `out`; false once Noise can seal no more.
    bool take(std::string& out);
    bool has_output() const { return !m_plain_out.empty(); }

    // A stream message to the far side, sent as far as its credit goes and the rest when it grows.
    void send(kind k, std::string_view body);
    // A relayed datagram, dropped and false when `backlog` (what the connection has not written) is past the limit.
    bool send_datagram(uint32_t flow, std::string_view bytes, size_t backlog);
    void ping();
    void goaway(std::string_view why);

    // When the far side was last heard, and this side last pinged, in seconds.
    int64_t last_heard{0};
    int64_t last_ping{0};
    // The node this link is of, at a coordination; 0 until it registered.
    uint32_t node_id{0};
    // The replica this link is of, at a coordination another dialled; 0 for a node's or a relay's.
    uint32_t replica_id{0};
    // The relay of the same region this link is of, at a relay; 0 for a node's.
    uint32_t relay_id{0};
    // Stream messages held for the far side's credit, and whether a netmap was skipped while they waited.
    size_t queued() const { return m_pending.size(); }
    bool netmap_owed{false};
    // The netmap it was last sent, its serial apart, as its length and hash: one that says the same is not sent again.
    uint64_t netmap_hash{0};
    size_t netmap_size{0};
    bool netmap_sent{false};
    uint64_t datagrams_dropped{0};
    uint64_t datagrams_in{0};
    uint64_t datagrams_out{0};

    void on_hello(const mux::fields& f) override;
    void on_open(uint32_t stream, std::string_view target, std::string_view peer) override;
    void on_data(uint32_t stream, std::string_view bytes) override;
    void on_close(uint32_t stream) override;
    void on_reset(uint32_t stream, mux::reset_code code) override;
    void on_window(uint32_t stream) override;
    void on_pong(std::string_view token) override;
    void on_goaway(std::string_view why) override;
    void on_datagram(uint32_t flow, std::string_view service, std::string_view bytes) override;

private:
    void pump();

    noise::transport m_noise;
    link_events& m_ev;
    mux::session m_mux;
    std::string m_plain_out;
    std::string m_plain_in;
    std::string m_error;
    // This side's stream of messages and what waits for its credit.
    uint32_t m_stream{0};
    std::string m_pending;
    // The far side's stream of messages.
    uint32_t m_their_stream{0};
    message_reader m_reader;
};

}   // namespace socketley::mesh
