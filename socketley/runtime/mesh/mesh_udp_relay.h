#pragma once
// A relay's UDP side: for a pair of nodes that can both send UDP to the relay but find no way to each other, two ports
// of the relay, one for each. A node sets its peer's WireGuard endpoint to its port, so the kernel sends there itself,
// and what arrives on one port from the node bound to it leaves from the other port to the other node.  Only the
// coordination names a session; a node binds its address to its port with a packet sealed under its disco key for the
// relay's key, so nobody else moves a session's address, and a packet from any other address is dropped.
#include <array>
#include <cstdint>
#include <memory>
#include <vector>

#include "mesh_wire.h"
#include "../../shared/net/udp_port.h"

namespace socketley::mesh
{

class udp_relay
{
public:
    udp_relay(net::udp_ports& ports, const noise::keypair& key) : m_ports(ports), m_key(key) {}
    ~udp_relay() { close(); }

    // The sessions the coordination names now, each on two ports of first..last: one not held is opened, one held no
    // longer is closed, and a node whose disco key is another binds anew.
    void take(const std::vector<udp_session>& sessions, uint16_t first, uint16_t last);
    void close();
    // Sessions past their time let go.
    void tick(int64_t now);
    size_t sessions() const { return m_sessions.size(); }

    // A session both of whose nodes are bound over IPv4, which the kernel can carry in the relay's place.
    struct bound_pair
    {
        session_id id{};
        sockaddr_in a{};
        uint16_t port_a{0};
        sockaddr_in b{};
        uint16_t port_b{0};
    };
    std::vector<bound_pair> bound_v4() const;
    // Moves whenever what bound_v4 says may have.
    uint64_t generation() const { return m_generation; }

    struct counters
    {
        // Binds taken; packets and bytes carried; packets from an address that is not the port's node, to a port whose
        // other side has not bound yet, and binds that were not the session's.
        uint64_t binds{0}, packets{0}, bytes{0}, foreign{0}, unbound{0}, refused{0}, not_opened{0};
    } c;

private:
    struct side
    {
        std::unique_ptr<net::udp_port> io;
        noise::key disco{};
        sockaddr_storage peer{};
        socklen_t len{0};
        uint16_t port{0};
    };
    struct session
    {
        session_id id{};
        side a, b;
        uint64_t expires{0};
    };
    bool open_side(session& s, bool a, uint16_t port);
    // Whether a packet on a session's port goes on to the other side; a bind is taken here and goes nowhere.
    bool admit(session& s, bool from_a, const sockaddr_storage& from, std::string_view bytes);
    void packet(session& s, bool from_a, net::udp_port& u, std::string_view bytes);
    void end(session& s);

    net::udp_ports& m_ports;
    const noise::keypair& m_key;
    std::vector<std::unique_ptr<session>> m_sessions;
    uint64_t m_generation{0};
};

}   // namespace socketley::mesh
