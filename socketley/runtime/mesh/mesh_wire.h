#pragma once
// What a mesh coordination and its nodes say to each other inside socketley-mesh/1, as binary TLV: a field number,
// its length and its bytes, every field skipped by a reader that does not know it, so a node of the previous version
// reads a newer coordination's netmap.  Pure, no socket.
//
//   hello    the payload of a node's first Noise message: its credential, node key, name, wanted tags, hub endpoint
//   welcome  the payload of the coordination's answer: registered, pending or refused, and the node's addresses
//   netmap   a stream message from the coordination: every peer the node may reach, whole each time
//   report   a stream message from a node: its endpoints as it sees them
//
// A stream message is a u32 length, a u8 kind and the TLV body; a field is a u16 number, a u32 length and the bytes,
// all big-endian.  Numbers are fixed width, nested fields hold TLV of their own.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/net/ip_block.h"

namespace socketley::mesh
{

inline constexpr uint8_t protocol_version = 1;
// The Noise prologue, which also names the protocol in the upgrade.
inline constexpr std::string_view upgrade_token = "socketley-mesh/1";
// The largest stream message either side takes, a netmap of some ten thousand peers.
inline constexpr size_t max_message = 16u << 20;

enum class kind : uint8_t
{
    netmap = 1,
    report = 2,
};

enum class status : uint8_t
{
    registered = 0,
    pending = 1,
    refused = 2,
};

struct hello
{
    uint8_t version{protocol_version};
    // A join token or pre-auth key, or empty for a node the coordination knows by its machine key.
    std::string credential;
    noise::key node_key{};
    std::string hostname;
    std::string os;
    std::string tags;
    // host:port where this node takes static members' packets, empty when it is no hub.
    std::string hub;
    uint16_t wg_port{0};
    // The node's disco key, new with each start of its worker; zero for none.
    noise::key disco_key{};
    // The prefixes behind it that it offers to route (--advertise-routes).
    std::vector<ip_block> routes;
    // What its operator set anew since it was last taken: its name (1), its tags (2). A node the coordination knows
    // keeps the name and tags it has, whatever its hello says, but for these.
    uint8_t sets{0};
};

struct welcome
{
    status st{status::refused};
    std::string reason;
    uint32_t id{0};
    ip_block v4;
    ip_block v6;
    // Its name in the network, a DNS name.
    std::string name;
    ip_block prefix4;
    ip_block prefix6;
    std::string network;
    // The UDP port the coordination answers STUN on, at the address the node's link reached; 0 for none.
    uint16_t stun{0};
};

struct peer_info
{
    uint32_t id{0};
    std::string name;
    noise::key key{};
    ip_block v4;
    ip_block v6;
    // Where it says it is reached, host:port each.
    std::vector<std::string> endpoints;
    // What it is the way to beyond its own addresses: a hub's static members.
    std::vector<ip_block> routes;
    std::string hub;
    std::string user;
    std::string tags;
    // A static member, which only its hub has as a peer.
    bool member{false};
    bool online{false};
    uint16_t keepalive{0};
    // Its disco key; zero while it has none.
    noise::key disco{};
};

// What a node lets in from the mesh: from `src`, on protocol `proto` (0 for every one), to ports lo..hi.
struct inbound_rule
{
    ip_block src;
    uint8_t proto{0};
    uint16_t lo{0};
    uint16_t hi{65535};
    // The static member of this node, a hub, that the rule is for, by its id; 0 for the node itself.
    uint32_t member{0};
};

struct netmap
{
    // Changes with every netmap the coordination sends, so a node tells a new one from a repeat.
    uint64_t serial{0};
    std::string domain;
    std::vector<peer_info> peers;
    // Whether a policy is in force, and then what this node lets in; without one it lets in every peer.
    bool filtered{false};
    std::vector<inbound_rule> inbound;
};

struct report
{
    std::vector<std::string> endpoints;
};

std::string encode(const hello& h);
std::string encode(const welcome& w);
// Without the stream framing; frame() adds it.
std::string encode(const netmap& m);
std::string encode(const report& r);

// Each false for bytes that are not one, a field of the wrong length included; unknown fields are skipped.
bool decode(std::string_view b, hello& out);
bool decode(std::string_view b, welcome& out);
bool decode(std::string_view b, netmap& out);
bool decode(std::string_view b, report& out);

// A stream message: the length, the kind and the body.
std::string frame(kind k, std::string_view body);

// The stream messages of a byte stream as they become whole.
class message_reader
{
public:
    // Bytes of the stream; false once a length is past max_message, after which nothing more is taken.
    bool feed(std::string_view bytes);
    // The next whole message, its kind and body; false when none is whole yet.
    bool next(kind& k, std::string& body);
    size_t buffered() const { return m_in.size() - m_at; }

private:
    std::string m_in;
    size_t m_at{0};
    bool m_bad{false};
};

}   // namespace socketley::mesh
