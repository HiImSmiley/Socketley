#pragma once
// What a mesh coordination and its nodes say to each other inside socketley-mesh/1, as binary TLV: a field number,
// its length and its bytes, every field skipped by a reader that does not know it, so a node of the previous version
// reads a newer coordination's netmap.  Pure, no socket.
//
//   hello    the payload of a node's first Noise message: its credential, node key, name, wanted tags, hub endpoint
//   welcome  the payload of the coordination's answer: registered, pending or refused, and the node's addresses
//   netmap   a stream message from the coordination: every peer the node may reach, whole each time
//   report   a stream message from a node: its endpoints as it sees them
//   members  a stream message from the coordination to a relay: the nodes it may carry for, whole each time
//   home     a stream message from a node: the relay it listens at
//   ask      a stream message from a node: a peer it finds no direct way to, for which it asks a session of a UDP relay
//   offer    a stream message from the coordination to a node: the session, which is a port of a relay
//   sessions a stream message from the coordination to a relay: the UDP sessions it carries, whole each time
//   app      a stream message from a node that is an app connector: addresses a name of its app resolved to
//
// A stream message is a u32 length, a u8 kind and the TLV body; a field is a u16 number, a u32 length and the bytes,
// all big-endian.  Numbers are fixed width, nested fields hold TLV of their own.
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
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
    members = 3,
    home = 4,
    relay_ask = 5,
    relay_session = 6,
    sessions = 7,
    app_addresses = 8,
    // Raft between the coordinations of one network: one message of shared/cluster/raft_codec.
    raft = 9,
    // A node asks for an HTTPS certificate for its name (no body); the coordination answers with member_cert.
    cert_ask = 10,
    member_cert = 11,
    // The coordination tells a relay the other relays of its region, as a netmap that holds only its relays.
    relay_peers = 12,
    // Between two relays of one region: which nodes and DERP clients each holds, and a packet for one of them.
    relay_note = 13,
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
    // A coordination's hello to another of the same network: one that joins says where it is reached (url), one that
    // is a replica already says which (replica).
    bool control{false};
    uint32_t replica{0};
    // A relay's hello, not a node's: the region it stands in and the address nodes reach it at.
    bool relay{false};
    std::string region;
    std::string url;
    // The UDP ports it gives sessions on (--udp-relay), first and last; 0 for none.
    uint16_t udp_first{0};
    uint16_t udp_last{0};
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
    // When this node's key ends, in seconds since the epoch, and how long a key holds in all; 0 for one that never
    // ends. A node makes a new key in the last tenth of that time.
    uint64_t expires{0};
    uint64_t key_life{0};
    // To a coordination that joins as a replica: the network's key, which every replica answers with, and the
    // replicas there are, each `<id> <url>`, its own among them under `id`.
    noise::key secret{};
    std::vector<std::string> replicas;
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
    // A node approved to carry everything to the internet; of a hub's static member, that it sends everything through
    // its hub.
    bool exit{false};
    // The relay it listens at, by its id; 0 for the coordination's own.
    uint32_t home{0};
    // The groups its user is in, as mesh_whois.h writes them.
    std::string groups;
};

// A relay of the network: where nodes reach it, and the key it must prove it holds.
struct relay_info
{
    uint32_t id{0};
    std::string name;
    std::string region;
    std::string url;
    noise::key key{};
    // Whether it gives UDP sessions.
    bool udp{false};
};

using session_id = std::array<uint8_t, 8>;

// A UDP session as its relay is told it: a port for each of two nodes, and the disco key each binds its address with.
struct udp_session
{
    session_id id{};
    uint16_t port_a{0};
    uint16_t port_b{0};
    noise::key disco_a{};
    noise::key disco_b{};
    uint64_t expires{0};
};

// The same as one of its nodes is told it: the peer it is the way to, and the relay's port for this node; port 0 says
// the session ended.
struct session_offer
{
    uint32_t peer{0};
    uint32_t relay{0};
    uint16_t port{0};
    session_id id{};
    uint64_t expires{0};
};

// A node a relay carries for: its id, which is the flow its packets are sent under, its machine key, which it links
// with, and its WireGuard key, which a DERP client is known by.
struct relay_member
{
    uint32_t id{0};
    noise::key machine{};
    noise::key node{};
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
    // For a router: the addresses behind it the rule lets through to; no family for a rule about the node or a member.
    ip_block dst{};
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
    // The relays that are linked to the coordination now.
    std::vector<relay_info> relays;
    // Where names that are not the network's go, as the coordination's --forward says it.
    std::string forward;
    // Every coordination of the network, where there is more than one: a node whose own is gone dials the next.
    std::vector<std::string> controls;
    // Names of the network that are no member's, each with an address an admin gave it.
    std::vector<std::pair<std::string, ip_block>> records;
    // The services this node hosts, each with addresses of its own that the node holds beside its own.
    struct service
    {
        uint32_t id{0};
        ip_block v4;
        ip_block v6;
        uint16_t port{0};
    };
    std::vector<service> services;
    // An app whose names are reached through connector nodes: the names, `*.` before one for every name under it,
    // the connectors by their mesh addresses, and whether this node is one of them.
    struct app
    {
        std::vector<std::string> domains;
        std::vector<ip_block> connectors;
        bool self{false};
    };
    std::vector<app> apps;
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
std::string encode(const std::vector<relay_member>& m);
// A node's home relay, by its id.
std::string encode_home(uint32_t relay);
std::string encode(const std::vector<udp_session>& s);
std::string encode(const session_offer& o);
// The peer a node asks a UDP session for, by its id.
std::string encode_ask(uint32_t peer);
// The addresses an app connector learnt.
std::string encode(const std::vector<ip_block>& addresses);

// A member's certificate for its name, or why there is none (yet).
struct member_cert
{
    std::string name;
    std::string cert;
    std::string key;
    std::string refusal;
};
std::string encode(const member_cert& c);
bool decode(std::string_view b, member_cert& out);

// Each false for bytes that are not one, a field of the wrong length included; unknown fields are skipped.
bool decode(std::string_view b, hello& out);
bool decode(std::string_view b, welcome& out);
bool decode(std::string_view b, netmap& out);
bool decode(std::string_view b, report& out);
bool decode(std::string_view b, std::vector<relay_member>& out);
bool decode_home(std::string_view b, uint32_t& relay);
bool decode(std::string_view b, std::vector<udp_session>& out);
bool decode(std::string_view b, session_offer& out);
bool decode_ask(std::string_view b, uint32_t& peer);
bool decode(std::string_view b, std::vector<ip_block>& addresses);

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
