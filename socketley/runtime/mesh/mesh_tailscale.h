#pragma once
// What an unchanged Tailscale client speaks to its coordination (the "ts2021" control protocol), as far as it is
// bytes and text: the Noise IK handshake carried by POST /ts2021, the records on the connection after it, the JSON a
// client registers and asks for its map with, and the JSON it is told its network in. Pure: no socket, no registry;
// the coordination holds the connection and the HTTP/2 inside the records.
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "mesh_wire.h"
#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/crypto/noise_transport.h"

namespace socketley::mesh::ts
{

// The Upgrade a client asks for, and the header its first handshake message comes in.
inline constexpr std::string_view upgrade_name = "tailscale-control-protocol";
inline constexpr std::string_view handshake_header = "x-tailscale-handshake";
// The capability versions served: 1.80's and what is newer, up to what this build was read against.
inline constexpr uint32_t oldest_capability = 113;
// The largest frame on the connection, its three bytes of header included, and what of it is plaintext.
inline constexpr size_t max_frame = 4096;
inline constexpr size_t max_plain = max_frame - 3 - noise::tag_bytes;

// A key as Tailscale writes it: `mkey:`, `nodekey:` or `discokey:` and 64 hex digits.
std::string key_text(std::string_view prefix, const noise::key& k);
bool key_of(std::string_view text, std::string_view prefix, noise::key& out);

// The answer to GET /key: the key a client makes its handshake to.
std::string key_answer(const noise::key& control);

// The handshake's first message, as the header carries it (base64) or as bytes: the client's machine key learnt, the
// message that answers it, and the ciphers of the connection. False for anything that is not this network's.
struct accepted
{
    noise::key machine{};
    uint16_t version{0};
    std::string answer;
    noise::cipher_state send, recv;
};
bool accept(const noise::keypair& control, std::string_view initiation, accepted& out);

// The records on the connection after the handshake.
class records
{
public:
    records() = default;
    records(noise::cipher_state send, noise::cipher_state recv);
    // Bytes read: the plaintext of every whole record appended to `plain`; false once one was not authentic or not a
    // record, after which the connection is to be closed.
    bool open(std::string_view bytes, std::string& plain);
    // `plain` sealed as as many records as it takes, appended to `out`.
    bool seal(std::string_view plain, std::string& out);

private:
    noise::cipher_state m_send, m_recv;
    std::string m_in;
    bool m_broken{false};
};

// What a client's POST /machine/register says.
struct register_request
{
    uint32_t version{0};
    noise::key node_key{};
    noise::key old_node_key{};
    std::string auth_key;
    std::string followup;
    std::string hostname;
    std::string os;
    std::vector<std::string> tags;
    std::vector<ip_block> routes;
    bool ephemeral{false};
    // An expiry in the past: the client logs out.
    bool logout{false};
};
bool parse(std::string_view json, register_request& out);

// What POST /machine/map says.
struct map_request
{
    uint32_t version{0};
    noise::key node_key{};
    noise::key disco_key{};
    bool stream{false};
    bool zstd{false};
    bool omit_peers{false};
    bool has_hostinfo{false};
    // The relay it chose as its home, by the region's number; 0 for none said.
    uint32_t home_relay{0};
    std::string hostname;
    std::vector<std::string> endpoints;
    std::vector<ip_block> routes;
};
bool parse(std::string_view json, map_request& out);

struct register_answer
{
    bool authorized{false};
    bool expired{false};
    std::string auth_url;
    std::string error;
    std::string user;
    uint32_t user_id{0};
};
std::string encode(const register_answer& a);

// A node as a map names it: the client itself, or a peer.
struct map_node
{
    uint32_t id{0};
    std::string name;
    std::string user;
    noise::key key{};
    noise::key machine{};
    noise::key disco{};
    ip_block v4, v6;
    std::vector<ip_block> routes;
    std::vector<std::string> endpoints;
    std::vector<std::string> tags;
    uint64_t expires{0};
    int64_t created{0};
    bool online{false};
    bool exit{false};
    // The relay a Tailscale client said is its home, by the region's number.
    uint32_t home_relay{0};
};

// A relay with a DERP front as a map names it: a region of one node.
struct map_relay
{
    uint32_t region{0};
    std::string code;
    std::string name;
    std::string host;
    uint16_t port{443};
};

// The region a relay is in a map: past the numbers Tailscale's own relays have.
inline constexpr uint32_t first_region = 900;

struct map_answer
{
    map_node self;
    std::vector<map_node> peers;
    std::string domain;
    // The rules, as what this client lets in; with none in force, everything.
    bool filtered{false};
    std::vector<inbound_rule> inbound;
    // Names: the suffix of the network and the resolver its members ask, where it has one.
    std::string resolver;
    std::vector<std::pair<std::string, ip_block>> records;
    std::vector<map_relay> relays;
};
// The whole map as JSON, and the keep-alive a stream is sent between maps.
std::string encode(const map_answer& m);
// What one client's map stream was last sent, part by part and a hash each, so the next map carries what changed.
struct map_memory
{
    bool sent{false};
    uint64_t self{0}, relays{0}, dns{0}, filter{0};
    std::unordered_map<uint32_t, uint64_t> peers;
    std::vector<std::string> users;
    // What the last answer was: the whole map, and how many peers it named as new or changed.
    bool whole{false};
    size_t changed{0};
};
// The map for a client whose stream holds what `mem` says: the whole map the first time, then a delta map of what
// changed (PeersChanged, PeersRemoved, and Node, DERPMap, DNSConfig, PacketFilter where they differ), as Tailscale's
// own coordination sends; empty where nothing did. `mem` is moved to what the client holds after it.
std::string encode_delta(const map_answer& m, map_memory& mem);
// Peers whose endpoints alone moved, as a patch (PeersChangedPatch) of those the client holds, no map built; empty
// where it holds none of them. Each one patched is marked in `mem`, so the next delta map sends it whole once.
std::string encode_moved(const std::vector<std::pair<uint32_t, std::vector<std::string>>>& moved, map_memory& mem);
// How often one node's moves go out as patches: once a second at most, as a whole round would, so a client that reports
// endpoints without pause costs every other client a patch a second, not one a round.
class move_pacer
{
public:
    static constexpr int64_t every_ms = 1000;
    // Whether `id`'s move goes out now; taken as gone out when it does.
    bool due(uint32_t id, int64_t now_ms)
    {
        auto [it, fresh] = m_last.try_emplace(id, now_ms);
        if (!fresh && now_ms - it->second < every_ms)
            return false;
        it->second = now_ms;
        return true;
    }
    void forget(uint32_t id) { m_last.erase(id); }

private:
    std::unordered_map<uint32_t, int64_t> m_last;
};
std::string keep_alive();
// One message of a map stream: its length in four bytes little-endian and the JSON, in a zstd frame where asked.
void frame_map(std::string& out, std::string_view json, bool zstd);

}   // namespace socketley::mesh::ts
