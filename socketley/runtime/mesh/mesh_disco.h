#pragma once
// Disco, the small messages that find a direct way between two nodes, in Tailscale's format so its clients speak it
// too: the magic "TS💬", the sender's disco key, a nonce, and a NaCl box of the message to the receiver's disco key.
//   ping            a transaction id and the sender's node key
//   pong            the ping's transaction id and the address the ping came from, as the receiver saw it
//   call-me-maybe   the sender's endpoints, so the receiver pings them at the same time (hole punching)
// Sent on the WireGuard port through a raw socket, or through the relay when there is no other way yet.
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>

#include "../../shared/crypto/noise_primitives.h"

namespace socketley::mesh::disco
{

inline constexpr std::string_view magic = "TS\xf0\x9f\x92\xac";
inline constexpr size_t header_bytes = 6 + 32 + 24;

enum class type : uint8_t
{
    ping = 1,
    pong = 2,
    call_me_maybe = 3,
};

using txid = std::array<uint8_t, 12>;

struct message
{
    type t{type::ping};
    txid tx{};
    // A ping's sender's node key.
    noise::key node_key{};
    // A pong's address the ping came from.
    sockaddr_storage src{};
    // A call-me-maybe's endpoints.
    std::vector<sockaddr_storage> endpoints;
};

// The message's plaintext, its type and version first.
std::string payload(const message& m);
// A plaintext read back; false for one that is not a message of these three.
bool parse(std::string_view plain, message& out);

// The whole packet from `me` to the disco key `to`.
bool seal(const noise::keypair& me, const noise::key& to, const message& m, std::string& out);
// Whether `packet` begins as a disco packet does; the sender's key read off it, still unproven.
bool sender_of(std::string_view packet, noise::key& sender);
// The packet opened with `me`'s key and the sender's, which must be the key it says; false when it is not authentic.
bool open(const noise::keypair& me, std::string_view packet, noise::key& sender, message& out);

// The same with the key crypto_box_beforenm made for this pair once, so a packet costs no X25519: a forged one from a
// known peer's disco key costs one Poly1305, and one from an unknown key nothing.
bool seal_with(const noise::key& my_pub, const noise::key& shared, const message& m, std::string& out);
bool open_with(const noise::key& shared, std::string_view packet, message& out);

// A node's bind at a UDP relay: a packet shaped as disco's, from `me` for the relay's key, that names the session it
// binds this node's address to.  It is no disco message, and a peer that got one would not read it.
bool seal_bind(const noise::keypair& me, const noise::key& relay, const std::array<uint8_t, 8>& session, std::string& out);
// The session a bind names, where it is `sender`'s and sealed for `relay`; a packet from another key costs nothing.
bool open_bind(const noise::keypair& relay, std::string_view packet, const noise::key& sender, std::array<uint8_t, 8>& session);

}   // namespace socketley::mesh::disco
