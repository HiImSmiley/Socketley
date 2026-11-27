#pragma once
// PCP (RFC 6887), NAT-PMP's successor on the same port: one MAP request asks the router for a port of its public
// address mapped to a port of this host, and the answer names the address and port given and how long they hold.
// The answer carries the request's nonce, which is all that ties it to this host's question, so it is compared.
// Pure, no socket; an answer is read strictly, since anyone on the LAN can send one.
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace socketley::portmap::pcp
{

inline constexpr uint8_t version = 2;
inline constexpr size_t map_len = 60;
inline constexpr uint8_t udp = 17;
inline constexpr uint8_t tcp = 6;

using nonce = std::array<uint8_t, 12>;
// An address as PCP writes every one: 16 bytes, IPv4 as ::ffff:a.b.c.d.
using address = std::array<uint8_t, 16>;

address mapped_v4(const uint8_t v4[4]);
// Whether `a` is ::ffff:a.b.c.d, its four bytes then in `v4`.
bool is_v4(const address& a, uint8_t v4[4]);

// "Map a port of yours (`wish_port` at `wish` if they can be had) to `internal` of `client` for `lifetime` seconds";
// lifetime 0 gives the mapping back.
size_t write_map(uint8_t* out, size_t cap, const address& client, const nonce& n, uint8_t proto, uint16_t internal,
                 uint16_t wish_port, const address& wish, uint32_t lifetime);

struct answer
{
    uint8_t result{0};
    uint32_t lifetime{0};
    uint32_t epoch{0};
    nonce n{};
    uint8_t proto{0};
    uint16_t internal{0};
    uint16_t external{0};
    address addr{};
};

// A router's answer to a MAP; false for bytes that are not one: another version or opcode, a request, a short one.
bool parse(std::span<const uint8_t> b, answer& out);
// Whether `b` is a router saying it speaks another version (result 1), which a NAT-PMP-only router answers.
bool unsupported_version(std::span<const uint8_t> b);

}   // namespace socketley::portmap::pcp
