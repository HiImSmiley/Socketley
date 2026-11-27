#pragma once
// NAT-PMP (RFC 6886), the messages a host asks its router with: what the router's public address is, and a port of
// that address mapped to a port of this host.  A request goes to the default gateway, UDP 5351; a mapping holds for
// the lifetime the router answers with and is asked for again before it ends, and with lifetime 0 it is given back.
// Pure, no socket; what a router answers is read strictly, since anyone on the LAN can send it.
#include <cstddef>
#include <cstdint>
#include <span>

#include <netinet/in.h>

namespace socketley::portmap::natpmp
{

inline constexpr uint16_t port = 5351;
inline constexpr size_t address_request_len = 2;
inline constexpr size_t map_request_len = 12;

// "What is your public address?"
size_t write_address_request(uint8_t* out, size_t cap);
// "Map `external` (a wish, 0 for any) to my `internal` for `lifetime` seconds", UDP or TCP.
size_t write_map_request(uint8_t* out, size_t cap, bool udp, uint16_t internal, uint16_t external, uint32_t lifetime);

struct answer
{
    // 0 the address, 1 a UDP mapping, 2 a TCP mapping: the request's opcode.
    uint8_t op{0};
    uint16_t result{0};
    // Seconds since the router's mapping table was last lost; one that went backwards says the mappings are gone.
    uint32_t epoch{0};
    in_addr external{};
    uint16_t internal{0};
    uint16_t mapped{0};
    uint32_t lifetime{0};
};

// A router's answer; false for bytes that are not one: another version, a request's opcode, a wrong length.
bool parse(std::span<const uint8_t> b, answer& out);

}   // namespace socketley::portmap::natpmp
