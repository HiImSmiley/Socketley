#pragma once
// What a NAT does with a UDP port, after RFC 5780, from observations the caller made: for each server asked, the
// address and port it saw the asker at, and, where the server could answer from another address or port (CHANGE-REQUEST),
// whether those answers came. A pure function: it sends nothing and keeps nothing.
//
// The mapping needs two server addresses to tell an endpoint-independent NAT from one that maps by address; with one
// server address it is said so. The filtering needs answers from another address and port; without them it is unknown.
// The mesh feeds it its STUN answer and every disco pong, each naming where a peer saw this node; rtc its STUN probes.
#include <cstdint>
#include <span>
#include <string>

#include <sys/socket.h>

namespace socketley::nat
{

struct observation
{
    sockaddr_storage server{};   // who was asked
    sockaddr_storage mapped{};   // where it saw the asker
    uint16_t local_port{0};      // the asker's own port
    // RFC 5780 4.4: whether an answer came from the server's other address and port, from its other port alone, as
    // asked; unknown where neither was asked.
    bool filtering_asked{false};
    bool other_address_and_port_answered{false};
    bool other_port_answered{false};
};

enum class mapping : uint8_t
{
    unknown,
    none,   // no NAT: the address seen is one of the asker's own
    endpoint_independent,
    address_dependent,
    address_and_port_dependent,
};

enum class filtering : uint8_t
{
    unknown,
    endpoint_independent,
    address_dependent,
    address_and_port_dependent,
};

struct verdict
{
    mapping map{mapping::unknown};
    filtering filter{filtering::unknown};
    bool port_preserved{false};
    // The family judged: IPv4 where any of it was seen, else IPv6.
    int family{0};
    // Distinct server addresses the verdict rests on.
    unsigned servers{0};
    std::string why;
};

// The NAT as `seen` shows it; `own` are the asker's addresses, which a mapped address among them means no NAT.
verdict classify(std::span<const observation> seen, std::span<const sockaddr_storage> own);

const char* name_of(mapping m);
const char* name_of(filtering f);

}   // namespace socketley::nat
