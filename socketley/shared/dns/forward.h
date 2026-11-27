#pragma once
// Where questions go instead of down from the root, as --forward's value says it: read here once for every runtime
// that takes the flag -- a resolver, and a mesh coordination, whose nodes' stubs forward by the same rules.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "resolver.h"

namespace socketley::dns
{

// --forward's value read: `[zone=]target`, comma-separated, a target without a zone going with the zone before it;
// a target is host[:port] (a forwarder, asked with RD) or ns://host[:port] (an authoritative server).
bool parse_forward(std::string_view text, uint16_t default_port, std::vector<forward_rule>& out, std::string& why);
// host:port, [v6]:port or a bare address, `port` when none is given; literal addresses only.
bool parse_server_address(std::string_view s, uint16_t port, server& out);

}   // namespace socketley::dns
