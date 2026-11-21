#pragma once
// A WireGuard configuration in wg-quick's INI form, which `wg-quick`, `wg setconf` (without its wg-quick keys), the
// WireGuard apps for Android, iOS, Windows and macOS, and FRITZ!OS import: written for a member that runs no socketley,
// and read strictly, every key known, every key 32 bytes of standard Base64, no section twice and no commands.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "ip_block.h"

namespace socketley::wg
{

struct config_peer
{
    // Base64 of 32 bytes.
    std::string public_key;
    std::string preshared_key;
    std::vector<ip_block> allowed;
    // host:port, an IPv6 address in brackets; empty for none.
    std::string endpoint;
    uint16_t keepalive{0};
};

struct config
{
    // Base64 of 32 bytes; empty for a member whose app made its own key, which then writes no PrivateKey line.
    std::string private_key;
    std::vector<ip_block> addresses;
    // Name servers as addresses, and search domains as names, in one list as wg-quick's DNS key holds them.
    std::vector<std::string> dns;
    uint16_t listen_port{0};
    uint16_t mtu{0};
    std::vector<config_peer> peers;
};

// The configuration as wg-quick writes one; the comment, when there is one, goes first after a '#'.
std::string write(const config& c, std::string_view comment = {});

// `text` read strictly; false with `why` naming the line and what is wrong.
bool read(std::string_view text, config& out, std::string& why);

// Whether `b64` is standard Base64 of exactly 32 bytes, as every WireGuard key is written.
bool is_key(std::string_view b64);

// An endpoint as wg-quick writes one: host:port with a name, an IPv4 address, or an IPv6 address in brackets.
bool is_endpoint(std::string_view e);

}   // namespace socketley::wg
