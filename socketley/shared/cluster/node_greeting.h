#pragma once
// The body of a node link's greeting (node_links.h): the speaking node's name, its nonce and the HMAC over the domain,
// both names, the nonce and the challenge. Written and read here alone, so a fuzzer can drive the reading without a link.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::cluster::node_greeting
{

constexpr size_t nonce_size = 16, mac_size = 32;
struct greeting
{
    std::string_view name, nonce, mac;
};

inline std::string encode_greeting(std::string_view name, std::string_view nonce, std::string_view mac)
{
    std::string out(name);
    out += '\0';
    out.append(nonce);
    out.append(mac);
    return out;
}

inline bool decode_greeting(std::string_view body, greeting& g)
{
    const size_t z = body.find('\0');
    if (z == std::string_view::npos || z == 0 || body.size() != z + 1 + nonce_size + mac_size)
        return false;
    g.name = body.substr(0, z);
    g.nonce = body.substr(z + 1, nonce_size);
    g.mac = body.substr(z + 1 + nonce_size, mac_size);
    return true;
}

}   // namespace socketley::cluster::node_greeting
