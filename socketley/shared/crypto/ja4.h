#pragma once
// JA4, FoxIO's fingerprint of a TLS ClientHello: what a client offers, named in 36 characters whatever the server.
// "t13d1516h2_8daaf6152771_e5627efa2ab1" is TCP, TLS 1.3, a server name, 15 ciphers, 16 extensions, ALPN h2, then
// the first 12 hex digits of SHA-256 over the sorted ciphers and over the sorted extensions with the signature
// algorithms in their order.  GREASE values count nowhere.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::tls
{

// What a ClientHello carries that the fingerprint reads, the extension bodies as they came on the wire.
struct hello_view
{
    bool quic{false};
    uint16_t legacy_version{0};
    std::string_view ciphers;            // two bytes each
    std::vector<uint16_t> extensions;    // in the order sent
    bool server_name{false};
    std::string_view supported_versions; // body of extension 43
    std::string_view signature_algorithms; // body of extension 13
    std::string_view alpn;               // body of extension 16
};

inline constexpr size_t ja4_size = 36;

// The fingerprint, or empty for a hello whose parts do not parse.
std::string ja4(const hello_view& h);

// Whether text has the shape of a fingerprint, for one that comes from outside: a report, a script.
bool ja4_shaped(std::string_view s);

}   // namespace socketley::tls
