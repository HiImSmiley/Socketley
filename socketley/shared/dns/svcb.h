#pragma once
// SVCB and HTTPS records (RFC 9460): the data of one, written and read, and its presentation form. A resolver answers
// _dns.resolver.arpa with them for Discovery of Designated Resolvers (RFC 9462, keys of RFC 9461), and an authoritative
// zone may carry HTTPS records for its runtimes.
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace socketley::dns::svcb
{

namespace key
{
inline constexpr uint16_t mandatory = 0, alpn = 1, no_default_alpn = 2, port = 3, ipv4hint = 4, ech = 5, ipv6hint = 6,
                          dohpath = 7;
}

struct record
{
    // 0 is AliasMode, which carries no parameters; 1 and up ServiceMode, lower preferred.
    uint16_t priority{1};
    // The target in lower case wire form; the root ("\0") for the owner itself.
    std::string target{std::string(1, '\0')};
    std::vector<std::string> alpn;
    bool no_default_alpn{false};
    // 0 for none, which leaves the transport's default port.
    uint16_t port{0};
    std::vector<std::array<uint8_t, 4>> ipv4hint;
    std::vector<std::array<uint8_t, 16>> ipv6hint;
    // RFC 9461's URI template of DoH, such as "/dns-query{?dns}"; empty for none.
    std::string dohpath;
};

// The record's data: priority, target, then the parameters in ascending key order, each key once.
std::string encode(const record& r);

// The data `rd` of `n` bytes read back: false for one cut short, a target name that does not read (no compression
// is allowed in it), keys out of order or twice, an empty alpn, a port or a hint of the wrong length, or AliasMode
// with parameters. Keys this does not know are skipped.
bool decode(const uint8_t* rd, size_t n, record& out);

// Its presentation form: `1 dns.example. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1 dohpath=/dns-query{?dns}`.
std::string to_text(const record& r);

}   // namespace socketley::dns::svcb
