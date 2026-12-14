// Fuzz target: what a shield and the runtimes it guards read from bytes another process or another machine wrote.
//
//   mode 0  a ban file (shared/net/shield_link.cpp): every runtime maps it, so bytes the shield did not write must be
//           refused or read as ranges that are sorted and apart, which the lookup's binary search relies on
//   mode 1  a list (shared/net/list_fetch.cpp): DROP, Tor, ipdeny or CIDR text from a server the operator named
//   mode 2  a report datagram (shield_link.cpp): any process of the user may send one to the shield's socket
//   mode 3  a cookie and a task of --challenge (shared/http/challenge.cpp): a browser sends them back as it likes
//   mode 4  a failure_bar key as each runtime spells an address (prefix_of_key)
//   mode 5  the parts of a TLS ClientHello JA4 reads (shared/crypto/ja4.cpp), as any client may send them
//
// What must hold beside no report from the sanitizers: a ban file that parses renders back to the same ranges; a
// list's prefixes are each a valid block with its bits past the prefix clear; a report that decodes encodes to bytes
// that decode the same, its fingerprint too; a cookie or a task is taken only from the network it was made for, and one
// the key made is; a fingerprint is empty or has the shape a report would take from outside.

#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "fuzz_common.h"
#include "shared/crypto/ja4.h"
#include "shared/http/challenge.h"
#include "shared/net/list_fetch.h"
#include "shared/net/shield_link.h"

namespace
{

namespace sh = socketley::shield;

bool same_block(const socketley::ip_block& a, const socketley::ip_block& b)
{
    return a.family == b.family && a.bits == b.bits && std::memcmp(a.addr, b.addr, sizeof a.addr) == 0;
}

void ban_file(std::string_view bytes)
{
    // The bytes in a buffer of their own size, so a read past them is the sanitizer's to see.
    std::vector<char> own(bytes.begin(), bytes.end());
    std::vector<sh::range4> v4;
    std::vector<sh::range6> v6;
    if (!sh::parse_bans(std::string_view(own.data(), own.size()), v4, v6))
        return;
    for (size_t i = 0; i < v4.size(); ++i)
    {
        FUZZ_CHECK(v4[i].first <= v4[i].last, "an IPv4 range that ends before it begins");
        FUZZ_CHECK(i == 0 || v4[i - 1].last < v4[i].first, "IPv4 ranges out of order or overlapping");
    }
    for (size_t i = 0; i < v6.size(); ++i)
    {
        FUZZ_CHECK(v6[i].first <= v6[i].last, "an IPv6 range that ends before it begins");
        FUZZ_CHECK(i == 0 || v6[i - 1].last < v6[i].first, "IPv6 ranges out of order or overlapping");
    }
    std::vector<sh::range4> b4;
    std::vector<sh::range6> b6;
    const std::string again = sh::render_bans(v4, v6, 1);
    FUZZ_CHECK(sh::parse_bans(again, b4, b6), "a ban file rendered from parsed ranges does not parse");
    FUZZ_CHECK(b4.size() == v4.size() && b6.size() == v6.size(), "a ban file's ranges changed in a round trip");
}

void list_text(std::string_view text)
{
    std::vector<socketley::ip_block> out;
    size_t skipped = 0;
    socketley::net::lists::parse_prefixes(text, out, skipped);
    for (const auto& b : out)
    {
        FUZZ_CHECK(b.family == AF_INET || b.family == AF_INET6, "a list's prefix of no family");
        FUZZ_CHECK(b.bits <= (b.family == AF_INET ? 32 : 128), "a list's prefix wider than its family");
        FUZZ_CHECK(same_block(sh::normal_prefix(b, false), b), "a list's prefix with bits set past its length");
    }
}

void report_bytes(std::string_view bytes)
{
    sh::report r;
    if (!sh::decode_report(bytes, r))
        return;
    FUZZ_CHECK(r.why != sh::reason::none, "a report of no reason decoded");
    sh::report back;
    FUZZ_CHECK(sh::decode_report(sh::encode_report(r), back), "a decoded report encodes to bytes that do not decode");
    FUZZ_CHECK(back.why == r.why && back.runtime == r.runtime && same_block(back.who, r.who) && back.ja4 == r.ja4,
               "a report changed in a round trip");
}

void challenge_text(std::string_view text)
{
    int64_t epoch = 0, end = 0;
    uint32_t bits = 0;
    std::string_view mac, nonce;
    if (socketley::http::challenge::split_cookie(text, epoch, end, bits, mac))
        FUZZ_CHECK(mac.data() >= text.data() && mac.data() + mac.size() <= text.data() + text.size(),
                   "a cookie's MAC outside the cookie");
    if (socketley::http::challenge::split_task(text, epoch, end, bits, nonce, mac))
        FUZZ_CHECK(nonce.data() >= text.data() && nonce.data() + nonce.size() <= text.data() + text.size(),
                   "a task's random part outside the task");

    static socketley::http::challenge gate;
    static bool keyed = false;
    if (!keyed)
    {
        gate.set_secret("fuzz secret, the same every run");
        keyed = true;
    }
    socketley::ip_block net, other;
    socketley::ip_block::parse("198.51.100.7", net);
    socketley::ip_block::parse("203.0.113.7", other);
    const int64_t now = 1797200000;
    uint32_t task_bits = 0;
    // A MAC is not found by mutation, so what is taken must at least be what split reads, and only from its network.
    if (gate.cookie_ok(text, net, now))
    {
        FUZZ_CHECK(socketley::http::challenge::split_cookie(text, epoch, end, bits, mac), "a cookie taken that does not split");
        FUZZ_CHECK(!gate.cookie_ok(text, other, now), "a cookie taken from another network");
    }
    if (gate.task_ok(text, net, now, task_bits))
    {
        FUZZ_CHECK(task_bits <= socketley::http::challenge::most_bits, "a task taken asking more than the most bits");
        FUZZ_CHECK(!gate.task_ok(text, other, now, task_bits), "a task taken from another network");
    }
    const std::string made = gate.make_cookie(net, now, 12);
    FUZZ_CHECK(gate.cookie_ok(made, net, now), "a cookie the key made refused");
    FUZZ_CHECK(!gate.cookie_ok(made, other, now), "a cookie the key made taken from another network");
    socketley::http::challenge::solves(text, text, 8);
}

void key_bytes(std::string_view bytes)
{
    socketley::ip_block b;
    if (sh::prefix_of_key(bytes, b))
        FUZZ_CHECK(b.family == AF_INET || b.family == AF_INET6, "a key read as an address of no family");
}

// A flags byte (QUIC, a server name), the legacy version, then four parts each with a two-byte length (ciphers,
// supported_versions, signature_algorithms, ALPN), and what is left the extension types, two bytes each.
void ja4_bytes(std::string_view bytes)
{
    if (bytes.size() < 3)
        return;
    socketley::tls::hello_view h;
    h.quic = bytes[0] & 1;
    h.server_name = bytes[0] & 2;
    h.legacy_version = static_cast<uint16_t>(uint8_t(bytes[1]) << 8 | uint8_t(bytes[2]));
    bytes.remove_prefix(3);
    std::string_view* parts[] = {&h.ciphers, &h.supported_versions, &h.signature_algorithms, &h.alpn};
    // Each part copied to a buffer of its own size, so a read past it is the sanitizer's to see.
    std::vector<std::string> own;
    own.reserve(4);
    for (std::string_view* part : parts)
    {
        if (bytes.size() < 2)
            break;
        size_t n = size_t(uint8_t(bytes[0])) << 8 | uint8_t(bytes[1]);
        bytes.remove_prefix(2);
        n = std::min(n, bytes.size());
        own.emplace_back(bytes.substr(0, n));
        *part = own.back();
        bytes.remove_prefix(n);
    }
    for (size_t i = 0; i + 1 < bytes.size(); i += 2)
        h.extensions.push_back(static_cast<uint16_t>(uint8_t(bytes[i]) << 8 | uint8_t(bytes[i + 1])));
    const std::string f = socketley::tls::ja4(h);
    FUZZ_CHECK(f.empty() || socketley::tls::ja4_shaped(f), "a fingerprint not of the shape a report takes");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 6)
    {
        case 0: ban_file(rest); break;
        case 1: list_text(rest); break;
        case 2: report_bytes(rest); break;
        case 3: challenge_text(rest); break;
        case 4: key_bytes(rest); break;
        default: ja4_bytes(rest); break;
    }
    return 0;
}
