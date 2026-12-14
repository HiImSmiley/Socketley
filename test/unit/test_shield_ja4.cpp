// Unit test: the JA4 fingerprint of a ClientHello (shared/crypto/ja4.cpp) and the shield's report frame that carries
// it (shared/net/shield_link.cpp), checked against FoxIO's own example and hashes worked out apart from the code.
//
// What each case would catch:
//   * GREASE counted or hashed, or the lists hashed in wire order instead of sorted
//   * the server name or ALPN extension left in the extension hash, or left out of the count
//   * the version taken from the legacy field where supported_versions names a newer one
//   * no signature algorithms written with a trailing "_", or an empty list hashed instead of twelve zeros
//   * counts past 99 written with three digits, which shifts every field after
//   * an ALPN of bytes that are no letters or digits written raw into the fingerprint
//   * a hello whose lengths lie given a fingerprint at all
//   * a report frame whose fingerprint is not read back, a frame of before refused, or a fingerprint of the wrong
//     length or shape taken from outside
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/crypto/ja4.h"
#include "shared/net/shield_link.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstring>
#include <string>
#include <vector>

using namespace socketley;
using socketley::tls::hello_view;

namespace
{

std::string be16(std::initializer_list<uint16_t> v)
{
    std::string s;
    for (uint16_t x : v)
    {
        s += char(x >> 8);
        s += char(x & 0xff);
    }
    return s;
}

// The extension bodies JA4 reads: a two-byte length before the list, one byte before supported_versions'.
std::string list16(const std::string& items)
{
    return be16({uint16_t(items.size())}) + items;
}

std::string alpn_body(std::initializer_list<std::string> names)
{
    std::string items;
    for (const auto& n : names)
        items += char(n.size()) + n;
    return list16(items);
}

// FoxIO's example: 15 ciphers, 16 extensions with the server name and ALPN, h2, TLS 1.3; here in a wire order that is
// not sorted and with GREASE in each list, which must change nothing.
struct example
{
    std::string ciphers = be16({0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                                0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035});
    std::string versions = std::string(1, char(6)) + be16({0x3a3a, 0x0304, 0x0303});
    std::string sigalgs = list16(be16({0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}));
    std::string alpn = alpn_body({"h2", "http/1.1"});
    hello_view h;

    example()
    {
        h.legacy_version = 0x0303;
        h.ciphers = ciphers;
        h.extensions = {0x1a1a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d,
                        0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x4469, 0x0015, 0x2a2a};
        h.server_name = true;
        h.supported_versions = versions;
        h.signature_algorithms = sigalgs;
        h.alpn = alpn;
    }
};

}   // namespace

TEST_CASE("FoxIO's example comes out as the specification prints it")
{
    example e;
    CHECK(tls::ja4(e.h) == "t13d1516h2_8daaf6152771_e5627efa2ab1");
    e.h.quic = true;
    CHECK(tls::ja4(e.h) == "q13d1516h2_8daaf6152771_e5627efa2ab1");
}

TEST_CASE("the version, the server name and the ALPN read as the fields say")
{
    example e;
    e.h.supported_versions = {};
    CHECK(tls::ja4(e.h).substr(0, 4) == "t12d");
    e.h.server_name = false;
    CHECK(tls::ja4(e.h).substr(0, 4) == "t12i");
    std::string one = alpn_body({"http/1.1"});
    e.h.alpn = one;
    CHECK(tls::ja4(e.h).substr(8, 2) == "h1");
    // Bytes that are no letters or digits: the first hex digit of the first and the last of the last.
    std::string odd = alpn_body({std::string("\xab\x01\xcd", 3)});
    e.h.alpn = odd;
    CHECK(tls::ja4(e.h).substr(8, 2) == "ad");
    e.h.alpn = {};
    CHECK(tls::ja4(e.h).substr(8, 2) == "00");
}

TEST_CASE("no signature algorithms: no underscore in the extension hash; empty lists: twelve zeros")
{
    example e;
    e.h.signature_algorithms = {};
    CHECK(tls::ja4(e.h) == "t13d1516h2_8daaf6152771_6d807ffa2a79");

    hello_view bare;
    bare.legacy_version = 0x0303;
    CHECK(tls::ja4(bare) == "t12i000000_000000000000_000000000000");
}

TEST_CASE("counts stop at 99")
{
    std::string many;
    for (uint16_t i = 1; i <= 120; ++i)
        many += be16({i});
    hello_view h;
    h.legacy_version = 0x0303;
    h.ciphers = many;
    const std::string f = tls::ja4(h);
    REQUIRE(f.size() == tls::ja4_size);
    CHECK(f.substr(0, 10) == "t12i990000");
    CHECK(f.substr(11, 12) == "0f8860b09f90");
}

TEST_CASE("a hello whose lengths lie has no fingerprint")
{
    example e;
    std::string odd = e.ciphers.substr(0, e.ciphers.size() - 1);
    e.h.ciphers = odd;
    CHECK(tls::ja4(e.h).empty());

    example a;
    std::string cut = a.alpn.substr(0, a.alpn.size() - 3);
    a.h.alpn = cut;
    CHECK(tls::ja4(a.h).empty());

    example s;
    std::string sig = s.sigalgs.substr(0, s.sigalgs.size() - 1);
    s.h.signature_algorithms = sig;
    CHECK(tls::ja4(s.h).empty());
}

TEST_CASE("what has the shape of a fingerprint")
{
    CHECK(tls::ja4_shaped("t13d1516h2_8daaf6152771_e5627efa2ab1"));
    CHECK_FALSE(tls::ja4_shaped(""));
    CHECK_FALSE(tls::ja4_shaped("t13d1516h2_8daaf6152771_e5627efa2ab"));
    CHECK_FALSE(tls::ja4_shaped("t13d1516h2_8daaf6152771_e5627efa2ab12"));
    CHECK_FALSE(tls::ja4_shaped("t13d1516h2-8daaf6152771_e5627efa2ab1"));
    CHECK_FALSE(tls::ja4_shaped("t13d1516h2_8daaf6152771_e5627efa2a\n1"));
    CHECK_FALSE(tls::ja4_shaped("t13d1516h2_8daaf6152771_e5627e a2ab1"));
}

TEST_CASE("a report frame carries the fingerprint, and a frame of before still reads")
{
    shield::report r;
    r.why = shield::reason::tls_name;
    REQUIRE(ip_block::parse("198.51.100.7", r.who));
    r.runtime = "edge";
    r.ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
    const std::string with = shield::encode_report(r);
    shield::report back;
    REQUIRE(shield::decode_report(with, back));
    CHECK(back.ja4 == r.ja4);
    CHECK(back.runtime == "edge");
    CHECK(back.why == shield::reason::tls_name);

    // A frame without one, as runtimes built before wrote it.
    r.ja4.clear();
    const std::string without = shield::encode_report(r);
    CHECK(without.size() + 37 == with.size());
    REQUIRE(shield::decode_report(without, back));
    CHECK(back.ja4.empty());
    CHECK(back.runtime == "edge");

    // A text that is no fingerprint is not sent.
    r.ja4 = "not a fingerprint";
    CHECK(shield::encode_report(r) == without);

    // From outside: a length that is not what follows, or a fingerprint of the wrong shape, refuses the frame.
    std::string bad = with;
    bad[without.size()] = char(35);
    CHECK_FALSE(shield::decode_report(bad, back));
    bad = with + "x";
    CHECK_FALSE(shield::decode_report(bad, back));
    bad = with;
    bad[without.size() + 11] = '-';
    CHECK_FALSE(shield::decode_report(bad, back));
    bad = with.substr(0, with.size() - 1);
    CHECK_FALSE(shield::decode_report(bad, back));
}
