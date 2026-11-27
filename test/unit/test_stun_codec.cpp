#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/net/stun_codec.h"
#include "shared/util/crc.h"

#include <arpa/inet.h>
#include <cstring>
#include <string>
#include <vector>

using namespace socketley;

namespace
{

std::vector<uint8_t> hex(const char* t)
{
    std::vector<uint8_t> out;
    int hi = -1;
    for (; *t; ++t)
    {
        const char c = *t;
        const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0)
            continue;
        if (hi < 0)
            hi = v;
        else
        {
            out.push_back(static_cast<uint8_t>(hi << 4 | v));
            hi = -1;
        }
    }
    return out;
}

std::string text_of(const sockaddr_storage& s)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (s.ss_family == AF_INET)
    {
        const auto& in = reinterpret_cast<const sockaddr_in&>(s);
        ::inet_ntop(AF_INET, &in.sin_addr, buf, sizeof buf);
        return std::string(buf) + ":" + std::to_string(ntohs(in.sin_port));
    }
    const auto& in6 = reinterpret_cast<const sockaddr_in6&>(s);
    ::inet_ntop(AF_INET6, &in6.sin6_addr, buf, sizeof buf);
    return "[" + std::string(buf) + "]:" + std::to_string(ntohs(in6.sin6_port));
}

sockaddr_storage addr(const char* host, uint16_t port)
{
    sockaddr_storage s{};
    if (std::strchr(host, ':'))
    {
        auto& in6 = reinterpret_cast<sockaddr_in6&>(s);
        in6.sin6_family = AF_INET6;
        in6.sin6_port = htons(port);
        REQUIRE(::inet_pton(AF_INET6, host, &in6.sin6_addr) == 1);
    }
    else
    {
        auto& in = reinterpret_cast<sockaddr_in&>(s);
        in.sin_family = AF_INET;
        in.sin_port = htons(port);
        REQUIRE(::inet_pton(AF_INET, host, &in.sin_addr) == 1);
    }
    return s;
}

// RFC 5769 2.1-2.3: a request and its IPv4 and IPv6 responses, each with SOFTWARE, MESSAGE-INTEGRITY and FINGERPRINT.
const char* rfc_request = "00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae"
                          "80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74"
                          "00 24 00 04 6e 00 01 ff"
                          "80 29 00 08 93 2f f9 b1 51 26 3b 36"
                          "00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20"
                          "00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2"
                          "80 28 00 04 e5 7a 3b cf";
const char* rfc_response4 = "01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae"
                            "80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20"
                            "00 20 00 08 00 01 a1 47 e1 12 a6 43"
                            "00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7"
                            "80 28 00 04 c0 7d 4c 96";
const char* rfc_response6 = "01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae"
                            "80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20"
                            "00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9"
                            "00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41"
                            "80 28 00 04 c8 fb 0b 4c";

}   // namespace

TEST_CASE("stun: RFC 5769's vectors read, their fingerprints checked and their addresses as the RFC gives them")
{
    stun::message_view m;
    const auto req = hex(rfc_request);
    REQUIRE(stun::read(req, m) == stun::parse::ok);
    CHECK(m.type == stun::binding_request);
    CHECK_FALSE(m.classic);
    CHECK(m.fingerprint);
    CHECK(stun::looks_like_stun(req));

    const auto r4 = hex(rfc_response4);
    REQUIRE(stun::read(r4, m) == stun::parse::ok);
    CHECK(m.type == stun::binding_success);
    sockaddr_storage seen;
    REQUIRE(stun::mapped_address(m, seen));
    CHECK(text_of(seen) == "192.0.2.1:32853");

    const auto r6 = hex(rfc_response6);
    REQUIRE(stun::read(r6, m) == stun::parse::ok);
    REQUIRE(stun::mapped_address(m, seen));
    CHECK(text_of(seen) == "[2001:db8:1234:5678:11:2233:4455:6677]:32853");
}

TEST_CASE("stun: a request written and its success read back name the address the server saw")
{
    const stun::txid id{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}};
    uint8_t req[64];
    for (const bool fp : {false, true})
    {
        const size_t n = stun::write_binding_request(req, sizeof req, id, fp);
        CHECK(n == (fp ? 28u : 20u));
        stun::message_view m;
        REQUIRE(stun::read({req, n}, m) == stun::parse::ok);
        CHECK(m.fingerprint == fp);
        CHECK(std::memcmp(m.id.b, id.b, 12) == 0);
        for (const auto& [host, port] : {std::pair{"203.0.113.9", 41641}, std::pair{"2001:db8::7", 51820}})
        {
            uint8_t out[64];
            const size_t a = stun::write_binding_answer(out, sizeof out, m, addr(host, static_cast<uint16_t>(port)));
            REQUIRE(a > 0);
            // No more than 2.6 times the smallest request.
            CHECK(a <= 52);
            stun::message_view r;
            REQUIRE(stun::read({out, a}, r) == stun::parse::ok);
            CHECK(r.type == stun::binding_success);
            CHECK(r.fingerprint == fp);
            CHECK(std::memcmp(r.id.b, id.b, 12) == 0);
            sockaddr_storage seen;
            REQUIRE(stun::mapped_address(r, seen));
            CHECK(text_of(seen) == text_of(addr(host, static_cast<uint16_t>(port))));
        }
    }
    CHECK(stun::write_binding_request(req, 19, id, false) == 0);
}

TEST_CASE("stun: a classic RFC 3489 request is answered with MAPPED-ADDRESS and its sixteen-byte id")
{
    auto req = hex("00 01 00 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10");
    stun::message_view m;
    REQUIRE(stun::read(req, m) == stun::parse::ok);
    CHECK(m.classic);
    CHECK_FALSE(stun::looks_like_stun(req));
    uint8_t out[64];
    const size_t a = stun::write_binding_answer(out, sizeof out, m, addr("198.51.100.4", 3478));
    REQUIRE(a == 32);
    CHECK(std::memcmp(out + 4, req.data() + 4, 16) == 0);
    CHECK(out[20] == 0x00);
    CHECK(out[21] == 0x01);
    stun::message_view r;
    REQUIRE(stun::read({out, a}, r) == stun::parse::ok);
    sockaddr_storage seen;
    REQUIRE(stun::mapped_address(r, seen));
    CHECK(text_of(seen) == "198.51.100.4:3478");
}

TEST_CASE("stun: what is not one whole message is refused")
{
    stun::message_view m;
    auto r4 = hex(rfc_response4);
    CHECK(stun::read({r4.data(), 19}, m) == stun::parse::short_input);
    CHECK(stun::read({r4.data(), r4.size() - 4}, m) == stun::parse::short_input);
    auto longer = r4;
    longer.push_back(0);
    CHECK(stun::read(longer, m) == stun::parse::not_stun);
    auto rtp = r4;
    rtp[0] = 0x80;
    CHECK(stun::read(rtp, m) == stun::parse::not_stun);
    CHECK_FALSE(stun::looks_like_stun(rtp));
    auto odd = r4;
    odd[3] = 0x3d;
    CHECK(stun::read(odd, m) == stun::parse::not_stun);

    auto flipped = r4;
    flipped[33] ^= 1;   // an address byte, under the fingerprint
    CHECK(stun::read(flipped, m) == stun::parse::bad_fingerprint);
    auto wrong_print = r4;
    wrong_print.back() ^= 1;
    CHECK(stun::read(wrong_print, m) == stun::parse::bad_fingerprint);

    // An attribute running past the message, and one after FINGERPRINT.
    auto overrun = hex("01 01 00 08 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae 00 20 00 08 00 01 a1 47");
    CHECK(stun::read(overrun, m) == stun::parse::bad_attr);
    const stun::txid id{{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}};
    uint8_t req[64];
    const size_t n = stun::write_binding_request(req, sizeof req, id, true);
    std::vector<uint8_t> after(req, req + n);
    for (const uint8_t b : {0x80, 0x22, 0x00, 0x00})
        after.push_back(b);
    after[3] = static_cast<uint8_t>(after.size() - stun::header_size);
    // Sealed again over the header with its new length, so what is refused is the attribute after FINGERPRINT.
    const uint32_t fp = crc::crc32(after.data(), stun::header_size) ^ 0x5354554eu;
    for (int k = 0; k < 4; ++k)
        after[stun::header_size + 4 + k] = static_cast<uint8_t>(fp >> (24 - 8 * k));
    CHECK(stun::read(after, m) == stun::parse::bad_attr);

    // A success with no address, and one whose address is cut short.
    auto none = hex("01 01 00 00 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae");
    REQUIRE(stun::read(none, m) == stun::parse::ok);
    sockaddr_storage seen;
    CHECK_FALSE(stun::mapped_address(m, seen));
    auto cut = hex("01 01 00 08 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae 00 20 00 04 00 01 a1 47");
    REQUIRE(stun::read(cut, m) == stun::parse::ok);
    CHECK_FALSE(stun::mapped_address(m, seen));
}
