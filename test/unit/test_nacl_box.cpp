#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/crypto/nacl_box.h"

#include <string>

using namespace socketley;
namespace nacl = socketley::crypto::nacl;

namespace
{

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16));
    return out;
}

std::string tohex(std::string_view b)
{
    static const char* d = "0123456789abcdef";
    std::string out;
    for (const unsigned char c : b)
    {
        out += d[c >> 4];
        out += d[c & 15];
    }
    return out;
}

noise::key key_of(std::string_view h)
{
    const std::string b = unhex(h);
    noise::key k{};
    std::copy(b.begin(), b.end(), k.begin());
    return k;
}

nacl::nonce counting_nonce()
{
    nacl::nonce n{};
    for (size_t i = 0; i < n.size(); ++i)
        n[i] = static_cast<uint8_t>(i);
    return n;
}

const noise::key alice = key_of("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const noise::key bob = key_of("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

}   // namespace

// Every vector from PyNaCl 1.5 (libsodium), with RFC 7748's two keys and the nonce 00 01 .. 17.
TEST_CASE("crypto_box_beforenm is libsodium's: HSalsa20 of the shared secret")
{
    noise::key bob_pub{}, k{};
    REQUIRE(noise::public_of(bob, bob_pub));
    REQUIRE(nacl::beforenm(alice, bob_pub, k));
    CHECK(tohex(std::string_view(reinterpret_cast<const char*>(k.data()), k.size())) ==
          "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389");
}

TEST_CASE("crypto_box seals as libsodium does, tag first, and the other side opens it")
{
    noise::key alice_pub{}, bob_pub{};
    REQUIRE(noise::public_of(alice, alice_pub));
    REQUIRE(noise::public_of(bob, bob_pub));
    const std::string m = "Tailscale disco ping, socketley";
    std::string c;
    REQUIRE(nacl::box(alice, bob_pub, counting_nonce(), m, c));
    CHECK(tohex(c) == "85f1b236b9db0033bce49b9d9fe2a460512f39c96815341125a7fc17d0e9d7fe91abb78759c7dfe219b8424e2a4f97");
    std::string back;
    REQUIRE(nacl::box_open(bob, alice_pub, counting_nonce(), c, back));
    CHECK(back == m);
}

TEST_CASE("crypto_secretbox over nothing and over 300 bytes, five blocks of the keystream")
{
    noise::key k{};
    for (size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<uint8_t>(32 + i);
    std::string c;
    REQUIRE(nacl::seal(k, counting_nonce(), {}, c));
    CHECK(tohex(c) == "17c0893a9649a803645591fcf03f581a");
    std::string longer;
    for (int i = 0; i < 300; ++i)
        longer += static_cast<char>(i % 251);
    c.clear();
    REQUIRE(nacl::seal(k, counting_nonce(), longer, c));
    CHECK(tohex(c).starts_with("53dd68c127e8dbddb5231810029f76deac1a0bf90029b8628b50718ab864c802cdae0049a77c9d5d0c58a313"));
    CHECK(tohex(c).ends_with("ec85272135caa7e2ebaba"));
    std::string back;
    REQUIRE(nacl::open(k, counting_nonce(), c, back));
    CHECK(back == longer);
}

TEST_CASE("a box opened with another key, another nonce, a changed byte or cut short is refused and gives nothing")
{
    noise::key alice_pub{}, bob_pub{};
    REQUIRE(noise::public_of(alice, alice_pub));
    REQUIRE(noise::public_of(bob, bob_pub));
    std::string c;
    REQUIRE(nacl::box(alice, bob_pub, counting_nonce(), "hello", c));
    std::string out;
    noise::keypair eve;
    REQUIRE(noise::generate(eve));
    CHECK_FALSE(nacl::box_open(bob, eve.pub, counting_nonce(), c, out));
    nacl::nonce other = counting_nonce();
    other[23] ^= 1;
    CHECK_FALSE(nacl::box_open(bob, alice_pub, other, c, out));
    for (size_t i = 0; i < c.size(); ++i)
    {
        std::string bent = c;
        bent[i] ^= 0x10;
        CHECK_FALSE(nacl::box_open(bob, alice_pub, counting_nonce(), bent, out));
    }
    CHECK_FALSE(nacl::box_open(bob, alice_pub, counting_nonce(), std::string_view(c).substr(0, 15), out));
    CHECK(out.empty());
    noise::key zero{};
    CHECK_FALSE(nacl::box(alice, zero, counting_nonce(), "x", out));
}
