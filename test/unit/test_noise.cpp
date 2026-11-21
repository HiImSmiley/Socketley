#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/crypto/noise_handshake.h"
#include "shared/crypto/noise_primitives.h"
#include "shared/crypto/noise_transport.h"
#include "shared/crypto/mac.h"

#include <string>

using namespace socketley::noise;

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

key key_of(std::string_view h)
{
    const std::string b = unhex(h);
    key k{};
    REQUIRE(b.size() == k.size());
    std::copy(b.begin(), b.end(), k.begin());
    return k;
}

keypair pair_of(std::string_view priv)
{
    keypair p;
    p.priv = key_of(priv);
    REQUIRE(public_of(p.priv, p.pub));
    return p;
}

std::string hex_of(const key& k)
{
    return tohex(std::string_view(reinterpret_cast<const char*>(k.data()), k.size()));
}

}   // namespace

TEST_CASE("X25519 as RFC 7748 6.1 has it")
{
    const keypair alice = pair_of("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const keypair bob = pair_of("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    CHECK(hex_of(alice.pub) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    CHECK(hex_of(bob.pub) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    key ab{}, ba{};
    REQUIRE(dh(alice.priv, bob.pub, ab));
    REQUIRE(dh(bob.priv, alice.pub, ba));
    CHECK(hex_of(ab) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    CHECK(ab == ba);
}

TEST_CASE("X25519 refuses a low-order public key, whose result is all zeros")
{
    const keypair alice = pair_of("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    key zero{}, out{};
    CHECK_FALSE(dh(alice.priv, zero, out));
    key one{};
    one[0] = 1;
    CHECK_FALSE(dh(alice.priv, one, out));
}

TEST_CASE("a generated key is clamped as wg genkey clamps it, and its public half matches")
{
    keypair p;
    REQUIRE(generate(p));
    CHECK((p.priv[0] & 7) == 0);
    CHECK((p.priv[31] & 0x80) == 0);
    CHECK((p.priv[31] & 0x40) == 0x40);
    key pub{};
    REQUIRE(public_of(p.priv, pub));
    CHECK(pub == p.pub);
    keypair q;
    REQUIRE(generate(q));
    CHECK(q.priv != p.priv);
}

TEST_CASE("BLAKE2s-256 as RFC 7693 appendix B has it, and its HMAC")
{
    uint8_t out[hash_bytes];
    REQUIRE(blake2s("ab", "c", out));
    CHECK(tohex(std::string_view(reinterpret_cast<const char*>(out), hash_bytes)) ==
          "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    // HMAC-BLAKE2s against Python's hmac over hashlib.blake2s.
    const std::string mac = socketley::crypto::hmac(EVP_blake2s256(), "key",
                                                    "The quick brown fox jumps over the lazy dog");
    CHECK(tohex(mac) == "f93215bb90d4af4c3061cd932fb169fb8bb8a91d0b4022baea1271e1323cd9a0");
}

TEST_CASE("HKDF-SHA256 as RFC 5869 A.1 has it")
{
    uint8_t okm[42];
    REQUIRE(socketley::crypto::hkdf(EVP_sha256(), unhex("000102030405060708090a0b0c"),
                                    unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), unhex("f0f1f2f3f4f5f6f7f8f9"),
                                    okm, sizeof okm));
    CHECK(tohex(std::string_view(reinterpret_cast<const char*>(okm), sizeof okm)) ==
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

TEST_CASE("ChaCha20-Poly1305 with Noise's nonce, as Python's cryptography seals it, and a changed byte is refused")
{
    std::string k;
    for (int i = 0x80; i < 0xa0; ++i)
        k += static_cast<char>(i);
    aead a;
    REQUIRE(a.set_key(reinterpret_cast<const uint8_t*>(k.data())));
    // RFC 8439 2.8.2's key, text and AAD under the nonce 00000000 4041424344454647, which is Noise's for this counter.
    const uint64_t n = 0x4746454443424140ull;
    const std::string plain = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                              "future, sunscreen would be it.";
    const std::string ad = unhex("50515253c0c1c2c3c4c5c6c7");
    std::string sealed;
    REQUIRE(a.seal(n, ad, plain, sealed));
    CHECK(tohex(sealed) ==
          "a479cb54628946d6f4042a8e384ef4bd2fbc7330b8be55eb2d8dc18aaa51d66a8ec1f8d3619a258db0ac56956015b7b4937e9b8e6aa9"
          "57b3dc0214d803d77660aabc913092971da8f207171ce7843608162e2e759d8efc25d8d0936990af63c820ba87e8a955b5c8274ef7d1"
          "0f6fafd046472dbf189b668bd430aef9147e99cb6c89");
    std::string back;
    REQUIRE(a.open(n, ad, sealed, back));
    CHECK(back == plain);
    std::string bad = sealed;
    bad[5] ^= 1;
    back.clear();
    CHECK_FALSE(a.open(n, ad, bad, back));
    CHECK(back.empty());
    bad = sealed;
    bad.back() ^= 1;
    CHECK_FALSE(a.open(n, ad, bad, back));
    CHECK_FALSE(a.open(n + 1, ad, sealed, back));
    CHECK_FALSE(a.open(n, "x", sealed, back));
    CHECK_FALSE(a.open(n, ad, std::string_view(sealed).substr(0, 15), back));
    // The context held across messages gives the same bytes again for the same nonce.
    std::string again;
    REQUIRE(a.seal(n, ad, plain, again));
    CHECK(again == sealed);
}

TEST_CASE("Noise_IK_25519_ChaChaPoly_BLAKE2s as cacophony's vector has it")
{
    const std::string prologue = unhex("4a6f686e2047616c74");
    const keypair is = pair_of("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1");
    const keypair ie = pair_of("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
    const keypair rs = pair_of("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
    const keypair re = pair_of("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
    CHECK(hex_of(rs.pub) == "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62");

    ik_handshake init = ik_handshake::initiator(is, rs.pub, prologue);
    ik_handshake resp = ik_handshake::responder(rs, prologue);
    init.use_ephemeral(ie);
    resp.use_ephemeral(re);

    std::string m1, p1;
    REQUIRE(init.write_message(unhex("4c756477696720766f6e204d69736573"), m1));
    CHECK(tohex(m1) == "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440b03ddc7aac5123d06a1b23b71670e3"
                       "2e76c28239a7ca4ac8f784de7e44c1adbfc6e83fef7352a58d9d56157400c0a737b1d171ce368229c7b752ac25b8fa"
                       "f4eca690f6d896f543be02c996ab2b86b76");
    REQUIRE(resp.read_message(m1, p1));
    CHECK(p1 == unhex("4c756477696720766f6e204d69736573"));
    CHECK(resp.remote_static() == is.pub);

    std::string m2, p2;
    REQUIRE(resp.write_message(unhex("4d757272617920526f746862617264"), m2));
    CHECK(tohex(m2) == "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d9b5a8927f0ac9655ef76833bc7e556"
                       "1f42e691ac8404efd6fbd6308b6a27c");
    REQUIRE(init.read_message(m2, p2));
    CHECK(p2 == unhex("4d757272617920526f746862617264"));
    REQUIRE(init.done());
    REQUIRE(resp.done());
    const hash& h = init.handshake_hash();
    CHECK(tohex(std::string_view(reinterpret_cast<const char*>(h.data()), h.size())) ==
          "48f3cb8bc9319da4ba1e9933991b1c4ed4034f1f126a76d3a1fbcfd7f94248d4");
    CHECK(init.handshake_hash() == resp.handshake_hash());

    cipher_state i_send, i_recv, r_send, r_recv;
    REQUIRE(init.split(i_send, i_recv));
    REQUIRE(resp.split(r_send, r_recv));
    // The transport messages alternate, initiator first.
    const char* msgs[][2] = {
        {"462e20412e20486179656b", "2c256ed08fcd08c2980f954ee4beaccb61c9581340f5dd2fd1cf3b"},
        {"4361726c204d656e676572", "d6033f70eee20945c7c9dba304e397ee3b284ff5e00fd9efb095d3"},
        {"4a65616e2d426170746973746520536179", "a9c068ca5d8babf72560652d8e851adbfac35c8a66e810d560863173e96adf4cfe"},
        {"457567656e2042f6686d20766f6e2042617765726b",
         "2a09d8f459e5927e40fdd2eddc99bdafb04e13a26f145cb5cfe9e6ba34c94331ebc17d5156"},
    };
    for (size_t i = 0; i < 4; ++i)
    {
        cipher_state& send = i % 2 == 0 ? i_send : r_send;
        cipher_state& recv = i % 2 == 0 ? r_recv : i_recv;
        std::string c, p;
        REQUIRE(send.encrypt({}, unhex(msgs[i][0]), c));
        CHECK(tohex(c) == msgs[i][1]);
        REQUIRE(recv.decrypt({}, c, p));
        CHECK(p == unhex(msgs[i][0]));
    }
}

TEST_CASE("an IK responder refuses a first message from an initiator that pinned another key")
{
    keypair is, rs, other;
    REQUIRE(generate(is));
    REQUIRE(generate(rs));
    REQUIRE(generate(other));
    ik_handshake init = ik_handshake::initiator(is, other.pub, "p");
    ik_handshake resp = ik_handshake::responder(rs, "p");
    std::string m1, p1;
    REQUIRE(init.write_message("hello", m1));
    CHECK_FALSE(resp.read_message(m1, p1));
    CHECK(resp.failed());
    // And once failed, nothing more.
    std::string m2;
    CHECK_FALSE(resp.write_message("x", m2));
}

TEST_CASE("an IK handshake refuses a different prologue, a cut message and a message out of turn")
{
    keypair is, rs;
    REQUIRE(generate(is));
    REQUIRE(generate(rs));
    {
        ik_handshake init = ik_handshake::initiator(is, rs.pub, "socketley-mesh/1");
        ik_handshake resp = ik_handshake::responder(rs, "socketley-mesh/2");
        std::string m1, p1;
        REQUIRE(init.write_message("", m1));
        CHECK_FALSE(resp.read_message(m1, p1));
    }
    {
        ik_handshake init = ik_handshake::initiator(is, rs.pub, "p");
        ik_handshake resp = ik_handshake::responder(rs, "p");
        std::string m1, p1;
        REQUIRE(init.write_message("payload", m1));
        CHECK_FALSE(resp.read_message(std::string_view(m1).substr(0, ik_first_overhead - 1), p1));
    }
    {
        ik_handshake init = ik_handshake::initiator(is, rs.pub, "p");
        std::string m1, p1;
        CHECK_FALSE(init.read_message(std::string(96, 'x'), p1));
        ik_handshake resp = ik_handshake::responder(rs, "p");
        CHECK_FALSE(resp.write_message("", m1));
    }
}

TEST_CASE("the transport's records: whole, cut anywhere, many at once, and a forged one ends the link")
{
    keypair is, rs;
    REQUIRE(generate(is));
    REQUIRE(generate(rs));
    ik_handshake init = ik_handshake::initiator(is, rs.pub, "p");
    ik_handshake resp = ik_handshake::responder(rs, "p");
    std::string m1, m2, p;
    REQUIRE(init.write_message("", m1));
    REQUIRE(resp.read_message(m1, p));
    REQUIRE(resp.write_message("", m2));
    REQUIRE(init.read_message(m2, p));
    cipher_state is_, ir, rs_, rr;
    REQUIRE(init.split(is_, ir));
    REQUIRE(resp.split(rs_, rr));
    transport a(std::move(is_), std::move(ir));
    transport b(std::move(rs_), std::move(rr));

    std::string big(200000, 'z');
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<char>(i * 7);
    std::string wire;
    REQUIRE(a.seal("first", wire));
    REQUIRE(a.seal(big, wire));
    REQUIRE(a.seal("", wire));
    REQUIRE(a.seal("last", wire));
    // A byte at a time.
    std::string got;
    for (const char c : wire)
        REQUIRE(b.open(std::string_view(&c, 1), got));
    CHECK(got == "first" + big + "last");
    CHECK(b.buffered() == 0);

    // A forged byte in a record ends it, and everything after.
    std::string w2;
    REQUIRE(a.seal("again", w2));
    w2[3] ^= 0x40;
    got.clear();
    CHECK_FALSE(b.open(w2, got));
    CHECK_FALSE(b.error().empty());
    CHECK(got.empty());
    std::string w3;
    REQUIRE(a.seal("more", w3));
    CHECK_FALSE(b.open(w3, got));
}

TEST_CASE("a record replayed or reordered is not authentic, since the counter moved on")
{
    keypair is, rs;
    REQUIRE(generate(is));
    REQUIRE(generate(rs));
    ik_handshake init = ik_handshake::initiator(is, rs.pub, "p");
    ik_handshake resp = ik_handshake::responder(rs, "p");
    std::string m1, m2, p;
    REQUIRE(init.write_message("", m1));
    REQUIRE(resp.read_message(m1, p));
    REQUIRE(resp.write_message("", m2));
    REQUIRE(init.read_message(m2, p));
    cipher_state is_, ir, rs_, rr;
    REQUIRE(init.split(is_, ir));
    REQUIRE(resp.split(rs_, rr));
    std::string c1, c2, out;
    REQUIRE(is_.encrypt({}, "one", c1));
    REQUIRE(is_.encrypt({}, "two", c2));
    CHECK_FALSE(rr.decrypt({}, c2, out));
    // Its own direction's key is not the other's.
    CHECK_FALSE(ir.decrypt({}, c1, out));
}
