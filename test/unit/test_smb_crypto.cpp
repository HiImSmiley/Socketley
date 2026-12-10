// SMB 3's key derivation, signatures and ciphers, and SPNEGO's wrapping of the sign-in, against RFC 4493 and
// values Python's cryptography (50.0) and an SP800-108 of its own give for the same inputs.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <thread>
#include <vector>

#include "shared/crypto/smb_kdf.h"
#include "shared/crypto/spnego.h"
#include "shared/util/der.h"
#include "shared/util/hex.h"

namespace c = socketley::crypto;

namespace
{

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16));
    return out;
}

std::string hexof(std::string_view s)
{
    return socketley::hex_encode(s);
}

std::string seq(int from, int to)
{
    std::string s;
    for (int i = from; i < to; ++i)
        s += static_cast<char>(i);
    return s;
}

}   // namespace

TEST_CASE("SP800-108 gives SMB 3's keys, a label's own NUL and the separator both in")
{
    using namespace std::string_view_literals;
    const std::string k16 = seq(0, 16);
    CHECK(hexof(c::kbkdf_sha256(k16, "SMB2AESCMAC\0"sv, "SmbSign\0"sv, 16)) == "6234814cbb8ea9227440ebfeb5eacbe1");
    CHECK(hexof(c::kbkdf_sha256(k16, "SMBSigningKey\0"sv, std::string(64, '\0'), 16)) == "2fab293c2407aee00540e02b1c496633");
    CHECK(hexof(c::kbkdf_sha256(seq(0, 32), "SMBS2CCipherKey\0"sv, std::string(64, '\0'), 32)) ==
          "d1896bf4e3d46f392978099f8e19c1dc7f1e15c86454c0aad7196d30640e4714");
}

TEST_CASE("AES-CMAC is RFC 4493's and AES-GMAC GCM's tag of the message alone")
{
    const std::string k = unhex("2b7e151628aed2a6abf7158809cf4f3c");
    CHECK(hexof(c::aes_cmac(k, "")) == "bb1d6929e95937287fa37d129b756746");
    CHECK(hexof(c::aes_cmac(k, unhex("6bc1bee22e409f96e93d7e117393172a"))) == "070a16b46b4d4144f79bdd9dd04a287c");
    CHECK(c::aes_cmac("short", "x").empty());
    CHECK(hexof(c::aes_gmac(seq(0, 16), seq(0xb0, 0xbc), "the signed message")) == "6ca1ce47322c38bc377a9a981e308d71");
    CHECK(c::aes_gmac(seq(0, 16), seq(0, 11), "x").empty());
}

TEST_CASE("AES-CCM and AES-GCM seal as SMB's transform does, and open only what was sealed")
{
    const std::string pt = "hello, smb3 over aes-ccm", aad = "SMB2 transform header";
    const std::string n11 = seq(0xa0, 0xab), n12 = seq(0xb0, 0xbc);
    struct sample { c::aead kind; std::string key, nonce, want; };
    const sample samples[] = {
        {c::aead::ccm, seq(0, 16), n11, "8cdf281a81878ad5b1c458b88470ca956510e5928718f35e73684f08f6d3b2cd27bda37e9473ff0d"},
        {c::aead::gcm, seq(0, 16), n12, "36acdcf1a8bb0b4cd3486826ba0c7a94f9323204e481748b90ddae2148460f97ad85163151d713b8"},
        {c::aead::gcm, seq(0, 32), n12, "f13036c783e19b2c2a9aa482a22bedb0a45d2ca1384dec585a50f7180dcc6ec7cb3caa80acd9a986"},
        {c::aead::ccm, seq(0, 32), n11, "f0c42fe39e7ed43d859906d25993d19beaad3baab452f13dbe774efa104b1546ee74ebc223636454"},
    };
    for (const sample& s : samples)
    {
        const std::string sealed = c::aead_seal(s.kind, s.key, s.nonce, aad, pt);
        CHECK(hexof(sealed) == s.want);
        std::string back;
        REQUIRE(c::aead_open(s.kind, s.key, s.nonce, aad, sealed, back));
        CHECK(back == pt);
        std::string bent = sealed;
        bent[3] ^= 1;
        CHECK_FALSE(c::aead_open(s.kind, s.key, s.nonce, aad, bent, back));
        CHECK(back.empty());
        CHECK_FALSE(c::aead_open(s.kind, s.key, s.nonce, "another header", sealed, back));
    }
    std::string back;
    CHECK(c::aead_seal(c::aead::ccm, seq(0, 16), n12, aad, pt).empty());
    CHECK_FALSE(c::aead_open(c::aead::gcm, seq(0, 16), n12, aad, "short", back));
    // An empty text seals to its tag alone.
    const std::string tag = c::aead_seal(c::aead::ccm, seq(0, 16), n11, aad, "");
    CHECK(tag.size() == 16);
    REQUIRE(c::aead_open(c::aead::ccm, seq(0, 16), n11, aad, tag, back));
    CHECK(back.empty());
}

TEST_CASE("signatures and seals under many keys at once are each the one a fresh thread makes")
{
    // More keys than a thread keeps contexts for, so slots are taken over and taken back, each kind under each key.
    std::vector<std::string> keys;
    for (int i = 0; i < 40; ++i)
        keys.push_back(seq(i, i + (i % 2 ? 32 : 16)));
    const std::string aad = "SMB2 transform header";
    struct one { std::string gmac, cmac, hmac, gcm; };
    auto make = [&](const std::string& k, int m)
    {
        const std::string nonce = seq(m, m + 12), msg = "message " + std::to_string(m);
        return one{c::aes_gmac(k, nonce, {msg, "-", aad}), k.size() == 16 ? c::aes_cmac(k, {msg, aad}) : std::string(),
                   c::hmac_sha256(k, {msg, aad}), c::aead_seal(c::aead::gcm, k, nonce, aad, msg)};
    };
    // Each made alone in a thread of its own, whose kept contexts start empty.
    std::vector<one> want;
    for (size_t i = 0; i < keys.size(); ++i)
        for (int m = 0; m < 3; ++m)
            std::thread([&] { want.push_back(make(keys[i], m)); }).join();
    for (int round = 0; round < 2; ++round)
        for (size_t i = 0; i < keys.size(); ++i)
            for (int m = 0; m < 3; ++m)
            {
                const one got = make(keys[i], m), &w = want[i * 3 + static_cast<size_t>(m)];
                REQUIRE(w.gmac.size() == 16);
                CHECK(got.gmac == w.gmac);
                CHECK(got.cmac == w.cmac);
                CHECK(got.hmac == w.hmac);
                CHECK(got.gcm == w.gcm);
                // A seal that does not open under its key leaves the next one to open.
                std::string back, bent = w.gcm;
                bent.back() ^= 1;
                CHECK_FALSE(c::aead_open(c::aead::gcm, keys[i], seq(m, m + 12), aad, bent, back));
                REQUIRE(c::aead_open(c::aead::gcm, keys[i], seq(m, m + 12), aad, w.gcm, back));
                CHECK(back == "message " + std::to_string(m));
            }
}

TEST_CASE("SPNEGO: the server's offer, a client's NegTokenInit around NTLMSSP and the answers between them")
{
    namespace s = socketley::spnego;
    namespace d = socketley::der;
    const std::string offer = s::server_init({s::oid_ntlmssp});
    s::client_token t;
    REQUIRE(s::parse_client(offer, t));
    CHECK(t.init);
    CHECK(t.mechs == std::vector<std::string>{std::string(s::oid_ntlmssp)});

    // A client's first token as Windows writes it: Kerberos offered first, NTLMSSP's NEGOTIATE inside.
    const std::string negotiate = std::string("NTLMSSP\0\x01\0\0\0\x97\x82\x08\xe2", 16);
    const std::string mechs = d::tlv(d::sequence, d::tlv(d::oid_tag, d::oid(s::oid_ms_krb5)) +
                                                      d::tlv(d::oid_tag, d::oid(s::oid_ntlmssp)));
    const std::string init = d::tlv(d::sequence, d::tlv(d::context(0), mechs) +
                                                     d::tlv(d::context(2), d::tlv(d::octets, negotiate)));
    const std::string token = d::tlv(0x60, d::tlv(d::oid_tag, d::oid(s::oid_spnego)) + d::tlv(d::context(0), init));
    REQUIRE(s::parse_client(token, t));
    CHECK(t.init);
    REQUIRE(t.mechs.size() == 2);
    CHECK(t.mechs[1] == s::oid_ntlmssp);
    CHECK(t.mech_token == negotiate);
    // The mechTypes as they were sent, which a mechListMIC is made over.
    CHECK(t.mech_types == mechs);
    CHECK(t.mic.empty());

    const std::string resp = s::server_resp(s::neg_state::accept_incomplete, s::oid_ntlmssp, "CHALLENGE");
    REQUIRE(s::parse_client(resp, t));
    CHECK_FALSE(t.init);
    CHECK(t.state == 1);
    CHECK(t.mech_token == "CHALLENGE");
    REQUIRE(s::parse_client(s::server_resp(s::neg_state::accept_completed, {}, {}), t));
    CHECK(t.state == 0);
    CHECK(t.mech_token.empty());
    CHECK(t.mic.empty());
    REQUIRE(s::parse_client(s::server_resp(s::neg_state::accept_completed, {}, {}, "sixteen byte mic"), t));
    CHECK(t.mic == "sixteen byte mic");
    // A client's last token with its mechListMIC beside the AUTHENTICATE.
    const std::string last = d::tlv(d::context(1), d::tlv(d::sequence, d::tlv(d::context(2), d::tlv(d::octets, "AUTH")) +
                                                                      d::tlv(d::context(3), d::tlv(d::octets, "MIC!"))));
    REQUIRE(s::parse_client(last, t));
    CHECK(t.mech_token == "AUTH");
    CHECK(t.mic == "MIC!");

    for (size_t n = 0; n < token.size(); ++n)
        CHECK_FALSE_MESSAGE(s::parse_client(std::string_view(token).substr(0, n), t), n);
    // Another OID where SPNEGO's must be, and a token that is neither.
    std::string other = token;
    other[other.find(d::oid(s::oid_spnego)) + 2] ^= 1;
    CHECK_FALSE(s::parse_client(other, t));
    CHECK_FALSE(s::parse_client(d::tlv(d::sequence, "x"), t));
}
