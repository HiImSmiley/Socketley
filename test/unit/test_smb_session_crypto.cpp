// What a session signs and seals with: the dialect and algorithms chosen, 3.1.1's preauth hash, the keys each dialect
// makes, signatures that hold and break, and the transform header.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <string>

#include "runtime/storage/smb/smb_crypto.h"
#include "shared/crypto/mac.h"
#include "shared/crypto/smb_kdf.h"

using namespace socketley::storage::smb;

namespace
{

std::string message(uint64_t mid, uint32_t flags, uint16_t command = static_cast<uint16_t>(cmd::read))
{
    header h;
    h.command    = command;
    h.message_id = mid;
    h.flags      = flags;
    h.session_id = 0x55;
    std::string m;
    write_header(m, h);
    return m + "body of the message";
}

}   // namespace

TEST_CASE("the dialect, the cipher and the signing algorithm a server chooses")
{
    negotiate_req r;
    r.dialects = {dialect_202, dialect_210, dialect_300};
    CHECK(choose_dialect(r) == dialect_300);
    r.dialects.push_back(dialect_311);
    CHECK(choose_dialect(r) == dialect_311);
    r.dialects = {0x0100};
    CHECK(choose_dialect(r) == 0);
    r.ciphers = {cipher_aes128_ccm, cipher_aes256_gcm};
    CHECK(choose_cipher(r) == cipher_aes256_gcm);
    r.ciphers = {cipher_aes128_ccm, cipher_aes128_gcm};
    CHECK(choose_cipher(r) == cipher_aes128_gcm);
    r.ciphers = {};
    CHECK(choose_cipher(r) == 0);
    CHECK(choose_signing(r) == sign_aes_cmac);
    r.signing = {sign_hmac_sha256, sign_aes_gmac};
    CHECK(choose_signing(r) == sign_aes_gmac);
}

TEST_CASE("the preauth hash chains SHA-512 over the messages, and each dialect's keys are SP800-108's")
{
    using namespace std::string_view_literals;
    std::string h = preauth_start();
    h = preauth_next(h, "negotiate request");
    REQUIRE(h.size() == 64);
    const std::string h2 = preauth_next(h, "negotiate response");
    CHECK(h2 != h);
    CHECK(preauth_next(preauth_next(preauth_start(), "negotiate request"), "negotiate response") == h2);

    const std::string sk(16, '\x11');
    const session_keys k311 = derive_keys(dialect_311, sk, h2, cipher_aes128_gcm);
    CHECK(k311.signing == socketley::crypto::kbkdf_sha256(sk, "SMBSigningKey\0"sv, h2, 16));
    CHECK(k311.encrypt == socketley::crypto::kbkdf_sha256(sk, "SMBS2CCipherKey\0"sv, h2, 16));
    CHECK(k311.decrypt != k311.encrypt);
    CHECK(derive_keys(dialect_311, std::string(32, 'k'), h2, cipher_aes256_gcm).encrypt.size() == 32);
    const session_keys k300 = derive_keys(dialect_300, sk, {}, 0);
    CHECK(k300.signing == socketley::crypto::kbkdf_sha256(sk, "SMB2AESCMAC\0"sv, "SmbSign\0"sv, 16));
    CHECK(k300.decrypt == socketley::crypto::kbkdf_sha256(sk, "SMB2AESCCM\0"sv, "ServerIn \0"sv, 16));
    CHECK(derive_keys(dialect_210, sk, {}, 0).signing == sk);
}

TEST_CASE("a signature holds on what was signed, and on nothing changed after")
{
    const std::string key(16, '\x22');
    for (const auto& [dialect, alg] : {std::pair{dialect_210, sign_hmac_sha256}, std::pair{dialect_300, sign_aes_cmac},
                                       std::pair{dialect_311, sign_aes_cmac}, std::pair{dialect_311, sign_aes_gmac}})
    {
        std::string m = message(7, flag_response);
        sign(dialect, alg, key, m);
        CHECK((static_cast<uint8_t>(m[16]) & flag_signed));
        CHECK(signature_holds(dialect, alg, key, m));
        std::string bent = m;
        bent[70] ^= 1;
        CHECK_FALSE(signature_holds(dialect, alg, key, bent));
        CHECK_FALSE(signature_holds(dialect, alg, std::string(16, '\x23'), m));
    }
    // GMAC's nonce takes who sent it: a client's message signed as the server's does not hold.
    std::string server = message(9, flag_response);
    std::string client = message(9, 0);
    sign(dialect_311, sign_aes_gmac, key, server);
    sign(dialect_311, sign_aes_gmac, key, client);
    CHECK(server.substr(48, 16) != client.substr(48, 16));
}

TEST_CASE("a sealed message opens with its key and nothing else, and names its session")
{
    const std::string plain = message(3, flag_response);
    for (const uint16_t c : {cipher_aes128_ccm, cipher_aes128_gcm, cipher_aes256_ccm, cipher_aes256_gcm})
    {
        const std::string key(c == cipher_aes256_ccm || c == cipher_aes256_gcm ? 32 : 16, '\x33');
        const std::string sealed = seal_message(c, key, 42, 0x55, plain);
        REQUIRE(sealed.size() == transform_size + plain.size());
        uint64_t sid = 0;
        REQUIRE(transform_session(sealed, sid));
        CHECK(sid == 0x55);
        std::string back;
        REQUIRE(open_message(c, key, sealed, back));
        CHECK(back == plain);
        std::string bent = sealed;
        bent[transform_size + 5] ^= 1;
        CHECK_FALSE(open_message(c, key, bent, back));
        bent = sealed;
        bent[44] ^= 1;
        CHECK_FALSE(open_message(c, key, bent, back));
        CHECK_FALSE(open_message(c, std::string(key.size(), '\x34'), sealed, back));
        // Two counters, two nonces, two ciphertexts of one message.
        CHECK(seal_message(c, key, 43, 0x55, plain) != sealed);
    }
    std::string back;
    CHECK_FALSE(open_message(cipher_aes128_gcm, std::string(16, 'k'), "short", back));
}

TEST_CASE("a signature is taken over the message in pieces, its own field as zeros, as over a copy with it zeroed")
{
    namespace c = socketley::crypto;
    const std::string key(16, '\x24');
    std::string m = message(11, flag_response) + std::string(70000, 'x');
    // A signature already in the field, which the one taken now must not see.
    for (size_t i = 48; i < 64; ++i)
        m[i] = static_cast<char>(0xA0 + i);
    std::string zeroed = m;
    std::fill(zeroed.begin() + 48, zeroed.begin() + 64, '\0');
    CHECK(signature_of(dialect_210, sign_hmac_sha256, key, m) == c::hmac_sha256(key, zeroed).substr(0, 16));
    CHECK(signature_of(dialect_300, sign_aes_cmac, key, m) == c::aes_cmac(key, zeroed));
    std::string nonce = zeroed.substr(24, 8) + std::string("\x01\x00\x00\x00", 4);
    CHECK(signature_of(dialect_311, sign_aes_gmac, key, m) == c::aes_gmac(key, nonce, zeroed));
    // The pieces of a MAC are the message they make.
    CHECK(c::aes_cmac(key, {std::string_view(m).substr(0, 7), std::string_view(m).substr(7)}) == c::aes_cmac(key, m));
    CHECK(c::hmac_sha256(key, {std::string_view(m).substr(0, 100), {}, std::string_view(m).substr(100)}) ==
          c::hmac_sha256(key, m));
}

TEST_CASE("sealed and opened in place, a message is what seal_message and open_message make of it")
{
    const std::string plain = message(5, flag_response) + std::string(100000, 'p');
    for (const uint16_t cph : {cipher_aes128_ccm, cipher_aes128_gcm, cipher_aes256_ccm, cipher_aes256_gcm})
    {
        const std::string key(cph == cipher_aes256_ccm || cph == cipher_aes256_gcm ? 32 : 16, '\x35');
        std::string buf(transform_size, '\0');
        buf += plain;
        REQUIRE(seal_in_place(cph, key, 77, 0x55, buf.data(), buf.data() + transform_size, plain.size()));
        CHECK(buf == seal_message(cph, key, 77, 0x55, plain));
        std::string bent = buf;
        bent[transform_size + 9] ^= 1;
        CHECK_FALSE(open_in_place(cph, key, bent.data(), bent.size()));
        REQUIRE(open_in_place(cph, key, buf.data(), buf.size()));
        CHECK(std::string_view(buf).substr(transform_size) == plain);
    }
}

TEST_CASE("a message's signature by the algorithm negotiated: HMAC-SHA256 in 2.x and in 3.1.1 when chosen, CMAC, GMAC")
{
    std::string msg(64 + 40, '\0');
    msg[0] = '\xFE';
    msg[1] = 'S';
    msg[2] = 'M';
    msg[3] = 'B';
    msg[4] = 64;
    msg[24] = 9;   // MessageId
    for (size_t i = 64; i < msg.size(); ++i)
        msg[i] = static_cast<char>(i);
    const std::string key(16, '\x42');
    std::string zeroed = msg;
    const std::string hmac = socketley::crypto::hmac_sha256(key, zeroed).substr(0, 16);
    const std::string cmac = socketley::crypto::aes_cmac(key, zeroed);
    CHECK(signature_of(dialect_210, sign_hmac_sha256, key, msg) == hmac);
    CHECK(signature_of(dialect_311, sign_hmac_sha256, key, msg) == hmac);
    CHECK(signature_of(dialect_311, sign_aes_cmac, key, msg) == cmac);
    CHECK(signature_of(dialect_300, sign_aes_cmac, key, msg) == cmac);
    CHECK(signature_of(dialect_311, sign_aes_gmac, key, msg) != cmac);
    // What is signed with one is checked with it, and not with another.
    std::string signed_msg = msg;
    sign(dialect_311, sign_hmac_sha256, key, signed_msg);
    CHECK(signature_holds(dialect_311, sign_hmac_sha256, key, signed_msg));
    CHECK_FALSE(signature_holds(dialect_311, sign_aes_cmac, key, signed_msg));
}
