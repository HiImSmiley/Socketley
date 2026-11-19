// What a session signs and seals with: the dialect and algorithms chosen, 3.1.1's preauth hash, the keys each dialect
// makes, signatures that hold and break, and the transform header.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "runtime/storage/smb/smb_crypto.h"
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
