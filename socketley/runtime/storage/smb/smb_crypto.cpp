#include "smb_crypto.h"

#include <algorithm>
#include <cstring>

#include <openssl/evp.h>

#include "../../../shared/crypto/mac.h"
#include "../../../shared/crypto/smb_kdf.h"

namespace socketley::storage::smb
{

namespace
{

constexpr std::string_view transform_magic = std::string_view("\xFDSMB", 4);

void put16(std::string& out, uint16_t v)
{
    out += static_cast<char>(v & 0xff);
    out += static_cast<char>(v >> 8);
}

void put32(std::string& out, uint32_t v)
{
    put16(out, static_cast<uint16_t>(v));
    put16(out, static_cast<uint16_t>(v >> 16));
}

void put64(std::string& out, uint64_t v)
{
    put32(out, static_cast<uint32_t>(v));
    put32(out, static_cast<uint32_t>(v >> 32));
}

uint64_t le64(std::string_view s, size_t at)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | static_cast<uint8_t>(s[at + static_cast<size_t>(i)]);
    return v;
}

uint32_t le32(std::string_view s, size_t at)
{
    uint32_t v = 0;
    for (int i = 3; i >= 0; --i)
        v = (v << 8) | static_cast<uint8_t>(s[at + static_cast<size_t>(i)]);
    return v;
}

bool offers(const std::vector<uint16_t>& v, uint16_t x)
{
    return std::find(v.begin(), v.end(), x) != v.end();
}

crypto::aead aead_of(uint16_t cipher)
{
    return cipher == cipher_aes128_ccm || cipher == cipher_aes256_ccm ? crypto::aead::ccm : crypto::aead::gcm;
}

size_t nonce_size(uint16_t cipher)
{
    return aead_of(cipher) == crypto::aead::ccm ? 11 : 12;
}

}   // namespace

uint16_t choose_dialect(const negotiate_req& r)
{
    for (const uint16_t d : {dialect_311, dialect_302, dialect_300, dialect_210, dialect_202})
        if (offers(r.dialects, d))
            return d;
    return 0;
}

uint16_t choose_cipher(const negotiate_req& r)
{
    for (const uint16_t c : {cipher_aes128_gcm, cipher_aes256_gcm, cipher_aes128_ccm, cipher_aes256_ccm})
        if (offers(r.ciphers, c))
            return c;
    return 0;
}

uint16_t choose_signing(const negotiate_req& r)
{
    for (const uint16_t s : {sign_aes_gmac, sign_aes_cmac, sign_hmac_sha256})
        if (offers(r.signing, s))
            return s;
    return sign_aes_cmac;
}

std::string preauth_next(std::string_view hash, std::string_view message)
{
    unsigned char out[64];
    unsigned int n = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha512(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, hash.data(), hash.size()) == 1 &&
                    EVP_DigestUpdate(ctx, message.data(), message.size()) == 1 &&
                    EVP_DigestFinal_ex(ctx, out, &n) == 1 && n == 64;
    EVP_MD_CTX_free(ctx);
    return ok ? std::string(reinterpret_cast<const char*>(out), 64) : std::string{};
}

session_keys derive_keys(uint16_t dialect, std::string_view session_key, std::string_view preauth, uint16_t cipher)
{
    using namespace std::string_view_literals;
    session_keys k;
    if (dialect < dialect_300)
    {
        // 2.x signs with the session key itself and encrypts nothing.
        k.signing.assign(session_key.substr(0, 16));
        return k;
    }
    const bool big = cipher == cipher_aes256_ccm || cipher == cipher_aes256_gcm;
    const size_t cipher_bytes = big ? 32 : 16;
    if (dialect == dialect_311)
    {
        k.signing     = crypto::kbkdf_sha256(session_key, "SMBSigningKey\0"sv, preauth, 16);
        k.encrypt     = crypto::kbkdf_sha256(session_key, "SMBS2CCipherKey\0"sv, preauth, cipher_bytes);
        k.decrypt     = crypto::kbkdf_sha256(session_key, "SMBC2SCipherKey\0"sv, preauth, cipher_bytes);
        k.application = crypto::kbkdf_sha256(session_key, "SMBAppKey\0"sv, preauth, 16);
        return k;
    }
    k.signing     = crypto::kbkdf_sha256(session_key, "SMB2AESCMAC\0"sv, "SmbSign\0"sv, 16);
    k.encrypt     = crypto::kbkdf_sha256(session_key, "SMB2AESCCM\0"sv, "ServerOut\0"sv, 16);
    k.decrypt     = crypto::kbkdf_sha256(session_key, "SMB2AESCCM\0"sv, "ServerIn \0"sv, 16);
    k.application = crypto::kbkdf_sha256(session_key, "SMB2APP\0"sv, "SmbRpc\0"sv, 16);
    return k;
}

std::string signature_of(uint16_t dialect, uint16_t signing, std::string_view key, std::string_view msg)
{
    if (msg.size() < header_size || key.empty())
        return {};
    std::string zeroed(msg);
    std::memset(zeroed.data() + 48, 0, 16);
    if (dialect < dialect_300)
    {
        const std::string mac = crypto::hmac_sha256(key, zeroed);
        return mac.size() == 32 ? mac.substr(0, 16) : std::string{};
    }
    if (dialect == dialect_311 && signing == sign_aes_gmac)
    {
        // The nonce: the MessageId, then whether the server sent it (bit 0) and whether it is a CANCEL (bit 1).
        std::string nonce(zeroed.substr(24, 8));
        const uint32_t flags = le32(zeroed, 16);
        const uint16_t command = static_cast<uint16_t>(static_cast<uint8_t>(zeroed[12]) | static_cast<uint8_t>(zeroed[13]) << 8);
        put32(nonce, ((flags & flag_response) ? 1u : 0u) | (command == static_cast<uint16_t>(cmd::cancel) ? 2u : 0u));
        return crypto::aes_gmac(key, nonce, zeroed);
    }
    return crypto::aes_cmac(key, zeroed);
}

void sign(uint16_t dialect, uint16_t signing, std::string_view key, std::string& msg)
{
    if (msg.size() < header_size)
        return;
    msg[16] = static_cast<char>(static_cast<uint8_t>(msg[16]) | flag_signed);
    const std::string s = signature_of(dialect, signing, key, msg);
    if (s.size() == 16)
        std::memcpy(msg.data() + 48, s.data(), 16);
}

bool signature_holds(uint16_t dialect, uint16_t signing, std::string_view key, std::string_view msg)
{
    const std::string s = signature_of(dialect, signing, key, msg);
    return s.size() == 16 && crypto::secure_equal(s, msg.substr(48, 16));
}

std::string seal_message(uint16_t cipher, std::string_view key, uint64_t nonce_counter, uint64_t session_id,
                         std::string_view plain)
{
    // Signature (the tag), Nonce (16 bytes, the cipher's own at their front), OriginalMessageSize, Reserved,
    // Flags (encrypted) and SessionId; the AAD is the header from the nonce on.
    std::string head(transform_magic);
    head.append(16, '\0');
    std::string nonce;
    put64(nonce, nonce_counter);
    nonce.append(nonce_size(cipher) - 8, '\0');
    head += nonce;
    head.append(16 - nonce.size(), '\0');
    put32(head, static_cast<uint32_t>(plain.size()));
    put16(head, 0);
    put16(head, 1);
    put64(head, session_id);
    const std::string sealed = crypto::aead_seal(aead_of(cipher), key, nonce, std::string_view(head).substr(20), plain);
    if (sealed.size() != plain.size() + 16)
        return {};
    std::memcpy(head.data() + 4, sealed.data() + plain.size(), 16);
    head.append(sealed, 0, plain.size());
    return head;
}

bool transform_session(std::string_view sealed, uint64_t& session_id)
{
    if (sealed.size() < transform_size || sealed.substr(0, 4) != transform_magic)
        return false;
    session_id = le64(sealed, 44);
    return true;
}

bool open_message(uint16_t cipher, std::string_view key, std::string_view sealed, std::string& plain)
{
    plain.clear();
    uint64_t session = 0;
    if (!transform_session(sealed, session) || static_cast<uint8_t>(sealed[42]) != 1)
        return false;
    const uint32_t size = le32(sealed, 36);
    if (size != sealed.size() - transform_size)
        return false;
    const std::string_view nonce = sealed.substr(20, nonce_size(cipher));
    std::string body(sealed.substr(transform_size));
    body.append(sealed.substr(4, 16));
    return crypto::aead_open(aead_of(cipher), key, nonce, sealed.substr(20, 32), body, plain);
}

}   // namespace socketley::storage::smb
