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
    // MS-SMB2 3.3.5.5.3: Session.SessionKey is the first 16 bytes of what the sign-in gave, which signing and the
    // application key come from; the AES-256 ciphers' keys come from the whole of it (Session.FullSessionKey), which
    // only Kerberos makes longer than 16 bytes.
    std::string sk(session_key.substr(0, 16));
    sk.resize(16, '\0');
    if (dialect == dialect_311)
    {
        const std::string_view cipher_key = big ? session_key : std::string_view(sk);
        k.signing     = crypto::kbkdf_sha256(sk, "SMBSigningKey\0"sv, preauth, 16);
        k.encrypt     = crypto::kbkdf_sha256(cipher_key, "SMBS2CCipherKey\0"sv, preauth, cipher_bytes);
        k.decrypt     = crypto::kbkdf_sha256(cipher_key, "SMBC2SCipherKey\0"sv, preauth, cipher_bytes);
        k.application = crypto::kbkdf_sha256(sk, "SMBAppKey\0"sv, preauth, 16);
        return k;
    }
    session_key = sk;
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
    // The message with its signature field taken as zero, fed in pieces so nothing of it is copied.
    static constexpr char zeros[16] = {};
    const std::string_view head = msg.substr(0, 48), zero(zeros, sizeof zeros), rest = msg.substr(64);
    // HMAC-SHA256 in 2.x, and in 3.1.1 where a client's SIGNING_CAPABILITIES offered no AES (MS-SMB2 3.1.4.1).
    if (dialect < dialect_300 || (dialect == dialect_311 && signing == sign_hmac_sha256))
    {
        const std::string mac = crypto::hmac_sha256(key, {head, zero, rest});
        return mac.size() == 32 ? mac.substr(0, 16) : std::string{};
    }
    if (dialect == dialect_311 && signing == sign_aes_gmac)
    {
        // The nonce: the MessageId, then whether the server sent it (bit 0) and whether it is a CANCEL (bit 1).
        std::string nonce(msg.substr(24, 8));
        const uint32_t flags = le32(msg, 16);
        const uint16_t command = static_cast<uint16_t>(static_cast<uint8_t>(msg[12]) | static_cast<uint8_t>(msg[13]) << 8);
        put32(nonce, ((flags & flag_response) ? 1u : 0u) | (command == static_cast<uint16_t>(cmd::cancel) ? 2u : 0u));
        return crypto::aes_gmac(key, nonce, {head, zero, rest});
    }
    return crypto::aes_cmac(key, {head, zero, rest});
}

void sign(uint16_t dialect, uint16_t signing, std::string_view key, std::string& msg)
{
    sign(dialect, signing, key, msg.data(), msg.size());
}

void sign(uint16_t dialect, uint16_t signing, std::string_view key, char* msg, size_t n)
{
    if (n < header_size)
        return;
    msg[16] = static_cast<char>(static_cast<uint8_t>(msg[16]) | flag_signed);
    const std::string s = signature_of(dialect, signing, key, std::string_view(msg, n));
    if (s.size() == 16)
        std::memcpy(msg + 48, s.data(), 16);
}

bool signature_holds(uint16_t dialect, uint16_t signing, std::string_view key, std::string_view msg)
{
    const std::string s = signature_of(dialect, signing, key, msg);
    return s.size() == 16 && crypto::secure_equal(s, msg.substr(48, 16));
}

bool seal_in_place(uint16_t cipher, std::string_view key, uint64_t nonce_counter, uint64_t session_id, char* head,
                   char* msg, size_t n)
{
    // Signature (the tag), Nonce (16 bytes, the cipher's own at their front), OriginalMessageSize, Reserved,
    // Flags (encrypted) and SessionId; the AAD is the header from the nonce on.
    std::string h(transform_magic);
    h.append(16, '\0');
    std::string nonce;
    put64(nonce, nonce_counter);
    nonce.append(nonce_size(cipher) - 8, '\0');
    h += nonce;
    h.append(16 - nonce.size(), '\0');
    put32(h, static_cast<uint32_t>(n));
    put16(h, 0);
    put16(h, 1);
    put64(h, session_id);
    if (!crypto::aead_seal_in_place(aead_of(cipher), key, nonce, std::string_view(h).substr(20), msg, n, h.data() + 4))
        return false;
    std::memcpy(head, h.data(), transform_size);
    return true;
}

std::string seal_message(uint16_t cipher, std::string_view key, uint64_t nonce_counter, uint64_t session_id,
                         std::string_view plain)
{
    std::string out(transform_size, '\0');
    out.append(plain);
    if (!seal_in_place(cipher, key, nonce_counter, session_id, out.data(), out.data() + transform_size, plain.size()))
        return {};
    return out;
}

bool transform_session(std::string_view sealed, uint64_t& session_id)
{
    if (sealed.size() < transform_size || sealed.substr(0, 4) != transform_magic)
        return false;
    session_id = le64(sealed, 44);
    return true;
}

bool open_in_place(uint16_t cipher, std::string_view key, char* sealed, size_t n)
{
    const std::string_view v(sealed, n);
    uint64_t session = 0;
    if (!transform_session(v, session) || static_cast<uint8_t>(v[42]) != 1 || le32(v, 36) != n - transform_size)
        return false;
    return crypto::aead_open_in_place(aead_of(cipher), key, v.substr(20, nonce_size(cipher)), v.substr(20, 32),
                                      sealed + transform_size, n - transform_size, sealed + 4);
}

bool open_message(uint16_t cipher, std::string_view key, std::string_view sealed, std::string& plain)
{
    plain.clear();
    std::string buf(sealed);
    if (!open_in_place(cipher, key, buf.data(), buf.size()))
        return false;
    plain = buf.substr(transform_size);
    return true;
}

}   // namespace socketley::storage::smb
