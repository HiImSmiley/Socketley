#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>

// HMACs under a secret, the digests and key derivation SCRAM is made of, and the comparison of what they make, never
// both by one caller's own hand.
namespace socketley::crypto
{

inline constexpr size_t sha256_bytes = 32;

// The raw HMAC-SHA256 of `msg` under `key` into the 32 bytes at `out`; false when OpenSSL could not compute it, which
// leaves them unusable.
inline bool hmac_sha256(std::string_view key, std::string_view msg, uint8_t* out)
{
    unsigned int n = 0;
    return HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), out, &n) != nullptr &&
           n == sha256_bytes;
}

// The same 32 bytes as a string, empty on failure.
inline std::string hmac_sha256(std::string_view key, std::string_view msg)
{
    uint8_t out[sha256_bytes];
    return hmac_sha256(key, msg, out) ? std::string(reinterpret_cast<const char*>(out), sizeof out) : std::string{};
}

// An HMAC-SHA256 key made ready once, for a key that signs many messages: each one copies the keyed state, which
// costs 0.39 us where hmac_sha256() costs 0.94 by fetching the digest and keying it again each time (OpenSSL 3.0).
class hmac_sha256_key
{
public:
    hmac_sha256_key() = default;
    ~hmac_sha256_key() { EVP_MAC_CTX_free(m_ctx); }
    hmac_sha256_key(const hmac_sha256_key&) = delete;
    hmac_sha256_key& operator=(const hmac_sha256_key&) = delete;

    // False when OpenSSL could not key it, which leaves it signing nothing.
    bool set(std::string_view key)
    {
        EVP_MAC_CTX_free(m_ctx);
        m_ctx = nullptr;
        static EVP_MAC* const mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        if (!mac)
            return false;
        EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
        char digest_name[] = "SHA256";
        const OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string("digest", digest_name, 0), OSSL_PARAM_END};
        if (!ctx || EVP_MAC_init(ctx, reinterpret_cast<const unsigned char*>(key.data()), key.size(), params) != 1)
        {
            EVP_MAC_CTX_free(ctx);
            return false;
        }
        m_ctx = ctx;
        return true;
    }

    // No key: it signs nothing.
    void set_none()
    {
        EVP_MAC_CTX_free(m_ctx);
        m_ctx = nullptr;
    }

    // The 32 bytes as a string, empty on failure.
    std::string sign(std::string_view msg) const
    {
        EVP_MAC_CTX* c = m_ctx ? EVP_MAC_CTX_dup(m_ctx) : nullptr;
        unsigned char out[sha256_bytes];
        size_t n = 0;
        const bool ok = c && EVP_MAC_update(c, reinterpret_cast<const unsigned char*>(msg.data()), msg.size()) == 1 &&
                        EVP_MAC_final(c, out, &n, sizeof out) == 1 && n == sha256_bytes;
        EVP_MAC_CTX_free(c);
        return ok ? std::string(reinterpret_cast<const char*>(out), n) : std::string{};
    }

private:
    EVP_MAC_CTX* m_ctx{nullptr};
};

// HMAC-SHA1, which only AWS Signature Version 2 still asks for; empty on failure.
inline std::string hmac_sha1(std::string_view key, std::string_view msg)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int  n = 0;
    if (!HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>(msg.data()),
              msg.size(), out, &n))
        return {};
    return std::string(reinterpret_cast<const char*>(out), n);
}

// An HMAC of `msg` under `key` with the digest `md`, the bytes as a string; empty on failure.
inline std::string hmac(const EVP_MD* md, std::string_view key, std::string_view msg)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int  n = 0;
    if (!HMAC(md, key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>(msg.data()),
              msg.size(), out, &n))
        return {};
    return std::string(reinterpret_cast<const char*>(out), n);
}

inline std::string hmac_sha512(std::string_view key, std::string_view msg) { return hmac(EVP_sha512(), key, msg); }

// The digest of `msg` with `md`; empty on failure.
inline std::string digest(const EVP_MD* md, std::string_view msg)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int  n = 0;
    if (!EVP_Digest(msg.data(), msg.size(), out, &n, md, nullptr))
        return {};
    return std::string(reinterpret_cast<const char*>(out), n);
}

// PBKDF2 of RFC 8018 with HMAC over `md`, `len` bytes of it (SCRAM's Hi()); empty on failure.
inline std::string pbkdf2(const EVP_MD* md, std::string_view password, std::string_view salt, int iterations, size_t len)
{
    std::string out(len, '\0');
    if (iterations < 1 ||
        !PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                           reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()),
                           iterations, md, static_cast<int>(len), reinterpret_cast<unsigned char*>(out.data())))
        return {};
    return out;
}

// HKDF-Expand of RFC 5869 with HMAC over `md`: `n` bytes, at most 255 blocks, from the key `prk` and `info` into
// `out`; false when OpenSSL could not compute them, which leaves them unusable.
inline bool hkdf_expand(const EVP_MD* md, std::string_view prk, std::string_view info, uint8_t* out, size_t n)
{
    const size_t block = static_cast<size_t>(EVP_MD_get_size(md));
    if (block == 0 || block > EVP_MAX_MD_SIZE || n > 255 * block)
        return false;
    // T(i) = HMAC(prk, T(i-1) | info | i), the previous block at the front of `msg`.
    std::string msg;
    msg.reserve(block + info.size() + 1);
    unsigned char t[EVP_MAX_MD_SIZE] = {};
    unsigned int tn = 0;
    bool ok = true;
    for (size_t at = 0, i = 1; ok && at < n; ++i)
    {
        msg.assign(reinterpret_cast<const char*>(t), tn);
        msg.append(info);
        msg += static_cast<char>(i);
        ok = HMAC(md, prk.data(), static_cast<int>(prk.size()), reinterpret_cast<const unsigned char*>(msg.data()),
                  msg.size(), t, &tn) != nullptr &&
             tn == block;
        if (ok)
        {
            const size_t take = std::min(block, n - at);
            std::memcpy(out + at, t, take);
            at += take;
        }
    }
    OPENSSL_cleanse(t, sizeof t);
    OPENSSL_cleanse(msg.data(), msg.size());
    return ok;
}

// HKDF of RFC 5869, Extract with `salt` and then Expand, as hkdf_expand() says.
inline bool hkdf(const EVP_MD* md, std::string_view salt, std::string_view ikm, std::string_view info, uint8_t* out,
                 size_t n)
{
    unsigned char prk[EVP_MAX_MD_SIZE];
    unsigned int pn = 0;
    const bool ok = HMAC(md, salt.data(), static_cast<int>(salt.size()),
                         reinterpret_cast<const unsigned char*>(ikm.data()), ikm.size(), prk, &pn) != nullptr &&
                    hkdf_expand(md, std::string_view(reinterpret_cast<const char*>(prk), pn), info, out, n);
    OPENSSL_cleanse(prk, sizeof prk);
    return ok;
}

// HMAC-MD5, which NTLM proves a password and derives its session key with; empty on failure.
inline std::string hmac_md5(std::string_view key, std::string_view msg) { return hmac(EVP_md5(), key, msg); }

// MD5, which NTLM's session security derives its signing and sealing keys with; empty on failure.
inline std::string md5(std::string_view msg) { return digest(EVP_md5(), msg); }

// Whether two secrets or MACs are the same bytes, in a time that tells nothing of where they differ; lengths are not
// secret, and absence is the caller's to refuse.
inline bool secure_equal(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

inline bool secure_equal(const void* a, const void* b, size_t n)
{
    return CRYPTO_memcmp(a, b, n) == 0;
}

} // namespace socketley::crypto
