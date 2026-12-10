#pragma once
// MD5 for the ETag and SHA-256 for the key hash, over libcrypto's EVP so no
// deprecated one-shot call is needed.
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "../../shared/util/hex.h"
#include "../../shared/crypto/mac.h"

namespace socketley::storage
{

// The algorithms looked up once for the process, since libcrypto looks EVP_sha256() and the like up behind a lock at
// every init they are given to.
inline const EVP_MD* fetched_md5()
{
    static EVP_MD* const md = EVP_MD_fetch(nullptr, "MD5", nullptr);
    return md;
}
inline const EVP_MD* fetched_sha1()
{
    static EVP_MD* const md = EVP_MD_fetch(nullptr, "SHA1", nullptr);
    return md;
}
inline const EVP_MD* fetched_sha256()
{
    static EVP_MD* const md = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    return md;
}
inline const EVP_CIPHER* fetched_aes_256_gcm()
{
    static EVP_CIPHER* const c = EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr);
    return c;
}

class digest_stream
{
public:
    explicit digest_stream(const EVP_MD* md) : m_ctx(EVP_MD_CTX_new())
    {
        if (m_ctx)
            EVP_DigestInit_ex(m_ctx, md, nullptr);
    }
    ~digest_stream() { EVP_MD_CTX_free(m_ctx); }

    digest_stream(const digest_stream&)            = delete;
    digest_stream& operator=(const digest_stream&) = delete;

    void update(const void* data, size_t n)
    {
        if (m_ctx && n)
            EVP_DigestUpdate(m_ctx, data, n);
    }

    // The digest so far, leaving the stream usable for more bytes.
    template <size_t N>
    std::array<uint8_t, N> peek() const
    {
        std::array<uint8_t, N> out{};
        EVP_MD_CTX* copy = EVP_MD_CTX_new();
        if (copy && EVP_MD_CTX_copy_ex(copy, m_ctx))
        {
            unsigned len = 0;
            EVP_DigestFinal_ex(copy, out.data(), &len);
        }
        EVP_MD_CTX_free(copy);
        return out;
    }

    template <size_t N>
    std::array<uint8_t, N> finish()
    {
        std::array<uint8_t, N> out{};
        if (m_ctx)
        {
            unsigned len = 0;
            EVP_DigestFinal_ex(m_ctx, out.data(), &len);
        }
        return out;
    }

private:
    EVP_MD_CTX* m_ctx;
};

using md5_t = std::array<uint8_t, 16>;

class md5_stream : public digest_stream
{
public:
    md5_stream() : digest_stream(fetched_md5()) {}
    md5_t finish() { return digest_stream::finish<16>(); }
    md5_t peek() const { return digest_stream::peek<16>(); }
};

inline std::string hex(const uint8_t* p, size_t n)
{
    return socketley::hex_encode(p, n);
}

inline std::string hex(const md5_t& d) { return hex(d.data(), d.size()); }

// The SHA-256 of `s` in hex, appended to `to`.
inline void sha256_hex_to(std::string& to, std::string_view s)
{
    // One context per thread, set up again for each digest: EVP_Digest made and freed one, two allocations a call.
    struct ctx_free { void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); } };
    static thread_local const std::unique_ptr<EVP_MD_CTX, ctx_free> held(EVP_MD_CTX_new());
    EVP_MD_CTX* const ctx = held.get();
    uint8_t  out[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    if (!ctx || !EVP_DigestInit_ex2(ctx, fetched_sha256(), nullptr) || !EVP_DigestUpdate(ctx, s.data(), s.size()) ||
        !EVP_DigestFinal_ex(ctx, out, &len))
        EVP_Digest(s.data(), s.size(), out, &len, fetched_sha256(), nullptr);
    socketley::hex_encode_to(to, out, len);
}

inline std::string sha256_hex(std::string_view s)
{
    std::string h;
    sha256_hex_to(h, s);
    return h;
}

// HMAC-SHA256 of `msg` under `key`, in hex, as the signatures of media URLs and of the web interface's sessions are.
inline std::string hmac_sha256_hex(std::string_view key, std::string_view msg)
{
    uint8_t out[crypto::sha256_bytes];
    return crypto::hmac_sha256(key, msg, out) ? hex(out, sizeof out) : std::string{};
}

inline md5_t md5_of(std::string_view s)
{
    md5_stream m;
    m.update(s.data(), s.size());
    return m.finish();
}

}   // namespace socketley::storage
