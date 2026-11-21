#include "noise_primitives.h"

#include <climits>
#include <cstring>
#include <memory>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "mac.h"
#include "../util/random_id.h"

namespace socketley::noise
{

namespace
{

using pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

pkey private_key(const key& priv)
{
    return pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()), EVP_PKEY_free);
}

void nonce_of(uint64_t n, unsigned char iv[12])
{
    std::memset(iv, 0, 4);
    for (int i = 0; i < 8; ++i)
        iv[4 + i] = static_cast<unsigned char>(n >> (8 * i));
}

}   // namespace

void wipe(void* p, size_t n)
{
    OPENSSL_cleanse(p, n);
}

bool generate(keypair& out)
{
    if (!random_bytes(out.priv.data(), out.priv.size()))
        return false;
    out.priv[0] &= 248;
    out.priv[31] &= 127;
    out.priv[31] |= 64;
    return public_of(out.priv, out.pub);
}

bool public_of(const key& priv, key& pub)
{
    const pkey k = private_key(priv);
    size_t n = pub.size();
    return k && EVP_PKEY_get_raw_public_key(k.get(), pub.data(), &n) == 1 && n == pub.size();
}

bool dh(const key& priv, const key& pub, key& out)
{
    const pkey mine = private_key(priv);
    const pkey theirs(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, pub.data(), pub.size()), EVP_PKEY_free);
    if (!mine || !theirs)
        return false;
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new(mine.get(), nullptr),
                                                                     EVP_PKEY_CTX_free);
    size_t n = out.size();
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), theirs.get()) != 1 ||
        EVP_PKEY_derive(ctx.get(), out.data(), &n) != 1 || n != out.size())
        return false;
    uint8_t any = 0;
    for (const uint8_t b : out)
        any |= b;
    return any != 0;
}

bool blake2s(std::string_view a, std::string_view b, uint8_t out[hash_bytes])
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    unsigned int n = 0;
    return ctx && EVP_DigestInit_ex(ctx.get(), EVP_blake2s256(), nullptr) == 1 &&
           EVP_DigestUpdate(ctx.get(), a.data(), a.size()) == 1 &&
           EVP_DigestUpdate(ctx.get(), b.data(), b.size()) == 1 && EVP_DigestFinal_ex(ctx.get(), out, &n) == 1 &&
           n == hash_bytes;
}

bool hkdf(const uint8_t ck[hash_bytes], std::string_view ikm, uint8_t out1[hash_bytes], uint8_t out2[hash_bytes],
          uint8_t out3[hash_bytes])
{
    // Noise's HKDF is RFC 5869's with the chaining key as salt and no info.
    uint8_t all[3 * hash_bytes];
    const size_t n = out3 ? 3 * hash_bytes : 2 * hash_bytes;
    const bool ok = crypto::hkdf(EVP_blake2s256(), std::string_view(reinterpret_cast<const char*>(ck), hash_bytes),
                                 ikm, {}, all, n);
    if (ok)
    {
        std::memcpy(out1, all, hash_bytes);
        std::memcpy(out2, all + hash_bytes, hash_bytes);
        if (out3)
            std::memcpy(out3, all + 2 * hash_bytes, hash_bytes);
    }
    wipe(all, sizeof all);
    return ok;
}

aead::~aead()
{
    reset();
}

aead::aead(aead&& o) noexcept : m_ctx(o.m_ctx), m_key(o.m_key)
{
    o.m_ctx = nullptr;
    wipe(o.m_key.data(), o.m_key.size());
}

aead& aead::operator=(aead&& o) noexcept
{
    if (this != &o)
    {
        reset();
        m_ctx = o.m_ctx;
        m_key = o.m_key;
        o.m_ctx = nullptr;
        wipe(o.m_key.data(), o.m_key.size());
    }
    return *this;
}

void aead::reset()
{
    if (m_ctx)
        EVP_CIPHER_CTX_free(m_ctx);
    m_ctx = nullptr;
    wipe(m_key.data(), m_key.size());
}

bool aead::set_key(const uint8_t k[key_bytes])
{
    reset();
    m_ctx = EVP_CIPHER_CTX_new();
    if (!m_ctx || EVP_CipherInit_ex(m_ctx, EVP_chacha20_poly1305(), nullptr, k, nullptr, 1) != 1)
    {
        reset();
        return false;
    }
    std::memcpy(m_key.data(), k, key_bytes);
    return true;
}

bool aead::seal(uint64_t n, std::string_view ad, std::string_view plain, std::string& out)
{
    if (!m_ctx || plain.size() > INT_MAX || ad.size() > INT_MAX)
        return false;
    unsigned char iv[12];
    nonce_of(n, iv);
    const size_t at = out.size();
    out.resize(at + plain.size() + tag_bytes);
    auto* o = reinterpret_cast<unsigned char*>(out.data() + at);
    int len = 0, tail = 0;
    const bool ok =
        EVP_CipherInit_ex(m_ctx, nullptr, nullptr, nullptr, iv, 1) == 1 &&
        (ad.empty() || EVP_CipherUpdate(m_ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(ad.data()),
                                        static_cast<int>(ad.size())) == 1) &&
        EVP_CipherUpdate(m_ctx, o, &len, reinterpret_cast<const unsigned char*>(plain.data()),
                         static_cast<int>(plain.size())) == 1 &&
        EVP_CipherFinal_ex(m_ctx, o + len, &tail) == 1 && static_cast<size_t>(len + tail) == plain.size() &&
        EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_AEAD_GET_TAG, tag_bytes, o + plain.size()) == 1;
    if (!ok)
        out.resize(at);
    return ok;
}

bool aead::open(uint64_t n, std::string_view ad, std::string_view sealed, std::string& out)
{
    if (!m_ctx || sealed.size() < tag_bytes || sealed.size() > INT_MAX || ad.size() > INT_MAX)
        return false;
    unsigned char iv[12];
    nonce_of(n, iv);
    const size_t plain = sealed.size() - tag_bytes;
    unsigned char tag[tag_bytes];
    std::memcpy(tag, sealed.data() + plain, tag_bytes);
    const size_t at = out.size();
    out.resize(at + plain);
    auto* o = reinterpret_cast<unsigned char*>(out.data() + at);
    int len = 0, tail = 0;
    const bool ok =
        EVP_CipherInit_ex(m_ctx, nullptr, nullptr, nullptr, iv, 0) == 1 &&
        (ad.empty() || EVP_CipherUpdate(m_ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(ad.data()),
                                        static_cast<int>(ad.size())) == 1) &&
        EVP_CipherUpdate(m_ctx, o, &len, reinterpret_cast<const unsigned char*>(sealed.data()),
                         static_cast<int>(plain)) == 1 &&
        EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_AEAD_SET_TAG, tag_bytes, tag) == 1 &&
        EVP_CipherFinal_ex(m_ctx, o + len, &tail) == 1 && static_cast<size_t>(len + tail) == plain;
    if (!ok)
    {
        wipe(o, plain);
        out.resize(at);
    }
    return ok;
}

}   // namespace socketley::noise
