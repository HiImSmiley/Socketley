#include "noise_primitives.h"

#include <climits>
#include <cstring>
#include <memory>

#include <openssl/crypto.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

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

bool blake2s_mac(std::string_view key, std::string_view data, uint8_t* out, size_t out_len)
{
    if (out_len == 0 || out_len > hash_bytes || key.size() > hash_bytes)
        return false;
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "BLAKE2SMAC", nullptr), EVP_MAC_free);
    if (!mac)
        return false;
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), EVP_MAC_CTX_free);
    size_t size = out_len;
    const OSSL_PARAM params[] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size), OSSL_PARAM_construct_end()};
    size_t n = 0;
    return ctx &&
           EVP_MAC_init(ctx.get(), reinterpret_cast<const unsigned char*>(key.data()), key.size(), params) == 1 &&
           EVP_MAC_update(ctx.get(), reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1 &&
           EVP_MAC_final(ctx.get(), out, &n, out_len) == 1 && n == out_len;
}

namespace
{

// HChaCha20 (draft-irtf-cfrg-xchacha 2.2): ChaCha20's twenty rounds over the key and the first sixteen bytes of the
// nonce, the first and last four words of the state the subkey, with no feed-forward.
void hchacha20(const uint8_t k[key_bytes], const uint8_t n[16], uint8_t out[key_bytes])
{
    const auto le = [](const uint8_t* p) {
        return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
    };
    uint32_t x[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; ++i)
        x[4 + i] = le(k + 4 * i);
    for (int i = 0; i < 4; ++i)
        x[12 + i] = le(n + 4 * i);
    const auto rotl = [](uint32_t v, int c) { return (v << c) | (v >> (32 - c)); };
    const auto qr = [&](int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
    };
    for (int round = 0; round < 10; ++round)
    {
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    const int words[8] = {0, 1, 2, 3, 12, 13, 14, 15};
    for (int i = 0; i < 8; ++i)
        for (int b = 0; b < 4; ++b)
            out[4 * i + b] = static_cast<uint8_t>(x[words[i]] >> (8 * b));
}

// The ChaCha20-Poly1305 key and nonce XChaCha20-Poly1305 comes to: the subkey, and four zero bytes before the
// nonce's last eight.
bool xaead_with(const uint8_t k[key_bytes], const uint8_t nonce[24], aead& a, uint64_t& n)
{
    uint8_t sub[key_bytes];
    hchacha20(k, nonce, sub);
    const bool ok = a.set_key(sub);
    wipe(sub, sizeof sub);
    n = 0;
    for (int i = 0; i < 8; ++i)
        n |= uint64_t{nonce[16 + i]} << (8 * i);
    return ok;
}

}   // namespace

bool xaead_seal(const uint8_t k[key_bytes], const uint8_t nonce[24], std::string_view ad, std::string_view plain,
                std::string& out)
{
    aead a;
    uint64_t n = 0;
    return xaead_with(k, nonce, a, n) && a.seal(n, ad, plain, out);
}

bool xaead_open(const uint8_t k[key_bytes], const uint8_t nonce[24], std::string_view ad, std::string_view sealed,
                std::string& out)
{
    aead a;
    uint64_t n = 0;
    return xaead_with(k, nonce, a, n) && a.open(n, ad, sealed, out);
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

bool aead::seal(uint64_t n, const uint8_t* plain, size_t len, uint8_t* out)
{
    if (!m_ctx || len > INT_MAX)
        return false;
    unsigned char iv[12];
    nonce_of(n, iv);
    int got = 0, tail = 0;
    return EVP_CipherInit_ex(m_ctx, nullptr, nullptr, nullptr, iv, 1) == 1 &&
           EVP_CipherUpdate(m_ctx, out, &got, plain, static_cast<int>(len)) == 1 &&
           EVP_CipherFinal_ex(m_ctx, out + got, &tail) == 1 && static_cast<size_t>(got + tail) == len &&
           EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_AEAD_GET_TAG, tag_bytes, out + len) == 1;
}

bool aead::open(uint64_t n, const uint8_t* sealed, size_t len, uint8_t* out)
{
    if (!m_ctx || len < tag_bytes || len > INT_MAX)
        return false;
    unsigned char iv[12];
    nonce_of(n, iv);
    const size_t plain = len - tag_bytes;
    unsigned char tag[tag_bytes];
    std::memcpy(tag, sealed + plain, tag_bytes);
    int got = 0, tail = 0;
    const bool ok = EVP_CipherInit_ex(m_ctx, nullptr, nullptr, nullptr, iv, 0) == 1 &&
                    EVP_CipherUpdate(m_ctx, out, &got, sealed, static_cast<int>(plain)) == 1 &&
                    EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_AEAD_SET_TAG, tag_bytes, tag) == 1 &&
                    EVP_CipherFinal_ex(m_ctx, out + got, &tail) == 1 && static_cast<size_t>(got + tail) == plain;
    if (!ok)
        wipe(out, plain);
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
