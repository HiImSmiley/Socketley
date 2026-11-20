#include "smb_kdf.h"

#include <algorithm>
#include <memory>
#include <utility>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

namespace socketley::crypto
{

namespace
{

using cipher_ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

const EVP_CIPHER* cipher_of(aead kind, size_t key_bytes)
{
    if (kind == aead::ccm)
        return key_bytes == 32 ? EVP_aes_256_ccm() : key_bytes == 16 ? EVP_aes_128_ccm() : nullptr;
    return key_bytes == 32 ? EVP_aes_256_gcm() : key_bytes == 16 ? EVP_aes_128_gcm() : nullptr;
}

const unsigned char* bytes_of(std::string_view s)
{
    return reinterpret_cast<const unsigned char*>(s.data());
}

constexpr int tag_bytes = 16;

}   // namespace

std::string kbkdf_sha256(std::string_view key, std::string_view label, std::string_view context, size_t bytes)
{
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "KBKDF", nullptr);
    if (!kdf)
        return {};
    EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx)
        return {};
    char mode[] = "COUNTER", mac[] = "HMAC", digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC, mac, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<char*>(key.data()), key.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<char*>(label.data()), label.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(context.data()), context.size()),
        OSSL_PARAM_construct_end(),
    };
    std::string out(bytes, '\0');
    const bool ok = EVP_KDF_derive(ctx, reinterpret_cast<unsigned char*>(out.data()), out.size(), params) == 1;
    EVP_KDF_CTX_free(ctx);
    return ok ? out : std::string{};
}

std::string aes_cmac(std::string_view key, std::string_view msg)
{
    return aes_cmac(key, {msg});
}

std::string aes_cmac(std::string_view key, std::initializer_list<std::string_view> pieces)
{
    if (key.size() != 16)
        return {};
    EVP_MAC* m = EVP_MAC_fetch(nullptr, "CMAC", nullptr);
    if (!m)
        return {};
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(m);
    EVP_MAC_free(m);
    if (!ctx)
        return {};
    char cipher[] = "AES-128-CBC";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0), OSSL_PARAM_construct_end()};
    std::string out(16, '\0');
    size_t n = 0;
    bool ok = EVP_MAC_init(ctx, bytes_of(key), key.size(), params) == 1;
    for (const std::string_view p : pieces)
        ok = ok && (p.empty() || EVP_MAC_update(ctx, bytes_of(p), p.size()) == 1);
    ok = ok && EVP_MAC_final(ctx, reinterpret_cast<unsigned char*>(out.data()), &n, out.size()) == 1 && n == 16;
    EVP_MAC_CTX_free(ctx);
    return ok ? out : std::string{};
}

std::string hmac_sha256(std::string_view key, std::initializer_list<std::string_view> pieces)
{
    EVP_MAC* m = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    if (!m)
        return {};
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(m);
    EVP_MAC_free(m);
    if (!ctx)
        return {};
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0), OSSL_PARAM_construct_end()};
    std::string out(32, '\0');
    size_t n = 0;
    bool ok = EVP_MAC_init(ctx, bytes_of(key), key.size(), params) == 1;
    for (const std::string_view p : pieces)
        ok = ok && (p.empty() || EVP_MAC_update(ctx, bytes_of(p), p.size()) == 1);
    ok = ok && EVP_MAC_final(ctx, reinterpret_cast<unsigned char*>(out.data()), &n, out.size()) == 1 && n == 32;
    EVP_MAC_CTX_free(ctx);
    return ok ? out : std::string{};
}

std::string aes_gmac(std::string_view key, std::string_view nonce, std::string_view aad)
{
    return aes_gmac(key, nonce, {aad});
}

std::string aes_gmac(std::string_view key, std::string_view nonce, std::initializer_list<std::string_view> pieces)
{
    const EVP_CIPHER* c = cipher_of(aead::gcm, key.size());
    if (!c || nonce.size() != 12)
        return {};
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int n = 0;
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), c, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, bytes_of(key), bytes_of(nonce)) != 1)
        return {};
    // GCM takes its AAD in as many updates as it comes in.
    for (const std::string_view p : pieces)
        if (!p.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &n, bytes_of(p), static_cast<int>(p.size())) != 1)
            return {};
    std::string tag(tag_bytes, '\0');
    int fin = 0;
    unsigned char none[1];
    if (EVP_EncryptFinal_ex(ctx.get(), none, &fin) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, tag_bytes, tag.data()) != 1)
        return {};
    return tag;
}

bool aead_seal_in_place(aead kind, std::string_view key, std::string_view nonce, std::string_view aad, char* text,
                        size_t n, char* tag)
{
    const EVP_CIPHER* c = cipher_of(kind, key.size());
    if (!c || nonce.size() != (kind == aead::ccm ? 11u : 12u))
        return false;
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int got = 0;
    auto* t = reinterpret_cast<unsigned char*>(text);
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), c, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        (kind == aead::ccm && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tag_bytes, nullptr) != 1) ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, bytes_of(key), bytes_of(nonce)) != 1)
        return false;
    // CCM is told the length of the text before the AAD.
    if (kind == aead::ccm && EVP_EncryptUpdate(ctx.get(), nullptr, &got, nullptr, static_cast<int>(n)) != 1)
        return false;
    if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &got, bytes_of(aad), static_cast<int>(aad.size())) != 1)
        return false;
    if ((kind == aead::ccm || n > 0) && EVP_EncryptUpdate(ctx.get(), t, &got, t, static_cast<int>(n)) != 1)
        return false;
    int fin = 0;
    return EVP_EncryptFinal_ex(ctx.get(), t + n, &fin) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, tag_bytes, tag) == 1;
}

std::string aead_seal(aead kind, std::string_view key, std::string_view nonce, std::string_view aad,
                      std::string_view plain)
{
    std::string out(plain);
    out.append(static_cast<size_t>(tag_bytes), '\0');
    if (!aead_seal_in_place(kind, key, nonce, aad, out.data(), plain.size(), out.data() + plain.size()))
        return {};
    return out;
}

bool aead_open_in_place(aead kind, std::string_view key, std::string_view nonce, std::string_view aad, char* text,
                        size_t n, const char* tag)
{
    const EVP_CIPHER* c = cipher_of(kind, key.size());
    if (!c || nonce.size() != (kind == aead::ccm ? 11u : 12u))
        return false;
    char t16[tag_bytes];
    std::copy(tag, tag + tag_bytes, t16);
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int got = 0;
    auto* t = reinterpret_cast<unsigned char*>(text);
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), c, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tag_bytes, t16) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, bytes_of(key), bytes_of(nonce)) != 1)
        return false;
    if (kind == aead::ccm && EVP_DecryptUpdate(ctx.get(), nullptr, &got, nullptr, static_cast<int>(n)) != 1)
        return false;
    if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &got, bytes_of(aad), static_cast<int>(aad.size())) != 1)
        return false;
    // CCM checks its tag in the update, GCM in the final.
    if ((kind == aead::ccm || n > 0) && EVP_DecryptUpdate(ctx.get(), t, &got, t, static_cast<int>(n)) != 1)
        return false;
    int fin = 0;
    return kind != aead::gcm || EVP_DecryptFinal_ex(ctx.get(), t + n, &fin) == 1;
}

bool aead_open(aead kind, std::string_view key, std::string_view nonce, std::string_view aad, std::string_view sealed,
               std::string& plain)
{
    plain.clear();
    if (sealed.size() < static_cast<size_t>(tag_bytes))
        return false;
    std::string out(sealed.substr(0, sealed.size() - tag_bytes));
    if (!aead_open_in_place(kind, key, nonce, aad, out.data(), out.size(), sealed.data() + out.size()))
        return false;
    plain = std::move(out);
    return true;
}

}   // namespace socketley::crypto
