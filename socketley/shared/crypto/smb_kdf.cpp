#include "smb_kdf.h"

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
    const bool ok = EVP_MAC_init(ctx, bytes_of(key), key.size(), params) == 1 &&
                    EVP_MAC_update(ctx, bytes_of(msg), msg.size()) == 1 &&
                    EVP_MAC_final(ctx, reinterpret_cast<unsigned char*>(out.data()), &n, out.size()) == 1 && n == 16;
    EVP_MAC_CTX_free(ctx);
    return ok ? out : std::string{};
}

std::string aes_gmac(std::string_view key, std::string_view nonce, std::string_view aad)
{
    return nonce.size() == 12 ? aead_seal(aead::gcm, key, nonce, aad, {}) : std::string{};
}

std::string aead_seal(aead kind, std::string_view key, std::string_view nonce, std::string_view aad,
                      std::string_view plain)
{
    const EVP_CIPHER* c = cipher_of(kind, key.size());
    if (!c || nonce.size() != (kind == aead::ccm ? 11u : 12u))
        return {};
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int n = 0;
    std::string out(plain.size() + tag_bytes, '\0');
    auto* o = reinterpret_cast<unsigned char*>(out.data());
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), c, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        (kind == aead::ccm && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tag_bytes, nullptr) != 1) ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, bytes_of(key), bytes_of(nonce)) != 1)
        return {};
    // CCM is told the length of the text before the AAD.
    if (kind == aead::ccm && EVP_EncryptUpdate(ctx.get(), nullptr, &n, nullptr, static_cast<int>(plain.size())) != 1)
        return {};
    if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &n, bytes_of(aad), static_cast<int>(aad.size())) != 1)
        return {};
    if ((kind == aead::ccm || !plain.empty()) &&
        EVP_EncryptUpdate(ctx.get(), o, &n, bytes_of(plain), static_cast<int>(plain.size())) != 1)
        return {};
    int fin = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), o + plain.size(), &fin) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, tag_bytes, o + plain.size()) != 1)
        return {};
    return out;
}

bool aead_open(aead kind, std::string_view key, std::string_view nonce, std::string_view aad, std::string_view sealed,
               std::string& plain)
{
    plain.clear();
    const EVP_CIPHER* c = cipher_of(kind, key.size());
    if (!c || nonce.size() != (kind == aead::ccm ? 11u : 12u) || sealed.size() < static_cast<size_t>(tag_bytes))
        return false;
    const std::string_view text = sealed.substr(0, sealed.size() - tag_bytes);
    std::string tag(sealed.substr(text.size()));
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int n = 0;
    std::string out(text.size(), '\0');
    auto* o = reinterpret_cast<unsigned char*>(out.data());
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), c, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tag_bytes, tag.data()) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, bytes_of(key), bytes_of(nonce)) != 1)
        return false;
    if (kind == aead::ccm && EVP_DecryptUpdate(ctx.get(), nullptr, &n, nullptr, static_cast<int>(text.size())) != 1)
        return false;
    if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &n, bytes_of(aad), static_cast<int>(aad.size())) != 1)
        return false;
    // CCM checks its tag in the update, GCM in the final.
    if ((kind == aead::ccm || !text.empty()) &&
        EVP_DecryptUpdate(ctx.get(), o, &n, bytes_of(text), static_cast<int>(text.size())) != 1)
        return false;
    int fin = 0;
    if (kind == aead::gcm && EVP_DecryptFinal_ex(ctx.get(), o + text.size(), &fin) != 1)
        return false;
    plain = std::move(out);
    return true;
}

}   // namespace socketley::crypto
