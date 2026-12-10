#include "smb_kdf.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <utility>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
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

// What a kept context does: each is keyed once, for one direction or MAC, and only given a nonce, or reset, a message.
enum class keyed_kind : uint8_t { none, gmac, gcm_seal, gcm_open, cmac, hmac };

// Contexts keyed once and kept per thread, so a shard, found by what they do and their key: SMB signs and seals every
// message under its session's key, and a context fetched, keyed and freed for each was most of what a signature cost.
class keyed_contexts
{
public:
    ~keyed_contexts()
    {
        for (slot& e : m_slots)
            drop(e);
    }

    // The context for `kind` under `key`, made and keyed when this slot held another; null when it cannot be made.
    EVP_CIPHER_CTX* cipher(keyed_kind kind, std::string_view key)
    {
        slot& e = find(kind, key);
        if (e.kind == kind)
            return e.cipher;
        drop(e);
        const EVP_CIPHER* c = cipher_of(aead::gcm, key.size());
        EVP_CIPHER_CTX* x = c ? EVP_CIPHER_CTX_new() : nullptr;
        if (!x)
            return nullptr;
        const bool seal = kind != keyed_kind::gcm_open;
        const bool ok = seal ? EVP_EncryptInit_ex(x, c, nullptr, nullptr, nullptr) == 1 &&
                                   EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
                                   EVP_EncryptInit_ex(x, nullptr, nullptr, bytes_of(key), nullptr) == 1
                             : EVP_DecryptInit_ex(x, c, nullptr, nullptr, nullptr) == 1 &&
                                   EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
                                   EVP_DecryptInit_ex(x, nullptr, nullptr, bytes_of(key), nullptr) == 1;
        if (!ok)
        {
            EVP_CIPHER_CTX_free(x);
            return nullptr;
        }
        hold(e, kind, key);
        e.cipher = x;
        return x;
    }

    // The MAC context for `kind` under `key`, reset to start a message; null when it cannot be made.
    EVP_MAC_CTX* mac(keyed_kind kind, std::string_view key)
    {
        slot& e = find(kind, key);
        if (e.kind == kind)
            return EVP_MAC_init(e.mac, nullptr, 0, nullptr) == 1 ? e.mac : nullptr;
        drop(e);
        static EVP_MAC* const cmac = EVP_MAC_fetch(nullptr, "CMAC", nullptr);
        static EVP_MAC* const hmac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        EVP_MAC* const m = kind == keyed_kind::cmac ? cmac : hmac;
        EVP_MAC_CTX* x = m ? EVP_MAC_CTX_new(m) : nullptr;
        if (!x)
            return nullptr;
        char cipher[] = "AES-128-CBC", digest[] = "SHA256";
        OSSL_PARAM params[] = {kind == keyed_kind::cmac ? OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0)
                                                        : OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                               OSSL_PARAM_construct_end()};
        if (EVP_MAC_init(x, bytes_of(key), key.size(), params) != 1)
        {
            EVP_MAC_CTX_free(x);
            return nullptr;
        }
        hold(e, kind, key);
        e.mac = x;
        return x;
    }

    // A context whose message failed half way, made anew next time rather than trusted.
    void forget(keyed_kind kind, std::string_view key)
    {
        slot& e = find(kind, key);
        if (e.kind == kind)
            drop(e);
    }

private:
    static constexpr size_t slots = 16, key_max = 32;
    struct slot
    {
        keyed_kind     kind{keyed_kind::none};
        uint8_t        len{0};
        unsigned char  key[key_max]{};
        EVP_CIPHER_CTX* cipher{nullptr};
        EVP_MAC_CTX*   mac{nullptr};
    };

    // The one slot a kind and key can be in; one that holds another is given up for it.
    slot& find(keyed_kind kind, std::string_view key)
    {
        uint64_t h = static_cast<uint64_t>(kind) * 0x9E3779B97F4A7C15ull;
        for (size_t i = 0; i < key.size() && i < 8; ++i)
            h = (h ^ static_cast<unsigned char>(key[i])) * 0x100000001B3ull;
        slot& e = m_slots[(h >> 32) % slots];
        if (e.kind == kind && e.len == key.size() && std::memcmp(e.key, key.data(), key.size()) == 0)
            return e;
        if (e.kind == kind)
            drop(e);
        return e;
    }
    static void hold(slot& e, keyed_kind kind, std::string_view key)
    {
        e.kind = kind;
        e.len = static_cast<uint8_t>(key.size());
        std::memcpy(e.key, key.data(), key.size());
    }
    static void drop(slot& e)
    {
        EVP_CIPHER_CTX_free(e.cipher);
        EVP_MAC_CTX_free(e.mac);
        OPENSSL_cleanse(e.key, sizeof e.key);
        e = slot{};
    }

    slot m_slots[slots];
};

keyed_contexts& kept_contexts()
{
    static thread_local keyed_contexts k;
    return k;
}

// Only keys of the sizes SMB derives are kept; another is keyed for the one call as before.
bool keepable(std::string_view key)
{
    return key.size() == 16 || key.size() == 32;
}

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
    if (EVP_MAC_CTX* x = kept_contexts().mac(keyed_kind::cmac, key))
    {
        std::string out(16, '\0');
        size_t n = 0;
        bool ok = true;
        for (const std::string_view p : pieces)
            ok = ok && (p.empty() || EVP_MAC_update(x, bytes_of(p), p.size()) == 1);
        ok = ok && EVP_MAC_final(x, reinterpret_cast<unsigned char*>(out.data()), &n, out.size()) == 1 && n == 16;
        if (!ok)
            kept_contexts().forget(keyed_kind::cmac, key);
        return ok ? out : std::string{};
    }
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
    if (EVP_MAC_CTX* x = keepable(key) ? kept_contexts().mac(keyed_kind::hmac, key) : nullptr)
    {
        std::string out(32, '\0');
        size_t n = 0;
        bool ok = true;
        for (const std::string_view p : pieces)
            ok = ok && (p.empty() || EVP_MAC_update(x, bytes_of(p), p.size()) == 1);
        ok = ok && EVP_MAC_final(x, reinterpret_cast<unsigned char*>(out.data()), &n, out.size()) == 1 && n == 32;
        if (!ok)
            kept_contexts().forget(keyed_kind::hmac, key);
        return ok ? out : std::string{};
    }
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
    if (!cipher_of(aead::gcm, key.size()) || nonce.size() != 12)
        return {};
    EVP_CIPHER_CTX* x = kept_contexts().cipher(keyed_kind::gmac, key);
    int n = 0;
    std::string tag(tag_bytes, '\0');
    int fin = 0;
    unsigned char none[1];
    bool ok = x && EVP_EncryptInit_ex(x, nullptr, nullptr, nullptr, bytes_of(nonce)) == 1;
    // GCM takes its AAD in as many updates as it comes in.
    for (const std::string_view p : pieces)
        ok = ok && (p.empty() || EVP_EncryptUpdate(x, nullptr, &n, bytes_of(p), static_cast<int>(p.size())) == 1);
    ok = ok && EVP_EncryptFinal_ex(x, none, &fin) == 1 && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, tag_bytes, tag.data()) == 1;
    if (!ok)
    {
        kept_contexts().forget(keyed_kind::gmac, key);
        return {};
    }
    return tag;
}

bool aead_seal_in_place(aead kind, std::string_view key, std::string_view nonce, std::string_view aad, char* text,
                        size_t n, char* tag)
{
    const EVP_CIPHER* c = cipher_of(kind, key.size());
    if (!c || nonce.size() != (kind == aead::ccm ? 11u : 12u))
        return false;
    int got = 0;
    auto* t = reinterpret_cast<unsigned char*>(text);
    if (kind == aead::gcm)
    {
        EVP_CIPHER_CTX* x = kept_contexts().cipher(keyed_kind::gcm_seal, key);
        int fin = 0;
        const bool ok = x && EVP_EncryptInit_ex(x, nullptr, nullptr, nullptr, bytes_of(nonce)) == 1 &&
                        (aad.empty() || EVP_EncryptUpdate(x, nullptr, &got, bytes_of(aad), static_cast<int>(aad.size())) == 1) &&
                        (n == 0 || EVP_EncryptUpdate(x, t, &got, t, static_cast<int>(n)) == 1) &&
                        EVP_EncryptFinal_ex(x, t + n, &fin) == 1 &&
                        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, tag_bytes, tag) == 1;
        if (!ok)
            kept_contexts().forget(keyed_kind::gcm_seal, key);
        return ok;
    }
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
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
    int got = 0;
    auto* t = reinterpret_cast<unsigned char*>(text);
    if (kind == aead::gcm)
    {
        EVP_CIPHER_CTX* x = kept_contexts().cipher(keyed_kind::gcm_open, key);
        int fin = 0;
        const bool made = x && EVP_DecryptInit_ex(x, nullptr, nullptr, nullptr, bytes_of(nonce)) == 1 &&
                          EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, tag_bytes, t16) == 1 &&
                          (aad.empty() || EVP_DecryptUpdate(x, nullptr, &got, bytes_of(aad), static_cast<int>(aad.size())) == 1) &&
                          (n == 0 || EVP_DecryptUpdate(x, t, &got, t, static_cast<int>(n)) == 1);
        // A tag that does not hold is the message's failure, not the context's, which the next nonce resets.
        if (!made)
            kept_contexts().forget(keyed_kind::gcm_open, key);
        return made && EVP_DecryptFinal_ex(x, t + n, &fin) == 1;
    }
    cipher_ctx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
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
