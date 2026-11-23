#include "ssh_cipher.h"

#include <cstring>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

namespace socketley::ssh
{

namespace
{

constexpr std::string_view chacha_name = "chacha20-poly1305@openssh.com";
constexpr std::string_view gcm256_name = "aes256-gcm@openssh.com";
constexpr std::string_view gcm128_name = "aes128-gcm@openssh.com";
constexpr std::string_view ctr256_name = "aes256-ctr";
constexpr std::string_view ctr128_name = "aes128-ctr";
constexpr std::string_view etm256_name = "hmac-sha2-256-etm@openssh.com";
constexpr std::string_view etm512_name = "hmac-sha2-512-etm@openssh.com";

uint32_t be32(const char* p)
{
    const auto* u = reinterpret_cast<const unsigned char*>(p);
    return static_cast<uint32_t>(u[0]) << 24 | static_cast<uint32_t>(u[1]) << 16 | static_cast<uint32_t>(u[2]) << 8 |
           u[3];
}

void put_be32(char* p, uint32_t v)
{
    p[0] = static_cast<char>(v >> 24);
    p[1] = static_cast<char>(v >> 16);
    p[2] = static_cast<char>(v >> 8);
    p[3] = static_cast<char>(v);
}

// The packet `payload` makes before it is sealed: its length, the padding's, the payload, and random padding of at
// least four bytes rounding what the cipher encrypts to its block (RFC 4253 6).
std::string make_packet(std::string_view payload, size_t block, bool apart)
{
    const size_t base = (apart ? 0 : 4) + 1 + payload.size();
    size_t pad = block - base % block;
    if (pad < 4)
        pad += block;
    std::string p(4 + 1 + payload.size() + pad, '\0');
    put_be32(p.data(), static_cast<uint32_t>(1 + payload.size() + pad));
    p[4] = static_cast<char>(pad);
    std::memcpy(p.data() + 5, payload.data(), payload.size());
    RAND_bytes(reinterpret_cast<unsigned char*>(p.data() + 5 + payload.size()), static_cast<int>(pad));
    return p;
}

// The opened packet (padding length, payload, padding) checked and its payload taken.
bool take_payload(const char* plain, uint32_t len, size_t block, bool apart, std::string& payload)
{
    if (len < 5 || (apart ? len : len + 4) % block != 0)
        return false;
    const uint8_t pad = static_cast<uint8_t>(plain[0]);
    if (pad < 4 || static_cast<uint32_t>(pad) + 1 > len)
        return false;
    payload.assign(plain + 1, len - 1 - pad);
    return true;
}

class none_cipher final : public packet_cipher
{
public:
    size_t block() const override { return 8; }
    size_t trailer() const override { return 0; }
    bool length_apart() const override { return false; }
    bool seal(uint32_t, std::string_view payload, std::string& out) override
    {
        out += make_packet(payload, 8, false);
        return true;
    }
    bool length(uint32_t, const char* first4, uint32_t& len) override
    {
        len = be32(first4);
        return true;
    }
    bool open(uint32_t, const char* wire, uint32_t len, std::string& payload) override
    {
        return take_payload(wire + 4, len, 8, false, payload);
    }
};

// PROTOCOL.chacha20poly1305: the length under the header key (the second 32 bytes), the rest under the main key from
// block 1, the Poly1305 key the main key's block 0; the nonce is the sequence number. OpenSSL's ChaCha20 takes a
// 32-bit counter and a 96-bit nonce, which with the counter below 2^32 is the original 64/64 split exactly.
class chacha_cipher final : public packet_cipher
{
public:
    chacha_cipher(std::string_view key)
        : m_main(key.substr(0, 32)), m_hdr(key.substr(32, 32)), m_ctx(EVP_CIPHER_CTX_new()),
          m_mac(EVP_MAC_fetch(nullptr, "POLY1305", nullptr))
    {
    }
    ~chacha_cipher() override
    {
        OPENSSL_cleanse(m_main.data(), m_main.size());
        OPENSSL_cleanse(m_hdr.data(), m_hdr.size());
        EVP_CIPHER_CTX_free(m_ctx);
        EVP_MAC_free(m_mac);
    }
    bool ready() const { return m_ctx && m_mac && m_main.size() == 32 && m_hdr.size() == 32; }

    size_t block() const override { return 8; }
    size_t trailer() const override { return 16; }
    bool length_apart() const override { return true; }

    bool seal(uint32_t seq, std::string_view payload, std::string& out) override
    {
        const std::string p = make_packet(payload, 8, true);
        const size_t at = out.size();
        out.resize(at + p.size() + 16);
        auto* w = reinterpret_cast<unsigned char*>(out.data() + at);
        const auto* in = reinterpret_cast<const unsigned char*>(p.data());
        unsigned char poly_key[32];
        if (!stream(m_hdr, 0, seq, in, w, 4) || !poly_key_of(seq, poly_key) ||
            !stream(m_main, 1, seq, in + 4, w + 4, p.size() - 4) || !poly(poly_key, w, p.size(), w + p.size()))
            return false;
        OPENSSL_cleanse(poly_key, sizeof poly_key);
        return true;
    }
    bool length(uint32_t seq, const char* first4, uint32_t& len) override
    {
        unsigned char plain[4];
        if (!stream(m_hdr, 0, seq, reinterpret_cast<const unsigned char*>(first4), plain, 4))
            return false;
        len = be32(reinterpret_cast<const char*>(plain));
        return true;
    }
    bool open(uint32_t seq, const char* wire, uint32_t len, std::string& payload) override
    {
        const auto* w = reinterpret_cast<const unsigned char*>(wire);
        unsigned char poly_key[32], tag[16];
        if (!poly_key_of(seq, poly_key) || !poly(poly_key, w, 4 + static_cast<size_t>(len), tag))
            return false;
        OPENSSL_cleanse(poly_key, sizeof poly_key);
        if (CRYPTO_memcmp(tag, w + 4 + len, 16) != 0)
            return false;
        std::string plain(len, '\0');
        if (!stream(m_main, 1, seq, w + 4, reinterpret_cast<unsigned char*>(plain.data()), len))
            return false;
        return take_payload(plain.data(), len, 8, true, payload);
    }

private:
    bool stream(const std::string& key, uint32_t counter, uint64_t seq, const unsigned char* in, unsigned char* out,
                size_t n)
    {
        unsigned char iv[16] = {};
        iv[0] = static_cast<unsigned char>(counter);
        iv[1] = static_cast<unsigned char>(counter >> 8);
        iv[2] = static_cast<unsigned char>(counter >> 16);
        iv[3] = static_cast<unsigned char>(counter >> 24);
        for (int i = 0; i < 8; ++i)
            iv[8 + i] = static_cast<unsigned char>(seq >> (56 - 8 * i));
        int l = 0;
        return EVP_EncryptInit_ex(m_ctx, EVP_chacha20(), nullptr, reinterpret_cast<const unsigned char*>(key.data()),
                                  iv) == 1 &&
               (n == 0 || EVP_EncryptUpdate(m_ctx, out, &l, in, static_cast<int>(n)) == 1);
    }
    bool poly_key_of(uint32_t seq, unsigned char key[32])
    {
        static const unsigned char zeros[32] = {};
        return stream(m_main, 0, seq, zeros, key, 32);
    }
    bool poly(const unsigned char key[32], const unsigned char* data, size_t n, unsigned char tag[16])
    {
        EVP_MAC_CTX* c = EVP_MAC_CTX_new(m_mac);
        size_t got = 0;
        const bool ok = c && EVP_MAC_init(c, key, 32, nullptr) == 1 && EVP_MAC_update(c, data, n) == 1 &&
                        EVP_MAC_final(c, tag, &got, 16) == 1 && got == 16;
        EVP_MAC_CTX_free(c);
        return ok;
    }

    std::string m_main, m_hdr;
    EVP_CIPHER_CTX* m_ctx;
    EVP_MAC* m_mac;
};

// aes-gcm@openssh.com: the length in the clear as associated data, the rest sealed, a 16-byte tag; the IV a fixed
// four bytes and a 64-bit counter that every packet moves on by one.
class gcm_cipher final : public packet_cipher
{
public:
    gcm_cipher(std::string_view key, std::string_view iv, bool sealing)
        : m_ctx(EVP_CIPHER_CTX_new())
    {
        std::memcpy(m_iv, iv.data(), 12);
        const EVP_CIPHER* c = key.size() == 32 ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
        m_ok = m_ctx && (sealing ? EVP_EncryptInit_ex(m_ctx, c, nullptr,
                                                      reinterpret_cast<const unsigned char*>(key.data()), nullptr)
                                 : EVP_DecryptInit_ex(m_ctx, c, nullptr,
                                                      reinterpret_cast<const unsigned char*>(key.data()), nullptr)) == 1;
    }
    ~gcm_cipher() override { EVP_CIPHER_CTX_free(m_ctx); }
    bool ready() const { return m_ok; }

    size_t block() const override { return 16; }
    size_t trailer() const override { return 16; }
    bool length_apart() const override { return true; }

    bool seal(uint32_t, std::string_view payload, std::string& out) override
    {
        const std::string p = make_packet(payload, 16, true);
        const size_t at = out.size();
        out.resize(at + p.size() + 16);
        auto* w = reinterpret_cast<unsigned char*>(out.data() + at);
        const auto* in = reinterpret_cast<const unsigned char*>(p.data());
        std::memcpy(w, in, 4);
        int l = 0, f = 0;
        const bool ok = EVP_EncryptInit_ex(m_ctx, nullptr, nullptr, nullptr, m_iv) == 1 &&
                        EVP_EncryptUpdate(m_ctx, nullptr, &l, in, 4) == 1 &&
                        EVP_EncryptUpdate(m_ctx, w + 4, &l, in + 4, static_cast<int>(p.size() - 4)) == 1 &&
                        EVP_EncryptFinal_ex(m_ctx, w + 4 + l, &f) == 1 &&
                        EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_GCM_GET_TAG, 16, w + p.size()) == 1;
        step();
        return ok;
    }
    bool length(uint32_t, const char* first4, uint32_t& len) override
    {
        len = be32(first4);
        return true;
    }
    bool open(uint32_t, const char* wire, uint32_t len, std::string& payload) override
    {
        const auto* w = reinterpret_cast<const unsigned char*>(wire);
        std::string plain(len, '\0');
        auto* out = reinterpret_cast<unsigned char*>(plain.data());
        int l = 0, f = 0;
        const bool ok = EVP_DecryptInit_ex(m_ctx, nullptr, nullptr, nullptr, m_iv) == 1 &&
                        EVP_DecryptUpdate(m_ctx, nullptr, &l, w, 4) == 1 &&
                        EVP_DecryptUpdate(m_ctx, out, &l, w + 4, static_cast<int>(len)) == 1 &&
                        EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                            const_cast<unsigned char*>(w + 4 + len)) == 1 &&
                        EVP_DecryptFinal_ex(m_ctx, out + l, &f) == 1;
        step();
        return ok && take_payload(plain.data(), len, 16, true, payload);
    }

private:
    void step()
    {
        for (int i = 11; i >= 4; --i)
            if (++m_iv[i] != 0)
                break;
    }

    EVP_CIPHER_CTX* m_ctx;
    bool m_ok{false};
    unsigned char m_iv[12];
};

// aes-ctr with an encrypt-then-MAC HMAC: the length in the clear, the rest one running CTR stream, the MAC over the
// sequence number, the length and the ciphertext.
class ctr_etm_cipher final : public packet_cipher
{
public:
    ctr_etm_cipher(std::string_view key, std::string_view iv, std::string_view mac, std::string_view mac_key)
        : m_ctx(EVP_CIPHER_CTX_new()), m_mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr)), m_mac_key(mac_key),
          m_digest(mac == etm512_name ? "SHA512" : "SHA256"), m_tag(mac == etm512_name ? 64 : 32)
    {
        const EVP_CIPHER* c = key.size() == 32 ? EVP_aes_256_ctr() : EVP_aes_128_ctr();
        m_ok = m_ctx && m_mac &&
               EVP_EncryptInit_ex(m_ctx, c, nullptr, reinterpret_cast<const unsigned char*>(key.data()),
                                  reinterpret_cast<const unsigned char*>(iv.data())) == 1;
    }
    ~ctr_etm_cipher() override
    {
        OPENSSL_cleanse(m_mac_key.data(), m_mac_key.size());
        EVP_CIPHER_CTX_free(m_ctx);
        EVP_MAC_free(m_mac);
    }
    bool ready() const { return m_ok; }

    size_t block() const override { return 16; }
    size_t trailer() const override { return m_tag; }
    bool length_apart() const override { return true; }

    bool seal(uint32_t seq, std::string_view payload, std::string& out) override
    {
        const std::string p = make_packet(payload, 16, true);
        const size_t at = out.size();
        out.resize(at + p.size() + m_tag);
        auto* w = reinterpret_cast<unsigned char*>(out.data() + at);
        std::memcpy(w, p.data(), 4);
        int l = 0;
        return EVP_EncryptUpdate(m_ctx, w + 4, &l, reinterpret_cast<const unsigned char*>(p.data()) + 4,
                                 static_cast<int>(p.size() - 4)) == 1 &&
               hmac(seq, w, p.size(), w + p.size());
    }
    bool length(uint32_t, const char* first4, uint32_t& len) override
    {
        len = be32(first4);
        return true;
    }
    bool open(uint32_t seq, const char* wire, uint32_t len, std::string& payload) override
    {
        const auto* w = reinterpret_cast<const unsigned char*>(wire);
        unsigned char tag[64];
        if (!hmac(seq, w, 4 + static_cast<size_t>(len), tag) || CRYPTO_memcmp(tag, w + 4 + len, m_tag) != 0)
            return false;
        std::string plain(len, '\0');
        int l = 0;
        if (EVP_EncryptUpdate(m_ctx, reinterpret_cast<unsigned char*>(plain.data()), &l, w + 4,
                              static_cast<int>(len)) != 1)
            return false;
        return take_payload(plain.data(), len, 16, true, payload);
    }

private:
    bool hmac(uint32_t seq, const unsigned char* data, size_t n, unsigned char* tag)
    {
        unsigned char s[4];
        put_be32(reinterpret_cast<char*>(s), seq);
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>(m_digest), 0),
            OSSL_PARAM_construct_end()};
        EVP_MAC_CTX* c = EVP_MAC_CTX_new(m_mac);
        size_t got = 0;
        const bool ok = c &&
                        EVP_MAC_init(c, reinterpret_cast<const unsigned char*>(m_mac_key.data()), m_mac_key.size(),
                                     params) == 1 &&
                        EVP_MAC_update(c, s, 4) == 1 && EVP_MAC_update(c, data, n) == 1 &&
                        EVP_MAC_final(c, tag, &got, m_tag) == 1 && got == m_tag;
        EVP_MAC_CTX_free(c);
        return ok;
    }

    EVP_CIPHER_CTX* m_ctx;
    EVP_MAC* m_mac;
    std::string m_mac_key;
    const char* m_digest;
    size_t m_tag;
    bool m_ok{false};
};

}   // namespace

size_t cipher_key_len(std::string_view cipher)
{
    if (cipher == chacha_name)
        return 64;
    if (cipher == gcm256_name || cipher == ctr256_name)
        return 32;
    if (cipher == gcm128_name || cipher == ctr128_name)
        return 16;
    return 0;
}

size_t cipher_iv_len(std::string_view cipher)
{
    if (cipher == gcm256_name || cipher == gcm128_name)
        return 12;
    if (cipher == ctr256_name || cipher == ctr128_name)
        return 16;
    return 0;
}

bool cipher_is_aead(std::string_view cipher)
{
    return cipher == chacha_name || cipher == gcm256_name || cipher == gcm128_name;
}

size_t mac_key_len(std::string_view mac)
{
    if (mac == etm256_name)
        return 32;
    if (mac == etm512_name)
        return 64;
    return 0;
}

std::unique_ptr<packet_cipher> packet_cipher::none()
{
    return std::make_unique<none_cipher>();
}

std::unique_ptr<packet_cipher> packet_cipher::make(std::string_view cipher, std::string_view mac, std::string_view key,
                                                   std::string_view iv, std::string_view mac_key, bool sealing)
{
    if (key.size() != cipher_key_len(cipher) || iv.size() != cipher_iv_len(cipher))
        return nullptr;
    if (cipher == chacha_name)
    {
        auto c = std::make_unique<chacha_cipher>(key);
        return c->ready() ? std::move(c) : nullptr;
    }
    if (cipher == gcm256_name || cipher == gcm128_name)
    {
        auto c = std::make_unique<gcm_cipher>(key, iv, sealing);
        return c->ready() ? std::move(c) : nullptr;
    }
    if ((cipher == ctr256_name || cipher == ctr128_name) && mac_key.size() == mac_key_len(mac) && !mac_key.empty())
    {
        auto c = std::make_unique<ctr_etm_cipher>(key, iv, mac, mac_key);
        return c->ready() ? std::move(c) : nullptr;
    }
    return nullptr;
}

}   // namespace socketley::ssh
