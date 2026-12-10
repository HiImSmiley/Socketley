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

// Padding taken from random bytes the thread draws 4 KiB at a time, since RAND_bytes per packet was 1.8 % of SFTP get.
void random_padding(unsigned char* p, size_t n)
{
    thread_local unsigned char pool[4096];
    thread_local size_t left = 0;
    if (n > left)
    {
        if (RAND_bytes(pool, sizeof(pool)) != 1) {}
        left = sizeof(pool);
    }
    std::memcpy(p, pool + sizeof(pool) - left, n);
    left -= n;
}

// A packet of the payload `head` + `body` made at the end of `out` (its length, the padding's, the payload, and random
// padding of at least four bytes rounding what the cipher encrypts to its block, RFC 4253 6) with `trailer` bytes left
// after it; its size. The body's room is left for the cipher to write unless `copy_body`.
size_t put_packet(std::string& out, std::string_view head, std::string_view body, size_t block, bool apart,
                  size_t trailer, bool copy_body)
{
    const size_t len = head.size() + body.size();
    const size_t base = (apart ? 0 : 4) + 1 + len;
    size_t pad = block - base % block;
    if (pad < 4)
        pad += block;
    const size_t n = 4 + 1 + len + pad;
    const size_t at = out.size();
    out.resize_and_overwrite(at + n + trailer, [](char*, size_t k) { return k; });
    char* p = out.data() + at;
    put_be32(p, static_cast<uint32_t>(1 + len + pad));
    p[4] = static_cast<char>(pad);
    std::memcpy(p + 5, head.data(), head.size());
    if (copy_body && !body.empty())
        std::memcpy(p + 5 + head.size(), body.data(), body.size());
    random_padding(reinterpret_cast<unsigned char*>(p + 5 + len), pad);
    return n;
}

// What follows a packet's length, `n - 4` bytes at `w + 4`, run through `crypt` (in, out, count) in order: the padding
// length and `head` in place, the body from where it lies into its room, the padding in place.
template <class Crypt>
bool crypt_packet(unsigned char* w, size_t n, size_t head, std::string_view body, Crypt&& crypt)
{
    unsigned char* b = w + 5 + head;
    unsigned char* tail = b + body.size();
    return crypt(w + 4, w + 4, 1 + head) &&
           crypt(reinterpret_cast<const unsigned char*>(body.data()), b, body.size()) &&
           crypt(tail, tail, static_cast<size_t>(w + n - tail));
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

// The `len` sealed bytes after a packet's length opened by `crypt` (wire bytes, plain bytes, count, in order) straight
// into `payload`, and the padding length taken off the first; its first 64 bytes apart, so the bulk stays block-aligned.
template <class Crypt>
bool open_into(const unsigned char* in, uint32_t len, Crypt&& crypt, std::string& payload, uint8_t& pad)
{
    unsigned char head[64];
    const size_t k = len < sizeof head ? len : sizeof head;
    if (len < 1 || !crypt(in, head, k))
        return false;
    pad = head[0];
    payload.resize_and_overwrite(len - 1, [](char*, size_t n) { return n; });
    std::memcpy(payload.data(), head + 1, k - 1);
    return k == len || crypt(in + k, reinterpret_cast<unsigned char*>(payload.data()) + k - 1, len - k);
}

// The opened packet's padding checked and cut off what open_into left in `payload`.
bool trim_padding(uint32_t len, size_t block, uint8_t pad, std::string& payload)
{
    if (len < 5 || len % block != 0 || pad < 4 || static_cast<uint32_t>(pad) + 1 > len)
        return false;
    payload.resize(len - 1 - pad);
    return true;
}

class none_cipher final : public packet_cipher
{
public:
    size_t block() const override { return 8; }
    size_t trailer() const override { return 0; }
    bool length_apart() const override { return false; }
    bool seal(uint32_t, std::string_view head, std::string_view body, std::string& out) override
    {
        put_packet(out, head, body, 8, false, 0, true);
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
        : m_main(EVP_CIPHER_CTX_new()), m_hdr(EVP_CIPHER_CTX_new()), m_mac(EVP_MAC_fetch(nullptr, "POLY1305", nullptr)),
          m_poly(m_mac ? EVP_MAC_CTX_new(m_mac) : nullptr)
    {
        // Each key is set once; a packet sets only its nonce, since a cipher named again rebuilds the context.
        const auto* k = reinterpret_cast<const unsigned char*>(key.data());
        m_ok = key.size() == 64 && m_main && m_hdr && m_poly &&
               EVP_EncryptInit_ex(m_main, EVP_chacha20(), nullptr, k, nullptr) == 1 &&
               EVP_EncryptInit_ex(m_hdr, EVP_chacha20(), nullptr, k + 32, nullptr) == 1;
    }
    ~chacha_cipher() override
    {
        EVP_CIPHER_CTX_free(m_main);
        EVP_CIPHER_CTX_free(m_hdr);
        EVP_MAC_CTX_free(m_poly);
        EVP_MAC_free(m_mac);
    }
    bool ready() const { return m_ok; }

    size_t block() const override { return 8; }
    size_t trailer() const override { return 16; }
    bool length_apart() const override { return true; }

    bool seal(uint32_t seq, std::string_view head, std::string_view body, std::string& out) override
    {
        const size_t at = out.size();
        const size_t n = put_packet(out, head, body, 8, true, 16, false);
        auto* w = reinterpret_cast<unsigned char*>(out.data() + at);
        unsigned char poly_key[64];
        const bool ok = start(m_hdr, seq) && crypt(m_hdr, w, w, 4) && start_main(seq, poly_key) &&
                        crypt_packet(w, n, head.size(), body,
                                     [this](const unsigned char* in, unsigned char* o, size_t k)
                                     { return crypt(m_main, in, o, k); }) &&
                        poly(poly_key, w, n, w + n);
        OPENSSL_cleanse(poly_key, sizeof poly_key);
        return ok;
    }
    bool length(uint32_t seq, const char* first4, uint32_t& len) override
    {
        unsigned char plain[4];
        if (!start(m_hdr, seq) || !crypt(m_hdr, reinterpret_cast<const unsigned char*>(first4), plain, 4))
            return false;
        len = be32(reinterpret_cast<const char*>(plain));
        return true;
    }
    bool open(uint32_t seq, const char* wire, uint32_t len, std::string& payload) override
    {
        const auto* w = reinterpret_cast<const unsigned char*>(wire);
        unsigned char poly_key[64], tag[16];
        const bool ok = start_main(seq, poly_key) && poly(poly_key, w, 4 + static_cast<size_t>(len), tag);
        OPENSSL_cleanse(poly_key, sizeof poly_key);
        if (!ok || CRYPTO_memcmp(tag, w + 4 + len, 16) != 0)
            return false;
        uint8_t pad = 0;
        return open_into(w + 4, len, [this](const unsigned char* in, unsigned char* out, size_t n)
                         { return crypt(m_main, in, out, n); }, payload, pad) &&
               trim_padding(len, 8, pad, payload);
    }

private:
    // The block counter at 0 and the nonce the sequence number.
    static bool start(EVP_CIPHER_CTX* c, uint64_t seq)
    {
        unsigned char iv[16] = {};
        for (int i = 0; i < 8; ++i)
            iv[8 + i] = static_cast<unsigned char>(seq >> (56 - 8 * i));
        return EVP_EncryptInit_ex(c, nullptr, nullptr, nullptr, iv) == 1;
    }
    static bool crypt(EVP_CIPHER_CTX* c, const unsigned char* in, unsigned char* out, size_t n)
    {
        int l = 0;
        return n == 0 || EVP_EncryptUpdate(c, out, &l, in, static_cast<int>(n)) == 1;
    }
    // The main key's block 0 whole, so the Poly1305 key is its first half and the packet starts at block 1.
    bool start_main(uint64_t seq, unsigned char block0[64])
    {
        static const unsigned char zeros[64] = {};
        return start(m_main, seq) && crypt(m_main, zeros, block0, 64);
    }
    bool poly(const unsigned char key[32], const unsigned char* data, size_t n, unsigned char tag[16])
    {
        size_t got = 0;
        return EVP_MAC_init(m_poly, key, 32, nullptr) == 1 && EVP_MAC_update(m_poly, data, n) == 1 &&
               EVP_MAC_final(m_poly, tag, &got, 16) == 1 && got == 16;
    }

    EVP_CIPHER_CTX* m_main;
    EVP_CIPHER_CTX* m_hdr;
    EVP_MAC* m_mac;
    EVP_MAC_CTX* m_poly;
    bool m_ok{false};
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

    bool seal(uint32_t, std::string_view head, std::string_view body, std::string& out) override
    {
        const size_t at = out.size();
        const size_t n = put_packet(out, head, body, 16, true, 16, false);
        auto* w = reinterpret_cast<unsigned char*>(out.data() + at);
        int l = 0, f = 0;
        unsigned char none[16];
        const bool ok = EVP_EncryptInit_ex(m_ctx, nullptr, nullptr, nullptr, m_iv) == 1 &&
                        EVP_EncryptUpdate(m_ctx, nullptr, &l, w, 4) == 1 &&
                        crypt_packet(w, n, head.size(), body,
                                     [this](const unsigned char* in, unsigned char* o, size_t k)
                                     {
                                         int g = 0;
                                         return k == 0 || EVP_EncryptUpdate(m_ctx, o, &g, in, static_cast<int>(k)) == 1;
                                     }) &&
                        EVP_EncryptFinal_ex(m_ctx, none, &f) == 1 &&
                        EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_GCM_GET_TAG, 16, w + n) == 1;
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
        int l = 0, f = 0;
        uint8_t pad = 0;
        unsigned char none[16];
        const bool ok = EVP_DecryptInit_ex(m_ctx, nullptr, nullptr, nullptr, m_iv) == 1 &&
                        EVP_DecryptUpdate(m_ctx, nullptr, &l, w, 4) == 1 &&
                        open_into(w + 4, len, [this](const unsigned char* in, unsigned char* out, size_t n)
                                  { int k = 0; return EVP_DecryptUpdate(m_ctx, out, &k, in, static_cast<int>(n)) == 1; },
                                  payload, pad) &&
                        EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                            const_cast<unsigned char*>(w + 4 + len)) == 1 &&
                        EVP_DecryptFinal_ex(m_ctx, none, &f) == 1;
        step();
        return ok && trim_padding(len, 16, pad, payload);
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
        : m_ctx(EVP_CIPHER_CTX_new()), m_mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr)),
          m_hmac(m_mac ? EVP_MAC_CTX_new(m_mac) : nullptr), m_mac_key(mac_key), m_tag(mac == etm512_name ? 64 : 32)
    {
        const EVP_CIPHER* c = key.size() == 32 ? EVP_aes_256_ctr() : EVP_aes_128_ctr();
        OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(
                                   OSSL_MAC_PARAM_DIGEST, const_cast<char*>(mac == etm512_name ? "SHA512" : "SHA256"), 0),
                               OSSL_PARAM_construct_end()};
        m_ok = m_ctx && m_hmac && EVP_MAC_CTX_set_params(m_hmac, params) == 1 &&
               EVP_EncryptInit_ex(m_ctx, c, nullptr, reinterpret_cast<const unsigned char*>(key.data()),
                                  reinterpret_cast<const unsigned char*>(iv.data())) == 1;
    }
    ~ctr_etm_cipher() override
    {
        OPENSSL_cleanse(m_mac_key.data(), m_mac_key.size());
        EVP_CIPHER_CTX_free(m_ctx);
        EVP_MAC_CTX_free(m_hmac);
        EVP_MAC_free(m_mac);
    }
    bool ready() const { return m_ok; }

    size_t block() const override { return 16; }
    size_t trailer() const override { return m_tag; }
    bool length_apart() const override { return true; }

    bool seal(uint32_t seq, std::string_view head, std::string_view body, std::string& out) override
    {
        const size_t at = out.size();
        const size_t n = put_packet(out, head, body, 16, true, m_tag, false);
        auto* w = reinterpret_cast<unsigned char*>(out.data() + at);
        return crypt_packet(w, n, head.size(), body,
                            [this](const unsigned char* in, unsigned char* o, size_t k)
                            {
                                int g = 0;
                                return k == 0 || EVP_EncryptUpdate(m_ctx, o, &g, in, static_cast<int>(k)) == 1;
                            }) &&
               hmac(seq, w, n, w + n);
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
        uint8_t pad = 0;
        return open_into(w + 4, len, [this](const unsigned char* in, unsigned char* out, size_t n)
                         { int k = 0; return EVP_EncryptUpdate(m_ctx, out, &k, in, static_cast<int>(n)) == 1; },
                         payload, pad) &&
               trim_padding(len, 16, pad, payload);
    }

private:
    bool hmac(uint32_t seq, const unsigned char* data, size_t n, unsigned char* tag)
    {
        unsigned char s[4];
        put_be32(reinterpret_cast<char*>(s), seq);
        size_t got = 0;
        return EVP_MAC_init(m_hmac, reinterpret_cast<const unsigned char*>(m_mac_key.data()), m_mac_key.size(),
                            nullptr) == 1 &&
               EVP_MAC_update(m_hmac, s, 4) == 1 && EVP_MAC_update(m_hmac, data, n) == 1 &&
               EVP_MAC_final(m_hmac, tag, &got, m_tag) == 1 && got == m_tag;
    }

    EVP_CIPHER_CTX* m_ctx;
    EVP_MAC* m_mac;
    EVP_MAC_CTX* m_hmac;
    std::string m_mac_key;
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
