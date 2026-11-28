#pragma once
// The primitives of Noise_*_25519_ChaChaPoly_BLAKE2s, which are WireGuard's as well: X25519, ChaCha20-Poly1305 with
// Noise's nonce, BLAKE2s-256 and its HMAC and HKDF.  Every one is OpenSSL's; a failure of OpenSSL is a false return
// and output never to be used, not zeros.
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;

namespace socketley::noise
{

inline constexpr size_t key_bytes = 32;
inline constexpr size_t hash_bytes = 32;
inline constexpr size_t tag_bytes = 16;

using key = std::array<uint8_t, key_bytes>;
using hash = std::array<uint8_t, hash_bytes>;

// Overwritten so no copy of a secret outlives its use.
void wipe(void* p, size_t n);

struct keypair
{
    key priv{};
    key pub{};
    ~keypair() { wipe(priv.data(), priv.size()); }
};

// A fresh X25519 pair, its private half clamped as `wg genkey` clamps it.
bool generate(keypair& out);
// The public half of `priv`.
bool public_of(const key& priv, key& pub);
// X25519(priv, pub); false as well for a result of all zeros, which a low-order public key forces.
bool dh(const key& priv, const key& pub, key& out);

// BLAKE2s-256 of `a` followed by `b`.
bool blake2s(std::string_view a, std::string_view b, uint8_t out[hash_bytes]);
// Keyed BLAKE2s of `data` with an output of `out_len` bytes (1 to 32): WireGuard's MAC, 16 bytes (whitepaper 5.4.4).
bool blake2s_mac(std::string_view key, std::string_view data, uint8_t* out, size_t out_len);
// XChaCha20-Poly1305 (HChaCha20 for the subkey, then ChaCha20-Poly1305 under it): WireGuard's cookie reply.
bool xaead_seal(const uint8_t k[key_bytes], const uint8_t nonce[24], std::string_view ad, std::string_view plain,
                std::string& out);
bool xaead_open(const uint8_t k[key_bytes], const uint8_t nonce[24], std::string_view ad, std::string_view sealed,
                std::string& out);
// Noise's HKDF(ck, ikm) with HMAC-BLAKE2s: two or, with `out3`, three outputs of 32 bytes.
bool hkdf(const uint8_t ck[hash_bytes], std::string_view ikm, uint8_t out1[hash_bytes], uint8_t out2[hash_bytes],
          uint8_t out3[hash_bytes] = nullptr);

// ChaCha20-Poly1305 under one key with Noise's nonce (32 zero bits, then the counter little-endian), its OpenSSL
// context kept for the key's life rather than made for every message.
class aead
{
public:
    aead() = default;
    ~aead();
    aead(const aead&) = delete;
    aead& operator=(const aead&) = delete;
    aead(aead&& o) noexcept;
    aead& operator=(aead&& o) noexcept;

    bool set_key(const uint8_t k[key_bytes]);
    bool has_key() const { return m_ctx != nullptr; }
    // `o` keyed with this one's key, a context of its own: for another thread to seal or open under the same key.
    bool copy_key_to(aead& o) const { return m_ctx && o.set_key(m_key.data()); }
    // `plain` sealed with `ad` under nonce `n`, ciphertext and tag appended to `out`.
    bool seal(uint64_t n, std::string_view ad, std::string_view plain, std::string& out);
    // `sealed` (ciphertext and tag) opened, the plaintext appended to `out`; false, with `out` as it was, when it is
    // not authentic.
    bool open(uint64_t n, std::string_view ad, std::string_view sealed, std::string& out);
    // The same with no associated data, between buffers the caller holds (WireGuard's transport, a packet at a time):
    // `out` has room for `len` and the tag and may be `plain` itself.
    bool seal(uint64_t n, const uint8_t* plain, size_t len, uint8_t* out);
    // `sealed` of `len` bytes, the tag at its end, opened into `out` (room for len - 16, may be `sealed` itself).
    bool open(uint64_t n, const uint8_t* sealed, size_t len, uint8_t* out);

private:
    void reset();
    EVP_CIPHER_CTX* m_ctx{nullptr};
    key m_key{};
};

}   // namespace socketley::noise
