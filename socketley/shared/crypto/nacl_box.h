#pragma once
// NaCl's crypto_box and crypto_secretbox: X25519, HSalsa20 and XSalsa20-Poly1305, as Tailscale seals its disco
// messages (golang.org/x/crypto/nacl/box) and DERP its client info.  A sealed message is the Poly1305 tag and then the
// ciphertext, as NaCl and Go write it.  Salsa20 is written here, since OpenSSL has none; Poly1305 is OpenSSL's.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "noise_primitives.h"

namespace socketley::crypto::nacl
{

inline constexpr size_t nonce_bytes = 24;
inline constexpr size_t overhead = 16;

using nonce = std::array<uint8_t, nonce_bytes>;

// HSalsa20 of the shared X25519 secret, crypto_box_beforenm's key for every box between these two keys; false for a
// low-order public key.
bool beforenm(const noise::key& priv, const noise::key& pub, noise::key& out);

// crypto_secretbox: `plain` sealed under `k` and `n`, the tag and the ciphertext appended to `out`.
bool seal(const noise::key& k, const nonce& n, std::string_view plain, std::string& out);
// crypto_secretbox_open: `sealed` opened, its plaintext appended to `out`; false, with `out` as it was, when the tag
// is not this key's and nonce's.
bool open(const noise::key& k, const nonce& n, std::string_view sealed, std::string& out);

// crypto_box and crypto_box_open, the key made by beforenm() for each call.
bool box(const noise::key& priv, const noise::key& pub, const nonce& n, std::string_view plain, std::string& out);
bool box_open(const noise::key& priv, const noise::key& pub, const nonce& n, std::string_view sealed, std::string& out);

}   // namespace socketley::crypto::nacl
