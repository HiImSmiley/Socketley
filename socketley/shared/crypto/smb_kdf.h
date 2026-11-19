#pragma once
// The key derivation, MACs and ciphers of SMB 3 (MS-SMB2 3.1.4): SP800-108 in counter mode over HMAC-SHA256, AES-CMAC
// and AES-GMAC signatures, and AES-CCM and AES-GCM with a 16-byte tag, all through OpenSSL 3's default provider.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::crypto
{

// SP800-108's counter mode over HMAC-SHA256: i (32 bits, from 1) | label | 0x00 | context | L (32 bits), the first
// `bytes` of it. SMB's labels carry their own NUL, so two zeros follow one. Empty on failure.
std::string kbkdf_sha256(std::string_view key, std::string_view label, std::string_view context, size_t bytes);

// AES-CMAC (RFC 4493) of `msg` under a 16-byte key, 16 bytes or empty.
std::string aes_cmac(std::string_view key, std::string_view msg);
// AES-GMAC: GCM's tag over `aad` alone under a 16- or 32-byte key and a 12-byte nonce, 16 bytes or empty.
std::string aes_gmac(std::string_view key, std::string_view nonce, std::string_view aad);

enum class aead : unsigned char { ccm, gcm };
// `plain` sealed under `key` (16 or 32 bytes) and `nonce` (11 bytes for CCM, 12 for GCM) with `aad`: the ciphertext
// followed by its 16-byte tag, empty on failure.
std::string aead_seal(aead kind, std::string_view key, std::string_view nonce, std::string_view aad,
                      std::string_view plain);
// The plain text of `sealed` (ciphertext and tag), false when the tag does not hold.
bool aead_open(aead kind, std::string_view key, std::string_view nonce, std::string_view aad, std::string_view sealed,
               std::string& plain);

}   // namespace socketley::crypto
