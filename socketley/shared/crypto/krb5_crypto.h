#pragma once
// Kerberos encryption (share_P76 6.3.3): the AES encryption types and nothing older -- aes128/aes256-cts-hmac-sha1-96
// (RFC 3961's simplified profile, RFC 3962) and aes128-cts-hmac-sha256-128 / aes256-cts-hmac-sha384-192 (RFC 8009).
// RC4 and DES are never had. Each key derives its usage keys (Ke, Ki, Kc) per key usage number, and a message is
// encrypted with a random confounder and integrity-protected as its type says.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::krb5
{

inline constexpr int32_t etype_aes128_sha1 = 17, etype_aes256_sha1 = 18, etype_aes128_sha256 = 19,
                         etype_aes256_sha384 = 20;
// The keyed checksum types that go with them (RFC 3962 hmac-sha1-96-aes128/256, RFC 8009 hmac-sha256-128-aes128,
// hmac-sha384-192-aes256).
inline constexpr int32_t cksum_sha1_96_aes128 = 15, cksum_sha1_96_aes256 = 16, cksum_sha256_128_aes128 = 19,
                         cksum_sha384_192_aes256 = 20;

struct key
{
    int32_t     etype{0};
    std::string bytes;
    bool operator==(const key&) const = default;
};

bool supported(int32_t etype);
// The key's length in bytes, 0 for a type not had.
size_t key_bytes(int32_t etype);
int32_t checksum_type(int32_t etype);
// What a checksum of `cksumtype` is keyed with: the etype its key has, 0 for one not had.
int32_t etype_of_checksum(int32_t cksumtype);

// RFC 3961 n-fold of `in` to `bytes` bytes.
std::string nfold(std::string_view in, size_t bytes);

// A password made a key (RFC 3962 / RFC 8009): `salt` the principal's (realm and name), `params` the s2kparams (four
// bytes, the iteration count, big-endian) or empty for the type's default (4096, 32768). False for a type not had or
// an iteration count past 2^24.
bool string_to_key(int32_t etype, std::string_view password, std::string_view salt, std::string_view params, key& out);
// A key of random bytes, for a session or a service.
key random_key(int32_t etype);

// `plain` encrypted under the usage `usage` of `k`: confounder, ciphertext and integrity check as the type lays them.
std::string encrypt(const key& k, uint32_t usage, std::string_view plain);
// The reverse; false when the integrity check fails or the input is malformed.
bool decrypt(const key& k, uint32_t usage, std::string_view cipher, std::string& plain);

// The keyed checksum of `msg` under usage `usage` of `k`, of its type's length.
std::string checksum(const key& k, uint32_t usage, std::string_view msg);
bool verify_checksum(const key& k, uint32_t usage, std::string_view msg, std::string_view mac);

// The raw pieces GSS-API's wrap tokens (RFC 4121) and the tests need.
std::string derive(const key& k, uint32_t usage, uint8_t which);
std::string cts_encrypt(std::string_view aes_key, std::string_view plain);
bool cts_decrypt(std::string_view aes_key, std::string_view cipher, std::string& plain);

// The bytes of the integrity check `encrypt` appends: 12 for the SHA-1 types, 16 and 24 for the SHA-2 ones.
size_t mac_bytes(int32_t etype);

}   // namespace socketley::krb5
