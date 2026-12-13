#pragma once
// Web Authentication (W3C WebAuthn Level 3) as a relying party checks it: the authenticator data and its flags, the
// COSE public key an authenticator makes (ES256, EdDSA, RS256), the client data a browser signs over, and the two
// ceremonies -- a credential registered (attestation "none": the statement is not judged) and an assertion verified.
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace socketley::webauthn
{

// The COSE algorithms taken (IANA COSE Algorithms), in the order a page offers them.
inline constexpr int64_t es256 = -7;
inline constexpr int64_t eddsa = -8;
inline constexpr int64_t rs256 = -257;

// The authenticator data's flags (WebAuthn 6.1): user present, user verified, backup eligible, backed up, attested
// credential data and extension data included.
inline constexpr uint8_t flag_up = 0x01;
inline constexpr uint8_t flag_uv = 0x04;
inline constexpr uint8_t flag_be = 0x08;
inline constexpr uint8_t flag_bs = 0x10;
inline constexpr uint8_t flag_at = 0x40;
inline constexpr uint8_t flag_ed = 0x80;

// The longest credential id a relying party takes (WebAuthn 5.1).
inline constexpr size_t max_credential_id = 1023;

// A credential's public key: its algorithm, and the key as a DER SubjectPublicKeyInfo, which is what is kept.
struct public_key
{
    int64_t alg{0};
    std::string spki;
};

// The COSE_Key at the front of `in`, `used` its bytes: an EC2 P-256 key for ES256, an OKP Ed25519 key for EdDSA or
// an RSA key of 2048 bits or more for RS256, its point or modulus checked; false with `why` for anything else.
bool read_cose_key(std::string_view in, size_t& used, public_key& out, std::string& why);

struct auth_data
{
    std::string_view rp_id_hash;
    uint8_t flags{0};
    uint32_t sign_count{0};
    // With flag_at: the authenticator's model, the credential's id and its public key.
    std::string_view aaguid;
    std::string_view cred_id;
    public_key key;
};

// Authenticator data (WebAuthn 6.1) read whole: the attested credential data its AT flag announces and the extensions
// map its ED flag does, and not a byte more.
bool parse_auth_data(std::string_view in, auth_data& out, std::string& why);

// What a browser says it signed (WebAuthn 5.8.1): the ceremony's type, the challenge decoded, the page's origin, and
// whether it ran in a frame of another origin.
struct client_data
{
    std::string type;
    std::string challenge;
    std::string origin;
    bool cross_origin{false};
    bool top_origin{false};
};
bool parse_client_data(std::string_view json, client_data& out, std::string& why);

// An attestation object's format and authenticator data; the statement is read past, not judged.
bool parse_attestation(std::string_view in, std::string_view& fmt, std::string_view& auth_data, std::string& why);

// Whether `sig` is the key's signature over `data`: DER for ES256, 64 bytes for EdDSA, PKCS #1 v1.5 for RS256.
bool verify(const public_key& k, std::string_view data, std::string_view sig);

// What a ceremony must show: the challenge it was given, the RP ID, the origins its pages are served from, and
// whether the user must have been verified (a PIN, a fingerprint) rather than only present.
struct expected
{
    std::string_view challenge;
    std::string_view rp_id;
    std::span<const std::string> origins;
    bool user_verification{false};
};

struct registration
{
    std::string cred_id;
    public_key key;
    uint32_t sign_count{0};
    uint8_t flags{0};
    std::string aaguid;
    std::string fmt;
};

// A new credential (WebAuthn 7.1): its client data a create of this challenge at one of the origins, its RP ID's hash,
// the user present (and verified where asked), the backup flags consistent and one of the three algorithms.
bool check_registration(const expected& e, std::string_view client_json, std::string_view attestation,
                        registration& out, std::string& why);

struct assertion
{
    uint32_t sign_count{0};
    uint8_t flags{0};
};

// An assertion (WebAuthn 7.2) by the credential whose key is `key`: as above, for a get, and the signature over the
// authenticator data and the client data's hash. The counter and the backup flags are the caller's to compare with
// what it keeps.
bool check_assertion(const expected& e, std::string_view client_json, std::string_view auth_data_bytes,
                     std::string_view sig, const public_key& key, assertion& out, std::string& why);

}   // namespace socketley::webauthn
