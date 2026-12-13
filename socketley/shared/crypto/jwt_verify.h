#pragma once
// Signed tokens checked where they arrive: a JWK Set's signing keys read, and a compact JWS's header, signature, issuer
// and expiry checked -- an idp's sessions and access tokens wherever they are taken, and the identities storage
// federates.  game_P55.md widens it with the rest of storage's OIDC and EdDSA.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <openssl/types.h>

#include "../util/transparent_string.h"

namespace socketley::jwt
{

struct evp_pkey_free
{
    void operator()(EVP_PKEY* k) const;
};

// One signing key of a JWK Set.
struct jwk
{
    std::string kid;
    // "RSA" or "EC".
    std::string kty;
    // An EC key's curve, "P-256" or "P-384".
    std::string crv;
    // The one alg the key signs with, empty when the key names none.
    std::string alg;
    std::unique_ptr<EVP_PKEY, evp_pkey_free> key;
};

struct jwks_keys
{
    std::vector<jwk> keys;
    // Keys of a type, use or size not verified with here, which a provider's set commonly carries beside its own.
    size_t skipped{0};
};

enum class alg_family : uint8_t
{
    rsa,
    pss,
    ec,
};

struct alg_spec
{
    std::string_view name;
    alg_family family;
    const char* md;
    // An EC algorithm's curve and the bytes of each of r and s.
    std::string_view crv;
    size_t coord;
};

// The algorithms a token may be signed with: no "none", and no HMAC, whose key would be the public one; null for
// another name.
const alg_spec* find_alg(std::string_view name);
std::string_view kty_of(const alg_spec& a);

// An RSA public key of 2048 bits or more from its modulus and exponent, big-endian, and an EC key of "P-256" or
// "P-384" from its coordinates, each checked as a public key; null for anything else.  Shared with WebAuthn's COSE keys.
EVP_PKEY* rsa_public_key(std::string_view n, std::string_view e);
EVP_PKEY* ec_public_key(std::string_view crv, std::string_view x, std::string_view y);

// A JWK Set's RSA (2048 bits and up) and EC P-256/P-384 signing keys; false for a set with none of them.
bool parse_jwks(std::string_view json, jwks_keys& out, std::string& why);

// A signed token's claims, read back: strings, numbers as their text, and booleans as "true" or "false".
using claims = std::map<std::string, std::string, std::less<>>;

// A compact JWS's claims when its header names `want_alg`, `kid` and `typ`, `holds` takes its signature over the part
// before it, it was issued by `issuer` and has not expired at `now`; false with `why` otherwise.
bool read_token(std::string_view want_alg, std::string_view kid, std::string_view typ, std::string_view issuer,
                std::string_view token, int64_t now,
                const std::function<bool(std::string_view input, std::string_view sig)>& holds, claims& out,
                std::string& why);

// The claims of `token` when it is ES256 under `kid` with typ `typ`, its signature holds against `key`, it was
// issued by `issuer` and has not expired at `now`; false with `why` otherwise.
bool verify_token(EVP_PKEY* key, std::string_view kid, std::string_view typ, std::string_view issuer,
                  std::string_view token, int64_t now, claims& out, std::string& why);

// verify_token with the tokens it took remembered until they expire, so one sent again costs a lookup rather than a
// signature check: a token's bytes decide its verification whole.
class verified_tokens
{
public:
    bool verify(EVP_PKEY* key, std::string_view kid, std::string_view typ, std::string_view issuer,
                std::string_view token, int64_t now, claims& out, std::string& why);
    void clear() { m_seen.clear(); }

private:
    struct entry
    {
        // The key's id, the typ and the issuer it was verified for, each a line.
        std::string context;
        claims c;
        int64_t expires{0};
    };
    std::unordered_map<std::string, entry, string_hash, string_equal> m_seen;
};

}   // namespace socketley::jwt
