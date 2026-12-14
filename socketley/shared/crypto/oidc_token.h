#pragma once
// An ID token of another OpenID provider verified against its JWK Set: the signature by the key its kid names, and the
// issuer, audience, subject and times -- the storage's federated identities and the idp's sign-in with an upstream
// provider both take tokens this way.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "jwt_verify.h"
#include "../json/json_doc.h"

namespace socketley::oidc
{

// A clock up to a minute off either way still takes a token that is on time.
inline constexpr int64_t leeway_secs = 60;
// The longest token taken, past every IdP's in practice.
inline constexpr size_t  max_token_bytes = 16384;

// What a token must say to be taken.
struct token_rules
{
    // Compared with the token's iss byte for byte; with `tenant_issuer`, a `{tenantid}` in it stands for the token's
    // tid claim, as Microsoft's multi-tenant endpoints name their issuer.
    std::string issuer;
    bool        tenant_issuer{false};
    // The client ids a token's aud must name one of.
    std::vector<std::string> audiences;
};

// What a verified token says.
struct verified_token
{
    std::string issuer;
    std::string subject;
    // The configured client id the token's aud named.
    std::string audience;
    // Unix seconds.
    int64_t     expires{0};
    // The claims, for what a caller reads beyond these.
    socketley::json::jvalue body;
    // On a false return only this is meaningful: the token was genuine and well-formed but its exp had passed.
    bool        expired{false};
};

// A JWS ECDSA signature, r and s of `coord` bytes each, as the DER SEQUENCE OpenSSL verifies.
bool ecdsa_to_der(std::string_view raw, size_t coord, std::string& der);

// A NumericDate, whole seconds of a fractional one.
bool numeric_date(const socketley::json::jvalue& v, int64_t& out);

// `token` verified at unix time `now` against `keys` as `rules` says; `claims`, when given, reads the body before the
// expiry is judged and refuses it with its own `why`.  False with `why` for a token not taken.
bool verify(const token_rules& rules, const socketley::jwt::jwks_keys& keys, std::string_view token, int64_t now,
            verified_token& out, std::string& why,
            const std::function<bool(const socketley::json::jvalue& body, std::string& why)>& claims = {});

// The kid a token's header names, empty when it names none or is no JWS; for a JWK Set fetched again when a key is new.
std::string token_kid(std::string_view token);

}   // namespace socketley::oidc
