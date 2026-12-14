#include "oidc_token.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <memory>

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "../util/base64.h"

using socketley::json::json_reader;
using socketley::json::jvalue;
using socketley::jwt::alg_family;
using socketley::jwt::alg_spec;
using socketley::jwt::find_alg;
using socketley::jwt::jwk;
using socketley::jwt::jwks_keys;
using socketley::jwt::kty_of;

namespace socketley::oidc
{

namespace
{

const unsigned char* bytes(std::string_view s)
{
    return reinterpret_cast<const unsigned char*>(s.data());
}

struct md_ctx_free
{
    void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); }
};

// The string member `name`, empty when it is absent, false when it is there and not a string.
bool string_member(const jvalue& o, std::string_view name, std::string& out)
{
    out.clear();
    const jvalue* v = member(o, name);
    if (!v)
        return true;
    if (v->k != jvalue::kind::string)
        return false;
    out = v->s;
    return true;
}

// Whether key `k` may verify a signature by `a`.
bool key_fits(const jwk& k, const alg_spec& a)
{
    if (k.kty != kty_of(a) || (!k.alg.empty() && k.alg != a.name))
        return false;
    return a.family != alg_family::ec || k.crv == a.crv;
}

// The key of `keys` that verifies a token by `a` naming `kid`, null when there is no one key it can be.
const jwk* pick_key(const jwks_keys& keys, const alg_spec& a, const std::string* kid)
{
    const jwk* only = nullptr;
    size_t fitting = 0;
    for (const jwk& k : keys.keys)
    {
        if (!key_fits(k, a))
            continue;
        if (kid && !k.kid.empty() && k.kid == *kid)
            return &k;
        ++fitting;
        only = &k;
    }
    // A token or a key without a kid takes the key that is the only one of its type.
    if (fitting != 1 || (kid && !only->kid.empty()))
        return nullptr;
    return only;
}

bool verify_signature(const alg_spec& a, EVP_PKEY* key, std::string_view input, std::string_view sig)
{
    std::string der;
    if (a.family == alg_family::ec)
    {
        if (!ecdsa_to_der(sig, a.coord, der))
            return false;
        sig = der;
    }
    std::unique_ptr<EVP_MD_CTX, md_ctx_free> ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX* pctx = nullptr;
    if (!ctx || EVP_DigestVerifyInit_ex(ctx.get(), &pctx, a.md, nullptr, nullptr, key, nullptr) != 1)
        return false;
    if (a.family == alg_family::rsa && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
        return false;
    // RFC 7518: PSS with MGF1 of the same hash and a salt as long as the hash.
    if (a.family == alg_family::pss && (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
                                        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0))
        return false;
    const int rc = EVP_DigestVerify(ctx.get(), bytes(sig), sig.size(), bytes(input), input.size());
    ERR_clear_error();
    return rc == 1;
}

// The issuer `rules` take for a token whose claims are `body`: the template with the token's tenant put in.
std::string expected_issuer(const token_rules& rules, const jvalue& body)
{
    if (!rules.tenant_issuer)
        return rules.issuer;
    constexpr std::string_view slot = "{tenantid}";
    const size_t at = rules.issuer.find(slot);
    const std::string_view tid = socketley::json::string_of(body, "tid");
    // A tenant is a GUID; anything that is not one names no issuer.
    if (at == std::string::npos || tid.empty() || tid.size() > 64 ||
        !std::all_of(tid.begin(), tid.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) || c == '-'; }))
        return rules.issuer;
    return rules.issuer.substr(0, at) + std::string(tid) + rules.issuer.substr(at + slot.size());
}

}   // namespace

bool ecdsa_to_der(std::string_view raw, size_t coord, std::string& der)
{
    der.clear();
    if (coord == 0 || raw.size() != 2 * coord)
        return false;
    BIGNUM* r = BN_bin2bn(bytes(raw), static_cast<int>(coord), nullptr);
    BIGNUM* s = BN_bin2bn(bytes(raw.substr(coord)), static_cast<int>(coord), nullptr);
    ECDSA_SIG* sig = ECDSA_SIG_new();
    if (!r || !s || !sig || ECDSA_SIG_set0(sig, r, s) != 1)
    {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(sig);
        return false;
    }
    const int len = i2d_ECDSA_SIG(sig, nullptr);
    if (len > 0)
    {
        der.resize(static_cast<size_t>(len));
        auto* p = reinterpret_cast<unsigned char*>(der.data());
        if (i2d_ECDSA_SIG(sig, &p) != len)
            der.clear();
    }
    ECDSA_SIG_free(sig);
    return !der.empty();
}

bool numeric_date(const jvalue& v, int64_t& out)
{
    if (v.k != jvalue::kind::number)
        return false;
    double d = 0;
    const auto res = std::from_chars(v.s.data(), v.s.data() + v.s.size(), d);
    if (res.ec != std::errc{} || res.ptr != v.s.data() + v.s.size() || !std::isfinite(d) || d < 0 || d > 1e13)
        return false;
    out = static_cast<int64_t>(d);
    return true;
}

std::string token_kid(std::string_view token)
{
    const size_t d1 = token.find('.');
    if (d1 == std::string_view::npos || d1 > 4096)
        return {};
    std::string head_text;
    jvalue head;
    if (!base64url::decode(token.substr(0, d1), head_text) || !json_reader(head_text).document(head))
        return {};
    return std::string(socketley::json::string_of(head, "kid"));
}

bool verify(const token_rules& rules, const jwks_keys& keys, std::string_view token, int64_t now, verified_token& out,
            std::string& why, const std::function<bool(const jvalue& body, std::string& why)>& claims)
{
    out = verified_token{};
    if (token.size() > max_token_bytes)
    {
        why = "the token is longer than " + std::to_string(max_token_bytes) + " bytes";
        return false;
    }
    const size_t d1 = token.find('.');
    const size_t d2 = d1 == std::string_view::npos ? d1 : token.find('.', d1 + 1);
    if (d2 == std::string_view::npos || token.find('.', d2 + 1) != std::string_view::npos)
    {
        why = "the token is not a JWS of three parts";
        return false;
    }
    std::string head_text, body_text, sig;
    jvalue head;
    if (!base64url::decode(token.substr(0, d1), head_text) ||
        !base64url::decode(token.substr(d1 + 1, d2 - d1 - 1), body_text) ||
        !base64url::decode(token.substr(d2 + 1), sig))
    {
        why = "the token is not base64url";
        return false;
    }
    json_reader head_reader(head_text);
    json_reader body_reader(body_text);
    if (!head_reader.document(head) || !body_reader.document(out.body))
    {
        why = "the token's header or claims are not a JSON object";
        return false;
    }
    const jvalue& body = out.body;
    std::string alg, kid;
    if (!string_member(head, "alg", alg) || !string_member(head, "kid", kid))
    {
        why = "the token's alg or kid is not a string";
        return false;
    }
    const alg_spec* a = find_alg(alg);
    if (!a)
    {
        why = "the token's alg \"" + alg + "\" is not one of RS256, RS384, RS512, PS256, ES256 and ES384";
        return false;
    }
    // An extension the token says must be understood is one this verifier does not.
    if (member(head, "crit"))
    {
        why = "the token names critical header parameters";
        return false;
    }
    const bool has_kid = member(head, "kid") != nullptr;
    const jwk* key = pick_key(keys, *a, has_kid ? &kid : nullptr);
    if (!key)
    {
        why = has_kid ? "no key of the JWK Set has kid \"" + kid + "\" for " + alg
                      : "the token names no kid, and the JWK Set has not exactly one key for " + alg;
        return false;
    }
    if (!verify_signature(*a, key->key.get(), token.substr(0, d2), sig))
    {
        why = "the token's signature does not verify";
        return false;
    }

    const std::string issuer = expected_issuer(rules, body);
    if (!string_member(body, "iss", out.issuer) || out.issuer != issuer)
    {
        why = "the token's issuer is not " + issuer;
        return false;
    }
    const jvalue* aud = member(body, "aud");
    auto client = [&rules](const jvalue& v)
    {
        return v.k == jvalue::kind::string &&
               std::find(rules.audiences.begin(), rules.audiences.end(), v.s) != rules.audiences.end();
    };
    if (aud && aud->k == jvalue::kind::string && client(*aud))
        out.audience = aud->s;
    else if (aud && aud->k == jvalue::kind::array)
    {
        const auto it = std::find_if(aud->items.begin(), aud->items.end(), client);
        if (it != aud->items.end())
            out.audience = it->s;
    }
    if (out.audience.empty())
    {
        why = "the token's audience names no client of this runtime";
        return false;
    }
    if (!string_member(body, "sub", out.subject))
    {
        why = "the token's sub is not a string";
        return false;
    }
    const jvalue* exp = member(body, "exp");
    if (!exp || !numeric_date(*exp, out.expires))
    {
        why = "the token has no exp";
        return false;
    }
    int64_t t = 0;
    const jvalue* nbf = member(body, "nbf");
    if (nbf && (!numeric_date(*nbf, t) || now + leeway_secs < t))
    {
        why = "the token is not valid yet";
        return false;
    }
    const jvalue* iat = member(body, "iat");
    if (iat && (!numeric_date(*iat, t) || now + leeway_secs < t))
    {
        why = "the token was issued in the future";
        return false;
    }
    if (claims && !claims(body, why))
        return false;
    if (now >= out.expires + leeway_secs)
    {
        out.expired = true;
        why = "the token has expired";
        return false;
    }
    return true;
}

}   // namespace socketley::oidc
