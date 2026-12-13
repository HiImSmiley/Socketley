#include "jwt_verify.h"

#include <algorithm>
#include <charconv>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include "jws.h"
#include "../json/json_doc.h"
#include "../util/base64.h"

using socketley::json::json_reader;
using socketley::json::jvalue;

namespace socketley::jwt
{

namespace
{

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

const unsigned char* bytes(std::string_view s)
{
    return reinterpret_cast<const unsigned char*>(s.data());
}

struct pkey_ctx_free
{
    void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); }
};
struct param_bld_free
{
    void operator()(OSSL_PARAM_BLD* b) const { OSSL_PARAM_BLD_free(b); }
};
struct params_free
{
    void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); }
};
struct bn_free
{
    void operator()(BIGNUM* b) const { BN_free(b); }
};

// A public key of type `type` built from `params`, null when OpenSSL takes no such key or it fails its public check.
EVP_PKEY* key_from(const char* type, OSSL_PARAM_BLD* bld)
{
    std::unique_ptr<OSSL_PARAM, params_free> params(OSSL_PARAM_BLD_to_param(bld));
    std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free> ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    EVP_PKEY* key = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params.get()) != 1)
        return nullptr;
    std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free> check(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
    if (!check || EVP_PKEY_public_check(check.get()) != 1)
    {
        EVP_PKEY_free(key);
        return nullptr;
    }
    return key;
}

}   // namespace

EVP_PKEY* rsa_public_key(std::string_view n, std::string_view e)
{
    std::unique_ptr<BIGNUM, bn_free> bn_n(BN_bin2bn(bytes(n), static_cast<int>(n.size()), nullptr));
    std::unique_ptr<BIGNUM, bn_free> bn_e(BN_bin2bn(bytes(e), static_cast<int>(e.size()), nullptr));
    std::unique_ptr<OSSL_PARAM_BLD, param_bld_free> bld(OSSL_PARAM_BLD_new());
    if (!bn_n || !bn_e || !bld || OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get()) != 1)
        return nullptr;
    EVP_PKEY* key = key_from("RSA", bld.get());
    // A key below 2048 bits is one RFC 7518 forbids for RS and PS.
    if (key && EVP_PKEY_get_bits(key) < 2048)
    {
        EVP_PKEY_free(key);
        return nullptr;
    }
    return key;
}

EVP_PKEY* ec_public_key(std::string_view crv, std::string_view x, std::string_view y)
{
    const char* group = crv == "P-256" ? "prime256v1" : "secp384r1";
    // The uncompressed point, 0x04 and the two coordinates.
    std::string point;
    point.reserve(1 + x.size() + y.size());
    point.push_back('\x04');
    point.append(x);
    point.append(y);
    std::unique_ptr<OSSL_PARAM_BLD, param_bld_free> bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, group, 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1)
        return nullptr;
    return key_from("EC", bld.get());
}

namespace
{

// One member of a JWK Set as a key verified with here, false for one skipped.
bool parse_jwk(const jvalue& v, jwk& out)
{
    std::string use, n, e, x, y;
    if (v.k != jvalue::kind::object || !string_member(v, "kty", out.kty) || !string_member(v, "kid", out.kid) ||
        !string_member(v, "alg", out.alg) || !string_member(v, "use", use) || (!use.empty() && use != "sig"))
        return false;
    // A key whose key_ops are given is used only for what they name.
    if (const jvalue* ops = member(v, "key_ops"))
    {
        if (ops->k != jvalue::kind::array ||
            std::none_of(ops->items.begin(), ops->items.end(),
                         [](const jvalue& o) { return o.k == jvalue::kind::string && o.s == "verify"; }))
            return false;
    }
    if (!out.alg.empty())
    {
        const alg_spec* a = find_alg(out.alg);
        if (!a || kty_of(*a) != out.kty)
            return false;
    }
    EVP_PKEY* key = nullptr;
    if (out.kty == "RSA")
    {
        std::string raw_n, raw_e;
        if (!string_member(v, "n", n) || !string_member(v, "e", e) || !base64url::decode(n, raw_n) ||
            !base64url::decode(e, raw_e) || raw_n.empty() || raw_e.empty() || raw_e.size() > 8 ||
            raw_n.size() > 2048)
            return false;
        key = rsa_public_key(raw_n, raw_e);
    }
    else if (out.kty == "EC")
    {
        if (!string_member(v, "crv", out.crv) || (out.crv != "P-256" && out.crv != "P-384"))
            return false;
        const size_t coord = out.crv == "P-256" ? 32 : 48;
        std::string rx, ry;
        if (!string_member(v, "x", x) || !string_member(v, "y", y) || !base64url::decode(x, rx) ||
            !base64url::decode(y, ry) || rx.size() != coord || ry.size() != coord)
            return false;
        if (!out.alg.empty() && find_alg(out.alg)->crv != out.crv)
            return false;
        key = ec_public_key(out.crv, rx, ry);
    }
    if (!key)
        return false;
    out.key.reset(key);
    return true;
}

}   // namespace

// The algorithms a token may be signed with: no "none", and no HMAC, whose key would be the public one.
constexpr alg_spec algs[] = {
    {"RS256", alg_family::rsa, "SHA256", {}, 0},
    {"RS384", alg_family::rsa, "SHA384", {}, 0},
    {"RS512", alg_family::rsa, "SHA512", {}, 0},
    {"PS256", alg_family::pss, "SHA256", {}, 0},
    {"ES256", alg_family::ec, "SHA256", "P-256", 32},
    {"ES384", alg_family::ec, "SHA384", "P-384", 48},
};

const alg_spec* find_alg(std::string_view name)
{
    for (const alg_spec& a : algs)
        if (a.name == name)
            return &a;
    return nullptr;
}

std::string_view kty_of(const alg_spec& a)
{
    return a.family == alg_family::ec ? "EC" : "RSA";
}

void evp_pkey_free::operator()(EVP_PKEY* k) const
{
    EVP_PKEY_free(k);
}

bool parse_jwks(std::string_view json, jwks_keys& out, std::string& why)
{
    out = jwks_keys{};
    jvalue doc;
    json_reader reader(json);
    const jvalue* keys = nullptr;
    if (!reader.document(doc) || !(keys = member(doc, "keys")) || keys->k != jvalue::kind::array)
    {
        why = "a JWK Set is a JSON object with a keys array";
        return false;
    }
    if (keys->items.size() > 100)
    {
        why = "a JWK Set holds at most 100 keys";
        return false;
    }
    for (const jvalue& v : keys->items)
    {
        jwk k;
        if (parse_jwk(v, k))
            out.keys.push_back(std::move(k));
        else
            ++out.skipped;
    }
    ERR_clear_error();
    if (out.keys.empty())
    {
        why = "the JWK Set has no RSA key of 2048 bits or more and no EC P-256 or P-384 key to verify signatures with";
        return false;
    }
    return true;
}

bool read_token(std::string_view want_alg, std::string_view kid, std::string_view typ, std::string_view issuer,
                std::string_view token, int64_t now,
                const std::function<bool(std::string_view input, std::string_view sig)>& holds, claims& out,
                std::string& why)
{
    using socketley::json::json_reader;
    using socketley::json::jvalue;
    out.clear();
    const size_t d1 = token.find('.');
    const size_t d2 = d1 == std::string_view::npos ? d1 : token.find('.', d1 + 1);
    if (d2 == std::string_view::npos || token.find('.', d2 + 1) != std::string_view::npos)
    {
        why = "not a signed token";
        return false;
    }
    std::string header, payload, sig;
    if (!base64url::decode(token.substr(0, d1), header) ||
        !base64url::decode(token.substr(d1 + 1, d2 - d1 - 1), payload) ||
        !base64url::decode(token.substr(d2 + 1), sig))
    {
        why = "not base64url";
        return false;
    }
    jvalue h;
    if (!json_reader(header).document(h))
    {
        why = "the header is not JSON";
        return false;
    }
    std::string alg, hkid, htyp;
    for (const auto& [k, v] : h.members)
    {
        if (v.k != jvalue::kind::string)
            continue;
        if (k == "alg") alg = v.s;
        else if (k == "kid") hkid = v.s;
        else if (k == "typ") htyp = v.s;
    }
    // The algorithm is this provider's and never the token's choice.
    if (alg != want_alg || hkid != kid || htyp != typ)
    {
        why = "not one of this provider's " + std::string(typ) + " tokens";
        return false;
    }
    if (!holds(token.substr(0, d2), sig))
    {
        why = "the signature does not hold";
        return false;
    }
    jvalue p;
    if (!json_reader(payload).document(p))
    {
        why = "the claims are not JSON";
        return false;
    }
    for (const auto& [k, v] : p.members)
        switch (v.k)
        {
            case jvalue::kind::string:
            case jvalue::kind::number:  out[k] = v.s; break;
            case jvalue::kind::boolean: out[k] = v.b ? "true" : "false"; break;
            default: break;
        }
    const auto iss = out.find("iss");
    if (iss == out.end() || iss->second != issuer)
    {
        why = "issued by someone else";
        return false;
    }
    int64_t exp = 0;
    const auto e = out.find("exp");
    if (e == out.end() || std::from_chars(e->second.data(), e->second.data() + e->second.size(), exp).ec != std::errc{})
    {
        why = "it has no expiry";
        return false;
    }
    if (exp <= now)
    {
        why = "it has expired";
        return false;
    }
    return true;
}

bool verify_token(EVP_PKEY* key, std::string_view kid, std::string_view typ, std::string_view issuer,
                  std::string_view token, int64_t now, claims& out, std::string& why)
{
    return read_token("ES256", kid, typ, issuer, token, now,
                      [key](std::string_view input, std::string_view sig) {
                          return socketley::jws::es256_verify(key, input, sig);
                      },
                      out, why);
}

bool verified_tokens::verify(EVP_PKEY* key, std::string_view kid, std::string_view typ, std::string_view issuer,
                             std::string_view token, int64_t now, claims& out, std::string& why)
{
    std::string context = std::string(kid) + "\n" + std::string(typ) + "\n" + std::string(issuer);
    if (const auto it = m_seen.find(token); it != m_seen.end() && it->second.context == context)
    {
        if (it->second.expires > now)
        {
            out = it->second.c;
            return true;
        }
        m_seen.erase(it);
    }
    if (!verify_token(key, kid, typ, issuer, token, now, out, why))
        return false;
    if (m_seen.size() >= 4096)
    {
        std::erase_if(m_seen, [now](const auto& kv) { return kv.second.expires <= now; });
        if (m_seen.size() >= 4096)
            m_seen.clear();
    }
    int64_t exp = 0;
    const std::string& e = out.find("exp")->second;
    std::from_chars(e.data(), e.data() + e.size(), exp);
    m_seen.insert_or_assign(std::string(token), entry{std::move(context), out, exp});
    return true;
}

}   // namespace socketley::jwt
