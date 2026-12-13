#include "webauthn.h"

#include <algorithm>
#include <memory>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "ed25519.h"
#include "jws.h"
#include "jwt_verify.h"
#include "mac.h"
#include "../json/json_doc.h"
#include "../util/base64.h"
#include "../util/cbor.h"

namespace socketley::webauthn
{

namespace
{

struct pkey_free
{
    void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_free>;

const unsigned char* ubytes(std::string_view s)
{
    return reinterpret_cast<const unsigned char*>(s.data());
}

// The key as a SubjectPublicKeyInfo, empty when it cannot be written.
std::string spki_of(EVP_PKEY* k)
{
    unsigned char* der = nullptr;
    const int n = i2d_PUBKEY(k, &der);
    if (n <= 0)
        return {};
    std::string out(reinterpret_cast<const char*>(der), static_cast<size_t>(n));
    OPENSSL_free(der);
    return out;
}

bool fail(std::string& why, std::string_view text)
{
    why.assign(text);
    ERR_clear_error();
    return false;
}

// The members both ceremonies check of the client data and the authenticator data alike.
bool check_common(const expected& e, std::string_view client_json, std::string_view want_type, const auth_data& ad,
                  std::string& why)
{
    client_data cd;
    if (!parse_client_data(client_json, cd, why))
        return false;
    if (cd.type != want_type)
        return fail(why, "the client data is of another ceremony");
    if (e.challenge.empty() || !crypto::secure_equal(cd.challenge, e.challenge))
        return fail(why, "the client data names another challenge");
    if (std::find(e.origins.begin(), e.origins.end(), cd.origin) == e.origins.end())
        return fail(why, "the client data names another origin");
    // This provider's pages are never framed (frame-ancestors 'none'), so a ceremony in a frame is someone else's.
    if (cd.cross_origin || cd.top_origin)
        return fail(why, "the ceremony ran in a frame of another origin");
    if (ad.rp_id_hash != jws::sha256(e.rp_id))
        return fail(why, "the authenticator signed for another RP ID");
    if (!(ad.flags & flag_up))
        return fail(why, "the authenticator did not see the user present");
    if (e.user_verification && !(ad.flags & flag_uv))
        return fail(why, "the authenticator did not verify the user");
    // A credential that cannot be backed up is never backed up (WebAuthn 6.1).
    if ((ad.flags & flag_bs) && !(ad.flags & flag_be))
        return fail(why, "the authenticator says a credential that cannot be backed up is");
    return true;
}

}   // namespace

bool read_cose_key(std::string_view in, size_t& used, public_key& out, std::string& why)
{
    cbor::reader r(in);
    uint64_t pairs = 0;
    if (!r.map(pairs) || pairs > 16)
        return fail(why, "the public key is no COSE key");
    int64_t kty = 0, alg = 0, crv = 0;
    std::string_view x, y, n, e;
    bool seen[6] = {};
    for (uint64_t i = 0; i < pairs; ++i)
    {
        int64_t label = 0;
        if (!r.integer(label))
        {
            // A text label is a COSE key parameter this tree has no use for.
            std::string_view t;
            if (!r.text(t) || !r.skip())
                return fail(why, "the public key is no COSE key");
            continue;
        }
        // kty 1, alg 3; and by the key type -1, -2, -3: crv x y for EC2 and OKP, n e for RSA.
        const int slot = label == 1 ? 0 : label == 3 ? 1 : label == -1 ? 2 : label == -2 ? 3 : label == -3 ? 4 : 5;
        if (slot < 5 && seen[slot])
            return fail(why, "the public key names a parameter twice");
        if (slot < 5)
            seen[slot] = true;
        if (label == 1 || label == 3)
        {
            if (!r.integer(label == 1 ? kty : alg))
                return fail(why, "the public key's type or algorithm is not a number");
            continue;
        }
        if (label == -1)
        {
            // An EC2 or OKP curve is a number, an RSA modulus bytes.
            if (r.integer(crv))
                continue;
            if (!r.bytes(n))
                return fail(why, "the public key's curve or modulus is neither");
            continue;
        }
        if (label == -2)
        {
            if (!r.bytes(x))
                return fail(why, "the public key's x or exponent is no bytes");
            continue;
        }
        if (label == -3)
        {
            if (!r.bytes(y))
                return fail(why, "the public key's y is no bytes");
            continue;
        }
        if (!r.skip())
            return fail(why, "the public key is no COSE key");
    }
    used = r.pos();
    pkey_ptr key;
    if (kty == 2 && alg == es256)
    {
        // EC2, P-256 (crv 1), both coordinates whole: a compressed point is not one WebAuthn allows.
        if (crv != 1 || x.size() != 32 || y.size() != 32 || !n.empty())
            return fail(why, "an ES256 key is a P-256 point with both coordinates");
        key.reset(jwt::ec_public_key("P-256", x, y));
    }
    else if (kty == 1 && alg == eddsa)
    {
        // OKP, Ed25519 (crv 6).
        if (crv != 6 || x.size() != 32 || !y.empty() || !n.empty())
            return fail(why, "an EdDSA key is an Ed25519 key of 32 bytes");
        key.reset(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, ubytes(x), x.size()));
    }
    else if (kty == 3 && alg == rs256)
    {
        // RSA: n is -1 and e is -2, which the loop read as the curve's and x's slots.
        e = x;
        if (n.empty() || n.size() > 1024 || e.empty() || e.size() > 8 || !y.empty() || crv != 0)
            return fail(why, "an RS256 key is a modulus and an exponent");
        key.reset(jwt::rsa_public_key(n, e));
    }
    else
        return fail(why, "the public key is not ES256, EdDSA or RS256");
    if (!key)
        return fail(why, "the public key does not hold");
    out.alg = alg;
    out.spki = spki_of(key.get());
    if (out.spki.empty())
        return fail(why, "the public key cannot be kept");
    return true;
}

bool parse_auth_data(std::string_view in, auth_data& out, std::string& why)
{
    out = auth_data{};
    // 32 bytes of RP ID hash, a flags byte and a four-byte counter, big-endian.
    if (in.size() < 37)
        return fail(why, "the authenticator data is too short");
    out.rp_id_hash = in.substr(0, 32);
    out.flags = static_cast<uint8_t>(in[32]);
    out.sign_count = static_cast<uint32_t>(static_cast<uint8_t>(in[33])) << 24 |
                     static_cast<uint32_t>(static_cast<uint8_t>(in[34])) << 16 |
                     static_cast<uint32_t>(static_cast<uint8_t>(in[35])) << 8 | static_cast<uint8_t>(in[36]);
    std::string_view rest = in.substr(37);
    if (out.flags & flag_at)
    {
        // The model's AAGUID, the id's length in two bytes, the id and the COSE key.
        if (rest.size() < 18)
            return fail(why, "the attested credential data is too short");
        out.aaguid = rest.substr(0, 16);
        const size_t len = static_cast<size_t>(static_cast<uint8_t>(rest[16])) << 8 | static_cast<uint8_t>(rest[17]);
        rest.remove_prefix(18);
        if (len == 0 || len > max_credential_id || rest.size() < len)
            return fail(why, "the credential id is empty, too long or cut short");
        out.cred_id = rest.substr(0, len);
        rest.remove_prefix(len);
        size_t used = 0;
        if (!read_cose_key(rest, used, out.key, why))
            return false;
        rest.remove_prefix(used);
    }
    if (out.flags & flag_ed)
    {
        // The extensions' outputs, a map read past.
        cbor::reader r(rest);
        uint64_t pairs = 0;
        if (!r.map(pairs))
            return fail(why, "the extension data is no map");
        for (uint64_t i = 0; i < pairs * 2; ++i)
            if (!r.skip())
                return fail(why, "the extension data is not whole");
        rest.remove_prefix(r.pos());
    }
    if (!rest.empty())
        return fail(why, "the authenticator data has bytes past its end");
    return true;
}

bool parse_client_data(std::string_view json, client_data& out, std::string& why)
{
    using json::jvalue;
    out = client_data{};
    jvalue doc;
    if (json.size() > 4096 || !json::json_reader(json).document(doc))
        return fail(why, "the client data is no JSON object");
    std::string_view challenge;
    bool have_type = false, have_challenge = false, have_origin = false;
    for (const auto& [k, v] : doc.members)
    {
        if (k == "type" && v.k == jvalue::kind::string)
            out.type = v.s, have_type = true;
        else if (k == "challenge" && v.k == jvalue::kind::string)
            challenge = v.s, have_challenge = true;
        else if (k == "origin" && v.k == jvalue::kind::string)
            out.origin = v.s, have_origin = true;
        else if (k == "crossOrigin")
        {
            if (v.k != jvalue::kind::boolean)
                return fail(why, "the client data's crossOrigin is no boolean");
            out.cross_origin = v.b;
        }
        else if (k == "topOrigin")
            out.top_origin = true;
        else if (k == "type" || k == "challenge" || k == "origin")
            return fail(why, "the client data's type, challenge or origin is no string");
    }
    if (!have_type || !have_challenge || !have_origin)
        return fail(why, "the client data lacks its type, challenge or origin");
    if (!base64url::decode(challenge, out.challenge))
        return fail(why, "the client data's challenge is not base64url");
    return true;
}

bool parse_attestation(std::string_view in, std::string_view& fmt, std::string_view& auth_data, std::string& why)
{
    cbor::reader r(in);
    uint64_t pairs = 0;
    if (!r.map(pairs) || pairs > 8)
        return fail(why, "the attestation is no map");
    bool have_fmt = false, have_stmt = false, have_data = false;
    for (uint64_t i = 0; i < pairs; ++i)
    {
        std::string_view k;
        if (!r.text(k))
            return fail(why, "the attestation's keys are not text");
        if (k == "fmt" && !have_fmt)
        {
            if (!r.text(fmt))
                return fail(why, "the attestation's format is no text");
            have_fmt = true;
        }
        else if (k == "authData" && !have_data)
        {
            if (!r.bytes(auth_data))
                return fail(why, "the attestation's authenticator data is no bytes");
            have_data = true;
        }
        else if (k == "attStmt" && !have_stmt)
        {
            // Attestation "none": the statement says who made the authenticator, which this provider does not judge.
            uint64_t n = 0;
            cbor::reader peek = r;
            if (!peek.map(n) || !r.skip())
                return fail(why, "the attestation statement is no map");
            have_stmt = true;
        }
        else
            return fail(why, "the attestation has a key it should not, or one twice");
    }
    if (!have_fmt || !have_stmt || !have_data || !r.done())
        return fail(why, "the attestation is not whole");
    return true;
}

bool verify(const public_key& k, std::string_view data, std::string_view sig)
{
    if (k.alg == eddsa)
    {
        // The 32 raw bytes are the SubjectPublicKeyInfo's last ones.
        if (k.spki.size() != 44 || sig.size() != 64)
            return false;
        return ed25519::verify(std::string_view(k.spki).substr(12), data, sig);
    }
    if (k.alg != es256 && k.alg != rs256)
        return false;
    const unsigned char* p = ubytes(k.spki);
    pkey_ptr key(d2i_PUBKEY(nullptr, &p, static_cast<long>(k.spki.size())));
    if (!key || p != ubytes(k.spki) + k.spki.size() ||
        EVP_PKEY_get_base_id(key.get()) != (k.alg == es256 ? EVP_PKEY_EC : EVP_PKEY_RSA))
    {
        ERR_clear_error();
        return false;
    }
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    const bool ok = md && EVP_DigestVerifyInit(md, nullptr, EVP_sha256(), nullptr, key.get()) == 1 &&
                    EVP_DigestVerify(md, ubytes(sig), sig.size(), ubytes(data), data.size()) == 1;
    EVP_MD_CTX_free(md);
    if (!ok)
        ERR_clear_error();
    return ok;
}

bool check_registration(const expected& e, std::string_view client_json, std::string_view attestation,
                        registration& out, std::string& why)
{
    std::string_view fmt, raw;
    auth_data ad;
    if (!parse_attestation(attestation, fmt, raw, why) || !parse_auth_data(raw, ad, why))
        return false;
    if (!check_common(e, client_json, "webauthn.create", ad, why))
        return false;
    if (!(ad.flags & flag_at))
        return fail(why, "the authenticator made no credential");
    out.cred_id.assign(ad.cred_id);
    out.key = std::move(ad.key);
    out.sign_count = ad.sign_count;
    out.flags = ad.flags;
    out.aaguid.assign(ad.aaguid);
    out.fmt.assign(fmt);
    return true;
}

bool check_assertion(const expected& e, std::string_view client_json, std::string_view auth_data_bytes,
                     std::string_view sig, const public_key& key, assertion& out, std::string& why)
{
    auth_data ad;
    if (!parse_auth_data(auth_data_bytes, ad, why))
        return false;
    // An assertion carries no new credential.
    if (ad.flags & flag_at)
        return fail(why, "the assertion carries a new credential");
    if (!check_common(e, client_json, "webauthn.get", ad, why))
        return false;
    std::string signed_over(auth_data_bytes);
    signed_over += jws::sha256(client_json);
    if (!verify(key, signed_over, sig))
        return fail(why, "the signature does not hold");
    out.sign_count = ad.sign_count;
    out.flags = ad.flags;
    return true;
}

}   // namespace socketley::webauthn
