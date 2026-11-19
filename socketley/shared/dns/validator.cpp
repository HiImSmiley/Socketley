#include "validator.h"
#include "canonical.h"
#include "message.h"
#include "wire.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <algorithm>
#include <cstring>
#include <memory>

namespace socketley::dns
{

namespace
{

struct pkey_free
{
    void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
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
struct md_ctx_free
{
    void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); }
};
struct sig_free
{
    void operator()(ECDSA_SIG* s) const { ECDSA_SIG_free(s); }
};
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_free>;

const unsigned char* bytes(std::string_view s)
{
    return reinterpret_cast<const unsigned char*>(s.data());
}

// A public key of `type` from `bld`, null when OpenSSL takes no such key.
pkey_ptr key_from(const char* type, OSSL_PARAM_BLD* bld)
{
    std::unique_ptr<OSSL_PARAM, params_free> params(OSSL_PARAM_BLD_to_param(bld));
    std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free> ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    EVP_PKEY* key = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params.get()) != 1)
        return nullptr;
    return pkey_ptr(key);
}

// RFC 3110 2: the exponent's length in one byte, or zero and then two, the exponent, and the modulus.
pkey_ptr rsa_key(std::string_view k)
{
    if (k.size() < 3)
        return nullptr;
    size_t elen = static_cast<uint8_t>(k[0]), at = 1;
    if (elen == 0)
    {
        elen = rd16(bytes(k) + 1);
        at = 3;
    }
    if (elen == 0 || at + elen >= k.size())
        return nullptr;
    const std::string_view e = k.substr(at, elen), n = k.substr(at + elen);
    // 512 to 4096 bits, the sizes RFC 3110 and 5702 allow; larger keys only cost the one who checks.
    if (n.size() < 64 || n.size() > 512)
        return nullptr;
    std::unique_ptr<BIGNUM, bn_free> bn_n(BN_bin2bn(bytes(n), static_cast<int>(n.size()), nullptr));
    std::unique_ptr<BIGNUM, bn_free> bn_e(BN_bin2bn(bytes(e), static_cast<int>(e.size()), nullptr));
    std::unique_ptr<OSSL_PARAM_BLD, param_bld_free> bld(OSSL_PARAM_BLD_new());
    if (!bn_n || !bn_e || !bld || OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get()) != 1)
        return nullptr;
    return key_from("RSA", bld.get());
}

pkey_ptr ec_key(const char* group, std::string_view xy)
{
    std::string point(1, '\x04');
    point.append(xy);
    std::unique_ptr<OSSL_PARAM_BLD, param_bld_free> bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, group, 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1)
        return nullptr;
    return key_from("EC", bld.get());
}

// r and s, each `half` bytes as RFC 6605 lays them, in the DER form OpenSSL checks.
std::string ecdsa_der(std::string_view rs, size_t half)
{
    if (rs.size() != 2 * half)
        return {};
    std::unique_ptr<ECDSA_SIG, sig_free> sig(ECDSA_SIG_new());
    BIGNUM* r = BN_bin2bn(bytes(rs), static_cast<int>(half), nullptr);
    BIGNUM* s = BN_bin2bn(bytes(rs) + half, static_cast<int>(half), nullptr);
    if (!sig || !r || !s || ECDSA_SIG_set0(sig.get(), r, s) != 1)
    {
        BN_free(r);
        BN_free(s);
        return {};
    }
    const int len = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (len <= 0)
        return {};
    std::string der(static_cast<size_t>(len), '\0');
    auto* p = reinterpret_cast<unsigned char*>(der.data());
    if (i2d_ECDSA_SIG(sig.get(), &p) != len)
        return {};
    return der;
}

bool digest_verify(EVP_PKEY* key, const EVP_MD* md, std::string_view data, std::string_view sig)
{
    std::unique_ptr<EVP_MD_CTX, md_ctx_free> ctx(EVP_MD_CTX_new());
    return ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, key) == 1 &&
           EVP_DigestVerify(ctx.get(), bytes(sig), sig.size(), bytes(data), data.size()) == 1;
}

std::string digest(const EVP_MD* md, std::string_view a, std::string_view b = {})
{
    std::unique_ptr<EVP_MD_CTX, md_ctx_free> ctx(EVP_MD_CTX_new());
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!ctx || EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 || EVP_DigestUpdate(ctx.get(), a.data(), a.size()) != 1 ||
        (!b.empty() && EVP_DigestUpdate(ctx.get(), b.data(), b.size()) != 1) ||
        EVP_DigestFinal_ex(ctx.get(), out, &n) != 1)
        return {};
    return std::string(reinterpret_cast<char*>(out), n);
}

// The last `labels` labels of `name`.
std::string_view last_labels(std::string_view name, int labels)
{
    std::string_view s = name;
    for (int i = label_count(name); i > labels; --i)
        s = parent(s);
    return s;
}

constexpr char b32hex[] = "0123456789abcdefghijklmnopqrstuv";

}   // namespace

std::string_view security_name(security s)
{
    switch (s)
    {
        case security::secure: return "secure";
        case security::insecure: return "insecure";
        case security::bogus: return "bogus";
        default: return "indeterminate";
    }
}

bool parse_rrsig(std::string_view rd, rrsig_fields& out)
{
    if (rd.size() < 18 + 1)
        return false;
    const auto* p = bytes(rd);
    out.covered = rd16(p);
    out.algorithm = p[2];
    out.labels = p[3];
    out.original_ttl = rd32(p + 4);
    out.expiration = rd32(p + 8);
    out.inception = rd32(p + 12);
    out.key_tag = rd16(p + 16);
    // The signer's name, never compressed, folded for comparing.
    size_t i = 18;
    out.signer.clear();
    while (i < rd.size() && p[i] != 0)
    {
        const size_t l = p[i];
        if (l > max_label || i + 1 + l >= rd.size() || out.signer.size() + 1 + l + 1 > max_name)
            return false;
        out.signer += static_cast<char>(l);
        for (size_t k = 0; k < l; ++k)
            out.signer += static_cast<char>(lower(p[i + 1 + k]));
        i += 1 + l;
    }
    if (i >= rd.size())
        return false;
    out.signer += '\0';
    ++i;
    out.fields = rd.substr(0, i);
    out.signature = rd.substr(i);
    return !out.signature.empty();
}

bool parse_dnskey(std::string_view rd, dnskey_fields& out)
{
    if (rd.size() < 5)
        return false;
    out.flags = rd16(bytes(rd));
    out.protocol = static_cast<uint8_t>(rd[2]);
    out.algorithm = static_cast<uint8_t>(rd[3]);
    out.key = rd.substr(4);
    out.tag = key_tag(rd);
    return true;
}

bool algorithm_supported(uint8_t a)
{
    return a == 5 || a == 7 || a == 8 || a == 10 || a == 13 || a == 14 || a == 15 || a == 16;
}

bool digest_supported(uint8_t d)
{
    return d == 1 || d == 2 || d == 4;
}

int verify_signature(uint8_t alg, std::string_view key, std::string_view data, std::string_view sig)
{
    switch (alg)
    {
        case 5:
        case 7:
        case 8:
        case 10:
        {
            const pkey_ptr k = rsa_key(key);
            const EVP_MD* md = alg == 8 ? EVP_sha256() : alg == 10 ? EVP_sha512() : EVP_sha1();
            return k && digest_verify(k.get(), md, data, sig) ? 1 : 0;
        }
        case 13:
        case 14:
        {
            const size_t half = alg == 13 ? 32 : 48;
            if (key.size() != 2 * half)
                return 0;
            const pkey_ptr k = ec_key(alg == 13 ? "prime256v1" : "secp384r1", key);
            const std::string der = ecdsa_der(sig, half);
            return k && !der.empty() && digest_verify(k.get(), alg == 13 ? EVP_sha256() : EVP_sha384(), data, der) ? 1 : 0;
        }
        case 15:
        case 16:
        {
            const size_t klen = alg == 15 ? 32 : 57;
            if (key.size() != klen)
                return 0;
            pkey_ptr k(EVP_PKEY_new_raw_public_key(alg == 15 ? EVP_PKEY_ED25519 : EVP_PKEY_ED448, nullptr, bytes(key),
                                                   key.size()));
            return k && digest_verify(k.get(), nullptr, data, sig) ? 1 : 0;
        }
        default:
            return -1;
    }
}

int ds_matches(std::string_view owner, std::string_view dnskey, std::string_view ds)
{
    if (ds.size() < 5 || dnskey.size() < 4)
        return 0;
    const uint16_t tag = rd16(bytes(ds));
    const uint8_t alg = static_cast<uint8_t>(ds[2]), type = static_cast<uint8_t>(ds[3]);
    if (!digest_supported(type))
        return -1;
    if (tag != key_tag(dnskey) || alg != static_cast<uint8_t>(dnskey[3]))
        return 0;
    const EVP_MD* md = type == 1 ? EVP_sha1() : type == 2 ? EVP_sha256() : EVP_sha384();
    const std::string d = digest(md, owner, dnskey);
    return !d.empty() && d == ds.substr(4) ? 1 : 0;
}

bool within_window(uint32_t inception, uint32_t expiration, uint32_t now, uint32_t skew)
{
    const auto after = static_cast<int32_t>(now - inception);
    const auto before = static_cast<int32_t>(expiration - now);
    return after >= -static_cast<int32_t>(skew) && before >= -static_cast<int32_t>(skew);
}

verdict validate_rrset(const rrset_view& set, const std::vector<std::string>& sigs, const std::vector<std::string>& keys,
                       std::string_view zone, uint32_t now, validation_budget& budget)
{
    verdict v;
    if (!set.rdata || set.rdata->empty())
    {
        v.state = security::bogus;
        v.ede = ede::other;
        return v;
    }
    bool for_zone = false, supported = false, expired = false, early = false, keyed = false;
    const int owner_labels = rrsig_labels(set.owner);
    std::string data;
    for (const std::string& s : sigs)
    {
        rrsig_fields f;
        if (!parse_rrsig(s, f) || f.covered != set.type || f.signer != zone || f.labels > owner_labels ||
            !is_subdomain(set.owner, zone))
            continue;
        for_zone = true;
        if (!algorithm_supported(f.algorithm))
            continue;
        supported = true;
        if (!within_window(f.inception, f.expiration, now))
        {
            (static_cast<int32_t>(f.expiration - now) < 0 ? expired : early) = true;
            continue;
        }
        // A set expanded from a wildcard was signed as the wildcard: "*" and the labels the signature names.
        std::string owner(set.owner);
        if (f.labels < owner_labels)
            owner = std::string("\x01*", 2) + std::string(last_labels(set.owner, f.labels));
        data.clear();
        signed_data(f.fields, owner, set.type, set.rclass, f.original_ttl, *set.rdata, data);
        for (const std::string& k : keys)
        {
            dnskey_fields key;
            if (!parse_dnskey(k, key) || !key.zone_key() || key.protocol != 3 || key.revoked() ||
                key.algorithm != f.algorithm || key.tag != f.key_tag)
                continue;
            keyed = true;
            if (budget.left <= 0)
            {
                v.state = security::bogus;
                v.ede = ede::other;
                return v;
            }
            --budget.left;
            if (verify_signature(f.algorithm, key.key, data, f.signature) == 1)
            {
                v.state = security::secure;
                v.ttl_cap = std::min<uint32_t>(f.original_ttl, f.expiration - now > 0x7FFFFFFF ? 0 : f.expiration - now);
                v.wildcard = f.labels < owner_labels;
                v.wildcard_labels = f.labels;
                return v;
            }
        }
    }
    v.state = security::bogus;
    if (!for_zone)
        v.ede = ede::rrsigs_missing;
    else if (!supported)
    {
        // Signed only with algorithms this build cannot check: the zone is as good as unsigned (RFC 4035 5.2).
        v.state = security::insecure;
        v.ede = ede::unsupported_dnskey_algorithm;
    }
    else if (expired)
        v.ede = ede::signature_expired;
    else if (early)
        v.ede = ede::signature_not_yet_valid;
    else if (!keyed)
        v.ede = ede::dnskey_missing;
    else
        v.ede = ede::bogus;
    return v;
}

verdict validate_dnskeys(std::string_view zone, const std::vector<std::string>& keys, const std::vector<std::string>& sigs,
                         const std::vector<std::string>& ds, uint32_t now, validation_budget& budget)
{
    verdict v;
    bool any_supported = false, any_digest = false;
    const rrset_view set{zone, type::DNSKEY, rclass::IN, &keys};
    for (const std::string& d : ds)
    {
        if (d.size() < 5)
            continue;
        if (!algorithm_supported(static_cast<uint8_t>(d[2])))
            continue;
        any_supported = true;
        if (!digest_supported(static_cast<uint8_t>(d[3])))
            continue;
        any_digest = true;
        for (const std::string& k : keys)
        {
            if (ds_matches(zone, k, d) != 1)
                continue;
            dnskey_fields f;
            if (!parse_dnskey(k, f) || !f.zone_key() || f.revoked() || f.protocol != 3)
                continue;
            // The key the parent vouches for must sign the set it is in.
            const std::vector<std::string> one{k};
            const verdict r = validate_rrset(set, sigs, one, zone, now, budget);
            if (r.state == security::secure)
                return r;
            if (r.ede == ede::other && budget.left <= 0)
                return r;
            v = r;
        }
    }
    if (!any_supported)
    {
        v.state = security::insecure;
        v.ede = ede::unsupported_dnskey_algorithm;
        return v;
    }
    if (!any_digest)
    {
        v.state = security::insecure;
        v.ede = ede::unsupported_ds_digest;
        return v;
    }
    if (v.state != security::bogus)
    {
        v.state = security::bogus;
        v.ede = ede::dnskey_missing;
    }
    return v;
}

bool nsec_covers(std::string_view owner, std::string_view next, std::string_view name)
{
    if (canonical_less(owner, next))
        return canonical_less(owner, name) && canonical_less(name, next);
    // The last NSEC of a zone points back at its apex: it covers whatever sorts after it.
    return canonical_less(owner, name) || canonical_less(name, next);
}

std::string nsec3_hash(std::string_view name, std::string_view salt, uint16_t iterations)
{
    std::string h = digest(EVP_sha1(), name, salt);
    for (uint16_t i = 0; i < iterations && !h.empty(); ++i)
        h = digest(EVP_sha1(), h, salt);
    return h;
}

std::string base32hex_encode(std::string_view raw)
{
    std::string out;
    uint32_t buf = 0;
    int bits = 0;
    for (const char c : raw)
    {
        buf = buf << 8 | static_cast<uint8_t>(c);
        bits += 8;
        while (bits >= 5)
        {
            out += b32hex[(buf >> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0)
        out += b32hex[(buf << (5 - bits)) & 31];
    return out;
}

bool base32hex_decode(std::string_view text, std::string& raw)
{
    raw.clear();
    uint32_t buf = 0;
    int bits = 0;
    for (const char c : text)
    {
        int v = -1;
        if (c >= '0' && c <= '9')
            v = c - '0';
        else if (c >= 'a' && c <= 'v')
            v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'V')
            v = c - 'A' + 10;
        if (v < 0)
            return false;
        buf = buf << 5 | static_cast<uint32_t>(v);
        bits += 5;
        if (bits >= 8)
        {
            raw += static_cast<char>((buf >> (bits - 8)) & 0xFF);
            bits -= 8;
        }
    }
    // What is left over must be the zero padding of the last character.
    return (buf & ((1u << bits) - 1)) == 0;
}

bool nsec3_covers(std::string_view owner_hash, std::string_view next_hash, std::string_view hash)
{
    if (owner_hash < next_hash)
        return owner_hash < hash && hash < next_hash;
    return hash > owner_hash || hash < next_hash;
}

bool parse_nsec3(std::string_view rd, nsec3_fields& out)
{
    if (rd.size() < 6)
        return false;
    out.algorithm = static_cast<uint8_t>(rd[0]);
    out.flags = static_cast<uint8_t>(rd[1]);
    out.iterations = rd16(bytes(rd) + 2);
    const size_t salt_len = static_cast<uint8_t>(rd[4]);
    if (5 + salt_len + 1 > rd.size())
        return false;
    out.salt = rd.substr(5, salt_len);
    const size_t hash_len = static_cast<uint8_t>(rd[5 + salt_len]);
    if (hash_len == 0 || 6 + salt_len + hash_len > rd.size())
        return false;
    out.next = rd.substr(6 + salt_len, hash_len);
    out.bitmap = rd.substr(6 + salt_len + hash_len);
    return true;
}

}   // namespace socketley::dns
