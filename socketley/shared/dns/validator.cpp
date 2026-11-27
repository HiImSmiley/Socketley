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
    int looked = 0;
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
        // Each one looked at costs the set's canonical form, whatever key it names: a set's first few are, no more.
        if (++looked > max_signatures)
            break;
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
    bool any_supported = false, any_digest = false, no_zone_bit = false;
    const rrset_view set{zone, type::DNSKEY, rclass::IN, &keys};
    // Each key's tag once: a DS set and a key set that share one tag are a digest for every pair of them, which the
    // zone's owner writes as large as an answer holds, so each digest is charged to the question as an NSEC3 hash is.
    std::vector<uint16_t> tags;
    tags.reserve(keys.size());
    for (const std::string& k : keys)
        tags.push_back(k.size() >= 4 ? key_tag(k) : 0);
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
        for (size_t ki = 0; ki < keys.size(); ++ki)
        {
            const std::string& k = keys[ki];
            if (k.size() < 4 || tags[ki] != rd16(bytes(d)) || k[3] != d[2])
                continue;
            if (budget.hashes <= 0)
            {
                v.state = security::bogus;
                v.ede = ede::other;
                return v;
            }
            --budget.hashes;
            if (ds_matches(zone, k, d) != 1)
                continue;
            dnskey_fields f;
            if (!parse_dnskey(k, f) || !f.zone_key() || f.revoked() || f.protocol != 3)
            {
                // The key the DS names is there but is no zone key: RFC 8914's own code for it.
                if (parse_dnskey(k, f) && !f.zone_key())
                    no_zone_bit = true;
                continue;
            }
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
        v.ede = no_zone_bit ? ede::no_zone_key_bit : ede::dnskey_missing;
    }
    return v;
}

bool cut_or_dname(std::string_view bitmap)
{
    return (bitmap_has(bitmap, type::NS) && !bitmap_has(bitmap, type::SOA)) || bitmap_has(bitmap, type::DNAME);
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

std::string nsec3_hash(std::string_view name, std::string_view salt, uint16_t iterations, validation_budget& budget)
{
    const int cost = int{iterations} + 1;
    if (budget.hashes < cost)
    {
        budget.hashes = 0;
        return {};
    }
    budget.hashes -= cost;
    return nsec3_hash(name, salt, iterations);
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

std::string nsec3_owner_hash(std::string_view owner)
{
    if (owner.empty() || owner[0] == 0)
        return {};
    std::string raw;
    return base32hex_decode(owner.substr(1, static_cast<uint8_t>(owner[0])), raw) ? raw : std::string();
}

nsec3_denial nsec3_deny(std::string_view name, uint16_t qtype, bool positive, bool nodata, int wildcard_labels,
                        const std::vector<nsec3_record>& records, validation_budget& budget)
{
    nsec3_denial d;
    std::vector<std::pair<std::string_view, nsec3_fields>> n3;
    for (const nsec3_record& r : records)
    {
        nsec3_fields f;
        if (!parse_nsec3(r.rdata, f))
            continue;
        d.too_many = d.too_many || f.iterations > max_nsec3_iterations;
        n3.emplace_back(r.owner_hash, f);
    }
    if (n3.empty() || d.too_many)
        return d;
    // Every name hashed with the first record's parameters, each hash charged to the question.
    const nsec3_fields& f0 = n3.front().second;
    const auto hash = [&](std::string_view n) {
        std::string h = nsec3_hash(n, f0.salt, f0.iterations, budget);
        d.spent = d.spent || h.empty();
        return h;
    };
    const auto matches = [&](std::string_view n) -> const nsec3_fields* {
        if (const std::string h = hash(n); !h.empty())
            for (const auto& [oh, f] : n3)
                if (oh == h)
                    return &f;
        return nullptr;
    };
    const auto covers = [&](std::string_view n) -> const nsec3_fields* {
        if (const std::string h = hash(n); !h.empty())
            for (const auto& [oh, f] : n3)
                if (!oh.empty() && nsec3_covers(oh, f.next, h))
                    return &f;
        return nullptr;
    };
    const int labels = label_count(name);
    // A parent's record of a cut (NS without SOA) speaks for the cut's DS alone, and neither it nor a DNAME's for any
    // name below (RFC 6840 4.1, RFC 5155 8.3).
    // And a DS's absence is the parent's to say: the child's own apex record (SOA) is no proof of it.
    const auto speaks = [&](std::string_view bm) {
        return qtype == type::DS ? !bitmap_has(bm, type::SOA) || name.size() <= 1
                                 : !bitmap_has(bm, type::NS) || bitmap_has(bm, type::SOA);
    };
    if (!positive && nodata)
        if (const nsec3_fields* f = matches(name))
            d.proven = !bitmap_has(f->bitmap, qtype) && !bitmap_has(f->bitmap, type::CNAME) && speaks(f->bitmap);
    // A wildcard's expansion: the closest encloser is what the RRSIG's labels say, and only the next closer name below
    // it need be covered (RFC 5155 7.2.6, 8.8); no record of the encloser comes with it.
    if (!d.proven && positive && wildcard_labels >= 0 && wildcard_labels < labels)
        if (const nsec3_fields* nc = covers(last_labels(name, wildcard_labels + 1)))
        {
            d.proven = true;
            // An opt-out span over it may hide an unsigned delegation the name lies under (RFC 5155 9.2).
            d.opt_out = nc->opt_out();
        }
    if (!d.proven && !positive)
        for (int l = labels - 1; l >= 0 && !d.proven && !d.spent; --l)
        {
            const std::string_view encloser = last_labels(name, l);
            const nsec3_fields* ce = matches(encloser);
            if (!ce)
                continue;
            if (cut_or_dname(ce->bitmap))
                break;
            const nsec3_fields* nc = covers(last_labels(name, l + 1));
            if (!nc)
                break;
            d.opt_out = nc->opt_out();
            const std::string wild = std::string("\x01*", 2) + std::string(encloser);
            // NODATA from a wildcard: its own record there, without the type (RFC 5155 7.2.5, 8.7).
            if (nodata)
                if (const nsec3_fields* w = matches(wild))
                {
                    d.proven = !bitmap_has(w->bitmap, qtype) && !bitmap_has(w->bitmap, type::CNAME);
                    break;
                }
            d.proven = covers(wild) != nullptr || (nodata && d.opt_out);
        }
    d.spent = d.spent && !d.proven;
    return d;
}

bool nsec_deny(std::string_view name, uint16_t qtype, bool positive, bool nodata, const std::vector<proof_record>& records)
{
    // Each record's next name and type bitmap; a record that does not read is passed over.
    const auto split = [](std::string_view rd, std::string_view& next, std::string_view& bm) {
        size_t i = 0;
        while (i < rd.size() && rd[i])
            i += 1 + static_cast<uint8_t>(rd[i]);
        if (i >= rd.size())
            return false;
        next = rd.substr(0, i + 1);
        bm = rd.substr(i + 1);
        return true;
    };
    const auto lacks = [&](std::string_view bm) { return !bitmap_has(bm, qtype) && !bitmap_has(bm, type::CNAME); };
    // A parent's record of a cut (NS without SOA) speaks for the cut's DS alone, and neither it nor a DNAME's for any
    // name below it (RFC 6840 4.1): the child's names are the child's to deny.
    const auto silent_below = [&](std::string_view owner, std::string_view bm, std::string_view of) {
        return owner != of && is_subdomain(of, owner) && cut_or_dname(bm);
    };
    std::string_view covering_owner, covering_next, next, bm;
    for (const proof_record& r : records)
    {
        if (!split(r.rdata, next, bm))
            continue;
        // And a DS's absence is the parent's to say: the child's own apex record (SOA) is no proof of it.
        if (!positive && nodata && r.owner == name && lacks(bm) &&
            (qtype == type::DS ? !bitmap_has(bm, type::SOA) || name.size() <= 1
                               : !bitmap_has(bm, type::NS) || bitmap_has(bm, type::SOA)))
            return true;
        if (nsec_covers(r.owner, next, name) && !silent_below(r.owner, bm, name))
        {
            covering_owner = r.owner;
            covering_next = next;
        }
    }
    if (covering_owner.empty())
        return false;
    // A wildcard's expansion needs only the span over the name.
    if (positive)
        return true;
    // The closest encloser: the longest ancestor of the name the covering span's ends share.
    int ce = 0;
    for (int l = label_count(name) - 1; l >= 0 && ce == 0; --l)
    {
        const std::string_view a = last_labels(name, l);
        if (is_subdomain(covering_owner, a) || is_subdomain(covering_next, a))
            ce = l;
    }
    const std::string wild = std::string("\x01*", 2) + std::string(last_labels(name, ce));
    for (const proof_record& r : records)
    {
        if (!split(r.rdata, next, bm))
            continue;
        // NXDOMAIN: no wildcard there to answer it; NODATA: the wildcard there, without the type (RFC 4035 3.1.3.4).
        if ((nsec_covers(r.owner, next, wild) && !silent_below(r.owner, bm, wild)) ||
            (nodata && r.owner == wild && lacks(bm)))
            return true;
    }
    return false;
}

no_ds_proof prove_no_ds(std::string_view zone, const std::vector<proof_record>& records, validation_budget& budget)
{
    no_ds_proof p;
    // The zone's hash under the parameters last hashed with, so records alike cost one hash between them.
    std::string salt, hash;
    int iterations = -1;
    for (const proof_record& r : records)
        if (r.type == type::NSEC && r.owner == zone)
        {
            size_t i = 0;
            while (i < r.rdata.size() && r.rdata[i])
                i += 1 + static_cast<uint8_t>(r.rdata[i]);
            const std::string_view bm = i + 1 <= r.rdata.size() ? r.rdata.substr(i + 1) : std::string_view();
            p.matched = true;
            p.cut = bitmap_has(bm, type::NS) && !bitmap_has(bm, type::SOA);
        }
        else if (nsec3_fields f; r.type == type::NSEC3 && parse_nsec3(r.rdata, f))
        {
            // A record of more iterations than any is hashed for says the zone is insecure (RFC 9276 3.2).
            if (f.iterations > max_nsec3_iterations)
            {
                p.too_many = true;
                continue;
            }
            p.opt_out = p.opt_out || f.opt_out();
            if (iterations != f.iterations || salt != f.salt)
            {
                iterations = f.iterations;
                salt = f.salt;
                hash = nsec3_hash(zone, f.salt, f.iterations, budget);
                p.spent = p.spent || hash.empty();
            }
            if (!hash.empty() && nsec3_owner_hash(r.owner) == hash)
            {
                p.matched = true;
                p.cut = bitmap_has(f.bitmap, type::NS) && !bitmap_has(f.bitmap, type::SOA);
            }
        }
    return p;
}

}   // namespace socketley::dns
