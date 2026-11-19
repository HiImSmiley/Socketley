#include "dns_sign.h"

#include <openssl/bn.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstdio>

#include "../../shared/dns/canonical.h"
#include "../../shared/dns/wire.h"
#include "../../shared/crypto/jws.h"
#include "../../shared/util/transparent_string.h"

namespace socketley::dns
{

namespace
{

// Whether `name` lies beneath a cut of `z`, where its records are glue and not the zone's own.
bool occluded(const zone& z, std::string_view name)
{
    if (!z.has_cuts)
        return false;
    for (std::string_view p = parent(name); p.size() > z.origin.size(); p = parent(p))
        if (const node* n = z.find(p); n && n->cut)
            return true;
    return false;
}

// The RRSIG of `s` at `owner`, its fields and the signature over them and the set in canonical form (RFC 4034 3.1.8.1).
bool sign_set(std::string_view owner, const rrset& s, std::string_view origin, const zone_key& key, uint32_t inception,
              uint32_t expiration, std::string& out, signature_cache* cache,
              std::unordered_map<std::string, std::string, string_hash, string_equal>& next)
{
    std::string rd;
    bytes::append_be16(rd, s.type);
    rd += static_cast<char>(13);
    rd += static_cast<char>(rrsig_labels(owner));
    bytes::append_be32(rd, s.ttl);
    bytes::append_be32(rd, expiration);
    bytes::append_be32(rd, inception);
    bytes::append_be16(rd, key.tag);
    rd.append(origin);
    std::string data;
    signed_data(rd, owner, s.type, rclass::IN, s.ttl, s.rdata, data);
    if (!cache)
    {
        const std::string sig = jws::es256(key.pkey.get(), data, jws::nonce_kind::derived);
        if (sig.size() != 64)
            return false;
        out = rd + sig;
        return true;
    }
    // The key is part of what is looked up, so a signature is never taken for another key's.
    std::string digest = jws::sha256(key.dnskey + data);
    if (const auto it = cache->sigs.find(digest); it != cache->sigs.end())
    {
        out = rd + it->second;
        next.emplace(std::move(digest), it->second);
        ++cache->kept;
        return true;
    }
    std::string sig = jws::es256(key.pkey.get(), data, jws::nonce_kind::derived);
    if (sig.size() != 64)
        return false;
    out = rd + sig;
    next.emplace(std::move(digest), std::move(sig));
    ++cache->made;
    return true;
}

}   // namespace

std::string_view covering(const zone& z, std::string_view name)
{
    if (z.chain.empty())
        return {};
    auto it = std::upper_bound(z.chain.begin(), z.chain.end(), name,
                               [](std::string_view n, const std::string& c) { return canonical_less(n, c); });
    if (it == z.chain.begin())
        return z.chain.back();
    return *(it - 1);
}

bool load_or_make_key(const std::string& dir, std::string_view origin, zone_key& out, std::string& why)
{
    std::string text = to_text(origin);
    if (!text.empty() && text.back() == '.')
        text.pop_back();
    if (text.empty())
        text = "root";
    EVP_PKEY* k = jws::load_or_make_key(dir + "/" + text + ".pem", "the DNSSEC key", why);
    if (!k)
        return false;
    out.pkey = std::shared_ptr<EVP_PKEY>(k, EVP_PKEY_free);
    BIGNUM *x = nullptr, *y = nullptr;
    EVP_PKEY_get_bn_param(k, "qx", &x);
    EVP_PKEY_get_bn_param(k, "qy", &y);
    std::string point(64, '\0');
    const bool ok = x && y && BN_bn2binpad(x, reinterpret_cast<unsigned char*>(point.data()), 32) == 32 &&
                    BN_bn2binpad(y, reinterpret_cast<unsigned char*>(point.data()) + 32, 32) == 32;
    BN_free(x);
    BN_free(y);
    if (!ok)
    {
        why = "the DNSSEC key of " + to_text(origin) + " is no P-256 key";
        return false;
    }
    out.dnskey.clear();
    bytes::append_be16(out.dnskey, 257);
    out.dnskey += static_cast<char>(3);
    out.dnskey += static_cast<char>(13);
    out.dnskey += point;
    out.tag = key_tag(out.dnskey);
    return true;
}

bool sign_zone(zone& z, const zone_key& key, int64_t now_s, signature_cache* cache)
{
    const int64_t epoch = sign_epoch(now_s);
    const uint32_t inception = static_cast<uint32_t>(epoch * sign_period_s - 3600);
    const uint32_t expiration = static_cast<uint32_t>(epoch * sign_period_s + int64_t(signature_days) * 86400);
    const rrset* soa = z.soa();
    if (!soa || soa->rdata.empty() || soa->rdata[0].size() < 20)
        return false;
    const uint32_t key_ttl = soa->ttl;
    // The serial raised by the week, which every shard counts alike, written into the SOA before it is signed.
    z.serial = static_cast<uint32_t>(z.serial + static_cast<uint32_t>(epoch));
    std::string& soa_rd = z.names[z.origin].sets[static_cast<size_t>(soa - z.names[z.origin].sets.data())].rdata[0];
    const size_t at = soa_rd.size() - 20;
    for (int i = 0; i < 4; ++i)
        soa_rd[at + static_cast<size_t>(i)] = static_cast<char>((z.serial >> (24 - 8 * i)) & 0xff);
    node& apex = z.names[z.origin];
    std::erase_if(apex.sets, [](const rrset& s) { return s.type == type_sec::DNSKEY; });
    apex.sets.push_back({type_sec::DNSKEY, key_ttl, {key.dnskey}});
    z.forget_lookups();
    // The owners of the chain: every name with records of the zone's own, a cut among them and glue not.
    std::vector<std::string> owners;
    for (auto& [name, nd] : z.names)
    {
        std::erase_if(nd.sets, [](const rrset& s) { return s.type == type_sec::NSEC || s.type == type_sec::RRSIG; });
        nd.sigs.clear();
        if (!nd.sets.empty() && !occluded(z, name))
            owners.push_back(name);
    }
    std::sort(owners.begin(), owners.end(), [](const std::string& a, const std::string& b) { return canonical_less(a, b); });
    for (size_t i = 0; i < owners.size(); ++i)
    {
        node& nd = z.names[owners[i]];
        std::vector<uint16_t> types{type_sec::RRSIG, type_sec::NSEC};
        for (const auto& s : nd.sets)
            types.push_back(s.type);
        std::string rd = owners[(i + 1) % owners.size()];
        rd += type_bitmap(std::move(types));
        nd.sets.push_back({type_sec::NSEC, z.negative_ttl, {std::move(rd)}});
    }
    // Every set signed but a cut's NS, which is the child's to sign.
    std::unordered_map<std::string, std::string, string_hash, string_equal> next;
    for (const auto& name : owners)
    {
        node& nd = z.names[name];
        for (const auto& s : nd.sets)
        {
            if (nd.cut && s.type != type::DS && s.type != type_sec::NSEC)
                continue;
            std::string sig;
            if (!sign_set(name, s, z.origin, key, inception, expiration, sig, cache, next))
                return false;
            nd.sigs.push_back({s.type, s.ttl, {std::move(sig)}});
        }
    }
    // What this signing made or kept is what the next one may take; the rest is of sets gone or changed.
    if (cache)
        cache->sigs = std::move(next);
    // The apex's sets grew, so the SOA kept by soa() may have moved.
    z.forget_lookups();
    z.chain = std::move(owners);
    z.dnssec = true;
    z.sig_expires_s = expiration;
    z.sign_epoch = epoch;
    return true;
}

std::string ds_text(std::string_view origin, const zone_key& key)
{
    const std::string digest = jws::sha256(std::string(origin) + key.dnskey);
    std::string hex;
    char b[3];
    for (const unsigned char c : digest)
    {
        std::snprintf(b, sizeof b, "%02X", c);
        hex += b;
    }
    return to_text(origin) + " IN DS " + std::to_string(key.tag) + " 13 2 " + hex;
}

}   // namespace socketley::dns
