#include "zonemd.h"

#include "canonical.h"
#include "wire.h"

#include <openssl/evp.h>

#include <algorithm>

namespace socketley::dns::zonemd
{

std::string digest(std::string_view origin, const std::vector<xfr::record>& recs, uint8_t alg)
{
    if (alg != sha384 && alg != sha512)
        return {};
    // RFC 8976 3.3: the apex ZONEMD and its RRSIG left out.
    std::vector<const xfr::record*> order;
    order.reserve(recs.size());
    for (const auto& r : recs)
    {
        const bool apex = r.owner == origin;
        if (apex && r.type == type)
            continue;
        if (apex && r.type == type::RRSIG && r.rdata.size() >= 2 &&
            rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type)
            continue;
        order.push_back(&r);
    }
    std::sort(order.begin(), order.end(), [](const xfr::record* a, const xfr::record* b) {
        if (a->owner != b->owner)
            return canonical_less(a->owner, b->owner);
        if (a->type != b->type)
            return a->type < b->type;
        return a->rdata < b->rdata;
    });
    order.erase(std::unique(order.begin(), order.end(),
                            [](const xfr::record* a, const xfr::record* b) {
                                return a->owner == b->owner && a->type == b->type && a->rdata == b->rdata;
                            }),
                order.end());
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, alg == sha512 ? EVP_sha512() : EVP_sha384(), nullptr) != 1)
    {
        EVP_MD_CTX_free(ctx);
        return {};
    }
    std::string rr;
    for (const xfr::record* r : order)
    {
        rr.assign(r->owner);
        uint8_t f[10];
        wr16(f, r->type);
        wr16(f + 2, r->rclass);
        wr32(f + 4, r->ttl);
        wr16(f + 8, static_cast<uint16_t>(r->rdata.size()));
        rr.append(reinterpret_cast<const char*>(f), sizeof f);
        rr += r->rdata;
        EVP_DigestUpdate(ctx, rr.data(), rr.size());
    }
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    const bool ok = EVP_DigestFinal_ex(ctx, out, &n) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? std::string(reinterpret_cast<const char*>(out), n) : std::string();
}

}   // namespace socketley::dns::zonemd
