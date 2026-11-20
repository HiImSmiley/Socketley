#include "denial_cache.h"

#include <algorithm>
#include <iterator>

#include "validator.h"
#include "wire.h"

namespace socketley::dns
{

namespace
{

// An NSEC record's next name and type bitmap; false when it does not read.
bool split_nsec(std::string_view rd, std::string_view& next, std::string_view& bitmap)
{
    size_t i = 0;
    while (i < rd.size() && rd[i])
        i += 1 + static_cast<uint8_t>(rd[i]);
    if (i >= rd.size())
        return false;
    next = rd.substr(0, i + 1);
    bitmap = rd.substr(i + 1);
    return true;
}

// The NSEC3 hash an owner's first label spells, raw; empty when it spells none.
std::string hash_of_owner(std::string_view owner)
{
    if (owner.empty() || owner[0] == 0)
        return {};
    std::string raw;
    return base32hex_decode(owner.substr(1, static_cast<uint8_t>(owner[0])), raw) ? raw : std::string();
}

// The last `labels` labels of `name`.
std::string_view last_labels(std::string_view name, int labels)
{
    std::string_view s = name;
    for (int i = label_count(name); i > labels; --i)
        s = parent(s);
    return s;
}

// A name a type bitmap says is a delegation (NS without SOA) or a DNAME, below which this zone's records prove
// nothing.
bool cut_or_dname(std::string_view bitmap)
{
    return (bitmap_has(bitmap, type::NS) && !bitmap_has(bitmap, type::SOA)) || bitmap_has(bitmap, type::DNAME);
}

}   // namespace

void denial_cache::clear()
{
    m_zones.clear();
    m_count = 0;
}

void denial_cache::learn(std::string_view zone, const std::vector<rrset>& sets, uint32_t now_s)
{
    auto it = m_zones.find(zone);
    if (it == m_zones.end())
    {
        if (m_zones.size() >= max_zones)
        {
            std::erase_if(m_zones, [&](const auto& kv) { return kv.second.soa.expires <= now_s; });
            if (m_zones.size() >= max_zones)
                m_zones.clear();
        }
        it = m_zones.emplace(std::string(zone), zone_data{}).first;
    }
    zone_data& z = it->second;
    const size_t before = z.count();
    for (const rrset& s : sets)
    {
        if (s.rdata.empty() || s.sigs.empty())
            continue;
        entry e{s.owner, s.rdata, s.sigs, now_s + s.ttl};
        if (s.type == type::SOA && s.owner == zone && s.rdata.front().size() >= 20)
        {
            const auto* p = reinterpret_cast<const uint8_t*>(s.rdata.front().data()) + s.rdata.front().size() - 4;
            z.soa_minimum = rd32(p);
            z.soa = std::move(e);
        }
        else if (s.type == type::NSEC && s.rdata.size() == 1 && is_subdomain(s.owner, zone))
            z.nsec[s.owner] = std::move(e);
        else if (s.type == type::NSEC3 && s.rdata.size() == 1)
        {
            nsec3_fields f;
            const std::string h = hash_of_owner(s.owner);
            if (h.empty() || !parse_nsec3(s.rdata.front(), f) || f.algorithm != 1 || f.iterations > max_nsec3_iterations)
                continue;
            // One parameter set a zone at a time: a new one is a new chain, and the old is let go.
            if (!z.nsec3.empty() && (z.salt != f.salt || z.iterations != f.iterations))
                z.nsec3.clear();
            z.salt = std::string(f.salt);
            z.iterations = f.iterations;
            z.nsec3[h] = std::move(e);
        }
    }
    if (z.count() > max_per_zone)
    {
        std::erase_if(z.nsec, [&](const auto& kv) { return kv.second.expires <= now_s; });
        std::erase_if(z.nsec3, [&](const auto& kv) { return kv.second.expires <= now_s; });
        std::erase_if(z.wild, [&](const auto& kv) { return kv.second.expires <= now_s; });
        if (z.count() > max_per_zone)
        {
            z.nsec.clear();
            z.nsec3.clear();
            z.wild.clear();
        }
    }
    m_count = m_count - std::min(m_count, before) + z.count();
}

void denial_cache::learn_wildcard(std::string_view zone, const rrset& set, uint32_t now_s)
{
    const auto it = m_zones.find(zone);
    if (it == m_zones.end() || set.rdata.empty() || set.sigs.empty() || set.owner.size() < 2 || set.owner[0] != 1 ||
        set.owner[1] != '*')
        return;
    zone_data& z = it->second;
    if (z.count() >= max_per_zone)
        return;
    const size_t before = z.count();
    z.wild[{set.owner, set.type}] = entry{set.owner, set.rdata, set.sigs, now_s + set.ttl};
    m_count = m_count - std::min(m_count, before) + z.count();
}

denial_cache::zone_data* denial_cache::zone_for(std::string_view qname, std::string& zone)
{
    for (std::string_view n = qname;; n = parent(n))
    {
        if (const auto it = m_zones.find(n); it != m_zones.end() && it->second.count() > 0)
        {
            zone = it->first;
            return &it->second;
        }
        if (n.empty() || n[0] == 0)
            return nullptr;
    }
}

bool denial_cache::synthesize(std::string_view qname, uint16_t qtype, uint32_t now_s, answer& out)
{
    // A DS or DNSKEY set is part of how trust is found, and is always asked.
    if (qtype == type::DS || qtype == type::DNSKEY || qtype == type::RRSIG || qtype == type::NSEC ||
        qtype == type::NSEC3)
        return false;
    std::string zone;
    zone_data* z = zone_for(qname, zone);
    if (!z)
        return false;
    out = answer{};
    if (!z->nsec.empty() && from_nsec(*z, zone, qname, qtype, now_s, out))
        return true;
    out = answer{};
    return !z->nsec3.empty() && from_nsec3(*z, zone, qname, qtype, now_s, out);
}

namespace
{

// `e`'s records of `type` and their RRSIGs, owner `owner` (empty for its own), living `ttl`, put in `into` once.
template <class E, class R>
void put(std::vector<R>& into, const E& e, uint16_t t, uint32_t ttl, std::string_view owner = {})
{
    const std::string o = owner.empty() ? e.owner : std::string(owner);
    for (const R& r : into)
        if (r.owner == o && r.type == t)
            return;
    for (const std::string& rd : e.rdata)
        into.push_back(R{o, t, ttl, rd});
    for (const std::string& sig : e.sigs)
        into.push_back(R{o, type::RRSIG, ttl, sig});
}

}   // namespace

bool denial_cache::from_nsec(zone_data& z, std::string_view, std::string_view qname, uint16_t qtype, uint32_t now_s,
                             answer& out)
{
    const auto left = [&](const entry& e) { return e.expires > now_s ? e.expires - now_s : 0u; };
    const uint32_t soa_left = left(z.soa);
    // A negative answer's records live no longer than the SOA's minimum (RFC 8198 5.4, RFC 2308 5).
    const auto neg_ttl = [&](const entry& e) { return std::min({left(e), soa_left, z.soa_minimum}); };
    // The record whose owner is the name or sorts last before it.
    const auto at_or_before = [&](std::string_view name) -> const entry* {
        auto it = z.nsec.upper_bound(std::string(name));
        if (it == z.nsec.begin())
            return nullptr;
        --it;
        return left(it->second) ? &it->second : nullptr;
    };
    const entry* at = at_or_before(qname);
    std::string_view next, bm;
    if (!at || !split_nsec(at->rdata.front(), next, bm))
        return false;
    if (at->owner == qname)
    {
        if (!soa_left)
            return false;
        // NODATA: the name is there without the type (and without a CNAME that would answer instead).
        if (cut_or_dname(bm) || bitmap_has(bm, qtype) || bitmap_has(bm, type::CNAME))
            return false;
        put(out.ns, z.soa, type::SOA, soa_left);
        put(out.ns, *at, type::NSEC, neg_ttl(*at));
        return true;
    }
    if (!nsec_covers(at->owner, next, qname))
        return false;
    // A span that begins at a delegation or a DNAME above the name says nothing about the names below it.
    if (is_subdomain(qname, at->owner) && cut_or_dname(bm))
        return false;
    // The closest encloser: the longest ancestor of the name the span's ends share.
    std::string_view ce;
    for (int l = label_count(qname) - 1; l >= 0 && ce.empty(); --l)
    {
        const std::string_view a = last_labels(qname, l);
        if (is_subdomain(at->owner, a) || is_subdomain(next, a))
            ce = a;
    }
    const std::string wild = std::string("\x01*", 2) + std::string(ce);
    // The wildcard's records for the name, signed as they were, and the span that shows the name is not there: the
    // signed expansion it was learnt from is what shows the wildcard has the type.
    if (const auto r = z.wild.find({wild, qtype}); r != z.wild.end() && left(r->second))
    {
        const uint32_t ttl = std::min(left(r->second), left(*at));
        put(out.an, r->second, qtype, ttl, qname);
        put(out.ns, *at, type::NSEC, ttl);
        return true;
    }
    if (!soa_left)
        return false;
    if (const auto w = z.nsec.find(wild); w != z.nsec.end() && left(w->second))
    {
        std::string_view wnext, wbm;
        if (!split_nsec(w->second.rdata.front(), wnext, wbm) || bitmap_has(wbm, qtype) ||
            bitmap_has(wbm, type::CNAME) || cut_or_dname(wbm))
            return false;
        put(out.ns, z.soa, type::SOA, soa_left);
        put(out.ns, *at, type::NSEC, neg_ttl(*at));
        put(out.ns, w->second, type::NSEC, neg_ttl(w->second));
        return true;
    }
    // NXDOMAIN: a span over the name and one over the wildcard that would have stood for it.
    const entry* wc = at_or_before(wild);
    std::string_view wcnext, wcbm;
    if (!wc || !split_nsec(wc->rdata.front(), wcnext, wcbm) || !nsec_covers(wc->owner, wcnext, wild))
        return false;
    out.rcode = rcode::NXDOMAIN;
    put(out.ns, z.soa, type::SOA, soa_left);
    put(out.ns, *at, type::NSEC, neg_ttl(*at));
    put(out.ns, *wc, type::NSEC, neg_ttl(*wc));
    return true;
}

bool denial_cache::from_nsec3(zone_data& z, std::string_view zone, std::string_view qname, uint16_t qtype,
                              uint32_t now_s, answer& out)
{
    const auto left = [&](const entry& e) { return e.expires > now_s ? e.expires - now_s : 0u; };
    const uint32_t soa_left = left(z.soa);
    const auto neg_ttl = [&](const entry& e) { return std::min({left(e), soa_left, z.soa_minimum}); };
    const auto hash = [&](std::string_view n) { return nsec3_hash(n, z.salt, z.iterations); };
    const auto fields = [](const entry& e, nsec3_fields& f) { return parse_nsec3(e.rdata.front(), f); };
    const auto match = [&](std::string_view n) -> const entry* {
        const auto it = z.nsec3.find(hash(n));
        return it != z.nsec3.end() && left(it->second) ? &it->second : nullptr;
    };
    // The record whose span covers the hash of `n`, the last one wrapping round to the first.
    const auto cover = [&](std::string_view n) -> const entry* {
        const std::string h = hash(n);
        auto it = z.nsec3.upper_bound(h);
        it = it == z.nsec3.begin() ? std::prev(z.nsec3.end()) : std::prev(it);
        nsec3_fields f;
        if (!left(it->second) || !fields(it->second, f) || !nsec3_covers(it->first, f.next, h))
            return nullptr;
        return &it->second;
    };
    nsec3_fields f;
    if (const entry* m = match(qname))
    {
        if (!soa_left || !fields(*m, f) || cut_or_dname(f.bitmap) || bitmap_has(f.bitmap, qtype) ||
            bitmap_has(f.bitmap, type::CNAME))
            return false;
        put(out.ns, z.soa, type::SOA, soa_left);
        put(out.ns, *m, type::NSEC3, neg_ttl(*m));
        return true;
    }
    // The closest encloser proof (RFC 5155 7.2.1): an ancestor that is there, and a span over the next closer name.
    const int apex = label_count(zone);
    for (int l = label_count(qname) - 1; l >= apex; --l)
    {
        const std::string_view ce = last_labels(qname, l);
        const std::string wild = std::string("\x01*", 2) + std::string(ce);
        // A wildcard of this encloser whose signed expansion was seen stands for the name when the next closer name
        // is covered: then no name between is there (RFC 5155 7.2.6).
        if (const auto r = z.wild.find({wild, qtype}); r != z.wild.end() && left(r->second))
        {
            nsec3_fields ncf;
            const entry* nc = cover(last_labels(qname, l + 1));
            if (!nc || !fields(*nc, ncf) || ncf.opt_out())
                return false;
            const uint32_t ttl = std::min(left(r->second), left(*nc));
            put(out.an, r->second, qtype, ttl, qname);
            put(out.ns, *nc, type::NSEC3, ttl);
            return true;
        }
        const entry* cm = match(ce);
        if (!cm)
            continue;
        if (!soa_left)
            return false;
        if (!fields(*cm, f) || cut_or_dname(f.bitmap))
            return false;
        const entry* nc = cover(last_labels(qname, l + 1));
        nsec3_fields ncf;
        // An opt-out span may hide an unsigned delegation, which this zone's records do not answer for.
        if (!nc || !fields(*nc, ncf) || ncf.opt_out())
            return false;
        if (const entry* wm = match(wild))
        {
            nsec3_fields wf;
            if (!fields(*wm, wf) || bitmap_has(wf.bitmap, qtype) || bitmap_has(wf.bitmap, type::CNAME) ||
                cut_or_dname(wf.bitmap))
                return false;
            put(out.ns, z.soa, type::SOA, soa_left);
            put(out.ns, *cm, type::NSEC3, neg_ttl(*cm));
            put(out.ns, *nc, type::NSEC3, neg_ttl(*nc));
            put(out.ns, *wm, type::NSEC3, neg_ttl(*wm));
            return true;
        }
        const entry* wc = cover(wild);
        if (!wc)
            return false;
        out.rcode = rcode::NXDOMAIN;
        put(out.ns, z.soa, type::SOA, soa_left);
        put(out.ns, *cm, type::NSEC3, neg_ttl(*cm));
        put(out.ns, *nc, type::NSEC3, neg_ttl(*nc));
        put(out.ns, *wc, type::NSEC3, neg_ttl(*wc));
        return true;
    }
    return false;
}

}   // namespace socketley::dns
