// The chain of trust: each answer's sets checked with the keys of the zones that sign them, each zone's keys checked
// against the DS records its parent signed, down from the root's anchors; a negative answer checked by the NSEC or
// NSEC3 records that prove it.
#include "resolver.h"
#include "resolver_parts.h"
#include "canonical.h"
#include "message.h"
#include "validator.h"
#include "wire.h"

#include <algorithm>
#include <ctime>

namespace socketley::dns
{

namespace
{

constexpr int64_t trust_max_ms = 3600 * 1000;
constexpr int64_t trust_retry_ms = 60 * 1000;

uint16_t covered_of(const std::string& rrsig)
{
    return rrsig.size() >= 2 ? rd16(reinterpret_cast<const uint8_t*>(rrsig.data())) : 0;
}

std::string signer_of(const std::string& rrsig)
{
    rrsig_fields f;
    return parse_rrsig(rrsig, f) ? f.signer : std::string();
}

// The signer of the first of `sigs` that holds `name`: the name or an ancestor of it, a proper ancestor when `proper`
// (a DS, which its parent signs). Empty when none does, since a signer is the answerer's to write and one that names
// another zone, an unsigned one say, would have that zone's trust asked in place of the one the name lies in.
std::string signer_holding(const std::vector<std::string>& sigs, const std::string& name, bool proper)
{
    for (const std::string& sig : sigs)
    {
        std::string signer = signer_of(sig);
        for (char& c : signer)
            c = static_cast<char>(lower(static_cast<uint8_t>(c)));
        if (!signer.empty() && is_subdomain(name, signer) && !(proper && signer == name))
            return signer;
    }
    return {};
}

std::string hex_to_bytes(std::string_view hex)
{
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
    {
        const auto v = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
        out += static_cast<char>(v(hex[i]) << 4 | v(hex[i + 1]));
    }
    return out;
}

// The NSEC3 hash an owner's first label spells, raw; empty when it spells none.
std::string owner_hash(std::string_view owner)
{
    if (owner.empty() || owner[0] == 0)
        return {};
    std::string raw;
    return base32hex_decode(owner.substr(1, static_cast<uint8_t>(owner[0])), raw) ? raw : std::string();
}

// The last `labels` labels of `name`.
std::string_view tail(std::string_view name, int labels)
{
    std::string_view s = name;
    for (int i = label_count(name); i > labels; --i)
        s = parent(s);
    return s;
}

}   // namespace

std::vector<std::string> root_anchors()
{
    const auto ds = [](uint16_t tag, const char* hex) {
        std::string d;
        bytes::append_be16(d, tag);
        d += '\x08';   // RSA/SHA-256
        d += '\x02';   // SHA-256
        d += hex_to_bytes(hex);
        return d;
    };
    return {ds(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
            ds(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")};
}

uint32_t resolver::wall_now() const
{
    return m_o.fixed_time ? m_o.fixed_time : static_cast<uint32_t>(::time(nullptr));
}

void resolver::settle(job& j, uint8_t rc, std::vector<rr> answer, std::vector<rr> authority, int64_t now_ms)
{
    if (j.unvalidated)
    {
        finish(j, rc, answer, authority, ede::none, {}, true, now_ms, security::indeterminate);
        return;
    }
    j.settling = true;
    j.final_rc = rc;
    j.final_answer = std::move(answer);
    j.final_auth = std::move(authority);
    evaluate(j, now_ms);
}

void resolver::wake(int64_t now_ms)
{
    while (!m_woken.empty() || !m_slot_woken.empty())
    {
        while (!m_woken.empty())
        {
            const uint64_t id = m_woken.back();
            m_woken.pop_back();
            if (job* j = find(id); j && j->settling && j->awaiting == 0)
                evaluate(*j, now_ms);
        }
        // Questions a zone's slot was freed for, sent now that the call that freed it has unwound.
        std::vector<uint64_t> slot;
        slot.swap(m_slot_woken);
        for (const uint64_t id : slot)
            if (job* j = find(id); j && !j->ticket && !j->settling)
                next(*j, now_ms);
    }
}

void resolver::set_trust(std::vector<std::string> anchors, std::map<std::string, std::vector<std::string>> zone_anchors,
                         std::vector<std::pair<std::string, int64_t>> nta)
{
    m_o.anchors = std::move(anchors);
    m_o.zone_anchors = std::move(zone_anchors);
    m_o.nta = std::move(nta);
    // A zone being found keeps its slot, so the jobs waiting on it are woken; the rest are found again when asked.
    std::erase_if(m_trust, [](const auto& p) { return !p.second->fetching; });
}

const resolver::trust* resolver::want_trust(const std::string& zone, uint64_t id, int64_t now_ms)
{
    // Under a negative trust anchor: insecure, nothing fetched (RFC 7646).
    if (!m_o.nta.empty())
    {
        const int64_t wall = static_cast<int64_t>(wall_now());
        for (const auto& [z, until] : m_o.nta)
            if ((until == 0 || wall < until) && (zone == z || is_subdomain(zone, z)))
            {
                static const trust untrusted = [] {
                    trust t;
                    t.state = security::insecure;
                    return t;
                }();
                return &untrusted;
            }
    }
    auto& slot = m_trust[zone];
    if (!slot)
        slot = std::make_unique<trust>();
    trust* t = slot.get();
    if (!t->fetching && t->state != security::indeterminate && now_ms < t->expires_ms)
    {
        // A name that is no cut is trusted as the zone it lies in.
        if (!t->signer.empty() && t->signer != zone)
            return want_trust(t->signer, id, now_ms);
        return t;
    }
    t->waiting.push_back(id);
    if (job* j = find(id))
        ++j->awaiting;
    if (!t->fetching)
    {
        t->fetching = true;
        t->state = security::indeterminate;
        ++m_c.trust_fetches;
        // The root, and a zone of --trust-anchor, start at their keys: their anchors stand where a parent's DS would.
        const bool root = zone.size() == 1 || m_o.zone_anchors.contains(zone);
        waiter w;
        w.trust_zone = zone;
        w.trust_stage = root ? 2 : 1;
        spawn(zone, root ? type::DNSKEY : type::DS, nullptr, std::move(w), now_ms);
    }
    return nullptr;
}

void resolver::trust_step(const std::string& zone, uint8_t stage, uint8_t rc, const std::vector<rr>& answer,
                          const std::vector<rr>& authority, security sec, uint16_t code, int64_t now_ms)
{
    auto& slot = m_trust[zone];
    if (!slot)
        slot = std::make_unique<trust>();
    trust& t = *slot;
    uint32_t ttl = 3600;
    if (stage == 1)
    {
        if (rc == rcode::SERVFAIL || sec == security::bogus)
        {
            t.state = security::bogus;
            t.ede = code != ede::none ? code : ede::dnskey_missing;
        }
        else if (sec != security::secure)
            t.state = security::insecure;
        else
        {
            std::vector<std::string> ds;
            for (const rr& r : answer)
                if (r.type == type::DS && r.owner == zone)
                {
                    ds.push_back(r.rdata);
                    ttl = std::min(ttl, r.ttl);
                }
            if (!ds.empty())
            {
                // The parent vouches for keys: the zone's own set comes next, judged by these.
                t.ds = std::move(ds);
                waiter w;
                w.trust_zone = zone;
                w.trust_stage = 2;
                spawn(zone, type::DNSKEY, nullptr, std::move(w), now_ms);
                return;
            }
            // No DS, proven: a cut without one is an unsigned delegation; a name that is no cut is part of the zone
            // above it, and is trusted as that zone is.
            bool matched = false, cut = false, opt_out = false;
            std::string signer;
            for (const rr& r : authority)
            {
                if (r.type == type::RRSIG && signer.empty())
                    signer = signer_holding({r.rdata}, zone, true);
                if (r.type == type::NSEC && r.owner == zone)
                {
                    const size_t end = r.rdata.size();
                    size_t i = 0;
                    while (i < end && r.rdata[i])
                        i += 1 + static_cast<uint8_t>(r.rdata[i]);
                    const std::string_view bm = i + 1 <= end ? std::string_view(r.rdata).substr(i + 1) : std::string_view();
                    matched = true;
                    cut = bitmap_has(bm, type::NS) && !bitmap_has(bm, type::SOA);
                }
                else if (r.type == type::NSEC3)
                {
                    nsec3_fields f;
                    if (!parse_nsec3(r.rdata, f))
                        continue;
                    opt_out = opt_out || f.opt_out();
                    if (owner_hash(r.owner) == nsec3_hash(zone, f.salt, f.iterations))
                    {
                        matched = true;
                        cut = bitmap_has(f.bitmap, type::NS) && !bitmap_has(f.bitmap, type::SOA);
                    }
                }
            }
            if (rc == rcode::NXDOMAIN)
                cut = false;
            if ((matched && cut) || (!matched && opt_out))
                t.state = security::insecure;
            else if (!signer.empty() && signer != zone)
            {
                t.state = security::secure;
                t.signer = signer;
                t.keys.clear();
            }
            else
                t.state = security::insecure;
        }
    }
    else
    {
        std::vector<std::string> keys, sigs;
        for (const rr& r : answer)
        {
            if (r.type == type::DNSKEY && r.owner == zone)
            {
                keys.push_back(r.rdata);
                ttl = std::min(ttl, r.ttl);
            }
            else if (r.type == type::RRSIG && r.owner == zone && covered_of(r.rdata) == type::DNSKEY)
                sigs.push_back(r.rdata);
        }
        const auto anchored = m_o.zone_anchors.find(zone);
        const std::vector<std::string>& ds = zone.size() == 1                 ? m_o.anchors
                                             : anchored != m_o.zone_anchors.end() ? anchored->second
                                                                              : t.ds;
        validation_budget b;
        const verdict v = keys.empty() ? verdict{security::bogus, ede::dnskey_missing}
                                       : validate_dnskeys(zone, keys, sigs, ds, wall_now(), b);
        if (zone.size() == 1 && v.state == security::secure)
            m_io.root_keys(keys, sigs, ttl);
        t.state = v.state;
        t.ede = v.ede;
        t.keys = std::move(keys);
        t.signer = zone;
    }
    t.expires_ms = now_ms + (t.state == security::bogus ? trust_retry_ms
                                                        : std::min<int64_t>(trust_max_ms, int64_t(std::max<uint32_t>(ttl, 30)) * 1000));
    trust_done(zone, now_ms);
}

void resolver::trust_done(const std::string& zone, int64_t)
{
    trust& t = *m_trust[zone];
    t.fetching = false;
    std::vector<uint64_t> ws = std::move(t.waiting);
    t.waiting.clear();
    for (const uint64_t id : ws)
        if (job* j = find(id); j && j->awaiting > 0 && --j->awaiting == 0)
            m_woken.push_back(id);
}

void resolver::evaluate(job& j, int64_t now_ms)
{
    struct set
    {
        std::string owner;
        uint16_t type{0};
        std::vector<std::string> rdata, sigs;
        std::string zone;
    };
    std::vector<set> sets;
    const auto set_of = [&](const std::string& owner, uint16_t t) -> set& {
        for (set& s : sets)
            if (s.owner == owner && s.type == t)
                return s;
        sets.push_back(set{owner, t, {}, {}, {}});
        return sets.back();
    };
    for (const rr& r : j.final_answer)
        if (r.type != type::RRSIG)
        {
            set& s = set_of(r.owner, r.type);
            s.rdata.push_back(r.rdata);
            if (s.zone.empty())
                s.zone = r.zone;
        }
    for (const rr& r : j.final_answer)
        if (r.type == type::RRSIG)
            for (set& s : sets)
                if (s.owner == r.owner && s.type == covered_of(r.rdata))
                    s.sigs.push_back(r.rdata);
    // The zone that must vouch for each set: its signer, or for an unsigned one -- or one whose every signer names a
    // zone that does not hold it -- the zone that gave it, or for one a forwarder gave, the name itself (whose trust is
    // found from its DS, or the proof it has none) and for a DS its parent.
    const auto zone_of = [](const set& s) {
        if (std::string signer = signer_holding(s.sigs, s.owner, s.type == type::DS); !signer.empty())
            return signer;
        if (!s.zone.empty())
            return s.zone;
        return s.type == type::DS && s.owner.size() > 1 ? std::string(parent(s.owner)) : s.owner;
    };
    const bool positive = std::any_of(sets.begin(), sets.end(), [&](const set& s) {
        return s.owner == j.target && (s.type == j.qtype || j.qtype == type::CNAME);
    });
    std::string negative_zone;
    if (!positive)
    {
        // A DS's absence is its parent's to prove, never the child's own.
        for (const rr& r : j.final_auth)
            if (r.type == type::SOA && !(j.qtype == type::DS && r.owner == j.target))
                negative_zone = r.owner;
        if (negative_zone.empty())
            for (const rr& r : j.final_auth)
                if (r.type == type::RRSIG)
                    if (negative_zone = signer_holding({r.rdata}, j.target, j.qtype == type::DS); !negative_zone.empty())
                        break;
        if (negative_zone.empty())
            negative_zone = j.zone.empty() || j.recursive ? j.target : j.zone;
    }

    // Every zone's trust first; the job waits for those not yet known.
    bool waiting = false;
    for (const set& s : sets)
        if (const std::string z = zone_of(s); !z.empty() && !want_trust(z, j.id, now_ms))
            waiting = true;
    if (!positive && !want_trust(negative_zone, j.id, now_ms))
        waiting = true;
    if (waiting)
        return;

    security overall = security::secure;
    uint16_t why = ede::none;
    const auto worse = [&](security s, uint16_t e) {
        if (s == security::bogus && overall != security::bogus)
        {
            overall = security::bogus;
            why = e;
        }
        else if (s != security::secure && overall == security::secure)
        {
            overall = security::insecure;
            if (why == ede::none && e != ede::none && e != 0xFFFF)
                why = e;
        }
    };
    const uint32_t now_s = wall_now();
    bool wildcard = false;
    // The set a wildcard was expanded into, and the labels the wildcard had, which its proof starts from.
    const set* expanded = nullptr;
    uint8_t expanded_labels = 0;
    for (const set& s : sets)
    {
        const trust* t = want_trust(zone_of(s), 0, now_ms);
        if (!t)
        {
            worse(security::bogus, ede::dnskey_missing);
            continue;
        }
        if (t->state != security::secure)
        {
            worse(t->state, t->ede);
            continue;
        }
        if (s.sigs.empty())
        {
            worse(security::bogus, ede::rrsigs_missing);
            continue;
        }
        const verdict v = validate_rrset(rrset_view{s.owner, s.type, rclass::IN, &s.rdata}, s.sigs, t->keys, t->signer,
                                         now_s, j.b->checks);
        worse(v.state, v.ede);
        if (v.wildcard && s.owner == j.target)
        {
            wildcard = true;
            if (v.state == security::secure)
            {
                expanded = &s;
                expanded_labels = v.wildcard_labels;
            }
        }
    }

    // The proof of a negative answer, or of a wildcard's expansion: no closer name exists.
    if ((!positive || wildcard) && overall == security::secure)
    {
        const trust* t = want_trust(positive ? zone_of(sets.back()) : negative_zone, 0, now_ms);
        if (!t || t->state != security::secure)
            worse(t ? t->state : security::bogus, t ? t->ede : ede::dnskey_missing);
        else
        {
            // Each NSEC and NSEC3 set of the proof signed by the zone, and its SOA.
            struct proof_set
            {
                std::string owner;
                uint16_t type;
                std::vector<std::string> rdata, sigs;
            };
            std::vector<proof_set> ps;
            for (const rr& r : j.final_auth)
                if (r.type == type::NSEC || r.type == type::NSEC3 || r.type == type::SOA)
                {
                    auto it = std::find_if(ps.begin(), ps.end(), [&](const proof_set& p) { return p.owner == r.owner && p.type == r.type; });
                    if (it == ps.end())
                    {
                        ps.push_back(proof_set{r.owner, r.type, {}, {}});
                        it = ps.end() - 1;
                    }
                    it->rdata.push_back(r.rdata);
                }
            for (const rr& r : j.final_auth)
                if (r.type == type::RRSIG)
                    for (proof_set& p : ps)
                        if (p.owner == r.owner && p.type == covered_of(r.rdata))
                            p.sigs.push_back(r.rdata);
            bool sound = true;
            for (const proof_set& p : ps)
            {
                const verdict v = validate_rrset(rrset_view{p.owner, p.type, rclass::IN, &p.rdata}, p.sigs, t->keys,
                                                 t->signer, now_s, j.b->checks);
                if (v.state != security::secure)
                {
                    worse(v.state, v.ede);
                    sound = false;
                }
            }
            if (sound)
            {
                const std::string_view name = j.target;
                // NSEC: the name's own record without the type (NODATA), or a span over it and over the wildcard
                // at its closest encloser (NXDOMAIN).
                bool proven = false, nsec3_seen = false, too_many = false, opt_out = false;
                std::string_view covering_owner, covering_next;
                for (const proof_set& p : ps)
                {
                    if (p.type != type::NSEC)
                        continue;
                    for (const std::string& rd : p.rdata)
                    {
                        size_t i = 0;
                        while (i < rd.size() && rd[i])
                            i += 1 + static_cast<uint8_t>(rd[i]);
                        if (i >= rd.size())
                            continue;
                        const std::string_view next(rd.data(), i + 1);
                        const std::string_view bm = std::string_view(rd).substr(i + 1);
                        if (!positive && j.final_rc == rcode::NOERROR && p.owner == name)
                            proven = proven || (!bitmap_has(bm, j.qtype) && !bitmap_has(bm, type::CNAME));
                        else if (nsec_covers(p.owner, next, name))
                        {
                            covering_owner = p.owner;
                            covering_next = next;
                        }
                    }
                }
                if (!proven && !covering_owner.empty())
                {
                    // The closest encloser: the longest ancestor of the name the covering span's ends share.
                    int ce = 0;
                    for (int l = label_count(name) - 1; l >= 0 && ce == 0; --l)
                    {
                        const std::string_view a = tail(name, l);
                        if (is_subdomain(covering_owner, a) || is_subdomain(covering_next, a))
                            ce = l;
                    }
                    const std::string wild = std::string("\x01*", 2) + std::string(tail(name, ce));
                    bool wild_covered = false;
                    for (const proof_set& p : ps)
                        if (p.type == type::NSEC)
                            for (const std::string& rd : p.rdata)
                            {
                                size_t i = 0;
                                while (i < rd.size() && rd[i])
                                    i += 1 + static_cast<uint8_t>(rd[i]);
                                if (i < rd.size() && nsec_covers(p.owner, std::string_view(rd.data(), i + 1), wild))
                                    wild_covered = true;
                            }
                    // A wildcard's expansion needs only the span over the name; NXDOMAIN needs the wildcard's too.
                    proven = positive ? true : wild_covered;
                }
                // NSEC3: the name's hash itself (NODATA), or the closest encloser's, a span over the next closer
                // name's and over the wildcard's (NXDOMAIN).
                if (!proven)
                {
                    std::vector<std::pair<std::string, nsec3_fields>> n3;
                    for (const proof_set& p : ps)
                        if (p.type == type::NSEC3)
                            for (const std::string& rd : p.rdata)
                            {
                                nsec3_fields f;
                                if (!parse_nsec3(rd, f))
                                    continue;
                                nsec3_seen = true;
                                too_many = too_many || f.iterations > max_nsec3_iterations;
                                n3.emplace_back(owner_hash(p.owner), f);
                            }
                    if (nsec3_seen && !too_many)
                    {
                        const auto& f0 = n3.front().second;
                        const auto matches = [&](std::string_view n) -> const nsec3_fields* {
                            const std::string h = nsec3_hash(n, f0.salt, f0.iterations);
                            for (const auto& [oh, f] : n3)
                                if (oh == h)
                                    return &f;
                            return nullptr;
                        };
                        const auto covers = [&](std::string_view n) -> const nsec3_fields* {
                            const std::string h = nsec3_hash(n, f0.salt, f0.iterations);
                            for (const auto& [oh, f] : n3)
                                if (nsec3_covers(oh, f.next, h))
                                    return &f;
                            return nullptr;
                        };
                        if (!positive && j.final_rc == rcode::NOERROR)
                        {
                            if (const nsec3_fields* f = matches(name))
                                proven = !bitmap_has(f->bitmap, j.qtype) && !bitmap_has(f->bitmap, type::CNAME);
                        }
                        // A wildcard's expansion: the closest encloser is what the RRSIG's labels say, and only the
                        // next closer name below it need be covered (RFC 5155 7.2.6, 8.8); no record of the
                        // encloser comes with it.
                        if (!proven && positive && expanded && expanded_labels < label_count(name))
                            proven = covers(tail(name, expanded_labels + 1)) != nullptr;
                        if (!proven && !positive)
                        {
                            for (int l = label_count(name) - 1; l >= 0 && !proven; --l)
                            {
                                const std::string_view encloser = tail(name, l);
                                if (!matches(encloser))
                                    continue;
                                const nsec3_fields* nc = covers(tail(name, l + 1));
                                if (!nc)
                                    break;
                                opt_out = nc->opt_out();
                                const std::string wild = std::string("\x01*", 2) + std::string(encloser);
                                proven = covers(wild) != nullptr || (j.final_rc == rcode::NOERROR && opt_out);
                            }
                        }
                    }
                }
                if (too_many)
                    worse(security::insecure, ede::unsupported_nsec3_iterations);
                else if (opt_out && proven && !positive)
                    worse(security::insecure, ede::none);
                else if (!proven)
                    worse(security::bogus, ede::nsec_missing);
                // A secure proof kept to answer the questions it answers too (RFC 8198).
                if (proven && overall == security::secure && !j.via)
                {
                    const uint32_t now_c = static_cast<uint32_t>(now_ms / 1000);
                    std::vector<denial_cache::rrset> kept;
                    for (const proof_set& p : ps)
                    {
                        uint32_t ttl = m_o.max_negative_ttl;
                        for (const rr& r : j.final_auth)
                            if (r.owner == p.owner && r.type == p.type)
                                ttl = std::min(ttl, r.ttl);
                        kept.push_back(denial_cache::rrset{p.owner, p.type, ttl, p.rdata, p.sigs});
                    }
                    m_denial.learn(t->signer, kept, now_c);
                    if (expanded && expanded_labels < label_count(expanded->owner))
                    {
                        uint32_t ttl = m_o.max_ttl;
                        for (const rr& r : j.final_answer)
                            if (r.owner == expanded->owner && r.type == expanded->type)
                                ttl = std::min(ttl, r.ttl);
                        const std::string owner =
                            std::string("\x01*", 2) + std::string(tail(expanded->owner, expanded_labels));
                        m_denial.learn_wildcard(t->signer, denial_cache::rrset{owner, expanded->type, ttl,
                                                                               expanded->rdata, expanded->sigs},
                                                now_c);
                    }
                }
            }
        }
    }
    j.settling = false;
    if (overall == security::bogus)
    {
        finish(j, rcode::SERVFAIL, {}, {}, why == ede::none ? ede::bogus : why, "the answer does not validate", false,
               now_ms, security::bogus);
        return;
    }
    const std::vector<rr> answer = std::move(j.final_answer), authority = std::move(j.final_auth);
    finish(j, j.final_rc, answer, authority, overall == security::insecure && why != ede::none ? why : ede::none, {},
           true, now_ms, overall);
}

}   // namespace socketley::dns
