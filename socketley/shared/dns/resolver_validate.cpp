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
// How many zones' trust is remembered at once.
constexpr size_t max_trust = 16384;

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

bool resolver::retry_elsewhere(job& j, int64_t now_ms)
{
    // What a referral gave, bogus: the DS question asked of the parent itself.
    if (j.from_referral && !j.via)
    {
        j.from_referral = false;
        ++m_c.bogus_retried;
        j.settling = false;
        j.final_answer.clear();
        j.final_auth.clear();
        start(j, now_ms);
        return true;
    }
    if (j.via || j.bogus_retries >= 2 || j.srv >= j.servers.size() || j.addr >= j.servers[j.srv].tries.size())
        return false;
    j.servers[j.srv].tries[j.addr] = 2;
    bool other = false;
    for (const auto& n : j.servers)
    {
        for (const int t : n.tries)
            other = other || t < 2;
        other = other || (!n.looked && !n.looking && n.addrs.empty() && !n.name.empty());
    }
    if (!other)
        return false;
    ++j.bogus_retries;
    ++m_c.bogus_retried;
    j.settling = false;
    j.final_answer.clear();
    j.final_auth.clear();
    next(j, now_ms);
    return true;
}

void resolver::settle(job& j, uint8_t rc, std::vector<rr> answer, std::vector<rr> authority, int64_t now_ms)
{
    // A zone's DNSKEY set is judged by its trust step, not here; but one that does not match the DS it is fetched for
    // is asked of another of the zone's servers first, as a bogus answer is (a server with stale keys).
    if (j.unvalidated && j.qtype == type::DNSKEY && m_o.validate && rc == rcode::NOERROR)
    {
        std::vector<std::string> ds;
        if (j.qname.size() == 1)
            ds = m_o.anchors;
        else if (const auto za = m_o.zone_anchors.find(j.qname); za != m_o.zone_anchors.end())
            ds = za->second;
        else if (const auto t = m_trust.find(j.qname); t != m_trust.end() && t->second)
            ds = t->second->ds;
        if (!ds.empty())
        {
            std::vector<std::string> keys, sigs;
            for (const rr& r : answer)
            {
                if (r.type == type::DNSKEY && r.owner == j.qname)
                    keys.push_back(r.rdata);
                else if (r.type == type::RRSIG && r.owner == j.qname && covered_of(r.rdata) == type::DNSKEY)
                    sigs.push_back(r.rdata);
            }
            validation_budget b;
            const verdict v = keys.empty() ? verdict{security::bogus, ede::dnskey_missing}
                                           : validate_dnskeys(j.qname, keys, sigs, ds, wall_now(), b);
            if (v.state == security::bogus && retry_elsewhere(j, now_ms))
                return;
        }
    }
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
    // One entry a zone, and behind a forwarder one a name: full, the table lets go what has expired, then all that
    // nobody waits for, which are found again when asked -- it does not grow with the names clients think of.
    if (m_trust.size() >= max_trust && !m_trust.contains(zone))
    {
        std::erase_if(m_trust, [&](const auto& p) { return !p.second->fetching && now_ms >= p.second->expires_ms; });
        if (m_trust.size() >= max_trust)
            std::erase_if(m_trust, [](const auto& p) { return !p.second->fetching; });
    }
    auto& slot = m_trust[zone];
    if (!slot)
        slot = std::make_unique<trust>();
    trust* t = slot.get();
    if (!t->fetching && t->state != security::indeterminate && now_ms < t->expires_ms)
    {
        // A name that is no cut is trusted as the zone it lies in; its name copied, as that zone's own entry may
        // take this one's place in a full table.
        if (!t->signer.empty() && t->signer != zone)
        {
            const std::string signer = t->signer;
            return want_trust(signer, id, now_ms);
        }
        return t;
    }
    // Insecure without a question asked (RFC 4035 4.3): the root when no anchor of it is of an algorithm and digest
    // this validator knows, and a zone below one already known insecure -- its DS would be proven by an unsigned
    // parent, which proves nothing. A zone of --trust-anchor is its own island and is always fetched.
    if (!t->fetching && !m_o.zone_anchors.contains(zone))
    {
        int64_t until = 0;
        const bool root_unanchored = std::none_of(m_o.anchors.begin(), m_o.anchors.end(), [](const std::string& d) {
            return d.size() >= 4 && algorithm_supported(static_cast<uint8_t>(d[2])) &&
                   digest_supported(static_cast<uint8_t>(d[3]));
        });
        if (zone.size() == 1)
        {
            if (root_unanchored)
                until = now_ms + 3600000;
        }
        else
            for (std::string_view up = parent(zone);; up = parent(up))
            {
                // An island of trust above: its keys decide, found as any zone's are.
                if (m_o.zone_anchors.contains(std::string(up)))
                    break;
                const auto a = m_trust.find(std::string(up));
                if (a != m_trust.end() && a->second && !a->second->fetching &&
                    a->second->state != security::indeterminate && now_ms < a->second->expires_ms &&
                    (a->second->signer.empty() || a->second->signer == up))
                {
                    if (a->second->state == security::insecure)
                        until = a->second->expires_ms;
                    break;
                }
                // At the root with nothing known of it: insecure when no anchor of it can be checked.
                if (up.size() <= 1)
                {
                    if (root_unanchored)
                        until = now_ms + 3600000;
                    break;
                }
            }
        if (until)
        {
            t->state = security::insecure;
            t->ede = zone.size() == 1 ? ede::unsupported_dnskey_algorithm : ede::none;
            t->signer = zone;
            t->expires_ms = until;
            return t;
        }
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
            std::string signer;
            std::vector<proof_record> proof;
            for (const rr& r : authority)
            {
                if (r.type == type::RRSIG && signer.empty())
                    signer = signer_holding({r.rdata}, zone, true);
                if (r.type == type::NSEC || r.type == type::NSEC3)
                    proof.push_back(proof_record{r.type, r.owner, r.rdata});
            }
            validation_budget hashes;
            no_ds_proof p = prove_no_ds(zone, proof, hashes);
            if (rc == rcode::NXDOMAIN)
                p.cut = false;
            if (!p.matched && p.spent)
            {
                // Never a longer computation: the zone's trust is not known, and nothing under it answered.
                t.state = security::bogus;
                t.ede = ede::other;
            }
            else if ((p.matched && p.cut) || (!p.matched && (p.opt_out || p.too_many)))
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

void resolver::trust_done(const std::string& zone, int64_t now_ms)
{
    trust& t = *m_trust[zone];
    t.fetching = false;
    std::vector<uint64_t> ws = std::move(t.waiting);
    t.waiting.clear();
    for (const uint64_t id : ws)
        if (job* j = find(id); j && j->awaiting > 0 && --j->awaiting == 0)
            m_woken.push_back(id);
    release_keys(zone, now_ms);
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
    std::string_view why_text = "the answer does not validate";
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
                // NSEC first, then NSEC3 (RFC 4035 5.4, RFC 5155 8.4-8.8).
                bool proven = false, too_many = false, opt_out = false, spent = false;
                const bool nodata = j.final_rc == rcode::NOERROR;
                {
                    std::vector<proof_record> nsec;
                    for (const proof_set& p : ps)
                        if (p.type == type::NSEC)
                            for (const std::string& rd : p.rdata)
                                nsec.push_back(proof_record{type::NSEC, p.owner, rd});
                    proven = nsec_deny(name, j.qtype, positive, nodata, nsec);
                }
                // NSEC3: the name's hash itself (NODATA), or the closest encloser's, a span over the next closer
                // name's and over the wildcard's (NXDOMAIN).
                if (!proven)
                {
                    std::vector<nsec3_record> n3;
                    for (const proof_set& p : ps)
                        if (p.type == type::NSEC3)
                            for (const std::string& rd : p.rdata)
                                n3.push_back(nsec3_record{nsec3_owner_hash(p.owner), rd});
                    const nsec3_denial d = nsec3_deny(name, j.qtype, positive, nodata,
                                                      expanded ? int{expanded_labels} : -1, n3, j.b->checks);
                    proven = d.proven;
                    opt_out = d.opt_out;
                    too_many = d.too_many;
                    spent = d.spent;
                }
                if (spent)
                {
                    if (overall != security::bogus)
                        why_text = "the answer's NSEC3 proof takes more hashing than a question may";
                    worse(security::bogus, ede::other);
                }
                else if (too_many)
                    worse(security::insecure, ede::unsupported_nsec3_iterations);
                else if (opt_out && proven)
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
                            std::string("\x01*", 2) + std::string(last_labels(expanded->owner, expanded_labels));
                        m_denial.learn_wildcard(t->signer, denial_cache::rrset{owner, expanded->type, ttl,
                                                                               expanded->rdata, expanded->sigs},
                                                now_c);
                    }
                }
            }
        }
    }
    j.settling = false;
    // A bogus answer is asked again of another server of the zone, the one that gave it passed over, while one is left
    // and at most twice: it may be one server's stale or forged data (a lame or poisoned secondary), not the zone's.
    if (overall == security::bogus && retry_elsewhere(j, now_ms))
        return;
    if (overall == security::bogus)
    {
        const std::vector<rr> answer = std::move(j.final_answer), authority = std::move(j.final_auth);
        finish(j, rcode::SERVFAIL, {}, {}, why == ede::none ? ede::bogus : why, why_text, false,
               now_ms, security::bogus, &answer, &authority, j.final_rc);
        return;
    }
    const std::vector<rr> answer = std::move(j.final_answer), authority = std::move(j.final_auth);
    finish(j, j.final_rc, answer, authority, overall == security::insecure && why != ede::none ? why : ede::none, {},
           true, now_ms, overall);
}

}   // namespace socketley::dns
