#include "resolver.h"
#include "resolver_parts.h"
#include "message.h"
#include "wire.h"
#include "canonical.h"
#include "validator.h"
#include "../net/endpoint.h"
#include "../util/random_id.h"

#include <algorithm>
#include <tuple>
#include <cstring>

namespace socketley::dns
{

namespace
{

constexpr std::string_view root_name{"\0", 1};
// How many times a minimised name is revealed one label further before it is asked whole.
constexpr int max_minimise = 10;
// How many names known to be no cut are kept; the table starts over when it is full.
constexpr size_t no_cut_max = 16384;
constexpr size_t answer_cap = max_message;

std::string question_key(std::string_view qname, uint16_t qtype)
{
    std::string k(qname);
    k += static_cast<char>(qtype >> 8);
    k += static_cast<char>(qtype);
    return k;
}

server on_port(const endpoint& e, uint16_t port)
{
    server s;
    s.addr = e.addr;
    s.len = e.len;
    if (s.addr.ss_family == AF_INET)
        reinterpret_cast<sockaddr_in&>(s.addr).sin_port = htons(port);
    else
        reinterpret_cast<sockaddr_in6&>(s.addr).sin6_port = htons(port);
    return s;
}

server from_rdata(uint16_t t, std::string_view rd, uint16_t port)
{
    server s;
    if (t == type::A && rd.size() == 4)
    {
        auto& a = reinterpret_cast<sockaddr_in&>(s.addr);
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        std::memcpy(&a.sin_addr, rd.data(), 4);
        s.len = sizeof(sockaddr_in);
    }
    else if (t == type::AAAA && rd.size() == 16)
    {
        auto& a = reinterpret_cast<sockaddr_in6&>(s.addr);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(port);
        std::memcpy(&a.sin6_addr, rd.data(), 16);
        s.len = sizeof(sockaddr_in6);
    }
    return s;
}

}   // namespace

std::vector<server> resolver::root_hints(uint16_t port)
{
    static constexpr const char* addrs[] = {
        "198.41.0.4",     "2001:503:ba3e::2:30", "170.247.170.2", "2801:1b8:10::b",  "192.33.4.12",
        "2001:500:2::c",  "199.7.91.13",         "2001:500:2d::d", "192.203.230.10", "2001:500:a8::e",
        "192.5.5.241",    "2001:500:2f::f",      "192.112.36.4",  "2001:500:12::d0d", "198.97.190.53",
        "2001:500:1::53", "192.36.148.17",       "2001:7fe::53",  "192.58.128.30",   "2001:503:c27::2:30",
        "193.0.14.129",   "2001:7fd::1",         "199.7.83.42",   "2001:500:9f::42", "202.12.27.33",
        "2001:dc3::35"};
    std::vector<server> out;
    for (const char* a : addrs)
        if (endpoint e; literal_endpoint(a, port, e))
            out.push_back(on_port(e, port));
    return out;
}

resolver::resolver(resolver_transport& io, cache* c, resolver_options o) : m_io(io), m_cache(c), m_o(std::move(o)) {}

resolver::~resolver()
{
    for (auto& [ticket, id] : m_by_ticket)
        m_io.cancel(ticket);
}

namespace
{
// A wire name in lower case into `buf`, whose 255 bytes hold any name; its length, 0 for one that is longer.
size_t lower_name(std::string_view name, char (&buf)[max_name])
{
    if (name.size() > sizeof buf)
        return 0;
    for (size_t i = 0; i < name.size(); ++i)
        buf[i] = static_cast<char>(name[i] >= 'A' && name[i] <= 'Z' ? name[i] - 'A' + 'a' : name[i]);
    return name.size();
}
}   // namespace

bool resolver::known_no_cut(std::string_view name, int64_t now_ms) const
{
    if (m_no_cut.empty())
        return false;
    char buf[max_name];
    const size_t n = lower_name(name, buf);
    const auto it = n ? m_no_cut.find(std::string_view(buf, n)) : m_no_cut.end();
    return it != m_no_cut.end() && it->second > now_ms;
}

void resolver::remember_no_cut(std::string_view name, uint32_t ttl, int64_t now_ms)
{
    char buf[max_name];
    const size_t n = lower_name(name, buf);
    if (n == 0 || ttl == 0)
        return;
    if (m_no_cut.size() >= no_cut_max)
        m_no_cut.clear();
    m_no_cut.insert_or_assign(std::string(buf, n), now_ms + static_cast<int64_t>(ttl) * 1000);
}

resolver::job* resolver::find(uint64_t id)
{
    const auto it = m_jobs.find(id);
    return it == m_jobs.end() ? nullptr : it->second.get();
}

bool resolver::is_ancestor(uint64_t maybe, uint64_t of) const
{
    for (int hops = 0; of != 0 && hops < 64; ++hops)
    {
        if (of == maybe)
            return true;
        const auto it = m_jobs.find(of);
        if (it == m_jobs.end())
            return false;
        of = it->second->parent;
    }
    return false;
}

void resolver::resolve(std::string_view qname, uint16_t qtype, done_fn done, int64_t now_ms, const server* via,
                       std::string_view ecs)
{
    spawn(qname, qtype, nullptr, waiter{std::move(done), 0, {}, {}, 0}, now_ms, via, ecs);
    wake(now_ms);
}

uint64_t resolver::spawn(std::string_view qname, uint16_t qtype, std::shared_ptr<budget> b, waiter w, int64_t now_ms,
                         const server* via, std::string_view ecs)
{
    std::string key = question_key(qname, qtype);
    // A question told a client's network joins only the same question for the same network.
    if (!ecs.empty())
    {
        key += '#';
        key += ecs;
    }
    // A question for a forwarder of a script's joins only the same question for the same forwarder.
    if (via)
    {
        key += '@';
        key.append(reinterpret_cast<const char*>(&via->addr), via->len);
        key += via->name;
    }
    if (const auto it = m_by_question.find(key); it != m_by_question.end())
    {
        // Joining a question that is waiting on this one would wait for ever: that NS name needs itself.
        if (w.parent && is_ancestor(it->second, w.parent))
            return 0;
        m_jobs[it->second]->waiters.push_back(std::move(w));
        ++m_c.joined;
        return it->second;
    }
    auto j = std::make_unique<job>();
    j->id = m_next_id++;
    j->parent = w.parent;
    j->key = key;
    j->qname = std::string(qname);
    j->qtype = qtype;
    j->target = j->qname;
    j->b = b ? std::move(b) : std::make_shared<budget>();
    if (via)
        j->via = *via;
    j->ecs = std::string(ecs);
    if (j->b->deadline == 0)
        j->b->deadline = now_ms + m_o.max_ms;
    // A DNSKEY set is what a zone's trust is made of, so it is judged by that, not through it; an RRSIG question's
    // answer is signatures, which nothing signs (RFC 4035 2.2), given without AD rather than judged bogus.
    j->unvalidated = qtype == type::DNSKEY || qtype == type::RRSIG || !m_o.validate;
    const bool internal = w.parent != 0;
    j->waiters.push_back(std::move(w));
    job& ref = *j;
    const uint64_t id = ref.id;
    m_by_question.emplace(std::move(key), id);
    m_jobs.emplace(id, std::move(j));
    ++m_c.jobs;
    // A name a referral needed may be in the cache already; a client's question the caller asked it for itself.
    if (internal && from_cache(ref, now_ms))
        return id;
    // A client's question a secure zone's validated denial already answers, answered from it (RFC 8198).
    if (!internal && !via && m_o.validate)
        if (denial_cache::answer a; m_denial.synthesize(ref.qname, qtype, static_cast<uint32_t>(now_ms / 1000), a) &&
                                    denial_reaches(ref.qname, a))
        {
            ++m_c.synthesized;
            finish(ref, a.rcode, rrs_of(a.an), rrs_of(a.ns), ede::none, {}, true, now_ms, security::secure);
            return id;
        }
    // A full pool answers a client's question now rather than queueing it, so the caller gives what it kept, stale, or
    // SERVFAIL; what joined a question already under way, and what needs no upstream, came before this.
    if (!internal && m_o.max_jobs && m_jobs.size() > m_o.max_jobs)
    {
        ++m_c.refused_busy;
        finish(ref, rcode::SERVFAIL, {}, {}, ede::not_ready, "too many questions under way", false, now_ms);
        return id;
    }
    start(ref, now_ms);
    return id;
}

auto resolver::rrs_of(std::vector<denial_cache::record>& in) -> std::vector<rr>
{
    std::vector<rr> out;
    out.reserve(in.size());
    for (denial_cache::record& x : in)
        out.push_back(rr{std::move(x.owner), x.type, x.ttl, std::move(x.rdata), {}});
    return out;
}

std::string_view resolver::forward_zone(std::string_view qname) const
{
    std::string_view best;
    for (const forward_rule& f : m_o.forwards)
        if (f.zone.size() > 1 && f.zone.size() > best.size() && is_subdomain(qname, f.zone))
            best = f.zone;
    return best;
}

bool resolver::denial_reaches(std::string_view qname, const denial_cache::answer& a) const
{
    // A denial of a zone above the one the name is sent to says nothing of it.
    const std::string_view fz = forward_zone(qname);
    if (fz.empty())
        return true;
    // The proof's records (its SOA, NSEC or NSEC3) all lie in that zone or below it; a root NSEC does not.
    bool any = false;
    for (const auto& r : a.ns)
        if (r.type == type::SOA || r.type == type::NSEC || r.type == type::NSEC3)
        {
            if (!is_subdomain(r.owner, fz))
                return false;
            any = true;
        }
    return any;
}

bool resolver::cache_synthesized(std::string_view qname, uint16_t qtype, int64_t now_ms)
{
    if (!m_o.validate || !m_cache)
        return false;
    denial_cache::answer a;
    if (!m_denial.synthesize(qname, qtype, static_cast<uint32_t>(now_ms / 1000), a))
        return false;
    if (!denial_reaches(qname, a))
        return false;
    // A job of no id, key or waiter: finish() keeps the answer as it keeps any, and has nobody to tell.
    job j;
    j.qname = std::string(qname);
    j.qtype = qtype;
    j.target = j.qname;
    ++m_c.synthesized;
    finish(j, a.rcode, rrs_of(a.an), rrs_of(a.ns), ede::none, {}, true, now_ms, security::secure);
    return true;
}

bool resolver::from_cache(job& j, int64_t now_ms)
{
    if (!m_cache)
        return false;
    uint8_t buf[answer_cap];
    writer w(buf, sizeof buf);
    w.put16(0);
    w.put16(0x8180);
    w.put16(1);
    w.put16(0);
    w.put16(0);
    w.put16(0);
    w.put(j.qname.data(), j.qname.size());
    w.put16(j.qtype);
    w.put16(rclass::IN);
    cache::hit_info info;
    const size_t n = m_cache->lookup(cache::key{j.qname, j.qtype}, buf, w.size(), sizeof buf,
                                     static_cast<uint32_t>(now_ms / 1000), info, false);
    if (n == 0)
        return false;
    resolution r;
    r.rcode = info.rcode;
    r.ad = info.ad;
    r.an = info.an;
    r.ns = info.ns;
    r.ar = info.ar;
    r.ttl = info.ttl_left;
    r.sections.assign(reinterpret_cast<const char*>(buf) + w.size(), n - w.size());
    std::vector<waiter> ws = std::move(j.waiters);
    const uint64_t id = j.id;
    m_by_question.erase(j.key);
    m_jobs.erase(id);
    for (waiter& x : ws)
        if (x.parent)
            ns_found(x.parent, x.ns_name, r, now_ms);
        else if (x.done)
            x.done(r);
    return true;
}

void resolver::start(job& j, int64_t now_ms)
{
    // A DS a referral already gave, with its signature, or the proof it gave that there is none: the answer, judged
    // by the parent's keys as any answer is.
    if (j.qtype == type::DS && m_o.validate && !j.via)
        if (const auto it = m_referral_ds.find(j.qname); it != m_referral_ds.end())
        {
            std::vector<rr> answer = std::move(it->second.rrs), denial = std::move(it->second.denial);
            const bool fresh = now_ms < it->second.until;
            m_referral_ds.erase(it);
            if (fresh)
            {
                ++m_c.referral_ds;
                j.from_referral = true;
                j.zone = std::string(parent(std::string_view(j.qname)));
                settle(j, rcode::NOERROR, std::move(answer), std::move(denial), now_ms);
                return;
            }
        }
    j.servers.clear();
    j.ns_tried = 0;
    j.recursive = false;
    j.minimise_labels = 1;
    // A DS is the parent's to give, so its question follows the parent's rule, not the zone's own.
    const std::string_view match =
        j.qtype == type::DS && j.target.size() > 1 ? parent(std::string_view(j.target)) : std::string_view(j.target);
    const forward_rule* fr = nullptr;
    for (const forward_rule& f : m_o.forwards)
        if (is_subdomain(match, f.zone) && (!fr || f.zone.size() > fr->zone.size()))
            fr = &f;
    if (j.via)
    {
        j.zone = std::string(root_name);
        j.recursive = true;
        job::ns n;
        n.addrs = {*j.via};
        n.tries.assign(1, 0);
        n.looked = true;
        j.servers.push_back(std::move(n));
    }
    else if (fr)
    {
        j.zone = fr->zone;
        j.recursive = fr->recursive;
        job::ns n;
        n.addrs = fr->to;
        n.tries.assign(n.addrs.size(), 0);
        n.looked = true;
        j.servers.push_back(std::move(n));
    }
    else if (!closest_delegation(j, static_cast<uint32_t>(now_ms / 1000)))
    {
        j.zone = std::string(root_name);
        job::ns n;
        n.addrs = m_o.root;
        n.tries.assign(n.addrs.size(), 0);
        n.looked = true;
        j.servers.push_back(std::move(n));
    }
    next(j, now_ms);
}

bool resolver::closest_delegation(job& j, uint32_t now_s)
{
    if (!m_cache)
        return false;
    uint8_t buf[answer_cap];
    // A DS lives on the parent's side of a cut, so its question goes to the parent's servers (RFC 4035 3.1.4.1).
    const std::string_view from = j.qtype == type::DS ? parent(std::string_view(j.target)) : std::string_view(j.target);
    for (std::string_view z = from; !z.empty() && z[0] != 0; z = parent(z))
    {
        writer w(buf, sizeof buf);
        w.put16(0);
        w.put16(0x8000);
        w.put16(1);
        w.put16(0);
        w.put16(0);
        w.put16(0);
        w.put(z.data(), z.size());
        w.put16(type::NS);
        w.put16(rclass::IN);
        cache::hit_info info;
        const size_t n = m_cache->lookup(cache::key{z, type::NS, rclass::IN, 0, 0, cache::kind::delegation}, buf,
                                         w.size(), sizeof buf, now_s, info, false);
        if (n == 0)
            continue;
        record_reader rd(buf, n);
        record_view r;
        std::vector<job::ns> servers;
        std::vector<std::pair<std::string, server>> glue;
        std::string data;
        while (rd.next(r))
        {
            if (!expand_rdata(buf, n, r.type, r.rdata_at, r.rdlen, data))
                continue;
            if (r.type == type::NS && r.section == 1)
            {
                job::ns s;
                s.name = data;
                servers.push_back(std::move(s));
            }
            else if ((r.type == type::A || r.type == type::AAAA) && r.section == 2)
                glue.emplace_back(std::string(r.owner_name()), from_rdata(r.type, data, m_o.port));
        }
        if (servers.empty())
            continue;
        for (auto& s : servers)
        {
            for (const auto& [owner, addr] : glue)
                if (owner == s.name && addr.len)
                    s.addrs.push_back(addr);
            s.tries.assign(s.addrs.size(), 0);
        }
        j.zone = std::string(z);
        j.servers = std::move(servers);
        j.ns_tried = 0;
        return true;
    }
    return false;
}

void resolver::remember_delegation(std::string_view zone, const std::vector<rr>& ns, const std::vector<rr>& glue,
                                   uint32_t now_s)
{
    if (!m_cache || ns.empty())
        return;
    uint8_t buf[answer_cap];
    writer w(buf, sizeof buf);
    w.put16(0);
    w.put16(0x8000);
    w.put16(1);
    w.put16(0);
    w.put16(0);
    w.put16(0);
    w.put(zone.data(), zone.size());
    w.offer(zone, header_len);
    w.put16(type::NS);
    w.put16(rclass::IN);
    const size_t qend = w.size();
    std::vector<uint16_t> ttl_at;
    uint32_t ttl = m_o.max_ttl;
    uint8_t tmp[max_name];
    const auto put = [&](const rr& r) {
        const size_t at = w.size();
        write_rr(w, r.owner, r.type, std::min(r.ttl, m_o.max_ttl), r.rdata);
        size_t next = 0;
        if (!w.overflowed() && read_name(buf, w.size(), at, tmp, next))
            ttl_at.push_back(static_cast<uint16_t>(next + 4 - qend));
        ttl = std::min(ttl, r.ttl);
    };
    for (const rr& r : ns)
        put(r);
    for (const rr& r : glue)
        put(r);
    if (w.overflowed() || ttl == 0)
        return;
    cache::entry_in e;
    e.ns = static_cast<uint16_t>(ns.size());
    e.ar = static_cast<uint16_t>(glue.size());
    e.sections = std::string_view(reinterpret_cast<const char*>(buf) + qend, w.size() - qend);
    e.ttl_at = ttl_at.data();
    e.ttl_count = static_cast<uint16_t>(ttl_at.size());
    e.ttl = ttl;
    m_cache->insert(cache::key{zone, type::NS, rclass::IN, 0, 0, cache::kind::delegation}, e, now_s);
}

void resolver::next(job& j, int64_t now_ms)
{
    if (j.b->queries >= m_o.max_queries)
    {
        ++m_c.budget;
        fail(j, ede::no_reachable_authority, "the question took more than its share of upstream questions", now_ms);
        return;
    }
    // Among the addresses tried least: one not lame in the zone before one that is, then the fastest as remembered
    // (infra.h), a tie broken at random so the servers a zone lists first are not the only ones asked.
    size_t best_s = 0, best_a = 0;
    int best_tries = 2;
    bool best_lame = true, any_lame = false;
    uint64_t best_rank = UINT64_MAX;
    uint64_t rnd = random_u64();
    for (size_t s = 0; s < j.servers.size(); ++s)
        for (size_t a = 0; a < j.servers[s].addrs.size(); ++a)
        {
            const int t = j.servers[s].tries[a];
            if (t >= 2)
                continue;
            const auto& addr = j.servers[s].addrs[a].addr;
            const bool lame = !j.recursive && m_infra.lame(addr, j.zone, now_ms);
            any_lame = any_lame || lame;
            const uint64_t rank = (uint64_t{m_infra.score(addr, now_ms)} << 8) | (rnd & 0xFF);
            rnd = rnd >> 8 | rnd << 56;
            if (std::tie(lame, t, rank) < std::tie(best_lame, best_tries, best_rank))
            {
                best_lame = lame;
                best_tries = t;
                best_rank = rank;
                best_s = s;
                best_a = a;
            }
        }
    if (best_tries < 2)
    {
        if (any_lame && !best_lame)
            ++m_c.lame_skipped;
        send(j, best_s, best_a, false, now_ms);
        return;
    }
    // No address left to try: the names a referral gave without glue, a few at a time.
    const uint64_t id = j.id;
    for (size_t s = 0; s < j.servers.size() && j.pending_ns < m_o.max_ns_lookups && j.ns_tried < m_o.max_ns_lookups;
         ++s)
        if (!j.servers[s].looked && !j.servers[s].looking)
        {
            lookup_ns(j, s, now_ms);
            // A lookup answered from the cache may have sent a question already, or finished the job.
            job* still = find(id);
            if (!still || still->ticket)
                return;
        }
    if (j.pending_ns > 0 || j.ticket)
        return;
    fail(j, ede::no_reachable_authority, "no server of the zone answered", now_ms);
}

void resolver::lookup_ns(job& j, size_t s, int64_t now_ms)
{
    job::ns& n = j.servers[s];
    n.looking = true;
    if (j.b->ns_lookups >= m_o.max_queries || n.name.empty())
    {
        n.looking = false;
        n.looked = true;
        return;
    }
    ++j.b->ns_lookups;
    ++j.ns_tried;
    ++j.pending_ns;
    const std::string name = n.name;
    const uint64_t id = j.id;
    if (spawn(name, type::A, j.b, waiter{nullptr, id, name, {}, 0}, now_ms) == 0)
    {
        // The name is being resolved by a question this one is part of: it cannot help.
        if (job* again = find(id))
        {
            --again->pending_ns;
            for (auto& x : again->servers)
                if (x.name == name)
                {
                    x.looking = false;
                    x.looked = true;
                }
        }
    }
}

void resolver::ns_found(uint64_t parent_id, const std::string& ns_name, const resolution& r, int64_t now_ms,
                        const server* reached)
{
    job* j = find(parent_id);
    if (!j)
        return;
    --j->pending_ns;
    std::vector<server> addrs;
    if (r.rcode == rcode::NOERROR && !r.sections.empty())
    {
        // The sections put back behind the question they were written after, to be read with the one reader.
        std::string q(header_len, '\0');
        q[5] = 1;
        bytes::store_be16(q.data() + 6, r.an);
        q += ns_name;
        bytes::append_be16(q, type::A);
        bytes::append_be16(q, rclass::IN);
        q += r.sections;
        record_reader rd(reinterpret_cast<const uint8_t*>(q.data()), q.size());
        record_view v;
        std::string data;
        while (rd.next(v) && v.section == 0)
            if ((v.type == type::A || v.type == type::AAAA) &&
                expand_rdata(reinterpret_cast<const uint8_t*>(q.data()), q.size(), v.type, v.rdata_at, v.rdlen, data))
                if (server s = from_rdata(v.type, data, m_o.port); s.len)
                    addrs.push_back(s);
    }
    // The parent-side address, as this lookup reached it or as an earlier one did (kept an hour: the name's own
    // answer comes from the cache after, without it).
    const auto add = [&](const server& g) {
        if (std::none_of(addrs.begin(), addrs.end(), [&](const server& a) {
                return a.len == g.len && std::memcmp(&a.addr, &g.addr, a.len) == 0;
            }))
            addrs.push_back(g);
    };
    if (reached)
    {
        if (m_parent_side.size() >= 4096)
            m_parent_side.clear();
        m_parent_side[ns_name] = parent_side{*reached, now_ms + 3600000};
        add(*reached);
    }
    else if (const auto it = m_parent_side.find(ns_name); it != m_parent_side.end() && now_ms < it->second.until)
        add(it->second.addr);
    for (auto& n : j->servers)
        if (n.name == ns_name)
        {
            n.looking = false;
            n.looked = true;
            for (const server& s : addrs)
            {
                n.addrs.push_back(s);
                n.tries.push_back(0);
            }
        }
    if (!j->ticket)
        next(*j, now_ms);
}

bool resolver::send(job& j, size_t si, size_t ai, bool tcp, int64_t now_ms)
{
    // A zone with max_per_zone questions out already: this one waits for one of them to end (release()), under its
    // own deadline, so a flood of names under one zone holds that many sockets and no more.
    if (!j.recursive && m_o.max_per_zone > 0 && m_slots[j.zone] >= room_of(j.zone))
    {
        if (!j.slot_waiting)
        {
            j.slot_waiting = true;
            m_slot_wait[j.zone].push_back(j.id);
            ++m_c.zone_waits;
        }
        return true;
    }
    if (j.b->queries >= m_o.max_queries)
    {
        ++m_c.budget;
        fail(j, ede::no_reachable_authority, "the question took more than its share of upstream questions", now_ms);
        return false;
    }
    ++j.b->queries;
    // The name revealed one label past the zone at a time, until it is the whole name (RFC 9156).
    std::string_view ask = j.target;
    uint16_t ask_type = j.qtype;
    if (!j.recursive && m_o.minimise && !j.no_minimise)
    {
        const int tl = label_count(j.target), zl = label_count(j.zone);
        // A name answered before without a referral is no cut, so its question would only be asked again.
        while (tl > zl + j.minimise_labels && known_no_cut(last_labels(j.target, zl + j.minimise_labels), now_ms))
            if (++j.minimise_labels > max_minimise)
            {
                j.no_minimise = true;
                break;
            }
        if (!j.no_minimise && tl > zl + j.minimise_labels)
        {
            ask = last_labels(j.target, zl + j.minimise_labels);
            ask_type = type::A;
            ++m_c.minimised;
        }
    }
    j.sent_full = ask.size() == j.target.size();
    j.sent_name.assign(ask);
    j.sent_type = ask_type;
    uint8_t rnd[2 + 32];
    if (!random_bytes(rnd, sizeof rnd))
    {
        fail(j, ede::other, "no randomness for a question", now_ms);
        return false;
    }
    j.qid = static_cast<uint16_t>(rnd[0] << 8 | rnd[1]);
    // What this server was learnt to want (infra.h): no OPT from one that answered it FORMERR or NOTIMP, no mixed case
    // to one that did not give the name back as it was asked.
    const server& to = j.servers[si].addrs[ai];
    const infra::entry* known = m_infra.find(to.addr, now_ms);
    j.sent_edns = !known || !known->no_edns;
    j.sent_case = m_o.randomise_case && (!known || !known->no_case);
    // 0x20: each letter's case from a random bit, so a forger must guess them as well as the ID and port.
    if (j.sent_case)
        for (size_t i = 0, bit = 0; i < j.sent_name.size(); ++i)
        {
            char& c = j.sent_name[i];
            if (c >= 'a' && c <= 'z' && bit < 256)
            {
                if (rnd[2 + bit / 8] & (1 << (bit % 8)))
                    c = static_cast<char>(c - 'a' + 'A');
                ++bit;
            }
        }
    uint8_t msg[header_len + max_name + 4 + 11 + 4 + infra::cookie_len + 32 + 4 + 20];
    writer w(msg, sizeof msg);
    w.put16(j.qid);
    // RD for a forwarder, and CD with it when validating here: its own verdict is not taken, the data is.
    w.put16(static_cast<uint16_t>((j.recursive ? 0x0100 : 0) | (j.recursive && m_o.validate ? 0x0010 : 0)));
    w.put16(1);
    w.put16(0);
    w.put16(0);
    w.put16(0);
    w.put(j.sent_name.data(), j.sent_name.size());
    w.put16(ask_type);
    w.put16(rclass::IN);
    if (j.sent_edns)
    {
        // An OPT record, so an answer up to 1232 bytes comes whole over UDP.
        w.put8(0);
        w.put16(type::OPT);
        w.put16(udp_payload);
        // DO: the signatures and proofs come with the records.
        w.put32(m_o.validate ? 0x8000 : 0);
        // A cookie (RFC 7873): this side's for the server, and the server's own when it gave one before.
        uint8_t cc[infra::cookie_len];
        m_infra.client_cookie(to.addr, cc);
        const std::string_view sc = known ? std::string_view(known->server_cookie) : std::string_view();
        // The client's network (RFC 7871), to the zone's own servers and a forwarder, never the root's or a TLD's.
        const bool ecs = !j.ecs.empty() && j.ecs.size() <= 20 && (j.recursive || label_count(j.zone) >= 2);
        w.put16(static_cast<uint16_t>(4 + sizeof cc + sc.size() + (ecs ? 4 + j.ecs.size() : 0)));
        w.put16(opt_code::cookie);
        w.put16(static_cast<uint16_t>(sizeof cc + sc.size()));
        w.put(cc, sizeof cc);
        w.put(reinterpret_cast<const uint8_t*>(sc.data()), sc.size());
        if (ecs)
        {
            w.put16(8);
            w.put16(static_cast<uint16_t>(j.ecs.size()));
            w.put(reinterpret_cast<const uint8_t*>(j.ecs.data()), j.ecs.size());
        }
        w.patch16(10, 1);
    }
    // RFC 9539: an authoritative server known to answer on port 853 is asked there; one not tried yet is probed beside
    // this question, which still goes over port 53.
    j.sent_dot = false;
    j.sent_quic = false;
    server dot;
    if (!j.recursive && m_o.opportunistic_dot && to.kind == upstream_kind::plain)
    {
        const infra::dot_state sq = m_infra.dot(to.addr, true, now_ms);
        const infra::dot_state st = m_infra.dot(to.addr, false, now_ms);
        dot.addr = to.addr;
        dot.len = to.len;
        dot.unauthenticated = true;
        if (dot.addr.ss_family == AF_INET)
            reinterpret_cast<sockaddr_in&>(dot.addr).sin_port = htons(m_o.dot_port);
        else
            reinterpret_cast<sockaddr_in6&>(dot.addr).sin6_port = htons(m_o.dot_port);
        // DoQ first where it answers: a stream a question, no head-of-line wait behind a slow one.
        if (sq == infra::dot_state::works || st == infra::dot_state::works)
        {
            j.sent_dot = true;
            j.sent_quic = sq == infra::dot_state::works;
            dot.kind = j.sent_quic ? upstream_kind::quic : upstream_kind::tls;
            ++m_c.dot_queries;
            if (j.sent_quic)
                ++m_c.doq_queries;
        }
        else
            for (const bool quic : {true, false})
                if ((quic ? sq : st) == infra::dot_state::unknown)
                {
                    server probe = dot;
                    probe.kind = quic ? upstream_kind::quic : upstream_kind::tls;
                    if (m_io.probe_dot(probe, to.addr, msg, w.size()))
                    {
                        m_infra.dot_probing(to.addr, quic, now_ms);
                        ++m_c.dot_probes;
                    }
                }
    }
    const uint64_t ticket = m_next_ticket++;
    j.ticket = ticket;
    j.srv = si;
    j.addr = ai;
    j.tcp = tcp;
    j.sent_ms = now_ms;
    // Each try of the same server waits twice as long as the one before (800, 1600, 3200, 6400 ms), as a timeout backs
    // off (RFC 6298's RTO): with one wait for every try, a server answering in a little over it -- a forwarder
    // resolving what it has not cached -- had each answer thrown away with its try, and was never heard at all.
    const int before = std::min(j.servers[si].tries[ai], 3);
    j.ticket_deadline = now_ms + ((tcp || j.sent_dot ? 2 * m_o.attempt_ms : m_o.attempt_ms) << before);
    ++j.servers[si].tries[ai];
    m_by_ticket.emplace(ticket, j.id);
    if (!j.recursive)
    {
        m_slot_of.emplace(ticket, j.zone);
        ++m_slots[j.zone];
    }
    ++m_c.queries;
    if (tcp)
        ++m_c.tcp;
    if (!m_io.send(ticket, j.sent_dot ? dot : j.servers[si].addrs[ai], msg, w.size(), tcp))
    {
        if (j.sent_dot)
            m_infra.dot_result(to.addr, j.sent_quic, false, now_ms);
        release(ticket);
        j.ticket = 0;
        if (!case_fallback(j, now_ms))
            next(j, now_ms);
        return false;
    }
    return true;
}

int resolver::room_of(std::string_view zone) const
{
    const auto it = m_zone_room.find(zone);
    return it == m_zone_room.end() ? m_o.max_per_zone : it->second;
}

void resolver::zone_answered(uint64_t ticket)
{
    const auto it = m_slot_of.find(ticket);
    if (it == m_slot_of.end() || m_o.max_per_zone <= 0)
        return;
    const int room = room_of(it->second);
    if (room >= std::max(m_o.max_per_zone, m_o.max_per_zone_answering))
        return;
    m_zone_room.insert_or_assign(it->second, room + 1);
    // The room it was given goes to a question waiting for the zone, beside the slot this answer frees.
    wake_one(it->second);
}

void resolver::zone_timed_out(uint64_t ticket)
{
    const auto it = m_slot_of.find(ticket);
    if (it == m_slot_of.end())
        return;
    if (const auto r = m_zone_room.find(it->second); r != m_zone_room.end())
    {
        r->second = std::max(m_o.max_per_zone, r->second / 2);
        if (r->second <= m_o.max_per_zone)
            m_zone_room.erase(r);
    }
}

void resolver::answer(uint64_t ticket, const uint8_t* msg, size_t len, int64_t now_ms)
{
    const auto it = m_by_ticket.find(ticket);
    if (it == m_by_ticket.end())
        return;
    const uint64_t id = it->second;
    zone_answered(ticket);
    release(ticket);
    job* j = find(id);
    if (!j || j->ticket != ticket)
        return;
    j->ticket = 0;
    ++m_c.answers;
    take(*j, msg, len, now_ms);
    wake(now_ms);
}

void resolver::failed(uint64_t ticket, int64_t now_ms)
{
    const auto it = m_by_ticket.find(ticket);
    if (it == m_by_ticket.end())
        return;
    const uint64_t id = it->second;
    release(ticket);
    job* j = find(id);
    if (!j || j->ticket != ticket)
        return;
    j->ticket = 0;
    // A question over DoT whose session failed: the server is damped to port 53 (RFC 9539 4.3).
    if (j->sent_dot)
    {
        ++m_c.dot_failed;
        m_infra.dot_result(j->servers[j->srv].addrs[j->addr].addr, j->sent_quic, false, now_ms);
    }
    if (!case_fallback(*j, now_ms))
        next(*j, now_ms);
    wake(now_ms);
}

void resolver::dot_probed(const sockaddr_storage& addr, bool quic, bool ok, int64_t now_ms)
{
    if (ok)
        ++m_c.dot_probe_ok;
    m_infra.dot_result(addr, quic, ok, now_ms);
}

void resolver::release(uint64_t ticket)
{
    m_by_ticket.erase(ticket);
    const auto it = m_slot_of.find(ticket);
    if (it == m_slot_of.end())
        return;
    const std::string zone = std::move(it->second);
    m_slot_of.erase(it);
    if (const auto s = m_slots.find(zone); s != m_slots.end() && --s->second <= 0)
    {
        m_slots.erase(s);
        // Nothing out to it now: what it earned is earned again if it is asked again.
        m_zone_room.erase(zone);
    }
    wake_one(zone);
}

void resolver::wake_one(const std::string& zone)
{
    // The question that waited longest for this zone goes next; one finished meanwhile is passed over.
    const auto w = m_slot_wait.find(zone);
    if (w == m_slot_wait.end())
        return;
    while (!w->second.empty())
    {
        const uint64_t id = w->second.front();
        w->second.pop_front();
        if (job* j = find(id); j && j->slot_waiting)
        {
            j->slot_waiting = false;
            m_slot_woken.push_back(id);
            break;
        }
    }
    if (w->second.empty())
        m_slot_wait.erase(w);
}

bool resolver::case_fallback(job& j, int64_t now_ms)
{
    const bool asked = j.tcp && j.case_srv == j.srv && j.case_addr == j.addr && j.case_srv < j.servers.size();
    j.case_srv = j.case_addr = SIZE_MAX;
    if (!asked)
        return false;
    // A server without TCP cannot be told from a forger this way: it is taken for one that folds case, as before, and
    // asked as the name is -- which a forger off the path cannot bring about, since the TCP question fails for no one
    // but the server.
    const size_t srv = j.srv, addr = j.addr;
    if (j.ticket)
    {
        m_io.cancel(j.ticket);
        release(j.ticket);
        j.ticket = 0;
    }
    m_infra.get(j.servers[srv].addrs[addr].addr, now_ms).no_case = true;
    ++m_c.no_case;
    --j.servers[srv].tries[addr];
    send(j, srv, addr, false, now_ms);
    return true;
}

void resolver::attempt_failed(job& j, int64_t now_ms)
{
    j.case_srv = j.case_addr = SIZE_MAX;
    if (j.ticket)
    {
        m_io.cancel(j.ticket);
        release(j.ticket);
        j.ticket = 0;
    }
    next(j, now_ms);
}

void resolver::take(job& j, const uint8_t* msg, size_t len, int64_t now_ms)
{
    const server& from = j.servers[j.srv].addrs[j.addr];
    // A server name's question answered by that server itself, at the address its zone's parent gave: kept for the
    // job that looked it up, whatever the answer says of the name.
    if (!j.reached && j.servers[j.srv].name == j.qname)
        j.reached = from;
    // The answer to this question: its ID, QR, the question as it went out, letter for letter (RFC 5452, 0x20).
    if (len < header_len || rd16(msg) != j.qid || !(msg[2] & 0x80) || ((msg[2] >> 3) & 0x0F) != 0 ||
        rd16(msg + 4) != 1 || len < header_len + j.sent_name.size() + 4 ||
        rd16(msg + header_len + j.sent_name.size()) != j.sent_type ||
        rd16(msg + header_len + j.sent_name.size() + 2) != rclass::IN)
    {
        ++m_c.mismatched;
        attempt_failed(j, now_ms);
        return;
    }
    if (std::memcmp(msg + header_len, j.sent_name.data(), j.sent_name.size()) != 0)
    {
        const auto lower = [](uint8_t c) { return c >= 'A' && c <= 'Z' ? static_cast<uint8_t>(c | 0x20) : c; };
        bool same = true;
        for (size_t i = 0; i < j.sent_name.size() && same; ++i)
            same = lower(msg[header_len + i]) == lower(static_cast<uint8_t>(j.sent_name[i]));
        if (!same || !j.sent_case)
        {
            ++m_c.mismatched;
            attempt_failed(j, now_ms);
            return;
        }
        // The name in other case is what a server that does not keep it sends -- and what a forger who has the ID
        // and the port but not the case sends. Over UDP it is asked again over TCP, which only the server answers;
        // there it is learnt, and the answer stands.
        if (!j.tcp && !j.sent_dot)
        {
            const size_t srv = j.srv, addr = j.addr;
            j.case_srv = srv;
            j.case_addr = addr;
            --j.servers[srv].tries[addr];
            send(j, srv, addr, true, now_ms);
            return;
        }
        m_infra.get(from.addr, now_ms).no_case = true;
        ++m_c.no_case;
    }
    j.case_srv = j.case_addr = SIZE_MAX;
    // The answer's OPT: its cookie, the upper bits of its rcode.
    bool has_opt = false;
    uint8_t ext_rcode = 0;
    {
        record_reader rd(msg, len);
        record_view v;
        while (rd.next(v))
        {
            if (v.type != type::OPT || v.section != 2)
                continue;
            has_opt = true;
            ext_rcode = static_cast<uint8_t>(v.ttl >> 24);
            // Options: a code, a length, the data.
            for (size_t at = v.rdata_at; at + 4 <= v.rdata_at + v.rdlen && at + 4 <= len;)
            {
                const uint16_t code = rd16(msg + at), olen = rd16(msg + at + 2);
                if (at + 4 + olen > v.rdata_at + v.rdlen || at + 4 + olen > len)
                    break;
                if (code == opt_code::cookie && j.sent_edns)
                {
                    uint8_t cc[infra::cookie_len];
                    m_infra.client_cookie(from.addr, cc);
                    // A cookie that is not the one sent is not this side's answer (RFC 7873 5.3): an off-path forger
                    // can guess an ID, a port and a case, not this.
                    if (olen < infra::cookie_len || std::memcmp(msg + at + 4, cc, sizeof cc) != 0)
                    {
                        ++m_c.cookie_bad;
                        ++m_c.mismatched;
                        attempt_failed(j, now_ms);
                        return;
                    }
                    if (olen >= infra::cookie_len + 8 && olen <= infra::cookie_len + 32)
                        m_infra.get(from.addr, now_ms).server_cookie.assign(
                            reinterpret_cast<const char*>(msg + at + 4 + infra::cookie_len), olen - infra::cookie_len);
                }
                at += 4 + olen;
            }
            break;
        }
    }
    // An answer, and how long it took: the server's round-trip time (infra.h).
    m_infra.rtt(from.addr, static_cast<uint32_t>(std::max<int64_t>(now_ms - j.sent_ms, 0)), now_ms);
    const uint16_t full_rcode = static_cast<uint16_t>(ext_rcode << 4 | (msg[3] & 0x0F));
    if (full_rcode == 23 && has_opt && !j.badcookie_retried)
    {
        // BADCOOKIE (RFC 7873 5.3): the server's new cookie is kept above; the same server is asked once more with it.
        j.badcookie_retried = true;
        ++m_c.badcookie;
        --j.servers[j.srv].tries[j.addr];
        send(j, j.srv, j.addr, j.tcp, now_ms);
        return;
    }
    if (j.sent_edns && !has_opt && ((msg[3] & 0x0F) == rcode::FORMERR || (msg[3] & 0x0F) == rcode::NOTIMP))
    {
        // An OPT answered with FORMERR or NOTIMP and none back: a server that does not speak EDNS, asked again
        // without it, and without it from now on (RFC 6891 6.2.2).
        m_infra.get(from.addr, now_ms).no_edns = true;
        ++m_c.edns_fallback;
        --j.servers[j.srv].tries[j.addr];
        send(j, j.srv, j.addr, j.tcp, now_ms);
        return;
    }
    if (msg[2] & 0x02)
    {
        // Cut short: the same server over TCP, once.
        if (!j.tcp)
        {
            --j.servers[j.srv].tries[j.addr];
            send(j, j.srv, j.addr, true, now_ms);
            return;
        }
        attempt_failed(j, now_ms);
        return;
    }
    const uint8_t rc = msg[3] & 0x0F;
    if (rc != rcode::NOERROR && rc != rcode::NXDOMAIN)
    {
        // A server of a zone that refuses its questions is lame in it: the zone's others are asked first for a while.
        if (rc == rcode::REFUSED && !j.recursive)
            m_infra.set_lame(from.addr, j.zone, now_ms);
        ++m_c.lame;
        attempt_failed(j, now_ms);
        return;
    }

    std::vector<rr> an, au, ad;
    {
        record_reader rd(msg, len);
        record_view v;
        std::string data;
        while (rd.next(v))
        {
            if (v.rclass != rclass::IN || v.type == type::OPT)
                continue;
            if (!expand_rdata(msg, len, v.type, v.rdata_at, v.rdlen, data))
                continue;
            rr r{std::string(v.owner_name()), v.type, v.ttl, data, j.recursive ? std::string() : j.zone};
            (v.section == 0 ? an : v.section == 1 ? au : ad).push_back(std::move(r));
        }
        if (!rd.ok() || (rd.cut() && rd.section() == 0))
        {
            attempt_failed(j, now_ms);
            return;
        }
    }
    // What a server says outside the zone it was asked as is not its to say; a forwarder answers for everything.
    const std::string_view bailiwick = j.recursive ? root_name : std::string_view(j.zone);
    const auto in_zone = [&](const rr& r) { return is_subdomain(r.owner, bailiwick); };
    const auto soa_of = [&](const std::vector<rr>& from) {
        std::vector<rr> out;
        for (const rr& r : from)
            if (r.type == type::SOA && in_zone(r) && is_subdomain(j.target, r.owner))
            {
                out.push_back(r);
                break;
            }
        return out;
    };
    // A referral: NS records for a zone below the one asked, above the name.
    std::string_view cut;
    for (const rr& r : au)
        if (r.type == type::NS && in_zone(r) && r.owner.size() > bailiwick.size() && is_subdomain(j.target, r.owner))
        {
            cut = r.owner;
            break;
        }
    const auto follow_referral = [&] {
        std::vector<rr> ns, glue;
        for (const rr& r : au)
            if (r.type == type::NS && r.owner == cut)
                ns.push_back(r);
        // The child's DS and its signature, which a signed parent gives with the referral (RFC 4035 3.1.4): kept for
        // the question for that DS, which takes them as its answer, validated as any, rather than asking again.
        if (m_o.validate && !j.recursive)
        {
            std::vector<rr> ds;
            for (const rr& r : au)
                if (r.owner == cut && in_zone(r) &&
                    (r.type == type::DS || (r.type == type::RRSIG && r.rdata.size() >= 2 &&
                                            rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type::DS)))
                    ds.push_back(r);
            if (std::any_of(ds.begin(), ds.end(), [](const rr& r) { return r.type == type::DS; }))
            {
                if (m_referral_ds.size() >= 4096)
                    m_referral_ds.clear();
                m_referral_ds[std::string(cut)] = referral_ds{std::move(ds), {}, now_ms + 60000};
            }
            else
            {
                // Without a DS, the proof that there is none (RFC 4035 3.1.4.1): the NSEC of the cut, or the NSEC3
                // records of an unsigned or opted-out delegation, with their signatures -- the DS question's
                // NODATA answer, judged as any denial is.
                std::vector<rr> denial;
                for (const rr& r : au)
                    if (in_zone(r) &&
                        ((r.type == type::NSEC && r.owner == cut) || r.type == type::NSEC3 ||
                         (r.type == type::RRSIG && r.rdata.size() >= 2 &&
                          ((r.owner == cut && rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type::NSEC) ||
                           rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type::NSEC3))))
                        denial.push_back(r);
                // The cut's own record with SOA in its bitmap is the child's apex, never the parent's proof of no
                // DS: such a referral's DS is asked of the parent itself. (The closest encloser's may be the parent's
                // apex, and is its proof.)
                const auto apex = [&](const rr& r) {
                    if (r.type == type::NSEC3)
                    {
                        nsec3_fields f;
                        if (!parse_nsec3(r.rdata, f))
                            return true;
                        if (!bitmap_has(f.bitmap, type::SOA))
                            return false;
                        // One past the iterations hashed for is not judged here.
                        if (f.iterations > max_nsec3_iterations)
                            return true;
                        // Hashed on the question's own budget, as its proofs are; spent, the referral is not taken.
                        const std::string h = nsec3_hash(cut, f.salt, f.iterations, j.b->checks);
                        return h.empty() || h == nsec3_owner_hash(r.owner);
                    }
                    if (r.type != type::NSEC)
                        return false;
                    size_t i = 0;
                    while (i < r.rdata.size() && r.rdata[i])
                        i += 1 + static_cast<uint8_t>(r.rdata[i]);
                    return i >= r.rdata.size() || bitmap_has(std::string_view(r.rdata).substr(i + 1), type::SOA);
                };
                if (std::any_of(denial.begin(), denial.end(),
                                [](const rr& r) { return r.type == type::NSEC || r.type == type::NSEC3; }) &&
                    std::none_of(denial.begin(), denial.end(), apex))
                {
                    if (m_referral_ds.size() >= 4096)
                        m_referral_ds.clear();
                    m_referral_ds[std::string(cut)] = referral_ds{{}, std::move(denial), now_ms + 60000};
                }
            }
        }
        std::vector<job::ns> servers;
        for (const rr& n : ns)
        {
            job::ns s;
            s.name = n.rdata;
            // Glue only from within the bailiwick of the server that gave it.
            for (const rr& g : ad)
                if ((g.type == type::A || g.type == type::AAAA) && g.owner == n.rdata && in_zone(g))
                {
                    glue.push_back(g);
                    if (server a = from_rdata(g.type, g.rdata, m_o.port); a.len)
                        s.addrs.push_back(a);
                }
            s.tries.assign(s.addrs.size(), 0);
            servers.push_back(std::move(s));
        }
        // A script's forwarder is no authority of anyone else's: its referrals go into no shared delegation.
        if (!j.via)
            remember_delegation(cut, ns, glue, static_cast<uint32_t>(now_ms / 1000));
        if (++j.depth > m_o.max_depth)
        {
            fail(j, ede::no_reachable_authority, "too many delegations", now_ms);
            return;
        }
        ++m_c.referrals;
        j.zone = std::string(cut);
        j.servers = std::move(servers);
        j.ns_tried = 0;
        j.minimise_labels = 1;
        next(j, now_ms);
    };

    if (!j.recursive && !j.sent_full)
    {
        if (!cut.empty())
        {
            follow_referral();
            return;
        }
        if (rc == rcode::NOERROR)
        {
            // Kept as long as what the answer says lasts: its SOA's for a NODATA, else its first record's.
            const std::vector<rr> soa = soa_of(au);
            const uint32_t ttl = !soa.empty() ? soa.front().ttl : !an.empty() ? an.front().ttl : 0;
            remember_no_cut(j.sent_name, std::min(ttl, m_o.max_negative_ttl), now_ms);
        }
        // An empty name between that a server calls missing is asked about whole (RFC 9156 relaxed).
        if (rc == rcode::NXDOMAIN || ++j.minimise_labels > max_minimise)
            j.no_minimise = true;
        send(j, j.srv, j.addr, false, now_ms);
        return;
    }

    // The RRSIGs of a set given with it, and every record a negative answer's proof is made of.
    const auto with_sigs = [&](std::vector<rr> set) {
        std::vector<rr> out = set;
        for (const rr& s : set)
            for (const rr& g : an)
                if (g.type == type::RRSIG && g.owner == s.owner && g.rdata.size() >= 2 &&
                    rd16(reinterpret_cast<const uint8_t*>(g.rdata.data())) == s.type &&
                    std::none_of(out.begin(), out.end(), [&](const rr& o) { return o.type == type::RRSIG && o.rdata == g.rdata; }))
                    out.push_back(g);
        return out;
    };
    // The signatures of those alone: an RRSIG of the zone's NS set beside a positive answer is no proof, and went to
    // DO clients without the set it signs.
    const auto proof_of = [&](const std::vector<rr>& from) {
        std::vector<rr> out = soa_of(from);
        for (const rr& r : from)
            if (in_zone(r) &&
                (r.type == type::NSEC || r.type == type::NSEC3 ||
                 (r.type == type::RRSIG && r.rdata.size() >= 2 &&
                  (rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type::NSEC ||
                   rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type::NSEC3 ||
                   rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type::SOA))))
                out.push_back(r);
        return out;
    };
    const size_t plain = static_cast<size_t>(std::count_if(an.begin(), an.end(), [](const rr& r) { return r.type != type::RRSIG; }));

    // The chain from the name asked to the records of its type, as far as this answer goes.
    std::vector<rr> links, final_set;
    std::string cur = j.target;
    for (int hop = 0; hop <= m_o.max_cname; ++hop)
    {
        for (const rr& r : an)
            if (r.owner == cur && r.type == j.qtype && in_zone(r))
                final_set.push_back(r);
        if (!final_set.empty() || j.qtype == type::CNAME)
            break;
        const rr* c = nullptr;
        for (const rr& r : an)
            if (r.owner == cur && r.type == type::CNAME && in_zone(r))
            {
                c = &r;
                break;
            }
        if (!c)
            break;
        links.push_back(*c);
        cur = c->rdata;
    }
    if (!final_set.empty())
    {
        std::vector<rr> all = j.chain;
        const std::vector<rr> l = with_sigs(links), f = with_sigs(final_set);
        all.insert(all.end(), l.begin(), l.end());
        all.insert(all.end(), f.begin(), f.end());
        // The chain's end is the name the answer is of, as for one a later answer finishes: validation looks for the
        // set asked for there, and a chain within one answer was taken for a negative one with no proof (EDE 12).
        j.target = cur;
        // A set expanded from a wildcard comes with the proof that no closer name exists.
        settle(j, rcode::NOERROR, std::move(all), proof_of(au), now_ms);
        return;
    }
    if (!links.empty())
    {
        j.cnames += static_cast<int>(links.size());
        m_c.cname += links.size();
        if (j.cnames > m_o.max_cname)
        {
            fail(j, ede::other, "a CNAME chain longer than 8", now_ms);
            return;
        }
        const std::vector<rr> l = with_sigs(links);
        j.chain.insert(j.chain.end(), l.begin(), l.end());
        // The chain ends in a name this answer says nothing more of: NXDOMAIN or NODATA there, else resolved anew.
        if (rc == rcode::NXDOMAIN || (plain == links.size() && j.recursive))
        {
            j.target = cur;
            settle(j, rc, j.chain, proof_of(au), now_ms);
            return;
        }
        j.target = cur;
        start(j, now_ms);
        return;
    }
    if (rc == rcode::NXDOMAIN)
    {
        settle(j, rcode::NXDOMAIN, j.chain, proof_of(au), now_ms);
        return;
    }
    if (!j.recursive && !cut.empty())
    {
        follow_referral();
        return;
    }
    // No answer and no referral: NODATA from a server that says so with its SOA, or from a forwarder; or from one that
    // answered the name with records of another type only (an A for an AAAA question), which are not taken and are
    // the name's NODATA, not a lame server's silence.
    const std::vector<rr> soa = soa_of(au);
    const bool other_type = std::any_of(an.begin(), an.end(), [&](const rr& r) {
        return r.owner == cur && in_zone(r) && r.type != j.qtype && r.type != type::CNAME && r.type != type::RRSIG;
    });
    // An AA answer with nothing in it but NS records above the zone, no SOA, is an upward referral -- a lame server
    // (one that no longer serves the zone, or an AAAA-lame one), not the name's NODATA.
    const bool upward = std::any_of(au.begin(), au.end(), [&](const rr& r) {
        return r.type == type::NS && !is_subdomain(r.owner, bailiwick);
    });
    if (!soa.empty() || j.recursive || ((msg[2] & 0x04) && !upward) || other_type)
    {
        settle(j, rcode::NOERROR, j.chain, proof_of(au), now_ms);
        return;
    }
    ++m_c.lame;
    attempt_failed(j, now_ms);
}

void resolver::fail(job& j, uint16_t code, std::string_view why, int64_t now_ms)
{
    ++m_c.servfail;
    finish(j, rcode::SERVFAIL, {}, {}, code, why, false, now_ms);
}

void resolver::finish(job& j, uint8_t rc, const std::vector<rr>& answer, const std::vector<rr>& authority,
                      uint16_t code, std::string_view text, bool cache_it, int64_t now_ms, security sec,
                      const std::vector<rr>* unchecked_answer, const std::vector<rr>* unchecked_auth,
                      uint8_t unchecked_rc)
{
    // What a script's forwarder said is the script's client's, and an answer for a client's network is that network's:
    // neither is anyone else's from the cache.
    if (j.via || !j.ecs.empty())
        cache_it = false;
    resolution r;
    r.rcode = rc;
    r.ede = code;
    r.ede_text = std::string(text);
    r.sec = sec;
    r.ad = sec == security::secure;
    // A client's DNSKEY set is never validated as an answer is (its own trust rests on it): it is secure when the
    // zone's trust, found from its DS, holds this very set.
    const std::string key_name = j.qname;
    std::vector<std::string> key_rdata;
    bool parked = false;
    if (j.qtype == type::DNSKEY && m_o.validate && sec == security::indeterminate && rc == rcode::NOERROR)
    {
        for (const rr& x : answer)
            if (x.type == type::DNSKEY && x.owner == j.qname)
                key_rdata.push_back(x.rdata);
        if (!key_rdata.empty() && keys_trusted(j.qname, key_rdata, now_ms))
        {
            r.sec = security::secure;
            r.ad = true;
            ++m_c.secure;
            key_rdata.clear();
        }
    }
    const auto is_dnssec = [](uint16_t t) { return t == type::RRSIG || t == type::NSEC || t == type::NSEC3; };
    // The sections written after a question for the name asked at offset 12, with the DNSSEC records or without.
    if (!m_write_buf)
        m_write_buf = std::make_unique_for_overwrite<uint8_t[]>(answer_cap);
    const auto write_of = [&](const std::vector<rr>& answer, const std::vector<rr>& authority, bool dnssec,
                              std::string& out, std::vector<uint16_t>& ttl_at, uint16_t& an, uint16_t& ns,
                              uint32_t& ttl) {
        uint8_t* const buf = m_write_buf.get();
        writer w(buf, answer_cap);
        w.put16(0);
        w.put16(0x8180);
        w.put16(1);
        w.put16(0);
        w.put16(0);
        w.put16(0);
        w.put(j.qname.data(), j.qname.size());
        w.offer(j.qname, header_len);
        w.put16(j.qtype);
        w.put16(rclass::IN);
        const size_t qend = w.size();
        ttl = m_o.max_ttl;
        an = ns = 0;
        uint8_t tmp[max_name];
        const auto put = [&](const rr& x, uint32_t t) {
            const size_t at = w.size();
            write_rr(w, x.owner, x.type, t, x.rdata);
            size_t next = 0;
            if (!w.overflowed() && read_name(buf, w.size(), at, tmp, next))
                ttl_at.push_back(static_cast<uint16_t>(next + 4 - qend));
            ttl = std::min(ttl, t);
        };
        for (const rr& x : answer)
            if (dnssec || !is_dnssec(x.type) || x.type == j.qtype)
            {
                put(x, std::min(x.ttl, m_o.max_ttl));
                ++an;
            }
        for (const rr& x : authority)
        {
            if (!dnssec && x.type != type::SOA)
                continue;
            // A negative answer lives as long as the lesser of the SOA's TTL and its minimum (RFC 2308 5).
            uint32_t t = x.ttl;
            if (x.type == type::SOA && x.rdata.size() >= 4)
                t = std::min(t, rd32(reinterpret_cast<const uint8_t*>(x.rdata.data()) + x.rdata.size() - 4));
            put(x, std::min(t, m_o.max_negative_ttl));
            ++ns;
        }
        if (w.overflowed())
            return false;
        out.assign(reinterpret_cast<const char*>(buf) + qend, w.size() - qend);
        return true;
    };
    const auto write = [&](bool dnssec, std::string& out, std::vector<uint16_t>& ttl_at, uint16_t& an, uint16_t& ns,
                           uint32_t& ttl) { return write_of(answer, authority, dnssec, out, ttl_at, an, ns, ttl); };
    uint32_t ttl = 0, ttl_do = 0;
    if (!write(false, r.sections, r.ttl_at, r.an, r.ns, ttl) ||
        !write(true, r.sections_do, r.ttl_at_do, r.an_do, r.ns_do, ttl_do))
    {
        r = resolution{};
        r.rcode = rcode::SERVFAIL;
        r.ede = ede::other;
        r.ede_text = "the answer is too large";
        cache_it = false;
    }
    else
    {
        // A negative answer without an SOA says nothing about how long it holds, so it is not kept.
        r.ttl = (r.an == 0 && r.ns == 0) ? 0 : ttl;
        for (const rr& x : answer)
            if (x.type == type::CNAME)
                r.chain.push_back(x.rdata);
        // A bogus answer's own records, for a client that asked with CD; too large ones are not kept.
        if (unchecked_answer && unchecked_auth)
        {
            std::vector<uint16_t> at, at_do;
            uint32_t t = 0, t_do = 0;
            if (write_of(*unchecked_answer, *unchecked_auth, false, r.sections_cd, at, r.an_cd, r.ns_cd, t) &&
                write_of(*unchecked_answer, *unchecked_auth, true, r.sections_cd_do, at_do, r.an_cd_do, r.ns_cd_do,
                         t_do))
                r.rcode_cd = unchecked_rc;
            else
            {
                r.sections_cd.clear();
                r.sections_cd_do.clear();
            }
        }
    }
    if (cache_it && m_cache && r.ttl > 0)
        keep_answer(j.qname, j.qtype, r, now_ms);
    else if (m_o.validate)
    {
        // Without a DO variant of its own, a DO client is given what there is.
        r.sections_do = r.sections;
        r.ttl_at_do = r.ttl_at;
        r.an_do = r.an;
        r.ns_do = r.ns;
    }
    switch (sec)
    {
        case security::secure: ++m_c.secure; break;
        case security::insecure: ++m_c.insecure; break;
        case security::bogus: ++m_c.bogus; break;
        default: break;
    }
    // A server name looked up for a parent's zone and answered by that very server, reached by the glue its own
    // zone's parent gave: that address is the name's too, beside what the child says (a parent and a child that
    // differ -- the child's own address may be the one that no longer answers).
    const std::optional<server> reached = j.reached;
    std::vector<waiter> ws = std::move(j.waiters);
    // What a step of finding trust is handed outlives the job.
    std::vector<rr> kept_answer, kept_auth;
    if (std::any_of(ws.begin(), ws.end(), [](const waiter& x) { return x.trust_stage != 0; }))
    {
        kept_answer = answer;
        kept_auth = authority;
    }
    if (j.ticket)
    {
        m_io.cancel(j.ticket);
        release(j.ticket);
    }
    m_by_question.erase(j.key);
    m_jobs.erase(j.id);
    // A client's DNSKEY set whose zone's trust is not yet known waits for it, the trust then found (from the cache
    // this answer was just written to), and is given with AD when the trust holds this very set (RFC 4035 3.2.3).
    const auto a_client = [](const waiter& x) { return !x.trust_stage && !x.parent && x.done; };
    if (!key_rdata.empty() && !r.ad && std::any_of(ws.begin(), ws.end(), a_client))
    {
        key_wait kw{key_name, std::move(key_rdata), r, {}, cache_it};
        for (waiter& x : ws)
            if (a_client(x))
                kw.done.push_back(std::move(x.done));
        m_key_waits[key_name].push_back(std::move(kw));
        parked = true;
    }
    for (waiter& x : ws)
        if (x.trust_stage)
            trust_step(x.trust_zone, x.trust_stage, rc, kept_answer, kept_auth, sec, code, now_ms);
        else if (x.parent)
            ns_found(x.parent, x.ns_name, r, now_ms, reached ? &*reached : nullptr);
        else if (x.done)
            x.done(r);
    if (parked && m_key_waits.contains(key_name))
    {
        const trust* t = want_trust(key_name, 0, now_ms);
        const auto slot = m_trust.find(key_name);
        if (t || slot == m_trust.end() || !slot->second || !slot->second->fetching)
            release_keys(key_name, now_ms);
    }
}

void resolver::keep_answer(const std::string& qname, uint16_t qtype, const resolution& r, int64_t now_ms)
{
    const auto keep = [&](uint8_t flags, const std::string& sections, const std::vector<uint16_t>& at, uint16_t an,
                          uint16_t ns) {
        cache::entry_in e;
        e.rcode = r.rcode;
        e.ad = r.ad;
        e.status = static_cast<uint8_t>(r.sec);
        e.an = an;
        e.ns = ns;
        e.sections = sections;
        e.ttl_at = at.data();
        e.ttl_count = static_cast<uint16_t>(at.size());
        e.ttl = r.ttl;
        e.stale = m_o.stale;
        m_cache->insert(cache::key{qname, qtype, rclass::IN, flags}, e, static_cast<uint32_t>(now_ms / 1000));
    };
    keep(0, r.sections, r.ttl_at, r.an, r.ns);
    if (m_o.validate && r.sections_do != r.sections)
        keep(cache::key_do, r.sections_do, r.ttl_at_do, r.an_do, r.ns_do);
}

bool resolver::keys_trusted(const std::string& zone, const std::vector<std::string>& keys, int64_t now_ms) const
{
    const auto t = m_trust.find(zone);
    if (t == m_trust.end() || !t->second || t->second->fetching || t->second->state != security::secure ||
        now_ms >= t->second->expires_ms || t->second->signer != zone || t->second->keys.size() != keys.size())
        return false;
    return std::all_of(keys.begin(), keys.end(), [&](const std::string& k) {
        return std::find(t->second->keys.begin(), t->second->keys.end(), k) != t->second->keys.end();
    });
}

void resolver::release_keys(const std::string& zone, int64_t now_ms)
{
    const auto it = m_key_waits.find(zone);
    if (it == m_key_waits.end())
        return;
    std::vector<key_wait> ws = std::move(it->second);
    m_key_waits.erase(it);
    for (key_wait& kw : ws)
    {
        if (keys_trusted(zone, kw.keys, now_ms))
        {
            kw.r.sec = security::secure;
            kw.r.ad = true;
            ++m_c.secure;
            if (kw.cache_it && m_cache && kw.r.ttl > 0)
                keep_answer(kw.qname, type::DNSKEY, kw.r, now_ms);
        }
        for (done_fn& d : kw.done)
            d(kw.r);
    }
}

void resolver::tick(int64_t now_ms)
{
    std::vector<uint64_t> due;
    for (const auto& [id, j] : m_jobs)
        if ((j->ticket && now_ms >= j->ticket_deadline) || now_ms >= j->b->deadline)
            due.push_back(id);
    // A job waiting for trust has no question out; only its deadline ends it.
    for (const uint64_t id : due)
    {
        job* j = find(id);
        if (!j)
            continue;
        if (now_ms >= j->b->deadline)
        {
            ++m_c.budget;
            fail(*j, ede::no_reachable_authority, "no answer within the question's time", now_ms);
            continue;
        }
        ++m_c.timeouts;
        if (j->ticket)
        {
            zone_timed_out(j->ticket);
            m_infra.timeout(j->servers[j->srv].addrs[j->addr].addr, now_ms);
            if (j->sent_dot)
            {
                ++m_c.dot_failed;
                m_infra.dot_result(j->servers[j->srv].addrs[j->addr].addr, j->sent_quic, false, now_ms);
            }
        }
        if (!case_fallback(*j, now_ms))
            attempt_failed(*j, now_ms);
    }
    wake(now_ms);
}

int64_t resolver::next_deadline() const
{
    int64_t at = 0;
    for (const auto& [id, j] : m_jobs)
    {
        const int64_t d = j->ticket ? std::min(j->ticket_deadline, j->b->deadline) : j->b->deadline;
        if (at == 0 || d < at)
            at = d;
    }
    return at;
}

}   // namespace socketley::dns
