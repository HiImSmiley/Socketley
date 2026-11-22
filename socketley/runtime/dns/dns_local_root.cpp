// The root zone of its own (RFC 8806, --local-root): transferred by shard 0 once a day from the root's transfer
// servers, believed only when its ZONEMD (RFC 8976, SIMPLE over SHA-384 or SHA-512) matches every record and the
// ZONEMD and the root's keys verify under the anchors in force, kept in a file every shard loads into the
// authoritative zone table, and asked through answer() in place of the root's servers until its SOA expire runs out.
#include "dns_resolve.h"
#include "dns_instance.h"
#include "dns_answer.h"

#include "../../shared/dns/canonical.h"
#include "../../shared/dns/validator.h"
#include "../../shared/dns/wire.h"
#include "../../shared/dns/xfr_client.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>

namespace socketley::dns
{

namespace
{

constexpr uint16_t type_zonemd = 63;
constexpr char root_magic[8] = {'S', 'K', 'R', 'O', 'O', 'T', '0', '1'};

// The root's transfer servers (RFC 8806 B), the ICANN ones first; SOCKETLEY_DNS_ROOT_XFR names others (a lab's).
std::vector<std::string> transfer_servers()
{
    if (const char* s = settings::text("SOCKETLEY_DNS_ROOT_XFR"))
    {
        std::vector<std::string> out;
        for (std::string_view rest = s; !rest.empty();)
        {
            const size_t c = rest.find(',');
            out.emplace_back(rest.substr(0, c));
            rest = c == std::string_view::npos ? std::string_view{} : rest.substr(c + 1);
        }
        return out;
    }
    return {"192.0.47.132", "192.0.32.132", "199.9.14.201", "192.33.4.12", "199.7.91.13", "192.5.5.241", "192.112.36.4",
            "193.0.14.129", "2620:0:2830:202::132", "2620:0:2d0:202::132"};
}

uint32_t soa_field(const xfr::record& soa, int which)
{
    // Two names, then serial, refresh, retry, expire, minimum.
    size_t at = 0;
    for (int n = 0; n < 2; ++n)
    {
        while (at < soa.rdata.size() && soa.rdata[at])
            at += 1 + static_cast<uint8_t>(soa.rdata[at]);
        ++at;
    }
    if (at + 20 > soa.rdata.size())
        return 0;
    return rd32(reinterpret_cast<const uint8_t*>(soa.rdata.data()) + at + 4 * which);
}

// RFC 8976 3.3: the digest of every record but the apex ZONEMD and its signature, in canonical order, each in its
// canonical form, duplicates once.
std::string zone_digest(const std::vector<xfr::record>& recs, uint8_t alg)
{
    std::vector<const xfr::record*> order;
    order.reserve(recs.size());
    for (const auto& r : recs)
    {
        const bool apex = r.owner.size() == 1;
        if (apex && r.type == type_zonemd)
            continue;
        if (apex && r.type == type::RRSIG && r.rdata.size() >= 2 &&
            rd16(reinterpret_cast<const uint8_t*>(r.rdata.data())) == type_zonemd)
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
    if (!ctx || EVP_DigestInit_ex(ctx, alg == 2 ? EVP_sha512() : EVP_sha384(), nullptr) != 1)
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

// The transferred zone believed or not: its ZONEMD over its records, and the ZONEMD and the root's keys under the
// anchors; false with why.
bool verify_root(const std::vector<xfr::record>& recs, const std::vector<std::string>& anchors, std::string& why)
{
    const xfr::record* soa = nullptr;
    std::vector<std::string> keys, key_sigs, zonemd, zonemd_sigs;
    for (const auto& r : recs)
    {
        if (r.owner.size() != 1)
            continue;
        if (r.type == type::SOA)
            soa = &r;
        else if (r.type == type::DNSKEY)
            keys.push_back(r.rdata);
        else if (r.type == type_zonemd)
            zonemd.push_back(r.rdata);
        else if (r.type == type::RRSIG && r.rdata.size() >= 2)
        {
            const uint16_t covered = rd16(reinterpret_cast<const uint8_t*>(r.rdata.data()));
            if (covered == type::DNSKEY)
                key_sigs.push_back(r.rdata);
            else if (covered == type_zonemd)
                zonemd_sigs.push_back(r.rdata);
        }
    }
    if (!soa)
        return why = "the zone has no SOA", false;
    const uint32_t serial = soa_field(*soa, 0);
    bool digested = false;
    for (const auto& z : zonemd)
    {
        // serial(4) scheme(1) algorithm(1) digest
        if (z.size() < 6 + 48)
            continue;
        const auto* p = reinterpret_cast<const uint8_t*>(z.data());
        if (rd32(p) != serial || p[4] != 1 || (p[5] != 1 && p[5] != 2))
            continue;
        const std::string want = zone_digest(recs, p[5]);
        if (!want.empty() && want == z.substr(6))
        {
            digested = true;
            break;
        }
        return why = "its ZONEMD does not match its records", false;
    }
    if (!digested)
        return why = "it carries no ZONEMD of its serial this resolver can check", false;
    const uint32_t now = static_cast<uint32_t>(wall::now_sec());
    validation_budget b;
    if (validate_dnskeys(std::string_view("\0", 1), keys, key_sigs, anchors, now, b).state != security::secure)
        return why = "its keys do not verify under the trust anchors", false;
    validation_budget b2;
    const rrset_view set{std::string_view("\0", 1), type_zonemd, rclass::IN, &zonemd};
    if (validate_rrset(set, zonemd_sigs, keys, std::string_view("\0", 1), now, b2).state != security::secure)
        return why = "its ZONEMD's signature does not verify", false;
    return true;
}

std::string zone_file(const std::vector<xfr::record>& recs)
{
    std::string f(root_magic, sizeof root_magic);
    bytes::append_be32(f, static_cast<uint32_t>(recs.size()));
    for (const auto& r : recs)
    {
        bytes::append_be16(f, static_cast<uint16_t>(r.owner.size()));
        f += r.owner;
        bytes::append_be16(f, r.type);
        bytes::append_be16(f, r.rclass);
        bytes::append_be32(f, r.ttl);
        bytes::append_be32(f, static_cast<uint32_t>(r.rdata.size()));
        f += r.rdata;
    }
    return f;
}

bool read_zone_file(std::string_view f, std::vector<xfr::record>& out)
{
    if (f.size() < 12 || f.substr(0, 8) != std::string_view(root_magic, 8))
        return false;
    const auto* p = reinterpret_cast<const uint8_t*>(f.data());
    const uint32_t n = rd32(p + 8);
    size_t at = 12;
    out.clear();
    out.reserve(std::min<uint32_t>(n, 1u << 20));
    for (uint32_t i = 0; i < n; ++i)
    {
        if (at + 2 > f.size())
            return false;
        const uint16_t ol = rd16(p + at);
        if (at + 2 + ol + 12 > f.size())
            return false;
        xfr::record r;
        r.owner.assign(f.substr(at + 2, ol));
        at += 2 + ol;
        r.type = rd16(p + at);
        r.rclass = rd16(p + at + 2);
        r.ttl = rd32(p + at + 4);
        const uint32_t rl = rd32(p + at + 8);
        at += 12;
        if (rl > f.size() - at)
            return false;
        r.rdata.assign(f.substr(at, rl));
        at += rl;
        out.push_back(std::move(r));
    }
    return at == f.size();
}

}   // namespace

void resolve_role::load_root()
{
    m_root_stamp = stamp_of(root_zone_path());
    std::string f;
    std::vector<xfr::record> recs;
    if (!socketley::read_file(root_zone_path(), f, socketley::read_options{true, size_t(64) << 20, true}) ||
        !read_zone_file(f, recs))
        return;
    auto z = std::make_shared<zone>();
    z->origin.assign(1, '\0');
    uint32_t expire = 0;
    for (auto& r : recs)
    {
        node& nd = z->names[r.owner];
        if (r.type == type::RRSIG && r.rdata.size() >= 2)
        {
            const uint16_t covered = rd16(reinterpret_cast<const uint8_t*>(r.rdata.data()));
            auto it = std::find_if(nd.sigs.begin(), nd.sigs.end(), [&](const rrset& s) { return s.type == covered; });
            if (it == nd.sigs.end())
                it = nd.sigs.insert(nd.sigs.end(), rrset{covered, r.ttl, {}});
            it->rdata.push_back(std::move(r.rdata));
            continue;
        }
        if (r.type == type::NSEC)
            z->chain.push_back(r.owner);
        if (r.type == type::NS && r.owner.size() > 1)
        {
            nd.cut = true;
            z->has_cuts = true;
        }
        if (r.type == type::SOA && r.owner.size() == 1)
        {
            z->serial = soa_field(r, 0);
            expire = soa_field(r, 3);
            z->negative_ttl = std::min(r.ttl, soa_field(r, 4));
        }
        auto it = std::find_if(nd.sets.begin(), nd.sets.end(), [&](const rrset& s) { return s.type == r.type; });
        if (it == nd.sets.end())
            it = nd.sets.insert(nd.sets.end(), rrset{r.type, r.ttl, {}});
        it->rdata.push_back(std::move(r.rdata));
        ++z->records;
    }
    std::sort(z->chain.begin(), z->chain.end(), [](const std::string& a, const std::string& b) { return canonical_less(a, b); });
    z->dnssec = true;
    // Used for the SOA's expire after it was transferred (the file's time), and not a moment past it (RFC 8806 3).
    const int64_t transferred = m_root_stamp.mtime_ns / 1000000000;
    m_root_until_s = transferred + expire;
    if (expire == 0 || wall::now_sec() >= m_root_until_s)
    {
        m_root_zone.reset();
        m_root_set.zones.clear();
        return;
    }
    m_root_zone = z;
    m_root_set.zones = {z};
}

void resolve_role::follow_root()
{
    if (!m_owner.get_local_root() || !m_resolver)
        return;
    if (!(stamp_of(root_zone_path()) == m_root_stamp))
        load_root();
    // Past its expire: the root's servers are asked again until a fresh one is in.
    if (m_root_zone && wall::now_sec() >= m_root_until_s)
    {
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the local root zone is past its expire; the root's "
                  "servers are asked until a new one is transferred").c_str());
        m_root_zone.reset();
        m_root_set.zones.clear();
    }
    if (!m_lists_leader || m_root_busy || m_root_next_ms == 0 || now_ms() < m_root_next_ms)
        return;
    m_root_busy = true;
    const std::string path = root_zone_path();
    const std::vector<std::string> anchors = m_resolver->options().anchors;
    auto status = std::make_shared<std::string>();
    auto ok = std::make_shared<bool>(false);
    off_loop(
        [path, anchors, status, ok](bool&) -> std::string {
            std::string why;
            for (const std::string& s : transfer_servers())
            {
                server sv;
                if (!parse_server_address(s, 53, sv))
                    continue;
                std::vector<xfr::record> recs;
                xfr::limits lim;
                lim.timeout_s = 300;
                if (!xfr::axfr(sv.addr, std::string_view("\0", 1), nullptr, lim, recs, why))
                {
                    *status = s + ": " + why;
                    continue;
                }
                if (!verify_root(recs, anchors, why))
                {
                    *status = s + ": the zone is refused, " + why;
                    continue;
                }
                if (!socketley::replace_file(path, zone_file(recs), socketley::durability::data, &why))
                {
                    *status = "the zone could not be kept: " + why;
                    return std::string();
                }
                *status = "transferred from " + s + ", " + std::to_string(recs.size()) + " records";
                *ok = true;
                return std::string();
            }
            return std::string();
        },
        [this, status, ok](std::string) {
            m_root_busy = false;
            m_root_status = *status;
            // Again in a day; within the hour after a failure.
            m_root_next_ms = now_ms() + (*ok ? 86400 : 3600) * int64_t(1000);
            if (*ok)
            {
                ++m_c.root_transfers;
                load_root();
            }
            else
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the local root zone: " + *status).c_str());
        });
}

bool resolve_role::root_answer(uint64_t ticket, const server& to, const uint8_t* query, size_t len, bool tcp)
{
    if (to.kind != upstream_kind::plain)
        return false;
    bool is_root = false;
    for (const server& r : m_resolver->options().root)
        if (r.len == to.len && std::memcmp(&r.addr, &to.addr, to.len) == 0)
            is_root = true;
    if (!is_root)
        return false;
    std::string out(tcp ? max_message : 4096, '\0');
    answer_meta meta;
    const size_t n = answer(m_root_set, query, len, reinterpret_cast<uint8_t*>(out.data()), out.size(), tcp, false, meta);
    if (n == 0 || meta.dropped)
        return false;
    out.resize(n);
    m_root_answers.emplace_back(ticket, std::move(out));
    ++m_c.local_root;
    return true;
}

void resolve_role::hand_root_answers()
{
    // Handed over a turn after they were made, since the resolver asked from within its own call.
    while (!m_root_answers.empty() && m_resolver && !m_stopped)
    {
        std::vector<std::pair<uint64_t, std::string>> now;
        now.swap(m_root_answers);
        for (auto& [ticket, msg] : now)
            m_resolver->answer(ticket, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), now_ms());
    }
}

}   // namespace socketley::dns
