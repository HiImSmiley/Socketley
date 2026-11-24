// What a resolving dns runtime trusts: the root's keys as RFC 5011 follows them (each KSK added after a hold-down,
// revoked by its own signature, missing while it is gone), the anchors of --trust-anchor, and the negative trust
// anchors (RFC 7646) of the nta verb and of the machine's own zones that no parent delegates.
#include "dns_resolve.h"
#include "dns_instance.h"

#include "../../shared/crypto/jws.h"
#include "../../shared/dns/canonical.h"
#include "../../shared/dns/special_use.h"
#include "../../shared/dns/validator.h"
#include "../../shared/dns/wire.h"
#include "../../shared/net/dns_feed.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace socketley::dns
{

namespace
{

constexpr uint16_t flag_sep = 0x0001, flag_revoke = 0x0080;

uint16_t flags_of(std::string_view dnskey)
{
    return dnskey.size() >= 4 ? rd16(reinterpret_cast<const uint8_t*>(dnskey.data())) : 0;
}

// The key's data without its REVOKE bit, which is the same key before and after it revokes itself.
std::string unrevoked(std::string_view dnskey)
{
    std::string k(dnskey);
    if (k.size() >= 2)
        k[1] = static_cast<char>(static_cast<uint8_t>(k[1]) & ~flag_revoke);
    return k;
}

// The DS (digest SHA-256) of `owner`'s key.
std::string ds_of(std::string_view owner, std::string_view dnskey)
{
    std::string ds;
    bytes::append_be16(ds, key_tag(dnskey));
    ds += dnskey.size() >= 4 ? dnskey[3] : '\0';
    ds += static_cast<char>(2);
    ds += jws::sha256(std::string(owner) + std::string(dnskey));
    return ds;
}

const char* state_name(uint8_t s)
{
    static constexpr const char* names[] = {"addpend", "valid", "missing", "revoked"};
    return s < 4 ? names[s] : "?";
}

// The labels of the machine's zones that no parent delegates, which are answered by the runtime that serves them
// and never validated from the root: the special-use names and the TLDs homes and offices use without owning.
bool undelegated(std::string_view wire)
{
    if (classify_special(wire) != special_name::none)
        return true;
    // The top label.
    size_t at = 0, top = 0;
    while (at < wire.size() && wire[at])
    {
        top = at;
        at += 1 + static_cast<uint8_t>(wire[at]);
    }
    const std::string_view tld = wire.substr(top + 1, static_cast<uint8_t>(wire[top]));
    for (std::string_view t : {"lan", "home", "corp", "localdomain", "intranet", "private"})
        if (tld == t)
            return true;
    return false;
}

}   // namespace

bool undelegated_zone(std::string_view wire)
{
    return undelegated(wire);
}

int64_t resolve_role::holddown_s()
{
    return settings::number<int64_t>("SOCKETLEY_DNS_HOLDDOWN_S").value_or(30 * 86400);
}

bool resolve_role::load_trust_anchor(std::string& why)
{
    m_given_root.clear();
    m_given_zones.clear();
    const std::string path = m_owner.get_trust_anchor();
    if (path.empty())
        return true;
    std::string text;
    if (!socketley::read_file(path, text, socketley::read_options{true, size_t(1) << 20, false}))
        return why = "--trust-anchor: " + path + " cannot be read", false;
    std::istringstream lines(text);
    int line_no = 0;
    for (std::string line; std::getline(lines, line);)
    {
        ++line_no;
        if (const size_t c = line.find_first_of(";#"); c != std::string::npos)
            line.resize(c);
        std::istringstream w(line);
        std::vector<std::string> f;
        for (std::string x; w >> x;)
            f.push_back(x);
        if (f.empty())
            continue;
        // owner [ttl] [IN] DS|DNSKEY ...
        size_t i = 1;
        if (i < f.size() && std::all_of(f[i].begin(), f[i].end(), [](char c) { return c >= '0' && c <= '9'; }))
            ++i;
        if (i < f.size() && (f[i] == "IN" || f[i] == "in"))
            ++i;
        const auto bad = [&](const std::string& what) {
            why = "--trust-anchor: " + path + " line " + std::to_string(line_no) + ": " + what;
            return false;
        };
        std::string owner;
        if (!name_from_text(f[0].back() == '.' ? f[0] : f[0] + ".", {}, owner))
            return bad("'" + f[0] + "' is not a name");
        std::string ds;
        if (i + 4 < f.size() && f[i] == "DS")
        {
            unsigned tag = 0, alg = 0, dt = 0;
            std::string digest;
            try
            {
                tag = static_cast<unsigned>(std::stoul(f[i + 1]));
                alg = static_cast<unsigned>(std::stoul(f[i + 2]));
                dt = static_cast<unsigned>(std::stoul(f[i + 3]));
            }
            catch (...)
            {
                return bad("a DS is its key tag, algorithm, digest type and digest");
            }
            std::string hex;
            for (size_t k = i + 4; k < f.size(); ++k)
                hex += f[k];
            if (tag > 65535 || alg > 255 || dt > 255 || !hex_decode(hex, digest) || digest.empty())
                return bad("a DS is its key tag, algorithm, digest type and digest");
            bytes::append_be16(ds, static_cast<uint16_t>(tag));
            ds += static_cast<char>(alg);
            ds += static_cast<char>(dt);
            ds += digest;
        }
        else if (i + 4 < f.size() && f[i] == "DNSKEY")
        {
            unsigned flags = 0, proto = 0, alg = 0;
            try
            {
                flags = static_cast<unsigned>(std::stoul(f[i + 1]));
                proto = static_cast<unsigned>(std::stoul(f[i + 2]));
                alg = static_cast<unsigned>(std::stoul(f[i + 3]));
            }
            catch (...)
            {
                return bad("a DNSKEY is its flags, protocol, algorithm and key");
            }
            std::string b64, key;
            for (size_t k = i + 4; k < f.size(); ++k)
                b64 += f[k];
            if (flags > 65535 || proto != 3 || alg > 255 || !base64::decode(b64, key) || key.empty())
                return bad("a DNSKEY is its flags, protocol 3, algorithm and key in base64");
            std::string rdata;
            bytes::append_be16(rdata, static_cast<uint16_t>(flags));
            rdata += static_cast<char>(proto);
            rdata += static_cast<char>(alg);
            rdata += key;
            ds = ds_of(owner, rdata);
        }
        else
            return bad("a line is a DS or a DNSKEY record");
        if (owner.size() == 1)
            m_given_root.push_back(std::move(ds));
        else
            m_given_zones[owner].push_back(std::move(ds));
    }
    return true;
}

void resolve_role::load_5011()
{
    m_anchors_stamp = stamp_of(anchors_path());
    std::string text;
    if (!socketley::read_file(anchors_path(), text, socketley::read_options{true, size_t(1) << 20, false}))
        return;
    std::vector<anchor_key> keys;
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);)
    {
        std::istringstream w(line);
        std::string st, hex, key;
        int64_t since = 0;
        if (!(w >> st >> since >> hex) || !hex_decode(hex, key) || key.size() < 4)
            continue;
        anchor_key k;
        k.dnskey = std::move(key);
        k.since = since;
        if (st == "valid")
            k.st = anchor_key::state::valid;
        else if (st == "missing")
            k.st = anchor_key::state::missing;
        else if (st == "revoked")
            k.st = anchor_key::state::revoked;
        else
            k.st = anchor_key::state::addpend;
        keys.push_back(std::move(k));
    }
    m_5011 = std::move(keys);
}

void resolve_role::save_5011() const
{
    std::string out = "# RFC 5011 state of the root's keys: state, since (unix s), DNSKEY data in hex\n";
    for (const auto& k : m_5011)
        out += std::string(state_name(static_cast<uint8_t>(k.st))) + " " + std::to_string(k.since) + " " +
               hex_encode(k.dnskey.data(), k.dnskey.size()) + "\n";
    std::string why;
    if (!socketley::replace_file(anchors_path(), out, socketley::durability::data_and_dir, &why))
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the root's key state could not be kept: " + why).c_str());
}

void resolve_role::root_keys(const std::vector<std::string>& keys, const std::vector<std::string>& sigs, uint32_t ttl)
{
    const int64_t now = wall::now_sec();
    // Asked again within half the set's TTL, an hour at least and 15 days at most (RFC 5011 2.3), and within half the
    // hold-down, so a test's short one is seen through.
    const int64_t every_s = std::min<int64_t>(std::clamp<int64_t>(ttl / 2, 3600, 15 * 86400), std::max<int64_t>(holddown_s() / 2, 1));
    m_root_refresh_ms = now_ms() + every_s * 1000;
    // Shard 0 keeps the state; the others take what it writes.
    if (!m_lists_leader)
        return;
    bool changed = false;
    std::vector<bool> seen(m_5011.size(), false);
    // The key tags that signed the set, for a revocation's own signature.
    std::vector<uint16_t> signers;
    for (const auto& s : sigs)
        if (s.size() >= 18)
            signers.push_back(rd16(reinterpret_cast<const uint8_t*>(s.data()) + 16));
    const bool first = m_5011.empty();
    for (const std::string& k : keys)
    {
        const uint16_t fl = flags_of(k);
        if (!(fl & flag_sep))
            continue;
        const std::string base = unrevoked(k);
        auto it = std::find_if(m_5011.begin(), m_5011.end(), [&](const anchor_key& a) { return unrevoked(a.dnskey) == base; });
        if (fl & flag_revoke)
        {
            // Revoked only by its own signature over the set (RFC 5011 2.1).
            const bool self = std::find(signers.begin(), signers.end(), key_tag(k)) != signers.end();
            if (it != m_5011.end() && self && it->st != anchor_key::state::revoked)
            {
                it->st = anchor_key::state::revoked;
                it->since = now;
                it->dnskey = k;
                changed = true;
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the root's key " + std::to_string(key_tag(base)) +
                          " revoked itself").c_str());
            }
            if (it != m_5011.end())
                seen[static_cast<size_t>(it - m_5011.begin())] = true;
            continue;
        }
        if (it == m_5011.end())
        {
            // The first set seen is trusted as the anchors it was validated by vouch for it; a key new after that waits.
            anchor_key a;
            a.dnskey = k;
            a.since = now;
            a.st = first && std::any_of(m_base_anchors.begin(), m_base_anchors.end(),
                                        [&](const std::string& ds) { return ds == ds_of(std::string(1, '\0'), k); })
                       ? anchor_key::state::valid
                       : anchor_key::state::addpend;
            m_5011.push_back(std::move(a));
            seen.push_back(true);
            changed = true;
            continue;
        }
        const size_t i = static_cast<size_t>(it - m_5011.begin());
        seen[i] = true;
        if (it->st == anchor_key::state::addpend && now - it->since >= holddown_s())
        {
            it->st = anchor_key::state::valid;
            it->since = now;
            changed = true;
            LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": the root's key " + std::to_string(key_tag(k)) +
                      " is trusted after its hold-down").c_str());
        }
        else if (it->st == anchor_key::state::missing)
        {
            it->st = anchor_key::state::valid;
            it->since = now;
            changed = true;
        }
    }
    for (size_t i = 0; i < m_5011.size(); ++i)
    {
        if (seen[i])
            continue;
        anchor_key& a = m_5011[i];
        if (a.st == anchor_key::state::addpend)
        {
            a.since = -1;   // gone before its hold-down ended: forgotten
            changed = true;
        }
        else if (a.st == anchor_key::state::valid)
        {
            a.st = anchor_key::state::missing;
            a.since = now;
            changed = true;
        }
        else if (a.st == anchor_key::state::revoked && now - a.since >= holddown_s())
        {
            a.since = -1;   // RFC 5011's Removed: kept no longer
            changed = true;
        }
    }
    std::erase_if(m_5011, [](const anchor_key& a) { return a.since < 0; });
    if (!changed)
        return;
    save_5011();
    m_anchors_stamp = stamp_of(anchors_path());
    apply_trust();
    std::string j = "{\"keys\":[";
    for (size_t i = 0; i < m_5011.size(); ++i)
        j += std::string(i ? "," : "") + "{\"tag\":" + std::to_string(key_tag(unrevoked(m_5011[i].dnskey))) +
             ",\"state\":\"" + state_name(static_cast<uint8_t>(m_5011[i].st)) + "\",\"since\":" +
             std::to_string(m_5011[i].since) + "}";
    event("anchors", j + "]}");
}

void resolve_role::load_ntas()
{
    m_nta_stamp = stamp_of(nta_path());
    m_ntas.clear();
    std::string text;
    if (!socketley::read_file(nta_path(), text, socketley::read_options{true, size_t(1) << 20, false}))
        return;
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);)
    {
        std::istringstream w(line);
        std::string zone, wire;
        int64_t until = 0;
        if (!(w >> zone >> until) || !name_from_text(zone.back() == '.' ? zone : zone + ".", {}, wire))
            continue;
        m_ntas.emplace_back(std::move(wire), until);
    }
}

void resolve_role::follow_trust()
{
    if (!m_resolver)
        return;
    bool again = false;
    if (!m_lists_leader && !(stamp_of(anchors_path()) == m_anchors_stamp))
    {
        load_5011();
        again = true;
    }
    if (!(stamp_of(nta_path()) == m_nta_stamp))
    {
        load_ntas();
        again = true;
    }
    if (again)
        apply_trust();
    // The root's keys asked for again when they are due, so a rollover is seen with no question to bring it.
    if (m_lists_leader && m_resolver->options().validate && m_root_refresh_ms && now_ms() >= m_root_refresh_ms)
    {
        m_root_refresh_ms = now_ms() + 3600 * 1000;
        // RFC 5011 2.3's active refresh: the set asked for, checked against the anchors in force and taken as the
        // state of each key, whatever the validator still holds of the root's trust from before.
        m_resolver->resolve(std::string_view("\0", 1), type::DNSKEY,
                            [this](const resolution& r) {
                                if (!m_stopped)
                                    take_refreshed_root_keys(r);
                            },
                            now_ms());
        // RFC 8145 5: which root keys this resolver trusts, told to the root as a question of type NULL for
        // _ta-<tag>[-<tag>...], the tags in lower case hex and ascending; the answer (NXDOMAIN) is of no use.
        std::vector<uint16_t> tags;
        for (const auto& ds : m_resolver->options().anchors)
            if (ds.size() >= 2)
                tags.push_back(rd16(reinterpret_cast<const uint8_t*>(ds.data())));
        std::sort(tags.begin(), tags.end());
        tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
        if (!tags.empty())
        {
            std::string label = "_ta";
            char hex[6];
            for (const uint16_t t : tags)
            {
                std::snprintf(hex, sizeof hex, "-%04x", t);
                label += hex;
            }
            std::string wire;
            if (label.size() <= max_label && name_from_text(label + ".", {}, wire))
                m_resolver->resolve(wire, 10, [](const resolution&) {}, now_ms());
        }
        arm_timer();
    }
}

void resolve_role::apply_trust()
{
    if (!m_resolver)
        return;
    std::vector<std::string> root;
    for (const auto& k : m_5011)
        if (k.st == anchor_key::state::valid || k.st == anchor_key::state::missing)
            root.push_back(ds_of(std::string(1, '\0'), k.dnskey));
    if (root.empty())
        root = m_base_anchors;
    root.insert(root.end(), m_given_root.begin(), m_given_root.end());
    std::vector<std::pair<std::string, int64_t>> nta = m_ntas;
    for (const auto& z : dns_feed::read_zones())
    {
        std::string w;
        if (z.runtime != m_owner.get_name() && name_from_text(z.origin.back() == '.' ? z.origin : z.origin + ".", {}, w) &&
            undelegated(w))
            nta.emplace_back(std::move(w), 0);
    }
    m_resolver->set_trust(std::move(root), m_given_zones, std::move(nta));
}

void resolve_role::take_refreshed_root_keys(const resolution& r)
{
    if (r.rcode != rcode::NOERROR || !m_resolver)
        return;
    // The sections behind a question for the root's DNSKEY, as the answer gave them, read back as a message.
    const bool with_sigs = !r.sections_do.empty();
    std::string m(header_len, '\0');
    m[5] = 1;
    wr16(reinterpret_cast<uint8_t*>(m.data()) + 6, with_sigs ? r.an_do : r.an);
    wr16(reinterpret_cast<uint8_t*>(m.data()) + 8, with_sigs ? r.ns_do : r.ns);
    m += std::string("\0\0\x30\0\x01", 5);
    m += with_sigs ? r.sections_do : r.sections;
    record_reader rd(reinterpret_cast<const uint8_t*>(m.data()), m.size());
    record_view v;
    std::vector<std::string> keys, sigs;
    uint32_t ttl = UINT32_MAX;
    while (rd.next(v))
    {
        if (v.section != 0 || v.owner_len != 1)
            continue;
        const std::string data(reinterpret_cast<const char*>(rd.rdata(v)), v.rdlen);
        if (v.type == type::DNSKEY)
        {
            keys.push_back(data);
            ttl = std::min(ttl, v.ttl);
        }
        else if (v.type == type::RRSIG && v.rdlen >= 2 && rd16(rd.rdata(v)) == type::DNSKEY)
            sigs.push_back(data);
    }
    if (keys.empty() || sigs.empty())
        return;
    validation_budget b;
    if (validate_dnskeys(std::string_view("\0", 1), keys, sigs, m_resolver->options().anchors,
                         static_cast<uint32_t>(wall::now_sec()), b)
            .state == security::secure)
        root_keys(keys, sigs, ttl);
}

std::string resolve_role::anchors_text() const
{
    std::string out;
    if (!m_resolver || !m_resolver->options().validate)
        return "validation is off\n";
    if (m_5011.empty())
        for (const auto& ds : m_base_anchors)
            out += ".\tDS " + std::to_string(rd16(reinterpret_cast<const uint8_t*>(ds.data()))) + "\tbuilt in\n";
    const int64_t now = wall::now_sec();
    for (const auto& k : m_5011)
    {
        out += ".\tKSK " + std::to_string(key_tag(unrevoked(k.dnskey))) + "\t" + state_name(static_cast<uint8_t>(k.st));
        if (k.st == anchor_key::state::addpend)
            out += ", trusted in " + std::to_string(std::max<int64_t>(0, k.since + holddown_s() - now)) + " s";
        else
            out += " since " + std::to_string(k.since);
        out += "\n";
    }
    for (const auto& ds : m_given_root)
        out += ".\tDS " + std::to_string(rd16(reinterpret_cast<const uint8_t*>(ds.data()))) + "\t--trust-anchor\n";
    for (const auto& [zone, list] : m_given_zones)
        for (const auto& ds : list)
            out += to_text(zone) + "\tDS " + std::to_string(rd16(reinterpret_cast<const uint8_t*>(ds.data()))) +
                   "\t--trust-anchor\n";
    for (const auto& [zone, until] : m_resolver->options().nta)
        out += to_text(zone) + "\tnegative" +
               (until ? " until " + std::to_string(until) : std::string(", the machine's own undelegated zone")) + "\n";
    return out;
}

}   // namespace socketley::dns
