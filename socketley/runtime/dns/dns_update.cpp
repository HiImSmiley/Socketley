#include "dns_update.h"
#include "dns_zone.h"

#include "../../shared/crypto/jws.h"
#include "../../shared/crypto/service_keys.h"
#include "../../shared/dns/text.h"
#include "../../shared/dns/tsig.h"
#include "../../shared/dns/wire.h"
#include "../../shared/net/dns_feed.h"
#include "../../shared/net/scoped_fd.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/wall_clock.h"

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <sstream>
#include <vector>

namespace socketley::dns
{

namespace
{

constexpr uint8_t rc_notauth = 9, rc_notzone = 10;
constexpr std::string_view acme_label{"\x0f_acme-challenge", 16};

bool below_or_is(std::string_view name, std::string_view zone)
{
    if (name.size() < zone.size() || name.substr(name.size() - zone.size()) != zone)
        return false;
    if (name.size() == zone.size())
        return true;
    for (size_t at = 0; at < name.size() && name[at];)
    {
        at += 1 + static_cast<uint8_t>(name[at]);
        if (name.size() - at == zone.size())
            return true;
    }
    return false;
}

std::string without_dot(std::string t)
{
    if (!t.empty() && t.back() == '.')
        t.pop_back();
    return t;
}

// The challenge file of a name and value, so a later delete finds what an add wrote.
std::string token_of(std::string_view name, std::string_view value)
{
    const std::string h = jws::sha256(std::string(name) + '\n' + std::string(value));
    return "upd-" + hex_encode(h.data(), 8);
}

struct change
{
    enum class op : uint8_t { add, del_rr, del_set, del_name } what{op::add};
    std::string owner;   // wire, lower case
    uint16_t type{0};
    uint32_t ttl{0};
    std::string value;   // a TXT's text joined, for a challenge
    std::string line;    // a master-file line, for an admin's record
    bool challenge{false};
};

// The challenge files in the feed, as "<name> <value>" lines, by path.
std::vector<std::pair<std::string, std::string>> challenges()
{
    std::vector<std::pair<std::string, std::string>> out;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(dns_feed::dir(), ec), end; !ec && it != end; it.increment(ec))
        if (it->path().filename().string().starts_with("acme-"))
        {
            std::string text;
            if (socketley::read_file(it->path().string(), text, socketley::read_options{true, 4096, false}))
                out.emplace_back(it->path().string(), text.substr(0, text.find('\n')));
        }
    return out;
}

// How many challenge files the feed holds, counted by name alone.
size_t challenge_count()
{
    size_t n = 0;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(dns_feed::dir(), ec), end; !ec && it != end; it.increment(ec))
        n += it->path().filename().string().starts_with("acme-");
    return n;
}

std::string response(const uint8_t* q, size_t zone_end, uint8_t rc)
{
    std::string r(reinterpret_cast<const char*>(q), zone_end);
    auto* h = reinterpret_cast<uint8_t*>(r.data());
    h[2] = static_cast<uint8_t>(0x80 | (5 << 3));
    h[3] = rc;
    wr16(h + 4, 1);
    wr16(h + 6, 0);
    wr16(h + 8, 0);
    wr16(h + 10, 0);
    return r;
}

// A type that names no record of its own, which RFC 2136 3.4.1.2 lets no update add.
bool meta_type(uint16_t t)
{
    return t == 0 || t == type::OPT || (t >= 249 && t <= 254);
}

}   // namespace

const tsig::key* update_keys::find(const std::string& path, std::string_view owner, int64_t now_s)
{
    if (path != m_path || now_s != m_looked)
    {
        struct stat st{};
        const bool there = !path.empty() && ::stat(path.c_str(), &st) == 0;
        const bool same = path == m_path && there && m_size == st.st_size && m_ino == st.st_ino &&
                          m_mtime.tv_sec == st.st_mtim.tv_sec && m_mtime.tv_nsec == st.st_mtim.tv_nsec;
        m_looked = now_s;
        if (!same)
        {
            m_path = path;
            m_keys.clear();
            m_size = there ? st.st_size : -1;
            m_ino = there ? st.st_ino : 0;
            m_mtime = there ? st.st_mtim : timespec{};
            std::vector<socketley::service_key> keys;
            if (std::string text, why;
                there && socketley::read_file(path, text, socketley::read_options{true, size_t(1) << 20, false}) &&
                socketley::parse_service_keys(text, 16, keys, why))
                for (auto& k : keys)
                {
                    entry e;
                    if (!name_from_text(k.name + ".", {}, e.key.name))
                        continue;
                    e.key.secret = std::move(k.secret);
                    e.admin = k.admin;
                    m_keys.push_back(std::move(e));
                }
        }
    }
    for (const entry& e : m_keys)
        if (e.key.name == owner)
            return &e.key;
    return nullptr;
}

bool update_keys::admin(const tsig::key& k) const
{
    for (const entry& e : m_keys)
        if (&e.key == &k)
            return e.admin;
    return false;
}

size_t answer_update(const zone_set& zones, std::string_view runtime, update_keys& keys, const std::string& keys_path,
                     const uint8_t* q, size_t len, uint8_t* out, size_t cap, update_said& log)
{
    std::string& said = log.text;
    if (!is_update(q, len) || (q[2] & 0x80) || rd16(q + 4) != 1)
        return 0;
    uint8_t zname[max_name];
    size_t zone_end = 0;
    const size_t zl = read_name(q, len, header_len, zname, zone_end);
    if (zl == 0 || zone_end + 4 > len)
        return 0;
    zone_end += 4;
    const std::string zone_wire(reinterpret_cast<const char*>(zname), zl);
    const auto finish = [&](std::string r) -> size_t {
        if (r.size() > cap)
            return 0;
        std::memcpy(out, r.data(), r.size());
        return r.size();
    };
    const std::string zone_text = without_dot(to_text(zone_wire));
    const zone* z = zones.find(zone_wire);
    if (!z || z->origin != zone_wire || rd16(q + zone_end - 4) != type::SOA)
    {
        said = "update for " + zone_text + " refused: not a zone of this runtime";
        return finish(response(q, zone_end, rc_notauth));
    }

    // The keys of --keys, a secret's bytes the HMAC key, found by the name the TSIG gives; an UPDATE with no TSIG asks
    // for none.
    // One reading of the clock, so the keys are looked at once for this UPDATE and the key found stays where it is.
    const int64_t now = wall::now_sec();
    const tsig::request_check rc =
        tsig::verify_request(q, len, [&](std::string_view owner) { return keys.find(keys_path, owner, now); }, now);
    if (!rc.present)
    {
        said = "update for " + zone_text + " refused: not signed (TSIG)";
        return finish(response(q, zone_end, rcode::REFUSED));
    }
    if (rc.error)
    {
        said = "update for " + zone_text + " refused: TSIG " +
               (rc.error == tsig::badkey ? "key unknown" : rc.error == tsig::badsig ? "signature wrong" : "time off");
        std::string r = response(q, zone_end, rc_notauth);
        // BADKEY and BADSIG name back the key the request named, with no MAC; BADTIME is signed with it (RFC 8945 5.3.2).
        tsig::key named;
        named.name = rc.key_name;
        tsig::sign_response(r, rc.used ? *rc.used : named, rc.mac, wall::now_sec(), rc.error, rc.key_name, rc.alg);
        return finish(std::move(r));
    }
    const tsig::key& key = *rc.used;
    const std::string key_text = without_dot(to_text(key.name));
    const bool admin = keys.admin(key);
    log.proven = true;
    const auto signed_answer = [&](uint8_t code) {
        std::string r = response(q, zone_end, code);
        tsig::sign_response(r, key, rc.mac, wall::now_sec(), 0, {}, rc.alg);
        return finish(std::move(r));
    };
    if (rd16(q + 6) != 0)
    {
        said = "update for " + zone_text + " by " + key_text + " refused: prerequisites are not taken";
        return signed_answer(rcode::REFUSED);
    }

    // The update section, every record checked before any is applied (RFC 2136 3.4: all or nothing).
    std::vector<change> changes;
    // Read up to the TSIG; the header still counts it, so the walk stops at the update section's end.
    record_reader rr(q, rc.start);
    record_view r;
    const uint16_t updates = rd16(q + 8);
    while (changes.size() < updates && rr.next(r))
    {
        if (r.section != 1)
            continue;
        change c;
        c.owner.assign(r.owner_name());
        c.type = r.type;
        c.ttl = r.ttl;
        if (!below_or_is(c.owner, zone_wire))
        {
            said = "update for " + zone_text + " by " + key_text + " refused: " + without_dot(to_text(c.owner)) +
                   " is outside the zone";
            return signed_answer(rc_notzone);
        }
        // A challenge is a TXT record, or the whole name deleted (class and type ANY): ANY in another class is none,
        // and went to the admin's records.
        c.challenge = c.owner.starts_with(acme_label) &&
                      (c.type == type::TXT || (c.type == type::ANY && r.rclass == rclass::ANY));
        if (!admin && !c.challenge)
        {
            said = "update for " + zone_text + " by " + key_text + " refused: a key without admin changes TXT records "
                   "of _acme-challenge names alone, not " + without_dot(to_text(c.owner)) + " " + type_text(c.type);
            return signed_answer(rcode::REFUSED);
        }
        // RFC 2136 3.4.1.2: no record of a meta type is added or deleted, a set or a name is deleted with no data,
        // and a deletion carries no TTL.
        const bool well_formed =
            r.rclass == rclass::IN     ? !meta_type(c.type) && c.type != type::ANY
            : r.rclass == rclass::NONE ? !meta_type(c.type) && c.type != type::ANY && c.ttl == 0
            : r.rclass == rclass::ANY  ? !meta_type(c.type) && c.ttl == 0 && r.rdlen == 0
                                       : false;
        if (!well_formed)
        {
            said = "update for " + zone_text + " by " + key_text + " refused: " + without_dot(to_text(c.owner)) + " " +
                   type_text(c.type) + " is no record an update adds or deletes";
            return signed_answer(rcode::FORMERR);
        }
        if (r.rclass == rclass::IN)
            c.what = change::op::add;
        else if (r.rclass == rclass::NONE)
            c.what = change::op::del_rr;
        else
            c.what = c.type == type::ANY ? change::op::del_name : change::op::del_set;
        if (c.challenge && r.type == type::TXT && r.rdlen)
            c.value = character_strings(rr.rdata(r), r.rdlen);
        if (!c.challenge || c.type != type::TXT)
            c.line = without_dot(to_text(c.owner)) + ". " + std::to_string(c.ttl ? c.ttl : 300) + " IN " +
                     type_text(c.type) + " " + rdata_text(rr, r);
        changes.push_back(std::move(c));
    }
    if (changes.size() != updates)
        return signed_answer(rcode::FORMERR);

    // Applied: challenges to the feed as `acme issue` writes them, an admin's records to records-update-<runtime>.
    std::string done;
    std::vector<std::pair<std::string, std::string>> feed;
    bool feed_read = false;
    std::vector<std::string> lines;
    bool records_read = false, records_changed = false;
    const std::string records_name = "update-" + std::string(runtime);
    const std::string records_path = dns_feed::dir() + "/records-" + records_name;
    scoped_fd lock;
    for (const change& c : changes)
    {
        const std::string owner_text = without_dot(to_text(c.owner));
        if (c.challenge && (c.type == type::TXT || c.what == change::op::del_name))
        {
            const std::string name = owner_text.substr(acme_label.size());   // "_acme-challenge." taken off
            if (c.what == change::op::add)
            {
                // A key adds a file a name and value, so the ones left standing are bounded, not the disk's to hold.
                if (challenge_count() >= update_challenges_max)
                {
                    said = "update for " + zone_text + " by " + key_text + " refused: " +
                           std::to_string(update_challenges_max) + " challenges stand already; delete those answered";
                    return signed_answer(rcode::REFUSED);
                }
                std::string path;
                if (!dns_feed::write_challenge(name, c.value, token_of(name, c.value), path))
                    return signed_answer(rcode::SERVFAIL);
                done += " add " + owner_text + " TXT";
                continue;
            }
            if (!feed_read)
            {
                feed = challenges();
                feed_read = true;
            }
            for (const auto& [path, line] : feed)
            {
                const size_t sp = line.find(' ');
                if (line.substr(0, sp) != name || (c.what == change::op::del_rr && line.substr(sp + 1) != c.value))
                    continue;
                dns_feed::remove_challenge(path);
            }
            done += " delete " + owner_text + " TXT";
            continue;
        }
        if (!records_read)
        {
            // One writer at a time across the shards, which each take UPDATEs.
            lock.reset(::open((records_path + ".lock").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
            if (lock && ::flock(lock.get(), LOCK_EX) != 0) {}
            // A file that cannot be read whole is left as it is: written from what was read, it lost every record.
            std::string text, why;
            if (!socketley::read_file(records_path, text, socketley::read_options{true, update_records_max, false}, &why))
            {
                said = "update for " + zone_text + " by " + key_text + " failed: " + why;
                return signed_answer(rcode::SERVFAIL);
            }
            std::istringstream in(text);
            for (std::string l; std::getline(in, l);)
                if (!l.empty())
                    lines.push_back(std::move(l));
            records_read = true;
        }
        const std::string prefix = owner_text + ". ";
        const auto same_set = [&](const std::string& l) {
            if (!l.starts_with(prefix))
                return false;
            std::istringstream w(l.substr(prefix.size()));
            std::string ttl, cls, t;
            w >> ttl >> cls >> t;
            return c.what == change::op::del_name || t == type_text(c.type);
        };
        if (c.what == change::op::add)
        {
            if (std::find(lines.begin(), lines.end(), c.line) == lines.end())
                lines.push_back(c.line);
        }
        else if (c.what == change::op::del_rr)
        {
            // The same data whatever the TTL: the line's data after its type.
            const auto data_of = [](const std::string& l) {
                std::istringstream w(l);
                std::string o, ttl, cls, t, rest;
                w >> o >> ttl >> cls >> t;
                std::getline(w, rest);
                return t + rest;
            };
            const std::string want = data_of(c.line);
            std::erase_if(lines, [&](const std::string& l) { return l.starts_with(prefix) && data_of(l) == want; });
        }
        else
            std::erase_if(lines, same_set);
        records_changed = true;
        done += std::string(c.what == change::op::add ? " add " : " delete ") + owner_text + " " + type_text(c.type);
    }
    if (records_changed)
    {
        std::string records_text;
        for (const auto& l : lines)
            records_text += l + "\n";
        // No larger than it is read back: one line more would make the next UPDATE's read fail.
        if (records_text.size() > update_records_max)
        {
            said = "update for " + zone_text + " by " + key_text + " refused: this runtime's updated records would pass " +
                   std::to_string(update_records_max >> 20) + " MiB";
            return signed_answer(rcode::REFUSED);
        }
        if (!dns_feed::write_records(records_name, records_text))
            return signed_answer(rcode::SERVFAIL);
    }
    said = "update for " + zone_text + " by " + key_text + ":" + (done.empty() ? std::string(" nothing") : done);
    return signed_answer(rcode::NOERROR);
}

}   // namespace socketley::dns
