#include "zone_probe.h"

#include "wire.h"
#include "../util/random_id.h"
#include "../util/settings.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>

namespace socketley::dns::zone_probe
{

namespace
{

// Whether a question given back is the one asked, the name's letters in either case (RFC 4343).
bool same_question(std::string_view got, std::string_view asked)
{
    if (got.size() != asked.size() || got.size() < 4 || got.substr(got.size() - 4) != asked.substr(asked.size() - 4))
        return false;
    for (size_t i = 0; i + 4 < got.size(); ++i)
        if (lower(static_cast<uint8_t>(got[i])) != lower(static_cast<uint8_t>(asked[i])))
            return false;
    return true;
}

std::string question(const std::string& qname, uint16_t qtype, bool rd, bool dnssec, uint8_t id[2])
{
    std::string q = {static_cast<char>(id[0]), static_cast<char>(id[1]), static_cast<char>(rd ? 1 : 0), 0,
                     0, 1, 0, 0, 0, 0, 0, static_cast<char>(dnssec ? 1 : 0)};
    for (size_t p = 0; p <= qname.size();)
    {
        const size_t dot = std::min(qname.find('.', p), qname.size());
        if (dot - p > max_label)
            return {};
        if (dot > p)
        {
            q += static_cast<char>(dot - p);
            q.append(qname, p, dot - p);
        }
        p = dot + 1;
    }
    q += {'\0', static_cast<char>(qtype >> 8), static_cast<char>(qtype & 0xff), '\0', '\1'};
    if (dnssec)
        // An OPT record with DO, room for 1232 bytes.
        q += std::string("\0\0\x29\x04\xd0\0\0\x80\0\0\0", 11);
    return q;
}

std::string lower_text(std::string s)
{
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while (!s.empty() && s.back() == '.')
        s.pop_back();
    return s;
}

// The answer's flags and rcode.
uint16_t flags_of(const std::string& m)
{
    return m.size() >= 4 ? rd16(reinterpret_cast<const uint8_t*>(m.data()) + 2) : 0;
}

// The records of `type` in `section` (0 answer, 1 authority, 2 additional) whose owner is `owner` (text, any case;
// empty for any), their data raw (names uncompressed).
std::vector<std::string> records(const std::string& m, uint16_t type, uint8_t section, const std::string& owner = {})
{
    std::vector<std::string> out;
    record_reader rr(reinterpret_cast<const uint8_t*>(m.data()), m.size());
    record_view r;
    std::string want;
    if (!owner.empty() && !name_from_text(lower_text(owner) + ".", {}, want))
        return out;
    while (rr.next(r))
    {
        if (r.section != section || r.type != type || (!want.empty() && r.owner_name() != want))
            continue;
        std::string data;
        if (!expand_rdata(reinterpret_cast<const uint8_t*>(m.data()), m.size(), r.type, r.rdata_at, r.rdlen, data))
            data.assign(reinterpret_cast<const char*>(rr.rdata(r)), r.rdlen);
        out.push_back(std::move(data));
    }
    return out;
}

std::string address_text(const std::string& rdata)
{
    char buf[INET6_ADDRSTRLEN];
    if (rdata.size() == 4 && ::inet_ntop(AF_INET, rdata.data(), buf, sizeof buf))
        return buf;
    if (rdata.size() == 16 && ::inet_ntop(AF_INET6, rdata.data(), buf, sizeof buf))
        return buf;
    return {};
}

std::string joined(std::vector<std::string> v)
{
    std::sort(v.begin(), v.end());
    std::string s;
    for (const auto& x : v)
        s += (s.empty() ? "" : ",") + x;
    return s.empty() ? std::string("none") : s;
}

}   // namespace

std::string ask(const std::string& host, const std::string& port, const std::string& qname, uint16_t qtype, bool rd,
                bool dnssec)
{
    uint8_t id[2];
    if (!socketley::random_bytes(id, sizeof id))
        return {};
    const std::string q = question(qname, qtype, rd, dnssec, id);
    if (q.empty())
        return {};
    addrinfo hints{}, *ai = nullptr;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_DGRAM;
    if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &ai) != 0 || !ai)
        return {};
    const std::string_view asked = std::string_view(q).substr(12, q.size() - 12 - (dnssec ? 11 : 0));
    std::string answer;
    bool truncated = false;
    // Connected, so the kernel lets in datagrams from that server alone; an answer is taken by its ID, QR and the
    // question given back (RFC 5452 9.1).
    int fd = ::socket(ai->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && ::connect(fd, ai->ai_addr, ai->ai_addrlen) != 0)
    {
        ::close(fd);
        fd = -1;
    }
    for (int attempt = 0; fd >= 0 && attempt < 3 && answer.empty(); ++attempt)
    {
        if (::send(fd, q.data(), q.size(), 0) < 0)
            break;
        pollfd pfd{fd, POLLIN, 0};
        // Three seconds for the attempt, not for each datagram: ones that are no answer do not keep it waiting.
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        for (;;)
        {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - std::chrono::steady_clock::now()).count();
            if (left <= 0 || ::poll(&pfd, 1, static_cast<int>(left)) <= 0)
                break;
            char buf[4096];
            const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
            if (n < 0)
                break;
            const std::string_view got(buf, static_cast<size_t>(n));
            if (got.size() < 12 + asked.size() || got[0] != q[0] || got[1] != q[1] || !(got[2] & 0x80) || got[4] != 0 ||
                got[5] != 1 || !same_question(got.substr(12, asked.size()), asked))
                continue;
            answer.assign(got);
            truncated = (got[2] & 0x02) != 0;
            break;
        }
    }
    if (fd >= 0)
        ::close(fd);
    // Truncated: the whole of it over TCP.
    if (truncated)
    {
        const int t = ::socket(ai->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        timeval tv{5, 0};
        if (t >= 0 && ::setsockopt(t, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0 &&
            ::setsockopt(t, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0 && ::connect(t, ai->ai_addr, ai->ai_addrlen) == 0)
        {
            std::string framed(2, '\0');
            wr16(reinterpret_cast<uint8_t*>(framed.data()), static_cast<uint16_t>(q.size()));
            framed += q;
            uint8_t len[2];
            if (::send(t, framed.data(), framed.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(framed.size()) &&
                ::recv(t, len, 2, MSG_WAITALL) == 2)
            {
                std::string full(rd16(len), '\0');
                if (!full.empty() && ::recv(t, full.data(), full.size(), MSG_WAITALL) == static_cast<ssize_t>(full.size()) &&
                    full[0] == q[0] && full[1] == q[1])
                    answer = std::move(full);
            }
        }
        if (t >= 0)
            ::close(t);
    }
    ::freeaddrinfo(ai);
    return answer;
}

std::vector<std::string> ns_names(const std::string& msg, bool authority)
{
    std::vector<std::string> out;
    record_reader rr(reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    record_view r;
    while (rr.next(r))
        if (r.section == (authority ? 1 : 0) && r.type == type::NS)
            if (std::string name = rr.name_text(r.rdata_at); !name.empty())
            {
                name.pop_back();
                out.push_back(lower_text(std::move(name)));
            }
    return out;
}

bool resolver_of(std::string& host, std::string& port, bool& off)
{
    host.clear();
    port = "53";
    off = false;
    const char* env = socketley::settings::text("SOCKETLEY_ACME_DNS_PROBE");
    if (env && std::string_view(env) == "off")
    {
        off = true;
        return false;
    }
    if (env && *env)
    {
        host = env;
        // "127.0.0.1:5353" and "[::1]:5353"; a bare IPv6 address has more than one colon.
        if (host.front() == '[' && host.back() == ']')
            host = host.substr(1, host.size() - 2);
        else if (host.front() == '[' && host.find("]:") != std::string::npos)
        {
            port = host.substr(host.find("]:") + 2);
            host = host.substr(1, host.find(']') - 1);
        }
        else if (host.find(':') == host.rfind(':') && host.find(':') != std::string::npos)
        {
            port = host.substr(host.find(':') + 1);
            host.resize(host.find(':'));
        }
        return true;
    }
    std::ifstream rc("/etc/resolv.conf");
    for (std::string line; host.empty() && std::getline(rc, line);)
        if (line.starts_with("nameserver"))
        {
            const size_t a = line.find_first_not_of(" \t", 10);
            if (a != std::string::npos)
                host = line.substr(a, line.find_first_of(" \t%", a) - a);
        }
    return !host.empty();
}

std::vector<std::string> addresses(const std::string& resolver, const std::string& port, const std::string& name)
{
    std::vector<std::string> out;
    for (const uint16_t t : {type::A, type::AAAA})
        for (const auto& rd : records(ask(resolver, port, name, t, true), t, 0))
            if (std::string a = address_text(rd); !a.empty())
                out.push_back(std::move(a));
    return out;
}

std::vector<check> probe(const zone_facts& z, int64_t now_s)
{
    std::vector<check> out;
    const auto say = [&](const char* name, bool ok, std::string detail) { out.push_back({name, ok, std::move(detail)}); };
    std::string res, port;
    bool off = false;
    if (!resolver_of(res, port, off))
    {
        for (const char* c : check_names)
            say(c, false, off ? "checks are off (SOCKETLEY_ACME_DNS_PROBE=off)" : "there is no resolver to ask");
        return out;
    }
    const std::string zone = lower_text(z.origin);
    const size_t dot = zone.find('.');
    const std::string parent = dot == std::string::npos ? std::string(".") : zone.substr(dot + 1);

    // The parent's servers, asked themselves, without recursion: what the registrar's side says of the zone.
    std::vector<std::string> parent_servers;
    for (const auto& n : ns_names(ask(res, port, parent, type::NS, true)))
        for (auto& a : addresses(res, port, n))
            parent_servers.push_back(std::move(a));
    std::string referral, ds_answer;
    for (const auto& a : parent_servers)
    {
        referral = ask(a, "53", zone, type::NS, false, true);
        if (!referral.empty())
        {
            ds_answer = ask(a, "53", zone, type::DS, false, true);
            break;
        }
    }
    std::vector<std::string> mine = z.ns;
    for (auto& n : mine)
        n = lower_text(n);
    if (referral.empty())
    {
        say("delegation", false, parent_servers.empty() ? "the parent " + parent + " has no server to ask"
                                                        : "no server of " + parent + " answered");
        say("ns", false, "no delegation to compare");
        say("glue", false, "no delegation to compare");
    }
    else
    {
        std::vector<std::string> theirs = ns_names(referral, true);
        if (theirs.empty())
            theirs = ns_names(referral, false);
        const uint8_t rc = flags_of(referral) & 0x0F;
        say("delegation", rc == 0 && !theirs.empty(),
            rc == 3 ? parent + " says the zone does not exist" : theirs.empty() ? parent + " delegates it to nobody"
                                                                                : "delegated to " + joined(theirs));
        say("ns", joined(theirs) == joined(mine), "the parent has " + joined(theirs) + ", the zone " + joined(mine));
        // Glue for the names under the zone, against --publish.
        std::vector<std::string> glue;
        for (const auto& n : theirs)
            if (n == zone || n.ends_with("." + zone))
                for (const uint16_t t : {type::A, type::AAAA})
                    for (const auto& rd : records(referral, t, 2, n))
                        if (std::string a = address_text(rd); !a.empty())
                            glue.push_back(std::move(a));
        if (z.publish.empty() || glue.empty())
            say("glue", true, glue.empty() ? "no name server under the zone needs glue" : "glue " + joined(glue));
        else
        {
            std::vector<std::string> want = z.publish;
            std::sort(want.begin(), want.end());
            want.erase(std::unique(want.begin(), want.end()), want.end());
            std::sort(glue.begin(), glue.end());
            glue.erase(std::unique(glue.begin(), glue.end()), glue.end());
            say("glue", glue == want, "the parent glues " + joined(glue) + ", --publish says " + joined(want));
        }
    }
    // The DS at the parent against the zone's keys.
    {
        const std::vector<std::string> ds = records(ds_answer, type::DS, 0, zone);
        if (z.ds.empty())
            say("ds", ds.empty(), ds.empty() ? "unsigned, and the parent has no DS"
                                             : "the zone is unsigned and the parent has a DS: resolvers fail it");
        else
        {
            bool match = false;
            for (const auto& d : ds)
                match = match || std::find(z.ds.begin(), z.ds.end(), d) != z.ds.end();
            say("ds", match, ds.empty() ? "the parent has no DS: the signatures are not used"
                                        : match ? "the parent's DS names the zone's key" : "no DS at the parent names the zone's key");
        }
    }
    // The chain from the root, as a validating resolver judges it.
    if (z.ds.empty())
        say("chain", true, "unsigned");
    else
    {
        const std::string m = ask(res, port, zone, type::SOA, true, true);
        say("chain", !m.empty() && (flags_of(m) & 0x0020) && (flags_of(m) & 0x0F) == 0,
            m.empty() ? "the resolver did not answer" : (flags_of(m) & 0x0020) ? "validated (AD)" : "not validated: no AD");
    }
    // Every name server on the zone's serial.
    {
        std::string behind;
        size_t asked = 0;
        for (const auto& n : mine)
            for (const auto& a : addresses(res, port, n))
            {
                ++asked;
                const auto soa = records(ask(a, "53", zone, type::SOA, false), type::SOA, 0, zone);
                uint32_t serial = 0;
                if (!soa.empty())
                {
                    size_t at = 0;
                    for (int k = 0; k < 2; ++k)
                    {
                        while (at < soa[0].size() && soa[0][at])
                            at += 1 + static_cast<uint8_t>(soa[0][at]);
                        ++at;
                    }
                    if (at + 4 <= soa[0].size())
                        serial = rd32(reinterpret_cast<const uint8_t*>(soa[0].data()) + at);
                }
                if (soa.empty() || serial != z.serial)
                    behind += (behind.empty() ? "" : ", ") + n + " (" + a + ") " +
                              (soa.empty() ? std::string("did not answer") : "has " + std::to_string(serial));
            }
        say("serial", asked > 0 && behind.empty(),
            asked == 0 ? "no name server address found" : behind.empty() ? "every server has " + std::to_string(z.serial)
                                                                          : behind + ", the zone " + std::to_string(z.serial));
    }
    if (z.sig_expires_s == 0)
        say("signatures", true, "unsigned");
    else
    {
        const int64_t left = z.sig_expires_s - now_s;
        say("signatures", left > 7 * 86400, std::to_string(left / 86400) + " days left");
    }
    return out;
}

}   // namespace socketley::dns::zone_probe
