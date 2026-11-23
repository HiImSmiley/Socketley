// denial_cache (RFC 8198): answers made from a zone's validated NSEC and NSEC3 records, and the ones it must not make.
#include "doctest.h"

#include <algorithm>
#include <string>
#include <vector>

#include "shared/dns/canonical.h"
#include "shared/dns/denial_cache.h"
#include "shared/dns/validator.h"
#include "shared/dns/wire.h"

using socketley::dns::denial_cache;
namespace t = socketley::dns::type;

namespace
{

// Lower-case wire form of a name in dotted text, a leading * a label like any other.
std::string wire(const std::string& text)
{
    std::string out;
    size_t at = 0;
    while (at < text.size())
    {
        const size_t dot = std::min(text.find('.', at), text.size());
        out += static_cast<char>(dot - at);
        out.append(text, at, dot - at);
        at = dot + 1;
    }
    return out + '\0';
}

// An SOA whose minimum is `minimum`.
std::string soa_rdata(uint32_t minimum)
{
    std::string rd("\0\0", 2);
    for (uint32_t v : {1u, 1800u, 900u, 604800u, minimum})
        for (int s = 24; s >= 0; s -= 8)
            rd += static_cast<char>((v >> s) & 0xff);
    return rd;
}

denial_cache::rrset set(const std::string& owner, uint16_t type, uint32_t ttl, std::string rdata)
{
    return {owner, type, ttl, {std::move(rdata)}, {std::string("sig")}};
}

std::string nsec(const std::string& next, std::vector<uint16_t> types)
{
    return wire(next) + socketley::dns::type_bitmap(std::move(types));
}

bool has(const std::vector<denial_cache::record>& rs, const std::string& owner, uint16_t type)
{
    return std::any_of(rs.begin(), rs.end(), [&](const auto& r) { return r.owner == owner && r.type == type; });
}

uint32_t longest(const std::vector<denial_cache::record>& rs)
{
    uint32_t m = 0;
    for (const auto& r : rs)
        m = std::max(m, r.ttl);
    return m;
}

// The zone ex.: ex. -> a.ex. -> c.ex. -> *.w.ex. -> ex., its NSEC records living 300 s and its SOA's minimum 7.
denial_cache nsec_zone(uint32_t now)
{
    denial_cache d;
    d.learn(wire("ex"), {set(wire("ex"), t::SOA, 300, soa_rdata(7)),
                         set(wire("ex"), t::NSEC, 300, nsec("a.ex", {t::NS, t::SOA, t::RRSIG, t::NSEC, t::DNSKEY})),
                         set(wire("a.ex"), t::NSEC, 300, nsec("c.ex", {t::A, t::RRSIG, t::NSEC})),
                         set(wire("c.ex"), t::NSEC, 300, nsec("*.w.ex", {t::A, t::RRSIG, t::NSEC})),
                         set(wire("*.w.ex"), t::NSEC, 300, nsec("ex", {t::A, t::RRSIG, t::NSEC}))},
            now);
    d.learn_wildcard(wire("ex"), set(wire("*.w.ex"), t::A, 600, std::string("\x0a\x00\x00\x09", 4)), now);
    return d;
}

}   // namespace

TEST_CASE("denial_cache: NXDOMAIN from a span over the name and one over the wildcard, its TTL the SOA's minimum")
{
    denial_cache d = nsec_zone(1000);
    denial_cache::answer a;
    REQUIRE(d.synthesize(wire("b.ex"), t::A, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NXDOMAIN);
    CHECK(a.an.empty());
    CHECK(has(a.ns, wire("ex"), t::SOA));
    CHECK(has(a.ns, wire("a.ex"), t::NSEC));   // over b.ex.
    CHECK(has(a.ns, wire("ex"), t::NSEC));     // over *.ex.
    CHECK(has(a.ns, wire("a.ex"), t::RRSIG));
    // NSEC records of 300 s under an SOA whose minimum is 7.
    uint32_t nsec_ttl = 0;
    for (const auto& r : a.ns)
        if (r.type == t::NSEC)
            nsec_ttl = std::max(nsec_ttl, r.ttl);
    CHECK(nsec_ttl == 7);
}

TEST_CASE("denial_cache: NODATA from the name's own record, and nothing for a type it has")
{
    denial_cache d = nsec_zone(1000);
    denial_cache::answer a;
    REQUIRE(d.synthesize(wire("a.ex"), t::TXT, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NOERROR);
    CHECK(a.an.empty());
    CHECK(has(a.ns, wire("a.ex"), t::NSEC));
    CHECK(has(a.ns, wire("ex"), t::SOA));
    CHECK_FALSE(d.synthesize(wire("a.ex"), t::A, 1000, a));
}

TEST_CASE("denial_cache: a name the wildcard stands for, given its records under the name, signed as they were")
{
    denial_cache d = nsec_zone(1000);
    denial_cache::answer a;
    REQUIRE(d.synthesize(wire("x.w.ex"), t::A, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NOERROR);
    REQUIRE(has(a.an, wire("x.w.ex"), t::A));
    CHECK(has(a.an, wire("x.w.ex"), t::RRSIG));
    CHECK(has(a.ns, wire("*.w.ex"), t::NSEC));
    // The wildcard's 600 s held to the 300 of the span that shows x.w.ex. is not there.
    CHECK(longest(a.an) == 300);
    // A type the wildcard's own record says it has not: NODATA, by that record and the span over the name.
    REQUIRE(d.synthesize(wire("x.w.ex"), t::AAAA, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NOERROR);
    CHECK(a.an.empty());
    CHECK(has(a.ns, wire("*.w.ex"), t::NSEC));
    CHECK(has(a.ns, wire("ex"), t::SOA));
    // A type it has whose records were never seen is not made up.
    denial_cache bare = nsec_zone(1000);
    bare.learn(wire("ex"), {set(wire("*.w.ex"), t::NSEC, 300, nsec("ex", {t::A, t::MX, t::RRSIG, t::NSEC}))}, 1000);
    CHECK_FALSE(bare.synthesize(wire("x.w.ex"), t::MX, 1000, a));
}

TEST_CASE("denial_cache: nothing past the records' time, nothing of a zone it was not told, nothing below a cut")
{
    denial_cache d = nsec_zone(1000);
    denial_cache::answer a;
    CHECK_FALSE(d.synthesize(wire("b.ex"), t::A, 1000 + 301, a));
    CHECK_FALSE(d.synthesize(wire("b.other"), t::A, 1000, a));
    // DS and DNSKEY are how trust is found, and always asked.
    CHECK_FALSE(d.synthesize(wire("b.ex"), t::DS, 1000, a));
    // A delegation point's span says nothing of the names under it.
    denial_cache cut;
    cut.learn(wire("ex"), {set(wire("ex"), t::SOA, 300, soa_rdata(7)),
                           set(wire("d.ex"), t::NSEC, 300, nsec("f.ex", {t::NS, t::RRSIG, t::NSEC}))},
              1000);
    CHECK_FALSE(cut.synthesize(wire("x.d.ex"), t::A, 1000, a));
    // A record set with no signature proves nothing.
    denial_cache unsigned_zone;
    unsigned_zone.learn(wire("ex"), {{wire("ex"), t::SOA, 300, {soa_rdata(7)}, {}},
                                     {wire("a.ex"), t::NSEC, 300, {nsec("c.ex", {t::A})}, {}}},
                        1000);
    CHECK_FALSE(unsigned_zone.synthesize(wire("b.ex"), t::A, 1000, a));
}

namespace
{

// The zone n3. of NSEC3 (SHA-1, no salt, `iterations` extra): its apex, www and the empty many above *.many.
denial_cache nsec3_zone(uint8_t flags, uint16_t iterations = 0)
{
    const std::string zone = wire("n3");
    struct name
    {
        std::string wire;
        std::vector<uint16_t> types;
        std::string hash;
    };
    std::vector<name> ns{{zone, {t::NS, t::SOA, t::RRSIG, t::DNSKEY, t::NSEC3PARAM}, {}},
                         {wire("www.n3"), {t::A, t::RRSIG}, {}},
                         {wire("many.n3"), {}, {}},
                         {wire("*.many.n3"), {t::A, t::RRSIG}, {}}};
    for (auto& n : ns)
        n.hash = socketley::dns::nsec3_hash(n.wire, {}, iterations);
    std::sort(ns.begin(), ns.end(), [](const name& a, const name& b) { return a.hash < b.hash; });
    std::vector<denial_cache::rrset> sets{set(zone, t::SOA, 300, soa_rdata(7))};
    for (size_t i = 0; i < ns.size(); ++i)
    {
        const std::string& next = ns[(i + 1) % ns.size()].hash;
        std::string rd;
        rd += '\x01';
        rd += static_cast<char>(flags);
        rd += static_cast<char>(iterations >> 8);
        rd += static_cast<char>(iterations);
        rd += '\0';   // salt length 0
        rd += static_cast<char>(next.size());
        rd += next;
        rd += socketley::dns::type_bitmap(ns[i].types);
        const std::string label = socketley::dns::base32hex_encode(ns[i].hash);
        std::string owner(1, static_cast<char>(label.size()));
        for (char c : label)
            owner += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
        owner += zone;
        sets.push_back(set(owner, t::NSEC3, 300, rd));
    }
    denial_cache d;
    d.learn(zone, sets, 1000);
    d.learn_wildcard(zone, set(wire("*.many.n3"), t::A, 300, std::string("\x0a\x00\x00\x0a", 4)), 1000);
    return d;
}

}   // namespace

TEST_CASE("denial_cache: NSEC3, the closest encloser proof, NODATA and a wildcard's expansion")
{
    denial_cache d = nsec3_zone(0);
    denial_cache::answer a;
    REQUIRE(d.synthesize(wire("nope.n3"), t::A, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NXDOMAIN);
    CHECK(has(a.ns, wire("n3"), t::SOA));
    CHECK(std::count_if(a.ns.begin(), a.ns.end(), [](const auto& r) { return r.type == t::NSEC3; }) >= 2);
    REQUIRE(d.synthesize(wire("www.n3"), t::TXT, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NOERROR);
    CHECK(a.an.empty());
    REQUIRE(d.synthesize(wire("q.many.n3"), t::A, 1000, a));
    CHECK(has(a.an, wire("q.many.n3"), t::A));
}

TEST_CASE("denial_cache: an opt-out span answers nothing")
{
    denial_cache d = nsec3_zone(1);
    denial_cache::answer a;
    CHECK_FALSE(d.synthesize(wire("nope.n3"), t::A, 1000, a));
    CHECK_FALSE(d.synthesize(wire("q.many.n3"), t::A, 1000, a));
}

TEST_CASE("denial_cache: NSEC3 hashing within a question's budget -- a name of many labels under a zone of many "
          "iterations is asked upstream, not hashed for (CVE-2023-50868)")
{
    denial_cache d = nsec3_zone(0, socketley::dns::max_nsec3_iterations);
    denial_cache::answer a;
    // Three labels above the encloser: five hashes of 51 rounds each.
    REQUIRE(d.synthesize(wire("nope.n3"), t::A, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NXDOMAIN);
    // Forty labels: forty encloser candidates of 51 rounds each, past the 1,500 a question has.
    std::string deep;
    for (int i = 0; i < 39; ++i)
        deep += "a.";
    deep += "n3";
    CHECK_FALSE(d.synthesize(wire(deep), t::A, 1000, a));
    // The same depth with no extra iterations costs a round a name, and is answered.
    denial_cache plain = nsec3_zone(0);
    REQUIRE(plain.synthesize(wire(deep), t::A, 1000, a));
    CHECK(a.rcode == socketley::dns::rcode::NXDOMAIN);
}
