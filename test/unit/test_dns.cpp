// The DNS runtime's core without a socket: zone files read and refused, names in and out of wire form, and the answer
// to each kind of query -- found, absent, aliased, wildcarded, delegated, too large for UDP, malformed or not ours.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "shared/dns/svcb.h"
#include <chrono>
#include <ctime>
#include <array>

#include <algorithm>
#include <filesystem>
#include <random>
#include <string>
#include <vector>

#include <unistd.h>

#include "shared/crypto/jws.h"
#include "shared/net/dns_feed.h"
#include "shared/util/base64.h"

#include "runtime/dns/dns_answer.h"
#include "runtime/dns/dns_sign.h"
#include "shared/dns/canonical.h"
#include "shared/dns/message.h"
#include "shared/dns/validator.h"
#include "shared/dns/wire.h"
#include "runtime/dns/dns_zone.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>

using namespace socketley::dns;

namespace
{

const char* example_zone = R"(
$ORIGIN example.com.
$TTL 3600
@       IN SOA ns1 hostmaster ( 2026100701 1h 15m 1w 300 )
        IN NS  ns1
        IN NS  ns2.example.net.
        IN MX  10 mail
        IN A   192.0.2.1
        IN AAAA 2001:db8::1
        IN CAA 0 issue "letsencrypt.org"
ns1     IN A   192.0.2.53
mail    IN A   192.0.2.25
www     IN CNAME @
alias   IN CNAME www
away    IN CNAME www.example.org.
*.apps  IN A   192.0.2.80
txt     IN TXT "v=spf1 -all" "second"
_sip._tcp IN SRV 10 60 5060 sip
sip     IN A   192.0.2.60
sub     IN NS  ns.sub
ns.sub  IN A   192.0.2.99
deep.a.b 600 IN A 192.0.2.7
)";

zone load(const char* text)
{
    zone z;
    std::string why;
    REQUIRE_MESSAGE(parse_zone(text, {}, z, why), why);
    return z;
}

std::string wire(const char* text)
{
    std::string w;
    REQUIRE(name_from_text(text, {}, w));
    return w;
}

std::string query(const char* name, uint16_t qtype, bool edns = true, uint16_t udp = 1232, uint16_t qclass = 1,
                  uint8_t version = 0)
{
    std::string q;
    const auto p16 = [&](uint16_t v) { q += static_cast<char>(v >> 8); q += static_cast<char>(v & 0xFF); };
    p16(0xBEEF);
    p16(0x0100);   // RD, as a stub would send
    p16(1);
    p16(0);
    p16(0);
    p16(edns ? 1 : 0);
    q += wire(name);
    p16(qtype);
    p16(qclass);
    if (edns)
    {
        q += '\0';
        p16(type::OPT);
        p16(udp);
        q += '\0';
        q += static_cast<char>(version);
        p16(0);
        p16(0);
    }
    return q;
}

// A reply read back: its flags and counts, and each record's owner, type and data, names decompressed.
struct rr_out
{
    std::string owner;
    uint16_t type;
    uint32_t ttl;
    std::string rdata;   // raw, as sent
    size_t rdata_at;
};
struct reply
{
    uint16_t id, flags, qd, an, ns, ar;
    std::vector<rr_out> rrs;
    size_t size;
    uint8_t rcode() const { return flags & 0xF; }
    bool aa() const { return flags & 0x0400; }
    bool tc() const { return flags & 0x0200; }
    std::vector<rr_out> section(int s) const
    {
        size_t from = s == 0 ? 0 : s == 1 ? an : an + ns;
        size_t n = s == 0 ? an : s == 1 ? ns : ar;
        return {rrs.begin() + from, rrs.begin() + from + n};
    }
};

reply parse(const uint8_t* m, size_t len)
{
    reply r{};
    REQUIRE(len >= 12);
    r.size = len;
    r.id = rd16(m);
    r.flags = rd16(m + 2);
    r.qd = rd16(m + 4);
    r.an = rd16(m + 6);
    r.ns = rd16(m + 8);
    r.ar = rd16(m + 10);
    size_t off = 12;
    uint8_t nm[256];
    for (int i = 0; i < r.qd; ++i)
    {
        size_t next = 0;
        REQUIRE(read_name(m, len, off, nm, next) > 0);
        off = next + 4;
    }
    for (int i = 0; i < r.an + r.ns + r.ar; ++i)
    {
        size_t next = 0;
        const size_t n = read_name(m, len, off, nm, next);
        REQUIRE(n > 0);
        REQUIRE(next + 10 <= len);
        rr_out o;
        o.owner.assign(reinterpret_cast<char*>(nm), n);
        o.type = rd16(m + next);
        o.ttl = rd32(m + next + 4);
        const uint16_t rl = rd16(m + next + 8);
        REQUIRE(next + 10 + rl <= len);
        o.rdata.assign(reinterpret_cast<const char*>(m) + next + 10, rl);
        o.rdata_at = next + 10;
        r.rrs.push_back(o);
        off = next + 10 + rl;
    }
    CHECK(off == len);
    return r;
}

struct ask_result
{
    reply r;
    answer_meta meta;
    std::vector<uint8_t> raw;
};

ask_result ask(const zone_set& zs, const std::string& q, bool tcp = false, bool xfr = false, size_t cap = 65535)
{
    ask_result a;
    a.raw.resize(65535);
    const size_t n = answer(zs, reinterpret_cast<const uint8_t*>(q.data()), q.size(), a.raw.data(), cap, tcp, xfr,
                            a.meta);
    a.raw.resize(n);
    if (n)
        a.r = parse(a.raw.data(), n);
    return a;
}

// The name in record data at `at` of the message, decompressed.
std::string name_at(const std::vector<uint8_t>& m, size_t at)
{
    uint8_t nm[256];
    size_t next = 0;
    const size_t n = read_name(m.data(), m.size(), at, nm, next);
    return std::string(reinterpret_cast<char*>(nm), n);
}

zone_set one(const zone& z)
{
    zone_set zs;
    zs.zones.push_back(std::make_shared<zone>(z));
    return zs;
}

}   // namespace

TEST_CASE("names: presentation form to wire form and back")
{
    std::string w;
    CHECK(name_from_text("Example.COM.", {}, w));
    CHECK(w == std::string("\7example\3com\0", 13));
    CHECK(to_text(w) == "example.com.");
    const std::string origin = w;
    CHECK(name_from_text("www", origin, w));
    CHECK(to_text(w) == "www.example.com.");
    CHECK(name_from_text("@", origin, w));
    CHECK(w == origin);
    CHECK(name_from_text("a\\.b.example.com.", {}, w));
    CHECK(label_count(w) == 3);
    CHECK(name_from_text("\\065bc.", {}, w));
    CHECK(w == std::string("\3abc\0", 5));
    CHECK_FALSE(name_from_text("a..b.", {}, w));
    CHECK_FALSE(name_from_text(".a.", {}, w));
    CHECK_FALSE(name_from_text("relative", {}, w));
    CHECK_FALSE(name_from_text(std::string(64, 'x') + ".", {}, w));
    std::string long_name;
    for (int i = 0; i < 64; ++i)
        long_name += "abc.";
    CHECK_FALSE(name_from_text(long_name, {}, w));
    CHECK(is_subdomain(wire("a.example.com."), wire("example.com.")));
    CHECK(is_subdomain(wire("example.com."), wire("example.com.")));
    CHECK_FALSE(is_subdomain(wire("aexample.com."), wire("example.com.")));
    CHECK_FALSE(is_subdomain(wire("com."), wire("example.com.")));
}

TEST_CASE("zone: a file read whole")
{
    const zone z = load(example_zone);
    CHECK(to_text(z.origin) == "example.com.");
    CHECK(z.serial == 2026100701u);
    CHECK(z.negative_ttl == 300u);
    CHECK(z.has_cuts);
    REQUIRE(z.find(wire("sub.example.com.")));
    CHECK(z.find(wire("sub.example.com."))->cut);
    // The names between a name and the apex exist, empty.
    REQUIRE(z.find(wire("a.b.example.com.")));
    CHECK(z.find(wire("a.b.example.com."))->sets.empty());
    REQUIRE(z.find(wire("deep.a.b.example.com.")));
    CHECK(z.find(wire("deep.a.b.example.com."))->find(type::A)->ttl == 600u);
    // Two strings of a TXT record are two character-strings.
    const rrset* txt = z.find(wire("txt.example.com."))->find(type::TXT);
    REQUIRE(txt);
    CHECK(txt->rdata[0] == std::string("\x0bv=spf1 -all\x06second"));
    // A string past 255 bytes is split, as a DKIM key is.
    zone big = load(("$ORIGIN x.\n@ 60 SOA a b 1 1 1 1 1\n@ 60 NS a\nk 60 TXT \"" + std::string(600, 'k') + "\"\n").c_str());
    const auto& rd = big.find(wire("k.x."))->find(type::TXT)->rdata[0];
    CHECK(rd.size() == 603);
    CHECK(static_cast<uint8_t>(rd[0]) == 255);
    CHECK(static_cast<uint8_t>(rd[256]) == 255);
    CHECK(static_cast<uint8_t>(rd[512]) == 90);
}

TEST_CASE("zone: what is refused, with the line")
{
    const auto refuse = [](const std::string& text, const char* part)
    {
        zone z;
        std::string why;
        CHECK_FALSE(parse_zone(text, {}, z, why));
        CHECK_MESSAGE(why.find(part) != std::string::npos, why);
    };
    const std::string head = "$ORIGIN x.\n$TTL 60\n@ SOA a b 1 1 1 1 1\n@ NS a\n";
    refuse("$ORIGIN x.\n$TTL 60\n@ NS a\n", "no SOA");
    refuse("$ORIGIN x.\n$TTL 60\n@ SOA a b 1 1 1 1 1\n", "no NS");
    refuse(head + "www CNAME a\nwww A 1.2.3.4\n", "CNAME and other");
    refuse(head + "www CNAME a\nwww CNAME b\n", "second CNAME");
    refuse(head + "y. A 1.2.3.4\n", "outside the zone");
    refuse(head + "$INCLUDE /etc/passwd\n", "not supported");
    refuse(head + "www A 999.1.1.1\n", "line 5");
    refuse(head + "www 1h30 A 1.2.3.4\n", "not a time");
    refuse(head + "www BOGUS 1\n", "not a record type");
    refuse(head + "sub NS ns.other.\nsub MX 10 mail\n", "delegated");
    refuse(head + "sub NS ns.other.\nwww.sub TXT \"hidden\"\n", "delegated");
    refuse(head + "www TXT \"open\n", "does not end");
    refuse(head + "www ( A 1.2.3.4\n", "never closed");
    refuse("www A 1.2.3.4\n", "relative and no $ORIGIN");
    // A relative $ORIGIN is made from the one before it (found by fuzzing: it was read into itself).
    {
        zone rel;
        std::string w;
        CHECK_MESSAGE(parse_zone("$ORIGIN example.com.\n$ORIGIN sub\n$TTL 60\n@ SOA a b 1 1 1 1 1\n@ NS a\n", {}, rel, w), w);
        CHECK(to_text(rel.origin) == "sub.example.com.");
        CHECK_FALSE(parse_zone("$ORIGIN 0\n@ SOA n h 1 1 1 1 1\n", {}, rel, w));
    }
    // Glue beneath a cut is what a cut may hold.
    zone z;
    std::string why;
    CHECK_MESSAGE(parse_zone(head + "sub NS ns.sub\nns.sub A 1.2.3.4\nns.sub AAAA ::1\n", {}, z, why), why);
    // RFC 3597's form, for a type without a parser here.
    CHECK_MESSAGE(parse_zone(head + "t TYPE65280 \\# 3 abcdef\n", {}, z, why), why);
    CHECK(z.find(wire("t.x."))->find(65280)->rdata[0] == "\xab\xcd\xef");
}

TEST_CASE("answer: a name found, with the addresses of what it names")
{
    const auto zs = one(load(example_zone));
    auto a = ask(zs, query("example.com.", type::A));
    CHECK(a.r.id == 0xBEEF);
    CHECK(a.r.rcode() == rcode::NOERROR);
    CHECK(a.r.aa());
    CHECK((a.r.flags & 0x0100) != 0);   // RD echoed
    CHECK((a.r.flags & 0x0080) == 0);   // never RA: this server recurses for nobody
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].rdata == std::string("\xc0\x00\x02\x01", 4));
    // The answer's owner points at the question: compression worked.
    CHECK(a.raw.size() < 80);
    CHECK(a.r.ar == 1);   // the OPT
    CHECK(a.r.rrs.back().type == type::OPT);

    a = ask(zs, query("EXAMPLE.com.", type::MX));
    REQUIRE(a.r.an == 1);
    CHECK(name_at(a.raw, a.r.rrs[0].rdata_at + 2) == wire("mail.example.com."));
    // The mail host's address in the additional section, then the OPT.
    REQUIRE(a.r.ar == 2);
    CHECK(a.r.section(2)[0].type == type::A);
    CHECK(a.r.section(2)[0].owner == wire("mail.example.com."));

    a = ask(zs, query("_sip._tcp.example.com.", type::SRV));
    REQUIRE(a.r.an == 1);
    // SRV's target is never compressed (RFC 2782).
    CHECK(a.r.rrs[0].rdata.size() == 6 + wire("sip.example.com.").size());
}

TEST_CASE("answer: what is not there")
{
    const auto zs = one(load(example_zone));
    auto a = ask(zs, query("nothing.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NXDOMAIN);
    CHECK(a.r.aa());
    REQUIRE(a.r.ns == 1);
    CHECK(a.r.section(1)[0].type == type::SOA);
    CHECK(a.r.section(1)[0].ttl == 300u);   // the negative TTL, not the SOA's own

    a = ask(zs, query("www2.example.com.", type::AAAA));
    CHECK(a.r.rcode() == rcode::NXDOMAIN);
    // A name that exists without the type: NODATA.
    a = ask(zs, query("mail.example.com.", type::AAAA));
    CHECK(a.r.rcode() == rcode::NOERROR);
    CHECK(a.r.an == 0);
    CHECK(a.r.ns == 1);
    // An empty non-terminal exists.
    a = ask(zs, query("a.b.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NOERROR);
    CHECK(a.r.an == 0);
}

TEST_CASE("answer: aliases followed within the zone, not beyond")
{
    const auto zs = one(load(example_zone));
    auto a = ask(zs, query("alias.example.com.", type::A));
    REQUIRE(a.r.an == 3);
    CHECK(a.r.rrs[0].type == type::CNAME);
    CHECK(a.r.rrs[1].type == type::CNAME);
    CHECK(a.r.rrs[1].owner == wire("www.example.com."));
    CHECK(a.r.rrs[2].type == type::A);
    CHECK(a.r.rrs[2].owner == wire("example.com."));

    a = ask(zs, query("away.example.com.", type::A));
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].type == type::CNAME);
    CHECK(a.r.rcode() == rcode::NOERROR);

    // Asked for the CNAME itself, it is the answer.
    a = ask(zs, query("www.example.com.", type::CNAME));
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].type == type::CNAME);

    // A loop ends.
    const auto loop = one(load("$ORIGIN x.\n$TTL 60\n@ SOA a b 1 1 1 1 1\n@ NS a\nl1 CNAME l2\nl2 CNAME l1\n"));
    a = ask(loop, query("l1.x.", type::A));
    CHECK(a.r.an == 8);
}

TEST_CASE("answer: a wildcard stands for the names it covers, and not for those that exist")
{
    const auto zs = one(load(example_zone));
    auto a = ask(zs, query("anything.apps.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NOERROR);
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].owner == wire("anything.apps.example.com."));
    a = ask(zs, query("deeper.anything.apps.example.com.", type::A));
    CHECK(a.r.an == 1);
    // A wildcard has the types it has.
    a = ask(zs, query("x.apps.example.com.", type::MX));
    CHECK(a.r.rcode() == rcode::NOERROR);
    CHECK(a.r.an == 0);
    // Not across an existing name: below mail, which exists and has no wildcard of its own, there is nothing.
    a = ask(zs, query("x.mail.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NXDOMAIN);
}

TEST_CASE("answer: a delegation is referred, with its glue")
{
    const auto zs = one(load(example_zone));
    auto a = ask(zs, query("host.sub.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NOERROR);
    CHECK_FALSE(a.r.aa());
    CHECK(a.meta.referral);
    CHECK(a.r.an == 0);
    REQUIRE(a.r.ns == 1);
    CHECK(a.r.section(1)[0].type == type::NS);
    CHECK(a.r.section(1)[0].owner == wire("sub.example.com."));
    REQUIRE(a.r.ar == 2);
    CHECK(a.r.section(2)[0].owner == wire("ns.sub.example.com."));
    // The cut itself is referred too, except for DS, which the parent answers.
    a = ask(zs, query("sub.example.com.", type::A));
    CHECK(a.meta.referral);
    a = ask(zs, query("sub.example.com.", type::DS));
    CHECK_FALSE(a.meta.referral);
    CHECK(a.r.aa());
}

TEST_CASE("answer: what this server does not answer")
{
    const auto zs = one(load(example_zone));
    // Not one of its zones: refused, never looked up elsewhere.
    auto a = ask(zs, query("example.org.", type::A));
    CHECK(a.r.rcode() == rcode::REFUSED);
    CHECK_FALSE(a.r.aa());
    CHECK(a.r.an + a.r.ns == 0);
    // CHAOS's version.bind.
    a = ask(zs, query("version.bind.", type::TXT, true, 1232, rclass::CH));
    CHECK(a.r.rcode() == rcode::REFUSED);
    // ANY: one small record.
    a = ask(zs, query("example.com.", type::ANY));
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].type == type::HINFO);
    // A whole zone: not over UDP, not to a stranger.
    a = ask(zs, query("example.com.", type::AXFR), false, true);
    CHECK(a.r.rcode() == rcode::REFUSED);
    a = ask(zs, query("example.com.", type::AXFR), true, false);
    CHECK(a.r.rcode() == rcode::REFUSED);
    a = ask(zs, query("example.com.", type::AXFR), true, true);
    CHECK(a.raw.empty());
    CHECK(a.meta.xfr != nullptr);
    // IXFR over UDP from a secondary: the SOA, to come back over TCP.
    a = ask(zs, query("example.com.", type::IXFR), false, true);
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].type == type::SOA);
    // An EDNS version past 0: BADVERS, 16, half of it in the OPT.
    a = ask(zs, query("example.com.", type::A, true, 1232, 1, 1));
    CHECK(a.r.rcode() == 0);
    REQUIRE(a.r.ar == 1);
    CHECK(static_cast<uint8_t>(a.raw[a.raw.size() - 11 + 5]) == 1);
}

TEST_CASE("answer: what does not fit UDP is truncated whole")
{
    std::string text = "$ORIGIN x.\n$TTL 60\n@ SOA a b 1 1 1 1 1\n@ NS a\n";
    for (int i = 0; i < 40; ++i)
        text += "big TXT \"" + std::string(60, static_cast<char>('a' + i % 26)) + std::to_string(i) + "\"\n";
    const auto zs = one(load(text.c_str()));
    // Without EDNS: 512 bytes.
    auto a = ask(zs, query("big.x.", type::TXT, false));
    CHECK(a.r.tc());
    CHECK(a.r.an == 0);
    CHECK(a.r.size <= 512);
    // With EDNS at 4096 the server still keeps to 1232.
    a = ask(zs, query("big.x.", type::TXT, true, 4096));
    CHECK(a.r.tc());
    CHECK(a.r.ar == 1);
    // Over TCP it is whole.
    a = ask(zs, query("big.x.", type::TXT, true, 4096), true);
    CHECK_FALSE(a.r.tc());
    CHECK(a.r.an == 40);
}

TEST_CASE("answer: what is not a query")
{
    const auto zs = one(load(example_zone));
    answer_meta m;
    uint8_t out[1500];
    // Too short to be anything.
    CHECK(answer(zs, reinterpret_cast<const uint8_t*>("abc"), 3, out, sizeof out, false, false, m) == 0);
    // A response is never answered.
    std::string q = query("example.com.", type::A);
    q[2] = static_cast<char>(q[2] | 0x80);
    CHECK(answer(zs, reinterpret_cast<const uint8_t*>(q.data()), q.size(), out, sizeof out, false, false, m) == 0);
    // A compression pointer that loops on itself.
    std::string loop("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01", 18);
    auto a = ask(zs, loop);
    CHECK(a.r.rcode() == rcode::FORMERR);
    // A question whose name points into the header (found by fuzzing): the reply would copy the pointer under
    // another header.
    std::string into_header("\x12\x34\x01\x00\x00\x01\x00\x00\xff\x00\x00\x00\xc0\x00\x01\x00\x00\xff\x00\x00"
                            "\x00\xc0\x0c", 23);
    a = ask(zs, into_header);
    CHECK(a.r.rcode() == rcode::FORMERR);
    CHECK(a.r.qd == 0);
    // Two questions.
    q = query("example.com.", type::A, false);
    q[5] = 2;
    a = ask(zs, q);
    CHECK(a.r.rcode() == rcode::FORMERR);
    // An update is not served.
    q = query("example.com.", type::SOA);
    q[2] = static_cast<char>(5 << 3);
    a = ask(zs, q);
    CHECK(a.r.rcode() == rcode::NOTIMP);
    // Random bytes never crash it and never make it answer a response.
    std::mt19937 rng(7);
    for (int i = 0; i < 200000; ++i)
    {
        std::string junk = query("www.example.com.", type::A);
        const int flips = 1 + static_cast<int>(rng() % 6);
        for (int k = 0; k < flips; ++k)
            junk[rng() % junk.size()] = static_cast<char>(rng());
        if (rng() % 4 == 0)
            junk.resize(rng() % (junk.size() + 1));
        const size_t n = answer(zs, reinterpret_cast<const uint8_t*>(junk.data()), junk.size(), out, sizeof out,
                                rng() % 2, false, m);
        if (n)
        {
            CHECK(n <= sizeof out);
            CHECK((out[2] & 0x80) != 0);
        }
    }
}

TEST_CASE("transfer: SOA, every record, SOA, across messages")
{
    std::string text = "$ORIGIN x.\n$TTL 60\n@ SOA a b 7 1 1 1 1\n@ NS a\n";
    for (int i = 0; i < 6000; ++i)
        text += "h" + std::to_string(i) + " A 10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256) + "\n";
    const zone z = load(text.c_str());
    const std::string q = query("x.", type::AXFR, false);
    std::vector<reply> msgs;
    std::vector<std::vector<uint8_t>> raws;
    transfer(z, reinterpret_cast<const uint8_t*>(q.data()), q.size(), [&](const uint8_t* p, size_t n)
             {
                 raws.emplace_back(p, p + n);
                 msgs.push_back(parse(p, n));
             });
    REQUIRE(msgs.size() >= 2);
    size_t total = 0;
    for (const auto& m : msgs)
    {
        CHECK(m.size <= 65535);
        CHECK(m.aa());
        total += m.an;
    }
    CHECK(total == 6000 + 1 + 2);
    CHECK(msgs.front().qd == 1);
    CHECK(msgs.back().qd == 0);
    CHECK(msgs.front().rrs.front().type == type::SOA);
    CHECK(msgs.back().rrs.back().type == type::SOA);

    uint8_t buf[512];
    const size_t n = make_notify(z, 77, buf, sizeof buf);
    const reply r = parse(buf, n);
    CHECK(((r.flags >> 11) & 0xF) == opcode::NOTIFY);
    CHECK(r.aa());
    CHECK(r.qd == 1);
}

TEST_CASE("a NOTIFY's answer is taken by its ID and the question it gives back, and nothing less")
{
    const zone z = load(example_zone);
    uint8_t q[512];
    const size_t n = make_notify(z, 0x5a17, q, sizeof q);
    REQUIRE(n > 0);
    std::vector<uint8_t> a(q, q + n);
    a[2] |= 0x80;
    CHECK(is_notify_answer(a.data(), a.size(), 0x5a17, z.origin));
    // The name given back in another case is the same name.
    std::vector<uint8_t> upper = a;
    for (size_t i = header_len; i < upper.size() - 4; ++i)
        if (upper[i] >= 'a' && upper[i] <= 'z')
            upper[i] = static_cast<uint8_t>(upper[i] - 32);
    CHECK(is_notify_answer(upper.data(), upper.size(), 0x5a17, z.origin));

    CHECK_FALSE(is_notify_answer(a.data(), a.size(), 0x5a18, z.origin));
    CHECK_FALSE(is_notify_answer(q, n, 0x5a17, z.origin));   // the query itself, QR clear
    std::vector<uint8_t> other = a;
    other[header_len + 1] = 'x';   // another zone's name
    CHECK_FALSE(is_notify_answer(other.data(), other.size(), 0x5a17, z.origin));
    std::vector<uint8_t> typ = a;
    wr16(typ.data() + typ.size() - 4, type::A);
    CHECK_FALSE(is_notify_answer(typ.data(), typ.size(), 0x5a17, z.origin));
    std::vector<uint8_t> cls = a;
    wr16(cls.data() + cls.size() - 2, 3);
    CHECK_FALSE(is_notify_answer(cls.data(), cls.size(), 0x5a17, z.origin));
    std::vector<uint8_t> none(a.begin(), a.begin() + header_len);
    wr16(none.data() + 4, 0);   // no question at all
    CHECK_FALSE(is_notify_answer(none.data(), none.size(), 0x5a17, z.origin));
    std::vector<uint8_t> query = a;
    query[2] = static_cast<uint8_t>((query[2] & 0x87) | (opcode::QUERY << 3));
    CHECK_FALSE(is_notify_answer(query.data(), query.size(), 0x5a17, z.origin));
    CHECK_FALSE(is_notify_answer(a.data(), a.size() - 1, 0x5a17, z.origin));   // cut short
}

TEST_CASE("published names and DNS-01 answers join a zone; what the file says wins")
{
    zone z = load(example_zone);
    const uint32_t before = z.serial;
    extra_records x;
    x.names = {"chat", "api.example.com", "*.files.example.com", "files.example.com", "www", "mail", "*.rel",
               "other.example.org", "host.sub.example.com", "deep.new.example.com."};
    x.v4 = {std::string("\xc6\x33\x64\x0a", 4)};
    x.v6 = {std::string(16, '\x01')};
    x.challenges = {{"example.com", "abc"}, {"example.com", "def"}, {"example.org", "nope"}};
    x.serial_add = 1000;
    add_extra(z, x);
    const auto zs = one(z);

    auto a = ask(zs, query("chat.example.com.", type::A));
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].rdata == std::string("\xc6\x33\x64\x0a", 4));
    CHECK(a.r.rrs[0].ttl == published_ttl);
    CHECK(ask(zs, query("chat.example.com.", type::AAAA)).r.an == 1);
    CHECK(ask(zs, query("api.example.com.", type::A)).r.an == 1);
    CHECK(ask(zs, query("bucket.files.example.com.", type::A)).r.an == 1);
    CHECK(ask(zs, query("deep.new.example.com.", type::A)).r.an == 1);
    // "*.rel" is relative too: the buckets of a storage runtime named "rel".
    CHECK(ask(zs, query("bucket.rel.example.com.", type::A)).r.an == 1);
    // The names on the way to a new one exist, empty.
    a = ask(zs, query("new.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NOERROR);
    CHECK(a.r.an == 0);
    // An alias keeps being one, and a name with an address of its own keeps that address.
    a = ask(zs, query("www.example.com.", type::A));
    REQUIRE(a.r.an == 2);
    CHECK(a.r.rrs[0].type == type::CNAME);
    a = ask(zs, query("mail.example.com.", type::A));
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].rdata == std::string("\xc0\x00\x02\x19", 4));
    // Outside the zone, or beneath a delegation, nothing is added.
    CHECK(ask(zs, query("host.sub.example.com.", type::A)).meta.referral);
    // Both DNS-01 answers of a name, as one set.
    a = ask(zs, query("_acme-challenge.example.com.", type::TXT));
    REQUIRE(a.r.an == 2);
    CHECK(a.r.rrs[0].ttl == challenge_ttl);
    // The serial grew, and the SOA record carries it -- what a secondary compares.
    CHECK(z.serial == before + 1000);
    a = ask(zs, query("example.com.", type::SOA));
    REQUIRE(a.r.an == 1);
    CHECK(rd32(reinterpret_cast<const uint8_t*>(a.r.rrs[0].rdata.data()) + a.r.rrs[0].rdata.size() - 20) == before + 1000);
}

TEST_CASE("published names carry an HTTPS record: h3 and h2 at their addresses, none where the file has an alias")
{
    zone z = load(example_zone);
    extra_records x;
    x.names = {"chat", "www"};
    x.v4 = {std::string("\xc6\x33\x64\x0a", 4)};
    x.v6 = {std::string(16, '\x01')};
    add_extra(z, x);
    const auto zs = one(z);
    auto a = ask(zs, query("chat.example.com.", type::HTTPS));
    REQUIRE(a.r.an == 1);
    CHECK(a.r.rrs[0].type == type::HTTPS);
    CHECK(a.r.rrs[0].ttl == published_ttl);
    svcb::record r;
    REQUIRE(svcb::decode(reinterpret_cast<const uint8_t*>(a.r.rrs[0].rdata.data()), a.r.rrs[0].rdata.size(), r));
    CHECK(r.priority == 1);
    CHECK(r.target == std::string(1, '\0'));
    CHECK(r.alpn == std::vector<std::string>{"h3", "h2"});
    REQUIRE(r.ipv4hint.size() == 1);
    CHECK(r.ipv4hint[0] == std::array<uint8_t, 4>{0xc6, 0x33, 0x64, 0x0a});
    REQUIRE(r.ipv6hint.size() == 1);
    CHECK(r.ipv6hint[0][0] == 1);
    CHECK(svcb::to_text(r) == "1 . alpn=h3,h2 ipv4hint=198.51.100.10 ipv6hint=101:101:101:101:101:101:101:101");
    // www is an alias in the file (to the apex, which publishes nothing): it stays one, and no HTTPS record is
    // answered for it.
    a = ask(zs, query("www.example.com.", type::HTTPS));
    REQUIRE(a.r.an >= 1);
    CHECK(a.r.rrs[0].type == type::CNAME);
    for (const rr_out& o : a.r.section(0))
        CHECK(o.type != type::HTTPS);
}

TEST_CASE("svcb: a record written and read back, and the data it refuses")
{
    svcb::record r;
    r.priority = 1;
    REQUIRE(name_from_text("dns.example.", std::string_view("\0", 1), r.target));
    r.alpn = {"dot", "h2"};
    r.port = 853;
    r.ipv4hint = {{192, 0, 2, 1}};
    r.dohpath = "/dns-query{?dns}";
    const std::string d = svcb::encode(r);
    svcb::record back;
    REQUIRE(svcb::decode(reinterpret_cast<const uint8_t*>(d.data()), d.size(), back));
    CHECK(back.target == r.target);
    CHECK(back.alpn == r.alpn);
    CHECK(back.port == 853);
    CHECK(back.dohpath == r.dohpath);
    CHECK(svcb::to_text(back) == "1 dns.example. alpn=dot,h2 port=853 ipv4hint=192.0.2.1 dohpath=/dns-query{?dns}");
    // Cut short: it does not read, unless the cut falls between two parameters, which is a record of fewer of them
    // and reads back as exactly those bytes; inside a parameter or the target, never.
    int whole_cuts = 0;
    for (size_t n = 0; n < d.size(); ++n)
    {
        svcb::record cut;
        if (svcb::decode(reinterpret_cast<const uint8_t*>(d.data()), n, cut))
        {
            ++whole_cuts;
            CHECK(svcb::encode(cut) == d.substr(0, n));
        }
    }
    // After the target, and after alpn, port and ipv4hint: four places.
    CHECK(whole_cuts == 4);
    // Keys out of order: port (3) written before alpn (1).
    std::string bad = d.substr(0, 2 + r.target.size());
    bad += std::string("\x00\x03\x00\x02\x03\x55", 6);
    bad += std::string("\x00\x01\x00\x04\x03" "dot", 8);
    CHECK_FALSE(svcb::decode(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), back));
    // AliasMode with a parameter.
    std::string alias = d;
    alias[0] = alias[1] = 0;
    CHECK_FALSE(svcb::decode(reinterpret_cast<const uint8_t*>(alias.data()), alias.size(), back));
}

namespace
{

// The query with the DO bit set in its OPT, as a validating resolver sends it.
std::string query_do(const char* name, uint16_t qtype)
{
    std::string q = query(name, qtype);
    q[q.size() - 4] = static_cast<char>(0x80);
    return q;
}

zone signed_example(zone_key& key)
{
    zone z = load(example_zone);
    const std::string dir = (std::filesystem::temp_directory_path() / ("skl-dnssec-" + std::to_string(::getpid()))).string();
    struct dir_guard
    {
        const std::string& path;
        ~dir_guard()
        {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    } guard{dir};
    std::string why;
    REQUIRE_MESSAGE(load_or_make_key(dir, z.origin, key, why), why);
    REQUIRE(sign_zone(z, key, 1800000000));
    return z;
}

bool has_type(const std::vector<rr_out>& rrs, uint16_t t)
{
    return std::any_of(rrs.begin(), rrs.end(), [&](const rr_out& r) { return r.type == t; });
}

}   // namespace

TEST_CASE("DNSSEC: the key tag and DS of RFC 6605's example, and RFC 4034's canonical order")
{
    std::string pub;
    REQUIRE(socketley::base64::decode("GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==", pub));
    zone_key k;
    k.dnskey = std::string("\x01\x01\x03\x0d", 4) + pub;
    k.tag = key_tag(k.dnskey);
    CHECK(k.tag == 55648);
    CHECK(ds_text(wire("example.net."), k) ==
          "example.net. IN DS 55648 13 2 B4C8C1FE2E7477127B27115656AD6256F424625BF5C1E2770CE6D6E37DF61D17");
    const std::vector<std::string> order = {wire("example."), wire("a.example."), wire("yljkjljk.a.example."),
                                            wire("z.a.example."), wire("zabc.a.example."), wire("z.example."),
                                            std::string("\x01\x01\x01z\x07" "example\x00", 13), wire("*.z.example."),
                                            std::string("\x01\x80\x01z\x07" "example\x00", 13)};
    for (size_t i = 0; i + 1 < order.size(); ++i)
    {
        CHECK(canonical_less(order[i], order[i + 1]));
        CHECK_FALSE(canonical_less(order[i + 1], order[i]));
    }
}

TEST_CASE("DNSSEC: the type bitmap reads back what it was made of, and the signed data is canonical")
{
    // RFC 4034 4.3's example: A MX RRSIG NSEC TYPE1234.
    const std::string bm = type_bitmap({type::MX, type::A, 1234, type::RRSIG, type::NSEC, type::A});
    std::string expect("\x00\x06\x40\x01\x00\x00\x00\x03\x04\x1b", 10);
    expect += std::string(26, '\0');
    expect += '\x20';
    CHECK(bm == expect);
    for (uint16_t t : {type::A, type::MX, type::RRSIG, type::NSEC, uint16_t(1234)})
    {
        CAPTURE(t);
        CHECK(bitmap_has(bm, t));
    }
    for (uint16_t t : {type::NS, type::AAAA, type::DS, uint16_t(1233), uint16_t(1235), uint16_t(65535)})
    {
        CAPTURE(t);
        CHECK_FALSE(bitmap_has(bm, t));
    }
    // A window claiming more bytes than are there reads as nothing, not past the end.
    CHECK_FALSE(bitmap_has(std::string("\x00\x20\x40", 3), type::A));
    CHECK_FALSE(bitmap_has(std::string("\x00\x00", 2), type::A));

    CHECK(rrsig_labels(wire("a.example.")) == 2);
    CHECK(rrsig_labels(wire("*.a.example.")) == 2);
    CHECK(rrsig_labels(std::string(1, '\0')) == 0);

    // Duplicates dropped, records ordered by their data, each with the owner, type, class and TTL given.
    std::string out;
    signed_data("F", wire("x."), type::A, rclass::IN, 60, {std::string("\x02", 1), std::string("\x01", 1),
                                                         std::string("\x02", 1)}, out);
    CHECK(out == std::string("F\x01x\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x01\x01"
                             "\x01x\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x01\x02", 1 + 2 * 14));
}

TEST_CASE("DNSSEC: a signed zone holds its key, a chain through its own names and a signature over each set")
{
    zone_key key;
    const zone z = signed_example(key);
    const node* apex = z.find(z.origin);
    REQUIRE(apex);
    REQUIRE(apex->find(type_sec::DNSKEY));
    CHECK(apex->find(type_sec::DNSKEY)->rdata[0] == key.dnskey);
    // Glue and the empty names between are no owners; the cut is.
    CHECK(std::find(z.chain.begin(), z.chain.end(), wire("ns.sub.example.com.")) == z.chain.end());
    CHECK(std::find(z.chain.begin(), z.chain.end(), wire("a.b.example.com.")) == z.chain.end());
    CHECK(std::find(z.chain.begin(), z.chain.end(), wire("sub.example.com.")) != z.chain.end());
    CHECK(z.chain.front() == z.origin);
    for (size_t i = 0; i < z.chain.size(); ++i)
    {
        const node* n = z.find(z.chain[i]);
        REQUIRE(n);
        const rrset* nsec = n->find(type_sec::NSEC);
        REQUIRE(nsec);
        const std::string& next = z.chain[(i + 1) % z.chain.size()];
        CHECK(nsec->rdata[0].compare(0, next.size(), next) == 0);
        for (const auto& s : n->sets)
        {
            const rrset* sig = n->sig(s.type);
            if (n->cut && s.type == type::NS)
            {
                CHECK_FALSE(sig);
                continue;
            }
            REQUIRE(sig);
            // The signed data rebuilt as a validator does, and the signature checked against the key.
            const std::string& rd = sig->rdata[0];
            const size_t fixed = 18 + z.origin.size();
            std::string data = rd.substr(0, fixed);
            std::vector<std::string> sorted = s.rdata;
            std::sort(sorted.begin(), sorted.end());
            for (const auto& r : sorted)
            {
                data += z.chain[i];
                const auto p16 = [&](uint16_t v) { data += static_cast<char>(v >> 8); data += static_cast<char>(v & 0xFF); };
                p16(s.type);
                p16(1);
                p16(static_cast<uint16_t>(s.ttl >> 16));
                p16(static_cast<uint16_t>(s.ttl & 0xFFFF));
                p16(static_cast<uint16_t>(r.size()));
                data += r;
            }
            CHECK(socketley::jws::es256_verify(key.pkey.get(), data, rd.substr(fixed)));
        }
    }
    // Signed by the week, whichever moment of it: the serial raised by the week's number, in the SOA as well.
    const int64_t week = 1800000000 / (7 * 86400);
    CHECK(z.sig_expires_s == week * 7 * 86400 + 21 * 86400);
    CHECK(z.serial == 2026100701u + static_cast<uint32_t>(week));
    const std::string& soa = z.find(z.origin)->find(type::SOA)->rdata[0];
    CHECK(rd32(reinterpret_cast<const uint8_t*>(soa.data()) + soa.size() - 20) == z.serial);
}

TEST_CASE("DNSSEC: an answer to DO carries the signatures and the proofs of what is not there")
{
    zone_key key;
    const auto zs = one(signed_example(key));
    auto a = ask(zs, query_do("mail.example.com.", type::A));
    REQUIRE(a.r.an == 2);
    CHECK(a.r.section(0)[1].type == type_sec::RRSIG);
    CHECK((a.r.rrs.back().ttl & 0x8000) != 0);   // DO echoed in the OPT
    a = ask(zs, query("mail.example.com.", type::A));
    CHECK(a.r.an == 1);
    CHECK_FALSE(has_type(a.r.rrs, type_sec::RRSIG));

    a = ask(zs, query_do("nothing.example.com.", type::A));
    CHECK(a.r.rcode() == rcode::NXDOMAIN);
    CHECK(has_type(a.r.section(1), type_sec::NSEC));
    CHECK(has_type(a.r.section(1), type_sec::RRSIG));

    a = ask(zs, query_do("mail.example.com.", type::AAAA));
    CHECK(a.r.an == 0);
    const auto auth = a.r.section(1);
    CHECK(std::any_of(auth.begin(), auth.end(), [](const rr_out& r) { return r.type == type_sec::NSEC && r.owner == wire("mail.example.com."); }));

    // A wildcard's answer, signed with its labels, and the proof that the name asked is not there itself.
    a = ask(zs, query_do("x.apps.example.com.", type::A));
    REQUIRE(a.r.an == 2);
    CHECK(static_cast<uint8_t>(a.r.section(0)[1].rdata[3]) == 3);
    CHECK(has_type(a.r.section(1), type_sec::NSEC));

    // A delegation without a DS says so with the cut's NSEC.
    a = ask(zs, query_do("www.sub.example.com.", type::A));
    CHECK_FALSE(a.r.aa());
    const auto ref = a.r.section(1);
    CHECK(std::any_of(ref.begin(), ref.end(), [](const rr_out& r) { return r.type == type_sec::NSEC && r.owner == wire("sub.example.com."); }));

    a = ask(zs, query_do("example.com.", type_sec::DNSKEY));
    REQUIRE(a.r.an == 2);
    CHECK(a.r.section(0)[0].rdata == key.dnskey);
}

TEST_CASE("wire: the record reader walks every section, checks every length and says where it stopped")
{
    using namespace socketley::dns;
    // A header with one question, one answer, one authority record and one additional, built by hand.
    std::string m("\x12\x34\x81\x80\x00\x01\x00\x01\x00\x01\x00\x01", 12);
    m += std::string("\x03www\x04Test\x00\x00\x01\x00\x01", 14);
    m += std::string("\xc0\x0c\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\x0a\x00\x00\x01", 16);
    m += std::string("\xc0\x10\x00\x02\x00\x01\x00\x01\x51\x80\x00\x05\x02ns\xc0\x10", 17);
    m += std::string("\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00", 11);
    const auto* b = reinterpret_cast<const uint8_t*>(m.data());
    {
        record_reader rr(b, m.size());
        REQUIRE(rr.ok());
        record_view r;
        REQUIRE(rr.next(r));
        CHECK(r.section == 0);
        CHECK(r.type == type::A);
        CHECK(r.ttl == 3600);
        CHECK(r.owner_name() == std::string_view("\x03www\x04test\x00", 10));
        REQUIRE(rr.next(r));
        CHECK(r.section == 1);
        CHECK(r.type == type::NS);
        CHECK(rr.name_text(r.rdata_at) == "ns.test.");
        REQUIRE(rr.next(r));
        CHECK(r.section == 2);
        CHECK(r.type == type::OPT);
        CHECK(r.rclass == 1232);
        CHECK_FALSE(rr.next(r));
        CHECK_FALSE(rr.cut());
        CHECK(rr.section() == 3);
    }
    // Cut inside the authority record's data: the answer still reads, and the walk says where it stopped.
    {
        record_reader rr(b, 12 + 14 + 16 + 15);
        record_view r;
        REQUIRE(rr.next(r));
        CHECK_FALSE(rr.next(r));
        CHECK(rr.cut());
        CHECK(rr.section() == 1);
    }
    // Cut inside the question: no records at all.
    CHECK_FALSE(record_reader(b, 12 + 12).ok());
    CHECK_FALSE(record_reader(b, 11).ok());
    // Counts larger than the message: the walk ends at its end rather than reading past it.
    {
        std::string big = m;
        big[7] = 9;
        record_reader rr(reinterpret_cast<const uint8_t*>(big.data()), big.size());
        record_view r;
        int n = 0;
        while (rr.next(r))
            ++n;
        CHECK(n == 3);
        CHECK(rr.cut());
    }
    CHECK(character_strings(reinterpret_cast<const uint8_t*>("\x03" "abc\x02" "de\x05x"), 9) == "abcde");
}

TEST_CASE("wire: a host name for a question is labels of letters, digits, '-' and '_'")
{
    using socketley::dns::host_to_wire;
    std::string w;
    REQUIRE(host_to_wire("Mail.Example.TEST", w));
    CHECK(w == std::string("\x04mail\x07" "example\x04test\x00", 19));
    REQUIRE(host_to_wire("_dmarc.example.test.", w));
    CHECK(w == std::string("\x06_dmarc\x07" "example\x04test\x00", 21));
    for (const char* bad : {"", ".", "a..b", ".a", "a b", "a\\.b", "@", "a/b"})
    {
        CAPTURE(bad);
        CHECK_FALSE(host_to_wire(bad, w));
    }
    CHECK(host_to_wire(std::string(63, 'a') + ".test", w));
    CHECK_FALSE(host_to_wire(std::string(64, 'a') + ".test", w));
    std::string long_name;
    for (int i = 0; i < 4; ++i)
        long_name += std::string(62, 'a') + ".";
    CHECK(host_to_wire(long_name.substr(0, 253), w));
    CHECK_FALSE(host_to_wire(long_name + "aa", w));
}

TEST_CASE("dns feed: changes in one second each move the directory's time a second on, so each raises the serial")
{
    // One home for every feed test: the feed's directory is resolved once a process, under the HOME of the first
    // test that asks, and each test's guard removes that home -- a home of its own for each left the first's behind.
    const std::filesystem::path home = std::filesystem::temp_directory_path() / ("skl-feed-" + std::to_string(::getpid()));
    std::filesystem::create_directories(home);
    struct home_guard
    {
        const std::filesystem::path& path;
        ~home_guard()
        {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    } guard{home};
    ::setenv("HOME", home.c_str(), 1);
    REQUIRE(dns_feed::write_records("mail", "a.example.test. 300 IN TXT \"one\"\n"));
    const int64_t first = dns_feed::stamp_ns() / 1000000000;
    REQUIRE(first > 0);
    REQUIRE(dns_feed::write_records("mail", {}));
    const int64_t second = dns_feed::stamp_ns() / 1000000000;
    REQUIRE(dns_feed::write_records("mail", "a.example.test. 300 IN TXT \"two\"\n"));
    const int64_t third = dns_feed::stamp_ns() / 1000000000;
    CHECK(second > first);
    CHECK(third > second);
    // What is written again unchanged is no change.
    REQUIRE(dns_feed::write_records("mail", "a.example.test. 300 IN TXT \"two\"\n"));
    CHECK(dns_feed::stamp_ns() / 1000000000 == third);
}

TEST_CASE("dns feed: the zone list says where each zone is answered, and a line without that still reads")
{
    const std::filesystem::path home = std::filesystem::temp_directory_path() / ("skl-feed-" + std::to_string(::getpid()));
    std::filesystem::create_directories(home);
    struct home_guard
    {
        const std::filesystem::path& path;
        ~home_guard()
        {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    } guard{home};
    ::setenv("HOME", home.c_str(), 1);
    CHECK(dns_feed::zone_address("", 53) == "127.0.0.1:53");
    CHECK(dns_feed::zone_address("0.0.0.0", 5353) == "127.0.0.1:5353");
    CHECK(dns_feed::zone_address("10.1.2.3", 53) == "10.1.2.3:53");
    // :: is every address as 0.0.0.0 is, IPv4 among them, which a kernel without IPv6 leaves the only one.
    CHECK(dns_feed::zone_address("::", 53) == "127.0.0.1:53");
    CHECK(dns_feed::zone_address("::1", 53) == "[::1]:53");
    CHECK(dns_feed::zone_address("fd00::5", 53) == "[fd00::5]:53");
    REQUIRE(dns_feed::write_zones("ns example.test. 127.0.0.1:5300\nold other.test.\n\nns b.test. [::1]:53\n"));
    const auto z = dns_feed::read_zones();
    REQUIRE(z.size() == 3);
    CHECK((z[0].runtime == "ns" && z[0].origin == "example.test." && z[0].address == "127.0.0.1:5300"));
    // A line an older build wrote has no address, and the one after it is not taken as its third word.
    CHECK((z[1].runtime == "old" && z[1].origin == "other.test." && z[1].address.empty()));
    CHECK((z[2].runtime == "ns" && z[2].origin == "b.test." && z[2].address == "[::1]:53"));
}

TEST_CASE("dns feed: each change notes the names it reached, so a zone's serial moves with its own records alone")
{
    const std::filesystem::path home = std::filesystem::temp_directory_path() / ("skl-feed-" + std::to_string(::getpid()));
    std::filesystem::create_directories(home);
    struct home_guard
    {
        const std::filesystem::path& path;
        ~home_guard()
        {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    } guard{home};
    ::setenv("HOME", home.c_str(), 1);
    const auto second_of = [](std::string_view name)
    {
        int64_t s = -1;
        for (const auto& [n, sec] : dns_feed::read().reached)
            if (n == name)
                s = sec;
        return s;
    };
    REQUIRE(dns_feed::write_records("mail", "mx.a.test. 300 IN TXT \"one\"\n"));
    const int64_t first = dns_feed::stamp_ns() / 1000000000;
    CHECK(second_of("mx.a.test.") == first);
    // Made with every name at the second the directory stood at before.
    CHECK(second_of(".") < first);
    std::string path;
    REQUIRE(dns_feed::write_challenge("B.test", "v", "tok", path));
    const int64_t second = dns_feed::stamp_ns() / 1000000000;
    CHECK(second_of("_acme-challenge.b.test.") == second);
    CHECK(second_of("mx.a.test.") == first);
    // Removed, the name it reached moves on; an entrance's table reaches none.
    dns_feed::remove_challenge(path);
    const int64_t third = dns_feed::stamp_ns() / 1000000000;
    CHECK(second_of("_acme-challenge.b.test.") == third);
    const int64_t every = second_of(".");
    REQUIRE(dns_feed::write_routes("gate", "x\n"));
    CHECK(second_of(".") == every);
    CHECK(second_of("mx.a.test.") == first);
    // A name relative to every zone reaches every zone; an absolute one its own.
    REQUIRE(dns_feed::write_names({"chat", "www.a.test"}));
    const int64_t fourth = dns_feed::stamp_ns() / 1000000000;
    CHECK(second_of(".") == fourth);
    CHECK(second_of("www.a.test.") == fourth);
    REQUIRE(dns_feed::write_names({"chat"}));
    CHECK(second_of("www.a.test.") == dns_feed::stamp_ns() / 1000000000);
    CHECK(second_of(".") == fourth);

    // Each zone adds the latest second within it, and what falls in it is told apart from what falls in another.
    zone a = load("$ORIGIN a.test.\n@ IN SOA ns hm ( 7 1h 15m 1w 300 )\n  IN NS ns\nns IN A 192.0.2.1\n");
    zone b = load("$ORIGIN b.test.\n@ IN SOA ns hm ( 7 1h 15m 1w 300 )\n  IN NS ns\nns IN A 192.0.2.1\n");
    extra_records x;
    x.serial_add = 9999;
    std::string wa;
    REQUIRE(name_from_text("mx.a.test.", {}, wa));
    x.reached = {{"", 100}, {wa, 300}};
    x.records = {"mx.a.test. 300 IN TXT \"one\""};
    const std::string fb = extra_within(b, x);
    const std::string fa = extra_within(a, x);
    add_extra(a, x);
    add_extra(b, x);
    CHECK(a.serial == 7 + 300);
    CHECK(b.serial == 7 + 100);
    CHECK(a.feed == fa);
    x.records = {"mx.a.test. 300 IN TXT \"two\""};
    CHECK(extra_within(a, x) != fa);
    CHECK(extra_within(b, x) == fb);
    // Without the names a change reached, every zone takes the directory's second, as a feed an older build wrote.
    x.reached.clear();
    CHECK(extra_within(b, x) != fb);
}

namespace
{

// The data of an RRSIG over `owner`'s set of `covered`, signed with `pkey` under algorithm `alg` (tag `tag`), signer
// `zone`, valid around `now`.
std::string sign_with(EVP_PKEY* pkey, uint8_t alg, uint16_t tag, const std::string& zone, const std::string& owner,
                      uint16_t covered, const std::vector<std::string>& rdata, uint32_t now)
{
    std::string fields;
    socketley::bytes::append_be16(fields, covered);
    fields += static_cast<char>(alg);
    fields += static_cast<char>(rrsig_labels(owner));
    socketley::bytes::append_be32(fields, 300);
    socketley::bytes::append_be32(fields, now + 86400);
    socketley::bytes::append_be32(fields, now - 86400);
    socketley::bytes::append_be16(fields, tag);
    fields += zone;
    std::string data;
    signed_data(fields, owner, covered, rclass::IN, 300, rdata, data);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const EVP_MD* md = alg == 8 ? EVP_sha256() : nullptr;
    size_t len = 0;
    std::string sig;
    if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, pkey) == 1 &&
        EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1)
    {
        sig.resize(len);
        if (EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(sig.data()), &len,
                           reinterpret_cast<const unsigned char*>(data.data()), data.size()) != 1)
            sig.clear();
        sig.resize(len);
    }
    EVP_MD_CTX_free(ctx);
    return sig.empty() ? std::string() : fields + sig;
}

std::string bn_bytes(EVP_PKEY* k, const char* name)
{
    BIGNUM* b = nullptr;
    if (EVP_PKEY_get_bn_param(k, name, &b) != 1)
        return {};
    std::string out(static_cast<size_t>(BN_num_bytes(b)), '\0');
    BN_bn2bin(b, reinterpret_cast<unsigned char*>(out.data()));
    BN_free(b);
    return out;
}

}   // namespace

TEST_CASE("validator: a set our signer signed is secure, and every way it can be wrong says which")
{
    zone_key key;
    const zone z = signed_example(key);
    const uint32_t now = 1800000000;
    const node* mail = z.find(wire("mail.example.com."));
    const node* apex = z.find(z.origin);
    REQUIRE(mail);
    REQUIRE(apex);
    const rrset* a = mail->find(type::A);
    const rrset* sig = mail->sig(type::A);
    const rrset* keys = apex->find(type::DNSKEY);
    REQUIRE(a);
    REQUIRE(sig);
    REQUIRE(keys);
    const std::string owner = wire("mail.example.com.");
    validation_budget b;
    verdict r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &a->rdata}, sig->rdata, keys->rdata, z.origin, now, b);
    CHECK(r.state == security::secure);
    CHECK(r.ttl_cap <= 3600);
    CHECK_FALSE(r.wildcard);

    // Another address, a clock past the window or before it, no signature, another zone's name as signer.
    std::vector<std::string> other = a->rdata;
    other[0][3] = static_cast<char>(other[0][3] ^ 1);
    r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &other}, sig->rdata, keys->rdata, z.origin, now, b);
    CHECK(r.state == security::bogus);
    CHECK(r.ede == ede::bogus);
    r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &a->rdata}, sig->rdata, keys->rdata, z.origin,
                       now + 60 * 86400, b);
    CHECK(r.ede == ede::signature_expired);
    r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &a->rdata}, sig->rdata, keys->rdata, z.origin,
                       now - 60 * 86400, b);
    CHECK(r.ede == ede::signature_not_yet_valid);
    r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &a->rdata}, {}, keys->rdata, z.origin, now, b);
    CHECK(r.ede == ede::rrsigs_missing);
    r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &a->rdata}, sig->rdata, keys->rdata, wire("com."), now, b);
    CHECK(r.state == security::bogus);
    CHECK(r.ede == ede::rrsigs_missing);
    // Keys of no tag the signature names.
    r = validate_rrset(rrset_view{owner, type::A, rclass::IN, &a->rdata}, sig->rdata, {}, z.origin, now, b);
    CHECK(r.ede == ede::dnskey_missing);

    // A name a wildcard answered is checked as the wildcard, and says so.
    const node* wild = z.find(wire("*.apps.example.com."));
    REQUIRE(wild);
    r = validate_rrset(rrset_view{wire("x.apps.example.com."), type::A, rclass::IN, &wild->find(type::A)->rdata},
                       wild->sig(type::A)->rdata, keys->rdata, z.origin, now, b);
    CHECK(r.state == security::secure);
    CHECK(r.wildcard);
    CHECK(r.wildcard_labels == 3);

    // The DNSKEY set is secure through a DS that names its key, and through nothing else.
    std::string ds;
    socketley::bytes::append_be16(ds, key.tag);
    ds += '\x0d';
    ds += '\x02';
    ds += socketley::jws::sha256(z.origin + key.dnskey);
    CHECK(ds_matches(z.origin, key.dnskey, ds) == 1);
    const rrset* ksig = apex->sig(type::DNSKEY);
    REQUIRE(ksig);
    r = validate_dnskeys(z.origin, keys->rdata, ksig->rdata, {ds}, now, b);
    CHECK(r.state == security::secure);
    std::string wrong = ds;
    wrong.back() = static_cast<char>(wrong.back() ^ 1);
    CHECK(ds_matches(z.origin, key.dnskey, wrong) == 0);
    r = validate_dnskeys(z.origin, keys->rdata, ksig->rdata, {wrong}, now, b);
    CHECK(r.state == security::bogus);
    CHECK(r.ede == ede::dnskey_missing);
    // A digest this build does not know (GOST, 3) makes the zone insecure rather than bogus.
    std::string gost = ds;
    gost[3] = 3;
    r = validate_dnskeys(z.origin, keys->rdata, ksig->rdata, {gost}, now, b);
    CHECK(r.state == security::insecure);
    CHECK(r.ede == ede::unsupported_ds_digest);
    std::string dsa = ds;
    dsa[2] = 3;
    r = validate_dnskeys(z.origin, keys->rdata, ksig->rdata, {dsa}, now, b);
    CHECK(r.state == security::insecure);
}

TEST_CASE("validator: RSA/SHA-256 and Ed25519 signatures made by OpenSSL here verify, and a budget stops the checking")
{
    const uint32_t now = 1800000000;
    const std::string zone = wire("example.net."), owner = wire("www.example.net.");
    const std::vector<std::string> rdata{std::string("\xc0\x00\x02\x01", 4)};
    // Ed25519 (RFC 8080): the key is its 32 raw bytes.
    EVP_PKEY* ed = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
    REQUIRE(ed);
    std::string pub(32, '\0');
    size_t publen = pub.size();
    REQUIRE(EVP_PKEY_get_raw_public_key(ed, reinterpret_cast<unsigned char*>(pub.data()), &publen) == 1);
    const std::string ed_key = std::string("\x01\x01\x03\x0f", 4) + pub;
    const std::string ed_sig = sign_with(ed, 15, key_tag(ed_key), zone, owner, type::A, rdata, now);
    REQUIRE_FALSE(ed_sig.empty());
    validation_budget b;
    CHECK(validate_rrset(rrset_view{owner, type::A, rclass::IN, &rdata}, {ed_sig}, {ed_key}, zone, now, b).state ==
          security::secure);
    // RSA/SHA-256 (RFC 5702): the exponent's length, the exponent, the modulus (RFC 3110).
    EVP_PKEY* rsa = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
    REQUIRE(rsa);
    const std::string e = bn_bytes(rsa, OSSL_PKEY_PARAM_RSA_E), n = bn_bytes(rsa, OSSL_PKEY_PARAM_RSA_N);
    const std::string rsa_key = std::string("\x01\x00\x03\x08", 4) + static_cast<char>(e.size()) + e + n;
    const std::string rsa_sig = sign_with(rsa, 8, key_tag(rsa_key), zone, owner, type::A, rdata, now);
    REQUIRE_FALSE(rsa_sig.empty());
    CHECK(validate_rrset(rrset_view{owner, type::A, rclass::IN, &rdata}, {rsa_sig}, {rsa_key}, zone, now, b).state ==
          security::secure);
    // Signed by one, checked against the other's key under the same tag is not proof.
    CHECK(verify_signature(15, pub, "x", "y") == 0);
    CHECK(verify_signature(99, pub, "x", "y") == -1);
    // A key flagged as no zone key, or revoked, signs nothing.
    std::string not_zone = ed_key;
    not_zone[0] = 0;
    CHECK(validate_rrset(rrset_view{owner, type::A, rclass::IN, &rdata}, {ed_sig}, {not_zone}, zone, now, b).state ==
          security::bogus);
    // Once the budget is spent nothing more is checked, and the answer is bogus rather than slow (KeyTrap).
    validation_budget none{0};
    const verdict spent =
        validate_rrset(rrset_view{owner, type::A, rclass::IN, &rdata}, {ed_sig}, {ed_key}, zone, now, none);
    CHECK(spent.state == security::bogus);
    CHECK(spent.ede == ede::other);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
}

TEST_CASE("validator: NSEC spans, NSEC3 hashes of RFC 5155's example and their spans")
{
    CHECK(nsec_covers(wire("a.example."), wire("c.example."), wire("b.example.")));
    CHECK_FALSE(nsec_covers(wire("a.example."), wire("c.example."), wire("d.example.")));
    CHECK_FALSE(nsec_covers(wire("a.example."), wire("c.example."), wire("a.example.")));
    // The last span wraps to the apex.
    CHECK(nsec_covers(wire("z.example."), wire("example."), wire("zz.example.")));
    CHECK_FALSE(nsec_covers(wire("z.example."), wire("example."), wire("b.example.")));

    std::string salt;
    REQUIRE(socketley::base64::decode("qrvM3Q==", salt));   // aabbccdd
    CHECK(base32hex_encode(nsec3_hash(wire("example."), salt, 12)) == "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
    CHECK(base32hex_encode(nsec3_hash(wire("a.example."), salt, 12)) == "35mthgpgcu1qg68fab165klnsnk3dpvl");
    std::string raw;
    REQUIRE(base32hex_decode("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM", raw));
    CHECK(raw == nsec3_hash(wire("example."), salt, 12));
    CHECK_FALSE(base32hex_decode("0p9mhaveqvm6t7vbl5lop2u3t2rp3to!", raw));
    CHECK(nsec3_covers("\x10", "\x30", "\x20"));
    CHECK_FALSE(nsec3_covers("\x10", "\x30", "\x40"));
    CHECK(nsec3_covers("\x30", "\x10", "\x40"));
    CHECK(nsec3_covers("\x30", "\x10", "\x05"));

    // An NSEC3 record's data: hash 1, flags (opt-out), iterations, salt, next hash, bitmap.
    std::string rd("\x01\x01\x00\x0c\x04\xaa\xbb\xcc\xdd\x02\xab\xcd\x00\x01\x40", 15);
    nsec3_fields f;
    REQUIRE(parse_nsec3(rd, f));
    CHECK(f.opt_out());
    CHECK(f.iterations == 12);
    CHECK(f.salt.size() == 4);
    CHECK(f.next == std::string_view("\xab\xcd", 2));
    CHECK(bitmap_has(f.bitmap, type::A));
    CHECK_FALSE(parse_nsec3(rd.substr(0, 10), f));
}

namespace
{

// NSEC3 data: SHA-1, `flags`, `iterations`, `salt`, the next owner's hash and the types.
std::string nsec3_rdata(uint8_t flags, uint16_t iterations, const std::string& salt, const std::string& next,
                        std::vector<uint16_t> types)
{
    std::string rd;
    rd += '\x01';
    rd += static_cast<char>(flags);
    rd += static_cast<char>(iterations >> 8);
    rd += static_cast<char>(iterations);
    rd += static_cast<char>(salt.size());
    rd += salt;
    rd += static_cast<char>(next.size());
    rd += next;
    return rd + type_bitmap(std::move(types));
}

// The NSEC3 chain of the zone n3. (no salt, `iterations` extra): its apex, www and the empty name many; `keep` holds
// the rdata the records view.
std::vector<nsec3_record> n3_chain(uint16_t iterations, std::vector<std::string>& keep)
{
    std::vector<std::pair<std::string, std::vector<uint16_t>>> names;
    for (const char* n : {"n3.", "www.n3.", "many.n3."})
        names.emplace_back(nsec3_hash(wire(n), {}, iterations), std::vector<uint16_t>{});
    names[0].second = {type::NS, type::SOA, type::RRSIG, type::DNSKEY, type::NSEC3PARAM};
    names[1].second = {type::A, type::RRSIG};
    std::sort(names.begin(), names.end());
    keep.clear();
    for (size_t i = 0; i < names.size(); ++i)
        keep.push_back(nsec3_rdata(0, iterations, {}, names[(i + 1) % names.size()].first, names[i].second));
    std::vector<nsec3_record> out;
    for (size_t i = 0; i < names.size(); ++i)
        out.push_back(nsec3_record{names[i].first, keep[i]});
    return out;
}

std::string deep_name(int labels)
{
    std::string text;
    for (int i = 1; i < labels; ++i)
        text += "a.";
    return wire((text + "n3.").c_str());
}

}   // namespace

TEST_CASE("validator: NSEC3 proofs hash within a question's budget (CVE-2023-50868)")
{
    std::vector<std::string> keep;
    const auto chain = n3_chain(max_nsec3_iterations, keep);
    const int per_name = max_nsec3_iterations + 1;

    // NXDOMAIN under the apex: the encloser's hash, the next closer's and the wildcard's.
    validation_budget b;
    nsec3_denial d = nsec3_deny(wire("nope.n3."), type::A, false, false, -1, chain, b);
    CHECK(d.proven);
    CHECK_FALSE(d.spent);
    CHECK(b.hashes == validation_budget{}.hashes - 3 * per_name);
    // NODATA: the name's own record.
    b = {};
    d = nsec3_deny(wire("www.n3."), type::TXT, false, true, -1, chain, b);
    CHECK(d.proven);

    // Forty labels: every candidate encloser hashed until the question's budget is gone, then no proof and no more.
    b = {};
    d = nsec3_deny(deep_name(40), type::A, false, false, -1, chain, b);
    CHECK_FALSE(d.proven);
    CHECK(d.spent);
    CHECK(b.hashes == 0);
    // The budget is the question's: a second proof after it is spent hashes nothing.
    d = nsec3_deny(wire("nope.n3."), type::A, false, false, -1, chain, b);
    CHECK(d.spent);
    CHECK(b.hashes == 0);
    // The same depth with no extra iterations costs a round a name, and is proven.
    b = {};
    const auto plain = n3_chain(0, keep);
    CHECK(nsec3_deny(deep_name(40), type::A, false, false, -1, plain, b).proven);

    // More iterations than RFC 9276's bound: insecure, and nothing hashed.
    std::vector<std::string> keep2;
    auto many = n3_chain(max_nsec3_iterations, keep2);
    keep2[0] = nsec3_rdata(0, max_nsec3_iterations + 1, {}, std::string(20, 'x'), {type::A});
    many[0].rdata = keep2[0];
    b = {};
    d = nsec3_deny(wire("nope.n3."), type::A, false, false, -1, many, b);
    CHECK(d.too_many);
    CHECK_FALSE(d.proven);
    CHECK(b.hashes == validation_budget{}.hashes);
}

TEST_CASE("validator: a parent's no-DS proof -- the cut found, records of 65,535 iterations not hashed, the rest within "
          "the budget")
{
    const std::string zone = wire("child.n3.");
    const std::string h = nsec3_hash(zone, "s", max_nsec3_iterations);
    const std::string label = base32hex_encode(h);
    const std::string owner = std::string(1, static_cast<char>(label.size())) + label + wire("n3.");
    const std::string cut = nsec3_rdata(0, max_nsec3_iterations, "s", std::string(20, '\xff'), {type::NS});
    const std::string huge = nsec3_rdata(0, 65535, "t", std::string(20, '\xff'), {type::NS});

    validation_budget b;
    no_ds_proof p = prove_no_ds(zone, {proof_record{type::NSEC3, owner, cut}}, b);
    CHECK(p.matched);
    CHECK(p.cut);
    CHECK(b.hashes == validation_budget{}.hashes - (max_nsec3_iterations + 1));

    // A record past the bound is not hashed for at all: the zone insecure, the budget untouched.
    b = {};
    p = prove_no_ds(zone, {proof_record{type::NSEC3, owner, huge}}, b);
    CHECK(p.too_many);
    CHECK_FALSE(p.matched);
    CHECK(b.hashes == validation_budget{}.hashes);

    // Records alike hash the zone once between them; a hundred salts stop at the budget.
    std::vector<std::string> salts;
    std::vector<proof_record> alike, salted;
    for (int i = 0; i < 100; ++i)
    {
        alike.push_back(proof_record{type::NSEC3, owner, cut});
        salts.push_back(nsec3_rdata(0, max_nsec3_iterations, "salt" + std::to_string(i), std::string(20, '\xff'),
                                    {type::NS}));
    }
    for (const std::string& rd : salts)
        salted.push_back(proof_record{type::NSEC3, owner, rd});
    b = {};
    CHECK(prove_no_ds(zone, alike, b).cut);
    CHECK(b.hashes == validation_budget{}.hashes - (max_nsec3_iterations + 1));
    b = {};
    p = prove_no_ds(zone, salted, b);
    CHECK_FALSE(p.matched);
    CHECK(p.spent);
    CHECK(b.hashes == 0);
}

TEST_CASE("zones: a set finds the longest zone a name is in, by its index as by a walk, and 100,000 zones are found at once")
{
    const auto mk = [](const std::string& origin) {
        zone z;
        std::string why;
        const std::string text = "$ORIGIN " + origin + "\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\n";
        REQUIRE_MESSAGE(parse_zone(text, {}, z, why), why);
        return std::make_shared<zone>(std::move(z));
    };
    zone_set zs;
    for (const char* o : {"lab.", "example.lab.", "sub.example.lab.", "other.lab."})
        zs.zones.push_back(mk(o));
    std::string w;
    const auto found = [&](const char* name) {
        REQUIRE(name_from_text(name, {}, w));
        const zone* z = zs.find(w);
        return z ? to_text(z->origin) : std::string("none");
    };
    // Unindexed: the walk.
    CHECK(found("www.sub.example.lab.") == "sub.example.lab.");
    CHECK(found("www.example.lab.") == "example.lab.");
    CHECK(found("x.lab.") == "lab.");
    CHECK(found("www.example.com.") == "none");
    zs.index();
    CHECK(found("www.sub.example.lab.") == "sub.example.lab.");
    CHECK(found("a.b.c.sub.example.lab.") == "sub.example.lab.");
    CHECK(found("www.example.lab.") == "example.lab.");
    CHECK(found("example.lab.") == "example.lab.");
    CHECK(found("x.lab.") == "lab.");
    CHECK(found("www.example.com.") == "none");
    REQUIRE(name_from_text("other.lab.", {}, w));
    REQUIRE(zs.of_origin(w) != nullptr);
    // A zone added after the index: the walk again, until index() sees it.
    zs.zones.push_back(mk("new.lab."));
    CHECK(found("www.new.lab.") == "new.lab.");

    zone_set big;
    for (int i = 0; i < 100000; ++i)
        big.zones.push_back(mk("z" + std::to_string(i) + ".cold."));
    big.index();
    const auto t0 = std::chrono::steady_clock::now();
    int hits = 0;
    for (int i = 0; i < 100000; ++i)
    {
        REQUIRE(name_from_text(("www.z" + std::to_string(i) + ".cold.").c_str(), {}, w));
        hits += big.find(w) != nullptr;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(hits == 100000);
    // 100,000 finds over 100,000 zones: by the walk, 10^10 comparisons; by the index, well under a second.
    CHECK(ms < 2000);
}

TEST_CASE("zones: a TLD of 100,000 delegations reads in a moment, and a record below a cut that is not glue is still refused")
{
    std::string text = "$ORIGIN cold.\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\n";
    for (int i = 0; i < 100000; ++i)
        text += "z" + std::to_string(i) + " NS ns.z" + std::to_string(i) + "\nns.z" + std::to_string(i) + " A 192.0.2.2\n";
    zone z;
    std::string why;
    // This thread's CPU time, which neither a parallel suite nor a sanitizer's slower build stretches past the bound.
    const auto cpu_ms = [] { timespec ts{}; clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts); return ts.tv_sec * 1000 + ts.tv_nsec / 1000000; };
    const auto t0 = cpu_ms();
    REQUIRE_MESSAGE(parse_zone(text, {}, z, why), why);
    const auto ms = cpu_ms() - t0;
    MESSAGE("100,000 delegations read in " << ms << " ms of CPU");
    // Each name against every cut was 2*10^10 comparisons, minutes; against the cuts above it, a few each.
    CHECK(ms < 10000);
    CHECK(z.has_cuts);
    zone bad;
    CHECK_FALSE(parse_zone("$ORIGIN cold.\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\nz1 NS ns.z1\n"
                           "ns.z1 A 192.0.2.2\nwww.z1 TXT \"not glue\"\n",
                           {}, bad, why));
    CHECK(why.find("delegated by the NS records of z1.cold.") != std::string::npos);
}

TEST_CASE("zones: the flat index finds every name the table holds, and none it does not")
{
    std::string text = "$ORIGIN flat.lab.\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\n*.w A 192.0.2.9\n";
    for (int i = 0; i < 20000; ++i)
        text += "h" + std::to_string(i) + " A 192.0.2.2\n";
    zone z;
    std::string why;
    REQUIRE_MESSAGE(parse_zone(text, {}, z, why), why);
    zone_set zs;
    zs.zones.push_back(std::make_shared<zone>(std::move(z)));
    zs.index();
    const zone& in = *zs.zones.front();
    size_t found = 0;
    for (const auto& [name, nd] : in.names)
        found += in.find(name) == &nd;
    CHECK(found == in.names.size());
    std::string w;
    size_t stray = 0;
    for (int i = 0; i < 20000; ++i)
    {
        REQUIRE(name_from_text(("x" + std::to_string(i) + ".flat.lab.").c_str(), {}, w));
        stray += in.find(w) != nullptr;
    }
    CHECK(stray == 0);
    CHECK(ask(zs, query("h19999.flat.lab.", type::A)).r.rcode() == rcode::NOERROR);
    CHECK(ask(zs, query("x1.flat.lab.", type::A)).r.rcode() == rcode::NXDOMAIN);
    const ask_result wild = ask(zs, query("any.w.flat.lab.", type::A));
    CHECK(wild.r.rcode() == rcode::NOERROR);
    CHECK(wild.r.an == 1);
}
