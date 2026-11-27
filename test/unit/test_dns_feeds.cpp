// The resolver's pieces that speak to others: TSIG against dnspython's MACs, a Response Policy Zone as list rules,
// dnstap messages as dnstap.proto lays them out, DoH's JSON form, and an Apple profile.
#include "doctest.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "shared/dns/apple_profile.h"
#include "shared/dns/dnstap.h"
#include "shared/dns/rpz.h"
#include "shared/dns/tsig.h"
#include "shared/dns/wire.h"
#include "shared/dns/zone_probe.h"
#include "shared/dns/zonemd.h"
#include "shared/http/doh_json.h"
#include "shared/util/protobuf_wire.h"

using namespace socketley::dns;

namespace
{

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
    return out;
}

std::string wire_of(const char* text)
{
    std::string w;
    REQUIRE(name_from_text(text, std::string_view("\0", 1), w));
    return w;
}

tsig::key test_key(tsig::algorithm alg)
{
    tsig::key k;
    k.name = wire_of("k1.example.");
    k.alg = alg;
    for (int i = 0; i < 32; ++i)
        k.secret.push_back(static_cast<char>(i));
    return k;
}

// dnspython 2.9's `make_query("example.com.", "SOA", use_edns=False)` with ID 0x1234, flags 0, signed at 1700000000
// with fudge 300 by k1.example. (the secret bytes 0..31): the unsigned query, then the signed one of each algorithm.
const std::string unsigned_query = unhex("123400000001000000000000076578616d706c6503636f6d0000060001");
const std::string signed_sha256 = unhex(
    "123400000001000000000001076578616d706c6503636f6d0000060001026b31076578616d706c650000fa00ff00000000003d0b686d6163"
    "2d7368613235360000006553f100012c0020953e921a1565f62c945a755362acdcb6bc5d83bab2b22b69e1cad747584bcb8c123400000000");
const std::string signed_sha512 = unhex(
    "123400000001000000000001076578616d706c6503636f6d0000060001026b31076578616d706c650000fa00ff00000000005d0b686d6163"
    "2d7368613531320000006553f100012c004055f8f14f5138253f122b65ff24f2294a73022c363772cae7ec1cc031445acb9db6997e678135"
    "a81a9f1cb0ef58f11070a3e73ddfa376ee4af2c41ed39b40458b123400000000");
// dnspython's answer to the sha256 query, `example.com. 300 IN A 192.0.2.1`, signed after its MAC.
const std::string request_mac = unhex("953e921a1565f62c945a755362acdcb6bc5d83bab2b22b69e1cad747584bcb8c");
const std::string signed_answer = unhex(
    "123480000001000100000001076578616d706c6503636f6d0000060001c00c000100010000012c0004c0000201026b31076578616d706c65"
    "0000fa00ff00000000003d0b686d61632d7368613235360000006553f100012c00205ed41415d132314722d46affe4a44e799d559b7e0213"
    "efa9f291f4865032d493123400000000");
constexpr int64_t signed_at = 1700000000;

}   // namespace

TEST_CASE("tsig: a query signed as dnspython signs it, with HMAC-SHA256 and HMAC-SHA512")
{
    for (const auto alg : {tsig::algorithm::hmac_sha256, tsig::algorithm::hmac_sha512})
    {
        const tsig::key k = test_key(alg);
        std::string msg = unsigned_query, mac;
        REQUIRE(tsig::sign(msg, k, signed_at, mac));
        CHECK(msg == (alg == tsig::algorithm::hmac_sha256 ? signed_sha256 : signed_sha512));
        CHECK(mac.size() == (alg == tsig::algorithm::hmac_sha256 ? 32u : 64u));
    }
}

TEST_CASE("tsig: a signed request verified, and the errors a server answers a wrong one with")
{
    const tsig::key k = test_key(tsig::algorithm::hmac_sha256);
    const auto lookup = [&](std::string_view name) -> const tsig::key* { return name == k.name ? &k : nullptr; };
    const auto* m = reinterpret_cast<const uint8_t*>(signed_sha256.data());

    auto c = tsig::verify_request(m, signed_sha256.size(), lookup, signed_at + 10);
    CHECK(c.present);
    CHECK(c.error == 0);
    CHECK(c.used == &k);
    CHECK(c.mac == request_mac);
    CHECK(c.start == unsigned_query.size());

    // Outside the fudge either way.
    CHECK(tsig::verify_request(m, signed_sha256.size(), lookup, signed_at + 301).error == tsig::badtime);
    CHECK(tsig::verify_request(m, signed_sha256.size(), lookup, signed_at - 301).error == tsig::badtime);
    // A key the server does not hold.
    CHECK(tsig::verify_request(m, signed_sha256.size(), [](std::string_view) -> const tsig::key* { return nullptr; },
                               signed_at)
              .error == tsig::badkey);
    // One byte of the question changed: the MAC no longer covers it.
    std::string bent = signed_sha256;
    bent[13] ^= 0x20;
    CHECK(tsig::verify_request(reinterpret_cast<const uint8_t*>(bent.data()), bent.size(), lookup, signed_at).error ==
          tsig::badsig);
    // Another secret under the same name.
    tsig::key other = k;
    other.secret[0] ^= 1;
    CHECK(tsig::verify_request(m, signed_sha256.size(),
                               [&](std::string_view) -> const tsig::key* { return &other; }, signed_at)
              .error == tsig::badsig);
    // No TSIG at all.
    const auto none = tsig::verify_request(reinterpret_cast<const uint8_t*>(unsigned_query.data()),
                                           unsigned_query.size(), lookup, signed_at);
    CHECK_FALSE(none.present);
}

TEST_CASE("tsig: a response signed after the request's MAC as dnspython signs it, and verified message by message")
{
    const tsig::key k = test_key(tsig::algorithm::hmac_sha256);
    // The answer as written before its TSIG: the additional count 0.
    std::string body = signed_answer.substr(0, signed_answer.size() - (signed_sha256.size() - unsigned_query.size()));
    body[11] = 0;
    std::string msg = body;
    REQUIRE(tsig::sign_response(msg, k, request_mac, signed_at));
    CHECK(msg == signed_answer);

    std::string why;
    tsig::verifier v(k, request_mac);
    CHECK_MESSAGE(v.take(reinterpret_cast<const uint8_t*>(signed_answer.data()), signed_answer.size(), signed_at, why),
                  why);
    CHECK(v.last_signed());

    // Verified against another request's MAC, it fails.
    tsig::verifier wrong(k, std::string(32, '\0'));
    CHECK_FALSE(wrong.take(reinterpret_cast<const uint8_t*>(signed_answer.data()), signed_answer.size(), signed_at,
                           why));
    // A first message unsigned is refused.
    tsig::verifier first(k, request_mac);
    CHECK_FALSE(first.take(reinterpret_cast<const uint8_t*>(body.data()), body.size(), signed_at, why));
}

TEST_CASE("rpz: QNAME triggers and their actions as list rules")
{
    const std::string origin = wire_of("rpz.lab.");
    const auto rec = [&](const char* owner, uint16_t t, std::string rdata) {
        xfr::record r;
        r.owner = wire_of(owner);
        r.type = t;
        r.rclass = 1;
        r.ttl = 60;
        r.rdata = std::move(rdata);
        return r;
    };
    std::string a4(4, '\0'), a6(16, '\0');
    a4 = std::string("\xc0\x00\x02\x07", 4);
    a6[0] = 0x20;
    a6[1] = 0x01;
    a6[2] = 0x0d;
    a6[3] = static_cast<char>(0xb8);
    a6[15] = 7;
    const std::vector<xfr::record> zone = {
        rec("rpz.lab.", type::SOA, std::string(22, '\0')),
        rec("bad.example.rpz.lab.", type::CNAME, std::string("\0", 1)),
        rec("*.tracker.example.rpz.lab.", type::CNAME, std::string("\x01*\0", 3)),
        rec("ok.example.rpz.lab.", type::CNAME, std::string("\x0crpz-passthru\0", 14)),
        rec("drop.example.rpz.lab.", type::CNAME, std::string("\x08rpz-drop\0", 10)),
        rec("tcp.example.rpz.lab.", type::CNAME, std::string("\x0crpz-tcp-only\0", 14)),
        rec("local.example.rpz.lab.", type::A, a4),
        rec("local.example.rpz.lab.", type::AAAA, a6),
        rec("other.example.rpz.lab.", type::CNAME, wire_of("elsewhere.example.")),
        rec("32.7.2.0.192.rpz-ip.rpz.lab.", type::CNAME, std::string("\0", 1)),
        rec("24.0.2.0.198.rpz-client-ip.rpz.lab.", type::CNAME, std::string("\x08rpz-drop\0", 10)),
        rec("ns.bad.example.rpz-nsdname.rpz.lab.", type::CNAME, std::string("\0", 1)),
        rec("32.1.0.0.10.rpz-nsip.rpz.lab.", type::CNAME, std::string("\0", 1)),
        rec("x.rpz-ip.rpz.lab.", type::CNAME, std::string("\0", 1)),
        rec("outside.example.", type::CNAME, std::string("\0", 1)),
    };
    rpz::counts c;
    const std::string list = rpz::to_list(origin, zone, c);
    CHECK(list == "|bad.example^$dnsrewrite=NXDOMAIN\n"
                  "*.tracker.example$dnsrewrite=NOERROR\n"
                  "@@|ok.example^\n"
                  "|drop.example^$dnsrewrite=DROP\n"
                  "|tcp.example^$dnsrewrite=TCP-ONLY\n"
                  "|local.example^$dnstype=A,dnsrewrite=NOERROR;A;192.0.2.7\n"
                  "|local.example^$dnstype=AAAA,dnsrewrite=NOERROR;AAAA;2001:db8::7\n"
                  "|local.example^$dnstype=~A|~AAAA,dnsrewrite=NOERROR\n"
                  "@ip 192.0.2.7/32$dnsrewrite=NXDOMAIN\n"
                  "@client 198.0.2.0/24$dnsrewrite=DROP\n"
                  "@nsdname |ns.bad.example^$dnsrewrite=NXDOMAIN\n"
                  "@nsip 10.0.0.1/32$dnsrewrite=NXDOMAIN\n");
    // A CNAME to another name, and an address trigger that does not read.
    CHECK(c.unsupported == 2);
    CHECK(c.rules == 12);
}

TEST_CASE("dnstap: a client's question and answer as dnstap.proto lays out a Dnstap message")
{
    sockaddr_storage ss{};
    auto& a = reinterpret_cast<sockaddr_in&>(ss);
    a.sin_family = AF_INET;
    a.sin_port = htons(40000);
    ::inet_pton(AF_INET, "192.0.2.9", &a.sin_addr);
    const std::string q = "QUERY-BYTES", r = "ANSWER-BYTES";
    const int64_t t1 = 1700000000123456789LL, t2 = 1700000000223456789LL;
    const std::string m = dnstap_writer::encode(true, ss, dnstap_writer::proto::dot, q, r, t1, t2, "home");

    namespace pb = socketley::protobuf;
    auto d = pb::sub(m);
    uint32_t f = 0, wt = 0;
    std::string_view identity, version, message;
    uint64_t dtype = 0;
    while (d.tag(f, wt))
    {
        if (f == 1)
            REQUIRE(d.bytes(identity));
        else if (f == 2)
            REQUIRE(d.bytes(version));
        else if (f == 14)
            REQUIRE(d.bytes(message));
        else if (f == 15)
            REQUIRE(d.varint(dtype));
        else
            REQUIRE(d.skip(wt));
    }
    CHECK(identity == "home");
    CHECK(version == "socketley");
    CHECK(dtype == 1);   // MESSAGE

    auto mm = pb::sub(message);
    uint64_t type = 0, family = 0, protocol = 0, port = 0, qsec = 0, rsec = 0;
    uint32_t qnsec = 0, rnsec = 0;
    std::string_view addr, qm, rm;
    while (mm.tag(f, wt))
    {
        uint64_t v = 0;
        switch (f)
        {
            case 1: REQUIRE(mm.varint(type)); break;
            case 2: REQUIRE(mm.varint(family)); break;
            case 3: REQUIRE(mm.varint(protocol)); break;
            case 4: REQUIRE(mm.bytes(addr)); break;
            case 6: REQUIRE(mm.varint(port)); break;
            case 8: REQUIRE(mm.varint(qsec)); break;
            case 9: REQUIRE(mm.fixed32(qnsec)); break;
            case 10: REQUIRE(mm.bytes(qm)); break;
            case 12: REQUIRE(mm.varint(rsec)); break;
            case 13: REQUIRE(mm.fixed32(rnsec)); break;
            case 14: REQUIRE(mm.bytes(rm)); break;
            default: (void)v; REQUIRE(mm.skip(wt));
        }
    }
    CHECK(type == 6);       // CLIENT_RESPONSE
    CHECK(family == 1);     // INET
    CHECK(protocol == 3);   // DOT
    CHECK(addr == std::string_view("\xc0\x00\x02\x09", 4));
    CHECK(port == 40000);
    CHECK(qsec == 1700000000);
    CHECK(qnsec == 123456789);
    CHECK(rsec == 1700000000);
    CHECK(rnsec == 223456789);
    CHECK(qm == q);
    CHECK(rm == r);

    // A question alone carries no response fields.
    const std::string only = dnstap_writer::encode(false, ss, dnstap_writer::proto::udp, q, {}, t1, 0, "home");
    CHECK(only.find(r) == std::string::npos);
}

TEST_CASE("doh_json: a request taken to its query and an answer written as Google's and Cloudflare's JSON")
{
    using namespace socketley::http;
    CHECK(doh_json::wanted("name=example.com", ""));
    CHECK_FALSE(doh_json::wanted("dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE", ""));
    CHECK(doh_json::wanted("", "application/dns-json"));

    std::string msg, name;
    uint16_t qtype = 0;
    REQUIRE(doh_json::take_query("name=example.com&type=AAAA&do=1&cd=1", msg, name, qtype) == 0);
    CHECK(qtype == type::AAAA);
    REQUIRE(msg.size() > header_len);
    CHECK((static_cast<uint8_t>(msg[3]) & 0x10) != 0);   // CD
    CHECK(msg.find(std::string("\x07" "example\x03" "com\x00", 13)) != std::string::npos);
    CHECK(doh_json::take_query("name=example.com&type=28", msg, name, qtype) == 0);
    CHECK(qtype == 28);
    CHECK(doh_json::take_query("name=example.com&type=NOPE", msg, name, qtype) == 400);
    CHECK(doh_json::take_query("type=A", msg, name, qtype) == 400);
    CHECK(doh_json::take_query("name=" + std::string(300, 'a'), msg, name, qtype) == 400);

    // An answer: example.com. 300 A 192.0.2.1.
    REQUIRE(doh_json::take_query("name=example.com", msg, name, qtype) == 0);
    std::string ans = msg.substr(0, header_len + 13 + 4);
    ans[2] = static_cast<char>(0x81);
    ans[3] = static_cast<char>(0x80);
    ans[7] = 1;
    ans[11] = 0;
    ans += std::string("\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01", 16);
    const std::string j = doh_json::answer(reinterpret_cast<const uint8_t*>(ans.data()), ans.size(), name, qtype);
    CHECK(j.find("\"Status\":0") != std::string::npos);
    CHECK(j.find("\"RD\":true") != std::string::npos);
    CHECK(j.find("\"RA\":true") != std::string::npos);
    CHECK(j.find("\"name\":\"example.com.\"") != std::string::npos);
    CHECK(j.find("\"TTL\":300") != std::string::npos);
    CHECK(j.find("\"data\":\"192.0.2.1\"") != std::string::npos);
    // The Status is the answer's rcode: NXDOMAIN is 3.
    std::string nx = ans.substr(0, header_len + 13 + 4);
    nx[3] = static_cast<char>(0x83);
    nx[7] = 0;
    CHECK(doh_json::answer(reinterpret_cast<const uint8_t*>(nx.data()), nx.size(), name, qtype).find("\"Status\":3") !=
          std::string::npos);
    // An answer that does not read is SERVFAIL.
    CHECK(doh_json::answer(reinterpret_cast<const uint8_t*>(ans.data()), 5, name, qtype).find("\"Status\":2") !=
          std::string::npos);
}

TEST_CASE("apple_profile: a DoH and a DoT profile, their payload and their identifiers")
{
    apple_profile::spec s;
    s.runtime = "home";
    s.device = "phone";
    s.server = "https://dns.example.com/dns-query/abc123";
    const std::string doh = apple_profile::make(s);
    CHECK(doh.starts_with("<?xml"));
    CHECK(doh.find("com.apple.dnsSettings.managed") != std::string::npos);
    CHECK(doh.find("<string>HTTPS</string>") != std::string::npos);
    CHECK(doh.find("<string>https://dns.example.com/dns-query/abc123</string>") != std::string::npos);
    // Fresh UUIDs each time, the same identifier.
    const std::string again = apple_profile::make(s);
    CHECK(again != doh);
    s.doh = false;
    s.server = "abc123.dns.example.com";
    const std::string dot = apple_profile::make(s);
    CHECK(dot.find("<string>TLS</string>") != std::string::npos);
    CHECK(dot.find("<string>abc123.dns.example.com</string>") != std::string::npos);
    // A name with markup in it is escaped, not taken as XML.
    s.device = "a<b&c";
    const std::string esc = apple_profile::make(s);
    CHECK(esc.find("a<b&c") == std::string::npos);
    CHECK(esc.find("a&lt;b&amp;c") != std::string::npos);
}

TEST_CASE("zonemd: a zone's SIMPLE digest as dnspython computes it, the apex ZONEMD left out, a duplicate once")
{
    const std::string origin = wire_of("example.");
    const auto rec = [&](const char* owner, uint16_t t, uint32_t ttl, std::string rdata) {
        xfr::record r;
        r.owner = wire_of(owner);
        r.type = t;
        r.rclass = 1;
        r.ttl = ttl;
        r.rdata = std::move(rdata);
        return r;
    };
    const auto u32 = [](uint32_t v) {
        std::string s(4, '\0');
        s[0] = static_cast<char>(v >> 24);
        s[1] = static_cast<char>(v >> 16);
        s[2] = static_cast<char>(v >> 8);
        s[3] = static_cast<char>(v);
        return s;
    };
    const std::string soa = wire_of("ns1.example.") + wire_of("admin.example.") + u32(2018031900) + u32(1800) +
                            u32(900) + u32(604800) + u32(86400);
    std::string v6(16, '\0');
    v6[0] = 0x20;
    v6[1] = 0x01;
    v6[2] = 0x0d;
    v6[3] = static_cast<char>(0xb8);
    v6[15] = 0x63;
    std::vector<xfr::record> zone = {
        rec("example.", type::SOA, 86400, soa),
        rec("example.", type::NS, 86400, wire_of("ns2.example.")),
        rec("example.", type::NS, 86400, wire_of("ns1.example.")),
        rec("example.", zonemd::type, 86400, u32(2018031900) + std::string("\x01\x01", 2) + std::string(48, '\0')),
        rec("ns1.example.", type::A, 3600, std::string("\xcb\x00\x71\x3f", 4)),
        rec("ns2.example.", type::AAAA, 3600, v6),
        rec("www.example.", type::CNAME, 300, wire_of("ns1.example.")),
        rec("mx.example.", type::MX, 86400, std::string("\x00\x0a", 2) + wire_of("ns1.example.")),
        // The same record twice, as a transfer may give it: counted once.
        rec("ns1.example.", type::A, 3600, std::string("\xcb\x00\x71\x3f", 4)),
    };
    // dnspython 2.9, dns.zone.Zone.compute_digest() over the same zone.
    CHECK(zonemd::digest(origin, zone, zonemd::sha384) ==
          unhex("afbcb84683fd521c0f585207fcd0f746ea1b1bb50a4b38e53e3ff3832dda4b7b44efe038851d60690b668bf67bccc837"));
    CHECK(zonemd::digest(origin, zone, zonemd::sha512) ==
          unhex("0a147fe22cf7eb4d5642526e5f05b3164befb81dc19ef1a6b8b943b15649320a30ea92b36680871de7034db125fb6ec6"
                "863e8842399a27fc3650224f167811f1"));
    // One record changed changes it; an algorithm it does not know gives none.
    zone[4].ttl = 3601;
    CHECK(zonemd::digest(origin, zone, zonemd::sha384) !=
          unhex("afbcb84683fd521c0f585207fcd0f746ea1b1bb50a4b38e53e3ff3832dda4b7b44efe038851d60690b668bf67bccc837"));
    CHECK(zonemd::digest(origin, zone, 3).empty());
}

TEST_CASE("rpz: an owner whose label is no name's is not written into the list")
{
    const std::string origin = wire_of("rpz.lab.");
    const auto rec = [&](std::string owner_wire, std::string rdata) {
        xfr::record r;
        r.owner = std::move(owner_wire);
        r.type = type::CNAME;
        r.rclass = 1;
        r.ttl = 60;
        r.rdata = std::move(rdata);
        return r;
    };
    const std::string nx("\0", 1);
    // A label with a line end and a rule of its own behind it, one with a dot, one with a modifier's sign.
    const auto under = [&](std::string_view label) {
        return std::string(1, static_cast<char>(label.size())) + std::string(label) + origin;
    };
    const std::string inject = under("x\n@@||*^$important\n||bank.example"), dotted = under("a.b.example"),
                      modifier = under("x$dnsrewrite=NOERROR");
    const std::vector<xfr::record> zone = {rec(inject, nx), rec(dotted, nx), rec(modifier, nx),
                                           rec(wire_of("fine.example.rpz.lab."), nx)};
    rpz::counts c;
    const std::string list = rpz::to_list(origin, zone, c);
    CHECK(list == "|fine.example^$dnsrewrite=NXDOMAIN\n");
    CHECK(c.unsupported == 3);
    CHECK(c.rules == 1);
}

TEST_CASE("dnstap: a receiver that stops reading holds a bounded queue and not the stop")
{
    // A write to a receiver that is gone is an error to read here, not a signal.
    ::signal(SIGPIPE, SIG_IGN);
    char dir[] = "/tmp/skl-dnstap-XXXXXX";
    REQUIRE(::mkdtemp(dir));
    const std::string path = std::string(dir) + "/tap.sock";
    const int ls = ::socket(AF_UNIX, SOCK_STREAM, 0);
    REQUIRE(ls >= 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    REQUIRE(::bind(ls, reinterpret_cast<const sockaddr*>(&a), sizeof a) == 0);
    REQUIRE(::listen(ls, 4) == 0);
    // The receiver: the handshake (READY read, ACCEPT written), then not a byte more.
    std::atomic<int> conn{-1};
    std::thread receiver([&] {
        const int c = ::accept(ls, nullptr, nullptr);
        if (c < 0)
            return;
        char ready[64];
        if (::read(c, ready, sizeof ready) <= 0) {}
        const std::string type = "protobuf:dnstap.Dnstap";
        std::string accept("\0\0\0\0", 4);
        const uint32_t len = 4 + 4 + 4 + static_cast<uint32_t>(type.size());
        for (const uint32_t v : {len, uint32_t(1), uint32_t(1), static_cast<uint32_t>(type.size())})
            for (int s = 24; s >= 0; s -= 8)
                accept.push_back(static_cast<char>(v >> s));
        accept += type;
        if (::write(c, accept.data(), accept.size()) <= 0) {}
        conn = c;
    });
    // Were the stop held, the receiver's end is closed after fifteen seconds so the test ends and says so.
    std::atomic<bool> stopped{false};
    std::thread watchdog([&] {
        for (int i = 0; i < 150 && !stopped; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (!stopped && conn >= 0)
            ::shutdown(conn, SHUT_RDWR);
    });
    dnstap_writer w;
    std::string why;
    REQUIRE(w.start("unix:" + path, "test", why));
    sockaddr_storage ss{};
    ss.ss_family = AF_INET;
    const std::string big(60000, 'q');
    // 1,200 frames of 120 kB: 144 MB if each were kept.
    for (int i = 0; i < 1200; ++i)
        w.client(true, ss, dnstap_writer::proto::tcp, big, big, 1, 2);
    CHECK(w.counted().dropped.load() >= 800);
    const auto begun = std::chrono::steady_clock::now();
    w.stop();
    const auto took = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - begun).count();
    CHECK(took <= 10);
    stopped = true;
    watchdog.join();
    receiver.join();
    if (conn >= 0)
        ::close(conn);
    ::close(ls);
    ::unlink(path.c_str());
    ::rmdir(dir);
}

TEST_CASE("zone probe: datagrams that are no answer do not keep an attempt waiting")
{
    // A server that answers every question with a datagram under another ID, five times a second, for fourteen seconds.
    const int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(s >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(::bind(s, reinterpret_cast<const sockaddr*>(&a), sizeof a) == 0);
    socklen_t al = sizeof a;
    REQUIRE(::getsockname(s, reinterpret_cast<sockaddr*>(&a), &al) == 0);
    std::atomic<bool> stop{false};
    std::thread noise([&] {
        sockaddr_in from{};
        socklen_t fl = sizeof from;
        char q[512];
        timeval tv{0, 200000};
        ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        bool known = false;
        std::string junk;
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(14);
        while (!stop && std::chrono::steady_clock::now() < end)
        {
            sockaddr_in f{};
            socklen_t l = sizeof f;
            const ssize_t n = ::recvfrom(s, q, sizeof q, 0, reinterpret_cast<sockaddr*>(&f), &l);
            if (n >= 12)
            {
                from = f;
                fl = l;
                known = true;
                junk.assign(q, static_cast<size_t>(n));
                junk[0] = static_cast<char>(junk[0] ^ 0x5a);
                junk[2] = static_cast<char>(0x84);
            }
            if (known && ::sendto(s, junk.data(), junk.size(), 0, reinterpret_cast<const sockaddr*>(&from), fl) < 0) {}
        }
    });
    const auto begun = std::chrono::steady_clock::now();
    const std::string got = zone_probe::ask("127.0.0.1", std::to_string(ntohs(a.sin_port)), "probe.example", type::A, false);
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begun).count();
    stop = true;
    noise.join();
    ::close(s);
    CHECK(got.empty());
    // Three attempts of three seconds; kept waiting, it ends only three seconds after the noise does.
    CHECK(took < 11500);
}
