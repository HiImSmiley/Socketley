#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <vector>

#include "shared/dns/message.h"
#include "shared/dns/special_use.h"
#include "shared/dns/wire.h"

using namespace socketley::dns;

namespace
{

std::string wire_of(const char* text)
{
    std::string w;
    REQUIRE(name_from_text(text, std::string_view("\0", 1), w));
    return w;
}

// A query for `name` and `qtype`, with an OPT record carrying `options` when `edns`.
std::string query(const char* name, uint16_t qtype, bool edns = false, const std::string& options = {},
                  uint16_t udp = 1232, uint32_t ttl = 0)
{
    std::string m("\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", 12);
    m[11] = edns ? 1 : 0;
    // The name as the client spelled it, case kept.
    std::string n;
    for (std::string_view t = name; !t.empty();)
    {
        const size_t dot = t.find('.');
        const std::string_view l = t.substr(0, dot);
        n += static_cast<char>(l.size());
        n += l;
        t = dot == std::string_view::npos ? std::string_view() : t.substr(dot + 1);
    }
    n += '\0';
    m += n;
    socketley::bytes::append_be16(m, qtype);
    socketley::bytes::append_be16(m, rclass::IN);
    if (edns)
    {
        m += '\0';
        socketley::bytes::append_be16(m, type::OPT);
        socketley::bytes::append_be16(m, udp);
        socketley::bytes::append_be32(m, ttl);
        socketley::bytes::append_be16(m, static_cast<uint16_t>(options.size()));
        m += options;
    }
    return m;
}

std::string option(uint16_t code, const std::string& value)
{
    std::string o;
    socketley::bytes::append_be16(o, code);
    socketley::bytes::append_be16(o, static_cast<uint16_t>(value.size()));
    return o + value;
}

query_verdict read(const std::string& m, query_view& q)
{
    q = query_view{};
    return read_query(reinterpret_cast<const uint8_t*>(m.data()), m.size(), q);
}

}   // namespace

TEST_CASE("message: a query's header, question and EDNS are read, the name folded and its spelling left in place")
{
    query_view q;
    const std::string m = query("WWW.Example.Net", type::AAAA, true,
                                option(opt_code::cookie, std::string("12345678", 8)) + option(opt_code::keepalive, {}),
                                4096, 0x00008000);
    REQUIRE(read(m, q) == query_verdict::ok);
    CHECK(q.id == 0xabcd);
    CHECK(q.rd);
    CHECK_FALSE(q.cd);
    CHECK(q.name() == wire_of("www.example.net."));
    CHECK(q.qtype == type::AAAA);
    CHECK(q.qclass == rclass::IN);
    CHECK(q.question_end == 12 + 17 + 4);
    CHECK(m.substr(12, 4) == "\x03WWW");
    CHECK(q.edns);
    CHECK(q.udp_size == 4096);
    CHECK(q.do_bit);
    CHECK(q.cookie);
    CHECK(std::string(reinterpret_cast<char*>(q.client_cookie), 8) == "12345678");
    CHECK(q.server_cookie_len == 0);
    CHECK(q.keepalive);

    // A payload under 512 is read as 512 (RFC 6891 6.2.5), and no OPT is plain DNS.
    REQUIRE(read(query("a.example", type::A, true, {}, 100), q) == query_verdict::ok);
    CHECK(q.udp_size == 512);
    REQUIRE(read(query("a.example", type::A), q) == query_verdict::ok);
    CHECK_FALSE(q.edns);
    CHECK(q.udp_size == 512);
}

TEST_CASE("message: what is not one well-formed query is refused the way RFC 1035 and 6891 say")
{
    query_view q;
    std::string m = query("a.example", type::A);
    // A response is never answered.
    std::string resp = m;
    resp[2] = static_cast<char>(resp[2] | 0x80);
    CHECK(read(resp, q) == query_verdict::drop);
    CHECK(read(m.substr(0, 11), q) == query_verdict::drop);
    // Another opcode, two questions, a name cut short, a question without its type.
    std::string notify = m;
    notify[2] = static_cast<char>(4 << 3);
    CHECK(read(notify, q) == query_verdict::notimp);
    std::string two = m;
    two[5] = 2;
    CHECK(read(two, q) == query_verdict::formerr);
    CHECK(read(m.substr(0, 16), q) == query_verdict::formerr);
    CHECK(read(m.substr(0, m.size() - 2), q) == query_verdict::formerr);
    // EDNS version 1 is BADVERS, an option running past its record or a cookie of 9 bytes a FORMERR.
    CHECK(read(query("a.example", type::A, true, {}, 1232, 0x00010000), q) == query_verdict::badvers);
    std::string past = query("a.example", type::A, true, option(opt_code::cookie, std::string(8, 'c')));
    past[past.size() - 9] = 9;
    CHECK(read(past, q) == query_verdict::formerr);
    CHECK(read(query("a.example", type::A, true, option(opt_code::cookie, std::string(9, 'c'))), q) ==
          query_verdict::formerr);
    // Two OPT records.
    std::string twice = query("a.example", type::A, true);
    twice += twice.substr(twice.size() - 11);
    twice[11] = 2;
    CHECK(read(twice, q) == query_verdict::formerr);
    // A server cookie of 8 to 32 bytes comes back with the client's.
    REQUIRE(read(query("a.example", type::A, true, option(opt_code::cookie, std::string(24, 's'))), q) ==
            query_verdict::ok);
    CHECK(q.server_cookie_len == 16);
    // The runtime name the mailbox carries, at most 64 bytes.
    REQUIRE(read(query("a.example", type::A, true, option(opt_code::runtime_name, "mail")), q) == query_verdict::ok);
    CHECK(q.runtime_name() == "mail");
    CHECK(read(query("a.example", type::A, true, option(opt_code::runtime_name, std::string(65, 'x'))), q) ==
          query_verdict::formerr);
}

TEST_CASE("message: the OPT written back carries EDE, cookie and keepalive, and pads the message to its block")
{
    uint8_t buf[2048]{};
    writer w(buf, sizeof buf);
    const std::string head("\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00", 12);
    w.put(head.data(), head.size());
    const std::string qn = wire_of("blocked.example.");
    w.put(qn.data(), qn.size());
    w.put16(type::A);
    w.put16(rclass::IN);
    opt_out o;
    o.ede_code = ede::blocked;
    o.ede_text = "ads list line 12";
    const uint8_t cookie[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    o.cookie = cookie;
    o.cookie_len = sizeof cookie;
    o.keepalive = 300;
    REQUIRE(write_opt(w, o));
    CHECK(rd16(buf + 10) == 1);

    query_view q;
    const std::string out(reinterpret_cast<char*>(buf), w.size());
    // Read back with the query reader after flipping QR off, which proves the record is well formed.
    std::string as_query = out;
    as_query[2] = 0x01;
    REQUIRE(read(as_query, q) == query_verdict::ok);
    CHECK(q.edns);
    CHECK(q.cookie);
    CHECK(q.server_cookie_len == 8);
    CHECK(q.keepalive);
    // The EDE option: code 15, the text after it.
    CHECK(out.find(std::string("\x00\x0f\x00\x12\x00\x0f", 6) + "ads list line 12") != std::string::npos);

    // Padded, the whole message is a multiple of 468, and an answer with no room left drops the padding first.
    writer p(buf, sizeof buf);
    p.put(head.data(), head.size());
    p.put(qn.data(), qn.size());
    p.put16(type::A);
    p.put16(rclass::IN);
    opt_out po;
    po.pad_block = pad_answers;
    REQUIRE(write_opt(p, po));
    CHECK(p.size() == 468);
    writer tight(buf, sizeof buf);
    tight.put(head.data(), head.size());
    tight.put(qn.data(), qn.size());
    tight.put16(type::A);
    tight.put16(rclass::IN);
    tight.set_limit(tight.size() + 11);
    REQUIRE(write_opt(tight, po));
    CHECK(tight.size() == 12 + qn.size() + 4 + 11);
    // No room even for the record: nothing is written and the count stays.
    writer none(buf, sizeof buf);
    none.put(head.data(), head.size());
    none.set_limit(none.size() + 5);
    CHECK_FALSE(write_opt(none, po));
    CHECK(none.size() == 12);
    CHECK(rd16(buf + 10) == 0);
}

TEST_CASE("special use: the names a resolver answers itself, and only those")
{
    std::string_view zone;
    CHECK(classify_special(wire_of("localhost."), &zone) == special_name::localhost);
    CHECK(classify_special(wire_of("a.b.localhost."), &zone) == special_name::localhost);
    CHECK(zone == wire_of("localhost."));
    for (const char* n : {"x.invalid.", "foo.test.", "hidden.onion.", "printer.local.", "x.alt.", "router.internal.",
                          "nas.home.arpa.", "home.arpa."})
    {
        CAPTURE(n);
        CHECK(classify_special(wire_of(n)) == special_name::no_such);
    }
    CHECK(classify_special(wire_of("_dns.resolver.arpa.")) == special_name::resolver);
    // Neighbours of the special ones are ordinary: whole labels only.
    for (const char* n : {"mylocalhost.", "testing.", "localhost.example.", "arpa.", "home.example.", "contest.",
                          "example.", "www.example.com.", "in-addr.arpa.", "notlocal."})
    {
        CAPTURE(n);
        CHECK(classify_special(wire_of(n)) == special_name::none);
    }
}

TEST_CASE("special use: the reverse zones of private, loopback, link-local, shared and documentation blocks stay here")
{
    for (const char* n : {"10.in-addr.arpa.", "1.0.0.10.in-addr.arpa.", "16.172.in-addr.arpa.", "31.172.in-addr.arpa.",
                          "168.192.in-addr.arpa.", "1.1.168.192.in-addr.arpa.", "254.169.in-addr.arpa.",
                          "64.100.in-addr.arpa.", "127.100.in-addr.arpa.", "1.0.0.127.in-addr.arpa.",
                          "0.in-addr.arpa.", "2.0.192.in-addr.arpa.", "100.51.198.in-addr.arpa.",
                          "113.0.203.in-addr.arpa.", "255.255.255.255.in-addr.arpa.", "d.f.ip6.arpa.",
                          "8.e.f.ip6.arpa.", "b.e.f.ip6.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa.",
                          "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."})
    {
        CAPTURE(n);
        CHECK(private_reverse(wire_of(n)));
        CHECK(classify_special(wire_of(n)) == special_name::no_such);
    }
    // A wider zone than a block, a public block, the shared block's neighbour, fc00::/8 (not RFC 6303's), multicast.
    for (const char* n : {"in-addr.arpa.", "172.in-addr.arpa.", "15.172.in-addr.arpa.", "32.172.in-addr.arpa.",
                          "8.8.8.8.in-addr.arpa.", "128.100.in-addr.arpa.", "192.in-addr.arpa.", "ip6.arpa.",
                          "c.f.ip6.arpa.", "f.ip6.arpa.", "0.0.2.ip6.arpa.", "224.in-addr.arpa.",
                          "01.10.in-addr.arpa.", "256.10.in-addr.arpa.", "x.10.in-addr.arpa.", "g.f.ip6.arpa."})
    {
        CAPTURE(n);
        CHECK_FALSE(private_reverse(wire_of(n)));
    }
}
