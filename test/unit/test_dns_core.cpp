#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <arpa/inet.h>
#include <csignal>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "shared/dns/cache.h"
#include "shared/dns/doh_box.h"
#include "shared/dns/policy.h"
#include "shared/http/doh.h"
#include "shared/http/doh_h2.h"
#include "shared/net/tls_hello.h"
#include "shared/util/base64.h"
#include "shared/dns/filter.h"
#include "shared/dns/message.h"
#include "shared/dns/special_use.h"
#include "shared/dns/text.h"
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
    // An option it does not know, of the local range or any other and of any length, is passed over (RFC 6891 6.1.2).
    CHECK(read(query("a.example", type::A, true, option(65001, std::string(200, 'x'))), q) == query_verdict::ok);
    CHECK(read(query("a.example", type::A, true, option(4242, "abc")), q) == query_verdict::ok);
}

TEST_CASE("writer: nothing put is nothing written, from a null pointer too")
{
    // An EDE with no text is put as an empty string_view, whose data() is null (UBSan's null memcpy source before).
    uint8_t buf[16]{};
    writer w(buf, sizeof buf);
    w.put(std::string_view{}.data(), 0);
    w.put(nullptr, 0);
    CHECK(w.size() == 0);
    CHECK_FALSE(w.overflowed());
    w.put("ab", 2);
    CHECK(w.size() == 2);
    // And an EDE without text written as one with: its code and nothing more.
    uint8_t out[512]{};
    writer o(out, sizeof out);
    opt_out opt;
    opt.ede_code = ede::stale_answer;
    REQUIRE(write_opt(o, opt));
    CHECK(o.size() == 11 + 6);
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
    const std::string below = wire_of("a.b.localhost.");
    CHECK(classify_special(below, &zone) == special_name::localhost);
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

namespace
{

// A region shared with children, as the daemon's memfd is with shards.
struct region
{
    size_t len;
    void* base;
    explicit region(size_t maxmemory) : len(cache::region_size(maxmemory))
    {
        base = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        REQUIRE(base != MAP_FAILED);
        REQUIRE(cache::format(base, len));
    }
    ~region() { ::munmap(base, len); }
};

// One A record for `owner` (written after a question at offset 12) and where its TTL is.
struct one_answer
{
    std::string sections;
    uint16_t ttl_at[1]{6};
    cache::entry_in in;
    explicit one_answer(uint32_t ttl, uint8_t last_byte = 1)
    {
        sections = std::string("\xc0\x0c\x00\x01\x00\x01", 6);
        socketley::bytes::append_be32(sections, ttl);
        sections += std::string("\x00\x04\xc0\x00\x02", 5);
        sections += static_cast<char>(last_byte);
        in.an = 1;
        in.sections = sections;
        in.ttl_at = ttl_at;
        in.ttl_count = 1;
        in.ttl = ttl;
        in.stale = 3600;
    }
};

struct answer_buf
{
    uint8_t b[4096]{};
    size_t qend{0};
    explicit answer_buf(const std::string& q)
    {
        std::memcpy(b, q.data(), q.size());
        qend = q.size();
    }
};

}   // namespace

TEST_CASE("cache: an answer comes back with the client's question, its counts, and each TTL counted down")
{
    region r(4 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    const std::string name = wire_of("www.example.net.");
    const cache::key k{name, type::A};
    one_answer a(300);
    REQUIRE(c.insert(k, a.in, 1000));

    // The client asked as WWW.Example.NET: its spelling is what goes back, the record's pointer still at offset 12.
    std::string q = query("WWW.Example.NET", type::A);
    answer_buf out(q);
    cache::hit_info info;
    const size_t n = c.lookup(k, out.b, out.qend, sizeof out.b, 1100, info);
    REQUIRE(n == out.qend + a.sections.size());
    CHECK(info.how == cache::found::fresh);
    CHECK(info.ttl_left == 200);
    CHECK(rd16(out.b + 6) == 1);
    CHECK(std::string(reinterpret_cast<char*>(out.b) + 12, 4) == "\x03WWW");
    CHECK(rd32(out.b + out.qend + 6) == 200);
    CHECK(out.b[n - 1] == 1);

    // Another type, another view, DO set: other keys, nothing found.
    CHECK(c.lookup(cache::key{name, type::AAAA}, out.b, out.qend, sizeof out.b, 1100, info) == 0);
    CHECK(c.lookup(cache::key{name, type::A, 1, cache::key_do}, out.b, out.qend, sizeof out.b, 1100, info) == 0);
    CHECK(c.lookup(cache::key{name, type::A, 1, 0, 3}, out.b, out.qend, sizeof out.b, 1100, info) == 0);

    // Expired, it is stale: 30 seconds of TTL, and only when stale answers are asked for.
    REQUIRE(c.lookup(k, out.b, out.qend, sizeof out.b, 1400, info) > 0);
    CHECK(info.how == cache::found::stale);
    CHECK(rd32(out.b + out.qend + 6) == 30);
    CHECK(c.lookup(k, out.b, out.qend, sizeof out.b, 1400, info, false) == 0);
    // Past its stale time it is gone.
    CHECK(c.lookup(k, out.b, out.qend, sizeof out.b, 1000 + 300 + 3600, info) == 0);

    // A newer answer for the key replaces the older.
    one_answer b(60, 9);
    REQUIRE(c.insert(k, b.in, 2000));
    REQUIRE(c.lookup(k, out.b, out.qend, sizeof out.b, 2001, info) > 0);
    CHECK(out.b[out.qend + b.sections.size() - 1] == 9);
}

TEST_CASE("cache: an answer too large for the buffer asked into is found as too large, not as absent")
{
    region r(4 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    const std::string name = wire_of("big.example.net.");
    const cache::key k{name, type::A};
    one_answer a(300);
    REQUIRE(c.insert(k, a.in, 1000));
    answer_buf out(query("big.example.net", type::A));
    cache::hit_info info;
    // One byte short of the answer: nothing written, and said to be there.
    CHECK(c.lookup(k, out.b, out.qend, out.qend + a.sections.size() - 1, 1100, info) == 0);
    CHECK(info.too_large);
    CHECK(info.how == cache::found::fresh);
    CHECK(rd16(out.b + 6) == 0);
    // A name never kept is not too large.
    CHECK(c.lookup(cache::key{wire_of("none.example.net."), type::A}, out.b, out.qend, 13, 1100, info) == 0);
    CHECK_FALSE(info.too_large);
    // And with room, the answer.
    CHECK(c.lookup(k, out.b, out.qend, sizeof out.b, 1100, info) == out.qend + a.sections.size());
    CHECK_FALSE(info.too_large);
}

TEST_CASE("cache: an entry larger than a lookup copies on its stack comes back whole")
{
    region r(4 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    const std::string name = wire_of("wide.example.net.");
    const cache::key k{name, type::A};
    // Past small_entry: the A record and 3000 bytes behind it, ending in a byte to find.
    one_answer a(300);
    a.sections += std::string(3000, '\x5a');
    a.sections.back() = '\x07';
    a.in.sections = a.sections;
    REQUIRE(a.sections.size() > cache::small_entry);
    REQUIRE(c.insert(k, a.in, 1000));
    answer_buf out(query("wide.example.net", type::A));
    cache::hit_info info;
    const size_t n = c.lookup(k, out.b, out.qend, sizeof out.b, 1100, info);
    REQUIRE(n == out.qend + a.sections.size());
    CHECK(info.how == cache::found::fresh);
    CHECK(rd32(out.b + out.qend + 6) == 200);
    CHECK(out.b[n - 1] == 7);
    // And a small one after it, from the stack again.
    const std::string small_name = wire_of("narrow.example.net.");
    one_answer b(300, 3);
    REQUIRE(c.insert(cache::key{small_name, type::A}, b.in, 1000));
    answer_buf out2(query("narrow.example.net", type::A));
    const size_t m = c.lookup(cache::key{small_name, type::A}, out2.b, out2.qend, sizeof out2.b, 1100, info);
    REQUIRE(m == out2.qend + b.sections.size());
    CHECK(out2.b[m - 1] == 3);
}

TEST_CASE("cache: names that share a bucket are each found down its chain, and a key's newest copy answers")
{
    // A 1 MiB region has a bucket for every 256 bytes of arena: 3,000 names in its four thousand buckets put many in
    // a bucket with others, most of them behind a newer one.
    region r(1 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    std::vector<std::string> names;
    for (int i = 0; i < 3000; ++i)
        names.push_back(wire_of(("c" + std::to_string(i) + ".example.").c_str()));
    one_answer a(300, 4);
    for (const auto& n : names)
        REQUIRE(c.insert(cache::key{n, type::A}, a.in, 1));
    cache::hit_info info;
    int found = 0;
    for (const auto& n : names)
    {
        answer_buf out(query("c.example", type::A));
        found += c.lookup(cache::key{n, type::A}, out.b, out.qend, sizeof out.b, 2, info) > 0;
    }
    CHECK(found == 3000);
    // Written again with another answer: the new one is what comes back, and a snapshot holds the key once.
    one_answer b(300, 5);
    REQUIRE(c.insert(cache::key{names[7], type::A}, b.in, 3));
    answer_buf out(query("c7.example", type::A));
    const size_t n = c.lookup(cache::key{names[7], type::A}, out.b, out.qend, sizeof out.b, 4, info);
    REQUIRE(n > 0);
    CHECK(out.b[n - 1] == 5);
    region r2(1 << 20);
    cache d;
    REQUIRE(d.attach(r2.base, r2.len, 0));
    CHECK(d.restore(c.snapshot(4, 1700000000), 4, 1700000000) == 3000);
    answer_buf back(query("c7.example", type::A));
    const size_t m = d.lookup(cache::key{names[7], type::A}, back.b, back.qend, sizeof back.b, 4, info);
    REQUIRE(m > 0);
    CHECK(back.b[m - 1] == 5);
}

TEST_CASE("cache: a refresh is claimed once, near the end of a hit entry's life")
{
    region r(4 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    const std::string name = wire_of("hot.example.");
    const cache::key k{name, type::A};
    one_answer a(100);
    REQUIRE(c.insert(k, a.in, 0));
    std::string q = query("hot.example", type::A);
    answer_buf out(q);
    cache::hit_info info;
    REQUIRE(c.lookup(k, out.b, out.qend, sizeof out.b, 10, info) > 0);
    CHECK_FALSE(info.prefetch);
    REQUIRE(c.lookup(k, out.b, out.qend, sizeof out.b, 95, info) > 0);
    CHECK(info.prefetch);
    // Another shard sees it claimed.
    cache other;
    REQUIRE(other.attach(r.base, r.len, 1));
    REQUIRE(other.lookup(k, out.b, out.qend, sizeof out.b, 96, info) > 0);
    CHECK_FALSE(info.prefetch);
}

TEST_CASE("cache: the ring overwrites the oldest, keeps what is hit, and a flush forgets")
{
    region r(1 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    std::string q = query("n.example", type::A);
    answer_buf out(q);
    cache::hit_info info;
    std::vector<std::string> names;
    for (int i = 0; i < 20000; ++i)
        names.push_back(wire_of(("n" + std::to_string(i) + ".example.").c_str()));
    one_answer a(3600);
    // The first name is asked for all along, so it is written again before the ring comes round.
    for (int i = 0; i < 20000; ++i)
    {
        REQUIRE(c.insert(cache::key{names[i], type::A}, a.in, 1));
        c.lookup(cache::key{names[0], type::A}, out.b, out.qend, sizeof out.b, 2, info);
    }
    CHECK(c.lookup(cache::key{names[0], type::A}, out.b, out.qend, sizeof out.b, 2, info) > 0);
    // 20,000 entries of 128 bytes are more than a 1 MiB ring holds: the earliest are gone, the latest are there.
    CHECK(c.lookup(cache::key{names[1], type::A}, out.b, out.qend, sizeof out.b, 2, info) == 0);
    CHECK(c.lookup(cache::key{names[19999], type::A}, out.b, out.qend, sizeof out.b, 2, info) > 0);
    CHECK(c.counted()->reinserted.load() > 0);

    c.flush_name(names[19999]);
    CHECK(c.lookup(cache::key{names[19999], type::A}, out.b, out.qend, sizeof out.b, 2, info) == 0);
    CHECK(c.lookup(cache::key{names[19998], type::A}, out.b, out.qend, sizeof out.b, 2, info) > 0);
    c.flush_all();
    CHECK(c.lookup(cache::key{names[19998], type::A}, out.b, out.qend, sizeof out.b, 2, info) == 0);
    // Written after the flush, it is found again.
    REQUIRE(c.insert(cache::key{names[19998], type::A}, a.in, 3));
    CHECK(c.lookup(cache::key{names[19998], type::A}, out.b, out.qend, sizeof out.b, 3, info) > 0);
}

TEST_CASE("cache: a zone's flush forgets the zone and every name below it, and nothing beside it")
{
    region r(1 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    std::string q = query("x.example", type::A);
    answer_buf out(q);
    cache::hit_info info;
    one_answer a(3600);
    const std::string zone = wire_of("home.lan."), apex = wire_of("home.lan."), below = wire_of("nas.home.lan."),
                      deep = wire_of("a.b.home.lan."), beside = wire_of("myhome.lan."), up = wire_of("lan.");
    for (const auto* n : {&apex, &below, &deep, &beside, &up})
        REQUIRE(c.insert(cache::key{*n, type::A}, a.in, 1));
    c.flush_below(zone);
    CHECK(c.lookup(cache::key{apex, type::A}, out.b, out.qend, sizeof out.b, 2, info) == 0);
    CHECK(c.lookup(cache::key{below, type::A}, out.b, out.qend, sizeof out.b, 2, info) == 0);
    CHECK(c.lookup(cache::key{deep, type::A}, out.b, out.qend, sizeof out.b, 2, info) == 0);
    // A name that only ends in the same letters, and the parent, stay.
    CHECK(c.lookup(cache::key{beside, type::A}, out.b, out.qend, sizeof out.b, 2, info) > 0);
    CHECK(c.lookup(cache::key{up, type::A}, out.b, out.qend, sizeof out.b, 2, info) > 0);
}

TEST_CASE("cache: what one process writes another reads, and a shard killed mid-write holds nothing")
{
    region r(4 << 20);
    const std::string name = wire_of("shared.example.");
    const cache::key k{name, type::A};
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
    {
        cache w;
        if (!w.attach(r.base, r.len, 3))
            ::_exit(1);
        one_answer a(300, 7);
        ::_exit(w.insert(k, a.in, 50) ? 0 : 2);
    }
    int st = 0;
    REQUIRE(::waitpid(pid, &st, 0) == pid);
    REQUIRE(WIFEXITED(st));
    REQUIRE(WEXITSTATUS(st) == 0);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    std::string q = query("shared.example", type::A);
    answer_buf out(q);
    cache::hit_info info;
    const size_t n = c.lookup(k, out.b, out.qend, sizeof out.b, 60, info);
    REQUIRE(n > 0);
    CHECK(out.b[n - 1] == 7);

    // Nothing is locked: a shard killed in the middle of inserts and flushes leaves no bucket that refuses another's
    // insert, and what it wrote whole is found.
    std::vector<std::string> names;
    for (int i = 0; i < 4000; ++i)
        names.push_back(wire_of(("k" + std::to_string(i) + ".example.").c_str()));
    one_answer a(300, 8);
    const auto failures = [&] {
        int f = 0;
        for (const auto& nm : names)
            f += c.insert(cache::key{nm, type::A}, a.in, 61) ? 0 : 1;
        return f;
    };
    for (int attempt = 0; attempt < 5; ++attempt)
    {
        const pid_t victim = ::fork();
        REQUIRE(victim >= 0);
        if (victim == 0)
        {
            cache w;
            if (!w.attach(r.base, r.len, 5))
                ::_exit(1);
            one_answer v(300, 9);
            for (unsigned i = 0;; ++i)
            {
                w.insert(cache::key{names[i % names.size()], type::A}, v.in, 61);
                if (i % 512 == 0)
                    w.flush_name(name);
            }
        }
        ::usleep(20000);
        ::kill(victim, SIGKILL);
        REQUIRE(::waitpid(victim, &st, 0) == victim);
        CHECK(failures() == 0);
        // Each name found, as the last insert of it -- this process's -- left it.
        int found = 0;
        for (const auto& nm : names)
        {
            answer_buf o(query("k.example", type::A));
            found += c.lookup(cache::key{nm, type::A}, o.b, o.qend, sizeof o.b, 62, info) > 0 &&
                     o.b[o.qend + a.sections.size() - 1] == 8;
        }
        CHECK(found == static_cast<int>(names.size()));
    }
}

TEST_CASE("cache: a base that is not a page's start is no region")
{
    region r(1 << 20);
    uint8_t* off = static_cast<uint8_t*>(r.base) + 2048;
    CHECK_FALSE(cache::format(off, r.len - 4096));
    cache c;
    CHECK_FALSE(c.attach(off, r.len - 4096, 0));
    CHECK(c.attach(r.base, r.len, 0));
}

TEST_CASE("cache: a region full of garbage is read as misses, never as a fault")
{
    region r(1 << 20);
    cache c;
    REQUIRE(c.attach(r.base, r.len, 0));
    one_answer a(300);
    std::vector<std::string> names;
    for (int i = 0; i < 500; ++i)
    {
        names.push_back(wire_of(("g" + std::to_string(i) + ".example.").c_str()));
        REQUIRE(c.insert(cache::key{names.back(), type::A}, a.in, 1));
    }
    // Everything past the header scribbled over: slots point anywhere, entries say any length.
    std::mt19937_64 rng(42);
    auto* bytes = static_cast<uint8_t*>(r.base);
    for (size_t i = 4096; i < r.len; ++i)
        bytes[i] = static_cast<uint8_t>(rng());
    std::string q = query("g1.example", type::A);
    answer_buf out(q);
    cache::hit_info info;
    for (const auto& n : names)
        c.lookup(cache::key{n, type::A}, out.b, out.qend, sizeof out.b, 2, info);
    // And inserting into it still works for a name it can then find.
    const std::string fresh = wire_of("after.example.");
    REQUIRE((c.insert(cache::key{fresh, type::A}, a.in, 2) || c.counted()->insert_skipped.load() > 0));
    CHECK(c.attach(r.base, r.len, 1));
}

TEST_CASE("cache: a snapshot is restored into a region once, never again by a shard 0 that restarted")
{
    region r(1 << 20);
    CHECK_FALSE(cache().claim_restore());
    cache first;
    REQUIRE(first.attach(r.base, r.len, 0));
    CHECK(first.claim_restore());
    // The same index attached again is a restarted shard 0, which finds the region already claimed.
    cache restarted;
    REQUIRE(restarted.attach(r.base, r.len, 0));
    CHECK_FALSE(restarted.claim_restore());
    CHECK_FALSE(first.claim_restore());
    // A region formatted anew is claimable again.
    region fresh(1 << 20);
    cache other;
    REQUIRE(other.attach(fresh.base, fresh.len, 0));
    CHECK(other.claim_restore());
}

namespace
{

filter_view::verdict ask(const filter_view& f, const char* name)
{
    return f.check(wire_of(name));
}

}   // namespace

TEST_CASE("filter: each list syntax, and which names a rule reaches")
{
    filter_builder b;
    filter_builder::counts c;
    const char* blocklist =
        "# a hosts file\n"
        "0.0.0.0 ads.example tracker.example # two on one line\n"
        "127.0.0.1 localhost\n"
        "::1 v6.example\n"
        "plain.example\n"
        "*.wild.example\n"
        "||adblock.example^\n"
        "||CaSe.Example^\n"
        "! an adblock comment\n"
        "||mod.example^$important\n"
        "/regex.*/\n"
        "example.com##.banner\n"
        "bad name.example\n"
        "\n"
        "@@||except.adblock.example^\n";
    REQUIRE(b.add_list(0, blocklist, false, c));
    // $important and the expression are rules; the expression is carried as text (extended), a name with $important
    // alone is the table's; element hiding is not a DNS rule.
    CHECK(c.rules == 10);
    CHECK(c.extended == 1);
    CHECK(c.unsupported == 1);
    CHECK(c.invalid == 1);
    filter_builder::counts c2;
    REQUIRE(b.add_list(1, "fine.plain.example\n||trusted.example^\n", true, c2));
    CHECK(c2.rules == 2);
    const std::string image = b.build();
    REQUIRE_FALSE(image.empty());
    filter_view f;
    REQUIRE(f.attach(image));

    using vk = filter_view::verdict_kind;
    // hosts and plain lines: the name itself.
    CHECK(ask(f, "ads.example.").what == vk::blocked);
    CHECK(ask(f, "tracker.example.").what == vk::blocked);
    CHECK(ask(f, "v6.example.").what == vk::blocked);
    CHECK(ask(f, "plain.example.").what == vk::blocked);
    CHECK(ask(f, "sub.ads.example.").what == vk::none);
    CHECK(ask(f, "localhost.").what == vk::none);
    // *.name: below it, not it.
    CHECK(ask(f, "x.wild.example.").what == vk::blocked);
    CHECK(ask(f, "a.b.wild.example.").what == vk::blocked);
    CHECK(ask(f, "wild.example.").what == vk::none);
    // ||name^: it and below, folded to lower case.
    CHECK(ask(f, "adblock.example.").what == vk::blocked);
    CHECK(ask(f, "deep.sub.adblock.example.").what == vk::blocked);
    CHECK(ask(f, "case.example.").what == vk::blocked);
    CHECK(ask(f, "notadblock.example.").what == vk::none);
    // An exception wins over a block above it, and an allowlist's plain line over a block below its parent.
    CHECK(ask(f, "except.adblock.example.").what == vk::allowed);
    CHECK(ask(f, "x.except.adblock.example.").what == vk::allowed);
    CHECK(ask(f, "fine.plain.example.").what == vk::allowed);
    // A rule with a modifier is taken whole: $important blocks, and says so.
    CHECK(ask(f, "mod.example.").what == vk::blocked);
    CHECK(ask(f, "mod.example.").important);
    // The expression is searched in the name without its dot.
    CHECK(ask(f, "regexp.example.").what == vk::blocked);
    CHECK(ask(f, "other.example.").what == vk::none);
    // The verdict names the list and the line.
    const auto v = ask(f, "tracker.example.");
    CHECK(v.list == 0);
    CHECK(v.line == 2);
    CHECK(ask(f, "trusted.example.").list == 1);
    CHECK(ask(f, "trusted.example.").line == 2);
}

TEST_CASE("filter: AdGuard's modifiers, patterns, $badfilter, trust, and the triggers beside the name")
{
    filter_builder b;
    filter_builder::counts c;
    const char* untrusted =
        "||ads.example^\n"
        "@@||ok.ads.example^\n"
        "||imp.example^$important\n"
        "@@||imp.example^\n"
        "||typed.example^$dnstype=AAAA\n"
        "||kids.example^$ctag=kids\n"
        "||lan.example^$client=192.168.1.0/24\n"
        "||deny.example^$denyallow=fine.deny.example\n"
        "||ad*.pattern.example^\n"
        "/^track[0-9]+\\./\n"
        "||gone.example^\n"
        "||gone.example^$badfilter\n"
        "||rw.example^$dnsrewrite=192.0.2.80\n"
        "||nx.example^$dnsrewrite=NXDOMAIN\n"
        "@ip 203.0.113.0/24\n"
        "@client 10.9.0.0/16\n"
        "@nsdname |ns.evil.example^\n"
        "@nsip 198.51.100.53/32\n";
    REQUIRE(b.add_list(0, untrusted, false, c));
    CHECK(c.untrusted_rewrites == 1);
    filter_builder::counts c2;
    REQUIRE(b.add_list(1, "||rw2.example^$dnsrewrite=192.0.2.81\n", false, c2, true));
    CHECK(c2.untrusted_rewrites == 0);
    const std::string image = b.build();
    filter_view f;
    REQUIRE(f.attach(image));
    using vk = filter_view::verdict_kind;

    CHECK(ask(f, "x.ads.example.").what == vk::blocked);
    CHECK(ask(f, "ok.ads.example.").what == vk::allowed);
    // $important wins over an allowing rule without it.
    CHECK(ask(f, "imp.example.").what == vk::blocked);

    // $dnstype, $ctag and $client need who asks; without it they do not apply.
    CHECK(ask(f, "typed.example.").what == vk::none);
    filter_context aaaa;
    aaaa.qtype = type::AAAA;
    filter_context a4;
    a4.qtype = type::A;
    CHECK(f.check(wire_of("typed.example."), &aaaa).what == vk::blocked);
    CHECK(f.check(wire_of("typed.example."), &a4).what == vk::none);
    filter_context kid;
    kid.qtype = type::A;
    kid.group = "kids";
    filter_context adult = kid;
    adult.group = "adults";
    CHECK(f.check(wire_of("kids.example."), &kid).what == vk::blocked);
    CHECK(f.check(wire_of("kids.example."), &adult).what == vk::none);
    sockaddr_storage in_lan{}, outside{};
    reinterpret_cast<sockaddr_in&>(in_lan).sin_family = AF_INET;
    ::inet_pton(AF_INET, "192.168.1.20", &reinterpret_cast<sockaddr_in&>(in_lan).sin_addr);
    reinterpret_cast<sockaddr_in&>(outside).sin_family = AF_INET;
    ::inet_pton(AF_INET, "192.168.2.20", &reinterpret_cast<sockaddr_in&>(outside).sin_addr);
    filter_context lan = a4, wan = a4;
    lan.client = &in_lan;
    wan.client = &outside;
    CHECK(f.check(wire_of("lan.example."), &lan).what == vk::blocked);
    CHECK(f.check(wire_of("lan.example."), &wan).what == vk::none);

    // $denyallow: not for the names it lists and those below them.
    CHECK(ask(f, "x.deny.example.").what == vk::blocked);
    CHECK(ask(f, "fine.deny.example.").what == vk::none);
    CHECK(ask(f, "a.fine.deny.example.").what == vk::none);

    // A pattern and an expression.
    CHECK(ask(f, "adserver.pattern.example.").what == vk::blocked);
    CHECK(ask(f, "x.adx.pattern.example.").what == vk::blocked);
    CHECK(ask(f, "server.pattern.example.").what == vk::none);
    CHECK(ask(f, "track42.example.").what == vk::blocked);
    CHECK(ask(f, "tracker.example.").what == vk::none);

    // $badfilter takes away the rule written the same.
    CHECK(ask(f, "gone.example.").what == vk::none);

    // A list the policy does not trust blocks with the block answer instead of redirecting; an rcode stays; a
    // trusted list redirects.
    auto v = ask(f, "rw.example.");
    CHECK(v.what == vk::blocked);
    CHECK(v.rewrite.empty());
    v = ask(f, "nx.example.");
    CHECK(v.what == vk::blocked);
    CHECK(v.rewrite == "nxdomain");
    v = ask(f, "rw2.example.");
    CHECK(v.what == vk::blocked);
    CHECK(v.rewrite == "192.0.2.81");

    // The triggers beside the question's name.
    REQUIRE(f.has_answer_ip());
    REQUIRE(f.has_client_ip());
    REQUIRE(f.has_ns_triggers());
    sockaddr_in hit{}, miss{};
    hit.sin_family = miss.sin_family = AF_INET;
    ::inet_pton(AF_INET, "203.0.113.9", &hit.sin_addr);
    ::inet_pton(AF_INET, "203.0.114.9", &miss.sin_addr);
    CHECK(f.check_answer_ip(reinterpret_cast<const sockaddr*>(&hit)).what == vk::blocked);
    CHECK(f.check_answer_ip(reinterpret_cast<const sockaddr*>(&miss)).what == vk::none);
    ::inet_pton(AF_INET, "10.9.3.4", &hit.sin_addr);
    CHECK(f.check_client(reinterpret_cast<const sockaddr*>(&hit)).what == vk::blocked);
    CHECK(f.check_nsdname(wire_of("ns.evil.example.")).what == vk::blocked);
    CHECK(f.check_nsdname(wire_of("ns.good.example.")).what == vk::none);
    ::inet_pton(AF_INET, "198.51.100.53", &hit.sin_addr);
    CHECK(f.check_nsip(reinterpret_cast<const sockaddr*>(&hit)).what == vk::blocked);
}

TEST_CASE("filter: a million rules find each of their names and nothing else, and a damaged image is refused")
{
    filter_builder b;
    std::string list;
    list.reserve(30u << 20);
    for (int i = 0; i < 1000000; ++i)
        list += "n" + std::to_string(i) + ".blocked.example\n";
    filter_builder::counts c;
    REQUIRE(b.add_list(0, list, false, c));
    CHECK(c.rules == 1000000);
    const std::string image = b.build();
    filter_view f;
    REQUIRE(f.attach(image));
    CHECK(f.rules() == 1000000);
    int found = 0, wrong = 0;
    std::string w;
    for (int i = 0; i < 1000000; i += 97)
    {
        REQUIRE(host_to_wire("n" + std::to_string(i) + ".blocked.example", w));
        found += f.check(w).what == filter_view::verdict_kind::blocked;
    }
    for (int i = 1000000; i < 1200000; ++i)
    {
        REQUIRE(host_to_wire("n" + std::to_string(i) + ".blocked.example", w));
        wrong += f.check(w).what != filter_view::verdict_kind::none;
    }
    CHECK(found == (1000000 + 96) / 97);
    CHECK(wrong == 0);
    // Cut short, another version, a table size it does not have: not an image.
    CHECK_FALSE(filter_view().attach(std::string_view(image).substr(0, image.size() - 16)));
    std::string other = image;
    other[4] = 9;
    CHECK_FALSE(filter_view().attach(other));
    CHECK_FALSE(filter_view().attach(std::string_view(image).substr(0, 63)));
    // Two builds of the same rules have different keys, so a name's hash in one says nothing of the other.
    CHECK(b.build().substr(8, 16) != image.substr(8, 16));
}

TEST_CASE("wire: a record's data comes out with its names whole, and data that lies about itself does not come out")
{
    // A message whose question is mx.example; an MX record pointing its exchange at the question's suffix.
    std::string m("\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00", 12);
    m += std::string("\x02mx\x07" "example\x00\x00\x0f\x00\x01", 16);
    const size_t rr = m.size();
    m += std::string("\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x07\x00\x0a\x04mail\xc0\x0f", 21);
    const auto* b = reinterpret_cast<const uint8_t*>(m.data());
    std::string out;
    REQUIRE(expand_rdata(b, m.size(), type::MX, rr + 12, 9, out));
    CHECK(out == std::string("\x00\x0a", 2) + wire_of("mail.example."));
    // Its length one short or one long of the name: refused.
    CHECK_FALSE(expand_rdata(b, m.size(), type::MX, rr + 12, 8, out));
    CHECK_FALSE(expand_rdata(b, m.size() + 0, type::MX, rr + 12, 10, out));
    // A pointer forwards, which a name may never have.
    std::string fwd = m;
    fwd[fwd.size() - 1] = static_cast<char>(fwd.size());
    CHECK_FALSE(expand_rdata(reinterpret_cast<const uint8_t*>(fwd.data()), fwd.size(), type::MX, rr + 12, 9, out));
    // Any other type comes as it is.
    REQUIRE(expand_rdata(b, m.size(), type::TXT, rr + 12, 9, out));
    CHECK(out.size() == 9);
    // SOA: two names and twenty bytes, no more and no less.
    std::string s("\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00", 12);
    s += std::string("\x07" "example\x00\x00\x06\x00\x01", 13);
    const size_t at = s.size();
    s += std::string("\x02ns\xc0\x0c\x0a" "hostmaster\xc0\x0c", 18) + std::string(20, '\x01');
    REQUIRE(expand_rdata(reinterpret_cast<const uint8_t*>(s.data()), s.size(), type::SOA, at, 38, out));
    CHECK(out == wire_of("ns.example.") + wire_of("hostmaster.example.") + std::string(20, '\x01'));
    CHECK_FALSE(expand_rdata(reinterpret_cast<const uint8_t*>(s.data()), s.size(), type::SOA, at, 37, out));
}

TEST_CASE("doh: the query a request carries, and how long its answer may be kept")
{
    namespace doh = socketley::http::doh;
    // A query for example. A, and its base64url: unpadded as RFC 8484 4.1 asks, padded as some clients send it.
    const std::string q = std::string("\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", 12) + wire_of("example.") +
                          std::string("\x00\x01\x00\x01", 4);
    std::string b64 = socketley::base64url::encode(q);
    while (!b64.empty() && b64.back() == '=')
        b64.pop_back();
    std::string msg;
    CHECK(doh::take_query("GET", "dns=" + b64, "", "", msg) == 0);
    CHECK(msg == q);
    CHECK(doh::take_query("GET", "ct=x&dns=" + b64 + "&z=1", "", "", msg) == 0);
    CHECK(msg == q);
    CHECK(doh::take_query("GET", "dns=" + socketley::base64url::encode(q), "", "", msg) == 0);
    CHECK(doh::take_query("GET", "dns=%%%", "", "", msg) == 400);
    CHECK(doh::take_query("GET", "name=example", "", "", msg) == 400);
    CHECK(doh::take_query("GET", "xdns=" + b64, "", "", msg) == 400);
    CHECK(doh::take_query("POST", "", "application/dns-message", q, msg) == 0);
    CHECK(msg == q);
    CHECK(doh::take_query("POST", "", "Application/DNS-Message; charset=x", q, msg) == 0);
    CHECK(doh::take_query("POST", "", "text/plain", q, msg) == 415);
    CHECK(doh::take_query("POST", "", "application/dns-message", "short", msg) == 400);
    CHECK(doh::take_query("POST", "", "application/dns-message", std::string(65536, 'x'), msg) == 413);
    CHECK(doh::take_query("PUT", "", "application/dns-message", q, msg) == 405);

    // An answer of two A records with TTLs 300 and 60, and an OPT (whose "TTL" is flags) after them: 60.
    std::string a = q;
    a[2] = '\x81';
    a[3] = '\x80';
    a[7] = 2;
    a[11] = 1;
    const auto rr = [&](uint32_t ttl) {
        a += std::string("\xc0\x0c\x00\x01\x00\x01", 6);
        socketley::bytes::append_be32(a, ttl);
        a += std::string("\x00\x04\xc0\x00\x02\x01", 6);
    };
    rr(300);
    rr(60);
    a += std::string("\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00", 11);
    CHECK(doh::max_age(reinterpret_cast<const uint8_t*>(a.data()), a.size()) == 60);
    // No records at all: nothing for a cache to keep.
    CHECK(doh::max_age(reinterpret_cast<const uint8_t*>(q.data()), q.size()) == 0);
}

TEST_CASE("cache: a snapshot read back counts the time it lay, and leaves out what ran out meanwhile")
{
    region a(1 << 20), b(1 << 20);
    cache c1, c2;
    REQUIRE(c1.attach(a.base, a.len, 0));
    REQUIRE(c2.attach(b.base, b.len, 0));
    const uint32_t t0 = 1000;
    one_answer long_lived(300), short_lived(20, 2);
    long_lived.in.stale = 86400;
    short_lived.in.stale = 100;   // servable stale until 1120: in the snapshot at 1100, run out 50 s later
    const std::string n1 = wire_of("kept.example."), n2 = wire_of("gone.example.");
    REQUIRE(c1.insert(cache::key{n1, type::A}, long_lived.in, t0));
    REQUIRE(c1.insert(cache::key{n2, type::A}, short_lived.in, t0));
    // Taken 100 s after the inserts, read back 50 s of wall clock later.
    const std::string snap = c1.snapshot(t0 + 100, 5000);
    CHECK(c2.restore(snap, 7, 5050) == 1);   // gone: its 20 s of stale time left ran out in the 50 s it lay
    struct out_buf
    {
        uint8_t b[4096];
        size_t qend;
    } o;
    const std::string q = std::string("\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", 12) + n1 +
                          std::string("\x00\x01\x00\x01", 4);
    std::memcpy(o.b, q.data(), q.size());
    o.qend = q.size();
    cache::hit_info info;
    const size_t got = c2.lookup(cache::key{n1, type::A}, o.b, o.qend, sizeof o.b, 7, info);
    REQUIRE(got > 0);
    CHECK(info.how == cache::found::fresh);
    // 300 - 100 at the snapshot - 50 while it lay.
    CHECK(rd32(o.b + o.qend + 6) == 150);
    CHECK(info.ttl_left == 150);
    // What is not one: another magic, a byte changed, cut short.
    std::string bad = snap;
    bad[bad.size() / 2] ^= 0x55;
    CHECK(c2.restore(bad, 7, 5050) == -1);
    CHECK(c2.restore(std::string_view(snap).substr(0, snap.size() - 7), 7, 5050) == -1);
    CHECK(c2.restore("not a snapshot at all, just text", 7, 5050) == -1);
    // A clock set back counts as no time gone.
    region d(1 << 20);
    cache c3;
    REQUIRE(c3.attach(d.base, d.len, 0));
    CHECK(c3.restore(snap, 7, 4000) == 2);
}

TEST_CASE("policy: a group's forwarder, rebinding and aaaa, MAC clients, private names, dns64-exclude, ecs, trust")
{
    policy p;
    std::string why;
    REQUIRE_MESSAGE(p.parse("group kids forward=tls://9.9.9.9#dns.quad9.net block-rebinding no-aaaa\n"
                            "group iot\n"
                            "client AA:bb:CC:00:11:22 kids\n"
                            "client 10.0.0.0/8 iot\n"
                            "private nas.example\n"
                            "dns64-exclude v6only.example\n"
                            "ecs cdn.example\n"
                            "trust https://lists.example/rewrites.txt  # a comment after a blank\n"
                            "record note.home.arpa TXT \"#1 in the house\" # and one after a quote\n",
                            "/", why),
                    why);
    const policy_group& kids = p.group(1);
    CHECK(kids.name == "kids");
    CHECK(kids.forward == "tls://9.9.9.9#dns.quad9.net");
    CHECK(kids.rebinding_block);
    CHECK(kids.aaaa_off);
    CHECK_FALSE(p.group(2).rebinding_block);
    CHECK_FALSE(p.group(2).aaaa_off);
    // A switch is a bare word: the value forms are not ours.
    for (const char* line : {"group a aaaa=off\n", "group a rebinding=block\n", "group a no-aaaa=on\n"})
    {
        policy q;
        std::string w;
        CHECK_FALSE(q.parse(line, "/", w));
    }

    // A MAC in any case and separator form, as six bytes; the group it names.
    std::string mac;
    REQUIRE(policy::mac_of("aa:bb:cc:00:11:22", mac));
    CHECK(mac == std::string("\xaa\xbb\xcc\x00\x11\x22", 6));
    REQUIRE(policy::mac_of("AA-BB-CC-00-11-22", mac));
    CHECK_FALSE(policy::mac_of("aa:bb:cc:00:11", mac));
    CHECK_FALSE(policy::mac_of("aa:bb:cc:00:11:zz", mac));
    CHECK(p.has_macs());
    CHECK(p.group_of_mac(std::string("\xaa\xbb\xcc\x00\x11\x22", 6), 0) == 1);
    CHECK(p.group_of_mac(std::string("\xaa\xbb\xcc\x00\x11\x23", 6), 7) == 7);

    // Names and those below them.
    CHECK(p.private_ok(wire_of("nas.example.")));
    CHECK(p.private_ok(wire_of("a.nas.example.")));
    CHECK_FALSE(p.private_ok(wire_of("xnas.example.")));
    CHECK(p.dns64_excluded(wire_of("www.v6only.example.")));
    CHECK_FALSE(p.dns64_excluded(wire_of("example.")));
    CHECK(p.ecs_zone(wire_of("img.cdn.example.")));
    CHECK(p.trusts("https://lists.example/rewrites.txt"));
    CHECK_FALSE(p.trusts("https://lists.example/other.txt"));
    // '#' in a forwarder's name and in quotes is no comment; after a blank it is.
    std::vector<const policy_record*> recs;
    bool held = false;
    sockaddr_storage any{};
    any.ss_family = AF_INET;
    p.find(wire_of("note.home.arpa."), type::TXT, 0, any, recs, held);
    REQUIRE(recs.size() == 1);
    CHECK(recs[0]->rdata == std::string("\x0f#1 in the house", 16));

    // What it refuses.
    policy q;
    CHECK_FALSE(q.parse("group g rebinding=maybe\n", "/", why));
    CHECK_FALSE(q.parse("group g aaaa=sometimes\n", "/", why));
    CHECK_FALSE(q.parse("private\n", "/", why));
    CHECK_FALSE(q.parse("trust\n", "/", why));
}

TEST_CASE("policy: groups, clients, records, views and the lines it refuses")
{
    const auto addr = [](const char* ip) {
        sockaddr_storage s{};
        auto* a = reinterpret_cast<sockaddr_in*>(&s);
        a->sin_family = AF_INET;
        inet_pton(AF_INET, ip, &a->sin_addr);
        return s;
    };
    policy p;
    std::string why;
    REQUIRE(p.parse("client 10.0.0.0/8 lan  # the group is named below\n"
                    "client 10.1.0.0/16 kids\n"
                    "group lan log=hash\n"
                    "group kids log=none block-answer=nxdomain\n"
                    "record nas.home.arpa A 192.168.1.10\n"
                    "record *.dev.home.arpa A 192.168.1.60 ttl=30\n"
                    "record note.home.arpa TXT \"two words\"\n"
                    "record inside.example A 10.0.0.80 clients=lan\n",
                    "/", why));
    CHECK(p.groups() == 3);
    CHECK(p.group(p.group_of(addr("10.2.3.4"))).name == "lan");
    CHECK(p.group(p.group_of(addr("10.1.3.4"))).name == "kids");   // the longest block
    CHECK(p.group(p.group_of(addr("192.0.2.1"))).name == "default");
    CHECK(p.group(p.group_of(addr("10.1.3.4"))).log == socketley::dns::log_level::none);
    CHECK(p.group(p.group_of(addr("10.1.3.4"))).block_answer == "nxdomain");
    std::vector<const policy_record*> recs;
    bool held = false;
    p.find(wire_of("nas.home.arpa."), type::A, 0, addr("192.0.2.1"), recs, held);
    REQUIRE(recs.size() == 1);
    CHECK(recs[0]->rdata == std::string("\xc0\xa8\x01\x0a", 4));
    p.find(wire_of("nas.home.arpa."), type::MX, 0, addr("192.0.2.1"), recs, held);
    CHECK(held);
    CHECK(recs.empty());
    p.find(wire_of("10.1.168.192.in-addr.arpa."), type::PTR, 0, addr("192.0.2.1"), recs, held);
    REQUIRE(recs.size() == 1);
    CHECK(recs[0]->rdata == wire_of("nas.home.arpa."));
    p.find(wire_of("a.b.dev.home.arpa."), type::A, 0, addr("192.0.2.1"), recs, held);
    REQUIRE(recs.size() == 1);
    CHECK(recs[0]->ttl == 30);
    p.find(wire_of("dev.home.arpa."), type::A, 0, addr("192.0.2.1"), recs, held);
    CHECK_FALSE(held);   // a wildcard is for the names below it
    p.find(wire_of("note.home.arpa."), type::TXT, 0, addr("192.0.2.1"), recs, held);
    REQUIRE(recs.size() == 1);
    CHECK(recs[0]->rdata == std::string("\x09two words", 10));
    const size_t lan = p.group_of(addr("10.2.3.4"));
    p.find(wire_of("inside.example."), type::A, lan, addr("10.2.3.4"), recs, held);
    CHECK(recs.size() == 1);
    p.find(wire_of("inside.example."), type::A, 0, addr("192.0.2.1"), recs, held);
    CHECK_FALSE(held);   // a view: not answered to a client it does not name

    // Each line it refuses, named by its number, the policy as it was.
    const size_t before = p.records();
    for (const char* bad : {"record a.example A 300.1.1.1\n", "client 10.0.0.0/8 nobody\n", "group g log=sometimes\n",
                            "frobnicate x\n", "record a.example MX 10 mail\n", "record a.example A 192.0.2.1 ttl=x\n",
                            "record a.example TXT \"unclosed\n"})
    {
        CAPTURE(bad);
        why.clear();
        CHECK_FALSE(p.parse(std::string("# first\n") + bad, "/", why));
        CHECK(why.starts_with("line 2: "));
        CHECK(p.records() == before);
    }
    CHECK_FALSE(p.parse("group g\ngroup g\n", "/", why));
    CHECK(why == "line 2: group g is named twice");
}

TEST_CASE("policy: allow and deny, pause, rewrite and devices")
{
    const auto addr = [](const char* ip) {
        sockaddr_storage s{};
        auto* a = reinterpret_cast<sockaddr_in*>(&s);
        a->sin_family = AF_INET;
        inet_pton(AF_INET, ip, &a->sin_addr);
        return s;
    };
    policy p;
    std::string why;
    REQUIRE(p.parse("group kids\n"
                    "deny ads.example\n"
                    "allow ok.ads.example\n"
                    "deny games.example group=kids\n"
                    "deny soon.example until=1000\n"
                    "deny both.example\nallow both.example\n"
                    "pause group=kids until=2000\n"
                    "rewrite old.example new.example\n"
                    "rewrite *.wild.example target.example group=kids\n"
                    "rewrite fixed.example 192.0.2.7\n"
                    "device phone k7m2q9x4w8r3t6y5u1i0o2p4a6 group=kids\n"
                    "device laptop abc\n",
                    "/", why));
    const size_t kids = 1;
    const auto rule = [&](const char* n, size_t g, int64_t now) { return p.rule_for(wire_of(n), g, now); };
    REQUIRE(rule("ads.example.", 0, 0));
    CHECK_FALSE(rule("ads.example.", 0, 0)->allow);
    CHECK_FALSE(rule("x.y.ads.example.", 0, 0)->allow);             // every name below it
    CHECK(rule("ok.ads.example.", 0, 0)->allow);                     // the longer name decides
    CHECK(rule("a.ok.ads.example.", 0, 0)->allow);
    CHECK(rule("both.example.", 0, 0)->allow);                       // allow when both say the same name
    CHECK(rule("games.example.", 0, 0) == nullptr);                  // another group's
    CHECK(rule("games.example.", kids, 0) != nullptr);
    CHECK(rule("soon.example.", 0, 999) != nullptr);
    CHECK(rule("soon.example.", 0, 1000) == nullptr);                // past its until=
    CHECK(rule("adsexample.", 0, 0) == nullptr);
    CHECK(rule("notads.example.", 0, 0) == nullptr);                 // a label is a label, not a suffix of bytes
    CHECK(p.paused(kids, 1999));
    CHECK_FALSE(p.paused(kids, 2000));
    CHECK_FALSE(p.paused(0, 0));
    REQUIRE(p.rewrite_for(wire_of("old.example."), 0));
    CHECK(p.rewrite_for(wire_of("old.example."), 0)->target == wire_of("new.example."));
    CHECK(p.rewrite_for(wire_of("x.old.example."), 0) == nullptr);   // the name alone, without a "*."
    CHECK(p.rewrite_for(wire_of("a.wild.example."), 0) == nullptr);
    CHECK(p.rewrite_for(wire_of("a.wild.example."), kids) != nullptr);
    CHECK(p.rewrite_for(wire_of("wild.example."), kids) == nullptr);
    // An address is a record of the name's, which a type it is not answers NODATA.
    std::vector<const policy_record*> recs;
    bool held = false;
    p.find(wire_of("fixed.example."), type::A, 0, addr("192.0.2.1"), recs, held);
    REQUIRE(recs.size() == 1);
    CHECK(recs[0]->rdata == std::string("\xc0\x00\x02\x07", 4));
    p.find(wire_of("7.2.0.192.in-addr.arpa."), type::PTR, 0, addr("192.0.2.1"), recs, held);
    CHECK_FALSE(held);                                               // and no PTR of its own
    REQUIRE(p.device("k7m2q9x4w8r3t6y5u1i0o2p4a6"));
    CHECK(p.device("k7m2q9x4w8r3t6y5u1i0o2p4a6")->name == "phone");
    CHECK(p.device("k7m2q9x4w8r3t6y5u1i0o2p4a6")->group == kids);
    CHECK(p.device("abc")->group == 0);
    CHECK(p.device("k7m2q9x4w8r3t6y5u1i0o2p4a") == nullptr);
    CHECK(p.device("") == nullptr);
    CHECK(p.devices() == 2);

    for (const char* bad : {"deny\n", "deny a..b\n", "allow x.example group=nobody\n", "deny x.example until=soon\n",
                            "pause until=0\n", "rewrite x.example\n", "rewrite x.example x.example\n",
                            "rewrite x.example y.example until=5\n", "device phone\n", "device phone UPPER_case\n",
                            "device a id1\ndevice a id2\n", "device a id1\ndevice b id1\n", "pause group=kids\n"})
    {
        CAPTURE(bad);
        CHECK_FALSE(p.parse(bad, "/", why));
    }
}

TEST_CASE("text: types, rcodes and records as dig prints them")
{
    CHECK(type_text(type::AAAA) == "AAAA");
    CHECK(type_text(4242) == "TYPE4242");
    CHECK(type_code("aaaa") == type::AAAA);
    CHECK(type_code("TYPE65") == 65);
    CHECK(type_code("TYPE") == 0);
    CHECK(type_code("TYPE70000") == 0);
    CHECK(type_code("bogus") == 0);
    CHECK(rcode_text(3) == "NXDOMAIN");
    CHECK(rcode_text(9) == "9");
    CHECK(name_text(wire_of("a.example.")) == "a.example");
    CHECK(name_text(std::string(1, '\0')) == ".");
    // An answer of an A, an MX, a TXT and a type it does not spell, then an OPT with EDE 15.
    std::string m("\x12\x34\x81\x80\x00\x01\x00\x04\x00\x00\x00\x01", 12);
    m += wire_of("x.example.") + std::string("\x00\x01\x00\x01", 4);
    const auto rr = [&](uint16_t t, std::string rd) {
        m += std::string("\xc0\x0c", 2);
        m += static_cast<char>(t >> 8);
        m += static_cast<char>(t);
        m += std::string("\x00\x01\x00\x00\x01\x2c", 6);
        m += static_cast<char>(rd.size() >> 8);
        m += static_cast<char>(rd.size());
        m += rd;
    };
    rr(type::A, std::string("\xc0\x00\x02\x01", 4));
    rr(type::MX, std::string("\x00\x0a", 2) + std::string("\xc0\x0c", 2));
    rr(type::TXT, std::string("\x05" "a \"b\\", 6));
    rr(4242, std::string("\xab\xcd", 2));
    m += std::string("\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x08\x00\x0f\x00\x04\x00\x0fno", 19);
    record_reader reader(reinterpret_cast<const uint8_t*>(m.data()), m.size());
    record_view r;
    std::vector<std::string> lines;
    while (reader.next(r))
        if (r.type != type::OPT)
            lines.push_back(record_text(reader, r));
    REQUIRE(lines.size() == 4);
    CHECK(lines[0] == "x.example.\t300\tIN\tA\t192.0.2.1");
    CHECK(lines[1] == "x.example.\t300\tIN\tMX\t10 x.example.");
    CHECK(lines[2] == "x.example.\t300\tIN\tTXT\t\"a \\\"b\\\\\"");
    CHECK(lines[3] == "x.example.\t300\tIN\tTYPE4242\t\\# 2 ABCD");
    uint16_t code = 0;
    std::string text;
    REQUIRE(ede_of(reinterpret_cast<const uint8_t*>(m.data()), m.size(), code, text));
    CHECK(code == 15);
    CHECK(text == "no");
    // An option that says it runs past its record is no EDE.
    m[m.size() - 6] = 0x40;
    CHECK_FALSE(ede_of(reinterpret_cast<const uint8_t*>(m.data()), m.size(), code, text));
}

TEST_CASE("doh_box: a question and an answer between the entrance and the resolver's DoH mailbox")
{
    namespace box = socketley::dns::doh_box;
    const std::string msg("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x00\x00\x01\x00\x01", 21);
    std::string d;
    REQUIRE(box::put_question(d, 0xDEADBEEF, box::flag_post, "192.0.2.7", "phone"));
    d += msg;
    box::question q;
    REQUIRE(box::take_question(reinterpret_cast<const uint8_t*>(d.data()), d.size(), q));
    CHECK(q.ticket == 0xDEADBEEF);
    CHECK(q.flags == box::flag_post);
    CHECK(q.device == "phone");
    REQUIRE(q.client.ss_family == AF_INET);
    char ip[INET6_ADDRSTRLEN];
    ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(q.client).sin_addr, ip, sizeof ip);
    CHECK(std::string(ip) == "192.0.2.7");
    CHECK(std::string(reinterpret_cast<const char*>(q.msg), q.len) == msg);

    // IPv6, and no address at all: a client of this machine, as the mailbox's own are.
    d.clear();
    REQUIRE(box::put_question(d, 1, 0, "2001:db8::5", ""));
    d += msg;
    REQUIRE(box::take_question(reinterpret_cast<const uint8_t*>(d.data()), d.size(), q));
    CHECK(q.client.ss_family == AF_INET6);
    CHECK(q.device.empty());
    d.clear();
    REQUIRE(box::put_question(d, 2, 0, "", ""));
    d += msg;
    REQUIRE(box::take_question(reinterpret_cast<const uint8_t*>(d.data()), d.size(), q));
    CHECK(q.client.ss_family == AF_UNIX);

    // Refused: an address that is none, a device longer than a byte says; a question with no DNS header, another
    // version, a family it does not know, a device that runs past the datagram.
    CHECK_FALSE(box::put_question(d, 3, 0, "not-an-address", ""));
    CHECK_FALSE(box::put_question(d, 3, 0, "", std::string(256, 'x')));
    std::string bad;
    REQUIRE(box::put_question(bad, 4, 0, "192.0.2.7", ""));
    bad += msg.substr(0, 11);
    CHECK_FALSE(box::take_question(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), q));
    bad += msg.substr(11);
    bad[0] = 2;
    CHECK_FALSE(box::take_question(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), q));
    bad[0] = box::version;
    bad[1] = 5;
    CHECK_FALSE(box::take_question(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), q));
    bad[1] = 4;
    bad[2] = static_cast<char>(200);
    CHECK_FALSE(box::take_question(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), q));

    uint8_t h[box::answer_head];
    box::put_answer_head(h, 0x01020304, box::verdict::forbidden);
    uint32_t ticket = 0;
    box::verdict v{};
    REQUIRE(box::take_answer(h, sizeof h, ticket, v));
    CHECK(ticket == 0x01020304);
    CHECK(v == box::verdict::forbidden);
    CHECK_FALSE(box::take_answer(h, sizeof h - 1, ticket, v));
    h[4] = 9;
    CHECK_FALSE(box::take_answer(h, sizeof h, ticket, v));
}

TEST_CASE("doh_box: a client connection handed over, and the mailbox's word that it takes them")
{
    namespace box = socketley::dns::doh_box;
    std::string m;
    box::put_connection_head(m, "h3=\":443\"; ma=86400");
    m += std::string("\x16\x03\x01hello", 8);
    std::string_view alt, backlog;
    REQUIRE(box::take_connection(reinterpret_cast<const uint8_t*>(m.data()), m.size(), alt, backlog));
    CHECK(alt == "h3=\":443\"; ma=86400");
    CHECK(backlog == std::string_view("\x16\x03\x01hello", 8));
    // A connection's message is never a question: its first byte is no version.
    box::question q;
    CHECK_FALSE(box::take_question(reinterpret_cast<const uint8_t*>(m.data()), m.size(), q));
    // No Alt-Svc, no backlog; and one that states an Alt-Svc longer than itself.
    m.clear();
    box::put_connection_head(m, "");
    REQUIRE(box::take_connection(reinterpret_cast<const uint8_t*>(m.data()), m.size(), alt, backlog));
    CHECK(alt.empty());
    CHECK(backlog.empty());
    m[3] = 9;
    CHECK_FALSE(box::take_connection(reinterpret_cast<const uint8_t*>(m.data()), m.size(), alt, backlog));

    // The word: an answer's head of ticket 0 and a verdict no answer carries, which an entrance before it refuses.
    const uint8_t word[box::answer_head] = {0, 0, 0, 0, box::takes_connections};
    CHECK(box::says_takes_connections(word, sizeof word));
    uint32_t ticket = 0;
    box::verdict v{};
    CHECK_FALSE(box::take_answer(word, sizeof word, ticket, v));
    uint8_t answer[box::answer_head];
    box::put_answer_head(answer, 0, box::verdict::answered);
    CHECK_FALSE(box::says_takes_connections(answer, sizeof answer));
}

namespace
{

// A ClientHello in its record: the name it asks for (none when empty) and the ALPN names it offers.
std::string client_hello(const std::string& sni, const std::vector<std::string>& alpn)
{
    const auto u16 = [](std::string& o, size_t v) { o += static_cast<char>(v >> 8); o += static_cast<char>(v & 0xff); };
    std::string ext;
    if (!sni.empty())
    {
        u16(ext, 0);
        u16(ext, sni.size() + 5);
        u16(ext, sni.size() + 3);
        ext += '\0';
        u16(ext, sni.size());
        ext += sni;
    }
    if (!alpn.empty())
    {
        std::string list;
        for (const auto& a : alpn)
            list += static_cast<char>(a.size()) + a;
        u16(ext, 16);
        u16(ext, list.size() + 2);
        u16(ext, list.size());
        ext += list;
    }
    // supported_versions, which the reader passes over.
    u16(ext, 43);
    u16(ext, 3);
    ext += std::string("\x02\x03\x04", 3);
    std::string body("\x03\x03", 2);
    body += std::string(32, 'r');
    body += '\0';                                   // no session id
    body += std::string("\x00\x02\x13\x01", 4);     // one cipher suite
    body += std::string("\x01\x00", 2);             // the null compression method
    u16(body, ext.size());
    body += ext;
    std::string hs("\x01", 1);
    hs += static_cast<char>(body.size() >> 16);
    hs += static_cast<char>((body.size() >> 8) & 0xff);
    hs += static_cast<char>(body.size() & 0xff);
    hs += body;
    std::string rec("\x16\x03\x01", 3);
    u16(rec, hs.size());
    return rec + hs;
}

bool read_hello(const std::string& d, socketley::tls_hello::hello& h)
{
    return socketley::tls_hello::read(reinterpret_cast<const uint8_t*>(d.data()), d.size(), h);
}

}   // namespace

TEST_CASE("doh_h2: a stream's request taken to its DNS question, or the status it is answered with")
{
    namespace doh = socketley::http::doh;
    const std::string msg("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x00\x00\x01\x00\x01", 21);
    std::string b64 = socketley::base64url::encode(msg);
    while (!b64.empty() && b64.back() == '=')
        b64.pop_back();
    doh::stream_question q;
    REQUIRE(doh::take_stream("GET /dns-query?dns=" + b64 + " HTTP/1.1\r\nhost: a\r\n\r\n", "", q) == 0);
    CHECK(q.msg == msg);
    CHECK(q.get);
    CHECK(q.device.empty());
    REQUIRE(doh::take_stream("GET /dns-query/phone?dns=" + b64 + " HTTP/1.1\r\n\r\n", "", q) == 0);
    CHECK(q.device == "phone");
    REQUIRE(doh::take_stream("POST /dns-query HTTP/1.1\r\nContent-Type: application/dns-message\r\n\r\n", msg, q) == 0);
    CHECK(q.msg == msg);
    CHECK_FALSE(q.get);
    // Another path, a body of another type, another method, a message that is no DNS header, no request line at all.
    CHECK(doh::take_stream("GET /index.html HTTP/1.1\r\n\r\n", "", q) == 404);
    CHECK(doh::take_stream("GET /dns-querying HTTP/1.1\r\n\r\n", "", q) == 404);
    CHECK(doh::take_stream("POST /dns-query HTTP/1.1\r\ncontent-type: text/plain\r\n\r\n", msg, q) == 415);
    CHECK(doh::take_stream("PUT /dns-query HTTP/1.1\r\n\r\n", msg, q) == 405);
    CHECK(doh::take_stream("GET /dns-query?dns=AAAA HTTP/1.1\r\n\r\n", "", q) == 400);
    CHECK(doh::take_stream("GET", "", q) == 400);
}

TEST_CASE("tls_hello: the name and the protocols a ClientHello asks for, from its first bytes")
{
    socketley::tls_hello::hello h;
    std::string b;   // the hello outlives the checks, since h points into it
    REQUIRE(read_hello(b = client_hello("doh.home.lab", {"h2", "http/1.1"}), h));
    CHECK(h.sni == "doh.home.lab");
    CHECK(h.h2);
    CHECK_FALSE(h.acme);
    REQUIRE(read_hello(b = client_hello("doh.home.lab", {"acme-tls/1"}), h));
    CHECK(h.acme);
    CHECK_FALSE(h.h2);
    REQUIRE(read_hello(b = client_hello("", {}), h));
    CHECK(h.sni.empty());
    // What came after the hello -- a client that sent early data at once -- is not the hello's.
    REQUIRE(read_hello(b = client_hello("a.example", {}) + "\x17\x03\x03\x00\x01x", h));
    CHECK(h.sni == "a.example");

    // Not read: a hello not all here yet, a record of another type, a handshake that is not a hello, a hello whose
    // own length runs past its record, an extension that runs past the list.
    const std::string whole = client_hello("doh.home.lab", {"h2"});
    for (size_t cut : {size_t{0}, size_t{4}, size_t{9}, whole.size() - 1})
        CHECK_FALSE(read_hello(whole.substr(0, cut), h));
    std::string other = whole;
    other[0] = 23;
    CHECK_FALSE(read_hello(other, h));
    other = whole;
    other[5] = 2;
    CHECK_FALSE(read_hello(other, h));
    other = whole;
    other[8] = static_cast<char>(other[8] + 1);
    CHECK_FALSE(read_hello(other, h));
    other = whole;
    // The server_name extension's length, raised past the rest: after the record's head (5), the handshake's (4), the
    // version (2), the random (32), the session id (1), the suites (4), the compression (2), the extensions' length (2)
    // and the extension's type (2).
    const size_t sni_len_at = 5 + 4 + 2 + 32 + 1 + 4 + 2 + 2 + 2;
    other[sni_len_at + 1] = static_cast<char>(0x7f);
    CHECK_FALSE(read_hello(other, h));
}

TEST_CASE("tls_hello: a ClientHello cut over records or reads gathered whole, within its cap")
{
    using socketley::tls_hello::gathered;
    socketley::tls_hello::hello h;
    const std::string whole = client_hello("relay.example", {"h2"});
    const auto gather = [](const std::string& d, size_t cap, std::string& one) {
        return socketley::tls_hello::gather(reinterpret_cast<const uint8_t*>(d.data()), d.size(), cap, one);
    };
    std::string one;
    // One record: the same bytes back.
    REQUIRE(gather(whole, 16384, one) == gathered::whole);
    CHECK(one == whole);
    // The handshake split over two records, the second starting inside the hello's own head.
    const std::string hs = whole.substr(5);
    for (size_t cut : {size_t{2}, size_t{40}, hs.size() - 1})
    {
        std::string two("\x16\x03\x01", 3);
        two += static_cast<char>(cut >> 8);
        two += static_cast<char>(cut & 0xff);
        two += hs.substr(0, cut);
        two += std::string("\x16\x03\x03", 3);
        two += static_cast<char>((hs.size() - cut) >> 8);
        two += static_cast<char>((hs.size() - cut) & 0xff);
        two += hs.substr(cut);
        // Every prefix but the whole wants more; the whole is the hello as one record.
        for (size_t n : {size_t{3}, size_t{5 + cut}, two.size() - 1})
            CHECK(gather(two.substr(0, n), 16384, one) == gathered::more);
        REQUIRE(gather(two, 16384, one) == gathered::whole);
        REQUIRE(read_hello(one, h));
        CHECK(h.sni == "relay.example");
        CHECK(h.h2);
    }
    // Past the cap, a record of another type, a handshake that is no hello, a record of nothing: none of them.
    CHECK(gather(whole, whole.size() - 10, one) == gathered::no);
    std::string other = whole;
    other[0] = 23;
    CHECK(gather(other, 16384, one) == gathered::no);
    other = whole;
    other[5] = 2;
    CHECK(gather(other, 16384, one) == gathered::no);
    CHECK(gather(std::string("\x16\x03\x01\x00\x00", 5), 16384, one) == gathered::no);
    // A hello whose own length says 20000 bytes is past a cap of 16 KiB however many records bring it.
    std::string big("\x16\x03\x01\x00\x04\x01\x00\x4e\x20", 9);
    CHECK(gather(big, 16384, one) == gathered::no);
}

TEST_CASE("filter: a list that is not trusted redirects nothing, however its $dnsrewrite is written")
{
    filter_builder b;
    filter_builder::counts c;
    // One address is dropped and the rule blocks; a second behind it was what the rule kept.
    const char* list =
        "||one.example^$dnsrewrite=192.0.2.66\n"
        "||two.example^$dnsrewrite=192.0.2.66,dnsrewrite=192.0.2.66\n"
        "||three.example^$dnsrewrite=NOERROR;A;192.0.2.66,dnsrewrite=192.0.2.66\n"
        "||four.example^$dnsrewrite=NXDOMAIN,dnsrewrite=192.0.2.66\n";
    REQUIRE(b.add_list(0, list, false, c));
    const std::string image = b.build();
    filter_view f;
    REQUIRE(f.attach(image));
    using vk = filter_view::verdict_kind;
    for (const char* name : {"one.example.", "two.example.", "three.example.", "four.example."})
    {
        const auto v = ask(f, name);
        INFO(name);
        // Blocked or not taken at all, never answered with the list's address.
        CHECK(v.rewrite.find('.') == std::string_view::npos);
        CHECK(v.rewrite.find(':') == std::string_view::npos);
    }
    CHECK(ask(f, "one.example.").what == vk::blocked);
    CHECK(ask(f, "four.example.").rewrite == "nxdomain");
}

TEST_CASE("filter: a line too long for a rule's text is no rule, and the lists around it stand")
{
    filter_builder b;
    filter_builder::counts c;
    // A rule of 72,000 bytes of types: cut at 65,535 its last one is "HTT", which is no type, and it reads back as
    // nothing.
    std::string list = "||before.example^$important\n||long.example^$dnstype=";
    for (int i = 0; i < 12000; ++i)
        list += "HTTPS|";
    list += "HTTPS\n||after.example^$dnstype=A\n";
    REQUIRE(b.add_list(0, list, false, c));
    CHECK(c.invalid == 1);
    const std::string image = b.build();
    filter_view f;
    REQUIRE(f.attach(image));
    CHECK(ask(f, "before.example.").what == filter_view::verdict_kind::blocked);
}

TEST_CASE("filter: a name server's name is under a rule's on a label's start")
{
    filter_builder b;
    filter_builder::counts c;
    REQUIRE(b.add_list(0, "@nsdname *.ns.example\n", false, c));
    const std::string image = b.build();
    filter_view f;
    REQUIRE(f.attach(image));
    using vk = filter_view::verdict_kind;
    CHECK(f.check_nsdname(wire_of("a.ns.example.")).what == vk::blocked);
    // One label whose bytes end as the rule's name begins: "x<2>ns" under example.
    std::string odd("\x04x\x02ns\x07" "example\x00", 14);
    CHECK(f.check_nsdname(odd).what == vk::none);
}
