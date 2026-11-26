#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/mesh/mesh_registry.h"
#include "runtime/mesh/mesh_wire.h"

#include <string>

using namespace socketley;
using namespace socketley::mesh;

namespace
{

ip_block block(const char* t)
{
    ip_block b;
    REQUIRE(ip_block::parse(t, b));
    return b;
}

noise::key key_n(uint8_t n)
{
    noise::key k{};
    k.fill(n);
    return k;
}

}   // namespace

TEST_CASE("a hello, a welcome, a netmap and a report come back as they were written")
{
    hello h;
    h.credential = "k0011223344ff.secret.key";
    h.node_key = key_n(7);
    h.hostname = "nas";
    h.os = "Linux 7.2";
    h.tags = "tag:server";
    h.hub = "vps.example.com:41641";
    h.wg_port = 41641;
    hello h2;
    REQUIRE(decode(encode(h), h2));
    CHECK(h2.credential == h.credential);
    CHECK(h2.node_key == h.node_key);
    CHECK(h2.hostname == "nas");
    CHECK(h2.tags == "tag:server");
    CHECK(h2.hub == h.hub);
    CHECK(h2.wg_port == 41641);

    welcome w;
    w.st = status::pending;
    w.reason = "waiting";
    w.id = 9;
    w.v4 = block("100.71.0.9");
    w.v6 = block("fd7a:115c:a1e0:ab12::9");
    w.name = "nas";
    w.prefix4 = block("100.71.0.0/16");
    w.prefix6 = block("fd7a:115c:a1e0:ab12::/64");
    w.network = "home";
    welcome w2;
    REQUIRE(decode(encode(w), w2));
    CHECK(w2.st == status::pending);
    CHECK(w2.id == 9);
    CHECK(block_text(w2.v4) == "100.71.0.9/32");
    CHECK(block_text(w2.prefix6) == "fd7a:115c:a1e0:ab12::/64");
    CHECK(w2.network == "home");

    netmap m;
    m.serial = 1ull << 40;
    m.domain = "mesh.example.com";
    peer_info p;
    p.id = 3;
    p.name = "vps";
    p.key = key_n(3);
    p.v4 = block("100.71.0.3");
    p.v6 = block("fd7a:115c:a1e0:ab12::3");
    p.endpoints = {"192.0.2.1:41641", "[2001:db8::1]:41641"};
    p.routes = {block("100.71.0.20/32")};
    p.hub = "vps.example.com:41641";
    p.online = true;
    m.peers.push_back(p);
    peer_info q;
    q.id = 20;
    q.name = "phone";
    q.key = key_n(20);
    q.member = true;
    q.keepalive = 25;
    m.peers.push_back(q);
    netmap m2;
    REQUIRE(decode(encode(m), m2));
    CHECK(m2.serial == m.serial);
    CHECK(m2.domain == m.domain);
    REQUIRE(m2.peers.size() == 2);
    CHECK(m2.peers[0].endpoints == p.endpoints);
    CHECK(m2.peers[0].routes.size() == 1);
    CHECK(m2.peers[0].online);
    CHECK(m2.peers[1].member);
    CHECK(m2.peers[1].keepalive == 25);
    CHECK(encode(m2) == encode(m));

    report r;
    r.endpoints = {"10.0.0.5:41641"};
    report r2;
    REQUIRE(decode(encode(r), r2));
    CHECK(r2.endpoints == r.endpoints);
}

TEST_CASE("a field a reader does not know is skipped, so a newer coordination's netmap is read by an older node")
{
    netmap m;
    m.serial = 5;
    peer_info p;
    p.id = 1;
    p.key = key_n(1);
    m.peers.push_back(p);
    std::string b = encode(m);
    // A field 999 of 3 bytes at the end of the map, and one inside the peer.
    b += std::string("\x03\xe7\x00\x00\x00\x03xyz", 9);
    netmap m2;
    REQUIRE(decode(b, m2));
    CHECK(m2.peers.size() == 1);
}

TEST_CASE("what is not a message is refused: a cut field, a wrong length, a peer without its key")
{
    hello h;
    h.node_key = key_n(1);
    const std::string b = encode(h);
    hello out;
    CHECK_FALSE(decode(std::string_view(b).substr(0, b.size() - 1), out));
    CHECK_FALSE(decode("", out));   // no node key
    // A node key of 31 bytes.
    std::string bad = std::string("\x00\x03\x00\x00\x00\x1f", 6) + std::string(31, 'k');
    CHECK_FALSE(decode(bad, out));
    // A peer with no key, and one whose v4 is 6 bytes.
    std::string peer = std::string("\x00\x01\x00\x00\x00\x04\x00\x00\x00\x01", 10);
    std::string map = std::string("\x00\x03\x00\x00\x00", 5) + static_cast<char>(peer.size()) + peer;
    netmap m;
    CHECK_FALSE(decode(map, m));
    welcome w;
    CHECK_FALSE(decode(std::string("\x00\x01\x00\x00\x00\x01\x07", 7), w));   // status 7
}

TEST_CASE("stream messages are read whole however the bytes are cut, and a giant length stops the reader")
{
    std::string s = frame(kind::netmap, "first") + frame(kind::report, std::string(70000, 'r')) + frame(kind::netmap, "");
    message_reader r;
    std::vector<std::pair<kind, std::string>> got;
    for (const char c : s)
    {
        REQUIRE(r.feed(std::string_view(&c, 1)));
        kind k{};
        std::string body;
        while (r.next(k, body))
            got.emplace_back(k, body);
    }
    REQUIRE(got.size() == 3);
    CHECK(got[0].second == "first");
    CHECK(got[1].first == kind::report);
    CHECK(got[1].second.size() == 70000);
    CHECK(got[2].second.empty());
    CHECK(r.buffered() == 0);

    message_reader g;
    CHECK_FALSE(g.feed(std::string("\x7f\xff\xff\xff\x01", 5)));
    kind k{};
    std::string body;
    CHECK_FALSE(g.next(k, body));
    CHECK_FALSE(g.feed("more"));
}

TEST_CASE("a new network's ranges: a random /16 of 100.64.0.0/10 that is not Tailscale's or ChromeOS', and a /64")
{
    for (int i = 0; i < 200; ++i)
    {
        registry r;
        std::string why;
        REQUIRE(r.create({}, why));
        CHECK(r.prefix4.bits == 16);
        CHECK(r.prefix4.addr[0] == 100);
        CHECK(r.prefix4.addr[1] >= 64);
        CHECK(r.prefix4.addr[1] < 128);
        CHECK(r.prefix4.addr[1] != 100);
        CHECK(r.prefix4.addr[1] != 115);
        CHECK(r.prefix6.bits == 64);
        CHECK(block_text(r.prefix6).starts_with("fd7a:115c:a1e0:"));
    }
    registry r;
    std::string why;
    REQUIRE(r.create("100.71.0.0/16,fd7a:115c:a1e0:ab12::/64", why));
    CHECK(block_text(r.prefix4) == "100.71.0.0/16");
    CHECK_FALSE(r.create("10.0.0.0/16", why));
    CHECK(why.find("100.64.0.0/10") != std::string::npos);
    CHECK_FALSE(r.create("100.71.0.1/16", why));
    CHECK(why.find("bits set past") != std::string::npos);
    CHECK_FALSE(r.create("100.71.0.0/28", why));
    CHECK_FALSE(r.create("2001:db8::/64", why));
}

TEST_CASE("addresses go to the first free host, never twice, and a removed node's are held for 30 days")
{
    // A /30 set by hand, smaller than create() takes, so the range runs out within the test.
    registry r;
    r.prefix4 = block("100.71.0.0/30");
    r.prefix6 = block("fd7a:115c:a1e0:ab12::/120");
    const int64_t now = 1000;
    ip_block v4, v6;
    REQUIRE(r.allocate(v4, v6, now));
    CHECK(block_text(v4) == "100.71.0.1/32");
    CHECK(block_text(v6) == "fd7a:115c:a1e0:ab12::1/128");
    node_record a;
    a.id = 1;
    a.name = "a";
    a.v4 = v4;
    a.v6 = v6;
    r.nodes.push_back(a);
    REQUIRE(r.allocate(v4, v6, now));
    CHECK(block_text(v4) == "100.71.0.2/32");
    node_record b = a;
    b.id = 2;
    b.name = "b";
    b.v4 = v4;
    b.v6 = v6;
    r.nodes.push_back(b);
    // A /30 has two hosts; the third is its broadcast.
    CHECK_FALSE(r.allocate(v4, v6, now));
    REQUIRE(r.remove_node("a", now));
    CHECK_FALSE(r.allocate(v4, v6, now));
    CHECK_FALSE(r.allocate(v4, v6, now + release_hold_s - 1));
    REQUIRE(r.allocate(v4, v6, now + release_hold_s + 1));
    CHECK(block_text(v4) == "100.71.0.1/32");
    CHECK_FALSE(r.address_free(block("100.71.0.2"), 0));
    CHECK(r.address_free(block("100.71.0.2"), 2));
    CHECK_FALSE(r.address_free(block("100.72.0.2"), 0));
}

TEST_CASE("names: a DNS label of any text, numbered when taken")
{
    CHECK(label_of("My Laptop!") == "my-laptop");
    CHECK(label_of("--") == "node");
    CHECK(label_of(std::string(80, 'a')).size() == 63);
    registry r;
    node_record n;
    n.id = 1;
    n.name = "nas";
    r.nodes.push_back(n);
    CHECK(r.free_name("NAS") == "nas-2");
    CHECK(r.free_name("nas", 1) == "nas");
    member_record m;
    m.id = 2;
    m.name = "nas-2";
    r.members.push_back(m);
    CHECK(r.free_name("nas") == "nas-3");
}

TEST_CASE("the registry file comes back as written, refuses a newer version and names the line it cannot read")
{
    registry r;
    std::string why;
    REQUIRE(r.create("100.71.0.0/16,fd7a:115c:a1e0:ab12::/64", why));
    node_record n;
    n.id = 1;
    n.name = "nas";
    n.user = "alice";
    n.machine = key_n(1);
    n.node = key_n(2);
    n.v4 = block("100.71.0.1");
    n.v6 = block("fd7a:115c:a1e0:ab12::1");
    n.created = 100;
    n.expires = 200;
    n.approved = false;
    n.tags = "tag:server";
    n.hub = "nas.example.com:41641";
    r.nodes.push_back(n);
    member_record m;
    m.id = 2;
    m.name = "phone";
    m.pub = key_n(3);
    m.v4 = block("100.71.0.2");
    m.v6 = block("fd7a:115c:a1e0:ab12::2");
    m.hub = 1;
    m.keepalive = 25;
    r.members.push_back(m);
    preauth_key k;
    k.id = "k0102030405ff";
    k.hash = std::string(64, 'a');
    k.reusable = true;
    k.expires = 999;
    r.keys.push_back(k);
    join_token j;
    j.id = "j0102030405ff";
    j.hash = std::string(64, 'b');
    j.user = "bob";
    j.expires = 300;
    r.joins.push_back(j);
    r.released.push_back({block("100.71.0.9"), 5000});
    r.next_id = 3;
    const std::string text = r.render();
    registry back;
    REQUIRE_MESSAGE(back.parse(text, why), why);
    CHECK(back.render() == text);
    REQUIRE(back.nodes.size() == 1);
    CHECK(back.nodes[0].user == "alice");
    CHECK_FALSE(back.nodes[0].approved);
    CHECK(back.nodes[0].hub == n.hub);
    CHECK(back.members[0].keepalive == 25);
    CHECK(back.keys[0].reusable);
    CHECK(back.joins[0].user == "bob");
    CHECK(back.next_id == 3);

    CHECK_FALSE(back.parse("socketley-mesh-registry 2\nnetwork 100.71.0.0/16 fd7a:115c:a1e0:ab12::/64 1\n", why));
    CHECK(why.find("newer socketley") != std::string::npos);
    CHECK_FALSE(back.parse("socketley-mesh-registry 1\nnetwork 100.71.0.0/16 fd7a:115c:a1e0:ab12::/64 1\nnode 1 x\n", why));
    CHECK(why.starts_with("line 3:"));
    CHECK_FALSE(back.parse("socketley-mesh-registry 1\n", why));
    CHECK(why.find("no network line") != std::string::npos);

    r.prune(350);
    CHECK(r.joins.empty());
    CHECK(r.released.size() == 1);
    CHECK(r.keys.size() == 1);
    r.prune(6000);
    CHECK(r.released.empty());
    CHECK(r.keys.empty());
}

TEST_CASE("a field with a blank or a line break is never written raw, so no value adds a line or a word to the registry")
{
    registry r;
    std::string why;
    REQUIRE(r.create("100.71.0.0/16,fd7a:115c:a1e0:ab12::/64", why));
    node_record n;
    n.id = 1;
    n.name = "evil";
    n.machine = key_n(1);
    n.node = key_n(2);
    n.v4 = block("100.71.0.1");
    n.v6 = block("fd7a:115c:a1e0:ab12::1");
    n.hub = "x\nkey kaaaaaa " + std::string(64, '0') + " 1 0 tag:a - 0 1";
    r.nodes.push_back(n);
    n.id = 2;
    n.name = "blank";
    n.machine = key_n(3);
    n.node = key_n(4);
    n.v4 = block("100.71.0.2");
    n.v6 = block("fd7a:115c:a1e0:ab12::2");
    n.hub = "a b";
    r.nodes.push_back(n);
    registry back;
    REQUIRE_MESSAGE(back.parse(r.render(), why), why);
    CHECK(back.keys.empty());
    REQUIRE(back.nodes.size() == 2);
    CHECK(back.nodes[0].hub.empty());
    CHECK(back.nodes[1].hub.empty());
}
