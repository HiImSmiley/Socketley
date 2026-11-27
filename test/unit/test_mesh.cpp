#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/mesh/mesh_registry.h"
#include "runtime/mesh/mesh_wire.h"
#include "shared/net/mesh_whois.h"
#include "shared/persist/replaced_file.h"
#include "shared/util/zstd_frame.h"

#include <arpa/inet.h>
#include <cstdlib>
#include <filesystem>
#include <unistd.h>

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

// ─── whois: the file a node keeps of who each address of its network is ───

namespace
{

std::string addr_key(const char* t)
{
    ip_block b = block(t);
    return std::string(reinterpret_cast<const char*>(b.addr), b.family == AF_INET ? 4 : 16);
}

sockaddr_storage sa(const char* t)
{
    sockaddr_storage s{};
    if (std::string_view(t).find(':') == std::string_view::npos)
    {
        auto* in = reinterpret_cast<sockaddr_in*>(&s);
        in->sin_family = AF_INET;
        REQUIRE(::inet_pton(AF_INET, t, &in->sin_addr) == 1);
    }
    else
    {
        auto* in6 = reinterpret_cast<sockaddr_in6*>(&s);
        in6->sin6_family = AF_INET6;
        REQUIRE(::inet_pton(AF_INET6, t, &in6->sin6_addr) == 1);
    }
    return s;
}

}   // namespace

TEST_CASE("whois: a table read back is the table written, blanks for empty fields")
{
    net::whois_table t;
    t.ranges = {block("100.64.0.0/10"), block("fd7a:115c:a1e0::/48")};
    t.by_address[addr_key("100.64.0.1")] = {"laptop", "alice", "", false, {}};
    t.by_address[addr_key("fd7a:115c:a1e0::1")] = {"laptop", "alice", "", false, {}};
    t.by_address[addr_key("100.64.0.9")] = {"nas", "", "tag:server,tag:backup", true, {}};
    const std::string text = net::render_whois(t);
    CHECK(text.starts_with("socketley-mesh-whois 1\nrange 100.64.0.0/10\nrange fd7a:115c:a1e0::/48\n"));
    CHECK(text.find("100.64.0.9 nas - tag:server,tag:backup member\n") != std::string::npos);
    CHECK(text.find("100.64.0.1 laptop alice -\n") != std::string::npos);
    net::whois_table back;
    std::string why;
    REQUIRE(net::parse_whois(text, back, why));
    CHECK(back.ranges.size() == 2);
    REQUIRE(back.by_address.size() == 3);
    const net::mesh_identity& nas = back.by_address.at(addr_key("100.64.0.9"));
    CHECK((nas.name == "nas" && nas.user.empty() && nas.tags == "tag:server,tag:backup" && nas.member));
    CHECK(back.by_address.at(addr_key("fd7a:115c:a1e0::1")).user == "alice");
}

TEST_CASE("whois: a file that is not one is refused, naming its line")
{
    net::whois_table t;
    t.by_address[addr_key("10.0.0.1")] = {"kept", "", "", false, {}};
    std::string why;
    CHECK_FALSE(net::parse_whois("socketley-mesh-whois 2\n", t, why));
    CHECK(why == "not a whois file of this build");
    CHECK_FALSE(net::parse_whois("socketley-mesh-whois 1\n100.64.0.1 a b -\n100.64.0.0/24 net - -\n", t, why));
    CHECK(why == "line 3 is no address of the network");
    CHECK_FALSE(net::parse_whois("socketley-mesh-whois 1\n100.64.0.1 a b - extra\n", t, why));
    CHECK(why == "line 2 is no address of the network");
    CHECK_FALSE(net::parse_whois("socketley-mesh-whois 1\n100.64.0.1 a b -", t, why));
    CHECK(why == "line 2 is cut short");
    // A refused text leaves the table it was given.
    CHECK(t.by_address.count(addr_key("10.0.0.1")) == 1);
}

TEST_CASE("whois: a reader looks an address up, an IPv4 peer of an IPv6 socket too, and keeps its table over a broken file")
{
    char dir[] = "/tmp/socketley-whois-XXXXXX";
    REQUIRE(::mkdtemp(dir) != nullptr);
    const char* home = std::getenv("HOME");
    const std::string home_before = home ? home : "";
    ::setenv("HOME", dir, 1);
    const std::string path = net::whois_path("n1");
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());

    net::whois_table t;
    t.ranges = {block("100.64.0.0/10")};
    t.by_address[addr_key("100.64.0.7")] = {"web", "bob", "", false, {}};
    REQUIRE(socketley::replace_file(path, net::render_whois(t), socketley::durability::none, nullptr));
    net::mesh_whois w("n1");
    std::string why;
    CHECK(w.refresh(why));
    sockaddr_storage a = sa("100.64.0.7"), mapped = sa("::ffff:100.64.0.7"), other = sa("100.64.0.8"), far = sa("192.0.2.1");
    const net::mesh_identity* id = w.lookup(reinterpret_cast<sockaddr*>(&a));
    REQUIRE(id != nullptr);
    CHECK(id->name == "web");
    CHECK(w.lookup(reinterpret_cast<sockaddr*>(&mapped)) == id);
    CHECK(w.lookup(reinterpret_cast<sockaddr*>(&other)) == nullptr);
    CHECK(w.is_mesh_address(reinterpret_cast<sockaddr*>(&other)));
    CHECK_FALSE(w.is_mesh_address(reinterpret_cast<sockaddr*>(&far)));

    // A write that does not read is said, and the identities before it stay.
    REQUIRE(socketley::replace_file(path, "socketley-mesh-whois 1\nbroken\n", socketley::durability::none, nullptr));
    std::filesystem::last_write_time(path, std::filesystem::file_time_type::clock::now() + std::chrono::seconds(2));
    CHECK_FALSE(w.refresh(why));
    CHECK(why.find("line 2") != std::string::npos);
    CHECK(w.lookup(reinterpret_cast<sockaddr*>(&a)) != nullptr);

    std::filesystem::remove_all(dir);
    if (home_before.empty())
        ::unsetenv("HOME");
    else
        ::setenv("HOME", home_before.c_str(), 1);
}

// ─── the registry on the disk: a snapshot and a journal of the lines each change took and added ───

namespace
{

registry small_registry()
{
    registry r;
    r.prefix4 = block("100.71.0.0/16");
    r.prefix6 = block("fd7a:115c:a1e0:ab12::/64");
    r.next_id = 1;
    return r;
}

void add_node(registry& r, const char* name)
{
    node_record n;
    REQUIRE(r.allocate(n.v4, n.v6, 1000));
    n.id = r.next_id++;
    n.name = name;
    n.machine = key_n(static_cast<uint8_t>(n.id));
    n.node = key_n(static_cast<uint8_t>(100 + n.id));
    r.nodes.push_back(n);
}

std::string temp_dir()
{
    char dir[] = "/tmp/socketley-registry-XXXXXX";
    REQUIRE(::mkdtemp(dir) != nullptr);
    return dir;
}

}   // namespace

TEST_CASE("registry store: each change is a few journal records, and a start replays them over the snapshot")
{
    const std::string dir = temp_dir();
    std::string why;
    {
        registry r = small_registry();
        registry_store s;
        REQUIRE_MESSAGE(s.create(dir, r, why), why);
        const auto snapshot_size = std::filesystem::file_size(dir + "/registry");
        add_node(r, "a");
        REQUIRE_MESSAGE(s.save(r, why), why);
        // The network line (its next id) goes and comes, and the node's line comes.
        CHECK(s.journal_records() == 3);
        add_node(r, "b");
        REQUIRE(s.save(r, why));
        r.node_by_name("a")->name = "ay";
        REQUIRE(s.save(r, why));
        CHECK(s.journal_records() == 8);
        // Nothing changed is nothing written, and the snapshot was not rewritten by any of it.
        REQUIRE(s.save(r, why));
        CHECK(s.journal_records() == 8);
        CHECK(std::filesystem::file_size(dir + "/registry") == snapshot_size);
    }
    registry back;
    registry_store s;
    bool existed = false;
    REQUIRE_MESSAGE(s.open(dir, back, existed, why), why);
    CHECK(existed);
    REQUIRE(back.nodes.size() == 2);
    CHECK(back.node_by_name("ay") != nullptr);
    CHECK(back.node_by_name("a") == nullptr);
    CHECK(back.node_by_name("b") != nullptr);
    CHECK(back.next_id == 3);
    CHECK(s.journal_records() == 8);
    std::filesystem::remove_all(dir);
}

TEST_CASE("registry store: a torn last record is the change that was never answered, and the ones before it stay")
{
    const std::string dir = temp_dir();
    std::string why;
    {
        registry r = small_registry();
        registry_store s;
        REQUIRE(s.create(dir, r, why));
        add_node(r, "a");
        REQUIRE(s.save(r, why));
        add_node(r, "b");
        REQUIRE(s.save(r, why));
    }
    // The last bytes of the journal lost, as a crash in the middle of a write leaves it.
    const std::string j = dir + "/registry.journal";
    std::filesystem::resize_file(j, std::filesystem::file_size(j) - 5);
    registry back;
    registry_store s;
    bool existed = false;
    REQUIRE_MESSAGE(s.open(dir, back, existed, why), why);
    // b's line was the last record; the network line's change before it was whole, and a registry still reads.
    CHECK(back.node_by_name("a") != nullptr);
    CHECK(back.node_by_name("b") == nullptr);
    std::filesystem::remove_all(dir);
}

TEST_CASE("registry store: past its bound the journal is folded into the snapshot, and records a snapshot holds change nothing")
{
    const std::string dir = temp_dir();
    std::string why;
    registry r = small_registry();
    {
        registry_store s;
        REQUIRE(s.create(dir, r, why));
        add_node(r, "a");
        REQUIRE(s.save(r, why));
        for (int i = 0; i < 300 && s.journal_records() != 0; ++i)
        {
            r.node_by_name("a")->expires = 2000 + i;
            REQUIRE(s.save(r, why));
        }
        // Two records a change: the fold came at 512.
        CHECK(s.journal_records() == 0);
        r.node_by_name("a")->expires = 9999;
        REQUIRE(s.save(r, why));
        add_node(r, "b");
        REQUIRE(s.save(r, why));
        CHECK(s.journal_records() == 5);
    }
    {
        registry back;
        registry_store s;
        bool existed = false;
        REQUIRE_MESSAGE(s.open(dir, back, existed, why), why);
        REQUIRE(back.nodes.size() == 2);
        CHECK(back.node_by_name("a")->expires == 9999);
    }
    // A crash between the snapshot and the fresh journal: the snapshot holds what the journal still beside it says.
    REQUIRE(socketley::replace_file(dir + "/registry", r.render(), socketley::durability::none, nullptr));
    registry back;
    registry_store s;
    bool existed = false;
    REQUIRE_MESSAGE(s.open(dir, back, existed, why), why);
    REQUIRE(back.nodes.size() == 2);
    CHECK(back.node_by_name("a")->expires == 9999);
    CHECK(back.next_id == 3);
    CHECK(back.render() == r.render());

    // A file at the journal's name that is none is a refusal, not a registry begun again from the snapshot.
    REQUIRE(socketley::replace_file(dir + "/registry.journal", "not a journal at all", socketley::durability::none, nullptr));
    registry_store other;
    registry none;
    CHECK_FALSE(other.open(dir, none, existed, why));
    CHECK(why.find("is not this registry's journal") != std::string::npos);
    std::filesystem::remove_all(dir);
}

TEST_CASE("a relay's hello, the relays and homes of a netmap, the members and a home come back as written")
{
    hello h;
    h.node_key = key_n(3);
    h.hostname = "r1";
    h.relay = true;
    h.region = "fra";
    h.url = "https://relay.example.com";
    h.sets = 3;
    hello h2;
    REQUIRE(decode(encode(h), h2));
    CHECK(h2.relay);
    CHECK(h2.region == "fra");
    CHECK(h2.url == h.url);
    CHECK(h2.sets == 3);
    // A node's hello says none of it.
    hello plain;
    plain.node_key = key_n(4);
    REQUIRE(decode(encode(plain), h2));
    CHECK_FALSE(h2.relay);
    CHECK(h2.region.empty());

    netmap m;
    peer_info p;
    p.id = 5;
    p.name = "nas";
    p.key = key_n(5);
    p.home = 9;
    p.exit = true;
    m.peers.push_back(p);
    m.relays.push_back({9, "r1", "fra", "https://relay.example.com", key_n(9)});
    m.relays.push_back({10, "r2", "", "http://10.0.0.2:8443", key_n(10)});
    netmap m2;
    REQUIRE(decode(encode(m), m2));
    REQUIRE(m2.peers.size() == 1);
    CHECK(m2.peers[0].home == 9);
    CHECK(m2.peers[0].exit);
    REQUIRE(m2.relays.size() == 2);
    CHECK(m2.relays[0].id == 9);
    CHECK(m2.relays[0].name == "r1");
    CHECK(m2.relays[0].region == "fra");
    CHECK(m2.relays[0].url == "https://relay.example.com");
    CHECK(m2.relays[0].key == key_n(9));
    CHECK(m2.relays[1].region.empty());

    std::vector<relay_member> members{{1, key_n(1), key_n(2)}, {7, key_n(7), key_n(8)}}, back;
    REQUIRE(decode(encode(members), back));
    REQUIRE(back.size() == 2);
    CHECK(back[1].id == 7);
    CHECK(back[1].machine == key_n(7));
    CHECK(back[1].node == key_n(8));
    // A member without its key, or without its id, is none.
    std::string cut = encode(std::vector<relay_member>{{0, key_n(1), key_n(2)}});
    CHECK_FALSE(decode(cut, back));

    uint32_t home = 0;
    REQUIRE(decode_home(encode_home(9), home));
    CHECK(home == 9);
    REQUIRE(decode_home(encode_home(0), home));
    CHECK(home == 0);
    CHECK_FALSE(decode_home(std::string_view("\x00\x01\x00\x00\x00\x02xx", 8), home));
}

TEST_CASE("the registry keeps a relay, and a member that sends everything through its hub, over a write and a read")
{
    registry r;
    std::string why;
    REQUIRE(r.create("100.71.0.0/16,fd7a:115c:a1e0:ab12::/64", why));
    relay_record y;
    y.id = 4;
    y.name = "r1";
    y.machine = key_n(4);
    y.region = "fra";
    y.url = "https://relay.example.com";
    y.created = 1700000000;
    r.relays.push_back(y);
    relay_record bare = y;
    bare.id = 5;
    bare.name = "r2";
    bare.machine = key_n(5);
    bare.region.clear();
    r.relays.push_back(bare);
    for (const bool routes : {false, true})
    {
        member_record m;
        m.id = routes ? 7 : 6;
        m.name = routes ? "box" : "phone";
        m.pub = key_n(static_cast<uint8_t>(m.id));
        m.v4 = block(routes ? "100.71.0.7" : "100.71.0.6");
        m.v6 = block(routes ? "fd7a:115c:a1e0:ab12::7" : "fd7a:115c:a1e0:ab12::6");
        m.hub = 1;
        m.exit = true;
        if (routes)
            m.routes.push_back(block("192.168.178.0/24"));
        r.members.push_back(m);
    }
    registry back;
    REQUIRE_MESSAGE(back.parse(r.render(), why), why);
    REQUIRE(back.relays.size() == 2);
    CHECK(back.relays[0].name == "r1");
    CHECK(back.relays[0].region == "fra");
    CHECK(back.relays[0].url == "https://relay.example.com");
    CHECK(back.relays[0].machine == key_n(4));
    CHECK(back.relays[1].region.empty());
    CHECK(back.relay_by_machine(key_n(5)) != nullptr);
    CHECK(back.relay_by_id(4) != nullptr);
    CHECK(back.relay_by_id(6) == nullptr);
    REQUIRE(back.members.size() == 2);
    CHECK(back.members[0].exit);
    CHECK(back.members[0].routes.empty());
    CHECK(back.members[1].exit);
    REQUIRE(back.members[1].routes.size() == 1);
    CHECK(back.render() == r.render());
    // A relay's name is taken for nodes and members too.
    CHECK(back.free_name("r1") == "r1-2");
}

TEST_CASE("whois: a person's groups are kept in the file, and a selector names who an identity is")
{
    net::whois_table t;
    t.ranges.push_back(block("100.64.0.0/16"));
    t.by_address[addr_key("100.64.0.1")] = {"laptop", "alice", "", false, "group:ops,autogroup:admin"};
    t.by_address[addr_key("100.64.0.9")] = {"nas", "", "tag:server,tag:backup", true, {}};
    t.by_address[addr_key("100.64.0.4")] = {"phone", "bob", "", true, "group:guests"};
    net::whois_table back;
    std::string why;
    REQUIRE_MESSAGE(net::parse_whois(net::render_whois(t), back, why), why);
    const net::mesh_identity& alice = back.by_address.at(addr_key("100.64.0.1"));
    const net::mesh_identity& nas = back.by_address.at(addr_key("100.64.0.9"));
    const net::mesh_identity& bob = back.by_address.at(addr_key("100.64.0.4"));
    CHECK(alice.groups == "group:ops,autogroup:admin");
    CHECK(nas.groups.empty());
    CHECK(nas.member);
    CHECK(bob.member);
    CHECK(bob.groups == "group:guests");
    // No selector is anyone; a tag is a tagged node's; a group, a user and autogroup:member a person's alone.
    CHECK(alice.is(""));
    CHECK(nas.is("*"));
    CHECK(nas.is("tag:server"));
    CHECK(nas.is("tag:backup"));
    CHECK_FALSE(nas.is("tag:serve"));
    CHECK(nas.is("autogroup:tagged"));
    CHECK_FALSE(alice.is("autogroup:tagged"));
    CHECK_FALSE(alice.is("tag:server"));
    CHECK(alice.is("group:ops"));
    CHECK_FALSE(alice.is("group:op"));
    CHECK_FALSE(bob.is("group:ops"));
    CHECK(alice.is("autogroup:admin"));
    CHECK_FALSE(bob.is("autogroup:admin"));
    CHECK(alice.is("autogroup:member"));
    CHECK_FALSE(nas.is("autogroup:member"));
    CHECK(alice.is("alice@"));
    CHECK(alice.is("alice"));
    CHECK_FALSE(alice.is("bob@"));
    CHECK_FALSE(nas.is("alice@"));
    CHECK_FALSE(nas.is("group:ops"));
    // A word after the tags that is neither the groups nor "member", or "member" before the groups, is no line.
    CHECK_FALSE(net::parse_whois("socketley-mesh-whois 1\n100.64.0.1 a - - extra\n", back, why));
    CHECK_FALSE(net::parse_whois("socketley-mesh-whois 1\n100.64.0.1 a - - member groups=group:x\n", back, why));
    CHECK(net::parse_whois("socketley-mesh-whois 1\n100.64.0.1 a - - groups=group:x member\n", back, why));
}

TEST_CASE("a zstd frame of raw blocks is what a zstd decoder gives back as the bytes")
{
    // Sizes around nothing, one block's edge and several blocks.
    for (const size_t n : {size_t{0}, size_t{1}, size_t{300}, size_t{131072}, size_t{131073}, size_t{400000}})
    {
        std::string bytes(n, '\0');
        for (size_t i = 0; i < n; ++i)
            bytes[i] = static_cast<char>((i * 131 + (i >> 9)) & 0xff);
        std::string frame;
        zstd_raw_frame(frame, bytes);
        REQUIRE(frame.size() == 13 + n + 3 * (n == 0 ? 1 : (n + 131071) / 131072));
        CHECK(std::string_view(frame).substr(0, 5) == std::string_view("\x28\xb5\x2f\xfd\xe0", 5));
        // The last block alone says it is the last, and the blocks' sizes add up to the content's.
        size_t at = 13, total = 0;
        bool last = false;
        while (at + 3 <= frame.size() && !last)
        {
            const uint32_t head = static_cast<uint8_t>(frame[at]) | (static_cast<uint8_t>(frame[at + 1]) << 8) |
                                  (static_cast<uint32_t>(static_cast<uint8_t>(frame[at + 2])) << 16);
            last = head & 1;
            CHECK(((head >> 1) & 3) == 0);
            total += head >> 3;
            at += 3 + (head >> 3);
        }
        CHECK(last);
        CHECK(total == n);
        CHECK(at == frame.size());
        if (std::system("command -v zstd >/dev/null 2>&1") != 0)
            continue;
        char name[] = "/tmp/socketley-zstd-XXXXXX";
        const int fd = mkstemp(name);
        REQUIRE(fd >= 0);
        REQUIRE(write(fd, frame.data(), frame.size()) == static_cast<ssize_t>(frame.size()));
        close(fd);
        FILE* p = popen(("zstd -dc < " + std::string(name) + " 2>/dev/null").c_str(), "r");
        REQUIRE(p != nullptr);
        std::string back;
        char buf[65536];
        for (size_t got; (got = fread(buf, 1, sizeof buf, p)) > 0;)
            back.append(buf, got);
        CHECK(pclose(p) == 0);
        CHECK(back == bytes);
        unlink(name);
    }
}
