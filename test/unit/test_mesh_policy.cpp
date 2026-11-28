#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/mesh/mesh_policy.h"

#include <algorithm>
#include <cstring>

using namespace socketley;
using namespace socketley::mesh;

namespace
{

ip_block ip(const char* t)
{
    ip_block b;
    ip_block::parse(t, b);
    return b;
}

device dev(uint32_t id, const char* name, const char* user, std::vector<std::string> tags, const char* v4)
{
    device d;
    d.id = id;
    d.name = name;
    d.user = user;
    d.tags = std::move(tags);
    d.v4 = ip(v4);
    return d;
}

// alice and bob are family in the file, carol is in the idp's group "family" too, and dave is an idp admin.
identities ids()
{
    identities i;
    i.in_group = [](std::string_view u, std::string_view g) { return (u == "carol" && g == "family") || (u == "erin" && g == "ops"); };
    i.admin = [](std::string_view u) { return u == "dave"; };
    return i;
}

const std::vector<device>& devices()
{
    static const std::vector<device> list = {
    dev(1, "nas", "alice", {"tag:nas"}, "100.71.0.1"),  dev(2, "laptop", "alice", {}, "100.71.0.2"),
    dev(3, "phone", "bob", {}, "100.71.0.3"),            dev(4, "tablet", "carol", {}, "100.71.0.4"),
    dev(5, "admin", "dave", {}, "100.71.0.5"),           dev(6, "alice2", "alice", {}, "100.71.0.6"),
    dev(7, "ops", "erin", {}, "100.71.0.7"),
    };
    return list;
}

bool lets(const std::vector<allowance>& in, const char* src, uint8_t proto, uint16_t port)
{
    const ip_block s = ip(src);
    return std::any_of(in.begin(), in.end(), [&](const allowance& a) {
        return a.src.family == s.family && std::memcmp(a.src.addr, s.addr, 4) == 0 && (a.ports.proto == proto || a.ports.proto == 0) &&
               port >= a.ports.lo && port <= a.ports.hi;
    });
}

}   // namespace

TEST_CASE("a policy with comments and trailing commas is read, and a typo or a broken file says where")
{
    policy p;
    std::string why;
    CHECK(p.parse("{\n // the family\n \"groups\": {\"group:family\": [\"alice@\", \"bob@\",],},\n}", why));
    CHECK(p.in_force());
    CHECK_FALSE(p.parse("{\"acl\": []}", why));
    CHECK(why == "\"acl\" is no section of a policy this coordination reads");
    CHECK_FALSE(p.parse("{\n  \"acls\": [\n    {\"action\": \"accept\" \"src\": [\"*\"]}\n  ]\n}", why));
    CHECK(why.starts_with("line 3, column 25: "));
    CHECK_FALSE(p.parse("{\"acls\": [{\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"tag:nas\"]}]}", why));
    CHECK(why == "acls[0].dst: \"tag:nas\" is not <selector>:<ports>");
    CHECK_FALSE(p.parse("{\"acls\": [{\"action\": \"deny\", \"src\": [\"*\"], \"dst\": [\"*:*\"]}]}", why));
    CHECK_FALSE(p.parse("{\"grants\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"ip\": [\"tcp:99999\"]}]}", why));
    CHECK_FALSE(p.parse("{\"hosts\": {\"nas\": \"not an address\"}}", why));
}

TEST_CASE("without a policy every device reaches every other")
{
    const std::vector<device>& all = devices();
    policy p;
    CHECK_FALSE(p.in_force());
    CHECK(p.reaches(all[2], all[0], all, ids()));
    CHECK(p.may_join("anyone", ids()));
    CHECK(p.may_own("tag:anything", "anyone", ids()));
}

TEST_CASE("a node lets in exactly what the rules give its selectors: groups of the file, of the idp, tags and ports")
{
    const std::vector<device>& all = devices();
    policy p;
    std::string why;
    REQUIRE_MESSAGE(p.parse(R"({
        "groups": {"group:family": ["alice@", "bob@"]},
        "acls": [
            {"action": "accept", "src": ["group:family"], "dst": ["tag:nas:443"]},
            {"action": "accept", "src": ["group:ops"], "dst": ["tag:nas:22"], "proto": "tcp"},
            {"action": "accept", "src": ["autogroup:admin"], "dst": ["*:*"]},
        ],
    })", why), why);
    const auto in = p.inbound(all[0], all, ids());
    CHECK(lets(in, "100.71.0.2", 6, 443));      // alice's laptop, family in the file
    CHECK(lets(in, "100.71.0.3", 17, 443));     // bob's phone, any protocol on 443
    CHECK_FALSE(lets(in, "100.71.0.3", 6, 22));
    // The file's group:family wins over the idp's of that name: carol is family only at the idp.
    CHECK_FALSE(lets(in, "100.71.0.4", 6, 443));
    // A group the file does not name is the idp's: erin is in ops there.
    CHECK(lets(in, "100.71.0.7", 6, 22));
    CHECK_FALSE(lets(in, "100.71.0.7", 17, 22));
    CHECK(lets(in, "100.71.0.5", 6, 9999));     // dave is an admin
    CHECK(p.reaches(all[2], all[0], all, ids()));
    CHECK_FALSE(p.reaches(all[3], all[0], all, ids()));
    // The nas is tagged: no user rule names it as a member, so the laptop lets nothing in from bob.
    CHECK_FALSE(p.reaches(all[2], all[1], all, ids()));
}

TEST_CASE("autogroup:self lets a user's own devices reach one another, and grants name protocols and ports")
{
    const std::vector<device>& all = devices();
    policy p;
    std::string why;
    REQUIRE_MESSAGE(p.parse(R"({
        "grants": [
            {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
            {"src": ["bob@"], "dst": ["100.71.0.0/24"], "ip": ["udp:3478", "tcp:8000-8100"]},
        ],
    })", why), why);
    const auto lap = p.inbound(all[1], all, ids());
    CHECK(lets(lap, "100.71.0.6", 6, 1));       // alice's other device
    CHECK_FALSE(lets(lap, "100.71.0.0", 6, 1));
    CHECK(lets(lap, "100.71.0.3", 17, 3478));   // bob by the prefix grant
    CHECK(lets(lap, "100.71.0.3", 6, 8050));
    CHECK_FALSE(lets(lap, "100.71.0.3", 6, 8200));
    CHECK_FALSE(lets(p.inbound(all[0], all, ids()), "100.71.0.2", 6, 1));   // the tagged nas is nobody's self
}

TEST_CASE("whether one device reaches another is what the other's inbound lets in from it, asked of the rules alone")
{
    const std::vector<device>& all = devices();
    for (const char* text : {R"({
        "groups": {"group:family": ["alice@", "bob@"]},
        "acls": [
            {"action": "accept", "src": ["group:family"], "dst": ["tag:nas:443"]},
            {"action": "accept", "src": ["group:ops"], "dst": ["tag:nas:22"], "proto": "tcp"},
            {"action": "accept", "src": ["autogroup:admin"], "dst": ["*:*"]},
            {"action": "accept", "src": ["100.71.0.3/32"], "dst": ["alice@:80"]},
        ],
    })", R"({
        "grants": [
            {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
            {"src": ["bob@"], "dst": ["100.71.0.0/24"], "ip": ["udp:3478", "tcp:8000-8100"]},
            {"src": ["*"], "dst": ["tag:nas"], "ip": ["tcp:443"]},
        ],
    })"})
    {
        policy p;
        std::string why;
        REQUIRE_MESSAGE(p.parse(text, why), why);
        device none;
        std::vector<device> with = all;
        with.push_back(none);
        for (const device& to : with)
            for (const device& from : with)
            {
                // The answer the long way: every allowance of `to`, one of them covering `from`'s address.
                bool expected = false;
                for (const allowance& a : p.inbound(to, all, ids()))
                    for (const ip_block* x : {&from.v4, &from.v6})
                        if (x->family && x->family == a.src.family)
                        {
                            sockaddr_storage ss{};
                            ss.ss_family = static_cast<sa_family_t>(x->family);
                            if (x->family == AF_INET)
                                std::memcpy(&reinterpret_cast<sockaddr_in&>(ss).sin_addr, x->addr, 4);
                            else
                                std::memcpy(&reinterpret_cast<sockaddr_in6&>(ss).sin6_addr, x->addr, 16);
                            expected = expected || a.src.contains(reinterpret_cast<const sockaddr*>(&ss));
                        }
                CHECK_MESSAGE(p.reaches(from, to, all, ids()) == expected, from.name << " -> " << to.name);
            }
    }
}

TEST_CASE("with the network's ranges set, a source of * is those ranges, so a device joining changes no filter")
{
    std::vector<device> all = devices();
    policy p;
    std::string why;
    REQUIRE_MESSAGE(p.parse(R"({"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:nas:443"]}]})", why), why);
    p.set_network(ip("100.71.0.0/16"), ip("fd7a:115c:a1e0:1::/64"));
    const auto in = p.inbound(all[0], all, ids());
    REQUIRE(in.size() == 2);
    CHECK(in[0].src.bits == 16);
    CHECK(in[1].src.family == AF_INET6);
    CHECK(in[0].ports.lo == 443);
    all.push_back(dev(8, "new", "frank", {}, "100.71.0.8"));
    CHECK(p.inbound(all[0], all, ids()).size() == 2);
    CHECK(p.reaches(all.back(), all[0], all, ids()));
    CHECK_FALSE(p.reaches(all[0], all.back(), all, ids()));
}

TEST_CASE("tests run before a policy is taken, and an explanation names the rule")
{
    const std::vector<device>& all = devices();
    policy p;
    std::string why;
    REQUIRE(p.parse(R"({
        "groups": {"group:family": ["alice@", "bob@"]},
        "hosts": {"nas-host": "100.71.0.1"},
        "acls": [{"action": "accept", "src": ["group:family"], "dst": ["tag:nas:443", "nas-host:80"]}],
        "tests": [
            {"src": "bob@", "accept": ["tag:nas:443", "nas-host:80"], "deny": ["tag:nas:22"]},
            {"src": "carol@", "deny": ["tag:nas:443"]},
        ],
    })", why));
    CHECK_MESSAGE(p.run_tests(all, ids(), why), why);
    CHECK(p.explain("bob@", "tag:nas:443", 6, all, ids()) == "allowed by acls[0]");
    CHECK(p.explain("100.71.0.3", "100.71.0.1:443", 6, all, ids()) == "allowed by acls[0]");
    CHECK(p.explain("bob@", "tag:nas:22", 6, all, ids()) == "denied: no rule lets it");
    REQUIRE(p.parse(R"({
        "acls": [{"action": "accept", "src": ["*"], "dst": ["tag:nas:*"]}],
        "tests": [{"src": "bob@", "deny": ["tag:nas:22"]}],
    })", why));
    CHECK_FALSE(p.run_tests(all, ids(), why));
    CHECK(why == "tests[0]: bob@ should not reach tag:nas:22, and acls[0] lets it");
}

TEST_CASE("who may join and who may give a node a tag")
{
    policy p;
    std::string why;
    REQUIRE(p.parse(R"({
        "groups": {"group:family": ["alice@"]},
        "tagOwners": {"tag:nas": ["group:family", "autogroup:admin"]},
        "socketley:join": ["group:family", "dave@"],
    })", why));
    CHECK(p.may_join("alice", ids()));
    CHECK(p.may_join("dave", ids()));
    CHECK_FALSE(p.may_join("bob", ids()));
    CHECK(p.may_own("tag:nas", "alice", ids()));
    CHECK(p.may_own("tag:nas", "dave", ids()));
    CHECK_FALSE(p.may_own("tag:nas", "bob", ids()));
    CHECK_FALSE(p.may_own("tag:other", "alice", ids()));
    REQUIRE(p.parse("{}", why));
    CHECK(p.may_join("bob", ids()));
}

TEST_CASE("autoApprovers.routes: a route inside a named prefix is in use at once for a node that is one of its approvers")
{
    const auto route = [](const char* t) {
        ip_block b;
        REQUIRE(ip_block::parse(t, b));
        return b;
    };
    policy p;
    std::string why;
    // No policy approves nothing by itself: an admin does.
    CHECK_FALSE(p.auto_approves(route("192.168.10.0/24"), "alice", "", ids()));
    REQUIRE(p.parse(R"({
        "groups": {"group:family": ["alice@"]},
        "autoApprovers": {"routes": {"192.168.0.0/16": ["tag:router", "group:family"], "10.0.0.0/8": ["tag:dc"]}},
    })", why));
    CHECK(p.auto_approves(route("192.168.10.0/24"), "", "tag:router", ids()));
    CHECK(p.auto_approves(route("192.168.10.0/24"), "", "tag:other,tag:router", ids()));
    CHECK(p.auto_approves(route("192.168.10.0/24"), "alice", "", ids()));
    // A person named is not her tagged servers, and another person is nobody here.
    CHECK_FALSE(p.auto_approves(route("192.168.10.0/24"), "alice", "tag:other", ids()));
    CHECK_FALSE(p.auto_approves(route("192.168.10.0/24"), "bob", "", ids()));
    // A wider prefix than the one named, another range, another family.
    CHECK_FALSE(p.auto_approves(route("192.0.0.0/8"), "", "tag:router", ids()));
    CHECK_FALSE(p.auto_approves(route("10.1.0.0/16"), "", "tag:router", ids()));
    CHECK(p.auto_approves(route("10.1.0.0/16"), "", "tag:dc", ids()));
    CHECK_FALSE(p.auto_approves(route("fd00::/64"), "", "tag:router", ids()));
}

TEST_CASE("what a router lets through to a range behind it: the rules that name its addresses, by source and port")
{
    const auto route = [](const char* t) {
        ip_block b;
        REQUIRE(ip_block::parse(t, b));
        return b;
    };
    // Whether `src` may reach `dst`:`port` over TCP through a router of `prefix`.
    const auto through = [&](const policy& p, const char* prefix, const char* src, const char* dst, uint16_t port) {
        const ip_block s = ip(src), d = route(dst);
        for (const allowance& a : p.routed(route(prefix), devices(), ids()))
        {
            if (a.src.family != s.family || std::memcmp(a.src.addr, s.addr, 4) != 0 || !a.dst.family || a.dst.bits > d.bits)
                continue;
            bool within = true;
            for (int i = 0; i < a.dst.bits && within; ++i)
                within = !((a.dst.addr[i / 8] ^ d.addr[i / 8]) & (0x80 >> (i % 8)));
            if (within && (a.ports.proto == 6 || a.ports.proto == 0) && port >= a.ports.lo && port <= a.ports.hi)
                return true;
        }
        return false;
    };
    policy p;
    std::string why;
    REQUIRE_MESSAGE(p.parse(R"({
        "groups": {"group:family": ["alice@", "bob@"]},
        "hosts": {"printer": "192.168.10.9", "office": "192.168.10.0/24"},
        "acls": [
            {"action": "accept", "src": ["group:family"], "dst": ["office:22"]},
            {"action": "accept", "src": ["bob@"], "dst": ["printer:631"]},
            {"action": "accept", "src": ["tag:nas"], "dst": ["192.168.0.0/16:443"]},
            {"action": "accept", "src": ["carol@"], "dst": ["autogroup:internet:80,443"]},
            {"action": "accept", "src": ["dave@"], "dst": ["tag:nas:22"]},
        ],
    })", why), why);
    // A rule for the whole range, for one host of it, and for a range that holds it.
    CHECK(through(p, "192.168.10.0/24", "100.71.0.2", "192.168.10.50/32", 22));
    CHECK(through(p, "192.168.10.0/24", "100.71.0.3", "192.168.10.50/32", 22));
    CHECK_FALSE(through(p, "192.168.10.0/24", "100.71.0.2", "192.168.10.50/32", 80));
    CHECK(through(p, "192.168.10.0/24", "100.71.0.3", "192.168.10.9/32", 631));
    CHECK_FALSE(through(p, "192.168.10.0/24", "100.71.0.3", "192.168.10.8/32", 631));
    CHECK_FALSE(through(p, "192.168.10.0/24", "100.71.0.2", "192.168.10.9/32", 631));
    CHECK(through(p, "192.168.10.0/24", "100.71.0.1", "192.168.10.50/32", 443));
    // Nobody else, and a rule about a device is no rule about a range behind it.
    CHECK_FALSE(through(p, "192.168.10.0/24", "100.71.0.4", "192.168.10.50/32", 22));
    CHECK_FALSE(through(p, "192.168.10.0/24", "100.71.0.5", "192.168.10.50/32", 22));
    // A range the rules name nothing of.
    CHECK(p.routed(route("10.20.0.0/16"), devices(), ids()).empty());
    // The internet is an exit node's range alone, and a range's rules hold through it too.
    CHECK(through(p, "0.0.0.0/0", "100.71.0.4", "93.184.216.34/32", 443));
    CHECK_FALSE(through(p, "0.0.0.0/0", "100.71.0.4", "93.184.216.34/32", 22));
    CHECK_FALSE(through(p, "0.0.0.0/0", "100.71.0.2", "93.184.216.34/32", 443));
    CHECK_FALSE(through(p, "192.168.10.0/24", "100.71.0.4", "192.168.10.50/32", 443));
    CHECK(through(p, "0.0.0.0/0", "100.71.0.2", "192.168.10.50/32", 22));
    // `*` as a destination is every range a router carries.
    policy all;
    REQUIRE(all.parse(R"({"acls": [{"action": "accept", "src": ["alice@"], "dst": ["*:*"]}]})", why));
    CHECK(through(all, "192.168.10.0/24", "100.71.0.2", "192.168.10.50/32", 9000));
    CHECK(through(all, "0.0.0.0/0", "100.71.0.2", "93.184.216.34/32", 9000));
    CHECK_FALSE(through(all, "192.168.10.0/24", "100.71.0.3", "192.168.10.50/32", 9000));
}

TEST_CASE("app connectors are read from nodeAttrs in Tailscale's shape, and a rule for the internet holds for an app's address")
{
    policy p;
    std::string why;
    CHECK(p.apps().empty());
    REQUIRE_MESSAGE(p.parse(R"({
        "tagOwners": {"tag:connector": []},
        "acls": [{"action": "accept", "src": ["alice@"], "dst": ["autogroup:internet:443"]}],
        "nodeAttrs": [
            {"target": ["*"], "app": {"tailscale.com/app-connectors": [
                {"name": "crm", "connectors": ["tag:connector"], "domains": ["crm.example.com", "*.crm.example.com"]},
                {"name": "empty", "connectors": [], "domains": ["x.example"]},
            ]}},
            {"target": ["tag:other"], "attr": ["funnel"]},
        ],
    })", why), why);
    const std::vector<policy::app> apps = p.apps();
    REQUIRE(apps.size() == 1);
    CHECK(apps[0].name == "crm");
    CHECK(apps[0].connectors == std::vector<std::string>{"tag:connector"});
    CHECK(apps[0].domains == std::vector<std::string>{"crm.example.com", "*.crm.example.com"});
    // An address a connector found is the internet's: alice's rule for the internet lets her through to it, and not
    // through to a range that is a router's own.
    ip_block app_addr = ip("93.184.216.34"), lan;
    REQUIRE(ip_block::parse("192.168.10.0/24", lan));
    CHECK_FALSE(p.routed(app_addr, devices(), ids(), true).empty());
    CHECK(p.routed(app_addr, devices(), ids(), false).empty());
    CHECK(p.routed(lan, devices(), ids(), false).empty());
}

// Decisions of Headscale's own tests (hscontrol/policy/policy_test.go, TestReduceNodes, v0.26.1): which peers a node
// is given. A node sees a peer that may reach it or that it may reach; the rules are written as Headscale's filter
// rules were, by address, and the answer has to be the same.
TEST_CASE("which peers a node sees is what Headscale's tests say it is")
{
    const std::vector<device> three = {dev(1, "joe", "joe", {}, "100.64.0.1"), dev(2, "marc", "marc", {}, "100.64.0.2"),
                                       dev(3, "mickael", "mickael", {}, "100.64.0.3")};
    // The peers `self` sees under `rules`, by id.
    const auto peers = [&](const char* rules, uint32_t self) {
        policy p;
        std::string why;
        REQUIRE_MESSAGE(p.parse(rules, why), why);
        const device& me = three[self - 1];
        std::vector<uint32_t> out;
        for (const device& d : three)
            if (d.id != self && (p.reaches(me, d, three, ids()) || p.reaches(d, me, three, ids())))
                out.push_back(d.id);
        return out;
    };
    using v = std::vector<uint32_t>;
    // "all hosts can talk to each other"
    CHECK(peers(R"({"acls":[{"action":"accept","src":["100.64.0.1","100.64.0.2","100.64.0.3"],"dst":["*:*"]}]})", 1) == v{2, 3});
    // "One host can talk to another, but not all hosts"
    CHECK(peers(R"({"acls":[{"action":"accept","src":["100.64.0.1","100.64.0.2","100.64.0.3"],"dst":["100.64.0.2:*"]}]})", 1) == v{2});
    // "host cannot directly talk to destination, but return path is authorized"
    CHECK(peers(R"({"acls":[{"action":"accept","src":["100.64.0.3"],"dst":["100.64.0.2:*"]}]})", 2) == v{3});
    // "rules allows all hosts to reach one destination"
    CHECK(peers(R"({"acls":[{"action":"accept","src":["*"],"dst":["100.64.0.2:*"]}]})", 1) == v{2});
    // "rules allows all hosts to reach one destination, destination can reach all hosts"
    CHECK(peers(R"({"acls":[{"action":"accept","src":["*"],"dst":["100.64.0.2:*"]}]})", 2) == v{1, 3});
    // "rule allows all hosts to reach all destinations"
    CHECK(peers(R"({"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]})", 2) == v{1, 3});
    // "without rule all communications are forbidden"
    CHECK(peers(R"({"acls":[]})", 2).empty());
}

TEST_CASE("a subnet router is seen by a node the rules let reach its range, as in Headscale's tests")
{
    const auto block = [](const char* t) {
        ip_block b;
        REQUIRE(ip_block::parse(t, b));
        return b;
    };
    const std::vector<device> two = {dev(1, "user1", "user1", {}, "100.64.0.1"), dev(2, "router", "router", {}, "100.64.0.2")};
    // Whether `src` may reach something of `prefix`, the range the router carries.
    const auto through = [&](const char* rules, const char* prefix, const char* src) {
        policy p;
        std::string why;
        REQUIRE_MESSAGE(p.parse(rules, why), why);
        const ip_block s = ip(src);
        for (const allowance& a : p.routed(block(prefix), two, ids()))
            if (a.src.family == s.family && std::memcmp(a.src.addr, s.addr, 4) == 0)
                return true;
        return false;
    };
    // "subnet-router-with-only-route": a rule for the range alone makes the router a peer of its source.
    CHECK(through(R"({"acls":[{"action":"accept","src":["100.64.0.1/32"],"dst":["10.33.0.0/16:*"]}]})", "10.33.0.0/16",
                  "100.64.0.1"));
    // "subnet-router-with-only-route-smaller-mask-2181": a rule for one address inside the range counts as well.
    CHECK(through(R"({"acls":[{"action":"accept","src":["100.64.0.2/32"],"dst":["10.99.0.2/32:*"]}]})", "10.99.0.0/16",
                  "100.64.0.2"));
    // And a rule for another range is none of this router's.
    CHECK_FALSE(through(R"({"acls":[{"action":"accept","src":["100.64.0.1/32"],"dst":["10.34.0.0/16:*"]}]})", "10.33.0.0/16",
                        "100.64.0.1"));
}

// Decisions of Headscale's own tests (hscontrol/policy/route_approval_test.go, v0.26.1): whether autoApprovers let a
// node's route in without an admin. user1 is in group:admin, user2 in group:netadmin and group:restricted; user3's
// node is tagged tag:router, and one of user2's tag:router and tag:server.
TEST_CASE("autoApprovers approve what Headscale's tests say they approve")
{
    struct row
    {
        const char* name;
        const char* user;
        const char* tags;
        const char* route;
        const char* approvers;
        bool approved;
    };
    const row rows[] = {
        {"allow-all-routes-for-admin-user", "user1", "", "192.168.1.0/24", R"({ "routes": { "192.168.0.0/16": ["group:admin"] } })", true},
        {"deny-route-that-doesnt-match-autoApprovers", "user1", "", "10.0.0.0/24", R"({ "routes": { "192.168.0.0/16": ["group:admin"] } })", false},
        {"user-not-in-group", "user2", "", "192.168.1.0/24", R"({ "routes": { "192.168.0.0/16": ["group:admin"] } })", false},
        {"tagged-node-can-approve", "user3", "tag:router", "10.0.0.0/8", R"({ "routes": { "10.0.0.0/8": ["tag:router"] } })", true},
        {"multiple-routes-in-policy", "user1", "", "172.16.10.0/24", R"({ "routes": { "192.168.0.0/16": ["group:admin"], "172.16.0.0/12": ["group:admin"], "10.0.0.0/8": ["tag:router"] } })", true},
        {"match-specific-route-within-range", "user1", "", "192.168.5.0/24", R"({ "routes": { "192.168.0.0/16": ["group:admin"] } })", true},
        {"ip-address-within-range", "user1", "", "192.168.1.5/32", R"({ "routes": { "192.168.1.0/24": ["group:admin"], "192.168.1.128/25": ["group:admin"] } })", true},
        {"all-IPv4-routes-(0.0.0.0/0)-approval", "user1", "", "0.0.0.0/0", R"({ "routes": { "0.0.0.0/0": ["group:admin"] } })", false},
        {"all-IPv4-routes-exitnode-approval", "user1", "", "0.0.0.0/0", R"({ "exitNode": ["group:admin"] })", true},
        {"all-IPv6-routes-exitnode-approval", "user1", "", "::/0", R"({ "exitNode": ["group:admin"] })", true},
        {"specific-IPv4-route-with-exitnode-only-approval", "user1", "", "192.168.1.0/24", R"({ "exitNode": ["group:admin"] })", false},
        {"specific-IPv6-route-with-exitnode-only-approval", "user1", "", "fd00::/8", R"({ "exitNode": ["group:admin"] })", false},
        {"specific-IPv4-route-with-all-routes-policy", "user1", "", "10.0.0.0/8", R"({ "routes": { "0.0.0.0/0": ["group:admin"] } })", true},
        {"all-IPv6-routes-(::0/0)-approval", "user1", "", "::/0", R"({ "routes": { "::/0": ["group:admin"] } })", false},
        {"specific-IPv6-route-with-all-routes-policy", "user1", "", "fd00::/8", R"({ "routes": { "::/0": ["group:admin"] } })", true},
        {"IPv6-route-with-IPv4-all-routes-policy", "user1", "", "fd00::/8", R"({ "routes": { "0.0.0.0/0": ["group:admin"] } })", false},
        {"IPv4-route-with-IPv6-all-routes-policy", "user1", "", "10.0.0.0/8", R"({ "routes": { "::/0": ["group:admin"] } })", false},
        {"both-IPv4-and-IPv6-all-routes-policy", "user1", "", "192.168.1.0/24", R"({ "routes": { "0.0.0.0/0": ["group:admin"], "::/0": ["group:admin"] } })", true},
        {"ip-address-with-all-routes-policy", "user1", "", "192.168.101.5/32", R"({ "routes": { "0.0.0.0/0": ["group:admin"] } })", true},
        {"specific-IPv6-host-route-with-all-routes-policy", "user1", "", "2001:db8::1/128", R"({ "routes": { "::/0": ["group:admin"] } })", true},
        {"multiple-groups-allowed-to-approve-same-route", "user1", "", "192.168.1.0/24", R"({ "routes": { "192.168.1.0/24": ["group:admin", "group:netadmin"] } })", true},
        {"overlapping-routes-with-different-groups", "user1", "", "192.168.1.0/24", R"({ "routes": { "192.168.0.0/16": ["group:restricted"], "192.168.1.0/24": ["group:admin"] } })", true},
        {"unique-local-IPv6-address-with-all-routes-policy", "user1", "", "fc00::/7", R"({ "routes": { "::/0": ["group:admin"] } })", true},
        {"exact-prefix-match-in-policy", "user1", "", "203.0.113.0/24", R"({ "routes": { "203.0.113.0/24": ["group:admin"] } })", true},
        {"narrower-range-than-policy", "user1", "", "203.0.113.0/26", R"({ "routes": { "203.0.113.0/24": ["group:admin"] } })", true},
        {"wider-range-than-policy-should-fail", "user1", "", "203.0.113.0/23", R"({ "routes": { "203.0.113.0/24": ["group:admin"] } })", false},
        {"adjacent-route-to-policy-route-should-fail", "user1", "", "203.0.114.0/24", R"({ "routes": { "203.0.113.0/24": ["group:admin"] } })", false},
        {"combined-routes-and-exitnode-approvers-specific-route", "user1", "", "192.168.1.0/24", R"({ "exitNode": ["group:admin"], "routes": { "192.168.1.0/24": ["group:admin"] } })", true},
        {"partly-overlapping-route-with-policy-should-fail", "user1", "", "203.0.113.128/23", R"({ "routes": { "203.0.113.0/24": ["group:admin"] } })", false},
        {"multiple-routes-with-aggregatable-ranges", "user1", "", "10.0.0.0/8", R"({ "routes": { "10.0.0.0/9": ["group:admin"], "10.128.0.0/9": ["group:admin"] } })", false},
        {"non-standard-IPv6-notation", "user1", "", "2001:db8::1/128", R"({ "routes": { "2001:db8::/32": ["group:admin"] } })", true},
        {"node-with-multiple-tags-all-required", "user2", "tag:router,tag:server", "10.10.0.0/16", R"({ "routes": { "10.10.0.0/16": ["tag:router", "tag:server"] } })", true},
        {"node-with-multiple-tags-one-matching-is-sufficient", "user2", "tag:router,tag:server", "10.10.0.0/16", R"({ "routes": { "10.10.0.0/16": ["tag:router", "group:admin"] } })", true},
        {"node-with-multiple-tags-missing-required-tag", "user2", "tag:router,tag:server", "10.10.0.0/16", R"({ "routes": { "10.10.0.0/16": ["tag:othertag"] } })", false},
        {"node-with-tag-and-group-membership", "user1", "", "10.20.0.0/16", R"({ "routes": { "10.20.0.0/16": ["group:admin", "tag:router"] } })", true},
        {"small-subnet-with-exitnode-only-approval", "user1", "", "192.168.1.1/32", R"({ "exitNode": ["group:admin"] })", false},
    };
    for (const row& r : rows)
    {
        CAPTURE(r.name);
        policy p;
        std::string why;
        const std::string text = std::string(R"({"groups": {"group:admin": ["user1@"], "group:netadmin": ["user2@"],
            "group:restricted": ["user2@"]}, "tagOwners": {"tag:router": ["user3@"], "tag:server": ["user2@"]},
            "acls": [{"action": "accept", "src": ["group:admin"], "dst": ["*:*"]}], "autoApprovers": )") +
                                 r.approvers + "}";
        REQUIRE_MESSAGE(p.parse(text, why), why);
        ip_block route;
        REQUIRE(ip_block::parse(r.route, route));
        CHECK(p.auto_approves(route, r.user, r.tags, ids()) == r.approved);
    }
}
