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
