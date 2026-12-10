#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "../../socketley/shared/util/byte_codec.h"
#include "../../socketley/shared/cluster/cluster_state.h"
#include "../../socketley/shared/cluster/placement.h"
#include "../../socketley/shared/cluster/replica_role.h"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

// The replicated desired state and the placement that writes it: what a command may say, what applying it does, what
// a snapshot keeps, and where the planner puts replicas.

namespace cl = socketley::cluster;

namespace {

struct prng
{
    uint64_t s;

    uint64_t next()
    {
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    uint64_t below(uint64_t n) { return n ? next() % n : 0; }
};

cl::command declare(const std::string& name, uint32_t replicas, const std::string& type = "server",
                   const std::vector<std::string>& args = {"-p", "8080"})
{
    cl::command c;
    c.op   = cl::op::create;
    c.name = name;
    c.sp   = cl::spec{type, args, replicas};
    return c;
}

cl::command drop(const std::string& name)
{
    cl::command c;
    c.op   = cl::op::remove;
    c.name = name;
    return c;
}

cl::command resize(const std::string& name, uint32_t replicas)
{
    cl::command c;
    c.op          = cl::op::scale;
    c.name        = name;
    c.sp.replicas = replicas;
    return c;
}

cl::command place(const std::string& name, cl::node_id n, bool on = true)
{
    cl::command c;
    c.op   = on ? cl::op::assign : cl::op::unassign;
    c.name = name;
    c.node = n;
    return c;
}

cl::command promote(const std::string& name, cl::node_id n, uint64_t incarnation, uint64_t epoch)
{
    cl::command c;
    c.op          = cl::op::promote;
    c.name        = name;
    c.node        = n;
    c.incarnation = incarnation;
    c.epoch       = epoch;
    return c;
}

// A cache as an operator declares it.
cl::command cache(const std::string& name, uint32_t replicas)
{
    return declare(name, replicas, "cache", {"-p", "6300"});
}

void apply_all(cl::state& s, const std::vector<cl::command>& v)
{
    for (const cl::command& c : v)
        s.apply(c);
}

// The invariants the state machine keeps whatever it is fed.
void check_invariants(const cl::state& s)
{
    for (const auto& [name, sp] : s.specs)
    {
        CHECK(s.owners.count(name) == 1);
        CHECK(cl::refusal(cl::command{cl::op::create, name, sp, 0}).empty());
    }
    for (const auto& [name, held] : s.owners)
    {
        CHECK(s.specs.count(name) == 1);
        CHECK(held.count(0) == 0);
    }
    // Only a cache has a primary, it is one of the owners, and a runtime nobody leads has no incarnation either.
    for (const auto& [name, lead] : s.primaries)
    {
        REQUIRE(s.specs.count(name) == 1);
        CHECK(s.specs.at(name).type == "cache");
        if (lead.node != 0)
        {
            CHECK(s.owners.at(name).count(lead.node) == 1);
            CHECK(lead.incarnation != 0);
            CHECK(lead.epoch != 0);
        }
        else
        {
            CHECK(lead.incarnation == 0);
        }
    }
    for (const auto& [name, sp] : s.specs)
        CHECK((s.primaries.count(name) == 1) == (sp.type == "cache"));
}

// A random walk over every operator command and the assignments a planner would make, from one seed.
std::vector<cl::command> random_history(uint64_t seed, size_t steps)
{
    prng r{seed};
    std::vector<cl::command> out;
    cl::state shadow;
    const std::vector<std::string> names = {"api", "web", "edge", "job", "a.b-c_d"};
    std::vector<cl::node_id> live = {11, 22, 33};
    for (size_t i = 0; i < steps; ++i)
    {
        const std::string& n = names[r.below(names.size())];
        cl::command c;
        switch (r.below(6))
        {
        case 0: c = declare(n, 1 + static_cast<uint32_t>(r.below(4)), r.below(2) ? "server" : "proxy"); break;
        case 1: c = drop(n); break;
        case 2: c = resize(n, 1 + static_cast<uint32_t>(r.below(5))); break;
        case 3:
            if (r.below(2) && live.size() > 1)
                live.erase(live.begin() + static_cast<long>(r.below(live.size())));
            else
                live.push_back(11 * (1 + r.below(6)));
            std::sort(live.begin(), live.end());
            live.erase(std::unique(live.begin(), live.end()), live.end());
            for (const cl::command& p : cl::plan(shadow, live))
            {
                shadow.apply(p);
                out.push_back(p);
            }
            continue;
        default: c = place(n, 11 * (1 + r.below(6)), r.below(3) != 0); break;
        }
        shadow.apply(c);
        out.push_back(c);
    }
    return out;
}

}   // namespace

// ─── commands ───

TEST_CASE("every command survives a round trip and nothing else decodes")
{
    const std::vector<cl::command> all = {declare("api", 2), drop("api"), resize("api", 3), place("api", 77),
                                          place("api", 77, false), cache("db", 3), promote("db", 77, 0x1234567890ull, 4)};
    for (const cl::command& c : all)
    {
        const std::string bytes = cl::encode(c);
        CHECK(cl::is_command(bytes));
        cl::command back;
        REQUIRE(cl::decode(bytes, back));
        CHECK(back == c);
        // A torn frame is never taken for a shorter command.
        for (size_t cut = 0; cut < bytes.size(); ++cut)
        {
            cl::command t;
            CHECK_FALSE(cl::decode(std::string_view(bytes).substr(0, cut), t));
        }
        cl::command t;
        CHECK_FALSE(cl::decode(bytes + std::string(1, '\0'), t));
    }
}

TEST_CASE("a command the operator may not give is refused, and decode refuses it too")
{
    struct row { cl::command c; const char* needle; };
    const std::vector<row> rows = {
        {declare("", 1), "invalid runtime name"},
        {declare(".hidden", 1), "invalid runtime name"},
        {declare("a..b", 1), "invalid runtime name"},
        {declare("-flag", 1), "invalid runtime name"},
        {declare("sp ace", 1), "invalid runtime name"},
        {declare(std::string(129, 'x'), 1), "invalid runtime name"},
        {declare("db", 1, "cache", {"--maxmemory", "1M"}), "needs -p"},
        {declare("db", 1, "cache", {"-p"}), "needs -p"},
        {declare("db", 1, "cache", {"-p", "80", "--replicate", "1.2.3.4:5"}), "the cluster's to set"},
        {declare("db", 1, "cache", {"-p", "80", "--cluster-replica", "7"}), "the cluster's to set"},
        {declare("db", 1, "cache", {"-p", "80", "--listen", "unix:/x"}), "unix socket"},
        {declare("db", 1, "cache", {"-p", "80", "--shards", "2"}), "sharded"},
        {declare("db", 1, "cache", {"-p", "80", "--tls"}), "not encrypted"},
        {declare("db", 1, "Not A Type"), "not a runtime type"},
        {declare("ns", 1, "dns", {"-p", "53", "--recursion", "lan"}), "--replicas all or --on"},
        {declare("box", 1, "storage", {"-p", "9000", "--dir", "/srv/box"}), "tied to the machine"},
        {declare("post", 1, "mail", {"-p", "25"}), "never moved"},
        {promote("db", 0, 7, 1), "node 0"},
        {promote("db", 3, 0, 1), "incarnation 0"},
        {promote("db", 3, 7, 0), "epoch 0"},
        {declare("api", 0), "replicas must be"},
        {declare("api", cl::max_replicas + 1), "replicas must be"},
        {resize("api", 0), "replicas must be"},
        {declare("api", 1, "server", {"-p", "80", "--test"}), "--test"},
        {declare("api", 1, "server", {"-p", "80\n81"}), "control character"},
        {declare("api", 1, "server", {std::string(cl::max_args + 1, 'x')}), "longer than"},
        {declare("api", 1, "server", std::vector<std::string>(cl::max_arg_count + 1, "-x")), "more than"},
        {declare("api", 1, "server", {"-p", ""}), "empty"},
        {place("api", 0), "node 0"},
    };
    for (const row& r : rows)
    {
        const std::string why = cl::refusal(r.c);
        INFO(r.needle);
        CHECK(why.find(r.needle) != std::string::npos);
        // A node never applies what another would have refused, so the bytes are refused on receipt as well.
        cl::command back;
        CHECK_FALSE(cl::decode(cl::encode(r.c), back));
    }
}

TEST_CASE("a flag with a space in it is one argument through the command codec, the snapshot, and the command line")
{
    const std::vector<std::string> args = {"--http", "/srv/my www", "--listen", "unix:/run/a b.sock", "50%", "ünï"};
    cl::command c = declare("api", 2, "server", args);
    cl::command back;
    REQUIRE(cl::decode(cl::encode(c), back));
    CHECK(back.sp.args == args);

    cl::state s;
    s.apply(c);
    cl::state t;
    REQUIRE(cl::decode(cl::encode(s), t));
    CHECK(t.specs.at("api").args == args);

    // On the command line each word is quoted, so a space never splits it and no word is empty.
    for (const std::string& a : args)
    {
        const std::string word = cl::quote_arg(a);
        CHECK(word.find_first_of(" \t\n") == std::string::npos);
        std::string round;
        REQUIRE(cl::unquote_arg(word, round));
        CHECK(round == a);
    }
    std::string sink;
    CHECK(cl::quote_arg("a\tb\nc") == "a%09b%0Ac");
    CHECK_FALSE(cl::unquote_arg("100%", sink));
    CHECK_FALSE(cl::unquote_arg("a%2", sink));
    CHECK_FALSE(cl::unquote_arg("a%zz", sink));
    CHECK(cl::unquote_arg("a%20b", sink));
    CHECK(sink == "a b");
}

TEST_CASE("{node} becomes the executing node's name, made safe for a command line")
{
    CHECK(cl::expand_args("--listen unix:/run/{node}.sock", "n1") == "--listen unix:/run/n1.sock");
    CHECK(cl::expand_args("{node} {node}", "a b") == "a_b a_b");
    CHECK(cl::expand_args("-p", "n1") == "-p");
    CHECK(cl::expand_args(std::vector<std::string>{"--http", "/srv/{node} www"}, "n1")
          == std::vector<std::string>{"--http", "/srv/n1 www"});
    CHECK(cl::expand_args("{nod", "n1") == "{nod");
    CHECK(cl::expand_args("x{node}", "a;b\n") == "xa_b_");
}

TEST_CASE("two nodes whose names make one {node} label are one name")
{
    const std::map<cl::node_id, std::string> names = {{1, "a"}, {2, "b c"}, {3, "d"}};
    // The same name held by another node, and one that only becomes it once made safe for a command line.
    CHECK(cl::label_holder(names, 9, "a") == 1);
    CHECK(cl::label_holder(names, 9, "b_c") == 2);
    CHECK(cl::label_holder(names, 9, "b?c") == 2);
    // A node is not its own duplicate, so a restart under the same name is fine, and a name nobody holds is free.
    CHECK(cl::label_holder(names, 2, "b c") == 0);
    CHECK(cl::label_holder(names, 9, "b-c") == 0);
    CHECK(cl::label_holder({}, 9, "a") == 0);
}

// ─── the state machine ───

TEST_CASE("apply: create, scale, assign and remove")
{
    cl::state s;
    CHECK(s.apply(declare("api", 2)));
    CHECK_FALSE(s.apply(declare("api", 5)));
    CHECK(s.specs.at("api").replicas == 2);
    CHECK(s.missing("api") == 2);

    CHECK(s.apply(place("api", 1)));
    CHECK_FALSE(s.apply(place("api", 1)));
    CHECK(s.apply(place("api", 2)));
    // The replicas are full, so a racing plan's assignment loses.
    CHECK_FALSE(s.apply(place("api", 3)));
    CHECK(s.placed("api") == 2);
    CHECK(s.missing("api") == 0);
    CHECK(s.load(1) == 1);

    CHECK_FALSE(s.apply(place("ghost", 1)));
    CHECK(s.apply(place("api", 1, false)));
    CHECK_FALSE(s.apply(place("api", 1, false)));

    CHECK(s.apply(resize("api", 3)));
    CHECK_FALSE(s.apply(resize("api", 3)));
    CHECK_FALSE(s.apply(resize("ghost", 3)));

    CHECK(s.apply(drop("api")));
    CHECK_FALSE(s.apply(drop("api")));
    CHECK(s == cl::state{});
}

TEST_CASE("conflict names a command that would change nothing")
{
    cl::state s;
    s.apply(declare("api", 2));
    CHECK(cl::conflict(s, declare("api", 1)).find("already exists") != std::string::npos);
    CHECK(cl::conflict(s, declare("web", 1)).empty());
    CHECK(cl::conflict(s, drop("ghost")).find("not found") != std::string::npos);
    CHECK(cl::conflict(s, drop("api")).empty());
    CHECK(cl::conflict(s, resize("api", 2)).find("already has 2") != std::string::npos);
    CHECK(cl::conflict(s, resize("api", 3)).empty());
}

TEST_CASE("two states that applied the same history are equal, and keep the invariants")
{
    for (uint64_t seed = 1; seed <= 200; ++seed)
    {
        const std::vector<cl::command> h = random_history(seed, 120);
        cl::state a, b;
        apply_all(a, h);
        apply_all(b, h);
        CHECK(a == b);
        check_invariants(a);
    }
}

// ─── snapshots ───

TEST_CASE("a snapshot round-trips, and replaying the log from it gives the state the whole log gives")
{
    for (uint64_t seed = 1; seed <= 100; ++seed)
    {
        const std::vector<cl::command> h = random_history(seed, 80);
        cl::state whole;
        apply_all(whole, h);

        // Compaction may cut the log anywhere, and the node that restarts from that cut must agree with the one that never did.
        for (size_t cut : {size_t{0}, h.size() / 3, h.size() / 2, h.size() - 1, h.size()})
        {
            cl::state head;
            apply_all(head, std::vector<cl::command>(h.begin(), h.begin() + static_cast<long>(cut)));
            const std::string bytes = cl::encode(head);
            cl::state restored;
            REQUIRE(cl::decode(bytes, restored));
            CHECK(restored == head);
            CHECK(cl::encode(restored) == bytes);
            apply_all(restored, std::vector<cl::command>(h.begin() + static_cast<long>(cut), h.end()));
            CHECK(restored == whole);
        }
    }
}

TEST_CASE("a snapshot that is not exactly what encode wrote is refused")
{
    cl::state s;
    s.apply(declare("api", 2, "server", {"-p", "80"}));
    s.apply(place("api", 5));
    s.apply(declare("web", 1, "proxy", {"--backend", "127.0.0.1:1"}));
    const std::string bytes = cl::encode(s);

    cl::state t;
    REQUIRE(cl::decode(bytes, t));
    for (size_t cut = 0; cut < bytes.size(); ++cut)
        CHECK_FALSE(cl::decode(std::string_view(bytes).substr(0, cut), t));
    CHECK_FALSE(cl::decode(bytes + "x", t));

    std::string wrong_version = bytes;
    wrong_version[1] = 9;
    CHECK_FALSE(cl::decode(wrong_version, t));

    // A name that would be refused as a command is refused inside a snapshot.
    cl::state bad;
    bad.specs["a b"]  = cl::spec{"server", {}, 1};
    bad.owners["a b"] = {};
    CHECK_FALSE(cl::decode(cl::encode(bad), t));

    // Node 0 is not a node, and a node held twice is not a set.
    cl::state zero;
    zero.specs["x"]  = cl::spec{"server", {}, 2};
    zero.owners["x"] = {0};
    CHECK_FALSE(cl::decode(cl::encode(zero), t));
    CHECK(cl::decode(cl::encode(cl::state{}), t));
    CHECK(t == cl::state{});

    // One state has one encoding, so owners and runtimes written out of order or twice are not a state.
    auto raw = [](const std::vector<std::pair<std::string, std::vector<uint64_t>>>& rows)
    {
        socketley::bytes::writer w;
        w.u8('S');
        w.u8(2);
        w.u32(static_cast<uint32_t>(rows.size()));
        for (const auto& [name, owners] : rows)
        {
            w.bytes(name);
            w.bytes("server");
            w.bytes("");
            w.u32(3);
            w.ids(owners);
            w.u64(0);
            w.u64(0);
            w.u64(0);
        }
        return w.take();
    };
    CHECK(cl::decode(raw({{"a", {1, 2}}, {"b", {}}}), t));
    CHECK_FALSE(cl::decode(raw({{"a", {2, 1}}}), t));
    CHECK_FALSE(cl::decode(raw({{"a", {1, 1}}}), t));
    CHECK_FALSE(cl::decode(raw({{"b", {}}, {"a", {}}}), t));
    CHECK_FALSE(cl::decode(raw({{"a", {}}, {"a", {}}}), t));
}

// ─── placement ───

TEST_CASE("placement puts the replicas of one runtime on distinct nodes, spread by count")
{
    cl::state s;
    apply_all(s, {declare("a", 2), declare("b", 2), declare("c", 2)});
    const std::vector<cl::node_id> live = {30, 10, 20};
    apply_all(s, cl::plan(s, live));
    check_invariants(s);
    for (const auto& [name, held] : s.owners)
        CHECK(held.size() == 2);
    // Six replicas over three nodes is two each: the spread is by how many a node holds.
    for (cl::node_id n : live)
        CHECK(s.load(n) == 2);
    CHECK(cl::plan(s, live).empty());
}

TEST_CASE("placement is a function of the state and the set of live nodes, not of the order they are listed")
{
    for (uint64_t seed = 1; seed <= 100; ++seed)
    {
        prng r{seed};
        cl::state s;
        for (uint32_t i = 0; i < 6; ++i)
            s.apply(declare("r" + std::to_string(i), 1 + static_cast<uint32_t>(r.below(3))));
        std::vector<cl::node_id> live = {5, 6, 7, 8, 9};
        const std::vector<cl::command> first = cl::plan(s, live);
        for (int shuffle = 0; shuffle < 5; ++shuffle)
        {
            for (size_t i = live.size(); i > 1; --i)
                std::swap(live[i - 1], live[r.below(i)]);
            CHECK(cl::plan(s, live) == first);
        }
        std::vector<cl::node_id> dup = live;
        dup.insert(dup.end(), live.begin(), live.end());
        CHECK(cl::plan(s, dup) == first);
    }
}

TEST_CASE("a replica whose node is gone moves to a live node that does not already hold the runtime")
{
    cl::state s;
    apply_all(s, {declare("api", 2)});
    apply_all(s, cl::plan(s, {1, 2, 3}));
    REQUIRE(s.placed("api") == 2);
    const std::set<cl::node_id> before = s.owners.at("api");
    REQUIRE(before == std::set<cl::node_id>{1, 2});

    // Node 2 dies: its replica moves to the one node that holds nothing, and the survivor stays where it is.
    apply_all(s, cl::plan(s, {1, 3}));
    CHECK(s.owners.at("api") == std::set<cl::node_id>{1, 3});
    CHECK(cl::plan(s, {1, 3}).empty());

    // Node 2 comes back and takes nothing: what moved away stays away.
    CHECK(cl::plan(s, {1, 2, 3}).empty());
}

TEST_CASE("more replicas than nodes runs what fits and reports the rest")
{
    cl::state s;
    apply_all(s, {declare("api", 3)});
    apply_all(s, cl::plan(s, {1, 2}));
    CHECK(s.placed("api") == 2);
    CHECK(s.missing("api") == 1);
    // A third node arrives and the shortfall is filled, and nothing else moves.
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(s.missing("api") == 0);
    CHECK(s.owners.at("api").count(1) == 1);
    CHECK(s.owners.at("api").count(2) == 1);
    // With no node at all nothing is assigned, and nothing is invented.
    cl::state empty;
    apply_all(empty, {declare("api", 1)});
    CHECK(cl::plan(empty, {}).empty());
}

TEST_CASE("scaling down takes the replica from the most loaded node")
{
    cl::state s;
    apply_all(s, {declare("busy", 3), declare("api", 3)});
    apply_all(s, cl::plan(s, {1, 2, 3}));
    apply_all(s, {declare("extra", 1)});
    apply_all(s, cl::plan(s, {1, 2, 3}));
    // Node 1 holds three, the others two.
    REQUIRE(s.load(1) == 3);
    apply_all(s, {resize("api", 2)});
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(s.placed("api") == 2);
    CHECK(s.owners.at("api").count(1) == 0);
    CHECK(cl::plan(s, {1, 2, 3}).empty());
}

TEST_CASE("a node that is no longer a member holds nothing after the next plan")
{
    cl::state s;
    apply_all(s, {declare("a", 1), declare("b", 1)});
    apply_all(s, {place("a", 99), place("b", 1)});
    apply_all(s, cl::plan(s, {1, 2}));
    check_invariants(s);
    CHECK(s.owners.at("a") == std::set<cl::node_id>{2});
    CHECK(s.owners.at("b") == std::set<cl::node_id>{1});
}

TEST_CASE("planning to convergence: nothing is left on a dead node, nothing over its replicas, and a second plan is empty")
{
    for (uint64_t seed = 1; seed <= 300; ++seed)
    {
        prng r{seed};
        cl::state s;
        std::vector<cl::node_id> live;
        for (cl::node_id n = 1; n <= 5; ++n)
            live.push_back(n);
        for (int step = 0; step < 40; ++step)
        {
            switch (r.below(4))
            {
            case 0: s.apply(declare("r" + std::to_string(r.below(6)), 1 + static_cast<uint32_t>(r.below(4)))); break;
            case 1: s.apply(drop("r" + std::to_string(r.below(6)))); break;
            case 2: s.apply(resize("r" + std::to_string(r.below(6)), 1 + static_cast<uint32_t>(r.below(4)))); break;
            default:
                if (r.below(2) && live.size() > 1)
                    live.erase(live.begin() + static_cast<long>(r.below(live.size())));
                else if (live.size() < 5)
                    live.push_back(1 + r.below(5));
                std::sort(live.begin(), live.end());
                live.erase(std::unique(live.begin(), live.end()), live.end());
                break;
            }
            apply_all(s, cl::plan(s, live));
            check_invariants(s);
            const std::set<cl::node_id> alive(live.begin(), live.end());
            for (const auto& [name, held] : s.owners)
            {
                for (cl::node_id n : held)
                    CHECK(alive.count(n) == 1);
                CHECK(held.size() == std::min<size_t>(s.specs.at(name).replicas, alive.size()));
            }
            CHECK(cl::plan(s, live).empty());
        }
    }
}

// ─── the worker's half of a cache replica ───

namespace {

cl::replica_order ordered(cl::replica_mode m, uint64_t inc, uint64_t epoch, uint32_t valid_ms, const std::string& target = {})
{
    return cl::replica_order{m, inc, epoch, valid_ms, target};
}

// The order as a daemon that sent it at `at` wrote it.
cl::replica_order sent(cl::replica_order o, uint64_t at)
{
    o.sent_ms = at;
    return o;
}

}   // namespace

TEST_CASE("an order that lay unread stands from when it was sent, not from when it was read")
{
    cl::replica_role role(7);
    // Sent at 1000 with three seconds of lease, read at 3500 by a worker that was busy: half a second is left of it.
    CHECK(role.order(sent(ordered(cl::replica_mode::primary, 7, 1, 3000), 1000), 3500).mode == cl::replica_mode::primary);
    CHECK(role.left_ms(3500) == 500);
    CHECK(role.mode(4000) == cl::replica_mode::fenced);
    // Read after the lease it carried ran out, it makes nobody a primary.
    CHECK(role.order(sent(ordered(cl::replica_mode::primary, 7, 1, 3000), 5000), 8200).mode == cl::replica_mode::fenced);
    // A sending time ahead of the reader's clock gives no more than the lease itself.
    CHECK(role.order(sent(ordered(cl::replica_mode::primary, 7, 1, 3000), 99000), 9000).mode == cl::replica_mode::primary);
    CHECK(role.left_ms(9000) == 3000);
}

TEST_CASE("an order round-trips, and one that contradicts itself or is torn is refused")
{
    for (const cl::replica_order& o : {ordered(cl::replica_mode::fenced, 7, 0, 0), sent(ordered(cl::replica_mode::primary, 7, 3, 2999), 123456789012ull),
                                       ordered(cl::replica_mode::follower, 7, 3, 2999, "10.0.0.2:6301")})
    {
        const std::string bytes = cl::encode(o);
        cl::replica_order back;
        REQUIRE(cl::decode(bytes, back));
        CHECK(back == o);
        for (size_t cut = 0; cut < bytes.size(); ++cut)
            CHECK_FALSE(cl::decode(std::string_view(bytes).substr(0, cut), back));
        CHECK_FALSE(cl::decode(bytes + "x", back));
    }
    cl::replica_order back;
    // A follower has somebody to follow and a primary has nobody.
    CHECK_FALSE(cl::decode(cl::encode(ordered(cl::replica_mode::follower, 7, 3, 1000)), back));
    CHECK_FALSE(cl::decode(cl::encode(ordered(cl::replica_mode::primary, 7, 3, 1000, "10.0.0.2:6301")), back));
    std::string wrong_mode = cl::encode(ordered(cl::replica_mode::primary, 7, 3, 1000));
    wrong_mode[1] = 9;
    CHECK_FALSE(cl::decode(wrong_mode, back));
}

TEST_CASE("a replica is fenced until it is told, and fences itself when the daemon stops telling it")
{
    cl::replica_role role(7);
    CHECK(role.mode(0) == cl::replica_mode::fenced);
    CHECK(role.mode(1000) == cl::replica_mode::fenced);

    const auto lead = ordered(cl::replica_mode::primary, 7, 1, 3000);
    CHECK(role.order(sent(lead, 1000), 1000).mode == cl::replica_mode::primary);
    CHECK(role.mode(3999) == cl::replica_mode::primary);
    // The order stands for what the lease had left when it was sent, and not a millisecond longer.
    CHECK(role.mode(4000) == cl::replica_mode::fenced);
    CHECK(role.left_ms(3000) == 1000);
    CHECK(role.left_ms(4000) == 0);

    // Each tick renews it, so a daemon that is running never lets it lapse, and one that is not does.
    for (uint64_t t = 1100; t < 6000; t += 100)
        role.order(sent(ordered(cl::replica_mode::primary, 7, 1, 3000), t), t);
    CHECK(role.mode(5900 + 2999) == cl::replica_mode::primary);
    CHECK(role.mode(5900 + 3000) == cl::replica_mode::fenced);

    // A renewal with no time left is a fence, and so is a fenced order.
    CHECK(role.order(sent(ordered(cl::replica_mode::primary, 7, 1, 0), 7000), 7000).mode == cl::replica_mode::fenced);
    CHECK(role.order(sent(lead, 7100), 7100).mode == cl::replica_mode::primary);
    CHECK(role.order(sent(ordered(cl::replica_mode::fenced, 7, 1, 3000), 7200), 7200).mode == cl::replica_mode::fenced);
    CHECK(role.mode(7201) == cl::replica_mode::fenced);
}

TEST_CASE("an order for another incarnation reaches nobody and fences the one it finds")
{
    cl::replica_role role(7);
    role.order(sent(ordered(cl::replica_mode::primary, 7, 1, 3000), 1000), 1000);
    REQUIRE(role.mode(1001) == cl::replica_mode::primary);
    CHECK(role.order(sent(ordered(cl::replica_mode::primary, 8, 2, 3000), 1002), 1002).mode == cl::replica_mode::fenced);
    CHECK(role.mode(1003) == cl::replica_mode::fenced);
    CHECK(role.epoch() == 1);
}

TEST_CASE("a follower's copy is nothing while a dump arrives, and is the primary's epoch and offset once it ends")
{
    cl::replica_role f(7);
    auto follow = ordered(cl::replica_mode::follower, 7, 4, 3000, "10.0.0.2:6301");
    auto e = f.order(sent(follow, 1000), 1000);
    CHECK(e.mode == cl::replica_mode::follower);
    CHECK(e.retarget);
    CHECK(f.epoch() == 0);
    CHECK(f.offset() == 0);

    f.sync_started();
    CHECK(f.syncing());
    f.sync_done(900);
    CHECK_FALSE(f.syncing());
    CHECK(f.epoch() == 4);
    CHECK(f.offset() == 900);
    for (int i = 0; i < 25; ++i)
        f.record();
    CHECK(f.offset() == 925);

    // The same order again is not a reason to dial again, and a different primary or a newer epoch is.
    CHECK_FALSE(f.order(sent(follow, 1100), 1100).retarget);
    CHECK(f.order(sent(ordered(cl::replica_mode::follower, 7, 4, 3000, "10.0.0.3:6301"), 1200), 1200).retarget);
    CHECK(f.order(sent(ordered(cl::replica_mode::follower, 7, 5, 3000, "10.0.0.3:6301"), 1300), 1300).retarget);
    CHECK_FALSE(f.order(sent(ordered(cl::replica_mode::follower, 7, 5, 3000, "10.0.0.3:6301"), 1400), 1400).retarget);
    // A spell without a lease is not a reason to sync again: the link stood through it, and the same order after it changes nothing.
    CHECK(f.order(sent(ordered(cl::replica_mode::fenced, 7, 5, 0), 1250), 1250).mode == cl::replica_mode::fenced);
    CHECK(f.following());
    CHECK_FALSE(f.order(sent(ordered(cl::replica_mode::follower, 7, 5, 3000, "10.0.0.3:6301"), 1260), 1260).retarget);
    // A copy is still the old primary's until the new dump lands, and empty while it is landing.
    CHECK(f.epoch() == 4);
    CHECK(f.offset() == 925);
    f.sync_started();
    CHECK(f.epoch() == 0);
    CHECK(f.offset() == 0);
    f.sync_done(31);
    CHECK(f.epoch() == 5);
    CHECK(f.offset() == 31);
}

TEST_CASE("a follower promoted keeps the offset it had reached and leads from it in the new epoch")
{
    cl::replica_role r(7);
    r.order(sent(ordered(cl::replica_mode::follower, 7, 4, 3000, "10.0.0.2:6301"), 1000), 1000);
    r.sync_started();
    r.sync_done(900);
    for (int i = 0; i < 25; ++i)
        r.record();
    CHECK(r.order(sent(ordered(cl::replica_mode::primary, 7, 5, 3000), 2000), 2000).mode == cl::replica_mode::primary);
    CHECK(r.epoch() == 5);
    CHECK(r.offset() == 925);
    r.record();
    CHECK(r.offset() == 926);

    // And a primary demoted keeps what it wrote until the primary that replaced it sends a dump, so a copy that
    // outranks nothing is not mistaken for one that does.
    CHECK(r.order(sent(ordered(cl::replica_mode::follower, 7, 6, 3000, "10.0.0.3:6301"), 3000), 3000).retarget);
    CHECK(r.epoch() == 5);
    CHECK(r.offset() == 926);
}

TEST_CASE("a fresh replica promoted into the first epoch leads an empty copy")
{
    cl::replica_role r(7);
    CHECK(r.order(sent(ordered(cl::replica_mode::primary, 7, 1, 3000), 1000), 1000).mode == cl::replica_mode::primary);
    CHECK(r.epoch() == 1);
    CHECK(r.offset() == 0);
}

TEST_CASE("the report lines survive the stats text they travel in, and a text that lacks one says nothing")
{
    cl::replica_role r(0xFFFFFFFFFFFFFFF1ull);
    r.order(sent(ordered(cl::replica_mode::primary, 0xFFFFFFFFFFFFFFF1ull, 12, 3000), 1000), 1000);
    for (int i = 0; i < 5; ++i)
        r.record();
    const std::string lines = cl::report_lines(r, 1500);
    const std::string stats = "keys:3\nmode:1\n" + lines + "followers:2\n";
    const auto rep = cl::parse_report(stats, "db");
    REQUIRE(rep.has_value());
    CHECK(rep->name == "db");
    CHECK(rep->incarnation == 0xFFFFFFFFFFFFFFF1ull);
    CHECK(rep->epoch == 12);
    CHECK(rep->offset == 5);
    CHECK(rep->primary);
    // Fenced by lapse, it says so.
    const auto fenced = cl::parse_report("x:1\n" + cl::report_lines(r, 9000), "db");
    REQUIRE(fenced.has_value());
    CHECK_FALSE(fenced->primary);

    CHECK_FALSE(cl::parse_report("keys:3\n", "db").has_value());
    CHECK_FALSE(cl::parse_report("cluster_incarnation:7\ncluster_epoch:1\ncluster_offset:2\n", "db").has_value());
    CHECK_FALSE(cl::parse_report("cluster_incarnation:0\ncluster_epoch:1\ncluster_offset:2\ncluster_role:fenced\n", "db").has_value());
    CHECK_FALSE(cl::parse_report("cluster_incarnation:7x\ncluster_epoch:1\ncluster_offset:2\ncluster_role:fenced\n", "db").has_value());
}

// ─── a cache and its primary ───

TEST_CASE("a cache has a primary record from the moment it is declared, and no other type has one")
{
    cl::state s;
    apply_all(s, {declare("api", 2), cache("db", 3)});
    CHECK(s.primaries.count("db") == 1);
    CHECK(s.primaries.count("api") == 0);
    CHECK(s.primaries.at("db") == cl::primary_record{});
    check_invariants(s);
    CHECK(s.apply(drop("db")));
    CHECK(s.primaries.empty());
}

TEST_CASE("a promotion names the next epoch and a node that holds a replica, and the second of two racing plans loses")
{
    cl::state s;
    apply_all(s, {cache("db", 3), place("db", 1), place("db", 2), place("db", 3)});

    // A node that holds no replica, a stale epoch and a skipped one change nothing.
    CHECK_FALSE(s.apply(promote("db", 9, 100, 1)));
    CHECK_FALSE(s.apply(promote("db", 1, 100, 2)));
    CHECK_FALSE(s.apply(promote("ghost", 1, 100, 1)));
    CHECK(s.primaries.at("db") == cl::primary_record{});

    CHECK(s.apply(promote("db", 1, 100, 1)));
    CHECK(s.primaries.at("db") == cl::primary_record{1, 100, 1});
    // Two leaders that both saw epoch 1 propose epoch 2 for different replicas: the first applied wins on every node alike.
    CHECK(s.apply(promote("db", 2, 200, 2)));
    CHECK_FALSE(s.apply(promote("db", 3, 300, 2)));
    CHECK(s.primaries.at("db") == cl::primary_record{2, 200, 2});
    // A repeat of the applied promotion is not a second promotion.
    CHECK_FALSE(s.apply(promote("db", 2, 200, 2)));
    check_invariants(s);
}

TEST_CASE("a primary that loses its replica leads nothing, and the next promotion is still above its epoch")
{
    cl::state s;
    apply_all(s, {cache("db", 2), place("db", 1), place("db", 2), promote("db", 1, 100, 1)});
    // The follower's departure leaves the primary alone.
    CHECK(s.apply(place("db", 2, false)));
    CHECK(s.primaries.at("db") == cl::primary_record{1, 100, 1});
    // The primary's own does not.
    CHECK(s.apply(place("db", 1, false)));
    CHECK(s.primaries.at("db") == cl::primary_record{0, 0, 1});
    check_invariants(s);
    apply_all(s, {place("db", 2), promote("db", 2, 200, 1)});
    CHECK(s.primaries.at("db") == cl::primary_record{0, 0, 1});
    CHECK(s.apply(promote("db", 2, 200, 2)));
    CHECK(s.primaries.at("db") == cl::primary_record{2, 200, 2});
}

TEST_CASE("a snapshot keeps the primary, and refuses a primary that is not one of the owners")
{
    cl::state s;
    apply_all(s, {cache("db", 2), place("db", 4), place("db", 5), promote("db", 5, 0xABCDEF0123ull, 1)});
    const std::string bytes = cl::encode(s);
    cl::state t;
    REQUIRE(cl::decode(bytes, t));
    CHECK(t == s);
    CHECK(cl::encode(t) == bytes);
    for (size_t cut = 0; cut < bytes.size(); ++cut)
        CHECK_FALSE(cl::decode(std::string_view(bytes).substr(0, cut), t));

    cl::state stranger = s;
    stranger.primaries["db"] = cl::primary_record{6, 1, 1};
    CHECK_FALSE(cl::decode(cl::encode(stranger), t));
    cl::state nameless = s;
    nameless.primaries["db"] = cl::primary_record{4, 0, 1};
    CHECK_FALSE(cl::decode(cl::encode(nameless), t));
    cl::state epochless = s;
    epochless.primaries["db"] = cl::primary_record{4, 1, 0};
    CHECK_FALSE(cl::decode(cl::encode(epochless), t));
    cl::state ghost = s;
    ghost.primaries["db"] = cl::primary_record{0, 9, 3};
    CHECK_FALSE(cl::decode(cl::encode(ghost), t));
    // A server that is somebody's primary is not a state.
    cl::state sv;
    apply_all(sv, {declare("api", 1), place("api", 4)});
    REQUIRE(cl::decode(cl::encode(sv), t));
    sv.primaries["api"] = cl::primary_record{4, 1, 1};
    CHECK_FALSE(cl::decode(cl::encode(sv), t));
}

TEST_CASE("the most up-to-date copy is the highest epoch, then the highest offset, then the lowest node")
{
    using c = cl::candidate;
    CHECK_FALSE(cl::best_candidate({}).has_value());
    // The offset decides among copies of one primary's stream.
    CHECK(cl::best_candidate({c{1, 10, 3, 500}, c{2, 20, 3, 900}, c{3, 30, 3, 700}})->node == 2);
    // An epoch outranks any offset: offsets of two epochs are not on one scale, and a copy of the newer stream is the newer.
    CHECK(cl::best_candidate({c{1, 10, 3, 9000}, c{2, 20, 4, 5}})->node == 2);
    // A copy that is empty comes last, and a tie is the lowest node.
    CHECK(cl::best_candidate({c{1, 10, 0, 0}, c{2, 20, 2, 1}})->node == 2);
    CHECK(cl::best_candidate({c{5, 10, 2, 40}, c{3, 20, 2, 40}, c{4, 30, 2, 40}})->node == 3);
    // The order they are listed in decides nothing.
    CHECK(cl::best_candidate({c{4, 30, 2, 40}, c{3, 20, 2, 40}, c{5, 10, 2, 40}})->node == 3);
    CHECK(cl::best_candidate({c{2, 20, 2, 41}, c{3, 20, 2, 40}})->node == 2);
}

TEST_CASE("followers dial the primary on its own -p, at the host its node is reached at")
{
    CHECK(cl::replica_address({"-p", "6301", "--maxmemory", "1M"}, "10.0.0.7") == "10.0.0.7:6301");
    CHECK(cl::replica_address({"--maxmemory", "1M", "-p", "6302"}, "127.0.0.1") == "127.0.0.1:6302");
    CHECK(cl::replica_address({"--maxmemory", "1M"}, "127.0.0.1").empty());
    CHECK(cl::replica_address({"-p"}, "127.0.0.1").empty());
    CHECK(cl::replica_address(cl::expand_args(std::vector<std::string>{"-p", "630{node}"}, "3"), "127.0.0.1") == "127.0.0.1:6303");
}

TEST_CASE("scaling a cache down never takes its primary")
{
    for (cl::node_id lead : {cl::node_id{1}, cl::node_id{2}, cl::node_id{3}})
    {
        cl::state s;
        apply_all(s, {cache("db", 3)});
        apply_all(s, cl::plan(s, {1, 2, 3}));
        REQUIRE(s.placed("db") == 3);
        REQUIRE(s.apply(promote("db", lead, 50 + lead, 1)));
        // Node 3 would give the replica up on load, and the highest id on a tie: the primary is the exception, wherever it is.
        REQUIRE(s.apply(resize("db", 1)));
        apply_all(s, cl::plan(s, {1, 2, 3}));
        CHECK(s.owners.at("db") == std::set<cl::node_id>{lead});
        CHECK(s.primaries.at("db").node == lead);
        check_invariants(s);
    }
}

TEST_CASE("a random history of caches, promotions and moves keeps the invariants and replays to the same state")
{
    for (uint64_t seed = 1; seed <= 200; ++seed)
    {
        prng r{seed};
        cl::state a, b;
        std::vector<cl::command> history;
        std::vector<cl::node_id> live = {1, 2, 3, 4};
        for (int step = 0; step < 100; ++step)
        {
            const std::string name = "c" + std::to_string(r.below(3));
            cl::command c;
            switch (r.below(6))
            {
            case 0: c = cache(name, 1 + static_cast<uint32_t>(r.below(3))); break;
            case 1: c = drop(name); break;
            case 2: c = resize(name, 1 + static_cast<uint32_t>(r.below(4))); break;
            case 3: c = promote(name, 1 + r.below(4), 1 + r.below(5), a.primaries.count(name) ? a.primaries.at(name).epoch + 1 : 1); break;
            case 4: c = place(name, 1 + r.below(4), r.below(2) != 0); break;
            default:
                for (const cl::command& p : cl::plan(a, live))
                {
                    a.apply(p);
                    history.push_back(p);
                }
                check_invariants(a);
                continue;
            }
            a.apply(c);
            history.push_back(c);
            check_invariants(a);
        }
        apply_all(b, history);
        CHECK(a == b);
        cl::state t;
        REQUIRE(cl::decode(cl::encode(a), t));
        CHECK(t == a);
    }
}

// ─── placement by demand (fleet_P84 8.4) ────────────────────────────────────

namespace {

cl::command node_info(cl::node_id n, const std::string& name, uint64_t ram_mb, uint32_t cpu_milli)
{
    cl::command c;
    c.op          = cl::op::node_info;
    c.node        = n;
    c.rec.name    = name;
    c.rec.version = "0.2.2";
    c.rec.ram     = ram_mb << 20;
    c.rec.cpu     = cpu_milli;
    return c;
}

cl::command drain(cl::node_id n, bool force = false)
{
    cl::command c;
    c.op        = cl::op::drain;
    c.node      = n;
    c.rec.force = force;
    return c;
}

cl::command undrain(cl::node_id n)
{
    cl::command c;
    c.op   = cl::op::undrain;
    c.node = n;
    return c;
}

std::vector<std::string> sized(const std::string& memory, const std::string& cpu)
{
    return {"-p", "80", "--memory", memory, "--cpu", cpu};
}

std::set<cl::node_id> owners_of(const cl::state& s, const std::string& name)
{
    return s.owners.count(name) ? s.owners.at(name) : std::set<cl::node_id>{};
}

}   // namespace

TEST_CASE("demand: a replica's --memory and --cpu, or its type's default")
{
    CHECK(cl::demand_of(cl::spec{"server", sized("512M", "1.5"), 1}) == cl::demand{512ull << 20, 1500});
    CHECK(cl::demand_of(cl::spec{"server", {"-p", "80"}, 1}) == cl::demand{64ull << 20, 250});
    CHECK(cl::demand_of(cl::spec{"cache", {"-p", "80", "--maxmemory", "1G"}, 1}) == cl::demand{(1ull << 30) + (64ull << 20), 250});
    CHECK(cl::demand_of(cl::spec{"dns", {"-p", "53"}, 1}) == cl::demand{128ull << 20, 250});
    CHECK(cl::demand_of(cl::spec{"storage", {"-p", "80", "--nodes", "a,b"}, 1}) == cl::demand{256ull << 20, 500});
    // A limit lifted with max is planned with the default again.
    CHECK(cl::demand_of(cl::spec{"server", {"--memory", "max"}, 1}).ram == 64ull << 20);
}

TEST_CASE("placement by demand: where it fits and then the least full in its scarcer resource, the lower id on a tie")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 2000));
    s.apply(node_info(2, "b", 4096, 1000));
    s.apply(node_info(3, "c", 2048, 4000));
    // 512M and a quarter core fill a to max(0.5, 0.125), b to max(0.125, 0.25) and c to max(0.25, 0.0625): b and c tie.
    s.apply(declare("w1", 1, "server", sized("512M", "0.25")));
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "w1") == std::set<cl::node_id>{2});
    // b's CPU is now half used, so the same again fills a to 0.5, b to 0.5 and c to 0.25.
    s.apply(declare("w2", 1, "server", sized("512M", "0.25")));
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "w2") == std::set<cl::node_id>{3});
    // A heavy CPU user goes where the CPU is, though it has the least memory free in proportion.
    s.apply(declare("w3", 1, "server", sized("64M", "1.5")));
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "w3") == std::set<cl::node_id>{3});
    CHECK(s.used(3) == cl::demand{576ull << 20, 1750});
    CHECK(cl::plan(s, {1, 2, 3}).empty());
}

TEST_CASE("what fits nowhere is not put anywhere, and is named with how far it is from fitting")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 2048, 1000));
    s.apply(declare("big", 1, "server", sized("4G", "0.5")));
    std::vector<cl::shortfall> missing;
    CHECK(cl::plan(s, {1, 2}, {}, &missing).empty());
    REQUIRE(missing.size() == 1);
    CHECK(missing[0].name == "big");
    CHECK(missing[0].why == "needs 4G and 0.5 cores; the freest node, b, has 2G and 1 core left");
    // Two replicas where one node fits only one: one placed, the other named.
    s.apply(declare("pair", 2, "server", sized("1536M", "0.5")));
    missing.clear();
    apply_all(s, cl::plan(s, {1, 2}, {}, &missing));
    CHECK(owners_of(s, "pair") == std::set<cl::node_id>{2});
    CHECK(missing.size() == 2);
}

TEST_CASE("a node that has not said what it has is given nothing in a fleet whose other nodes have")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 1024, 1000));
    s.apply(declare("api", 3));
    std::vector<cl::shortfall> missing;
    apply_all(s, cl::plan(s, {1, 2, 3}, {}, &missing));
    CHECK(owners_of(s, "api") == std::set<cl::node_id>{1, 2});
    CHECK(missing.size() == 1);
    // Once it has, it takes the third.
    s.apply(node_info(3, "c", 1024, 1000));
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "api") == std::set<cl::node_id>{1, 2, 3});
}

TEST_CASE("a node's word is applied once, and a drain or an undrain says whether it changed anything")
{
    cl::state s;
    CHECK(s.apply(node_info(1, "a", 1024, 1000)));
    CHECK_FALSE(s.apply(node_info(1, "a", 1024, 1000)));
    CHECK(s.apply(node_info(1, "a", 2048, 1000)));
    CHECK(s.apply(drain(1)));
    CHECK_FALSE(s.apply(drain(1)));
    CHECK(cl::conflict(s, drain(1)).find("already") != std::string::npos);
    // A node that reports again while drained stays drained.
    CHECK(s.apply(node_info(1, "a", 4096, 1000)));
    CHECK(s.drained(1));
    CHECK(s.apply(drain(1, true)));
    CHECK(s.apply(undrain(1)));
    CHECK_FALSE(s.drained(1));
    CHECK_FALSE(s.apply(undrain(1)));
    CHECK(cl::conflict(s, undrain(1)).find("not drained") != std::string::npos);
    CHECK_FALSE(s.apply(undrain(9)));
}

TEST_CASE("a drained node takes nothing new; its replica moves first and goes once the new one is ready")
{
    cl::state s;
    for (cl::node_id n = 1; n <= 3; ++n)
        s.apply(node_info(n, std::string(1, static_cast<char>('a' + n - 1)), 1024, 1000));
    s.apply(declare("api", 1));
    apply_all(s, cl::plan(s, {1, 2, 3}));
    REQUIRE(owners_of(s, "api") == std::set<cl::node_id>{1});

    s.apply(drain(1));
    const std::vector<cl::command> first = cl::plan(s, {1, 2, 3});
    REQUIRE(first.size() == 1);
    CHECK(first[0] == place("api", 2));
    apply_all(s, first);
    // Over the replica count while it moves, and the old one stays until the new one is ready.
    CHECK(owners_of(s, "api") == std::set<cl::node_id>{1, 2});
    CHECK(cl::plan(s, {1, 2, 3}).empty());
    const std::vector<cl::command> then = cl::plan(s, {1, 2, 3}, {{"api", 2}});
    REQUIRE(then.size() == 1);
    CHECK(then[0] == place("api", 1, false));
    apply_all(s, then);
    CHECK(owners_of(s, "api") == std::set<cl::node_id>{2});
    // Undrained, nothing is moved back.
    s.apply(undrain(1));
    CHECK(cl::plan(s, {1, 2, 3}, {{"api", 2}}).empty());
}

TEST_CASE("a drain waits on what has nowhere else to go, and a forced one stops it")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 1024, 1000));
    cl::command c = declare("only-a", 1);
    c.sp.on = {"a"};
    s.apply(c);
    apply_all(s, cl::plan(s, {1, 2}));
    REQUIRE(owners_of(s, "only-a") == std::set<cl::node_id>{1});
    s.apply(drain(1));
    std::vector<cl::shortfall> missing;
    CHECK(cl::plan(s, {1, 2}, {}, &missing).empty());
    REQUIRE(missing.size() == 2);
    CHECK(missing[0].why.find("no live node named by --on") != std::string::npos);
    CHECK(missing[1].why == "stays on the drained node a until a replacement has a place");
    s.apply(drain(1, true));
    const std::vector<cl::command> forced = cl::plan(s, {1, 2});
    REQUIRE(forced.size() == 1);
    CHECK(forced[0] == place("only-a", 1, false));
}

TEST_CASE("--on keeps a runtime to the nodes it names")
{
    cl::state s;
    for (cl::node_id n = 1; n <= 3; ++n)
        s.apply(node_info(n, "vps" + std::to_string(n), 1024, 1000));
    cl::command c = declare("edge", 2);
    c.sp.on = {"vps2", "vps3"};
    s.apply(c);
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "edge") == std::set<cl::node_id>{2, 3});
}

TEST_CASE("--replicas all puts one on every node that may take it, and a drained one's goes once the others are ready")
{
    cl::state s;
    for (cl::node_id n = 1; n <= 3; ++n)
        s.apply(node_info(n, "n" + std::to_string(n), 1024, 1000));
    cl::command c = declare("lan", 1, "dns", {"-p", "53", "--recursion", "lan"});
    c.sp.every = true;
    REQUIRE(cl::refusal(c).empty());
    cl::command back;
    REQUIRE(cl::decode(cl::encode(c), back));
    CHECK(back == c);
    s.apply(c);
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "lan") == std::set<cl::node_id>{1, 2, 3});
    CHECK(s.wanted("lan") == 3);
    s.apply(drain(2));
    CHECK(s.wanted("lan") == 2);
    CHECK(cl::plan(s, {1, 2, 3}, {{"lan", 1}}).empty());
    const std::vector<cl::command> out = cl::plan(s, {1, 2, 3}, {{"lan", 1}, {"lan", 3}});
    REQUIRE(out.size() == 1);
    CHECK(out[0] == place("lan", 2, false));
}

TEST_CASE("a cache primary on a drained node stays until another replica leads")
{
    cl::state s;
    for (cl::node_id n = 1; n <= 3; ++n)
        s.apply(node_info(n, "n" + std::to_string(n), 1024, 1000));
    s.apply(cache("kv", 2));
    s.apply(place("kv", 1));
    s.apply(place("kv", 2));
    s.apply(promote("kv", 1, 11, 1));
    s.apply(drain(1));
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "kv") == std::set<cl::node_id>{1, 2, 3});
    CHECK(cl::plan(s, {1, 2, 3}, {{"kv", 2}, {"kv", 3}}).empty());
    s.apply(promote("kv", 2, 22, 2));
    const std::vector<cl::command> out = cl::plan(s, {1, 2, 3}, {{"kv", 2}, {"kv", 3}});
    REQUIRE(out.size() == 1);
    CHECK(out[0] == place("kv", 1, false));
}

TEST_CASE("nodes, drains, --on and --replicas all survive the snapshot, and a version 2 snapshot still reads")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 2048, 3500));
    s.apply(drain(2, true));
    cl::command c = declare("edge", 1);
    c.sp.on = {"a"};
    s.apply(c);
    cl::command e = declare("lan", 1, "dns", {"-p", "53", "--recursion", "lan"});
    e.sp.every = true;
    s.apply(e);
    cl::state t;
    REQUIRE(cl::decode(cl::encode(s), t));
    CHECK(t == s);

    // What a node of before wrote: a server with one replica on node 7, and no nodes.
    socketley::bytes::writer w;
    w.u8('S');
    w.u8(2);
    w.u32(1);
    w.bytes("api");
    w.bytes("server");
    w.u32(2);
    w.bytes("-p");
    w.bytes("80");
    w.u32(1);
    w.ids({7});
    w.u64(0);
    w.u64(0);
    w.u64(0);
    cl::state old;
    const std::string v2 = w.take();
    REQUIRE(cl::decode(v2, old));
    // Written back as it was read, so a node of before still reads a snapshot of a state that holds nothing newer.
    CHECK(cl::encode(old) == v2);
    CHECK(old.specs.at("api").args == std::vector<std::string>{"-p", "80"});
    CHECK(owners_of(old, "api") == std::set<cl::node_id>{7});
    CHECK(old.nodes.empty());
}

TEST_CASE("node_info, drain and undrain through the command codec")
{
    for (const cl::command& c : {node_info(5, "vps-1", 4096, 3500), drain(5), drain(5, true), undrain(5)})
    {
        cl::command back;
        REQUIRE(cl::decode(cl::encode(c), back));
        CHECK(back == c);
    }
    cl::command zero = drain(0);
    CHECK(cl::refusal(zero).find("node 0") != std::string::npos);
}

TEST_CASE("a rolling update's record through the codec, the state and the snapshot")
{
    cl::command c;
    c.op                   = cl::op::rollout;
    c.roll.version         = "0.2.3";
    c.roll.source          = "binary:/opt/socketley-0.2.3";
    c.roll.sha256          = std::string(64, 'a');
    c.roll.order           = {3, 1, 2};
    c.roll.now             = cl::rollout_record::step::draining;
    c.roll.previous        = "0.2.2";
    c.roll.previous_source = "binary:/usr/bin/socketley";
    REQUIRE(cl::refusal(c).empty());
    cl::command back;
    REQUIRE(cl::decode(cl::encode(c), back));
    CHECK(back == c);

    cl::state s;
    CHECK(s.apply(c));
    CHECK_FALSE(s.apply(c));
    CHECK(s.rollout.active());
    // A second update is refused while one runs, and its steps are not.
    CHECK(cl::conflict(s, c).find("in progress at 1 of 3") != std::string::npos);
    cl::command next = c;
    next.roll.now = cl::rollout_record::step::updating;
    CHECK(cl::conflict(s, next).empty());
    CHECK(s.apply(next));
    cl::state t;
    REQUIRE(cl::decode(cl::encode(s), t));
    CHECK(t == s);

    cl::command bad = c;
    bad.roll.source = "curl:http://x";
    CHECK(cl::refusal(bad).find("binary:<path>") != std::string::npos);
    bad = c;
    bad.roll.at = 3;
    CHECK(cl::refusal(bad).find("at one of its nodes") != std::string::npos);
    CHECK(std::string(cl::step_name(cl::rollout_record::step::gating)) == "gating");
}

TEST_CASE("--spread zone puts replicas in different zones first, --near beside another runtime")
{
    cl::state s;
    // a and b in one zone, c in another; a is the emptiest, so by fill alone two replicas would go to a and b.
    auto zoned = [](cl::node_id n, const std::string& name, uint64_t ram, const std::string& zone) {
        cl::command c = node_info(n, name, ram, 4000);
        c.rec.zone    = zone;
        return c;
    };
    s.apply(zoned(1, "a", 8192, "rack1"));
    s.apply(zoned(2, "b", 4096, "rack1"));
    s.apply(zoned(3, "c", 2048, "rack2"));
    cl::command c = declare("api", 2, "server", sized("512M", "0.25"));
    c.sp.spread = true;
    s.apply(c);
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "api") == std::set<cl::node_id>{1, 3});

    cl::command db = declare("db", 1, "server", sized("64M", "0.1"));
    s.apply(db);
    apply_all(s, cl::plan(s, {1, 2, 3}));
    cl::command side = declare("side", 1, "server", sized("64M", "0.1"));
    side.sp.near = "db";
    s.apply(side);
    apply_all(s, cl::plan(s, {1, 2, 3}));
    CHECK(owners_of(s, "side") == owners_of(s, "db"));

    cl::state t;
    REQUIRE(cl::decode(cl::encode(s), t));
    CHECK(t == s);
}

TEST_CASE("a rebalance moves a replica off the fullest node, placed elsewhere before it goes")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 1024, 1000));
    // Both on a: two placed while b had not said what it has.
    s.apply(declare("w1", 1, "server", sized("384M", "0.25")));
    s.apply(declare("w2", 1, "server", sized("384M", "0.25")));
    s.apply(place("w1", 1));
    s.apply(place("w2", 1));
    const std::vector<cl::command> moves = cl::rebalance_moves(s, {1, 2});
    REQUIRE(moves.size() == 1);
    CHECK(moves[0].op == cl::op::move);
    CHECK(moves[0].node == 1);
    apply_all(s, moves);
    const std::string moved = moves[0].name;
    const std::vector<cl::command> first = cl::plan(s, {1, 2});
    REQUIRE(first.size() == 1);
    CHECK(first[0] == place(moved, 2));
    apply_all(s, first);
    CHECK(cl::plan(s, {1, 2}).empty());
    apply_all(s, cl::plan(s, {1, 2}, {{moved, 2}}));
    CHECK(owners_of(s, moved) == std::set<cl::node_id>{2});
    CHECK(s.leaving.empty());
    // Balanced now: nothing more to move.
    CHECK(cl::rebalance_moves(s, {1, 2}).empty());
}

TEST_CASE("--replicas <n>..<max> through the codec, and its bounds refused when they make no range")
{
    cl::command c = declare("auto", 2);
    c.sp.replicas_min = 2;
    c.sp.replicas_max = 4;
    REQUIRE(cl::refusal(c).empty());
    cl::command back;
    REQUIRE(cl::decode(cl::encode(c), back));
    CHECK(back == c);
    c.sp.replicas_max = 2;
    CHECK(cl::refusal(c).find("<n>..<max>") != std::string::npos);
    c.sp.replicas_max = 4;
    c.sp.every = true;
    CHECK_FALSE(cl::refusal(c).empty());
}

TEST_CASE("placement: the least loaded that may take a copy, the first on a tie")
{
    const std::map<int, size_t> load{{1, 4}, {2, 2}, {3, 2}, {4, 0}};
    const auto all = [](const auto& e) -> std::optional<size_t> { return e.second; };
    REQUIRE(cl::least_loaded(load, all));
    CHECK(cl::least_loaded(load, all)->first == 4);
    const auto* tie = cl::least_loaded(load, [](const auto& e) -> std::optional<size_t> {
        return e.first == 4 ? std::nullopt : std::optional<size_t>(e.second);
    });
    REQUIRE(tie);
    CHECK(tie->first == 2);
    CHECK(cl::least_loaded(load, [](const auto&) -> std::optional<size_t> { return std::nullopt; }) == nullptr);
}

TEST_CASE("placement: a balance stops within a tenth of the mean, and a move never passes the gap")
{
    CHECK(cl::balanced(105, 95, 100));
    CHECK_FALSE(cl::balanced(106, 95, 100));
    // A tenth of little is nothing, so a slack holds small loads still.
    CHECK_FALSE(cl::balanced(8, 0, 4));
    CHECK(cl::balanced(8, 0, 4, 64));
    // 100 and 40: a weight of 30 meets in the middle, 31 would pass it, 0 moves nothing.
    CHECK(cl::closes_gap(100, 70, 70));
    CHECK_FALSE(cl::closes_gap(100, 69, 71));
    CHECK_FALSE(cl::closes_gap(100, 100, 40));
}

TEST_CASE("a rebalance leaves nodes within a tenth of the mean alone, and never trades a replica back")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 1024, 1000));
    // a holds 500M and b 460M: 40M apart, under a tenth of their mean.
    s.apply(declare("w1", 1, "server", sized("500M", "0.1")));
    s.apply(declare("w2", 1, "server", sized("460M", "0.1")));
    s.apply(place("w1", 1));
    s.apply(place("w2", 2));
    CHECK(cl::rebalance_moves(s, {1, 2}).empty());
    // One big replica beside an empty node: moving it would only swap the two, so it stays.
    cl::state t;
    t.apply(node_info(1, "a", 1024, 1000));
    t.apply(node_info(2, "b", 1024, 1000));
    t.apply(declare("big", 1, "server", sized("768M", "0.1")));
    t.apply(place("big", 1));
    CHECK(cl::rebalance_moves(t, {1, 2}).empty());
}

TEST_CASE("a mail is bound to its node, unless its spool is shared through its storage")
{
    CHECK(cl::class_of("mail", {"-p", "25"}) == cl::placement_class::bound);
    CHECK(cl::class_of("mail", {"-p", "25", "--storage", "st", "--spool-shared"}) == cl::placement_class::data_cluster);
    CHECK(cl::refusal(declare("post", 1, "mail", {"-p", "25", "--storage", "st", "--spool-shared"})).empty());
}

TEST_CASE("a scale outside the range a runtime scales itself in is refused, and never applied")
{
    cl::state s;
    cl::command c = declare("web", 1);
    c.sp.replicas_min = 1;
    c.sp.replicas_max = 3;
    REQUIRE(s.apply(c));
    CHECK(cl::conflict(s, resize("web", 4)).find("between 1 and 3") != std::string::npos);
    CHECK(cl::conflict(s, resize("web", 2)).empty());
    // A command already in a log: the state stays one its own snapshot reads back.
    CHECK_FALSE(s.apply(resize("web", 4)));
    cl::state back;
    REQUIRE(cl::decode(cl::encode(s), back));
    CHECK(back == s);
}

// ─── cluster edit and cluster plan ──────────────────────────────────────────

namespace {

cl::command edit(const std::string& name, const std::vector<std::string>& args, uint32_t replicas, const std::string& type = "server")
{
    cl::command c;
    c.op   = cl::op::edit;
    c.name = name;
    c.sp   = cl::spec{type, args, replicas};
    return c;
}

cl::command refresh(const std::string& name, cl::node_id n)
{
    cl::command c;
    c.op   = cl::op::refresh;
    c.name = name;
    c.node = n;
    return c;
}

cl::command ready(const std::string& name, cl::node_id n, bool up = true)
{
    cl::command c;
    c.op   = cl::op::ready;
    c.name = name;
    c.node = n;
    c.up   = up;
    return c;
}

}   // namespace

TEST_CASE("an edit keeps each replica on its old flags until the leader refreshes it, one at a time")
{
    const std::vector<std::string> old_args = {"-p", "8080"}, new_args = {"-p", "9090"};
    cl::state s;
    s.apply(declare("api", 3, "server", old_args));
    for (cl::node_id n : {1, 2, 3})
    {
        s.apply(place("api", n));
        s.apply(ready("api", n));
    }
    CHECK(cl::conflict(s, edit("nope", new_args, 3)) == "cluster runtime not found: nope");
    CHECK(cl::conflict(s, edit("api", new_args, 3, "proxy")).find("keeps the type") != std::string::npos);
    CHECK(cl::conflict(s, edit("api", old_args, 3)) == "api already runs with these flags");
    CHECK(cl::conflict(s, edit("api", new_args, 3)).empty());

    REQUIRE(s.apply(edit("api", new_args, 3)));
    CHECK(s.specs.at("api").args == new_args);
    REQUIRE(s.stale.count("api"));
    CHECK(s.stale.at("api").size() == 3);
    for (cl::node_id n : {1, 2, 3})
        CHECK(s.args_on("api", n) == old_args);

    // The first goes at once, and the next only once it is back and ready on the new flags.
    REQUIRE(cl::refreshes(s, {1, 2, 3}) == std::vector<cl::command>{refresh("api", 1)});
    REQUIRE(s.apply(refresh("api", 1)));
    CHECK(s.args_on("api", 1) == new_args);
    CHECK(s.args_on("api", 2) == old_args);
    CHECK(!s.ready.at("api").count(1));
    CHECK(cl::refreshes(s, {1, 2, 3}).empty());
    // A node that is down is not waited for, and not refreshed.
    CHECK(cl::refreshes(s, {2, 3}) == std::vector<cl::command>{refresh("api", 2)});
    s.apply(ready("api", 1));
    CHECK(cl::refreshes(s, {1, 2, 3}) == std::vector<cl::command>{refresh("api", 2)});
    CHECK(!s.apply(refresh("api", 1)));

    // Through the snapshot while it rolls, as version 4, and back to version 3 once it is done.
    cl::state t;
    REQUIRE(cl::decode(cl::encode(s), t));
    CHECK(t == s);
    CHECK(static_cast<uint8_t>(cl::encode(s)[1]) == 4);

    // A replica moved away is placed again on the new flags, and so is no longer waited on.
    s.apply(place("api", 2, false));
    CHECK(s.stale.at("api").size() == 1);
    s.apply(refresh("api", 3));
    CHECK(s.stale.empty());
    CHECK(static_cast<uint8_t>(cl::encode(s)[1]) == 3);
    REQUIRE(cl::decode(cl::encode(s), t));
    CHECK(t == s);

    // An edit back to what a replica still runs leaves that replica where it is.
    s.apply(edit("api", {"-p", "7070"}, 3));
    s.apply(refresh("api", 1));
    s.apply(edit("api", new_args, 3));
    CHECK(s.stale.at("api").size() == 1);
    CHECK(s.stale.at("api").count(1));
    CHECK(s.args_on("api", 1) == std::vector<std::string>{"-p", "7070"});
    s.apply(drop("api"));
    CHECK(s.stale.empty());
}

TEST_CASE("an edit through the codec, a placement change that restarts nothing, and a cache's primary refreshed last")
{
    cl::command e = edit("api", {"-p", "9090"}, 2);
    e.sp.on = {"a", "b"};
    cl::command back;
    REQUIRE(cl::decode(cl::encode(e), back));
    CHECK(back == e);
    REQUIRE(cl::decode(cl::encode(refresh("api", 7)), back));
    CHECK(back == refresh("api", 7));
    CHECK(!cl::refusal(refresh("api", 0)).empty());
    CHECK(!cl::refusal(edit("api", {"--test"}, 1)).empty());

    cl::state s;
    s.apply(declare("api", 2));
    s.apply(place("api", 1));
    // Only --on changes: the flags each replica runs are the same, so none is made again.
    cl::command on = edit("api", {"-p", "8080"}, 2);
    on.sp.on = {"a"};
    REQUIRE(s.apply(on));
    CHECK(s.stale.empty());

    cl::state c;
    c.apply(cache("db", 3));
    for (cl::node_id n : {1, 2, 3})
    {
        c.apply(place("db", n));
        c.apply(ready("db", n));
    }
    REQUIRE(c.apply(promote("db", 1, 41, 1)));
    REQUIRE(c.apply(edit("db", {"-p", "6301"}, 3, "cache")));
    CHECK(cl::refreshes(c, {1, 2, 3}) == std::vector<cl::command>{refresh("db", 2)});
    c.apply(refresh("db", 2));
    c.apply(ready("db", 2));
    c.apply(refresh("db", 3));
    c.apply(ready("db", 3));
    CHECK(cl::refreshes(c, {1, 2, 3}) == std::vector<cl::command>{refresh("db", 1)});
}

TEST_CASE("a plan is worked out on a copy: where each step would place, what it refuses and what fits nowhere")
{
    cl::state s;
    s.apply(node_info(1, "a", 1024, 1000));
    s.apply(node_info(2, "b", 2048, 1000));
    s.apply(declare("api", 1, "server", sized("256M", "0.25")));
    apply_all(s, cl::plan(s, {1, 2}));
    const cl::state before = s;

    std::vector<cl::preview_step> steps(5);
    steps[0].commands = {declare("ws", 2, "server", sized("256M", "0.25"))};
    steps[1].commands = {declare("api", 1)};
    steps[2].commands = {declare("big", 1, "server", sized("4G", "0.25"))};
    steps[3].commands = {resize("api", 2)};
    steps[4].refused  = "the flags were refused";
    const cl::preview p = cl::preview_of(s, {1, 2}, steps);
    CHECK(s == before);
    REQUIRE(p.steps.size() == 5);
    CHECK(p.steps[0].empty());
    CHECK(p.steps[1] == "cluster runtime already exists: api");
    CHECK(p.steps[2].empty());
    CHECK(p.steps[3].empty());
    CHECK(p.steps[4] == "the flags were refused");

    std::map<std::string, cl::preview_runtime> by;
    for (const cl::preview_runtime& r : p.runtimes)
        by[r.name] = r;
    REQUIRE(by.count("ws"));
    CHECK(by["ws"].created);
    CHECK(by["ws"].after == std::vector<cl::node_id>{1, 2});
    REQUIRE(by.count("big"));
    CHECK(by["big"].after.empty());
    CHECK(!by["big"].why.empty());
    REQUIRE(by.count("api"));
    CHECK(by["api"].after.size() == 2);
    CHECK(by["api"].before.size() == 1);

    // What the leader would really do with the same commands is what the preview said.
    cl::state real = s;
    for (size_t i = 0; i < 4; ++i)
        for (const cl::command& c : steps[i].commands)
            if (cl::refusal(c).empty() && cl::conflict(real, c).empty())
                real.apply(c);
    for (int round = 0; round < 8; ++round)
        apply_all(real, cl::plan(real, {1, 2}));
    CHECK(owners_of(real, "ws") == std::set<cl::node_id>(by["ws"].after.begin(), by["ws"].after.end()));
    CHECK(owners_of(real, "api") == std::set<cl::node_id>(by["api"].after.begin(), by["api"].after.end()));

    // A drain in a plan says what leaves the node once replaced.
    std::vector<cl::preview_step> d(1);
    d[0].commands = {drain(1)};
    const cl::preview q = cl::preview_of(real, {1, 2}, d);
    bool leaves = false;
    for (const cl::preview_runtime& r : q.runtimes)
        leaves = leaves || std::find(r.leaving.begin(), r.leaving.end(), 1) != r.leaving.end();
    CHECK(leaves);
}
