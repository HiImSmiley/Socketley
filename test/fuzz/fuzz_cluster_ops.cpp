// Fuzz: the fleet's state machine under any order of its operations.  The input is a list of steps, each a few
// bytes that pick an operation -- a node saying what it has, a runtime made, scaled or removed, a drain, an undrain,
// a replica ready or not, a rollout step, a move -- and its arguments from small sets, so the sequences meet each
// other often.  Every step the state takes is checked against what a node must never see:
//
//   * a snapshot that does not come back from its own bytes as the same state
//   * a plan that differs when it is asked twice of the same state, so two nodes would not agree
//   * a plan that places a replica on a drained node, or past a node's RAM or cores where every node said what it has
//   * a plan that proposes a command refusal() refuses, or leaves a runtime with more owners than replicas
//   * a rebalance that moves a replica of a bound type, one pinned with --on or --replicas all, or a primary
#include "fuzz_common.h"
#include "shared/cluster/cluster_state.h"

#include <set>
#include <string>
#include <vector>

namespace cl = socketley::cluster;

namespace {

struct reader
{
    const uint8_t* p;
    size_t n;
    uint8_t next() { return n ? (--n, *p++) : 0; }
    bool more() const { return n != 0; }
};

const char* const names[] = {"api", "web", "db", "post", "ns"};
const char* const types[] = {"server", "web", "cache", "mail", "dns"};

std::vector<std::string> args_of(reader& r, const char* type)
{
    std::vector<std::string> a = {"-p", std::to_string(8000 + r.next() % 8)};
    const uint8_t f = r.next();
    if (f & 1)
        a.insert(a.end(), {"--memory", std::to_string(64 << (f >> 5 & 3)) + "M"});
    if (f & 2)
        a.insert(a.end(), {"--cpu", f & 4 ? "0.5" : "2"});
    if (std::string_view(type) == "mail" && (f & 64))
        a.insert(a.end(), {"--storage", "st", "--spool-shared"});
    if (std::string_view(type) == "dns" && (f & 64))
        a.insert(a.end(), {"--recursion", "lan"});
    return a;
}

cl::command step(reader& r, const cl::state& s)
{
    cl::command c;
    const uint8_t k = r.next() % 12;
    const cl::node_id node = 1 + r.next() % 4;
    c.name = names[r.next() % 5];
    switch (k)
    {
    case 0:
        c.op = cl::op::node_info;
        c.node = node;
        c.rec.name = std::string(1, static_cast<char>('a' + node - 1));
        c.rec.version = r.next() & 1 ? "0.2.2" : "0.2.1";
        c.rec.ram = static_cast<uint64_t>(256 + 256 * (r.next() % 8)) << 20;
        c.rec.cpu = 500 * (1 + r.next() % 6);
        c.rec.zone = r.next() & 1 ? "z1" : "z2";
        break;
    case 1:
    {
        c.op = cl::op::create;
        const char* type = types[r.next() % 5];
        c.sp = cl::spec{type, args_of(r, type), static_cast<uint32_t>(1 + r.next() % 3)};
        const uint8_t f = r.next();
        if (f & 1)
            c.sp.every = true;
        if (f & 2)
            c.sp.spread = true;
        if (f & 4)
            c.sp.near = names[f >> 4 & 3];
        if (f & 8)
            c.sp.on = {f & 64 ? "a" : "b"};
        if (f & 128)
        {
            c.sp.replicas_min = c.sp.replicas;
            c.sp.replicas_max = c.sp.replicas + 2;
        }
        break;
    }
    case 2:
        c.op = cl::op::scale;
        c.sp.replicas = 1 + r.next() % 4;
        break;
    case 3:
        c.op = cl::op::remove;
        break;
    case 4:
        c.op = cl::op::drain;
        c.node = node;
        c.rec.force = r.next() & 1;
        break;
    case 5:
        c.op = cl::op::undrain;
        c.node = node;
        break;
    case 6:
        c.op = cl::op::ready;
        c.node = node;
        c.up = r.next() & 1;
        break;
    case 7:
        c.op = cl::op::move;
        c.node = node;
        break;
    case 8:
        c.op = cl::op::rollout;
        c.roll = s.rollout;
        c.roll.version = "0.2.2";
        c.roll.source = "binary:/usr/bin/socketley";
        c.roll.order = {1, 2, 3, 4};
        c.roll.at = r.next() % 5;
        c.roll.now = static_cast<cl::rollout_record::step>(r.next() % 6);
        break;
    case 9:
    {
        // An edit keeps the type and, given no count, the count; a name not there is what conflict() refuses.
        c.op = cl::op::edit;
        const auto it = s.specs.find(c.name);
        const char* type = types[r.next() % 5];
        const std::string kept = it != s.specs.end() ? it->second.type : type;
        c.sp = cl::spec{kept, args_of(r, kept.c_str()), it != s.specs.end() ? it->second.replicas : 1u};
        if (it != s.specs.end())
        {
            c.sp.replicas_min = it->second.replicas_min;
            c.sp.replicas_max = it->second.replicas_max;
            c.sp.spread = it->second.spread;
            c.sp.near = it->second.near;
            c.sp.on = it->second.on;
            c.sp.every = it->second.every;
        }
        break;
    }
    case 10:
        c.op = cl::op::refresh;
        c.node = node;
        break;
    default:
        c.op = cl::op::promote;
        c.node = node;
        c.incarnation = 1 + r.next() % 3;
        c.epoch = 1 + r.next() % 4;
        break;
    }
    return c;
}

void check(const cl::state& s)
{
    const std::string bytes = cl::encode(s);
    cl::state back;
    FUZZ_CHECK(cl::decode(bytes, back) && back == s, "a snapshot did not come back as the same state");
    FUZZ_CHECK(cl::encode(back) == bytes, "a snapshot read back is written as other bytes");

    const std::vector<cl::node_id> live = {1, 2, 3, 4};
    const cl::ready_set ready = cl::ready_of(s);
    const std::vector<cl::command> p = cl::plan(s, live, ready);
    FUZZ_CHECK(cl::plan(s, live, ready) == p, "a plan asked twice of one state differs");
    bool by_demand = true;
    for (cl::node_id n : live)
        by_demand = by_demand && s.nodes.count(n);
    cl::state after = s;
    for (const cl::command& c : p)
    {
        FUZZ_CHECK(cl::refusal(c).empty(), "plan() proposed a command that refusal() refuses");
        if (c.op == cl::op::assign)
        {
            FUZZ_CHECK(!after.drained(c.node), "plan() placed a replica on a drained node");
            if (by_demand)
            {
                const cl::node_record& r = after.nodes.at(c.node);
                const cl::demand d = cl::demand_of(after.specs.at(c.name));
                const cl::demand u = after.used(c.node);
                FUZZ_CHECK(u.ram + d.ram <= r.ram && u.cpu + d.cpu <= r.cpu, "plan() placed a replica past a node's RAM or cores");
            }
        }
        after.apply(c);
    }
    // A replica that leaves once replaced (a drained node's, a moved one's) stays beside its replacement until then.
    for (const auto& [name, sp] : after.specs)
    {
        size_t staying = 0;
        if (auto o = after.owners.find(name); o != after.owners.end())
            for (cl::node_id n : o->second)
                staying += !after.drained(n) && !after.leaving.count({name, n}) ? 1 : 0;
        FUZZ_CHECK(sp.every || staying <= sp.replicas, "a plan left a runtime with more replicas staying than it asks for");
    }

    // A replica on old flags is one the runtime has on a node, and its flags are not the runtime's.
    for (const auto& [name, olds] : s.stale)
    {
        const auto sp = s.specs.find(name);
        FUZZ_CHECK(sp != s.specs.end(), "old flags are kept for a runtime that does not exist");
        for (const auto& [n, args] : olds)
        {
            FUZZ_CHECK(s.owners.count(name) && s.owners.at(name).count(n), "old flags are kept for a node that holds no replica");
            FUZZ_CHECK(args != sp->second.args, "old flags are kept that are the runtime's own");
        }
    }
    std::set<std::string> refreshed;
    for (const cl::command& c : cl::refreshes(s, live))
    {
        FUZZ_CHECK(c.op == cl::op::refresh && cl::refusal(c).empty() && cl::conflict(s, c).empty(),
                   "refreshes() proposed what a leader would refuse");
        FUZZ_CHECK(s.stale.count(c.name) && s.stale.at(c.name).count(c.node), "refreshes() freed a replica that is not stale");
        FUZZ_CHECK(refreshed.insert(c.name).second, "refreshes() freed two replicas of one runtime at once");
    }

    for (const cl::command& m : cl::rebalance_moves(s, live))
    {
        FUZZ_CHECK(m.op == cl::op::move, "a rebalance proposed something other than a move");
        const auto sp = s.specs.find(m.name);
        FUZZ_CHECK(sp != s.specs.end(), "a rebalance moved a runtime that does not exist");
        FUZZ_CHECK(!sp->second.every && sp->second.on.empty(), "a rebalance moved a replica pinned to its nodes");
        FUZZ_CHECK(cl::class_of(sp->second.type, sp->second.args) != cl::placement_class::bound,
                   "a rebalance moved a replica of a bound type");
        FUZZ_CHECK(!s.primaries.count(m.name), "a rebalance moved a cache's primary");
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    reader r{data, size};
    cl::state s;
    for (int i = 0; i < 64 && r.more(); ++i)
    {
        const cl::command c = step(r, s);
        // What a leader proposes, so only what refusal() and conflict() let through is applied.
        if (!cl::refusal(c).empty() || !cl::conflict(s, c).empty())
            continue;
        cl::command back;
        FUZZ_CHECK(cl::decode(cl::encode(c), back) && back == c, "a command did not survive its own codec");
        s.apply(c);
        check(s);
        // Now and then a leader's tick: what plan() and refreshes() propose is applied, so replicas exist to edit.
        const uint8_t tick = r.next();
        if (tick & 1)
            for (const cl::command& p : cl::plan(s, {1, 2, 3, 4}, cl::ready_of(s)))
                if (cl::conflict(s, p).empty())
                    s.apply(p);
        if (tick & 2)
            for (const cl::command& p : cl::refreshes(s, {1, 2, 3, 4}))
                s.apply(p);
        if (tick & 3)
            check(s);
    }
    return 0;
}
