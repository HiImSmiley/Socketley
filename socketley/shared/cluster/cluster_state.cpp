#include "cluster_state.h"
#include "placement.h"

#include "../util/byte_codec.h"
#include "../runtime/runtime_name.h"
#include "../runtime/limit_values.h"

#include <algorithm>
#include <cctype>
#include <functional>
#include <tuple>

namespace socketley::cluster
{

namespace {

// A cluster with more runtimes than this is refused, so a snapshot and a full log replay stay a bounded size.
constexpr size_t max_specs = 1024;

// Version 3 adds the nodes and a spec's --replicas all and --on; version 2 is still read.
constexpr uint8_t state_version = 4;
constexpr char    state_tag     = 'S';
// The most nodes a state keeps a record of, far above any fleet, so a snapshot stays bounded.
constexpr size_t  max_nodes     = 1024;
constexpr size_t  max_on        = 64;

void put_rollout(bytes::writer& w, const rollout_record& r)
{
    w.bytes(r.version);
    w.bytes(r.source);
    w.bytes(r.sha256);
    w.ids(std::vector<uint64_t>(r.order.begin(), r.order.end()));
    w.u32(r.at);
    w.u8(static_cast<uint8_t>(r.now));
    w.bytes(r.why);
    w.u8(static_cast<uint8_t>(r.stopped_at));
    w.bytes(r.previous);
    w.bytes(r.previous_source);
    w.bytes(r.previous_sha256);
}

bool get_rollout(bytes::reader& r, rollout_record& out)
{
    std::vector<uint64_t> order;
    uint8_t now = 0, stopped = 0;
    if (!r.bytes(out.version, 64) || !r.bytes(out.source, 4096) || !r.bytes(out.sha256, 64) || !r.ids(order) || !r.u32(out.at)
        || !r.u8(now) || !r.bytes(out.why, 1024) || !r.u8(stopped) || !r.bytes(out.previous, 64)
        || !r.bytes(out.previous_source, 4096) || !r.bytes(out.previous_sha256, 64))
        return false;
    if (now > static_cast<uint8_t>(rollout_record::step::done) || stopped > static_cast<uint8_t>(rollout_record::step::done)
        || order.size() > 1024 || out.at > order.size())
        return false;
    out.order.assign(order.begin(), order.end());
    out.now        = static_cast<rollout_record::step>(now);
    out.stopped_at = static_cast<rollout_record::step>(stopped);
    return true;
}

void put_record(bytes::writer& w, const node_record& r)
{
    w.bytes(r.name);
    w.bytes(r.version);
    w.u64(r.ram);
    w.u32(r.cpu);
    w.flag(r.drain);
    w.flag(r.force);
    w.bytes(r.zone);
}

bool get_record(bytes::reader& r, node_record& out)
{
    return r.bytes(out.name, max_name) && r.bytes(out.version, 64) && r.u64(out.ram) && r.u32(out.cpu) && r.flag(out.drain)
        && r.flag(out.force) && r.bytes(out.zone, max_name);
}

// The value after the last `flag` in the args, as the flag parser takes the last one.
std::string last_value(const std::vector<std::string>& args, std::string_view flag)
{
    std::string v;
    for (size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == flag)
            v = args[i + 1];
    return v;
}

bool has_flag(const std::vector<std::string>& args, std::string_view flag)
{
    return std::find(args.begin(), args.end(), flag) != args.end();
}

bool control_free(std::string_view s)
{
    for (unsigned char c : s)
        if (c < 0x20 || c == 0x7f)
            return false;
    return true;
}

void put_args(bytes::writer& w, const std::vector<std::string>& args)
{
    w.u32(static_cast<uint32_t>(args.size()));
    for (const std::string& a : args)
        w.bytes(a);
}

// The count is capped before anything is reserved, and the sum by refusal() once the command is whole.
bool get_args(bytes::reader& r, std::vector<std::string>& args)
{
    uint32_t n = 0;
    if (!r.u32(n) || n > max_arg_count)
        return false;
    args.resize(n);
    for (std::string& a : args)
        if (!r.bytes(a, max_args))
            return false;
    return true;
}

// Whether a spec carries anything past its type, flags and count, which an older log never does.
bool extended(const spec& sp)
{
    return sp.every || !sp.on.empty() || sp.replicas_max || sp.replicas_min || sp.spread || !sp.near.empty();
}

void put_extension(bytes::writer& w, const spec& sp)
{
    w.flag(sp.every);
    put_args(w, sp.on);
    w.u32(sp.replicas_max);
    w.u32(sp.replicas_min);
    w.flag(sp.spread);
    w.bytes(sp.near);
}

bool get_extension(bytes::reader& r, spec& sp)
{
    return r.flag(sp.every) && get_args(r, sp.on) && r.u32(sp.replicas_max) && r.u32(sp.replicas_min) && r.flag(sp.spread)
        && r.bytes(sp.near, max_name);
}

}   // namespace

// The characters a command line carries unquoted, so a node name with a space in it cannot split one argument in two.
std::string node_label(std::string_view name)
{
    std::string out;
    for (unsigned char c : name)
        out += (std::isalnum(c) || c == '-' || c == '_' || c == '.') ? static_cast<char>(c) : '_';
    return out;
}

node_id label_holder(const std::map<node_id, std::string>& names, node_id id, std::string_view name)
{
    const std::string label = node_label(name);
    for (const auto& [other, theirs] : names)
        if (other != id && node_label(theirs) == label)
            return other;
    return 0;
}

// ─── commands ───

placement_class class_of(std::string_view type, const std::vector<std::string>& args)
{
    if (type == "cache" || type == "db" || type == "stream" || type == "search" || type == "metrics")
        return placement_class::data_cluster;
    if (type == "storage")
        return has_flag(args, "--nodes") ? placement_class::data_cluster : placement_class::bound;
    // Mail's spool is on its disk, unless it keeps it in its storage runtime too, which the node it moves to reads.
    if (type == "mail")
        return has_flag(args, "--spool-shared") ? placement_class::data_cluster : placement_class::bound;
    // A resolver for the LAN answers on the machine's own address, and a mesh node is the machine.
    if (type == "mesh")
        return placement_class::bound;
    if (type == "dns")
    {
        const std::string r = last_value(args, "--recursion");
        if (has_flag(args, "--mdns") || (!r.empty() && r != "local"))
            return placement_class::bound;
        return has_flag(args, "--zone") || has_flag(args, "--zones") ? placement_class::data_cluster : placement_class::stateless;
    }
    if (type == "idp" || type == "sync")
        return placement_class::bound;
    return placement_class::stateless;
}

const char* step_name(rollout_record::step s)
{
    switch (s)
    {
    case rollout_record::step::none:     return "none";
    case rollout_record::step::draining: return "draining";
    case rollout_record::step::updating: return "updating";
    case rollout_record::step::gating:   return "gating";
    case rollout_record::step::halted:   return "halted";
    case rollout_record::step::done:     return "done";
    }
    return "none";
}

const char* class_name(placement_class c)
{
    switch (c)
    {
    case placement_class::stateless:    return "stateless";
    case placement_class::data_cluster: return "data cluster";
    case placement_class::bound:        return "bound";
    }
    return "stateless";
}

std::string type_refusal(const spec& sp)
{
    // Any type the nodes know, a registered one too, which each node's own create judges; here only its spelling.
    if (sp.type.empty() || sp.type.size() > 16
        || !std::all_of(sp.type.begin(), sp.type.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; }))
        return "not a runtime type: " + sp.type;
    if (class_of(sp.type, sp.args) == placement_class::bound && !sp.every && sp.on.empty())
        return "a " + sp.type + " runtime like this one is tied to the machine it runs on (its data or its address), so it "
               "is never moved: give it --replicas all or --on <nodes>";
    return {};
}

std::vector<std::string> without_limits(const std::vector<std::string>& args)
{
    std::vector<std::string> out;
    for (size_t i = 0; i < args.size(); ++i)
    {
        if ((args[i] == "--memory" || args[i] == "--cpu") && i + 1 < args.size())
        {
            ++i;
            continue;
        }
        out.push_back(args[i]);
    }
    return out;
}

demand demand_of(const spec& sp)
{
    demand d;
    std::string err;
    uint64_t bytes = 0;
    uint32_t milli = 0;
    if (const std::string m = last_value(sp.args, "--memory"); !m.empty() && m != "max" && cgroup::parse_memory(m, bytes, err))
        d.ram = bytes;
    if (const std::string c = last_value(sp.args, "--cpu"); !c.empty() && c != "max" && cgroup::parse_cpu(c, milli, err))
        d.cpu = milli;
    // Without a limit, what the type is planned with: its data's own bound and some room for its connections.
    constexpr uint64_t mb = 1ull << 20;
    const bool heavy = sp.type == "storage" || sp.type == "db" || sp.type == "stream" || sp.type == "search" || sp.type == "mail";
    if (d.ram == 0)
    {
        size_t data = 0;
        if (sp.type == "cache" || sp.type == "dns")
            if (!parse_size_suffix(last_value(sp.args, "--maxmemory"), data))
                data = sp.type == "dns" ? 64 * mb : 0;
        d.ram = (heavy ? 256 * mb : 64 * mb) + data;
    }
    if (d.cpu == 0)
        d.cpu = heavy ? 500 : 250;
    return d;
}

std::string cache_flags_refusal(const std::vector<std::string>& args)
{
    bool has_port = false;
    for (size_t i = 0; i < args.size(); ++i)
    {
        const std::string& a = args[i];
        if (a == "-p")
        {
            has_port = i + 1 < args.size();
            continue;
        }
        if (a == "--replicate" || a == "--cluster-replica")
            return a + " is the cluster's to set: it makes one replica the primary and the others its followers";
        if (a == "--listen")
            return "--listen is a unix socket, and the followers of a cache dial its -p port to replicate";
        if (a == "--shards")
            return "a sharded cache cannot be replicated, so it cannot be a cluster cache";
        if (a == "--tls")
            return "replication is not encrypted, so a cache that terminates TLS cannot be a cluster cache";
    }
    return has_port ? std::string() : "a cluster cache needs -p <port>: its followers dial it to replicate";
}

std::string refusal(const command& c)
{
    // A node's commands name a node and no runtime.
    const bool about_node = c.op == op::node_info || c.op == op::drain || c.op == op::undrain || c.op == op::rollout;
    if (about_node ? !c.name.empty() : !valid_runtime_name(c.name))
        return "invalid runtime name: " + c.name;

    switch (c.op)
    {
    case op::create:
    case op::edit:
    {
        if (std::string why = type_refusal(c.sp); !why.empty())
            return why;
        if (c.sp.on.size() > max_on)
            return "--on names more than " + std::to_string(max_on) + " nodes";
        if (c.sp.replicas_max && (c.sp.every || c.sp.replicas_max <= c.sp.replicas_min || c.sp.replicas_max > max_replicas
                                  || c.sp.replicas < c.sp.replicas_min || c.sp.replicas > c.sp.replicas_max))
            return "--replicas <n>..<max> takes two counts, the first below the second, at most " + std::to_string(max_replicas);
        if (!c.sp.near.empty() && !valid_runtime_name(c.sp.near))
            return "--near names a runtime: " + c.sp.near;
        for (const std::string& n : c.sp.on)
            if (n.empty() || n != node_label(n))
                return "--on takes node names of letters, digits, '-', '_' and '.': " + n;
        if (c.sp.args.size() > max_arg_count)
            return "more than " + std::to_string(max_arg_count) + " flags";
        size_t bytes = 0;
        for (const std::string& a : c.sp.args)
        {
            bytes += a.size();
            if (a.empty())
                return "a flag is empty";
            if (!control_free(a))
                return "the flags carry a control character";
            if (a == "--test")
                return "--test would leave every replica a dry run";
        }
        if (bytes > max_args)
            return "the flags are longer than " + std::to_string(max_args) + " bytes";
        if (c.sp.type == "cache")
            if (std::string why = cache_flags_refusal(c.sp.args); !why.empty())
                return why;
        [[fallthrough]];
    }
    case op::scale:
        if (c.sp.replicas < 1 || c.sp.replicas > max_replicas)
            return "replicas must be between 1 and " + std::to_string(max_replicas);
        return {};
    case op::remove:
        return {};
    case op::assign:
    case op::unassign:
    case op::refresh:
        return c.node == 0 ? "node 0 is not a node" : std::string();
    case op::promote:
        if (c.node == 0)
            return "node 0 is not a node";
        if (c.incarnation == 0)
            return "incarnation 0 is not a replica";
        return c.epoch == 0 ? "epoch 0 is nobody's" : std::string();
    case op::node_info:
    case op::drain:
    case op::undrain:
    case op::ready:
    case op::move:
        return c.node == 0 ? "node 0 is not a node" : std::string();
    case op::rollout:
        if (c.roll.version.empty() && c.roll.now != rollout_record::step::none)
            return "an update names the version it installs";
        if (c.roll.active() && c.roll.at >= c.roll.order.size())
            return "an update in progress is at one of its nodes";
        if (!c.roll.source.empty() && !c.roll.source.starts_with("binary:") && !c.roll.source.starts_with("deb:")
            && c.roll.source != "release")
            return "an update installs binary:<path>, deb:<path> or a release";
        return {};
    }
    return "unknown command";
}

std::string encode(const command& c)
{
    bytes::writer w;
    w.u8(static_cast<uint8_t>(command_tag));
    w.u8(static_cast<uint8_t>(c.op));
    w.bytes(c.name);
    switch (c.op)
    {
    case op::create:
    case op::edit:
        w.bytes(c.sp.type);
        put_args(w, c.sp.args);
        w.u32(c.sp.replicas);
        // Only when set, so a spec of before reads the same and an older log stays byte for byte what it was.
        if (extended(c.sp))
            put_extension(w, c.sp);
        break;
    case op::scale:
        w.u32(c.sp.replicas);
        break;
    case op::remove:
        break;
    case op::assign:
    case op::unassign:
    case op::refresh:
        w.u64(c.node);
        break;
    case op::promote:
        w.u64(c.node);
        w.u64(c.incarnation);
        w.u64(c.epoch);
        break;
    case op::node_info:
        w.u64(c.node);
        put_record(w, c.rec);
        break;
    case op::drain:
        w.u64(c.node);
        w.flag(c.rec.force);
        break;
    case op::undrain:
        w.u64(c.node);
        break;
    case op::ready:
        w.u64(c.node);
        w.flag(c.up);
        break;
    case op::rollout:
        put_rollout(w, c.roll);
        break;
    case op::move:
        w.u64(c.node);
        break;
    }
    return w.take();
}

bool is_command(std::string_view data)
{
    return !data.empty() && data[0] == command_tag;
}

bool decode(std::string_view data, command& out)
{
    bytes::reader r(data);
    uint8_t tag = 0, o = 0;
    if (!r.u8(tag) || tag != static_cast<uint8_t>(command_tag) || !r.u8(o) || o < 1
        || o > static_cast<uint8_t>(op::refresh))
        return false;
    command c;
    c.op = static_cast<op>(o);
    if (!r.bytes(c.name, max_name))
        return false;
    switch (c.op)
    {
    case op::create:
    case op::edit:
        if (!r.bytes(c.sp.type, 16) || !get_args(r, c.sp.args) || !r.u32(c.sp.replicas))
            return false;
        if (r.left() != 0 && (!get_extension(r, c.sp) || !extended(c.sp)))
            return false;
        break;
    case op::scale:
        if (!r.u32(c.sp.replicas))
            return false;
        break;
    case op::remove:
        break;
    case op::assign:
    case op::unassign:
    case op::refresh:
        if (!r.u64(c.node))
            return false;
        break;
    case op::promote:
        if (!r.u64(c.node) || !r.u64(c.incarnation) || !r.u64(c.epoch))
            return false;
        break;
    case op::node_info:
        if (!r.u64(c.node) || !get_record(r, c.rec) || c.rec.drain || c.rec.force)
            return false;
        break;
    case op::drain:
        if (!r.u64(c.node) || !r.flag(c.rec.force))
            return false;
        break;
    case op::undrain:
        if (!r.u64(c.node))
            return false;
        break;
    case op::ready:
        if (!r.u64(c.node) || !r.flag(c.up))
            return false;
        break;
    case op::rollout:
        if (!get_rollout(r, c.roll))
            return false;
        break;
    case op::move:
        if (!r.u64(c.node))
            return false;
        break;
    }
    if (r.left() != 0 || !refusal(c).empty())
        return false;
    out = std::move(c);
    return true;
}

std::vector<std::string> expand_args(const std::vector<std::string>& args, std::string_view node_name)
{
    std::vector<std::string> out;
    for (const std::string& a : args)
        out.push_back(expand_args(a, node_name));
    return out;
}

std::string quote_arg(std::string_view arg)
{
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : arg)
    {
        if (c == '%' || c <= 0x20 || c == 0x7f)
        {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
        else
        {
            out += static_cast<char>(c);
        }
    }
    return out;
}

bool unquote_arg(std::string_view word, std::string& out)
{
    auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    out.clear();
    for (size_t i = 0; i < word.size(); ++i)
    {
        if (word[i] != '%')
        {
            out += word[i];
            continue;
        }
        if (word.size() - i < 3)
            return false;
        const int hi = nib(word[i + 1]);
        const int lo = nib(word[i + 2]);
        if (hi < 0 || lo < 0)
            return false;
        out += static_cast<char>(hi * 16 + lo);
        i += 2;
    }
    return true;
}

std::string expand_args(std::string_view args, std::string_view node_name)
{
    static constexpr std::string_view token = "{node}";
    const std::string who = node_label(node_name);
    std::string out;
    size_t pos = 0;
    for (;;)
    {
        const size_t hit = args.find(token, pos);
        out.append(args.substr(pos, hit == std::string_view::npos ? hit : hit - pos));
        if (hit == std::string_view::npos)
            return out;
        out += who;
        pos = hit + token.size();
    }
}

// ─── the state machine ───

bool state::apply(const command& c)
{
    switch (c.op)
    {
    case op::create:
        if (specs.count(c.name) || specs.size() >= max_specs)
            return false;
        specs[c.name] = c.sp;
        owners[c.name];
        if (c.sp.type == "cache")
            primaries[c.name];
        return true;

    case op::remove:
        primaries.erase(c.name);
        ready.erase(c.name);
        stale.erase(c.name);
        std::erase_if(leaving, [&](const auto& l) { return l.first == c.name; });
        return specs.erase(c.name) + owners.erase(c.name) > 0;

    case op::scale:
    {
        auto it = specs.find(c.name);
        if (it == specs.end() || it->second.replicas == c.sp.replicas)
            return false;
        // Outside a range it scales itself in is a count its own snapshot would refuse, so it is not taken.
        if (it->second.replicas_max && (c.sp.replicas < it->second.replicas_min || c.sp.replicas > it->second.replicas_max))
            return false;
        it->second.replicas = c.sp.replicas;
        return true;
    }

    case op::edit:
    {
        auto it = specs.find(c.name);
        if (it == specs.end() || it->second.type != c.sp.type || it->second == c.sp)
            return false;
        // A replica keeps the flags it runs until the leader refreshes it, and one that already runs the new flags is done.
        if (it->second.args != c.sp.args)
        {
            auto& left = stale[c.name];
            for (node_id n : owners[c.name])
                left.try_emplace(n, it->second.args);
            std::erase_if(left, [&](const auto& e) { return e.second == c.sp.args; });
            if (left.empty())
                stale.erase(c.name);
        }
        it->second = c.sp;
        return true;
    }

    case op::refresh:
    {
        auto st = stale.find(c.name);
        if (st == stale.end() || !st->second.erase(c.node))
            return false;
        if (st->second.empty())
            stale.erase(st);
        // Its replica is made again with the new flags, and serves only once it says so again.
        if (auto r = ready.find(c.name); r != ready.end() && r->second.erase(c.node) && r->second.empty())
            ready.erase(r);
        return true;
    }

    case op::assign:
    {
        auto it = specs.find(c.name);
        if (it == specs.end())
            return false;
        auto& held = owners[c.name];
        // A drain places a replacement before the replica it replaces goes, so an owner that is leaving is not counted.
        size_t going = 0;
        for (node_id n : held)
            going += drained(n) || leaving.count({c.name, n}) ? 1 : 0;
        // A second assign racing the first, from another leader's plan, finds the replicas full and loses.
        if (held.size() >= wanted(c.name) + going)
            return false;
        return held.insert(c.node).second;
    }

    case op::unassign:
    {
        auto it = owners.find(c.name);
        if (it == owners.end() || it->second.erase(c.node) == 0)
            return false;
        if (auto r = ready.find(c.name); r != ready.end() && r->second.erase(c.node) && r->second.empty())
            ready.erase(r);
        leaving.erase({c.name, c.node});
        if (auto st = stale.find(c.name); st != stale.end() && st->second.erase(c.node) && st->second.empty())
            stale.erase(st);
        // A primary that no longer holds a replica leads nothing, and the epoch stays where it was so the next one is above it.
        if (auto p = primaries.find(c.name); p != primaries.end() && p->second.node == c.node)
        {
            p->second.node        = 0;
            p->second.incarnation = 0;
        }
        return true;
    }

    case op::promote:
    {
        auto p = primaries.find(c.name);
        auto o = owners.find(c.name);
        // Two leaders' plans racing each other both name the next epoch, and the second finds it taken.
        if (p == primaries.end() || o == owners.end() || !o->second.count(c.node) || c.epoch != p->second.epoch + 1)
            return false;
        p->second = primary_record{c.node, c.incarnation, c.epoch};
        return true;
    }

    case op::node_info:
    {
        const bool fresh = !nodes.count(c.node);
        if (fresh && nodes.size() >= max_nodes)
            return false;
        node_record& r = nodes[c.node];
        node_record next = c.rec;
        next.drain = r.drain;
        next.force = r.force;
        if (!fresh && r == next)
            return false;
        r = std::move(next);
        return true;
    }

    case op::drain:
    {
        if (!nodes.count(c.node) && nodes.size() >= max_nodes)
            return false;
        node_record& r = nodes[c.node];
        if (r.drain && r.force == c.rec.force)
            return false;
        r.drain = true;
        r.force = c.rec.force;
        return true;
    }

    case op::undrain:
    {
        auto it = nodes.find(c.node);
        if (it == nodes.end() || !it->second.drain)
            return false;
        it->second.drain = false;
        it->second.force = false;
        return true;
    }

    case op::rollout:
        if (rollout == c.roll)
            return false;
        rollout = c.roll;
        return true;

    case op::move:
    {
        auto o = owners.find(c.name);
        if (o == owners.end() || !o->second.count(c.node))
            return false;
        return leaving.emplace(c.name, c.node).second;
    }

    case op::ready:
    {
        // Only an owner's replica can serve, so a word from a node the replica has since moved from changes nothing.
        auto o = owners.find(c.name);
        if (o == owners.end() || !o->second.count(c.node))
            return false;
        if (c.up)
            return ready[c.name].insert(c.node).second;
        auto r = ready.find(c.name);
        if (r == ready.end() || !r->second.erase(c.node))
            return false;
        if (r->second.empty())
            ready.erase(r);
        return true;
    }
    }
    return false;
}

ready_set ready_of(const state& s)
{
    ready_set out;
    for (const auto& [name, held] : s.ready)
        for (node_id n : held)
            out.emplace(name, n);
    return out;
}

demand state::used(node_id n) const
{
    demand d;
    for (const auto& [name, held] : owners)
        if (held.count(n))
            if (auto sp = specs.find(name); sp != specs.end())
            {
                const demand one = demand_of(sp->second);
                d.ram += one.ram;
                d.cpu += one.cpu;
            }
    return d;
}

bool state::drained(node_id n) const
{
    auto it = nodes.find(n);
    return it != nodes.end() && it->second.drain;
}

size_t state::wanted(const std::string& name) const
{
    auto it = specs.find(name);
    if (it == specs.end())
        return 0;
    const spec& sp = it->second;
    if (!sp.every)
        return sp.replicas;
    size_t k = 0;
    for (const auto& [id, r] : nodes)
        if (!r.drain && (sp.on.empty() || std::find(sp.on.begin(), sp.on.end(), node_label(r.name)) != sp.on.end()))
            ++k;
    return k;
}

size_t state::load(node_id n) const
{
    size_t k = 0;
    for (const auto& [name, held] : owners)
        k += held.count(n);
    return k;
}

size_t state::placed(const std::string& name) const
{
    auto it = owners.find(name);
    return it == owners.end() ? 0 : it->second.size();
}

size_t state::missing(const std::string& name) const
{
    const size_t want = wanted(name);
    const size_t have = placed(name);
    return want > have ? want - have : 0;
}

const std::vector<std::string>& state::args_on(const std::string& name, node_id n) const
{
    if (auto st = stale.find(name); st != stale.end())
        if (auto a = st->second.find(n); a != st->second.end())
            return a->second;
    static const std::vector<std::string> none;
    auto sp = specs.find(name);
    return sp == specs.end() ? none : sp->second.args;
}

std::string conflict(const state& s, const command& c)
{
    switch (c.op)
    {
    case op::create:
        if (s.specs.count(c.name))
            return "cluster runtime already exists: " + c.name;
        if (s.specs.size() >= max_specs)
            return "the cluster already holds " + std::to_string(max_specs) + " runtimes";
        return {};
    case op::remove:
    case op::scale:
        if (!s.specs.count(c.name))
            return "cluster runtime not found: " + c.name;
        if (c.op == op::scale && s.specs.at(c.name).replicas == c.sp.replicas)
            return c.name + " already has " + std::to_string(c.sp.replicas) + " replicas";
        if (const spec& sp = s.specs.at(c.name);
            c.op == op::scale && sp.replicas_max && (c.sp.replicas < sp.replicas_min || c.sp.replicas > sp.replicas_max))
            return c.name + " scales itself between " + std::to_string(sp.replicas_min) + " and " +
                   std::to_string(sp.replicas_max) + " replicas; give a count in that range, or create it again with another";
        return {};
    case op::edit:
    {
        auto it = s.specs.find(c.name);
        if (it == s.specs.end())
            return "cluster runtime not found: " + c.name;
        if (it->second.type != c.sp.type)
            return c.name + " is a " + it->second.type + " runtime, and an edit keeps the type";
        if (it->second == c.sp)
            return c.name + " already runs with these flags";
        return {};
    }
    case op::assign:
    case op::unassign:
    case op::promote:
    case op::node_info:
    case op::ready:
    case op::move:
    case op::refresh:
        return {};
    case op::rollout:
        // A new update only once the last one has ended, and a step of one only while it runs.
        if (c.roll.now == rollout_record::step::draining && c.roll.at == 0 && s.rollout.active())
            return "an update to " + s.rollout.version + " is in progress at " + std::to_string(s.rollout.at + 1) + " of "
                 + std::to_string(s.rollout.order.size()) + " nodes";
        return {};
    case op::drain:
        if (s.drained(c.node) && s.nodes.at(c.node).force == c.rec.force)
            return "the node is already being drained";
        return {};
    case op::undrain:
        return s.drained(c.node) ? std::string() : "the node is not drained";
    }
    return {};
}

std::string encode(const state& s)
{
    // Version 2 while nothing of version 3 is held, so a state of before encodes as it did and an older node reads it.
    // Version 4 only while an edit is rolling, for the same reason.
    const bool v4 = !s.stale.empty();
    const bool v3 = v4 || !s.nodes.empty() || !s.ready.empty() || s.rollout.now != rollout_record::step::none || !s.leaving.empty()
                 || std::any_of(s.specs.begin(), s.specs.end(), [](const auto& e) { return extended(e.second); });
    bytes::writer w;
    w.u8(static_cast<uint8_t>(state_tag));
    w.u8(v4 ? 4 : v3 ? 3 : 2);
    w.u32(static_cast<uint32_t>(s.specs.size()));
    for (const auto& [name, sp] : s.specs)
    {
        w.bytes(name);
        w.bytes(sp.type);
        put_args(w, sp.args);
        w.u32(sp.replicas);
        auto it = s.owners.find(name);
        const std::vector<uint64_t> held = it == s.owners.end() ? std::vector<uint64_t>{}
                                                                : std::vector<uint64_t>(it->second.begin(), it->second.end());
        w.ids(held);
        auto p = s.primaries.find(name);
        const primary_record lead = p == s.primaries.end() ? primary_record{} : p->second;
        w.u64(lead.node);
        w.u64(lead.incarnation);
        w.u64(lead.epoch);
        if (!v3)
            continue;
        put_extension(w, sp);
        auto rd = s.ready.find(name);
        w.ids(rd == s.ready.end() ? std::vector<uint64_t>{} : std::vector<uint64_t>(rd->second.begin(), rd->second.end()));
    }
    if (!v3)
        return w.take();
    w.u32(static_cast<uint32_t>(s.nodes.size()));
    for (const auto& [id, r] : s.nodes)
    {
        w.u64(id);
        put_record(w, r);
    }
    put_rollout(w, s.rollout);
    w.u32(static_cast<uint32_t>(s.leaving.size()));
    for (const auto& [name, n] : s.leaving)
    {
        w.bytes(name);
        w.u64(n);
    }
    if (!v4)
        return w.take();
    size_t pairs = 0;
    for (const auto& e : s.stale)
        pairs += e.second.size();
    w.u32(static_cast<uint32_t>(pairs));
    for (const auto& [name, left] : s.stale)
        for (const auto& [n, args] : left)
        {
            w.bytes(name);
            w.u64(n);
            put_args(w, args);
        }
    return w.take();
}

bool decode(std::string_view data, state& out)
{
    bytes::reader r(data);
    uint8_t tag = 0, version = 0;
    uint32_t n = 0;
    if (!r.u8(tag) || tag != static_cast<uint8_t>(state_tag) || !r.u8(version) || version < 2 || version > state_version
        || !r.u32(n) || n > max_specs)
        return false;
    state s;
    for (uint32_t i = 0; i < n; ++i)
    {
        command c;
        c.op = op::create;
        std::vector<uint64_t> held;
        primary_record lead;
        if (!r.bytes(c.name, max_name) || !r.bytes(c.sp.type, 16) || !get_args(r, c.sp.args)
            || !r.u32(c.sp.replicas) || !r.ids(held) || !r.u64(lead.node) || !r.u64(lead.incarnation) || !r.u64(lead.epoch))
            return false;
        std::vector<uint64_t> up;
        if (version >= 3 && (!get_extension(r, c.sp) || !r.ids(up)))
            return false;
        // What is stored passes through the same rules a proposal does, in the order encode writes it, so one state has one encoding.
        if (!refusal(c).empty() || (!s.specs.empty() && c.name <= s.specs.rbegin()->first) || held.size() > max_replicas)
            return false;
        // Strictly ascending, since a repeated owner is a list encode never writes.
        if (std::adjacent_find(held.begin(), held.end(), std::greater_equal<node_id>{}) != held.end() ||
            (!held.empty() && held.front() == 0))
            return false;
        std::set<node_id> owners(held.begin(), held.end());
        // Only a cache has a primary, which is one of its owners and a process that has a number, or nobody.
        const bool cache = c.sp.type == "cache";
        if (!cache && (lead.node || lead.incarnation || lead.epoch))
            return false;
        if (lead.node ? (!owners.count(lead.node) || lead.incarnation == 0 || lead.epoch == 0) : lead.incarnation != 0)
            return false;
        // Ready replicas are owners, ascending, as encode writes them.
        if (std::adjacent_find(up.begin(), up.end(), std::greater_equal<node_id>{}) != up.end()
            || !std::all_of(up.begin(), up.end(), [&](node_id n) { return owners.count(n) == 1; }))
            return false;
        if (!up.empty())
            s.ready[c.name] = std::set<node_id>(up.begin(), up.end());
        s.specs[c.name]  = c.sp;
        s.owners[c.name] = std::move(owners);
        if (cache)
            s.primaries[c.name] = lead;
    }
    if (version >= 3)
    {
        uint32_t k = 0;
        if (!r.u32(k) || k > max_nodes)
            return false;
        node_id prev = 0;
        for (uint32_t i = 0; i < k; ++i)
        {
            node_id id = 0;
            node_record rec;
            if (!r.u64(id) || id <= prev || !get_record(r, rec))
                return false;
            s.nodes[id] = std::move(rec);
            prev = id;
        }
        if (!get_rollout(r, s.rollout))
            return false;
        uint32_t moving = 0;
        if (!r.u32(moving) || moving > max_specs * max_replicas)
            return false;
        for (uint32_t i = 0; i < moving; ++i)
        {
            std::string name;
            node_id n = 0;
            if (!r.bytes(name, max_name) || !r.u64(n) || !s.owners.count(name) || !s.owners.at(name).count(n)
                || (!s.leaving.empty() && std::pair{name, n} <= *s.leaving.rbegin()))
                return false;
            s.leaving.emplace(std::move(name), n);
        }
    }
    if (version >= 4)
    {
        uint32_t pairs = 0;
        if (!r.u32(pairs) || pairs > max_specs * max_replicas)
            return false;
        std::pair<std::string, node_id> last;
        for (uint32_t i = 0; i < pairs; ++i)
        {
            std::string name;
            node_id n = 0;
            std::vector<std::string> args;
            // An owner's, ascending, and never the flags the spec has now, as apply leaves them.
            if (!r.bytes(name, max_name) || !r.u64(n) || !get_args(r, args) || !s.owners.count(name) || !s.owners.at(name).count(n)
                || (i && std::pair{name, n} <= last) || args == s.specs.at(name).args)
                return false;
            last = {name, n};
            s.stale[name].emplace(n, std::move(args));
        }
        if (s.stale.empty())
            return false;
    }
    if (r.left() != 0)
        return false;
    // Version 3 only for what version 2 cannot hold, as encode writes it, so one state has one encoding.
    if (version == 3 && s.nodes.empty() && s.ready.empty() && s.rollout.now == rollout_record::step::none && s.leaving.empty()
        && std::none_of(s.specs.begin(), s.specs.end(), [](const auto& e) { return extended(e.second); }))
        return false;
    out = std::move(s);
    return true;
}

// ─── placement ───

namespace {

// Parts per billion of `cap` that `amount` is, so two nodes' fills compare exactly whatever the machine.
uint64_t ppb(uint64_t amount, uint64_t cap)
{
    if (cap == 0)
        return UINT64_MAX;
    return static_cast<uint64_t>(static_cast<unsigned __int128>(amount) * 1000000000u / cap);
}

std::string cores(uint32_t milli)
{
    return cgroup::format_cpu(milli) + (milli == 1000 ? " core" : " cores");
}

}   // namespace

std::vector<command> rebalance_moves(const state& s, const std::vector<node_id>& live_in, size_t most)
{
    std::vector<command> out;
    std::vector<node_id> live;
    for (node_id n : live_in)
        if (auto it = s.nodes.find(n); it != s.nodes.end() && !it->second.drain && it->second.ram && it->second.cpu)
            live.push_back(n);
    std::sort(live.begin(), live.end());
    std::map<node_id, demand> used;
    for (node_id n : live)
        used[n] = s.used(n);
    auto fill_of = [&](node_id n, const demand& u) {
        const node_record& r = s.nodes.at(n);
        return std::max(ppb(u.ram, r.ram), ppb(u.cpu, r.cpu));
    };
    std::set<std::pair<std::string, node_id>> moved;
    while (out.size() < most)
    {
        node_id fullest = 0;
        uint64_t top = 0, bottom = UINT64_MAX;
        unsigned __int128 sum = 0;
        for (node_id n : live)
        {
            const uint64_t f = fill_of(n, used[n]);
            if (fullest == 0 || f > top)
            {
                fullest = n;
                top     = f;
            }
            bottom = std::min(bottom, f);
            sum += f;
        }
        // Within a tenth of the mean the nodes are left alone, as a stream's balance leaves its brokers.
        if (fullest == 0 || balanced(top, bottom, static_cast<uint64_t>(sum / live.size())))
            break;
        // The replica on the fullest node whose move leaves that node least full, to the least full node it fits on
        // that is then no fuller than the one it left.
        std::string pick;
        node_id to = 0;
        uint64_t after = top;
        for (const auto& [name, held] : s.owners)
        {
            if (!held.count(fullest) || moved.count({name, fullest}) || s.leaving.count({name, fullest}))
                continue;
            const auto sp = s.specs.find(name);
            if (sp == s.specs.end() || sp->second.every || !sp->second.on.empty()
                || class_of(sp->second.type, sp->second.args) == placement_class::bound || s.primaries.count(name))
                continue;
            const demand d = demand_of(sp->second);
            demand from = used[fullest];
            from.ram -= std::min(from.ram, d.ram);
            from.cpu -= std::min(from.cpu, d.cpu);
            const uint64_t left = fill_of(fullest, from);
            if (left >= after)
                continue;
            const node_id* at = least_loaded(live, [&](node_id n) -> std::optional<uint64_t> {
                if (n == fullest || held.count(n))
                    return std::nullopt;
                const node_record& r = s.nodes.at(n);
                demand there = used[n];
                there.ram += d.ram;
                there.cpu += d.cpu;
                if (there.ram > r.ram || there.cpu > r.cpu || !closes_gap(top, left, fill_of(n, there)))
                    return std::nullopt;
                return fill_of(n, there);
            });
            if (at)
            {
                after = left;
                pick  = name;
                to    = *at;
            }
        }
        if (to == 0)
            break;
        const demand d = demand_of(s.specs.at(pick));
        used[fullest].ram -= std::min(used[fullest].ram, d.ram);
        used[fullest].cpu -= std::min(used[fullest].cpu, d.cpu);
        used[to].ram += d.ram;
        used[to].cpu += d.cpu;
        moved.emplace(pick, fullest);
        command c;
        c.op   = op::move;
        c.name = pick;
        c.node = fullest;
        out.push_back(std::move(c));
    }
    return out;
}

std::vector<command> refreshes(const state& s, const std::vector<node_id>& live_in)
{
    const std::set<node_id> live(live_in.begin(), live_in.end());
    std::vector<command> out;
    for (const auto& [name, left] : s.stale)
    {
        auto o = s.owners.find(name);
        if (o == s.owners.end())
            continue;
        // The one refreshed last, or a replica placed since the edit, comes up on the new flags before the next goes.
        auto rd = s.ready.find(name);
        bool settled = true;
        for (node_id n : o->second)
            settled = settled && (left.count(n) || !live.count(n) || (rd != s.ready.end() && rd->second.count(n)));
        if (!settled)
            continue;
        node_id leads = 0;
        if (auto p = s.primaries.find(name); p != s.primaries.end())
            leads = p->second.node;
        node_id next = 0;
        for (const auto& [n, args] : left)
            if (live.count(n) && n != leads)
            {
                next = n;
                break;
            }
        if (next == 0 && leads && left.count(leads) && live.count(leads))
            next = leads;
        if (next == 0)
            continue;
        command c;
        c.op   = op::refresh;
        c.name = name;
        c.node = next;
        out.push_back(std::move(c));
    }
    return out;
}

std::vector<command> plan(const state& s, const std::vector<node_id>& live_in, const ready_set& ready,
                          std::vector<shortfall>* missing)
{
    std::set<node_id> live(live_in.begin(), live_in.end());
    live.erase(0);

    // A fleet whose nodes have said what they have is placed by demand; a log in which no live node has, by count.
    bool by_demand = false;
    for (node_id n : live)
        by_demand = by_demand || s.nodes.count(n);

    // What each live node already holds, by count and by demand, which is what a new replica is placed by.
    std::map<node_id, size_t> load;
    std::map<node_id, demand> used;
    for (node_id n : live)
    {
        load[n] = 0;
        used[n] = {};
    }
    for (const auto& [name, held] : s.owners)
    {
        auto sp = s.specs.find(name);
        if (sp == s.specs.end())
            continue;
        const demand d = demand_of(sp->second);
        for (node_id n : held)
            if (live.count(n))
            {
                ++load[n];
                used[n].ram += d.ram;
                used[n].cpu += d.cpu;
            }
    }

    std::vector<command> out;
    auto emit = [&out](op o, const std::string& name, node_id n)
    {
        command c;
        c.op   = o;
        c.name = name;
        c.node = n;
        out.push_back(std::move(c));
    };
    auto record = [&](node_id n) -> const node_record* {
        auto it = s.nodes.find(n);
        return it == s.nodes.end() ? nullptr : &it->second;
    };
    auto allowed = [&](const spec& sp, node_id n) {
        if (sp.on.empty())
            return true;
        const node_record* r = record(n);
        return r && std::find(sp.on.begin(), sp.on.end(), node_label(r->name)) != sp.on.end();
    };
    // A node takes a new replica while it is live, not drained, named by --on if there is one, and has said what it has.
    auto may_take = [&](const spec& sp, node_id n) {
        const node_record* r = record(n);
        return live.count(n) && !(r && r->drain) && allowed(sp, n) && (!by_demand || r);
    };
    auto fits = [&](node_id n, const demand& d) {
        if (!by_demand)
            return true;
        const node_record* r = record(n);
        return used[n].ram + d.ram <= r->ram && used[n].cpu + d.cpu <= r->cpu;
    };
    // How full the node would be in its scarcer resource, the measure a new replica goes to the least of.
    auto fill = [&](node_id n, const demand& d) {
        if (!by_demand)
            return static_cast<uint64_t>(load[n] + (d.ram || d.cpu ? 1 : 0));
        const node_record* r = record(n);
        return std::max(ppb(used[n].ram + d.ram, r->ram), ppb(used[n].cpu + d.cpu, r->cpu));
    };
    auto take = [&](node_id n, const demand& d, int sign) {
        load[n] = sign > 0 ? load[n] + 1 : load[n] - 1;
        used[n].ram = sign > 0 ? used[n].ram + d.ram : used[n].ram - d.ram;
        used[n].cpu = sign > 0 ? used[n].cpu + d.cpu : used[n].cpu - d.cpu;
    };

    for (const auto& [name, sp] : s.specs)
    {
        const demand d = demand_of(sp);
        std::set<node_id> keep;
        auto it = s.owners.find(name);
        if (it != s.owners.end())
            for (node_id n : it->second)
            {
                if (live.count(n))
                    keep.insert(n);
                else
                    emit(op::unassign, name, n);
            }

        node_id leads = 0;
        if (auto lp = s.primaries.find(name); lp != s.primaries.end())
            leads = lp->second.node;

        size_t want = sp.replicas;
        if (sp.every)
        {
            want = 0;
            for (node_id n : live)
                want += may_take(sp, n) ? 1 : 0;
        }
        // The replicas that stay where they are; a drained node's, one --on no longer names, or one a rebalance moves,
        // leave once replaced.
        std::set<node_id> staying;
        for (node_id n : keep)
            if (!s.drained(n) && allowed(sp, n) && !s.leaving.count({name, n}))
                staying.insert(n);
        // What --spread zone and --near add to a candidate's fill: zones already holding a replica, and the runtime away.
        auto zone_of = [&](node_id n) {
            const node_record* r = record(n);
            return r ? r->zone : std::string();
        };
        auto in_zone = [&](node_id n) {
            size_t k = 0;
            if (sp.spread)
                for (node_id m : keep)
                    k += zone_of(m) == zone_of(n) ? 1 : 0;
            return k;
        };
        const std::set<node_id>* near = nullptr;
        if (!sp.near.empty())
            if (auto it2 = s.owners.find(sp.near); it2 != s.owners.end())
                near = &it2->second;
        auto away = [&](node_id n) { return !sp.near.empty() && !(near && near->count(n)) ? 1 : 0; };

        // Too many, after a scale-down: the fullest node gives one up, the highest id on a tie, and never the primary of a cache.
        while (staying.size() > want)
        {
            node_id victim = 0;
            for (node_id n : staying)
                if (n != leads && (victim == 0 || fill(n, {}) > fill(victim, {}) || (fill(n, {}) == fill(victim, {}) && n > victim)))
                    victim = n;
            if (victim == 0)
                break;
            emit(op::unassign, name, victim);
            take(victim, d, -1);
            keep.erase(victim);
            staying.erase(victim);
        }

        // Too few: the node it fits on that is then the least full, the lowest id on a tie; none is a shortfall.  A zone
        // without a replica comes before the fill under --spread zone, and a node with the --near runtime under --near.
        while (staying.size() < want)
        {
            using score = std::tuple<size_t, int, uint64_t>;
            const node_id* at = least_loaded(live, [&](node_id n) -> std::optional<score> {
                if (keep.count(n) || !may_take(sp, n) || !fits(n, d))
                    return std::nullopt;
                return score{in_zone(n), away(n), fill(n, d)};
            });
            const node_id best = at ? *at : 0;
            if (best == 0)
            {
                if (missing)
                {
                    // The freest node that could have taken it otherwise, to say how far it is from fitting.
                    node_id freest = 0;
                    uint64_t free_ram = 0;
                    for (node_id n : live)
                        if (!keep.count(n) && may_take(sp, n) && record(n))
                        {
                            const node_record* r = record(n);
                            const uint64_t f = r->ram > used[n].ram ? r->ram - used[n].ram : 0;
                            if (freest == 0 || f > free_ram)
                            {
                                freest   = n;
                                free_ram = f;
                            }
                        }
                    std::string why;
                    if (freest == 0)
                        why = sp.on.empty() ? "no live node that is not drained is left to take a replica"
                                            : "no live node named by --on is left to take a replica";
                    else
                    {
                        const node_record* r = record(freest);
                        const uint32_t free_cpu = r->cpu > used[freest].cpu ? r->cpu - used[freest].cpu : 0;
                        why = "needs " + cgroup::format_memory(d.ram) + " and " + cores(d.cpu) + "; the freest node, "
                            + (r->name.empty() ? std::string("?") : r->name) + ", has " + cgroup::format_memory(free_ram)
                            + " and " + cores(free_cpu) + " left";
                    }
                    missing->push_back(shortfall{name, why});
                }
                break;
            }
            emit(op::assign, name, best);
            take(best, d, +1);
            keep.insert(best);
            staying.insert(best);
        }

        // Leaving: a drained node's replica goes once every replica that stays is ready, or at once when the drain is forced.
        size_t ready_staying = 0;
        for (node_id n : staying)
            ready_staying += ready.count({name, n}) ? 1 : 0;
        for (node_id n : keep)
        {
            if (staying.count(n))
                continue;
            const node_record* r = record(n);
            const bool force = r && r->force;
            // A primary leaves once the cluster has made another replica the primary, which a drain asks for.
            if (!force && (n == leads || staying.size() < want || ready_staying < staying.size()))
            {
                if (missing && staying.size() < want)
                    missing->push_back(shortfall{name, "stays on the drained node " + (r && !r->name.empty() ? r->name : std::string("?"))
                                                       + " until a replacement has a place"});
                continue;
            }
            emit(op::unassign, name, n);
            take(n, d, -1);
        }
    }
    return out;
}

preview preview_of(const state& s, const std::vector<node_id>& live, const std::vector<preview_step>& steps)
{
    preview out;
    state sim = s;
    std::set<std::string> touched;
    for (const preview_step& st : steps)
    {
        std::string why = st.refused;
        std::vector<command> cmds = st.commands;
        if (why.empty() && st.rebalance)
        {
            cmds = rebalance_moves(sim, live);
            if (cmds.empty())
                why = "nothing to move: no replica would leave its two nodes less full than the fullest is";
        }
        for (const command& c : cmds)
        {
            if (!why.empty())
                break;
            why = refusal(c);
            if (why.empty())
                why = conflict(sim, c);
        }
        if (why.empty())
            for (const command& c : cmds)
            {
                sim.apply(c);
                if (!c.name.empty())
                    touched.insert(c.name);
            }
        out.steps.push_back(std::move(why));
    }
    // Placed as the leader's ticks would place it; the new replicas never say they are ready here, so what waits for
    // them stays where it is.
    std::vector<shortfall> missing;
    for (size_t round = 0; round < 4 * max_replicas; ++round)
    {
        missing.clear();
        bool moved = false;
        for (const command& c : plan(sim, live, ready_of(sim), &missing))
            moved = sim.apply(c) || moved;
        if (!moved)
            break;
    }
    std::map<std::string, std::string> short_of;
    for (const shortfall& f : missing)
        short_of[f.name] += (short_of[f.name].empty() ? "" : "; ") + f.why;
    std::set<std::string> names = touched;
    for (const auto& [name, held] : sim.owners)
        if (auto was = s.owners.find(name); was == s.owners.end() || was->second != held || short_of.count(name))
            names.insert(name);
    for (const std::string& name : names)
    {
        preview_runtime r;
        r.name = name;
        if (auto o = s.owners.find(name); o != s.owners.end())
            r.before.assign(o->second.begin(), o->second.end());
        if (auto o = sim.owners.find(name); o != sim.owners.end())
            r.after.assign(o->second.begin(), o->second.end());
        for (const auto& [rt, n] : sim.leaving)
            if (rt == name)
                r.leaving.push_back(n);
        for (node_id n : r.after)
            if (sim.drained(n) && std::find(r.leaving.begin(), r.leaving.end(), n) == r.leaving.end())
                r.leaving.push_back(n);
        r.created = !s.specs.count(name) && sim.specs.count(name);
        r.removed = s.specs.count(name) && !sim.specs.count(name);
        r.edited  = s.specs.count(name) && sim.specs.count(name) && !(s.specs.at(name) == sim.specs.at(name));
        if (auto w = short_of.find(name); w != short_of.end())
            r.why = w->second;
        out.runtimes.push_back(std::move(r));
    }
    return out;
}

std::optional<candidate> best_candidate(const std::vector<candidate>& from)
{
    std::optional<candidate> best;
    for (const candidate& c : from)
        if (!best || std::tie(c.epoch, c.offset) > std::tie(best->epoch, best->offset)
            || (std::tie(c.epoch, c.offset) == std::tie(best->epoch, best->offset) && c.node < best->node))
            best = c;
    return best;
}

std::string replica_address(const std::vector<std::string>& args, std::string_view host)
{
    // The last -p, as the flag parser and cache_flags_refusal both take it.
    std::string port;
    for (size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == "-p")
            port = args[i + 1];
    return port.empty() ? std::string() : std::string(host) + ":" + port;
}

}   // namespace socketley::cluster
