// A cluster's nodes added, drained, removed and balanced (P3, 6.5 and 6.8).
//
// Added: a node's line appended to every node's nodes file and `nodes reload` (each node reads its file again, dials
// the new ones, and the controller's leader brings its Raft membership to the file's voters and learners one
// single-server change at a time). Drained: `nodes drain <name>` marks the node in the controller's metadata; nothing
// new is placed there, and the controller's leader reassigns its replicas to the other nodes a few partitions at a
// time, each new replica catching up under the replication throttle before the old one leaves. Removed: `nodes remove
// <name>` once it holds nothing and votes no more; its line stays in the file so the nodes after it keep their numbers.
// Balanced: `nodes balance` asks every node for the bytes of the replicas it holds and what was written to them, and
// moves replicas from the fullest node to the emptiest until they are within a tenth of the mean.
#include "stream_run.h"

#include <algorithm>
#include <charconv>

#include "stream_cluster.h"
#include "stream_instance.h"
#include "../../shared/cluster/placement.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace
{
constexpr int64_t node_tick_ms = 2000;
// Partitions reassigned at once by drains and balances, and a balance's moves in one plan.
constexpr size_t moves_at_once = 4;
constexpr size_t moves_per_plan = 64;
// The throttle a move runs under when no replication throttle is set, and the gap a balance leaves alone.
constexpr int64_t default_move_rate = 100ll << 20;
constexpr uint64_t balance_slack = 64ull << 20;
// A partition's weight in a balance: its bytes and ten minutes of what is written to it.
constexpr int64_t balance_rate_seconds = 600;

constexpr const char* lrate = "leader.replication.throttled.rate";
constexpr const char* frate = "follower.replication.throttled.rate";
constexpr const char* auto_mark = "node.move.throttle";
}   // namespace

bool stream_run::node_stopped(uint32_t number) const
{
    for (const auto& n : m_nodes.nodes)
        if (n.number == number)
        {
            const auto it = m_topics.broker().find("stopped." + n.name);
            return it != m_topics.broker().end() && it->second == "1";
        }
    return false;
}

void stream_run::mark_stopped(uint32_t number, bool stopped)
{
    for (const auto& n : m_nodes.nodes)
        if (n.number == number)
            m_topics.set_broker("stopped." + n.name, stopped ? "1" : "");
}

std::string stream_run::node_state(uint32_t number) const
{
    for (const auto& n : m_nodes.nodes)
        if (n.number == number)
        {
            const auto it = m_topics.broker().find("node." + n.name);
            return it == m_topics.broker().end() ? std::string() : it->second;
        }
    return {};
}

bool stream_run::node_placeable(uint32_t number) const
{
    return node_state(number).empty() && !m_fenced.contains(number);
}

void stream_run::ensure_move_throttle(int64_t rate)
{
    const bool set = m_topics.broker().contains(lrate) || m_topics.broker().contains(frate);
    if (rate > 0)
    {
        m_topics.set_broker(lrate, std::to_string(rate));
        m_topics.set_broker(frate, std::to_string(rate));
        m_topics.set_broker(auto_mark, "auto");
        return;
    }
    if (set)
        return;
    m_topics.set_broker(lrate, std::to_string(default_move_rate));
    m_topics.set_broker(frate, std::to_string(default_move_rate));
    m_topics.set_broker(auto_mark, "auto");
}

void stream_run::node_tick(int64_t now_ms)
{
    if (!m_cluster || m_shard != 0 || !m_cluster->is_leader() || now_ms - m_last_node_tick_ms < node_tick_ms)
        return;
    m_last_node_tick_ms = now_ms;
    std::set<uint32_t> draining;
    for (const auto& n : m_nodes.nodes)
        if (node_state(n.number) == "draining")
            draining.insert(n.number);
    if (draining.empty())
        m_drain_stuck.clear();
    size_t moving = 0;
    for (const auto& [name, t] : m_topics.all())
        for (size_t p = 0; p < t.owners.size(); ++p)
            moving += reassigning(t, p) ? 1 : 0;
    bool changed = false;
    auto rload = replica_loads();
    // The least loaded broker of a node none of `used` is on, -1 for none; on `node` alone when it is given.
    const auto pick = [&](const std::set<uint32_t>& used, int64_t node) -> int32_t {
        const auto* at = socketley::cluster::least_loaded(rload, [&](const auto& e) -> std::optional<size_t> {
            const uint32_t nb = node_of_broker(e.first);
            if (used.contains(nb) || (node >= 0 && nb != static_cast<uint32_t>(node)))
                return std::nullopt;
            return e.second;
        });
        if (!at)
            return -1;
        const int32_t best = at->first;
        ++rload[best];
        return best;
    };
    const auto reassign = [&](topic_meta& t, size_t p, const std::vector<int32_t>& target) {
        std::string why;
        bool did = false;
        if (const int16_t e = reassign_partition(t, p, &target, true, why, did); e)
        {
            LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + t.name + "/" + std::to_string(p) +
                      " could not be moved: " + why).c_str());
            return false;
        }
        changed |= did;
        ++moving;
        return did;
    };
    // The replicas of draining nodes, each to the least loaded broker of a node the partition is not on.
    if (!draining.empty())
        for (const auto& [name, tc] : m_topics.all())
        {
            if (moving >= moves_at_once)
                break;
            topic_meta* t = m_topics.find_mut(name);
            for (size_t p = 0; t && p < t->owners.size() && moving < moves_at_once; ++p)
            {
                if (reassigning(*t, p))
                    continue;
                const auto replicas = replicas_of(*t, p);
                std::set<uint32_t> used;
                bool hit = false;
                for (const int32_t r : replicas)
                {
                    used.insert(node_of_broker(r));
                    hit |= draining.contains(node_of_broker(r));
                }
                if (!hit)
                    continue;
                std::vector<int32_t> target;
                bool stuck = false;
                for (const int32_t r : replicas)
                {
                    if (!draining.contains(node_of_broker(r)))
                    {
                        target.push_back(r);
                        continue;
                    }
                    const int32_t to = pick(used, -1);
                    if (to < 0)
                    {
                        stuck = true;
                        break;
                    }
                    used.insert(node_of_broker(to));
                    target.push_back(to);
                }
                const auto key = std::make_pair(name, static_cast<int32_t>(p));
                if (stuck)
                {
                    if (m_drain_stuck.insert(key).second)
                        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + name + "/" + std::to_string(p) +
                                  " has no node left to move a replica to; add a node or undrain one").c_str());
                    continue;
                }
                m_drain_stuck.erase(key);
                reassign(*t, p, target);
            }
        }
    // The balance's moves, each checked again: the replica still on its node, the new one's node not holding it.
    while (moving < moves_at_once && !m_balance_moves.empty())
    {
        const balance_move m = m_balance_moves.front();
        m_balance_moves.pop_front();
        topic_meta* t = m_topics.find_mut(m.topic);
        if (!t || m.partition < 0 || static_cast<size_t>(m.partition) >= t->owners.size() ||
            reassigning(*t, static_cast<size_t>(m.partition)) || !node_placeable(node_of_broker(m.to_broker)))
            continue;
        std::vector<int32_t> target;
        bool from_held = false, to_held = false;
        for (const int32_t r : replicas_of(*t, static_cast<size_t>(m.partition)))
        {
            to_held |= node_of_broker(r) == node_of_broker(m.to_broker);
            if (node_of_broker(r) == m.from_node && !from_held)
            {
                from_held = true;
                target.push_back(m.to_broker);
            }
            else
                target.push_back(r);
        }
        if (from_held && !to_held)
            reassign(*t, static_cast<size_t>(m.partition), target);
    }
    // Nothing left to move: an automatic throttle is let go of.
    if (moving == 0 && m_balance_moves.empty() && m_drain_stuck.empty() && m_topics.broker().contains(auto_mark))
    {
        bool left = false;
        for (const uint32_t d : draining)
            for (const auto& [name, t] : m_topics.all())
                for (size_t p = 0; p < t.owners.size() && !left; ++p)
                    for (const int32_t r : replicas_of(t, p))
                        left |= node_of_broker(r) == d;
        if (!left)
        {
            m_topics.set_broker(lrate, "");
            m_topics.set_broker(frate, "");
            m_topics.set_broker(auto_mark, "");
            changed = true;
            LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": the moves are done; the replication throttle "
                      "they ran under is lifted").c_str());
        }
    }
    if (changed)
        topics_saved();
}

void stream_run::collect_node_sizes(std::function<void(std::string)> done)
{
    auto out = std::make_shared<std::string>();
    auto left = std::make_shared<uint32_t>(std::max<uint32_t>(1, m_shards));
    for (uint32_t s = 0; s < std::max<uint32_t>(1, m_shards); ++s)
        ask(s, socketley::stream::command(verb::replica_sizes), [alive = m_alive, out, left, done](bool ok, std::string_view a) {
            if (!*alive)
                return;
            if (ok && !a.starts_with("error"))
                out->append(a);
            if (--*left == 0)
                done(std::move(*out));
        });
}

void stream_run::plan_balance(bool dry_run, int64_t throttle, std::function<void(std::string)> done)
{
    struct replica
    {
        std::string topic;
        int32_t partition;
        uint64_t bytes, written;
    };
    auto sizes = std::make_shared<std::map<uint32_t, std::vector<replica>>>();
    std::vector<uint32_t> nodes;
    for (const auto& n : m_nodes.nodes)
        if (!node_removed(n.number) && !m_fenced.contains(n.number))
            nodes.push_back(n.number);
    auto left = std::make_shared<size_t>(nodes.size());
    const auto parse = [sizes](uint32_t node, std::string_view a) {
        for (size_t at = 0; at < a.size();)
        {
            const size_t nl = std::min(a.find('\n', at), a.size());
            const std::string_view line = a.substr(at, nl - at);
            at = nl + 1;
            const size_t t1 = line.find('\t'), t2 = line.find('\t', t1 + 1), t3 = line.find('\t', t2 + 1);
            if (t1 == std::string_view::npos || t2 == std::string_view::npos || t3 == std::string_view::npos)
                continue;
            replica r{std::string(line.substr(0, t1)), 0, 0, 0};
            std::from_chars(line.data() + t1 + 1, line.data() + t2, r.partition);
            std::from_chars(line.data() + t2 + 1, line.data() + t3, r.bytes);
            std::from_chars(line.data() + t3 + 1, line.data() + line.size(), r.written);
            (*sizes)[node].push_back(std::move(r));
        }
    };
    const auto plan = [this, alive = m_alive, sizes, dry_run, throttle, done] {
        if (!*alive)
            return;
        const int64_t now = wall::now_ms();
        // A partition's weight: its largest replica's bytes and ten minutes of the rate written to it since the last
        // balance asked.
        std::map<std::pair<std::string, int32_t>, uint64_t> weight;
        for (const auto& [node, list] : *sizes)
            for (const auto& r : list)
            {
                const auto key = std::make_pair(r.topic, r.partition);
                uint64_t w = r.bytes;
                if (auto it = m_balance_seen.find(key); it != m_balance_seen.end() && r.written >= it->second.first &&
                                                        now > it->second.second)
                    w += (r.written - it->second.first) * 1000 / static_cast<uint64_t>(now - it->second.second) *
                         balance_rate_seconds;
                weight[key] = std::max(weight[key], w);
            }
        for (const auto& [node, list] : *sizes)
            for (const auto& r : list)
                if (r.written > 0)
                    m_balance_seen[{r.topic, r.partition}] = {r.written, now};
        // Each node's load over the partitions it holds a replica of, as the metadata places them.
        std::map<uint32_t, uint64_t> load;
        std::map<uint32_t, std::vector<std::pair<std::string, int32_t>>> held;
        for (const auto& n : m_nodes.nodes)
            if (node_placeable(n.number))
                load[n.number] = 0;
        if (load.size() < 2)
            return done("error: a balance needs two nodes serving");
        for (const auto& [name, t] : m_topics.all())
            for (size_t p = 0; p < t.owners.size(); ++p)
                for (const int32_t r : replicas_of(t, p))
                    if (auto it = load.find(node_of_broker(r)); it != load.end())
                    {
                        it->second += weight[{name, static_cast<int32_t>(p)}];
                        held[it->first].emplace_back(name, static_cast<int32_t>(p));
                    }
        const auto rack_of = [&](uint32_t node) -> std::string {
            for (const auto& n : m_nodes.nodes)
                if (n.number == node)
                    return n.rack;
            return {};
        };
        auto rload = replica_loads();
        std::vector<balance_move> moves;
        std::set<std::pair<std::string, int32_t>> moved;
        std::string out;
        while (moves.size() < moves_per_plan)
        {
            uint64_t total = 0;
            uint32_t hot = load.begin()->first, cold = load.begin()->first;
            for (const auto& [n, l] : load)
            {
                total += l;
                if (l > load[hot])
                    hot = n;
                if (l < load[cold])
                    cold = n;
            }
            const uint64_t mean = total / load.size();
            if (hot == cold || socketley::cluster::balanced(load[hot], load[cold], mean, balance_slack))
                break;
            // The heaviest replica on the hot node that closes the gap without passing it, of a partition the cold
            // node holds nothing of and whose racks stay as spread.
            std::pair<std::string, int32_t> best;
            uint64_t best_w = 0;
            for (const auto& key : held[hot])
            {
                const uint64_t w = weight[key];
                if (moved.contains(key) || w <= best_w
                    || !socketley::cluster::closes_gap(load[hot], load[hot] - w, load[cold] + w))
                    continue;
                const topic_meta* t = m_topics.find(key.first);
                if (!t || reassigning(*t, static_cast<size_t>(key.second)))
                    continue;
                bool fits = true;
                for (const int32_t r : replicas_of(*t, static_cast<size_t>(key.second)))
                {
                    const uint32_t nr = node_of_broker(r);
                    if (nr == cold)
                        fits = false;
                    const std::string rk = rack_of(nr);
                    if (nr != hot && !rk.empty() && rk == rack_of(cold) && rk != rack_of(hot))
                        fits = false;
                }
                if (fits)
                {
                    best = key;
                    best_w = w;
                }
            }
            if (best_w == 0)
                break;
            const auto* at = socketley::cluster::least_loaded(rload, [&](const auto& e) -> std::optional<size_t> {
                return node_of_broker(e.first) == cold ? std::optional<size_t>(e.second) : std::nullopt;
            });
            if (!at)
                break;
            const int32_t to = at->first;
            ++rload[to];
            moved.insert(best);
            load[hot] -= best_w;
            load[cold] += best_w;
            moves.push_back({best.first, best.second, hot, to});
            out += best.first + "/" + std::to_string(best.second) + "\tnode " + std::to_string(hot) + " -> broker " +
                   std::to_string(to) + "\t" + std::to_string(best_w) + "\n";
        }
        if (moves.empty())
            return done("balanced\n");
        if (dry_run)
            return done(out);
        ensure_move_throttle(throttle);
        for (auto& m : moves)
            m_balance_moves.push_back(std::move(m));
        topics_saved();
        done(out);
    };
    for (const uint32_t n : nodes)
    {
        const auto got = [alive = m_alive, parse, left, plan, n](std::string_view a) {
            if (!*alive)
                return;
            parse(n, a);
            if (--*left == 0)
                plan();
        };
        if (n == m_node_number)
            collect_node_sizes([got](std::string a) { got(a); });
        else
            m_cluster->ask_node_verb(n, socketley::stream::command(verb::node_sizes),
                                     [got](bool ok, std::string_view a) { got(ok ? a : std::string_view()); });
    }
}

void stream_run::nodes_verb(uint64_t ticket, std::string_view payload)
{
    const auto answer = [&](std::string_view text) { complete(ticket, text); };
    socketley::bytes::reader r(payload);
    uint8_t vb = 0;
    if (!r.marker(command_prefix) || !r.u8(vb))
        return answer("error: no stream command");
    switch (static_cast<verb>(vb))
    {
        case verb::replica_sizes:
        {
            std::string out;
            for (const auto& [name, parts] : m_parts)
                for (const auto& p : parts)
                    if (p && p->log)
                        out += name + "\t" + std::to_string(p->index) + "\t" + std::to_string(p->log->bytes()) + "\t" +
                               std::to_string(p->bytes_in_total) + "\n";
            return answer(out);
        }
        case verb::node_sizes:
            if (m_shard != 0)
                return answer("error: a node's sizes are its shard 0's to gather");
            return collect_node_sizes([this, alive = m_alive, ticket](std::string a) {
                if (*alive)
                    complete(ticket, a);
            });
        case verb::nodes_reload:
        {
            bool every = false;
            if (!r.flag(every))
                return answer("error: the command is cut off");
            if (!m_cluster && m_shard == 0)
                return answer("error: the stream is no cluster (--nodes); one started on one node takes more by a "
                              "restart with the new file");
            nodes_config file;
            std::string why;
            if (!load_nodes(std::string(m_owner.get_nodes()), file, why))
                return answer("error: " + why);
            if (m_shard != 0)
            {
                // Shard 0 checked the file before it asked.
                m_nodes = std::move(file);
                return answer("ok");
            }
            // The node that was asked judges who asked; the others it passes the reload to take it from it.
            if (std::string why2;
                every && !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why2))
                return answer(why2);
            if (!m_cluster->reload(file, why))
                return answer(m_nodes.self + " error: " + why + "\n");
            m_nodes = file;
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::nodes_reload));
            w.flag(false);
            const std::string local = w.take();
            for (uint32_t s = 1; s < m_shards; ++s)
                ask(s, local, [](bool, std::string_view) {});
            std::string mine = m_nodes.self + " ok\n";
            if (!every)
                return answer(mine);
            // Every other node reads its own file again; one whose link is not up yet is said so.
            std::vector<std::pair<uint32_t, std::string>> others;
            for (const auto& n : m_nodes.nodes)
                if (n.number != m_node_number && !node_removed(n.number))
                    others.emplace_back(n.number, n.name);
            if (others.empty())
                return answer(mine);
            auto out = std::make_shared<std::string>(std::move(mine));
            auto left = std::make_shared<size_t>(others.size());
            for (const auto& [number, name] : others)
                m_cluster->ask_node_verb(number, local, [this, alive = m_alive, ticket, out, left, name](bool ok, std::string_view a) {
                    if (!*alive)
                        return;
                    *out += ok ? std::string(a) : name + " error: no link to it (its own `nodes reload` reads its file)\n";
                    if (--*left == 0)
                        complete(ticket, *out);
                });
            return;
        }
        case verb::nodes_drain:
        {
            std::string name;
            bool undrain = false;
            uint64_t rate = 0;
            if (!r.bytes(name, 255) || !r.flag(undrain) || !r.u64(rate))
                return answer("error: the command is cut off");
            const auto throttle = static_cast<int64_t>(std::min<uint64_t>(rate, INT64_MAX));
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            if (!m_cluster)
                return answer("error: the stream is no cluster (--nodes)");
            const cluster_node* n = m_nodes.find(name);
            if (!n)
                return answer("error: no node called " + name);
            const std::string was = node_state(n->number);
            if (was == "removed")
                return answer("error: " + name + " was removed");
            if (undrain)
            {
                if (was.empty())
                    return answer("ok " + name + " serves already");
                m_topics.set_broker("node." + name, "");
                topics_saved();
                return when_meta_done([this, alive = m_alive, ticket, name](bool ok) {
                    if (*alive)
                        complete(ticket, ok ? "ok " + name + " serves again; what moved off it stays where it went"
                                            : std::string("error: the controller did not take it"));
                });
            }
            size_t replicas = 0, serving = 0;
            for (const auto& x : m_nodes.nodes)
                serving += x.number != n->number && node_placeable(x.number) ? 1 : 0;
            for (const auto& [tn, t] : m_topics.all())
                for (size_t p = 0; p < t.owners.size(); ++p)
                    for (const int32_t b : replicas_of(t, p))
                        replicas += node_of_broker(b) == n->number ? 1 : 0;
            if (serving == 0)
                return answer("error: no other node serves, so " + name + "'s replicas have nowhere to go");
            m_topics.set_broker("node." + name, "draining");
            if (replicas > 0)
                ensure_move_throttle(throttle);
            topics_saved();
            // Answered once the controller holds it, as a topic's change is.
            return when_meta_done([this, alive = m_alive, ticket, a = "ok " + name + " drains: " + std::to_string(replicas) +
                                                            " replicas move off it, " + std::to_string(moves_at_once) +
                                                            " partitions at a time"](bool ok) {
                if (*alive)
                    complete(ticket, ok ? a : std::string("error: the controller did not take it"));
            });
        }
        case verb::nodes_remove:
        {
            std::string name;
            if (!r.bytes(name, 255))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            if (!m_cluster)
                return answer("error: the stream is no cluster (--nodes)");
            const cluster_node* n = m_nodes.find(name);
            if (!n)
                return answer("error: no node called " + name);
            if (n->number == m_node_number)
                return answer("error: " + name + " is the controller's leader; drain it, hand the controller on (take "
                              "it out of `voters`, `nodes reload`) and remove it from another node");
            if (m_nodes.is_voter(name))
                return answer("error: " + name + " votes for the controller; take it out of the file's `voters` and "
                              "`nodes reload` first");
            if (node_state(n->number) != "draining")
                return answer("error: " + name + " is not drained; `nodes drain " + name + "` first");
            for (const auto& [tn, t] : m_topics.all())
                for (size_t p = 0; p < t.owners.size(); ++p)
                    for (const int32_t b : replicas_of(t, p))
                        if (node_of_broker(b) == n->number)
                            return answer("error: " + name + " still holds " + tn + "/" + std::to_string(p) +
                                          "; its drain is not done");
            m_topics.set_broker("node." + name, "removed");
            topics_saved();
            return when_meta_done([this, alive = m_alive, ticket, name](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok " + name + " is no longer one of the cluster's; its line stays in the nodes "
                                                         "file, and the process may be stopped"
                                        : std::string("error: the controller did not take it"));
            });
        }
        case verb::nodes_balance:
        {
            bool dry = false;
            uint64_t rate = 0;
            if (!r.flag(dry) || !r.u64(rate))
                return answer("error: the command is cut off");
            const auto throttle = static_cast<int64_t>(std::min<uint64_t>(rate, INT64_MAX));
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            if (!m_cluster)
                return answer("error: the stream is no cluster (--nodes)");
            return plan_balance(dry, throttle, [this, alive = m_alive, ticket](std::string a) {
                if (*alive)
                    complete(ticket, a);
            });
        }
        default:
            return answer("error: no such command");
    }
}

}   // namespace socketley::stream
