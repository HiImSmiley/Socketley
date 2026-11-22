// A stream's replication between nodes (P2, 8.5): which partitions a shard leads or follows, the followers' fetchers,
// the leader's high watermark and in-sync replicas, and the controller's leader fencing silent nodes and electing new
// leaders from what was in sync.
#include "stream_run.h"

#include "stream_cluster.h"
#include "stream_isr.h"
#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
// replica.lag.time.max.ms and broker.session.timeout.ms as Kafka has them, and how often a node says it lives.
constexpr int64_t replica_lag_ms = 30000;
constexpr int64_t session_timeout_ms = 9000;
constexpr int64_t heartbeat_every_ms = 2000;
// leader.imbalance.check.interval.seconds, 300 as Kafka has it.
constexpr int64_t leader_rebalance_ms = 300000;
}

void stream_run::refresh_roles()
{
    const int32_t me = broker_id(m_shard);
    for (auto& [name, parts] : m_parts)
    {
        const topic_meta* t = m_topics.find(name);
        if (!t)
            continue;
        for (auto& p : parts)
            if (p && static_cast<size_t>(p->index) < t->owners.size())
            {
                const int32_t lb = leader_broker(t->owners[static_cast<size_t>(p->index)]);
                const bool was = p->leader;
                p->leader = lb == me;
                p->leader_broker = lb;
                if (p->leader && !was)
                {
                    // A new leader takes the log's end as where its followers start being counted from.
                    p->follower_leo.clear();
                    p->follower_caught_ms.clear();
                }
                // A smaller in-sync set may let the watermark on at once.
                if (p->leader && p->log)
                    advance_hw(*p);
            }
    }
}

std::string stream_run::build_replica_fetch(int32_t leader, int32_t self_broker, int16_t v)
{
    k::FetchRequest q;
    q.replica_id = self_broker;
    q.replica_state.replica_id = self_broker;
    q.replica_state_set = true;
    q.max_wait_ms = 500;
    q.min_bytes = 1;
    q.max_bytes = 8 << 20;
    q.isolation_level = 0;
    q.session_id = 0;
    q.session_epoch = -1;
    // follower.replication.throttled.rate: a throttled partition left out of the fetch while the bucket is empty.
    const double rate = throttle_rate("follower.replication.throttled.rate");
    const double room = rate > 0 ? m_follower_throttle.room(wall::now_ms_coarse(), rate) : 0;
    for (auto& [name, parts] : m_parts)
    {
        const topic_meta* t = m_topics.find(name);
        if (!t)
            continue;
        k::FetchRequest::FetchTopic* ft = nullptr;
        for (auto& p : parts)
        {
            if (!p || !p->log || p->leader || p->leader_broker != leader)
                continue;
            const bool throttled =
                rate > 0 && replica_throttled(*t, p->index, self_broker, self_broker, "follower.replication.throttled.replicas");
            if (throttled && room < 1)
                continue;
            if (!ft)
            {
                ft = &q.topics.emplace_back();
                ft->topic = t->name;
                ft->topic_id = t->id;
            }
            auto& fp = ft->partitions.emplace_back();
            fp.partition = p->index;
            // Its end as written: where the next records go, which the leader takes as this replica's.
            fp.fetch_offset = p->log->end();
            fp.current_leader_epoch = epoch_of(*t, static_cast<size_t>(p->index));
            fp.last_fetched_epoch = p->log->latest_epoch();
            fp.log_start_offset = p->log->start();
            fp.partition_max_bytes = throttled ? static_cast<int32_t>(std::min<double>(room, 1 << 20)) : 1 << 20;
        }
    }
    if (q.topics.empty())
        return {};
    k::writer w;
    q.encode(w, v);
    return w.out();
}

void stream_run::apply_replica_fetch(int32_t leader, std::string_view body, int16_t v)
{
    k::FetchResponse resp;
    k::reader r(body);
    if (!resp.decode(r, v))
        return;
    const int64_t now = wall::now_ms_coarse();
    for (const auto& tr : resp.responses)
    {
        const topic_meta* t = m_topics.find(tr.topic);
        if (!t)
            continue;
        for (const auto& pd : tr.partitions)
        {
            partition* p = local(t->name, pd.partition_index);
            if (!p || p->leader || p->leader_broker != leader)
                continue;
            // Behind where the leader's log now starts (a new replica, or one long away): begun again there.
            if (pd.error_code == err::offset_out_of_range && pd.log_start_offset > p->log->end())
            {
                if (p->log->start_at(pd.log_start_offset))
                    LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": " + t->name + "/" +
                              std::to_string(p->index) + " begins at " + std::to_string(pd.log_start_offset) +
                              ", where the leader's log starts").c_str());
                continue;
            }
            if (pd.error_code)
                continue;
            // The leader's log went another way since this one's last epoch: cut back to where they agree.
            if (pd.diverging_epoch_set && pd.diverging_epoch.end_offset >= 0)
            {
                int64_t new_end = 0;
                if (p->log->truncate_to(pd.diverging_epoch.end_offset, new_end))
                    LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": " + t->name + "/" +
                              std::to_string(p->index) + " cut back to " + std::to_string(new_end) +
                              ", where its log and the leader's agree")
                                 .c_str());
                continue;
            }
            const std::string_view recs = pd.records.mem;
            if (throttle_rate("follower.replication.throttled.rate") > 0 &&
                replica_throttled(*t, p->index, broker_id(m_shard), broker_id(m_shard),
                                  "follower.replication.throttled.replicas"))
                m_follower_throttle.tokens -= static_cast<double>(recs.size());
            size_t at = 0;
            while (at + seglog::batch_prefix <= recs.size())
            {
                seglog::batch_view b;
                const char* why = nullptr;
                if (!seglog::batch_view::parse(recs.data() + at, recs.size() - at, b, why))
                    break;
                if (b.last_offset() >= p->log->end())
                {
                    seglog::log::appended ap;
                    if (!p->log->append_as_is(std::string(recs.substr(at, b.size())), now, ap))
                        break;
                }
                at += b.size();
            }
            p->hw = std::min(pd.high_watermark, p->log->end());
        }
    }
}

void stream_run::pump_fetchers(int64_t now_ms)
{
    if (!m_clustered)
        return;
    std::erase_if(m_dead_fetchers, [&](const std::unique_ptr<replica_fetcher>& f) {
        if (!m_loop.owner_drained(f.get()))
            return false;
        m_loop.deregister_owner(f.get());
        return true;
    });
    // The leaders this shard follows partitions of.
    std::set<int32_t> leaders;
    for (const auto& [name, parts] : m_parts)
        for (const auto& p : parts)
            if (p && p->log && !p->leader && p->leader_broker >= 0)
                leaders.insert(p->leader_broker);
    for (auto it = m_fetchers.begin(); it != m_fetchers.end();)
    {
        if (!leaders.contains(it->first) || it->second->dead())
        {
            if (!it->second->dead())
                it->second->stop();
            m_dead_fetchers.push_back(std::move(it->second));
            it = m_fetchers.erase(it);
        }
        else
        {
            it->second->tick(now_ms);
            ++it;
        }
    }
    if (m_node_client_addr.empty())
        for (const auto& n : m_nodes.nodes)
        {
            auto eps = resolve_all(n.client_host, std::to_string(n.client_port).c_str(), AF_UNSPEC);
            if (!eps.empty())
                m_node_client_addr[n.number] = {eps.front().addr, eps.front().len};
        }
    const cluster_node* me = m_nodes.self_node();
    for (const int32_t leader : leaders)
    {
        if (m_fetchers.contains(leader))
            continue;
        const uint32_t node = node_of_broker(leader);
        auto a = m_node_client_addr.find(node);
        if (a == m_node_client_addr.end() || !me)
            continue;
        // The leading broker's port: the node's client port, or the port after it for each shard.
        sockaddr_storage addr = a->second.first;
        const uint16_t port = static_cast<uint16_t>(m_shards > 1 && !m_one_broker
                                                        ? m_nodes.nodes[node].client_port + 1 + shard_of_broker(leader)
                                                        : m_nodes.nodes[node].client_port);
        if (addr.ss_family == AF_INET)
            reinterpret_cast<sockaddr_in*>(&addr)->sin_port = htons(port);
        else
            reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port = htons(port);
        auto f = std::make_unique<replica_fetcher>(*this, m_loop, leader, addr, a->second.second,
                                                   m_node_client_tls_on ? &m_node_client_tls : nullptr,
                                                   m_nodes.nodes[node].client_host, "__node." + me->name,
                                                   replica_password(m_nodes.secret, me->name), broker_id(m_shard));
        f->start();
        m_fetchers.emplace(leader, std::move(f));
    }
}

namespace
{
// A leader's view of its followers as the pure functions take it.
std::map<int32_t, isr::follower> followers_of(const partition& p)
{
    std::map<int32_t, isr::follower> out;
    for (const auto& [b, end] : p.follower_leo)
        out[b].end = end;
    for (const auto& [b, ms] : p.follower_caught_ms)
        out[b].caught_ms = ms;
    return out;
}
}   // namespace

void stream_run::advance_hw(partition& p)
{
    const topic_meta* t = m_topics.find(p.topic);
    if (!t || !p.leader || static_cast<size_t>(p.index) >= t->owners.size())
        return;
    if (replicas_of(*t, static_cast<size_t>(p.index)).size() <= 1)
        return;
    std::vector<int32_t> in_sync;
    for (const int32_t r : isr_of(*t, static_cast<size_t>(p.index)))
        in_sync.push_back(leader_broker(r));
    const int64_t hw = isr::watermark(p.hw, p.log->high_watermark(), broker_id(m_shard), in_sync, followers_of(p));
    if (hw <= p.hw)
        return;
    p.hw = hw;
    std::vector<std::function<void(bool)>> due;
    std::erase_if(p.hw_waiters, [&](auto& w) {
        if (w.first > hw)
            return false;
        due.push_back(std::move(w.second));
        return true;
    });
    for (auto& fn : due)
        fn(true);
    wake_fetches(p);
}

void stream_run::check_isr(int64_t now_ms)
{
    if (!m_clustered || now_ms - m_last_isr_check_ms < 1000)
        return;
    m_last_isr_check_ms = now_ms;
    const int32_t me = broker_id(m_shard);
    for (auto& [name, parts] : m_parts)
    {
        const topic_meta* t = m_topics.find(name);
        if (!t)
            continue;
        for (auto& p : parts)
        {
            if (!p || !p->log || !p->leader || static_cast<size_t>(p->index) >= t->owners.size())
                continue;
            const auto replicas = replicas_of(*t, static_cast<size_t>(p->index));
            if (replicas.size() <= 1)
                continue;
            const auto isr = isr_of(*t, static_cast<size_t>(p->index));
            std::vector<int32_t> reps, in_sync;
            for (const int32_t r : replicas)
                reps.push_back(leader_broker(r));
            for (const int32_t r : isr)
                in_sync.push_back(leader_broker(r));
            const std::vector<int32_t> next =
                isr::next_in_sync(now_ms, replica_lag_ms, p->hw, me, reps, in_sync, followers_of(*p));
            if (next == in_sync)
                continue;
            // The change proposed through shard 0, which holds the controller's link; its record comes back to all.
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::cluster_isr));
            w.bytes(name);
            w.u32(static_cast<uint32_t>(p->index));
            w.u32(static_cast<uint32_t>(me));
            w.u32(static_cast<uint32_t>(next.size()));
            for (const int32_t r : next)
                w.u32(static_cast<uint32_t>(r));
            ask(0, w.take(), [](bool, std::string_view) {});
        }
    }
}

void stream_run::watch_nodes(int64_t now_ms)
{
    if (!m_cluster || m_shard != 0)
        return;
    // Every node says it lives to the controller's leader, which counts it.
    if (now_ms - m_last_heartbeat_ms >= heartbeat_every_ms)
    {
        m_last_heartbeat_ms = now_ms;
        const int32_t cb = m_cluster->controller_broker();
        if (cb >= 0 && node_of_broker(cb) != m_node_number)
            m_cluster->send_to(node_of_broker(cb), 'B', std::to_string(m_node_number));
    }
    if (!m_cluster->is_leader())
    {
        m_node_seen.clear();
        return;
    }
    bool changed = false;
    for (const auto& n : m_nodes.nodes)
    {
        if (n.number == m_node_number)
            continue;
        auto [it, fresh] = m_node_seen.try_emplace(n.number, now_ms);
        if (fresh || now_ms - it->second <= session_timeout_ms)
        {
            if (!fresh && now_ms - it->second <= session_timeout_ms && m_fenced.erase(n.number))
                LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": node " + n.name + " is back").c_str());
            continue;
        }
        if (!m_fenced.insert(n.number).second)
            continue;
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": node " + n.name + " has not been heard from for " +
                  std::to_string(session_timeout_ms / 1000) + " s; its partitions are led elsewhere").c_str());
        // Each partition it led to the first of its in-sync replicas on a node that lives; none: an unclean
        // election only where the topic allows it, else the partition waits for it (Kafka's ELR keeps the last ISR).
        for (const auto& [name, tc] : std::map<std::string, topic_meta>(m_topics.all()))
        {
            topic_meta* t = m_topics.find_mut(name);
            for (size_t i = 0; i < t->owners.size(); ++i)
            {
                const auto replicas = replicas_of(*t, i);
                if (replicas.size() <= 1)
                    continue;
                auto isr = isr_of(*t, i);
                const bool led_there = node_of_broker(t->owners[i]) == n.number;
                std::erase_if(isr, [&](int32_t r) { return node_of_broker(r) == n.number; });
                t->isr.resize(t->owners.size());
                t->replicas.resize(t->owners.size());
                t->epochs.resize(t->owners.size());
                if (t->replicas[i].empty())
                    t->replicas[i] = replicas;
                if (!led_there)
                {
                    if (!isr.empty() && isr != isr_of(*t, i))
                    {
                        t->isr[i] = isr;
                        changed = true;
                    }
                    continue;
                }
                const auto u = t->configs.find("unclean.leader.election.enable");
                const bool unclean = u != t->configs.end() && u->second == "true";
                const auto alive = [&](int32_t r) {
                    return !m_fenced.contains(node_of_broker(r)) && node_of_broker(r) != n.number;
                };
                const int32_t next = isr::elect(replicas, isr, alive, unclean);
                if (next >= 0 && std::find(isr.begin(), isr.end(), next) == isr.end())
                    isr = {next};
                if (next < 0)
                    continue;
                t->owners[i] = next;
                t->isr[i] = isr;
                t->epochs[i] += 1;
                changed = true;
            }
        }
    }
    // auto.leader.rebalance.enable: every five minutes, each partition led elsewhere than its preferred replica
    // goes back to it when that one lives and is in sync.
    if (m_last_rebalance_ms == 0)
        m_last_rebalance_ms = now_ms;
    else if (now_ms - m_last_rebalance_ms >= leader_rebalance_ms)
    {
        m_last_rebalance_ms = now_ms;
        size_t moved = 0;
        for (const auto& [name, tc] : std::map<std::string, topic_meta>(m_topics.all()))
        {
            topic_meta* t = m_topics.find_mut(name);
            for (size_t i = 0; i < t->owners.size(); ++i)
                if (replicas_of(*t, i).size() > 1 && elect_partition(*t, i, 0) == err::none)
                    ++moved;
        }
        if (moved)
        {
            changed = true;
            LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": " + std::to_string(moved) +
                      " partitions given back to their preferred leaders").c_str());
        }
    }
    if (changed)
    {
        std::string why;
        save_topics(why);
    }
}

bool stream_run::broker_known(int32_t b) const
{
    if (b < 0 || leader_broker(b) != b)
        return false;
    if (!m_clustered)
        return node_of_broker(b) == 0 && shard_of_broker(b) < std::max<uint32_t>(1, m_shards);
    for (const auto& n : m_nodes.nodes)
        if (n.number == node_of_broker(b))
            return shard_of_broker(b) < std::max<uint32_t>(1, m_shards);
    return false;
}

int16_t stream_run::elect_partition(topic_meta& t, size_t p, int8_t type)
{
    const auto replicas = replicas_of(t, p);
    const auto isr = isr_of(t, p);
    const auto alive = [&](int32_t b) { return !m_fenced.contains(node_of_broker(b)); };
    const auto in_sync = [&](int32_t b) {
        return std::any_of(isr.begin(), isr.end(), [&](int32_t r) { return leader_broker(r) == leader_broker(b); });
    };
    int32_t next = -1;
    std::vector<int32_t> next_isr = isr;
    if (type == 0)
    {
        const int32_t preferred = replicas.front();
        if (leader_broker(t.owners[p]) == leader_broker(preferred))
            return err::election_not_needed;
        if (!in_sync(preferred) || !alive(preferred))
            return err::preferred_leader_not_available;
        next = preferred;
    }
    else
    {
        // Unclean: only where the leader is gone, and then any live replica, in sync or not.
        if (alive(t.owners[p]))
            return err::election_not_needed;
        next = isr::elect(replicas, {}, alive, true);
        if (next < 0)
            return err::eligible_leaders_not_available;
        if (!in_sync(next))
            next_isr = {next};
    }
    fill_cluster_lists(t);
    t.owners[p] = next;
    t.isr[p] = next_isr;
    t.epochs[p] += 1;
    return err::none;
}

bool stream_run::finish_reassignment(topic_meta& t, size_t p)
{
    if (!reassigning(t, p))
        return false;
    const auto adding = adding_of(t, p), removing = removing_of(t, p), isr = isr_of(t, p);
    const auto has = [&](const std::vector<int32_t>& v, int32_t b) {
        return std::any_of(v.begin(), v.end(), [&](int32_t r) { return leader_broker(r) == leader_broker(b); });
    };
    for (const int32_t a : adding)
        if (!has(isr, a))
            return false;
    std::vector<int32_t> target, next_isr;
    for (const int32_t r : replicas_of(t, p))
        if (!has(removing, r))
            target.push_back(r);
    for (const int32_t r : isr)
        if (has(target, r))
            next_isr.push_back(r);
    if (target.empty() || next_isr.empty())
        return false;
    int32_t leader = t.owners[p];
    const bool moves = !has(target, leader);
    if (moves)
    {
        leader = isr::elect(target, next_isr, [&](int32_t b) { return !m_fenced.contains(node_of_broker(b)); }, false);
        if (leader < 0)
            return false;
    }
    fill_cluster_lists(t);
    t.replicas[p] = std::move(target);
    t.isr[p] = std::move(next_isr);
    t.adding[p].clear();
    t.removing[p].clear();
    if (moves)
    {
        t.owners[p] = leader;
        t.epochs[p] += 1;
    }
    return true;
}

int16_t stream_run::reassign_partition(topic_meta& t, size_t p, const std::vector<int32_t>* target, bool allow_rf,
                                       std::string& why, bool& changed)
{
    const auto adding = adding_of(t, p);
    const auto has = [&](const std::vector<int32_t>& v, int32_t b) {
        return std::any_of(v.begin(), v.end(), [&](int32_t r) { return leader_broker(r) == leader_broker(b); });
    };
    // What the partition held before any reassignment: its replicas less those one adds.
    std::vector<int32_t> original;
    for (const int32_t r : replicas_of(t, p))
        if (!has(adding, r))
            original.push_back(r);
    const auto alive = [&](int32_t b) { return !m_fenced.contains(node_of_broker(b)); };
    if (!target)
    {
        if (!reassigning(t, p))
            return err::no_reassignment_in_progress;
        std::vector<int32_t> isr;
        for (const int32_t r : isr_of(t, p))
            if (has(original, r))
                isr.push_back(r);
        int32_t leader = t.owners[p];
        if (!has(original, leader))
        {
            leader = isr::elect(original, isr, alive, false);
            if (leader < 0)
            {
                why = "none of the replicas it had before is in sync to lead it again";
                return err::invalid_replica_assignment;
            }
            t.epochs.resize(t.owners.size());
            t.owners[p] = leader;
            t.epochs[p] += 1;
        }
        fill_cluster_lists(t);
        t.replicas[p] = original;
        t.isr[p] = isr.empty() ? std::vector<int32_t>{leader} : isr;
        t.adding[p].clear();
        t.removing[p].clear();
        changed = true;
        return err::none;
    }
    if (target->empty())
    {
        why = "a partition needs at least one replica";
        return err::invalid_replica_assignment;
    }
    std::set<uint32_t> nodes;
    for (size_t i = 0; i < target->size(); ++i)
    {
        const int32_t b = (*target)[i];
        if (!broker_known(b))
        {
            why = "no broker " + std::to_string(b) + " in this cluster";
            return err::invalid_replica_assignment;
        }
        if (!nodes.insert(node_of_broker(b)).second)
        {
            why = "two replicas on node " + std::to_string(node_of_broker(b)) + "; each replica needs a node of its own";
            return err::invalid_replica_assignment;
        }
    }
    if (!allow_rf && target->size() != original.size())
    {
        why = "the partition has " + std::to_string(original.size()) + " replicas, and the request does not allow "
              "changing how many";
        return err::invalid_replication_factor;
    }
    if (!m_clustered)
    {
        if (target->size() == 1 && leader_broker((*target)[0]) == leader_broker(t.owners[p]))
            return err::none;
        why = "one node keeps one replica; a partition moves between shards with socketley <stream> move";
        return err::invalid_replica_assignment;
    }
    std::vector<int32_t> add, remove, replicas = *target;
    for (const int32_t b : *target)
        if (!has(original, b))
            add.push_back(b);
    for (const int32_t b : original)
        if (!has(*target, b))
        {
            remove.push_back(b);
            replicas.push_back(b);
        }
    if (add.empty() && remove.empty() && !reassigning(t, p) && replicas == replicas_of(t, p))
        return err::none;
    fill_cluster_lists(t);
    t.replicas[p] = replicas;
    t.adding[p] = add;
    t.removing[p] = remove;
    // In-sync replicas it no longer has (a cancelled addition) leave the set.
    std::erase_if(t.isr[p], [&](int32_t r) { return !has(replicas, r); });
    if (t.isr[p].empty())
        t.isr[p] = {t.owners[p]};
    finish_reassignment(t, p);
    changed = true;
    return err::none;
}

double stream_run::throttle_rate(const char* key) const
{
    const auto it = m_topics.broker().find(key);
    if (it == m_topics.broker().end())
        return 0;
    int64_t v = 0;
    std::from_chars(it->second.data(), it->second.data() + it->second.size(), v);
    return v > 0 ? static_cast<double>(v) : 0;
}

bool stream_run::replica_throttled(const topic_meta& t, int32_t p, int32_t mover, int32_t listed, const char* key) const
{
    if (p >= 0 && static_cast<size_t>(p) < t.owners.size())
        for (const int32_t a : adding_of(t, static_cast<size_t>(p)))
            if (leader_broker(a) == leader_broker(mover))
                return true;
    const auto it = t.configs.find(key);
    if (it == t.configs.end() || it->second.empty())
        return false;
    if (it->second == "*")
        return true;
    // "<partition>:<broker>,…"
    const std::string want = std::to_string(p) + ":" + std::to_string(listed);
    std::string_view v = it->second;
    while (!v.empty())
    {
        const size_t comma = std::min(v.find(','), v.size());
        std::string_view one = v.substr(0, comma);
        while (!one.empty() && one.front() == ' ')
            one.remove_prefix(1);
        while (!one.empty() && one.back() == ' ')
            one.remove_suffix(1);
        if (one == want)
            return true;
        v.remove_prefix(std::min(comma + 1, v.size()));
    }
    return false;
}

}   // namespace socketley::stream
