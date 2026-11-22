// A stream's replication between nodes (P2, 8.5): which partitions a shard leads or follows, the followers' fetchers,
// the leader's high watermark and in-sync replicas, and the controller's leader fencing silent nodes and electing new
// leaders from what was in sync.
#include "stream_run.h"

#include "stream_cluster.h"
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
            fp.partition_max_bytes = 1 << 20;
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
            if (!p || p->leader || p->leader_broker != leader || pd.error_code)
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

void stream_run::advance_hw(partition& p)
{
    const topic_meta* t = m_topics.find(p.topic);
    if (!t || !p.leader || static_cast<size_t>(p.index) >= t->owners.size())
        return;
    const auto isr = isr_of(*t, static_cast<size_t>(p.index));
    if (replicas_of(*t, static_cast<size_t>(p.index)).size() <= 1)
        return;
    const int32_t me = broker_id(m_shard);
    int64_t hw = p.log->high_watermark();
    for (const int32_t r : isr)
    {
        const int32_t b = leader_broker(r);
        if (b == me)
            continue;
        auto it = p.follower_leo.find(b);
        hw = std::min(hw, it == p.follower_leo.end() ? std::max<int64_t>(p.hw, p.log->start()) : it->second);
    }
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
            std::vector<int32_t> next;
            for (const int32_t r : replicas)
            {
                const int32_t b = leader_broker(r);
                const bool in = std::find(isr.begin(), isr.end(), r) != isr.end();
                if (b == me)
                {
                    next.push_back(r);
                    continue;
                }
                const auto caught = p->follower_caught_ms.find(b);
                const auto leo = p->follower_leo.find(b);
                if (in && (caught == p->follower_caught_ms.end() ? false : now_ms - caught->second > replica_lag_ms))
                    continue;   // shrunk: it has not caught up for replica.lag.time.max.ms
                if (in || (leo != p->follower_leo.end() && p->hw >= 0 && leo->second >= p->hw))
                    next.push_back(r);
            }
            if (next == isr)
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
                int32_t next = -1;
                for (const int32_t r : isr)
                    if (!m_fenced.contains(node_of_broker(r)))
                    {
                        next = r;
                        break;
                    }
                if (next < 0)
                {
                    const auto u = t->configs.find("unclean.leader.election.enable");
                    if (u != t->configs.end() && u->second == "true")
                        for (const int32_t r : replicas)
                            if (!m_fenced.contains(node_of_broker(r)) && node_of_broker(r) != n.number)
                            {
                                next = r;
                                isr = {r};
                                break;
                            }
                }
                if (next < 0)
                    continue;
                t->owners[i] = next;
                t->isr[i] = isr;
                t->epochs[i] += 1;
                changed = true;
            }
        }
    }
    if (changed)
    {
        std::string why;
        save_topics(why);
    }
}

}   // namespace socketley::stream
