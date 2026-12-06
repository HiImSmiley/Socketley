// A stream's replication between nodes (P2, 8.5): which partitions a shard leads or follows, the followers' fetchers,
// the leader's high watermark and in-sync replicas, and the controller's leader fencing silent nodes and electing new
// leaders from what was in sync.
#include "stream_run.h"
#include "stream_node_frames.h"

#include <algorithm>

#include "stream_cluster.h"
#include "stream_isr.h"
#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/net/peer_address.h"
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
// How often shard 0 looks at the shards' load, and the bytes a round below which no shard counts as busy.
constexpr int64_t shard_balance_ms = 300000;
constexpr uint64_t shard_busy_bytes = 64ull << 20;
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
                const bool was = p->role_known && p->leader;
                p->role_known = true;
                // A replicated partition only on metadata caught up with the controller's (a partition of one replica
                // has nobody else to lead it, and is written without the lease as well).
                p->leader = !p->releasing && lb == me &&
                            (!m_clustered || m_meta_caught_up || replicas_of(*t, static_cast<size_t>(p->index)).size() <= 1);
                p->leader_broker = lb;
                // The coordinators follow the internal topics' leaders.
                if (m_clustered && name == "__consumer_offsets" && p->log)
                {
                    if (p->leader && !was)
                        took_offsets_partition(*p);
                    else if (!p->leader && was)
                        left_offsets_partition(*p);
                }
                if (name == "__share_group_state" && p->log)
                {
                    if (p->leader && !was)
                        took_share_state_partition(*p);
                    else if (!p->leader && was)
                        left_share_state_partition(*p);
                }
                if (name == "__transaction_state" && p->log)
                {
                    if (p->leader && !was)
                        took_txn_partition(*p);
                    else if (!p->leader && was)
                        left_txn_partition(*p);
                }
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

std::string stream_run::build_replica_fetch(int32_t leader, int32_t self_broker, int16_t v, bool& syncing)
{
    syncing = false;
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
            // Under --fsync always the end a follower reports is its durable one (8.5), so acks=all means on the
            // disk of every in-sync replica: a partition whose last records are still syncing waits for them,
            // and the fetch goes on without it.
            if (p->log->opts().sync == seglog::sync_policy::always && p->log->end() > p->log->high_watermark())
            {
                syncing = syncing || !p->log->offline();
                continue;
            }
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
    // A fetch sent while a partition still syncs (its sync took past the fetcher's 200 ms) comes back at once, so the
    // one after the sync, which takes that partition, is not held behind it for the whole wait.
    if (syncing)
        q.max_wait_ms = 20;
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
                const int64_t was = p->log->end();
                const bool cut = p->log->truncate_to(std::max(pd.diverging_epoch.end_offset, p->log->start()), new_end);
                if (cut && new_end < was)
                    cut_back(*p);
                if (cut)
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
                    // A replica keeps the producers and transactions as its leader does, to lead them after it.
                    track_replicated(*p, recs.data() + at, b);
                }
                at += b.size();
            }
            p->hw = std::min(pd.high_watermark, p->log->end());
            // Where the leader's log starts now (DeleteRecords, retention): this one starts there too.
            if (pd.log_start_offset > p->log->start())
                p->log->delete_before(std::min(pd.log_start_offset, p->log->high_watermark()));
            // Fetched again once what came is on the disk (it was left out of the fetches until then).
            if (p->log->opts().sync == seglog::sync_policy::always && p->log->end() > p->log->high_watermark())
                p->log->when_durable(p->log->end(), [this, alive = m_alive, leader](bool) {
                    if (!*alive)
                        return;
                    if (auto f = m_fetchers.find(leader); f != m_fetchers.end() && !f->second->dead())
                        f->second->kick();
                });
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
    // The leaders this shard follows partitions of; none while it leaves: a node stopping needs nothing more of its
    // replicas, and one that fetched would look in sync to their leaders, which took it back into the in-sync sets
    // the controlled shutdown took it out of (most of all after the controller moved, the fence it kept gone with it).
    std::set<int32_t> leaders;
    if (!m_leaving && !m_stopped)
        for (const auto& [name, parts] : m_parts)
            for (const auto& p : parts)
                if (p && p->log && !p->leader && p->leader_broker >= 0 && p->leader_broker != broker_id(m_shard))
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
    // Each node's client address, resolved once it is known: at the start, and for a node `nodes reload` added or
    // one whose name did not resolve, again at most every ten seconds.
    for (const auto& n : m_nodes.nodes)
    {
        if (m_node_client_addr.contains(n.number))
            continue;
        int64_t& tried = m_node_addr_tried_ms[n.number];
        if (tried && now_ms - tried < 10000)
            continue;
        tried = now_ms;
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
        // A replica signs in with the node's password, which reads past --acl: never in cleartext to a public
        // address, the rule the node link keeps (its Kafka ports need --tls for that).
        if (!m_node_client_tls_on && socketley::is_public_address(reinterpret_cast<const sockaddr*>(&addr)))
        {
            if (m_cleartext_said.insert(node).second)
                LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": node " + m_nodes.nodes[node].name + " is at a "
                           "public address and this stream's Kafka ports have no --tls: its partitions are not followed, "
                           "since a replica signs in with the node's password").c_str());
            continue;
        }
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
    std::vector<std::function<void(int16_t)>> due;
    if (replicas_of(*t, static_cast<size_t>(p.index)).size() <= 1)
    {
        // A partition of one replica reads to its log's end and has no watermark of its own. One that had one -- a
        // move to another node made its new copy a follower first, which took its leader's -- lets go of it, or its
        // reads would stop there and every acks=all answer would wait for a watermark that no follower moves.
        if (p.hw < 0)
            return;
        p.hw = -1;
        for (auto& w : p.hw_waiters)
            due.push_back(std::move(w.fn));
        p.hw_waiters.clear();
        for (auto& fn : due)
            fn(err::none);
        wake_fetches(p);
        return;
    }
    std::vector<int32_t> in_sync;
    for (const int32_t r : isr_of(*t, static_cast<size_t>(p.index)))
        in_sync.push_back(leader_broker(r));
    // KIP-966: the high watermark moves only while the in-sync set holds min.insync.replicas (or every replica, where
    // there are fewer). Else a record no acks=all producer was told of became readable on the leader alone, and the
    // eligible replica elected after it may never have had it: read once, then gone.
    const auto replicas = replicas_of(*t, static_cast<size_t>(p.index)).size();
    if (static_cast<int64_t>(in_sync.size()) < std::min<int64_t>(min_insync(*t), static_cast<int64_t>(replicas)))
    {
        // A leader that knows no watermark (it started with this in-sync set) reads to where its log ends now, which
        // every eligible leader has; without one its readers would go on to whatever it alone takes after.
        if (p.hw < 0)
        {
            p.hw = p.log->high_watermark();
            wake_fetches(p);
        }
        return;
    }
    const int64_t hw = isr::watermark(p.hw, p.log->high_watermark(), broker_id(m_shard), in_sync, followers_of(p));
    if (hw <= p.hw)
        return;
    p.hw = hw;
    std::erase_if(p.hw_waiters, [&](auto& w) {
        if (w.end > hw)
            return false;
        due.push_back(std::move(w.fn));
        return true;
    });
    for (auto& fn : due)
        fn(err::none);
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
            // acks=all answers waiting past their timeout, or whose in-sync set fell under min.insync.replicas.
            if (!p->hw_waiters.empty())
            {
                const bool short_isr =
                    static_cast<int64_t>(isr_of(*t, static_cast<size_t>(p->index)).size()) < min_insync(*t);
                std::vector<std::pair<std::function<void(int16_t)>, int16_t>> due;
                std::erase_if(p->hw_waiters, [&](auto& w) {
                    if (!short_isr && now_ms < w.deadline_ms)
                        return false;
                    due.emplace_back(std::move(w.fn), short_isr ? err::not_enough_replicas_after_append
                                                                : err::request_timed_out);
                    return true;
                });
                for (auto& [fn, e] : due)
                    fn(e);
            }
            const auto replicas = replicas_of(*t, static_cast<size_t>(p->index));
            if (replicas.size() <= 1)
            {
                // A watermark a move left behind let go of within a second, whether or not a produce comes.
                if (p->hw >= 0)
                    advance_hw(*p);
                continue;
            }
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
        // Not while leaving: the controller fenced this node when it said so ('S'), and a heartbeat would tell it
        // the node is back, which puts its replicas into the in-sync sets again until it is gone.
        if (cb >= 0 && node_of_broker(cb) != m_node_number && !m_leaving)
            m_cluster->send_to(node_of_broker(cb), 'B', node_frame::encode_beat(m_node_number, now_ms));
        // The controller's own node holds its lease while a quorum of voters answers it.
        else if (cb >= 0 && m_cluster->is_leader() && m_cluster->has_quorum() &&
                 m_cluster->applied_index() >= m_cluster->commit_index())
        {
            renew_lease(now_ms + lease_ms);
            if (!m_meta_caught_up)
            {
                m_meta_caught_up = true;
                refresh_roles();
            }
        }
    }
    take_offered_lease();
    if (!m_cluster->is_leader())
    {
        // Its fences go with the role: kept, a node that once led the controller left out of every in-sync set it
        // proposes a node the controller now hears from.
        m_node_seen.clear();
        m_fenced.clear();
        return;
    }
    ensure_internal_topics();
    bool changed = false;
    for (const auto& n : m_nodes.nodes)
    {
        if (n.number == m_node_number)
            continue;
        // Stopped in a controlled shutdown, as the metadata says, perhaps while another node led the controller: fenced
        // here too, until it is heard from again.
        if (node_stopped(n.number))
        {
            if (!m_fenced.contains(n.number))
                changed = fence_node(n.number, "node " + n.name) || changed;
            continue;
        }
        auto [it, fresh] = m_node_seen.try_emplace(n.number, now_ms);
        if (fresh || now_ms - it->second <= session_timeout_ms)
        {
            if (!fresh && now_ms - it->second <= session_timeout_ms && m_fenced.erase(n.number))
                LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": node " + n.name + " is back").c_str());
            continue;
        }
        if (m_fenced.contains(n.number))
            continue;
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": node " + n.name + " has not been heard from for " +
                  std::to_string(session_timeout_ms / 1000) + " s; its partitions are led elsewhere").c_str());
        changed = fence_node(n.number, "node " + n.name) || changed;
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

bool stream_run::fence_node(uint32_t number, const std::string& name)
{
    if (!m_fenced.insert(number).second)
        return false;
    bool changed = false;
    // Each partition it led to the first of its in-sync replicas on a node that lives; none: an unclean election
    // only where the topic allows it, else the partition waits for it (Kafka's ELR keeps the last ISR).
    for (const auto& [tname, tc] : std::map<std::string, topic_meta>(m_topics.all()))
    {
        topic_meta* t = m_topics.find_mut(tname);
        for (size_t i = 0; i < t->owners.size(); ++i)
        {
            const auto replicas = replicas_of(*t, i);
            if (replicas.size() <= 1)
                continue;
            auto isr = isr_of(*t, i);
            const auto before = isr;
            const bool led_there = node_of_broker(t->owners[i]) == number;
            std::erase_if(isr, [&](int32_t r) { return node_of_broker(r) == number; });
            if (isr != before && !isr.empty())
                update_elr(*t, i, before, isr);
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
            const auto alive = [&](int32_t r) { return !m_fenced.contains(node_of_broker(r)); };
            int32_t next = isr::elect(replicas, isr, alive, false);
            // No in-sync replica lives: an eligible one (KIP-966) leads cleanly, else unclean where allowed.
            if (next < 0)
            {
                const auto elr = elr_of(*t, i);
                next = isr::elect(elr, elr, alive, false);
                if (next >= 0)
                {
                    isr = {next};
                    t->elr.resize(t->owners.size());
                    std::erase(t->elr[i], next);
                }
            }
            if (next < 0 && unclean)
                next = isr::elect(replicas, {}, alive, true);
            if (next < 0)
            {
                LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + tname + "/" + std::to_string(i) +
                          " has no in-sync replica but on " + name + "; it waits for it").c_str());
                continue;
            }
            if (std::find(isr.begin(), isr.end(), next) == isr.end())
                isr = {next};
            t->owners[i] = next;
            t->isr[i] = isr;
            t->epochs[i] += 1;
            changed = true;
        }
    }
    return changed;
}

bool stream_run::in_sync_sets_here() const
{
    // A replica of this node in an in-sync set beside another node's: one a controlled shutdown takes it out of.
    for (const auto& [name, t] : m_topics.all())
        for (size_t i = 0; i < t.owners.size(); ++i)
        {
            const auto isr = isr_of(t, i);
            if (isr.size() > 1 && std::any_of(isr.begin(), isr.end(), [&](int32_t r) { return led_on_this_node(r); }) &&
                std::any_of(isr.begin(), isr.end(), [&](int32_t r) { return !led_on_this_node(r); }))
                return true;
        }
    return false;
}

bool stream_run::replicas_here() const
{
    for (const auto& [name, t] : m_topics.all())
        for (size_t i = 0; i < t.owners.size(); ++i)
        {
            const auto replicas = replicas_of(t, i);
            if (replicas.size() > 1 &&
                std::any_of(replicas.begin(), replicas.end(), [&](int32_t r) { return led_on_this_node(r); }))
                return true;
        }
    return false;
}

bool stream_run::leads_replicated_here() const
{
    for (const auto& [name, t] : m_topics.all())
        for (size_t i = 0; i < t.owners.size(); ++i)
            if (led_on_this_node(t.owners[i]) && replicas_of(t, i).size() > 1)
            {
                // Only where another replica could lead it: one in sync on another node.
                for (const int32_t r : isr_of(t, i))
                    if (!led_on_this_node(r))
                        return true;
            }
    return false;
}

void stream_run::take_offered_lease()
{
    if (!m_cluster || m_lease_offered_until == 0 || m_cluster->applied_index() < m_lease_commit)
        return;
    const int64_t until = m_lease_offered_until;
    m_lease_offered_until = 0;
    renew_lease(until);
    if (!m_meta_caught_up)
    {
        m_meta_caught_up = true;
        refresh_roles();
    }
}

void stream_run::renew_lease(int64_t until_ms)
{
    if (until_ms <= m_lease_until_ms)
        return;
    m_lease_until_ms = until_ms;
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::lease));
    w.u64(static_cast<uint64_t>(until_ms));
    const std::string payload = w.take();
    for (uint32_t s = 1; s < m_shards; ++s)
        ask(s, payload, [](bool, std::string_view) {});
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
        if (target->size() != 1)
        {
            why = "one node keeps one replica of a partition";
            return err::invalid_replica_assignment;
        }
        // Another shard of the node: the partition moves there without a copy.
        const uint32_t to = shard_of_broker((*target)[0]);
        if (to != shard_of_owner(t.owners[p]))
            move_partition(t.name, static_cast<int32_t>(p), to, [this, alive = m_alive, name = t.name, p](bool ok, std::string w) {
                if (*alive && !ok)
                    LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + name + "/" + std::to_string(p) +
                              " did not move: " + w).c_str());
            });
        return err::none;
    }
    std::vector<int32_t> add, remove, replicas = *target;
    for (const int32_t b : *target)
        if (!has(original, b))
        {
            // A node keeps one directory a partition: a replica on another of its shards is a move, not a copy.
            for (const int32_t o : original)
                if (node_of_broker(o) == node_of_broker(b))
                {
                    why = "node " + std::to_string(node_of_broker(b)) + " keeps this partition on broker " +
                          std::to_string(o) + "; it moves between a node's shards with socketley <stream> move";
                    return err::invalid_replica_assignment;
                }
            add.push_back(b);
        }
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

// ─── shards of one node ─────────────────────────────────────────────────────

void stream_run::move_partition(const std::string& topic, int32_t p, uint32_t to_shard,
                                std::function<void(bool, std::string)> done)
{
    if (m_shard != 0)
        return done(false, "a move is shard 0's to make");
    const topic_meta* t = m_topics.find(topic);
    if (!t || p < 0 || static_cast<size_t>(p) >= t->owners.size())
        return done(false, "no partition " + topic + "/" + std::to_string(p));
    if (to_shard >= std::max<uint32_t>(1, m_shards))
        return done(false, "no shard " + std::to_string(to_shard) + "; the stream has " + std::to_string(m_shards));
    const int32_t owner = t->owners[static_cast<size_t>(p)];
    if (!led_on_this_node(owner))
        return done(false, topic + "/" + std::to_string(p) + " is led by node " + std::to_string(node_of_broker(owner)) +
                               "; move it there, or reassign its replicas");
    const uint32_t from = shard_of_owner(owner);
    if (from == to_shard)
        return done(true, {});
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::partition_release));
    w.bytes(topic);
    w.u32(static_cast<uint32_t>(p));
    ask(from, w.take(), [this, alive = m_alive, topic, p, to_shard, from, done = std::move(done)](bool ok, std::string_view answer) {
        if (!*alive)
            return;
        if (!ok || answer != "ok")
            return done(false, ok ? std::string(answer) : "shard " + std::to_string(from) + " did not answer");
        topic_meta* t = m_topics.find_mut(topic);
        if (!t || static_cast<size_t>(p) >= t->owners.size())
            return done(false, "the topic went away");
        const size_t i = static_cast<size_t>(p);
        const int32_t old_b = t->owners[i], new_b = broker_of(node_of_broker(old_b), to_shard);
        // The broker it had among its replicas and in-sync ones is the new one now: the same data, another shard.
        for (auto* lists : {&t->replicas, &t->isr})
            if (i < lists->size())
                std::replace((*lists)[i].begin(), (*lists)[i].end(), old_b, new_b);
        t->owners[i] = new_b;
        t->epochs.resize(t->owners.size());
        t->epochs[i] += 1;
        LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": " + topic + "/" + std::to_string(p) +
                  " moves from shard " + std::to_string(from) + " to shard " + std::to_string(to_shard)).c_str());
        topics_saved();
        std::string why;
        if (!open_partitions(why))
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
        when_meta_done([done](bool saved) { done(saved, saved ? std::string() : "the topics could not be saved"); });
    });
}

void stream_run::pump_releases(int64_t now_ms)
{
    std::erase_if(m_released, [&](const auto& kv) { return now_ms - kv.second > 30000; });
    for (auto it = m_releases.begin(); it != m_releases.end();)
    {
        auto pit = m_parts.find(it->topic);
        std::unique_ptr<partition>* slot =
            pit != m_parts.end() && static_cast<size_t>(it->index) < pit->second.size() ? &pit->second[it->index] : nullptr;
        partition* p = slot ? slot->get() : nullptr;
        // Its writes finished first, and a compaction of it.
        const bool busy = p && p->log &&
                          (!p->log->settled() || (m_compacting && m_compacting_part == std::pair{it->topic, it->index}));
        if (busy && now_ms - it->since_ms < 60000)
        {
            ++it;
            continue;
        }
        if (busy)
        {
            p->releasing = false;
            refresh_roles();
            complete(it->ticket, "error: its writes or its compaction did not finish in 60 s");
            it = m_releases.erase(it);
            continue;
        }
        if (p)
        {
            // acks=all answers still waiting are told no; the producer sends again to the new shard, which knows
            // its sequences from the log.
            for (auto& w : p->hw_waiters)
                w.fn(err::not_leader_or_follower);
            p->hw_waiters.clear();
            if (p->log)
            {
                p->log->close_clean();
                p->log->abandon();
                m_ring.retire(std::move(p->log));
            }
            slot->reset();
            m_released[{it->topic, it->index}] = now_ms;
        }
        complete(it->ticket, "ok");
        it = m_releases.erase(it);
    }
}

void stream_run::balance_shards(int64_t now_ms)
{
    if (m_shard != 0 || m_shards < 2 || m_balancing || m_stopped)
        return;
    if (m_last_balance_ms == 0)
    {
        m_last_balance_ms = now_ms;
        return;
    }
    if (now_ms - m_last_balance_ms < shard_balance_ms)
        return;
    m_last_balance_ms = now_ms;
    m_balancing = true;
    struct one
    {
        std::string topic;
        int32_t index;
        uint64_t bytes;
    };
    auto loads = std::make_shared<std::vector<std::vector<one>>>(m_shards);
    auto left = std::make_shared<uint32_t>(m_shards);
    for (uint32_t s = 0; s < m_shards; ++s)
        ask(s, socketley::stream::command(verb::shard_load), [this, alive = m_alive, loads, left, s](bool ok, std::string_view a) {
            if (!*alive)
                return;
            for (size_t at = 0; ok && at < a.size();)
            {
                const size_t nl = std::min(a.find('\n', at), a.size());
                const std::string_view line = a.substr(at, nl - at);
                at = nl + 1;
                const size_t t1 = line.find('\t'), t2 = line.find('\t', t1 + 1);
                if (t1 == std::string_view::npos || t2 == std::string_view::npos)
                    continue;
                one o{std::string(line.substr(0, t1)), 0, 0};
                std::from_chars(line.data() + t1 + 1, line.data() + t2, o.index);
                std::from_chars(line.data() + t2 + 1, line.data() + line.size(), o.bytes);
                const topic_meta* t = m_topics.find(o.topic);
                // The daemon's own topics and internal ones stay where they are.
                if (t && !t->internal && !topic_is_daemons(o.topic))
                    (*loads)[s].push_back(std::move(o));
            }
            if (--*left)
                return;
            // The busiest and idlest shards by bytes, and by how many partitions they lead.
            uint64_t total = 0;
            uint32_t hot = 0, cold = 0, many = 0, few = 0;
            std::vector<uint64_t> bytes(loads->size());
            for (uint32_t i = 0; i < loads->size(); ++i)
            {
                for (const auto& o : (*loads)[i])
                    bytes[i] += o.bytes;
                total += bytes[i];
                if (bytes[i] > bytes[hot])
                    hot = i;
                if (bytes[i] < bytes[cold])
                    cold = i;
                if ((*loads)[i].size() > (*loads)[many].size())
                    many = i;
                if ((*loads)[i].size() < (*loads)[few].size())
                    few = i;
            }
            const uint64_t mean = total / loads->size();
            std::string topic;
            int32_t index = -1;
            uint32_t to = 0;
            if (bytes[hot] > shard_busy_bytes && bytes[hot] > mean + mean / 2 && hot != cold)
            {
                // The partition that closes the gap most without passing it.
                const uint64_t gap = (bytes[hot] - bytes[cold]) / 2;
                uint64_t best = 0;
                for (const auto& o : (*loads)[hot])
                    if (o.bytes <= gap && o.bytes > best && (*loads)[hot].size() > 1)
                    {
                        best = o.bytes;
                        topic = o.topic;
                        index = o.index;
                        to = cold;
                    }
            }
            if (index < 0 && (*loads)[many].size() >= (*loads)[few].size() + 2)
            {
                // A shard with fewer partitions than another by two (one a --shards change added): the quietest
                // partition of the fullest goes to it.
                uint64_t least = UINT64_MAX;
                for (const auto& o : (*loads)[many])
                    if (o.bytes < least)
                    {
                        least = o.bytes;
                        topic = o.topic;
                        index = o.index;
                        to = few;
                    }
            }
            if (index < 0)
            {
                m_balancing = false;
                return;
            }
            move_partition(topic, index, to, [this, alive = m_alive, topic, index](bool moved, std::string why) {
                if (!*alive)
                    return;
                m_balancing = false;
                if (!moved)
                    LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + topic + "/" + std::to_string(index) +
                              " could not move to an idler shard: " + why).c_str());
            });
        });
}

// ─── internal topics in a cluster ───────────────────────────────────────────

void stream_run::ensure_internal_topics()
{
    if (!m_cluster || !m_cluster->is_leader() || m_topics.find("__consumer_offsets"))
        return;
    topic_meta t;
    t.name = "__consumer_offsets";
    t.id = topic_store::new_id();
    t.internal = true;
    t.configs = {{"cleanup.policy", "compact"}, {"segment.bytes", "104857600"}};
    const int32_t rf = static_cast<int32_t>(std::min<size_t>(3, std::max<size_t>(1, m_nodes.nodes.size())));
    auto load = broker_loads();
    auto rload = replica_loads();
    for (int32_t i = 0; i < offsets_partitions; ++i)
    {
        t.owners.push_back(least_loaded(load));
        t.replicas.push_back(place_replicas(t.owners.back(), rf, rload));
        t.isr.push_back(t.replicas.back());
        t.epochs.push_back(0);
    }
    m_topics.put(std::move(t));
    std::string why;
    if (!save_topics(why))
        LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": __consumer_offsets: " + why).c_str());
}

void stream_run::took_offsets_partition(partition& p)
{
    // What another coordinator held of these groups is read again from the partition, which has it all.
    std::vector<std::string> stale;
    for (const auto& [id, g] : m_groups.all())
        if (offsets_partition_of(id) == p.index)
            stale.push_back(id);
    for (const auto& id : stale)
        m_groups.forget(id);
    std::string opened;
    p.log->replay([this, &opened](const char* bp, const seglog::batch_view& b) { apply_offset_batch(bp, b, opened); });
    // A node's offsets from before it was a cluster, for the groups of this partition.
    std::vector<std::pair<std::string, std::string>> carried;
    for (auto it = m_legacy_offsets.begin(); it != m_legacy_offsets.end();)
    {
        std::string group, topic;
        int32_t part = 0;
        if (parse_offset_key(it->first, group, topic, part) && offsets_partition_of(group) == p.index)
        {
            committed c;
            if (parse_offset_value(it->second, c.offset, c.leader_epoch, c.metadata, c.commit_ms))
                m_groups.apply_commit(group, topic, part, c);
            carried.emplace_back(it->first, it->second);
            it = m_legacy_offsets.erase(it);
        }
        else
            ++it;
    }
    if (!carried.empty())
        persist_offsets(std::move(carried), [](bool) {});
    LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": coordinating the groups of __consumer_offsets/" +
              std::to_string(p.index)).c_str());
}

void stream_run::left_offsets_partition(const partition& p)
{
    std::vector<std::string> gone;
    for (const auto& [id, g] : m_groups.all())
        if (offsets_partition_of(id) == p.index)
            gone.push_back(id);
    for (const auto& id : gone)
        m_groups.forget(id);
}

}   // namespace socketley::stream
