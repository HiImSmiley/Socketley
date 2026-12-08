// A stream's transactions (P3, 6.4): the coordinator of each transactional id on the shard leading its partition of
// __transaction_state, the markers it has the partitions' leaders write, and their side: what a transaction may write
// where, the last stable offset, the aborted ones a read_committed reader is told of.
//
// KIP-890 part 1 without the leader asking the coordinator at each produce: the coordinator gives the partition's
// leader the producer's transaction when AddPartitionsToTxn adds it (txn_allow), before the client hears back, and the
// marker takes it away, so a produce that comes after its transaction ended finds none and is refused; no
// transaction hangs open.
#include "stream_run.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>

#include "stream_cluster.h"
#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/persist/segment_log_recover.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/regex.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr const char* txn_topic_name = "__transaction_state";
// transaction.max.timeout.ms and transactional.id.expiration.ms as Kafka has them.
constexpr int32_t max_txn_timeout_ms = 900000;
constexpr int64_t txn_id_expiration_ms = 7ll * 86400000;
constexpr int64_t txn_timeout_check_ms = 10000;

}   // namespace

// ─── between brokers ────────────────────────────────────────────────────────

void stream_run::ask_broker(int32_t broker, std::string payload, std::function<void(bool, std::string_view)> done)
{
    const uint32_t node = node_of_broker(broker);
    const uint32_t shard = shard_of_broker(broker) % std::max<uint32_t>(1, m_shards);
    if (!m_clustered || node == m_node_number)
        return ask(shard, std::move(payload), std::move(done));
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::relay));
    w.u32(node);
    w.u32(shard);
    w.bytes(payload);
    ask(0, w.take(), std::move(done));
}

// ─── a partition's side ─────────────────────────────────────────────────────

int64_t stream_run::stable_end(const partition& p)
{
    int64_t lso = readable_end(p);
    for (const auto& [pid, t] : p.txns)
        if (t.first >= 0)
            lso = std::min(lso, t.first);
    return lso;
}

void stream_run::load_aborted(partition& p)
{
    p.aborted.clear();
    std::string text;
    if (!p.log || !socketley::read_file(p.log->dir() + "/aborted-txns", text))
        return;
    const int64_t start = p.log->start(), end = p.log->end();
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        long long pid = 0, first = 0, last = 0;
        // One whose marker lies past the end (a crash or a follower's cut took it) is no abort: its transaction is
        // open again, and the offsets may hold another's records.
        if (std::sscanf(text.substr(at, nl - at).c_str(), "%lld %lld %lld", &pid, &first, &last) == 3 && last >= start &&
            last < end)
            p.aborted.push_back({pid, first, last});
        at = nl + 1;
    }
}

void stream_run::cut_back(partition& p)
{
    const int64_t end = p.log->end();
    rebuild_producers(p, p.log->dir());
    p.txns.clear();
    for (const auto& [pid, e] : p.producers)
        if (e.txn_first >= 0)
            p.txns[pid] = {e.epoch, e.txn_first};
    const auto gone = std::remove_if(p.aborted.begin(), p.aborted.end(), [end](const txn::aborted& a) { return a.last >= end; });
    if (gone == p.aborted.end())
        return;
    p.aborted.erase(gone, p.aborted.end());
    std::string text;
    for (const auto& a : p.aborted)
        text += std::to_string(a.producer_id) + " " + std::to_string(a.first) + " " + std::to_string(a.last) + "\n";
    seglog::write_file_atomic(p.log->dir() + "/aborted-txns", text, true);
}

namespace
{
// An aborted transaction's line, synced before its marker is answered: a read_committed reader must never miss one.
void remember_aborted(partition& p, const txn::aborted& a)
{
    p.aborted.push_back(a);
    const std::string path = p.log->dir() + "/aborted-txns";
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    const std::string line = std::to_string(a.producer_id) + " " + std::to_string(a.first) + " " +
                             std::to_string(a.last) + "\n";
    if (::write(fd, line.data(), line.size()) < 0 || ::fdatasync(fd) != 0) {}
    ::close(fd);
}
}   // namespace

void stream_run::write_marker(partition& p, int64_t pid, int16_t epoch, bool commit, int32_t coordinator_epoch,
                              std::function<void(bool)> done)
{
    if (!p.log || !p.leader || p.log->offline())
        return done(false);
    // A marker of an epoch before the transaction's own is an old coordinator's.
    if (auto it = p.txns.find(pid); it != p.txns.end() && epoch < it->second.epoch)
        return done(false);
    const int64_t now = wall::now_ms();
    seglog::batch_builder bb(now);
    bb.add(now, txn::marker_key(commit), false, txn::marker_value(coordinator_epoch), false);
    auto batch = std::make_shared<std::string>(
        bb.finish(static_cast<int16_t>(seglog::attr::transactional | seglog::attr::control), pid, epoch, -1));
    const topic_meta* t = m_topics.find(p.topic);
    seglog::log::appended a;
    if (!p.log->append(batch->data(), static_cast<uint32_t>(batch->size()),
                       t ? epoch_of(*t, static_cast<size_t>(p.index)) : 0, now, false, batch, a))
        return done(false);
    int64_t first = -1;
    if (auto it = p.txns.find(pid); it != p.txns.end())
    {
        first = it->second.first;
        p.txns.erase(it);
    }
    auto& e = p.producers[pid];
    if (first < 0)
        first = e.txn_first;
    e.txn_first = -1;
    // A marker of a raised epoch (KIP-890 part 2, or the coordinator fencing): the producer begins again at it.
    if (epoch > e.epoch)
    {
        e.epoch = epoch;
        e.recent.clear();
    }
    if (!commit && first >= 0)
        remember_aborted(p, {pid, first, a.last});
    const int64_t end = a.last + 1;
    p.log->when_durable(end, [this, alive = m_alive, topic = p.topic, index = p.index, end, done](bool ok) {
        if (!*alive)
            return;
        partition* q = local(topic, index);
        if (!ok || !q)
            return done(false);
        wake_fetches(*q);
        advance_hw(*q);
        if (q->hw >= 0 && q->hw < end)
        {
            q->hw_waiters.push_back({end, [done](int16_t e) { done(e == 0); }, wall::now_ms() + 30000});
            return;
        }
        done(true);
    });
}

void stream_run::track_replicated(partition& p, const char* batch, const seglog::batch_view& b)
{
    if (b.producer_id < 0)
        return;
    if (!b.control())
        return note_producer(p, b, b.base_offset, b.last_offset());
    int type = -1;
    std::string opened;
    const char* bad = nullptr;
    seglog::for_each_record_opened(batch, b, opened, [&](const seglog::record_view& r) { type = txn::marker_type(r.key); },
                                   bad);
    int64_t first = -1;
    if (auto it = p.txns.find(b.producer_id); it != p.txns.end())
    {
        first = it->second.first;
        p.txns.erase(it);
    }
    auto& e = p.producers[b.producer_id];
    if (first < 0)
        first = e.txn_first;
    e.txn_first = -1;
    if (b.producer_epoch > e.epoch)
    {
        e.epoch = b.producer_epoch;
        e.recent.clear();
    }
    if (type == 0 && first >= 0)
        remember_aborted(p, {b.producer_id, first, b.last_offset()});
}

// ─── the coordinator ────────────────────────────────────────────────────────

bool stream_run::coordinates_txn(std::string_view id) const
{
    const topic_meta* t = m_topics.find(txn_topic_name);
    if (!t || t->owners.empty())
        return false;
    const auto idx = static_cast<int32_t>(key_partition(id, t->owners.size()));
    auto it = m_parts.find(txn_topic_name);
    if (it == m_parts.end() || static_cast<size_t>(idx) >= it->second.size() || !it->second[idx])
        return false;
    return it->second[idx]->leader;
}

void stream_run::make_internal_topic(const std::string& name, int32_t partitions)
{
    if (m_topics.find(name))
        return;
    topic_meta t;
    t.name = name;
    t.id = topic_store::new_id();
    t.internal = true;
    t.configs = {{"cleanup.policy", "compact"}, {"segment.bytes", "104857600"}};
    const int32_t rf = static_cast<int32_t>(std::min<size_t>(3, std::max<size_t>(1, m_nodes.nodes.size())));
    auto load = broker_loads();
    auto rload = replica_loads();
    for (int32_t i = 0; i < partitions; ++i)
    {
        t.owners.push_back(least_loaded(load));
        if (m_clustered)
        {
            t.replicas.push_back(place_replicas(t.owners.back(), rf, rload));
            t.isr.push_back(t.replicas.back());
            t.epochs.push_back(0);
        }
    }
    m_topics.put(std::move(t));
    std::string why;
    if (!save_topics(why))
    {
        LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + name + ": " + why).c_str());
        return;
    }
    if (!m_clustered)
    {
        if (!open_partitions(why))
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
        tell_siblings();
    }
}

void stream_run::ensure_txn_topic(std::function<void(bool)> done)
{
    if (m_topics.find(txn_topic_name))
        return done(true);
    const bool here = m_shard == 0 && (!m_cluster || m_cluster->is_leader());
    if (here)
    {
        make_internal_topic(txn_topic_name, offsets_partitions);
        return done(true);
    }
    ask(0, socketley::stream::command(verb::txn_topic), [done](bool ok, std::string_view) { done(ok); });
}

void stream_run::persist_txn(const txn::meta& m, std::function<void(bool)> done)
{
    const topic_meta* t = m_topics.find(txn_topic_name);
    if (!t || t->owners.empty())
        return done(false);
    const auto idx = static_cast<int32_t>(key_partition(m.id, t->owners.size()));
    partition* p = local(txn_topic_name, idx);
    if (!p || !p->leader || !p->log || p->log->offline())
        return done(false);
    const int64_t now = wall::now_ms();
    seglog::batch_builder bb(now);
    const bool gone = m.state == txn::status::dead;
    bb.add(now, txn::log_key(m.id), false, gone ? std::string() : txn::log_value(m), gone);
    auto batch = std::make_shared<std::string>(bb.finish());
    seglog::log::appended a;
    if (!p->log->append(batch->data(), static_cast<uint32_t>(batch->size()), epoch_of(*t, static_cast<size_t>(idx)), now,
                        false, batch, a))
        return done(false);
    const int64_t end = a.last + 1;
    p->log->when_durable(end, [this, alive = m_alive, idx, end, done](bool ok) {
        if (!*alive)
            return;
        partition* q = local(txn_topic_name, idx);
        if (!ok || !q)
            return done(false);
        // The followers' parked fetches woken, as a produce wakes them, or the coordinator's answer waits out their
        // max wait for the high watermark (a second each EndTxn, AddPartitionsToTxn and InitProducerId).
        wake_fetches(*q);
        advance_hw(*q);
        if (q->hw >= 0 && q->hw < end)
        {
            q->hw_waiters.push_back({end, [done](int16_t e) { done(e == 0); }, wall::now_ms() + 30000});
            return;
        }
        done(true);
    });
}

void stream_run::took_txn_partition(partition& p)
{
    std::erase_if(m_txns, [&](const auto& kv) {
        const topic_meta* t = m_topics.find(txn_topic_name);
        return t && !t->owners.empty() && static_cast<int32_t>(key_partition(kv.first, t->owners.size())) == p.index;
    });
    std::string opened;
    p.log->replay([this, &opened](const char* bp, const seglog::batch_view& b) {
        const char* bad = nullptr;
        seglog::for_each_record_opened(bp, b, opened, [this](const seglog::record_view& r) {
            std::string id;
            if (r.key_null || !txn::parse_log_key(r.key, id))
                return;
            if (r.value_null)
            {
                m_txns.erase(id);
                return;
            }
            txn::meta m;
            m.id = id;
            if (txn::parse_log_value(r.value, m))
                m_txns[id] = std::move(m);
        }, bad);
    });
    // What was prepared before this shard led it has its markers written now.
    const int64_t now = wall::now_ms();
    for (auto& [id, m] : m_txns)
    {
        if (m.state == txn::status::prepare_commit || m.state == txn::status::prepare_abort)
        {
            m.markers_due = m.partitions;
            m.groups_due = m.groups;
        }
        m.updated_ms = std::max(m.updated_ms, now - 1);
    }
    for (auto& [id, m] : m_txns)
        if (!m.markers_due.empty() || !m.groups_due.empty())
            write_markers(id);
}

void stream_run::left_txn_partition(const partition& p)
{
    std::erase_if(m_txns, [&](const auto& kv) {
        const topic_meta* t = m_topics.find(txn_topic_name);
        return !t || t->owners.empty() || static_cast<int32_t>(key_partition(kv.first, t->owners.size())) == p.index;
    });
}

void stream_run::write_markers(const std::string& id)
{
    auto it = m_txns.find(id);
    if (it == m_txns.end() || m_txn_marking.contains(id))
        return;
    txn::meta& m = it->second;
    const bool commit = m.state == txn::status::prepare_commit;
    if (m.state != txn::status::prepare_commit && m.state != txn::status::prepare_abort)
        return;
    const topic_meta* tt = m_topics.find(txn_topic_name);
    const int32_t coordinator_epoch =
        tt && !tt->owners.empty() ? epoch_of(*tt, key_partition(id, tt->owners.size())) : 0;
    m_txn_marking.insert(id);
    auto left = std::make_shared<size_t>(m.markers_due.size() + m.groups_due.size() + 1);
    const auto one_done = [this, alive = m_alive, id, left, commit] {
        if (!*alive || --*left > 0)
            return;
        m_txn_marking.erase(id);
        auto jt = m_txns.find(id);
        if (jt == m_txns.end())
            return;
        txn::meta& mm = jt->second;
        if (!mm.markers_due.empty() || !mm.groups_due.empty())
            return;   // the tick writes the rest
        mm.state = commit ? txn::status::complete_commit : txn::status::complete_abort;
        mm.partitions.clear();
        mm.groups.clear();
        // An end past the last epoch moves the transactional id to its next producer id, at epoch 0.
        if (mm.next_producer_id >= 0)
        {
            mm.prev_producer_id = mm.producer_id;
            mm.producer_id = mm.next_producer_id;
            mm.epoch = 0;
            mm.next_producer_id = -1;
        }
        mm.updated_ms = wall::now_ms();
        ++(commit ? m_txn_committed : m_txn_aborted);
        persist_txn(mm, [](bool) {});
    };
    for (const auto& tp : std::set<txn::topic_part>(m.markers_due))
    {
        const topic_meta* t = m_topics.find(tp.first);
        if (!t || tp.second < 0 || static_cast<size_t>(tp.second) >= t->owners.size())
        {
            // A topic deleted since: nothing to mark there.
            m.markers_due.erase(tp);
            one_done();
            continue;
        }
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::txn_marker));
        w.bytes(tp.first);
        w.u32(static_cast<uint32_t>(tp.second));
        w.u64(static_cast<uint64_t>(m.producer_id));
        w.u32(static_cast<uint16_t>(m.epoch));
        w.flag(commit);
        w.u32(static_cast<uint32_t>(coordinator_epoch));
        ask_broker(leader_broker(t->owners[static_cast<size_t>(tp.second)]), w.take(),
                   [this, alive = m_alive, id, tp, one_done](bool ok, std::string_view a) {
                       if (!*alive)
                           return;
                       if (ok && a == "ok")
                           if (auto jt = m_txns.find(id); jt != m_txns.end())
                               jt->second.markers_due.erase(tp);
                       one_done();
                   });
    }
    for (const auto& g : std::set<std::string>(m.groups_due))
    {
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::txn_group_marker));
        w.bytes(g);
        w.u64(static_cast<uint64_t>(m.producer_id));
        w.u32(static_cast<uint16_t>(m.epoch));
        w.flag(commit);
        const int32_t broker = m_clustered ? coordinator_broker("__consumer_offsets", g) : broker_id(coordinator_shard(g));
        if (broker < 0)
        {
            one_done();
            continue;
        }
        ask_broker(broker, w.take(), [this, alive = m_alive, id, g, one_done](bool ok, std::string_view a) {
            if (!*alive)
                return;
            if (ok && a == "ok")
                if (auto jt = m_txns.find(id); jt != m_txns.end())
                    jt->second.groups_due.erase(g);
            one_done();
        });
    }
    one_done();
}

void stream_run::abort_by_coordinator(const std::string& id, bool bump)
{
    auto it = m_txns.find(id);
    if (it == m_txns.end() || it->second.state != txn::status::ongoing)
        return;
    txn::meta& m = it->second;
    if (bump && m.epoch < INT16_MAX - 1)
        ++m.epoch;
    m.state = txn::status::prepare_abort;
    m.markers_due = m.partitions;
    m.groups_due = m.groups;
    m.updated_ms = wall::now_ms();
    persist_txn(m, [this, alive = m_alive, id](bool ok) {
        if (*alive && ok)
            write_markers(id);
    });
}

void stream_run::txn_tick(int64_t now_ms)
{
    if (m_txns.empty() || now_ms - m_last_txn_tick_ms < 1000)
        return;
    m_last_txn_tick_ms = now_ms;
    // Transactions past their timeout looked for every ten seconds, as Kafka's coordinator does
    // (transaction.abort.timed.out.transaction.cleanup.interval.ms): a client with a short transaction.timeout.ms
    // (Jepsen's 1 s) has one aborted between its timeout and ten seconds after, not on the second it runs over.
    const bool look_for_timed_out = now_ms - m_last_txn_timeout_check_ms >= txn_timeout_check_ms;
    if (look_for_timed_out)
        m_last_txn_timeout_check_ms = now_ms;
    std::vector<std::string> timed_out, unmarked, expired;
    for (const auto& [id, m] : m_txns)
    {
        if (m.state == txn::status::ongoing && m.started_ms > 0 && now_ms - m.started_ms > m.timeout_ms)
        {
            if (look_for_timed_out)
                timed_out.push_back(id);
        }
        else if ((m.state == txn::status::prepare_commit || m.state == txn::status::prepare_abort) &&
                 !m_txn_marking.contains(id))
            unmarked.push_back(id);
        else if ((m.state == txn::status::empty || m.state == txn::status::complete_commit ||
                  m.state == txn::status::complete_abort) &&
                 now_ms - m.updated_ms > txn_id_expiration_ms)
            expired.push_back(id);
    }
    for (const auto& id : timed_out)
    {
        LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": transaction " + id + " ran past its timeout; it is "
                  "aborted and its producer fenced").c_str());
        abort_by_coordinator(id, true);
    }
    for (const auto& id : unmarked)
    {
        auto& m = m_txns[id];
        if (m.markers_due.empty() && m.groups_due.empty())
        {
            m.markers_due = m.partitions;
            m.groups_due = m.groups;
        }
        write_markers(id);
    }
    for (const auto& id : expired)
    {
        txn::meta gone = m_txns[id];
        gone.state = txn::status::dead;
        m_txns.erase(id);
        persist_txn(gone, [](bool) {});
    }
}

// ─── the requests ───────────────────────────────────────────────────────────

bool stream_run::init_transactional(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr,
                                    const k::InitProducerIdRequest& q)
{
    k::InitProducerIdResponse resp;
    resp.producer_id = -1;
    resp.producer_epoch = -1;
    const std::string id(q.transactional_id);
    if (!may(*c, acl_op::write, acl_resource::transactional_id, id))
        resp.error_code = err::transactional_id_authorization_failed;
    else if (!coordinates_txn(id))
        resp.error_code = m_topics.find(txn_topic_name) ? err::not_coordinator : err::coordinator_not_available;
    if (resp.error_code)
    {
        respond(c, 22, v, corr, resp);
        return true;
    }
    const auto it = m_txns.find(id);
    const txn::init_decision d = txn::decide_init(it == m_txns.end() ? nullptr : &it->second,
                                                  v >= 3 ? q.producer_id : -1, v >= 3 ? q.producer_epoch : -1,
                                                  q.transaction_timeout_ms, max_txn_timeout_ms);
    if (d.abort_first)
        abort_by_coordinator(id, true);
    if (d.error)
    {
        resp.error_code = d.error;
        respond(c, 22, v, corr, resp);
        return true;
    }
    txn::meta m = it == m_txns.end() ? txn::meta{} : it->second;
    m.id = id;
    if (d.new_id)
    {
        const int64_t pid = next_producer_id();
        if (pid < 0)
        {
            resp.error_code = pid == -2 ? err::coordinator_load_in_progress : err::coordinator_not_available;
            respond(c, 22, v, corr, resp);
            return true;
        }
        m.producer_id = pid;
        m.epoch = 0;
    }
    else
    {
        m.producer_id = d.producer_id;
        m.epoch = d.epoch;
    }
    m.timeout_ms = q.transaction_timeout_ms;
    m.state = txn::status::empty;
    m.partitions.clear();
    m.groups.clear();
    m.started_ms = -1;
    m.updated_ms = wall::now_ms();
    m_txns[id] = m;
    std::weak_ptr<kconn> weak = c;
    persist_txn(m, [this, alive = m_alive, weak, v, corr, pid = m.producer_id, epoch = m.epoch](bool ok) {
        if (!*alive)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        k::InitProducerIdResponse out;
        out.producer_id = ok ? pid : -1;
        out.producer_epoch = ok ? epoch : -1;
        out.error_code = ok ? err::none : err::coordinator_not_available;
        respond(cc, 22, v, corr, out);
        finish(cc);
    });
    return false;
}

bool stream_run::add_partitions_to_txn(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::AddPartitionsToTxnRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::AddPartitionsToTxnResponse>();
    auto keep = std::make_shared<std::deque<std::string>>();
    struct ask
    {
        std::string id;
        int64_t pid;
        int16_t epoch;
        bool verify_only;
        std::vector<std::pair<std::string, std::vector<int32_t>>> topics;
    };
    std::vector<ask> asks;
    const auto topics_of = [](const auto& list) {
        std::vector<std::pair<std::string, std::vector<int32_t>>> out;
        for (const auto& t : list)
            out.emplace_back(std::string(t.name), t.partitions);
        return out;
    };
    if (v < 4)
        asks.push_back({std::string(q.v3_and_below_transactional_id), q.v3_and_below_producer_id,
                        q.v3_and_below_producer_epoch, false, topics_of(q.v3_and_below_topics)});
    else
    {
        // From v4 the request is a broker's, several transactions at once (KIP-890), which acts for the cluster.
        if (!administers(*c, acl_op::cluster_action, acl_resource::cluster, "kafka-cluster"))
        {
            resp->error_code = err::cluster_authorization_failed;
            respond(c, 24, v, corr, *resp);
            return true;
        }
        for (const auto& t : q.transactions)
            asks.push_back({std::string(t.transactional_id), t.producer_id, t.producer_epoch, t.verify_only,
                            topics_of(t.topics)});
    }
    // Each transaction's results in the order asked, answered once the last is in: here when all were at once.
    struct gather
    {
        std::vector<txn_topic_results> results;
        size_t pending{0};
        bool later{false};
    };
    auto g = std::make_shared<gather>();
    g->results.resize(asks.size());
    g->pending = asks.size();
    std::weak_ptr<kconn> weak = c;
    const auto answer = [this, weak, v, corr, resp, keep, g](const std::vector<std::string>& names) {
        if (v < 4)
            resp->results_by_topic_v3_and_below = std::move(g->results[0]);
        else
            for (size_t i = 0; i < g->results.size(); ++i)
            {
                auto& tr = resp->results_by_transaction.emplace_back();
                tr.transactional_id = keep->emplace_back(names[i]);
                tr.topic_results = std::move(g->results[i]);
            }
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        respond(cc, 24, v, corr, *resp);
        if (g->later)
            finish(cc);
    };
    std::vector<std::string> names;
    for (const auto& a : asks)
        names.push_back(a.id);
    for (size_t i = 0; i < asks.size(); ++i)
        add_partitions_one(c, v, asks[i].id, asks[i].pid, asks[i].epoch, asks[i].verify_only, asks[i].topics, keep,
                           [g, i, answer, names](txn_topic_results r) {
                               g->results[i] = std::move(r);
                               if (--g->pending == 0 && g->later)
                                   answer(names);
                           });
    if (g->pending == 0)
    {
        answer(names);
        return true;
    }
    g->later = true;
    return false;
}

void stream_run::add_partitions_one(const std::shared_ptr<kconn>& c, int16_t v, const std::string& id, int64_t pid,
                                    int16_t epoch, bool verify_only,
                                    const std::vector<std::pair<std::string, std::vector<int32_t>>>& topics,
                                    const std::shared_ptr<std::deque<std::string>>& keep,
                                    std::function<void(txn_topic_results)> done)
{
    // Every partition answered with one error, or each its own.
    const auto all = [&](int16_t e) {
        txn_topic_results out;
        for (const auto& [name, parts] : topics)
        {
            auto& tr = out.emplace_back();
            tr.name = keep->emplace_back(name);
            for (const int32_t p : parts)
                tr.results_by_partition.push_back({p, e});
        }
        return out;
    };
    int16_t e = err::none;
    auto it = m_txns.find(id);
    // A broker's (v4) acts for the cluster, checked for the whole request; a client's for its transactional id.
    if (v < 4 && !may(*c, acl_op::write, acl_resource::transactional_id, id))
        e = err::transactional_id_authorization_failed;
    else if (!coordinates_txn(id))
        e = err::not_coordinator;
    else if (it == m_txns.end())
        e = err::invalid_producer_id_mapping;
    else if (const int16_t pe = txn::check_producer(it->second, pid, epoch))
        e = pe;
    else if (it->second.state == txn::status::prepare_commit || it->second.state == txn::status::prepare_abort)
        e = err::concurrent_transactions;
    if (e)
        return done(all(e));
    // verify_only: whether each partition is in the transaction already, nothing added (the leader's check before it
    // takes a transactional batch).
    if (verify_only)
    {
        txn_topic_results out;
        for (const auto& [name, parts] : topics)
        {
            auto& tr = out.emplace_back();
            tr.name = keep->emplace_back(name);
            for (const int32_t p : parts)
                tr.results_by_partition.push_back(
                    {p, it->second.partitions.contains({name, p}) ? err::none : err::invalid_txn_state});
        }
        return done(std::move(out));
    }
    // Each partition known and writable by the client, else none is added (OPERATION_NOT_ATTEMPTED for the rest).
    std::vector<txn::topic_part> wanted;
    bool refused = false;
    for (const auto& [name, parts] : topics)
    {
        const topic_meta* tm = m_topics.find(name);
        for (const int32_t p : parts)
        {
            if (!tm || tm->internal || p < 0 || static_cast<size_t>(p) >= tm->owners.size())
                refused = true;
            else if (v < 4 && !may(*c, acl_op::write, acl_resource::topic, tm->name))
                refused = true;
            else
                wanted.emplace_back(tm->name, p);
        }
    }
    if (refused)
    {
        txn_topic_results out;
        for (const auto& [name, parts] : topics)
        {
            const topic_meta* tm = m_topics.find(name);
            auto& tr = out.emplace_back();
            tr.name = keep->emplace_back(name);
            for (const int32_t p : parts)
            {
                int16_t pe = static_cast<int16_t>(55);   // OPERATION_NOT_ATTEMPTED
                if (!tm || tm->internal || p < 0 || static_cast<size_t>(p) >= tm->owners.size())
                    pe = err::unknown_topic_or_partition;
                else if (v < 4 && !may(*c, acl_op::write, acl_resource::topic, tm->name))
                    pe = err::topic_authorization_failed;
                tr.results_by_partition.push_back({p, pe});
            }
        }
        return done(std::move(out));
    }
    add_to_txn(id, pid, epoch, std::move(wanted), {}, false,
               [alive = m_alive, keep, done](int16_t, const std::map<txn::topic_part, int16_t>& outcome) {
                   if (!*alive)
                       return;
                   txn_topic_results out;
                   for (const auto& [tp, e] : outcome)
                   {
                       auto at = std::find_if(out.begin(), out.end(), [&](const auto& tr) { return tr.name == tp.first; });
                       if (at == out.end())
                       {
                           out.emplace_back();
                           at = out.end() - 1;
                           at->name = keep->emplace_back(tp.first);
                       }
                       at->results_by_partition.push_back({tp.second, e});
                   }
                   done(std::move(out));
               });
}

void stream_run::add_to_txn(const std::string& id, int64_t pid, int16_t epoch, std::vector<txn::topic_part> parts,
                            std::vector<std::string> groups, bool tv2,
                            std::function<void(int16_t, const std::map<txn::topic_part, int16_t>&)> done)
{
    std::map<txn::topic_part, int16_t> outcome;
    for (const auto& tp : parts)
        outcome[tp] = err::none;
    int16_t e = err::none;
    auto it = m_txns.find(id);
    if (!coordinates_txn(id))
        e = err::not_coordinator;
    else if (it == m_txns.end())
        e = err::invalid_producer_id_mapping;
    else if (const int16_t pe = txn::check_producer(it->second, pid, epoch))
        e = pe;
    else if (it->second.state == txn::status::prepare_commit || it->second.state == txn::status::prepare_abort ||
             it->second.state == txn::status::prepare_epoch_fence)
        e = err::concurrent_transactions;
    if (e)
    {
        for (auto& [tp, pe] : outcome)
            pe = e;
        return done(e, outcome);
    }
    txn::meta& m = it->second;
    const int64_t now = wall::now_ms();
    if (m.state != txn::status::ongoing)
    {
        m.partitions.clear();
        m.groups.clear();
        m.started_ms = now;
        m.state = txn::status::ongoing;
    }
    if (tv2)
        m.client_tv = 2;
    // A transaction begun after an end that moved to the next producer id leaves the one before behind.
    m.prev_producer_id = -1;
    std::vector<txn::topic_part> fresh;
    for (const auto& tp : parts)
        if (m.partitions.insert(tp).second)
            fresh.push_back(tp);
    bool new_group = false;
    for (auto& g : groups)
        new_group |= m.groups.insert(std::move(g)).second;
    m.updated_ms = now;
    const int64_t started = m.started_ms;
    persist_txn(m, [this, alive = m_alive, id, started, fresh, outcome, done, pid, epoch](bool ok) mutable {
        if (!*alive)
            return;
        if (!ok)
        {
            for (auto& [tp, pe] : outcome)
                pe = err::coordinator_not_available;
            return done(err::coordinator_not_available, outcome);
        }
        if (fresh.empty())
            return done(err::none, outcome);
        // Each new partition's leader given the transaction before the client may write there.
        auto left = std::make_shared<size_t>(fresh.size());
        auto out = std::make_shared<std::map<txn::topic_part, int16_t>>(outcome);
        auto worst = std::make_shared<int16_t>(err::none);
        for (const auto& tp : fresh)
        {
            const topic_meta* t = m_topics.find(tp.first);
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::txn_allow));
            w.bytes(tp.first);
            w.u32(static_cast<uint32_t>(tp.second));
            w.u64(static_cast<uint64_t>(pid));
            w.u32(static_cast<uint16_t>(epoch));
            const auto settle = [this, id, started, pid, epoch, left, out, worst, tp, done](bool done_ok) {
                if (!done_ok)
                {
                    (*out)[tp] = err::concurrent_transactions;   // retriable: the client adds it again
                    *worst = err::concurrent_transactions;
                    // Not in the transaction until its leader has it, so the client's next add asks the leader again.
                    if (const auto at = m_txns.find(id); at != m_txns.end() && at->second.producer_id == pid &&
                                                         at->second.epoch == epoch && at->second.started_ms == started &&
                                                         at->second.state == txn::status::ongoing)
                        at->second.partitions.erase(tp);
                }
                if (--*left == 0)
                    done(*worst, *out);
            };
            if (!t)
            {
                settle(false);
                continue;
            }
            ask_broker(leader_broker(t->owners[static_cast<size_t>(tp.second)]), w.take(),
                       [alive, settle](bool ok2, std::string_view a) {
                           if (*alive)
                               settle(ok2 && a == "ok");
                       });
        }
    });
}

bool stream_run::add_offsets_to_txn(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::AddOffsetsToTxnRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::AddOffsetsToTxnResponse resp;
    const std::string id(q.transactional_id);
    auto it = m_txns.find(id);
    if (!may(*c, acl_op::write, acl_resource::transactional_id, id))
        resp.error_code = err::transactional_id_authorization_failed;
    else if (!may(*c, acl_op::read, acl_resource::group, q.group_id))
        resp.error_code = err::group_authorization_failed;
    else if (!coordinates_txn(id))
        resp.error_code = err::not_coordinator;
    else if (it == m_txns.end())
        resp.error_code = err::invalid_producer_id_mapping;
    else if (const int16_t pe = txn::check_producer(it->second, q.producer_id, q.producer_epoch))
        resp.error_code = pe;
    else if (it->second.state == txn::status::prepare_commit || it->second.state == txn::status::prepare_abort)
        resp.error_code = err::concurrent_transactions;
    if (resp.error_code)
    {
        respond(c, 25, v, corr, resp);
        return true;
    }
    txn::meta& m = it->second;
    const int64_t now = wall::now_ms();
    if (m.state != txn::status::ongoing)
    {
        m.partitions.clear();
        m.groups.clear();
        m.started_ms = now;
        m.state = txn::status::ongoing;
    }
    m.groups.insert(std::string(q.group_id));
    m.updated_ms = now;
    std::weak_ptr<kconn> weak = c;
    persist_txn(m, [this, alive = m_alive, weak, v, corr](bool ok) {
        if (!*alive)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        k::AddOffsetsToTxnResponse out;
        out.error_code = ok ? err::none : err::coordinator_not_available;
        respond(cc, 25, v, corr, out);
        finish(cc);
    });
    return false;
}

bool stream_run::end_txn(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::EndTxnRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::EndTxnResponse resp;
    const std::string id(q.transactional_id);
    auto it = m_txns.find(id);
    bool prepare = false;
    if (!may(*c, acl_op::write, acl_resource::transactional_id, id))
        resp.error_code = err::transactional_id_authorization_failed;
    else if (!coordinates_txn(id))
        resp.error_code = err::not_coordinator;
    else if (it == m_txns.end())
        resp.error_code = err::invalid_producer_id_mapping;
    // v5 is KIP-890 part 2's: every end raises the epoch, and a retry names the one it raised from.
    else if (v >= 5)
        resp.error_code = txn::decide_end_v2(it->second, q.committed, q.producer_id, q.producer_epoch, prepare);
    else if (const int16_t pe = txn::check_producer(it->second, q.producer_id, q.producer_epoch))
        resp.error_code = pe;
    else
        resp.error_code = txn::decide_end(it->second, q.committed, prepare);
    int64_t next_pid = -1;
    if (!resp.error_code && prepare && v >= 5 && it->second.epoch >= INT16_MAX - 1)
    {
        // The epochs of this producer id run out with this end: the client goes on with the next id.
        next_pid = next_producer_id();
        if (next_pid < 0)
            resp.error_code = next_pid == -2 ? err::coordinator_load_in_progress : err::coordinator_not_available;
    }
    if (resp.error_code || !prepare)
    {
        if (it != m_txns.end())
        {
            const auto [pid, epoch] = v >= 5 ? txn::after_end(it->second)
                                             : std::pair<int64_t, int16_t>{it->second.producer_id, it->second.epoch};
            resp.producer_id = pid;
            resp.producer_epoch = epoch;
        }
        respond(c, 26, v, corr, resp);
        return true;
    }
    txn::meta& m = it->second;
    if (v >= 5)
    {
        // The markers carry the raised epoch, so a produce of the ended transaction that comes late is fenced at
        // the partition itself.
        m.client_tv = 2;
        m.epoch = static_cast<int16_t>(std::min<int>(m.epoch + 1, INT16_MAX));
        m.next_producer_id = next_pid;
        m.prev_producer_id = -1;
        if (m.state != txn::status::ongoing)
        {
            m.partitions.clear();
            m.groups.clear();
        }
    }
    m.state = q.committed ? txn::status::prepare_commit : txn::status::prepare_abort;
    m.markers_due = m.partitions;
    m.groups_due = m.groups;
    m.updated_ms = wall::now_ms();
    std::weak_ptr<kconn> weak = c;
    const auto [pid, epoch] = v >= 5 ? txn::after_end(m) : std::pair<int64_t, int16_t>{m.producer_id, m.epoch};
    persist_txn(m, [this, alive = m_alive, weak, v, corr, id, pid, epoch](bool ok) {
        if (!*alive)
            return;
        if (ok)
            write_markers(id);
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        k::EndTxnResponse out;
        out.error_code = ok ? err::none : err::coordinator_not_available;
        out.producer_id = pid;
        out.producer_epoch = epoch;
        respond(cc, 26, v, corr, out);
        finish(cc);
    });
    return false;
}

bool stream_run::txn_offset_commit(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::TxnOffsetCommitRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::TxnOffsetCommitResponse>();
    auto keep = std::make_shared<std::deque<std::string>>();
    const std::string group(q.group_id);
    int16_t all = err::none;
    if (!may(*c, acl_op::write, acl_resource::transactional_id, q.transactional_id))
        all = err::transactional_id_authorization_failed;
    else if (!may(*c, acl_op::read, acl_resource::group, group))
        all = err::group_authorization_failed;
    else if (coordinator_shard(group) != m_shard)
        all = err::not_coordinator;
    // KIP-447: a member's generation is checked as an OffsetCommit's is; none given commits as the group's owner.
    else if (q.generation_id_or_member_epoch >= 0 || !q.member_id.empty())
        all = m_groups.may_commit(group, q.generation_id_or_member_epoch, q.member_id, 9);
    std::vector<std::pair<std::string, std::string>> records;
    std::vector<txn_offset> held;
    const int64_t now = wall::now_ms();
    for (const auto& t : q.topics)
    {
        auto& tr = resp->topics.emplace_back();
        tr.name = keep->emplace_back(t.name);
        tr.topic_id = t.topic_id;
        // From v6 a topic is named by its id (KIP-1319); one no topic has is UNKNOWN_TOPIC_ID.
        const topic_meta* tm = v >= 6 ? m_topics.find(t.topic_id) : m_topics.find(t.name);
        const std::string name = tm ? tm->name : std::string(t.name);
        for (const auto& p : t.partitions)
        {
            int16_t e = all;
            if (!e && (!tm || p.partition_index < 0 || static_cast<size_t>(p.partition_index) >= tm->owners.size()))
                e = !tm && v >= 6 ? err::unknown_topic_id : err::unknown_topic_or_partition;
            else if (!e && !may(*c, acl_op::read, acl_resource::topic, name))
                e = err::topic_authorization_failed;
            tr.partitions.push_back({p.partition_index, e});
            if (e)
                continue;
            committed cm;
            cm.offset = p.committed_offset;
            cm.leader_epoch = p.committed_leader_epoch;
            cm.metadata = p.committed_metadata_null ? std::string() : std::string(p.committed_metadata);
            cm.commit_ms = now;
            records.emplace_back(offset_key(group, name, p.partition_index),
                                 offset_value(cm.offset, cm.leader_epoch, cm.metadata, cm.commit_ms));
            held.push_back({group, name, p.partition_index, cm});
        }
    }
    if (records.empty())
    {
        respond(c, 28, v, corr, *resp);
        return true;
    }
    std::weak_ptr<kconn> weak = c;
    const int64_t pid = q.producer_id;
    const int16_t epoch = q.producer_epoch;
    // v5 under KIP-890 part 2 adds the group to the transaction itself, at its coordinator, before the offsets are
    // held; AddOffsetsToTxn is not sent.
    if (v >= 5)
    {
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::txn_add));
        w.bytes(q.transactional_id);
        w.u64(static_cast<uint64_t>(pid));
        w.u32(static_cast<uint16_t>(epoch));
        w.u32(0);
        w.u32(1);
        w.bytes(group);
        const int32_t coord = coordinator_broker(txn_topic_name, q.transactional_id);
        if (coord < 0)
        {
            for (auto& tr : resp->topics)
                for (auto& pr : tr.partitions)
                    if (!pr.error_code)
                        pr.error_code = err::coordinator_not_available;
            respond(c, 28, v, corr, *resp);
            return true;
        }
        ++m_c.txn_implicit_adds;
        ask_broker(coord, w.take(),
                   [this, alive = m_alive, weak, v, corr, resp, keep, pid, epoch, held,
                    records = std::move(records)](bool ok, std::string_view a) mutable {
                       if (!*alive)
                           return;
                       auto cc = weak.lock();
                       if (!cc || cc->dead)
                           return;
                       if (!ok || a != "ok")
                       {
                           int e = err::coordinator_not_available;
                           if (ok && a.starts_with("error "))
                               std::from_chars(a.data() + 6, a.data() + a.size(), e);
                           for (auto& tr : resp->topics)
                               for (auto& pr : tr.partitions)
                                   if (!pr.error_code)
                                       pr.error_code = static_cast<int16_t>(e);
                           respond(cc, 28, v, corr, *resp);
                           return finish(cc);
                       }
                       hold_txn_offsets(cc, v, corr, resp, keep, pid, epoch, std::move(records), std::move(held));
                   });
        return false;
    }
    hold_txn_offsets(c, v, corr, resp, keep, pid, epoch, std::move(records), std::move(held));
    return false;
}

void stream_run::hold_txn_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr,
                                  std::shared_ptr<k::TxnOffsetCommitResponse> resp,
                                  std::shared_ptr<std::deque<std::string>> keep, int64_t pid, int16_t epoch,
                                  std::vector<std::pair<std::string, std::string>> records, std::vector<txn_offset> held)
{
    std::weak_ptr<kconn> weak = c;
    persist_offsets(std::move(records),
                    [this, alive = m_alive, weak, v, corr, resp, keep, pid, held](bool ok) {
                        if (!*alive)
                            return;
                        if (ok)
                            for (const auto& o : held)
                                m_txn_offsets[pid].push_back(o);
                        auto cc = weak.lock();
                        if (!cc || cc->dead)
                            return;
                        if (!ok)
                            for (auto& tr : resp->topics)
                                for (auto& pr : tr.partitions)
                                    if (!pr.error_code)
                                        pr.error_code = err::coordinator_not_available;
                        respond(cc, 28, v, corr, *resp);
                        finish(cc);
                    },
                    pid, epoch);
}

bool stream_run::describe_transactions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeTransactionsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeTransactionsResponse resp;
    std::deque<std::string> keep;
    for (const auto id : q.transactional_ids)
    {
        auto& ts = resp.transaction_states.emplace_back();
        ts.transactional_id = id;
        ts.transaction_state = "";
        ts.producer_id = -1;
        ts.producer_epoch = -1;
        ts.transaction_start_time_ms = -1;
        auto it = m_txns.find(std::string(id));
        if (!may(*c, acl_op::describe, acl_resource::transactional_id, id))
            ts.error_code = err::transactional_id_authorization_failed;
        else if (!coordinates_txn(id))
            ts.error_code = err::not_coordinator;
        else if (it == m_txns.end())
            ts.error_code = err::transactional_id_not_found;
        if (ts.error_code)
            continue;
        const txn::meta& m = it->second;
        ts.transaction_state = txn::status_name(m.state);
        ts.transaction_timeout_ms = m.timeout_ms;
        ts.transaction_start_time_ms = m.started_ms;
        ts.producer_id = m.producer_id;
        ts.producer_epoch = m.epoch;
        std::map<std::string, std::vector<int32_t>> by_topic;
        for (const auto& [t, p] : m.partitions)
            by_topic[t].push_back(p);
        for (auto& [t, ps] : by_topic)
            ts.topics.push_back({keep.emplace_back(t), ps});
    }
    respond(c, 65, v, corr, resp);
    return true;
}

bool stream_run::list_transactions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ListTransactionsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ListTransactionsResponse resp;
    std::set<std::string> states;
    for (const auto s : q.state_filters)
    {
        bool known = false;
        for (int8_t i = 0; i <= 7; ++i)
            known = known || s == txn::status_name(static_cast<txn::status>(i));
        if (known)
            states.emplace(s);
        else
            resp.unknown_state_filters.push_back(s);
    }
    socketley::regex pattern;
    bool patterned = false;
    if (v >= 2 && !q.transactional_id_pattern_null && !q.transactional_id_pattern.empty())
    {
        std::string why;
        if (!pattern.compile(q.transactional_id_pattern, why, socketley::regex::syntax::re2, true))
        {
            resp.error_code = err::invalid_regular_expression;
            respond(c, 66, v, corr, resp);
            return true;
        }
        patterned = true;
    }
    const int64_t now = wall::now_ms();
    for (const auto& [id, m] : m_txns)
    {
        if (!states.empty() && !states.contains(txn::status_name(m.state)))
            continue;
        if (!q.producer_id_filters.empty() &&
            std::find(q.producer_id_filters.begin(), q.producer_id_filters.end(), m.producer_id) == q.producer_id_filters.end())
            continue;
        if (v >= 1 && q.duration_filter >= 0 && (m.started_ms < 0 || now - m.started_ms < q.duration_filter))
            continue;
        if (patterned && !pattern.matches(id))
            continue;
        if (!may(*c, acl_op::describe, acl_resource::transactional_id, id))
            continue;
        resp.transaction_states.push_back({id, m.producer_id, txn::status_name(m.state)});
    }
    respond(c, 66, v, corr, resp);
    return true;
}

bool stream_run::write_txn_markers(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::WriteTxnMarkersRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::WriteTxnMarkersResponse>();
    auto keep = std::make_shared<std::deque<std::string>>();
    const bool allowed = administers(*c, acl_op::cluster_action, acl_resource::cluster, "kafka-cluster");
    auto left = std::make_shared<size_t>(1);
    std::weak_ptr<kconn> weak = c;
    // `keep` holds the names the answer's views point at until it is sent, after the markers below.
    const auto settle = [this, alive = m_alive, weak, v, corr, resp, keep, left] {
        if (!*alive || --*left > 0)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        respond(cc, 27, v, corr, *resp);
        finish(cc);
    };
    resp->markers.reserve(q.markers.size());
    for (size_t mi = 0; mi < q.markers.size(); ++mi)
    {
        const auto& m = q.markers[mi];
        auto& mr = resp->markers.emplace_back();
        mr.producer_id = m.producer_id;
        mr.topics.reserve(m.topics.size());
        for (size_t ti = 0; ti < m.topics.size(); ++ti)
        {
            const auto& t = m.topics[ti];
            auto& tr = mr.topics.emplace_back();
            tr.name = keep->emplace_back(t.name);
            tr.partitions.reserve(t.partition_indexes.size());
            for (size_t pi = 0; pi < t.partition_indexes.size(); ++pi)
            {
                const int32_t p = t.partition_indexes[pi];
                tr.partitions.push_back({p, err::none});
                partition* part = local(t.name, p);
                if (!allowed)
                    tr.partitions.back().error_code = err::cluster_authorization_failed;
                else if (!part || !part->leader)
                    tr.partitions.back().error_code = err::not_leader_or_follower;
                if (tr.partitions.back().error_code)
                    continue;
                ++*left;
                write_marker(*part, m.producer_id, m.producer_epoch, m.transaction_result, m.coordinator_epoch,
                             [resp, mi, ti, pi, settle](bool ok) {
                                 if (!ok)
                                     resp->markers[mi].topics[ti].partitions[pi].error_code = err::kafka_storage_error;
                                 settle();
                             });
            }
        }
    }
    settle();
    return false;
}

// ─── the verbs ──────────────────────────────────────────────────────────────

void stream_run::txn_verb(uint64_t ticket, std::string_view payload)
{
    const auto answer = [&](std::string_view text) { complete(ticket, text); };
    socketley::bytes::reader r(payload);
    uint8_t vb = 0;
    if (!r.marker(command_prefix) || !r.u8(vb))
        return answer("error: no stream command");
    switch (static_cast<verb>(vb))
    {
        case verb::relay:
        {
            uint32_t node = 0, shard = 0;
            std::string inner;
            if (!r.u32(node) || !r.u32(shard) || !r.bytes(inner, 256u << 20))
                return answer("error: the command is cut off");
            const auto back = [this, alive = m_alive, ticket](bool, std::string_view a) {
                if (*alive)
                    complete(ticket, a);
            };
            if (!m_clustered || node == m_node_number)
                return ask(shard % std::max<uint32_t>(1, m_shards), std::move(inner), back);
            if (!m_cluster)
                return answer("error: a relay to another node goes through shard 0");
            return m_cluster->ask_node_verb(node, std::string(payload), back);
        }
        case verb::txn_allow:
        {
            std::string topic;
            uint32_t part = 0;
            uint64_t pid = 0;
            uint32_t epoch = 0;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u64(pid) || !r.u32(epoch))
                return answer("error: the command is cut off");
            partition* p = local(topic, static_cast<int32_t>(part));
            if (!p || !p->leader)
                return answer("error: not led here");
            auto& t = p->txns[static_cast<int64_t>(pid)];
            if (static_cast<int16_t>(epoch) >= t.epoch)
                t.epoch = static_cast<int16_t>(epoch);
            return answer("ok");
        }
        case verb::txn_marker:
        {
            std::string topic;
            uint32_t part = 0, coord_epoch = 0;
            uint64_t pid = 0;
            uint32_t epoch = 0;
            bool commit = false;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u64(pid) || !r.u32(epoch) || !r.flag(commit) ||
                !r.u32(coord_epoch))
                return answer("error: the command is cut off");
            partition* p = local(topic, static_cast<int32_t>(part));
            if (!p)
                return answer("error: not led here");
            return write_marker(*p, static_cast<int64_t>(pid), static_cast<int16_t>(epoch), commit,
                                static_cast<int32_t>(coord_epoch), [this, alive = m_alive, ticket](bool ok) {
                                    if (*alive)
                                        complete(ticket, ok ? "ok" : "error: the marker was not written");
                                });
        }
        case verb::txn_group_marker:
        {
            std::string group;
            uint64_t pid = 0;
            uint32_t epoch = 0;
            bool commit = false;
            if (!r.bytes(group, 255) || !r.u64(pid) || !r.u32(epoch) || !r.flag(commit))
                return answer("error: the command is cut off");
            if (coordinator_shard(group) != m_shard)
                return answer("error: not the group's coordinator");
            // The marker in the group's log, then its offsets in effect (a commit) or let go (an abort).
            persist_offsets({{group, txn::marker_key(commit) + txn::marker_value(0)}},
                            [this, alive = m_alive, ticket, group, pid = static_cast<int64_t>(pid), commit](bool ok) {
                                if (!*alive)
                                    return;
                                if (ok)
                                    if (auto it = m_txn_offsets.find(pid); it != m_txn_offsets.end())
                                    {
                                        std::erase_if(it->second, [&](const txn_offset& o) {
                                            if (o.group != group)
                                                return false;
                                            if (commit)
                                                m_groups.apply_commit(o.group, o.topic, o.partition, o.c);
                                            return true;
                                        });
                                        if (it->second.empty())
                                            m_txn_offsets.erase(it);
                                    }
                                complete(ticket, ok ? "ok" : "error: the marker was not written");
                            },
                            static_cast<int64_t>(pid), static_cast<int16_t>(epoch), true);
            return;
        }
        case verb::txn_add:
        {
            std::string id;
            uint64_t pid = 0;
            uint32_t epoch = 0, np = 0, ng = 0;
            if (!r.bytes(id, 32767) || !r.u64(pid) || !r.u32(epoch) || !r.u32(np) || np > 100000)
                return answer("error: the command is cut off");
            std::vector<txn::topic_part> parts;
            for (uint32_t i = 0; i < np; ++i)
            {
                std::string topic;
                uint32_t part = 0;
                if (!r.bytes(topic, 255) || !r.u32(part))
                    return answer("error: the command is cut off");
                parts.emplace_back(std::move(topic), static_cast<int32_t>(part));
            }
            if (!r.u32(ng) || ng > 1000)
                return answer("error: the command is cut off");
            std::vector<std::string> groups;
            for (uint32_t i = 0; i < ng; ++i)
            {
                std::string g;
                if (!r.bytes(g, 32767))
                    return answer("error: the command is cut off");
                groups.push_back(std::move(g));
            }
            return add_to_txn(id, static_cast<int64_t>(pid), static_cast<int16_t>(epoch), std::move(parts),
                              std::move(groups), true,
                              [this, alive = m_alive, ticket](int16_t e, const std::map<txn::topic_part, int16_t>&) {
                                  if (*alive)
                                      complete(ticket, e ? "error " + std::to_string(e) : std::string("ok"));
                              });
        }
        case verb::txn_topic:
            return ensure_txn_topic([this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: __transaction_state could not be made");
            });
        default:
            return answer("error: no such command");
    }
}

}   // namespace socketley::stream
