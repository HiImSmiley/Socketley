// A stream's share groups (P3, KIP-932): their members at the group's coordinator (ShareGroupHeartbeat, the simple
// assignor), the share-partitions at each partition's leader (ShareFetch, ShareAcknowledge, share sessions, locks,
// delivery counts, the dead-letter copy of KIP-1191), and their state in the internal topic __share_group_state, kept
// by the shard leading the key's partition there as the transaction coordinator keeps its own.
#include "stream_run.h"

#include <unistd.h>

#include "stream_cluster.h"
#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr const char* share_topic_name = "__share_group_state";
constexpr int16_t invalid_record_state = 121;
constexpr int16_t share_session_not_found = 122;
constexpr int16_t invalid_share_session_epoch = 123;
constexpr int16_t share_session_limit_reached = 133;
// Share sessions a shard keeps, as fetch sessions (Kafka's share.max.share.sessions is per broker): each is a client's
// to open with any member id, so a bound.
constexpr size_t max_share_sessions = 1000;
// group.share.session.timeout.ms and group.share.heartbeat.interval.ms as Kafka has them.
constexpr int64_t share_member_timeout_ms = 45000;
constexpr int32_t share_heartbeat_ms = 5000;
constexpr int64_t share_session_idle_ms = 120000;


std::string share_key(std::string_view group, std::string_view topic, int32_t p)
{
    return share::state_key(group, topic, p);
}
}   // namespace

std::string stream_run::group_config(std::string_view group, std::string_view key, std::string_view fallback) const
{
    const auto it = m_topics.broker().find("group." + std::string(group) + "." + std::string(key));
    return it == m_topics.broker().end() ? std::string(fallback) : it->second;
}

share::limits stream_run::share_limits(std::string_view group) const
{
    if (m_amqp)
        if (const share::limits* ql = m_amqp->limits_for(group))
            return *ql;
    share::limits l;
    const auto num = [&](std::string_view key, int64_t dflt) {
        const std::string v = group_config(group, key, "");
        int64_t n = dflt;
        if (!v.empty())
            std::from_chars(v.data(), v.data() + v.size(), n);
        return n;
    };
    l.lock_ms = std::clamp<int64_t>(num("share.record.lock.duration.ms", 30000), 1000, 3600000);
    l.delivery_limit = static_cast<int16_t>(std::clamp<int64_t>(num("share.delivery.count.limit", 5), 2, 10));
    return l;
}

// ─── the state in __share_group_state ───────────────────────────────────────

void stream_run::share_state_write(const std::string& key, std::string value, std::function<void(bool)> done)
{
    auto write = [this, alive = m_alive, key, value = std::move(value), done]() mutable {
        if (!*alive)
            return;
        const int32_t b = coordinator_broker(share_topic_name, key);
        if (b < 0)
            return done(false);
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::share_state_write));
        w.bytes(key);
        w.bytes(value);
        ask_broker(b, w.take(), [alive, done](bool ok, std::string_view a) {
            if (*alive)
                done(ok && a == "ok");
        });
    };
    if (m_topics.find(share_topic_name))
        return write();
    ensure_internal(share_topic_name, [write](bool) mutable { write(); });
}

void stream_run::share_state_read(const std::string& key, std::function<void(bool, std::string)> done)
{
    const auto read = [this, alive = m_alive, key, done] {
        if (!*alive)
            return;
        const int32_t b = coordinator_broker(share_topic_name, key);
        if (b < 0)
            return done(false, {});
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::share_state_read));
        w.bytes(key);
        ask_broker(b, w.take(), [alive, done](bool ok, std::string_view a) {
            if (!*alive)
                return;
            // "v" and the value, or "none".
            if (!ok || a.empty() || (a[0] != 'v' && a != "none"))
                return done(false, {});
            done(true, a == "none" ? std::string() : std::string(a.substr(1)));
        });
    };
    if (m_topics.find(share_topic_name))
        return read();
    ensure_internal(share_topic_name, [read](bool) { read(); });
}

void stream_run::ensure_internal(const std::string& name, std::function<void(bool)> done)
{
    if (m_topics.find(name))
        return done(true);
    if (m_shard == 0 && (!m_cluster || m_cluster->is_leader()))
    {
        make_internal_topic(name, offsets_partitions);
        return done(true);
    }
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::internal_topic));
    w.bytes(name);
    ask(0, w.take(), [done](bool ok, std::string_view a) { done(ok && a == "ok"); });
}

void stream_run::took_share_state_partition(partition& p)
{
    const topic_meta* t = m_topics.find(share_topic_name);
    std::erase_if(m_share_states, [&](const auto& kv) {
        return t && !t->owners.empty() && static_cast<int32_t>(key_partition(kv.first, t->owners.size())) == p.index;
    });
    std::string opened;
    p.log->replay([this, &opened](const char* bp, const seglog::batch_view& b) {
        const char* bad = nullptr;
        seglog::for_each_record_opened(bp, b, opened, [this](const seglog::record_view& r) {
            if (r.key_null)
                return;
            if (r.value_null)
                m_share_states.erase(std::string(r.key));
            else
                m_share_states[std::string(r.key)] = std::string(r.value);
        }, bad);
    });
}

void stream_run::left_share_state_partition(const partition& p)
{
    const topic_meta* t = m_topics.find(share_topic_name);
    std::erase_if(m_share_states, [&](const auto& kv) {
        return !t || t->owners.empty() || static_cast<int32_t>(key_partition(kv.first, t->owners.size())) == p.index;
    });
}

// ─── a share-partition at its leader ────────────────────────────────────────

stream_run::share_part* stream_run::share_part_of(const std::string& group, const std::string& topic, int32_t index,
                                                  partition& p)
{
    const std::string key = share_key(group, topic, index);
    auto& sp = m_share_parts[key];
    if (sp.loaded)
        return &sp;
    if (!sp.loading)
    {
        sp.loading = true;
        share_state_read(key, [this, alive = m_alive, key, group, topic, index](bool ok, std::string value) {
            if (!*alive)
                return;
            auto it = m_share_parts.find(key);
            if (it == m_share_parts.end())
                return;
            share_part& s = it->second;
            s.loading = false;
            if (!ok)
                return;   // asked again at the next fetch
            partition* q = local(topic, index);
            if (!q)
                return;
            if (value.empty() || !share::load(value, s.st))
            {
                // share.auto.offset.reset: latest unless the group says earliest; a queue holds all it was given.
                s.st = share::partition_state{};
                const bool earliest = group_config(group, "share.auto.offset.reset", "latest") == "earliest" ||
                                      (m_amqp && m_amqp->limits_for(group));
                s.st.start = earliest ? q->log->start() : readable_end(*q);
                s.st.seen_end = s.st.start;
            }
            s.loaded = true;
            wake_fetches(*q);
        });
    }
    (void)p;
    return nullptr;
}

void stream_run::save_share_part(const std::string& key, std::function<void(bool)> done)
{
    auto it = m_share_parts.find(key);
    if (it == m_share_parts.end() || !it->second.loaded)
    {
        if (done)
            done(false);
        return;
    }
    share_part& sp = it->second;
    if (done)
        sp.waiters.push_back(std::move(done));
    if (sp.writing)
    {
        sp.dirty = true;
        return;
    }
    sp.writing = true;
    sp.dirty = false;
    auto waiters = std::move(sp.waiters);
    sp.waiters.clear();
    share_state_write(key, share::snapshot(sp.st), [this, alive = m_alive, key, waiters](bool ok) {
        if (!*alive)
            return;
        for (const auto& w : waiters)
            w(ok);
        auto jt = m_share_parts.find(key);
        if (jt == m_share_parts.end())
            return;
        jt->second.writing = false;
        if (jt->second.dirty || !jt->second.waiters.empty())
            save_share_part(key, nullptr);
    });
}

std::vector<share::batch_span> stream_run::share_batches(partition& p, int64_t from, int64_t end, size_t max_bytes)
{
    std::vector<share::batch_span> out;
    if (from >= end)
        return out;
    seglog::span s;
    if (p.log->read(from, static_cast<uint32_t>(std::min<size_t>(max_bytes, 8u << 20)), s) != seglog::read_status::ok)
        return out;
    char h[seglog::batch_header];
    for (uint64_t at = s.pos; at + seglog::batch_header <= s.pos + s.len;)
    {
        if (::pread(s.fd, h, seglog::batch_header, static_cast<off_t>(at)) != static_cast<ssize_t>(seglog::batch_header))
            break;
        seglog::batch_view b;
        if (!seglog::batch_view::parse_header(h, b) || b.base_offset >= end)
            break;
        if (b.last_offset() >= from)
            out.push_back({b.base_offset, b.last_offset(), b.control()});
        at += b.size();
    }
    return out;
}

void stream_run::share_dead_letters(const std::string& group, partition& p, const std::vector<int64_t>& offsets)
{
    const std::string dlq = group_config(group, "errors.deadletterqueue.topic.name", "");
    if (offsets.empty() || dlq.empty() || !m_topics.find(dlq))
        return;
    std::set<int64_t> want(offsets.begin(), offsets.end());
    std::vector<batch_record> records;
    std::string opened;
    int64_t at = *want.begin();
    const int64_t last = *want.rbegin();
    while (at <= last && records.size() < want.size())
    {
        seglog::span s;
        if (p.log->read(at, 1u << 20, s) != seglog::read_status::ok || s.len == 0)
            break;
        std::string buf(s.len, '\0');
        if (::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) != static_cast<ssize_t>(s.len))
            break;
        bool progressed = false;
        for (size_t pos = 0; pos + seglog::batch_prefix <= buf.size();)
        {
            seglog::batch_view b;
            const char* bad = nullptr;
            if (!seglog::batch_view::parse(buf.data() + pos, buf.size() - pos, b, bad))
                break;
            seglog::for_each_record_opened(buf.data() + pos, b, opened, [&](const seglog::record_view& r) {
                if (!want.contains(r.offset))
                    return;
                batch_record rec;
                rec.key = std::string(r.key);
                rec.key_null = r.key_null;
                rec.value = std::string(r.value);
                rec.value_null = r.value_null;
                // A header the lines cannot hold whole (a name with '=' or a line break, a value with a line break) is
                // left out, as the routes leave it out: it would split into headers of the producer's choosing.
                for (const auto& hv : r.headers)
                    if (hv.key.find_first_of("=\n") == std::string_view::npos && hv.value.find('\n') == std::string_view::npos)
                        rec.headers += std::string(hv.key) + "=" + std::string(hv.value) + "\n";
                // KIP-1191's headers: where it came from and why it is here.
                rec.headers += "__dlq.errors.topic=" + p.topic + "\n__dlq.errors.partition=" + std::to_string(p.index) +
                               "\n__dlq.errors.offset=" + std::to_string(r.offset) + "\n__dlq.errors.group=" + group + "\n";
                records.push_back(std::move(rec));
            }, bad);
            at = std::max(at, b.last_offset() + 1);
            pos += b.size();
            progressed = true;
        }
        if (!progressed)
            break;
    }
    if (!records.empty())
        ask(m_shard, publish_batch_request(dlq, records), [](bool, std::string_view) {});
}

// ─── ShareGroupHeartbeat, ShareGroupDescribe ────────────────────────────────

bool stream_run::share_group_heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ShareGroupHeartbeatRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ShareGroupHeartbeatResponse resp;
    resp.heartbeat_interval_ms = share_heartbeat_ms;
    std::deque<std::string> keep;
    const std::string group(q.group_id), id(q.member_id);
    const auto refuse = [&](int16_t e, std::string why) {
        resp.error_code = e;
        resp.error_message = keep.emplace_back(std::move(why));
        resp.error_message_null = false;
        respond(c, 76, v, corr, resp);
        return true;
    };
    if (group.empty())
        return refuse(err::invalid_request, "GroupId can't be empty.");
    if (id.empty() || id.size() > 255)
        return refuse(err::invalid_request, "MemberId can't be empty.");
    if (!may(*c, acl_op::read, acl_resource::group, group))
        return refuse(err::group_authorization_failed, "");
    if (coordinator_shard(group) != m_shard)
        return refuse(err::not_coordinator, "");
    if (const socketley::stream::group* other = m_groups.find(group); other && !group_coordinator::memberless(*other))
        return refuse(err::inconsistent_group_protocol, "Group " + group + " is a consumer group.");
    const int64_t now = wall::now_ms();
    // A group is made by a member joining (epoch 0); asked of by anything else, one there is none of is no group.
    auto git = m_share_groups.find(group);
    if (git == m_share_groups.end())
    {
        if (q.member_epoch != 0)
            return refuse(q.member_epoch == -1 ? err::none : err::unknown_member_id,
                          q.member_epoch == -1 ? "" : "Member " + id + " is not a member of group " + group + ".");
        git = m_share_groups.emplace(group, share_group{}).first;
    }
    auto& g = git->second;
    bool changed = false;
    if (q.member_epoch == -1)
    {
        g.members.erase(id);
        if (g.members.empty())
        {
            // The last member gone: the group, its layout and epoch, with it (its share-partitions' state stays).
            m_share_groups.erase(git);
            resp.member_id = keep.emplace_back(id);
            resp.member_id_null = false;
            resp.member_epoch = -1;
            respond(c, 76, v, corr, resp);
            return true;
        }
        reassign_share(group, g);
        resp.member_id = keep.emplace_back(id);
        resp.member_id_null = false;
        resp.member_epoch = -1;
        respond(c, 76, v, corr, resp);
        return true;
    }
    auto it = g.members.find(id);
    if (q.member_epoch == 0)
    {
        if (q.subscribed_topic_names_null)
            return refuse(err::invalid_request, "SubscribedTopicNames must be set in first request.");
        if (it == g.members.end())
        {
            // As many members as a consumer group takes (group.max.size).
            if (g.members.size() >= group_max_size())
            {
                if (g.members.empty())
                    m_share_groups.erase(git);
                return refuse(err::group_max_size_reached, "The group has reached its maximum size.");
            }
            it = g.members.emplace(id, share_member{}).first;
            changed = true;
        }
        it->second.told = false;
    }
    else if (it == g.members.end())
        return refuse(err::unknown_member_id, "Member " + id + " is not a member of group " + group + ".");
    else if (q.member_epoch != it->second.epoch)
        return refuse(err::fenced_member_epoch, "The share group member has a stale member epoch.");
    share_member& m = it->second;
    m.last_heard_ms = now;
    m.client_id = c->client_id;
    if (!q.rack_id_null)
        m.rack = std::string(q.rack_id);
    if (!q.subscribed_topic_names_null)
    {
        std::vector<std::string> topics;
        for (const auto t : q.subscribed_topic_names)
            if (const topic_meta* tm = m_topics.find(t); tm && !tm->internal && may(*c, acl_op::describe, acl_resource::topic, t))
                topics.emplace_back(t);
        std::sort(topics.begin(), topics.end());
        if (topics != m.topics)
        {
            m.topics = std::move(topics);
            changed = true;
        }
    }
    // The subscribed topics' partition counts, so a topic that grows is shared out again.
    std::map<std::string, int32_t> layout;
    for (const auto& [mid, mm] : g.members)
        for (const auto& t : mm.topics)
            if (const topic_meta* tm = m_topics.find(t))
                layout[t] = static_cast<int32_t>(tm->owners.size());
    if (layout != g.layout)
    {
        g.layout = std::move(layout);
        changed = true;
    }
    if (changed)
        reassign_share(group, g);
    resp.member_id = keep.emplace_back(id);
    resp.member_id_null = false;
    resp.member_epoch = m.epoch;
    if (!m.told)
    {
        resp.assignment_null = false;
        for (const auto& [t, ps] : m.assignment)
            if (const topic_meta* tm = m_topics.find(t))
                resp.assignment.topic_partitions.push_back({tm->id, ps});
        m.told = true;
    }
    respond(c, 76, v, corr, resp);
    return true;
}

void stream_run::reassign_share(const std::string& group, share_group& g)
{
    ++g.epoch;
    std::vector<share::member_sub> subs;
    for (const auto& [id, m] : g.members)
        subs.push_back({id, m.topics});
    const auto out = share::assign(subs, g.layout);
    for (auto& [id, m] : g.members)
    {
        const auto it = out.find(id);
        std::map<std::string, std::vector<int32_t>> next = it == out.end() ? decltype(next){} : it->second;
        if (next != m.assignment)
            m.told = false;
        m.assignment = std::move(next);
        m.epoch = g.epoch;
    }
    g.assignment_epoch = g.epoch;
    if (g.members.empty())
        tell_script(false, "empty", group);
    else
        tell_script(false, "rebalance", group);
}

bool stream_run::share_group_describe(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ShareGroupDescribeRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ShareGroupDescribeResponse resp;
    std::deque<std::string> keep;
    for (const auto gid : q.group_ids)
    {
        auto& d = resp.groups.emplace_back();
        d.group_id = gid;
        d.assignor_name = "simple";
        const std::string group(gid);
        auto it = m_share_groups.find(group);
        if (!may(*c, acl_op::describe, acl_resource::group, gid))
            d.error_code = err::group_authorization_failed;
        else if (coordinator_shard(group) != m_shard)
            d.error_code = err::not_coordinator;
        else if (it == m_share_groups.end())
            d.error_code = err::group_id_not_found;
        if (d.error_code)
            continue;
        const share_group& g = it->second;
        d.group_state = g.members.empty() ? "Empty" : "Stable";
        d.group_epoch = g.epoch;
        d.assignment_epoch = g.assignment_epoch;
        for (const auto& [mid, m] : g.members)
        {
            auto& dm = d.members.emplace_back();
            dm.member_id = mid;
            dm.member_epoch = m.epoch;
            dm.rack_id = keep.emplace_back(m.rack);
            dm.rack_id_null = m.rack.empty();
            dm.client_id = keep.emplace_back(m.client_id);
            dm.client_host = "/";
            for (const auto& t : m.topics)
                dm.subscribed_topic_names.push_back(keep.emplace_back(t));
            for (const auto& [t, ps] : m.assignment)
                if (const topic_meta* tm = m_topics.find(t))
                    dm.assignment.topic_partitions.push_back({tm->id, keep.emplace_back(t), ps});
        }
    }
    respond(c, 77, v, corr, resp);
    return true;
}

// ─── ShareFetch, ShareAcknowledge ───────────────────────────────────────────

int16_t stream_run::share_ack(const std::string& group, const std::string& member, const std::string& topic,
                              int32_t index, const std::vector<std::tuple<int64_t, int64_t, std::vector<int8_t>>>& batches,
                              std::vector<std::string>& to_save)
{
    partition* p = local(topic, index);
    if (!p || !p->leader)
        return err::not_leader_or_follower;
    share_part* sp = share_part_of(group, topic, index, *p);
    if (!sp)
        return err::coordinator_load_in_progress;
    const share::limits l = share_limits(group);
    std::vector<int64_t> archived;
    int16_t e = err::none;
    const int64_t now = wall::now_ms();
    for (const auto& [first, last, types] : batches)
        if (const int16_t one = share::acknowledge(sp->st, member, first, last, types, now, l, archived); one && !e)
            e = one;
    share::advance(sp->st, p->log->start());
    share_dead_letters(group, *p, archived);
    to_save.push_back(share_key(group, topic, index));
    return e;
}

bool stream_run::share_fetch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    // The request decoded from a copy of its bytes: its names are views into them, and the answer may come later.
    auto frame = std::make_shared<std::string>(r.rest());
    auto q = std::make_shared<k::ShareFetchRequest>();
    {
        k::reader copy(*frame);
        if (!q->decode(copy, v))
            return bad_request(c);
    }
    const std::string group(q->group_id), member(q->member_id);
    auto resp = std::make_shared<k::ShareFetchResponse>();
    const share::limits l = share_limits(group);
    resp->acquisition_lock_timeout_ms = static_cast<int32_t>(l.lock_ms);
    if (q->group_id_null || group.empty() || member.empty())
    {
        resp->error_code = err::invalid_request;
        respond(c, 78, v, corr, *resp);
        return true;
    }
    if (!may(*c, acl_op::read, acl_resource::group, group))
    {
        resp->error_code = err::group_authorization_failed;
        respond(c, 78, v, corr, *resp);
        return true;
    }
    // The share session of this member here: opened at epoch 0, closed at -1, each other request the next epoch.
    const auto skey = std::make_pair(group, member);
    auto sit = m_share_sessions.find(skey);
    if (q->share_session_epoch == 0)
    {
        if (sit == m_share_sessions.end() && m_share_sessions.size() >= max_share_sessions)
        {
            resp->error_code = share_session_limit_reached;
            respond(c, 78, v, corr, *resp);
            return true;
        }
        sit = m_share_sessions.insert_or_assign(skey, share_session{}).first;
    }
    else if (sit == m_share_sessions.end())
    {
        resp->error_code = share_session_not_found;
        respond(c, 78, v, corr, *resp);
        return true;
    }
    else if (q->share_session_epoch != -1 && q->share_session_epoch != sit->second.epoch)
    {
        resp->error_code = invalid_share_session_epoch;
        respond(c, 78, v, corr, *resp);
        return true;
    }
    share_session& session = sit->second;
    session.last_ms = wall::now_ms();
    std::vector<std::string> to_save;
    // Acknowledgements first, each partition's error kept for its answer.
    std::map<std::pair<std::string, int32_t>, int16_t> ack_errors;
    for (const auto& t : q->topics)
    {
        const topic_meta* tm = m_topics.find(t.topic_id);
        for (const auto& fp : t.partitions)
        {
            if (!tm)
                continue;
            if (q->share_session_epoch != -1)
                session.parts.insert({tm->name, fp.partition_index});
            if (fp.acknowledgement_batches.empty())
                continue;
            std::vector<std::tuple<int64_t, int64_t, std::vector<int8_t>>> batches;
            for (const auto& ab : fp.acknowledgement_batches)
                batches.emplace_back(ab.first_offset, ab.last_offset, ab.acknowledge_types);
            ack_errors[{tm->name, fp.partition_index}] =
                share_ack(group, member, tm->name, fp.partition_index, batches, to_save);
        }
    }
    for (const auto& ft : q->forgotten_topics_data)
        if (const topic_meta* tm = m_topics.find(ft.topic_id))
            for (const int32_t p : ft.partitions)
            {
                session.parts.erase({tm->name, p});
                if (partition* part = local(tm->name, p))
                    if (share_part* sp = share_part_of(group, tm->name, p, *part))
                    {
                        std::vector<int64_t> archived;
                        if (share::release_member(sp->st, member, l, archived))
                            to_save.push_back(share_key(group, tm->name, p));
                        share_dead_letters(group, *part, archived);
                    }
            }
    for (const auto& key : to_save)
        save_share_part(key, nullptr);
    // Closing: what the member holds let go, nothing fetched.
    if (q->share_session_epoch == -1)
    {
        for (const auto& [t, p] : session.parts)
            if (partition* part = local(t, p))
                if (share_part* sp = share_part_of(group, t, p, *part))
                {
                    std::vector<int64_t> archived;
                    if (share::release_member(sp->st, member, l, archived))
                        save_share_part(share_key(group, t, p), nullptr);
                    share_dead_letters(group, *part, archived);
                }
        m_share_sessions.erase(sit);
        for (const auto& [tp, e] : ack_errors)
        {
            const topic_meta* tm = m_topics.find(tp.first);
            auto& tr = resp->responses.emplace_back();
            tr.topic_id = tm ? tm->id : k::uuid{};
            auto& pd = tr.partitions.emplace_back();
            pd.partition_index = tp.second;
            pd.acknowledge_error_code = e;
            pd.records_null = true;
        }
        respond(c, 78, v, corr, *resp);
        return true;
    }
    ++session.epoch;
    // MaxRecords is v1's as well as v2's (KIP-932's stable version): a v1 client's max.poll.records holds too.
    const int32_t max_records = v >= 1 && q->max_records > 0 ? q->max_records : 500;
    // The records each partition of the session can give now; parked a while when none can.
    auto fill = [this, q, resp, group, member, l, max_records, ack_errors, frame](bool last_try) {
        resp->responses.clear();
        size_t total = 0;
        auto it = m_share_sessions.find({group, member});
        if (it == m_share_sessions.end())
            return true;
        const int64_t now = wall::now_ms();
        for (const auto& [t, pi] : it->second.parts)
        {
            const topic_meta* tm = m_topics.find(t);
            if (!tm)
                continue;
            k::ShareFetchResponse::PartitionData pd;
            pd.partition_index = pi;
            pd.records_null = true;
            if (auto a = ack_errors.find({t, pi}); a != ack_errors.end())
                pd.acknowledge_error_code = a->second;
            partition* p = local(t, pi);
            bool any = pd.acknowledge_error_code != 0;
            if (!p || !p->leader)
            {
                pd.error_code = err::not_leader_or_follower;
                pd.current_leader.leader_id = static_cast<size_t>(pi) < tm->owners.size()
                                                  ? leader_broker(tm->owners[static_cast<size_t>(pi)]) : -1;
                pd.current_leader.leader_epoch = epoch_of(*tm, static_cast<size_t>(pi));
                any = true;
            }
            else if (share_part* sp = share_part_of(group, t, pi, *p))
            {
                std::vector<int64_t> archived;
                share::expire(sp->st, now, l, archived);
                share::advance(sp->st, p->log->start());
                const bool committed_only = group_config(group, "share.isolation.level", "read_uncommitted") ==
                                            "read_committed";
                const int64_t end = committed_only ? stable_end(*p) : readable_end(*p);
                const auto batches = share_batches(*p, std::max(sp->st.seen_end, sp->st.start), end,
                                                   q->max_bytes > 0 ? static_cast<size_t>(q->max_bytes) : 8u << 20);
                const auto got = share::acquire(sp->st, batches, member, now, l, max_records);
                share_dead_letters(group, *p, archived);
                if (!got.empty())
                {
                    seglog::span s;
                    if (p->log->read(got.front().first, 8u << 20, s) == seglog::read_status::ok && s.len)
                    {
                        // The span from the first acquired record's batch through the last one's.
                        if (seglog::span lim; p->log->read(got.back().last + 1, 1, lim) == seglog::read_status::ok &&
                                              lim.fd == s.fd && lim.len && lim.pos > s.pos && lim.pos < s.pos + s.len)
                            s.len = static_cast<uint32_t>(lim.pos - s.pos);
                        pd.records.fd = s.fd;
                        pd.records.pos = s.pos;
                        pd.records.len = s.len;
                        pd.records_null = false;
                        total += s.len;
                    }
                    for (const auto& a : got)
                        pd.acquired_records.push_back({a.first, a.last, a.deliveries});
                    any = true;
                }
            }
            if (!any)
                continue;
            auto at = std::find_if(resp->responses.begin(), resp->responses.end(),
                                   [&](const auto& tr) { return tr.topic_id == tm->id; });
            if (at == resp->responses.end())
            {
                resp->responses.emplace_back().topic_id = tm->id;
                at = resp->responses.end() - 1;
            }
            at->partitions.push_back(std::move(pd));
        }
        return total > 0 || last_try || !resp->responses.empty();
    };
    if (fill(q->max_wait_ms <= 0))
    {
        respond(c, 78, v, corr, *resp);
        return true;
    }
    // Nothing yet: answered when records come to one of the partitions, or empty at the end of the wait.
    std::weak_ptr<kconn> weak = c;
    auto fw = std::make_shared<fetch_wait>();
    fw->conn = c;
    const auto send = [this, weak, v, corr, resp] {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        respond(cc, 78, v, corr, *resp);
        finish(cc);
    };
    fw->on_wake = [fill, send, fwp = std::weak_ptr<fetch_wait>(fw)]() mutable {
        auto f = fwp.lock();
        if (!f)
            return;
        if (!f->done && !fill(false))
            return;
        f->done = true;
        send();
    };
    for (const auto& [t, pi] : session.parts)
        if (partition* p = local(t, pi))
            p->waiting.push_back(fw);
    m_parked.push_back(fw);
    std::weak_ptr<fetch_wait> wk = fw;
    if (!m_io.after(std::chrono::milliseconds(std::clamp(q->max_wait_ms, 1, 30000)), [wk, fill, send](int64_t) mutable {
            if (auto f = wk.lock(); f && !f->done)
            {
                f->done = true;
                f->on_wake = nullptr;
                fill(true);
                send();
            }
        }))
    {
        fw->done = true;
        fill(true);
        respond(c, 78, v, corr, *resp);
        return true;
    }
    return false;
}

bool stream_run::share_acknowledge(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ShareAcknowledgeRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::ShareAcknowledgeResponse>();
    const std::string group(q.group_id), member(q.member_id);
    const share::limits l = share_limits(group);
    resp->acquisition_lock_timeout_ms = static_cast<int32_t>(l.lock_ms);
    if (q.group_id_null || group.empty() || member.empty())
        resp->error_code = err::invalid_request;
    else if (!may(*c, acl_op::read, acl_resource::group, group))
        resp->error_code = err::group_authorization_failed;
    auto sit = m_share_sessions.find({group, member});
    if (!resp->error_code && sit == m_share_sessions.end())
        resp->error_code = share_session_not_found;
    else if (!resp->error_code && q.share_session_epoch != -1 && q.share_session_epoch != sit->second.epoch)
        resp->error_code = invalid_share_session_epoch;
    if (resp->error_code)
    {
        respond(c, 79, v, corr, *resp);
        return true;
    }
    if (q.share_session_epoch != -1)
        ++sit->second.epoch;
    std::vector<std::string> to_save;
    for (const auto& t : q.topics)
    {
        auto& tr = resp->responses.emplace_back();
        tr.topic_id = t.topic_id;
        const topic_meta* tm = m_topics.find(t.topic_id);
        for (const auto& ap : t.partitions)
        {
            auto& pd = tr.partitions.emplace_back();
            pd.partition_index = ap.partition_index;
            if (!tm)
            {
                pd.error_code = err::unknown_topic_id;
                continue;
            }
            std::vector<std::tuple<int64_t, int64_t, std::vector<int8_t>>> batches;
            for (const auto& ab : ap.acknowledgement_batches)
                batches.emplace_back(ab.first_offset, ab.last_offset, ab.acknowledge_types);
            pd.error_code = share_ack(group, member, tm->name, ap.partition_index, batches, to_save);
        }
    }
    if (q.share_session_epoch == -1)
    {
        for (const auto& [t, p] : sit->second.parts)
            if (partition* part = local(t, p))
                if (share_part* sp = share_part_of(group, t, p, *part))
                {
                    std::vector<int64_t> archived;
                    if (share::release_member(sp->st, member, l, archived))
                        to_save.push_back(share_key(group, t, p));
                    share_dead_letters(group, *part, archived);
                }
        m_share_sessions.erase(sit);
    }
    if (to_save.empty())
    {
        respond(c, 79, v, corr, *resp);
        return true;
    }
    // Answered once what was acknowledged is in __share_group_state.
    auto left = std::make_shared<size_t>(to_save.size());
    auto failed = std::make_shared<bool>(false);
    std::weak_ptr<kconn> weak = c;
    for (const auto& key : to_save)
        save_share_part(key, [this, alive = m_alive, weak, v, corr, resp, left, failed](bool ok) {
            if (!*alive)
                return;
            *failed = *failed || !ok;
            if (--*left > 0)
                return;
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (*failed)
                for (auto& tr : resp->responses)
                    for (auto& pd : tr.partitions)
                        if (!pd.error_code)
                            pd.error_code = err::coordinator_not_available;
            respond(cc, 79, v, corr, *resp);
            finish(cc);
        });
    return false;
}

// ─── the offsets APIs (90-92), at the group's coordinator ───────────────────

bool stream_run::describe_share_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeShareGroupOffsetsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::DescribeShareGroupOffsetsResponse>();
    auto keep = std::make_shared<std::deque<std::string>>();
    auto left = std::make_shared<size_t>(1);
    std::weak_ptr<kconn> weak = c;
    // `keep` holds the names the answer's views point at until it is sent, after the reads below.
    const auto settle = [this, alive = m_alive, weak, v, corr, resp, keep, left] {
        if (!*alive || --*left > 0)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        respond(cc, 90, v, corr, *resp);
        finish(cc);
    };
    resp->groups.reserve(q.groups.size());
    for (size_t gi = 0; gi < q.groups.size(); ++gi)
    {
        const auto& gq = q.groups[gi];
        auto& gr = resp->groups.emplace_back();
        gr.group_id = keep->emplace_back(gq.group_id);
        const std::string group(gq.group_id);
        if (!may(*c, acl_op::describe, acl_resource::group, group))
        {
            gr.error_code = err::group_authorization_failed;
            continue;
        }
        if (coordinator_shard(group) != m_shard)
        {
            gr.error_code = err::not_coordinator;
            continue;
        }
        // The topics named, or those the group's members subscribe to.
        std::map<std::string, std::vector<int32_t>> wanted;
        if (!gq.topics_null)
        {
            for (const auto& t : gq.topics)
                wanted[std::string(t.topic_name)] = t.partitions;
        }
        else if (auto it = m_share_groups.find(group); it != m_share_groups.end())
            for (const auto& [mid, m] : it->second.members)
                for (const auto& t : m.topics)
                    if (const topic_meta* tm = m_topics.find(t))
                        for (int32_t p = 0; p < static_cast<int32_t>(tm->owners.size()); ++p)
                            wanted[t].push_back(p);
        gr.topics.reserve(wanted.size());
        for (const auto& [t, ps] : wanted)
        {
            const topic_meta* tm = m_topics.find(t);
            const size_t ti = gr.topics.size();
            auto& tr = gr.topics.emplace_back();
            tr.topic_name = keep->emplace_back(t);
            tr.topic_id = tm ? tm->id : k::uuid{};
            tr.partitions.reserve(ps.size());
            for (const int32_t p : ps)
            {
                const size_t pi = tr.partitions.size();
                auto& pr = tr.partitions.emplace_back();
                pr.partition_index = p;
                pr.start_offset = -1;
                pr.leader_epoch = -1;
                if (!tm)
                {
                    pr.error_code = err::unknown_topic_or_partition;
                    continue;
                }
                ++*left;
                share_state_read(share_key(group, t, p), [resp, gi, ti, pi, settle](bool ok, std::string value) {
                    auto& out = resp->groups[gi].topics[ti].partitions[pi];
                    share::partition_state st;
                    if (!ok)
                        out.error_code = err::coordinator_not_available;
                    else if (!value.empty() && share::load(value, st))
                    {
                        out.start_offset = st.start;
                        out.leader_epoch = st.state_epoch;
                    }
                    settle();
                });
            }
        }
    }
    settle();
    return false;
}

bool stream_run::alter_share_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r, bool remove)
{
    // Alter (91) sets each partition's start; Delete (92) forgets the group's state of whole topics.
    std::string group;
    std::vector<std::pair<std::string, std::vector<std::pair<int32_t, int64_t>>>> topics;
    if (remove)
    {
        k::DeleteShareGroupOffsetsRequest q;
        if (!q.decode(r, v))
            return bad_request(c);
        group = std::string(q.group_id);
        for (const auto& t : q.topics)
        {
            std::vector<std::pair<int32_t, int64_t>> ps;
            if (const topic_meta* tm = m_topics.find(t.topic_name))
                for (int32_t p = 0; p < static_cast<int32_t>(tm->owners.size()); ++p)
                    ps.emplace_back(p, -1);
            topics.emplace_back(std::string(t.topic_name), std::move(ps));
        }
    }
    else
    {
        k::AlterShareGroupOffsetsRequest q;
        if (!q.decode(r, v))
            return bad_request(c);
        group = std::string(q.group_id);
        for (const auto& t : q.topics)
        {
            std::vector<std::pair<int32_t, int64_t>> ps;
            for (const auto& p : t.partitions)
                ps.emplace_back(p.partition_index, p.start_offset);
            topics.emplace_back(std::string(t.topic_name), std::move(ps));
        }
    }
    int16_t top = err::none;
    if (!may(*c, acl_op::read, acl_resource::group, group))
        top = err::group_authorization_failed;
    else if (coordinator_shard(group) != m_shard)
        top = err::not_coordinator;
    else if (auto it = m_share_groups.find(group); it != m_share_groups.end() && !it->second.members.empty())
        top = err::non_empty_group;
    auto results = std::make_shared<std::map<std::string, std::map<int32_t, int16_t>>>();
    auto left = std::make_shared<size_t>(1);
    std::weak_ptr<kconn> weak = c;
    const auto settle = [this, alive = m_alive, weak, v, corr, results, left, top, remove, topics] {
        if (!*alive || --*left > 0)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        std::deque<std::string> keep;
        if (remove)
        {
            k::DeleteShareGroupOffsetsResponse out;
            out.error_code = top;
            for (const auto& [t, ps] : topics)
            {
                auto& tr = out.responses.emplace_back();
                tr.topic_name = keep.emplace_back(t);
                const topic_meta* tm = m_topics.find(t);
                tr.topic_id = tm ? tm->id : k::uuid{};
                tr.error_code = !tm ? err::unknown_topic_or_partition : err::none;
                for (const auto& [p, e] : (*results)[t])
                    if (e && !tr.error_code)
                        tr.error_code = e;
            }
            respond(cc, 92, v, corr, out);
        }
        else
        {
            k::AlterShareGroupOffsetsResponse out;
            out.error_code = top;
            for (const auto& [t, ps] : topics)
            {
                auto& tr = out.responses.emplace_back();
                tr.topic_name = keep.emplace_back(t);
                const topic_meta* tm = m_topics.find(t);
                tr.topic_id = tm ? tm->id : k::uuid{};
                for (const auto& [p, off] : ps)
                {
                    const auto e = (*results)[t].contains(p) ? (*results)[t][p]
                                                              : static_cast<int16_t>(tm ? 0 : err::unknown_topic_or_partition);
                    tr.partitions.push_back({p, e, {}, true});
                }
            }
            respond(cc, 91, v, corr, out);
        }
        finish(cc);
    };
    if (!top)
        for (const auto& [t, ps] : topics)
        {
            const topic_meta* tm = m_topics.find(t);
            if (!tm)
                continue;
            for (const auto& [p, off] : ps)
            {
                if (p < 0 || static_cast<size_t>(p) >= tm->owners.size())
                {
                    (*results)[t][p] = err::unknown_topic_or_partition;
                    continue;
                }
                const std::string key = share_key(group, t, p);
                std::string value;
                if (!remove)
                {
                    share::partition_state st;
                    st.start = off;
                    st.seen_end = off;
                    st.state_epoch = static_cast<int32_t>(wall::now_ms() / 1000);
                    value = share::snapshot(st);
                }
                ++*left;
                const int32_t leader = leader_broker(tm->owners[static_cast<size_t>(p)]);
                share_state_write(key, value, [this, alive = m_alive, results, t, p, key, leader, settle](bool ok) {
                    if (!*alive)
                        return;
                    (*results)[t][p] = ok ? err::none : err::coordinator_not_available;
                    // The partition's leader reads the state again.
                    socketley::bytes::writer w(command_prefix);
                    w.u8(static_cast<uint8_t>(verb::share_reset));
                    w.bytes(key);
                    ask_broker(leader, w.take(), [](bool, std::string_view) {});
                    settle();
                });
            }
        }
    settle();
    return false;
}

// ─── the clock and the verbs ────────────────────────────────────────────────

void stream_run::share_tick(int64_t now_ms)
{
    if (now_ms - m_last_share_tick_ms < 1000)
        return;
    m_last_share_tick_ms = now_ms;
    // Members silent past the session leave their groups.
    for (auto& [group, g] : m_share_groups)
    {
        const size_t before = g.members.size();
        std::erase_if(g.members, [&](const auto& kv) { return now_ms - kv.second.last_heard_ms > share_member_timeout_ms; });
        if (g.members.size() != before && !g.members.empty())
            reassign_share(group, g);
    }
    // A group whose last member went is let go (its share-partitions' state stays in __share_group_state).
    std::erase_if(m_share_groups, [](const auto& kv) { return kv.second.members.empty(); });
    // Sessions idle long are closed; their records were let go by the locks meanwhile.
    std::erase_if(m_share_sessions, [&](const auto& kv) { return now_ms - kv.second.last_ms > share_session_idle_ms; });
    // Locks that ran out: the records available again, or archived and copied to the dead letters.
    for (auto& [key, sp] : m_share_parts)
    {
        if (!sp.loaded)
            continue;
        const size_t a = key.find('\0'), b = key.find('\0', a + 1);
        if (a == std::string::npos || b == std::string::npos)
            continue;
        const std::string group = key.substr(0, a), topic = key.substr(a + 1, b - a - 1);
        int32_t index = 0;
        std::from_chars(key.data() + b + 1, key.data() + key.size(), index);
        partition* p = local(topic, index);
        if (!p || !p->leader)
            continue;
        std::vector<int64_t> archived;
        if (share::expire(sp.st, now_ms, share_limits(group), archived))
        {
            share::advance(sp.st, p->log->start());
            share_dead_letters(group, *p, archived);
            save_share_part(key, nullptr);
            wake_fetches(*p);
        }
    }
}

void stream_run::share_verb(uint64_t ticket, std::string_view payload)
{
    const auto answer = [&](std::string_view text) { complete(ticket, text); };
    socketley::bytes::reader r(payload);
    uint8_t vb = 0;
    if (!r.marker(command_prefix) || !r.u8(vb))
        return answer("error: no stream command");
    switch (static_cast<verb>(vb))
    {
        case verb::internal_topic:
        {
            std::string name;
            if (!r.bytes(name, 255) || (name != share_topic_name && name != "__transaction_state"))
                return answer("error: no such internal topic");
            return ensure_internal(name, [this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: the topic could not be made");
            });
        }
        case verb::share_state_read:
        {
            std::string key;
            if (!r.bytes(key, 1024))
                return answer("error: the command is cut off");
            const topic_meta* t = m_topics.find(share_topic_name);
            partition* p = t && !t->owners.empty() ? local(share_topic_name, static_cast<int32_t>(key_partition(key, t->owners.size())))
                                                    : nullptr;
            if (!p || !p->leader)
                return answer("error: not led here");
            const auto it = m_share_states.find(key);
            return answer(it == m_share_states.end() ? std::string("none") : "v" + it->second);
        }
        case verb::share_state_write:
        {
            std::string key, value;
            if (!r.bytes(key, 1024) || !r.bytes(value, 16u << 20))
                return answer("error: the command is cut off");
            const topic_meta* t = m_topics.find(share_topic_name);
            const auto idx = t && !t->owners.empty() ? static_cast<int32_t>(key_partition(key, t->owners.size())) : -1;
            partition* p = idx >= 0 ? local(share_topic_name, idx) : nullptr;
            if (!p || !p->leader || !p->log || p->log->offline())
                return answer("error: not led here");
            const int64_t now = wall::now_ms();
            seglog::batch_builder bb(now);
            bb.add(now, key, false, value, value.empty());
            auto batch = std::make_shared<std::string>(bb.finish());
            seglog::log::appended a;
            if (!p->log->append(batch->data(), static_cast<uint32_t>(batch->size()), epoch_of(*t, static_cast<size_t>(idx)),
                                now, false, batch, a))
                return answer("error: the state could not be written");
            if (value.empty())
                m_share_states.erase(key);
            else
                m_share_states[key] = value;
            const int64_t end = a.last + 1;
            p->log->when_durable(end, [this, alive = m_alive, idx, end, ticket](bool ok) {
                if (!*alive)
                    return;
                partition* q = local(share_topic_name, idx);
                if (!ok || !q)
                    return complete(ticket, "error: the state could not be written");
                // Followers woken, as for a produce: the state's answer does not wait out their fetches' max wait.
                wake_fetches(*q);
                advance_hw(*q);
                if (q->hw >= 0 && q->hw < end)
                {
                    q->hw_waiters.push_back({end, [this, alive, ticket](int16_t e) {
                                                 if (*alive)
                                                     complete(ticket, e ? "error: not replicated" : "ok");
                                             },
                                             wall::now_ms() + 30000});
                    return;
                }
                complete(ticket, "ok");
            });
            return;
        }
        case verb::share_reset:
        {
            std::string key;
            if (!r.bytes(key, 1024))
                return answer("error: the command is cut off");
            m_share_parts.erase(key);
            return answer("ok");
        }
        default:
            return answer("error: no such command");
    }
}

std::string stream_run::share_listing(std::string_view group) const
{
    std::string out;
    for (const auto& [g, sg] : m_share_groups)
        if (group.empty() || g == group)
            out += "group " + g + "\t" + std::to_string(sg.members.size()) + "\t" + std::to_string(sg.epoch) + "\n";
    for (const auto& [key, sp] : m_share_parts)
    {
        const size_t z1 = key.find('\0'), z2 = key.find('\0', z1 + 1);
        if (z1 == std::string::npos || z2 == std::string::npos)
            continue;
        const std::string_view k(key);
        if (!group.empty() && k.substr(0, z1) != group)
            continue;
        size_t acquired = 0, archived = 0;
        for (const auto& [off, e] : sp.st.inflight)
        {
            acquired += e.state == share::rec_state::acquired ? 1 : 0;
            archived += e.state == share::rec_state::archived ? 1 : 0;
        }
        out += "part " + std::string(k.substr(0, z1)) + "\t" + std::string(k.substr(z1 + 1, z2 - z1 - 1)) + "/" +
               std::string(k.substr(z2 + 1)) + "\t" + std::to_string(sp.st.start) + "\t" +
               std::to_string(sp.st.inflight.size()) + "\t" + std::to_string(acquired) + "\t" +
               std::to_string(archived) + "\n";
    }
    return out;
}

}   // namespace socketley::stream
