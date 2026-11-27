// A stream's Kafka Streams groups (P4, KIP-1071): StreamsGroupHeartbeat and StreamsGroupDescribe at the group's
// coordinator, the internal topics a topology needs asked of shard 0, members silent past their session let go.
#include "stream_run.h"

#include <arpa/inet.h>

#include <algorithm>
#include <charconv>
#include <deque>

#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr int16_t streams_invalid_topology = 130, streams_invalid_topology_epoch = 131, streams_topology_fenced = 132;
// group.streams.heartbeat.interval.ms and group.streams.session.timeout.ms as Kafka has them.
constexpr int32_t streams_heartbeat_ms = 5000;
constexpr int64_t streams_session_ms = 45000;
constexpr int32_t task_offset_interval_ms = 60000;
constexpr int64_t acceptable_recovery_lag = 10000;

std::string host_of(const sockaddr_storage& peer)
{
    char b[INET6_ADDRSTRLEN] = {};
    if (peer.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(peer).sin_addr, b, sizeof b);
    else if (peer.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr, b, sizeof b);
    return std::string("/") + b;
}

template <class T>
streams::task_set tasks_of(const std::vector<T>& list)
{
    streams::task_set out;
    for (const auto& t : list)
        out[std::string(t.subtopology_id)].insert(t.partitions.begin(), t.partitions.end());
    return out;
}

template <class T>
std::vector<T> tasks_out(const streams::task_set& s)
{
    std::vector<T> out;
    for (const auto& [sub, ps] : s)
        if (!ps.empty())
            out.push_back({sub, std::vector<int32_t>(ps.begin(), ps.end())});
    return out;
}

streams::topic_info info_of(const k::StreamsGroupHeartbeatRequest::TopicInfo& t)
{
    streams::topic_info o;
    o.name = std::string(t.name);
    o.partitions = t.partitions;
    o.replication = t.replication_factor;
    for (const auto& kv : t.topic_configs)
        o.configs.emplace_back(std::string(kv.key), std::string(kv.value));
    return o;
}
}   // namespace

void stream_run::streams_refresh(const std::string& id, streams::group& g, bool members_changed)
{
    std::vector<std::string> names;
    for (const auto& [n, t] : m_topics.all())
        names.push_back(n);
    const streams::layout lay = streams::configure(g.topo, [this](std::string_view t) -> int32_t {
        const topic_meta* tm = m_topics.find(t);
        return tm ? static_cast<int32_t>(tm->owners.size()) : -1;
    }, &names);
    // The internal topics the topology names and the topics lack, made by shard 0 as a CreateTopics would.
    for (const auto& t : lay.to_create)
    {
        if (!m_streams_creating.insert(t.name).second)
            continue;
        std::string conf;
        for (const auto& [key, value] : t.configs)
            conf += key + "=" + value + "\n";
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::topic_create));
        w.bytes(t.name);
        w.u32(static_cast<uint32_t>(t.partitions));
        w.bytes(conf);
        ask(0, w.take(), [this, alive = m_alive, name = t.name](bool ok, std::string_view answer) {
            if (!*alive)
                return;
            m_streams_creating.erase(name);
            if (!ok || (!answer.empty() && answer.starts_with("error")))
                LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": the streams group's internal topic " + name +
                          " was not made: " + std::string(answer)).c_str());
            topics_changed();
        });
    }
    g.status = lay.status;
    if (g.shutdown)
        g.status.emplace_back(streams::shutdown_application, "An application member asked the application to shut down.");
    int64_t standbys = 0;
    const std::string sb = group_config(id, "streams.num.standby.replicas", "0");
    std::from_chars(sb.data(), sb.data() + sb.size(), standbys);
    standbys = std::clamp<int64_t>(standbys, 0, 2);
    // Until every topic is there with its partitions no task runs, so no member reads a store without its changelog.
    std::map<std::string, int32_t> tasks;
    const bool ready = std::none_of(lay.status.begin(), lay.status.end(), [](const auto& s) {
        return s.first == streams::missing_source_topics || s.first == streams::missing_internal_topics ||
               s.first == streams::incorrectly_partitioned;
    });
    if (ready)
        tasks = lay.tasks;
    if (members_changed || tasks != g.tasks || standbys != g.standbys)
    {
        g.tasks = std::move(tasks);
        g.standbys = static_cast<int32_t>(standbys);
        ++g.epoch;
    }
    if (g.epoch > g.assignment_epoch)
    {
        streams::assign(g);
        g.assignment_epoch = g.epoch;
        ++g.endpoint_epoch;
    }
}

bool stream_run::streams_group_heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::StreamsGroupHeartbeatRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::StreamsGroupHeartbeatResponse resp;
    std::deque<std::string> keep;
    resp.heartbeat_interval_ms = streams_heartbeat_ms;
    resp.task_offset_interval_ms = task_offset_interval_ms;
    resp.acceptable_recovery_lag = acceptable_recovery_lag;
    resp.acceptable_recovery_lag_legacy = static_cast<int32_t>(acceptable_recovery_lag);
    resp.status_null = true;
    const auto fail = [&](int16_t e, std::string why) {
        resp.error_code = e;
        resp.error_message = keep.emplace_back(std::move(why));
        resp.error_message_null = false;
        respond(c, 88, v, corr, resp);
        return true;
    };
    const std::string id(q.group_id), member_id(q.member_id);
    if (coordinator_shard(id) != m_shard)
        return fail(err::not_coordinator, "this broker does not coordinate the group");
    if (!may(*c, acl_op::read, acl_resource::group, id))
        return fail(err::group_authorization_failed, "the group may not be read");
    if (member_id.empty())
        return fail(err::invalid_request, "a streams member names its member id");
    group& gr = m_groups.make(id);
    if (gr.kind != group_kind::streams)
    {
        if (!group_coordinator::memberless(gr))
            return fail(err::group_id_not_found, "group " + id + " is not a streams group");
        gr.kind = group_kind::streams;
    }
    if (!gr.sg)
        gr.sg = std::make_shared<streams::group>();
    streams::group& g = *gr.sg;
    const int64_t now = socketley::wall::now_ms();
    bool changed = false;
    // A topology given: the group's when it has none, a newer epoch replacing it, the same epoch only as it is.
    if (!q.topology_null)
    {
        streams::topology t;
        t.epoch = q.topology.epoch;
        std::set<std::string> ids;
        for (const auto& s : q.topology.subtopologies)
        {
            streams::subtopology st;
            st.id = std::string(s.subtopology_id);
            if (st.id.empty() || !ids.insert(st.id).second)
                return fail(streams_invalid_topology, "every subtopology has an id of its own");
            st.sources.assign(s.source_topics.begin(), s.source_topics.end());
            st.source_regex.assign(s.source_topic_regex.begin(), s.source_topic_regex.end());
            st.repartition_sinks.assign(s.repartition_sink_topics.begin(), s.repartition_sink_topics.end());
            for (const auto& ti : s.state_changelog_topics)
                st.changelogs.push_back(info_of(ti));
            for (const auto& ti : s.repartition_source_topics)
                st.repartition_sources.push_back(info_of(ti));
            if (st.sources.empty() && st.source_regex.empty() && st.repartition_sources.empty())
                return fail(streams_invalid_topology, "subtopology " + st.id + " reads no topic");
            // The internal topics a topology names are made for it only where its member may make them, and only with
            // the settings a client's CreateTopics may give: one naming an address, a file or a secret of the
            // operator's (source, source.key, inbox.*, mirror.*) would make the stream dial out, read a file of its
            // own as a key, or take webhooks -- at a member's word (R13-S13).
            for (const auto* list : {&st.changelogs, &st.repartition_sources})
                for (const auto& ti : *list)
                {
                    if (!m_topics.find(ti.name) && !may(*c, acl_op::create, acl_resource::topic, ti.name))
                        return fail(29, "the member may not create internal topic " + ti.name);
                    for (const auto& [key, value] : ti.configs)
                        if (config_is_operators(key))
                            return fail(streams_invalid_topology, "internal topic " + ti.name + ": " + key +
                                                                      " is the operator's: socketley <stream> topic create --config");
                }
            t.subs.push_back(std::move(st));
        }
        if (g.has_topology && t.epoch < g.topo.epoch)
            return fail(streams_topology_fenced, "the group's topology is of a newer epoch");
        if (g.has_topology && t.epoch == g.topo.epoch && t.text() != g.topo.text())
            return fail(streams_invalid_topology_epoch, "another topology was given for the same epoch");
        if (!g.has_topology || t.epoch > g.topo.epoch)
        {
            g.topo = std::move(t);
            g.has_topology = true;
            changed = true;
        }
    }
    auto it = g.members.find(member_id);
    if (q.member_epoch == -1 || q.member_epoch == -2)
    {
        // Leaving: its tasks go to the others.
        if (it != g.members.end())
        {
            g.members.erase(it);
            streams_refresh(id, g, true);
        }
        if (g.members.empty())
            g.shutdown = false;
        resp.member_id = member_id;
        resp.member_epoch = q.member_epoch;
        respond(c, 88, v, corr, resp);
        return true;
    }
    if (q.member_epoch == 0)
    {
        if (!g.has_topology)
            return fail(err::invalid_request, "a member joins with its topology");
        if (it == g.members.end())
        {
            if (m_groups.max_size && g.members.size() >= m_groups.max_size)
                return fail(err::group_max_size_reached, "the group has as many members as group.max.size allows");
            it = g.members.emplace(member_id, streams::member{}).first;
            it->second.id = member_id;
        }
        else
        {
            // Back after a restart: what it held is what it says now.
            it->second.owned_active.clear();
            it->second.owned_standby.clear();
            it->second.owned_warmup.clear();
            it->second.told = false;
        }
        changed = true;
    }
    else
    {
        if (it == g.members.end())
            return fail(err::unknown_member_id, "the member is not in the group");
        if (q.member_epoch != it->second.epoch && q.member_epoch != it->second.previous_epoch)
            return fail(err::fenced_member_epoch, "the member's epoch is not the group's");
    }
    streams::member& m = it->second;
    m.last_heard_ms = now;
    m.client_id = c->client_id;
    m.client_host = host_of(c->peer);
    m.principal = c->principal;
    m.topology_epoch = g.topo.epoch;
    if (q.rebalance_timeout_ms > 0)
        m.rebalance_timeout_ms = q.rebalance_timeout_ms;
    if (!q.instance_id_null)
        m.instance_id = std::string(q.instance_id);
    if (!q.rack_id_null)
        m.rack_id = std::string(q.rack_id);
    if (!q.process_id_null && m.process_id != q.process_id)
    {
        m.process_id = std::string(q.process_id);
        changed = true;
    }
    if (m.process_id.empty())
        m.process_id = member_id;
    if (!q.user_endpoint_null && (m.host != q.user_endpoint.host || m.port != q.user_endpoint.port))
    {
        m.host = std::string(q.user_endpoint.host);
        m.port = q.user_endpoint.port;
        ++g.endpoint_epoch;
    }
    if (!q.client_tags_null)
    {
        m.tags.clear();
        for (const auto& kv : q.client_tags)
            m.tags.emplace_back(std::string(kv.key), std::string(kv.value));
    }
    if (!q.active_tasks_null)
        m.owned_active = tasks_of(q.active_tasks);
    if (!q.standby_tasks_null)
        m.owned_standby = tasks_of(q.standby_tasks);
    if (!q.warmup_tasks_null)
        m.owned_warmup = tasks_of(q.warmup_tasks);
    if (!q.task_offsets_null)
    {
        m.task_offsets.clear();
        for (const auto& t : q.task_offsets)
            m.task_offsets.emplace_back(std::string(t.subtopology_id), t.partition, t.offset);
    }
    if (!q.task_end_offsets_null)
    {
        m.task_end_offsets.clear();
        for (const auto& t : q.task_end_offsets)
            m.task_end_offsets.emplace_back(std::string(t.subtopology_id), t.partition, t.offset);
    }
    if (q.shutdown_application)
        g.shutdown = true;
    streams_refresh(id, g, changed);
    streams::task_set active, standby;
    int32_t epoch = m.epoch;
    streams::reconcile(g, m, active, standby, epoch);
    if (epoch != m.epoch)
    {
        m.previous_epoch = m.epoch;
        m.epoch = epoch;
    }
    resp.member_id = keep.emplace_back(member_id);
    resp.member_epoch = m.epoch;
    if (!m.told || active != m.sent_active || standby != m.sent_standby)
    {
        m.sent_active = active;
        m.sent_standby = standby;
        m.told = true;
        ++g.endpoint_epoch;
    }
    // Every answer carries the tasks whole, so a member never acts on a stale delta.
    resp.active_tasks = tasks_out<k::StreamsGroupHeartbeatResponse::TaskIds>(m.sent_active);
    resp.active_tasks_null = false;
    resp.standby_tasks = tasks_out<k::StreamsGroupHeartbeatResponse::TaskIds>(m.sent_standby);
    resp.standby_tasks_null = false;
    resp.warmup_tasks_null = false;
    if (!g.status.empty())
    {
        resp.status_null = false;
        for (const auto& [code, detail] : g.status)
            resp.status.push_back({code, detail});
    }
    // Interactive queries: which member's endpoint serves which partitions, when the member's view is older.
    resp.endpoint_information_epoch = g.endpoint_epoch;
    if (q.endpoint_information_epoch != g.endpoint_epoch)
    {
        resp.partitions_by_user_endpoint_null = false;
        for (const auto& [mid, o] : g.members)
        {
            if (o.host.empty())
                continue;
            auto& e = resp.partitions_by_user_endpoint.emplace_back();
            e.user_endpoint = {o.host, o.port};
            for (const auto& [topic, ps] : streams::source_partitions(g.topo, o.sent_active))
                e.active_partitions.push_back({keep.emplace_back(topic), std::vector<int32_t>(ps.begin(), ps.end())});
            for (const auto& [topic, ps] : streams::source_partitions(g.topo, o.sent_standby))
                e.standby_partitions.push_back({keep.emplace_back(topic), std::vector<int32_t>(ps.begin(), ps.end())});
        }
    }
    respond(c, 88, v, corr, resp);
    return true;
}

bool stream_run::streams_group_describe(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::StreamsGroupDescribeRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    using R = k::StreamsGroupDescribeResponse;
    R resp;
    std::deque<std::string> keep;
    const auto info = [](const streams::topic_info& t) {
        R::TopicInfo o;
        o.name = t.name;
        o.partitions = t.partitions;
        o.replication_factor = t.replication;
        for (const auto& [key, value] : t.configs)
            o.topic_configs.push_back({key, value});
        return o;
    };
    const auto task_ids = [](const streams::task_set& s) { return tasks_out<R::TaskIds>(s); };
    for (const auto& gid : q.group_ids)
    {
        auto& d = resp.groups.emplace_back();
        d.group_id = gid;
        if (coordinator_shard(gid) != m_shard)
        {
            d.error_code = err::not_coordinator;
            continue;
        }
        if (!may(*c, acl_op::describe, acl_resource::group, gid))
        {
            d.error_code = err::group_authorization_failed;
            continue;
        }
        const group* gr = m_groups.find(gid);
        if (!gr || gr->kind != group_kind::streams || !gr->sg)
        {
            d.error_code = err::group_id_not_found;
            d.error_message = gr ? "the group is not a streams group" : "no such group";
            d.error_message_null = false;
            continue;
        }
        const streams::group& g = *gr->sg;
        d.group_state = streams_state_name(g);
        d.group_epoch = g.epoch;
        d.assignment_epoch = g.assignment_epoch;
        d.assignor_name = "sticky";
        d.assignor_name_null = false;
        if (g.has_topology)
        {
            d.topology_null = false;
            d.topology.epoch = g.topo.epoch;
            d.topology.subtopologies_null = false;
            for (const auto& s : g.topo.subs)
            {
                auto& ds = d.topology.subtopologies.emplace_back();
                ds.subtopology_id = s.id;
                ds.source_topics.assign(s.sources.begin(), s.sources.end());
                ds.repartition_sink_topics.assign(s.repartition_sinks.begin(), s.repartition_sinks.end());
                for (const auto& t : s.changelogs)
                    ds.state_changelog_topics.push_back(info(t));
                for (const auto& t : s.repartition_sources)
                    ds.repartition_source_topics.push_back(info(t));
            }
        }
        for (const auto& [mid, m] : g.members)
        {
            auto& dm = d.members.emplace_back();
            dm.member_id = m.id;
            dm.member_epoch = m.epoch;
            dm.instance_id = m.instance_id;
            dm.instance_id_null = m.instance_id.empty();
            dm.rack_id = m.rack_id;
            dm.rack_id_null = m.rack_id.empty();
            dm.client_id = m.client_id;
            dm.client_host = m.client_host;
            dm.topology_epoch = m.topology_epoch;
            dm.process_id = m.process_id;
            if (!m.host.empty())
            {
                dm.user_endpoint = {m.host, m.port};
                dm.user_endpoint_null = false;
            }
            for (const auto& [key, value] : m.tags)
                dm.client_tags.push_back({key, value});
            for (const auto& [sub, p, off] : m.task_offsets)
                dm.task_offsets.push_back({sub, p, off});
            for (const auto& [sub, p, off] : m.task_end_offsets)
                dm.task_end_offsets.push_back({sub, p, off});
            dm.assignment.active_tasks = task_ids(m.sent_active);
            dm.assignment.standby_tasks = task_ids(m.sent_standby);
            dm.target_assignment.active_tasks = task_ids(m.target_active);
            dm.target_assignment.standby_tasks = task_ids(m.target_standby);
        }
    }
    respond(c, 89, v, corr, resp);
    return true;
}

void stream_run::streams_tick(int64_t now_ms)
{
    if (now_ms - m_last_streams_tick_ms < 1000)
        return;
    m_last_streams_tick_ms = now_ms;
    const int64_t wall_now = socketley::wall::now_ms();
    for (const auto& [id, gp] : m_groups.all())
    {
        group* gr = m_groups.find(id);
        if (!gr || gr->kind != group_kind::streams || !gr->sg)
            continue;
        streams::group& g = *gr->sg;
        int64_t session = streams_session_ms;
        const std::string st = group_config(id, "streams.session.timeout.ms", "");
        if (!st.empty())
            std::from_chars(st.data(), st.data() + st.size(), session);
        const size_t before = g.members.size();
        std::erase_if(g.members, [&](const auto& kv) { return wall_now - kv.second.last_heard_ms > session; });
        const bool waiting = std::any_of(g.status.begin(), g.status.end(), [](const auto& s) {
            return s.first == streams::missing_internal_topics || s.first == streams::missing_source_topics;
        });
        if (g.members.size() != before || (waiting && !g.members.empty()))
            streams_refresh(id, g, g.members.size() != before);
        if (g.members.empty())
            g.shutdown = false;
    }
}

std::string stream_run::streams_may_purge(const std::string& gid, const std::string& topic, int32_t part, int64_t before,
                                          std::string_view principal, std::string_view host) const
{
    // Without --acl, DeleteRecords is an admin's but for this one case, in which Kafka Streams purges what its group
    // has read of its own repartition topic (repartition.purge.interval.ms): every condition holds, or it is refused.
    if (coordinator_shard(gid) != m_shard)
        return "no: not the group's coordinator";
    const group* g = m_groups.find(gid);
    if (!g || g->kind != group_kind::streams || !g->sg)
        return "no: no Streams group " + gid;
    // The group's own repartition topic by name, <application.id>-<name>-repartition; a changelog is compacted and
    // never purged, and stays an admin's.
    const std::string prefix = gid + "-";
    if (topic.size() <= prefix.size() + std::string_view("-repartition").size() || !topic.starts_with(prefix) ||
        !topic.ends_with("-repartition"))
        return "no: not named as a repartition topic of the group";
    // In the topology the group registered.
    bool listed = false;
    if (g->sg->has_topology)
        for (const auto& sub : g->sg->topo.subs)
            for (const auto& ti : sub.repartition_sources)
                listed = listed || ti.name == topic;
    if (!listed)
        return "no: not a repartition topic of the group's topology";
    // Asked by a member of the group now, signed in as it is and from where it is.
    bool member = false;
    for (const auto& [id, m] : g->sg->members)
        member = member || (m.principal == principal && m.client_host == host);
    if (!member)
        return "no: no member of the group signed in as the asker from its address";
    // And nothing the group has not read itself.
    const auto t = g->offsets.find(topic);
    const auto c = t == g->offsets.end() ? decltype(t->second.end()){} : t->second.find(part);
    if (t == g->offsets.end() || c == t->second.end() || c->second.offset < 0)
        return "no: the group has committed nothing on the partition";
    if (before > c->second.offset)
        return "no: past the group's committed offset";
    return "ok";
}

}   // namespace socketley::stream
