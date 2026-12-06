// A stream's disks and its controller seen from Kafka's tools (P3): JBOD (--dir a list; AlterReplicaLogDirs moves a
// partition between them, copied off the loop), --scrub (every sealed segment read back and its CRCs checked over the
// interval), DescribeQuorum (the controller's Raft group as kafka-metadata-quorum.sh describes it) and UpdateFeatures
// (the feature levels ApiVersions finalizes, within what this broker serves).
#include "stream_run.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <thread>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "stream_cluster.h"
#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr int16_t log_dir_not_found = 57;
constexpr int16_t invalid_update_version = 95;
constexpr int16_t feature_update_failed = 96;

// A directory's files copied to `to` (made), each synced, then the source removed: a move across filesystems.
bool copy_tree(const std::string& from, const std::string& to, std::string& why)
{
    if (::mkdir(to.c_str(), 0700) != 0 && errno != EEXIST)
        return why = to + ": " + std::strerror(errno), false;
    DIR* d = ::opendir(from.c_str());
    if (!d)
        return why = from + ": " + std::strerror(errno), false;
    std::vector<std::string> names;
    while (const dirent* e = ::readdir(d))
        if (std::string_view(e->d_name) != "." && std::string_view(e->d_name) != "..")
            names.emplace_back(e->d_name);
    ::closedir(d);
    std::vector<char> buf(1 << 20);
    for (const auto& n : names)
    {
        const std::string a = from + "/" + n, b = to + "/" + n;
        const int in = ::open(a.c_str(), O_RDONLY | O_CLOEXEC);
        if (in < 0)
            return why = a + ": " + std::strerror(errno), false;
        const int out = ::open(b.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (out < 0)
        {
            ::close(in);
            return why = b + ": " + std::strerror(errno), false;
        }
        bool ok = true;
        for (;;)
        {
            const ssize_t got = ::read(in, buf.data(), buf.size());
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0)
            {
                ok = got == 0;
                break;
            }
            for (ssize_t off = 0; off < got;)
            {
                const ssize_t w = ::write(out, buf.data() + off, static_cast<size_t>(got - off));
                if (w <= 0)
                {
                    ok = false;
                    break;
                }
                off += w;
            }
            if (!ok)
                break;
        }
        ok = ok && ::fdatasync(out) == 0;
        ::close(in);
        ::close(out);
        if (!ok)
            return why = b + " could not be written", false;
    }
    if (const int dfd = ::open(to.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dfd >= 0)
    {
        ::fsync(dfd);
        ::close(dfd);
    }
    for (const auto& n : names)
        ::unlink((from + "/" + n).c_str());
    ::rmdir(from.c_str());
    return true;
}
}   // namespace

// ─── JBOD ───────────────────────────────────────────────────────────────────

void stream_run::pump_dir_moves(int64_t now_ms)
{
    for (auto& mv : m_dir_moves)
    {
        if (mv.phase != 0)
            continue;
        auto it = m_parts.find(mv.topic);
        partition* p = it != m_parts.end() && static_cast<size_t>(mv.index) < it->second.size() ? it->second[mv.index].get()
                                                                                              : nullptr;
        if (!p || !p->log)
        {
            mv.phase = 2;
            mv.error = "not kept on this shard";
            continue;
        }
        // No writes while it moves; let go once nothing is in flight.
        p->releasing = true;
        p->leader = false;
        if (!p->log->settled() || (m_compacting && m_compacting_part == std::pair{mv.topic, mv.index}))
        {
            if (now_ms - mv.since_ms > 60000)
            {
                p->releasing = false;
                refresh_roles();
                mv.phase = 2;
                mv.error = "its writes did not finish in 60 s";
            }
            continue;
        }
        for (auto& w : p->hw_waiters)
            w.fn(err::not_leader_or_follower);
        p->hw_waiters.clear();
        const std::string from = p->log->dir();
        p->log->close_clean();
        p->log->abandon();
        m_ring.retire(std::move(p->log));
        it->second[mv.index].reset();
        m_released[{mv.topic, mv.index}] = INT64_MAX / 2;
        mv.phase = 1;
        const std::string name = mv.topic + "-" + std::to_string(mv.index), to = mv.to + "/" + name;
        auto result = std::make_shared<std::string>();
        m_cleaner.submit(m_cleaner.next_lane(),
                         [from, to, result] {
                             struct stat a{}, b{};
                             const std::string parent = to.substr(0, to.rfind('/'));
                             // The same filesystem: a rename; another: a copy, synced, the source removed after.
                             if (::stat(from.c_str(), &a) == 0 && ::stat(parent.c_str(), &b) == 0 && a.st_dev == b.st_dev)
                             {
                                 if (::rename(from.c_str(), to.c_str()) != 0)
                                     *result = std::string("rename: ") + std::strerror(errno);
                                 return;
                             }
                             std::string why;
                             if (!copy_tree(from, to + "-moving", why) ||
                                 ::rename((to + "-moving").c_str(), to.c_str()) != 0)
                                 *result = why.empty() ? std::string("rename: ") + std::strerror(errno) : why;
                         },
                         [this, alive = m_alive, topic = mv.topic, index = mv.index, dest = mv.to, name, result] {
                             if (!*alive)
                                 return;
                             for (auto& m : m_dir_moves)
                                 if (m.topic == topic && m.index == index && m.phase == 1)
                                 {
                                     m.phase = 2;
                                     m.error = *result;
                                 }
                             if (result->empty())
                                 place_partition(name, dest);
                             else
                                 LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + name + " did not move to " +
                                            dest + ": " + *result).c_str());
                             m_released.erase({topic, index});
                             std::string why;
                             if (!open_partitions(why))
                                 LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
                         });
    }
    std::erase_if(m_dir_moves, [&](const dir_move& m) { return m.phase == 2 && now_ms - m.since_ms > 3600000; });
    // The produce commands held for a move, run again: one whose partition still moves is held once more.
    if (!m_dir_parked.empty())
    {
        auto parked = std::move(m_dir_parked);
        m_dir_parked.clear();
        for (auto& [ticket, payload] : parked)
            command(ticket, payload);
    }
}

bool stream_run::dir_moving(std::string_view topic, int32_t index) const
{
    return std::any_of(m_dir_moves.begin(), m_dir_moves.end(),
                       [&](const dir_move& m) { return m.phase < 2 && m.index == index && m.topic == topic; });
}

bool stream_run::alter_replica_log_dirs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::AlterReplicaLogDirsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::AlterReplicaLogDirsResponse resp;
    const bool allowed = administers(*c, acl_op::alter, acl_resource::cluster, "kafka-cluster");
    const int64_t now = wall::now_ms_coarse();
    for (const auto& d : q.dirs)
    {
        std::string path(d.path);
        while (path.size() > 1 && path.back() == '/')
            path.pop_back();
        const bool known = std::find(m_data_dirs.begin(), m_data_dirs.end(), path) != m_data_dirs.end();
        for (const auto& t : d.topics)
        {
            auto& tr = resp.results.emplace_back();
            tr.topic_name = t.name;
            for (const int32_t p : t.partitions)
            {
                int16_t e = err::none;
                partition* part = local(t.name, p);
                if (!allowed)
                    e = err::cluster_authorization_failed;
                else if (!known)
                    e = log_dir_not_found;
                else if (!part || !part->log)
                    e = err::not_leader_or_follower;
                else if (part->log->dir().starts_with(path + "/"))
                    e = err::none;
                else if (std::any_of(m_dir_moves.begin(), m_dir_moves.end(), [&](const dir_move& m) {
                             return m.topic == t.name && m.index == p && m.phase < 2;
                         }))
                    e = err::reassignment_in_progress;
                else
                    m_dir_moves.push_back({std::string(t.name), p, path, now, 0, {}});
                tr.partitions.push_back({p, e});
            }
        }
    }
    respond(c, 34, v, corr, resp);
    return true;
}

// ─── --scrub ────────────────────────────────────────────────────────────────

void stream_run::scrub_tick(int64_t now_ms)
{
    const int64_t interval = m_owner.get_scrub_ms();
    if (interval <= 0 || m_scrub.running || m_stopped)
        return;
    // A pass: every sealed segment of this shard, once per interval, a segment at a time at the pace the bytes allow.
    if (m_scrub.queue.empty())
    {
        if (m_scrub.pass_started_ms && now_ms - m_scrub.pass_started_ms < interval)
            return;
        m_scrub.pass_started_ms = now_ms;
        for (const auto& [tname, parts] : m_parts)
            for (const auto& p : parts)
                if (p && p->log)
                    for (const auto& sg : p->log->segments())
                        if (sg.sealed)
                            m_scrub.queue.emplace_back(tname + "/" + std::to_string(p->index), sg.path);
        if (m_scrub.queue.empty())
            return;
    }
    uint64_t total = 0;
    for (const auto& [n, parts] : m_parts)
        for (const auto& p : parts)
            if (p && p->log)
                total += p->log->bytes();
    // Bytes a second: the whole over the interval, at least 1 MiB/s, at most 64 MiB/s.
    const uint64_t pace = std::clamp<uint64_t>(total / std::max<uint64_t>(1, static_cast<uint64_t>(interval / 1000)), 1u << 20,
                                               64u << 20);
    auto [which, path] = m_scrub.queue.back();
    m_scrub.queue.pop_back();
    m_scrub.running = true;
    auto found = std::make_shared<std::string>();
    auto read = std::make_shared<uint64_t>(0);
    m_cleaner.submit(m_cleaner.next_lane(),
                     [path, which, pace, found, read] {
                         const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
                         if (fd < 0)
                             return;   // gone since (retention, compaction): nothing to judge
                         std::string buf;
                         uint64_t off = 0;
                         std::vector<char> chunk(1 << 20);
                         const auto began = std::chrono::steady_clock::now();
                         for (;;)
                         {
                             const ssize_t got = ::pread(fd, chunk.data(), chunk.size(), static_cast<off_t>(off));
                             if (got <= 0)
                                 break;
                             buf.append(chunk.data(), static_cast<size_t>(got));
                             off += static_cast<uint64_t>(got);
                             *read += static_cast<uint64_t>(got);
                             size_t at = 0;
                             while (at + seglog::batch_header <= buf.size())
                             {
                                 seglog::batch_view b;
                                 if (!seglog::batch_view::parse_header(buf.data() + at, b))
                                 {
                                     if (buf.find_first_not_of('\0', at) != std::string::npos)
                                         *found = which + " " + path + ": no batch at position " +
                                                  std::to_string(off - buf.size() + at);
                                     break;
                                 }
                                 if (at + b.size() > buf.size())
                                     break;
                                 if (!b.crc_ok(buf.data() + at))
                                 {
                                     *found = which + " " + path + ": the batch at offset " + std::to_string(b.base_offset) +
                                              " fails its CRC";
                                     break;
                                 }
                                 at += b.size();
                             }
                             if (!found->empty())
                                 break;
                             buf.erase(0, at);
                             // Held to the pace.
                             const auto due = began + std::chrono::microseconds(*read * 1000000 / pace);
                             if (const auto now = std::chrono::steady_clock::now(); due > now)
                                 std::this_thread::sleep_until(due);
                         }
                         ::close(fd);
                     },
                     [this, alive = m_alive, found, read] {
                         if (!*alive)
                             return;
                         m_scrub.running = false;
                         ++m_scrub.segments;
                         m_scrub.bytes += *read;
                         if (found->empty())
                             return;
                         ++m_scrub.errors;
                         LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": the scrub found " + *found).c_str());
                         std::string f = "\"shard\":" + std::to_string(m_shard) + ",\"found\":";
                         socketley::json::quote_into(f, *found);
                         notify("stream.storage.corrupt", f);
                     });
}

// ─── DescribeQuorum, UpdateFeatures ─────────────────────────────────────────

bool stream_run::describe_quorum(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    // The controller is shard 0's: a sibling passes the request there (and from there, in a cluster, to its leader).
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::DescribeQuorumRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeQuorumResponse resp;
    resp.error_message_null = true;
    std::deque<std::string> keep;
    if (!administers(*c, acl_op::describe, acl_resource::cluster, "kafka-cluster"))
    {
        resp.error_code = err::cluster_authorization_failed;
        respond(c, 55, v, corr, resp);
        return true;
    }
    for (const auto& t : q.topics)
    {
        auto& tr = resp.topics.emplace_back();
        tr.topic_name = t.topic_name;
        for (const auto& pq : t.partitions)
        {
            auto& pd = tr.partitions.emplace_back();
            pd.partition_index = pq.partition_index;
            pd.error_message_null = true;
            if (t.topic_name != "__cluster_metadata" || pq.partition_index != 0)
            {
                pd.error_code = err::unknown_topic_or_partition;
                continue;
            }
            if (!m_cluster)
            {
                // One node: its shard 0 is the quorum, the journal's records its log.
                pd.leader_id = broker_id(0);
                pd.leader_epoch = 1;
                pd.high_watermark = static_cast<int64_t>(m_meta_lines.size());
                pd.current_voters.push_back({broker_id(0), {}, pd.high_watermark, wall::now_ms(), wall::now_ms()});
                continue;
            }
            const auto qs = m_cluster->quorum();
            pd.leader_id = qs.leader;
            pd.leader_epoch = static_cast<int32_t>(qs.term);
            pd.high_watermark = static_cast<int64_t>(qs.commit);
            for (const auto& m : qs.members)
            {
                k::DescribeQuorumResponse::ReplicaState rs{m.broker, {}, m.log_end, m.last_fetch_ms, m.last_caught_up_ms};
                (m.voter ? pd.current_voters : pd.observers).push_back(rs);
            }
        }
    }
    // v2: each node's listeners.
    if (v >= 2)
        for (const auto& b : cluster_brokers(c.get()))
            if (shard_of_broker(b.id) == 0)
                resp.nodes.push_back({b.id, {{"PLAINTEXT", keep.emplace_back(b.host), b.port}}});
    respond(c, 55, v, corr, resp);
    return true;
}

bool stream_run::update_features(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::UpdateFeaturesRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::UpdateFeaturesResponse resp;
    resp.error_message_null = true;
    std::deque<std::string> keep;
    if (!administers(*c, acl_op::alter, acl_resource::cluster, "kafka-cluster"))
    {
        resp.error_code = err::cluster_authorization_failed;
        respond(c, 57, v, corr, resp);
        return true;
    }
    // What the request sets, applied once every update is judged: from v2 on the response has no results of its own
    // (only the top-level error), so there a request with any refusal sets nothing and says the refusal at the top, as
    // Kafka's controller does; before v2 each update stands alone.
    std::vector<std::pair<std::string, int16_t>> sets;
    for (const auto& f : q.feature_updates)
    {
        auto& fr = resp.results.emplace_back();
        fr.feature = f.feature;
        fr.error_message_null = true;
        int16_t min = 0, max = 0, now = 0;
        if (!feature_range(f.feature, min, max, now))
        {
            fr.error_code = invalid_update_version;
            fr.error_message = keep.emplace_back("no feature named " + std::string(f.feature));
            fr.error_message_null = false;
            continue;
        }
        // upgrade_type (v1+): 1 upgrade, 2 safe downgrade, 3 unsafe downgrade; v0's allow_downgrade.
        const bool down = v >= 1 ? f.upgrade_type >= 2 : f.allow_downgrade;
        if (f.max_version_level < min || f.max_version_level > max)
        {
            fr.error_code = invalid_update_version;
            fr.error_message = keep.emplace_back(std::string(f.feature) + " is served at levels " + std::to_string(min) +
                                                 " to " + std::to_string(max));
            fr.error_message_null = false;
        }
        else if (f.max_version_level < now && !down)
        {
            fr.error_code = invalid_update_version;
            fr.error_message = keep.emplace_back("a lower level is a downgrade, which the request does not allow");
            fr.error_message_null = false;
        }
        else if (std::string(f.feature) == "metadata.version" && f.max_version_level != now)
        {
            fr.error_code = feature_update_failed;
            fr.error_message = keep.emplace_back("metadata.version is the broker's own and changes with it");
            fr.error_message_null = false;
        }
        else if (!q.validate_only)
            sets.emplace_back(std::string(f.feature), f.max_version_level);
    }
    if (v >= 2)
        for (const auto& fr : resp.results)
            if (fr.error_code != err::none)
            {
                resp.error_code = fr.error_code;
                resp.error_message = fr.error_message;
                resp.error_message_null = false;
                sets.clear();
                break;
            }
    for (const auto& [name, level] : sets)
        m_topics.set_broker("feature." + name, std::to_string(level));
    if (!sets.empty())
        topics_saved();
    respond(c, 57, v, corr, resp);
    return true;
}

}   // namespace socketley::stream
