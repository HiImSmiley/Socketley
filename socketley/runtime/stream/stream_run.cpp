#include "stream_run.h"
#include "../../shared/util/string_fill.h"
#include "../../shared/util/disk_room.h"
#include "stream_node_frames.h"
#include "../../shared/ipc/exit_bound.h"
#include "../../shared/runtime/cgroup.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <filesystem>

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "../../shared/storage/storage_target.h"
#include "../../shared/ipc/stream_command.h"
#include "stream_instance.h"
#include "stream_cluster.h"
#include "stream_partitioner.h"
#include "kafka/kafka_errors.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/net/file_send.h"
#include "../../shared/persist/private_dir.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/runtime/stats_text.h"
#include "../../shared/runtime/metric_catalog.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/base64.h"
#include "../../shared/storage/storage_rpc.h"
#ifndef SOCKETLEY_NO_LUA
#include "../../shared/lua/lua_context.h"
#endif
#include "../../shared/util/uuid.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

#ifndef RWF_DONTCACHE
#define RWF_DONTCACHE 0x00000080   // Linux 6.14: a buffered read or write that leaves the page cache as it was
#endif

namespace socketley::stream
{

namespace err = socketley::kafka::err;
namespace k = socketley::kafka;

namespace
{
// A client that has not signed in may send no more than this before it has.
constexpr uint32_t unauthed_max = 1u << 20;
// Bytes of a cold span read through the ring at a time.
constexpr uint32_t cold_chunk = 1u << 20;
// Reads of cold_chunk a connection keeps out at once, so one behind the page cache reads at the disk's pace, not
// a chunk's round trip.
constexpr size_t cold_window = 4;
// Compaction and the groups' offsets looked at every 30 s; a log's retention every second, and only where it has
// something to do (log::retain_due), and its size the moment a segment rolls.
constexpr int64_t retain_every_ms = 30000;
constexpr int64_t retention_tick_ms = 1000;
// How often a log under --fsync always writes its recovery point (Kafka: log.flush.offset.checkpoint.interval.ms, 60
// s): a start after a crash walks the headers alone of what lies below it, and reads with the CRC what came in the
// last ten seconds at most.
constexpr int64_t recovery_point_tick_ms = 10000;

// The ACL operations that change what the stream holds or who may do what: their refusals go in the audit.
bool changes_something(acl_op op)
{
    return op == acl_op::create || op == acl_op::del || op == acl_op::alter || op == acl_op::alter_configs;
}

uint64_t fnv(std::string_view s, uint64_t h = 0xcbf29ce484222325ull)
{
    for (const char c : s)
    {
        h ^= static_cast<uint8_t>(c);
        h *= 0x100000001b3ull;
    }
    return h;
}

void mkdirs(const std::string& path)
{
    for (size_t i = 1; i <= path.size(); ++i)
        if (i == path.size() || path[i] == '/')
            ::mkdir(path.substr(0, i).c_str(), 0700);
}
}   // namespace

stream_run::stream_run(stream_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_io(loop, this), m_ring(loop), m_boot(loop, this, owner, *this, 100000)
{
}

stream_run::~stream_run()
{
    m_fetch_wake.clear();
    m_fetch_gathers.clear();
    m_inbound.clear();
    m_subs.clear();
    for (auto& [path, e] : m_foreign_fds)
        ::close(e.first);
    m_parts.clear();
    m_offsets.reset();
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().drop_origin(this);
    m_loop.deregister_owner(this);
}

// ─── start and stop ─────────────────────────────────────────────────────────

bool stream_run::start(std::string& why)
{
    // An address barred for failed sign-ins is told to the runtime's --shield.
    m_misses.reports_to(m_owner.shield_link());
    m_shard = m_owner.get_shard_index();
    if (const char* lose = socketley::settings::text("SOCKETLEY_STREAM_LOSE_ANSWERS"))
        m_lose_prefix = lose;
    m_leave_slow_ms = socketley::settings::number<int64_t>("SOCKETLEY_STREAM_LEAVE_SLOW_MS").value_or(0);
    m_producer_expiry_ms = socketley::settings::number<int64_t>("SOCKETLEY_STREAM_PRODUCER_EXPIRY_MS").value_or(producer_id_expiration_ms);
    m_offsets_retention_ms = socketley::settings::number<int64_t>("SOCKETLEY_STREAM_OFFSETS_RETENTION_MS").value_or(offsets_retention_ms);
    m_shards = std::max<uint32_t>(1, m_owner.get_shards());
    if (const std::string_view nodes = m_owner.get_nodes(); !nodes.empty())
    {
        if (!load_nodes(std::string(nodes), m_nodes, why))
            return false;
        m_clustered = m_nodes.nodes.size() > 1;
        m_node_number = m_nodes.self_node()->number;
        // The fetchers dial the other nodes' client ports, over TLS where those speak it: checked against the CA
        // the nodes file gives this node, or the stream's --ca, this node's certificate presented.
        if (m_clustered && m_owner.get_tls())
        {
            const std::string ca = !m_nodes.self_node()->ca.empty() ? m_nodes.self_node()->ca
                                                                     : std::string(m_owner.get_ca_path());
            if (!m_node_client_tls.init_client(ca, m_owner.get_cert_path(), m_owner.get_key_path()))
            {
                why = "the replicas' TLS could not be set up from --cert, --key and " + (ca.empty() ? "the system's CAs" : ca);
                return false;
            }
            m_node_client_tls_on = true;
        }
    }
    m_one_broker = m_shards > 1 && m_owner.get_no_cluster();
    m_port = m_owner.effective_port();
    m_state_dir = stream_state_dir(m_owner.get_name());
    mkdirs(m_state_dir + "/meta");
    if (!socketley::private_dir(m_state_dir, true))
    {
        why = m_state_dir + " is not a directory of this user's alone";
        return false;
    }
    m_data_dir = m_owner.data_dir();
    m_data_dirs = m_owner.data_dirs();
    for (const auto& d : m_data_dirs)
        mkdirs(d);
    mkdirs(m_data_dir);
    struct stat st{};
    if (::stat(m_data_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || ::access(m_data_dir.c_str(), W_OK) != 0)
    {
        why = "--dir " + m_data_dir + " is no directory this runtime can write; under the systemd unit, a directory "
              "outside /var/lib/socketley needs ReadWritePaths= in a drop-in";
        return false;
    }

    // One id for every shard, derived from where the stream lives rather than drawn, so no two shards disagree.
    k::uuid cid{};
    const uint64_t a = fnv(m_state_dir), b = fnv(m_state_dir, a ^ 0x9e3779b97f4a7c15ull);
    for (int i = 0; i < 8; ++i)
    {
        cid[i] = static_cast<uint8_t>(a >> (8 * i));
        cid[8 + i] = static_cast<uint8_t>(b >> (8 * i));
    }
    m_cluster_id = topic_store::id_base64(cid);

    m_defaults.retention_ms = m_owner.get_keep_ms();
    m_defaults.partitions = static_cast<int32_t>(m_owner.get_partitions());
    const std::string_view fs = m_owner.get_fsync();
    m_defaults.sync = fs == "never" ? seglog::sync_policy::never
                    : fs == "interval" ? seglog::sync_policy::interval
                                       : seglog::sync_policy::always;
    m_defaults.flush_ms = static_cast<int64_t>(m_owner.get_fsync_interval_secs()) * 1000;
    m_groups.initial_delay_ms = static_cast<int64_t>(m_owner.get_group_delay_secs()) * 1000;
    m_groups.max_size = max_group_members;
    m_groups.on_event = [this](std::string_view event, const std::string& group) { tell_script(false, event, group); };
    // KIP-848's online migration reads the topics to turn a classic member's subscription into partitions.
    m_groups.topics_now = [this]() -> const std::map<std::string, topic_meta>* { return &m_topics.all(); };

    if (!m_topics.load(m_state_dir + "/meta/topics", why))
        return false;
    adopt_cluster_id();
    if (m_shard == 0 && m_clustered)
    {
        // A cluster's topics are the controller's: its log, applied here as it commits, is what this node holds.
        m_cluster = std::make_unique<stream_cluster>(*this, m_loop, m_nodes);
        m_cluster->on_record = [this](std::string_view rec) { apply_meta_record(rec); };
        m_cluster->vet = [this](std::string& rec) { return vet_meta_record(rec); };
        m_cluster->records_now = [this] { return meta_records(); };
        m_cluster->on_snapshot = [this](const std::vector<std::string>& records) {
            for (const auto& [name, t] : std::map<std::string, topic_meta>(m_topics.all()))
                m_topics.erase(name);
            for (const auto& [key, value] : topic_configs(m_topics.broker()))
                m_topics.set_broker(key, {});
            m_meta_lines.clear();
            for (const auto& rec : records)
                apply_meta_record(rec);
        };
        m_cluster->on_leadership = [this](bool leader) {
            if (!leader)
                return;
            // A leader that finds the controller's metadata empty and topics of its own (a stream made a cluster)
            // proposes them, so the cluster starts with what the node held.
            if (m_meta_lines.empty() && !m_topics.all().empty())
            {
                std::string why;
                save_topics(why);
            }
            // And the cluster's id, its own, while the log names none: the first committed is every node's (a
            // stream made a cluster keeps its id, and its tiered objects their place in the bucket).
            if (!m_meta_lines.contains(std::string(meta_broker_key) + "cluster.id"))
                m_cluster->propose("B cluster.id=" + m_cluster_id, [](bool) {});
        };
        mkdirs(m_state_dir + "/meta/controller");
        if (!m_cluster->start(m_state_dir + "/meta/controller", why))
            return false;
    }
    else if (m_shard == 0 && !open_meta(why))
        return false;
    // Tiered storage: the bucket and what signs for it, read now so a bad file is said at the start.
    if (const std::string_view where = m_owner.get_tier_storage(); !where.empty())
    {
        socketley::storage::storage_target target;
        socketley::storage::storage_credentials cred;
        if (!socketley::storage::parse_storage_target(where, target, why, true, false) ||
            !socketley::storage::read_storage_credentials(std::string(m_owner.get_tier_credentials()), cred, why))
            return false;
        m_tier = std::make_unique<tier>(*this, m_loop, m_io, m_resolver, std::move(target), std::move(cred), m_data_dir,
                                        m_owner.get_tier_cache() / std::max<uint32_t>(1, m_shards), m_cluster_id,
                                        std::string(m_owner.get_name()));
    }
    if (const std::string_view sources = m_owner.get_replicate(); !sources.empty())
    {
        std::vector<mirror_source> list;
        if (!parse_mirror_sources(sources, m_owner.get_replicate_key(), list, why))
            return false;
        m_mirror = std::make_unique<mirror>(*this, m_loop, std::move(list));
    }
    if (!open_partitions(why) || !open_offsets(why))
        return false;
    if (const std::string path(m_owner.get_notify_targets()); !path.empty())
    {
        std::vector<socketley::notify_target> targets;
        if (!socketley::load_notify_targets(path, targets, why))
            return false;
        for (const auto& t : targets)
            m_notify_names.push_back(t.name);
        m_notify = std::make_unique<socketley::notifier>(m_loop, m_io, this, "stream " + std::string(m_owner.get_name()));
        m_notify->set_targets(std::move(targets));
        m_notify->set_runtimes(m_owner.get_runtime_manager(), std::string(m_owner.get_name()));
        if (!m_notify->open(m_state_dir, ".notify", m_shard, [](std::string_view) { return true; }, why))
            return false;
    }
    if (m_shard == 0)
    {
        if (const std::string_view t = m_owner.get_topics(); !t.empty())
        {
            m_declared.set_path(std::string(t));
            if (!apply_declared(why))
                return false;
        }
        write_partition_map();
    }

    load_meta();
    if (!load_routes(true, &why))
        return false;
    if (!m_owner.get_idp().empty())
    {
        m_idp = std::make_unique<socketley::idp::session_verifier>();
        m_idp->configure(m_owner.get_idp(), m_owner.get_idp_audience());
    }
    if (!m_owner.get_keys().empty())
    {
        load_keys(true);
        if (m_keys_stamp.empty())
        {
            why = "--keys " + std::string(m_owner.get_keys()) + " could not be read";
            return false;
        }
    }
    if (!m_owner.get_users().empty())
    {
        load_users(true);
        if (m_users_stamp.empty())
        {
            why = "--users " + std::string(m_owner.get_users()) + " could not be read";
            return false;
        }
        m_stand_in_hash = socketley::crypto::password_hash(socketley::random_b64url(18));
        m_stand_in_secret = socketley::random_b64url(32);
        if (!m_pool.attach(m_io))
            m_pool.stop();
    }

    if (!m_owner.get_acl().empty())
    {
        load_acl(true);
        if (m_acl_stamp.empty())
        {
            why = "--acl " + std::string(m_owner.get_acl()) + " could not be read";
            return false;
        }
    }

    std::string pid_text;
    const std::string pid_path = m_state_dir + "/meta/producer-ids." + std::to_string(m_shard);
    if (socketley::read_file(pid_path, pid_text))
        std::from_chars(pid_text.data(), pid_text.data() + pid_text.size(), m_pid_next);
    m_pid_limit = m_pid_next;

    if (m_owner.get_tls())
    {
        if (!m_tls.init_server(m_owner.get_cert_path(), m_owner.get_key_path(), m_owner.get_ca_path()))
        {
            why = "--cert " + std::string(m_owner.get_cert_path()) + " and --key " + std::string(m_owner.get_key_path()) +
                  " do not make a certificate to present";
            return false;
        }
        m_tls.check_names(m_owner.name_gate());
        m_mtls = !m_owner.get_ca_path().empty();
        if (const std::string_view rules = m_owner.get_principal_rules(); !rules.empty() &&
                                                                         !parse_principal_rules(rules, m_principal_rules, why))
            return false;
        m_boot.use_tls(&m_tls);
        m_boot.use_kernel_tls(kernel_tls_min);
    }
    m_cleaner.name("stream-clean");
    if (!m_cleaner.attach(m_io))
        m_cleaner.stop();
    if (m_shard == 0)
        sweep_doomed();
    // The shards write side by side on the same disks: each tells the others its rate over its last window (250 ms),
    // in its slot of the daemon's shard table (its two words, the rate and when), and counts theirs told in the last
    // half second; a shard stopped, gone or quiet tells nothing and is not counted.
    if (m_shards > 1 && m_owner.shard_stats_table().writable())
        m_ring.others_rate = [this](uint64_t own) {
            auto& t = m_owner.shard_stats_table();
            const auto now = static_cast<uint64_t>(wall::now_ms_coarse());
            t.publish_words(own, now);
            uint64_t sum = 0;
            for (uint32_t i = 0; i < t.count(); ++i)
            {
                if (i == t.index() || !t.live_at(i))
                    continue;
                const uint64_t rate = t.word_at(i, 0);
                const uint64_t at = t.word_at(i, 1);
                if (at + 500 >= now)
                    sum += rate;
            }
            return sum;
        };
    m_rooms.name("stream-room");
    if (m_rooms.attach(m_io))
    {
        m_ring.room_runner = [this](std::function<void()> work, std::function<void()> done) {
            m_rooms.submit(0, std::move(work), std::move(done));
        };
        // Under a memory.max above the worker (its cgroup's, the runtime's or the scope's it runs in), what the
        // shard's logs may hold written and not written back, under --fsync never and interval: half of it, split
        // over the shards, at least 16 MiB. Without it a stream under memory.max filled its cgroup with dirty pages
        // and was the OOM killer's (W2k cache in a 4 GiB scope, 2026-11-28). A quarter held W2k and W2 cache back
        // (-32 % / -56 %, -29 % against Kafka). Without a memory.max no bound: the kernel's throttling alone.
        if (const uint64_t cg = socketley::cgroup::own_memory_max())
            m_ring.dirty_limit = std::max<uint64_t>(cg / 2 / std::max<uint32_t>(m_shards, 1), 16u << 20);
    }
    else
        m_rooms.stop();
    m_loop.register_owner(this);
    // A run driven by serve_local() alone (a fuzzer, a unit test) listens on nothing.
    if (m_owner.serves_without_ports())
    {
        arm_tick();
        return true;
    }
    if (!m_boot.listen_tcp(m_owner.get_bind_address(), m_port, m_shards > 1, false, why))
        return false;
    if (m_one_broker && m_shard == 0)
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": --no-cluster: its " + std::to_string(m_shards) +
                  " shards answer as one broker on port " + std::to_string(m_port) + ", so a partition another shard "
                  "leads is passed on to it, a produce's records copied across; without it each shard is a broker "
                  "of its own on ports " + std::to_string(m_port + 1) + "-" + std::to_string(m_port + m_shards) +
                  " and nothing crosses. stats counts relayed_requests and relayed_bytes per shard").c_str());
    if (m_shards > 1 && !m_one_broker)
    {
        m_own = std::make_unique<socketley::http::conn_server>(m_loop, this, m_owner, *this, 100000);
        if (m_owner.get_tls())
        {
            m_own->use_tls(&m_tls);
            m_own->use_kernel_tls(kernel_tls_min);
        }
        if (!m_own->listen_tcp(m_owner.get_bind_address(), broker_port(m_shard), false, false, why))
        {
            // A stream of N shards takes -p and the N ports after it, which a user who gave -p alone may not expect.
            why = "port " + std::to_string(broker_port(m_shard)) + ", shard " + std::to_string(m_shard) +
                  "'s broker (a stream of " + std::to_string(m_shards) + " shards takes ports " +
                  std::to_string(m_port) + "-" + std::to_string(m_port + m_shards) + ", or -p alone with --no-cluster): " +
                  why;
            return false;
        }
        m_own->start_accepting();
    }
    if (const uint16_t web = m_owner.get_web_port())
    {
        m_web = std::make_unique<web_front>(*this);
        if (!m_web->start(web, why))
            return false;
    }
    // NATS on shard 0, which leads the JetStream streams' topics.
    if (const uint16_t nats = m_owner.get_nats_port(); nats && m_shard == 0)
    {
        m_nats = std::make_unique<nats_front>(*this);
        if (!m_nats->start(nats, why))
        {
            why = "--nats " + std::to_string(nats) + ": " + why;
            return false;
        }
    }
    // AMQP 0-9-1 on shard 0, which leads the queues' topics.
    if (const uint16_t amqp = m_owner.get_amqp_port(); amqp && m_shard == 0)
    {
        m_amqp = std::make_unique<amqp_front>(*this);
        if (!m_amqp->start(amqp, why))
        {
            why = "--amqp " + std::to_string(amqp) + ": " + why;
            return false;
        }
    }
    m_boot.start_accepting();
    arm_tick();
    return true;
}

void stream_run::serve_for_node(std::string principal, bool admin, const sockaddr_storage& peer, std::string frame,
                                std::function<void(bool, std::string_view)> done)
{
    auto c = std::make_shared<kconn>();
    c->authed = true;
    c->forwarded = true;
    c->from_node = true;
    c->peer = peer;
    c->principal = std::move(principal);
    split_groups(c->principal, c->groups);
    c->admin = admin;
    c->in = std::move(frame);
    c->on_done = std::move(done);
    later([this, c] { run_forwarded(c); });
}

void stream_run::run_verb_local(std::string payload, std::function<void(bool, std::string_view)> done)
{
    const uint64_t ticket = local_ticket | m_next_cookie++;
    m_local_asks.emplace(ticket, std::move(done));
    later([this, ticket, payload = std::move(payload)] { command(ticket, payload); });
}

bool stream_run::on_node_frame(uint32_t from, char tag, std::string_view body)
{
    // A node saying it lives, counted by the controller's leader (watch_nodes).
    if (tag == 'B')
    {
        // "<node> <sent ms>": answered with when it was sent and whether the node is fenced, which renews its lease.
        uint32_t n = 0;
        int64_t sent = 0;
        if (!node_frame::decode_beat(body, n, sent))
            return false;
        if (n != from || !m_cluster || !m_cluster->is_leader())
            return true;
        m_node_seen[from] = wall::now_ms_coarse();
        // A node that stopped in a controlled shutdown and now says it lives: back, its stop let go.
        if (node_stopped(from))
        {
            mark_stopped(from, false);
            std::string why;
            save_topics(why);
        }
        m_cluster->send_to(from, 'b', node_frame::encode_beat_answer(sent, m_fenced.contains(from), m_cluster->commit_index()));
        return true;
    }
    if (tag == 'b')
    {
        int64_t sent = 0;
        bool fenced = false;
        uint64_t commit = 0;
        if (!node_frame::decode_beat_answer(body, sent, fenced, commit))
            return false;
        // Taken once this node has applied the controller's log as far as the commit it names: a node whose metadata
        // is behind (a restart, a long pause) neither leads nor writes on its own stale copy meanwhile.
        if (!fenced && m_cluster && m_cluster->controller_broker() >= 0 &&
            node_of_broker(m_cluster->controller_broker()) == from)
        {
            m_lease_commit = std::max(m_lease_commit, commit);
            m_lease_offered_until = std::max(m_lease_offered_until, sent + lease_ms);
            take_offered_lease();
        }
        return true;
    }
    if (tag == 'S')
    {
        // A node stopping: fenced now, not after the session, its partitions led elsewhere at once.
        uint32_t n = 0;
        if (!node_frame::decode_stopping(body, n))
            return false;
        if (n != from || !m_cluster || !m_cluster->is_leader())
            return true;
        m_node_seen[from] = wall::now_ms_coarse() - 3600000;
        const cluster_node* node = nullptr;
        for (const auto& c : m_nodes.nodes)
            if (c.number == from)
                node = &c;
        const bool fenced = fence_node(from, node ? "node " + node->name : "node " + std::to_string(from));
        // A node says it stops until it is answered, so its repeats propose nothing new.
        if (fenced || !node_stopped(from))
        {
            LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": node " +
                      (node ? node->name : std::to_string(from)) + " stops: fenced at once, led elsewhere")
                         .c_str());
            mark_stopped(from, true);
            std::string why;
            save_topics(why);
        }
        // Answered once its stop is committed: a controller elected after it then knows of it too.
        when_meta_done([this, from, alive = m_alive](bool ok) {
            if (*alive && ok && m_cluster)
                m_cluster->send_to(from, 's', node_frame::encode_stopping(from));
        });
        return true;
    }
    if (tag == 's')
    {
        // The controller's answer to this node's 'S': its stop is in the committed metadata.
        uint32_t n = 0;
        if (!node_frame::decode_stopping(body, n))
            return false;
        if (n == m_node_number && m_leaving)
            m_leave_committed = true;
        return true;
    }
    return false;
}

void stream_run::serve_local(std::string frame, std::function<void(std::string_view)> done, std::string principal,
                             bool admin)
{
    // A connection without a socket, signed in as `principal`: the request is answered through on_done, as a
    // sibling's forwarded one is, so the whole of the protocol runs with no port and no peer.
    auto c = std::make_shared<kconn>();
    c->authed = true;
    c->principal = std::move(principal);
    c->admin = admin;
    c->loopback = true;
    // Treated as a sibling's request is: nothing about it names a socket to close or a server to ask.
    c->forwarded = true;
    c->in = std::move(frame);
    c->on_done = [done = std::move(done)](bool, std::string_view out) { done(out); };
    if (handle(c, c->in))
        deliver(c);
    else
        m_inbound.insert(c);
}

void stream_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    *m_alive = false;
    if (m_routes_dirty)
        save_route_cursors();
    for (auto& [name, ct] : m_cdc)
        if (ct.dirty)
            save_cdc(name, ct);
    m_cdc.clear();
    m_route_peers.clear();
    m_resolver.retire(m_loop);
    m_pool.retire(m_loop);
    m_cleaner.retire(m_loop);
    m_ring.room_runner = nullptr;
    m_rooms.retire(m_loop);
    m_boot.stop();
    if (m_own)
        m_own->stop();
    if (m_web)
        m_web->stop();
    if (m_nats)
        m_nats->stop();
    if (m_amqp)
        m_amqp->stop();
    if (m_notify)
        m_notify->stop();
    // Answers still waiting for a sync are let go: their connections close with the run.
    m_meta.close();
    // Controlled shutdown: the controller asked to lead this node's partitions elsewhere and to take its replicas out
    // of the in-sync sets before its link goes, a node that only follows as well as one that leads, and one whose own
    // copy of the metadata does not show it in an in-sync set yet.
    if (m_cluster && m_cluster->links_up() > 0 && replicas_here())
    {
        m_leaving = true;
        m_leave_deadline_ms = wall::now_ms_coarse() + 5000;
        if (m_cluster->is_leader())
        {
            // This node is the controller's leader: its own fence and the stop go into the metadata, and it leaves
            // only once they are committed, or the next controller would know nothing of either.
            fence_node(m_node_number, "this node");
            mark_stopped(m_node_number, true);
            m_leave_committed = false;
            // Its worker stays until they are committed (or the leave's deadline), not 10 ms.
            socketley::hold_exit = true;
            if (socketley::widen_exit_bound)
                socketley::widen_exit_bound(socketley::leave_exit_bound_sec);
            if (m_leave_slow_ms > 0)
                m_leave_propose_at_ms = wall::now_ms_coarse() + m_leave_slow_ms;
            else
                propose_leave();
        }
        else
        {
            // A node that follows stays as well, until the controller answers that its stop is committed: its worker
            // otherwise ended 10 ms after one 'S' nothing repeated.
            m_leave_committed = false;
            say_stopping(wall::now_ms_coarse());
            socketley::hold_exit = true;
            if (socketley::widen_exit_bound)
                socketley::widen_exit_bound(socketley::leave_exit_bound_sec);
        }
        LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": leaving the cluster; the controller leads this "
                  "node's partitions elsewhere first").c_str());
    }
    else if (m_cluster)
        m_cluster->stop();
    if (m_tier)
        m_tier->stop();
    if (m_mirror)
        m_mirror->stop();
    for (auto& [b, f] : m_fetchers)
        f->stop();
    // A node that leaves closes its logs once it has left: their syncs, a few a partition, held its 'S' and its Raft
    // heartbeats unsent (9 s for 56 partitions on a busy disk), and the controller fenced it by its session.
    if (!m_leaving)
        close_logs();
}

void stream_run::close_logs()
{
    for (auto& [name, parts] : m_parts)
        for (auto& p : parts)
            if (p && p->log)
                p->log->close_clean();
}

void stream_run::propose_leave()
{
    std::string why;
    m_stopped = false;
    save_topics(why);
    m_stopped = true;
    // Committed only when they were: a proposal that failed leaves the node at the deadline. Either way the worker
    // may go now, there being nothing more to wait for.
    when_meta_done([this, alive = m_alive](bool ok) {
        if (!*alive)
            return;
        if (!ok)
            LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": this node's stop was not committed; the next "
                      "controller fences it by its session").c_str());
        m_leave_committed = ok;
        // The voters learn that they committed from this node's next round, or else an election and a lease later:
        // it hands its leadership over and stays until it no longer leads.
        m_leave_handing = ok && m_cluster && m_cluster->hand_over();
        if (!m_leave_handing)
            socketley::hold_exit = false;
    });
}

void stream_run::say_stopping(int64_t now_ms)
{
    m_leave_said_ms = now_ms;
    if (const int32_t cb = m_cluster->controller_broker(); cb >= 0 && node_of_broker(cb) != m_node_number)
        m_cluster->send_to(node_of_broker(cb), 'S', node_frame::encode_stopping(m_node_number));
}

bool stream_run::drained()
{
    if (m_leave_propose_at_ms && wall::now_ms_coarse() >= m_leave_propose_at_ms)
    {
        m_leave_propose_at_ms = 0;
        propose_leave();
    }
    if (m_leaving)
    {
        // The stopped run ticks no more, but its links and the controller's Raft go on until it has left: a leader
        // that sent no heartbeat was replaced by an election before its leave was committed.
        if (const int64_t now = wall::now_ms_coarse(); now != m_leave_ticked_ms)
        {
            m_leave_ticked_ms = now;
            m_cluster->tick(now);
        }
        if (!m_cluster->is_leader() && !m_leave_committed && wall::now_ms_coarse() - m_leave_said_ms >= 250)
            say_stopping(wall::now_ms_coarse());
        if (m_leave_handing && !m_cluster->is_leader())
        {
            m_leave_handing = false;
            socketley::hold_exit = false;
        }
        if ((leads_replicated_here() || in_sync_sets_here() || !m_leave_committed || m_leave_handing) &&
            wall::now_ms_coarse() < m_leave_deadline_ms)
            return false;
        if (!m_leave_committed)
            LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": left the cluster without the controller's "
                      "answer to its stop; it fences this node by its session").c_str());
        m_leaving = false;
        socketley::hold_exit = false;
        close_logs();
        if (m_cluster)
            m_cluster->stop();
    }
    return m_loop.owner_drained(this) && m_ring.drained() && (!m_cluster || m_cluster->drained()) &&
           (!m_mirror || m_mirror->drained());
}

size_t stream_run::conn_count() const
{
    return m_boot.size() + (m_own ? m_own->size() : 0) + (m_web ? m_web->size() : 0) + (m_nats ? m_nats->size() : 0) +
           (m_amqp ? m_amqp->size() : 0);
}

void stream_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (file_io::owns_type(req->type))
    {
        m_io.on_cqe(cqe);
        return;
    }
    if (m_notify && m_notify->owns(req))
    {
        m_notify->on_timer();
        return;
    }
    if (m_boot.on_cqe(req, cqe))
        return;
    if (m_own && m_own->on_cqe(req, cqe))
        return;
    if (m_web && m_web->on_cqe(req, cqe))
        return;
    if (m_nats && m_nats->on_cqe(req, cqe))
        return;
    if (m_amqp)
        m_amqp->on_cqe(req, cqe);
}

void stream_run::on_loop_turn()
{
    m_boot.on_loop_turn();
    if (m_own)
        m_own->on_loop_turn();
    if (m_nats)
        m_nats->on_loop_turn();
    if (m_amqp)
        m_amqp->on_loop_turn();
    if (m_web)
        m_web->on_loop_turn();
    // Answers made ready during the turn, sent now that nothing they answer is still on the stack.
    for (int round = 0; round < 4 && (!m_later.empty() || !m_fetch_wake.empty()); ++round)
    {
        auto later = std::move(m_later);
        m_later.clear();
        for (auto& fn : later)
            fn();
        auto wake = std::move(m_fetch_wake);
        m_fetch_wake.clear();
        for (auto& w : wake)
        {
            w->queued = false;
            if (w->on_wake)
            {
                if (!w->done)
                {
                    w->done = true;
                    auto fn = std::move(w->on_wake);
                    w->on_wake = nullptr;
                    fn();
                }
                continue;
            }
            // A connection gone takes the request's bytes with it, which the parked fetch's views point into.
            const auto alive = w->conn.lock();
            if (!alive || alive->dead)
                w->done = true;
            if (w->done)
                continue;
            k::FetchResponse probe;
            if (fill_fetch(*w, probe) >= static_cast<size_t>(std::max(1, w->req.min_bytes)))
                answer_fetch(w);
            else
                for (const auto& t : w->req.topics)
                {
                    const topic_meta* tm = t.topic.empty() ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
                    for (const auto& fp : t.partitions)
                        if (partition* p = tm ? local(tm->name, fp.partition) : nullptr)
                            p->waiting.push_back(w);
                }
        }
    }
    if (m_parts_changed)
        recount_parts();
    // Only the logs with something to do, which ask for it themselves.
    m_ring.end_of_turn(wall::now_ms_coarse());
    m_ring.reap();
}

void stream_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_armed = m_io.after(std::chrono::milliseconds(100), [this](int64_t) {
        m_tick_armed = false;
        if (!m_stopped)
            tick();
    });
}

void stream_run::tick()
{
    const int64_t now = wall::now_ms_coarse();
    m_groups.max_size = group_max_size();
    m_groups.tick(now);
    if (m_web)
        m_web->tick(now);
    if (m_nats)
        m_nats->tick(now);
    if (m_amqp)
        m_amqp->tick(now);
    pump_routes(now);
    pump_transforms(now);
    if (m_cluster)
        m_cluster->tick(now);
    pump_fetchers(now);
    check_isr(now);
    watch_nodes(now);
    // A node whose lease lapsed (paused, or cut off from the controller) lets its roles go, the groups' and the
    // transactions' coordinators with its partitions: it takes them again only with a new lease, which it gets once it
    // has applied the controller's log up to the controller's commit, so it never acts on roles moved meanwhile.
    if (m_clustered && m_meta_caught_up && m_lease_until_ms > 0 && now > m_lease_until_ms)
    {
        m_meta_caught_up = false;
        LOG_INFO(("stream " + std::string(m_owner.get_name()) +
                  ": the controller's lease lapsed; this node leads nothing until it has caught up again").c_str());
        refresh_roles();
    }
    pump_releases(now);
    balance_shards(now);
    node_tick(now);
    txn_tick(now);
    share_tick(now);
    streams_tick(now);
    watch_tier(now);
    pump_dir_moves(now);
    scrub_tick(now);
    if (m_mirror)
        m_mirror->tick(now);
    if (m_shard == 0)
        pump_cdc(now);
    expire_consumes(now);
    std::erase_if(m_parked, [](const std::shared_ptr<fetch_wait>& w) { return w->done; });
    if (now - m_last_second_ms >= 1000)
    {
        m_last_second_ms = now;
        if (!m_owner.get_users().empty())
            load_users(false);
        if (!m_owner.get_keys().empty())
            load_keys(false);
        if (!m_owner.get_acl().empty())
            load_acl(false);
        load_meta();
        // Expired delegation tokens leave the file once a minute; the connections they signed in end with them.
        if (m_shard == 0 && !m_tokens.empty() && now - m_last_token_sweep_ms >= 60000)
        {
            m_last_token_sweep_ms = now;
            token_store next = m_tokens;
            if (std::string why; next.sweep(wall::now_ms()) && !save_tokens(next, why))
                LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": meta/tokens: " + why).c_str());
        }
        flush_audit();
        std::erase_if(m_conn_rate, [&](const auto& kv) { return kv.second.first != now / 1000; });
        std::erase_if(m_pid_rate, [&](const auto& kv) { return now - kv.second.first >= 60000; });
        if (struct statvfs fs{}; ::statvfs(m_data_dir.c_str(), &fs) == 0)
        {
            m_disk_free = static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize;
            const bool low = disk_low(fs, min_free_disk_bytes);
            if (!disk_sized(fs) && !m_disk_unsized_said)
            {
                m_disk_unsized_said = true;
                LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": the filesystem under " + m_data_dir +
                          " reports no size (statvfs gives 0 blocks), so its room is not looked at; a full disk "
                          "takes its logs offline").c_str());
            }
            if (low && !m_disk_low)
                notify("stream.storage.full", "\"shard\":" + std::to_string(m_shard) + ",\"disk_free\":" +
                                                  std::to_string(static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize));
            else if (!low && m_disk_low)
                notify("stream.storage.freed", "\"shard\":" + std::to_string(m_shard) + ",\"disk_free\":" +
                                                   std::to_string(static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize));
            m_disk_low = low;
        }
        // Full said once, and freed said once the logs are a tenth below the bound again.
        if (m_full_said && m_total_bytes < m_owner.get_max_bytes() / 10 * 9)
        {
            m_full_said = false;
            notify("stream.storage.freed", "\"shard\":" + std::to_string(m_shard) + ",\"bytes\":" +
                                               std::to_string(m_total_bytes) + ",\"max_bytes\":" +
                                               std::to_string(m_owner.get_max_bytes()));
        }
        if (m_shard == 0)
            if (std::string why; !apply_declared(why))
                LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why + "; the topics stay as they are").c_str());
        m_meter.sweep(now);
        load_routes(false);
        // A client that has not signed in within ten seconds of connecting is let go, and one whose token expired
        // without signing in again.
        std::vector<std::shared_ptr<socketley::http::server_conn>> late;
        const int64_t wall_now = wall::now_ms();
        const auto pick = [&](const std::shared_ptr<socketley::http::server_conn>& sc) {
            const auto& kc = static_cast<const kconn&>(*sc);
            bool admin = false;
            // An account removed, given another password or another standing since it signed in is let go too.
            const bool account_changed =
                kc.authed && kc.account_from && kc.account_from != from_idp && kc.principal.starts_with("User:") &&
                (kc.account_from == from_token
                     ? !m_tokens.by_id(kc.token_id) || m_tokens.by_id(kc.token_id)->expiry_ms <= wall_now ||
                           !token_owner_stands(m_tokens.by_id(kc.token_id)->owner)
                     : account_print(std::string_view(kc.principal).substr(5), kc.account_from) != kc.account_print);
            if ((!kc.authed && now - kc.opened_ms > 10000) || (kc.session_ends_ms && wall_now > kc.session_ends_ms) ||
                (!kc.idp_sub.empty() && m_idp && !m_idp->holds(kc.idp_sub, kc.idp_signed_in_ms, kc.idp_sid, admin)) ||
                account_changed)
                late.push_back(sc);
        };
        m_boot.for_each(pick);
        if (m_own)
            m_own->for_each(pick);
        for (const auto& sc : late)
            server_of(std::static_pointer_cast<kconn>(sc))->close_conn(sc);
    }
    // Once a second, one walk over every partition for what does not need each turn: fetches that ended while
    // waiting on a partition nothing was written to since (a write wakes and empties its list), retention where due,
    // the bytes kept (counted up at each append in between) and a log gone offline. A walk of ten thousand
    // partitions each turn, in the turns that serve produces, was W5's p99 (2.13 against Kafka's 1.35 ms).
    if (now - m_last_walk_ms >= 1000)
    {
        m_last_walk_ms = now;
        const bool retain = !m_hold_until_ms && now - m_last_retention_ms >= retention_tick_ms;
        if (retain)
            m_last_retention_ms = now;
        // Not while an export holds the files: its copy has the recovery point its checkpoint wrote.
        const bool recovery = !m_hold_until_ms && now - m_last_recovery_point_ms >= recovery_point_tick_ms;
        if (recovery)
            m_last_recovery_point_ms = now;
        // What stats gives of the partitions comes from here too: stats is asked every 250 ms (the worker's figures
        // to the daemon), and three walks of its own each time were the rest of W5's cost.
        walked w;
        for (auto& [name, parts] : m_parts)
            for (auto& p : parts)
            {
                if (!p)
                    continue;
                if (!p->waiting.empty())
                    std::erase_if(p->waiting, [](const std::weak_ptr<fetch_wait>& wt) {
                        const auto f = wt.lock();
                        return !f || f->done;
                    });
                w.producers += p->producers.size();
                if (!p->log)
                    continue;
                if (retain && p->log->retain_due(now))
                    p->log->retain(now);
                if (recovery)
                    p->log->advance_recovery_point();
                const uint64_t bytes = p->log->bytes();
                ++w.parts;
                w.always += p->log->opts().sync == seglog::sync_policy::always ? 1 : 0;
                w.segments += p->log->segment_count();
                w.log_bytes += bytes;
                w.cold += p->log->cold_reads();
                w.room += p->log->room_ahead();
                w.offline += p->log->offline() ? 1 : 0;
                w.sizes[name] += bytes;
                // A log a write or sync error took offline said once, to the script and the targets.
                if (p->log->offline() && m_offline_said.insert({name, p->index}).second)
                    tell_partition("offline", name, p->index);
            }
        m_total_bytes = w.log_bytes;
        m_walked = std::move(w);
    }
    if (now - m_last_lag_ms >= 5000)
    {
        m_last_lag_ms = now;
        gather_lag_stats();
    }
    if (m_hold_until_ms && now >= m_hold_until_ms)
    {
        m_hold_until_ms = 0;
        auto after = std::move(m_after_hold);
        m_after_hold.clear();
        for (auto& f : after)
            f();
    }
    if (!m_hold_until_ms && now - m_last_retain_ms >= retain_every_ms)
    {
        m_last_retain_ms = now;
        compact_next(now);
        // The offsets of groups empty for offsets.retention.minutes tombstoned, checked each minute.
        if (now - m_last_offset_expiry_ms >= std::min<int64_t>(60000, m_offsets_retention_ms))
        {
            m_last_offset_expiry_ms = now;
            auto gone = m_groups.expired_offsets(wall::now_ms(), m_offsets_retention_ms);
            if (!gone.empty())
            {
                std::vector<std::pair<std::string, std::string>> tombstones;
                for (const auto& [g, t, p] : gone)
                    tombstones.emplace_back(offset_key(g, t, p), std::string());
                persist_offsets(std::move(tombstones), [this, alive = m_alive, gone](bool ok) {
                    if (!*alive || !ok)
                        return;
                    for (const auto& [g, t, p] : gone)
                        m_groups.apply_delete(g, t, p);
                });
            }
        }
        // Kafka's producer.id.expiration.ms (a day): a producer that wrote nothing newer is forgotten, its next batch
        // then refused with UNKNOWN_PRODUCER_ID unless it starts over; checked every ten minutes as Kafka checks.
        if (now - m_last_producer_expiry_ms >= std::min<int64_t>(600000, m_producer_expiry_ms))
        {
            m_last_producer_expiry_ms = now;
            const int64_t wall_now = wall::now_ms();
            for (auto& [name, parts] : m_parts)
                for (auto& p : parts)
                    if (p)
                        std::erase_if(p->producers, [&](const auto& kv) {
                            return kv.second.last_ts >= 0 && wall_now - kv.second.last_ts > m_producer_expiry_ms;
                        });
        }
        const int64_t idle = m_owner.get_idle_timeout() ? m_owner.get_idle_timeout() : 600;
        m_boot.sweep(wall::now_sec_coarse(), idle);
        if (m_own)
            m_own->sweep(wall::now_sec_coarse(), idle);
    }
    arm_tick();
}

// ─── connections ────────────────────────────────────────────────────────────

std::shared_ptr<socketley::http::server_conn> stream_run::make_conn()
{
    return std::make_shared<kconn>();
}

void stream_run::accepted(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<kconn>(sc);
    c->opened_ms = wall::now_ms_coarse();
    // KIP-612's connection rate as a default: an address opening more than 50 a second has the rest closed.
    if (!connection_allowed(*c))
    {
        server_of(c)->close_conn(sc);
        return;
    }
    c->authed = m_owner.get_anonymous();
    if (c->authed)
        c->principal = "User:ANONYMOUS";
    // This machine is 127.0.0.1 and ::1 only: a tunnel hands its visitors to a service here from 127.0.0.2.
    c->loopback = is_entrance_hop(c->peer);
    sockaddr_storage local{};
    socklen_t len = sizeof local;
    // The address the client reached, of either family, which the metadata it is answered with names again.
    if (::getsockname(c->fd, reinterpret_cast<sockaddr*>(&local), &len) == 0 &&
        (local.ss_family == AF_INET || local.ss_family == AF_INET6))
    {
        char buf[INET6_ADDRSTRLEN] = {};
        uint16_t port = 0;
        if (local.ss_family == AF_INET)
        {
            const auto* in = reinterpret_cast<const sockaddr_in*>(&local);
            ::inet_ntop(AF_INET, &in->sin_addr, buf, sizeof buf);
            port = ntohs(in->sin_port);
        }
        else
        {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&local);
            ::inet_ntop(AF_INET6, &in6->sin6_addr, buf, sizeof buf);
            port = ntohs(in6->sin6_port);
        }
        c->local_host = buf;
        c->on_own = m_own && port != m_port;
    }
}

socketley::http::conn_server* stream_run::server_of(const std::shared_ptr<kconn>& c)
{
    return c->on_own && m_own ? m_own.get() : &m_boot;
}

void stream_run::closing(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<kconn>(sc);
    c->pieces.clear();
}

void stream_run::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<kconn>(sc);
    size_t pos = 0;
    while (!c->dead && !c->waiting && c->unsent() <= socketley::http::conn_server::out_max)
    {
        // A throttled client's next request waits out its throttle, which its answer told it (KIP-219).
        if (c->muted_until_ms && c->muted_until_ms > wall::now_ms())
        {
            const int64_t ms = c->muted_until_ms - wall::now_ms();
            c->waiting = true;
            c->muted = true;
            std::weak_ptr<kconn> weak = c;
            if (!m_io.after(std::chrono::milliseconds(ms), [this, weak](int64_t) {
                    auto cc = weak.lock();
                    if (!cc || cc->dead || !cc->muted)
                        return;
                    cc->muted = false;
                    cc->waiting = false;
                    server_of(cc)->resume(cc);
                }))
            {
                c->muted = false;
                c->waiting = false;
                c->muted_until_ms = 0;
                continue;
            }
            break;
        }
        if (c->in.size() - pos < 4)
            break;
        const int32_t n = seglog::load_be32(c->in.data() + pos);
        const uint32_t limit = c->authed ? m_owner.get_max_packet() : unauthed_max;
        if (n < 8 || static_cast<uint32_t>(n) > limit)
        {
            LOG_DEBUG(("stream " + std::string(m_owner.get_name()) + ": a request of " + std::to_string(n) +
                       " bytes, past --max-packet, ends its connection").c_str());
            server_of(c)->close_conn(c);
            return;
        }
        if (c->in.size() - pos < 4 + static_cast<size_t>(n))
        {
            // Room for the rest, unless batches waiting for their sync are written from these bytes: then the rest
            // waits beside them (in_side) and joins them once those are answered, and nothing here moves.
            if (!c->in_held && c->in.capacity() < pos + 4 + static_cast<size_t>(n))
                c->in.reserve(pos + 4 + static_cast<size_t>(n));
            break;
        }
        const std::string_view frame(c->in.data() + pos + 4, static_cast<size_t>(n));
        // Behind produce requests that wait for durability only another produce is taken, its answer queued after
        // theirs; any other request waits until they are answered, so every answer goes out in the order asked.
        const bool is_produce = n >= 8 && seglog::load_be16(frame.data()) == 0;
        const bool behind = !c->answers_in_order.empty();
        if (behind && (!is_produce || !pipelines(*c)))
        {
            c->held_frame = static_cast<uint32_t>(pos);
            c->waiting = true;
            socketley::http::conn_server::hold_in(*c);
            return;
        }
        if (behind)
            c->answers_in_order.push_back({seglog::load_be32(frame.data() + 4), false, {}});
        c->held_frame = static_cast<uint32_t>(pos + 4 + static_cast<size_t>(n));
        ++m_c.requests;
        if (const int16_t api = static_cast<int16_t>(seglog::load_be16(frame.data())); api >= 0 && api < 128)
            ++m_api_requests[static_cast<size_t>(api)];
        const bool quotas = !m_quota.all().empty();
        const auto began = quotas ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
        const bool now = handle(c, frame);
        // request_percentage: the milliseconds of the loop's time a request took, against a percentage of each second.
        if (quotas && !c->dead && c->authed)
            if (const int64_t t = quota_record(*c, quota_kind::request,
                                               std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - began).count());
                t > 0)
            {
                c->throttle_ms = std::max(c->throttle_ms, t);
                mute(*c, t);
            }
        if (c->dead)
            return;
        if (!now)
        {
            // Answered on a later turn from the bytes where they lie, which nothing may move meanwhile.
            socketley::http::conn_server::hold_in(*c);
            if (is_produce && pipelines(*c))
            {
                // The next produce already here goes into the same sync.
                if (!behind)
                    c->answers_in_order.push_back({seglog::load_be32(frame.data() + 4), false, {}});
                ++m_c.produce_pipelined;
                pos += 4 + static_cast<size_t>(n);
                continue;
            }
            c->waiting = true;
            return;
        }
        if (behind)
        {
            // Answered at once (an error, a duplicate) into its place behind the waiting ones, or by nothing at all
            // (acks=0), which leaves no place to wait for.
            if (!c->answers_in_order.empty() && !c->answers_in_order.back().ready)
                c->answers_in_order.pop_back();
            pos += 4 + static_cast<size_t>(n);
            c->held_frame = static_cast<uint32_t>(pos);
            continue;
        }
        c->held_frame = 0;
        pos += 4 + static_cast<size_t>(n);
        if (!c->pieces.empty())
        {
            c->pumping = true;
            c->waiting = true;
            break;
        }
    }
    if (!c->answers_in_order.empty())
    {
        // Produce requests wait for their syncs; what arrives meanwhile is read beside the bytes they are written
        // from, and taken when every one of them is answered.
        c->held_frame = static_cast<uint32_t>(pos);
        c->waiting = true;
        socketley::http::conn_server::hold_in(*c);
        return;
    }
    if (pos)
        c->in.consume(pos);
}

bool stream_run::pipelines(const kconn& c) const
{
    return !c.forwarded && !c.txn_adding && m_quota.all().empty() && c.answers_in_order.size() < max_pipelined;
}

void stream_run::send_ready_answers(kconn& c)
{
    while (!c.answers_in_order.empty() && c.answers_in_order.front().ready)
    {
        c.out.append(c.answers_in_order.front().frame);
        c.answers_in_order.pop_front();
    }
}

void stream_run::finish(const std::shared_ptr<kconn>& c)
{
    if (c->dead)
        return;
    if (c->forwarded)
        return deliver(c);
    if (!c->answers_in_order.empty())
    {
        send_ready_answers(*c);
        if (!c->answers_in_order.empty())
        {
            server_of(c)->flush(c);
            return;
        }
    }
    c->in.consume(c->held_frame);
    c->held_frame = 0;
    socketley::http::conn_server::release_in(*c);
    if (!c->pieces.empty())
    {
        c->pumping = true;
        server_of(c)->flush(c);
        return;
    }
    c->waiting = false;
    server_of(c)->resume(c);
}

bool stream_run::written(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<kconn>(sc);
    if (!c->pumping)
        return false;
    if (pump(c))
        return true;
    c->pumping = false;
    c->waiting = false;
    server_of(c)->resume(c);
    return true;
}

bool stream_run::pump(const std::shared_ptr<kconn>& c)
{
    while (!c->pieces.empty())
    {
        piece& p = c->pieces.front();
        if (p.fd < 0)
        {
            c->out.append(p.mem);
            c->pieces.pop_front();
            server_of(c)->flush(c);
            return true;
        }
        if (p.len == 0)
        {
            c->pieces.pop_front();
            continue;
        }
        // Reads of this piece out: more of them if there is room, and their answers go in their order.
        if (!c->cold.empty())
        {
            cold_fill(c);
            return true;
        }
        // In the clear, or once the kernel holds a TLS connection's key, the bytes go by sendfile; else they are
        // encrypted here, so they come through memory.
        if ((!c->ssl || socketley::http::conn_server::kernel_sends(*c)) && !socketley::file_send::cold(p.fd, p.pos, p.len))
        {
            uint64_t sent = 0;
            const auto r = socketley::file_send::send(c->fd, c->sock_flags, p.fd, p.pos, p.len, sent);
            m_c.zero_copy_bytes += sent;
            m_c.bytes_out += sent;
            runtime_instance::stat_add(m_owner.m_stat_bytes_out, sent);
            if (r == socketley::file_send::burst::failed)
            {
                server_of(c)->close_conn(c);
                return true;
            }
            if (r == socketley::file_send::burst::more)
            {
                pump_later(c);
                return true;
            }
            c->pieces.pop_front();
            continue;
        }
        // Out of the page cache: read through the ring, so the loop does not wait on the disk, several reads ahead. A
        // reader that far behind leaves the cache as it found it (RWF_DONTCACHE), so what the writers' readers are
        // about to read stays; where the kernel has no uncached reads, the kernel reads ahead and the pages are let
        // go once sent.
        if (c->cold_ahead == 0 && !uncached_reads(p.fd))
            (void)::posix_fadvise(p.fd, static_cast<off_t>(p.pos), static_cast<off_t>(p.len), POSIX_FADV_WILLNEED);
        cold_fill(c);
        return true;
    }
    return false;
}

bool stream_run::uncached_reads(int fd)
{
    // Asked once, of a segment's own descriptor: a kernel without RWF_DONTCACHE (before 6.14), or a filesystem that
    // does not take it, refuses a one-byte read with EOPNOTSUPP.
    static int known = -1;
    if (known < 0)
    {
        char b;
        iovec v{&b, 1};
        known = !(::preadv2(fd, &v, 1, 0, RWF_DONTCACHE) < 0 && (errno == EOPNOTSUPP || errno == EINVAL));
    }
    return known == 1;
}

void stream_run::cold_fill(const std::shared_ptr<kconn>& c)
{
    if (c->dead || c->pieces.empty() || c->pieces.front().fd < 0)
        return;
    const piece& p = c->pieces.front();
    // At most cold_window reads out, and no more ahead than they would hold beside what is still to be sent.
    uint64_t out_bytes = 0;
    for (const auto& r : c->cold)
        out_bytes += r->buf.size();
    while (c->cold.size() < cold_window && c->cold_ahead < p.len &&
           out_bytes + c->unsent() < static_cast<uint64_t>(cold_window) * cold_chunk)
    {
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(p.len - c->cold_ahead, cold_chunk));
        auto r = std::make_shared<kconn::cold_read>();
        // Sized without being cleared: the read fills every byte it returns, and what it does not is cut off.
        socketley::string_room(r->buf, n);
        // The read's own descriptor, so a connection closed meanwhile does not leave the ring reading a closed one.
        const int rfd = ::dup(p.fd);
        if (rfd < 0)
        {
            server_of(c)->close_conn(c);
            return;
        }
        std::weak_ptr<kconn> weak = c;
        r->pos = p.pos + c->cold_ahead;
        if (!m_io.pread(rfd, r->buf.data(), n, p.pos + c->cold_ahead, [this, weak, r, rfd, n](int64_t res) {
                if (!uncached_reads(rfd))
                    (void)::posix_fadvise(rfd, static_cast<off_t>(r->pos), n, POSIX_FADV_DONTNEED);
                ::close(rfd);
                r->done = true;
                // A short read is a file shorter than the length already promised: the connection cannot go on.
                r->ok = res == static_cast<int64_t>(n);
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                cold_deliver(cc);
            }, uncached_reads(rfd) ? RWF_DONTCACHE : 0))
        {
            ::close(rfd);
            server_of(c)->close_conn(c);
            return;
        }
        c->cold.push_back(std::move(r));
        c->cold_ahead += n;
        out_bytes += n;
    }
}

void stream_run::cold_deliver(const std::shared_ptr<kconn>& c)
{
    bool gave = false, finished = false;
    while (!c->cold.empty() && c->cold.front()->done)
    {
        auto r = std::move(c->cold.front());
        c->cold.pop_front();
        if (!r->ok || c->pieces.empty())
        {
            server_of(c)->close_conn(c);
            return;
        }
        piece& f = c->pieces.front();
        const uint64_t got = r->buf.size();
        f.pos += got;
        f.len -= std::min(f.len, got);
        c->cold_ahead -= std::min(c->cold_ahead, got);
        m_c.copied_bytes += got;
        c->queue_out(std::move(r->buf));
        gave = true;
        if (f.len == 0)
        {
            // The piece is whole; the next is pump's to look at once this has gone.
            c->pieces.pop_front();
            finished = true;
            break;
        }
    }
    if (!finished)
        cold_fill(c);
    if (gave)
        server_of(c)->flush(c);
}

void stream_run::pump_later(const std::shared_ptr<kconn>& c)
{
    std::weak_ptr<kconn> weak = c;
    if (!m_io.poll(c->fd, POLLOUT, [this, weak](int64_t res) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (res < 0 || (res & (POLLERR | POLLHUP)) != 0)
            {
                server_of(cc)->close_conn(cc);
                return;
            }
            written(cc);
        }))
        server_of(c)->close_conn(c);
}

void stream_run::send_frame(const std::shared_ptr<kconn>& c, int16_t, int16_t, int32_t correlation,
                            const k::writer& body, bool flexible)
{
    if (c->dead)
        return;
    char head[9];
    const size_t head_len = flexible ? 9 : 8;
    seglog::store_be32(head, static_cast<int32_t>(head_len - 4 + body.size()));
    seglog::store_be32(head + 4, correlation);
    head[8] = 0;
    // A produce's answer while produce requests wait in order goes into its place, out only after those before it;
    // the first of them goes out at once, with no copy kept.
    for (auto& a : c->answers_in_order)
        if (!a.ready && a.correlation == correlation && body.splices().empty())
        {
            m_c.bytes_out += head_len + body.out().size();
            if (&a == &c->answers_in_order.front())
            {
                c->out.append(head, head_len);
                c->out.append(body.out());
                c->answers_in_order.pop_front();
                send_ready_answers(*c);
                return;
            }
            a.frame.assign(head, head_len);
            a.frame.append(body.out());
            a.ready = true;
            return;
        }
    c->out.append(head, head_len);
    const std::string& mem = body.out();
    size_t at = 0;
    for (const auto& s : body.splices())
    {
        if (c->pieces.empty())
            c->out.append(mem, at, s.at - at);
        else
            c->pieces.push_back(piece{mem.substr(at, s.at - at)});
        c->pieces.emplace_back(s.fd, s.pos, s.len);
        at = s.at;
    }
    if (c->pieces.empty())
        c->out.append(mem, at, std::string::npos);
    else if (at < mem.size())
        c->pieces.push_back(piece{mem.substr(at)});
    m_c.bytes_out += head_len + mem.size();
    // A fetch of enough file bytes to a TLS client has the kernel encrypt them, so they go by sendfile too.
    if (c->ssl && !c->forwarded)
    {
        uint64_t spans = 0;
        for (const auto& s : body.splices())
            spans += s.len;
        if (spans >= kernel_tls_min)
            server_of(c)->want_kernel_tls(*c);
    }
}

// ─── topics ─────────────────────────────────────────────────────────────────

std::string stream_run::partition_dir(std::string_view topic, int32_t index) const
{
    const std::string name = std::string(topic) + "-" + std::to_string(index);
    if (m_data_dirs.size() <= 1)
        return m_data_dir + "/" + name;
    if (auto it = m_part_dirs.find(name); it != m_part_dirs.end())
        return it->second + "/" + name;
    // Where it already lies, or for a new one the directory holding the fewest partitions, as Kafka places them, and of
    // those the one with the most room: by room alone, directories of one filesystem or of disks alike tie on every
    // partition of a new topic, and the first was given them all.
    std::string best;
    size_t fewest = SIZE_MAX;
    uint64_t room = 0;
    for (const auto& d : m_data_dirs)
    {
        struct stat st{};
        if (::stat((d + "/" + name).c_str(), &st) == 0 && S_ISDIR(st.st_mode))
        {
            place_partition(name, d);
            return d + "/" + name;
        }
        struct statvfs fs{};
        if (::statvfs(d.c_str(), &fs) != 0)
            continue;
        const uint64_t free = static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize;
        const auto n = m_dir_parts.find(d);
        const size_t held = n == m_dir_parts.end() ? 0 : n->second;
        if (held < fewest || (held == fewest && free > room))
        {
            fewest = held;
            room = free;
            best = d;
        }
    }
    if (best.empty())
        best = m_data_dir;
    place_partition(name, best);
    return best + "/" + name;
}

void stream_run::place_partition(const std::string& name, const std::string& dir) const
{
    auto [it, made] = m_part_dirs.try_emplace(name, dir);
    if (!made)
    {
        if (it->second == dir)
            return;
        if (auto n = m_dir_parts.find(it->second); n != m_dir_parts.end() && n->second > 0)
            --n->second;
        it->second = dir;
    }
    ++m_dir_parts[dir];
}

std::vector<stream_run::broker_entry> stream_run::cluster_brokers(const kconn* c) const
{
    std::vector<broker_entry> out;
    const uint32_t per = m_one_broker ? 1u : m_shards;
    const cluster_node* me = m_nodes.self_node();
    for (uint32_t s = 0; s < per; ++s)
        out.push_back({broker_id(s), c ? advertised_host(*c) : std::string(), broker_port(s), me ? me->rack : std::string()});
    for (const auto& n : m_nodes.nodes)
    {
        if ((me && n.number == me->number) || node_removed(n.number))
            continue;
        for (uint32_t s = 0; s < per; ++s)
            out.push_back({broker_of(n.number, m_one_broker ? 0 : s), n.client_host,
                           static_cast<uint16_t>(per > 1 ? n.client_port + 1 + s : n.client_port), n.rack});
    }
    return out;
}

uint16_t stream_run::broker_port(uint32_t shard) const
{
    return m_shards > 1 && !m_one_broker ? static_cast<uint16_t>(m_port + 1 + shard) : m_port;
}

std::string stream_run::advertised_host(const kconn& c) const
{
    const std::string_view d = m_owner.get_domains();
    if (!d.empty())
        return std::string(d.substr(0, d.find(',')));
    if (!c.local_host.empty() && c.local_host != "0.0.0.0")
        return c.local_host;
    return "127.0.0.1";
}

uint32_t stream_run::coordinator_shard(std::string_view group) const
{
    if (m_clustered)
    {
        const int32_t b = coordinator_broker("__consumer_offsets", group);
        return b >= 0 && led_on_this_node(b) ? shard_of_owner(b) : m_shards;
    }
    return static_cast<uint32_t>(fnv(group) % m_shards);
}

int32_t stream_run::offsets_partition_of(std::string_view key) const
{
    return static_cast<int32_t>(key_partition(key, static_cast<size_t>(offsets_partitions)));
}

int32_t stream_run::coordinator_broker(std::string_view topic, std::string_view key) const
{
    const topic_meta* t = m_topics.find(topic);
    if (!t || t->owners.empty())
        return -1;
    return leader_broker(t->owners[key_partition(key, t->owners.size())]);
}

size_t stream_run::key_partition(std::string_view key, size_t partitions)
{
    return partitions ? static_cast<size_t>(fnv(key) % partitions) : 0;
}

partition* stream_run::local(std::string_view topic, int32_t index)
{
    auto it = m_parts.find(std::string(topic));
    if (it == m_parts.end() || index < 0 || static_cast<size_t>(index) >= it->second.size())
        return nullptr;
    return it->second[static_cast<size_t>(index)].get();
}

void stream_run::recover_producer(partition& p, const seglog::batch_view& b)
{
    if (b.producer_id < 0)
        return;
    // A marker ends the producer's transaction here (an abort's place is kept in aborted-txns).
    if (b.control())
    {
        if (auto it = p.producers.find(b.producer_id); it != p.producers.end())
        {
            it->second.txn_first = -1;
            // A marker of a raised epoch: the producer begins again at it, its batches of the epoch before not its own.
            if (b.producer_epoch > it->second.epoch)
            {
                it->second.epoch = b.producer_epoch;
                it->second.recent.clear();
            }
        }
        return;
    }
    producer_entry& e = p.producers[b.producer_id];
    if (b.transactional() && e.txn_first < 0)
        e.txn_first = b.base_offset;
    // A batch the snapshot already holds, read again from the active segment after it.
    if (b.producer_epoch == e.epoch && !e.recent.empty() && b.base_offset <= e.recent.back().base)
        return;
    if (b.producer_epoch != e.epoch)
    {
        e.epoch = b.producer_epoch;
        e.recent.clear();
    }
    e.recent.push_back({b.base_sequence, static_cast<int32_t>(static_cast<int64_t>(b.base_sequence) + b.last_offset_delta),
                        b.base_offset, b.last_offset()});
    if (e.recent.size() > 5)
        e.recent.pop_front();
    e.last_ts = b.max_ts;
}

namespace
{
// A partition's producers as of an offset: for each, its id, epoch, last timestamp and its last batches.
std::string producers_blob(const std::unordered_map<int64_t, producer_entry>& producers)
{
    socketley::bytes::writer w;
    w.u32(2);   // the form's version: 2 adds the open transaction's first offset
    w.u32(static_cast<uint32_t>(producers.size()));
    for (const auto& [pid, e] : producers)
    {
        w.u64(static_cast<uint64_t>(pid));
        w.u32(static_cast<uint32_t>(static_cast<int32_t>(e.epoch)));
        w.u64(static_cast<uint64_t>(e.last_ts));
        w.u64(static_cast<uint64_t>(e.txn_first));
        w.u32(static_cast<uint32_t>(e.recent.size()));
        for (const auto& b : e.recent)
        {
            w.u32(static_cast<uint32_t>(b.first_seq));
            w.u32(static_cast<uint32_t>(b.last_seq));
            w.u64(static_cast<uint64_t>(b.base));
            w.u64(static_cast<uint64_t>(b.last));
        }
    }
    return w.take();
}

bool producers_from(std::string_view blob, std::unordered_map<int64_t, producer_entry>& out)
{
    socketley::bytes::reader r(blob);
    uint32_t version = 0, n = 0;
    if (!r.u32(version) || (version != 1 && version != 2) || !r.u32(n))
        return false;
    for (uint32_t i = 0; i < n; ++i)
    {
        uint64_t pid = 0, ts = 0, first = static_cast<uint64_t>(-1);
        uint32_t epoch = 0, k = 0;
        if (!r.u64(pid) || !r.u32(epoch) || !r.u64(ts) || (version >= 2 && !r.u64(first)) || !r.u32(k) || k > 5)
            return false;
        producer_entry e;
        e.epoch = static_cast<int16_t>(static_cast<int32_t>(epoch));
        e.last_ts = static_cast<int64_t>(ts);
        e.txn_first = static_cast<int64_t>(first);
        for (uint32_t j = 0; j < k; ++j)
        {
            uint32_t first = 0, last = 0;
            uint64_t base = 0, lo = 0;
            if (!r.u32(first) || !r.u32(last) || !r.u64(base) || !r.u64(lo))
                return false;
            e.recent.push_back({static_cast<int32_t>(first), static_cast<int32_t>(last), static_cast<int64_t>(base),
                                static_cast<int64_t>(lo)});
        }
        out[static_cast<int64_t>(pid)] = std::move(e);
    }
    return true;
}
}   // namespace

void stream_run::rebuild_producers(partition& p, const std::string& dir)
{
    const int64_t end = p.log->end();
    seglog::prune_snapshots(dir, end, 2);
    p.producers.clear();
    int64_t from = p.log->start(), snap_at = 0;
    std::string blob;
    if (seglog::latest_snapshot(dir, end, snap_at, blob) && producers_from(blob, p.producers))
        from = std::max(from, snap_at);
    else
        p.producers.clear();
    for (int64_t at = from; at < end;)
    {
        seglog::span s;
        if (p.log->read(at, 1u << 20, s) != seglog::read_status::ok)
            break;
        const int64_t was = at;
        std::string buf(s.len, '\0');
        if (s.len && ::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) != static_cast<ssize_t>(s.len))
            break;
        for (size_t x = 0; x + seglog::batch_header <= buf.size();)
        {
            seglog::batch_view b;
            const char* bad = nullptr;
            if (!seglog::batch_view::parse(buf.data() + x, buf.size() - x, b, bad))
                break;
            if (b.last_offset() >= from)
                recover_producer(p, b);
            at = b.last_offset() + 1;
            x += b.size();
        }
        // Nothing whole in the span: on to where the log says the next batch is, or done.
        if (at <= was)
        {
            if (s.next <= was)
                break;
            at = s.next;
        }
    }
}

void stream_run::recount_parts()
{
    m_parts_changed = false;
    size_t parts = 0, offline = 0, always = 0;
    for (const auto& [name, ps] : m_parts)
        for (const auto& p : ps)
            if (p && p->log)
            {
                ++parts;
                offline += p->log->offline() ? 1 : 0;
                always += p->log->opts().sync == seglog::sync_policy::always ? 1 : 0;
            }
    m_walked.parts = parts;
    m_walked.offline = offline;
    m_walked.always = always;
}

bool stream_run::open_partitions(std::string& why)
{
    m_parts_changed = true;
    for (const auto& [name, t] : m_topics.all())
    {
        auto& parts = m_parts[name];
        parts.resize(t.owners.size());
        for (size_t i = 0; i < t.owners.size(); ++i)
        {
            // Led here, or (in a cluster) followed here as one of its replicas.
            bool here = led_on_this_node(t.owners[i]) && shard_of_owner(t.owners[i]) == m_shard;
            if (!here && m_clustered)
                for (const int32_t rb : replicas_of(t, i))
                    here = here || (led_on_this_node(rb) && shard_of_owner(rb) == m_shard);
            if (!here)
                m_released.erase({name, static_cast<int32_t>(i)});
            if (!here && parts[i])
            {
                // Another shard of this node keeps it now (a move: the directory is the same, only closed here), or
                // a reassignment took the node's replica away (its files let go).
                bool on_node = led_on_this_node(t.owners[i]);
                for (const int32_t rb : replicas_of(t, i))
                    on_node = on_node || led_on_this_node(rb);
                if (parts[i]->log)
                {
                    if (on_node)
                    {
                        parts[i]->log->close_clean();
                        parts[i]->log->abandon();
                    }
                    else
                    {
                        LOG_INFO(("stream " + std::string(m_owner.get_name()) + ": " + name + "/" + std::to_string(i) +
                                  " is no longer kept on this node; its replica is removed").c_str());
                        parts[i]->log->destroy();
                    }
                    m_ring.retire(std::move(parts[i]->log));
                }
                for (auto& w : parts[i]->hw_waiters)
                    w.fn(err::not_leader_or_follower);
                parts[i].reset();
                continue;
            }
            // One let go for a move stays closed until the topics name its new shard.
            if (!here || parts[i] || m_released.contains({name, static_cast<int32_t>(i)}))
                continue;
            auto p = std::make_unique<partition>();
            p->topic = name;
            p->index = static_cast<int32_t>(i);
            seglog::log::recovered rec;
            partition* raw = p.get();
            // The producers as the newest snapshot has them, then the active segment's batches on top.
            const std::string dir = partition_dir(name, p->index);
            int64_t snap_at = 0;
            std::string blob;
            const bool snapped = seglog::latest_snapshot(dir, INT64_MAX, snap_at, blob);
            if (snapped && !producers_from(blob, p->producers))
                p->producers.clear();
            p->log = seglog::log::open(m_ring, dir, log_options(t, m_defaults), rec, why,
                                       [this, raw](const seglog::batch_view& b) { recover_producer(*raw, b); });
            if (!p->log)
                return false;
            // A snapshot past the end the start recovered (a crash cut the log below it, the snapshot written at the
            // roll unsynced): its producers hold batches that are gone, and one sent again would be taken as their
            // duplicate, answered and lost. As Kafka does it: the snapshots past the end let go, the producers from
            // the newest one at or below it and the batches after it (from the log's start when there is none).
            if (snapped && snap_at > p->log->end())
                rebuild_producers(*raw, dir);
            // A tiered topic's log lets go of nothing the bucket does not hold from its first byte, not from the
            // tier's next look (5 s): its local retention would drop sealed segments never uploaded.
            if (m_tier && tiered(t))
                m_tier->watch(t, *p, p->leader);
            // At each roll the producers as of the log's end (Kafka's <offset>.snapshot), the newest two kept.
            p->log->on_sealed([this, raw, dir](int64_t base, int64_t end, const std::string& path) {
                if (!raw->producers.empty())
                    seglog::write_snapshot(dir, end, producers_blob(raw->producers));
                seglog::prune_snapshots(dir, INT64_MAX, 2);
                // A tiered topic's segment goes to the bucket.
                if (m_tier)
                    m_tier->sealed(raw->topic, raw->index, base, end, path);
                // A roll is when the log's size grows past retention.bytes: let go at once, not at the next tick,
                // once the append that rolled it is done (retain() drops segments the roll still refers to).
                later([this, alive = m_alive, topic = raw->topic, index = raw->index] {
                    if (!*alive || m_hold_until_ms)
                        return;
                    if (partition* q = local(topic, index); q && q->log && q->log->retain_due(wall::now_ms_coarse()))
                        q->log->retain(wall::now_ms_coarse());
                });
            });
            // Transactions open here at the stop, and the aborted ones a read_committed reader skips.
            for (const auto& [pid, e] : raw->producers)
                if (e.txn_first >= 0)
                    raw->txns[pid] = {e.epoch, e.txn_first};
            load_aborted(*raw);
            if (rec.torn_bytes)
            {
                m_c.torn_bytes += rec.torn_bytes;
                LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + name + "/" + std::to_string(i) + ": " +
                          rec.note + "; " + std::to_string(rec.torn_bytes) + " bytes no answer had been given for "
                          "were cut off").c_str());
            }
            parts[i] = std::move(p);
        }
    }
    refresh_roles();
    return true;
}

namespace
{
// A file's identity and age, so a reader knows when to read it again.
std::string file_stamp_of(const std::string& path)
{
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 ? std::to_string(st.st_ino) + ":" + std::to_string(st.st_mtim.tv_sec) + "." +
                                                std::to_string(st.st_mtim.tv_nsec) + ":" + std::to_string(st.st_size)
                                          : std::string("none");
}
}   // namespace

void stream_run::load_meta()
{
    load_quotas();
    const auto reread = [&](const std::string& path, std::string& stamp, auto&& apply) {
        const std::string now = file_stamp_of(path);
        if (now == stamp)
            return;
        stamp = now;
        std::string text, why;
        if (now != "none" && !socketley::read_file(path, text))
            why = "unreadable";
        else if (apply(text, why))
            return;
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + path + ": " + why + "; what it held before stays").c_str());
    };
    reread(m_state_dir + "/meta/acl", m_acl_api_stamp, [&](const std::string& text, std::string& why) {
        acl_table fresh;
        if (!fresh.parse(text, why))
            return false;
        m_acl_api = std::move(fresh);
        std::vector<acl_rule> all = m_acl.rules();
        all.insert(all.end(), m_acl_api.rules().begin(), m_acl_api.rules().end());
        m_acl_all.assign(std::move(all));
    m_acl_decisions.clear();
        m_acl_decisions.clear();
        return true;
    });
    reread(m_state_dir + "/meta/scram", m_scram_stamp, [&](const std::string& text, std::string& why) {
        scram_store fresh;
        if (!fresh.load(text, why))
            return false;
        m_scram = std::move(fresh);
        return true;
    });
    reread(m_state_dir + "/meta/tokens", m_tokens_stamp, [&](const std::string& text, std::string& why) {
        token_store fresh;
        if (!fresh.load(text, why))
            return false;
        m_tokens = std::move(fresh);
        return true;
    });
}

bool stream_run::admin_may(const kconn& c, acl_op op) const
{
    return administers(c, op, acl_resource::cluster, "kafka-cluster");
}

bool stream_run::administers(const kconn& c, acl_op op, acl_resource res, std::string_view name) const
{
    // With --acl the file's say, as Kafka's authorizer's; without it an admin account's alone, never an address's.
    const bool ok = !m_owner.get_acl().empty() ? may(c, op, res, name) : (c.admin || c.idp_admin);
    // Under --acl a refused act that changes something is in the audit already, from may_as.
    if (!ok && (m_owner.get_acl().empty() || !changes_something(op)))
        audit("refused", std::string(res == acl_resource::topic ? "topic:" : res == acl_resource::group ? "group:" : "") +
                             std::string(name), false);
    return ok;
}

void stream_run::audit(std::string_view action, std::string_view resource, bool allowed) const
{
    // The audit topic's own records are not audited, nor anything before a principal is known.
    if (resource == "topic:socketley.audit" || m_audit_pending.size() >= 10000)
        return;
    std::string j = "{\"time\":" + std::to_string(wall::now_ms()) + ",\"principal\":";
    socketley::json::quote_into(j, m_actor);
    j += ",\"action\":";
    socketley::json::quote_into(j, action);
    j += ",\"resource\":";
    socketley::json::quote_into(j, resource);
    j += ",\"allowed\":";
    j += allowed ? "true" : "false";
    j += ",\"shard\":" + std::to_string(m_shard) + "}";
    m_audit_pending.push_back(std::move(j));
}

void stream_run::flush_audit()
{
    if (m_audit_pending.empty())
        return;
    auto pending = std::move(m_audit_pending);
    m_audit_pending.clear();
    std::vector<batch_record> records;
    records.reserve(pending.size());
    for (auto& j : pending)
    {
        batch_record rec;
        rec.value = std::move(j);
        records.push_back(std::move(rec));
    }
    ask(m_shard, publish_batch_request("socketley.audit", records), [](bool, std::string_view) {});
}

void stream_run::load_quotas()
{
    const std::string path = m_state_dir + "/meta/quotas";
    struct stat st{};
    const std::string stamp = ::stat(path.c_str(), &st) == 0
                                  ? std::to_string(st.st_ino) + ":" + std::to_string(st.st_mtim.tv_sec) + "." +
                                        std::to_string(st.st_mtim.tv_nsec) + ":" + std::to_string(st.st_size)
                                  : std::string("none");
    if (stamp == m_quota_stamp)
        return;
    std::string text, why;
    quota_table fresh;
    if (stamp != "none" && (!socketley::read_file(path, text) || !fresh.load(text, why)))
    {
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + path + " does not read (" + why +
                  "); the quotas before stay").c_str());
        m_quota_stamp = stamp;
        return;
    }
    m_quota = std::move(fresh);
    m_quota_stamp = stamp;
}

int64_t stream_run::quota_record(const kconn& c, quota_kind kind, double amount)
{
    if (c.forwarded || m_quota.all().empty())
        return 0;
    const std::string_view user = std::string_view(c.principal).starts_with("User:")
                                      ? std::string_view(c.principal).substr(5)
                                      : std::string_view(c.principal);
    const auto b = m_quota.resolve(user, c.client_id, kind);
    if (!b)
        return 0;
    // request_percentage is of one thread's second: 100 is a thousand milliseconds of it.
    const double bound = kind == quota_kind::request ? b->value * 10.0 : b->value;
    const int64_t t = m_meter.record(b->bucket, amount, bound, wall::now_ms());
    if (t > 0)
        ++m_c.throttled;
    return t;
}

void stream_run::mute(kconn& c, int64_t ms)
{
    c.muted_until_ms = std::max(c.muted_until_ms, wall::now_ms() + ms);
    m_c.throttle_ms += static_cast<uint64_t>(ms);
}

void stream_run::topics_changed()
{
    load_meta();
    std::string why;
    topic_store fresh;
    if (!fresh.load(m_topics.path(), why))
    {
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
        return;
    }
    // Partitions of topics gone are let go here; their files were removed by the shard that deleted them.
    for (auto it = m_parts.begin(); it != m_parts.end();)
    {
        if (!fresh.find(it->first))
        {
            for (auto& p : it->second)
                if (p && p->log)
                {
                    p->log->abandon();
                    m_ring.retire(std::move(p->log));
                }
            it = m_parts.erase(it);
            m_parts_changed = true;
        }
        else
            ++it;
    }
    m_topics = std::move(fresh);
    adopt_cluster_id();
    if (!open_partitions(why))
        LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
    for (const auto& [name, parts] : m_parts)
        if (const topic_meta* t = m_topics.find(name))
            for (const auto& p : parts)
                if (p && p->log)
                {
                    p->log->set_options(log_options(*t, m_defaults));
                    // A topic made tiered: guarded at once, as one opened tiered is.
                    if (m_tier && tiered(*t))
                        m_tier->watch(*t, *p, p->leader);
                }
}

void stream_run::write_partition_map()
{
    socketley::stream::partition_map m;
    m.shard_count = m_shards ? m_shards : 1;
    for (const auto& [name, t] : m_topics.all())
    {
        socketley::stream::partition_map::topic e{name, {}};
        for (const int32_t o : t.owners)
            e.shards.push_back(static_cast<uint32_t>(o < 0 ? 0 : o) % m.shard_count);
        m.topics.push_back(std::move(e));
    }
    std::string why;
    if (!socketley::replace_file(socketley::stream::partition_map_path(m_state_dir), m.text(), socketley::durability::none,
                                 &why))
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": the partition map: " + why).c_str());
}

void stream_run::notify_topic(std::string_view event, std::string_view topic, size_t partitions, std::string_view more)
{
    // The broker's own topics (the audit, the daemon's events, __*) are made and dropped by it, not by anyone told.
    if (topic_is_daemons(topic))
        return;
    std::string f = "\"topic\":";
    socketley::json::quote_into(f, topic);
    f += ",\"partitions\":" + std::to_string(partitions);
    f += more;
    notify(event, f);
}

void stream_run::notify(std::string_view event, std::string_view fields)
{
    if (!m_notify)
        return;
    std::string j = "{\"event\":";
    socketley::json::quote_into(j, event);
    j += ",\"stream\":";
    socketley::json::quote_into(j, m_owner.get_name());
    j += ",\"time\":" + std::to_string(wall::now_ms());
    if (!fields.empty())
    {
        j += ',';
        j += fields;
    }
    j += '}';
    for (const auto& n : m_notify_names)
        m_notify->add(n, j, "stream/" + std::string(m_owner.get_name()));
}

void stream_run::tell_siblings()
{
    write_partition_map();
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr || m_shards < 2)
        return;
    const std::string payload = socketley::stream::command(verb::topics_changed);
    for (uint32_t s = 0; s < m_shards; ++s)
        if (s != m_shard)
            mgr->requests().post(this, 0, shard_target(m_owner.get_name(), s), payload, request_class::background);
}

void stream_run::adopt_cluster_id()
{
    if (!m_clustered)
        return;
    const auto& b = m_topics.broker();
    const auto it = b.find("cluster.id");
    if (it == b.end() || it->second.empty() || it->second.size() > 64 || it->second == m_cluster_id)
        return;
    m_cluster_id = it->second;
    if (m_tier)
        m_tier->set_cluster_id(m_cluster_id);
}

void stream_run::remove_doomed(std::vector<std::string> dirs)
{
    if (dirs.empty())
        return;
    const auto gone = [dirs] {
        for (const auto& d : dirs)
        {
            std::error_code ec;
            std::filesystem::remove_all(d, ec);
        }
    };
    if (m_cleaner.enabled())
        m_cleaner.submit(0, gone, [] {});
    else
        gone();
}

void stream_run::sweep_doomed()
{
    std::vector<std::string> dirs;
    for (const auto& root : m_data_dirs.empty() ? std::vector<std::string>{m_data_dir} : m_data_dirs)
        if (DIR* d = ::opendir(root.c_str()))
        {
            while (const dirent* e = ::readdir(d))
                if (std::string_view(e->d_name).ends_with("-delete") || std::string_view(e->d_name).ends_with("-moving"))
                    dirs.push_back(root + "/" + e->d_name);
            ::closedir(d);
        }
    remove_doomed(std::move(dirs));
}

bool stream_run::open_meta(std::string& why)
{
    // The journal is the topics on the disk; a stream from before it, whose file alone held them, has its file's
    // topics written in as the journal's first records.
    topic_store replayed;
    replayed.set_path(m_topics.path());
    bool any = false;
    const auto apply = [&](std::string_view rec) {
        any = true;
        if (rec.starts_with("T "))
        {
            topic_meta t;
            if (topic_store::parse_line(rec.substr(2), t))
                replayed.put(std::move(t));
        }
        else if (rec.starts_with("D "))
            replayed.erase(rec.substr(2));
        else if (rec.starts_with("B "))
            if (const size_t eq = rec.find('=', 2); eq != std::string_view::npos)
                replayed.set_broker(std::string(rec.substr(2, eq - 2)), std::string(rec.substr(eq + 1)));
    };
    // Opened before the ring serves this run: what start writes is synced inline, the ring taken after.
    if (!m_meta.open(m_state_dir + "/meta/journal", "stream-meta-1", nullptr, apply, why))
        return false;
    if (any)
        m_topics = std::move(replayed);
    std::vector<std::string> records;
    for (const auto& [name, t] : m_topics.all())
    {
        std::string line = topic_store::line_of(t);
        if (!any)
            records.push_back("T " + line);
        m_meta_lines[name] = std::move(line);
    }
    for (const auto& [key, value] : m_topics.broker())
    {
        if (!any)
            records.push_back("B " + key + "=" + value);
        m_meta_lines[std::string(meta_broker_key) + key] = key + "=" + value;
    }
    if (!records.empty() && !m_meta.commit(records, why))
        return false;
    m_meta.set_io(&m_io);
    // The siblings read the file: what the journal says, written now.
    return m_topics.save(why, socketley::durability::none);
}

void stream_run::when_meta_done(std::function<void(bool)> fn)
{
    if (!m_cluster)
        return m_meta.when_durable(std::move(fn));
    if (m_meta_inflight == 0)
        return fn(!m_meta_failed);
    m_meta_waiters.push_back(std::move(fn));
}

namespace
{

// "I <leader> <partition> <isr,...> <topic>", as the leader of a partition proposes its in-sync set.
struct isr_record
{
    int32_t leader{-1};
    uint32_t part{0};
    std::vector<int32_t> isr;
    std::string topic;
};

void parse_isr_record(std::string_view rec, isr_record& out)
{
    std::string_view rest = rec.substr(2);
    const auto word = [&]() {
        const size_t sp = rest.find(' ');
        const std::string_view w = rest.substr(0, sp);
        rest = sp == std::string_view::npos ? std::string_view() : rest.substr(sp + 1);
        return w;
    };
    const std::string_view lw = word(), pw = word(), iw = word();
    out.topic.assign(rest);
    std::from_chars(lw.data(), lw.data() + lw.size(), out.leader);
    std::from_chars(pw.data(), pw.data() + pw.size(), out.part);
    for (std::string_view l = iw; !l.empty();)
    {
        const size_t c = std::min(l.find(','), l.size());
        int32_t b = -1;
        std::from_chars(l.data(), l.data() + c, b);
        if (b >= 0)
            out.isr.push_back(b);
        l.remove_prefix(std::min(c + 1, l.size()));
    }
}

}   // namespace

bool stream_run::vet_meta_record(std::string& rec)
{
    if (!rec.starts_with("I "))
        return true;
    isr_record ir;
    parse_isr_record(rec, ir);
    const topic_meta* t = m_topics.find(ir.topic);
    if (!t || ir.part >= t->owners.size())
        return true;
    // A node this controller fenced, or one stopped, joins no in-sync set until it is heard from again: its leader's
    // view of it as caught up is from before it went (Kafka's controller refuses such an AlterPartition too).
    const auto now_in = isr_of(*t, ir.part);
    const size_t before = ir.isr.size();
    std::erase_if(ir.isr, [&](int32_t b) {
        return (m_fenced.contains(node_of_broker(b)) || node_stopped(node_of_broker(b))) &&
               std::find(now_in.begin(), now_in.end(), b) == now_in.end();
    });
    if (ir.isr.size() == before)
        return true;
    if (ir.isr.empty() || ir.isr == now_in)
        return false;
    rec = "I " + std::to_string(ir.leader) + " " + std::to_string(ir.part) + " ";
    for (size_t i = 0; i < ir.isr.size(); ++i)
        rec += (i ? "," : "") + std::to_string(ir.isr[i]);
    rec += " " + ir.topic;
    return true;
}

void stream_run::apply_meta_record(std::string_view rec)
{
    // A node leaving its cluster keeps following the controller's metadata only to see its partitions led elsewhere.
    if (m_stopped)
    {
        if (topic_meta t; rec.starts_with("T ") && topic_store::parse_line(rec.substr(2), t))
            m_topics.put(std::move(t));
        return;
    }
    if (rec.starts_with("T "))
    {
        topic_meta t;
        if (!topic_store::parse_line(rec.substr(2), t))
            return;
        m_meta_lines[t.name] = topic_store::line_of(t);
        m_topics.put(std::move(t));
    }
    else if (rec.starts_with("I "))
    {
        // A partition's in-sync set its leader changed, applied to the topic as it is now, and only while that broker
        // still leads it.
        isr_record ir;
        parse_isr_record(rec, ir);
        const std::string& name = ir.topic;
        const int32_t leader = ir.leader;
        const uint32_t part = ir.part;
        std::vector<int32_t> isr = std::move(ir.isr);
        topic_meta* tp = m_topics.find_mut(name);
        if (!tp || part >= tp->owners.size() || leader_broker(tp->owners[part]) != leader || isr.empty())
            return;
        topic_meta next = *tp;
        next.replicas.resize(next.owners.size());
        next.isr.resize(next.owners.size());
        next.epochs.resize(next.owners.size());
        for (size_t i = 0; i < next.owners.size(); ++i)
            if (next.replicas[i].empty())
                next.replicas[i] = replicas_of(*tp, i);
        update_elr(next, part, isr_of(*tp, part), isr);
        next.isr[part] = std::move(isr);
        // A reassignment whose added replicas are now all in sync is made whole with it.
        finish_reassignment(next, part);
        m_meta_lines[next.name] = topic_store::line_of(next);
        m_topics.put(std::move(next));
    }
    else if (rec.starts_with("P "))
    {
        // The first producer id no block has yet.
        int64_t n = 0;
        std::from_chars(rec.data() + 2, rec.data() + rec.size(), n);
        m_pid_block_next = std::max(m_pid_block_next, n);
        return;
    }
    else if (rec.starts_with("B "))
    {
        const size_t eq = rec.find('=', 2);
        if (eq == std::string_view::npos)
            return;
        const std::string key(rec.substr(2, eq - 2)), value(rec.substr(eq + 1));
        // The cluster's id is the first the log committed; one a leader proposed before it had applied that is let be.
        if (key == "cluster.id")
        {
            if (m_meta_lines.contains(std::string(meta_broker_key) + key) || value.empty() || value.size() > 64)
                return;
        }
        if (value.empty())
            m_meta_lines.erase(std::string(meta_broker_key) + key);
        else
            m_meta_lines[std::string(meta_broker_key) + key] = key + "=" + value;
        m_topics.set_broker(key, value);
        if (key == "cluster.id")
            adopt_cluster_id();
    }
    else if (rec.starts_with("D "))
    {
        const std::string name(rec.substr(2));
        m_meta_lines.erase(name);
        if (m_topics.find(name))
        {
            std::string why;
            // A topic the controller let go: its partitions here go as delete_topic lets them go, without
            // proposing again.
            if (auto it = m_parts.find(name); it != m_parts.end())
            {
                for (auto& p : it->second)
                    if (p && p->log)
                    {
                        p->log->destroy();
                        m_ring.retire(std::move(p->log));
                    }
                m_parts.erase(it);
                m_parts_changed = true;
            }
            m_topics.erase(name);
        }
    }
    std::string why;
    m_topics.save(why, socketley::durability::none);
    if (!open_partitions(why))
        LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
    tell_siblings();
}

std::vector<std::string> stream_run::meta_changes(std::map<std::string, std::string>& now) const
{
    std::vector<std::string> records;
    for (const auto& [name, t] : m_topics.all())
    {
        std::string line = topic_store::line_of(t);
        if (auto it = m_meta_lines.find(name); it == m_meta_lines.end() || it->second != line)
            records.push_back("T " + line);
        now.emplace(name, std::move(line));
    }
    for (const auto& [key, value] : m_topics.broker())
    {
        std::string line = key + "=" + value;
        const std::string at = std::string(meta_broker_key) + key;
        if (auto it = m_meta_lines.find(at); it == m_meta_lines.end() || it->second != line)
            records.push_back("B " + line);
        now.emplace(at, std::move(line));
    }
    for (const auto& [name, line] : m_meta_lines)
        if (!now.contains(name))
            records.push_back(name.starts_with(meta_broker_key) ? "B " + name.substr(meta_broker_key.size()) + "="
                                                                : "D " + name);
    return records;
}

std::vector<std::string> stream_run::meta_records() const
{
    std::vector<std::string> out;
    out.reserve(m_topics.all().size() + m_topics.broker().size());
    for (const auto& [name, t] : m_topics.all())
        out.push_back("T " + topic_store::line_of(t));
    for (const auto& [key, value] : m_topics.broker())
        out.push_back("B " + key + "=" + value);
    if (m_cluster)
        out.push_back("P " + std::to_string(m_pid_block_next));
    return out;
}

bool stream_run::save_topics(std::string& why)
{
    if (m_cluster)
    {
        // The records of what changed proposed to the controller; the topics as committed come back through
        // apply_meta_record on every node, this one included.
        std::map<std::string, std::string> now;
        std::vector<std::string> records = meta_changes(now);
        for (auto& rec : records)
        {
            ++m_meta_inflight;
            m_cluster->propose(std::move(rec), [this, alive = m_alive](bool ok) {
                if (!*alive)
                    return;
                if (!ok)
                    m_meta_failed = true;
                if (--m_meta_inflight > 0)
                    return;
                const bool all = !m_meta_failed;
                m_meta_failed = false;
                auto waiters = std::move(m_meta_waiters);
                m_meta_waiters.clear();
                for (auto& w : waiters)
                    w(all);
            });
        }
        return true;
    }
    if (!m_meta.is_open())
        return m_topics.save(why);
    std::map<std::string, std::string> now;
    const std::vector<std::string> records = meta_changes(now);
    if (!records.empty() && !m_meta.commit(records, why))
        return false;
    m_meta_lines = std::move(now);
    // Rewritten as a snapshot once it holds many more records than topics.
    if (m_meta.records() > 2 * m_meta_lines.size() + 1000)
    {
        m_meta.compact(meta_records());
    }
    return m_topics.save(why, socketley::durability::none);
}

bool stream_run::partitions_fit(size_t more, std::string& why) const
{
    size_t total = 0;
    for (const auto& [n, t] : m_topics.all())
        total += t.owners.size();
    const size_t shards = m_shards ? m_shards : 1;
    if (total + more > max_partitions_per_runtime || total + more > max_partitions_per_shard * shards)
    {
        why = "the stream leads " + std::to_string(total) + " partitions, and " + std::to_string(more) +
              " more would pass its bound of " + std::to_string(std::min(max_partitions_per_runtime,
                                                                         max_partitions_per_shard * shards)) +
              " (10000 a shard, 100000 a runtime)";
        return false;
    }
    return true;
}

std::map<int32_t, size_t> stream_run::broker_loads() const
{
    std::map<int32_t, size_t> load;
    // Under --no-cluster the shards answer as one broker (0), but each still leads partitions of its own: placed over
    // the shards' owners, broker_of(node, shard), and counted by them, not by the one broker clients are told of.
    if (m_one_broker)
    {
        for (uint32_t s = 0; s < m_shards; ++s)
            load[owner_of_shard(s)] = 0;
        for (const auto& [n, other] : m_topics.all())
            for (const int32_t o : other.owners)
                if (auto it = load.find(owner_of_shard(shard_of_owner(o))); it != load.end())
                    ++it->second;
        return load;
    }
    for (const auto& b : cluster_brokers(nullptr))
        if (!m_clustered || node_placeable(node_of_broker(b.id)))
            load[b.id] = 0;
    for (const auto& [n, other] : m_topics.all())
        for (const int32_t o : other.owners)
            if (auto it = load.find(leader_broker(o)); it != load.end())
                ++it->second;
    return load;
}

int32_t stream_run::least_loaded(std::map<int32_t, size_t>& load)
{
    auto best = load.begin();
    for (auto it = load.begin(); it != load.end(); ++it)
        if (it->second < best->second)
            best = it;
    ++best->second;
    return best->first;
}

void stream_run::grow_topic(topic_meta& t, int32_t count)
{
    const size_t was = t.owners.size();
    auto load = broker_loads();
    auto rload = replica_loads();
    // New partitions as many replicas as the first has.
    const int32_t rf = t.owners.empty() ? 1 : static_cast<int32_t>(replicas_of(t, 0).size());
    while (static_cast<int32_t>(t.owners.size()) < count)
    {
        t.owners.push_back(least_loaded(load));
        if (rf > 1)
        {
            t.replicas.resize(t.owners.size() - 1);
            t.isr.resize(t.owners.size() - 1);
            t.epochs.resize(t.owners.size() - 1);
            t.replicas.push_back(place_replicas(t.owners.back(), rf, rload));
            t.isr.push_back(t.replicas.back());
            t.epochs.push_back(0);
        }
    }
    if (t.owners.size() != was)
    {
        notify_topic("stream.topic.grown", t.name, t.owners.size(), ",\"before\":" + std::to_string(was));
        tell_script(true, "altered", t.name);
    }
}

bool stream_run::apply_declared(std::string& why)
{
    if (!m_declared.configured())
        return true;
    // refresh() reads only a file whose stamp moved; only what a fresh read gave is applied.
    std::string w;
    const uint64_t reads_before = m_declared_reads;
    if (!m_declared.refresh(
            [&](std::vector<declared_topic>& out, std::string_view text, std::string& e) {
                ++m_declared_reads;
                return parse_declared_topics(text, out, e);
            },
            w))
    {
        why = w;
        return false;
    }
    if (m_declared_reads == reads_before)
        return true;
    const std::string me = "stream " + std::string(m_owner.get_name()) + ": --topics ";
    bool changed = false;
    for (const declared_topic& d : m_declared.value())
    {
        const std::string at = me + "line " + std::to_string(d.line) + ": ";
        topic_meta* tm = m_topics.find_mut(d.name);
        if (d.remove)
        {
            if (!tm)
                continue;
            std::string e;
            if (delete_topic(d.name, e) != err::none)
                LOG_ERROR((at + e).c_str());
            else
                LOG_INFO((at + "deleted " + d.name).c_str());
            continue;
        }
        if (d.replicas > 1)
        {
            LOG_ERROR((at + d.name + " asks for " + std::to_string(d.replicas) +
                       " replicas, and a stream without --nodes keeps one copy; it is left as it is").c_str());
            continue;
        }
        if (!tm)
        {
            std::string e;
            if (create_topic(d.name, d.partitions ? d.partitions : -1, d.configs, false, e) != err::none)
                LOG_ERROR((at + e).c_str());
            else
                LOG_INFO((at + "made " + d.name).c_str());
            continue;
        }
        if (d.partitions && d.partitions < static_cast<int32_t>(tm->owners.size()))
            LOG_WARN((at + d.name + " has " + std::to_string(tm->owners.size()) + " partitions, more than the " +
                      std::to_string(d.partitions) + " declared; a topic's partitions only grow").c_str());
        else if (d.partitions > static_cast<int32_t>(tm->owners.size()))
        {
            if (std::string e; !partitions_fit(static_cast<size_t>(d.partitions) - tm->owners.size(), e))
                LOG_ERROR((at + e).c_str());
            else
            {
                grow_topic(*tm, d.partitions);
                changed = true;
            }
        }
        for (const auto& [k, v] : d.configs)
            if (auto it = tm->configs.find(k); it == tm->configs.end() || it->second != v)
            {
                tm->configs[k] = v;
                changed = true;
            }
    }
    if (changed)
    {
        topics_saved();
        std::string e;
        if (!open_partitions(e))
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + e).c_str());
    }
    return true;
}

std::map<int32_t, size_t> stream_run::replica_loads() const
{
    std::map<int32_t, size_t> load;
    for (const auto& b : cluster_brokers(nullptr))
        if (!m_clustered || node_placeable(node_of_broker(b.id)))
            load[b.id] = 0;
    for (const auto& [n, t] : m_topics.all())
        for (size_t p = 0; p < t.owners.size(); ++p)
            for (const int32_t r : replicas_of(t, p))
                if (auto it = load.find(leader_broker(r)); it != load.end())
                    ++it->second;
    return load;
}

std::vector<int32_t> stream_run::place_replicas(int32_t leader, int32_t rf, std::map<int32_t, size_t>& load) const
{
    std::vector<int32_t> out{leader};
    std::set<uint32_t> nodes{node_of_broker(leader)};
    std::set<std::string> racks;
    const auto rack_of = [&](uint32_t node) -> std::string {
        for (const auto& n : m_nodes.nodes)
            if (n.number == node)
                return n.rack;
        return {};
    };
    racks.insert(rack_of(node_of_broker(leader)));
    ++load[leader];
    while (static_cast<int32_t>(out.size()) < rf)
    {
        int32_t best = -1;
        bool best_new_rack = false;
        size_t best_load = SIZE_MAX;
        for (const auto& [b, l] : load)
        {
            if (nodes.contains(node_of_broker(b)))
                continue;
            const std::string rack = rack_of(node_of_broker(b));
            const bool new_rack = rack.empty() || !racks.contains(rack);
            if (best < 0 || (new_rack && !best_new_rack) || (new_rack == best_new_rack && l < best_load))
            {
                best = b;
                best_new_rack = new_rack;
                best_load = l;
            }
        }
        if (best < 0)
            break;
        out.push_back(best);
        nodes.insert(node_of_broker(best));
        racks.insert(rack_of(node_of_broker(best)));
        ++load[best];
    }
    return out;
}

int16_t stream_run::create_topic(std::string_view name, int32_t partitions,
                                 const topic_configs& configs, bool validate_only, std::string& why,
                                 int32_t replication)
{
    if (replication < 0)
        replication = static_cast<int32_t>(m_owner.get_replicas());
    const size_t node_count = m_nodes.nodes.empty() ? 1 : m_nodes.nodes.size();
    if (replication < 1 || static_cast<size_t>(replication) > node_count)
    {
        why = "a replication factor of " + std::to_string(replication) + " needs as many nodes, and this stream has " +
              std::to_string(node_count);
        return err::invalid_replication_factor;
    }
    if (std::string r = topic_store::name_refusal(name); !r.empty())
    {
        why = r;
        return err::invalid_topic_exception;
    }
    if (name.starts_with("__"))
    {
        why = "a topic name starting with __ is the broker's own";
        return err::invalid_topic_exception;
    }
    if (m_topics.find(name))
    {
        why = "topic " + std::string(name) + " already exists";
        return err::topic_already_exists;
    }
    if (partitions < 0)
        partitions = m_defaults.partitions;
    if (partitions < 1 || partitions > 10000)
    {
        why = "a topic has 1 to 10000 partitions";
        return err::invalid_partitions;
    }
    if (!partitions_fit(static_cast<size_t>(partitions), why))
        return err::policy_violation;
    for (const auto& [kk, v] : configs)
    {
        const config_key* key = find_config_key(kk);
        if (!key)
        {
            why = "no topic setting named " + kk;
            return err::invalid_config;
        }
        if (std::string r = config_value_refusal(*key, v); !r.empty())
        {
            why = r;
            return err::invalid_config;
        }
    }
    if (validate_only)
        return err::none;
    topic_meta t;
    t.name = std::string(name);
    t.id = topic_store::new_id();
    t.configs = configs;
    // Each partition to the broker leading the fewest so far: this node's shards, or every node's in a cluster.
    auto load = broker_loads();
    auto rload = replica_loads();
    for (int32_t i = 0; i < partitions; ++i)
    {
        t.owners.push_back(least_loaded(load));
        if (replication > 1)
        {
            t.replicas.push_back(place_replicas(t.owners.back(), replication, rload));
            t.isr.push_back(t.replicas.back());
            t.epochs.push_back(0);
        }
    }
    m_topics.put(std::move(t));
    if (!save_topics(why))
    {
        m_topics.erase(name);
        return err::unknown_server_error;
    }
    if (!open_partitions(why))
        LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
    tell_siblings();
    notify_topic("stream.topic.created", name, static_cast<size_t>(partitions));
    tell_script(true, "created", name);
    return err::none;
}

int16_t stream_run::delete_topic(std::string_view name, std::string& why)
{
    const topic_meta* t = m_topics.find(name);
    if (!t)
    {
        why = "no topic named " + std::string(name);
        return err::unknown_topic_or_partition;
    }
    const size_t n = t->owners.size();
    // As Kafka deletes: each partition's directory renamed to <topic>-<p>.<id>-delete at once, so the name is free for a
    // new topic and a crash leaves nothing a start would read as the topic, and removed off the loop after. The other
    // shards' partitions too: every shard shares the data directory.
    std::vector<std::string> doomed;
    for (size_t i = 0; i < n; ++i)
    {
        const std::string dir = partition_dir(name, static_cast<int32_t>(i));
        std::string id = socketley::uuid::text(socketley::uuid::v4());
        std::erase(id, '-');
        const std::string to = dir + "." + id + "-delete";
        if (::rename(dir.c_str(), to.c_str()) == 0)
            doomed.push_back(to);
    }
    if (auto it = m_parts.find(std::string(name)); it != m_parts.end())
    {
        for (auto& p : it->second)
            if (p && p->log)
            {
                p->log->destroy();
                m_ring.retire(std::move(p->log));
            }
        m_parts.erase(it);
        m_parts_changed = true;
    }
    remove_doomed(std::move(doomed));
    const std::string gone(name);
    m_topics.erase(name);
    if (!save_topics(why))
        return err::unknown_server_error;
    tell_siblings();
    notify_topic("stream.topic.deleted", gone, static_cast<size_t>(n));
    tell_script(true, "deleted", gone);
    return err::none;
}

// ─── offsets ────────────────────────────────────────────────────────────────

bool stream_run::open_offsets(std::string& why)
{
    // In a cluster the offsets live in the replicated __consumer_offsets topic; a log this shard kept as one node is
    // read for its offsets, which go into the topic where this node leads their partitions, and moved aside.
    if (m_clustered)
    {
        const std::string legacy = m_data_dir + "/__consumer_offsets-" + std::to_string(m_shard);
        if (::access((legacy + "/.shard-offsets").c_str(), F_OK) == 0)
        {
            seglog::options lo;
            lo.retention_ms = -1;
            seglog::log::recovered lrec;
            if (auto old = seglog::log::open(m_ring, legacy, lo, lrec, why))
            {
                std::string opened;
                old->replay([this, &opened](const char* p, const seglog::batch_view& b) {
                    const char* bad = nullptr;
                    seglog::for_each_record_opened(p, b, opened, [this](const seglog::record_view& r) {
                        if (!r.key_null)
                            m_legacy_offsets[std::string(r.key)] = r.value_null ? std::string() : std::string(r.value);
                    }, bad);
                });
                old->close_clean();
                m_ring.retire(std::move(old));
            }
            std::erase_if(m_legacy_offsets, [](const auto& kv) { return kv.second.empty(); });
            if (::rename(legacy.c_str(), (legacy + ".single-node").c_str()) != 0)
                LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + legacy + " could not be moved aside").c_str());
        }
        return true;
    }
    seglog::options o;
    o.sync = m_defaults.sync == seglog::sync_policy::never ? seglog::sync_policy::never : seglog::sync_policy::always;
    o.retention_ms = -1;
    o.segment_bytes = 64u << 20;
    seglog::log::recovered rec;
    const std::string dir = m_data_dir + "/__consumer_offsets-" + std::to_string(m_shard);
    m_offsets = seglog::log::open(m_ring, dir, o, rec, why);
    if (!m_offsets)
        return false;
    // Marked as one node's own log, so a stream made a cluster tells it from a partition of the topic.
    if (::access((dir + "/.shard-offsets").c_str(), F_OK) != 0)
        socketley::replace_file(dir + "/.shard-offsets", "", socketley::durability::data_and_dir, nullptr);
    std::string opened;
    m_offsets->replay([this, &opened](const char* p, const seglog::batch_view& b) { apply_offset_batch(p, b, opened); });
    return true;
}

void stream_run::apply_offset_batch(const char* p, const seglog::batch_view& b, std::string& opened)
{
    const char* bad = nullptr;
    // A transaction's marker: its offsets take effect on a commit and are let go on an abort.
    if (b.control())
    {
        int type = -1;
        seglog::for_each_record_opened(p, b, opened, [&](const seglog::record_view& r) { type = txn::marker_type(r.key); },
                                       bad);
        if (auto it = m_txn_offsets.find(b.producer_id); it != m_txn_offsets.end())
        {
            if (type == 1)
                for (const auto& o : it->second)
                    m_groups.apply_commit(o.group, o.topic, o.partition, o.c);
            m_txn_offsets.erase(it);
        }
        return;
    }
    const bool held = b.transactional() && b.producer_id >= 0;
    seglog::for_each_record_opened(p, b, opened, [&](const seglog::record_view& r) {
        std::string group, topic;
        int32_t part = 0;
        if (r.key_null || !parse_offset_key(r.key, group, topic, part))
            return;
        if (r.value_null)
        {
            if (!held)
                m_groups.apply_delete(group, topic, part);
            return;
        }
        committed c;
        if (!parse_offset_value(r.value, c.offset, c.leader_epoch, c.metadata, c.commit_ms))
            return;
        if (held)
            m_txn_offsets[b.producer_id].push_back({group, topic, part, c});
        else
            m_groups.apply_commit(group, topic, part, c);
    }, bad);
}

void stream_run::persist_offsets(std::vector<std::pair<std::string, std::string>> records, std::function<void(bool)> done,
                                 int64_t pid, int16_t epoch, bool control)
{
    // A transaction's records are marked so; a marker is a control batch of one record.
    const int16_t attrs = static_cast<int16_t>((pid >= 0 ? seglog::attr::transactional : 0) |
                                               (control ? seglog::attr::control : 0));
    // A marker goes to the log of the group it names (its key is the group's, not an offset's).
    const auto group_of = [&](const std::string& key, std::string& group) {
        if (control)
        {
            group = key;
            return true;
        }
        std::string topic;
        int32_t part = 0;
        return parse_offset_key(key, group, topic, part);
    };
    if (m_clustered)
    {
        // Each group's records to its partition of __consumer_offsets, led here; done once every in-sync replica has
        // them (as acks=all).
        std::map<int32_t, std::vector<std::pair<std::string, std::string>>> by_part;
        for (auto& rec : records)
        {
            std::string group;
            if (!group_of(rec.first, group))
                continue;
            by_part[offsets_partition_of(group)].push_back(std::move(rec));
        }
        auto left = std::make_shared<size_t>(by_part.size());
        auto all = std::make_shared<bool>(true);
        auto finish = std::make_shared<std::function<void(bool)>>(std::move(done));
        if (by_part.empty())
            return (*finish)(true);
        const auto one_done = [left, all, finish](bool ok) {
            *all = *all && ok;
            if (--*left == 0)
                (*finish)(*all);
        };
        const int64_t now = wall::now_ms();
        for (auto& [pi, recs] : by_part)
        {
            partition* p = local("__consumer_offsets", pi);
            if (!p || !p->leader || !p->log || p->log->offline())
            {
                one_done(false);
                continue;
            }
            seglog::batch_builder bb(now);
            for (const auto& [key, value] : recs)
                if (control)
                    bb.add(now, value.substr(0, 4), false, value.substr(4), false);
                else
                    bb.add(now, key, false, value, value.empty());
            seglog::log::appended a;
            auto batch = std::make_shared<std::string>(bb.finish(attrs, pid, epoch, -1));
            const topic_meta* ot = m_topics.find("__consumer_offsets");
            if (!p->log->append(batch->data(), static_cast<uint32_t>(batch->size()),
                                ot ? epoch_of(*ot, static_cast<size_t>(pi)) : 0, now, false, batch, a))
            {
                one_done(false);
                continue;
            }
            const int64_t end = a.last + 1;
            p->log->when_durable(end, [this, alive = m_alive, pi, end, one_done](bool ok) {
                if (!*alive || !ok)
                    return one_done(ok && *alive);
                partition* q = local("__consumer_offsets", pi);
                if (!q)
                    return one_done(false);
                // Followers woken, as for a produce: a commit's answer does not wait out their fetches' max wait.
                wake_fetches(*q);
                advance_hw(*q);
                if (q->hw >= 0 && q->hw < end)
                {
                    q->hw_waiters.push_back({end, [one_done](int16_t e) { one_done(e == 0); }, wall::now_ms() + 30000});
                    return;
                }
                one_done(true);
            });
        }
        return;
    }
    if (!m_offsets || m_offsets->offline())
        return done(false);
    const int64_t now = wall::now_ms();
    seglog::batch_builder bb(now);
    for (const auto& [key, value] : records)
        if (control)
            bb.add(now, value.substr(0, 4), false, value.substr(4), false);
        else
            bb.add(now, key, false, value, value.empty());
    seglog::log::appended a;
    if (!m_offsets->append_copy(bb.finish(attrs, pid, epoch, -1), now, a))
        return done(false);
    m_offsets->when_durable(a.last + 1, std::move(done));
}

void stream_run::ask_producer_ids()
{
    if (m_pid_asking)
        return;
    m_pid_asking = true;
    ask(0, socketley::stream::command(verb::producer_ids), [this, alive = m_alive](bool ok, std::string_view answer) {
        if (!*alive)
            return;
        m_pid_asking = false;
        int64_t first = -1;
        if (!ok || std::from_chars(answer.data(), answer.data() + answer.size(), first).ec != std::errc() || first < 0)
            return;
        if (m_pid_next >= m_pid_limit)
        {
            m_pid_next = first;
            m_pid_limit = first + 1000;
        }
        else
            m_pid_spare = first;
    });
}

int64_t stream_run::next_producer_id()
{
    // In a cluster, blocks of a thousand the controller's log hands out, so no two nodes or shards ever give the same
    // id, even one whose disk was lost; the next one asked for while a fifth of this one is left. -2: none yet, ask
    // again.
    if (m_clustered)
    {
        if (m_pid_next >= m_pid_limit && m_pid_spare >= 0)
        {
            m_pid_next = m_pid_spare;
            m_pid_limit = m_pid_spare + 1000;
            m_pid_spare = -1;
        }
        if (m_pid_limit - m_pid_next < 200 && m_pid_spare < 0)
            ask_producer_ids();
        if (m_pid_next >= m_pid_limit)
            return -2;
        return m_pid_next++;
    }
    // Blocks of a thousand ids written ahead, so an id is never handed out twice across a restart.
    if (m_pid_next >= m_pid_limit)
    {
        m_pid_limit = m_pid_next + 1000;
        const std::string path = m_state_dir + "/meta/producer-ids." + std::to_string(m_shard);
        std::string why;
        if (!socketley::replace_file(path, std::to_string(m_pid_limit), socketley::durability::data, &why))
            return -1;
    }
    return (static_cast<int64_t>(m_shard) << 40) + m_pid_next++;
}

// ─── compaction ─────────────────────────────────────────────────────────────

void stream_run::compact_next(int64_t now_ms)
{
    if (m_compacting || m_stopped || !m_cleaner.enabled())
        return;
    // The partition of a compacted topic whose log is dirtiest, past its topic's min.cleanable.dirty.ratio (0.5, as
    // Kafka's cleaner chooses): the one most bytes stand to come back from.
    partition* p = nullptr;
    double best = -1;
    for (auto& [name, parts] : m_parts)
        if (const topic_meta* t = m_topics.find(name); t && compacted(*t))
        {
            double min_ratio = 0.5;
            if (auto it = t->configs.find("min.cleanable.dirty.ratio"); it != t->configs.end())
                min_ratio = std::strtod(it->second.c_str(), nullptr);
            for (auto& q : parts)
                if (q && q->log && q->log->segment_count() > 1)
                    if (const double r = q->log->dirty_ratio(); r >= min_ratio && r > best)
                    {
                        best = r;
                        p = q.get();
                    }
        }
    if (!p)
        return;
    const topic_meta* t = m_topics.find(p->topic);
    int64_t horizon = 86400000, lag = 0;
    if (auto it = t->configs.find("delete.retention.ms"); it != t->configs.end())
        std::from_chars(it->second.data(), it->second.data() + it->second.size(), horizon);
    if (auto it = t->configs.find("min.compaction.lag.ms"); it != t->configs.end())
        std::from_chars(it->second.data(), it->second.data() + it->second.size(), lag);
    std::shared_ptr<seglog::compaction> plan = p->log->plan_compaction(now_ms, horizon, lag);
    if (!plan)
        return;
    // What transactions say of the records: none of an open one counts, none of an aborted one stays.
    plan->stable_end = stable_end(*p);
    for (const auto& a : p->aborted)
        plan->aborted.push_back({a.producer_id, a.first, a.last});
    m_compacting = true;
    const std::string topic = p->topic;
    const int32_t index = p->index;
    m_compacting_part = {topic, index};
    m_cleaner.submit(0, [plan] { plan->run(); },
                     [this, alive = m_alive, plan, topic, index] {
                         if (!*alive)
                             return;
                         m_compacting = false;
                         m_compacting_part = {};
                         if (!plan->ok)
                         {
                             LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": the compaction of " + topic +
                                       "/" + std::to_string(index) + " stopped: " + plan->why).c_str());
                             return;
                         }
                         auto swap = [this, plan, topic, index] {
                             partition* q = local(topic, index);
                             if (q && q->log && q->log->apply_compaction(*plan, wall::now_ms_coarse()))
                             {
                                 ++m_compactions;
                                 m_compacted_bytes +=
                                     plan->bytes_before - std::min(plan->bytes_before, plan->bytes_after);
                             }
                         };
                         if (m_hold_until_ms)
                             m_after_hold.push_back(std::move(swap));
                         else
                             swap();
                     });
}

// ─── accounts ───────────────────────────────────────────────────────────────

uint64_t stream_run::account_print(std::string_view user, uint8_t from) const
{
    const auto add = [](std::string& out, const std::string* s) {
        out += s ? *s : std::string();
        out += '\n';
    };
    std::string out;
    if (from == from_users)
    {
        if (!m_users.hash_of(user))
            return 0;
        add(out, m_users.hash_of(user));
        add(out, m_users.scram_of(user, false));
        add(out, m_users.scram_of(user, true));
        out += m_users.is_admin(user) ? "admin" : "";
    }
    else if (from == from_keys)
    {
        const auto it = m_keys.find(std::string(user));
        if (it == m_keys.end())
            return 0;
        out = it->second.secret + (it->second.admin ? "\nadmin" : "\n");
    }
    else if (from == from_api)
    {
        if (!m_scram.of(user, false) && !m_scram.of(user, true))
            return 0;
        add(out, m_scram.of(user, false));
        add(out, m_scram.of(user, true));
    }
    // Never 0, which says the line is gone.
    return std::hash<std::string>{}(out) | 1;
}

bool stream_run::token_owner_stands(const std::string& owner) const
{
    const auto [type, name] = principal_parts(owner);
    (void)type;
    if (account_print(name, from_users) || account_print(name, from_keys) || account_print(name, from_api))
        return true;
    return m_idp || m_mtls;
}

void stream_run::load_keys(bool first)
{
    const std::string path(m_owner.get_keys());
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        if (first)
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": --keys " + path + ": " + std::strerror(errno)).c_str());
        return;
    }
    const std::string stamp = std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" +
                              std::to_string(st.st_mtim.tv_sec) + "." + std::to_string(st.st_mtim.tv_nsec);
    if (stamp == m_keys_stamp)
        return;
    std::string text, why;
    std::vector<socketley::service_key> parsed;
    if (!socketley::read_file(path, text) || !socketley::parse_service_keys(text, 16, parsed, why))
    {
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": --keys " + path + ": " +
                  (why.empty() ? std::string("unreadable") : why) + "; the keys it had are kept").c_str());
        if (!first)
            m_keys_stamp = stamp;
        return;
    }
    m_keys.clear();
    for (auto& k : parsed)
        m_keys[k.name] = std::move(k);
    m_keys_stamp = stamp;
}

void stream_run::load_users(bool first)
{
    const std::string path(m_owner.get_users());
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        if (first)
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": --users " + path + ": " + std::strerror(errno)).c_str());
        return;
    }
    const std::string stamp = std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" +
                              std::to_string(st.st_mtim.tv_sec) + "." + std::to_string(st.st_mtim.tv_nsec);
    if (stamp == m_users_stamp)
        return;
    std::string text, why;
    socketley::user_table fresh;
    if (!socketley::read_file(path, text) || !fresh.parse(text, why))
    {
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": --users " + path + ": " +
                  (why.empty() ? std::string("unreadable") : why) + "; the accounts it had are kept").c_str());
        if (!first)
            m_users_stamp = stamp;
        return;
    }
    m_users = std::move(fresh);
    m_users_stamp = stamp;
}

void stream_run::load_acl(bool first)
{
    const std::string path(m_owner.get_acl());
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
        return;
    const std::string stamp = std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" +
                              std::to_string(st.st_mtim.tv_sec) + "." + std::to_string(st.st_mtim.tv_nsec);
    if (stamp == m_acl_stamp)
        return;
    std::string text, why;
    if (!socketley::read_file(path, text) || !m_acl.parse(text, why))
    {
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": --acl " + path + ": " +
                  (why.empty() ? std::string("unreadable") : why) + "; the rules it had are kept").c_str());
        if (!first)
            m_acl_stamp = stamp;
        return;
    }
    m_acl_stamp = stamp;
    std::vector<acl_rule> all = m_acl.rules();
    all.insert(all.end(), m_acl_api.rules().begin(), m_acl_api.rules().end());
    m_acl_all.assign(std::move(all));
    // The decisions of the old rules go with them: kept, a principal refused (or let) before the file changed was
    // answered the same way after, for as long as the stream ran.
    m_acl_decisions.clear();
}

bool stream_run::may(const kconn& c, acl_op op, acl_resource kind, std::string_view name) const
{
    return may_as(c.principal, c.peer, op, kind, name, c.groups.empty() ? nullptr : &c.groups);
}

std::string stream_run::with_groups(std::string_view principal, const std::vector<std::string>& groups)
{
    // The groups after the last NUL, a line each, so a principal that holds a NUL itself names no group by it.
    std::string out(principal);
    out += '\0';
    bool first = true;
    for (const auto& g : groups)
    {
        if (g.find_first_of(std::string_view("\0\n", 2)) != std::string::npos)
            continue;
        out.append(first ? "" : "\n").append(g);
        first = false;
    }
    return out;
}

void stream_run::split_groups(std::string& principal, std::vector<std::string>& groups)
{
    groups.clear();
    const size_t nul = principal.rfind('\0');
    if (nul == std::string::npos)
        return;
    for (std::string_view rest = std::string_view(principal).substr(nul + 1); !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        groups.emplace_back(rest.substr(0, nl));
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
    }
    principal.resize(nul);
}

bool stream_run::may_as(std::string_view principal, const sockaddr_storage& peer, acl_op op, acl_resource kind,
                        std::string_view name, const std::vector<std::string>* groups) const
{
    if (m_owner.get_acl().empty())
        return true;
    // Cached by what decides it: the principal, the operation, the resource and the address a host rule matches.
    std::string key;
    key.reserve(principal.size() + name.size() + 24);
    key.append(principal).push_back('\0');
    key.push_back(static_cast<char>(op));
    key.push_back(static_cast<char>(kind));
    key.append(name).push_back('\0');
    if (groups)
        for (const auto& g : *groups)
            key.append(g).push_back(',');
    key.push_back('\0');
    if (peer.ss_family == AF_INET)
        key.append(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr), 4);
    else if (peer.ss_family == AF_INET6)
        key.append(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr), 16);
    // An administrative act the ACL refuses is in the audit as a refusal, cached decision or not.
    const auto refused = [&] {
        ++m_acl_denied;
        if (changes_something(op))
            audit("refused", std::string(kind == acl_resource::topic ? "topic:" : kind == acl_resource::group ? "group:"
                                         : kind == acl_resource::cluster ? "cluster:" : "") + std::string(name), false);
    };
    if (auto it = m_acl_decisions.find(key); it != m_acl_decisions.end())
    {
        if (!it->second)
            refused();
        return it->second;
    }
    const bool ok = groups ? m_acl_all.allows(principal, *groups, op, kind, name, reinterpret_cast<const sockaddr*>(&peer))
                           : m_acl_all.allows(principal, op, kind, name, reinterpret_cast<const sockaddr*>(&peer));
    if (!ok)
        refused();
    // Bounded: a client naming endless topics fills it, and it starts over.
    if (m_acl_decisions.size() >= 65536)
        m_acl_decisions.clear();
    m_acl_decisions.emplace(std::move(key), ok);
    return ok;
}

bool stream_run::runtime_admin_may(acl_op op, acl_resource kind, std::string_view name, std::string& why) const
{
    // Topics are made, changed and deleted by the stream's own script, the daemon (its CLI), or a runtime an --acl
    // names for it; without one no other runtime administers them.
    const std::string& from = request_channel::serving().from;
    if (from.empty() || from == m_owner.get_name())
        return true;
    if (m_owner.get_acl().empty())
    {
        why = "error: Runtime:" + from + " may not change the topics of " + std::string(m_owner.get_name()) +
              ": only its own script, the daemon or a runtime its --acl allows does";
        return false;
    }
    return runtime_may(op, kind, name, why);
}

bool stream_run::runtime_may(acl_op op, acl_resource kind, std::string_view name, std::string& why) const
{
    const std::string& from = request_channel::serving().from;
    if (from.empty() || from == m_owner.get_name())
        return true;
    static const sockaddr_storage none{};
    if (may_as("Runtime:" + from, none, op, kind, name))
        return true;
    static constexpr const char* ops[] = {"read",  "write",           "create",        "delete",
                                          "alter", "describe",        "cluster-action", "describe-configs",
                                          "alter-configs", "idempotent-write", "all"};
    why = "error: Runtime:" + from + " may not " + ops[static_cast<size_t>(op)] + " " +
          (kind == acl_resource::group ? "group " : "topic ") + std::string(name) + " under --acl";
    return false;
}

void stream_run::complete(uint64_t ticket, std::string_view reply)
{
    if (ticket & local_ticket)
    {
        auto it = m_local_asks.find(ticket);
        if (it == m_local_asks.end())
            return;
        auto fn = std::move(it->second);
        m_local_asks.erase(it);
        later([fn = std::move(fn), r = std::string(reply)] { fn(true, r); });
        return;
    }
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(ticket, request_status::ok, reply);
}

void stream_run::ask(uint32_t s, std::string payload, sub_done done)
{
    if (s == m_shard)
    {
        const uint64_t ticket = local_ticket | m_next_cookie++;
        m_local_asks.emplace(ticket, std::move(done));
        later([this, ticket, payload = std::move(payload)] { command(ticket, payload); });
        return;
    }
    auto* mgr = m_owner.get_runtime_manager();
    const uint64_t cookie = m_next_cookie++;
    if (!mgr || !mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), s), std::move(payload)))
    {
        later([done = std::move(done)] { done(false, {}); });
        return;
    }
    m_subs.emplace(cookie, std::move(done));
}

bool stream_run::sign_in(const std::shared_ptr<kconn>& c, std::string user, uint8_t from)
{
    const char* mech = from == from_cert ? "SSL" : c->sasl == 1 ? "PLAIN" : c->sasl == 2 ? "SCRAM-SHA-256"
                     : c->sasl == 3 ? "SCRAM-SHA-512" : c->sasl == 4 ? "OAUTHBEARER" : "PLAIN";
    c->authed = true;
    c->admin = from == from_users ? m_users.is_admin(user)
             : from == from_keys  ? m_keys.contains(user) && m_keys.at(user).admin
                                  : false;
    c->account_from = from;
    c->account_print = account_print(user, from);
    c->principal = "User:" + user;
    c->sasl = 0;
    c->scram.reset();
    c->bare_sasl = false;
#ifndef SOCKETLEY_NO_LUA
    // The stream's script has the last word on a sign-in the credentials allowed: on_auth(principal, mechanism,
    // peer) returning false refuses it, anything else lets it in.
    if (lua_context* lua = m_owner.lua(); lua && lua->has_on_auth())
    {
        char peer[INET6_ADDRSTRLEN] = {};
        if (c->peer.ss_family == AF_INET)
            ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(c->peer).sin_addr, peer, sizeof peer);
        else if (c->peer.ss_family == AF_INET6)
            ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(c->peer).sin6_addr, peer, sizeof peer);
        auto r = lua->raw_on_auth()(c->principal, mech, std::string(peer));
        if (!r.valid())
        {
            sol::error e = r;
            LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": on_auth failed, the sign-in refused: " + e.what())
                         .c_str());
        }
        if (!r.valid() || (r.get_type() == sol::type::boolean && !r.get<bool>()))
        {
            c->authed = false;
            c->admin = false;
            c->principal.clear();
            return false;
        }
    }
#else
    (void)mech;
#endif
    return true;
}

void stream_run::tell_script(bool topic, std::string_view event, std::string_view name)
{
    if (topic)
        audit("topic." + std::string(event), "topic:" + std::string(name), true);
#ifndef SOCKETLEY_NO_LUA
    lua_context* lua = m_owner.lua();
    if (!lua || !(topic ? lua->has_on_topic() : lua->has_on_group()))
        return;
    auto r = (topic ? lua->raw_on_topic() : lua->raw_on_group())(std::string(event), std::string(name));
    if (!r.valid())
    {
        sol::error e = r;
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": " + (topic ? "on_topic" : "on_group") + " failed: " +
                  e.what()).c_str());
    }
#else
    (void)topic;
    (void)event;
    (void)name;
#endif
}

// Records as the CLI prints them, from `from`: a count, the offset after them, then each one's offset, timestamp, key
// and value as bytes; compressed batches opened.
std::string stream_run::consume_records(partition& part, int64_t from, uint32_t count, uint32_t& n, int64_t& next,
                                        bool headers)
{
    partition* p = &part;
    socketley::bytes::writer w;
    std::string body, opened;
    n = 0;
    next = from;
    // A reader stops at the replicated watermark in a cluster: what only the leader has may yet be cut back.
    const int64_t end = readable_end(*p);
    while (n < count && next < end)
    {
        seglog::span s;
        if (p->log->read(next, 1u << 20, s) != seglog::read_status::ok || s.len == 0)
            break;
        std::string buf(s.len, '\0');
        if (::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) != static_cast<ssize_t>(s.len))
            break;
        size_t at = 0;
        bool progressed = false;
        while (at + seglog::batch_prefix <= buf.size() && n < count)
        {
            seglog::batch_view b;
            const char* bad = nullptr;
            if (!seglog::batch_view::parse(buf.data() + at, buf.size() - at, b, bad) || b.base_offset >= end)
                break;
            // A transaction's marker is the broker's, never a record a consumer is given.
            if (b.control())
            {
                next = std::max(next, b.last_offset() + 1);
                at += b.size();
                progressed = true;
                continue;
            }
            const char* bad_open = nullptr;
            seglog::for_each_record_opened(buf.data() + at, b, opened, [&](const seglog::record_view& rec) {
                if (rec.offset < next || n >= count)
                    return;
                socketley::bytes::writer one;
                one.u64(static_cast<uint64_t>(rec.offset));
                one.u64(static_cast<uint64_t>(rec.timestamp));
                one.bytes(rec.key);
                one.bytes(rec.value);
                if (headers)
                {
                    one.u32(static_cast<uint32_t>(rec.headers.size()));
                    for (const auto& hv : rec.headers)
                    {
                        one.bytes(hv.key);
                        one.bytes(hv.value);
                    }
                }
                body += one.take();
                ++n;
            }, bad_open);
            next = std::max(next, b.last_offset() + 1);
            at += b.size();
            progressed = true;
        }
        if (!progressed)
            break;
    }
    w.u32(n);
    w.u64(static_cast<uint64_t>(next));
    return w.take() + body;
}

std::string stream_run::lag_lines(std::string_view only)
{
    std::string out;
    for (const auto& [id, g] : m_groups.all())
    {
        if (!only.empty() && id != only)
            continue;
        for (const auto& [t, parts] : g->offsets)
            for (const auto& [pi, c] : parts)
            {
                const partition* p = local(t, pi);
                out += id + "\t" + t + "\t" + std::to_string(pi) + "\t" + std::to_string(c.offset) + "\t" +
                       std::to_string(p ? readable_end(*p) : -1) + "\n";
            }
    }
    return out;
}

std::string stream_run::end_lines() const
{
    std::string out;
    for (const auto& [name, parts] : m_parts)
        for (const auto& p : parts)
            if (p && p->log)
                out += name + "\t" + std::to_string(p->index) + "\t" + std::to_string(readable_end(*p)) + "\n";
    return out;
}

void stream_run::gather_from(const std::shared_ptr<lag_gather>& g, uint32_t s, std::string payload, bool ends)
{
    auto* mgr = m_owner.get_runtime_manager();
    const auto took = [this, g, ends](std::string_view reply) {
        if (!reply.starts_with("error: "))
            (ends ? g->ends : g->committed) += reply;
        if (--g->pending == 0)
            gather_done(g);
    };
    if (s == m_shard || !mgr)
    {
        socketley::bytes::reader r(payload);
        uint8_t v = 0;
        std::string only;
        r.marker(command_prefix);
        r.u8(v);
        r.bytes(only, 255);
        return took(ends ? end_lines() : lag_lines(only));
    }
    const uint64_t cookie = m_next_cookie++;
    m_gathers[cookie] = g;
    m_gather_kind[cookie] = ends;
    if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), s), payload))
    {
        m_gathers.erase(cookie);
        m_gather_kind.erase(cookie);
        took("error: unreachable");
    }
}

void stream_run::lag_times(std::vector<std::tuple<std::string, std::string, int32_t, int64_t, int64_t>> behind)
{
    // The time of the record each group stands at, from the shard that leads it; its lag in time is now less that.
    for (auto& [g, t, p, committed, lag] : behind)
    {
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::lag_time));
        w.bytes(t);
        w.u32(static_cast<uint32_t>(p));
        w.u64(static_cast<uint64_t>(committed));
        ask(owner_shard(t, p), w.take(), [this, g, t, p, lag](bool ok, std::string_view reply) {
            int64_t ts = -1;
            if (ok)
                std::from_chars(reply.data(), reply.data() + reply.size(), ts);
            lag_checked(g, t, p, lag, ts >= 0 ? std::max<int64_t>(0, wall::now_ms() - ts) : -1);
        });
    }
}

void stream_run::lag_checked(const std::string& group, const std::string& topic, int32_t part, int64_t lag,
                             int64_t lag_ms)
{
    const auto key = std::make_tuple(group, topic, part);
    if (lag_ms >= 0)
        m_lag_ms[key] = lag_ms;
    const topic_meta* tm = m_topics.find(topic);
    int64_t alert = 0;
    if (tm)
        if (auto it = tm->configs.find("lag.alert.ms"); it != tm->configs.end())
            std::from_chars(it->second.data(), it->second.data() + it->second.size(), alert);
    const bool over = alert > 0 && lag_ms > alert;
    if (over && m_lag_alerted.insert(key).second)
    {
        std::string f = "\"group\":";
        socketley::json::quote_into(f, group);
        f += ",\"topic\":";
        socketley::json::quote_into(f, topic);
        f += ",\"partition\":" + std::to_string(part) + ",\"lag\":" + std::to_string(lag) +
             ",\"lag_ms\":" + std::to_string(lag_ms);
        notify("stream.lag", f);
        tell_lag(group, topic, part, lag, lag_ms);
    }
    else if (!over)
        m_lag_alerted.erase(key);
}

void stream_run::tell_lag(const std::string& group, const std::string& topic, int32_t part, int64_t lag, int64_t lag_ms)
{
#ifndef SOCKETLEY_NO_LUA
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_lag())
        return;
    auto r = lua->raw_on_lag()(group, topic, part, lag, lag_ms);
    if (!r.valid())
    {
        sol::error e = r;
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": on_lag failed: " + e.what()).c_str());
    }
#else
    (void)group; (void)topic; (void)part; (void)lag; (void)lag_ms;
#endif
}

int32_t stream_run::ask_on_produce(const std::string& topic, const char* batch, const seglog::batch_view& b,
                                   std::string_view records, std::string& why)
{
#ifndef SOCKETLEY_NO_LUA
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_produce())
        return -2;
    sol::state& S = lua->state();
    sol::table list = S.create_table(b.record_count, 0);
    int i = 0;
    seglog::for_each_record(batch, b, [&](const seglog::record_view& rec) {
        sol::table t = S.create_table(0, 5);
        if (!rec.key_null)
            t["key"] = std::string(rec.key);
        if (!rec.value_null)
            t["value"] = std::string(rec.value);
        t["timestamp"] = rec.timestamp;
        sol::table hs = S.create_table(0, static_cast<int>(rec.headers.size()));
        for (const auto& h : rec.headers)
            hs[std::string(h.key)] = std::string(h.value);
        t["headers"] = hs;
        list[++i] = t;
    }, records);
    auto r = lua->raw_on_produce()(topic, list);
    if (!r.valid())
    {
        sol::error e = r;
        why = std::string("on_produce failed: ") + e.what();
        return -1;
    }
    if (r.get_type() == sol::type::boolean)
        return r.get<bool>() ? -2 : -1;
    if (r.get_type() == sol::type::table)
    {
        sol::table bad = r;
        int32_t first = INT32_MAX;
        for (const auto& kv : bad)
            if (kv.second.get_type() == sol::type::number)
                first = std::min(first, static_cast<int32_t>(kv.second.as<double>()) - 1);
        if (r.return_count() > 1 && r.get_type(1) == sol::type::string)
            why = r.get<std::string>(1);
        return first == INT32_MAX ? -2 : std::max(0, first);
    }
    return -2;
#else
    (void)topic; (void)batch; (void)b; (void)records; (void)why;
    return -2;
#endif
}

void stream_run::export_records(const std::string& topic, const std::string& storage, const std::string& bucket,
                                const std::string& prefix, const std::string& from, int64_t to, uint64_t ticket)
{
    auto* mgr = m_owner.get_runtime_manager();
    struct state
    {
        size_t pending{0};
        uint64_t objects{0}, records{0};
        std::string error;
        bool all_posted{false};
    };
    auto st = std::make_shared<state>();
    const auto finish = [this, st, ticket] {
        if (!st->all_posted || st->pending > 0)
            return;
        complete(ticket, st->error.empty() ? std::to_string(st->objects) + " " + std::to_string(st->records)
                                           : "error: " + st->error);
    };
    const auto put = [&, st](std::string key, std::string data) {
        socketley::storage_rpc::request q;
        q.kind = socketley::storage_rpc::op::put;
        q.bucket = bucket;
        q.key = std::move(key);
        q.data = std::move(data);
        q.content_type = "application/x-ndjson";
        ++st->pending;
        ++st->objects;
        const uint64_t cookie = m_next_cookie++;
        m_export_asks[cookie] = [st, finish](request_status s, std::string_view reply) {
            socketley::storage_rpc::reply rep;
            if (s != request_status::ok)
                st->error = std::string("the storage runtime did not take an object: ") + request_status_text(s);
            else if (!socketley::storage_rpc::decode(reply, socketley::storage_rpc::op::put, rep) || !rep.ok)
                st->error = "the storage runtime refused an object: " + rep.code + " " + rep.message;
            --st->pending;
            finish();
        };
        if (!mgr || !mgr->requests().post(this, cookie, storage, socketley::storage_rpc::encode(q), request_class::background))
        {
            m_export_asks.erase(cookie);
            --st->pending;
            st->error = "no storage runtime called " + storage + " could be asked";
        }
    };
    if (auto it = m_parts.find(topic); it != m_parts.end())
        for (auto& pp : it->second)
        {
            // A replica this node follows is exported by the node that leads it.
            if (!pp || !pp->log || !pp->leader)
                continue;
            partition& p = *pp;
            int64_t off = p.log->start();
            if (from == "latest")
                off = readable_end(p);
            else if (!from.empty() && from.front() == '@')
            {
                int64_t ts = 0;
                std::from_chars(from.data() + 1, from.data() + from.size(), ts);
                off = p.log->offset_for_time(ts);
            }
            else if (!from.empty() && from != "earliest")
            {
                std::from_chars(from.data(), from.data() + from.size(), off);
                off = std::clamp(off, p.log->start(), readable_end(p));
            }
            const int64_t end = to >= 0 ? std::min(to, readable_end(p)) : readable_end(p);
            std::string body;
            int64_t first = off;
            while (off < end)
            {
                uint32_t n = 0;
                int64_t next = off;
                const std::string recs = consume_records(p, off, 1000, n, next, true);
                if (n == 0)
                    break;
                socketley::bytes::reader rd(recs);
                uint32_t cnt = 0;
                uint64_t nx = 0;
                rd.u32(cnt);
                rd.u64(nx);
                for (uint32_t k = 0; k < cnt; ++k)
                {
                    uint64_t o = 0, ts = 0;
                    std::string key, value;
                    uint32_t hn = 0;
                    if (!rd.u64(o) || !rd.u64(ts) || !rd.bytes(key, 1u << 30) || !rd.bytes(value, 1u << 30) || !rd.u32(hn))
                        break;
                    std::string line = "{\"topic\":";
                    socketley::json::quote_into(line, topic);
                    line += ",\"partition\":" + std::to_string(p.index) + ",\"offset\":" + std::to_string(o) +
                            ",\"timestamp\":" + std::to_string(static_cast<int64_t>(ts)) + ",\"key\":";
                    socketley::json::quote_into(line, key);
                    line += ",\"headers\":{";
                    for (uint32_t j = 0; j < hn; ++j)
                    {
                        std::string hk, hv;
                        rd.bytes(hk, 1u << 20);
                        rd.bytes(hv, 1u << 30);
                        line += (j ? "," : "");
                        socketley::json::quote_into(line, hk);
                        line += ":";
                        socketley::json::quote_into(line, hv);
                    }
                    line += "},\"value\":";
                    socketley::json::quote_into(line, value);
                    line += "}\n";
                    if (static_cast<int64_t>(o) >= end)
                        break;
                    if (!body.empty() && body.size() + line.size() > (900u << 10))
                    {
                        put(prefix + topic + "-" + std::to_string(p.index) + "-" + std::to_string(first) + ".ndjson",
                            std::move(body));
                        body.clear();
                        first = static_cast<int64_t>(o);
                    }
                    body += line;
                    ++st->records;
                }
                off = next;
            }
            if (!body.empty())
                put(prefix + topic + "-" + std::to_string(p.index) + "-" + std::to_string(first) + ".ndjson", std::move(body));
        }
    st->all_posted = true;
    finish();
}

void stream_run::tell_partition(std::string_view event, const std::string& topic, int32_t part)
{
    std::string f = "\"event\":";
    socketley::json::quote_into(f, event);
    f += ",\"topic\":";
    socketley::json::quote_into(f, topic);
    f += ",\"partition\":" + std::to_string(part);
    notify("stream.partition", f);
#ifndef SOCKETLEY_NO_LUA
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_partition())
        return;
    auto r = lua->raw_on_partition()(std::string(event), topic, part);
    if (!r.valid())
    {
        sol::error e = r;
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": on_partition failed: " + e.what()).c_str());
    }
#endif
}

void stream_run::gather_lag_stats()
{
    if (m_groups.all().empty())
    {
        m_lag_sum = m_lag_max = m_lag_partitions = 0;
        return;
    }
    auto g = std::make_shared<lag_gather>();
    g->ticket = 0;
    g->pending = 1 + m_shards;
    g->done = [this, alive = m_alive](const std::string& lines) {
        if (!*alive)
            return;
        uint64_t sum = 0, max = 0, n = 0;
        std::map<std::pair<std::string, std::string>, uint64_t> by;
        std::vector<std::tuple<std::string, std::string, int32_t, int64_t, int64_t>> behind;
        // group, topic, partition, committed, end a line; an end of -1 is a partition no shard answered for.
        for (size_t at = 0; at < lines.size();)
        {
            const size_t nl = std::min(lines.find('\n', at), lines.size());
            const std::string_view line(lines.data() + at, nl - at);
            at = nl + 1;
            const size_t e = line.rfind('\t');
            if (e == std::string_view::npos)
                continue;
            const size_t c = line.rfind('\t', e - 1);
            if (c == std::string_view::npos)
                continue;
            int64_t committed = -1, end = -1;
            std::from_chars(line.data() + c + 1, line.data() + e, committed);
            std::from_chars(line.data() + e + 1, line.data() + line.size(), end);
            if (committed < 0 || end < 0)
                continue;
            const uint64_t lag = end > committed ? static_cast<uint64_t>(end - committed) : 0;
            const size_t t1 = line.find('\t'), t2 = t1 == std::string_view::npos ? t1 : line.find('\t', t1 + 1);
            if (t2 != std::string_view::npos)
            {
                const std::string g(line.substr(0, t1)), t(line.substr(t1 + 1, t2 - t1 - 1));
                by[{g, t}] += lag;
                int32_t part = 0;
                std::from_chars(line.data() + t2 + 1, line.data() + c, part);
                if (lag > 0)
                    behind.emplace_back(g, t, part, committed, static_cast<int64_t>(lag));
                else
                    lag_checked(g, t, part, 0, 0);
            }
            sum += lag;
            max = std::max(max, lag);
            ++n;
        }
        m_lag_sum = sum;
        m_lag_max = max;
        m_lag_partitions = n;
        m_lag_by = std::move(by);
        lag_times(std::move(behind));
    };
    socketley::bytes::writer lw(command_prefix);
    lw.u8(static_cast<uint8_t>(verb::lag));
    lw.bytes(std::string_view());
    gather_from(g, m_shard, lw.take(), false);
    for (uint32_t sh = 0; sh < m_shards; ++sh)
        gather_from(g, sh, socketley::stream::command(verb::ends), true);
}

void stream_run::gather_done(const std::shared_ptr<lag_gather>& g)
{
    // Each partition's end from the shard that leads it, in place of the -1 a coordinator without it wrote.
    std::unordered_map<std::string, std::string> end_of;
    for (size_t at = 0; at < g->ends.size();)
    {
        const size_t nl = std::min(g->ends.find('\n', at), g->ends.size());
        const std::string_view line(g->ends.data() + at, nl - at);
        at = nl + 1;
        const size_t last = line.rfind('\t');
        if (last != std::string_view::npos)
            end_of[std::string(line.substr(0, last))] = std::string(line.substr(last + 1));
    }
    std::string out;
    for (size_t at = 0; at < g->committed.size();)
    {
        const size_t nl = std::min(g->committed.find('\n', at), g->committed.size());
        const std::string_view line(g->committed.data() + at, nl - at);
        at = nl + 1;
        const size_t last = line.rfind('\t');
        const size_t first = line.find('\t');
        if (last == std::string_view::npos || first == last)
            continue;
        const size_t third = line.rfind('\t', last - 1);
        const auto it = end_of.find(std::string(line.substr(first + 1, third - first - 1)));
        out += std::string(line.substr(0, last + 1)) + (it == end_of.end() ? std::string(line.substr(last + 1)) : it->second) +
               "\n";
    }
    if (g->done)
        return g->done(out);
    complete(g->ticket, out);
}

void stream_run::wake_consumes(partition& p)
{
    auto* mgr = m_owner.get_runtime_manager();
    for (size_t i = 0; i < m_consume_waits.size();)
    {
        auto& w = m_consume_waits[i];
        uint32_t n = 0;
        int64_t next = w.from;
        if (!w.hold && w.topic == p.topic && w.part == p.index)
        {
            std::string out = consume_records(p, w.from, w.count, n, next);
            if (n > 0)
            {
                if (mgr)
                    complete(w.ticket, out);
                m_consume_waits[i] = std::move(m_consume_waits.back());
                m_consume_waits.pop_back();
                continue;
            }
        }
        ++i;
    }
}

void stream_run::expire_consumes(int64_t now)
{
    auto* mgr = m_owner.get_runtime_manager();
    std::erase_if(m_consume_waits, [&](const consume_wait& w) {
        if (w.deadline_ms > now)
            return false;
        // A held read is answered with what is there now; a wait that ran out, with nothing.
        std::string out;
        partition* p = w.hold ? local(w.topic, w.part) : nullptr;
        if (p)
        {
            uint32_t n = 0;
            int64_t next = w.from;
            out = consume_records(*p, w.from, w.count, n, next);
        }
        else
        {
            socketley::bytes::writer empty;
            empty.u32(0);
            empty.u64(static_cast<uint64_t>(w.from));
            out = empty.take();
        }
        if (mgr)
            complete(w.ticket, out);
        return true;
    });
}

// ─── the channel ────────────────────────────────────────────────────────────

std::string_view stream_run::request_from() const
{
    return m_owner.get_name();
}

void stream_run::on_request_reply(uint64_t cookie, request_status st, std::string_view reply)
{
    if (auto e = m_export_asks.find(cookie); e != m_export_asks.end())
    {
        auto fn = std::move(e->second);
        m_export_asks.erase(e);
        fn(st, reply);
        return;
    }
    if (auto g = m_gathers.find(cookie); g != m_gathers.end())
    {
        auto gather = g->second;
        const bool ends = m_gather_kind[cookie];
        m_gathers.erase(g);
        m_gather_kind.erase(cookie);
        if (st == request_status::ok && !reply.starts_with("error: "))
            (ends ? gather->ends : gather->committed) += reply;
        if (--gather->pending == 0)
            gather_done(gather);
        return;
    }
    if (auto r = m_relays.find(cookie); r != m_relays.end())
    {
        const uint64_t ticket = r->second;
        m_relays.erase(r);
        complete(ticket, st == request_status::ok ? reply : std::string_view("error: the shard leading the partition did not answer"));
        return;
    }
    if (auto a = m_span_asks.find(cookie); a != m_span_asks.end())
    {
        auto [weak, s] = a->second;
        m_span_asks.erase(a);
        if (auto g = weak.lock())
            took_spans(g, s, st == request_status::ok ? reply : std::string_view());
        return;
    }
    if (auto a = m_cdc_asks.find(cookie); a != m_cdc_asks.end())
    {
        const std::string topic = std::move(a->second);
        m_cdc_asks.erase(a);
        took_cdc(topic, st, reply);
        return;
    }
    if (auto a = m_route_asks.find(cookie); a != m_route_asks.end())
    {
        const route_ask ask = a->second;
        m_route_asks.erase(a);
        std::string why;
        const auto v = st != request_status::ok ? socketley::reply_verdict::retry
                       : ask.rule < m_routes.size() ? socketley::judge_reply(m_routes[ask.rule].target.kind, reply, why)
                                                    : socketley::reply_verdict::refused;
        if (st != request_status::ok)
            why = "the runtime did not answer";
        route_done(ask.rule, ask.topic, ask.part, ask.offset, v, why);
        return;
    }
    auto it = m_subs.find(cookie);
    if (it == m_subs.end())
        return;
    auto done = std::move(it->second);
    m_subs.erase(it);
    done(st == request_status::ok, reply);
}

void stream_run::command(uint64_t ticket, std::string_view payload)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    const auto answer = [&](std::string_view text) { complete(ticket, text); };
    socketley::bytes::reader r(payload);
    uint8_t v = 0;
    if (!r.marker(command_prefix) || !r.u8(v))
        return answer("error: no stream command");
    std::string name;
    {
        const std::string& from = request_channel::serving().from;
        m_actor = from.empty() ? "Runtime:socketley" : "Runtime:" + from;
        // What the stream's own shards and nodes say to each other is taken from them (and the daemon) alone
        // (stream_command.h may_send).
        if (!may_send(static_cast<verb>(v), from, m_owner.get_name()))
            return answer("error: Runtime:" + from + " may not send " + std::string(m_owner.get_name()) +
                          " what only its own shards and nodes do");
    }
    // In a cluster, topics are made, changed and deleted at the controller's node: a command for that here, at a node
    // that does not lead it, goes there.
    if (m_cluster && m_shard == 0 && !m_cluster->is_leader() &&
        (static_cast<verb>(v) == verb::topic_create || static_cast<verb>(v) == verb::topic_delete ||
         static_cast<verb>(v) == verb::topic_alter || static_cast<verb>(v) == verb::producer_ids ||
         static_cast<verb>(v) == verb::elect || static_cast<verb>(v) == verb::txn_topic ||
         static_cast<verb>(v) == verb::internal_topic || static_cast<verb>(v) == verb::nodes_drain ||
         static_cast<verb>(v) == verb::nodes_remove || static_cast<verb>(v) == verb::nodes_balance))
    {
        // The controller runs it as the node link's, which is the stream's own: another runtime asking is judged
        // here first, or it would administer topics through a node that does not lead the controller.
        if (const std::string& from = request_channel::serving().from; !from.empty() && from != m_owner.get_name())
        {
            std::string why;
            const verb vb = static_cast<verb>(v);
            bool ok = false;
            if (vb == verb::topic_create || vb == verb::topic_delete || vb == verb::topic_alter)
            {
                socketley::bytes::reader rr(payload);
                uint8_t skip = 0;
                std::string topic;
                ok = rr.marker(command_prefix) && rr.u8(skip) && rr.bytes(topic, 255) &&
                     runtime_admin_may(vb == verb::topic_create   ? acl_op::create
                                       : vb == verb::topic_delete ? acl_op::del
                                                                  : acl_op::alter,
                                       acl_resource::topic, topic, why);
            }
            else
                ok = runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why);
            if (!ok)
                return answer(why.empty() ? std::string("error: the command is cut off") : why);
        }
        return m_cluster->ask_controller_verb(std::string(payload), [this, alive = m_alive, ticket](bool, std::string_view answer) {
            if (*alive)
                complete(ticket, answer);
        });
    }
    switch (static_cast<verb>(v))
    {
        case verb::topics_changed:
            topics_changed();
            return answer("ok");
        case verb::partition_release:
        {
            std::string topic;
            uint32_t part = 0;
            if (!r.bytes(topic, 255) || !r.u32(part))
                return answer("error: the command is cut off");
            partition* p = local(topic, static_cast<int32_t>(part));
            if (!p)
                return answer("ok");
            p->releasing = true;
            p->leader = false;
            m_releases.push_back({topic, static_cast<int32_t>(part), ticket, wall::now_ms_coarse()});
            pump_releases(wall::now_ms_coarse());
            return;
        }
        case verb::partition_move:
        {
            std::string topic;
            uint32_t part = 0, to = 0;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u32(to))
                return answer("error: the command is cut off");
            move_partition(topic, static_cast<int32_t>(part), to, [this, alive = m_alive, ticket](bool ok, std::string why) {
                if (*alive)
                    complete(ticket, ok ? std::string("ok") : "error: " + why);
            });
            return;
        }
        case verb::shard_load:
        {
            std::string out;
            for (auto& [name, parts] : m_parts)
                for (auto& p : parts)
                    if (p && p->log && p->leader)
                    {
                        out += name + "\t" + std::to_string(p->index) + "\t" + std::to_string(p->bytes_in) + "\n";
                        p->bytes_in = 0;
                    }
            return answer(out);
        }
        case verb::relay:
        case verb::txn_allow:
        case verb::txn_marker:
        case verb::txn_group_marker:
        case verb::txn_add:
        case verb::txn_topic:
            return txn_verb(ticket, payload);
        case verb::tier_status:
        case verb::tier_restore:
            return tier_verb(ticket, payload);
        case verb::replica_sizes:
        case verb::node_sizes:
        case verb::nodes_reload:
        case verb::nodes_drain:
        case verb::nodes_remove:
        case verb::nodes_balance:
            return nodes_verb(ticket, payload);
        case verb::nats_ws:
            return nats_ws_verb(ticket, payload);
        case verb::mirror_list:
        case verb::mirror_add:
        case verb::mirror_promote:
            return mirror_verb(ticket, payload);
        case verb::internal_topic:
        case verb::share_state_read:
        case verb::share_state_write:
        case verb::share_reset:
            return share_verb(ticket, payload);
        case verb::lease:
        {
            uint64_t until = 0;
            if (!r.u64(until))
                return answer("error: the command is cut off");
            m_lease_until_ms = std::max(m_lease_until_ms, static_cast<int64_t>(until));
            // Shard 0 hands a lease on only once it has caught up with the controller's metadata: so has this shard.
            if (!m_meta_caught_up)
            {
                m_meta_caught_up = true;
                refresh_roles();
            }
            return answer("ok");
        }
        case verb::nodes_list:
            return answer(m_cluster ? m_cluster->describe_nodes() : std::string("error: the stream is no cluster (--nodes)"));
        case verb::nodes_promote:
        {
            if (!m_cluster)
                return answer("error: the stream is no cluster (--nodes)");
            nodes_config file;
            std::string why;
            if (!load_nodes(std::string(m_owner.get_nodes()), file, why))
                return answer("error: " + why);
            if (!m_cluster->promote(file, why))
                return answer("error: " + why);
            m_nodes.voters = file.voters;
            return answer("ok");
        }
        case verb::elect:
        {
            std::string topic;
            uint32_t part = 0;
            bool unclean = false;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.flag(unclean))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            std::string out;
            bool changed = false;
            for (const auto& [name, tc] : std::map<std::string, topic_meta>(m_topics.all()))
            {
                if (!topic.empty() && name != topic)
                    continue;
                topic_meta* t = m_topics.find_mut(name);
                for (size_t i = 0; i < t->owners.size(); ++i)
                {
                    if (part != UINT32_MAX && i != part)
                        continue;
                    const int16_t e = elect_partition(*t, i, unclean ? 1 : 0);
                    changed = changed || e == err::none;
                    if (e == err::election_not_needed && (topic.empty() || part == UINT32_MAX))
                        continue;
                    out += name + "\t" + std::to_string(i) + "\t" +
                           (e == err::none                              ? "leader " + std::to_string(t->owners[i])
                            : e == err::election_not_needed             ? std::string("already led by its preferred replica")
                            : e == err::preferred_leader_not_available  ? std::string("its preferred replica is not in sync or gone")
                            : e == err::eligible_leaders_not_available  ? std::string("no live replica")
                                                                        : std::string("refused")) +
                           "\n";
                }
            }
            if (!topic.empty() && !m_topics.find(topic))
                return answer("error: no topic " + topic);
            if (!changed)
                return answer(out);
            topics_saved();
            when_meta_done([this, alive = m_alive, ticket, out](bool ok) {
                if (*alive)
                    complete(ticket, ok ? out : std::string("error: the controller did not take it"));
            });
            return;
        }
        case verb::reassign:
        {
            std::string topic;
            uint32_t part = 0, n = 0;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u32(n) || n == 0 || n > 64)
                return answer("error: the command is cut off");
            std::vector<int32_t> target(n);
            for (auto& b : target)
            {
                uint32_t u = 0;
                if (!r.u32(u))
                    return answer("error: the command is cut off");
                b = static_cast<int32_t>(u);
            }
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            const topic_meta* t = m_topics.find(topic);
            if (!t || part >= t->owners.size())
                return answer("error: no partition " + topic + "/" + std::to_string(part));
            // The same nodes, one of this node's brokers another shard: a move here, without a copy.
            const auto now = replicas_of(*t, part);
            int32_t moved_to = -1;
            size_t same = 0;
            if (now.size() == target.size())
                for (size_t i = 0; i < now.size(); ++i)
                {
                    if (leader_broker(now[i]) == leader_broker(target[i]))
                        ++same;
                    else if (node_of_broker(now[i]) == node_of_broker(target[i]) && led_on_this_node(now[i]) &&
                             broker_known(target[i]))
                        moved_to = target[i];
                }
            if (moved_to >= 0 && same + 1 == now.size())
            {
                move_partition(topic, static_cast<int32_t>(part), shard_of_broker(moved_to),
                               [this, alive = m_alive, ticket](bool ok, std::string why) {
                                   if (*alive)
                                       complete(ticket, ok ? std::string("ok") : "error: " + why);
                               });
                return;
            }
            // Otherwise a reassignment, the controller's.
            if (m_cluster && !m_cluster->is_leader())
                return m_cluster->ask_controller_verb(std::string(payload), [this, alive = m_alive, ticket](bool, std::string_view a) {
                    if (*alive)
                        complete(ticket, a);
                });
            std::string why;
            bool changed = false;
            topic_meta* tm = m_topics.find_mut(topic);
            const int16_t e = reassign_partition(*tm, part, &target, true, why, changed);
            if (e != err::none)
                return answer("error: " + (why.empty() ? "refused (Kafka error " + std::to_string(e) + ")" : why));
            if (!changed)
                return answer("ok");
            topics_saved();
            when_meta_done([this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: the controller did not take it");
            });
            return;
        }
        case verb::producer_ids:
        {
            if (!m_cluster)
                return answer("error: no cluster");
            // Claimed at the controller's leader, past every block committed or claimed before, and answered once
            // the controller holds it.
            const int64_t first = std::max(m_pid_block_next, m_pid_block_claimed);
            m_pid_block_claimed = first + 1000;
            m_cluster->propose("P " + std::to_string(first + 1000), [this, alive = m_alive, ticket, first](bool ok) {
                if (*alive)
                    complete(ticket, ok ? std::to_string(first) : std::string("error: the controller did not take it"));
            });
            return;
        }
        case verb::kafka:
        {
            // A sibling's client asked what only shard 0 writes; answered here as if it had asked here. Only a shard
            // of this stream forwards one, as the channel stamps it: a principal and an admin flag named by anyone
            // else (another runtime, a server's client through its --cache) are never believed (R12-S11).
            if (request_channel::serving().from != m_owner.get_name())
                return answer("");
            std::string frame, principal, peer;
            bool admin = false, idp_admin = false;
            if (!r.bytes(frame, 256u << 20) || !r.bytes(principal, 64u << 10) || !r.bytes(peer, sizeof(sockaddr_storage)) ||
                !r.flag(admin) || !r.flag(idp_admin))
                return answer("");
            auto c = std::make_shared<kconn>();
            c->authed = true;
            c->forwarded = true;
            c->ticket = ticket;
            // Judged as the client the sibling serves, by its principal, its groups and from its address.
            c->principal = principal;
            split_groups(c->principal, c->groups);
            c->admin = admin;
            c->idp_admin = idp_admin;
            std::memcpy(&c->peer, peer.data(), std::min(peer.size(), sizeof c->peer));
            c->in = std::move(frame);
            run_forwarded(c);
            return;
        }
        case verb::spans:
            return spans(ticket, payload);
        case verb::topics:
        {
            std::string out;
            for (const auto& [n, t] : m_topics.all())
            {
                uint64_t bytes = 0;
                out += n + " partitions=" + std::to_string(t.owners.size());
                if (auto it = m_parts.find(n); it != m_parts.end())
                    for (const auto& p : it->second)
                        if (p && p->log)
                            bytes += p->log->bytes();
                out += " bytes=" + std::to_string(bytes);
                out += " retention.ms=" + config_value(t, m_defaults, *find_config_key("retention.ms"));
                out += " id=" + topic_store::id_base64(t.id) + "\n";
            }
            return answer(out);
        }
        case verb::topic_create:
        {
            uint32_t parts = 0;
            std::string conf;
            if (!r.bytes(name, 255) || !r.u32(parts) || !r.bytes(conf, 1u << 16))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::create, acl_resource::topic, name, why))
                return answer(why);
            if (m_shard != 0)
            {
                // Asked of another shard (a script's call lands on any): passed to shard 0, which keeps the topics.
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), 0), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: shard 0, which keeps the topics, could not be reached");
                }
                return;
            }
            topic_configs configs;
            for (size_t at = 0; at < conf.size();)
            {
                size_t nl = conf.find('\n', at);
                if (nl == std::string::npos)
                    nl = conf.size();
                const std::string line = conf.substr(at, nl - at);
                at = nl + 1;
                const size_t eq = line.find('=');
                if (eq != std::string::npos)
                    configs[line.substr(0, eq)] = line.substr(eq + 1);
            }
            std::string why;
            const int16_t e = create_topic(name, parts ? static_cast<int32_t>(parts) : -1, configs, false, why);
            if (e != err::none)
                return answer("error: " + why);
            // Answered once the metadata journal has it on the disk.
            return when_meta_done([this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: the topic was made, and the disk refused to keep it");
            });
        }
        case verb::topic_delete:
        {
            if (!r.bytes(name, 255))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::del, acl_resource::topic, name, why))
                return answer(why);
            if (m_shard != 0)
            {
                // Asked of another shard (a script's call lands on any): passed to shard 0, which keeps the topics.
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), 0), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: shard 0, which keeps the topics, could not be reached");
                }
                return;
            }
            std::string why;
            if (delete_topic(name, why) != err::none)
                return answer("error: " + why);
            return when_meta_done([this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: the topic was deleted, and the disk refused to keep that");
            });
        }
        case verb::topic_show:
        {
            if (!r.bytes(name, 255))
                return answer("error: the command is cut off");
            const topic_meta* t = m_topics.find(name);
            if (!t)
                return answer("error: no topic named " + name);
            std::string out = "topic " + name + " id " + topic_store::id_base64(t->id) + " partitions " +
                              std::to_string(t->owners.size()) + "\n";
            for (const auto& key : topic_config_keys())
                if (t->configs.contains(key.name))
                    out += "  " + std::string(key.name) + "=" + (config_is_secret(key.name) ? std::string("(set)") : t->configs.at(key.name)) + "\n";
            // Where a topic fed by a db stands, on shard 0, which follows it.
            if (auto c = m_cdc.find(name); c != m_cdc.end())
                out += "  source state: " + (c->second.follower ? c->second.follower->state() : c->second.state) + "\n";
            if (auto b = m_bucket_sources.find(name); b != m_bucket_sources.end())
                out += "  source state: " + b->second.state + ", " + std::to_string(b->second.objects) + " objects, " +
                       std::to_string(b->second.records) + " records" +
                       (b->second.after.empty() ? std::string() : ", after " + b->second.after) +
                       (b->second.skipped.empty() ? std::string() : ", passed over " + b->second.skipped + " (past 1 MiB)") +
                       "\n";
            for (size_t i = 0; i < t->owners.size(); ++i)
                out += "  partition " + std::to_string(i) + " leader " + std::to_string(t->owners[i]) + "\n";
            return answer(out);
        }
        case verb::where:
        {
            uint32_t part = 0;
            std::string key;
            bool keyed = false;
            if (!r.bytes(name, 255) || !r.u32(part) || !r.bytes(key, 1u << 20) || !r.flag(keyed))
                return answer("error: the command is cut off");
            const topic_meta* t = m_topics.find(name);
            if (!t)
                return answer("error: no topic named " + name);
            const auto n = static_cast<uint32_t>(t->owners.size());
            if (part == UINT32_MAX)
                part = keyed ? partition_for_key(key, n) : static_cast<uint32_t>(m_c.requests++ % n);
            if (part >= n)
                return answer("error: " + name + " has " + std::to_string(n) + " partitions");
            return answer(std::to_string(part) + " " + std::to_string(t->owners[part]));
        }
        case verb::web_consumer:
        {
            std::string principal, peer, method, path, query, body, accept, ctype, cors;
            bool admin = false, keep = true;
            if (!r.bytes(principal, 64u << 10) || !r.flag(admin) || !r.bytes(peer, sizeof(sockaddr_storage)) || !r.bytes(method, 16) ||
                !r.bytes(path, 4096) || !r.bytes(query, 4096) || !r.bytes(body, 16u << 20) || !r.bytes(accept, 256) ||
                !r.bytes(ctype, 256) || !r.flag(keep) || !r.bytes(cors, 4096) || peer.size() != sizeof(sockaddr_storage))
                return answer("error: the command is cut off");
            // Only a sibling passes a web request on.
            if (const std::string& from = request_channel::serving().from; !from.empty() && from != m_owner.get_name())
                return answer("error: only this stream's shards pass on web requests");
            if (!m_web)
                return answer("error: no --web here");
            sockaddr_storage ss{};
            std::memcpy(&ss, peer.data(), sizeof ss);
            web_request rq;
            rq.method = std::move(method);
            rq.path = std::move(path);
            rq.query = std::move(query);
            rq.body = std::move(body);
            rq.fields = {{"accept", std::move(accept)}, {"content-type", std::move(ctype)}};
            m_web->serve_relayed(std::move(principal), admin, ss, std::move(rq), keep, std::move(cors),
                                 [this, ticket](std::string answer) { complete(ticket, answer); });
            return;
        }
        case verb::produce:
        {
            uint32_t part = 0;
            std::string key, value, headers;
            bool key_null = false;
            if (!r.bytes(name, 255) || !r.u32(part) || !r.bytes(key, 1u << 20) || !r.flag(key_null) ||
                !r.bytes(value, m_owner.get_max_packet()) || !r.bytes(headers, 1u << 20))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_may(acl_op::write, acl_resource::topic, name, why))
                return answer(why);
            bool value_null = false;
            if (r.left() > 0)
                r.flag(value_null);
            if (dir_moving(name, static_cast<int32_t>(part)))
                return answer("error: partition " + std::to_string(part) + " of " + name + " " + std::string(dir_moving_reply));
            partition* p = local(name, static_cast<int32_t>(part));
            if (!p)
                return answer("error: partition " + std::to_string(part) + " of " + name + " is not led here");
            return append_one(ticket, *p, key, key_null, value, headers, value_null);
        }
        case verb::publish:
            return publish(ticket, payload);
        case verb::lag:
        {
            std::string only;
            if (!r.bytes(only, 255))
                return answer("error: the command is cut off");
            return answer(lag_lines(only));
        }
        case verb::ends:
            return answer(end_lines());
        case verb::topic_alter:
        {
            uint32_t parts = 0;
            std::string conf;
            if (!r.bytes(name, 255) || !r.u32(parts) || !r.bytes(conf, 1u << 16))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::topic, name, why))
                return answer(why);
            if (m_shard != 0)
            {
                // Asked of another shard (a script's call lands on any): passed to shard 0, which keeps the topics.
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), 0), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: shard 0, which keeps the topics, could not be reached");
                }
                return;
            }
            topic_meta* tm = m_topics.find_mut(name);
            if (!tm)
                return answer("error: no topic named " + name);
            topic_configs next = tm->configs;
            for (size_t at = 0; at < conf.size();)
            {
                const size_t nl = std::min(conf.find('\n', at), conf.size());
                const std::string line = conf.substr(at, nl - at);
                at = nl + 1;
                const size_t eq = line.find('=');
                if (eq == std::string::npos)
                    continue;
                const std::string k = line.substr(0, eq), v = line.substr(eq + 1);
                const config_key* ck = find_config_key(k);
                if (!ck)
                    return answer("error: no topic setting named " + k);
                if (v.empty())
                {
                    next.erase(k);
                    continue;
                }
                if (const std::string why = config_value_refusal(*ck, v); !why.empty())
                    return answer("error: " + why);
                next[k] = v;
            }
            if (parts && parts < tm->owners.size())
                return answer("error: " + name + " has " + std::to_string(tm->owners.size()) +
                              " partitions; the count can only grow");
            if (parts > 10000)
                return answer("error: a topic has at most 10000 partitions");
            if (std::string why; parts > tm->owners.size() && !partitions_fit(parts - tm->owners.size(), why))
                return answer("error: " + why);
            tm->configs = std::move(next);
            if (parts > tm->owners.size())
                grow_topic(*tm, static_cast<int32_t>(parts));
            else
                tell_script(true, "altered", name);
            topics_saved();
            if (std::string why; !open_partitions(why))
                LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
            return when_meta_done([this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: the change was made, and the disk refused to keep it");
            });
        }
        case verb::group_delete:
        {
            std::string group;
            if (!r.bytes(group, 255))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_may(acl_op::del, acl_resource::group, group, why))
                return answer(why);
            if (const uint32_t at = coordinator_shard(group); at >= m_shards)
                return answer("error: another node of the cluster coordinates group " + group + "; ask it there");
            else if (at != m_shard)
            {
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), at), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: the shard coordinating the group could not be reached");
                }
                return;
            }
            std::vector<std::pair<std::string, int32_t>> had;
            const int16_t e = m_groups.remove(group, had);
            if (e == err::group_id_not_found)
                return answer("error: no group named " + group);
            if (e == err::non_empty_group)
                return answer("error: group " + group + " has members; it can be deleted once they have left");
            std::vector<std::pair<std::string, std::string>> tombstones;
            for (const auto& [t, p] : had)
                tombstones.emplace_back(offset_key(group, t, p), std::string());
            if (tombstones.empty())
                return answer("ok");
            persist_offsets(std::move(tombstones), [this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    later([this, ticket, ok] { complete(ticket, ok ? "ok" : "error: the deletion could not be written"); });
            });
            return;
        }
        case verb::publish_batch:
        {
            std::string topic;
            uint32_t n = 0;
            if (!r.bytes(topic, 255) || !r.u32(n) || n > 100000)
                return answer("error: the command is cut off");
            if (std::string why; !runtime_may(acl_op::write, acl_resource::topic, topic, why))
                return answer(why);
            if (n == 0)
                return answer("");
            // Each record placed as a publish of one is, through this shard's own channel; the answers in order.
            struct gather
            {
                std::vector<std::string> lines;
                size_t pending{0};
            };
            auto g = std::make_shared<gather>();
            g->lines.resize(n);
            g->pending = n;
            std::vector<std::string> payloads;
            payloads.reserve(n);
            for (uint32_t i = 0; i < n; ++i)
            {
                std::string key, value, headers;
                bool key_null = true, value_null = false;
                if (!r.bytes(key, 1u << 20) || !r.flag(key_null) || !r.bytes(value, m_owner.get_max_packet()) ||
                    !r.bytes(headers, 1u << 20) || !r.flag(value_null))
                    return answer("error: the command is cut off");
                payloads.push_back(publish_request(topic, key, key_null, value, headers, value_null));
            }
            for (uint32_t i = 0; i < n; ++i)
                ask(m_shard, std::move(payloads[i]), [this, g, i, ticket](bool ok, std::string_view reply) {
                    g->lines[i] = ok ? std::string(reply) : std::string("error: the record was not taken");
                    if (--g->pending > 0)
                        return;
                    std::string out;
                    for (const auto& l : g->lines)
                        out += l + "\n";
                    complete(ticket, out);
                });
            return;
        }
        case verb::routes_list:
        {
            std::string out;
            for (size_t i = 0; i < m_routes.size(); ++i)
            {
                uint64_t behind = 0;
                for (const auto& [k, c] : m_route_cursors)
                    if (std::get<0>(k) == i && c.next >= 0)
                        if (const partition* p = local(std::get<1>(k), std::get<2>(k)))
                            behind += static_cast<uint64_t>(std::max<int64_t>(0, readable_end(*p) - c.next));
                const route_count& n = m_route_counts[i];
                out += std::to_string(i + 1) + "\t" + m_routes[i].text + "\t" + std::to_string(n.delivered) + "\t" +
                       std::to_string(n.retried) + "\t" + std::to_string(n.dead) + "\t" + std::to_string(behind) +
                       "\t" + n.last_error + "\n";
            }
            return answer(out);
        }
        case verb::route_retry:
        {
            uint32_t n = 0;
            if (!r.u32(n) || n == 0 || n > m_routes.size())
                return answer("error: no rule numbered " + std::to_string(n));
            for (auto& [k, c] : m_route_cursors)
                if (std::get<0>(k) == n - 1)
                {
                    c.retry_at_ms = 0;
                    c.tries = 0;
                    c.pause.reset();
                }
            pump_routes(wall::now_ms_coarse());
            return answer("ok");
        }
        case verb::records_delete:
        {
            std::string topic;
            uint32_t part = 0;
            uint64_t offset = 0;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u64(offset))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::del, acl_resource::topic, topic, why))
                return answer(why);
            const topic_meta* tm = m_topics.find(topic);
            if (!tm || part >= tm->owners.size())
                return answer("error: partition " + std::to_string(part) + " of " + topic + " does not exist");
            partition* p = local(topic, static_cast<int32_t>(part));
            if (!p)
            {
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), owner_shard(topic, static_cast<int32_t>(part))),
                                          std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: the shard leading the partition could not be reached");
                }
                return;
            }
            if (!p->log->delete_before(static_cast<int64_t>(offset)))
                return answer("error: " + std::to_string(offset) + " is past the partition's end, " +
                              std::to_string(p->log->high_watermark()));
            audit("records.delete", "topic:" + topic, true);
            return answer("ok");
        }
        case verb::acl_add:
        case verb::acl_remove:
        {
            std::string line;
            if (!r.bytes(line, 4096))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            if (m_shard != 0)
            {
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), 0), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: shard 0, which keeps the rules, could not be reached");
                }
                return;
            }
            acl_table one;
            std::string why;
            if (!one.parse(line, why) || one.rules().size() != 1)
                return answer("error: " + (why.empty() ? std::string("one rule, as --acl has it") : why));
            std::vector<acl_rule> rules = m_acl_api.rules();
            const acl_rule& rule = one.rules().front();
            const auto at = std::find(rules.begin(), rules.end(), rule);
            if (static_cast<verb>(v) == verb::acl_add)
            {
                if (at != rules.end())
                    return answer("ok");
                rules.push_back(rule);
            }
            else
            {
                if (at == rules.end())
                    return answer("error: no such rule among the API's (the --acl file's are changed in the file)");
                rules.erase(at);
            }
            acl_table next;
            next.assign(std::move(rules));
            if (!socketley::replace_file(m_state_dir + "/meta/acl",
                                         "# socketley stream ACLs: written by the broker from CreateAcls and DeleteAcls\n" +
                                             next.text(),
                                         socketley::durability::data_and_dir, &why))
                return answer("error: " + why);
            audit(static_cast<verb>(v) == verb::acl_add ? "acl.add" : "acl.remove", line, true);
            load_meta();
            tell_siblings();
            return answer("ok");
        }
        case verb::user_set:
        case verb::user_del:
        {
            std::string user, password;
            if (!r.bytes(user, 255) || (static_cast<verb>(v) == verb::user_set && !r.bytes(password, 4096)))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::cluster, "kafka-cluster", why))
                return answer(why);
            if (m_shard != 0)
            {
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), 0), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: shard 0, which keeps the credentials, could not be reached");
                }
                return;
            }
            if (user.empty() || user.find_first_of(" \t\r\n:") != std::string::npos)
                return answer("error: a user name holds no space and no ':'");
            scram_store next = m_scram;
            if (static_cast<verb>(v) == verb::user_set)
            {
                std::string salt256(16, '\0'), salt512(16, '\0');
                if (password.empty() || !socketley::random_bytes(salt256.data(), salt256.size()) ||
                    !socketley::random_bytes(salt512.data(), salt512.size()))
                    return answer("error: no password, or no random salt could be drawn");
                next.set(user, false, socketley::sasl::scram_text(socketley::sasl::scram_make(socketley::sasl::scram_hash::sha256,
                                                                                             password, salt256)));
                next.set(user, true, socketley::sasl::scram_text(socketley::sasl::scram_make(socketley::sasl::scram_hash::sha512,
                                                                                            password, salt512)));
            }
            else
            {
                const bool a = next.erase(user, false), b = next.erase(user, true);
                if (!a && !b)
                    return answer("error: no user " + user + " in the stream's metadata (a --users line is the file's)");
            }
            std::string why;
            if (!socketley::replace_file(m_state_dir + "/meta/scram", next.save(), socketley::durability::data_and_dir, &why))
                return answer("error: " + why);
            audit(static_cast<verb>(v) == verb::user_set ? "user.set" : "user.delete", "user:" + user, true);
            load_meta();
            tell_siblings();
            return answer("ok");
        }
        case verb::user_list:
        {
            std::string out;
            for (const auto& [u, e] : m_scram.all())
                out += u + (e.sha256.empty() ? "" : " SCRAM-SHA-256") + (e.sha512.empty() ? "" : " SCRAM-SHA-512") + "\n";
            return answer(out);
        }
        case verb::partitions:
        {
            std::string out;
            const auto list = [](const std::vector<int32_t>& v) {
                std::string s;
                for (const int32_t b : v)
                    s += (s.empty() ? "" : ",") + std::to_string(b);
                return s;
            };
            for (const auto& [tname, parts] : m_parts)
            {
                const topic_meta* t = m_topics.find(tname);
                for (const auto& p : parts)
                    if (p && p->log && t && static_cast<size_t>(p->index) < t->owners.size())
                    {
                        const size_t i = static_cast<size_t>(p->index);
                        out += tname + "\t" + std::to_string(p->index) + "\t" + std::to_string(m_shard) + "\t" +
                               std::to_string(p->log->start()) + "\t" + std::to_string(p->log->high_watermark()) + "\t" +
                               std::to_string(p->log->bytes()) + "\t" + (p->log->offline() ? "offline" : "online") + "\t" +
                               (p->leader ? "leader" : "follower") + "\t" + std::to_string(leader_broker(t->owners[i])) +
                               "\t" + list(replicas_of(*t, i)) + "\t" + list(isr_of(*t, i)) +
                               (reassigning(*t, i) ? "\treassigning" : "") + "\n";
                    }
            }
            return answer(out);
        }
        case verb::export_records:
        {
            std::string topic, storage, bucket, prefix, from;
            uint64_t to = 0;
            if (!r.bytes(topic, 255) || !r.bytes(storage, 255) || !r.bytes(bucket, 255) || !r.bytes(prefix, 1024) ||
                !r.bytes(from, 64) || !r.u64(to))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_may(acl_op::read, acl_resource::topic, topic, why))
                return answer(why);
            export_records(topic, storage, bucket, prefix, from, static_cast<int64_t>(to), ticket);
            return;
        }
        case verb::cluster_isr:
        {
            std::string topic;
            uint32_t part = 0, n = 0, leader_u = 0;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u32(leader_u) || !r.u32(n) || n > 64)
                return answer("error: the command is cut off");
            const auto from_leader = static_cast<int32_t>(leader_u);
            std::vector<int32_t> isr(n);
            for (auto& b : isr)
            {
                uint32_t u = 0;
                if (!r.u32(u))
                    return answer("error: the command is cut off");
                b = static_cast<int32_t>(u);
            }
            if (!m_cluster)
                return answer("error: no cluster");
            const topic_meta* t = m_topics.find(topic);
            // Taken only from the partition's leader as the metadata has it now.
            if (!t || part >= t->owners.size() || leader_broker(t->owners[part]) != from_leader || isr.empty())
                return answer("error: not the leader of " + topic + "/" + std::to_string(part));
            // A fenced node's replica is not added (a node stopping still fetches while it hands over, a node not heard
            // from may still be reaching its leaders): it rejoins once the controller hears from it again.
            {
                const auto now_in = isr_of(*t, part);
                std::erase_if(isr, [&](int32_t b) {
                    return (m_fenced.contains(node_of_broker(b)) || node_stopped(node_of_broker(b))) &&
                           std::find(now_in.begin(), now_in.end(), b) == now_in.end();
                });
                if (isr.empty() || isr == now_in)
                    return answer("ok");
            }
            // One partition's set, applied by every node to the topic as it stands when the record commits: changes of
            // a topic's partitions from several leaders at once each keep theirs (a whole topic line each would leave
            // only the last, one partition a second for a topic of fifty).
            std::string rec = "I " + std::to_string(from_leader) + " " + std::to_string(part) + " ";
            for (size_t i = 0; i < isr.size(); ++i)
                rec += (i ? "," : "") + std::to_string(isr[i]);
            rec += " " + topic;
            m_cluster->propose(std::move(rec), [this, alive = m_alive, ticket](bool ok) {
                if (*alive)
                    complete(ticket, ok ? "ok" : "error: the controller did not take it");
            });
            return;
        }
        case verb::lag_time:
        {
            std::string topic;
            uint32_t part = 0;
            uint64_t offset = 0;
            if (!r.bytes(topic, 255) || !r.u32(part) || !r.u64(offset))
                return answer("-1");
            partition* p = local(topic, static_cast<int32_t>(part));
            seglog::span s;
            if (!p || p->log->read(static_cast<int64_t>(offset), seglog::batch_header, s) != seglog::read_status::ok ||
                s.len < seglog::batch_header)
                return answer("-1");
            char head[seglog::batch_header];
            seglog::batch_view b;
            if (::pread(s.fd, head, sizeof head, static_cast<off_t>(s.pos)) != static_cast<ssize_t>(sizeof head) ||
                !seglog::batch_view::parse_header(head, b))
                return answer("-1");
            return answer(std::to_string(b.base_ts));
        }
        case verb::acl_list:
            return answer(m_acl_all.text());
        case verb::verify:
        {
            std::string only;
            if (!r.bytes(only, 255))
                return answer("error: the command is cut off");
            // Every sealed segment of the partitions this shard leads read whole and each batch's CRC checked, on
            // the cleaner's thread: the files never change once sealed.
            std::vector<std::pair<std::string, std::string>> files;
            for (const auto& [tname, parts] : m_parts)
                if (only.empty() || tname == only)
                    for (const auto& p : parts)
                        if (p && p->log)
                            for (const auto& sg : p->log->segments())
                                if (sg.sealed)
                                    files.emplace_back(tname + "/" + std::to_string(p->index), sg.path);
            auto result = std::make_shared<std::string>();
            const auto work = [files, result] {
                uint64_t batches = 0;
                for (const auto& [which, path] : files)
                {
                    std::string data;
                    if (!socketley::read_file(path, data))
                    {
                        *result += which + " " + path + ": unreadable\n";
                        continue;
                    }
                    size_t at = 0, n = 0;
                    while (at < data.size() && data.find_first_not_of('\0', at) != std::string::npos)
                    {
                        seglog::batch_view b;
                        const char* why = nullptr;
                        if (!seglog::batch_view::parse(data.data() + at, data.size() - at, b, why))
                        {
                            *result += which + " " + path + ": at position " + std::to_string(at) + ", " + why + "\n";
                            break;
                        }
                        ++n;
                        if (!b.crc_ok(data.data() + at))
                        {
                            *result += which + " " + path + ": the batch at offset " + std::to_string(b.base_offset) +
                                       " fails its CRC\n";
                        }
                        at += b.size();
                    }
                    batches += n;
                }
                *result += "checked " + std::to_string(files.size()) + " segments, " + std::to_string(batches) +
                           " batches\n";
            };
            if (!m_cleaner.enabled())
            {
                work();
                return answer(*result);
            }
            m_cleaner.submit(0, work, [this, alive = m_alive, ticket, result] {
                if (*alive)
                    complete(ticket, *result);
            });
            return;
        }
        case verb::checkpoint:
        {
            uint32_t hold = 0;
            if (!r.u32(hold) || hold > 86400)
                return answer("error: the command is cut off");
            for (auto& [name, parts] : m_parts)
                for (auto& p : parts)
                    if (p && p->log)
                        p->log->checkpoint();
            const int64_t now = wall::now_ms_coarse();
            m_hold_until_ms = hold ? now + static_cast<int64_t>(hold) * 1000 : 0;
            // Released at once: what waited goes now.
            if (!hold)
            {
                auto after = std::move(m_after_hold);
                m_after_hold.clear();
                for (auto& f : after)
                    f();
            }
            return answer("ok");
        }
        case verb::lag_all:
        {
            std::string only;
            if (!r.bytes(only, 255))
                return answer("error: the command is cut off");
            auto g = std::make_shared<lag_gather>();
            g->ticket = ticket;
            g->pending = 2 * m_shards;
            for (uint32_t sh = 0; sh < m_shards; ++sh)
            {
                socketley::bytes::writer lw(command_prefix);
                lw.u8(static_cast<uint8_t>(verb::lag));
                lw.bytes(only);
                gather_from(g, sh, lw.take(), false);
                gather_from(g, sh, socketley::stream::command(verb::ends), true);
            }
            return;
        }
        case verb::commit:
        {
            std::string group, topic, metadata;
            uint32_t part = 0;
            uint64_t offset = 0;
            if (!r.bytes(group, 255) || !r.bytes(topic, 255) || !r.u32(part) || !r.u64(offset) ||
                !r.bytes(metadata, 4096))
                return answer("error: the command is cut off");
            // As Kafka's OffsetCommit: READ on the group and on the topic.
            if (std::string why; !runtime_may(acl_op::read, acl_resource::group, group, why) ||
                                 !runtime_may(acl_op::read, acl_resource::topic, topic, why))
                return answer(why);
            // Committed at the shard that coordinates the group, as a Kafka client's OffsetCommit is.
            if (const uint32_t at = coordinator_shard(group); at >= m_shards)
                return answer("error: another node of the cluster coordinates group " + group + "; ask it there");
            else if (at != m_shard)
            {
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), at), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: the shard coordinating the group could not be reached");
                }
                return;
            }
            const topic_meta* tm = m_topics.find(topic);
            if (!tm || part >= tm->owners.size())
                return answer("error: partition " + std::to_string(part) + " of " + topic + " does not exist");
            if (group.empty())
                return answer("error: a commit names its group");
            // A script commits as Kafka's simple consumers do, outside any generation, so only a group no Kafka
            // client has joined takes it.
            if (const int16_t e = m_groups.may_commit(group, -1, ""); e != err::none)
                return answer("error: group " + group + " has members a Kafka client joined, who commit for it");
            // A mirror's carried MirrorMaker 2 checkpoint: only where the group has no offset of its own there.
            if (bool only_if_none = false; r.flag(only_if_none) && only_if_none)
                if (const auto* g = m_groups.find(group))
                    if (auto ot = g->offsets.find(topic); ot != g->offsets.end() && ot->second.contains(static_cast<int32_t>(part)))
                        return answer("kept");
            committed cm;
            cm.offset = static_cast<int64_t>(offset);
            cm.metadata = metadata;
            cm.commit_ms = socketley::wall::now_ms();
            std::vector<std::pair<std::string, std::string>> records;
            records.emplace_back(offset_key(group, topic, static_cast<int32_t>(part)),
                                 offset_value(cm.offset, cm.leader_epoch, cm.metadata, cm.commit_ms));
            persist_offsets(std::move(records), [this, ticket, group, topic, part, cm](bool ok) {
                later([this, ticket, group, topic, part, cm, ok] {
                    if (ok)
                    {
                        m_groups.apply_commit(group, topic, static_cast<int32_t>(part), cm);
                        ++m_c.offset_commits;
                    }
                    complete(ticket, ok ? "ok" : "error: the commit could not be written");
                });
            });
            return;
        }
        case verb::end:
        {
            uint32_t part = 0;
            if (!r.bytes(name, 255) || !r.u32(part))
                return answer("error: the command is cut off");
            const partition* p = local(name, static_cast<int32_t>(part));
            return answer(p ? std::to_string(readable_end(*p)) : "error: not led here");
        }
        case verb::consume:
        {
            uint32_t part = 0, count = 0;
            std::string from;
            if (!r.bytes(name, 255) || !r.u32(part) || !r.bytes(from, 64) || !r.u32(count))
                return answer("error: the command is cut off");
            if (std::string why; !runtime_may(acl_op::read, acl_resource::topic, name, why))
                return answer(why);
            partition* p = local(name, static_cast<int32_t>(part));
            const topic_meta* tm = m_topics.find(name);
            // A script asks whichever shard the channel gives it; the shard that leads the partition answers.
            if (!p && tm && part < tm->owners.size() && shard_of_owner(tm->owners[part]) != m_shard)
            {
                const uint64_t cookie = m_next_cookie++;
                m_relays[cookie] = ticket;
                if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), shard_of_owner(tm->owners[part])), std::string(payload)))
                {
                    m_relays.erase(cookie);
                    return answer("error: the shard leading the partition could not be reached");
                }
                return;
            }
            if (!p)
                return answer("error: partition " + std::to_string(part) + " of " + name + " is not led here");
            int64_t off = p->log->start();
            if (from == "latest")
                off = readable_end(*p);
            else if (from != "earliest" && !from.empty())
            {
                if (from.front() == '@')
                {
                    int64_t ts = 0;
                    std::from_chars(from.data() + 1, from.data() + from.size(), ts);
                    off = p->log->offset_for_time(ts);
                }
                else
                {
                    std::from_chars(from.data(), from.data() + from.size(), off);
                    off = std::clamp(off, p->log->start(), readable_end(*p));
                }
            }
            uint32_t wait_ms = 0, hold_ms = 0, flags = 0;
            if (r.left() >= 4)
                r.u32(wait_ms);
            if (r.left() >= 4)
                r.u32(hold_ms);
            // Bit 0: each record's headers after its value (the CLI's --print headers and --format json).
            if (r.left() >= 4)
                r.u32(flags);
            // A script's subscription asks again later for what its function would not take: answered no sooner.
            if (hold_ms > 0)
            {
                m_consume_waits.push_back({ticket, name, static_cast<int32_t>(part), off, count,
                                           wall::now_ms_coarse() + std::min<uint32_t>(hold_ms, 10000), true});
                return;
            }
            uint32_t n = 0;
            int64_t next = off;
            std::string out = consume_records(*p, off, count, n, next, flags & 1);
            // A script's subscription waits at the end for what comes next, up to ten seconds, which the channel's
            // parked deadline of thirty is well past.
            if (n == 0 && wait_ms > 0 && off >= readable_end(*p))
            {
                m_consume_waits.push_back({ticket, name, static_cast<int32_t>(part), off, count,
                                           wall::now_ms_coarse() + std::min<uint32_t>(wait_ms, 10000), false});
                return;
            }
            return answer(out);
        }
        case verb::streams_purge:
        {
            std::string topic, principal, host;
            uint32_t part = 0;
            uint64_t before = 0;
            if (!r.bytes(name, 255) || !r.bytes(topic, 255) || !r.u32(part) || !r.u64(before) ||
                !r.bytes(principal, 32767) || !r.bytes(host, 255))
                return answer("error: the command is cut off");
            return answer(streams_may_purge(name, topic, static_cast<int32_t>(part), static_cast<int64_t>(before),
                                            principal, host));
        }
        case verb::share_groups:
        {
            if (!r.bytes(name, 255))
                return answer("error: the command is cut off");
            return answer(share_listing(name));
        }
        case verb::groups:
        {
            std::string out;
            for (const auto& [id, g] : m_groups.all())
                if (g->kind == group_kind::consumer && g->cg)
                    out += id + " " + consumer_state_name(*g->cg) + " members=" + std::to_string(g->cg->members.size()) +
                           " epoch=" + std::to_string(g->cg->epoch) + " protocol=consumer\n";
                else
                    out += id + " " + group_state_name(g->state) + " members=" + std::to_string(g->members.size()) +
                           " generation=" + std::to_string(g->generation) + "\n";
            return answer(out);
        }
        case verb::group_show:
        {
            if (!r.bytes(name, 255))
                return answer("error: the command is cut off");
            const group* g = m_groups.find(name);
            if (!g)
                return answer("error: no group named " + name + " on this shard");
            std::string out;
            if (g->kind == group_kind::consumer && g->cg)
            {
                const consumer_group& cg = *g->cg;
                out = "group " + name + " " + consumer_state_name(cg) + " protocol consumer assignor " + cg.assignor +
                      " epoch " + std::to_string(cg.epoch) + "\n";
                for (const auto& [id, m] : cg.members)
                {
                    out += "  member " + id + " epoch " + std::to_string(m.static_left ? -2 : m.epoch) + " client " +
                           m.client_id + " host " + m.client_host + " partitions";
                    for (const auto& [t, ps] : m.assigned)
                        for (const int32_t p : ps)
                            if (const topic_meta* tm = m_topics.find(t))
                                out += " " + tm->name + "/" + std::to_string(p);
                    out += "\n";
                }
            }
            else
            {
                out = "group " + name + " " + group_state_name(g->state) + " protocol " + g->protocol_name +
                      " generation " + std::to_string(g->generation) + "\n";
                for (const auto& [id, m] : g->members)
                    out += "  member " + id + " client " + m.client_id + " host " + m.client_host + "\n";
            }
            for (const auto& [t, parts] : g->offsets)
                for (const auto& [pi, c] : parts)
                {
                    out += "  " + t + "/" + std::to_string(pi) + " committed " + std::to_string(c.offset);
                    if (partition* p = local(t, pi))
                        out += " end " + std::to_string(readable_end(*p)) + " lag " +
                               std::to_string(std::max<int64_t>(0, readable_end(*p) - c.offset));
                    out += "\n";
                }
            return answer(out);
        }
    }
    answer("error: no such stream command");
}

void stream_run::append_one(uint64_t ticket, partition& p, std::string_view key, bool key_null, std::string_view value,
                            std::string_view header_lines, bool value_null)
{
    append_one(p, key, key_null, value, header_lines, [this, ticket](std::string reply) { complete(ticket, reply); },
               value_null);
}

std::string stream_run::no_room_for(size_t bytes)
{
    if (m_disk_low)
        return "the disk under --dir has less than 256 MiB free";
    if (!m_owner.get_max_bytes() || m_total_bytes + bytes <= m_owner.get_max_bytes())
        return {};
    if (!m_full_said)
    {
        m_full_said = true;
        notify("stream.storage.full", "\"shard\":" + std::to_string(m_shard) + ",\"bytes\":" + std::to_string(m_total_bytes) +
                                          ",\"max_bytes\":" + std::to_string(m_owner.get_max_bytes()));
    }
    return "the stream holds its --max-bytes";
}

void stream_run::append_one(partition& p, std::string_view key, bool key_null, std::string_view value,
                            std::string_view header_lines, std::function<void(std::string)> answer, bool value_null)
{
    if (std::string why = no_room_for(key.size() + value.size() + header_lines.size() + seglog::batch_header); !why.empty())
    {
        answer("error: " + why);
        return;
    }
    std::vector<std::pair<std::string, std::string>> owned;
    for (size_t at = 0; at < header_lines.size();)
    {
        size_t nl = header_lines.find('\n', at);
        if (nl == std::string_view::npos)
            nl = header_lines.size();
        const std::string_view line = header_lines.substr(at, nl - at);
        at = nl + 1;
        const size_t eq = line.find('=');
        if (!line.empty())
            owned.emplace_back(std::string(line.substr(0, eq)),
                               eq == std::string_view::npos ? std::string() : std::string(line.substr(eq + 1)));
    }
    std::vector<std::pair<std::string_view, std::string_view>> hv(owned.begin(), owned.end());
    const int64_t now = wall::now_ms();
    seglog::batch_builder bb(now);
    bb.add(now, key, key_null, value, value_null, hv);
    seglog::log::appended a;
    // A topic whose compression.type names a codec has the stream's own batches written in it, as Kafka does.
    const topic_meta* tm = m_topics.find(p.topic);
    const seglog::codec c = tm ? built_codec(*tm) : seglog::codec::none;
    std::string built = c == seglog::codec::none ? bb.finish() : bb.finish_packed(c);
    const size_t built_bytes = built.size();
    if (!p.log->append_copy(std::move(built), now, a))
    {
        answer("error: " + p.topic + "/" + std::to_string(p.index) + " is offline: " + p.log->offline_why());
        return;
    }
    m_total_bytes += built_bytes;
    ++m_c.records_in;
    ++m_c.batches_in;
    const std::string done = std::to_string(p.index) + " " + std::to_string(a.base);
    const std::string topic = p.topic;
    const int32_t index = p.index;
    p.log->when_durable(a.last + 1, [this, answer = std::move(answer), done, topic, index](bool ok) {
        later([this, answer, done, topic, index, ok] {
            if (ok)
                if (partition* q = local(topic, index))
                    wake_fetches(*q);
            answer(ok ? done : "error: not durable");
        });
    });
}

void stream_run::publish(uint64_t ticket, std::string_view payload)
{
    auto* mgr = m_owner.get_runtime_manager();
    const auto answer = [&](std::string_view text) { complete(ticket, text); };
    socketley::bytes::reader r(payload);
    uint8_t v = 0;
    std::string topic, key, value, headers;
    bool key_null = false;
    if (!r.marker(command_prefix) || !r.u8(v) || !r.bytes(topic, 255) || !r.bytes(key, 1u << 20) || !r.flag(key_null) ||
        !r.bytes(value, m_owner.get_max_packet()) || !r.bytes(headers, 1u << 20))
        return answer("error: the record is cut off");
    bool value_null = false;
    if (r.left() > 0)
        r.flag(value_null);
    if (std::string why; !runtime_may(acl_op::write, acl_resource::topic, topic, why))
        return answer(why);
    const auto relay = [&](uint32_t shard, std::string body) {
        const uint64_t cookie = m_next_cookie++;
        m_relays[cookie] = ticket;
        if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), shard), std::move(body)))
        {
            m_relays.erase(cookie);
            answer("error: the shard leading the partition could not be reached");
        }
    };
    const topic_meta* t = m_topics.find(topic);
    if (!t)
    {
        const bool own = topic.starts_with("socketley.") || m_owner.get_auto_create();
        if (!own)
            return answer("error: no topic named " + topic + " (made on first use only with --auto-create)");
        // Only shard 0 makes topics; another passes the record to it.
        if (m_shard != 0)
            return relay(0, std::string(payload));
        std::string why;
        // The daemon's tables of runtimes and alerts keep the newest record of each: compacted.
        topic_configs configs;
        if (topic == "socketley.runtimes" || topic == "socketley.alerts")
            configs["cleanup.policy"] = "compact";
        if (create_topic(topic, -1, configs, false, why) != err::none)
            return answer("error: " + why);
        t = m_topics.find(topic);
        if (!t)
            return answer("error: " + topic + " could not be made");
    }
    if (t->internal || t->owners.empty())
        return answer("error: " + topic + " is the broker's own");
    const auto n = static_cast<uint32_t>(t->owners.size());
    const uint32_t part = key_null ? static_cast<uint32_t>(m_round_robin++ % n) : partition_for_key(key, n);
    const uint32_t owner = shard_of_owner(t->owners[part]);
    if (owner != m_shard)
    {
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::produce));
        w.bytes(topic);
        w.u32(part);
        w.bytes(key);
        w.flag(key_null);
        w.bytes(value);
        w.bytes(headers);
        if (value_null)
            w.flag(true);
        return relay(owner, w.take());
    }
    partition* p = local(topic, static_cast<int32_t>(part));
    if (dir_moving(topic, static_cast<int32_t>(part)))
        return answer("error: partition " + std::to_string(part) + " of " + topic + " " + std::string(dir_moving_reply));
    if (!p)
        return answer("error: partition " + std::to_string(part) + " of " + topic + " is not open here");
    append_one(ticket, *p, key, key_null, value, headers, value_null);
}

// ─── stats ──────────────────────────────────────────────────────────────────

std::string stream_run::stats() const
{
    namespace st = socketley::stats_text;
    std::string out;
    // The partitions' figures as the tick's last walk found them, at most a second old.
    const size_t parts = m_walked.parts, segments = m_walked.segments, offline = m_walked.offline;
    const uint64_t log_bytes = m_walked.log_bytes, cold = m_walked.cold, room = m_walked.room;
    st::put(out, "topics", m_topics.all().size());
    st::put(out, "partitions_leader", parts);
    st::put(out, "partitions_offline", offline);
    st::put(out, "log_segments", segments);
    st::put(out, "log_bytes", log_bytes);
    st::put(out, "log_room_bytes", room);
    st::put(out, "log_rooms", m_ring.rooms);
    st::put(out, "log_rooms_skipped", m_ring.rooms_skipped);
    st::put(out, "log_dirty_bytes", m_ring.dirty_out);
    st::put(out, "log_dirty_limit", m_ring.dirty_limit);
    st::put(out, "log_writebacks", m_ring.writebacks);
    st::put(out, "log_dirty_waits", m_ring.dirty_waits);
    st::put(out, "log_write_rate", m_ring.write_rate());
    st::put(out, "log_stream_write_rate", m_ring.owner_rate());
    st::put(out, "log_inline_writes", m_ring.inline_writes);
    st::put(out, "log_ring_writes", m_ring.ring_writes);
    st::put(out, "log_slow_inline", m_ring.slow_inline);
    // The spells this shard's disk gate gave the ring (shared/loop/inline_gate.h), for every writer on it.
    st::put(out, "disk_gate_spells", m_ring.loop().disk_gate().spells());
    st::put(out, "groups", m_groups.all().size());
    // The groups this shard coordinates, every partition they committed for, as of the last few seconds.
    st::put(out, "consumer_lag_sum", m_lag_sum);
    st::put(out, "consumer_lag_max", m_lag_max);
    st::put(out, "consumer_lag_partitions", m_lag_partitions);
    st::put(out, "requests", m_c.requests);
    st::put(out, "records_in", m_c.records_in);
    st::put(out, "batches_in", m_c.batches_in);
    st::put(out, "zero_copy_bytes", m_c.zero_copy_bytes);
    if (m_one_broker)
    {
        st::put(out, "relayed_requests", m_c.relayed_requests);
        st::put(out, "relayed_bytes", m_c.relayed_bytes);
    }
    uint64_t delivered = 0, retried = 0, dead = 0;
    for (const auto& n : m_route_counts)
    {
        delivered += n.delivered;
        retried += n.retried;
        dead += n.dead;
    }
    st::put(out, "routes", m_routes.size());
    st::put(out, "cdc_topics", m_cdc.size());
    st::put(out, "cdc_records", m_cdc_records);
    st::put(out, "bucket_source_topics", m_bucket_sources.size());
    st::put(out, "route_delivered", delivered);
    st::put(out, "route_retried", retried);
    st::put(out, "route_dead_letters", dead);
    st::put(out, "transform_records", m_tx_done);
    st::put(out, "transform_dropped", m_tx_dropped);
    st::put(out, "transform_failed", m_tx_failed);
    for (size_t i = 0; i < m_route_counts.size(); ++i)
    {
        const std::string n = std::to_string(i + 1);
        st::put(out, "route_delivered." + n, m_route_counts[i].delivered);
        st::put(out, "route_failed." + n, m_route_counts[i].retried);
        st::put(out, "route_dlq." + n, m_route_counts[i].dead);
    }
    // A fleet's replica of a stream cluster serves once every replica this node holds is in its partition's in-sync
    // set; said by the shard that keeps the controller, so the shards' figures added up are this one.
    if (m_cluster && m_shard == 0)
    {
        size_t behind = 0;
        for (const auto& [name, t] : m_topics.all())
            for (size_t i = 0; i < t.owners.size(); ++i)
            {
                const auto isr = isr_of(t, i);
                for (const int32_t r : replicas_of(t, i))
                    behind += led_on_this_node(r) && std::find(isr.begin(), isr.end(), r) == isr.end() ? 1 : 0;
            }
        st::put(out, "replicas_out_of_sync", behind);
        st::put(out, "cluster_ready", behind == 0 ? 1 : 0);
    }
    st::put(out, "streams_purge_asks", m_c.streams_purge_asks);
    st::put(out, "throttled", m_c.throttled);
    st::put(out, "throttle_ms", m_c.throttle_ms);
    st::put(out, "copied_bytes", m_c.copied_bytes);
    st::put(out, "cold_reads", cold);
    st::put(out, "fsyncs", m_ring.fsyncs);
    st::put(out, "storage_errors", m_ring.write_errors);
    st::put(out, "duplicate_batches", m_c.duplicates);
    st::put(out, "txn_implicit_adds", m_c.txn_implicit_adds);
    st::put(out, "scrub_segments", m_scrub.segments);
    st::put(out, "scrub_bytes", m_scrub.bytes);
    st::put(out, "scrub_errors", m_scrub.errors);
    st::put(out, "transactions_open",
            static_cast<uint64_t>(std::count_if(m_txns.begin(), m_txns.end(),
                                                [](const auto& kv) { return kv.second.state == txn::status::ongoing; })));
    st::put(out, "transactions_committed", m_txn_committed);
    if (m_mirror)
    {
        st::put(out, "mirror_lag_records", m_mirror->lag());
        st::put(out, "mirror_bytes", m_mirror->bytes);
        st::put(out, "mirror_failures", m_mirror->failures);
        st::put(out, "mirror_offsets_carried", m_mirror->offsets_carried);
        st::put(out, "mirror_checkpoints_carried", m_mirror->checkpoints_carried);
    }
    if (m_tier)
    {
        st::put(out, "tier_uploaded_bytes", m_tier->uploaded_bytes);
        st::put(out, "tier_upload_failures", m_tier->upload_failures);
        st::put(out, "tier_backlog_segments", m_tier->backlog());
        st::put(out, "tier_reads", m_tier->reads);
        st::put(out, "tier_cache_bytes", m_tier->cache_bytes);
    }
    st::put(out, "transactions_aborted", m_txn_aborted);
    st::put(out, "produce_pipelined", m_c.produce_pipelined);
    st::put(out, "auth_failures", m_c.auth_failed);
    st::put(out, "offset_commits", m_c.offset_commits);
    st::put(out, "fetch_waits", m_c.fetch_waits);
    st::put(out, "rebalances", m_groups.rebalances);
    st::put(out, "compaction_runs", m_compactions);
    st::put(out, "compaction_bytes", m_compacted_bytes);
    st::put(out, "recovered_torn_bytes", m_c.torn_bytes);
    st::put(out, "connections", conn_count());
    st::put(out, "fetch_sessions", m_sessions.size());
    if (m_amqp)
    {
        st::put(out, "amqp_connections", m_amqp->size());
        st::put(out, "amqp_channels", m_amqp->channel_count());
        st::put(out, "amqp_queues", m_amqp->queue_count());
        st::put(out, "amqp_published", m_amqp->published);
        st::put(out, "amqp_delivered", m_amqp->delivered);
        st::put(out, "amqp_acknowledged", m_amqp->acknowledged);
        st::put(out, "amqp_dead_lettered", m_amqp->dead_lettered);
        st::put(out, "amqp_returned", m_amqp->returned);
        st::put(out, "amqp_refused", m_amqp->refused);
    }
    st::put(out, "fetch_waiting", m_parked.size());
    st::put(out, "disk_free_bytes", m_disk_free);
    st::put(out, "acl_denied", m_acl_denied);
    st::put(out, "producers", m_walked.producers);
    for (const auto& [mech, n] : m_auth_failed_by)
        st::put(out, "auth_failed." + mech, n);
    // The labelled families (metric_catalog's prefixed fields): by API, by API and code, by topic, by group.
    namespace mc = socketley::metric_catalog;
    for (const auto& s : k::api_specs)
        if (s.key >= 0 && s.key < 128 && m_api_requests[static_cast<size_t>(s.key)])
            st::put(out, std::string("api_requests.") + s.name, m_api_requests[static_cast<size_t>(s.key)]);
    for (const auto& [kc, n] : m_api_errors)
    {
        const auto api = static_cast<int16_t>(kc >> 16);
        const char* name = "Unknown";
        for (const auto& s : k::api_specs)
            if (s.key == api)
                name = s.name;
        st::put(out, std::string("api_errors.") + name + "/" + std::to_string(static_cast<int16_t>(kc & 0xffff)), n);
    }
    for (const auto& [tname, bytes] : m_walked.sizes)
        st::put(out, "topic_size." + mc::encode_label_value(tname), bytes);
    for (const auto& [tname, io] : m_topic_bytes)
    {
        if (io.first)
            st::put(out, "topic_bytes_in." + mc::encode_label_value(tname), io.first);
        if (io.second)
            st::put(out, "topic_bytes_out." + mc::encode_label_value(tname), io.second);
    }
    for (const auto& [gid, g] : m_groups.all())
        st::put(out, "group_members." + mc::encode_label_value(gid),
                g->kind == group_kind::consumer && g->cg ? g->cg->members.size() : g->members.size());
    for (const auto& [gt, lag] : m_lag_by)
        st::put(out, "group_lag." + mc::encode_label_value(gt.first) + "/" + mc::encode_label_value(gt.second), lag);
    // The most a partition of each group and topic is behind in record time, whole seconds.
    std::map<std::pair<std::string, std::string>, int64_t> lag_s;
    for (const auto& [k, ms] : m_lag_ms)
    {
        auto& v = lag_s[{std::get<0>(k), std::get<1>(k)}];
        v = std::max(v, ms / 1000);
    }
    for (const auto& [gt, s] : lag_s)
        st::put(out, "group_lag_seconds." + mc::encode_label_value(gt.first) + "/" + mc::encode_label_value(gt.second),
                static_cast<uint64_t>(s));
    return out;
}

}   // namespace socketley::stream
