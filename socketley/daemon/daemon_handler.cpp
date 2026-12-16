#include "daemon_handler.h"
#include "cluster_reconciler.h"
#include "raft_host.h"
#include "flag_handlers.h"
#include "import_apply.h"
#include "type_manifest.h"
#include "../shared/runtime/command_usage.h"
#include "../shared/util/random_id.h"
#include "../shared/runtime/type_registry.h"
#include "../shared/runtime/stats_text.h"
#include "../shared/util/civil_time.h"
#include "../shared/loop/event_loop.h"
#include "../shared/net/scoped_fd.h"
#include "../shared/runtime/process_identity.h"
#include "../shared/runtime/runtime_manager.h"
#include "../shared/runtime/runtime_definitions.h"
#include "../shared/util/time_format.h"
#include "../shared/persist/state_persistence.h"
#include "../shared/net/fast_lo.h"
#include "../cli/runtime_type_parser.h"
#include "../cli/command_hashing.h"
#include "../runtime/cache/cache_instance.h"
#include "../runtime/storage/fs_shares.h"
#include "../runtime/storage/storage_instance.h"
#include "../runtime/dns/dns_instance.h"
#include "../runtime/sync/sync_instance.h"
#include "../runtime/idp/idp_kerberos.h"
#include "../runtime/idp/idp_instance.h"
#include "../runtime/idp/idp_ssh_certs.h"
#include "../runtime/tunnel/tunnel_instance.h"
#include "../runtime/tunnel/tunnel_registry.h"
#include "../shared/http/request_auth.h"
#include "../shared/net/mesh_whois.h"
#include "../runtime/db/db_instance.h"
#include "../runtime/metrics/metrics_instance.h"
#include "../runtime/mcp/mcp_instance.h"
#include "../runtime/web/web_instance.h"
#include "../runtime/stream/stream_instance.h"
#include "../runtime/search/search_instance.h"
#include "../runtime/mesh/mesh_instance.h"
#include "../runtime/sql/sql_instance.h"
#include "../runtime/shield/shield_instance.h"
#include "../shared/net/shield_link.h"
#include "../shared/ipc/call_markers.h"
#include "../shared/json/json_doc.h"
#include "../shared/json/json_escape.h"
#include "../shared/ipc/stream_command.h"
#include "../shared/util/duration_parse.h"
#include "../shared/persist/replaced_file.h"
#include "../shared/persist/read_file.h"
#include "../runtime/metrics/metrics_query.h"
#include "../shared/http/url.h"
#include "../shared/util/wall_clock.h"
#include "series_feed.h"
#include "../shared/ipc/mqtt_command.h"
#include "../shared/util/base64.h"
#include "../runtime/mqtt/mqtt_instance.h"
#include "../runtime/mail/mail_instance.h"
#include "../shared/ipc/mail_command.h"
#include "../runtime/db/db_log.h"
#include "../runtime/db/db_store.h"
#include "../shared/lua/db_call.h"
#include "../shared/lua/search_call.h"
#include "../runtime/idp/idp_run.h"
#include "../shared/storage/storage_rpc.h"
#include "../shared/net/dns_feed.h"
#include "../shared/runtime/runtime_names.h"
#include "../shared/crypto/cert_keeper.h"
#include "../shared/runtime/entrance_cert.h"
#include "../runtime/dns/dns_zone.h"
#include "../shared/dns/wire.h"
#include "../shared/util/proc_stat.h"
#include "../shared/ipc/one_command.h"
#include "../shared/util/settings.h"
#include "runtime_schema.h"
#include <sys/stat.h>

static void publish_dns_names(runtime_manager& manager);

// Why `rt`'s names may not stand beside every other runtime's (runtime_names.h), empty when they may; a plan stands
// for the runtime `instead_of`, whose names it would take over.
static std::string names_refusal(runtime_manager& manager, const runtime_instance& rt, std::string_view instead_of = {})
{
    std::shared_lock lock(manager.mutex);
    std::vector<const runtime_instance*> others;
    for (const auto& [name, inst] : manager.list())
        if (instead_of.empty() || name != instead_of)
            others.push_back(inst.get());
    return runtime_names::refusal(rt, others);
}
#include "../runtime/server/server_instance.h"
#include "../runtime/client/client_instance.h"
#include "../runtime/proxy/proxy_instance.h"
#include "../shared/cluster/cluster_discovery.h"
#include "../shared/ipc/daemon_client.h"
#include "../cli/cli.h"
#include "../shared/crypto/tls_context.h"
#include "../shared/persist/paths.h"
#include "../shared/net/unix_listener.h"
#include "../shared/net/endpoint_table.h"
#include "../shared/ipc/worker_protocol.h"
#include <shared_mutex>
#include "../shared/runtime/runtime_config_apply.h"
#include "../shared/ipc/exit_bound.h"
#include "../shared/persist/appending_file.h"
#include "../shared/ipc/ipc_framing.h"
#include "../shared/ipc/shard_target.h"
#include <sys/resource.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include "../shared/lua/lua_context.h"
#include "proxy_supervisor.h"

#include <unistd.h>
#include <cerrno>
#include <cstring>
#include "../shared/loop/blocking_write.h"
#include "../shared/util/ascii.h"
#include <charconv>
#include <cstdio>
#include <chrono>
#include <optional>
#include <algorithm>
#include <cctype>
#include <grp.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "../shared/runtime/name_glob.h"
#include <iomanip>
#include <sstream>
#include <iostream>
#include <filesystem>
#include <sys/wait.h>
#include <spawn.h>
#include <fcntl.h>
#include "../shared/crypto/file_digest.h"
#include "../shared/net/dns_client.h"
#include "../shared/util/version.h"
#include <sys/syscall.h>
#include <poll.h>
#include <csignal>
#include "../shared/util/logging.h"
#include "../shared/json/json_escape.h"
#include "../shared/util/number_parse.h"
#include "../shared/util/transparent_string.h"
#include "../shared/util/image_trim.h"

// Two seconds is the backstop for a worker that has wedged, not a budget the
// normal path spends -- a child reports in 17-22 ms -- and it is one budget
// per command rather than per runtime, because every child is forked before
// any is waited on.
namespace
{
constexpr auto worker_startup_bound = std::chrono::milliseconds(2000);
}

std::string daemon_handler::socket_path = "/tmp/socketley.sock";
std::string daemon_handler::daemons_dir;
bool        daemon_handler::system_socket = false;

// A column is as wide as its widest value plus a gap, never narrower than its
// heading: TYPE was a fixed eight and a registered type's name is arbitrary, so
// `mdid_store` ran into PORT and left a row nothing could split into fields.
static int col_width(int base, size_t longest)
{
    return static_cast<int>(std::max(static_cast<size_t>(base), longest + 2));
}

// A daemon whose parent has not reaped it answers kill(pid, 0) and is counted
// live by it, so the state is read as well; over-reporting a daemon that is a
// corpse is the failure this hint exists to prevent, in miniature.
static bool is_zombie(pid_t pid)
{
    socketley::proc_stat st;
    return socketley::read_proc_stat(pid, st) && st.state == 'Z';
}

// A second daemon is invisible from inside the first: SOCKETLEY_SOCKET moves
// the socket and the state directory together, so `ls` answers for whichever
// one the environment points at and never says which.
static std::string daemon_hint()
{
    if (daemon_handler::daemons_dir.empty())
        return {};

    int live = 0;
    std::error_code ec;
    for (const auto& e :
         std::filesystem::directory_iterator(daemon_handler::daemons_dir, ec))
    {
        if (e.path().extension() != ".daemon")
            continue;
        const std::string stem = e.path().stem().string();
        long pid = 0;
        const auto* end = stem.data() + stem.size();
        if (std::from_chars(stem.data(), end, pid).ptr != end || pid <= 0)
            continue;
        // The pid decides, not the file: a daemon killed outright leaves its
        // own behind, and EPERM is another user's live daemon.
        if (::kill(static_cast<pid_t>(pid), 0) == 0 || errno == EPERM)
            if (!is_zombie(static_cast<pid_t>(pid)))
                ++live;
    }

    // One daemon is the ordinary case and needs no line about it; the hint is
    // for the day the answer came from a daemon the operator forgot about.
    if (live < 2)
        return {};

    return "\n" + std::to_string(live) + " daemons are running; this is pid " +
           std::to_string(::getpid()) + " on " + daemon_handler::socket_path +
           " -- `socketley daemons` lists them all\n";
}

// Why this runtime's TLS configuration cannot be honoured, repeated wherever a
// runtime goes live because a state file written before the parse gate existed
// would otherwise bring up a cleartext listener `inspect` calls encrypted.
static std::string instance_tls_refusal(const runtime_instance* inst);

static std::string instance_tls_refusal(const runtime_instance* inst)
{
    if (!inst)
        return {};

    std::string_view mesh_ca, mesh_cert, mesh_key;
    inst->get_mesh_tls_paths(mesh_ca, mesh_cert, mesh_key);

    return tls_config_refusal(inst->get_type(),
                              inst->get_tls(), inst->is_udp(), inst->get_cert_path(),
                              inst->get_key_path(), inst->get_ca_path(),
                              mesh_ca, mesh_cert, mesh_key,
                              socketley::net::outside_mesh(inst->get_replication_target()));
}

// Why this runtime's shard count cannot be honoured, asked of the instance,
// since a scripted server is no longer refused and there is nothing left for
// flag order to change.
static std::string instance_shards_refusal(const runtime_instance* inst)
{
    if (!inst)
        return {};

    return shards_config_refusal(inst->get_type(),
                                 inst->get_shards());
}

// Why a cache's persistence pair cannot be honoured, judged as a set because
// --persistent may be typed on either side of --persistent-interval.
static std::string instance_cache_persist_refusal(const runtime_instance* inst)
{
    if (!inst || inst->get_type() != runtime_cache)
        return {};

    const auto* cache = static_cast<const cache_instance*>(inst);
    if (cache->get_persist_interval() > 0 && cache->get_persistent().empty())
        return "--persistent-interval needs --persistent: the interval says how "
               "often the journal beside that file reaches the disk, and "
               "without the file there is nothing to journal beside\n";
    return {};
}

// Why this server's --mode and the three flags that only mean something in
// some of its answers cannot be honoured together.  The rule itself lives in
// server_instance.h beside the enums it is about, and start() asks the same
// question through config_refusal(), so a state file reaches it too; this
// wrapper exists only so a command can refuse BEFORE storing anything.
static std::string instance_server_mode_refusal(const runtime_instance* inst)
{
    if (!inst)
        return {};
    if (std::string msg = inst->config_refusal(); !msg.empty())
        return msg;
    // A sync whose directory holds the storage it carries to, or lies in it, would carry each object it wrote back
    // into the same storage, without end; the daemon is the one place that knows both directories.
    runtime_manager* mgr = inst->get_runtime_manager();
    if (inst->get_type() != runtime_sync || !mgr)
        return {};
    const auto* sy = static_cast<const sync_instance*>(inst);
    for (const auto& entry : sy->storage_targets())
    {
        sync_target_spec spec;
        std::string why;
        if (!parse_sync_target(entry, spec, why) || spec.runtime.empty())
            continue;
        const runtime_instance* rt = mgr->get(spec.runtime);
        if (!rt || rt->get_type() != runtime_storage)
            continue;
        // Reached by its name the storage is spoken to in plain HTTP at 127.0.0.1, which a TLS port does not answer.
        if (rt->get_tls())
            return "sync: " + spec.runtime + " serves TLS itself, so it is named by its URL, as in https://<its host>:" +
                   std::to_string(rt->get_port()) + "/" + spec.bucket + "\n";
        std::error_code ec;
        const std::string data =
            std::filesystem::weakly_canonical(std::string(static_cast<const storage_instance*>(rt)->get_dir()), ec)
                .string() + "/";
        const std::string mine = std::filesystem::weakly_canonical(std::string(sy->get_dir()), ec).string() + "/";
        if (data.starts_with(mine) || mine.starts_with(data))
            return "sync: --dir " + std::string(sy->get_dir()) + " and the directory of " + spec.runtime +
                   " lie one in the other, so every object carried would be carried again\n";
    }
    return {};
}

// Where the first line of what a connection has sent ends, searched from where the last search stopped.
// The flag whose word holds a control character, which no value has a use for and a line of another program's ends at; --instructions alone may hold line breaks.
static std::string control_refusal(const parsed_args& pa, size_t first)
{
    for (size_t i = first; i < pa.count; ++i)
    {
        const bool text = i > first && pa.args[i - 1] == "--instructions";
        for (const unsigned char c : pa.args[i])
            if ((c < 0x20 && !(text && c == '\n')) || c == 0x7f)
            {
                const bool value = i > first && !pa.args[i].starts_with('-');
                return socketley::ascii::printable(pa.args[value ? i - 1 : i]) +
                       ": a flag and its value hold no control character, a line break or an escape among them\n";
            }
    }
    return {};
}

// The field of an import's document whose text holds a control character, written out or escaped; "instructions" may hold line breaks.
static std::string control_field(std::string_view doc)
{
    std::string key, word;
    for (size_t i = 0; i < doc.size(); ++i)
    {
        if (doc[i] != '"')
            continue;
        word.clear();
        bool control = false, breaks_only = true;
        for (++i; i < doc.size() && doc[i] != '"'; ++i)
        {
            const unsigned char c = static_cast<unsigned char>(doc[i]);
            if (c < 0x20 || c == 0x7f)
                control = true, breaks_only = breaks_only && c == '\n';
            if (c != '\\' || i + 1 >= doc.size())
            {
                word += doc[i];
                continue;
            }
            const char e = doc[++i];
            if (e == 'n')
                control = true;
            else if (e == 'r' || e == 't' || e == 'b' || e == 'f')
                control = true, breaks_only = false;
            else if (e == 'u' && i + 4 < doc.size())
            {
                unsigned v = 0;
                std::from_chars(doc.data() + i + 1, doc.data() + i + 5, v, 16);
                if (v < 0x20 || v == 0x7f)
                    control = true, breaks_only = breaks_only && v == '\n';
                i += 4;
            }
            word += e;
        }
        size_t after = i + 1;
        while (after < doc.size() && std::isspace(static_cast<unsigned char>(doc[after])))
            ++after;
        if (after < doc.size() && doc[after] == ':')
        {
            if (control)
                return socketley::ascii::printable(word);
            key = word;
        }
        else if (control && !(key == "instructions" && breaks_only))
            return key;
    }
    return {};
}

static size_t line_end(ipc_connection* conn)
{
    const size_t pos = conn->partial.find('\n', std::min(conn->scanned, conn->partial.size()));
    conn->scanned = pos == std::string::npos ? conn->partial.size() : 0;
    return pos;
}

// Who is on the other end of this connection, or 0 when the socket cannot say.
static pid_t peer_pid(int conn_fd)
{
    struct ucred cred{};
    socklen_t    len = sizeof(cred);
    if (conn_fd < 0 ||
        ::getsockopt(conn_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0)
        return 0;
    return cred.pid;
}

// The pid `attach --pid` names has to belong to the caller, judged from
// SO_PEERCRED against the owner of /proc/<pid>, because the packaged socket is
// group-readable and the daemon would otherwise lend out a privilege it was
// never asked to lend.
static std::string attach_pid_refusal(int conn_fd, pid_t pid)
{
    if (pid <= 0)
        return {};

    struct ucred cred{};
    socklen_t    len = sizeof(cred);
    if (conn_fd < 0 ||
        ::getsockopt(conn_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0)
    {
        // No credentials means no way to judge on the path that decides who
        // may be signalled, so refusing is the answer that cannot be wrong in
        // the direction that matters.
        return "could not establish who is asking, so --pid was not accepted\n";
    }

    if (cred.uid == 0)
        return {};

    struct stat st{};
    const std::string proc = "/proc/" + std::to_string(static_cast<long long>(pid));
    if (::stat(proc.c_str(), &st) < 0)
        return "no process " + std::to_string(static_cast<long long>(pid)) +
               " to attach to\n";

    if (st.st_uid != cred.uid)
        return "process " + std::to_string(static_cast<long long>(pid)) +
               " belongs to another user, so --pid was refused\n"
               "  The daemon signals this pid when the runtime is stopped, and "
               "it will not do that\n"
               "  on behalf of a caller who could not signal it themselves.\n";

    return {};
}

// cout is borrowed for the length of a command and given back, because every
// parser reports its refusals there and there is the daemon's stdout -- safe
// on this thread, which is the only one that writes cout.
namespace
{

class cout_to_reply
{
public:
    explicit cout_to_reply(ipc_connection* conn)
        : m_conn(conn), m_saved(std::cout.rdbuf(m_buf.rdbuf())) {}

    ~cout_to_reply()
    {
        std::cout.rdbuf(m_saved);
        std::string text = m_buf.str();
        if (text.empty())
            return;
        // No connection means the command came from somewhere with no reply
        // channel, which keeps the old behaviour rather than losing the text
        // entirely.
        if (m_conn) m_conn->write_buf += text;
        else        std::cout << text;
    }

    cout_to_reply(const cout_to_reply&) = delete;
    cout_to_reply& operator=(const cout_to_reply&) = delete;

private:
    ipc_connection*   m_conn;
    std::ostringstream m_buf;
    std::streambuf*   m_saved;
};

// A running runtime shows how long it has been up and every other state shows
// its name, because printing an uptime for a runtime that never came up makes
// a failed one look healthy.
std::string state_text(const runtime_instance* inst)
{
    switch (inst->get_state())
    {
        case runtime_created: return "Created";
        case runtime_running:
        {
            std::string up = format_uptime(inst->get_start_time());
            // Said in the default column and not behind a flag, because the
            // reading it corrects -- a long uptime on a runtime that has lost
            // everything it held -- is the one an operator trusts.
            if (const unsigned r = inst->restart_count(); r > 0)
                up += " (" + std::to_string(r) + (r == 1 ? " restart)" : " restarts)");
            // Said last so it is the end of the line an operator reads, and
            // never instead of the uptime: the process is up, and that is the
            // whole point of the warning.
            if (inst->is_unresponsive())
                up += " NOT RESPONDING";
            return up;
        }
        case runtime_stopped: return "Stopped";
        case runtime_failed:  return "Failed";
        default:              return "Unknown";
    }
}

// The state, and a marker on a replica the cluster placed here, which `ls` must not show as a runtime an operator made.
std::string state_column(const runtime_instance* inst)
{
    std::string s = state_text(inst);
    // A worker that crashed on the last stop, which the stop's own answer could not say.
    if (!inst->stop_exit().empty())
        s += " (last stop: " + inst->stop_exit() + ")";
    // What a running runtime says of itself in its figures' note: lines, such as a shield whose XDP is off.
    if (inst->get_state() == runtime_running)
    {
        const std::string detail = inst->stat_detail_snapshot();
        for (size_t at = detail.rfind("note:", 0) == 0 ? 0 : detail.find("\nnote:"); at != std::string::npos;
             at = detail.find("\nnote:", at + 1))
        {
            const size_t from = (detail[at] == '\n' ? at + 1 : at) + 5;
            const std::string note = detail.substr(from, detail.find('\n', from) - from);
            // An idle worker's figures date from its last event, so a shield that started after it is looked at here.
            struct stat st{};
            if (const std::string_view sh = inst->get_shield();
                !sh.empty() && note.starts_with("shield ") && note.ends_with(" is not running, so nothing is refused") &&
                ::stat(socketley::shield::bans_path(sh).c_str(), &st) == 0)
                continue;
            s += " (" + note + ")";
        }
    }
    return inst->is_cluster_owned() ? s + " [cluster]" : s;
}

// The same thing for the machine-readable form.
const char* state_json(runtime_state s)
{
    switch (s)
    {
        case runtime_created: return "created";
        case runtime_running: return "running";
        case runtime_stopped: return "stopped";
        case runtime_failed:  return "failed";
        default:              return "unknown";
    }
}

}   // namespace

daemon_handler::daemon_handler(runtime_manager& manager, event_loop& loop)
    : m_manager(manager), m_loop(loop), m_fio(loop, this), m_alert_out(loop, m_fio, this, "alerts"), m_listen_fd(-1)
{
    std::memset(&m_accept_addr, 0, sizeof(m_accept_addr));
    m_accept_addrlen = sizeof(m_accept_addr);
    m_accept_req = { this, nullptr, -1, 0, op_accept };

    // The map rides publish_endpoints() rather than growing a second list of
    // call sites, because both tables are stale at exactly the same moments;
    // the periodic push carries the connection counts, which move with no
    // event at all.
    m_manager.set_endpoint_sink([this](const endpoint_table& tbl)
                                {
                                    publish_endpoints_to_workers(tbl);
                                    publish_runtime_map_to_workers();
                                });

    // And every published message, for the same reason: a worker's subscribers
    // are not reachable by calling into an instance, so the manager hands them
    // over here instead of walking a map it cannot find them in.
    m_manager.set_publish_sink([this](std::string_view cache_name,
                                      std::string_view channel,
                                      std::string_view message)
                               { publish_to_workers(cache_name, channel, message); });

    // And a message addressed to one named runtime whose connections are in a
    // worker, given to the manager so socketley.send() gets the route
    // cmd_send() reaches by hand.
    m_manager.set_deliver_sink([this](std::string_view name,
                                      std::string_view message)
                               { return deliver_to_worker(name, message); });

    // And the moment before a runtime leaves the map, so a caller with only
    // the manager cannot free a placeholder out from under its supervisor.
    m_manager.set_worker_release_sink([this] { reconcile_proxy_workers(); });
    // And the wait for a started runtime's workers, so a script's start answers as late as the CLI's does.
    m_manager.set_worker_await_sink([this](std::string_view name) {
        // A worker still exiting holds the fork back, and a script's start cannot be parked as the CLI's is, so it
        // is waited out here within the bound and the fork made at once.
        const std::string held(name);
        for (const auto until = std::chrono::steady_clock::now() + worker_startup_bound;
             m_spawn_waiting.contains(held) && std::chrono::steady_clock::now() < until;)
        {
            if (::poll(nullptr, 0, 10) < 0) {}
            reconcile_proxy_workers();
        }
        if (m_spawn_waiting.contains(held))
            return "runtime " + held + " is not serving yet: its previous worker has not exited; it starts once it has";
        std::string out;
        if (await_worker_startup(name, out, std::chrono::steady_clock::now() + worker_startup_bound) == 0)
            return std::string();
        while (!out.empty() && out.back() == '\n')
            out.pop_back();
        return out.empty() ? "runtime " + std::string(name) + " could not start (the reason is in the daemon log)" : out;
    });

    // And who answers for one shard, because only this side knows a name is N
    // processes and can register the qualified entries.
    m_manager.set_shard_sink_publisher([this](request_channel& ch)
                                       { publish_shard_sinks(ch); });

    // And a routing verb aimed at a runtime this process does not hold, as a
    // pointer rather than a lambda because the sink is an interface with two
    // contracts.
    m_manager.set_route_sink(this);

    // And a cluster event for the runtimes this process does not hold, which
    // is all of them, because dispatch_cluster_events reaches for a
    // lua_context a placeholder does not have.
    m_manager.set_cluster_event_sink(
        [this](const cluster_ev_wire& w)
        {
            const std::string payload = worker_proto::encode_cluster_event(w);
            for (auto& entry : m_proxy_workers)
            {
                // Every shard, because a cluster event is about the cluster
                // and telling only shard 0 would run on_group_change in one of
                // four identical interpreters.
                for (auto& sup : entry.second)
                    if (sup)
                        sup->send_cluster_event(payload);
            }
        });
}

// Every shard of every sharded runtime under `name#index`, rebuilt wholesale
// so a retired supervisor is not still reachable, with the index being the
// position in the vector -- and meshing N shards needs N(N-1) descriptors at
// once, answered from RLIMIT_NOFILE and said out loud when it refuses.
bool daemon_handler::mesh_fits(size_t shards) const
{
    // The measurement control, so the mesh and the relay differ in the route
    // alone rather than in the build.
    if (socketley::settings::flag("SOCKETLEY_NO_SHARD_MESH", false))
    {
        LOG_INFO("shard mesh disabled by SOCKETLEY_NO_SHARD_MESH; shards relay "
                 "through the daemon");
        return false;
    }

    struct rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) != 0)
        return false;               // cannot tell, so do not spend descriptors

    const uint64_t need   = static_cast<uint64_t>(shards) * (shards - 1);
    const uint64_t budget = (rl.rlim_cur == RLIM_INFINITY)
                          ? need                      // no limit to run into
                          : (static_cast<uint64_t>(rl.rlim_cur) / 2);
    const uint64_t headroom = 256;

    if (need + headroom <= budget)
        return true;

    LOG_WARN(("the shard mesh needs " + std::to_string(need)
              + " descriptors for " + std::to_string(shards)
              + " shards and the open-file limit leaves room for "
              + std::to_string(budget > headroom ? budget - headroom : 0)
              + "; this runtime's shards will relay through the daemon instead")
             .c_str());
    return false;
}

void daemon_handler::rewire_shard(const std::string& name, proxy_supervisor* restarting)
{
    const auto it = m_proxy_workers.find(name);
    if (it == m_proxy_workers.end() || !restarting || !restarting->meshed())
        return;
    const auto& shards = it->second;
    const uint32_t me = restarting->shard_index();
    if (me >= shards.size() || shards[me].get() != restarting || !mesh_fits(shards.size()))
        return;

    // A sibling that will not take its end gets none, and the slot is left empty, so the two relay as before.
    std::vector<int> row(shards.size(), -1);
    size_t made = 0;
    for (uint32_t j = 0; j < shards.size(); ++j)
    {
        proxy_supervisor* sib = shards[j].get();
        if (j == me || !sib || !sib->meshed())
            continue;
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
            break;
        const bool granted = sib->grant_mesh_link(me, sv[1]);
        ::close(sv[1]);
        if (!granted)
        {
            ::close(sv[0]);
            continue;
        }
        row[j] = sv[0];
        ++made;
    }
    if (made == 0)
        return;
    restarting->set_mesh_fds(std::move(row));
}

void daemon_handler::publish_shard_sinks(request_channel& ch)
{
    for (auto& [name, shards] : m_proxy_workers)
    {
        if (shards.size() <= 1)
            continue;
        for (size_t i = 0; i < shards.size(); ++i)
            ch.register_sink(shard_target(name, static_cast<uint32_t>(i)),
                             shards[i].get());
    }
}

daemon_handler::~daemon_handler()
{
    teardown();
}

void daemon_handler::set_state_persistence(state_persistence* sp)
{
    m_persistence = sp;
}

daemon_handler::socket_state daemon_handler::probe_socket()
{
    int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (probe < 0)
        return socket_state::free;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);
    const bool connected =
        connect(probe, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0;
    const int err = errno;
    // A listener of another user's on a shared /tmp path is no daemon of ours, and exiting 0 on it hid the squatter.
    const bool trusted = connected && socketley::socket_peer_trusted(probe);

    // Raw close on purpose: this is a static probe with no event loop anywhere
    // in reach, so no SQE can ever have named this number and there is nothing
    // for close_fd() to hold it against.
    close(probe);

    if (connected)
        return trusted ? socket_state::ours : socket_state::foreign;

    // EACCES/EPERM is still "do not touch this path" -- the caller's next move
    // on `free` is a setup() that unlinks it, which in a directory with no
    // sticky bit would take the socket from the daemon that owns it.  What it
    // is NOT is a daemon of ours already serving, and answering both with one
    // boolean is what made the second exit 0 in silence.
    if (err == EACCES || err == EPERM)
        return socket_state::foreign;

    return socket_state::free;
}

bool daemon_handler::socket_answers(int timeout_ms)
{
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    bool answered = false;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0 &&
        connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0 &&
        send(fd, "ping\n", 5, MSG_NOSIGNAL) == 5)
    {
        char c = 0;
        ssize_t n;
        do
            n = read(fd, &c, 1);
        while (n < 0 && errno == EINTR);
        answered = n == 1;
    }
    close(fd);
    return answered;
}

bool daemon_handler::setup()
{
    unlink(socket_path.c_str());

    // SOCK_CLOEXEC, because without it a worker inherits the socket every CLI
    // command arrives on and answers "is a daemon serving this" for as long as
    // it lives.
    m_listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (m_listen_fd < 0)
        return false;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);

    // ─── WHO MAY OPEN THE CONTROL PLANE ─────────────────────────────────────
    // A daemon serving the packaged path shares its socket with its own group
    // at 0660 and every other daemon keeps it at 0600, because connecting is
    // not a small thing to grant -- `create --lua` runs code as the daemon's
    // user -- and there is no window, since a bound socket refuses connect()
    // until listen().
    if (bind(m_listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        // Which path and why, because a daemon that cannot bind exits without
        // serving anything and "already in use" and "permission denied" want
        // opposite things done.
        LOG_ERROR(("ipc socket: " + std::string(addr.sun_path) + " could not be bound: " +
                   std::string(std::strerror(errno))).c_str());
        // Raw close on purpose, because the failure paths never reach the
        // accept at the bottom of this function and the number provably never
        // entered the ring.
        close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }

    // 0600 first and unconditionally so the packaged branch only ever widens,
    // and fatal on failure because a daemon serving its control plane at
    // whatever the umask left is not a state to have.
    if (::chmod(socket_path.c_str(), 0600) < 0)
    {
        LOG_ERROR("ipc socket: could not set its mode, so it may be reachable "
                  "by other users; refusing to serve it");
        close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }

    if (system_socket)
    {
        // The group by name and not by whatever this process has, because
        // `sudo socketley daemon` would otherwise hand the socket to group
        // root -- and a refused chown leaves the 0600 it already has, which is
        // narrower rather than wider.
        if (struct group* gr = ::getgrnam("socketley"); gr != nullptr)
        {
            if (::chown(socket_path.c_str(), static_cast<uid_t>(-1), gr->gr_gid) < 0)
                LOG_WARN("ipc socket: could not give it to group socketley; "
                         "it stays owner-only");
            else if (::chmod(socket_path.c_str(), 0660) < 0)
                LOG_WARN("ipc socket: could not widen it to the group; "
                         "it stays owner-only");
        }
        else if (::geteuid() != 0)
        {
            // Only worth saying when the daemon is a dedicated user, because a
            // root daemon with no such group is the container image's
            // arrangement and a warning there is noise on every start.
            LOG_WARN("ipc socket: no `socketley` group on this system, so the "
                     "socket stays owner-only — members of that group are how "
                     "an operator reaches the packaged daemon");
        }
    }

    if (listen(m_listen_fd, 16) < 0)
    {
        // Raw close, same reason as the bind failure above: still no submission.
        close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }

    m_torn_down = false;

    // The one submission the daemon cannot do without: refused here there is no
    // way to reach it at all, so this is a failed setup rather than a daemon
    // that comes up and answers nothing.
    start_accept();
    if (!m_accept_armed)
    {
        // Raw close, same reason as the two failures above: the accept is the
        // only submission this number appears in and it did not reach the ring.
        close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }

    start_health_timer();

    // A fork restarts the sweep that stopped for want of children, before the child has run a line of Lua.
    proxy_supervisor::set_spawn_hook([this] { start_deadline_timer(); });
    proxy_supervisor::set_death_hook([this](proxy_supervisor* dead) { note_worker_death(dead); });
    // While one worker is waited for, the others are drained, once at a time (a wait inside that drain does not
    // drain again): what the waited-for worker asks of another runtime is relayed here until their link exists.
    proxy_supervisor::set_wait_hook([this](proxy_supervisor* waiting) {
        if (m_draining_others)
            return;
        m_draining_others = true;
        // Collected first and each looked up again before it is drained: what a drain does may remove a worker.
        std::vector<proxy_supervisor*> others;
        for (auto& [name, sups] : m_proxy_workers)
            for (auto& s : sups)
                if (s && s.get() != waiting)
                    others.push_back(s.get());
        for (proxy_supervisor* s : others)
        {
            bool alive = false;
            for (auto& [name, sups] : m_proxy_workers)
                for (auto& t : sups)
                    alive = alive || t.get() == s;
            if (alive)
                s->drain();
        }
        // And the daemon's own request channel: a crossing those drains relayed was only posted to it, and its
        // delivery is an event-loop turn this wait does not give -- the put sat there until the 30 s bound.
        m_manager.requests().deliver_queued();
        m_draining_others = false;
    });
    start_deadline_timer();

    return true;
}

// Arm the accept every CLI connection arrives through, whose only re-arm is
// its own completion, so a refused submission leaves the daemon deaf until the
// health tick picks the chain back up.
void daemon_handler::start_accept()
{
    m_accept_addrlen = sizeof(m_accept_addr);
    m_accept_armed = m_loop.submit_accept(m_listen_fd,
        reinterpret_cast<struct sockaddr_in*>(&m_accept_addr),
        &m_accept_addrlen, &m_accept_req);

    if (!m_accept_armed)
        LOG_ERROR("daemon accept refused: no new CLI connection can be served "
                  "until it is re-armed");
}

void daemon_handler::teardown()
{
    // The workers first, every shard of every runtime, because a child left to
    // the destructor is an orphan still bound to its port and the next daemon
    // fails to bind.
    for (auto& [_, shards] : m_proxy_workers)
    for (auto& sup : shards)
    {
        const std::string runtime = sup->placeholder() ? std::string(sup->placeholder()->get_name()) : std::string{};
        sup->shutdown();
        if (const pid_t p = sup->release_pid(); p > 0)
            m_orphan_workers.push_back({p, std::chrono::steady_clock::now(), false, std::chrono::seconds(5), runtime,
                                        sup->shard_index()});
        else if (sup->stop_status() >= 0)
            report_stop_exit(runtime, sup->shard_index(), sup->stop_status(), false, true);

        // Retired here too, so "a supervisor is never destroyed while
        // something still holds it" holds on both paths rather than only on
        // the reported one.
        if (sup->retire() != 0) {}
    }
    m_proxy_workers.clear();

    // Wait for the children just told to go, because PR_SET_PDEATHSIG is
    // SIGKILL and exiting while a worker unwinds turns a graceful shutdown
    // into a kill -- bounded shorter than reap_orphan_workers()' own
    // escalation, which handles a worker that will not leave.
    {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
        while (std::chrono::steady_clock::now() < deadline)
        {
            std::erase_if(m_orphan_workers, [this](const orphan_worker& o) { return reap_orphan(o); });
            if (m_orphan_workers.empty())
                break;
            ::usleep(2000);
        }
    }

    // Reaped here for the case teardown() does not end in exit(), or a daemon
    // torn down and set up again carries the previous generation's zombies.
    reap_orphan_workers();

    // Nothing may call the sink once the workers are gone: it would encode a
    // table for an empty map, which is harmless, but the manager outlives this
    // handler and the lambda captures `this`.
    m_manager.set_endpoint_sink(nullptr);
    m_manager.set_publish_sink(nullptr);
    m_manager.set_deliver_sink(nullptr);
    m_manager.set_worker_release_sink(nullptr);
    m_manager.set_route_sink(nullptr);

    // Reap managed children
    {
        std::shared_lock lock(m_manager.mutex);
        for (auto& [name, inst] : m_manager.list())
        {
            if (inst->is_managed() && inst->get_pid() > 0)
                waitpid(inst->get_pid(), nullptr, WNOHANG);
        }
    }

    // The health timer, which nothing below reaches because a timeout hangs
    // off no descriptor, withdrawn once per teardown -- a formality on the
    // daemon's path, written for the destructor's, and it only makes the
    // -ECANCELED arrive now rather than in two seconds.
    if (m_health_pending && !m_torn_down)
    {
        // The answer is ignored on purpose, because false means either the
        // ring is already gone or the submission was refused, and all that is
        // left for the second is to let the timer fire.
        if (!m_loop.submit_timeout_remove(&m_health_req)) {}

        // m_health_pending stays set, because the withdrawn timeout still owes
        // one completion carrying this request and clearing it would let a
        // later arm hand the kernel a request it is already carrying one for.
    }
    // The deadline sweep the same way and for the same reasons, with the hook that would re-arm it gone first.
    proxy_supervisor::set_spawn_hook(nullptr);
    proxy_supervisor::set_death_hook(nullptr);
    proxy_supervisor::set_wait_hook(nullptr);
    if (m_deadline_pending && !m_torn_down)
        if (!m_loop.submit_timeout_remove(&m_deadline_req)) {}
    m_torn_down = true;

    // What the alerts' webhook has not taken stays in its outbox for the next start.
    m_alert_out.stop();
    m_alert_box.retire(m_loop);

    // Nothing is forked from here on, so a reply waiting for a fork is given up, and every exit watch withdrawn.
    finish_deferred_starts(true);
    for (auto& w : m_exit_watches)
    {
        if (w.pidfd < 0)
            continue;
        if (!m_loop.submit_poll_remove(&w.req)) {}
        m_loop.close_fd(w.pidfd);
        w.pidfd = -1;
    }

    // Anything a worker was still waiting on is refused rather than dropped,
    // because the nop that would serve it is not coming and silence costs the
    // script its whole deadline.
    for (auto& q : m_map_queue)
    {
        proxy_supervisor::answer_map_request(q.reply_fd, q.ticket, false,
                                             "the daemon is shutting down");
        if (q.reply_fd >= 0)
            ::close(q.reply_fd);
    }
    m_map_queue.clear();

    // Stop cluster discovery before closing IPC, because this is the graceful
    // path the man page calls "file deleted, peers drop it at once" and it has
    // to reach unpublish().
    stop_cluster();

    // After stop_cluster(), which is the last thing that can add to it, and
    // everything here was retired on a path where waiting longer is not on
    // offer.
    m_retired_handlers.clear();

    // Through the loop and not close(), because every one of these numbers has
    // been named by an SQE -- a formality on the daemon's own path, and
    // written this way because teardown() is also the destructor's.
    for (auto& [fd, conn] : m_clients)
    {
        if (conn->interactive)
        {
            auto* inst = m_manager.get(conn->interactive_name);
            if (inst)
                inst->remove_interactive_fd(fd);
        }
        m_loop.close_fd(fd);
    }

    m_clients.clear();

    // Connections already handed to close_fd() in handle_read(), whose
    // descriptors are the loop's business now, so only the storage is ours to
    // drop.
    m_closing.clear();

    if (m_listen_fd >= 0)
    {
        m_loop.close_fd(m_listen_fd);
        m_listen_fd = -1;
        m_accept_armed = false;
    }

    unlink(socket_path.c_str());
}

void daemon_handler::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (socketley::file_io::owns_type(req->type))
    {
        m_fio.on_cqe(cqe);
        return;
    }

    switch (req->type)
    {
        case op_accept:
            handle_accept(cqe);
            break;
        case op_read:
            handle_read(cqe, req);
            break;
        case op_write:
            handle_write(cqe, req);
            break;
        case op_nop:
            // The loop coming back once every handler on the stack has
            // unwound, with the address checked anyway because a nop's type
            // says nothing about who asked for it.
            if (req == &m_map_defer_req)
            {
                m_map_defer_armed = false;
                if (!m_torn_down)
                    serve_map_requests();
            }
            else if (req == &m_series_defer_req)
            {
                m_series_defer_armed = false;
                if (!m_torn_down)
                    serve_series_pulls();
            }
            else if (req == &m_death_defer_req)
            {
                m_death_defer_armed = false;
                if (!m_torn_down)
                    serve_route_deaths();
            }
            break;
        case op_timeout:
            if (m_alert_out.owns(req))
            {
                m_alert_out.on_timer();
                break;
            }
            if (req == &m_deadline_req)
            {
                m_deadline_pending = false;
                if (m_torn_down)
                    break;
                proxy_supervisor::sweep_deadlines();
                // The reap and the death policy the health tick would apply, without waiting up to two seconds for it.
                if (proxy_supervisor::any_killed())
                    check_managed_health();
                start_deadline_timer();
                break;
            }
            if (req == &m_health_req)
            {
                m_health_pending = false;

                // The withdrawal teardown() submitted, answered, with nothing
                // left to supervise and nothing to re-arm.
                if (m_torn_down)
                    break;

                // The accept chain ends at a refused submission and only
                // something outside it can restart one — this tick is the only
                // thing that runs without a CLI connection to run for.
                if (m_listen_fd >= 0 && !m_accept_armed)
                    start_accept();

                check_managed_health();
                start_deadline_timer();
                publish_dns_names(m_manager);
                // The backstop for a start whose wait ended without an exit watch firing, the reconcile above having forked.
                finish_deferred_starts(false);
                // Release the retired runtimes the ring has finished with,
                // because removal only ever reaps the ones retired before it
                // and the last runtime a daemon removes would keep its whole
                // object.
                m_manager.reap_retired(m_loop);
                start_health_timer();
            }
            break;
        case op_poll:
            on_exit_watch(req);
            break;
        default:
            break;
    }
}

// The names every runtime is reached by, for a dns runtime with --publish to answer for (dns_feed.h): --domain and
// --acme, and a storage runtime's --domain and --website-domain with the wildcard its buckets are addressed under.
// Rewritten only when they change, which is what moves the feed's time and with it the serial secondaries see.
// The origins of a dns runtime's zones, read from its files once and again only when one changes.
// The settings of `cfg` that name the runtime `name`, which a rename of it would leave naming nothing.
static std::vector<std::string> naming_settings(const runtime_config& cfg, std::string_view name)
{
    std::vector<std::string> out;
    // `<runtime>/<bucket>` names the runtime before its slash; a URL names none.
    const auto names = [&](std::string_view v) { return !v.empty() && v.find("://") == std::string_view::npos &&
                                                       v.substr(0, v.find('/')) == name; };
    if (cfg.cache_name == name)
        out.emplace_back("--cache");
    if (std::find(cfg.backends.begin(), cfg.backends.end(), name) != cfg.backends.end())
        out.emplace_back("--backend");
    for (std::string_view auth = cfg.proxy_auth; !auth.empty();)
        if (const std::string_view m = socketley::take_item(auth, '+'); m == "idp:" + std::string(name))
            out.emplace_back("--auth");
    if (cfg.idp == name)
        out.emplace_back("--idp");
    if (cfg.dns_proxy == name)
        out.emplace_back("--proxy");
    if (names(cfg.sync_storage) || names(cfg.mail_storage))
        out.emplace_back("--storage");
    if (cfg.mail_dns == name)
        out.emplace_back("--dns");
    return out;
}

static std::vector<std::string> zone_origins(const runtime_instance& rt)
{
    struct cached { std::optional<socketley::file_stamp> stamp; std::string origin; };
    static std::unordered_map<std::string, cached, string_hash, string_equal> cache;
    std::vector<std::string> out;
    for (const auto& path : static_cast<const dns_instance&>(rt).zone_paths())
    {
        const socketley::file_stamp now = socketley::file_stamp::of(path);
        if (!now.exists())
            continue;
        cached& c = cache[path];
        if (c.stamp != now)
        {
            socketley::dns::zone z;
            std::string why;
            c.stamp = now;
            c.origin = socketley::dns::load_zone(path, {}, z, why) ? socketley::dns::to_text(z.origin) : std::string{};
        }
        if (!c.origin.empty())
            out.push_back(c.origin);
    }
    return out;
}

static void publish_dns_names(runtime_manager& manager)
{
    std::vector<std::string> names;
    std::string zones;
    // What the running runtimes offer the LAN, for a dns runtime with --mdns to announce (DNS-SD).
    std::string services;
    std::vector<std::pair<std::string, std::string>> tables;
    {
        std::shared_lock lock(manager.mutex);
        std::vector<const runtime_instance*> all;
        for (const auto& [name, inst] : manager.list())
        {
            if (!inst)
                continue;
            all.push_back(inst.get());
            for (auto& n : runtime_names::of(*inst, /*with_buckets=*/true))
                names.push_back(std::move(n));
            for (const auto& d : inst->get_acme_domains())
                if (std::string why; dns_feed::valid_name(d, why))
                    names.push_back(runtime_names::normal(d));
        }
        for (const runtime_instance* r : all)
        {
            if (r->get_state() != runtime_running || r->get_port() == 0)
                continue;
            const std::string n(r->get_name());
            const std::string p = std::to_string(r->get_port());
            if (r->get_type() == runtime_mqtt)
                services += n + " _mqtt._tcp " + p + "\n";
            else if (r->get_type() == runtime_web)
                services += n + " _http._tcp " + p + "\n";
            else if (r->get_type() == runtime_storage)
            {
                services += n + " _webdav._tcp " + p + "\n";
                if (const uint16_t smb = static_cast<const storage_instance*>(r)->smb_port())
                    services += n + " _smb._tcp " + std::to_string(smb) + "\n";
            }
        }
        // Every entrance's table, built while the runtimes cannot change under it.
        for (const runtime_instance* r : all)
            if (runtime_names::is_entrance(*r))
                tables.emplace_back(std::string(r->get_name()), runtime_names::entrance_table(*r, all, zone_origins));
        // Each dns runtime's zones, which a mail runtime naming it with --dns takes as its domains, and whose
        // host name, mail.<zone> unless it says another, is then given the dns runtime's addresses.
        std::unordered_map<std::string, std::vector<std::string>, string_hash, string_equal> origins;
        for (const runtime_instance* r : all)
            if (r->get_type() == runtime_dns)
                for (const auto& o : zone_origins(*r))
                {
                    origins[std::string(r->get_name())].push_back(o);
                    zones += std::string(r->get_name()) + " " + o + " " +
                             dns_feed::zone_address(r->get_bind_address(), r->get_port()) + "\n";
                }
        for (const runtime_instance* r : all)
        {
            if (r->get_type() != runtime_mail)
                continue;
            const auto& ml = static_cast<const mail_instance&>(*r);
            const auto it = origins.find(std::string(ml.get_dns()));
            if (ml.get_dns().empty() || it == origins.end() || it->second.empty())
                continue;
            // The name the runtime greets with and its MX names: of its first --mail-domain, else of the zone.
            std::string host(ml.get_hostname());
            if (host.empty())
            {
                const auto own = ml.domains();
                host = "mail." + (own.empty() ? it->second.front() : own.front());
                if (host.back() == '.')
                    host.pop_back();
            }
            if (std::string why; dns_feed::valid_name(host, why))
                names.push_back(runtime_names::normal(host));
            // The host an MTA-STS policy is fetched from is this one too, where the runtime serves it.
            if (ml.get_mta_sts_port())
            {
                auto own = ml.domains();
                if (own.empty())
                    own = it->second;
                for (std::string d : own)
                {
                    if (!d.empty() && d.back() == '.')
                        d.pop_back();
                    if (std::string why; dns_feed::valid_name("mta-sts." + d, why))
                        names.push_back(runtime_names::normal("mta-sts." + d));
                }
            }
        }
    }
    if (!dns_feed::write_zones(zones))
        LOG_WARN(("the zones for mail runtimes could not be written to " + dns_feed::dir()).c_str());
    std::vector<std::string> entrances;
    for (const auto& [entrance, table] : tables)
    {
        entrances.push_back(entrance);
        if (!dns_feed::write_routes(entrance, table))
            LOG_WARN(("the routes of entrance " + entrance + " could not be written").c_str());
    }
    dns_feed::remove_routes_except(entrances);
    if (!dns_feed::write_services(services))
        LOG_WARN(("the services for mDNS could not be written to " + dns_feed::dir()).c_str());
    static bool warned = false;
    if (!dns_feed::write_names(names) && !warned)
    {
        warned = true;
        LOG_WARN(("the names for dns runtimes could not be written to " + dns_feed::dir()).c_str());
    }
}

// A write submitted by send_response() has reported, which for a live
// connection re-arms the read and for a parked one is the only thing that can
// say the ring has finished with the buffer.
void daemon_handler::handle_write(struct io_uring_cqe* cqe, const io_request* req)
{
    auto it = m_clients.find(req->fd);
    if (it == m_clients.end())
    {
        release_closing(req);
        return;
    }

    auto* conn = it->second.get();
    conn->write_pending = false;
    // The kernel holds its own reference to a descriptor once the send that carried it has reported.
    if (conn->pass_fd >= 0)
    {
        ::close(conn->pass_fd);
        conn->pass_fd = -1;
    }

    // A failed send says the reply is not going to be delivered, so this
    // connection goes rather than sitting in m_clients with nothing armed on
    // it.
    if (cqe->res <= 0)
    {
        close_client(it);
        return;
    }

    // send() is entitled to take less than it was given, and the rest used to
    // be dropped, so a CLI reading to the NUL terminator sat out its timeout
    // and reported the daemon unreachable.
    conn->write_off += static_cast<size_t>(cqe->res);
    if (conn->write_off < conn->out_buf.size())
    {
        if (!send_response(conn))
            close_client(it);
        return;
    }

    conn->out_buf.clear();
    conn->write_off = 0;

    if (!m_loop.submit_read(conn->fd, conn->read_buf, sizeof(conn->read_buf), &conn->read_req))
    {
        LOG_ERROR("daemon: could not re-arm the read on a CLI connection after its "
                  "reply went out; closing it");
        close_client(it);
    }

    if (m_image_trim_due)
    {
        m_image_trim_due = false;
        image_trim::release();
    }
}

// Take a client connection down, reached from every path where the daemon can
// no longer finish the exchange, all of which require that it not be left
// waiting for a completion that is never coming.
void daemon_handler::close_client(client_map::iterator it)
{
    auto* conn = it->second.get();
    const int fd = conn->fd;

    if (conn->interactive)
    {
        auto* inst = m_manager.get(conn->interactive_name);
        if (inst)
            inst->remove_interactive_fd(fd);
    }

    // The only close here that happens while the ring is live, so close_fd()
    // holds the number until a queued reply write reports -- otherwise the
    // next CLI connection finds somebody else's `ls` output spliced into its
    // own.
    m_loop.close_fd(fd);

    // Whatever fd_inflight() still counts is that queued write pointing at
    // write_req and out_buf inside this connection, so the connection is
    // parked and released by the write's own completion.
    if (m_loop.fd_inflight(fd) > 0)
        m_closing.push_back(std::move(it->second));

    m_clients.erase(it);
}

// The parked connection a write completion belongs to, if it is one of those.
void daemon_handler::release_closing(const io_request* req)
{
    if (__builtin_expect(m_closing.empty(), 1))
        return;

    for (auto it = m_closing.begin(); it != m_closing.end(); ++it)
    {
        if ((*it)->fd != req->fd)
            continue;

        // Not "a completion arrived" but "nothing else names this number",
        // asked of the loop rather than assumed, because a client that
        // pipelined two commands once got two writes through one write_req.
        if (m_loop.fd_inflight((*it)->fd) == 0)
            m_closing.erase(it);
        return;
    }
}

void daemon_handler::handle_accept(struct io_uring_cqe* cqe)
{
    // This completion is the accept, spent, cleared before anything can fail
    // so the re-arm and the health tick both see the truth.
    m_accept_armed = false;

    int client_fd = cqe->res;

    if (client_fd >= 0)
    {
        auto conn = std::make_unique<ipc_connection>();
        conn->fd = client_fd;
        conn->serial = ++m_next_serial;
        conn->read_req = { this, conn->read_buf, client_fd, sizeof(conn->read_buf), op_read };
        conn->write_req = { this, nullptr, client_fd, 0, op_write };

        auto it = m_clients.insert_or_assign(client_fd, std::move(conn)).first;
        auto* ptr = it->second.get();

        // Refused, so this connection never hears from the daemon again, and
        // with nothing queued against the number close_client() closes it
        // outright for an immediate EOF.
        if (!m_loop.submit_read(client_fd, ptr->read_buf, sizeof(ptr->read_buf), &ptr->read_req))
        {
            LOG_ERROR("daemon: could not arm the read on an accepted CLI connection; "
                      "closing it");
            close_client(it);
        }
    }

    start_accept();
}

void daemon_handler::handle_read(struct io_uring_cqe* cqe, io_request* req)
{
    int fd = req->fd;
    auto it = m_clients.find(fd);
    if (it == m_clients.end())
        return;

    auto* conn = it->second.get();

    if (cqe->res <= 0)
    {
        close_client(it);
        return;
    }

    // Cannot happen, and checked for what it would mean: a read armed with a
    // write outstanding is the daemon rebuilding a buffer the kernel is still
    // reading.
    if (SOCKETLEY_UNLIKELY(conn->write_pending))
    {
        LOG_ERROR("daemon: a CLI connection was read while its reply was still in "
                  "the ring; closing it rather than rebuilding the buffer");
        close_client(it);
        return;
    }

    conn->partial.append(conn->read_buf, cqe->res);

    // A line is held whole until its end, as a frame is up to max_payload: one that never ends is not let grow
    // past that bound either.
    if (SOCKETLEY_UNLIKELY(conn->partial.size() > ipc_frame::max_payload + ipc_frame::header_size) &&
        conn->partial[0] != ipc_frame::marker && line_end(conn) == std::string::npos)
    {
        LOG_ERROR("daemon: a CLI connection sent a line longer than the limit with no end to it; closing it");
        close_client(it);
        return;
    }

    // Interactive mode: forward input lines to runtime
    if (conn->interactive)
    {
        size_t pos;
        while ((pos = line_end(conn)) != std::string::npos)
        {
            std::string line = conn->partial.substr(0, pos);
            conn->partial.erase(0, pos + 1);

            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.empty())
                continue;

            // What was typed while the runtime is down goes nowhere, rather than all at once when it next starts.
            auto* inst = m_manager.get(conn->interactive_name);
            if (!inst || inst->get_state() != runtime_running)
            {
                conn->partial.clear();
                conn->scanned = 0;
                break;
            }

            // ─── The typed line goes where the runtime is ────────────────
            // Every arm below used to call the instance directly, which was
            // right while a runtime could live in the daemon and has been
            // wrong since none can: this object is the placeholder.
            // broadcast() and lua_send() return at their first guard -- both
            // test m_loop, which only setup() assigns and a placeholder's
            // setup() never runs -- so the line was accepted and discarded.
            // The cache was worse than discarding: execute() answered out of
            // the placeholder's own empty store, so `get k` said nil for a key
            // that existed and `set k v` said ok into a store nothing could
            // read.
            //
            // This is the THIRD site of that one defect.  `send` carries the
            // fix and a comment naming it -- "calling broadcast() on a
            // placeholder succeeded, returned 0, and sent the message
            // nowhere" -- and `socketley <cache> <verb>` carries it with a
            // test whose header describes this exact symptom.  Both routes
            // are reused here rather than a third being written.
            if (inst->is_out_of_process())
            {
                if (inst->get_type() == runtime_cache)
                {
                    // The whole line is one command, which is what
                    // run_cache_action frames it as -- a value with a newline
                    // in it would otherwise be read as further commands.  The
                    // answer lands in write_buf, and an interactive session is
                    // a stream rather than a command with a reply, so it goes
                    // straight out and the buffer is left clean for whatever
                    // asks next.
                    const size_t sp = line.find(' ');
                    run_cache_action(conn, conn->interactive_name,
                                     line.substr(0, sp), line);
                    // Never blocking the daemon on a terminal that stopped reading: what does not fit is dropped.
                    if (!conn->write_buf.empty())
                    {
                        if (!socketley::send_all_nowait(conn->fd, conn->write_buf.data(),
                                                        conn->write_buf.size())) {}
                        conn->write_buf.clear();
                    }
                }
                else if (inst->get_type() == runtime_server
                         || inst->get_type() == runtime_client)
                {
                    // Fanned across every shard, which is what a server's
                    // broadcast means and what `send` already does.
                    deliver_to_worker(conn->interactive_name, line);
                }
                continue;
            }

            switch (inst->get_type())
            {
                case runtime_server:
                    static_cast<server_instance*>(inst)->broadcast(line);
                    break;
                case runtime_client:
                    static_cast<client_instance*>(inst)->lua_send(line);
                    break;
                case runtime_cache:
                {
                    std::string resp = static_cast<cache_instance*>(inst)->execute(line);
                    if (!resp.empty() && !socketley::send_all_nowait(conn->fd, resp.data(), resp.size())) {}
                    break;
                }
                default:
                    break;
            }
        }

        if (!m_loop.submit_read(fd, conn->read_buf, sizeof(conn->read_buf), &conn->read_req))
        {
            LOG_ERROR("daemon: could not re-arm the read on an interactive CLI "
                      "connection; closing it");
            close_client(it);
        }
        return;
    }

    serve_commands(it, false);
}

void daemon_handler::serve_commands(client_map::iterator it, bool queued)
{
    auto* conn = it->second.get();
    const int fd = conn->fd;

    // ─── TWO FRAMINGS ON ONE CONNECTION ─────────────────────────────────────
    // A command is a line unless it begins with the frame marker, and both are
    // handled in one loop because both can arrive in one packet.
    while (!conn->partial.empty())
    {
        std::string command;

        if (conn->partial[0] == ipc_frame::marker)
        {
            std::string payload;
            const auto r = ipc_frame::take_frame(conn->partial, payload);
            if (r == ipc_frame::take::need_more)
                break;
            if (r == ipc_frame::take::fatal)
            {
                // A length past the cap means this stream's framing is wrong
                // and no point in the buffer is provably the start of the next
                // frame.
                LOG_ERROR("daemon: a CLI connection sent a frame longer than the "
                          "limit; closing it rather than guessing where the next "
                          "one starts");
                close_client(it);
                return;
            }
            command = std::move(payload);
        }
        else
        {
            const size_t pos = line_end(conn);
            if (pos == std::string::npos)
                break;
            command = conn->partial.substr(0, pos);
            conn->partial.erase(0, pos + 1);
            if (!command.empty() && command.back() == '\r')
                command.pop_back();
        }

        conn->write_buf.clear();
        int exit_code = process_command(conn, command);
        // Answered, after whatever is queued ahead of it, once its starts can be waited for.
        if (exit_code == reply_parked)
            return;
        append_response(conn, exit_code);
        queued = true;
    }

    // One write for every command this packet held, and no read re-armed until
    // it has reported — see send_response() for why the two are tied together.
    if (queued)
    {
        if (!send_response(conn))
            close_client(it);
        return;
    }

    if (!m_loop.submit_read(fd, conn->read_buf, sizeof(conn->read_buf), &conn->read_req))
    {
        LOG_ERROR("daemon: could not re-arm the read on a CLI connection; closing it");
        close_client(it);
    }
}

int daemon_handler::check_empty_names(const std::vector<std::string>& names,
    const parsed_args& pa, const char* verb, ipc_connection* conn) const
{
    if (!names.empty())
        return -1;

    for (size_t i = 1; i < pa.count; ++i)
    {
        if (!pa.args[i].empty() && pa.args[i][0] != '-')
        {
            std::string msg = std::string(verb) + std::string(pa.args[i]) + "\n";
            if (conn)
            {
                conn->write_buf = msg;
                return 1;
            }
            std::cout << msg;
            return 2;
        }
    }
    return 0;
}

int daemon_handler::process_command(ipc_connection* conn, std::string& line)
{
    parsed_args pa;
    pa.parse(line);
    ipc_frame::restore_spaces(line);
    return process_parsed(conn, pa);
}

int daemon_handler::process_parsed(ipc_connection* conn, const parsed_args& pa)
{
    // ─── One guard, for every command ───────────────────────────────────────
    // The reply guard is held here rather than in each handler, because a
    // per-handler list goes stale the moment somebody adds a command -- which
    // is how four of them came to write to the daemon's own stdout.
    const cout_to_reply reply_guard(conn);

    if (pa.count == 0)
    {
        std::cout << "no command\n";
        return 1;
    }

    // parsed_args merges the tail into its last slot, which is right for the
    // three commands whose final argument is free text and wrong for every
    // command that reads a list, so the allowlist is three entries rather than
    // a rule.
    if (pa.overflowed)
    {
        switch (pa.hashes[0])
        {
            case fnv1a("send"):
            case fnv1a("send-link"):
            case fnv1a("action"):
            case fnv1a("import"):
                break;   // the tail is the payload, and it is all there

            default:
                std::cout << "too many arguments for " << pa.args[0]
                          << " (at most " << (MAX_ARGS - 1) << ")\n"
                             "  Everything past that used to be dropped without a word; "
                             "it is refused now\n"
                             "  rather than acted on in part.\n";
                return 1;
        }
    }

    const int rc = dispatch_command(conn, pa);
    switch (pa.hashes[0])
    {
        case fnv1a("create"): case fnv1a("start"): case fnv1a("stop"): case fnv1a("remove"): case fnv1a("edit"):
        case fnv1a("import"): case fnv1a("restart"): case fnv1a("reload"): case fnv1a("cluster-create"):
        case fnv1a("cluster-remove"): case fnv1a("cluster-scale"): case fnv1a("cluster-drain"): case fnv1a("cluster-undrain"):
        case fnv1a("cluster-update"): case fnv1a("cluster-rebalance"): case fnv1a("cluster-edit"):
            m_image_trim_due = true;
            break;
        default:
            break;
    }

    // The names in the list that named nothing -- see resolve_names.  Written
    // through cout so the reply guard puts it after whatever the handler
    // printed, and so it works for a caller with no connection.
    if (!m_unresolved.empty())
    {
        for (const auto& n : m_unresolved)
            std::cout << "runtime not found: " << n << "\n";
        std::cout << "  " << pa.args[0] << " ran for the rest of the list and not for "
                  << (m_unresolved.size() == 1 ? "this name" : "these names")
                  << ".\n"
                     "  `socketley ls` lists what is there.\n";
        m_unresolved.clear();
        if (rc == reply_parked)
        {
            conn->parked_floor = 1;
            return rc;
        }
        return rc == 0 ? 1 : rc;
    }

    return rc;
}

int daemon_handler::dispatch_command(ipc_connection* conn, const parsed_args& pa)
{
    switch (pa.hashes[0])
    {
        case fnv1a("create"):     return cmd_create(conn, pa);
        case fnv1a("plan"):       return cmd_plan(conn, pa);
        case fnv1a("start"):     return cmd_start(conn, pa);
        case fnv1a("stop"):      return cmd_stop(conn, pa);
        case fnv1a("remove"):    return cmd_remove(conn, pa);
        case fnv1a("ls"):        return cmd_ls(conn, pa);
        case fnv1a("ps"):        return cmd_ps(conn, pa);
        case fnv1a("send"):      return cmd_send(pa);
        case fnv1a("send-link"): return cmd_send_link(conn, pa);
        case fnv1a("edit"):      return cmd_edit(conn, pa);
        case fnv1a("show"):
        case fnv1a("dump"):      return cmd_dump(conn, pa);
        case fnv1a("import"):    return cmd_import(conn, pa);
        case fnv1a("restart"):   return cmd_restart(conn, pa);
        case fnv1a("action"):    return cmd_action(conn, pa);
        case fnv1a("stats"):     return cmd_stats(conn, pa);
        case fnv1a("reload"):    return cmd_reload(conn, pa);
        case fnv1a("reload-lua"):return cmd_reload_lua(conn, pa);
        case fnv1a("owner"):     return cmd_owner(conn, pa);
        case fnv1a("attach"):    return cmd_attach(conn, pa);
        case fnv1a("add"):       return cmd_add(conn, pa);
        case fnv1a("daemon-stop"): return cmd_daemon_stop(conn);
        case fnv1a("daemon-stats"): return cmd_daemon_stats(conn);
        case fnv1a("cluster-dir"): return cmd_cluster_dir(conn);
        case fnv1a("cluster-status"): return cmd_cluster_status(conn);
        case fnv1a("raft-status"):    return cmd_raft_status(conn);
        case fnv1a("cluster-create"): return cmd_cluster_create(conn, pa);
        case fnv1a("cluster-remove"): return cmd_cluster_remove(conn, pa);
        case fnv1a("cluster-scale"):  return cmd_cluster_scale(conn, pa);
        case fnv1a("cluster-has"):    return cmd_cluster_has(conn, pa);
        case fnv1a("cluster-placement"): return cmd_cluster_placement(conn);
        case fnv1a("cluster-nodes"):  return cmd_cluster_nodes(conn);
        case fnv1a("cluster-fleet"):  conn->write_buf = m_raft ? m_raft->fleet_json() : "{\"enabled\":false}"; return 0;
        case fnv1a("cluster-drain"):  return cmd_cluster_drain(conn, pa, true);
        case fnv1a("cluster-undrain"): return cmd_cluster_drain(conn, pa, false);
        case fnv1a("cluster-drained"): return cmd_cluster_drained(conn, pa);
        case fnv1a("cluster-update"):  return cmd_cluster_update(conn, pa);
        case fnv1a("cluster-rebalance"): return cmd_cluster_rebalance(conn, pa);
        case fnv1a("cluster-edit"):   return cmd_cluster_edit(conn, pa);
        case fnv1a("cluster-plan"):   return cmd_cluster_plan(conn, pa);
        case fnv1a("daemon-name"):    return cmd_daemon_name(conn, pa);
        case fnv1a("daemon-cluster"): return cmd_daemon_cluster(conn, pa);
        case fnv1a("dashboard"):     return cmd_dashboard(conn);
        case fnv1a("settings"):      return cmd_settings(conn, pa);
        case fnv1a("ping"):          return cmd_ping(conn);
        case fnv1a("idp-user"):      return cmd_idp_user(conn, pa);
        case fnv1a("idp-provider"):  return cmd_idp_provider(conn, pa);
        case fnv1a("db-backup"):     return cmd_db_backup(conn, pa);
        case fnv1a("mqtt-pub"):
        case fnv1a("mqtt-sessions"):
        case fnv1a("mqtt-kick"):
        case fnv1a("mqtt-retained"):
        case fnv1a("mqtt-tap"):      return cmd_mqtt(conn, pa);
        case fnv1a("mail-send"):
        case fnv1a("mail"):          return cmd_mail(conn, pa);
        case fnv1a("db-restore"):    return cmd_db_restore(conn, pa);
        case fnv1a("db-query"):      return cmd_db_query(conn, pa);
        case fnv1a("search"):        return cmd_search(conn, pa);
        case fnv1a("search-drop"):
        case fnv1a("search-repair"):
        case fnv1a("search-repartition"): return cmd_search_index(conn, pa);
        case fnv1a("search-task"):   return cmd_search_task(conn, pa);
        case fnv1a("dnssec"):        return cmd_dnssec(conn, pa);
        case fnv1a("tunnel"):        return cmd_tunnel(conn, pa);
        case fnv1a("stream"):        return cmd_stream(conn, pa);
        case fnv1a("mesh"):          return cmd_mesh(conn, pa);
        case fnv1a("sql-query"):     return cmd_sql_query(conn, pa);
        case fnv1a("sql-restore"):   return cmd_sql_restore(conn, pa);
        case fnv1a("verb"):          return cmd_verb(conn, pa);
        case fnv1a("metrics"):       return cmd_metrics(conn, pa);
        case fnv1a("startup"):       return cmd_startup(conn, pa);
        default:
            std::cout << "unknown command: " << pa.args[0] << "\n";
            return 1;
    }
}

// conn is unused and stays anyway, because the dispatcher hands every handler
// the connection and dropping it here would make this signature the odd one
// out.
int daemon_handler::cmd_create([[maybe_unused]] ipc_connection* conn,
                              const parsed_args& pa)
{
    if (pa.count < 3)
    {
        std::cout << command_usage::line("create");
        return 1;
    }

    runtime_type type;
    if (!parse_runtime_type(pa.args[1], type))
    {
        std::cout << "unknown runtime type: " << pa.args[1] << "\n";
        return 1;
    }

    std::string_view name = pa.args[2];

    if (const std::string why = control_refusal(pa, 3); !why.empty())
    {
        std::cout << why;
        return 1;
    }

    // The reason and not a guess at it, because this reported "runtime already
    // exists" for a name refused for its characters on a daemon holding
    // nothing.
    switch (m_manager.try_create(type, name))
    {
        case runtime_manager::create_result::ok:
            break;

        case runtime_manager::create_result::name_taken:
            std::cout << "runtime already exists: " << name << "\n";
            return 1;

        case runtime_manager::create_result::invalid_name:
            std::cout << "invalid runtime name: " << name << "\n"
                         "  A name may contain letters, digits, '-', '_' and "
                         "'.', may not begin with '.',\n"
                         "  may not contain '..', and may be at most 128 "
                         "characters.\n";
            return 1;

        case runtime_manager::create_result::internal:
            std::cout << "could not build a runtime of type "
                      << type_to_string(type) << "\n";
            return 2;
    }

    auto* instance = m_manager.get(name);
    if (!instance)
    {
        std::cout << "internal error\n";
        return 2;
    }

    instance->set_runtime_manager(&m_manager);
    instance->set_event_loop(&m_loop);

    bool autostart = false;

    // What --lua asked for, loaded once every flag has been seen; see the --lua
    // case in parse_common_flags for why it cannot be loaded where it is
    // parsed, and the block below the TLS and ring refusals for where it is.
    std::string lua_script;

    // Every runtime runs in its own process, with nothing to type, because the
    // flag that bought back the map calls and routing is a flag whose purpose
    // no longer exists -- and with one answer there is no argument order left
    // to get wrong.
    instance->mark_out_of_process();
    if (m_cluster_creating)
        instance->set_cluster_owned(true);

    for (size_t i = 3; i < pa.count; ++i)
    {
        const int result = parse_create_flag(instance, type, pa, i, autostart, lua_script, &m_manager, name);

        if (result == -1)
        {
            std::cout << "unknown flag: " << pa.args[i] << "\n";
            m_manager.remove(name);
            return 1;
        }

        if (result > 0)
        {
            m_manager.remove(name);
            return result;
        }
    }

    // The TLS options are checked as a set once every flag has been seen,
    // which is the first point the question can be answered, and refusing here
    // keeps the runtime from being created at all.
    entrance_cert::entrance_default(instance);
    entrance_cert::mail_default(m_manager, instance);
    entrance_cert::stream_default(m_manager, instance);
    entrance_cert::dns_default(instance);
    if (const std::string msg = instance_tls_refusal(instance); !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // A name belongs to one runtime, checked once every flag is in.
    if (const std::string msg = names_refusal(m_manager, *instance, m_plan_for); !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // Checked as a set for the same reason TLS is, and at the same point: the
    // flag that completes the request may be further along the command line.
    if (const std::string msg = instance->ring_policy_refusal(m_loop); !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // --memory beside --maxmemory and the daemon's delegation, which either may complete.
    if (const std::string msg = instance->limits_refusal(); !msg.empty())
    {
        LOG_INFO(("runtime " + std::string(name) + ": " + msg.substr(0, msg.find('\n'))).c_str());
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // And the shard count, for the same reason, because --listen may be typed
    // on either side of --shards.
    if (const std::string msg = instance_shards_refusal(instance);
        !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // And the cache's persistence pair, whose halves may arrive in either
    // order as well.
    if (const std::string msg = instance_cache_persist_refusal(instance);
        !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // And --send-to, --udp and --master-pw against --mode, as one question
    // because they are one answer and --mode may be typed on either side of
    // any of them.
    if (const std::string msg = instance_server_mode_refusal(instance); !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // A registered type's required keys, at the point the TLS set is checked
    // and for the same reason, with declared defaults filled in on the way.
    if (const std::string msg = type_manifest::registered_create_refusal(instance);
        !msg.empty())
    {
        std::cout << msg;
        m_manager.remove(name);
        return 1;
    }

    // A web runtime runs no script, which config_refusal cannot see before the script is set.
    if (type == runtime_web && !lua_script.empty())
    {
        std::cout << "web: --lua is not run; a .lua file under --root is a page with --lua-pages\n";
        m_manager.remove(name);
        return 1;
    }
    // The script last, because loading snapshots `self` from the instance and
    // because a runtime about to be refused must not have run a line of
    // anybody's script first.
    if (!lua_script.empty() && !instance->load_lua_script(lua_script))
    {
        // The reason and not just the fact, because the parse error or the
        // validator's sentence went to the daemon's log one process away from
        // the terminal that ran the command.
        std::cout << "could not load Lua script: " << lua_script << "\n";
        if (!lua_diag::text().empty())
            std::cout << lua_diag::text() << "\n";
        m_manager.remove(name);
        return 1;
    }

    // A dns runtime comes with its entrance: the proxy every name it publishes is reached through, made here as
    // its child unless it exists already or --proxy none says there is to be none.
    if (type == runtime_dns && !instance->get_test_mode() && !instance->is_lua_created())
        if (const int rc = make_dns_entrance(static_cast<dns_instance*>(instance), autostart); rc != 0)
        {
            m_manager.remove(name);
            return rc;
        }

    std::string start_refusal;

    if (autostart && !instance->get_test_mode())
    {
        std::string refusal;
        if (!m_manager.start(name, m_loop, &refusal))
        {
            // A refusal with a sentence is the operator's to fix, so the
            // runtime stays where `ls` shows it and `edit` can reach it, and
            // the command exits 1 -- bad input, not fatal.  That is the same
            // answer `create -s` already gives a script whose on_start raised:
            // created, named, exit 1, fix it and try again.
            //
            // Without a sentence the start failed for a reason nobody can act
            // on -- a fork that did not happen -- and a half-made runtime is
            // worse than none, which is what this path always did.
            if (!refusal.empty())
            {
                // Carried past the save rather than printed here, because the
                // one save in this function is below and returning left
                // exactly what the --test block further down was written to
                // stop: a runtime that `ls` lists and `start` will bind, with
                // no state file, dropped without a word at the next restart.
                start_refusal = std::move(refusal);
                // Nothing started, so the reconcile and the worker wait below
                // have nothing to wait for.
                autostart = false;
            }
            else
            {
                std::cout << "could not start runtime\n";
                // The entrances it just made go with it, or nothing names them any more.
                const auto entrances = dns_entrance_children(name);
                for (const auto& e : entrances)
                    m_manager.stop(e, m_loop);
                if (!entrances.empty())
                    reconcile_proxy_workers();
                for (const auto& e : entrances)
                {
                    m_manager.remove(e);
                    if (m_persistence)
                        m_persistence->remove_runtime(e);
                }
                m_manager.remove(name);
                return 2;
            }
        }
    }

    if (m_persistence && !instance->get_test_mode() && !instance->is_lua_created())
        m_persistence->save_runtime(instance);

    // After the save, which is what it was carried this far for.
    if (!start_refusal.empty())
    {
        std::cout << start_refusal;
        return 1;
    }

    // After the save, because the supervisor describes the child with the same
    // runtime_config the state file holds and reads it back off the instance.
    if (autostart && !instance->get_test_mode())
    {
        reconcile_proxy_workers();

        // The cluster's reconciliation runs on the Raft tick, so it never waits for a worker: a failure shows as the runtime's state on a later tick.
        if (m_cluster_internal)
            return 0;

        // The answer waits for the process that decides it, because the script
        // runs, the port binds and the TLS pair is checked in the worker --
        // and the runtime is left `failed` rather than removed, so the
        // worker's reason is not the only record of a runtime the operator can
        // no longer ask about.
        const std::string created(name);
        auto verdict = [this, created](std::string& out)
        {
            std::string wmsg;
            const int   wrc = await_worker_startup(
                created, wmsg, std::chrono::steady_clock::now() + worker_startup_bound);
            if (wrc != 0)
            {
                out += wmsg;
                return wrc;
            }

            // The runtime may not exist any more, because the wait serves map
            // requests inline and a script's own `socketley.remove` frees a
            // placeholder that never reached setup(), so the name is re-resolved
            // rather than cached.
            if (!m_manager.get(created))
                return 0;

            // A script whose on_start raised is not a silent success, reported
            // last because nothing above is undone, and as exit 1 because the
            // fault is in the file the operator named; two places to ask,
            // because on_start runs wherever the script runs.
            if (std::string why = on_start_error(created); !why.empty())
            {
                out += "create " + created + ": " + why + "\n"
                       "the runtime is created and running, with whatever "
                       "on_start established before it raised; fix the script "
                       "and run `reload-lua " + created + "` to re-run it.\n";
                return 1;
            }
            return 0;
        };

        // A runtime of this name removed a moment ago may still have its worker, which this one's fork waits for.
        if (conn && m_spawn_waiting.contains(created))
        {
            park_reply(conn, {created}, [verdict](ipc_connection* c) { return verdict(c->write_buf); });
            return reply_parked;
        }
        std::string out;
        const int   rc = verdict(out);
        std::cout << out;
        return rc;
    }

    // ─── A DRY RUN LEAVES NOTHING BEHIND ────────────────────────────────────
    // --test skips the start and the save, and skipping the save was the whole
    // defect: try_create() made the runtime before the first flag was read and
    // nothing took it away, so a dry run held the name until the daemon
    // restarted -- and the real `create` that followed answered "runtime
    // already exists".  Worse, what it left was startable: `start` on it bound
    // the port and served, with no state file, so the daemon's next restart
    // dropped a running runtime with no record that it had been there.
    //
    // Removed rather than never created, because every flag parser writes into
    // an instance and there is nothing to validate against without one -- and
    // this is the form the two refusals above already use.
    if (instance->get_test_mode())
    {
        // What `plan` asks for: the runtime as `show` would write it, before it is gone -- a dns runtime's entrance
        // named as make_dns_entrance names it, which a dry run does not reach.
        if (m_plan_out && m_persistence)
        {
            if (type == runtime_dns)
            {
                auto* dns = static_cast<dns_instance*>(instance);
                const std::string proxy(dns->get_proxy());
                const bool resolver_only = dns->get_zones().empty() && dns->resolves();
                dns->set_proxy(proxy == "none" ? std::string()
                               : proxy.empty() && !resolver_only ? std::string(name) + "-proxy"
                                                                 : proxy);
            }
            *m_plan_out = m_persistence->format_json_pretty(m_persistence->read_from_instance(instance));
        }
        m_manager.remove(name);
    }

    return 0;
}

// `plan <type> <name> [flags]`: what `create` would keep of the runtime, as `show` writes it, kept nowhere -- made
// under a name of its own, so a runtime that exists by that name is planned as well.
int daemon_handler::cmd_plan(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 3 || pa.count + 1 >= MAX_ARGS)
    {
        std::cout << "usage: plan <type> <name> [flags]\n";
        return 1;
    }
    const std::string name(pa.args[2]);
    // Cut to leave room for its ending, or the longest name a runtime may have made a scratch name no runtime may have.
    std::string scratch = name.substr(0, std::min<size_t>(name.size(), 120)) + ".plan";
    while (m_manager.get(scratch))
        scratch += '_';
    parsed_args p = pa;
    p.args[0] = "create";
    p.hashes[0] = fnv1a("create");
    p.args[2] = scratch;
    p.hashes[2] = fnv1a(scratch);
    p.args[p.count] = "--test";
    p.hashes[p.count] = fnv1a("--test");
    ++p.count;
    std::string json;
    m_plan_out = &json;
    m_plan_for = name;
    const int rc = cmd_create(conn, p);
    m_plan_out = nullptr;
    m_plan_for.clear();
    if (rc != 0)
        return rc;
    // A value made of the name, as a default path is, is the one the real name gives.
    for (size_t at = json.find(scratch); at != std::string::npos; at = json.find(scratch, at + name.size()))
        json.replace(at, scratch.size(), name);
    std::cout << json;
    return 0;
}

std::vector<std::string> daemon_handler::resolve_names(const parsed_args& pa, size_t start)
{
    std::shared_lock lock(m_manager.mutex);
    auto names = resolve_names_impl(pa.args, pa.count, m_manager.list(), start);

    // ─── A LIST WITH A TYPO IN IT IS NOT A LIST THAT WORKED ─────────────────
    // resolve_names_impl skips an argument that names nothing, so `stop a
    // gibtsnicht` stopped a, said nothing and exited 0 -- and on `remove`, an
    // operator clearing two runtimes and misspelling one had every reason to
    // believe both were gone.  Collected here because this is the one function
    // that turns arguments into names; reported in process_command, which is
    // the one place that also holds the exit code.
    m_unresolved.clear();

    // Nothing resolved at all is check_empty_names' case, which already reports
    // it: recording here too would print the same line twice.
    if (names.empty())
        return names;

    for (size_t i = start; i < pa.count; ++i)
    {
        const std::string_view arg = pa.args[i];
        if (arg.empty() || arg[0] == '-')
            continue;

        // A glob is a query and "no match" is an answer to one, not a typo in
        // it -- `stop 'api*'` on a box with no api runtimes asked a question
        // and got the truth.
        if (arg.find_first_of("*?[") != std::string_view::npos)
            continue;

        if (std::find(names.begin(), names.end(), arg) == names.end())
            m_unresolved.emplace_back(arg);
    }

    return names;
}

int daemon_handler::make_dns_entrance(dns_instance* dns, bool start)
{
    std::string proxy(dns->get_proxy());
    // A resolver that serves no zone of its own has no names to route; one it is told of is one that exists.
    if (proxy == "none" || (dns->get_zones().empty() && dns->resolves()))
    {
        if (proxy == "none")
            dns->set_proxy("");
        return 0;
    }
    if (proxy.empty())
        proxy = std::string(dns->get_name()) + "-proxy";
    const auto drop = [&](const std::string& name)
    {
        m_manager.stop(name, m_loop);
        reconcile_proxy_workers();
        m_manager.remove(name);
        if (m_persistence)
            m_persistence->remove_runtime(name);
    };
    // Made by this create, as the dns runtime's child: stopped with it, started with it, removed with it.
    const auto make = [&](const std::string& name, std::vector<std::string> words, const char* what) -> bool
    {
        if (start)
            words.emplace_back("-s");
        std::string out;
        const int rc = run_internal(words, out, false);
        auto* made = m_manager.get(name);
        if (rc != 0 || !made)
        {
            std::cout << out << what << " '" << name << "' could not be made"
                      << (made ? "" : "; give --proxy another name, --proxy-port another port, or --proxy none") << "\n";
            if (made)
                drop(name);
            return false;
        }
        made->set_owner(dns->get_name());
        made->set_child_policy(runtime_instance::child_policy::stop);
        if (m_persistence)
            m_persistence->save_runtime(made);
        return true;
    };
    bool made_entrance = false;
    if (auto* there = m_manager.get(proxy))
    {
        // One made before, or by hand: taken as it is, provided it is an entrance.
        if (!runtime_names::is_entrance(*there))
        {
            std::cout << "--proxy: '" << proxy << "' is a runtime but no entrance (a proxy speaking HTTP without "
                      << "--backend); name another, or none\n";
            return 1;
        }
    }
    // Five minutes for a runtime's first byte, as a web server in front of sites gives them; two seconds is a mesh's.
    else if (!make(proxy, {"create", "proxy", proxy, "-p", std::to_string(dns->get_proxy_port()), "--tls",
                           "--backend-timeout", "5m"},
                   "the entrance"))
        return 1;
    else
        made_entrance = true;
    // An entrance made on 443 comes with port 80, where a browser typing the bare name arrives and is sent to
    // HTTPS; one taken as it is comes as it is.
    const std::string http = proxy + "-http";
    if (made_entrance && dns->get_proxy_port() == 443 && !m_manager.get(http) &&
        !make(http, {"create", "proxy", http, "-p", "80", "--redirect-https"}, "the redirect to HTTPS"))
    {
        drop(proxy);
        return 1;
    }
    dns->set_proxy(proxy);
    return 0;
}

void daemon_handler::ensure_dashboard_store(const std::string& state_dir)
{
    const std::string marker = state_dir + "/.metrics-made";
    struct stat st{};
    if (::stat(marker.c_str(), &st) == 0)
        return;
    const auto mark = [&] {
        if (!socketley::replace_file(marker, "", socketley::durability::none)) {}
    };
    std::string name = "metrics";
    {
        std::shared_lock lock(m_manager.mutex);
        for (const auto& [n, rt] : m_manager.list())
            if (rt->get_type() == runtime_metrics)
                return mark();
        if (m_manager.list().contains(std::string("metrics")))
            name = "socketley-metrics";
        if (m_manager.list().contains(name))
            return mark();
    }
    // Prometheus's port when it is free, else the next free one above it, on loopback as the runtime listens.
    uint16_t port = 0;
    for (uint16_t p = socketley::metrics::default_port; p < socketley::metrics::default_port + 100 && !port; ++p)
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            break;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(p);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0)
            port = p;
        ::close(fd);
    }
    if (!port)
    {
        LOG_WARN("dashboard: no port from 9090 to 9189 is free for its metrics runtime; history and alerts wait for one "
                 "made by hand: socketley create metrics metrics -p <port> -s");
        return;
    }
    std::string out;
    if (run_internal({"create", "metrics", name, "-p", std::to_string(port), "-s"}, out, false) != 0)
    {
        LOG_WARN(("dashboard: its metrics runtime could not be made: " + out).c_str());
        return;
    }
    mark();
    LOG_INFO(("dashboard: made the metrics runtime " + name + " on 127.0.0.1:" + std::to_string(port) +
              ", which keeps the history and raises the alerts")
                 .c_str());
}

// The entrances a dns runtime made for itself, which go where it goes.
std::vector<std::string> daemon_handler::dns_entrance_children(std::string_view dns_name) const
{
    std::vector<std::string> out;
    const auto* dns = m_manager.get(dns_name);
    if (!dns || dns->get_type() != runtime_dns)
        return out;
    for (const auto& child : m_manager.get_children(dns_name))
        if (const auto* c = m_manager.get(child); c && runtime_names::is_entrance(*c))
            out.push_back(child);
    return out;
}

int daemon_handler::cmd_start(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        std::cout << command_usage::line("start");
        return 1;
    }

    bool want_interactive = false;
    for (size_t i = 1; i < pa.count; ++i)
    {
        if (pa.args[i] == "-i")
        {
            want_interactive = true;
            break;
        }
    }

    auto names = resolve_names(pa);
    int rc = check_empty_names(names, pa, "runtime not found: ", conn);
    if (rc >= 0) return rc;
    const size_t withheld_start = withhold_cluster_names(names, "start", conn);
    if (names.empty())
        return withheld_start ? 1 : 0;
    // Counted before the entrances join, which start with their dns runtime and are no second name the operator gave.
    const size_t named = names.size();
    // A dns runtime's entrance starts with it.
    for (size_t k = 0, n = names.size(); k < n; ++k)
        for (auto& child : dns_entrance_children(names[k]))
            if (std::find(names.begin(), names.end(), child) == names.end())
                if (const auto* c = m_manager.get(child); c && c->get_state() != runtime_running)
                    names.push_back(std::move(child));

    if (want_interactive && named > 1)
    {
        conn->write_buf = "cannot use -i with multiple runtimes\n";
        return 1;
    }

    // Refused before anything is started rather than after, and it stays a
    // refusal because a proxy has no stream for typed input to mean anything
    // on.
    if (want_interactive)
    {
        if (auto* first = m_manager.get(names.front());
            first && first->get_type() == runtime_proxy)
        {
            conn->write_buf =
                "interactive mode is not offered for a proxy: a proxy relays "
                "between a client and a backend and has no stream of its own for "
                "typed input to join. Nothing was started; run `start " +
                std::string(names.front()) + "` without -i.\n";
            return 1;
        }
    }

    int failed = 0;
    // The ones this command actually brought up, collected because a
    // worker-backed runtime's verdict cannot be read until
    // reconcile_proxy_workers() has forked the child.
    std::vector<std::string> started;
    for (const auto& n : names)
    {
        // Allow -i on already-running runtimes (attach without start)
        auto* inst = m_manager.get(n);
        bool already_running = inst && inst->get_state() == runtime_running;

        if (!already_running)
        {
            // Refuse to bring up a listener that would serve cleartext under a
            // configuration promising encryption, reached by runtimes restored
            // from a state file written before TLS was gated.
            if (const std::string msg = instance_tls_refusal(inst); !msg.empty())
            {
                conn->write_buf += std::string(n) + ": " + msg;
                ++failed;
                continue;
            }

            // Reached by a runtime whose shard count came from a hand-written
            // state file, which start() also refuses -- but only this puts the
            // reason on the terminal of whoever typed `start`.
            if (const std::string msg = instance_shards_refusal(inst); !msg.empty())
            {
                conn->write_buf += std::string(n) + ": " + msg;
                ++failed;
                continue;
            }

            // The persistence pair on the same reasoning: only a hand-written
            // state file can hold an interval without a path.
            if (const std::string msg = instance_cache_persist_refusal(inst);
                !msg.empty())
            {
                conn->write_buf += std::string(n) + ": " + msg;
                ++failed;
                continue;
            }

            // And the server's --mode set, named here rather than left to
            // start(): the runtime would refuse there anyway, but this reply
            // carries the runtime's name and start()'s only goes to the log.
            if (const std::string msg = instance_server_mode_refusal(inst);
                !msg.empty())
            {
                conn->write_buf += std::string(n) + ": " + msg;
                ++failed;
                continue;
            }

            std::string refusal;
            if (!m_manager.start(n, m_loop, &refusal))
            {
                conn->write_buf += refusal.empty()
                                       ? "failed to start: " + std::string(n) + "\n"
                                       : refusal;
                ++failed;
                continue;
            }
            if (m_persistence)
                m_persistence->set_was_running(n, true);
            inst = m_manager.get(n);
            started.push_back(n);

            // The runtime is up and its script's set-up is not, counted rather
            // than returned because `start a b c` has to start b and c, with
            // was_running set anyway and the reason read below, where a
            // worker's frame has arrived.
        }

        // A dns runtime's entrance joined names after the refusal above and is no stream for typed input either.
        if (want_interactive && inst && inst->get_type() != runtime_proxy)
        {
            // The proxy case was refused above, before anything was started.
            conn->interactive = true;
            conn->interactive_name = n;
            // The daemon's own record of who is attached, which is what
            // close_client() and teardown() read to detach.  It is NOT what
            // delivers: the messages happen in the worker.
            inst->add_interactive_fd(conn->fd);
            grant_interactive_to_workers(n, conn->fd);
        }
    }

    // Any runtime just moved into `running` in a worker now needs its child,
    // done here rather than on the health timer so `start` followed
    // immediately by a request works.
    reconcile_proxy_workers();

    // As in create: the Raft tick does not wait for a worker.
    if (m_cluster_internal)
        return failed > 0 ? 1 : 0;

    // `start` waits for the answer exactly as `create -s` does, because it was
    // reporting success for a start that did not happen -- one child's startup
    // for the whole command, since every child is forked before any is waited
    // on.
    if (!started.empty())
    {
        // A runtime whose last worker has not exited is forked when it has, and the reply waits for that, not the loop.
        if (conn && any_spawn_waiting(started))
        {
            park_reply(conn, started, [this, started, failed](ipc_connection* c)
                       { return failed + await_started(c->write_buf, started, "start") > 0 ? 1 : 0; });
            return reply_parked;
        }
        failed += await_started(conn->write_buf, started, "start");
    }

    return failed > 0 ? 1 : 0;
}

int daemon_handler::await_started(std::string& out, const std::vector<std::string>& names,
                                  std::string_view verb)
{
    int failed = 0;
    const auto deadline = std::chrono::steady_clock::now() + worker_startup_bound;
    for (const auto& n : names)
    {
        std::string wmsg;
        if (await_worker_startup(n, wmsg, deadline) != 0)
        {
            out += wmsg;
            ++failed;
            continue;   // it is not serving; on_start is the smaller news
        }

        // The runtime is up and its script's set-up is not, counted rather
        // than returned, with was_running set anyway because the operator
        // asked for this runtime to be up and it is.
        if (std::string why = on_start_error(n); !why.empty())
        {
            out += std::string(verb) + " " + n + ": " + why + "\n"
                 + "the runtime is running, with whatever on_start "
                   "established before it raised; fix the script and "
                   "run `reload-lua " + n + "` to re-run it.\n";
            ++failed;
        }
    }
    return failed;
}

int daemon_handler::cmd_stop(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = command_usage::line("stop");
        return 1;
    }

    auto names = resolve_names(pa);
    int rc = check_empty_names(names, pa, "runtime not found: ", conn);
    if (rc >= 0) return rc;
    const size_t withheld = withhold_cluster_names(names, "stop", conn);

    for (const auto& n : names)
    {
        if (m_manager.stop(n, m_loop) && m_persistence)
            m_persistence->set_was_running(n, false);
    }

    // Takes down the children of everything that just stopped, before the
    // command returns: `stop` has to mean the port is free by the time the CLI
    // exits, whichever side the proxy was running on.
    reconcile_proxy_workers();

    // And that its files are closed: a worker told to go closes its logs as it exits, which a stop that answered at
    // once left to happen behind the CLI's back (a stream's last seal cut what an operator wrote into a segment after
    // the stop). The answer waits for the workers to exit, three seconds at most, so that with the tick's second it
    // comes inside the CLI's five.
    if (conn && !m_cluster_internal)
    {
        std::vector<std::string> exiting;
        for (const auto& n : names)
            if (predecessor_running(n))
                exiting.push_back(n);
        if (!exiting.empty())
        {
            const int rc = withheld ? 1 : 0;
            park_reply(conn, std::move(exiting), [rc](ipc_connection*) { return rc; }, true,
                       std::chrono::steady_clock::now() + std::chrono::seconds(3));
            return reply_parked;
        }
    }
    return withheld ? 1 : 0;
}

int daemon_handler::cmd_remove(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = command_usage::line("remove");
        return 1;
    }

    auto names = resolve_names(pa);
    int rc = check_empty_names(names, pa, "runtime not found: ", conn);
    if (rc >= 0) return rc;
    const size_t withheld = withhold_cluster_names(names, "remove", conn);
    // A dns runtime's entrance is removed with it -- unless another dns runtime that stays names it too, which
    // then becomes its parent.
    for (size_t k = 0, n = names.size(); k < n; ++k)
        for (auto& child : dns_entrance_children(names[k]))
        {
            if (std::find(names.begin(), names.end(), child) != names.end())
                continue;
            std::string heir;
            {
                std::shared_lock lock(m_manager.mutex);
                for (const auto& [other, rt] : m_manager.list())
                    if (rt->get_type() == runtime_dns &&
                        (static_cast<const dns_instance*>(rt.get())->get_proxy() == child ||
                         std::string(static_cast<const dns_instance*>(rt.get())->get_proxy()) + "-http" == child) &&
                        std::find(names.begin(), names.end(), other) == names.end())
                    {
                        heir = other;
                        break;
                    }
            }
            if (heir.empty())
                names.push_back(std::move(child));
            else if (auto* c = m_manager.get(child))
            {
                c->set_owner(heir);
                if (m_persistence)
                    m_persistence->save_runtime(c);
            }
        }

    // A caller cannot mean "signal me".  Removing an external runtime SIGTERMs
    // the pid it attached with, which is right for an operator and fatal for
    // the process itself: daemon_detach() sends this command and then waits for
    // the reply, so the signal landed on a program inside its own detach --
    // and daemon_attach() registers that same call with atexit, so it landed
    // on every SDK program that had ever attached, at exit.
    const pid_t asking = peer_pid(conn ? conn->fd : -1);

    for (const auto& n : names)
    {
        auto* inst = m_manager.get(n);
        if (!inst || inst->get_state() != runtime_running)
            continue;
        if (inst->is_external() && asking > 0 && inst->get_pid() == asking)
            continue;   // unregistered below; the state it leaves in is not read
        m_manager.stop(n, m_loop);
    }

    // Before the instances leave the map, because the supervisor holds a
    // pointer to the placeholder it writes stats into and that pointer must be
    // dropped while the object is still there.
    reconcile_proxy_workers();

    for (const auto& n : names)
    {
        // Nothing is held on this side any more, because remove() hands the
        // runtime to the manager's graveyard -- and the list that used to hold
        // it here was emptied by a timeout whose answer nobody read.
        // Its index describes objects nobody answers for any more, and a job made again under the name starts empty.
        const auto* gone = m_manager.get(n);
        const bool sync_job = gone && gone->get_type() == runtime_sync;
        // A broker's sessions under the state directory go with it; a file of its own naming is the operator's.
        // And a resolver's cache snapshot, which a runtime made again under the name would otherwise start from.
        const bool broker_state = gone && ((gone->get_type() == runtime_mqtt &&
                                            static_cast<const mqtt_instance*>(gone)->get_persistent() ==
                                                mqtt_default_snapshot(n)) ||
                                           gone->get_type() == runtime_mail || gone->get_type() == runtime_dns);
        const runtime_type gone_type = gone ? gone->get_type() : runtime_server;
        if (m_manager.remove(n))
        {
            // Its cgroup goes once its processes have, and a sweep at the next start takes one that outlived them.
            socketley::cgroup::host().remove(n);
            if (m_persistence)
                m_persistence->remove_runtime(n);
            // A runtime gone gives a dns runtime no records: an idp's _kerberos, a mail runtime's MX, a share's SRV.
            if (!dns_feed::write_records(n, {}))
                LOG_WARN((n + ": its DNS records were not removed").c_str());
            if (sync_job && ::unlink(sync_index_path(n).c_str()) != 0 && errno != ENOENT)
                LOG_WARN(("sync " + n + ": its index was not removed: " + std::strerror(errno)).c_str());
            if (broker_state)
                m_forget_snapshots[n] = gone_type;
        }
    }

    forget_settled_snapshots();
    return withheld ? 1 : 0;
}

void daemon_handler::forget_settled_snapshots()
{
    for (auto it = m_forget_snapshots.begin(); it != m_forget_snapshots.end();)
    {
        if (predecessor_running(it->first))
        {
            ++it;
            continue;
        }
        if (it->second == runtime_mail)
            mail_forget_state(it->first);
        else if (it->second == runtime_dns)
            dns_forget_cache(it->first);
        else
            mqtt_forget_snapshots(it->first);
        it = m_forget_snapshots.erase(it);
    }
}

// The refusal `ls` and `ps` share, because both read a set of column names out
// of a switch and neither had a `default:`: `socketley ls --grp` printed the
// whole table and exited 0, and so did `--format` with its value forgotten.
// The usage comes from command_usage so the columns named here and the ones
// `ls --help` prints cannot be two different lists.
static std::string listing_arg_refusal(const char* verb, std::string_view arg)
{
    std::string out;

    // Not a flag at all: neither verb takes a name, and the operator who typed
    // one wants the command that does.
    if (!arg.empty() && arg.front() != '-')
        out = "unknown argument: " + std::string(arg) + "\n"
              "  " + verb + " lists every runtime and takes no names.\n"
              "  For one: socketley show " + std::string(arg) + "\n";
    else
        out = "unknown flag: " + std::string(arg) + "\n";

    return out + "  " + command_usage::line(verb);
}

namespace
{
// Bytes of a record put into a text answer: the control socket ends an answer at a NUL, so one is written as U+FFFD
// (--format json keeps every byte).
std::string answer_text(std::string_view b)
{
    std::string out;
    out.reserve(b.size());
    for (const char ch : b)
        if (ch == '\0')
            out += "\xEF\xBF\xBD";
        else
            out += ch;
    return out;
}

// A stream's logs and groups as its shards last reported them, for ls --json and ps --json: topics as any shard has
// them, the rest summed over the shards; empty for every other runtime.
std::string stream_json_block(const runtime_instance& instance)
{
    if (instance.get_type() != runtime_stream)
        return {};
    uint64_t topics = 0, parts = 0, bytes = 0, groups = 0, lag = 0, lag_max = 0, relayed = 0;
    socketley::stats_text::for_each_field(instance.stat_detail_snapshot(), [&](std::string_view k, std::string_view v) {
        uint64_t n = 0;
        std::from_chars(v.data(), v.data() + v.size(), n);
        if (k == "topics") topics = std::max(topics, n);
        else if (k == "partitions_leader") parts += n;
        else if (k == "log_bytes") bytes += n;
        else if (k == "groups") groups += n;
        else if (k == "consumer_lag_sum") lag += n;
        else if (k == "consumer_lag_max") lag_max = std::max(lag_max, n);
        else if (k == "relayed_bytes") relayed += n;
    });
    return ",\"stream\":{\"topics\":" + std::to_string(topics) + ",\"partitions\":" + std::to_string(parts) +
           ",\"log_bytes\":" + std::to_string(bytes) + ",\"groups\":" + std::to_string(groups) + ",\"consumer_lag\":" +
           std::to_string(lag) + ",\"consumer_lag_max\":" + std::to_string(lag_max) + ",\"relayed_bytes\":" +
           std::to_string(relayed) + "}";
}
}   // namespace

int daemon_handler::cmd_ls(ipc_connection* conn, const parsed_args& pa)
{
    std::shared_lock lock(m_manager.mutex);

    const auto& runtimes = m_manager.list();

    bool silent = false;
    bool json_format = false;
    bool col_id = false, col_name = false, col_type = false, col_port = false;
    bool col_status = false, col_conn = false, col_owner = false, col_created = false;
    bool col_group = false;

    for (size_t i = 1; i < pa.count; ++i)
    {
        switch (pa.hashes[i])
        {
            case fnv1a("-s"):
            case fnv1a("--silent"):  silent     = true; break;
            case fnv1a("--json"):
            case fnv1a("-j"):        json_format = true; break;
            case fnv1a("--id"):      col_id      = true; break;
            case fnv1a("--name"):    col_name    = true; break;
            case fnv1a("--type"):    col_type    = true; break;
            case fnv1a("--port"):    col_port    = true; break;
            case fnv1a("--status"):  col_status  = true; break;
            case fnv1a("--conn"):    col_conn    = true; break;
            case fnv1a("--owner"):   col_owner   = true; break;
            case fnv1a("--created"): col_created = true; break;
            case fnv1a("--group"):   col_group   = true; break;

            // `--format json` is the only spelling there is, so anything else
            // is refused rather than answered in a format the operator did not
            // ask for -- and a missing value is refused too, where it used to
            // be dropped and the table printed.
            case fnv1a("--format"):
                if (i + 1 >= pa.count)
                {
                    conn->write_buf = "--format requires a value (the only one is json)\n";
                    return 1;
                }
                ++i;
                if (pa.hashes[i] != fnv1a("json"))
                {
                    conn->write_buf = "unknown format: " + std::string(pa.args[i]) +
                                      " (the only one is json)\n";
                    return 1;
                }
                json_format = true;
                break;

            default:
                conn->write_buf = listing_arg_refusal("ls", pa.args[i]);
                return 1;
        }
    }

    // `-s` with no column named prints only runtime names, as documented,
    // rather than the whole table with the header off.
    if (silent && !col_id && !col_name && !col_type && !col_port &&
        !col_status && !col_conn && !col_owner && !col_created && !col_group)
        col_name = true;

    bool any_col = col_id || col_name || col_type || col_port ||
                   col_status || col_conn || col_owner || col_created || col_group;

    // Checked here rather than at the top because an empty listing is exactly
    // where the wrong daemon looks like an idle one, and the hint below is the
    // only thing that would say otherwise.
    if (runtimes.empty())
    {
        if (!json_format && !any_col && !silent)
            conn->write_buf = daemon_hint();
        return 0;
    }

    if (json_format)
    {
        std::ostringstream out;
        out << "[";
        bool first = true;
        for (const auto& [name, instance] : runtimes)
        {
            if (!first) out << ",";
            first = false;
            const char* state_str = state_to_string(instance->get_state());
            // The port it will actually bind, not the raw zero an unset -p
            // leaves: a server with no -p serves on 8000 and this column
            // read "-".  See runtime_instance::effective_port().
            uint16_t port = instance->effective_port();
            auto owner = instance->get_owner();
            auto group = instance->get_group();
            // Escaped, all of them, because a group and an owner are arbitrary
            // operator strings -- and where a runtime with no port listens,
            // empty for every other runtime.
            const std::string_view listen_path = instance->get_listen_path();
            out << "{\"id\":\"" << socketley::json::escape(instance->get_id())
                << "\",\"name\":\"" << socketley::json::escape(name)
                << "\",\"type\":\"" << type_to_string(instance->get_type())
                << "\",\"port\":" << port
                << ",\"listen\":\""
                << (listen_path.empty() ? std::string()
                                        : "unix:" + socketley::json::escape(listen_path))
                << "\",\"bind\":\"" << socketley::json::escape(instance->get_bind_spec())
                << "\",\"status\":\"" << state_str
                << "\",\"last_stop\":\"" << socketley::json::escape(instance->stop_exit())
                << "\",\"restarts\":" << instance->restart_count()
                << ",\"connections\":" << instance->reported_connection_count()
                << ",\"owner\":\"" << socketley::json::escape(owner)
                << "\",\"group\":\"" << socketley::json::escape(group)
                << "\",\"cluster\":" << (instance->is_cluster_owned() ? "true" : "false");
            out << stream_json_block(*instance);
            out << "}";
        }
        out << "]\n";
        conn->write_buf = out.str();
        return 0;
    }

    std::ostringstream out;
    out << std::left;

    if (!any_col)
    {
        size_t w_name = 0, w_type = 0, w_owner = 0, w_status = 0;
        for (const auto& [name, instance] : runtimes)
        {
            w_name  = std::max(w_name, name.size());
            w_type  = std::max(w_type, std::strlen(type_to_string(instance->get_type())));
            w_owner = std::max(w_owner, instance->get_owner().size());
            w_status = std::max(w_status, state_column(instance.get()).size());
        }
        const int cw_name   = col_width(16, w_name);
        const int cw_type   = col_width(8,  w_type);
        const int cw_owner  = col_width(12, w_owner);
        const int cw_status = col_width(20, w_status);

        if (!silent)
            out << std::setw(10) << "ID"
                << std::setw(cw_name) << "NAME"
                << std::setw(cw_type) << "TYPE"
                << std::setw(8)  << "PORT"
                << std::setw(6)  << "CONN"
                << std::setw(cw_owner) << "OWNED BY"
                << std::setw(cw_status) << "STATUS"
                << "CREATED\n";

        for (const auto& [name, instance] : runtimes)
        {
            const std::string status_buf = state_column(instance.get());
            const char* status_str = status_buf.c_str();
            // The port it will actually bind, not the raw zero an unset -p
            // leaves: a server with no -p serves on 8000 and this column
            // read "-".  See runtime_instance::effective_port().
            uint16_t port = instance->effective_port();
            auto owner = instance->get_owner();
            out << std::setw(10) << instance->get_id()
                << std::setw(cw_name) << name
                << std::setw(cw_type) << type_to_string(instance->get_type())
                << std::setw(8)  << (port > 0 ? std::to_string(port) : "-")
                << std::setw(6)  << instance->reported_connection_count()
                << std::setw(cw_owner) << (owner.empty() ? "-" : std::string(owner))
                << std::setw(cw_status) << status_str
                << format_time_ago(instance->get_created_time()) << "\n";
        }
    }
    else
    {
        if (!silent)
        {
            bool first = true;
            auto hdr = [&](const char* h) { if (!first) out << '\t'; out << h; first = false; };
            if (col_id)      hdr("ID");
            if (col_name)    hdr("NAME");
            if (col_type)    hdr("TYPE");
            if (col_port)    hdr("PORT");
            if (col_conn)    hdr("CONN");
            if (col_owner)   hdr("OWNER");
            if (col_group)   hdr("GROUP");
            if (col_status)  hdr("STATUS");
            if (col_created) hdr("CREATED");
            out << '\n';
        }

        for (const auto& [name, instance] : runtimes)
        {
            std::string status = state_column(instance.get());
            // The port it will actually bind, not the raw zero an unset -p
            // leaves: a server with no -p serves on 8000 and this column
            // read "-".  See runtime_instance::effective_port().
            uint16_t port = instance->effective_port();
            auto owner = instance->get_owner();
            auto group = instance->get_group();
            bool first = true;
            auto col = [&](const std::string& v) { if (!first) out << '\t'; out << v; first = false; };
            if (col_id)      col(std::string(instance->get_id()));
            if (col_name)    col(std::string(name));
            if (col_type)    col(std::string(type_to_string(instance->get_type())));
            if (col_port)    col(port > 0 ? std::to_string(port) : "-");
            if (col_conn)    col(std::to_string(instance->reported_connection_count()));
            if (col_owner)   col(owner.empty() ? "-" : std::string(owner));
            if (col_group)   col(group.empty() ? "-" : std::string(group));
            if (col_status)  col(status);
            if (col_created) col(format_time_ago(instance->get_created_time()));
            out << '\n';
        }
    }

    if (!any_col && !silent)
        out << daemon_hint();

    conn->write_buf = out.str();
    return 0;
}

// Bare `ps` lists running runtimes and `-a` widens it, because `failed` is
// exactly the state you go looking for and was the one state this could not
// show.
int daemon_handler::cmd_ps(ipc_connection* conn, const parsed_args& pa)
{
    // For --json, whose rows carry the workers' figures: asked of them before the list is held, as in cmd_stats.
    std::unordered_map<std::string, int64_t> ages;
    bool wants_figures = false;
    for (size_t i = 1; i < pa.count; ++i)
        wants_figures = wants_figures || pa.args[i] == "--json" || pa.args[i] == "-j" ||
                        (pa.args[i] == "--format" && i + 1 < pa.count && pa.args[i + 1] == "json");
    if (wants_figures)
    {
        std::vector<std::string> running;
        {
            std::shared_lock names_lock(m_manager.mutex);
            for (const auto& [name, instance] : m_manager.list())
                if (instance->get_state() == runtime_running)
                    running.emplace_back(name);
        }
        fresh_figures(running, ages);
    }

    std::shared_lock lock(m_manager.mutex);

    const auto& runtimes = m_manager.list();

    bool silent = false;
    bool json_format = false;
    bool all = false;
    bool col_id = false, col_name = false, col_type = false, col_port = false;
    bool col_uptime = false, col_conn = false, col_owner = false, col_created = false;

    for (size_t i = 1; i < pa.count; ++i)
    {
        switch (pa.hashes[i])
        {
            case fnv1a("-s"):
            case fnv1a("--silent"):  silent     = true; break;
            case fnv1a("--json"):
            case fnv1a("-j"):        json_format = true; break;
            case fnv1a("-a"):
            case fnv1a("--all"):     all         = true; break;
            case fnv1a("--id"):      col_id      = true; break;
            case fnv1a("--name"):    col_name    = true; break;
            case fnv1a("--type"):    col_type    = true; break;
            case fnv1a("--port"):    col_port    = true; break;
            case fnv1a("--uptime"):  col_uptime  = true; break;
            case fnv1a("--status"):  col_uptime  = true; break;
            case fnv1a("--conn"):    col_conn    = true; break;
            case fnv1a("--owner"):   col_owner   = true; break;
            case fnv1a("--created"): col_created = true; break;

            // As in cmd_ls, and for the same two reasons.
            case fnv1a("--format"):
                if (i + 1 >= pa.count)
                {
                    conn->write_buf = "--format requires a value (the only one is json)\n";
                    return 1;
                }
                ++i;
                if (pa.hashes[i] != fnv1a("json"))
                {
                    conn->write_buf = "unknown format: " + std::string(pa.args[i]) +
                                      " (the only one is json)\n";
                    return 1;
                }
                json_format = true;
                break;

            default:
                conn->write_buf = listing_arg_refusal("ps", pa.args[i]);
                return 1;
        }
    }

    // Nothing to list means no output rather than an empty table, with the
    // flags parsed above because `-a` decides what nothing to list means.
    const auto listed = [&](const runtime_instance* inst)
    { return all || inst->get_state() == runtime_running; };

    // As in cmd_ls: `-s` alone is the names-only listing both the man page and
    // the help script promise; a named column keeps it meaning header-off.
    if (silent && !col_id && !col_name && !col_type && !col_port &&
        !col_uptime && !col_conn && !col_owner && !col_created)
        col_name = true;

    bool any_col = col_id || col_name || col_type || col_port ||
                   col_uptime || col_conn || col_owner || col_created;

    if (std::none_of(runtimes.begin(), runtimes.end(),
                     [&](const auto& p) { return listed(p.second.get()); }))
    {
        if (!json_format && !any_col && !silent)
            conn->write_buf = daemon_hint();
        return 0;
    }

    if (json_format)
    {
        std::ostringstream out;
        out << "[";
        bool first = true;
        for (const auto& [name, instance] : runtimes)
        {
            if (!listed(instance.get()))
                continue;
            if (!first) out << ",";
            first = false;
            // The port it will actually bind, not the raw zero an unset -p
            // leaves: a server with no -p serves on 8000 and this column
            // read "-".  See runtime_instance::effective_port().
            uint16_t port = instance->effective_port();
            auto owner = instance->get_owner();
            auto group = instance->get_group();
            const bool running = instance->get_state() == runtime_running;
            // The state is read rather than written as "running", because
            // under -a a literal would be a row for a failed runtime claiming
            // to be up.
            const std::string_view listen_path = instance->get_listen_path();
            out << "{\"id\":\"" << socketley::json::escape(instance->get_id())
                << "\",\"name\":\"" << socketley::json::escape(name)
                << "\",\"type\":\"" << type_to_string(instance->get_type())
                << "\",\"port\":" << port
                << ",\"listen\":\""
                << (listen_path.empty() ? std::string()
                                        : "unix:" + socketley::json::escape(listen_path))
                << "\",\"bind\":\"" << socketley::json::escape(instance->get_bind_spec())
                << "\",\"status\":\"" << state_json(instance->get_state())
                << "\",\"uptime\":\""
                << (running ? format_uptime(instance->get_start_time()) : std::string())
                << "\",\"restarts\":" << instance->restart_count()
                << ",\"connections\":" << instance->reported_connection_count()
                << ",\"owner\":\"" << socketley::json::escape(owner)
                << "\",\"group\":\"" << socketley::json::escape(group)
                << "\",\"cluster\":" << (instance->is_cluster_owned() ? "true" : "false");
            if (const auto age = ages.find(std::string(name)); age != ages.end())
                out << ",\"figures_age_ms\":" << age->second;
            out << stream_json_block(*instance) << "}";
        }
        out << "]\n";
        conn->write_buf = out.str();
        return 0;
    }

    std::ostringstream out;
    out << std::left;

    if (!any_col)
    {
        // Over the rows this will print, not every runtime: `ps` without -a
        // leaves the stopped ones out and their names should not widen it.
        size_t w_name = 0, w_type = 0, w_owner = 0, w_status = 0;
        for (const auto& [name, instance] : runtimes)
        {
            if (!listed(instance.get()))
                continue;
            w_name  = std::max(w_name, name.size());
            w_type  = std::max(w_type, std::strlen(type_to_string(instance->get_type())));
            w_owner = std::max(w_owner, instance->get_owner().size());
            w_status = std::max(w_status, state_column(instance.get()).size());
        }
        const int cw_name   = col_width(16, w_name);
        const int cw_type   = col_width(8,  w_type);
        const int cw_owner  = col_width(12, w_owner);
        const int cw_status = col_width(20, w_status);

        if (!silent)
            out << std::setw(10) << "ID"
                << std::setw(cw_name) << "NAME"
                << std::setw(cw_type) << "TYPE"
                << std::setw(8)  << "PORT"
                << std::setw(6)  << "CONN"
                << std::setw(cw_owner) << "OWNED BY"
                << std::setw(cw_status) << "STATUS"
                << "CREATED\n";

        for (const auto& [name, instance] : runtimes)
        {
            if (!listed(instance.get()))
                continue;
            // The port it will actually bind, not the raw zero an unset -p
            // leaves: a server with no -p serves on 8000 and this column
            // read "-".  See runtime_instance::effective_port().
            uint16_t port = instance->effective_port();
            auto owner = instance->get_owner();
            out << std::setw(10) << instance->get_id()
                << std::setw(cw_name) << name
                << std::setw(cw_type) << type_to_string(instance->get_type())
                << std::setw(8)  << (port > 0 ? std::to_string(port) : "-")
                << std::setw(6)  << instance->reported_connection_count()
                << std::setw(cw_owner) << (owner.empty() ? "-" : std::string(owner))
                << std::setw(cw_status) << state_column(instance.get())
                << format_time_ago(instance->get_created_time()) << "\n";
        }
    }
    else
    {
        if (!silent)
        {
            bool first = true;
            auto hdr = [&](const char* h) { if (!first) out << '\t'; out << h; first = false; };
            if (col_id)      hdr("ID");
            if (col_name)    hdr("NAME");
            if (col_type)    hdr("TYPE");
            if (col_port)    hdr("PORT");
            if (col_conn)    hdr("CONN");
            if (col_owner)   hdr("OWNER");
            if (col_uptime)  hdr("UPTIME");
            if (col_created) hdr("CREATED");
            out << '\n';
        }

        for (const auto& [name, instance] : runtimes)
        {
            if (!listed(instance.get()))
                continue;
            // The port it will actually bind, not the raw zero an unset -p
            // leaves: a server with no -p serves on 8000 and this column
            // read "-".  See runtime_instance::effective_port().
            uint16_t port = instance->effective_port();
            auto owner = instance->get_owner();
            bool first = true;
            auto col = [&](const std::string& v) { if (!first) out << '\t'; out << v; first = false; };
            if (col_id)      col(std::string(instance->get_id()));
            if (col_name)    col(std::string(name));
            if (col_type)    col(std::string(type_to_string(instance->get_type())));
            if (col_port)    col(port > 0 ? std::to_string(port) : "-");
            if (col_conn)    col(std::to_string(instance->reported_connection_count()));
            if (col_owner)   col(owner.empty() ? "-" : std::string(owner));
            if (col_uptime)  col(state_column(instance.get()));
            if (col_created) col(format_time_ago(instance->get_created_time()));
            out << '\n';
        }
    }

    if (!any_col && !silent)
        out << daemon_hint();

    conn->write_buf = out.str();
    return 0;
}

// The one command whose answer is the daemon itself, leading with a literal no
// other program produces by accident and carrying the version and pid, cheap
// enough to run ahead of every CLI command.
int daemon_handler::cmd_startup(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2 || !conn)
        return 1;
    const std::string name(pa.args[1]);
    std::string out;
    const int rc = await_worker_startup(name, out, std::chrono::steady_clock::now());
    if (rc != 2)
    {
        conn->write_buf = std::move(out);
        return rc;
    }
    // Still starting: the CPU its workers have used, which grows while one reads its files and not while one is wedged.
    uint64_t ticks = 0;
    if (auto it = m_proxy_workers.find(name); it != m_proxy_workers.end())
        for (const auto& sup : it->second)
            if (sup->pid() > 0)
            {
                if (socketley::proc_stat st; socketley::read_proc_stat(sup->pid(), st))
                    ticks += st.utime + st.stime;
            }
    conn->write_buf = "starting " + std::to_string(ticks) + "\n";
    return 2;
}

int daemon_handler::cmd_ping(ipc_connection* conn)
{
    if (!conn)
        return 0;

    std::ostringstream out;
    out << socketley::daemon_ident_prefix << SOCKETLEY_VERSION
        << ' ' << getpid();

    // And which executable this daemon is, which the version cannot answer,
    // read fresh because the link gains " (deleted)" the moment the file is
    // unlinked -- and last in the reply, because a path may contain spaces.
    std::string exe;
    uint64_t    dev = 0, ino = 0;
    if (socketley::self_exe_identity(exe, dev, ino))
        out << ' ' << dev << ':' << ino << ' ' << exe;

    out << '\n';
    conn->write_buf = out.str();
    return 0;
}

int daemon_handler::cmd_owner(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = command_usage::line("owner");
        return 1;
    }

    auto* inst = m_manager.get(pa.args[1]);
    if (!inst)
    {
        conn->write_buf = "runtime not found\n";
        return 1;
    }

    std::ostringstream out;
    auto owner = inst->get_owner();
    out << "name:" << inst->get_name() << "\n";
    out << "owner:" << (owner.empty() ? "-" : std::string(owner)) << "\n";
    out << "on_parent_stop:" << (inst->get_child_policy() == runtime_instance::child_policy::remove ? "remove" : "stop") << "\n";

    auto children = m_manager.get_children(inst->get_name());
    out << "children:" << children.size() << "\n";
    for (auto& c : children)
        out << "  " << c << "\n";

    conn->write_buf = out.str();
    return 0;
}

// One rule and two callers, written as one function because two copies of the
// routing would be two answers to "is a send delivered", which this tree has
// already got wrong in exactly this place.
bool daemon_handler::deliver_to_runtime(std::string_view name,
                                        std::string_view message,
                                        std::string& why,
                                        const proxy_supervisor* exclude)
{
    auto* instance = m_manager.get(name);
    if (!instance)
    {
        why = "runtime not found: " + std::string(name);
        return false;
    }

    if (instance->get_state() != runtime_running)
    {
        why = "runtime is not running: " + std::string(name);
        return false;
    }

    if (instance->get_type() != runtime_server && instance->get_type() != runtime_client)
    {
        why = "send is only supported for server and client runtimes";
        return false;
    }

    // The connections are wherever the runtime is, because calling
    // broadcast() on a placeholder succeeded, returned 0, and sent the
    // message nowhere.
    if (instance->is_out_of_process())
    {
        // deliver_to_worker() fans the message out across every shard and
        // answers true if any took it.
        if (!deliver_to_worker(name, message, exclude))
        {
            // With `exclude` set this is a sibling fan-out with no siblings
            // left, so nothing was owed a delivery and it is not an error.
            if (exclude)
                if (const auto it = m_proxy_workers.find(std::string(name));
                    it != m_proxy_workers.end() && it->second.size() <= 1)
                    return true;
            why ="could not reach the worker holding " + std::string(name);
            return false;
        }
        return true;
    }

    switch (instance->get_type())
    {
        case runtime_server:
        {
            if (auto* srv = instance->as_server(); srv && srv->get_mode() != mode_in)
                srv->broadcast(message);
            break;
        }
        case runtime_client:
        {
            auto* cli = static_cast<client_instance*>(instance);
            if (cli->get_mode() != client_mode_in)
                cli->lua_send(message);
            break;
        }
        default:
            break;
    }

    return true;
}

int daemon_handler::cmd_send(const parsed_args& pa)
{
    if (pa.count < 3)
    {
        std::cout << command_usage::line("send");
        return 1;
    }

    std::string why;
    if (!deliver_to_runtime(pa.args[1], pa.rest_from(2), why))
    {
        std::cout << why << "\n";
        return 1;
    }
    return 0;
}

// `send`, and with its answer one end of a link straight to the worker holding the runtime, for a shell's builtin to
// send its next lines on (send_link.h); offered only where that worker alone holds the runtime's connections.
int daemon_handler::cmd_send_link(ipc_connection* conn, const parsed_args& pa)
{
    const int rc = cmd_send(pa);
    if (rc != 0 || !conn || conn->pass_fd >= 0)
        return rc;
    const auto* instance = m_manager.get(pa.args[1]);
    const auto it = m_proxy_workers.find(std::string(pa.args[1]));
    if (!instance || !instance->is_out_of_process() || instance->get_shards() > 1 || it == m_proxy_workers.end()
        || it->second.size() != 1 || !it->second[0])
        return rc;
    int ends[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends) != 0)
        return rc;
    const bool granted = it->second[0]->grant_send_link(ends[1]);
    ::close(ends[1]);
    if (granted)
        conn->pass_fd = ends[0];
    else
        ::close(ends[0]);
    return rc;
}

// The same verb arriving from a worker's script, answered by nothing, with
// what the replica was too old to know said in the log rather than dropped.
void daemon_handler::on_worker_deliver(proxy_supervisor* from,
                                       std::string_view name,
                                       std::string_view message)
{
    // Whether this is a cross-runtime send or a sibling fan-out is derived
    // from the name rather than carried on the wire, because a bit on the
    // frame is a second place for the two sides to disagree.
    const proxy_supervisor* exclude = nullptr;
    if (from)
        if (const auto it = m_proxy_workers.find(std::string(name));
            it != m_proxy_workers.end())
            for (const auto& sup : it->second)
                if (sup.get() == from)
                {
                    exclude = from;
                    break;
                }

    std::string why;
    if (!deliver_to_runtime(name, message, why, exclude))
        LOG_WARN(("a worker's send could not be delivered: " + why).c_str());
}

runtime_instance* daemon_handler::running_of(ipc_connection* conn, std::string_view name,
                                             std::optional<runtime_type> type)
{
    auto* instance = m_manager.get(name);
    if (!instance || (type && instance->get_type() != *type))
    {
        conn->write_buf = std::string("no ") + (type ? std::string(type_to_string(*type)) + " " : std::string()) +
                          "runtime named " + std::string(name) + "\n";
        return nullptr;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return nullptr;
    }
    return instance;
}

bool daemon_handler::ask_worker(ipc_connection* conn, std::string_view runtime, std::string_view payload,
                                std::string& reply, std::chrono::milliseconds bound, size_t shard)
{
    auto it = m_proxy_workers.find(std::string(runtime));
    if (it == m_proxy_workers.end() || it->second.size() <= shard || !it->second[shard])
    {
        conn->write_buf = "could not reach the worker holding " + std::string(runtime) + "\n";
        return false;
    }
    // A worker already waited for (a drain during that wait reached a command for it) has its one slot taken.
    if (it->second[shard]->direct_pending())
    {
        conn->write_buf = std::string(runtime) + " is busy with another command; ask again\n";
        return false;
    }
    const uint64_t ticket = proxy_supervisor::direct_ticket_bit | ++m_direct_ticket_seq;
    uint8_t st = 0;
    const worker_wait_scope waiting{m_worker_wait_depth};
    auto* sup = it->second[shard].get();
    if (!sup->send_direct(ticket, payload) || !sup->await_direct(ticket, bound, st, reply))
    {
        conn->write_buf = "no answer from the worker holding " + std::string(runtime) + "\n";
        return false;
    }
    if (st != static_cast<uint8_t>(request_status::ok))
    {
        conn->write_buf = "the worker holding " + std::string(runtime) + " refused the command\n";
        return false;
    }
    return true;
}

int daemon_handler::cmd_dnssec(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count != 2)
    {
        conn->write_buf = command_usage::line("dnssec");
        return 1;
    }
    auto* instance = m_manager.get(pa.args[1]);
    if (!instance || instance->get_type() != runtime_dns)
    {
        conn->write_buf = "no dns runtime named " + std::string(pa.args[1]) + "\n";
        return 1;
    }
    const auto* dns = static_cast<const dns_instance*>(instance);
    if (!dns->get_dnssec())
    {
        conn->write_buf = std::string(pa.args[1]) + " signs no zones; edit it with --dnssec first\n";
        return 1;
    }
    std::string why;
    const std::string records = dns->ds_records(why);
    if (records.empty())
    {
        conn->write_buf = "dnssec: " + why + "\n";
        return 1;
    }
    conn->write_buf = records;
    return 0;
}

// The words go to every shard as they are, and with more than one shard, every shard's answer to shard 0 to join, so a
// runtime says what its verbs are and how its shards' answers make one.
int daemon_handler::cmd_verb(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("verb");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = running_of(conn, name, std::nullopt);
    if (!instance)
        return 1;
    const auto it = m_proxy_workers.find(std::string(name));
    const size_t shards = it == m_proxy_workers.end() ? 0 : it->second.size();
    if (shards == 0)
    {
        conn->write_buf = "could not reach the worker holding " + std::string(name) + "\n";
        return 2;
    }
    namespace wp = worker_proto;
    wp::verb_call call;
    call.pass = shards == 1 ? wp::verb_pass::whole : wp::verb_pass::part;
    for (size_t i = 2; i < pa.count; ++i)
        call.words.emplace_back(pa.args[i]);
    // Longer than a resolution's own budget, the longest any verb waits for on the loop.
    constexpr auto bound = std::chrono::seconds(15);
    const std::string asked = wp::encode_verb(call);
    std::string reply;
    std::vector<std::string> parts;
    for (size_t s = 0; s < shards; ++s)
    {
        if (!ask_worker(conn, name, asked, reply, bound, s))
            return 2;
        // A refusal is the same on every shard, and said by the first.
        if (call.pass == wp::verb_pass::whole || reply.starts_with("error"))
            break;
        parts.push_back(std::move(reply));
        reply.clear();
    }
    if (call.pass == wp::verb_pass::part && !reply.starts_with("error"))
    {
        call.pass = wp::verb_pass::join;
        call.parts = std::move(parts);
        if (!ask_worker(conn, name, wp::encode_verb(call), reply, bound, 0))
            return 2;
    }
    conn->write_buf = reply.empty() || reply.ends_with('\n') ? reply : reply + "\n";
    return reply.starts_with("error") ? 1 : 0;
}

// A mail runtime's commands: a message to send goes to one shard, which queues it; the queue, a flush and a drop ask
// every shard, since each keeps a spool of its own.
int daemon_handler::cmd_mail(ipc_connection* conn, const parsed_args& pa)
{
    namespace ml = socketley::mail;
    const std::string verb(pa.args[0]);
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line(verb == "mail-send" ? "send" : "mail");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = running_of(conn, name, runtime_mail);
    if (!instance)
        return 1;
    std::string reply;
    if (verb == "mail-send")
    {
        std::string payload;
        if (!socketley::base64::decode(pa.args[2], payload) || !payload.starts_with(ml::command_prefix))
        {
            conn->write_buf = "the message did not arrive whole\n";
            return 1;
        }
        if (!ask_worker(conn, name, payload, reply, std::chrono::seconds(socketley::long_ask_s)))
            return 1;
        conn->write_buf = reply + (reply.ends_with('\n') ? "" : "\n");
        return reply.starts_with("error") ? 1 : 0;
    }
    const std::string_view what = pa.args[2];
    const ml::verb v = what == "queue" ? ml::verb::queue : what == "show" ? ml::verb::show
                     : what == "flush" ? ml::verb::flush : what == "drop" ? ml::verb::drop
                     : what == "dns"   ? ml::verb::dns   : what == "suppressed" ? ml::verb::suppressed
                     : what == "forgive" ? ml::verb::forgive : what == "sieve" ? ml::verb::sieve
                     : what == "unsubscribed" ? ml::verb::unsubscribed
                     : what == "resubscribe" ? ml::verb::resubscribe
                     : what == "learn" ? ml::verb::learn : what == "trace" ? ml::verb::trace
                     : what == "usage" ? ml::verb::usage : what == "export" ? ml::verb::export_box
                     : what == "import" ? ml::verb::import_box : what == "job" ? ml::verb::job : ml::verb::send;
    if (v == ml::verb::send)
    {
        conn->write_buf = command_usage::line("mail");
        return 1;
    }
    const std::string arg = pa.count > 3 ? std::string(pa.args[3]) : std::string();
    const std::string payload = ml::command_text(v, arg);
    // The users' scripts and the unsubscribed are files every shard reads, so the first shard answers for them.
    if (v == ml::verb::sieve || v == ml::verb::unsubscribed || v == ml::verb::resubscribe || v == ml::verb::learn ||
        v == ml::verb::usage || v == ml::verb::export_box || v == ml::verb::import_box || v == ml::verb::job)
    {
        std::string one;
        if (!ask_worker(conn, name, payload, one, std::chrono::seconds(10), 0))
            return 1;
        conn->write_buf = one.empty() || one.ends_with('\n') ? one : one + "\n";
        return one.starts_with("error") ? 1 : 0;
    }
    const size_t shards = std::max<size_t>(1, instance->get_shards());
    std::string all;
    bool found = false;
    for (size_t s = 0; s < shards; ++s)
    {
        std::string one;
        if (!ask_worker(conn, name, payload, one, std::chrono::seconds(10), s))
            return 1;
        if ((v == ml::verb::show || v == ml::verb::drop || v == ml::verb::forgive) && one.starts_with("error"))
            continue;
        found = true;
        if (v == ml::verb::flush || v == ml::verb::drop || v == ml::verb::forgive)
            continue;
        all += one;
        // Every shard's records and suppressed list are the same, and its show is of one message.
        if (v == ml::verb::show || v == ml::verb::dns || v == ml::verb::suppressed)
            break;
    }
    if (!found)
    {
        conn->write_buf = v == ml::verb::forgive ? "error: " + arg + " is not suppressed\n"
                                                 : "error: no message " + arg + " is queued\n";
        return 1;
    }
    conn->write_buf = v == ml::verb::flush || v == ml::verb::drop || v == ml::verb::forgive ? std::string() : all;
    return 0;
}

// A broker's commands: a publish goes to one shard, which hands it to the others; sessions, kicks and taps ask every
// shard, since each holds the sessions of the clients connected to it; retained messages are on all of them alike.
int daemon_handler::cmd_mqtt(ipc_connection* conn, const parsed_args& pa)
{
    namespace mq = socketley::mqtt;
    const std::string verb(pa.args[0]);
    if (pa.count < 2)
    {
        conn->write_buf = command_usage::line(verb);
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_mqtt)
    {
        conn->write_buf = "no mqtt runtime named " + std::string(name) + "\n";
        return 1;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }
    const auto it = m_proxy_workers.find(std::string(name));
    const size_t shards = it == m_proxy_workers.end() ? 0 : it->second.size();
    if (shards == 0)
    {
        conn->write_buf = "could not reach the worker holding " + std::string(name) + "\n";
        return 2;
    }
    // One shard's answer, or false with the reason already in the write buffer.
    const auto ask = [&](size_t shard, std::string_view payload, std::string& reply) {
        if (!ask_worker(conn, name, payload, reply, std::chrono::milliseconds(4000), shard))
            return false;
        if (reply.starts_with("error: "))
        {
            conn->write_buf = reply.substr(7) + "\n";
            return false;
        }
        return true;
    };
    // A JSON array of every shard's answer, one element a line.
    const auto merged = [&](std::string_view payload) {
        std::string out = "[";
        bool any = false;
        for (size_t j = 0; j < shards; ++j)
        {
            std::string reply;
            if (!ask(j, payload, reply))
                return false;
            if (reply.size() < 2 || reply.front() != '[' || reply.back() != ']')
            {
                conn->write_buf = "the worker holding " + std::string(name) + " gave no list\n";
                return false;
            }
            std::string_view body(reply);
            body = body.substr(1, body.size() - 2);
            // Each element is an object, cut out at the brace that closes it outside a string.
            size_t depth = 0, from = 0;
            bool in_str = false, esc = false;
            for (size_t k = 0; k < body.size(); ++k)
            {
                const char c = body[k];
                if (in_str)
                {
                    if (esc)
                        esc = false;
                    else if (c == '\\')
                        esc = true;
                    else if (c == '"')
                        in_str = false;
                    continue;
                }
                if (c == '"')
                    in_str = true;
                else if (c == '{' && depth++ == 0)
                    from = k;
                else if (c == '}' && depth > 0 && --depth == 0)
                {
                    out += any ? ",\n" : "\n";
                    any = true;
                    out.append(body.substr(from, k + 1 - from));
                }
            }
        }
        conn->write_buf = out + (any ? "\n]\n" : "]\n");
        return true;
    };

    if (verb == "mqtt-pub")
    {
        // mqtt-pub <rt> [--qos n] [--retain] <topic> [payload...]
        uint8_t qos = 0;
        bool retain = false;
        size_t i = 2;
        for (; i < pa.count; ++i)
        {
            if (pa.args[i] == "--retain")
                retain = true;
            else if (pa.args[i] == "--qos" && i + 1 < pa.count && pa.args[i + 1].size() == 1 &&
                     pa.args[i + 1][0] >= '0' && pa.args[i + 1][0] <= '2')
                qos = static_cast<uint8_t>(pa.args[++i][0] - '0');
            else if (pa.args[i].starts_with("--"))
            {
                conn->write_buf = command_usage::line(verb);
                return 1;
            }
            else
                break;
        }
        if (i >= pa.count)
        {
            conn->write_buf = command_usage::line(verb);
            return 1;
        }
        const std::string_view topic = pa.args[i];
        // The CLI sends the payload in base64, which no space, tab or byte of it can change on the way.
        std::string payload(pa.rest_from(i + 1));
        if (i + 1 < pa.count && pa.args[i + 1] == "--base64")
        {
            payload.clear();
            if (i + 3 < pa.count || (i + 2 < pa.count && !socketley::base64::decode(pa.args[i + 2], payload)))
            {
                conn->write_buf = "--base64 takes one payload in base64\n";
                return 1;
            }
        }
        std::string reply;
        if (!ask(0, mq::command_publish(topic, payload, qos, retain), reply))
            return 1;
        return 0;
    }
    if (verb == "mqtt-sessions")
        return merged(mq::command_text(mq::verb::sessions)) ? 0 : 1;
    if (verb == "mqtt-kick")
    {
        // mqtt-kick <rt> <client> [--end]
        const bool end = pa.count == 4 && pa.args[3] == "--end";
        if (pa.count < 3 || (pa.count == 4 && !end) || pa.count > 4)
        {
            conn->write_buf = command_usage::line(verb);
            return 1;
        }
        const std::string payload = mq::command_text(mq::verb::kick, pa.args[2], end);
        bool kicked = false;
        for (size_t j = 0; j < shards; ++j)
        {
            std::string reply;
            if (!ask_worker(conn, name, payload, reply, std::chrono::milliseconds(4000), j))
                return 2;
            kicked = kicked || reply == "kicked";
        }
        if (!kicked)
        {
            conn->write_buf = "no session of " + std::string(pa.args[2]) + "\n";
            return 1;
        }
        return 0;
    }
    if (verb == "mqtt-retained")
    {
        // mqtt-retained <rt> [filter] | --clear <topic>
        if (pa.count >= 3 && pa.args[2] == "--clear")
        {
            if (pa.count != 4)
            {
                conn->write_buf = command_usage::line(verb);
                return 1;
            }
            std::string reply;
            return ask(0, mq::command_text(mq::verb::clear, pa.args[3]), reply) ? 0 : 1;
        }
        if (pa.count > 3)
        {
            conn->write_buf = command_usage::line(verb);
            return 1;
        }
        std::string reply;
        if (!ask(0, mq::command_text(mq::verb::retained, pa.count == 3 ? pa.args[2] : std::string_view("#")), reply))
            return 1;
        conn->write_buf = reply + "\n";
        return 0;
    }
    if (verb == "mqtt-tap")
    {
        // mqtt-tap <rt> open <filter> | poll <id,...> | close <id,...>, one tap a shard.
        if (pa.count != 4 || (pa.args[2] != "open" && pa.args[2] != "poll" && pa.args[2] != "close"))
        {
            conn->write_buf = "usage: mqtt-tap <mqtt> open <filter> | poll <ids> | close <ids>\n";
            return 1;
        }
        if (pa.args[2] == "open")
        {
            std::string ids;
            for (size_t j = 0; j < shards; ++j)
            {
                std::string reply;
                if (!ask(j, mq::command_text(mq::verb::tap_open, pa.args[3]), reply))
                    return 1;
                ids += (j ? "," : "") + reply;
            }
            conn->write_buf = ids + "\n";
            return 0;
        }
        const bool poll = pa.args[2] == "poll";
        std::vector<std::string_view> ids;
        for (std::string_view rest = pa.args[3];;)
        {
            const size_t comma = rest.find(',');
            ids.push_back(rest.substr(0, comma));
            if (comma == std::string_view::npos)
                break;
            rest.remove_prefix(comma + 1);
        }
        if (ids.size() != shards)
        {
            conn->write_buf = "the tap was opened on another number of shards; open it again\n";
            return 1;
        }
        std::string out;
        for (size_t j = 0; j < shards; ++j)
        {
            std::string reply;
            if (!ask(j, mq::command_text(poll ? mq::verb::tap_poll : mq::verb::tap_close, ids[j]), reply))
                return 1;
            if (poll)
                out += reply;
        }
        conn->write_buf = out;
        return 0;
    }
    conn->write_buf = "unknown command\n";
    return 1;
}

// A backup of a db runtime into a file: started by the worker, which answers its number at once, and asked after by
// that number, so a database of any size never holds the daemon up waiting for it.
// A collection's documents as a query of the db's API finds them, answered as its JSON body, {"docs":[...]}.
int daemon_handler::cmd_db_query(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count != 3 && pa.count != 4)
    {
        conn->write_buf = command_usage::line("db-query");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_db)
    {
        conn->write_buf = "no db runtime named " + std::string(name) + "\n";
        return 1;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }
    std::string payload(socketley::db::call_marker);
    payload += "{\"method\":\"POST\",\"path\":";
    socketley::json::quote_into(payload, "/c/" + std::string(pa.args[2]) + "/_query");
    payload += ",\"body\":" + (pa.count == 4 ? std::string(pa.args[3]) : std::string("{}")) + "}";
    std::string reply;
    if (!ask_worker(conn, name, payload, reply))
        return 2;
    socketley::db::jvalue v;
    const socketley::db::jvalue* status = nullptr;
    const socketley::db::jvalue* body = nullptr;
    if (!socketley::db::json_reader(reply).document(v) || !(status = socketley::db::member(v, "status")) ||
        !(body = socketley::db::member(v, "body")))
    {
        conn->write_buf = "the database's answer could not be read\n";
        return 2;
    }
    if (status->s != "200")
    {
        conn->write_buf = "error: " + status->s + " " + socketley::json::written(*body) + "\n";
        return 1;
    }
    conn->write_buf = socketley::json::written(*body) + "\n";
    return 0;
}

namespace
{

// A path segment percent-encoded, so an index named on the command line reaches no other route.
std::string search_segment(std::string_view s)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char c : s)
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
            out += static_cast<char>(c);
        else
        {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    return out;
}

}   // namespace

int daemon_handler::cmd_search(ipc_connection* conn, const parsed_args& pa)
{
    // search <runtime> <index> [query words...] [--filter <f>] [--limit <n>] [--json]
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("search");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_search)
    {
        conn->write_buf = "no search runtime named " + std::string(name) + "\n";
        return 1;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }
    std::string q, filter;
    std::string limit = "20";
    bool as_json = false;
    for (size_t i = 3; i < pa.count; ++i)
    {
        const std::string_view a = pa.args[i];
        if ((a == "--filter" || a == "--limit") && i + 1 < pa.count)
        {
            (a == "--filter" ? filter : limit) = std::string(pa.args[++i]);
            continue;
        }
        if (a == "--json" || a == "-j")
        {
            as_json = true;
            continue;
        }
        if (a.starts_with("--"))
        {
            conn->write_buf = command_usage::line("search");
            return 1;
        }
        if (!q.empty())
            q += ' ';
        q += a;
    }
    if (limit.empty() || limit.find_first_not_of("0123456789") != std::string::npos)
    {
        conn->write_buf = "--limit takes a count of hits\n";
        return 1;
    }
    std::string body = "{\"q\":";
    socketley::json::quote_into(body, q);
    if (!filter.empty())
    {
        body += ",\"filter\":";
        socketley::json::quote_into(body, filter);
    }
    body += ",\"limit\":" + limit + "}";
    std::string payload(socketley::search::call_marker);
    payload += "{\"method\":\"POST\",\"path\":";
    socketley::json::quote_into(payload, "/indexes/" + search_segment(pa.args[2]) + "/search");
    payload += ",\"body\":";
    socketley::json::quote_into(payload, body);
    payload += "}";
    std::string reply;
    if (!ask_worker(conn, name, payload, reply))
        return 2;
    socketley::json::jvalue v;
    const socketley::json::jvalue* status = nullptr;
    const socketley::json::jvalue* answer = nullptr;
    if (!socketley::json::json_reader(reply).document(v) || !(status = socketley::json::member(v, "status")) ||
        !(answer = socketley::json::member(v, "body")))
    {
        conn->write_buf = "the search runtime's answer could not be read\n";
        return 2;
    }
    if (status->s != "200")
    {
        const socketley::json::jvalue* message = socketley::json::member(*answer, "message");
        conn->write_buf = (message ? message->s : socketley::json::written(*answer)) + "\n";
        return 1;
    }
    if (as_json)
    {
        conn->write_buf = socketley::json::written(*answer) + "\n";
        return 0;
    }
    // A hit a line, as its document, then how many there are in all.
    std::string out;
    if (const socketley::json::jvalue* hits = socketley::json::member(*answer, "hits"))
        for (const auto& h : hits->items)
            out += socketley::json::written(h) + "\n";
    const socketley::json::jvalue* total = socketley::json::member(*answer, "estimatedTotalHits");
    out += (total ? total->s : std::string("0")) + " in all\n";
    conn->write_buf = std::move(out);
    return 0;
}

int daemon_handler::cmd_search_index(ipc_connection* conn, const parsed_args& pa)
{
    const std::string_view verb = pa.args[0];
    const bool repartition = verb == "search-repartition";
    if (pa.count != (repartition ? 4u : 3u) ||
        (repartition && (pa.args[3].empty() || pa.args[3].find_first_not_of("0123456789") != std::string_view::npos)))
    {
        conn->write_buf = command_usage::line(verb);
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_search)
    {
        conn->write_buf = "no search runtime named " + std::string(name) + "\n";
        return 1;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }
    // Dropped, or compacted: the index's segments rewritten into one, what a repair is for an index whose files the
    // runtime reads whole; both wait for their task.
    const bool drop = verb == "search-drop";
    std::string payload(socketley::search::call_marker);
    payload += drop ? "{\"method\":\"DELETE\",\"path\":" : "{\"method\":\"POST\",\"path\":";
    socketley::json::quote_into(payload, "/indexes/" + search_segment(pa.args[2]) +
                                             (drop ? "" : repartition ? "/x-socketley-repartition" : "/compact"));
    if (repartition)
    {
        payload += ",\"body\":";
        socketley::json::quote_into(payload, "{\"partitions\":" + std::string(pa.args[3]) + "}");
    }
    // Started and not waited for: a wait here holds the daemon's one thread, and every other command, for as long as the task runs.
    payload += "}";
    std::string reply;
    if (!ask_worker(conn, name, payload, reply))
        return 2;
    socketley::json::jvalue v;
    const socketley::json::jvalue* answer = nullptr;
    const socketley::json::jvalue* status = nullptr;
    if (!socketley::json::json_reader(reply).document(v) || !(status = socketley::json::member(v, "status")) ||
        !(answer = socketley::json::member(v, "body")))
    {
        conn->write_buf = "the search runtime's answer could not be read\n";
        return 2;
    }
    const socketley::json::jvalue* message = socketley::json::member(*answer, "message");
    if (status->s != "200" && status->s != "202")
    {
        conn->write_buf = (message ? message->s : socketley::json::written(*answer)) + "\n";
        return 1;
    }
    // Its task's number, which `search-task` is asked after until the task is done.
    if (const socketley::json::jvalue* uid = socketley::json::member(*answer, "taskUid");
        status->s == "202" && uid && uid->k == socketley::json::jvalue::kind::number)
    {
        conn->write_buf = "task " + uid->s + "\n";
        return 0;
    }
    // A task already done: silent when it succeeded, its error when it failed.
    const socketley::json::jvalue* st = socketley::json::member(*answer, "status");
    if (st && st->s == "failed")
    {
        const socketley::json::jvalue* err = socketley::json::member(*answer, "error");
        const socketley::json::jvalue* m = err ? socketley::json::member(*err, "message") : nullptr;
        conn->write_buf = (m ? m->s : std::string("the task failed")) + "\n";
        return 1;
    }
    return 0;
}

// `search-task <search> <uid>`: "running" while the task a drop, a repair or a repartition began is not done, "done" once it is, its error where it failed.
int daemon_handler::cmd_search_task(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count != 3 || pa.args[2].empty() || pa.args[2].find_first_not_of("0123456789") != std::string_view::npos)
    {
        conn->write_buf = "usage: search-task <search> <task>\n";
        return 1;
    }
    const std::string_view name = pa.args[1];
    if (!running_of(conn, name, runtime_search))
        return 1;
    std::string payload(socketley::search::call_marker);
    payload += "{\"method\":\"GET\",\"path\":";
    socketley::json::quote_into(payload, "/tasks/" + std::string(pa.args[2]));
    payload += "}";
    std::string reply;
    if (!ask_worker(conn, name, payload, reply))
        return 2;
    socketley::json::jvalue v;
    const socketley::json::jvalue* answer = nullptr;
    const socketley::json::jvalue* status = nullptr;
    if (!socketley::json::json_reader(reply).document(v) || !(status = socketley::json::member(v, "status")) ||
        !(answer = socketley::json::member(v, "body")))
    {
        conn->write_buf = "the search runtime's answer could not be read\n";
        return 2;
    }
    const socketley::json::jvalue* st = socketley::json::member(*answer, "status");
    if (status->s != "200" || !st)
    {
        const socketley::json::jvalue* message = socketley::json::member(*answer, "message");
        conn->write_buf = (message ? message->s : socketley::json::written(*answer)) + "\n";
        return 1;
    }
    if (st->s == "failed")
    {
        const socketley::json::jvalue* err = socketley::json::member(*answer, "error");
        const socketley::json::jvalue* m = err ? socketley::json::member(*err, "message") : nullptr;
        conn->write_buf = (m ? m->s : std::string("the task failed")) + "\n";
        return 1;
    }
    conn->write_buf = st->s == "enqueued" || st->s == "processing" ? "running\n" : "done\n";
    return 0;
}

int daemon_handler::cmd_db_backup(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count != 3 && !(pa.count == 4 && pa.args[2] == "--status"))
    {
        conn->write_buf = command_usage::line("db-backup");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_db)
    {
        conn->write_buf = "no db runtime named " + std::string(name) + "\n";
        return 1;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }
    std::string payload(socketley::db::call_marker);
    if (pa.count == 4)
        payload += "{\"backup_status\":" + std::string(pa.args[3]) + "}";
    else
    {
        if (pa.args[2].empty() || pa.args[2].front() != '/')
        {
            conn->write_buf = "the backup is written to an absolute path\n";
            return 1;
        }
        std::string quoted;
        socketley::json::quote_into(quoted, pa.args[2]);
        payload += "{\"backup\":" + quoted + "}";
    }
    std::string reply;
    if (!ask_worker(conn, name, payload, reply))
        return 2;
    socketley::db::jvalue v;
    if (!socketley::db::json_reader(reply).document(v))
    {
        conn->write_buf = "the database's answer could not be read\n";
        return 2;
    }
    const socketley::db::jvalue* status = socketley::db::member(v, "status");
    const socketley::db::jvalue* body = socketley::db::member(v, "body");
    const auto field = [&](std::string_view k) -> std::string {
        const socketley::db::jvalue* f = body ? socketley::db::member(*body, k) : nullptr;
        return !f ? std::string() : f->k == socketley::db::jvalue::kind::boolean ? (f->b ? "true" : "false") : f->s;
    };
    if (!status || (status->s != "200" && status->s != "202"))
    {
        conn->write_buf = field("message") + "\n";
        return 1;
    }
    // Lines the CLI reads: the job's number, then whether it is done and how it ended.
    if (pa.count == 3)
        conn->write_buf = "job " + field("job") + "\n";
    else if (field("done") != "true")
        conn->write_buf = "running\n";
    else if (field("ok") == "true")
        conn->write_buf = "done " + field("documents") + " " + field("file") + "\n";
    else
    {
        conn->write_buf = "failed: " + field("message") + "\n";
        return 2;
    }
    return 0;
}

// A db runtime's documents replaced by a backup's: the runtime stopped, its directory kept aside, the backup put in
// its place, and the runtime started again as it was.
int daemon_handler::cmd_db_restore(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count != 3)
    {
        conn->write_buf = command_usage::line("db-restore");
        return 1;
    }
    const std::string name(pa.args[1]);
    const std::string file(pa.args[2]);
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_db)
    {
        conn->write_buf = "no db runtime named " + name + "\n";
        return 1;
    }
    // Read whole before anything is touched: a file that is not a backup of a database changes nothing.
    std::string why;
    if (file.empty() || file.front() != '/' ||
        !socketley::db::seglog::scan_file(
            file,
            [&](uint32_t, uint64_t, std::string_view p) {
                std::vector<socketley::db::event> evs;
                return socketley::db::decode_record(p, evs);
            },
            false, why))
    {
        conn->write_buf = (why.empty() ? "the backup is read from an absolute path" : why) + "\n";
        return 1;
    }
    const std::string dir = db_data_dir(name);
    return across_restart(
        conn, "db-restore", name,
        [&]() -> int {
            std::error_code ec;
            const std::string aside = dir + ".before-restore";
            std::filesystem::remove_all(aside, ec);
            if (std::filesystem::exists(dir, ec))
                std::filesystem::rename(dir, aside, ec);
            if (ec)
            {
                conn->write_buf = "the documents could not be moved aside: " + ec.message() + "\n";
                return 2;
            }
            std::filesystem::create_directories(dir, ec);
            std::filesystem::copy_file(file, dir + "/seg-00000001.log", ec);
            if (ec)
            {
                conn->write_buf = "the backup could not be put in place: " + ec.message() + "; the documents before "
                                  "are in " + aside + "\n";
                return 2;
            }
            ::chmod(dir.c_str(), 0700);
            return 0;
        },
        false);
}

// A metrics runtime asked what its API answers: a query, a range, the series a selector names, its targets or its
// figures, as lines to read or with --json as the API's own JSON.
int daemon_handler::cmd_metrics(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("metrics");
        return 1;
    }
    const std::string name(pa.args[1]);
    auto* inst = m_manager.get(name);
    if (!inst || inst->get_type() != runtime_metrics)
    {
        conn->write_buf = "no metrics runtime named " + name + "\n";
        return 1;
    }
    if (inst->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + name + "\n";
        return 1;
    }
    const std::string_view action = pa.args[2];
    bool json = false, recent = false;
    std::string arg, at, start = "-1h", end = "now", step, hold, since, limit;
    for (size_t i = 3; i < pa.count; ++i)
    {
        const std::string_view a = pa.args[i];
        const bool has_value = i + 1 < pa.count;
        if (a == "--json" || a == "-j")
            json = true;
        else if (a == "--recent")
            recent = true;
        else if (a == "--hold" && has_value)
            hold = std::string(pa.args[++i]);
        else if ((a == "--since" || a == "--limit") && has_value)
            (a == "--since" ? since : limit) = std::string(pa.args[++i]);
        else if ((a == "--at" || a == "--start" || a == "--end" || a == "--step") && has_value)
            (a == "--at" ? at : a == "--start" ? start : a == "--end" ? end : step) = std::string(pa.args[++i]);
        else if (arg.empty() && !a.starts_with("--"))
            arg = std::string(a);
        else
        {
            conn->write_buf = "unknown argument: " + std::string(a) + "\n" + command_usage::line("metrics");
            return 1;
        }
    }
    // A time as the API takes it: `now`, a duration back or ahead of it, unix seconds or RFC 3339.
    const auto when = [](const std::string& t) -> std::string {
        const int64_t now = socketley::wall::now_ms();
        int64_t d = 0;
        int64_t ms = now;
        if (t != "now")
        {
            if ((!t.starts_with('-') && !t.starts_with('+')) || !socketley::metrics::parse_duration(t.substr(1), d))
                return t;
            ms = t[0] == '-' ? now - d : now + d;
        }
        char buf[32];
        std::snprintf(buf, sizeof buf, "%lld.%03lld", static_cast<long long>(ms / 1000),
                      static_cast<long long>(ms % 1000));
        return buf;
    };
    const auto enc = [](std::string_view v) { return socketley::http::url_encode(v, false); };
    std::string path, form;
    if (action == "query" && !arg.empty())
    {
        path = "/api/v1/query";
        form = "query=" + enc(arg) + (at.empty() ? std::string() : "&time=" + enc(when(at)));
    }
    else if (action == "query_range" && !arg.empty())
    {
        path = "/api/v1/query_range";
        if (step.empty())
            step = "60";
        form = "query=" + enc(arg) + "&start=" + enc(when(start)) + "&end=" + enc(when(end)) + "&step=" + enc(step);
    }
    else if (action == "series" && !arg.empty())
    {
        path = "/api/v1/series";
        form = "match%5B%5D=" + enc(arg);
    }
    else if (action == "targets" && arg.empty())
        path = "/api/v1/targets";
    else if (action == "stats" && arg.empty())
        path = "/api/v1/status/store";
    else if (action == "alerts" && arg.empty())
    {
        path = "/api/v1/alerts";
        if (recent)
            form = "recent=1";
    }
    else if (action == "rules" && arg.empty())
        path = "/api/v1/rules";
    // The kept log lines a LogQL query selects, all of this daemon's without one.
    else if (action == "logs")
    {
        path = "/loki/api/v1/query_range";
        form = "query=" + enc(arg.empty() ? std::string("{job=\"socketley\"}") : arg) +
               "&since=" + enc(since.empty() ? std::string("1h") : since) + "&limit=" + enc(limit.empty() ? "100" : limit);
    }
    // What an export --full asks before it copies the files: the head written out, merges held for `hold` seconds.
    else if (action == "checkpoint" && arg.empty())
    {
        path = "/-/checkpoint";
        form = "hold=" + (hold.empty() ? std::string("0") : hold);
    }
    else
    {
        conn->write_buf = command_usage::line("metrics");
        return 1;
    }
    std::string payload(socketley::metrics::call_marker);
    payload += json ? "json\n" : "text\n";
    payload += path + "\n" + form;
    std::string reply;
    if (!ask_worker(conn, name, payload, reply, std::chrono::seconds(socketley::long_ask_s)))
        return 2;
    const size_t nl = reply.find('\n');
    const std::string_view status = std::string_view(reply).substr(0, nl);
    std::string body = nl == std::string::npos ? std::string() : reply.substr(nl + 1);
    if (!body.empty() && body.back() != '\n')
        body += '\n';
    conn->write_buf = std::move(body);
    return status == "200" ? 0 : 1;
}

// A stream's verbs, each asked of the shard that answers it: topics are made and listed on shard 0, a record goes to
// the shard leading its partition, and the groups are those of every shard.
int daemon_handler::cmd_mesh(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("mesh");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = running_of(conn, name, runtime_mesh);
    if (!instance)
        return 1;
    // The verb and its words a line each; the worker answers after its registry is on the disk, never after the
    // network, so the daemon's loop waits milliseconds.
    std::string payload(socketley::mesh::call_marker);
    for (size_t i = 2; i < pa.count; ++i)
        payload += std::string(pa.args[i]) + (i + 1 < pa.count ? "\n" : "");
    std::string reply;
    if (!ask_worker(conn, name, payload, reply, std::chrono::seconds(5)))
        return 2;
    const bool ok = reply.starts_with("0\n");
    conn->write_buf = reply.size() >= 2 ? reply.substr(2) : std::string();
    return ok ? 0 : 1;
}

// One statement through a sql runtime's pool, as socketley.sql runs it, printed as a table or as its JSON.
// A sql runtime without databases filled from an archive: the request is left in its directory and the runtime
// started, whose first shard fetches every database before it opens any (db_archive.h).
int daemon_handler::cmd_sql_restore(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count != 3 && !(pa.count == 5 && pa.args[3] == "--at"))
    {
        conn->write_buf = command_usage::line("sql-restore");
        return 1;
    }
    const std::string name(pa.args[1]);
    const std::string url(pa.args[2]);
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_sql)
    {
        conn->write_buf = "no sql runtime named " + name + "\n";
        return 1;
    }
    socketley::http_target t;
    std::string why;
    if (!socketley::parse_http_url(url, t, why) || t.path.size() < 2)
    {
        conn->write_buf = "restore requires the archive as http[s]://host/bucket[/prefix]" + (why.empty() ? "" : ": " + why) + "\n";
        return 1;
    }
    int64_t at_ms = 0;
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (pa.count == 5 && (!socketley::civil::parse_when(pa.args[4], now_ms, at_ms) || at_ms <= 0 || at_ms > now_ms))
    {
        conn->write_buf = "--at requires a time that has passed, such as 2026-12-05T10:30:00Z, 10:30 or 15m ago\n";
        return 1;
    }
    const auto* sq = static_cast<const sql_instance*>(instance);
    // The log after a point in time would be written over by the restored runtime's own, as Postgres needs a new timeline.
    if (at_ms && sq->get_archive() == url)
    {
        conn->write_buf = "a restore to a point in time archives under another prefix: give " + name +
                          " a new --archive first, so the log after that time stays in " + url + "\n";
        return 1;
    }
    const std::string dir = sq->data_dir();
    std::error_code ec;
    if (std::filesystem::exists(dir + "/global/control", ec))
    {
        conn->write_buf = name + " holds databases already (" + dir + "); a restore goes into a sql runtime without any\n";
        return 1;
    }
    return across_restart(
        conn, "sql-restore", name,
        [&]() -> int {
            std::error_code e;
            std::filesystem::create_directories(dir, e);
            std::string w;
            if (e || !socketley::replace_file(dir + "/restore.request",
                                              "url " + url + "\nat " + std::to_string(at_ms * 1000) + "\n",
                                              socketley::durability::data_and_dir, &w))
            {
                conn->write_buf = "the restore could not be asked for in " + dir + ": " + (e ? e.message() : w) + "\n";
                return 2;
            }
            return 0;
        },
        true);
}

int daemon_handler::cmd_sql_query(ipc_connection* conn, const parsed_args& pa)
{
    namespace js = socketley::json;
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("sql-query");
        return 1;
    }
    const std::string_view name = pa.args[1];
    if (!running_of(conn, name, runtime_sql))
        return 1;
    std::string db, user;
    bool as_json = false;
    for (size_t i = 3; i < pa.count; ++i)
    {
        if (pa.args[i] == "--db" && i + 1 < pa.count)
            db = std::string(pa.args[++i]);
        else if (pa.args[i] == "--user" && i + 1 < pa.count)
            user = std::string(pa.args[++i]);
        else if (pa.args[i] == "--json")
            as_json = true;
        else
        {
            conn->write_buf = command_usage::line("sql-query");
            return 1;
        }
    }
    std::string payload(socketley::sql::call_marker);
    payload += "{\"op\":\"query\",\"sql\":";
    js::quote_into(payload, pa.args[2]);
    payload += ",\"params\":[]";
    if (!db.empty())
    {
        payload += ",\"db\":";
        js::quote_into(payload, db);
    }
    if (!user.empty())
    {
        payload += ",\"user\":";
        js::quote_into(payload, user);
    }
    payload += '}';
    std::string reply;
    if (!ask_worker(conn, name, payload, reply, std::chrono::seconds(35)))
        return 2;
    js::jvalue doc;
    if (!js::json_reader(reply).document(doc))
    {
        conn->write_buf = "the sql runtime's answer could not be read\n";
        return 2;
    }
    const auto field = [](const js::jvalue& o, std::string_view k) -> const js::jvalue* {
        for (const auto& [n, v] : o.members)
            if (n == k)
                return &v;
        return nullptr;
    };
    const js::jvalue* ok = field(doc, "ok");
    if (!ok || !ok->b)
    {
        const js::jvalue* code = field(doc, "code");
        const js::jvalue* message = field(doc, "message");
        conn->write_buf = (code ? code->s : std::string("XX000")) + ": " + (message ? message->s : std::string()) + "\n";
        return 1;
    }
    const js::jvalue* result = field(doc, "result");
    if (as_json || !result)
    {
        const size_t at = reply.find("\"result\":");
        conn->write_buf = (at == std::string::npos ? reply : reply.substr(at + 9, reply.size() - at - 10)) + "\n";
        return 0;
    }
    // A table: the column names, then a line a row, tab-separated, NULL for a null.
    std::string out;
    std::vector<std::string> names;
    if (const js::jvalue* cols = field(*result, "columns"))
        for (const auto& c : cols->items)
            if (const js::jvalue* n = field(c, "name"))
                names.push_back(n->s);
    for (size_t i = 0; i < names.size(); ++i)
        out += (i ? "\t" : "") + names[i];
    if (!names.empty())
        out += "\n";
    if (const js::jvalue* rows = field(*result, "rows"))
        for (const auto& r : rows->items)
        {
            for (size_t i = 0; i < r.members.size(); ++i)
            {
                const js::jvalue& v = r.members[i].second;
                out += i ? "\t" : "";
                out += v.k == js::jvalue::kind::null ? std::string("NULL")
                       : v.k == js::jvalue::kind::boolean ? std::string(v.b ? "t" : "f")
                                                          : v.s;
            }
            out += "\n";
        }
    const js::jvalue* command = field(*result, "command");
    const js::jvalue* count = field(*result, "count");
    out += (command ? command->s : std::string()) + " " + (count ? count->s : std::string("0")) + "\n";
    conn->write_buf = std::move(out);
    return 0;
}

// What one `stream` command reads or copies before it answers with where it stopped, since the daemon's one thread serves nothing else meanwhile; the CLI asks again from there.
static constexpr uint64_t stream_round_records = 2000;
static constexpr size_t   stream_round_bytes   = size_t{4} << 20;

int daemon_handler::cmd_stream(ipc_connection* conn, const parsed_args& pa)
{
    namespace sm = socketley::stream;
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("stream");
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = running_of(conn, name, runtime_stream);
    if (!instance)
        return 1;
    const size_t shards = std::max<uint32_t>(1, instance->get_shards());
    const std::string_view verb = pa.args[2];
    const auto start = [](sm::verb v) {
        socketley::bytes::writer w(sm::command_prefix);
        w.u8(static_cast<uint8_t>(v));
        return w;
    };
    const auto ask = [&](size_t shard, std::string payload, std::string& reply) {
        return ask_worker(conn, name, payload, reply, std::chrono::seconds(socketley::stream::ask_s), shard);
    };
    const auto told = [&](std::string reply) {
        if (!reply.empty() && reply.back() != '\n')
            reply += '\n';
        const bool bad = reply.starts_with("error: ");
        conn->write_buf = bad ? reply.substr(7) : reply;
        return bad ? 1 : 0;
    };
    // The flag after `i`, or empty when there is none.
    const auto value_of = [&](size_t& i) { return i + 1 < pa.count ? std::string(pa.args[++i]) : std::string(); };
    // --resume <partition>:<position>, where the command before this one stopped.
    const auto resumed = [](const std::string& v, uint32_t& part, std::string& pos) {
        const size_t colon = v.find(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 == v.size() ||
            std::from_chars(v.data(), v.data() + colon, part).ptr != v.data() + colon)
            return false;
        pos = v.substr(colon + 1);
        return true;
    };
    std::string reply;
    // Copied records go to the worker a batch an ask: one a record, a round of 2000 held the daemon 2000 round trips.
    const auto publish_all = [&](const std::string& topic, std::vector<sm::batch_record>& batch, uint64_t& done) {
        if (batch.empty())
            return -1;
        if (!ask(0, sm::publish_batch_request(topic, batch), reply))
            return 2;
        // The records refused only because their partition moves between directories are named, the rest written,
        // so the sender sends those again and no other twice.
        std::string first_error, moving;
        size_t index = 0;
        for (size_t at = 0; at < reply.size(); ++index)
        {
            const size_t nl = std::min(reply.find('\n', at), reply.size());
            const std::string_view line = std::string_view(reply).substr(at, nl - at);
            at = nl + 1;
            if (!line.starts_with("error: "))
                continue;
            if (line.find(sm::dir_moving_reply) == std::string_view::npos && first_error.empty())
                first_error = line;
            else if (line.find(sm::dir_moving_reply) != std::string_view::npos)
                moving += (moving.empty() ? "" : " ") + std::to_string(index);
        }
        if (!first_error.empty())
            return told(first_error);
        if (!moving.empty())
        {
            conn->write_buf = "a partition " + std::string(sm::dir_moving_reply) + "\nunwritten " + moving + "\n";
            return 1;
        }
        done += batch.size();
        batch.clear();
        return -1;
    };
    if (verb == "topics" && pa.count == 3)
    {
        if (!ask(0, start(sm::verb::topics).take(), reply))
            return 2;
        return told(reply);
    }
    // Share groups (KIP-932): each shard's groups it coordinates, and the share-partitions it leads with where they
    // start, how many records are in flight, held under a lock and archived.
    if (verb == "share-groups" && (pa.count == 3 || pa.count == 4))
    {
        std::string groups, parts;
        for (size_t s = 0; s < shards; ++s)
        {
            auto w = start(sm::verb::share_groups);
            w.bytes(pa.count == 4 ? pa.args[3] : std::string_view());
            if (!ask(s, w.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
            for (size_t at = 0; at < reply.size();)
            {
                const size_t nl = std::min(reply.find('\n', at), reply.size());
                const std::string_view line = std::string_view(reply).substr(at, nl - at);
                at = nl + 1;
                if (line.starts_with("group "))
                    groups += std::string(line.substr(6)) + "\n";
                else if (line.starts_with("part "))
                    parts += std::string(line.substr(5)) + "\n";
            }
        }
        if (groups.empty() && parts.empty())
        {
            conn->write_buf = pa.count == 4 ? "no share group called " + std::string(pa.args[3]) + "\n"
                                            : std::string("no share group\n");
            return pa.count == 4 ? 1 : 0;
        }
        conn->write_buf = "GROUP\tMEMBERS\tEPOCH\n" + groups +
                          (parts.empty() ? std::string()
                                         : "\nGROUP\tPARTITION\tSTART\tIN_FLIGHT\tACQUIRED\tARCHIVED\n" + parts);
        return 0;
    }
    if (verb == "groups" && pa.count == 3)
    {
        std::string all;
        for (size_t s = 0; s < shards; ++s)
        {
            if (!ask(s, start(sm::verb::groups).take(), reply))
                return 2;
            all += reply;
        }
        conn->write_buf = all;
        return 0;
    }
    // What export --full asks before it copies the files: indexes and checkpoints written on every shard, segments
    // kept and compactions not swapped in for `hold` seconds; --hold 0 lets go.
    if (verb == "checkpoint" && (pa.count == 3 || (pa.count == 5 && pa.args[3] == "--hold")))
    {
        uint32_t hold = 0;
        if (pa.count == 5)
        {
            const std::string_view h = pa.args[4];
            const auto r = std::from_chars(h.data(), h.data() + h.size(), hold);
            if (r.ec != std::errc() || r.ptr != h.data() + h.size() || hold > 86400)
            {
                conn->write_buf = "--hold requires seconds from 0 to 86400\n";
                return 1;
            }
        }
        for (size_t s = 0; s < shards; ++s)
        {
            auto w = start(sm::verb::checkpoint);
            w.u32(hold);
            if (!ask(s, w.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
        }
        conn->write_buf = "ok\n";
        return 0;
    }
    if (verb == "lag" && pa.count <= 4)
    {
        // The committed offsets from every shard, each partition's end from the shard that leads it.
        std::string out;
        for (size_t s = 0; s < shards; ++s)
        {
            auto w = start(sm::verb::lag);
            w.bytes(pa.count == 4 ? pa.args[3] : std::string_view());
            if (!ask(s, w.take(), reply))
                return 2;
            for (size_t at = 0; at < reply.size();)
            {
                size_t nl = reply.find('\n', at);
                if (nl == std::string::npos)
                    nl = reply.size();
                const std::string line = reply.substr(at, nl - at);
                at = nl + 1;
                std::vector<std::string> f;
                for (size_t i = 0; i <= line.size();)
                {
                    const size_t tab = std::min(line.find('\t', i), line.size());
                    f.push_back(line.substr(i, tab - i));
                    i = tab + 1;
                }
                if (f.size() != 5)
                    continue;
                long long committed = std::atoll(f[3].c_str()), end = std::atoll(f[4].c_str());
                if (end < 0)
                {
                    std::string where_reply, end_reply;
                    auto where = start(sm::verb::where);
                    where.bytes(f[1]);
                    where.u32(static_cast<uint32_t>(std::atoi(f[2].c_str())));
                    where.bytes("");
                    where.flag(false);
                    uint32_t part = 0, owner = 0;
                    if (ask(0, where.take(), where_reply) &&
                        std::sscanf(where_reply.c_str(), "%u %u", &part, &owner) == 2 && owner < shards)
                    {
                        auto e = start(sm::verb::end);
                        e.bytes(f[1]);
                        e.u32(part);
                        if (ask(owner, e.take(), end_reply) && !end_reply.starts_with("error"))
                            end = std::atoll(end_reply.c_str());
                    }
                }
                out += f[0] + " " + f[1] + "/" + f[2] + " committed " + f[3] + " end " +
                       (end < 0 ? std::string("?") : std::to_string(end)) + " lag " +
                       (end < 0 ? std::string("?") : std::to_string(std::max(0LL, end - committed))) + "\n";
            }
        }
        conn->write_buf = out;
        return 0;
    }
    if (verb == "group" && pa.count == 5 && pa.args[3] == "delete")
    {
        auto w = start(sm::verb::group_delete);
        w.bytes(pa.args[4]);
        if (!ask(0, w.take(), reply))
            return 2;
        return reply == "ok" ? 0 : told(reply);
    }
    // Kafka's kafka-consumer-groups.sh --reset-offsets: what each partition's committed offset would become, and with
    // --execute committed, which a group with members refuses.
    if (verb == "group" && pa.count >= 5 && pa.args[3] == "reset")
    {
        const std::string group(pa.args[4]);
        std::string topic, to;
        int64_t shift = 0;
        bool shifting = false, execute = false;
        const int64_t now_ms = socketley::wall::now_ms();
        for (size_t i = 5; i < pa.count; ++i)
        {
            const std::string_view f = pa.args[i];
            if (f == "--execute")
            {
                execute = true;
                continue;
            }
            const std::string v = value_of(i);
            uint64_t secs = 0;
            int64_t ms = 0;
            if (f == "--topic" && !v.empty())
                topic = v;
            else if (f == "--to" && (v == "earliest" || v == "latest" || (!v.empty() && std::all_of(v.begin(), v.end(), [](char c) { return c >= '0' && c <= '9'; }))))
                to = v;
            else if (f == "--to" && socketley::civil::parse_when(v, now_ms, ms))
                to = "@" + std::to_string(ms);
            else if (f == "--shift" && !v.empty() && std::from_chars(v.data() + (v[0] == '-' || v[0] == '+'), v.data() + v.size(), shift).ec == std::errc())
            {
                if (v[0] == '-')
                    shift = -shift;
                shifting = true;
            }
            else if (f == "--by" && parse_duration_seconds(v, 100ull * 365 * 86400, secs) == duration_parse::ok)
                to = "@" + std::to_string(now_ms - static_cast<int64_t>(secs) * 1000);
            else
            {
                conn->write_buf = "group reset <group> --topic <topic> --to earliest|latest|<offset>|<time> | --shift <n> | "
                                  "--by <duration> [--execute]\n";
                return 1;
            }
        }
        if (topic.empty() || (to.empty() && !shifting) || (!to.empty() && shifting))
        {
            conn->write_buf = "group reset needs --topic and one of --to, --shift or --by\n";
            return 1;
        }
        std::map<uint32_t, int64_t> current;
        {
            auto w = start(sm::verb::lag_all);
            w.bytes(group);
            if (!ask(0, w.take(), reply))
                return 2;
            for (size_t i = 0; i < reply.size();)
            {
                const size_t nl = std::min(reply.find('\n', i), reply.size());
                const std::string line = reply.substr(i, nl - i);
                i = nl + 1;
                char t[256] = {};
                unsigned p = 0;
                long long c = 0;
                if (std::sscanf(line.c_str(), "%*[^\t]\t%255[^\t]\t%u\t%lld", t, &p, &c) == 3 && topic == t)
                    current[p] = c;
            }
        }
        // Each partition's offset for a position: the run's own reading of it, a consume of nothing from there.
        const auto offset_at = [&](uint32_t part, uint32_t shard, const std::string& from, int64_t& out) {
            auto w = start(sm::verb::consume);
            w.bytes(topic);
            w.u32(part);
            w.bytes(from);
            w.u32(0);
            if (!ask(shard, w.take(), reply) || reply.starts_with("error: "))
                return false;
            socketley::bytes::reader r(reply);
            uint32_t n = 0;
            uint64_t next = 0;
            if (!r.u32(n) || !r.u64(next))
                return false;
            out = static_cast<int64_t>(next);
            return true;
        };
        std::string out = "TOPIC\tPARTITION\tCURRENT\tNEW\n";
        std::vector<std::pair<uint32_t, int64_t>> plan;
        for (uint32_t p = 0;; ++p)
        {
            auto where = start(sm::verb::where);
            where.bytes(topic);
            where.u32(p);
            where.bytes("");
            where.flag(false);
            if (!ask(0, where.take(), reply))
                return 2;
            uint32_t part = 0, shard = 0;
            if (reply.starts_with("error: ") || std::sscanf(reply.c_str(), "%u %u", &part, &shard) != 2 || shard >= shards)
            {
                if (p > 0)
                    break;
                return told(reply);
            }
            int64_t lo = 0, hi = 0, target = 0;
            if (!offset_at(part, shard, "earliest", lo) || !offset_at(part, shard, "latest", hi))
                return told("error: partition " + std::to_string(part) + " could not be read");
            const auto cur = current.find(part);
            if (shifting)
                target = std::clamp((cur != current.end() && cur->second >= 0 ? cur->second : lo) + shift, lo, hi);
            else if (!offset_at(part, shard, to, target))
                return told("error: partition " + std::to_string(part) + " could not be read");
            out += topic + "\t" + std::to_string(part) + "\t" +
                   (cur != current.end() && cur->second >= 0 ? std::to_string(cur->second) : std::string("-")) + "\t" +
                   std::to_string(target) + "\n";
            plan.emplace_back(part, target);
        }
        if (!execute)
        {
            conn->write_buf = out + "(nothing changed: --execute commits these)\n";
            return 0;
        }
        for (const auto& [part, target] : plan)
        {
            auto cw = start(sm::verb::commit);
            cw.bytes(group);
            cw.bytes(topic);
            cw.u32(part);
            cw.u64(static_cast<uint64_t>(target));
            cw.bytes("");
            if (!ask(0, cw.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
        }
        conn->write_buf = out;
        return 0;
    }
    if (verb == "group" && pa.count == 5 && pa.args[3] == "show")
    {
        for (size_t s = 0; s < shards; ++s)
        {
            auto w = start(sm::verb::group_show);
            w.bytes(pa.args[4]);
            if (!ask(s, w.take(), reply))
                return 2;
            if (!reply.starts_with("error: "))
                return told(reply);
        }
        return told(reply);
    }
    if (verb == "topic" && pa.count >= 5)
    {
        const std::string_view sub = pa.args[3];
        const std::string topic(pa.args[4]);
        if (sub == "show" || sub == "delete")
        {
            auto w = start(sub == "show" ? sm::verb::topic_show : sm::verb::topic_delete);
            w.bytes(topic);
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply);
        }
        if (sub == "create" || sub == "alter")
        {
            const bool alter = sub == "alter";
            uint32_t parts = 0;
            std::string conf;
            for (size_t i = 5; i < pa.count; ++i)
            {
                const std::string_view f = pa.args[i];
                if (f == "--partitions")
                {
                    const std::string v = value_of(i);
                    const auto r = std::from_chars(v.data(), v.data() + v.size(), parts);
                    if (v.empty() || r.ec != std::errc() || r.ptr != v.data() + v.size() || parts < 1 || parts > 10000)
                    {
                        conn->write_buf = "--partitions requires a count from 1 to 10000\n";
                        return 1;
                    }
                }
                else if (f == "--keep")
                {
                    const std::string v = value_of(i);
                    uint64_t secs = 0;
                    if (v == "forever")
                        conf += "retention.ms=-1\n";
                    else if (!v.empty() && parse_duration_seconds(v, 1000ull * 365 * 86400, secs) == duration_parse::ok)
                        conf += "retention.ms=" + std::to_string(secs * 1000) + "\n";
                    else
                    {
                        conn->write_buf = "--keep requires how long records are kept, as 30d or 1y, or forever\n";
                        return 1;
                    }
                }
                else if (f == "--compact")
                    conf += "cleanup.policy=compact\n";
                else if (f == "--replicas" && !alter)
                {
                    // One copy on a stream of one node: the count asked for checked, not kept.
                    const std::string v = value_of(i);
                    if (v != "1")
                    {
                        conn->write_buf = "--replicas " + v + " needs as many nodes, and this stream is one: every topic "
                                          "has one copy\n";
                        return 1;
                    }
                }
                else if (f == "--config")
                {
                    const std::string v = value_of(i);
                    if (v.find('=') == std::string::npos)
                    {
                        conn->write_buf = "--config requires a topic setting as key=value, such as retention.ms=86400000\n";
                        return 1;
                    }
                    conf += v + "\n";
                }
                else
                {
                    conn->write_buf = command_usage::line("stream");
                    return 1;
                }
            }
            auto w = start(alter ? sm::verb::topic_alter : sm::verb::topic_create);
            w.bytes(topic);
            w.u32(parts);
            w.bytes(conf);
            if (!ask(0, w.take(), reply))
                return 2;
            return reply == "ok" ? 0 : told(reply);
        }
    }
    // The --routes rules, each shard's counts added: delivered, retried, dead letters, records behind, last error.
    if (verb == "routes" && pa.count == 3)
    {
        std::map<uint32_t, std::vector<std::string>> rows;
        std::map<uint32_t, std::array<uint64_t, 4>> sums;
        for (size_t s = 0; s < shards; ++s)
        {
            if (!ask(s, start(sm::verb::routes_list).take(), reply))
                return 2;
            for (size_t i = 0; i < reply.size();)
            {
                const size_t nl = std::min(reply.find('\n', i), reply.size());
                const std::string line = reply.substr(i, nl - i);
                i = nl + 1;
                std::vector<std::string> f;
                for (size_t j = 0; j <= line.size();)
                {
                    const size_t tab = std::min(line.find('\t', j), line.size());
                    f.push_back(line.substr(j, tab - j));
                    j = tab + 1;
                }
                if (f.size() < 7)
                    continue;
                const auto n = static_cast<uint32_t>(std::strtoul(f[0].c_str(), nullptr, 10));
                auto& sum = sums[n];
                for (int k = 0; k < 4; ++k)
                    sum[static_cast<size_t>(k)] += std::strtoull(f[static_cast<size_t>(k) + 2].c_str(), nullptr, 10);
                auto& row = rows[n];
                if (row.empty())
                    row = {f[1], f[6]};
                else if (row[1].empty())
                    row[1] = f[6];
            }
        }
        std::string out = "RULE\tDELIVERED\tRETRIED\tDEAD\tBEHIND\tLAST ERROR\tTEXT\n";
        for (const auto& [n, row] : rows)
        {
            const auto& s = sums[n];
            out += std::to_string(n) + "\t" + std::to_string(s[0]) + "\t" + std::to_string(s[1]) + "\t" +
                   std::to_string(s[2]) + "\t" + std::to_string(s[3]) + "\t" + (row[1].empty() ? "-" : row[1]) + "\t" +
                   row[0] + "\n";
        }
        conn->write_buf = out;
        return 0;
    }
    if (verb == "route" && pa.count == 5 && pa.args[3] == "retry")
    {
        uint32_t n = 0;
        const std::string_view v = pa.args[4];
        if (std::from_chars(v.data(), v.data() + v.size(), n).ec != std::errc() || n == 0)
        {
            conn->write_buf = "route retry requires a rule's number, as `routes` lists them\n";
            return 1;
        }
        for (size_t s = 0; s < shards; ++s)
        {
            auto w = start(sm::verb::route_retry);
            w.u32(n);
            if (!ask(s, w.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
        }
        return 0;
    }
    // A topic's dead letters: listed with why each was given up and where it came from, or sent again, to the topic
    // it came from or --to another, its own headers kept and the dead letter's taken off.
    if (verb == "dlq" && pa.count >= 5 && (pa.args[4] == "list" || pa.args[4] == "replay"))
    {
        std::string topic(pa.args[3]);
        if (!topic.ends_with(".dlq"))
            topic += ".dlq";
        const bool replay = pa.args[4] == "replay";
        std::string to, resume_pos, stopped_at;
        uint32_t first = 0;
        for (size_t i = 5; i < pa.count; ++i)
            if (pa.args[i] == "--to")
                to = value_of(i);
            else if (pa.args[i] == "--resume" && resumed(value_of(i), first, resume_pos))
                continue;
            else
            {
                conn->write_buf = "dlq <topic> list | replay [--to <topic>]\n";
                return 1;
            }
        std::string out;
        uint64_t sent = 0, read = 0;
        for (uint32_t p = first; stopped_at.empty(); ++p)
        {
            auto where = start(sm::verb::where);
            where.bytes(topic);
            where.u32(p);
            where.bytes("");
            where.flag(false);
            if (!ask(0, where.take(), reply))
                return 2;
            uint32_t part = 0, shard = 0;
            if (reply.starts_with("error: ") || std::sscanf(reply.c_str(), "%u %u", &part, &shard) != 2 || shard >= shards)
            {
                if (p > 0)
                    break;
                return told(reply);
            }
            std::string from = p == first && !resume_pos.empty() ? resume_pos : "earliest";
            for (;;)
            {
                // A round's worth read: the rest is the next command's, from here.
                if (read >= stream_round_records || out.size() >= stream_round_bytes)
                {
                    stopped_at = std::to_string(p) + ":" + from;
                    break;
                }
                auto w = start(sm::verb::consume);
                w.bytes(topic);
                w.u32(part);
                w.bytes(from);
                w.u32(500);
                w.u32(0);
                w.u32(0);
                w.u32(1);
                if (!ask(shard, w.take(), reply))
                    return 2;
                if (reply.starts_with("error: "))
                    return told(reply);
                socketley::bytes::reader r(reply);
                uint32_t n = 0;
                uint64_t next = 0;
                if (!r.u32(n) || !r.u64(next))
                    return told("error: the records did not arrive whole");
                read += n;
                std::vector<sm::batch_record> batch;
                std::string batch_to;
                for (uint32_t k = 0; k < n; ++k)
                {
                    uint64_t off = 0, ts = 0;
                    std::string key, value;
                    uint32_t hn = 0;
                    if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 30) || !r.bytes(value, 1u << 30) || !r.u32(hn))
                        return told("error: the records did not arrive whole");
                    std::string reason, origin, kept;
                    for (uint32_t j = 0; j < hn; ++j)
                    {
                        std::string hk, hv;
                        if (!r.bytes(hk, 1u << 20) || !r.bytes(hv, 1u << 30))
                            return told("error: the records did not arrive whole");
                        if (hk == "socketley-dlq-reason")
                            reason = hv;
                        else if (hk == "socketley-origin")
                            origin = hv;
                        else if (!hk.starts_with("socketley-") && hk.find_first_of("=\n") == std::string::npos &&
                                 hv.find('\n') == std::string::npos)
                            kept += hk + "=" + hv + "\n";
                    }
                    if (!replay)
                    {
                        out += std::to_string(part) + ":" + std::to_string(off) + "\t" + answer_text(origin) + "\t" +
                               answer_text(reason) + "\t" + answer_text(value) + "\n";
                        continue;
                    }
                    std::string target = to.empty() ? origin.substr(0, origin.find('/')) : to;
                    if (target.empty())
                        return told("error: the record at " + std::to_string(part) + ":" + std::to_string(off) +
                                    " names no topic it came from; give --to");
                    if (target != batch_to)
                    {
                        if (const int rc = publish_all(batch_to, batch, sent); rc >= 0)
                            return rc;
                        batch_to = target;
                    }
                    batch.push_back({std::move(key), std::move(value), std::move(kept), false, false});
                }
                if (const int rc = publish_all(batch_to, batch, sent); rc >= 0)
                    return rc;
                if (n == 0 || next <= std::strtoull(from == "earliest" ? "0" : from.c_str(), nullptr, 10))
                    break;
                from = std::to_string(next);
            }
        }
        conn->write_buf = replay ? "sent again: " + std::to_string(sent) + "\n" : out;
        // The line the CLI takes off and asks again with, never printed.
        if (!stopped_at.empty())
            conn->write_buf += "\x1e" + stopped_at + "\n";
        return 0;
    }
    // DeleteRecords from the CLI: the partition's log starts at the offset.
    if (verb == "records" && pa.count == 7 && pa.args[3] == "delete" && pa.args[5] == "--before")
    {
        const std::string_view tp = pa.args[4];
        const size_t slash = tp.rfind('/');
        uint32_t part = 0;
        uint64_t offset = 0;
        const std::string_view o = pa.args[6];
        if (slash == std::string_view::npos ||
            std::from_chars(tp.data() + slash + 1, tp.data() + tp.size(), part).ec != std::errc() ||
            std::from_chars(o.data(), o.data() + o.size(), offset).ec != std::errc())
        {
            conn->write_buf = "records delete <topic>/<partition> --before <offset>\n";
            return 1;
        }
        auto w = start(sm::verb::records_delete);
        w.bytes(tp.substr(0, slash));
        w.u32(part);
        w.u64(offset);
        if (!ask(0, w.take(), reply))
            return 2;
        return reply == "ok" ? 0 : told(reply);
    }
    // A rule as --acl writes it, kept with the API's rules (CreateAcls/DeleteAcls), or taken away.
    if (verb == "acl" && pa.count >= 5 && (pa.args[3] == "add" || pa.args[3] == "remove"))
    {
        std::string line;
        for (size_t i = 4; i < pa.count; ++i)
            line += (i > 4 ? " " : "") + std::string(pa.args[i]);
        auto w = start(pa.args[3] == "add" ? sm::verb::acl_add : sm::verb::acl_remove);
        w.bytes(line);
        if (!ask(0, w.take(), reply))
            return 2;
        return reply == "ok" ? 0 : told(reply);
    }
    // SCRAM accounts in the stream's metadata, as AlterUserScramCredentials keeps them.
    if (verb == "user" && pa.count >= 4)
    {
        const std::string_view sub = pa.args[3];
        if (sub == "list" && pa.count == 4)
        {
            if (!ask(0, start(sm::verb::user_list).take(), reply))
                return 2;
            return told(reply);
        }
        if ((sub == "set" || sub == "add") && pa.count == 6)
        {
            auto w = start(sm::verb::user_set);
            w.bytes(pa.args[4]);
            w.bytes(pa.args[5]);
            if (!ask(0, w.take(), reply))
                return 2;
            return reply == "ok" ? 0 : told(reply);
        }
        if (sub == "del" && pa.count == 5)
        {
            auto w = start(sm::verb::user_del);
            w.bytes(pa.args[4]);
            if (!ask(0, w.take(), reply))
                return 2;
            return reply == "ok" ? 0 : told(reply);
        }
        conn->write_buf = "user add <name> | del <name> | list\n";
        return 1;
    }
    // Every partition this node keeps: its shard, start, end, bytes, whether a write error took it offline, whether
    // this shard leads or follows it, its leader, replicas and in-sync replicas (and `reassigning` while one runs).
    if (verb == "partitions" && pa.count <= 4)
    {
        const std::string_view only = pa.count == 4 ? pa.args[3] : std::string_view();
        if (!only.empty() && only != "--offline" && only != "--under-replicated")
        {
            conn->write_buf = "partitions [--offline | --under-replicated]\n";
            return 1;
        }
        std::string out = "TOPIC\tPARTITION\tSHARD\tSTART\tEND\tBYTES\tSTATE\tROLE\tLEADER\tREPLICAS\tISR\n";
        for (size_t s = 0; s < shards; ++s)
        {
            if (!ask(s, start(sm::verb::partitions).take(), reply))
                return 2;
            for (size_t i = 0; i < reply.size();)
            {
                const size_t nl = std::min(reply.find('\n', i), reply.size());
                const std::string line = reply.substr(i, nl - i);
                i = nl + 1;
                if (line.empty())
                    continue;
                std::vector<std::string_view> f;
                for (size_t a = 0; a <= line.size();)
                {
                    const size_t tab = std::min(line.find('\t', a), line.size());
                    f.emplace_back(line.data() + a, tab - a);
                    a = tab + 1;
                }
                if (f.size() < 11)
                    continue;
                // Under-replicated: fewer in sync than it has replicas, said by its leader.
                const auto count = [](std::string_view v) { return v.empty() ? 0 : std::count(v.begin(), v.end(), ',') + 1; };
                if (only == "--offline" && f[6] != "offline")
                    continue;
                if (only == "--under-replicated" && (f[7] != "leader" || count(f[10]) >= count(f[9])))
                    continue;
                out += line + "\n";
            }
        }
        conn->write_buf = out;
        return 0;
    }
    // Mirrors: each mirrored partition's place against its source; a mirror made; one made a topic of its own.
    if (verb == "mirror" && pa.count >= 4)
    {
        if (pa.args[3] == "list" && pa.count == 4)
        {
            std::string out = "TOPIC\tPARTITION\tSOURCE\tEND\tSOURCE_END\tLAG\tLINK\n";
            for (size_t s = 0; s < shards; ++s)
            {
                if (!ask(s, start(sm::verb::mirror_list).take(), reply))
                    return 2;
                out += reply;
            }
            conn->write_buf = out;
            return 0;
        }
        if (pa.args[3] == "promote" && pa.count == 5)
        {
            auto w = start(sm::verb::mirror_promote);
            w.bytes(pa.args[4]);
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply == "ok" ? std::string("the mirror is a topic of its own now\n") : reply);
        }
        if (pa.args[3] == "add" && pa.count == 7 && pa.args[5] == "--from")
        {
            const std::string from(pa.args[6]);
            const size_t colon = from.find(':');
            auto w = start(sm::verb::mirror_add);
            w.bytes(pa.args[4]);
            w.bytes(from.substr(0, colon));
            w.bytes(colon == std::string::npos ? std::string() : from.substr(colon + 1));
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply == "ok" ? std::string("mirroring\n") : reply);
        }
        conn->write_buf = "mirror list | add <topic> --from <source>[:<topic>] | promote <topic>\n";
        return 1;
    }
    // Tiered storage: what each partition has in the bucket, and topics made again from the bucket's manifests.
    if (verb == "tier" && (pa.count == 4 || pa.count == 5 || pa.count == 6) &&
        (pa.args[3] == "status" || pa.args[3] == "restore" || pa.args[3] == "replica"))
    {
        if (pa.args[3] == "status" && pa.count == 4)
        {
            std::string out = "TOPIC\tPARTITION\tROLE\tSEGMENTS\tBYTES\tOFFSETS\tBACKLOG\tSTATE\n";
            for (size_t s = 0; s < shards; ++s)
            {
                if (!ask(s, start(sm::verb::tier_status).take(), reply))
                    return 2;
                if (reply.starts_with("error: "))
                    return told(reply);
                out += reply;
            }
            conn->write_buf = out;
            return 0;
        }
        if (pa.args[3] == "restore" && pa.count <= 5)
        {
            auto w = start(sm::verb::tier_restore);
            w.bytes(pa.count == 5 ? pa.args[4] : std::string_view());
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply);
        }
        // tier replica <cluster id> [topic]: another cluster's tiered topics in the bucket served read-only here.
        if (pa.args[3] == "replica" && pa.count >= 5)
        {
            auto w = start(sm::verb::tier_restore);
            w.bytes(pa.count == 6 ? pa.args[5] : std::string_view());
            w.bytes(pa.args[4]);
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply);
        }
    }
    // The cluster's nodes, and their changes: `nodes promote` (this node made the controller's only voter, two nodes
    // whose voter is gone; the nodes file must already name it the voter), `nodes reload` (every node reads its file
    // again: nodes added after the last, the voters changed), `nodes drain|undrain <name> [--throttle <bytes/s>]`,
    // `nodes remove <name>` and `nodes balance [--dry-run] [--throttle <bytes/s>]`.
    if (verb == "nodes")
    {
        const std::string_view sub = pa.count >= 4 ? pa.args[3] : std::string_view();
        uint64_t throttle = 0;
        bool dry = false;
        bool bad = false;
        const size_t first_flag = sub == "drain" || sub == "undrain" || sub == "remove" ? 5 : 4;
        for (size_t i = first_flag; i < pa.count; ++i)
        {
            if (pa.args[i] == "--dry-run" && sub == "balance")
                dry = true;
            else if (pa.args[i] == "--throttle" && (sub == "balance" || sub == "drain") && i + 1 < pa.count)
            {
                const std::string v = value_of(i);
                if (std::from_chars(v.data(), v.data() + v.size(), throttle).ec != std::errc() || throttle == 0)
                    bad = true;
            }
            else
                bad = true;
        }
        if (bad || ((sub == "drain" || sub == "undrain" || sub == "remove") && pa.count < 5))
        {
            conn->write_buf = "usage: socketley <stream> nodes [promote|reload|drain <node> [--throttle <bytes/s>]|"
                              "undrain <node>|remove <node>|balance [--dry-run] [--throttle <bytes/s>]]\n";
            return 1;
        }
        if (sub == "promote" && pa.count == 4)
        {
            if (!ask(0, start(sm::verb::nodes_promote).take(), reply))
                return 2;
            return told(reply == "ok" ? std::string("this node is the controller's only voter now\n") : reply);
        }
        if (sub == "reload" && pa.count == 4)
        {
            auto w = start(sm::verb::nodes_reload);
            w.flag(true);
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply);
        }
        if (sub == "drain" || sub == "undrain")
        {
            auto w = start(sm::verb::nodes_drain);
            w.bytes(pa.args[4]);
            w.flag(sub == "undrain");
            w.u64(throttle);
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply.starts_with("ok ") ? reply.substr(3) : reply);
        }
        if (sub == "remove")
        {
            auto w = start(sm::verb::nodes_remove);
            w.bytes(pa.args[4]);
            if (!ask(0, w.take(), reply))
                return 2;
            return told(reply.starts_with("ok ") ? reply.substr(3) : reply);
        }
        if (sub == "balance")
        {
            auto w = start(sm::verb::nodes_balance);
            w.flag(dry);
            w.u64(throttle);
            if (!ask(0, w.take(), reply))
                return 2;
            if (reply.starts_with("error: ") || reply == "balanced\n")
                return told(reply);
            conn->write_buf = std::string(dry ? "PLANNED (dry run)\n" : "MOVING\n") + "PARTITION\tFROM\tWEIGHT\n" + reply;
            return 0;
        }
        if (pa.count == 3)
        {
            if (!ask(0, start(sm::verb::nodes_list).take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
            conn->write_buf = "NODE\tNUMBER\tCLIENT\tNODE_PORT\tRACK\tCONTROLLER\tLINK\tLEADS\tSTATE\n" + reply;
            return 0;
        }
    }
    // A partition's replicas moved to brokers (another shard of the node: moved there without a copy; other nodes:
    // a reassignment, the new replicas catching up before the old ones leave).
    if (verb == "move" && pa.count == 6 && pa.args[4] == "--to")
    {
        const std::string tp(pa.args[3]);
        const size_t slash = tp.rfind('/');
        uint32_t part = 0;
        if (slash == std::string::npos || slash == 0 ||
            std::from_chars(tp.data() + slash + 1, tp.data() + tp.size(), part).ec != std::errc())
            return told("error: move <topic>/<partition> --to <broker>[,<broker>…]");
        std::vector<uint32_t> brokers;
        const std::string list(pa.args[5]);
        for (size_t a = 0; a <= list.size();)
        {
            const size_t comma = std::min(list.find(',', a), list.size());
            uint32_t b = 0;
            if (std::from_chars(list.data() + a, list.data() + comma, b).ec != std::errc())
                return told("error: --to takes broker ids split by commas, as `socketley <stream> nodes` and the "
                            "partitions' LEADER column name them");
            brokers.push_back(b);
            a = comma + 1;
        }
        auto w = start(sm::verb::reassign);
        w.bytes(tp.substr(0, slash));
        w.u32(part);
        w.u32(static_cast<uint32_t>(brokers.size()));
        for (const uint32_t b : brokers)
            w.u32(b);
        if (!ask(0, w.take(), reply))
            return 2;
        return told(reply == "ok" ? std::string("moving; `partitions` shows it reassigning until it is done\n") : reply);
    }
    // Leaders given back to the preferred replicas (or, --unclean, to any live replica where none leads).
    if (verb == "elect" && pa.count <= 5)
    {
        std::string topic;
        uint32_t part = UINT32_MAX;
        bool unclean = false;
        for (size_t i = 3; i < pa.count; ++i)
        {
            const std::string a(pa.args[i]);
            if (a == "--unclean")
                unclean = true;
            else if (topic.empty())
            {
                const size_t slash = a.rfind('/');
                topic = slash == std::string::npos ? a : a.substr(0, slash);
                if (slash != std::string::npos &&
                    std::from_chars(a.data() + slash + 1, a.data() + a.size(), part).ec != std::errc())
                    return told("error: elect [<topic>[/<partition>]] [--unclean]");
            }
            else
                return told("error: elect [<topic>[/<partition>]] [--unclean]");
        }
        auto w = start(sm::verb::elect);
        w.bytes(topic);
        w.u32(part);
        w.flag(unclean);
        if (!ask(0, w.take(), reply))
            return 2;
        if (reply.empty())
            reply = "every partition is led by its preferred replica\n";
        return told(reply);
    }
    // A range of a topic copied into another, to process it again: each record with its key and headers.
    if (verb == "replay" && pa.count >= 6)
    {
        const std::string topic(pa.args[3]);
        std::string from = "earliest", into, resume_pos, stopped_at;
        uint32_t first = 0;
        int64_t to_offset = -1, to_time = -1;
        const int64_t now_ms = socketley::wall::now_ms();
        for (size_t i = 4; i < pa.count; ++i)
        {
            const std::string_view f = pa.args[i];
            const std::string v = value_of(i);
            int64_t ms = 0;
            uint64_t secs = 0;
            if (f == "--into" && !v.empty())
                into = v;
            else if (f == "--resume" && resumed(v, first, resume_pos))
                continue;
            else if ((f == "--from" || f == "--to") && !v.empty())
            {
                std::string pos;
                if (v == "earliest" || v == "latest" || std::all_of(v.begin(), v.end(), [](char c) { return c >= '0' && c <= '9'; }))
                    pos = v;
                else if (parse_duration_seconds(v, 100ull * 365 * 86400, secs) == duration_parse::ok)
                    pos = "@" + std::to_string(now_ms - static_cast<int64_t>(secs) * 1000);
                else if (socketley::civil::parse_when(v, now_ms, ms))
                    pos = "@" + std::to_string(ms);
                else
                {
                    conn->write_buf = std::string(f) + " requires earliest, latest, an offset or a time\n";
                    return 1;
                }
                if (f == "--from")
                    from = pos;
                else if (pos.front() == '@')
                    to_time = std::strtoll(pos.c_str() + 1, nullptr, 10);
                else if (pos != "latest")
                    to_offset = std::strtoll(pos.c_str(), nullptr, 10);
            }
            else
            {
                conn->write_buf = "replay <topic> --from <position> [--to <position>] --into <topic>\n";
                return 1;
            }
        }
        if (into.empty() || into == topic)
        {
            conn->write_buf = "replay needs --into, another topic\n";
            return 1;
        }
        uint64_t copied = 0, read = 0;
        for (uint32_t p = first; stopped_at.empty(); ++p)
        {
            auto where = start(sm::verb::where);
            where.bytes(topic);
            where.u32(p);
            where.bytes("");
            where.flag(false);
            if (!ask(0, where.take(), reply))
                return 2;
            uint32_t part = 0, shard = 0;
            if (reply.starts_with("error: ") || std::sscanf(reply.c_str(), "%u %u", &part, &shard) != 2 || shard >= shards)
            {
                if (p > 0)
                    break;
                return told(reply);
            }
            std::string pos = p == first && !resume_pos.empty() ? resume_pos : from;
            bool more = true;
            while (more)
            {
                // A round's worth copied: the rest is the next command's, from here.
                if (read >= stream_round_records)
                {
                    stopped_at = std::to_string(p) + ":" + pos;
                    break;
                }
                auto w = start(sm::verb::consume);
                w.bytes(topic);
                w.u32(part);
                w.bytes(pos);
                w.u32(500);
                w.u32(0);
                w.u32(0);
                w.u32(1);
                if (!ask(shard, w.take(), reply))
                    return 2;
                if (reply.starts_with("error: "))
                    return told(reply);
                socketley::bytes::reader r(reply);
                uint32_t n = 0;
                uint64_t next = 0;
                if (!r.u32(n) || !r.u64(next))
                    return told("error: the records did not arrive whole");
                if (n == 0)
                    break;
                read += n;
                std::vector<sm::batch_record> batch;
                for (uint32_t k = 0; k < n && more; ++k)
                {
                    uint64_t off = 0, ts = 0;
                    std::string key, value, lines;
                    uint32_t hn = 0;
                    if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 30) || !r.bytes(value, 1u << 30) || !r.u32(hn))
                        return told("error: the records did not arrive whole");
                    for (uint32_t j = 0; j < hn; ++j)
                    {
                        std::string hk, hv;
                        if (!r.bytes(hk, 1u << 20) || !r.bytes(hv, 1u << 30))
                            return told("error: the records did not arrive whole");
                        if (hk.find_first_of("=\n") == std::string::npos && hv.find('\n') == std::string::npos)
                            lines += hk + "=" + hv + "\n";
                    }
                    if ((to_offset >= 0 && static_cast<int64_t>(off) >= to_offset) ||
                        (to_time >= 0 && static_cast<int64_t>(ts) >= to_time))
                    {
                        more = false;
                        break;
                    }
                    const bool key_null = key.empty();
                    batch.push_back({std::move(key), std::move(value), std::move(lines), key_null, false});
                }
                if (const int rc = publish_all(into, batch, copied); rc >= 0)
                    return rc;
                pos = std::to_string(next);
            }
        }
        conn->write_buf = "copied " + std::to_string(copied) + " records into " + into + "\n";
        // The line the CLI takes off and asks again with, never printed.
        if (!stopped_at.empty())
            conn->write_buf += "\x1e" + stopped_at + "\n";
        return 0;
    }
    // A topic's records as NDJSON objects in a storage runtime's bucket, each shard its own partitions'.
    if (verb == "export" && pa.count >= 6 && pa.args[4] == "--to")
    {
        const std::string topic(pa.args[3]);
        const std::string_view dest = pa.args[5];
        const size_t s1 = dest.find('/'), s2 = s1 == std::string_view::npos ? s1 : dest.find('/', s1 + 1);
        if (s1 == std::string_view::npos || s1 == 0)
        {
            conn->write_buf = "export <topic> --to <storage>/<bucket>[/<prefix>] [--from <position>] [--to-offset <n>]\n";
            return 1;
        }
        const std::string storage(dest.substr(0, s1));
        const std::string bucket(dest.substr(s1 + 1, s2 == std::string_view::npos ? std::string_view::npos : s2 - s1 - 1));
        std::string prefix = s2 == std::string_view::npos ? std::string() : std::string(dest.substr(s2 + 1));
        if (!prefix.empty() && !prefix.ends_with('/'))
            prefix += '/';
        std::string from = "earliest";
        int64_t to = -1;
        for (size_t i = 6; i < pa.count; ++i)
        {
            const std::string v = value_of(i);
            if (pa.args[i - 1] == "--from" && !v.empty())
                from = v;
            else if (pa.args[i - 1] == "--to-offset" && !v.empty())
                to = std::strtoll(v.c_str(), nullptr, 10);
            else
            {
                conn->write_buf = "export <topic> --to <storage>/<bucket>[/<prefix>] [--from <position>] [--to-offset <n>]\n";
                return 1;
            }
        }
        // The bucket's runtime asked first: each shard's puts would otherwise wait out its deadline on nobody.
        if (!running_of(conn, storage, runtime_storage))
            return 1;
        uint64_t objects = 0, records = 0;
        for (size_t s = 0; s < shards; ++s)
        {
            auto w = start(sm::verb::export_records);
            w.bytes(topic);
            w.bytes(storage);
            w.bytes(bucket);
            w.bytes(prefix);
            w.bytes(from);
            w.u64(static_cast<uint64_t>(to));
            if (!ask(s, w.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
            unsigned long long o = 0, rc = 0;
            if (std::sscanf(reply.c_str(), "%llu %llu", &o, &rc) == 2)
            {
                objects += o;
                records += rc;
            }
        }
        conn->write_buf = std::to_string(records) + " records in " + std::to_string(objects) + " objects\n";
        return 0;
    }
    if (verb == "acl" && pa.count == 4 && pa.args[3] == "list")
    {
        if (!ask(0, start(sm::verb::acl_list).take(), reply))
            return 2;
        return told(reply);
    }
    // Every sealed segment's batches checked against their CRCs, each shard its own partitions'.
    if (verb == "verify" && pa.count <= 4)
    {
        std::string out;
        uint64_t segments = 0, batches = 0;
        for (size_t sh = 0; sh < shards; ++sh)
        {
            auto w = start(sm::verb::verify);
            w.bytes(pa.count == 4 ? pa.args[3] : std::string_view());
            if (!ask(sh, w.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
            for (size_t i = 0; i < reply.size();)
            {
                const size_t nl = std::min(reply.find('\n', i), reply.size());
                const std::string line = reply.substr(i, nl - i);
                i = nl + 1;
                unsigned long long sg = 0, bt = 0;
                if (std::sscanf(line.c_str(), "checked %llu segments, %llu batches", &sg, &bt) == 2)
                {
                    segments += sg;
                    batches += bt;
                }
                else if (!line.empty())
                    out += line + "\n";
            }
        }
        conn->write_buf = out + "checked " + std::to_string(segments) + " sealed segments, " + std::to_string(batches) +
                          " batches" + (out.empty() ? ", every CRC good\n" : "\n");
        return out.empty() ? 0 : 1;
    }
    // The CLI's lines from stdin, a batch of records it encoded, published in one ask.
    if (verb == "produce" && pa.count == 6 && pa.args[4] == "--batch")
    {
        const std::string topic(pa.args[3]);
        std::string raw;
        uint32_t n = 0;
        if (!socketley::base64::decode(pa.args[5], raw))
        {
            conn->write_buf = "produce --batch takes the records the CLI encodes\n";
            return 1;
        }
        socketley::bytes::reader r(raw);
        if (!r.u32(n) || n == 0 || n > stream_round_records)
        {
            conn->write_buf = "produce --batch takes 1 to " + std::to_string(stream_round_records) + " records\n";
            return 1;
        }
        std::vector<sm::batch_record> records(n);
        for (auto& rec : records)
        {
            bool keyed = false;
            if (!r.flag(keyed) || !r.bytes(rec.key, 1u << 20) || !r.bytes(rec.headers, 1u << 20) ||
                !r.bytes(rec.value, ipc_frame::max_payload))
            {
                conn->write_buf = "produce --batch: the records did not arrive whole\n";
                return 1;
            }
            rec.key_null = !keyed;
        }
        uint64_t done = 0;
        if (const int rc = publish_all(topic, records, done); rc >= 0)
            return rc;
        return 0;
    }
    if (verb == "produce" && pa.count >= 5)
    {
        const std::string topic(pa.args[3]);
        std::string key, headers, value;
        bool keyed = false, have_value = false;
        uint32_t partition = UINT32_MAX;
        for (size_t i = 4; i < pa.count; ++i)
        {
            const std::string_view f = pa.args[i];
            if (f == "--key")
            {
                key = value_of(i);
                keyed = true;
            }
            else if (f == "--partition")
            {
                const std::string v = value_of(i);
                const auto r = std::from_chars(v.data(), v.data() + v.size(), partition);
                if (v.empty() || r.ec != std::errc() || r.ptr != v.data() + v.size())
                {
                    conn->write_buf = "--partition requires a partition's number\n";
                    return 1;
                }
            }
            else if (f == "--header")
            {
                const std::string v = value_of(i);
                if (v.find('=') == std::string::npos)
                {
                    conn->write_buf = "--header requires key=value\n";
                    return 1;
                }
                headers += v + "\n";
            }
            // The value as given; a JSON line's fields are the CLI's to read off stdin.
            else if (f == "--format")
            {
                if (const std::string v = value_of(i); v != "raw")
                {
                    conn->write_buf = "--format json reads records from stdin; a value given here is raw\n";
                    return 1;
                }
            }
            else if (!have_value)
            {
                value = std::string(f);
                have_value = true;
            }
            else
            {
                conn->write_buf = command_usage::line("stream");
                return 1;
            }
        }
        if (!have_value)
        {
            conn->write_buf = "produce requires the record's value\n";
            return 1;
        }
        auto where = start(sm::verb::where);
        where.bytes(topic);
        where.u32(partition);
        where.bytes(key);
        where.flag(keyed);
        if (!ask(0, where.take(), reply))
            return 2;
        uint32_t part = 0, shard = 0;
        if (reply.starts_with("error: ") || std::sscanf(reply.c_str(), "%u %u", &part, &shard) != 2 || shard >= shards)
            return told(reply);
        auto w = start(sm::verb::produce);
        w.bytes(topic);
        w.u32(part);
        w.bytes(key);
        w.flag(!keyed);
        w.bytes(value);
        w.bytes(headers);
        if (!ask(shard, w.take(), reply))
            return 2;
        if (reply.starts_with("error: "))
            return told(reply);
        conn->write_buf.clear();
        return 0;
    }
    if (verb == "consume" && pa.count >= 4)
    {
        const std::string topic(pa.args[3]);
        std::string from = "earliest", group;
        bool json = false, cursor = false;
        uint32_t partition = UINT32_MAX, count = 100;
        // --to: an offset each partition stops before, or a time no record at or past is printed.
        int64_t to_offset = -1, to_time = -1;
        // --print key,headers,offset,time: what raw output puts before each value, tab-separated.
        bool print_key = false, print_headers = false, print_offset = false, print_time = false;
        // The CLI's --follow goes on where it left off: partition:offset pairs, and a cursor line asked back.
        std::map<uint32_t, int64_t> at;
        const int64_t now_ms = socketley::wall::now_ms();
        // earliest, latest, an offset, how long ago (1h), or a time (2026-11-01, 03:00, -1h): as the shard reads it.
        const auto when = [&](const std::string& v, std::string& to) {
            uint64_t secs = 0;
            int64_t ms = 0;
            if (v == "earliest" || v == "latest" || std::all_of(v.begin(), v.end(), [](char c) { return c >= '0' && c <= '9'; }))
                to = v;
            else if (parse_duration_seconds(v, 100ull * 365 * 86400, secs) == duration_parse::ok)
                to = "@" + std::to_string(now_ms - static_cast<int64_t>(secs) * 1000);
            else if (socketley::civil::parse_when(v, now_ms, ms))
                to = "@" + std::to_string(ms);
            else
                return false;
            return true;
        };
        for (size_t i = 4; i < pa.count; ++i)
        {
            const std::string_view f = pa.args[i];
            if (f == "--cursor")
            {
                cursor = true;
                continue;
            }
            const std::string v = f.starts_with("--") ? value_of(i) : std::string();
            if (f == "--partition" && std::from_chars(v.data(), v.data() + v.size(), partition).ec == std::errc() && !v.empty())
                continue;
            if (f == "--count" && std::from_chars(v.data(), v.data() + v.size(), count).ec == std::errc() && !v.empty())
                continue;
            if (f == "--format" && (v == "raw" || v == "json"))
            {
                json = v == "json";
                continue;
            }
            if (f == "--group" && !v.empty())
            {
                group = v;
                continue;
            }
            if (f == "--from" && !v.empty())
            {
                if (!when(v, from))
                {
                    conn->write_buf = "--from requires earliest, latest, an offset, how long ago (1h) or a time "
                                      "(2026-11-01, 2026-11-01T03:00, 03:00, -1h)\n";
                    return 1;
                }
                continue;
            }
            if (f == "--to" && !v.empty())
            {
                std::string t;
                if (!when(v, t) || t == "earliest")
                {
                    conn->write_buf = "--to requires latest, an offset, how long ago or a time\n";
                    return 1;
                }
                if (t == "latest")
                    to_time = now_ms;
                else if (t.front() == '@')
                    to_time = std::strtoll(t.c_str() + 1, nullptr, 10);
                else
                    to_offset = std::strtoll(t.c_str(), nullptr, 10);
                continue;
            }
            if (f == "--print" && !v.empty())
            {
                for (std::string_view rest = v; !rest.empty();)
                {
                    const size_t comma = rest.find(',');
                    const std::string_view w = rest.substr(0, comma);
                    rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
                    if (w == "key") print_key = true;
                    else if (w == "headers") print_headers = true;
                    else if (w == "offset") print_offset = true;
                    else if (w == "time") print_time = true;
                    else
                    {
                        conn->write_buf = "--print takes key, headers, offset and time, comma-separated\n";
                        return 1;
                    }
                }
                continue;
            }
            if (f == "--from-offsets" && !v.empty())
            {
                for (std::string_view rest = v; !rest.empty();)
                {
                    const size_t comma = rest.find(',');
                    const std::string_view w = rest.substr(0, comma);
                    rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
                    uint32_t pp = 0;
                    int64_t oo = 0;
                    const size_t colon = w.find(':');
                    if (colon == std::string_view::npos ||
                        std::from_chars(w.data(), w.data() + colon, pp).ec != std::errc() ||
                        std::from_chars(w.data() + colon + 1, w.data() + w.size(), oo).ec != std::errc())
                        return told("error: --from-offsets is partition:offset pairs");
                    at[pp] = oo;
                }
                continue;
            }
            conn->write_buf = command_usage::line("stream");
            return 1;
        }
        // A group's reading goes on from what it committed, and commits what was printed.
        std::map<uint32_t, int64_t> committed;
        if (!group.empty())
        {
            auto w = start(sm::verb::lag_all);
            w.bytes(group);
            if (!ask(0, w.take(), reply))
                return 2;
            for (size_t i = 0; i < reply.size();)
            {
                const size_t nl = std::min(reply.find('\n', i), reply.size());
                const std::string line = reply.substr(i, nl - i);
                i = nl + 1;
                std::vector<std::string> f;
                for (size_t j = 0; j <= line.size();)
                {
                    const size_t tab = std::min(line.find('\t', j), line.size());
                    f.push_back(line.substr(j, tab - j));
                    j = tab + 1;
                }
                if (f.size() >= 4 && f[1] == topic)
                    committed[static_cast<uint32_t>(std::strtoul(f[2].c_str(), nullptr, 10))] =
                        std::strtoll(f[3].c_str(), nullptr, 10);
            }
        }
        const bool headers = print_headers || json;
        std::string out;
        std::map<uint32_t, int64_t> next_of;
        uint32_t got = 0;
        bool all_done = true;
        // No more than a round's worth an answer, whatever --count says: the CLI reads on from the cursor.
        const bool capped = count > stream_round_records;
        count = static_cast<uint32_t>(std::min<uint64_t>(count, stream_round_records));
        for (uint32_t p = partition == UINT32_MAX ? 0 : partition; got < count; ++p)
        {
            if (out.size() >= stream_round_bytes)
            {
                all_done = false;
                break;
            }
            auto where = start(sm::verb::where);
            where.bytes(topic);
            where.u32(p);
            where.bytes("");
            where.flag(false);
            if (!ask(0, where.take(), reply))
                return 2;
            uint32_t part = 0, shard = 0;
            if (reply.starts_with("error: ") || std::sscanf(reply.c_str(), "%u %u", &part, &shard) != 2 || shard >= shards)
            {
                // Past the last partition is the end of an all-partition read, and an error for a named one.
                if (p > 0 && partition == UINT32_MAX)
                    break;
                return told(reply);
            }
            std::string start_at = from;
            if (auto it = at.find(part); it != at.end())
                start_at = std::to_string(it->second);
            else if (auto c = committed.find(part); c != committed.end() && c->second >= 0)
                start_at = std::to_string(c->second);
            if (to_offset >= 0 && !start_at.empty() && start_at.front() != '@' && start_at != "earliest" &&
                start_at != "latest" && std::strtoll(start_at.c_str(), nullptr, 10) >= to_offset)
            {
                next_of[part] = std::strtoll(start_at.c_str(), nullptr, 10);
                if (partition != UINT32_MAX)
                    break;
                continue;
            }
            auto w = start(sm::verb::consume);
            w.bytes(topic);
            w.u32(part);
            w.bytes(start_at);
            w.u32(count - got);
            w.u32(0);   // no wait
            w.u32(0);   // no hold
            w.u32(headers ? 1u : 0u);
            if (!ask(shard, w.take(), reply))
                return 2;
            if (reply.starts_with("error: "))
                return told(reply);
            socketley::bytes::reader r(reply);
            uint32_t n = 0;
            uint64_t next = 0;
            if (!r.u32(n) || !r.u64(next))
                return told("error: the records did not arrive whole");
            int64_t last_printed = -1;
            bool stopped = false;
            for (uint32_t k = 0; k < n; ++k)
            {
                uint64_t off = 0, ts = 0;
                std::string key, value;
                std::vector<std::pair<std::string, std::string>> hs;
                if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 30) || !r.bytes(value, 1u << 30))
                    return told("error: the records did not arrive whole");
                if (headers)
                {
                    uint32_t hn = 0;
                    if (!r.u32(hn))
                        return told("error: the records did not arrive whole");
                    for (uint32_t j = 0; j < hn; ++j)
                    {
                        std::string hk, hv;
                        if (!r.bytes(hk, 1u << 20) || !r.bytes(hv, 1u << 30))
                            return told("error: the records did not arrive whole");
                        hs.emplace_back(std::move(hk), std::move(hv));
                    }
                }
                if ((to_offset >= 0 && static_cast<int64_t>(off) >= to_offset) ||
                    (to_time >= 0 && static_cast<int64_t>(ts) >= to_time))
                {
                    stopped = true;
                    break;
                }
                if (json)
                {
                    out += "{\"partition\":" + std::to_string(part) + ",\"offset\":" + std::to_string(off) +
                           ",\"timestamp\":" + std::to_string(static_cast<int64_t>(ts)) + ",\"key\":" +
                           socketley::json::quote(key) + ",\"headers\":{";
                    for (size_t j = 0; j < hs.size(); ++j)
                        out += (j ? "," : "") + socketley::json::quote(hs[j].first) + ":" + socketley::json::quote(hs[j].second);
                    out += "},\"value\":" + socketley::json::quote(value) + "}\n";
                }
                else
                {
                    const auto raw = [&](std::string_view b) { out += answer_text(b); };
                    if (print_offset)
                        out += std::to_string(part) + ":" + std::to_string(off) + "\t";
                    if (print_time)
                        out += socketley::civil::iso8601_of(static_cast<int64_t>(ts)) + "\t";
                    if (print_key)
                    {
                        raw(key);
                        out += "\t";
                    }
                    if (print_headers)
                    {
                        for (size_t j = 0; j < hs.size(); ++j)
                        {
                            out += j ? "," : "";
                            raw(hs[j].first);
                            out += "=";
                            raw(hs[j].second);
                        }
                        out += "\t";
                    }
                    raw(value);
                    out += "\n";
                }
                last_printed = static_cast<int64_t>(off);
                ++got;
            }
            const int64_t resume = stopped ? (last_printed >= 0 ? last_printed + 1 : static_cast<int64_t>(next))
                                           : static_cast<int64_t>(next);
            next_of[part] = resume;
            if (!stopped)
                all_done = false;
            // What was printed for a group is committed, as a consumer of it commits after it has the records.
            if (!group.empty() && last_printed >= 0)
            {
                auto cw = start(sm::verb::commit);
                cw.bytes(group);
                cw.bytes(topic);
                cw.u32(part);
                cw.u64(static_cast<uint64_t>(last_printed + 1));
                cw.bytes("");
                if (!ask(0, cw.take(), reply))
                    return 2;
                if (reply.starts_with("error: "))
                    return told(reply);
            }
            if (partition != UINT32_MAX)
                break;
        }
        // A round cut at its bound has not read every partition to its end.
        if (capped && got >= count)
            all_done = false;
        // The CLI's --follow asks again from here: a line it takes off, never printed.
        if (cursor)
        {
            out += "\x1e";
            if ((to_offset >= 0 || to_time >= 0) && all_done)
                out += "done";
            else
            {
                bool first = true;
                for (const auto& [pp, oo] : next_of)
                {
                    out += (first ? "" : ",") + std::to_string(pp) + ":" + std::to_string(oo);
                    first = false;
                }
            }
            out += "\n";
        }
        conn->write_buf = std::move(out);
        return 0;
    }
    conn->write_buf = command_usage::line("stream");
    return 1;
}

// A tunnel edge's agents: an invitation made, the agents listed, or one revoked, the edge's worker reading the file
// again within a second and cutting off an agent no longer in it.
int daemon_handler::cmd_tunnel(ipc_connection* conn, const parsed_args& pa)
{
    namespace tn = socketley::tunnel;
    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("tunnel");
        return 1;
    }
    const std::string edge(pa.args[1]);
    auto* inst = m_manager.get(edge);
    if (!inst || inst->get_type() != runtime_tunnel ||
        static_cast<tunnel_instance*>(inst)->get_mode() != tunnel_instance::mode::edge)
    {
        conn->write_buf = "no tunnel edge named " + edge + "\n";
        return 1;
    }
    const std::string_view action = pa.args[2];
    std::string why;
    if (action == "list" && pa.count == 3)
    {
        std::vector<tn::agent> agents;
        if (!tn::load_agents(edge, agents, why))
        {
            conn->write_buf = why + "\n";
            return 2;
        }
        std::string out;
        for (const auto& a : agents)
        {
            out += a.name + (a.joined ? "\tjoined\t" : "\tinvited\t");
            for (size_t i = 0; i < a.services.size(); ++i)
            {
                const tn::service& s = a.services[i];
                if (i)
                    out += ',';
                // A UDP service as --udp names it, beside the TCP ones as --tcp does.
                out += s.http ? s.name + (s.auth.empty() ? "" : "=" + s.auth)
                              : s.name + (s.bind.empty() ? "" : ":" + s.bind) + ":" + std::to_string(s.port) +
                                    (s.udp ? "/udp" : "");
            }
            out += "\n";
        }
        conn->write_buf = out;
        return 0;
    }
    // The ports people share at the edge now: name, who may visit, whose it is, and until when.
    if (action == "shares" && pa.count == 3)
    {
        std::vector<tn::share> shares;
        if (!tn::load_shares(edge, shares, why))
        {
            conn->write_buf = why + "\n";
            return 2;
        }
        std::string out;
        for (const auto& sh : shares)
            out += sh.svc.name + (sh.svc.auth.empty() ? "\tpublic\t" : "\tsigned-in\t") + sh.who + "\t" +
                   std::to_string(sh.until) + "\n";
        conn->write_buf = out;
        return 0;
    }
    if (action == "revoke" && pa.count == 4)
    {
        const std::string name(pa.args[3]);
        const bool ok = tn::update_agents(edge, [&](std::vector<tn::agent>& agents, std::string& w) {
            const size_t before = agents.size();
            std::erase_if(agents, [&](const tn::agent& a) { return a.name == name; });
            if (agents.size() == before)
            {
                w = "no agent named " + name;
                return false;
            }
            return true;
        }, why);
        conn->write_buf = ok ? std::string() : why + "\n";
        return ok ? 0 : 1;
    }
    if ((action == "invite" || action == "set") && pa.count >= 4)
    {
        const bool invite = action == "invite";
        tn::agent a;
        a.name = std::string(pa.args[3]);
        std::string http, tcp, udp;
        for (size_t i = 4; i < pa.count; ++i)
        {
            if (pa.args[i] == "--http" && i + 1 < pa.count)
                http = std::string(pa.args[++i]);
            else if (pa.args[i] == "--tcp" && i + 1 < pa.count)
                tcp = std::string(pa.args[++i]);
            else if (pa.args[i] == "--udp" && i + 1 < pa.count)
                udp = std::string(pa.args[++i]);
            else
            {
                conn->write_buf = command_usage::line("tunnel");
                return 1;
            }
        }
        if (!tn::valid_name(a.name))
        {
            conn->write_buf = "an agent's name is lower-case letters, digits and -\n";
            return 1;
        }
        if (!tn::parse_services(http, tcp, udp, a.services, why))
        {
            conn->write_buf = why + "\n";
            return 1;
        }
        for (const tn::service& s : a.services)
            for (const std::string_view method : tn::auth_methods(s.auth))
                if (const std::string bad = request_auth::spec_error(method); !bad.empty())
                {
                    conn->write_buf = "--http " + s.name + ": " + bad + "\n";
                    return 1;
                }
        // An invitation's secret goes to the agent once, in this answer; the file keeps its hash.
        const std::string secret = invite ? socketley::random_b64url(32) : std::string();
        a.secret_hash = invite ? tn::hash_secret(secret) : std::string();
        const bool ok = (!invite || !secret.empty()) &&
                        tn::update_agents(edge, [&](std::vector<tn::agent>& agents, std::string& w) {
            if (const std::string c = tn::clash(agents, a); !c.empty())
            {
                w = c;
                return false;
            }
            const auto it = std::find_if(agents.begin(), agents.end(), [&](const tn::agent& o) { return o.name == a.name; });
            // `set` changes what an agent offers and keeps its key; invited again, it takes a new secret instead.
            if (!invite)
            {
                if (it == agents.end())
                {
                    w = "no agent named " + a.name + "; invite it first";
                    return false;
                }
                it->services = a.services;
                return true;
            }
            if (it != agents.end())
                agents.erase(it);
            agents.push_back(a);
            return true;
        }, why);
        if (!ok)
        {
            conn->write_buf = (why.empty() ? std::string("no randomness for a secret") : why) + "\n";
            return 1;
        }
        conn->write_buf = invite ? a.name + "." + secret + "\n" : std::string();
        return 0;
    }
    conn->write_buf = command_usage::line("tunnel");
    return 1;
}

// An account of an idp runtime, changed or read in the worker that keeps them, which answers in text.
int daemon_handler::cmd_idp_user(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 3)
    {
        conn->write_buf = "usage: idp-user <idp> add|passwd|set|disable|enable|logout|remove|show|list|import ...\n";
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_idp)
    {
        conn->write_buf = "no idp runtime named " + std::string(name) + "\n";
        return 1;
    }
    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }
    std::string reply;
    if (pa.args[2] == "import")
    {
        // The storage is asked by the daemon and its pages handed to the provider, one wait after the other: the
        // provider asking the storage itself would go through this daemon while it waits on the provider.
        if (pa.count != 4)
        {
            conn->write_buf = "usage: idp-user <idp> import <storage>\n";
            return 1;
        }
        const std::string_view storage = pa.args[3];
        auto* st = m_manager.get(storage);
        if (!st || st->get_type() != runtime_storage || st->get_state() != runtime_running)
        {
            conn->write_buf = "no running storage runtime named " + std::string(storage) + "\n";
            return 1;
        }
        size_t added = 0, kept = 0;
        std::string errors, after;
        for (;;)
        {
            socketley::storage_rpc::request q;
            q.kind = socketley::storage_rpc::op::users;
            q.start_after = after;
            std::string page;
            if (!ask_worker(conn, storage, socketley::storage_rpc::encode(q), page))
                return 2;
            socketley::storage_rpc::reply r;
            if (!socketley::storage_rpc::decode(page, socketley::storage_rpc::op::users, r) || !r.ok)
            {
                conn->write_buf = "the storage " + std::string(storage) + " gave no list of users: " + r.message + "\n";
                return 1;
            }
            if (!ask_worker(conn, name, std::string(socketley::idp::command_marker) + "import-data\n" + page, reply))
                return 2;
            if (reply.starts_with("error: "))
            {
                conn->write_buf = reply;
                return 1;
            }
            const size_t nl = reply.find('\n');
            const std::string counts = reply.substr(0, nl);
            added += std::strtoull(counts.c_str(), nullptr, 10);
            kept += std::strtoull(counts.c_str() + std::min(counts.size(), counts.find(' ') + 1), nullptr, 10);
            if (nl != std::string::npos)
                errors += reply.substr(nl + 1);
            if (!r.truncated || r.objects.empty())
                break;
            after = r.objects.back().key;
        }
        conn->write_buf = std::to_string(added) + " imported, " + std::to_string(kept) + " already here\n" + errors;
        return 0;
    }
    std::string payload(socketley::idp::command_marker);
    for (size_t i = 2; i < pa.count; ++i)
    {
        payload.append(pa.args[i]);
        if (i + 1 < pa.count)
            payload += '\n';
    }
    if (!ask_worker(conn, name, payload, reply))
        return 2;
    conn->write_buf = reply;
    if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
        conn->write_buf += '\n';
    return reply.starts_with("error: ") ? 1 : 0;
}

// The providers an idp signs in through, kept by the daemon in <state>/idp/<name>.providers (0600) beside its signing
// key, whether the runtime runs or not; it reads the file again within a second of a change.
//   info                      the issuer, --providers, and each provider without its secrets
//   export [name...]          the providers file, secrets with it, of all or the named
//   import <base64> [merge]   a providers file's providers put in; with merge a field it leaves empty keeps its value
//   remove <name>             one taken away
int daemon_handler::cmd_idp_provider(ipc_connection* conn, const parsed_args& pa)
{
    namespace ip = socketley::idp;
    if (pa.count < 3)
    {
        conn->write_buf = "usage: idp-provider <idp> info|export [name...]|import <base64> [merge]|remove <name>\n";
        return 1;
    }
    const std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance || instance->get_type() != runtime_idp)
    {
        conn->write_buf = "no idp runtime named " + std::string(name) + "\n";
        return 1;
    }
    auto* idp = static_cast<idp_instance*>(instance);
    const std::string path = idp_providers_path(name);
    std::vector<ip::upstream> list;
    {
        std::string text, why;
        struct stat st{};
        if (::stat(path.c_str(), &st) == 0 && (!socketley::read_file(path, text) || !ip::parse_providers(text, list, why)))
        {
            conn->write_buf = path + " is not read: " + (why.empty() ? std::string("it cannot be read") : why) + "\n";
            return 1;
        }
    }
    const auto save = [&](std::string& why) {
        std::error_code ec;
        const std::filesystem::path dir = std::filesystem::path(path).parent_path();
        if (!std::filesystem::exists(dir, ec))
        {
            std::filesystem::create_directories(dir, ec);
            ::chmod(dir.c_str(), 0700);
        }
        return socketley::replace_file(path, ip::providers_text(list, true), socketley::durability::data_and_dir, &why, 0600);
    };
    const std::string_view verb = pa.args[2];
    if (verb == "info")
    {
        std::string out = "issuer " + idp->issuer() + "\nproviders " + std::string(idp->get_providers()) + "\n";
        for (const ip::upstream& u : list)
        {
            const std::string problem = ip::upstream_problem(u);
            out += "provider " + u.name + "\t" + (u.signup ? "signup" : "no-signup") + "\t" +
                   (problem.empty() ? std::string("ready") : problem) + "\t" + u.client_id + "\t" + u.issuer + "\t" +
                   u.tenant + "\t" + u.team_id + "\t" + u.key_id + "\t" + u.mail + "\t" + u.from + "\t" +
                   (u.secret.empty() ? "" : "secret") + (u.key.empty() ? "" : ",key") + "\n";
        }
        conn->write_buf = out;
        return 0;
    }
    if (verb == "export")
    {
        std::vector<ip::upstream> chosen;
        for (size_t i = 3; i < pa.count; ++i)
        {
            const auto it = std::find_if(list.begin(), list.end(), [&](const ip::upstream& u) { return u.name == pa.args[i]; });
            if (it == list.end())
            {
                conn->write_buf = std::string(pa.args[i]) + " is not set up at " + std::string(name) + "\n";
                return 1;
            }
            chosen.push_back(*it);
        }
        conn->write_buf = ip::providers_text(pa.count > 3 ? chosen : list, true);
        return 0;
    }
    if (verb == "import" && (pa.count == 4 || (pa.count == 5 && pa.args[4] == "merge")))
    {
        std::string text, why;
        std::vector<ip::upstream> given;
        if (!socketley::base64::decode(pa.args[3], text) || !ip::parse_providers(text, given, why))
        {
            conn->write_buf = "the providers given are not taken: " + (why.empty() ? std::string("not base64") : why) + "\n";
            return 1;
        }
        const bool merge = pa.count == 5;
        std::string out;
        for (ip::upstream& g : given)
        {
            auto it = std::find_if(list.begin(), list.end(), [&](const ip::upstream& u) { return u.name == g.name; });
            if (it != list.end() && merge)
            {
                for (auto f : {&ip::upstream::client_id, &ip::upstream::secret, &ip::upstream::issuer, &ip::upstream::tenant,
                               &ip::upstream::team_id, &ip::upstream::key_id, &ip::upstream::key, &ip::upstream::mail,
                               &ip::upstream::from})
                    if (!(g.*f).empty())
                        (*it).*f = g.*f;
                it->signup = g.signup;
            }
            else if (it != list.end())
                *it = g;
            else
            {
                list.push_back(g);
                it = list.end() - 1;
            }
            const std::string problem = ip::upstream_problem(*it);
            out += it->name + "\t" + (problem.empty() ? std::string("ready") : problem) + "\n";
        }
        if (list.size() > 64)
        {
            conn->write_buf = "an idp signs in through 64 providers at most\n";
            return 1;
        }
        if (!save(why))
        {
            conn->write_buf = "the providers are not kept: " + why + "\n";
            return 1;
        }
        conn->write_buf = out;
        return 0;
    }
    if (verb == "remove" && pa.count == 4)
    {
        const auto it = std::find_if(list.begin(), list.end(), [&](const ip::upstream& u) { return u.name == pa.args[3]; });
        if (it == list.end())
        {
            conn->write_buf = std::string(pa.args[3]) + " is not set up at " + std::string(name) + "\n";
            return 1;
        }
        list.erase(it);
        std::string why;
        if (!save(why))
        {
            conn->write_buf = "the providers are not kept: " + why + "\n";
            return 1;
        }
        conn->write_buf = "removed\n";
        return 0;
    }
    conn->write_buf = "usage: idp-provider <idp> info|export [name...]|import <base64> [merge]|remove <name>\n";
    return 1;
}

int daemon_handler::cmd_action(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 3)
    {
        conn->write_buf = "usage: <name> <action> [args]\n";
        return 1;
    }

    std::string_view name = pa.args[1];
    std::string_view action = pa.args[2];

    auto* instance = m_manager.get(name);
    if (!instance)
    {
        // Both readings, leading with the typo, which is the rule
        // test_cli_unknown_command.sh states for `socketley <word>` and which
        // this arm was left out of: `socketley stpo c1` answered "runtime not
        // found: stpo" and sent the reader looking for a runtime nobody meant.
        conn->write_buf = "unknown command: " + std::string(name) + "\n"
                        + "  If " + std::string(name) + " is a runtime, it does"
                          " not exist here; `socketley ls` lists them.\n";
        return 1;
    }

    if (instance->get_state() != runtime_running)
    {
        conn->write_buf = "runtime is not running: " + std::string(name) + "\n";
        return 1;
    }

    runtime_type type = instance->get_type();

    // ── Where a cache command runs ──────────────────────────────────────────
    // Every arm below calls the instance directly, which was right while a
    // runtime could live in the daemon and has been wrong since none can: the
    // object here is a placeholder, so `set` wrote a store no client reads,
    // `get` read it back and agreed with itself, and `flush` saved it over the
    // dump the worker's real keys were in.  The text goes to the worker
    // instead, which is what a client on the port sends anyway.
    //
    // `send` is not a cache command and keeps its own path; `memory` is half
    // configuration the daemon owns, so it is finished below rather than here.
    const uint32_t action_hash = fnv1a_lower(action);

    if (type == runtime_cache && instance->is_out_of_process()
        && action_hash != fnv1a("send") && action_hash != fnv1a("memory"))
    {
        // The cache splits a text command at its spaces, and only a value, its last word, is taken as the rest.
        for (size_t i = 3; i < pa.count; ++i)
            if (pa.args[i].find(' ') != std::string_view::npos && (i == 3 || i + 1 < pa.count))
            {
                conn->write_buf = "'" + std::string(pa.args[i]) + "' has a space in it, which the cache's text "
                                  "commands read as two words; only a value, the last argument, may hold one\n";
                return 1;
            }
        return run_cache_action(conn, name, action, pa.rest_from(2));
    }

    if (type == runtime_cache && instance->is_out_of_process()
        && action_hash == fnv1a("memory"))
    {
        // The cap is what this runtime was configured with and the daemon has
        // it; the bytes in use are the worker's and only the worker knows.
        auto* cache = static_cast<cache_instance*>(instance);
        const std::string cap = std::to_string(cache->get_max_memory());
        const int rc = run_cache_action(conn, name, action, "memory");
        if (rc == 0)
            conn->write_buf = cap + " " + conn->write_buf;
        return rc;
    }

    switch (action_hash)
    {
        case fnv1a("get"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "get is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> get <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = cache->lua_get(pa.args[3]);
            if (conn->write_buf.empty())
                conn->write_buf = "nil\n";
            else
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("set"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "set is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> set <key> <value>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string_view value = pa.rest_from(4);
            if (!cache->lua_set(pa.args[3], value))
            {
                conn->write_buf = "denied: readonly mode\n";
                return 1;
            }
            return 0;
        }
        case fnv1a("del"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "del is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> del <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (cache->get_mode() == cache_mode_readonly)
            {
                conn->write_buf = "denied: readonly mode\n";
                return 1;
            }
            if (!cache->lua_del(pa.args[3]))
                conn->write_buf = "nil\n";
            return 0;
        }
        case fnv1a("size"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "size is only valid for cache runtimes\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = std::to_string(cache->get_size());
            conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("exists"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "exists is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> exists <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = cache->lua_ttl(pa.args[3]) != -2 ? "1\n" : "0\n";
            return 0;
        }

        // ─── List actions ───

        case fnv1a("lpush"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "lpush is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> lpush <key> <value>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string_view value = pa.rest_from(4);
            if (!cache->lua_lpush(pa.args[3], value))
            {
                conn->write_buf = "error: type conflict or readonly\n";
                return 1;
            }
            return 0;
        }
        case fnv1a("rpush"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "rpush is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> rpush <key> <value>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string_view value = pa.rest_from(4);
            if (!cache->lua_rpush(pa.args[3], value))
            {
                conn->write_buf = "error: type conflict or readonly\n";
                return 1;
            }
            return 0;
        }
        case fnv1a("lpop"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "lpop is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> lpop <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = cache->lua_lpop(pa.args[3]);
            if (conn->write_buf.empty())
                conn->write_buf = "nil\n";
            else
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("rpop"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "rpop is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> rpop <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = cache->lua_rpop(pa.args[3]);
            if (conn->write_buf.empty())
                conn->write_buf = "nil\n";
            else
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("llen"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "llen is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> llen <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = std::to_string(cache->lua_llen(pa.args[3]));
            conn->write_buf += '\n';
            return 0;
        }

        // ─── Set actions ───

        case fnv1a("sadd"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "sadd is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> sadd <key> <member>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            int result = cache->lua_sadd(pa.args[3], pa.args[4]);
            if (result < 0)
            {
                conn->write_buf = "error: type conflict or readonly\n";
                return 1;
            }
            conn->write_buf = result ? "ok\n" : "exists\n";
            return 0;
        }
        case fnv1a("srem"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "srem is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> srem <key> <member>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (!cache->lua_srem(pa.args[3], pa.args[4]))
                conn->write_buf = "nil\n";
            return 0;
        }
        case fnv1a("sismember"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "sismember is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> sismember <key> <member>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = cache->lua_sismember(pa.args[3], pa.args[4]) ? "1\n" : "0\n";
            return 0;
        }
        case fnv1a("scard"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "scard is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> scard <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = std::to_string(cache->lua_scard(pa.args[3]));
            conn->write_buf += '\n';
            return 0;
        }

        // ─── Hash actions ───

        case fnv1a("hset"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "hset is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 6)
            {
                conn->write_buf = "usage: <cache> hset <key> <field> <value>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string_view value = pa.rest_from(5);
            if (!cache->lua_hset(pa.args[3], pa.args[4], value))
            {
                conn->write_buf = "error: type conflict or readonly\n";
                return 1;
            }
            return 0;
        }
        case fnv1a("hget"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "hget is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> hget <key> <field>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = cache->lua_hget(pa.args[3], pa.args[4]);
            if (conn->write_buf.empty())
                conn->write_buf = "nil\n";
            else
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("hdel"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "hdel is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> hdel <key> <field>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (!cache->lua_hdel(pa.args[3], pa.args[4]))
                conn->write_buf = "nil\n";
            return 0;
        }
        case fnv1a("hlen"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "hlen is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> hlen <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = std::to_string(cache->lua_hlen(pa.args[3]));
            conn->write_buf += '\n';
            return 0;
        }

        // ─── TTL actions ───

        case fnv1a("expire"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "expire is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> expire <key> <seconds>\n";
                return 1;
            }
            int seconds;
            auto sv = pa.args[4];
            auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), seconds);
            if (ec != std::errc{} || ptr != sv.data() + sv.size() || seconds <= 0)
            {
                conn->write_buf = "error: invalid seconds\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (!cache->lua_expire(pa.args[3], seconds))
                conn->write_buf = "nil\n";
            return 0;
        }
        case fnv1a("ttl"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "ttl is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> ttl <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = std::to_string(cache->lua_ttl(pa.args[3]));
            conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("persist"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "persist is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> persist <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (!cache->lua_persist(pa.args[3]))
                conn->write_buf = "nil\n";
            return 0;
        }
        case fnv1a("flush"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "flush is only valid for cache runtimes\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (cache->get_mode() != cache_mode_admin)
            {
                conn->write_buf = "denied: admin mode required\n";
                return 1;
            }
            std::string_view path = pa.count > 3 ? pa.args[3] : cache->get_persistent();
            if (path.empty())
            {
                conn->write_buf = "no persistent path set\n";
                return 1;
            }
            if (!cache->flush_to(path))
            {
                conn->write_buf = "flush failed\n";
                return 2;
            }
            return 0;
        }
        case fnv1a("load"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "load is only valid for cache runtimes\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            if (cache->get_mode() != cache_mode_admin)
            {
                conn->write_buf = "denied: admin mode required\n";
                return 1;
            }
            std::string_view path = pa.count > 3 ? pa.args[3] : cache->get_persistent();
            if (path.empty())
            {
                conn->write_buf = "no persistent path set\n";
                return 1;
            }
            if (!cache->load_from(path))
            {
                conn->write_buf = "load failed\n";
                return 2;
            }
            return 0;
        }
        case fnv1a("publish"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "publish is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> publish <channel> <message>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string_view message = pa.rest_from(4);
            int count = cache->publish(pa.args[3], message);
            conn->write_buf = std::to_string(count) + "\n";
            return 0;
        }
        case fnv1a("memory"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "memory is only valid for cache runtimes\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            conn->write_buf = std::to_string(cache->get_max_memory()) + " " +
                              std::to_string(cache->store_memory_used()) + "\n";
            return 0;
        }
        case fnv1a("send"):
        {
            if (type != runtime_server && type != runtime_client)
            {
                conn->write_buf = "send is only valid for server/client runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <runtime> send <message>\n";
                return 1;
            }
            // deliver_to_runtime(), which is what `socketley send NAME MSG`
            // has always used.  This spelling called broadcast()/lua_send() on
            // the PLACEHOLDER, and every CLI runtime is one -- cmd_create marks
            // them out-of-process -- so its connection table is empty and the
            // message went nowhere, with rc 0.  Two spellings of one verb, one
            // of which worked; deliver_to_runtime says so in its own comment
            // and routes to the worker.
            std::string why;
            if (!deliver_to_runtime(name, pa.rest_from(3), why))
            {
                conn->write_buf = why + "\n";
                return 1;
            }
            return 0;
        }

        // ─── String arithmetic actions (via execute()) ───

        case fnv1a("incr"):
        case fnv1a("decr"):
        case fnv1a("append"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = std::string(action) + " is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> " + std::string(action) + " <key> [value]\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("incrby"):
        case fnv1a("decrby"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = std::string(action) + " is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> " + std::string(action) + " <key> <delta>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }

        // ─── List range/index actions (via execute()) ───

        case fnv1a("lrange"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "lrange is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 6)
            {
                conn->write_buf = "usage: <cache> lrange <key> <start> <stop>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("lindex"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "lindex is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> lindex <key> <index>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }

        // ─── Set enumeration (via execute()) ───

        case fnv1a("smembers"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "smembers is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> smembers <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }

        // ─── Hash enumeration (via execute()) ───

        case fnv1a("hgetall"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "hgetall is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> hgetall <key>\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }

        // ─── Multi-key actions (via execute()) ───

        case fnv1a("keys"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "keys is only valid for cache runtimes\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("mget"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "mget is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 4)
            {
                conn->write_buf = "usage: <cache> mget <key1> [key2] ...\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }
        case fnv1a("mset"):
        {
            if (type != runtime_cache)
            {
                conn->write_buf = "mset is only valid for cache runtimes\n";
                return 1;
            }
            if (pa.count < 5)
            {
                conn->write_buf = "usage: <cache> mset <key1> <val1> [key2] [val2] ...\n";
                return 1;
            }
            auto* cache = static_cast<cache_instance*>(instance);
            std::string cmd(pa.rest_from(2));
            conn->write_buf = cache->execute(cmd);
            if (!conn->write_buf.empty() && conn->write_buf.back() != '\n')
                conn->write_buf += '\n';
            return 0;
        }
        default:
            conn->write_buf = "unknown action: " + std::string(action) + "\n";
            return 1;
    }
}

// Same as cmd_create: guarded by process_command, along with every other command.
// Whether the command carries --restart, which every configuration command takes to mean "stop it if that is what
// this needs, apply, and start it again".
static bool asks_restart(const parsed_args& pa)
{
    for (size_t i = 2; i < pa.count; ++i)
        if (pa.args[i] == "--restart")
            return true;
    return false;
}

int daemon_handler::cmd_edit(ipc_connection* conn,
                             const parsed_args& pa, bool may_restart)
{
    if (may_restart && pa.count >= 3 && asks_restart(pa))
        return across_restart(conn, "edit", pa.args[1], [&] { return cmd_edit(conn, pa, false); }, false);
    if (pa.count < 3)
    {
        std::cout << command_usage::line("edit");
        return 1;
    }

    std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance)
    {
        std::cout << "runtime not found: " << name << "\n";
        return 1;
    }

    if (instance->is_cluster_owned() && !m_cluster_internal)
    {
        std::vector<std::string> only{std::string(name)};
        withhold_cluster_names(only, "edit", conn);
        return 1;
    }

    if (const std::string why = control_refusal(pa, 2); !why.empty())
    {
        std::cout << why;
        return 1;
    }

    runtime_type type = instance->get_type();
    bool is_running = instance->get_state() == runtime_running;

    // What the runtime's TLS configuration was before this edit, because the
    // flags only mean anything as a set and an incomplete one has to leave no
    // trace.
    // ─── Everything an edit can change, before the first flag is applied ────
    //
    // The parsers apply as they parse, so a refusal on the fourth flag left
    // the first three in the runtime.  Measured:
    //
    //   edit x --max-connections 3 --bogus-flag    -> "unknown flag", exit 1,
    //                                                 max_connections now 3
    //   edit x --rate-limit 9 --max-connections -1 -> "invalid value", exit 1,
    //                                                 rate_limit now 9
    //   edit c --max-connections 3 --maxmemory 100 -> refused, exit 1,
    //                                                 max_connections now 3
    //
    // The operator is told no and has no reason to look.  And it is not even
    // stored: save_runtime() is past every one of those returns, so `show`
    // reported the new value and the next boot read the old one.
    //
    // Three of these fields were already captured here, in three separate
    // blocks, each for its own refusal -- the TLS set, --shards with --listen,
    // and the server's four.  A fourth place needing the same thing is what
    // says it belongs in one.  A field missed from this list stays changed,
    // which is exactly what it did before, so the failure mode is the status
    // quo rather than something worse.
    struct edit_snapshot
    {
        bool        tls{false};
        std::string cert, key, ca;
        std::string mesh_ca, mesh_cert, mesh_key;
        uint32_t    shards{1};
        std::string listen;
        std::string bind;
        uint16_t    port{0};
        uint32_t    max_conns{0}, idle_timeout{0};
        size_t      write_buffer{0}, read_buffer{0};
        double      rate_limit{0.0}, global_rate_limit{0.0};
        std::string group, log_file, write_file;
        bool        bash_output{false}, bash_prefix{false}, bash_timestamp{false};
        server_mode mode{mode_inout};
        uint8_t     send_to{send_to_unset};
        bool        udp{false};
        std::string master_pw, cache_name, http_dir, origins;
        bool        http_cache{false}, inject{true};
        client_mode cmode{client_mode_inout};
        uint32_t    connections{1};
        std::string target;
        tunnel_instance::mode tmode{tunnel_instance::mode::edge};
        std::string to, join, offers, forward, idp, idp_audience;
    } before;

    before.tls        = instance->get_tls();
    before.cert       = std::string(instance->get_cert_path());
    before.key        = std::string(instance->get_key_path());
    before.ca         = std::string(instance->get_ca_path());
    {
        std::string_view mca_v, mcert_v, mkey_v;
        instance->get_mesh_tls_paths(mca_v, mcert_v, mkey_v);
        before.mesh_ca   = std::string(mca_v);
        before.mesh_cert = std::string(mcert_v);
        before.mesh_key  = std::string(mkey_v);
    }
    before.shards     = instance->get_shards();
    before.listen     = std::string(instance->get_listen_path());
    before.bind       = std::string(instance->get_bind_spec());
    before.port       = instance->get_port();
    before.max_conns  = instance->get_max_connections();
    before.idle_timeout      = instance->get_idle_timeout();
    before.write_buffer      = instance->get_write_buffer();
    before.read_buffer       = instance->get_read_buffer();
    before.rate_limit        = instance->get_rate_limit();
    before.global_rate_limit = instance->get_global_rate_limit();
    before.group      = std::string(instance->get_group());
    before.log_file   = std::string(instance->get_log_file());
    before.write_file = std::string(instance->get_write_file());
    before.bash_output    = instance->get_bash_output();
    before.bash_prefix    = instance->get_bash_prefix();
    before.bash_timestamp = instance->get_bash_timestamp();
    if (type == runtime_server)
    {
        const auto* srv_b = static_cast<const server_instance*>(instance);
        before.mode       = srv_b->get_mode();
        before.send_to    = srv_b->get_send_to();
        before.udp        = srv_b->is_udp();
        before.master_pw  = std::string(srv_b->get_master_pw());
        before.cache_name = std::string(srv_b->get_cache_name());
        before.http_dir   = srv_b->get_http_dir().string();
        before.http_cache = srv_b->get_http_cache();
        before.inject     = srv_b->get_inject();
        before.origins    = std::string(srv_b->get_origins());
    }
    else if (type == runtime_client)
    {
        const auto* cli_b = static_cast<const client_instance*>(instance);
        before.cmode  = cli_b->get_mode();
        before.udp    = cli_b->is_udp();
        before.target = std::string(cli_b->get_target());
        before.connections = cli_b->get_connections();
    }
    else if (type == runtime_tunnel)
    {
        const auto* tn_b = static_cast<const tunnel_instance*>(instance);
        before.tmode        = tn_b->get_mode();
        before.to           = std::string(tn_b->get_to());
        before.join         = std::string(tn_b->get_join());
        before.offers       = std::string(tn_b->get_offers());
        before.forward      = std::string(tn_b->get_forward());
        before.idp          = std::string(tn_b->get_idp());
        before.idp_audience = std::string(tn_b->get_idp_audience());
    }
    // A metrics runtime's own settings, put back with the rest when a later flag is refused.
    std::optional<metrics_instance::settings> metrics_before;
    if (type == runtime_metrics)
        metrics_before = static_cast<const metrics_instance*>(instance)->get_settings();
    // And everything else a state file holds, because the list above is a list: a proxy's strategy, health and
    // circuit settings, --auth, --congestion, --domain, --acme and a server's upstreams were left as the refused edit
    // set them, reported by `show`, absent from the worker and written by the next save.
    const std::optional<runtime_config> whole_before =
        m_persistence ? std::optional<runtime_config>(m_persistence->read_from_instance(instance)) : std::nullopt;

    const auto restore_edit = [&]
    {
        // Every field that is not its default before or after the edit, put back as it was: a field the edit changed
        // is in one of the two documents.  The fields below are then put back by name, as they always were.
        if (whole_before)
        {
            runtime_config back = *whole_before, scratch;
            if (m_persistence->parse_json_string(m_persistence->format_json_pretty(*whole_before), scratch))
                back.present = std::move(scratch.present);
            if (m_persistence->parse_json_string(
                    m_persistence->format_json_pretty(m_persistence->read_from_instance(instance)), scratch))
                back.present.insert(scratch.present.begin(), scratch.present.end());
            for (const char* fixed : {"name", "id", "type", "was_running"})
                back.present.erase(fixed);
            std::string ignored;
            if (!import_apply(*instance, back, ignored, /*restore=*/true)) {}
        }
        if (metrics_before)
            static_cast<metrics_instance*>(instance)->set_settings(*metrics_before);
        instance->set_tls(before.tls);
        instance->set_cert_path(before.cert);
        instance->set_key_path(before.key);
        instance->set_ca_path(before.ca);
        instance->set_shards(before.shards);
        instance->set_listen_path(before.listen);
        instance->set_bind_address(before.bind);
        instance->set_port(before.port);
        instance->set_max_connections(before.max_conns);
        instance->set_idle_timeout(before.idle_timeout);
        instance->set_write_buffer(before.write_buffer);
        instance->set_read_buffer(before.read_buffer);
        instance->set_rate_limit(before.rate_limit);
        instance->set_global_rate_limit(before.global_rate_limit);
        instance->set_group(before.group);
        instance->set_log_file(before.log_file);
        instance->set_write_file(before.write_file);
        instance->set_bash_output(before.bash_output);
        instance->set_bash_prefix(before.bash_prefix);
        instance->set_bash_timestamp(before.bash_timestamp);
        if (type == runtime_proxy)
        {
            auto* prx_r = static_cast<proxy_instance*>(instance);
            prx_r->set_mesh_client_ca(before.mesh_ca);
            prx_r->set_mesh_client_cert(before.mesh_cert);
            prx_r->set_mesh_client_key(before.mesh_key);
        }
        else if (type == runtime_server)
        {
            auto* srv_r = static_cast<server_instance*>(instance);
            srv_r->set_mode(before.mode);
            srv_r->set_send_to(before.send_to);
            srv_r->set_udp(before.udp);
            srv_r->set_master_pw(before.master_pw);
            srv_r->set_cache_name(before.cache_name);
            srv_r->set_http_dir(before.http_dir);
            srv_r->set_http_cache(before.http_cache);
            srv_r->set_inject(before.inject);
            srv_r->set_origins(before.origins);
        }
        else if (type == runtime_client)
        {
            auto* cli_r = static_cast<client_instance*>(instance);
            cli_r->set_mode(before.cmode);
            cli_r->set_udp(before.udp);
            cli_r->set_target(before.target);
            cli_r->set_connections(before.connections);
        }
        else if (type == runtime_tunnel)
        {
            auto* tn_r = static_cast<tunnel_instance*>(instance);
            tn_r->set_mode(before.tmode);
            tn_r->set_to(before.to);
            tn_r->set_join(before.join);
            tn_r->set_offers(before.offers);
            tn_r->set_forward(before.forward);
            tn_r->set_idp(before.idp);
            tn_r->set_idp_audience(before.idp_audience);
        }
    };
    // A type that reads its settings when it starts takes a changed one through a restart, and says so for any flag of
    // its own rather than changing what a running one would not look at again.
    const auto refused_at_start = [&](std::string_view noun, std::string_view flag) {
        if (!is_running || !runtime_schema::offered(flag, instance->get_type()))
            return false;
        restore_edit();
        std::cout << flag << " changes " << noun << " when it starts: socketley edit " << name << " " << flag
                  << " ... --restart\n";
        return true;
    };

    for (size_t i = 2; i < pa.count; ++i)
    {
        int result = parse_common_edit_flags(instance, pa, i, is_running);
        if (result == -1)
        {
            switch (type)
            {
                case runtime_server:
                    result = parse_server_edit_flags(
                        static_cast<server_instance*>(instance), pa, i, is_running, &m_manager);
                    break;
                case runtime_client:
                    result = parse_client_edit_flags(
                        static_cast<client_instance*>(instance), pa, i, is_running);
                    break;
                case runtime_proxy:
                    result = parse_proxy_edit_flags(
                        static_cast<proxy_instance*>(instance), pa, i, is_running);
                    break;
                case runtime_cache:
                    // There is no parse_cache_edit_flags, so cache flags fall
                    // through here with a message that sends the operator to
                    // `import` rather than reading as a typo.
                    result = -1;
                    break;
                case runtime_dns:
                {
                    // A resolver's own flags, read when it starts as a tunnel's are; the zones' flags by `import`.
                    static constexpr uint32_t resolver_flags[] = {
                        fnv1a("--recursion"), fnv1a("--forward"), fnv1a("--blocklist"), fnv1a("--allowlist"),
                        fnv1a("--block-answer"), fnv1a("--maxmemory"), fnv1a("--logs"), fnv1a("--no-logs"),
                        fnv1a("--logs-keep"), fnv1a("--dot"), fnv1a("--doh"),
                        fnv1a("--policy"), fnv1a("--keys"), fnv1a("--trust-anchor"), fnv1a("--local-root"),
                        fnv1a("--dns64"), fnv1a("--mdns"), fnv1a("--dnstap"), fnv1a("--dot-probe"), fnv1a("--health")};
                    if (std::find(std::begin(resolver_flags), std::end(resolver_flags), pa.hashes[i]) ==
                        std::end(resolver_flags))
                    {
                        result = -1;
                        break;
                    }
                    // The lists, the block answer, the policy file and the query log's keep are read after the
                    // resolver started and reach its shards with the config push below; the rest is bound or sized
                    // when it starts.
                    static constexpr uint32_t live_flags[] = {fnv1a("--blocklist"), fnv1a("--allowlist"),
                                                              fnv1a("--block-answer"), fnv1a("--logs-keep"),
                                                              fnv1a("--policy"), fnv1a("--keys")};
                    if (is_running &&
                        std::find(std::begin(live_flags), std::end(live_flags), pa.hashes[i]) == std::end(live_flags))
                    {
                        restore_edit();
                        std::cout << pa.args[i] << " changes a resolver when it starts: socketley edit " << name
                                  << " " << pa.args[i] << " ... --restart\n";
                        return 1;
                    }
                    result = parse_dns_flags(static_cast<dns_instance*>(instance), pa, i, name);
                    break;
                }
                case runtime_storage:
                    // --smb, --nfs, --sftp, --ftp and --ftps are read when the runtime starts, as a stream's settings are
                    // (audit S1).
                    if (pa.hashes[i] == fnv1a("--smb") || pa.hashes[i] == fnv1a("--nfs") || pa.hashes[i] == fnv1a("--sftp") ||
                        pa.hashes[i] == fnv1a("--ftp") || pa.hashes[i] == fnv1a("--ftps"))
                    {
                        if (is_running)
                        {
                            restore_edit();
                            const char* flag = pa.hashes[i] == fnv1a("--smb")    ? "--smb"
                                             : pa.hashes[i] == fnv1a("--nfs")    ? "--nfs"
                                             : pa.hashes[i] == fnv1a("--sftp")   ? "--sftp"
                                             : pa.hashes[i] == fnv1a("--ftps")   ? "--ftps"
                                                                                 : "--ftp";
                            std::cout << flag << " changes a storage runtime when it starts: socketley edit " << name
                                      << " " << flag << " ... --restart\n";
                            return 1;
                        }
                        result = parse_storage_flags(static_cast<storage_instance*>(instance), pa, i, name);
                        break;
                    }
                    result = -1;
                    break;
                case runtime_idp:
                    // An idp reads at each passkey ceremony whether it must verify the user, and at each sign-in page
                    // the providers it offers, so those are edited.
                    if (pa.hashes[i] == fnv1a("--user-verification") || pa.hashes[i] == fnv1a("--providers"))
                    {
                        result = parse_idp_flags(static_cast<idp_instance*>(instance), pa, i, name);
                        break;
                    }
                    result = -1;
                    break;
                case runtime_sync:
                case runtime_db:
                case runtime_mqtt:
                case runtime_mail:
                case runtime_mcp:
                    // A storage, sync, idp, db, mqtt, mail or mcp runtime's own
                    // settings, and a DNS runtime's zones, are applied by
                    // `import`, as a cache's are.
                    result = -1;
                    break;
                case runtime_tunnel:
                    // A tunnel reads its own settings when it starts, so a running one takes them through a restart.
                    if (refused_at_start("a tunnel", pa.args[i]))
                        return 1;
                    result = parse_tunnel_flags(static_cast<tunnel_instance*>(instance), pa, i, name);
                    break;
                case runtime_metrics:
                    // A metrics runtime reads its own settings when it starts, as a tunnel does.
                    if (refused_at_start("a metrics runtime", pa.args[i]))
                        return 1;
                    result = parse_metrics_flags(static_cast<metrics_instance*>(instance), pa, i, name);
                    break;
                case runtime_web:
                    // A web runtime reads its own settings when it starts, as a tunnel does.
                    if (refused_at_start("a web runtime", pa.args[i]))
                        return 1;
                    result = parse_web_flags(static_cast<web_instance*>(instance), pa, i, name);
                    break;
                case runtime_stream:
                    // A stream reads its own settings when it starts, as a tunnel does.
                    if (refused_at_start("a stream", pa.args[i]))
                        return 1;
                    result = parse_stream_flags(static_cast<stream_instance*>(instance), pa, i, name);
                    break;
                case runtime_search:
                    // A search runtime reads its own settings when it starts, as a tunnel does.
                    if (refused_at_start("a search runtime", pa.args[i]))
                        return 1;
                    result = parse_search_flags(static_cast<search_instance*>(instance), pa, i, name);
                    break;
                case runtime_mesh:
                {
                    // A mesh runtime reads its settings when it starts, as a tunnel does, but those its run looks at
                    // each time it needs them: the rules' file, how long a key holds and whether a device waits for
                    // an admin at a coordination; the interface's MTU, whether resolved is told, and the name and tags
                    // it asks the coordination for at a node.
                    static constexpr uint32_t live_flags[] = {fnv1a("--acl"), fnv1a("--key-expiry"),
                                                              fnv1a("--device-approval"), fnv1a("--mtu"),
                                                              fnv1a("--no-dns"), fnv1a("--hostname"), fnv1a("--tags"),
                                                              fnv1a("--exit-node"), fnv1a("--forward"),
                                                              fnv1a("--exit-node-lan"), fnv1a("--anycast"), fnv1a("--dns")};
                    if (std::find(std::begin(live_flags), std::end(live_flags), pa.hashes[i]) == std::end(live_flags) &&
                        refused_at_start("a mesh runtime", pa.args[i]))
                        return 1;
                    result = parse_mesh_flags(static_cast<mesh_instance*>(instance), pa, i, name);
                    break;
                }
                case runtime_sql:
                    // A sql runtime reads its flags when it starts, but --max-bytes each second; its files it reads
                    // again when they change.
                    if (pa.hashes[i] != fnv1a("--max-bytes") && refused_at_start("a sql runtime", pa.args[i]))
                        return 1;
                    result = parse_sql_flags(static_cast<sql_instance*>(instance), pa, i, name);
                    break;
                case runtime_shield:
                    // A shield reads its flags when it starts; its lists' files it reads again when they change.
                    if (refused_at_start("a shield", pa.args[i]))
                        return 1;
                    result = parse_shield_flags(static_cast<shield_instance*>(instance), pa, i, name);
                    break;
                default:
                    // A registered type's fields reach its worker at the next
                    // start, which is when the config frame is built.
                    result = type_manifest::parse_registered_flag(instance, pa, i);
                    break;
            }
        }

        if (result == -1)
        {
            // A flag `create` takes for this type and `edit` does not is named as one `import` changes, so the answer
            // does not read as a typo; -s and --test are what create does, not settings.
            const bool own_type = type == runtime_cache || type == runtime_storage || type == runtime_idp ||
                                  type == runtime_db || type == runtime_mqtt || type == runtime_mail ||
                                  type == runtime_mcp;
            if (own_type && pa.hashes[i] != fnv1a("-s") && pa.hashes[i] != fnv1a("--test") &&
                runtime_schema::offered(pa.args[i], type))
            {
                restore_edit();
                // idp, db and mqtt read their own settings once, at start.
                const bool restart = type == runtime_idp || type == runtime_db || type == runtime_mqtt ||
                                     type == runtime_mail || type == runtime_mcp;
                std::cout << pa.args[i] << " cannot be changed with `edit`\n"
                          << (type == runtime_cache     ? "  A cache's"
                              : type == runtime_storage ? "  A storage runtime's"
                              : type == runtime_idp     ? "  An idp runtime's"
                              : type == runtime_mqtt    ? "  An mqtt runtime's"
                              : type == runtime_mail    ? "  A mail runtime's"
                              : type == runtime_mcp     ? "  An mcp runtime's"
                                                        : "  A db runtime's")
                          << " own settings are applied by `import`:\n"
                             "    socketley show " << name
                          << " > cfg.json   # edit the field, then\n"
                             "    socketley import " << name << (restart ? " --restart" : "") << " < cfg.json\n";
                return 1;
            }

            restore_edit();
            std::cout << "unknown flag: " << pa.args[i] << "\n";
            return 1;
        }

        // A parser's own refusal -- a value out of range, a flag that does not
        // apply to this type -- which has already printed why.
        if (result > 0)
        {
            restore_edit();
            return result;
        }
    }

    entrance_cert::entrance_default(instance);
    entrance_cert::mail_default(m_manager, instance);
    entrance_cert::stream_default(m_manager, instance);
    entrance_cert::dns_default(instance);
    if (const std::string msg = instance_tls_refusal(instance); !msg.empty())
    {
        restore_edit();
        std::cout << msg;
        return 1;
    }

    if (const std::string msg = names_refusal(m_manager, *instance); !msg.empty())
    {
        restore_edit();
        std::cout << msg;
        return 1;
    }

    // The shard set, checked here because --listen and --shards are both
    // editable and either can complete an incompatible pair, and rolled back
    // the same way.
    if (const std::string msg = instance_shards_refusal(instance); !msg.empty())
    {
        restore_edit();
        std::cout << msg;
        return 1;
    }

    // The limits as a set too, and written into the running runtime's cgroup at once, which needs no restart.
    if (const std::string msg = instance->limits_refusal(); !msg.empty())
    {
        restore_edit();
        std::cout << msg;
        return 1;
    }
    if (is_running && socketley::cgroup::host().active())
    {
        std::string err;
        if (!socketley::cgroup::host().apply(name, instance->cgroup_limits(), err))
        {
            restore_edit();
            std::cout << "the limits could not be written: " << err << "\n";
            return 1;
        }
    }

    // The server set, rolled back as one because the four flags are one
    // answer: restoring only the flag that was typed would leave the runtime
    // in a state no `create` could have produced.
    if (type == runtime_server)
    {
        const std::string msg = instance_server_mode_refusal(instance);
        if (!msg.empty())
        {
            restore_edit();
            std::cout << msg;
            return 1;
        }
    }

    if (m_persistence)
        m_persistence->save_runtime(instance);

    if (is_running)
        push_config_to_workers(name, instance);

    return 0;
}

// A runtime in a worker keeps its own copy of the configuration, and the object
// a command edited is the daemon's placeholder.  Without this the change was
// stored, reported by `show`, answered 0 -- and the process holding the port
// went on enforcing the value it was spawned with.
//
// Sent to every shard, because leaving one on the old limit is a runtime that
// enforces two.  What arrives is the whole configuration and not a delta; the
// worker takes the part a live runtime can take.
//
// A function rather than the block it used to be inside cmd_edit, because
// `import` is the other door onto the same fields -- and the one the
// interactive editor goes through -- and it had no push at all: send_config had
// exactly one call site in the tree.
// The operator's terminal to every worker serving this runtime, so what a
// client says reaches the session.  Once per worker and not per message: the
// descriptor is the channel, so notify_interactive() writes to the terminal
// with nothing of the daemon's on the path.
//
// Under --shards N every shard gets it and every shard writes to it, which is
// right -- each has its own clients -- and safe for the same reason -w's shared
// file is: one write per message, atomic at this size.
//
// This is the "attaches without restarting" half.  A session opened on a
// runtime whose worker is forked afterwards is granted in
// reconcile_proxy_workers(), beside send_start(), because the supervisor does
// not exist yet when the interactive block runs.
void daemon_handler::grant_interactive_to_workers(std::string_view name, int fd)
{
    if (fd < 0)
        return;
    auto it = m_proxy_workers.find(std::string(name));
    if (it == m_proxy_workers.end())
        return;
    for (auto& sup : it->second)
        if (sup)
            sup->grant_interactive(fd);
}

void daemon_handler::push_config_to_workers(std::string_view name,
                                            runtime_instance* instance)
{
    if (!m_persistence || !instance)
        return;

    auto it = m_proxy_workers.find(std::string(name));
    if (it == m_proxy_workers.end() || it->second.empty())
        return;

    const runtime_config cfg  = m_persistence->read_from_instance(instance);
    const std::string    json = m_persistence->format_json_pretty(cfg);
    for (auto& sup : it->second)
        sup->send_config(json);
}

int daemon_handler::cmd_dump(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = command_usage::line("show");
        return 1;
    }

    if (!m_persistence)
    {
        conn->write_buf = "state persistence not available\n";
        return 2;
    }

    // --secrets is no name: with it a smarthost's password is printed as it is, which `export` writes into a setup.
    parsed_args named;
    bool secrets = false;
    for (size_t i = 0; i < pa.count; ++i)
    {
        if (i > 0 && pa.args[i] == "--secrets")
        {
            secrets = true;
            continue;
        }
        named.args[named.count]   = pa.args[i];
        named.hashes[named.count] = pa.hashes[i];
        ++named.count;
    }
    auto names = resolve_names(named);
    int rc = check_empty_names(names, named, "runtime not found: ", conn);
    if (rc >= 0) return rc;

    bool first = true;
    for (const auto& n : names)
    {
        auto* inst = m_manager.get(n);
        if (!inst)
            continue;
        if (!first)
            conn->write_buf += '\n';
        first = false;
        runtime_config cfg = m_persistence->read_from_instance(inst);
        // A smarthost's password is shown as ***, which an import of what this printed puts back as it was.
        if (!secrets)
            cfg.mail_relay = mail_redacted_relay(cfg.mail_relay);
        conn->write_buf += m_persistence->format_json_pretty(cfg);
    }
    return 0;
}

// Stop, apply, start -- in the daemon, as one command.
//
// Three commands are three round trips, and the runtime they travel through is stopped by the first: a dashboard is
// reached through an entrance proxy, so changing that proxy's shard count stopped it and the import and the start
// after it never arrived.  Measured on a live box: the entrance down, its configuration unchanged, and every site
// behind it with it.  `apply` is called rather than inlined because cmd_import has forty ways out, and every one of
// them returns here, to the start below.
int daemon_handler::across_restart(ipc_connection* conn, const char* verb, std::string_view name,
                                   const std::function<int()>& apply, bool always_start, bool interactive)
{
    const std::string was(name);
    std::string id;
    bool running = false;
    if (auto* inst = m_manager.get(was))
    {
        id.assign(inst->get_id());
        running = inst->get_state() == runtime_running;
        // The guard `stop`, `start` and `edit` each carry, here as well: the cluster placed this runtime, so going
        // around three refusals by doing all three at once is not what one command was for -- and the start below is
        // cmd_start, which refuses a cluster runtime, so this would stop it and leave it down.
        if (inst->is_cluster_owned() && !m_cluster_internal)
        {
            std::vector<std::string> only{was};
            withhold_cluster_names(only, verb, conn);
            // With nothing to apply it is a bounce in place, and there is a verb for that which the cluster allows.
            if (!apply)
                conn->write_buf += "  `socketley reload " + was + "` bounces it where it stands.\n";
            return 1;
        }
    }
    else
    {
        conn->write_buf = "runtime not found: " + was + "\n";
        return 1;
    }
    // What the state file says is left alone: a daemon that dies between the stop and the start brings the runtime up
    // again at its next start, where writing "was not running" would leave it down for good.
    if (running)
    {
        m_manager.stop(was, m_loop);
        reconcile_proxy_workers();
    }
    const int rc = apply ? apply() : 0;
    if (!running && !always_start)
        return rc;
    // The name it answers to now, which a document or a flag that renamed it changed; the id does not move.
    std::string now = was;
    if (!m_manager.get(now))
    {
        std::shared_lock lock(m_manager.mutex);
        for (const auto& [n, inst] : m_manager.list())
            if (inst && inst->get_id() == id)
            {
                now = n;
                break;
            }
    }
    // -i is honoured by cmd_start on the connection it arrives on, so it has to be on the line that gets there:
    // without it the daemon never registered the session and the CLI pumped a terminal nobody was listening to.
    const std::string line = "start " + now + (interactive ? " -i" : "");
    parsed_args sp;
    sp.parse(line);
    std::string said = std::move(conn->write_buf);
    conn->write_buf.clear();
    const int src = cmd_start(conn, sp);
    // What the change said comes first, since that is the answer to the command; the start's after it, which it has
    // only when the runtime is not running any more.
    conn->write_buf = said + conn->write_buf;
    // The start waits for a worker whose predecessor has not exited yet, so its answer goes out later -- and a
    // refusal from the change above travels as the floor of that one answer.  Returned as itself, it would be
    // replied to now and the parked verdict would reply again, which is two frames for one command.
    if (src == reply_parked)
    {
        if (rc != 0)
            conn->parked_floor = std::max(conn->parked_floor, rc);
        return src;
    }
    return rc != 0 ? rc : src;
}

int daemon_handler::cmd_restart(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = command_usage::line("restart");
        return 1;
    }
    // -i is restart's own and belongs to the start at the end; everything else is edit's, so the two are separated
    // here and `edit` never sees a flag it would refuse by name, each word going on as it came, since a line made
    // of them and split again cut a value at its spaces.
    bool interactive = false;
    parsed_args ep;
    ep.args[0]   = "edit";
    ep.hashes[0] = fnv1a("edit");
    ep.args[1]   = pa.args[1];
    ep.hashes[1] = pa.hashes[1];
    ep.count     = 2;
    for (size_t i = 2; i < pa.count; ++i)
    {
        if (pa.args[i] == "-i")
        {
            interactive = true;
            continue;
        }
        ep.args[ep.count]   = pa.args[i];
        ep.hashes[ep.count] = pa.hashes[i];
        ++ep.count;
    }
    if (ep.count == 2)
        return across_restart(conn, "restart", pa.args[1], nullptr, true, interactive);
    // The flags are edit's, read by edit's own parser: `restart x --shards 1` is `edit x --shards 1` with the stop
    // and the start around it, and a flag this daemon does not know is refused here by the one parser that knows.
    return across_restart(conn, "restart", pa.args[1], [&] { return cmd_edit(conn, ep, false); }, true, interactive);
}

// Everything after the name is the document -- minus --restart, which is the caller's own and not part of what is
// being imported, and which a caller may write on either side of it.
static std::string_view import_document(const parsed_args& pa)
{
    size_t first = 2, last = pa.count - 1;
    if (first <= last && pa.args[first] == "--restart")
        ++first;
    if (first <= last && pa.args[last] == "--restart")
        --last;
    if (first > last)
        return {};
    const char* b = pa.args[first].data();
    const char* e = pa.args[last].data() + pa.args[last].size();
    return std::string_view(b, static_cast<size_t>(e - b));
}

namespace
{

// What a runtime keeps under the state directory in its own name, at the paths its type reads it from.
std::vector<std::string> named_state(runtime_type type, std::string_view name)
{
    switch (type)
    {
        case runtime_tunnel:  return {socketley::tunnel::edge_dir(name)};
        case runtime_db:      return {db_data_dir(name)};
        case runtime_metrics: return {metrics_data_dir(name)};
        case runtime_mqtt:    return {mqtt_default_snapshot(name)};
        case runtime_dns:     return {dns_dnssec_dir(name)};
        case runtime_sync:    return {sync_index_path(name)};
        case runtime_idp:
            return {idp_key_path(name), idp_jwks_path(name), idp_standing_path(name), idp_accounts_dir(name),
                    idp_ssh_ca_path(name), socketley::idp::ssh_certs_path(name), socketley::idp::ssh_krl_path(name),
                    socketley::idp::idp_krb5_keys_path(name), socketley::idp::idp_keytab_path(name)};
        default:              return {};
    }
}

// Moved all or none, so a rename that fails part way leaves every piece where the old name finds it.
bool rename_named_state(runtime_type type, std::string_view from, std::string_view to, std::string& why)
{
    const std::vector<std::string> a = named_state(type, from), b = named_state(type, to);
    std::error_code ec;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::filesystem::exists(a[i], ec) && std::filesystem::exists(b[i], ec))
        {
            why = "the state of " + std::string(to) + " is there already: " + b[i];
            return false;
        }
    std::vector<size_t> moved;
    for (size_t i = 0; i < a.size(); ++i)
    {
        if (!std::filesystem::exists(a[i], ec))
            continue;
        std::filesystem::rename(a[i], b[i], ec);
        if (ec)
        {
            why = a[i] + " could not be renamed: " + ec.message();
            std::error_code undo;
            for (auto it = moved.rbegin(); it != moved.rend(); ++it)
                std::filesystem::rename(b[*it], a[*it], undo);
            return false;
        }
        moved.push_back(i);
    }
    return true;
}

}   // namespace

int daemon_handler::cmd_import(ipc_connection* conn, const parsed_args& pa, bool may_restart)
{
    if (may_restart && pa.count >= 3 && asks_restart(pa))
        return across_restart(conn, "import", pa.args[1], [&] { return cmd_import(conn, pa, false); }, false);

    if (pa.count < 3)
    {
        conn->write_buf = command_usage::line("import");
        return 1;
    }

    std::string_view name = pa.args[1];
    auto* instance = m_manager.get(name);
    if (!instance)
    {
        conn->write_buf = "runtime not found: " + std::string(name) + "\n";
        return 1;
    }

    // The same refusal `edit` gives, because this is the other door to the same configuration: the cluster placed
    // this runtime and declares what it is, so a document written here is undone at the next tick.
    if (instance->is_cluster_owned() && !m_cluster_internal)
    {
        std::vector<std::string> only{std::string(name)};
        withhold_cluster_names(only, "import", conn);
        return 1;
    }

    if (!m_persistence)
    {
        conn->write_buf = "state persistence not available\n";
        return 2;
    }

    std::string json_str(import_document(pa));
    runtime_config cfg;
    const bool named = m_persistence->parse_json_string(json_str, cfg, instance->get_type());
    std::string_view doc = json_str;
    while (!doc.empty() && std::isspace(static_cast<unsigned char>(doc.front()))) doc.remove_prefix(1);
    while (!doc.empty() && std::isspace(static_cast<unsigned char>(doc.back()))) doc.remove_suffix(1);
    // A document without "name" is about the runtime the command names, as edit's flags are.
    if (!doc.starts_with('{') || !doc.ends_with('}') || (!named && cfg.has("name")))
    {
        conn->write_buf = "invalid JSON\n";
        return 1;
    }
    if (!named)
        cfg.name = std::string(name);
    // As create and edit refuse a word with one: a document is the other way to the same lines of other programs.
    if (const std::string field = control_field(doc); !field.empty())
    {
        conn->write_buf = "\"" + field + "\": a value holds no control character, a line break or an escape among them\n";
        return 1;
    }
    // The *** show writes for a smarthost's password is the password this runtime has.
    if (instance->get_type() == runtime_mail && cfg.mail_relay.find(":***@") != std::string::npos)
    {
        const std::string had(static_cast<const mail_instance*>(instance)->get_relay());
        if (mail_redacted_relay(had) == cfg.mail_relay)
            cfg.mail_relay = had;
    }

    // The listener field is re-read from the document rather than taken from
    // cfg, because parse_json_string cannot tell a missing `unix:` prefix from
    // a field cleared on purpose.
    if (cfg.has("listen"))
    {
        const std::string raw = m_persistence->raw_field(json_str, "listen");
        if (!raw.empty())
        {
            std::string parsed;
            const std::string why = validate_listen_value(raw, parsed);
            if (!why.empty())
            {
                conn->write_buf = "listen: " + why + "\n";
                return 1;
            }
        }
    }

    // The port re-read raw, for the reason the listen field above is: the
    // parser narrows it.  `cfg.port` is a uint16_t and parse_json_string fills
    // it with `static_cast<uint16_t>(json_get_int(...))`, so 70000 arrives as
    // 4464 and there is nothing left for anyone downstream to refuse -- the
    // runtime is configured for a port nobody asked for and `show` reports it
    // as though it had been typed.  The flag door has always refused the same
    // input: socketley::parse_whole() checks std::errc::result_out_of_range and prints
    // "invalid port number".
    //
    // The typed-extra-digit case is exactly what the interactive editor makes
    // likely, and that editor sends its buffer through here.
    if (cfg.has("port"))
    {
        const std::string raw = m_persistence->raw_field(json_str, "port");
        if (!raw.empty())
        {
            long long value = 0;
            const auto [ptr, ec] = std::from_chars(
                raw.data(), raw.data() + raw.size(), value);
            if (ec != std::errc{} || ptr != raw.data() + raw.size()
                || value < 0 || value > 65535)
            {
                conn->write_buf = "port: \"" + raw + "\" is not a port number "
                                  "(1 to 65535, or 0 for this runtime type's "
                                  "default)\n";
                return 1;
            }
        }
    }

    // The rest of the document judged whole before any field of it is (the listener and the port above, in their own
    // words): a key named twice, another type's document, a field this type does not have, a value its field does not
    // take.  Each was read as a default and applied, or ignored, and the import answered 0.
    if (std::string why = m_persistence->import_refusal(json_str, instance->get_type()); !why.empty())
    {
        conn->write_buf = std::move(why);
        return 1;
    }

    // The --auth judged as the flag judges it, so a typo is told here and not by every request refused.
    if (cfg.has("auth") && !cfg.proxy_auth.empty())
    {
        if (const std::string bad = request_auth::spec_error(cfg.proxy_auth); !bad.empty())
        {
            conn->write_buf = bad + "\n";
            return 1;
        }
    }

    // The address judged as --bind judges it, since a document is the other way in.
    if (cfg.has("bind") && !cfg.bind_address.empty())
    {
        std::string kept;
        if (const std::string why = bind_address_refusal(instance->get_type(), cfg.bind_address, kept); !why.empty())
        {
            conn->write_buf = "bind: " + why + "\n";
            return 1;
        }
        cfg.bind_address = kept;
    }

    bool is_running = instance->get_state() == runtime_running;
    runtime_type type = instance->get_type();

    // Judged on the result and not on the document, because an omitted field
    // now leaves the runtime's own value in place -- so reading cfg would pass
    // a TLS cache handed only a replicate_target.
    std::string_view inst_mca, inst_mcert, inst_mkey;
    instance->get_mesh_tls_paths(inst_mca, inst_mcert, inst_mkey);

    const auto merged = [&cfg](const char* key, auto from_doc, auto from_inst) {
        return cfg.has(key) ? from_doc : from_inst;
    };

    const bool        eff_tls  = merged("tls", cfg.tls, instance->get_tls());
    const bool        eff_udp  = merged("udp", cfg.udp, instance->is_udp());
    const std::string eff_cert = merged("cert_path", cfg.cert_path,
                                        std::string(instance->get_cert_path()));
    const std::string eff_key  = merged("key_path", cfg.key_path,
                                        std::string(instance->get_key_path()));
    const std::string eff_ca   = merged("ca_path", cfg.ca_path,
                                        std::string(instance->get_ca_path()));
    const std::string eff_mca  = merged("mesh_client_ca", cfg.mesh_client_ca,
                                        std::string(inst_mca));
    const std::string eff_mcrt = merged("mesh_client_cert", cfg.mesh_client_cert,
                                        std::string(inst_mcert));
    const std::string eff_mkey = merged("mesh_client_key", cfg.mesh_client_key,
                                        std::string(inst_mkey));
    const std::string eff_repl = merged("replicate_target", cfg.replicate_target,
                                        std::string(instance->get_replication_target()));

    if (const std::string msg = tls_config_refusal(type,
                                                   eff_tls, eff_udp, eff_cert, eff_key,
                                                   eff_ca, eff_mca, eff_mcrt, eff_mkey,
                                                   socketley::net::outside_mesh(eff_repl));
        !msg.empty())
    {
        conn->write_buf = msg;
        return 1;
    }

    // The shard set merged the same way and before the apply, because import
    // has no rollback and a refusal later would leave the runtime
    // half-changed.
    const uint32_t    eff_shards = merged("shards", cfg.shards,
                                          instance->get_shards());

    if (const std::string msg = shards_config_refusal(type, eff_shards);
        !msg.empty())
    {
        conn->write_buf = msg;
        return 1;
    }

    // The cache's persistence pair judged on the result as well, because a
    // document may set the interval while clearing or omitting the path.
    if (type == runtime_cache)
    {
        const auto* cache = static_cast<const cache_instance*>(instance);
        const std::string eff_path = merged("persistent_path",
                                            cfg.persistent_path,
                                            std::string(cache->get_persistent()));
        const uint32_t eff_ival = merged("persistent_interval",
                                         cfg.persistent_interval,
                                         cache->get_persist_interval());
        if (eff_ival > 0 && eff_path.empty())
        {
            conn->write_buf =
                "persistent_interval needs persistent_path: the interval says "
                "how often the journal beside that file reaches the disk, and "
                "without the file there is nothing to journal beside\n";
            return 1;
        }
    }

    // A registered type's fields against its schema, here with the other
    // refusals because import has no rollback, so a misspelled key is named
    // before anything is stored.
    if (const std::string msg = type_manifest::extra_refusal(type, cfg.extra);
        !msg.empty())
    {
        conn->write_buf = msg;
        return 1;
    }
    if (const std::string msg = type_manifest::missing_required_refusal(type, cfg.extra);
        cfg.has("extra") && !msg.empty())
    {
        conn->write_buf = msg;
        return 1;
    }

    // Handle rename
    std::string old_name(name);
    bool renamed = false;
    if (!cfg.name.empty() && cfg.name != old_name)
    {
        if (is_running)
        {
            conn->write_buf = "cannot rename while running\n";
            return 1;
        }
        // Two reasons said apart, because "already taken" for a name with a
        // slash in it sends the operator looking for a runtime that does not
        // exist.
        if (!runtime_manager::valid_name(cfg.name))
        {
            conn->write_buf = "invalid runtime name: " + cfg.name + "\n"
                "  A name may contain letters, digits, '-', '_' and '.', "
                "may not begin with '.',\n"
                "  and may be at most 128 characters.\n";
            return 1;
        }
        if (m_manager.get(cfg.name))
        {
            conn->write_buf = "rename failed: name already taken\n";
            return 1;
        }
        // What names it by its name would name nothing after, so a rename of a runtime others rely on is refused
        // with them named, rather than leaving them without their idp, storage or backend.
        std::string named_by;
        {
            std::shared_lock lock(m_manager.mutex);
            for (const auto& [other, inst] : m_manager.list())
            {
                if (!inst || other == old_name)
                    continue;
                for (const std::string& flag : naming_settings(m_persistence->read_from_instance(inst.get()), old_name))
                    named_by += "  " + std::string(other) + " " + flag + " " + old_name + "\n";
                // An edge's agents' services that ask visitors to sign in at it.
                std::vector<socketley::tunnel::agent> agents;
                std::string why;
                if (inst->get_type() == runtime_tunnel && socketley::tunnel::load_agents(other, agents, why))
                    for (const auto& a : agents)
                        for (const auto& sv : a.services)
                            for (const std::string_view m : socketley::tunnel::auth_methods(sv.auth))
                                if (m == "idp:" + old_name)
                                    named_by += "  " + std::string(other) + " agent " + a.name + " --http " + sv.name +
                                                "=" + sv.auth + "\n";
            }
        }
        if (!named_by.empty())
        {
            conn->write_buf = "rename refused: these name " + old_name + ", and would name nothing after it:\n" +
                              named_by + "  change them to another first\n";
            return 1;
        }
        // Renamed last, once nothing below can refuse the document, or a refusal left it renamed in memory alone.
        renamed = true;
    }

    // ─── Changes that need a restart ────────────────────────────────────────
    // Each of these asks cfg.has(key) first, because a field the document does
    // not mention is left alone -- the rule the page states for import and the
    // rule the apply below already follows: `if (has("port")) set_port(...)`.
    //
    // Without it these read the parser's DEFAULT as the operator's intent. A
    // partial document -- the shape import exists for -- carries port 0,
    // listen "", tls false, and a runtime running on any port was answered
    // "cannot change port while running" for a change nobody asked for.
    // Measured: {"name":"x","max_connections":42} against a running server on
    // 26978 was refused; the identical document on the same runtime stopped
    // was applied and left the port at 26978.
    if (is_running)
    {
        if (cfg.has("port") && cfg.port != instance->get_port())
        {
            conn->write_buf = "cannot change port while running\n";
            return 1;
        }
        // The listener's other spelling under the same rule, because a running
        // server is bound to the socket node it has and moving it would leave
        // that node for a teardown that never came.
        if (cfg.has("listen") && cfg.listen_path != std::string(instance->get_listen_path()))
        {
            conn->write_buf = "cannot change the listen socket while running\n";
            return 1;
        }
        if (cfg.has("bind") && cfg.bind_address != std::string(instance->get_bind_spec()))
        {
            conn->write_buf = "cannot change the bind address while running\n";
            return 1;
        }
        // The same rule as the port above, because applying it to a running
        // proxy would retire workers out from under live connections.
        if (cfg.has("shards") && cfg.shards != instance->get_shards())
        {
            conn->write_buf = "cannot change the shard count while running\n";
            return 1;
        }
        if (cfg.has("tls") && cfg.tls != instance->get_tls())
        {
            conn->write_buf = "cannot change TLS while running\n";
            return 1;
        }
        // What the handshakes trust, and the proxy's backend certificate, are contexts built at start as TLS is.
        if ((cfg.has("ca_path") && cfg.ca_path != instance->get_ca_path()) ||
            (cfg.has("mesh_client_ca") && cfg.mesh_client_ca != inst_mca) ||
            (cfg.has("mesh_client_cert") && cfg.mesh_client_cert != inst_mcert) ||
            (cfg.has("mesh_client_key") && cfg.mesh_client_key != inst_mkey))
        {
            conn->write_buf = "cannot change the CA or a client certificate while running: its handshakes use what it "
                              "started with; import it with --restart\n";
            return 1;
        }
        if (type == runtime_server || type == runtime_client)
        {
            bool cur_udp = instance->is_udp();
            if (cfg.has("udp") && cfg.udp != cur_udp)
            {
                conn->write_buf = "cannot change protocol while running\n";
                return 1;
            }
        }
        if (type == runtime_client)
        {
            if (cfg.has("target") && cfg.target != std::string(instance->get_target()))
            {
                conn->write_buf = "cannot change target while running\n";
                return 1;
            }
        }
        if (type == runtime_proxy)
        {
            auto* prx = static_cast<proxy_instance*>(instance);
            if (cfg.has("protocol") && cfg.protocol != static_cast<uint8_t>(prx->get_protocol()))
            {
                conn->write_buf = "cannot change protocol while running\n";
                return 1;
            }
        }
        if (type == runtime_cache)
        {
            auto* cache = static_cast<cache_instance*>(instance);
            if (cfg.has("resp_forced") && cfg.resp_forced != cache->get_resp_forced())
            {
                conn->write_buf = "cannot change RESP mode while running\n";
                return 1;
            }
            // A running cluster has already published its map, so every client
            // holding it would keep sending keys to ports that had stopped
            // answering.
            if ((cfg.has("cluster") && cfg.cluster != cache->get_cluster()) ||
                (cfg.has("no_cluster") && cfg.no_cluster != cache->get_no_cluster()))
            {
                conn->write_buf = "cannot change cluster mode while running\n";
                return 1;
            }
            // Asked only when the document names it, as every check above is: an edit of one limit leaves it out.
            if (cfg.has("replicate_target") && cfg.replicate_target != std::string(cache->get_replicate_target()))
            {
                conn->write_buf = "cannot change replication while running\n";
                return 1;
            }
        }
        if (type == runtime_storage)
        {
            // The directory is what the worker opened at start, and moving it
            // under a serving runtime would strand every open object.
            auto* stg = static_cast<storage_instance*>(instance);
            if (cfg.has("dir") && cfg.storage_dir != std::string(stg->get_dir()))
            {
                conn->write_buf = "cannot change the storage directory while running\n";
                return 1;
            }
            if (cfg.has("anonymous") && cfg.storage_anonymous != stg->get_anonymous())
            {
                conn->write_buf = "cannot change anonymous access while running\n";
                return 1;
            }
            // The keys the running authenticator holds are those it read at start;
            // the credentials file is re-read by itself, so changing its contents
            // needs no import at all.
            if ((cfg.has("access_key") && cfg.storage_access_key != std::string(stg->get_access_key())) ||
                (cfg.has("secret_key") && cfg.storage_secret_key != std::string(stg->get_secret_key())) ||
                (cfg.has("credentials") && cfg.storage_credentials != std::string(stg->get_credentials_file())))
            {
                conn->write_buf = "cannot change the access key, secret key or credentials file while running; "
                                  "edit the credentials file, which is re-read when it changes, or stop and start\n";
                return 1;
            }
            // The master key the running workers hold is the one they read at start.
            if (cfg.has("sse_key_file") && cfg.storage_sse_key_file != std::string(stg->get_sse_key_file()))
            {
                conn->write_buf = "cannot change the SSE key file while running; stop, import, and start\n";
                return 1;
            }
            // The sync mode is each worker's store's from its start.
            if ((cfg.has("fsync") && cfg.storage_fsync != std::string(stg->get_fsync())) ||
                (cfg.has("fsync_interval") && cfg.storage_fsync_interval_secs != stg->get_fsync_interval_secs()))
            {
                conn->write_buf = "cannot change the sync mode while running; stop, import, and start\n";
                return 1;
            }
            // The website's domains likewise.
            if (cfg.has("website_domain") && cfg.storage_website_domain != std::string(stg->get_website_domain()))
            {
                conn->write_buf = "cannot change the website domain while running; stop, import, and start\n";
                return 1;
            }
            // The domains are parsed into each worker's run at start.
            if (cfg.has("domain") && cfg.storage_domain != std::string(stg->get_domain()))
            {
                conn->write_buf = "cannot change the domain while running; stop, import, and start\n";
                return 1;
            }
            // The targets the running workers deliver to are those they read at start.
            if (cfg.has("notify_targets") && cfg.storage_notify_targets != std::string(stg->get_notify_targets()))
            {
                conn->write_buf = "cannot change the notification targets file while running; stop, import, and start\n";
                return 1;
            }
            // A new share file is taken by the running workers, each reading it whole; a wrong one is refused here,
            // where the caller sees why, rather than kept from the workers in their logs alone.
            if (cfg.has("shares") && !cfg.storage_shares.empty() && cfg.storage_shares != std::string(stg->get_shares()))
            {
                socketley::storage::share_set shares;
                if (std::string why; !socketley::storage::load_shares(cfg.storage_shares, shares, why))
                {
                    conn->write_buf = "the share file is refused: " + why + "\n";
                    return 1;
                }
            }
            if (cfg.has("replication_targets") &&
                cfg.storage_replication_targets != std::string(stg->get_replication_targets()))
            {
                conn->write_buf = "cannot change the replication targets file while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("tls_offloaded") && cfg.storage_tls_offloaded != std::string(stg->get_tls_offloaded()))
            {
                conn->write_buf = "cannot change --tls-offloaded while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("federation") && cfg.storage_federation != std::string(stg->get_federation_file()))
            {
                conn->write_buf = "cannot change the federation file while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("tiers") && cfg.storage_tiers != std::string(stg->get_tiers_file()))
            {
                conn->write_buf = "cannot change the tiers file while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("smb") && cfg.storage_smb != std::string(stg->get_smb()))
            {
                conn->write_buf = "cannot change the SMB port while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("nfs") && cfg.storage_nfs != std::string(stg->get_nfs()))
            {
                conn->write_buf = "cannot change the NFS port while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("sftp") && cfg.storage_sftp != std::string(stg->get_sftp()))
            {
                conn->write_buf = "cannot change the SFTP port while running; stop, import, and start\n";
                return 1;
            }
            if ((cfg.has("ftp") && cfg.storage_ftp != std::string(stg->get_ftp())) ||
                (cfg.has("ftps") && cfg.storage_ftps != std::string(stg->get_ftps())))
            {
                conn->write_buf = "cannot change the FTP ports while running; stop, import, and start\n";
                return 1;
            }
            if (cfg.has("nodes") && cfg.storage_nodes != std::string(stg->get_nodes_file()))
            {
                conn->write_buf = "cannot change the nodes file while running; stop, import, and start\n";
                return 1;
            }
        }
    }

    if (type == runtime_storage && cfg.has("dir") && cfg.storage_dir.empty())
    {
        conn->write_buf = "dir needs a directory: it is where the buckets live\n";
        return 1;
    }

    // ─── ONLY WHAT THE DOCUMENT NAMES ───────────────────────────────────────
    // A field the document leaves out keeps its current value rather than
    // being cleared, because applying every default meant `import c
    // '{"name":"c"}'` silently took a runtime's TLS away -- clearing is still
    // possible and now has to be written.
    const auto has = [&cfg](const char* key) { return cfg.has(key); };

    // The names the document gives, judged before anything is applied: put in place for the question and taken
    // back, so a refusal leaves the runtime as it was.
    {
        const std::string old_domains(instance->get_domains()), old_group(instance->get_group());
        std::string old_stg_domain, old_stg_website;
        auto* stg = type == runtime_storage ? static_cast<storage_instance*>(instance) : nullptr;
        if (stg)
        {
            old_stg_domain = std::string(stg->get_domain());
            old_stg_website = std::string(stg->get_website_domain());
            if (has("domain"))         stg->set_domain(cfg.storage_domain);
            if (has("website_domain")) stg->set_website_domain(cfg.storage_website_domain);
        }
        else if (has("domain"))
            instance->set_domains(cfg.domains);
        if (has("group"))
            instance->set_group(cfg.group);
        const std::string msg = names_refusal(m_manager, *instance);
        instance->set_domains(old_domains);
        instance->set_group(old_group);
        if (stg)
        {
            stg->set_domain(old_stg_domain);
            stg->set_website_domain(old_stg_website);
        }
        if (!msg.empty())
        {
            conn->write_buf = msg;
            return 1;
        }
    }

    // The same absolute-path rule the flag doors apply, because a document is
    // the other way in and a state file written before that rule existed is a
    // third.
    for (const auto& [key, flag, value] :
         { std::tuple<const char*, const char*, const std::string&>
               { "log_file",   "--log", cfg.log_file },
           std::tuple<const char*, const char*, const std::string&>
               { "write_file", "-w",    cfg.write_file } })
    {
        if (!has(key))
            continue;
        if (const std::string why = socketley::appended_path_refusal(flag, value);
            !why.empty())
        {
            conn->write_buf = why;
            return 1;
        }
    }
    // The flags a client does not have are refused here too, because import
    // does not go through the flag parser and a validation that guards one
    // entrance is not there.
    //
    // Five now, not three.  global_rate_limit caps the total across all
    // inbound connections and drain flushes their write queues -- neither is
    // read by any client code, and both were stored and reported by `show`
    // exactly as the first three were.
    if (type == runtime_client)
    {
        const char* offender = has("rate_limit")        ? "rate_limit"
                             : has("max_connections")   ? "max_connections"
                             : has("idle_timeout")      ? "idle_timeout"
                             : has("global_rate_limit") ? "global_rate_limit"
                             : has("drain")             ? "drain"
                             : nullptr;
        if (offender)
        {
            conn->write_buf = std::string("\"") + offender +
                  "\" does not apply to a client: it accepts no connections, so "
                  "there is nothing to limit, to time out or to flush. Remove the "
                  "field and import again.\n";
            return 1;
        }
    }

    if (type == runtime_client && has("connections")
        && (cfg.connections < 1 || cfg.connections > static_cast<int>(client_instance::max_connections_held)))
    {
        conn->write_buf = "invalid connection count\n";
        return 1;
    }

    // And the other direction, for the one field that describes a connection
    // this runtime MAKES.  reconnect is read in client_instance.cpp and
    // nowhere else, so on the other three it was a stored number with nothing
    // to act on it.
    if (type != runtime_client && has("reconnect") && cfg.reconnect >= 0)
    {
        conn->write_buf =
            "\"reconnect\" applies to a client: it re-dials a connection this "
            "runtime made, and a server, a proxy and a cache take connections "
            "rather than make them. Remove the field and import again.\n";
        return 1;
    }

    // ─── Everything that can refuse, before the first field is applied ──────
    // The ACME names and address, a server's upstreams and the script were
    // judged in the middle of the apply, so a refusal of any of them left every
    // field above it applied to the daemon's copy: not stored and not sent to
    // the worker, but reported by `show` and written by the next save that came
    // along.  Measured: '{"max_connections":7,"lua_script":"/nonexistent.lua"}'
    // answered "could not load Lua script" and `show` said 7.
    for (const auto& [key, value, email] : {std::tuple{"acme_domains", &cfg.acme_domains, false},
                                            std::tuple{"acme_email", &cfg.acme_email, true}})
    {
        if (!has(key) || value->empty())
            continue;
        if (std::string why = acme_refusal(type, *value, email); !why.empty())
        {
            conn->write_buf = why + "\n";
            return 1;
        }
    }
    // A certificate for a runtime that serves in cleartext is TLS turned on, which a running one has no context for:
    // the daemon said TLS and the worker went on answering in cleartext.
    if (is_running && has("acme_domains") && !cfg.acme_domains.empty() && !instance->get_tls())
    {
        conn->write_buf = "cannot change TLS while running: acme_domains turns it on; import it with --restart\n";
        return 1;
    }
    if (type == runtime_server && has("upstreams"))
        for (const auto& u : cfg.upstreams)
            if (!server_instance::upstream_ok(u))
            {
                conn->write_buf = server_instance::upstream_refusal(u);
                return 1;
            }
    if (std::string why = import_field_refusal(*instance, cfg); !why.empty())
    {
        conn->write_buf = std::move(why);
        return 1;
    }
    // The script last of all, because loading it is itself the change: nothing after it refuses.
    std::string cur_lua(instance->get_lua_script_path());
    if (has("lua_script") && cfg.lua_script != cur_lua)
    {
        if (!cfg.lua_script.empty())
        {
            // Compiled first on its own, because a load that fails keeps the path it was given (a retry needs it)
            // and, in this process, drops the context the runtime had: a refused import left both behind.
            if (std::string err; !lua_context::script_compiles(cfg.lua_script, err))
            {
                conn->write_buf = "could not load Lua script: " + cfg.lua_script + "\n" + err + "\n";
                return 1;
            }
            if (!instance->load_lua_script(cfg.lua_script))
            {
                conn->write_buf = "could not load Lua script: " + cfg.lua_script + "\n";
                // Same reason as the --lua flag's: the parse error or the
                // validator's sentence is on stderr, which is the daemon's log
                // rather than the terminal that asked for this.
                if (!lua_diag::text().empty())
                    conn->write_buf += lua_diag::text() + "\n";
                return 1;
            }
        }
    }

    // The fields themselves, every one the document names and none it leaves out; the script was loaded above, with
    // the other things that can refuse, so a partial document never detaches the runtime's handler.
    if (std::string why; !import_apply(*instance, cfg, why))
    {
        conn->write_buf = std::move(why);
        return 1;
    }
    // A server that reaches a cache and a proxy route through the manager this daemon holds.
    if (type == runtime_server && !cfg.cache_name.empty())
        static_cast<server_instance*>(instance)->set_runtime_manager(&m_manager);
    if (type == runtime_proxy)
        static_cast<proxy_instance*>(instance)->set_runtime_manager(&m_manager);

    if (renamed)
    {
        // What a runtime keeps in its name goes with it: a mail runtime's spool, keys and mailboxes, and every other
        // type's at the paths named_state() gives.
        const runtime_instance* before = m_manager.get(old_name);
        const runtime_type was = before ? before->get_type() : runtime_server;
        if (!m_manager.rename(old_name, cfg.name))
        {
            conn->write_buf = "rename failed: name already taken\n";
            return 1;
        }
        if (std::string why; was == runtime_mail && !mail_rename_state(old_name, cfg.name, why))
            LOG_WARN(("mail " + cfg.name + ": its state stayed under " + old_name + ": " + why).c_str());
        if (std::string why; !rename_named_state(was, old_name, cfg.name, why))
            LOG_WARN((cfg.name + ": its state stayed under " + old_name + ": " + why).c_str());
        // A broker's snapshot under the state directory moved to its new name, and the path it is kept at with it.
        else if (auto* mq = was == runtime_mqtt ? static_cast<mqtt_instance*>(m_manager.get(cfg.name)) : nullptr;
                 mq && mq->get_persistent() == mqtt_default_snapshot(old_name))
            mq->set_persistent(mqtt_default_snapshot(cfg.name));
        // Its records name its domains, not it: kept under the new name.
        if (!dns_feed::move_records(old_name, cfg.name))
            LOG_WARN((cfg.name + ": its DNS records stayed under " + old_name).c_str());
        instance = m_manager.get(cfg.name);
        // The children it took along name it on disk too.
        for (const auto& child : m_manager.get_children(cfg.name))
            if (auto* c = m_manager.get(child); c && !c->get_test_mode() && !c->is_lua_created())
                m_persistence->save_runtime(c);
        m_persistence->remove_runtime(old_name);
    }
    m_persistence->save_runtime(instance);

    // The same push `edit` does, because this is the same set of fields
    // arriving by the other door -- and the door the interactive editor uses,
    // so `socketley edit NAME` with no flags went through here and told the
    // worker nothing.
    if (instance->get_state() == runtime_running)
        push_config_to_workers(pa.args[1], instance);
    // A running mail runtime takes its limits at once and the rest of its settings at its next start.
    if (instance->get_type() == runtime_mail && instance->get_state() == runtime_running)
        conn->write_buf += cfg.name + ": its ports, domains, relay, keys and mailboxes change at its next start\n";

    return 0;
}

int daemon_handler::cmd_stats(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = "usage: stats <name|pattern>...\n";
        return 1;
    }

    auto names = resolve_names(pa);
    int rc = check_empty_names(names, pa, "runtime not found: ", conn);
    if (rc >= 0) return rc;

    // The figures as the workers hold them now, asked for, so what a client changed a moment ago is in the answer;
    // a worker that does not say in time is read from its last publish, with how old that is.
    std::unordered_map<std::string, int64_t> ages;
    fresh_figures(names, ages);

    for (const auto& n : names)
    {
        auto* inst = m_manager.get(n);
        if (inst)
        {
            conn->write_buf += inst->get_stats();
            if (const auto age = ages.find(n); age != ages.end())
                conn->write_buf += "figures_age_ms:" + std::to_string(age->second) + "\n";
            if (inst->is_cluster_owned())
                conn->write_buf += "cluster:replica\n";

            // There is no age to print here any more, because the counters are
            // summed out of shared memory at this instant rather than pushed
            // on a timer.

            // Which process this runtime is actually in, printed from the
            // daemon's own record because only that stays right after a
            // restart -- and as a list for a sharded runtime, since `pid:`
            // alone names one of N arbitrarily.
            if (auto it = m_proxy_workers.find(n);
                it != m_proxy_workers.end() && it->second.size() > 1)
            {
                conn->write_buf += "shards:";
                conn->write_buf += std::to_string(it->second.size());
                conn->write_buf += "\nshard_pids:";
                bool first = true;
                for (const auto& sup : it->second)
                {
                    if (!first)
                        conn->write_buf += ',';
                    first = false;
                    conn->write_buf +=
                        std::to_string(static_cast<long long>(sup->pid()));
                }
                conn->write_buf += '\n';
            }
            else if (const pid_t rpid = inst->get_pid(); rpid > 0)
            {
                conn->write_buf += "pid:";
                conn->write_buf += std::to_string(static_cast<long long>(rpid));
                conn->write_buf += '\n';
            }
            // What its cgroup holds it to and what the kernel charged it, on a daemon that gives runtimes cgroups.
            if (const auto& cgroups = socketley::cgroup::host(); cgroups.active())
                conn->write_buf += socketley::cgroup::stats_text(cgroups.read(n), inst->cgroup_limits());

            conn->write_buf += '\n';
        }
    }
    return 0;
}

int daemon_handler::cmd_reload(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = "usage: reload <name|pattern>...\n";
        return 1;
    }

    auto names = resolve_names(pa);
    int rc = check_empty_names(names, pa, "runtime not found: ", conn);
    if (rc >= 0) return rc;

    int refused = 0;
    // What this command actually brought back up; see the wait below.
    std::vector<std::string> restarted;
    for (const auto& n : names)
    {
        auto* inst = m_manager.get(n);
        if (!inst || inst->get_state() != runtime_running)
            continue;
        // reload is a stop followed by a start, so it is a start: refuse
        // before touching the runtime rather than tearing it down and
        // bringing it back up in cleartext.
        if (const std::string msg = instance_tls_refusal(inst); !msg.empty())
        {
            conn->write_buf += std::string(n) + ": " + msg;
            ++refused;
            continue;
        }
        // A reload is a start, so it asks a start's questions -- and refuses
        // before touching the runtime rather than tearing down a working
        // listener to discover it cannot be brought back.
        if (const std::string msg = instance_shards_refusal(inst); !msg.empty())
        {
            conn->write_buf += std::string(n) + ": " + msg;
            ++refused;
            continue;
        }
        // The rest of a start's questions, as `start` asks them.
        if (const std::string msg = instance_cache_persist_refusal(inst); !msg.empty())
        {
            conn->write_buf += std::string(n) + ": " + msg;
            ++refused;
            continue;
        }
        if (const std::string msg = instance_server_mode_refusal(inst); !msg.empty())
        {
            conn->write_buf += std::string(n) + ": " + msg;
            ++refused;
            continue;
        }
        m_manager.stop(n, m_loop);

        // The child comes down here, per name, or the reconcile after the loop
        // sees the same `running` it saw before and leaves the original child
        // serving the script the operator has just replaced.
        reconcile_proxy_workers();

        std::string refusal;
        if (m_manager.start(n, m_loop, &refusal))
        {
            if (m_persistence)
            {
                m_persistence->set_was_running(n, true);
                restarted.push_back(n);
            }
        }
        // Said out loud, because a reload whose start was refused used to
        // leave the runtime stopped and answer as though it had reloaded.
        else
        {
            conn->write_buf += refusal.empty() ? "failed to start: " + std::string(n) + "\n" : refusal;
            ++refused;
        }

        // The on_start report is read in the collect pass below, for the reason
        // cmd_start gives at the same point: when the script runs in a worker
        // the reason is a frame that has not been asked for yet.
    }

    // Reload is a stop followed by a start, so it is a start, and a start now
    // brings the child back and waits for it.
    if (!restarted.empty())
    {
        reconcile_proxy_workers();

        // The old workers were told to go a moment ago, so the new ones are forked as each exits, as for `start`.
        if (conn && any_spawn_waiting(restarted))
        {
            park_reply(conn, restarted, [this, restarted, refused](ipc_connection* c)
                       { return refused + await_started(c->write_buf, restarted, "reload") > 0 ? 1 : 0; });
            return reply_parked;
        }
        refused += await_started(conn->write_buf, restarted, "reload");
    }

    return refused > 0 ? 1 : 0;
}


int daemon_handler::cmd_reload_lua(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = "usage: reload-lua <name|pattern>...\n";
        return 1;
    }

    auto names = resolve_names(pa);
    int rc = check_empty_names(names, pa, "runtime not found: ", conn);
    if (rc >= 0) return rc;

    // A runtime whose script runs in a worker has to be asked and the answer
    // waited for, with every reload sent before any is waited on.
    std::vector<std::tuple<proxy_supervisor*, const void*, std::string>> pending;

    // A reload that did not happen is not a success, and failures are
    // collected rather than returned at the first, because `reload-lua` takes
    // a pattern and the previous script stays in force.
    std::string failures;
    auto note_failure = [&failures](std::string_view name, std::string_view why) {
        failures += "reload-lua ";
        failures += name;
        failures += ": ";
        failures += why.empty() ? std::string_view("the script did not load") : why;
        failures += '\n';
    };

    for (const auto& n : names)
    {
        auto* inst = m_manager.get(n);

        // The script lives in the worker and this daemon's copy is a
        // placeholder that compiled the file once and discarded it.
        if (auto it = m_proxy_workers.find(n); it != m_proxy_workers.end() &&
                                               !it->second.empty())
        {
            // Read before the ask, so the answer cannot be missed for having
            // arrived between the two.
            const void* prev = inst ? inst->worker_routes().get() : nullptr;

            // Every shard re-runs the script, because reloading one would
            // leave the others serving the file the operator has just
            // replaced.
            for (auto& sup : it->second)
                sup->send_reload(inst ? inst->get_lua_script_path()
                                      : std::string_view{});

            // Waited on through shard 0 alone, which is a statement about the
            // declaration rather than the reload, since every shard writes the
            // same `routes` frame into the same placeholder.
            //
            // And only for a runtime that HAS a script.  Without one the worker
            // returns from on_reload() before it sends a declaration, so waiting
            // spent the entire deadline on an answer nothing was going to send:
            // measured 2.01s against 0.01s for a runtime carrying a script, with
            // the daemon answering nothing at all meanwhile.  A scriptless
            // runtime declares no routes either way, so there is nothing the
            // publish below could carry that this wait would have improved.
            if (inst && !inst->get_lua_script_path().empty())
                pending.emplace_back(it->second.front().get(), prev, n);
            continue;
        }

        // The two preconditions reload_lua_script() returns false on without
        // anything having gone wrong are checked here rather than reported,
        // because a stopped runtime loads its script when it is started.
        if (inst && !inst->get_lua_script_path().empty() &&
            inst->get_state() == runtime_running)
        {
            lua_diag::clear();
            if (!inst->reload_lua_script())
                note_failure(n, lua_diag::text());
        }
        // Rebuild HTTP file cache on reload-lua (picks up new/changed files)
        if (inst && inst->get_type() == runtime_server)
        {
            auto* srv = static_cast<server_instance*>(inst);
            if (srv->get_http_cache() && !srv->get_http_dir().empty())
                srv->rebuild_http_cache();
        }
    }

    // The publish waits for the declarations it is meant to carry, or it
    // publishes the previous version of the thing being changed -- and it is
    // the same ::poll inside a command handler await_worker_startup() uses,
    // with the same consequence for map requests.
    const worker_wait_scope reload_waiting{m_worker_wait_depth};

    // One deadline for the command and not one per runtime: `reload-lua` takes
    // a pattern, and a bound each meant a wedged worker multiplied the whole
    // daemon's blocked time by however many runtimes the pattern named --
    // measured at exactly 2.0 s per runtime, until the CLI's own 5 s deadline
    // cut in and reported the daemon as unreachable.  The restart loop a
    // hundred lines above already shares one, for the same stated reason.
    const auto routes_deadline = std::chrono::steady_clock::now() + worker_startup_bound;

    for (auto& [sup, prev, name] : pending)
    {
        if (!sup->await_routes(prev, routes_deadline))
            LOG_WARN("reload-lua: a worker did not report its declaration in "
                     "time; the gateway keeps enforcing the previous one");
        // Read after the wait and asked of every shard, reported once from the
        // first that has a reason but taken from all of them, because take_ is
        // destructive and a reason left behind becomes the next reload's
        // answer.
        std::string why = sup->take_reload_error();
        if (auto it = m_proxy_workers.find(name); it != m_proxy_workers.end())
            for (auto& other : it->second)
                if (other.get() != sup)
                    if (std::string w = other->take_reload_error();
                        !w.empty() && why.empty())
                        why = std::move(w);
        if (!why.empty())
            note_failure(name, why);
    }

    // A script is where a route declaration lives, so reloading one can change
    // it, and it is published even when a reload was refused because the
    // runtimes that did reload have new ones.
    m_manager.publish_endpoints();

    if (!failures.empty())
    {
        // Straight into the reply buffer rather than through cout, which for
        // this command is the daemon's own stdout, and exit 1 because the file
        // the operator named is what is wrong.
        if (conn) conn->write_buf += failures;
        else      std::cout << failures;
        return 1;
    }
    return 0;
}

int daemon_handler::cmd_add(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        conn->write_buf = "usage: add <path> [--name <name>] [-s]\n";
        return 1;
    }

    std::string exec_path = std::string(pa.args[1]);

    // Validate executable exists and is executable
    if (access(exec_path.c_str(), X_OK) != 0)
    {
        conn->write_buf = "not executable: " + exec_path + "\n";
        return 1;
    }

    // Resolve to absolute path
    {
        std::error_code ec;
        auto canonical = std::filesystem::canonical(exec_path, ec);
        if (!ec)
            exec_path = canonical.string();
        else
            exec_path = std::filesystem::absolute(exec_path).string();
    }

    // Parse flags
    std::string name;
    bool autostart = false;

    for (size_t i = 2; i < pa.count; ++i)
    {
        if (pa.args[i] == "--name" || pa.args[i] == "-n")
        {
            // A token that is itself a flag is not the value: it is the next
            // flag, typed after one whose value was forgotten -- the rule
            // `daemon --name` applies in cli.cpp for the same reason.  Without
            // this the guard fell through to "unknown flag: --name", which
            // says the flag does not exist rather than that its value is
            // missing, and `--name -s` blamed the name and dropped the -s.
            if (i + 1 >= pa.count || pa.args[i + 1].starts_with('-'))
            {
                conn->write_buf = std::string(pa.args[i]) + " requires a value\n";
                return 1;
            }
            name = std::string(pa.args[++i]);
        }
        else if (pa.args[i] == "-s")
            autostart = true;
        else
        {
            conn->write_buf = "unknown flag: " + std::string(pa.args[i]) + "\n";
            return 1;
        }
    }

    // Derive name from basename if not given
    if (name.empty())
    {
        auto p = std::filesystem::path(exec_path).stem().string();
        if (p.empty())
        {
            conn->write_buf = "could not derive name from path\n";
            return 1;
        }
        name = p;
    }

    // Check name doesn't already exist
    if (m_manager.get(name))
    {
        conn->write_buf = "runtime already exists: " + name + "\n";
        return 1;
    }

    // Create a server-type placeholder, with the reason told apart from the
    // outcome as cmd_create does: `--name a..b` is bad input and exits 1.
    switch (m_manager.try_create(runtime_server, name))
    {
        case runtime_manager::create_result::ok:
            break;
        case runtime_manager::create_result::invalid_name:
            conn->write_buf = "invalid runtime name: " + name + "\n";
            return 1;
        case runtime_manager::create_result::name_taken:
            conn->write_buf = "runtime already exists: " + name + "\n";
            return 1;
        case runtime_manager::create_result::internal:
            conn->write_buf = "could not create runtime\n";
            return 2;
    }

    auto* inst = m_manager.get(name);
    if (!inst)
    {
        conn->write_buf = "internal error\n";
        return 2;
    }

    inst->mark_managed(exec_path);
    inst->set_runtime_manager(&m_manager);
    inst->set_event_loop(&m_loop);

    if (autostart)
    {
        if (!m_manager.start(name, m_loop))
        {
            conn->write_buf = "could not start managed runtime\n";
            m_manager.remove(name);
            return 2;
        }
    }

    if (m_persistence)
        m_persistence->save_runtime(inst);

    return 0;
}

int daemon_handler::cmd_attach(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 4)
    {
        conn->write_buf = "usage: attach <type> <name> <port> [--owner <name>]\n";
        return 1;
    }

    runtime_type type;
    if (!parse_runtime_type(pa.args[1], type))
    {
        conn->write_buf = std::string("unknown runtime type: ") + std::string(pa.args[1]) + "\n";
        return 1;
    }

    std::string_view name = pa.args[2];

    // Parse port
    uint16_t port = 0;
    {
        auto sv = pa.args[3];
        if (!socketley::parse_whole(sv, port) || port == 0)
        {
            conn->write_buf = "invalid port: " + std::string(sv) + "\n";
            return 1;
        }
    }

    // Parse optional flags (need --managed and --pid early for re-attach check)
    pid_t pid = 0;
    // Opened before the pid's owner is judged, so the process judged is the one held and later signalled.
    scoped_fd pidfd;
    std::string pid_identity;
    std::string owner_name;
    for (size_t i = 4; i < pa.count; ++i)
    {
        if (pa.args[i] == "--pid" && i + 1 < pa.count)
        {
            // Checked, like the port six lines up and unlike this call before
            // it: `--pid abc` left pid at 0 and was silently ignored, so a
            // mistyped pid produced a runtime the daemon could never stop.
            auto sv = pa.args[++i];
            auto [p, e] = std::from_chars(sv.data(), sv.data() + sv.size(), pid);
            if (e != std::errc{} || p != sv.data() + sv.size() || pid <= 0)
            {
                conn->write_buf = "invalid pid: " + std::string(sv) + "\n";
                return 1;
            }
            pidfd.reset(socketley::open_process(pid));
            pid_identity = socketley::process_identity(pid);
            if (!pidfd || pid_identity.empty())
            {
                conn->write_buf = "no process " + std::string(sv) + " to attach to\n";
                return 1;
            }
            if (const std::string msg = attach_pid_refusal(conn->fd, pid); !msg.empty())
            {
                conn->write_buf = msg;
                return 1;
            }
        }
        else if (pa.args[i] == "--managed")
        {
            // Consumed but not stored — re-attach is detected via existing->is_managed()
        }
        else if ((pa.args[i] == "--owner" || pa.args[i] == "-o") && i + 1 < pa.count)
        {
            // Checked, like the pid above: an unvalidated owner reached `ls`.
            owner_name = std::string(pa.args[++i]);
            if (!runtime_manager::valid_name(owner_name))
            {
                conn->write_buf = "invalid owner: " + owner_name + "\n";
                return 1;
            }
        }
        else
        {
            // The branch cmd_add's own loop has and this one did not: an
            // unknown flag, and --pid or --owner typed with nothing after it,
            // fell out of the chain and the command went on to exit 0 -- so
            // `attach server x 80 --pid` made a runtime with pid 0, which is
            // the very thing the --pid check above was added to prevent.
            const bool needs_value = pa.args[i] == "--pid"
                                  || pa.args[i] == "--owner" || pa.args[i] == "-o";
            conn->write_buf = std::string(pa.args[i])
                            + (needs_value ? " requires a value\n"
                                           : " is not an attach flag\n");
            return 1;
        }
    }

    // Check for name collision — allow re-attach of managed runtimes
    if (auto* existing = m_manager.get(name))
    {
        if (existing->is_managed() && existing->get_state() == runtime_running)
        {
            // Re-attach: update port/pid on existing managed runtime
            existing->set_port(port);
            if (pid > 0)
                existing->hold_process(pid, pidfd.release(), std::move(pid_identity));
            if (!owner_name.empty())
                existing->set_owner(owner_name);
            if (m_persistence)
                m_persistence->save_runtime(existing);
            return 0;
        }
        conn->write_buf = std::string("runtime already exists: ") + std::string(name) + "\n";
        return 1;
    }

    // The reason told apart from the outcome, the way cmd_create does it: a
    // name this daemon will not spell is bad input and exits 1, and exiting 2
    // for it told a script the daemon had broken.
    switch (m_manager.try_create(type, name))
    {
        case runtime_manager::create_result::ok:
            break;
        case runtime_manager::create_result::invalid_name:
            conn->write_buf = "invalid runtime name: " + std::string(name) + "\n";
            return 1;
        case runtime_manager::create_result::name_taken:
            conn->write_buf = "runtime already exists: " + std::string(name) + "\n";
            return 1;
        case runtime_manager::create_result::internal:
            conn->write_buf = "internal error: could not create runtime\n";
            return 2;
    }

    auto* inst = m_manager.get(name);
    if (!inst)
    {
        conn->write_buf = "internal error\n";
        return 2;
    }

    inst->set_port(port);
    inst->set_runtime_manager(&m_manager);
    inst->set_event_loop(&m_loop);

    // Apply parsed flags
    if (!owner_name.empty())
        inst->set_owner(owner_name);
    if (pid > 0)
        inst->hold_process(pid, pidfd.release(), std::move(pid_identity));

    // Mark as external — must come before start() so it skips io_uring setup
    inst->mark_external();

    if (!m_manager.start(name, m_loop))
    {
        conn->write_buf = "could not register external runtime\n";
        m_manager.remove(name);
        return 2;
    }

    if (m_persistence)
        m_persistence->save_runtime(inst);

    return 0;
}

void daemon_handler::start_deadline_timer()
{
    // Pending means the kernel already carries this request, and no child means nothing to read.
    if (m_deadline_pending || m_torn_down || !proxy_supervisor::any_watched())
        return;
    m_deadline_req = { this, nullptr, -1, 0, op_timeout };
    m_deadline_ts  = { 0, static_cast<long long>(deadline_slot::scan_ms) * 1000000LL };
    // A refused submission is retried by the health tick or the next fork, since the deadline is not the daemon's to lose.
    if (m_loop.submit_timeout(&m_deadline_ts, &m_deadline_req))
        m_deadline_pending = true;
}

void daemon_handler::start_health_timer()
{
    // m_health_pending means a completion is still owed on m_health_req, so
    // re-arming would hand the kernel a request it is already carrying one
    // for.
    if (m_health_pending || m_torn_down)
        return;
    m_health_req = { this, nullptr, -1, 0, op_timeout };
    m_health_ts = { 2, 0 };  // 2 seconds

    // Nothing re-arms this chain but its own completion, so a refused
    // submission stops both of the daemon's periodic duties, and the loss is
    // said out loud rather than found later as a leak.
    if (!m_loop.submit_timeout(&m_health_ts, &m_health_req))
    {
        LOG_ERROR("daemon health timer refused: managed runtimes are no longer "
                  "supervised and retired runtimes are no longer reaped");
        return;
    }
    m_health_pending = true;
}

void daemon_handler::publish_endpoints_to_workers(const endpoint_table& tbl)
{
    if (m_proxy_workers.empty())
        return;

    // Encoded once, sent to each: the table is the same for every worker, and
    // building it per child would make a membership change cost more the more
    // proxies are split out.
    std::vector<worker_proto::endpoint_wire> names;
    std::vector<worker_proto::endpoint_wire> groups;
    names.reserve(tbl.name_count());
    for (const auto& [name, ep] : tbl.names())
        names.push_back({name, ep.host, ep.port, ep.unix_paths});
    // A member's nodes travel with it, exactly as a name's do, because the
    // table decided who has them and this frame only carries the decision.
    for (const auto& [group, eps] : tbl.groups())
        for (const auto& ep : eps)
            groups.push_back({group, ep.host, ep.port, ep.unix_paths});

    // The declarations travel with the table, because a proxy in a worker
    // enforces what this frame says and cannot read the daemon's
    // endpoint_table object.
    worker_proto::route_decl_wire name_routes, group_routes;
    for (const auto& [n, rt] : tbl.name_routes())
        if (rt) name_routes.emplace_back(n, rt);
    for (const auto& [g, rt] : tbl.group_routes())
        if (rt) group_routes.emplace_back(g, rt);

    const std::string payload =
        worker_proto::encode_endpoints(names, groups, name_routes, group_routes);
    // Every shard, because a table that reached three of four workers leaves
    // the fourth refusing to start on a backend written as a name.
    for (auto& [_, shards] : m_proxy_workers)
        for (auto& sup : shards)
            sup->send_endpoints(payload);
}

// What runtimes there are, as the workers' replicas, built here because the
// manager knows what it holds and this class knows where the sockets are --
// event-loop thread only, because the connection count is a live walk for a
// local runtime.
void daemon_handler::refresh_runtime_map()
{
    std::vector<worker_proto::runtime_wire> rts;
    {
        std::shared_lock lock(m_manager.mutex);
        rts.reserve(m_manager.list().size());
        for (const auto& [name, inst] : m_manager.list())
        {
            worker_proto::runtime_wire w;
            w.name        = name;
            w.type        = type_to_string(inst->get_type());
            w.state       = static_cast<uint8_t>(inst->get_state());
            w.port        = inst->get_port();
            w.connections = static_cast<uint64_t>(inst->reported_connection_count());
            w.owner       = std::string(inst->get_owner());
            w.group       = std::string(inst->get_group());
            w.domains     = std::string(inst->own_domains());
            rts.push_back(std::move(w));
        }
    }

    // The rows that moved, because a worker that decodes and installs the whole map on every push costs each
    // create a pass over every runtime in every worker.
    std::vector<worker_proto::runtime_wire> upserts;
    std::vector<std::string> removed;
    std::unordered_set<std::string_view> present;
    present.reserve(rts.size());
    for (const auto& w : rts)
    {
        present.insert(w.name);
        const auto it = m_map_rows.find(w.name);
        if (it == m_map_rows.end() || !(it->second == w))
            upserts.push_back(w);
    }
    for (const auto& [name, _] : m_map_rows)
        if (!present.count(name))
            removed.push_back(name);
    if (m_map_gen != 0 && upserts.empty() && removed.empty())
        return;

    for (const auto& n : removed)
        m_map_rows.erase(n);
    for (const auto& w : upserts)
        m_map_rows.insert_or_assign(w.name, w);
    ++m_map_gen;
    m_map_delta = worker_proto::with_generation(m_map_gen, worker_proto::encode_runtime_map_delta(upserts, removed));
}

const std::string& daemon_handler::runtime_map_full()
{
    if (m_map_full_gen != m_map_gen)
    {
        std::vector<worker_proto::runtime_wire> rts;
        rts.reserve(m_map_rows.size());
        for (const auto& [_, w] : m_map_rows)
            rts.push_back(w);
        m_map_full     = worker_proto::with_generation(m_map_gen, worker_proto::encode_runtime_map(rts));
        m_map_full_gen = m_map_gen;
    }
    return m_map_full;
}

void daemon_handler::publish_runtime_map_to_workers()
{
    // Rides the map's pushes, which come at every change the map has and at each health tick.
    publish_runtime_events();
    if (m_proxy_workers.empty())
        return;

    // Built once for all of them, with each supervisor deciding from the generation whether it is news, so an
    // idle daemon's health tick costs one compare per worker.
    refresh_runtime_map();
    const std::function<const std::string&()> full = [this]() -> const std::string& { return runtime_map_full(); };
    for (auto& [_, shards] : m_proxy_workers)
        for (auto& sup : shards)
            sup->send_runtime_map(full, m_map_delta, m_map_gen);

    m_last_map_push = std::chrono::steady_clock::now();
}

// A worker sends one control frame per PUBLISH so the daemon can fan it out to
// the other workers and to whatever it is running in-process -- and when there
// is neither, that frame is three copies of the payload on its way to being
// dropped at MAX_BACKLOG.  Measured on a cache with fifty subscribers and
// nothing else running: 0.079 microseconds of worker per delivery against
// 0.063 with the frame suppressed, so a fifth of that worker was building
// frames for nobody.
//
// The answer is the daemon's to give because only it can see the other
// processes, and it is pushed rather than asked for, on the same tick as the
// runtime map: a worker that has never been told sends, so this frame only
// ever narrows what a process does on its own.
void daemon_handler::refresh_publish_interest()
{
    if (m_proxy_workers.empty())
        return;

    // A process without a Lua VM has nobody to give a publish to, so a sibling
    // shard of a cache with no script is not "somebody else" -- and counting
    // it as one sent every publish of a sharded cache through the daemon and
    // back out to N-1 workers that decoded it for nothing.
    bool                            daemon_side = false;
    size_t                          scripted_procs = 0;
    std::unordered_set<std::string, string_hash, string_equal> scripted;
    {
        std::shared_lock lock(m_manager.mutex);
        for (const auto& [n, inst] : m_manager.list())
        {
            // The same three tests dispatch_publish() applies, including the
            // out-of-process one: a placeholder loads the runtime's script and
            // so has a Lua VM, and counting it would keep every worker sending
            // to an interpreter that serves nothing.
            if (inst->get_state() == runtime_running && inst->lua() &&
                !inst->is_out_of_process())
                daemon_side = true;

            const auto wit = m_proxy_workers.find(n);
            if (wit != m_proxy_workers.end() && !inst->get_lua_script_path().empty())
            {
                scripted.insert(n);
                scripted_procs += wit->second.size();
            }
        }
    }

    // Per runtime rather than once for all, because a process with the only
    // script has nobody else while every other process has it.
    for (auto& [n, shards] : m_proxy_workers)
    {
        const size_t others   = scripted_procs - (scripted.count(n) ? 1 : 0);
        const bool   interest = daemon_side || others > 0;
        for (auto& sup : shards)
            sup->send_publish_interest(interest);
    }
}

// What the cluster looks like for the workers that cannot look, with an empty
// view sent as a withdrawal only once this daemon has ever had a cluster -- a
// never-clustered one sends nothing, keeping those four calls honestly
// refused.
std::string daemon_handler::build_cluster_view_payload()
{
    // Empty means there is nothing to say and nothing to withdraw, which is a
    // daemon that has never been in a cluster.
    if (!m_cluster && !m_cluster_view_pushed)
        return {};

    cluster_view view;
    if (m_cluster)
    {
        view.daemon_name = std::string(m_cluster->get_daemon_name());
        view.host        = std::string(m_cluster->get_cluster_addr());
        view.remote      = m_cluster->get_all_daemons();
    }
    return worker_proto::encode_cluster_view(view);
}

void daemon_handler::publish_cluster_view_to_workers()
{
    if (m_proxy_workers.empty())
        return;

    const std::string payload = build_cluster_view_payload();
    if (payload.empty())
        return;

    for (auto& [_, shards] : m_proxy_workers)
        for (auto& sup : shards)
            sup->send_cluster_view(payload);

    m_cluster_view_pushed = true;
}

// A connection count moves with traffic and nothing else announces it, so the
// map rides the stats cadence -- coalesced to one round per interval, because
// pushing per arrival is N frames to N children and sixteen workers would be
// 256 frames per 250 ms.
void daemon_handler::link_peers(proxy_supervisor* from, const std::string& target)
{
    // The measurement control, so the link and the relay differ in the route
    // alone rather than in the build -- the same switch the shard mesh has,
    // for the same reason.
    static const bool disabled = []
    {
        return socketley::settings::flag("SOCKETLEY_NO_PEER_LINKS", false);
    }();
    if (disabled)
        return;

    if (!from || !from->placeholder() || target.empty())
        return;

    const std::string origin(from->placeholder()->get_name());
    if (origin == target)
        return;

    // Here rather than at the two call sites, because a request and a routing
    // frame are two kinds of evidence for the same thing and one window has to
    // cover both.
    if (from->grant_suppressed(target))
        return;

    const auto mine = m_proxy_workers.find(origin);
    const auto theirs = m_proxy_workers.find(target);
    if (mine == m_proxy_workers.end() || theirs == m_proxy_workers.end() || theirs->second.empty())
        return;

    // A sharded origin gets one link PER SHARD, and the far side registers each
    // under `origin#k`.  N links under one bare name are N answers to one
    // question, which is why this used to refuse a sharded origin outright --
    // and the refusal cost every shard of every sharded runtime 10.49 us of
    // round trip and 10.75 us of CPU on every crossing, permanently.  The name
    // a worker registers is who is on the other end, and when that end is one
    // shard of N the name says which; the far side picks by conn_ref_shard().
    size_t my_shard = 0;
    bool   mine_found = false;
    for (size_t k = 0; k < mine->second.size(); ++k)
        if (mine->second[k].get() == from) { my_shard = k; mine_found = true; break; }
    if (!mine_found)
        return;   // not one of this name's workers; nothing to name it by

    const std::string back_name =
        mine->second.size() == 1 ? origin
                                 : origin + "#" + std::to_string(my_shard);

    // The answering side may be any number.  front() is shard 0, which is
    // where the daemon's own sink for the bare name points -- see the
    // request_sink_override in reconcile_proxy_workers -- and the worker there
    // answers a crossing the same way whether it arrived over a link or down
    // the control socket.  So this replaces the daemon's leg and changes
    // nothing about which process serves it.
    proxy_supervisor* to = theirs->second.front().get();
    if (!to || to == from)
        return;

    // The far side is asked too, because a target that has just been handed a
    // link is one whose end of this pair is already on its way -- asked under
    // the name it will register, so one shard's grant does not suppress
    // another's.
    if (to->grant_suppressed(back_name))
        return;

    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
    {
        LOG_WARN(("peer links: no socketpair for " + origin + " and " + target
                  + "; their crossings keep relaying").c_str());
        return;
    }

    // A half-delivered pair is not left half-delivered: closing both copies
    // gives whichever end did arrive an immediate EOF, so that worker's link
    // dies and it relays, rather than holding a socket nothing answers on.
    if (!from->grant_peer_link(target, sv[0]) || !to->grant_peer_link(back_name, sv[1]))
    {
        ::close(sv[0]);
        ::close(sv[1]);
        return;
    }

    // The daemon's copies go now: an end it still holds is an end whose peer
    // never sees EOF when the process on the other side of it exits.
    ::close(sv[0]);
    ::close(sv[1]);

    LOG_INFO(("peer links: " + back_name + " and " + target
              + " now cross directly").c_str());
}

void daemon_handler::on_worker_stats(const std::string& name)
{
    // First and outside the floor, because the placeholder holds the sum over
    // this runtime's shards and the frame that just arrived changed one of the
    // terms.
    aggregate_worker_stats(name);

    // Half the publish interval and strictly below it, because a floor equal
    // to the arrival period is one that ordinary jitter trips over.
    const auto now = std::chrono::steady_clock::now();
    if (now - m_last_map_push <
        std::chrono::milliseconds(worker_proto::stats_interval_ms / 2))
        return;

    publish_runtime_map_to_workers();
}

void daemon_handler::publish_to_workers(std::string_view cache_name,
                                        std::string_view channel,
                                        std::string_view message)
{
    if (m_proxy_workers.empty())
        return;

    // Encoded once for all of them, because a PUBLISH on a busy cache is a hot
    // path and the payload does not depend on which worker it goes to.
    const std::string payload = worker_proto::encode_publish(cache_name, channel, message);
    for (auto& [_, shards] : m_proxy_workers)
    for (auto& sup : shards)
    {
        // Everyone but whoever sent it up, excluded per process and not per
        // runtime, because a sibling shard is a separate interpreter that has
        // not run this publish.
        if (sup.get() == m_publish_origin)
            continue;
        sup->send_publish(payload);
    }
}

// One runtime and every shard of it, because the clients are spread across N
// processes by the kernel's own choice, answering true if any shard took it.
bool daemon_handler::deliver_to_worker(std::string_view name,
                                       std::string_view message,
                                       const proxy_supervisor* exclude)
{
    auto it = m_proxy_workers.find(std::string(name));
    if (it == m_proxy_workers.end())
        return false;

    bool any = false;
    for (auto& sup : it->second)
    {
        // Everyone but whoever sent it up and only when somebody did, excluded
        // per process, because excluding the whole shard set would deliver to
        // nobody at all.
        if (exclude && sup.get() == exclude)
            continue;
        if (sup->send_deliver(message))
            any = true;
    }
    return any;
}

void daemon_handler::on_worker_send_ref(proxy_supervisor* from,
                                        const conn_ref& ref,
                                        std::string_view message)
{
    if (!from)
        return;

    // Which runtime the asking shard belongs to, found by walking the map
    // rather than carried on the frame, because a field the worker filled in
    // would be a second answer to disagree with the daemon's.
    for (auto& [name, shards] : m_proxy_workers)
    {
        bool mine = false;
        for (const auto& sup : shards)
            if (sup.get() == from) { mine = true; break; }
        if (!mine)
            continue;

        const uint32_t target = conn_ref_shard(ref);
        if (target >= shards.size())
        {
            // A ref minted by a shard that has since been retired, which is
            // not an error because the connection went with the process.
            LOG_DEBUG("a send named a connection on a shard that is gone");
            return;
        }

        // The asking shard is not a legal target, so a frame that comes back
        // round is a build that has lost send_to_client's own check.
        if (shards[target].get() == from)
        {
            LOG_WARN("a shard asked the daemon to deliver to itself; dropped");
            return;
        }

        if (!shards[target]->send_deliver_ref(ref, message))
            LOG_WARN("could not reach the shard holding a routed connection");
        return;
    }
}

// A connection stays where it is and another runtime answers it, with the
// daemon in the path only because it holds the authoritative answer to where
// `to` is -- and a routed connection lands on shard 0 always, which is a
// limitation stated rather than a placement rule defended.
void daemon_handler::route_dispatch(std::string_view to, std::string_view frm,
                                    worker_proto::route_op op,
                                    const conn_ref& ref,
                                    std::string_view payload)
{
    // In this process and a real server rather than a placeholder standing in
    // for one, asked through local_server(), which is the single test.
    if (auto* srv = route_relay::local_server(&m_manager, to))
    {
        switch (op)
        {
            case worker_proto::route_op::open:
                // The one op that can be refused after it has been accepted at
                // this level, unwound as a `drop` back the way the ask came,
                // which is the same message the origin gets when the target
                // dies.
                if (srv->accept_routed(ref, frm) < 0)
                    route_dispatch(frm, to, worker_proto::route_op::drop, ref, {});
                break;
            case worker_proto::route_op::data:
                srv->deliver_routed(ref, payload);
                break;
            case worker_proto::route_op::close:
                srv->release_routed(ref);
                break;
            case worker_proto::route_op::write:
                if (!srv->write_to_ref(ref, payload))
                    LOG_DEBUG("a routed message named a connection its owner no "
                              "longer has");
                break;
            case worker_proto::route_op::drop:
                srv->drop_route(ref);
                break;
            case worker_proto::route_op::write_many:
            {
                std::vector<conn_ref> refs;
                std::string_view msg;
                if (worker_proto::decode_route_refs(payload, refs, msg))
                    for (const auto& r : refs)
                        srv->write_to_ref(r, msg);
                break;
            }
            case worker_proto::route_op::broadcast:
                srv->broadcast(payload);
                break;
            case worker_proto::route_op::forget:
                // Not reachable through post(), because forget() fans out
                // directly, but handled anyway so a worker sending it up is
                // served rather than dropped by a switch that looks complete.
                srv->forget_runtime(frm);
                break;
        }
        return;
    }

    auto it = m_proxy_workers.find(std::string(to));
    if (it == m_proxy_workers.end() || it->second.empty())
    {
        // The runtime went away between the ask and this frame, which for
        // teardown ops is the ordinary case, so debug rather than warn.
        LOG_DEBUG("a routing frame named a runtime the daemon no longer holds");
        return;
    }

    // A write or a drop is performed on the runtime that minted the ref, at the shard holding the connection, which
    // shard 0 is not for a ref another shard minted; a routed connection itself is on shard 0 of its target.
    auto& shards = it->second;
    if (op == worker_proto::route_op::write_many && shards.size() > 1)
    {
        std::vector<conn_ref> refs;
        std::string_view msg;
        if (!worker_proto::decode_route_refs(payload, refs, msg))
            return;
        std::vector<std::vector<conn_ref>> by_shard(shards.size());
        for (const auto& r : refs)
            if (conn_ref_shard(r) < shards.size())
                by_shard[conn_ref_shard(r)].push_back(r);
        for (size_t s = 0; s < shards.size(); ++s)
        {
            if (by_shard[s].empty() || !shards[s])
                continue;
            std::string part;
            worker_proto::put_route_refs(part, by_shard[s].data(), by_shard[s].size(), msg);
            if (!shards[s]->send_route(to, frm, op, ref, part))
                LOG_WARN("could not reach the worker holding a routed runtime");
        }
        return;
    }
    const bool at_ref = op == worker_proto::route_op::write || op == worker_proto::route_op::drop;
    const size_t at = at_ref ? conn_ref_shard(ref) : 0;
    if (at >= shards.size() || !shards[at])
    {
        LOG_DEBUG("a routing frame named a connection on a shard that is gone");
        return;
    }
    if (!shards[at]->send_route(to, frm, op, ref, payload))
        LOG_WARN("could not reach the worker holding a routed runtime");
}

void daemon_handler::post(std::string_view to, std::string_view frm,
                          worker_proto::route_op op, const conn_ref& ref,
                          std::string_view payload)
{
    route_dispatch(to, frm, op, ref, payload);
}

bool daemon_handler::open(std::string_view target, const conn_ref& ref,
                          std::string_view origin, std::string& err)
{
    if (!admit(target, err))
        return false;
    route_dispatch(target, origin, worker_proto::route_op::open, ref, {});
    return true;
}

void daemon_handler::note_worker_death(proxy_supervisor* dead)
{
    const runtime_instance* p = dead ? dead->placeholder() : nullptr;
    if (m_torn_down || !p)
        return;
    if (!route_death_pending(p->get_name()))
        m_route_deaths.emplace_back(p->get_name());
    // Not here: forget() runs on_disconnect, and this is inside the wait or the tick that reaped the child.
    if (m_death_defer_armed)
        return;
    m_death_defer_req   = {this, nullptr, -1, 0, op_nop};
    m_death_defer_armed = m_loop.submit_nop(&m_death_defer_req);
}

void daemon_handler::serve_route_deaths()
{
    std::vector<std::string> batch;
    batch.swap(m_route_deaths);
    for (const auto& n : batch)
        route_relay::forget(&m_manager, n);
}

bool daemon_handler::route_death_pending(std::string_view name) const
{
    return std::find(m_route_deaths.begin(), m_route_deaths.end(), name) != m_route_deaths.end();
}

bool daemon_handler::admit(std::string_view target, std::string& err)
{
    // A route opened before a dead worker's routes are forgotten would be forgotten with them, on one side alone.
    if (route_death_pending(target))
    {
        err = "\"" + std::string(target) + "\" is not running";
        return false;
    }
    // Reached only when the target is not in this process, so the daemon
    // decides from the map -- and the three refusals are worded exactly as the
    // in-process path words them, because a script must not be able to tell
    // which path it took.
    auto* rt = m_manager.get(target);
    if (!rt)
    {
        err = "there is no runtime called \"" + std::string(target) + "\"";
        return false;
    }
    if (rt->get_type() != runtime_server)
    {
        err = "\"" + std::string(target) + "\" is not a server";
        return false;
    }
    if (rt->get_state() != runtime_running)
    {
        err = "\"" + std::string(target) + "\" is not running";
        return false;
    }
    return true;
}

void daemon_handler::forget(std::string_view gone)
{
    // Everyone but the runtime that is leaving, as a fan-out rather than a
    // lookup because a table of who routed to whom would be a third place a
    // route is recorded -- collected first, since release_routed runs a
    // script's on_disconnect.
    std::vector<std::string> local;
    {
        std::shared_lock lock(m_manager.mutex);
        for (const auto& entry : m_manager.list())
            if (entry.first != gone)
                local.push_back(entry.first);
    }
    for (const auto& name : local)
        if (auto* srv = route_relay::local_server(&m_manager, name))
            srv->forget_runtime(gone);

    for (auto& [name, shards] : m_proxy_workers)
    {
        if (name == gone)
            continue;
        // Every shard and not the first, because routing out of a runtime is
        // done by whichever shard holds the connection.
        for (auto& sup : shards)
            if (sup && !sup->send_route(name, gone,
                                        worker_proto::route_op::forget,
                                        conn_ref{}, {}))
                LOG_DEBUG("could not tell a worker that a routed runtime went "
                          "away; it is stopping too");
    }
}

void daemon_handler::on_worker_route(proxy_supervisor* from, std::string_view to,
                                     std::string_view frm,
                                     worker_proto::route_op op,
                                     const conn_ref& ref,
                                     std::string_view payload)
{
    if (!from)
        return;

    // `frm` is checked against what this supervisor stands for rather than
    // trusted, or the target's on_connect reports the wrong origin and
    // owner_send writes into a runtime the connection never came from.
    const auto* ph = from->placeholder();
    if (!ph || ph->get_name() != frm)
    {
        LOG_WARN("a worker sent a routing frame naming a runtime that is not "
                 "its own; dropped");
        return;
    }

    route_dispatch(to, frm, op, ref, payload);

    // The same evidence a carried request gives: this daemon just moved bytes
    // between two processes that could have moved them themselves.  A
    // broadcast is excluded because it names no runtime to be linked to.
    if (op != worker_proto::route_op::broadcast &&
        op != worker_proto::route_op::forget && !to.empty())
        link_peers(from, std::string(to));
}

// socketley.create/.start/.stop/.remove asked by a script in a worker,
// recorded here and served a turn later rather than where they arrive.
void daemon_handler::queue_series_pull(proxy_supervisor* from, std::string payload)
{
    const runtime_instance* p = from ? from->placeholder() : nullptr;
    if (m_torn_down || !p)
        return;
    m_series_queue.push_back({std::string(p->get_name()), from->shard_index(), std::move(payload)});
    if (m_series_defer_armed)
        return;
    m_series_defer_req = {this, nullptr, -1, 0, op_nop};
    m_series_defer_armed = m_loop.submit_nop(&m_series_defer_req);
    // Unanswered, the pull is taken as lost by the worker, which asks for everything next time.
    if (!m_series_defer_armed)
        m_series_queue.clear();
}

void daemon_handler::serve_series_pulls()
{
    std::vector<pending_series_pull> batch;
    batch.swap(m_series_queue);
    if (!m_series_walk)
        m_series_walk = std::make_unique<series_walk>(m_manager);
    for (auto& q : batch)
    {
        const auto it = m_proxy_workers.find(q.runtime);
        if (it == m_proxy_workers.end() || it->second.size() <= q.shard || !it->second[q.shard])
            continue;
        proxy_supervisor* sup = it->second[q.shard].get();
        std::shared_ptr<void>& state = sup->series_state();
        const std::string frame = m_series_walk->answer(state, q.payload);
        // A frame the socket would not take leaves the worker behind what this side thinks it has, so both start over.
        if (!frame.empty() && !sup->send_series_feed(frame))
            state.reset();
    }
}

void daemon_handler::queue_map_request(uint64_t ticket, int reply_fd,
                                       std::string op, std::string name,
                                       std::string config, std::string asker)
{
    // A daemon on its way down will not come back round, so a parked request
    // would be answered by nothing and the worker would wait out its whole
    // deadline for silence.
    if (m_torn_down)
    {
        proxy_supervisor::answer_map_request(reply_fd, ticket, false,
                                             "the daemon is shutting down");
        if (reply_fd >= 0) ::close(reply_fd);
        return;
    }

    m_map_queue.push_back({ticket, reply_fd, std::move(op), std::move(name), std::move(asker),
                           std::move(config)});

    // Inside a wait for a worker, served here rather than deferred, because
    // the loop is not coming back and what it waits for is the script blocked
    // on this answer.
    if (m_worker_wait_depth > 0)
    {
        serve_map_requests();
        return;
    }

    // One nop for the whole queue, not one per request: the completion serves
    // everything waiting, and a second arm would come back to an empty list.
    if (m_map_defer_armed)
        return;

    m_map_defer_req   = { this, nullptr, -1, 0, op_nop };
    m_map_defer_armed = m_loop.submit_nop(&m_map_defer_req);

    if (!m_map_defer_armed)
    {
        // The ring would not take the nop, so the requests are refused rather
        // than served: a false with a reason is recoverable and a freed
        // supervisor is not.
        LOG_ERROR("daemon: could not defer a worker's map request; refusing it");
        for (auto& q : m_map_queue)
        {
            proxy_supervisor::answer_map_request(
                q.reply_fd, q.ticket, false,
                "the daemon could not schedule the request");
            if (q.reply_fd >= 0) ::close(q.reply_fd);
        }
        m_map_queue.clear();
    }
}

void daemon_handler::serve_map_requests()
{
    // Taken by value first, because serving one of these can create a runtime
    // whose script calls straight back and appends to the vector this loop
    // would be holding an iterator into.
    std::vector<pending_map_request> batch;
    batch.swap(m_map_queue);

    for (auto& q : batch)
    {
        std::string err;
        bool parked = false;
        // The asker's own death not yet forgotten: the route it asks for would be released at its target with the old ones.
        const bool stale = q.op == "route" && route_death_pending(q.asker);
        if (stale)
            err = "\"" + q.asker + "\" is not running";
        const bool ok = !stale && serve_map_request(q.op, q.name, q.config, err, parked);
        if (parked)
        {
            m_deferred_starts.push_back({{q.name}, [this, ticket = q.ticket, reply_fd = q.reply_fd,
                                                    name = q.name](bool abandoned)
            {
                std::string why = "the daemon is shutting down";
                const bool up = !abandoned && map_started(name, why);
                proxy_supervisor::answer_map_request(reply_fd, ticket, up, why);
                if (reply_fd >= 0)
                    ::close(reply_fd);
            }});
            continue;
        }

        proxy_supervisor::answer_map_request(q.reply_fd, q.ticket, ok, err);
        if (q.reply_fd >= 0)
            ::close(q.reply_fd);
    }
}

// One of the four, against the map this process holds.
//
// ─── WHAT THIS IS AND IS NOT A COPY OF ──────────────────────────────────────
// The in-daemon socketley.create/.start/.stop/.remove reached from a different
// direction, parsing nothing because a runtime_config crosses -- and
// duplicating cmd_start's order in three lines each, since sharing it would
// mean inventing an ipc_connection and a parsed_args here.
bool daemon_handler::serve_map_request(const std::string& op,
                                       const std::string& name,
                                       const std::string& config,
                                       std::string& err, bool& parked)
{
    const uint32_t h = fnv1a(op.c_str());

    // ── create ─────────────────────────────────────────────────────────────
    if (h == fnv1a("create"))
    {
        runtime_config    cfg;
        state_persistence parser{std::filesystem::path{}};   // parser only
        if (!parser.parse_json_string(config, cfg))
        {
            err = "the configuration could not be read by the daemon";
            return false;
        }

        // The name on the wire wins over the one in the config, which is what
        // stops a future field deciding it by accident.
        cfg.name = name;

        // Refused before the fallback below it can act, because str_to_type
        // answers runtime_server for a name it cannot resolve and a script's
        // typo must not build a server.
        if (!cfg.type_name.empty() && cfg.type_name != type_to_string(cfg.type))
        {
            err = "\"" + cfg.type_name + "\" is not a runtime type this daemon knows";
            return false;
        }

        // A map-created runtime runs where this handler runs, and a registered
        // type has nothing to run here -- its behaviour is a worker binary.
        if (type_registry::is_registered(cfg.type))
        {
            err = "\"" + cfg.type_name + "\" is a registered type, which a "
                  "script cannot create";
            return false;
        }

        switch (m_manager.try_create(cfg.type, name))
        {
            case runtime_manager::create_result::ok:
                break;
            case runtime_manager::create_result::invalid_name:
                err = "\"" + name + "\" is not a usable runtime name";
                return false;
            case runtime_manager::create_result::name_taken:
                err = "a runtime called \"" + name + "\" already exists";
                return false;
            case runtime_manager::create_result::internal:
                err = "the runtime could not be built";
                return false;
        }

        auto* inst = m_manager.get(name);
        if (!inst)
        {
            err = "the runtime could not be built";
            return false;
        }

        inst->set_runtime_manager(&m_manager);
        inst->set_event_loop(&m_loop);
        inst->set_owner(cfg.owner);

        // The runtime this builds runs in the daemon as it always has,
        // deliberately, because making the same three lines of Lua build a
        // different thing depending on which process ran them is the property
        // this work exists to remove. A sync, an idp, a db and an mqtt broker
        // are the exceptions: their work is done on a worker's own loop, which
        // only a worker turns.
        if (cfg.type == runtime_sync || cfg.type == runtime_idp || cfg.type == runtime_db ||
            cfg.type == runtime_mqtt || cfg.type == runtime_mail || cfg.type == runtime_tunnel ||
            cfg.type == runtime_metrics || cfg.type == runtime_mcp || cfg.type == runtime_web ||
            cfg.type == runtime_stream || cfg.type == runtime_search || cfg.type == runtime_mesh ||
            cfg.type == runtime_sql || cfg.type == runtime_shield)
            inst->mark_out_of_process();
        inst->set_lua_created(true);
        inst->set_child_policy(
            cfg.child_policy == 1 ? runtime_instance::child_policy::remove
                                  : runtime_instance::child_policy::stop);

        apply_common_config(*inst, cfg);
        apply_typed_config(*inst, cfg);

        // The script, and the same unwind the in-daemon path takes, because a
        // runtime with no callbacks is indistinguishable from a working one
        // until traffic arrives.
        if (!cfg.lua_script.empty() && !inst->load_lua_script(cfg.lua_script))
        {
            m_manager.remove(name);
            err = "could not load " + cfg.lua_script;
            return false;
        }

        // was_running is how the config carries the table's `start = true`;
        // see the encode side in lua_context.
        std::string refusal;
        if (cfg.was_running && !m_manager.start(name, m_loop, &refusal))
        {
            m_manager.remove(name);
            err = refusal.empty() ? "start = true, and it could not be started"
                                  : refusal;
            return false;
        }

        return true;
    }

    // ── route ──────────────────────────────────────────────────────────────
    // The fifth op is not a map mutation and is on this socket because this
    // socket is what a worker can block on, answered by admit() so an
    // in-daemon script and a worker script cannot drift apart in what they
    // refuse -- and the verdict only, because the open frame itself travels
    // with the connection's other frames, or the first of them overtakes it.
    if (h == fnv1a("route"))
        return admit(name, err);

    // Word for word what the daemon's own bindings answer, because a script
    // must not be able to tell which side of the boundary it is on from the
    // text of a refusal, and these are made against the map itself rather than
    // a replica.
    auto* inst = m_manager.get(name);
    if (!inst)
    {
        err = "there is no runtime called \"" + name + "\"";
        return false;
    }

    // ── start ──────────────────────────────────────────────────────────────
    if (h == fnv1a("start"))
    {
        if (inst->get_state() == runtime_running)
        {
            err = "\"" + name + "\" is already running";
            return false;
        }
        if (inst->get_state() == runtime_failed)
        {
            err = "\"" + name + "\" is failed, and a failed runtime cannot be "
                  "started again — remove it and create it anew";
            return false;
        }

        if (std::string msg = instance_tls_refusal(inst); !msg.empty())
        {
            err = msg;
            return false;
        }
        if (std::string msg = instance_shards_refusal(inst); !msg.empty())
        {
            err = msg;
            return false;
        }

        std::string refusal;
        if (!m_manager.start(name, m_loop, &refusal))
        {
            err = refusal.empty() ? "\"" + name + "\" could not be started"
                                  : refusal;
            return false;
        }
        if (m_persistence)
            m_persistence->set_was_running(name, true);

        // A runtime that lives in a worker is not serving until its child is,
        // and this is the whole reason the call waits at all: reporting the
        // fork rather than the listener is the defect cmd_start was fixed for.
        reconcile_proxy_workers();
        if (m_spawn_waiting.contains(name))
        {
            parked = true;
            return true;
        }
        return map_started(name, err);
    }

    // ── stop ───────────────────────────────────────────────────────────────
    if (h == fnv1a("stop"))
    {
        if (inst->get_state() != runtime_running)
        {
            err = "\"" + name + "\" is "
                + std::string(state_json(inst->get_state()))
                + ", not running";
            return false;
        }

        if (!m_manager.stop(name, m_loop))
        {
            err = "\"" + name + "\" could not be stopped";
            return false;
        }
        if (m_persistence)
            m_persistence->set_was_running(name, false);

        // Before returning, for the reason cmd_stop gives: `stop` has to mean
        // the port is free by the time the caller sees the answer.
        reconcile_proxy_workers();
        return true;
    }

    // ── remove ─────────────────────────────────────────────────────────────
    if (h == fnv1a("remove"))
    {
        if (inst->get_state() == runtime_running)
            m_manager.stop(name, m_loop);

        // Before the instance leaves the map, for the reason cmd_remove gives:
        // the supervisor holds a pointer to the placeholder, and that pointer
        // has to be dropped while the object it names is still there.
        reconcile_proxy_workers();

        if (!m_manager.remove(name))
        {
            err = "\"" + name + "\" could not be removed";
            return false;
        }
        if (m_persistence)
            m_persistence->remove_runtime(name);
        return true;
    }

    err = "the daemon does not know the map call \"" + op + "\"";
    return false;
}

bool daemon_handler::map_started(const std::string& name, std::string& err)
{
    // Looked up again, since a parked start is answered on a later turn than the one that started it.
    if (auto* inst = m_manager.get(name); inst && inst->is_out_of_process())
    {
        std::string wmsg;
        const auto  deadline = std::chrono::steady_clock::now() + worker_startup_bound;
        if (await_worker_startup(name, wmsg, deadline) != 0)
        {
            err = wmsg.empty() ? "the worker did not come up" : wmsg;
            return false;
        }
    }

    // The runtime is up and its script's set-up may not be, reported as a
    // failure exactly as cmd_start reports it.
    if (std::string why = on_start_error(name); !why.empty())
    {
        err = why;
        return false;
    }
    return true;
}

void daemon_handler::on_worker_publish(proxy_supervisor* from,
                                       std::string_view cache_name,
                                       std::string_view channel,
                                       std::string_view message)
{
    // Saved and restored rather than cleared: dispatch_publish() runs Lua, a
    // subscriber may PUBLISH again, and the inner fan-out must not lose the
    // outer one's origin on its way back out.
    proxy_supervisor* const prev = m_publish_origin;
    m_publish_origin = from;
    m_manager.dispatch_publish(cache_name, channel, message);
    m_publish_origin = prev;
}

void daemon_handler::fresh_figures(const std::vector<std::string>& names, std::unordered_map<std::string, int64_t>& ages)
{
    using clock = std::chrono::steady_clock;
    const auto deadline = clock::now() + std::chrono::milliseconds(100);
    const worker_wait_scope waiting{m_worker_wait_depth};
    const auto stale = [&](const std::string& name, const proxy_supervisor& sup) {
        const int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - sup.figures_at()).count();
        int64_t& age = ages[name];
        age = std::max(age, std::max<int64_t>(ms, 1));
    };
    struct asked
    {
        std::string name;
        size_t      shard;
        uint64_t    ticket;
    };
    std::vector<asked> out;
    for (const std::string& name : names)
    {
        const auto* inst = m_manager.get(name);
        const auto it = m_proxy_workers.find(name);
        if (!inst || inst->get_state() != runtime_running || it == m_proxy_workers.end())
            continue;
        for (size_t k = 0; k < it->second.size(); ++k)
        {
            proxy_supervisor* sup = it->second[k].get();
            if (!sup)
                continue;
            const uint64_t ticket = proxy_supervisor::direct_ticket_bit | ++m_direct_ticket_seq;
            // A child a command already waits for, or one that takes no frame, is read from its copy.
            if (sup->direct_pending() || !sup->send_direct(ticket, worker_proto::figures_request))
                stale(name, *sup);
            else
                out.push_back({name, k, ticket});
        }
    }
    for (const asked& a : out)
    {
        // Found again each time: a wait drains the other children, and a drain may retire one.
        const auto it = m_proxy_workers.find(a.name);
        if (it == m_proxy_workers.end() || it->second.size() <= a.shard || !it->second[a.shard])
            continue;
        proxy_supervisor* sup = it->second[a.shard].get();
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock::now());
        uint8_t st = 0;
        std::string reply;
        if (sup->await_direct(a.ticket, std::max(left, std::chrono::milliseconds(0)), st, reply))
            sup->figures_confirmed();
        else
            stale(a.name, *sup);
    }
    poll_proxy_workers();
}

void daemon_handler::poll_proxy_workers()
{
    // Nothing may hold into the map across a poll(), because a publish runs
    // subscribe callbacks that may remove a runtime and erase from
    // m_proxy_workers -- so the names are copied and every element re-found
    // between drains.
    std::vector<std::string> names;
    names.reserve(m_proxy_workers.size());
    for (const auto& [name, _] : m_proxy_workers)
        names.push_back(name);

    for (const auto& name : names)
    {
        size_t k = 0;
        for (;;)
        {
            auto it = m_proxy_workers.find(name);
            if (it == m_proxy_workers.end() || k >= it->second.size())
                break;
            it->second[k]->poll();
            ++k;
        }

        // Once per runtime after its whole shard set has been drained, because
        // the placeholder holds the sum and writing it half-way would publish
        // a total that never existed.
        aggregate_worker_stats(name);
    }
}

// One runtime's figures out of N processes', which is the fallback for a
// runtime whose memfd region could not be created and still where the detail
// text is assembled -- with a shard that has not published contributing
// nothing rather than zeros.
void daemon_handler::aggregate_worker_stats(const std::string& name)
{
    auto it = m_proxy_workers.find(name);
    if (it == m_proxy_workers.end())
        return;

    auto* inst = m_manager.get(name);
    if (!inst)
        return;

    shard_stats::figures sum;
    bool     any        = false;
    std::string detail;

    const auto rit = m_shard_regions.find(name);
    const shard_stats::shard_table* region =
        (rit != m_shard_regions.end() && rit->second.mapped()) ? &rit->second : nullptr;

    for (const auto& sup : it->second)
    {
        const auto& s = sup->last_stats();
        if (!s.seen)
            continue;

        any  = true;
        sum += s.f;

        // One shard's detail text passes through unchanged and several are
        // labelled, with each shard's own figures under `shard_` names,
        // because how the work is spread is a question the sum cannot answer.
        const size_t idx = static_cast<size_t>(&sup - it->second.data());
        if (it->second.size() > 1)
        {
            const shard_stats::figures sf = region ? region->at(static_cast<uint32_t>(idx)) : s.f;
            detail += "[shard " + std::to_string(idx) + "]\n";
            socketley::stats_text::put(detail, "shard_connections", sf.active_connections);
            socketley::stats_text::put(detail, "shard_total_connections", sf.total_connections);
            socketley::stats_text::put(detail, "shard_total_messages", sf.total_messages);
            socketley::stats_text::put(detail, "shard_bytes_in", sf.bytes_in);
            socketley::stats_text::put(detail, "shard_bytes_out", sf.bytes_out);
        }
        detail += s.detail;
    }

    if (!any)
    {
        inst->forget_worker_stats();
        return;
    }

    inst->m_stat_total_connections.store(sum.total_connections, std::memory_order_relaxed);
    inst->m_stat_total_messages.store(sum.total_messages, std::memory_order_relaxed);
    inst->m_stat_bytes_in.store(sum.bytes_in, std::memory_order_relaxed);
    inst->m_stat_bytes_out.store(sum.bytes_out, std::memory_order_relaxed);

    // Where an in-process runtime's would be, so stat_detail_snapshot() — which
    // the metrics endpoint already calls — is answered identically whichever
    // side the runtime is running on, and whether it is one process or four.
    inst->set_worker_stats(std::move(detail), sum.active_connections);
}

void daemon_handler::reconcile_proxy_workers()
{
    // Before a worker of a name is forked again, so a broker made again under it never reads the old one's state.
    forget_settled_snapshots();
    // What the map says should be running out of process and how many
    // processes each wants, because the count is part of what is being
    // reconciled and not just the presence.
    std::vector<std::pair<std::string, size_t>> wanted;
    {
        std::shared_lock lock(m_manager.mutex);
        for (const auto& [name, inst] : m_manager.list())
        {
            // The supervisor does not care what kind of runtime it is
            // supervising, and none of what it does reads the type.
            if (!inst->is_out_of_process())
                continue;
            if (inst->get_state() == runtime_running)
                wanted.emplace_back(name, static_cast<size_t>(inst->get_shards()));
        }
    }

    // Retire one shard without destroying it, because the erase used to run
    // the destructor while a cancelled poll's completion was still on its way
    // -- and runtimes losing their whole shard set are told to forget their
    // routes after the loops, since forget() runs on_disconnect and a script
    // may reconcile again.
    std::vector<std::string> retired_names;

    const auto retire_one = [this](std::unique_ptr<proxy_supervisor> sup)
    {
        // Read before shutdown(), which is the last moment the placeholder is
        // certainly this supervisor's runtime.
        const auto* ph = sup->placeholder();
        // A cache writing its dump and a broker its last snapshot take as long as what they hold.
        const bool dumps = ph && ((ph->get_type() == runtime_cache &&
                                   !static_cast<const cache_instance*>(ph)->get_persistent().empty()) ||
                                  (ph->get_type() == runtime_mqtt &&
                                   !static_cast<const mqtt_instance*>(ph)->get_persistent().empty()));
        // A stream node of a cluster may stay until its own leave is committed (socketley::hold_exit).
        const bool leaves = ph && ph->get_type() == runtime_stream &&
            !static_cast<const stream_instance*>(ph)->get_nodes().empty();
        const std::string runtime = ph ? std::string(ph->get_name()) : std::string{};
        sup->shutdown();
        // shutdown() reaps only a child that was already gone, so this is the
        // last moment anything knows the pid.
        if (sup->stop_status() >= 0)
            report_stop_exit(runtime, sup->shard_index(), sup->stop_status(), false, true);
        if (const pid_t p = sup->release_pid(); p > 0)
        {
            m_orphan_workers.push_back({p, std::chrono::steady_clock::now(), false,
                std::chrono::seconds(dumps    ? socketley::dump_exit_bound_sec
                                     : leaves ? socketley::leave_exit_bound_sec
                                              : 5), runtime,
                sup->shard_index()});
            watch_exit(p);
        }
        else
            clear_clients_block(runtime, sup->shard_index());

        const uint32_t tok = sup->retire();
        m_retired_handlers.push_back({std::move(sup), tok});
    };

    // Children whose runtime has gone, and surplus shards, taken down before
    // anything is started so a rename that reuses a port does not have two
    // children bound to it.
    for (auto it = m_proxy_workers.begin(); it != m_proxy_workers.end();)
    {
        const auto w = std::find_if(wanted.begin(), wanted.end(),
                                    [&](const auto& p) { return p.first == it->first; });

        // A wanted name whose every child has been reaped is a runtime being
        // started out of `failed`: check_liveness() zeroes the pid of a child
        // it did not restart, and nothing else leaves a full set dead while the
        // placeholder asks to run.  Their entries have to go before the spawn
        // loop below, which counts supervisors and not children and would find
        // the set complete and fork nothing.
        const bool all_reaped =
            w != wanted.end() && !it->second.empty() &&
            std::none_of(it->second.begin(), it->second.end(),
                         [](const auto& sup) { return sup->is_alive(); });

        // A set asked for more shards than it has outlived a stop no reconcile
        // followed, since the count cannot be edited while running, and its
        // survivors map a client list sized for the old count, so it is forked
        // again whole.
        const bool must_grow = w != wanted.end() && !it->second.empty() &&
                               it->second.size() < w->second;

        if (w == wanted.end() || all_reaped || must_grow)
        {
            // Recorded before the retire, because retire() nulls the
            // supervisor's placeholder pointer and this is a name the map is
            // about to stop holding either way.
            retired_names.push_back(it->first);
            for (auto& sup : it->second)
                retire_one(std::move(sup));
            // The region goes with the last shard, and the placeholder's own
            // duplicated reader is closed first, or the runtime would go on
            // answering `stats` out of a table no process writes any more.
            if (auto* inst = m_manager.get(it->first))
            {
                // Exclusively, and not under the shared lock this function
                // takes further up: the metrics thread reads this same region
                // in worker_figures() -> sum() while holding a SHARED lock,
                // and two shared holders exclude nothing.  sum() null-checks
                // the mapping once and then loads from it N times, so an unmap
                // landing in between is a SIGSEGV in the daemon on a thread
                // that was only being asked for a number.
                //
                // get() takes the shared lock itself, so the name is resolved
                // first and the exclusive lock covers the unmap alone -- the
                // mutex is not recursive.
                std::unique_lock stats_lock(m_manager.mutex);
                inst->shard_stats_table().close();
            }
            m_shard_regions.erase(it->first);
            m_shard_client_regions.erase(it->first);
            m_shared_regions.erase(it->first);
            it = m_proxy_workers.erase(it);
            continue;
        }

        // Wanted with fewer processes than it has, retired from the back so
        // the surviving shards keep the index `stats` labels their detail text
        // with.
        while (it->second.size() > w->second)
        {
            retire_one(std::move(it->second.back()));
            it->second.pop_back();
        }

        // The surviving shards must stop counting the ones that just went,
        // because a retired shard publishes nothing and its last figure would
        // sit in the sum forever.
        if (const auto r = m_shard_regions.find(it->first); r != m_shard_regions.end())
            r->second.set_shard_count(static_cast<uint32_t>(w->second));

        // The client list is sized from the shard count, so a retired shard's
        // block is cleared instead of the region being resized -- by
        // clear_clients_block() once its worker has exited, because until then
        // that worker still accepts and closes and is the block's writer.

        ++it;
    }

    // Children that should exist and do not — including the second, third and
    // fourth process of a runtime that already has its first.
    m_spawn_waiting.clear();
    for (const auto& [name, want_count] : wanted)
    {
        auto& shards = m_proxy_workers[name];
        if (shards.size() >= want_count)
            continue;

        // Every runtime type holds its ports, unix paths and files until its process exits, so a retired worker of
        // this runtime still running holds back the fork, which its exit watch or the health tick resumes.
        if (predecessor_running(name))
        {
            m_spawn_waiting.insert(name);
            if (shards.empty())
                m_proxy_workers.erase(name);
            continue;
        }

        auto* inst = m_manager.get(name);
        if (!inst)
        {
            if (shards.empty())
                m_proxy_workers.erase(name);
            continue;
        }

        runtime_config cfg;
        if (m_persistence)
            cfg = m_persistence->read_from_instance(inst);
        else
        {
            if (shards.empty())
                m_proxy_workers.erase(name);
            continue;   // nothing to describe the runtime with
        }

        // The nodes beside this runtime's port, one per shard, decided here
        // because this is the one place that knows both the configuration and
        // this daemon's own socket -- set on the placeholder, since
        // publish_endpoints reads them off it, and each shard's own one put
        // in its frame below.
        //
        // Derived from the daemon socket, so two daemons never name one node,
        // and the directory they go in is 0700: only this user can put
        // anything there, and this user can already reach the port.
        std::vector<std::string> nodes;
        {
            static const std::string dsock =
                socketley_paths::resolve().socket_path.string();

            // The shard count is want_count and not a second get_shards(),
            // because the decision and the number of paths it produces have to
            // come from one read.
            if (socketley::unix_sock::wants_companion(inst->get_type(),
                                                      inst->get_port(),
                                                      inst->get_listen_path(),
                                                      inst->get_tls(),
                                                      inst->is_udp(),
                                                      static_cast<uint32_t>(want_count)))
            {
                nodes = socketley::unix_sock::companion_paths(
                    dsock, name, static_cast<uint32_t>(want_count));

                // Secured here and not in the worker, because publishing a path
                // and binding it are two decisions and only one of them can be
                // the one that fails: a path published into a directory this
                // daemon does not own is a path a stranger can be serving.
                if (!nodes.empty() &&
                    !socketley::unix_sock::secure_node_dir(
                        socketley::unix_sock::node_dir_of(nodes.front())))
                {
                    static bool said = false;
                    if (!said)
                    {
                        said = true;
                        LOG_WARN(("companion nodes are off: "
                                  + socketley::unix_sock::node_dir_of(nodes.front())
                                  + " is not a directory this daemon owns with "
                                    "nothing but owner access").c_str());
                    }
                    nodes.clear();
                }
            }
            inst->set_companion_paths(nodes);
        }

        // The shards forked in this pass, so `start` can be sent to all of
        // them after the endpoint table has been published once.
        std::vector<proxy_supervisor*> forked;

        // The shared table this runtime's shards publish into, made before the
        // first fork and kept for the life of the runtime, and not fatal when
        // it cannot be made -- the fallback is each shard answering for
        // itself.
        int shard_fd   = -1;
        int clients_fd = -1;
        {
            auto& region = m_shard_regions[name];
            if (!region.mapped())
            {
                if (!region.create(static_cast<uint32_t>(want_count)))
                    LOG_WARN(("could not create the shared figures table for "
                              + name
                              + "; its figures will come from the frames it"
                                " pushes instead").c_str());
            }
            else
            {
                // Growing: the shards that already exist keep their slots and
                // their published figures, and the new ones get slots that were
                // out of range a moment ago.
                region.set_shard_count(static_cast<uint32_t>(want_count));
            }
            shard_fd = region.fd();

            // ── And the daemon's own way in ─────────────────────────────────
            // The placeholder gets a reader's mapping of the same region,
            // attached once, so every reader that asks it for figures loads
            // them at the moment it is called.
            // The metrics thread sums the mapping under a shared lock, so it is put in place under the exclusive one,
            // as close() takes it down.
            std::unique_lock stats_lock(m_manager.mutex);
            if (!inst->shard_stats_table().mapped() && region.mapped())
                if (!inst->shard_stats_table().attach_reader(shard_fd))
                    LOG_WARN(("could not attach to the shared figures table for "
                              + name
                              + "; its figures will come from the frames it"
                                " pushes instead").c_str());
        }
        if (want_count > 1)
        {
            // And the client list, on the same lifetime and the same failure
            // policy: each shard answering self.clients() with its own
            // connections is not an outage.
            auto& creg = m_shard_client_regions[name];
            if (!creg.mapped())
            {
                if (!creg.create(static_cast<uint32_t>(want_count)))
                    LOG_WARN(("could not create the shared client list for "
                              + name
                              + "; each shard will list only its own").c_str());
            }
            else if (creg.count() != want_count)
            {
                // Width is fixed at creation, and a set that grows was retired
                // whole above, so no running shard still maps the old region.
                if (!creg.create(static_cast<uint32_t>(want_count)))
                    LOG_WARN(("could not resize the shared client list for "
                              + name).c_str());
            }
            clients_fd = creg.fd();
        }

        // And the region its type asks its shards to share, one process or many, remade only when it is not there or
        // the size the type now asks for differs and no shard still holds it (a supervisor keeps the number to place it
        // in a replacement); not fatal either, since each shard then keeps one of its own.
        int shared_fd = -1;
        if (const size_t want_len = inst->shared_region_size(); want_len == 0)
            m_shared_regions.erase(name);
        else
        {
            auto& held = m_shared_regions[name];
            if (held.fd() < 0 || (shards.empty() && held.size() != want_len))
                if (!held.make(inst->shared_region_name(), want_len,
                               [inst](void* base, size_t len) { return inst->format_shared_region(base, len); }))
                    LOG_WARN(("could not make the region the shards of " + name + " share (" +
                              std::to_string(want_len >> 20) + " MiB); each will keep one of its own").c_str());
            shared_fd = held.fd();
        }

        // ── The shard mesh ─────────────────────────────────────────────────
        // N(N-1)/2 socketpairs made here, the only moment both ends can reach
        // both processes, and only for a set being forked whole -- a runtime
        // that grew while running has shards that relay.
        std::vector<std::vector<int>> mesh;
        if (want_count > 1 && shards.empty() && mesh_fits(want_count))
        {
            mesh.assign(want_count, std::vector<int>(want_count, -1));
            bool made = true;
            for (size_t i = 0; i < want_count && made; ++i)
                for (size_t j = i + 1; j < want_count && made; ++j)
                {
                    int sv[2];
                    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
                    {
                        LOG_WARN(("could not build the shard mesh for " + name
                                  + "; its shards will relay through the daemon")
                                 .c_str());
                        made = false;
                        break;
                    }
                    mesh[i][j] = sv[0];
                    mesh[j][i] = sv[1];
                }
            if (!made)
            {
                for (auto& row : mesh)
                    for (int fd : row)
                        if (fd >= 0) ::close(fd);
                mesh.clear();
            }
        }

        // Every end the daemon made is closed once the whole set is forked,
        // because a restarted shard cannot be given an end its siblings
        // already hold the other side of.
        struct mesh_closer
        {
            std::vector<std::vector<int>>& m;
            ~mesh_closer()
            {
                for (auto& row : m)
                    for (int fd : row)
                        if (fd >= 0) ::close(fd);
            }
        } mesh_guard{mesh};

        while (shards.size() < want_count)
        {
        // Empty for a built-in, which the supervisor reads as "exec myself";
        // a registered type's worker is the binary its manifest names.
        auto sup = std::make_unique<proxy_supervisor>(
            inst, type_manifest::exec_path(inst->get_type()));

        // Which of N this child is, where the position in this vector is the
        // index, so no counter has to be kept beside it.
        sup->set_shard(static_cast<uint32_t>(shards.size()), shard_fd, clients_fd, shared_fd);
        sup->set_resolver_cache(resolver_cache_fd(name));

        // Its row of the mesh, which spawn() places and then forgets.
        if (!mesh.empty())
            sup->set_mesh_fds(mesh[shards.size()]);

        // The supervisor answers for the runtime it supervises, set before the
        // spawn so a request arriving in the same turn has somewhere to go.
        sup->set_channel(&m_manager.requests());
        sup->set_event_loop(&m_loop);
        sup->set_publish_handler([this](proxy_supervisor* from,
                                        std::string_view c, std::string_view ch,
                                        std::string_view m)
                                 { on_worker_publish(from, c, ch, m); });
        sup->set_deliver_handler([this](proxy_supervisor* f, std::string_view n,
                                        std::string_view m)
                                 { on_worker_deliver(f, n, m); });
        sup->set_send_ref_handler([this](proxy_supervisor* f, const conn_ref& r,
                                         std::string_view m)
                                  { on_worker_send_ref(f, r, m); });
        sup->set_route_handler([this](proxy_supervisor* f, std::string_view to,
                                      std::string_view frm,
                                      worker_proto::route_op op,
                                      const conn_ref& r, std::string_view pl)
                               { on_worker_route(f, to, frm, op, r, pl); });
        sup->set_stats_handler([this, name] { on_worker_stats(name); });
        sup->set_respawn_handler([this, name](proxy_supervisor* s) { rewire_shard(name, s); });

        // A crossing this worker made to another runtime, which is what tells
        // the daemon the two processes have something to say to each other.
        sup->set_peer_handler([this](proxy_supervisor* from, std::string target)
                              { link_peers(from, target); });
        sup->set_series_handler([this](proxy_supervisor* from, std::string payload)
                                { queue_series_pull(from, std::move(payload)); });
        sup->set_alert_handler([this](proxy_supervisor* from, std::string payload)
                               { on_metrics_alert(from, payload); });

        // The four map calls, recorded here and served a turn later, with
        // `this` outliving every supervisor it is installed on.
        sup->set_map_handler([this, name](uint64_t ticket, int reply_fd,
                                          std::string op, std::string n,
                                          std::string cfg)
                             { queue_map_request(ticket, reply_fd, std::move(op),
                                                 std::move(n), std::move(cfg), name); });

        // Only shard 0 is the request sink, because a cross-runtime request
        // expects one answer and any shard can serve one -- a request is
        // answered from the configuration and the script, which every shard
        // has.
        if (shards.empty())
            inst->set_request_sink_override(sup.get());

        // The map as it is when the child asks for it, which is at its runtime's first read of it.
        sup->set_map_source([this]
                            {
                                refresh_runtime_map();
                                return std::pair<const std::string*, uint64_t>{&runtime_map_full(), m_map_gen};
                            });

        // Handed over before the fork rather than published after it, because
        // this only fills the supervisor's cache and that is what spawn()
        // writes ahead of the config frame that loads the script.
        if (const std::string cv = build_cluster_view_payload(); !cv.empty())
        {
            sup->send_cluster_view(cv);
            m_cluster_view_pushed = true;
        }

        // Its own node out of the set, the one field beside the shard index
        // that differs between the N frames.
        cfg.companion_path = shards.size() < nodes.size() ? nodes[shards.size()]
                                                          : std::string{};

        if (!sup->spawn(cfg))
        {
            LOG_ERROR("could not start out-of-process proxy worker");
            // The override must not outlive the supervisor it points at, and
            // only when this is that supervisor, because a fork failing on the
            // third child must not unhook the first.
            if (shards.empty())
                inst->set_request_sink_override(nullptr);
            inst->mark_failed();

            // Stop adding to a runtime just marked failed, because whatever
            // stopped this fork will not be different one line later and the
            // shards that came up are retired on the next reconcile.
            break;
        }
        // Three frames reach this child in order -- config, endpoint table,
        // start -- with the last two sent once the whole shard set is in the
        // map, and a pointer rather than an iterator because the vector
        // reallocates as shards are appended.
        shards.push_back(std::move(sup));
        forked.push_back(shards.back().get());
        }

        // Once for however many were forked and before any is started, because
        // a backend written as a bare name is resolved inside start() and a
        // proxy forked with an empty endpoint cache never came up at all.
        if (!forked.empty())
        {
            m_manager.publish_endpoints();
            for (auto* s : forked)
                s->send_start();

            // A session that was already open when this child was forked: a
            // `start NAME -i`, whose interactive block runs BEFORE this
            // function makes the worker, and a runtime restarted under a live
            // session, whose old process took its copy of the descriptor away.
            // Either one would come back mute without this.
            for (const auto& [cfd, c] : m_clients)
            {
                if (!c || !c->interactive || c->interactive_name != name)
                    continue;
                for (auto* s : forked)
                    s->grant_interactive(cfd);
            }
        }

        // The descriptors have been placed into every child that wanted them,
        // and are dropped so a restart cannot place numbers the guard above is
        // about to close.
        for (auto& sup : shards)
            sup->clear_mesh_fds();

        // A name whose every fork failed must not be left in the map as an
        // empty vector: `m_proxy_workers.find(name)` succeeding with nothing in
        // it would answer "this runtime has workers" to every site that asks.
        if (shards.empty())
        {
            m_proxy_workers.erase(name);
            // And the regions go with them, for the same reason: a table with
            // no process publishing into it is not a smaller table, it is one
            // whose every reader has gone.  The placeholder's reader first,
            // under the lock the reap above takes, or it reads a region
            // nobody publishes into and a later start attaches no new one.
            if (auto* inst = m_manager.get(name))
            {
                std::unique_lock stats_lock(m_manager.mutex);
                inst->shard_stats_table().close();
            }
            m_shard_regions.erase(name);
            m_shard_client_regions.erase(name);
            m_shared_regions.erase(name);
        }
    }

    // And now the routes, once nothing is iterating the map, covering the
    // departures the stop hook does not reach -- a rename, a shard count
    // reduced to zero, a restore that no longer wants it.
    for (const auto& n : retired_names)
        route_relay::forget(&m_manager, n);

    // Here and not only on the health tick, because a worker forked by a
    // `create -s` must be announced to the workers already running before the
    // command returns: on the tick alone, a cache told there was nobody would
    // go on believing it for up to one tick after somebody arrived, and drop
    // every publish in between.
    refresh_publish_interest();
}

std::string daemon_handler::on_start_error(std::string_view name)
{
    if (auto* inst = m_manager.get(name); inst && !inst->last_on_start_error().empty())
        return inst->last_on_start_error();

    // Nothing on the instance means on_start ran or ran somewhere else, so the
    // first shard that has a reason reports it and every shard is drained,
    // because take_ is destructive.
    if (auto it = m_proxy_workers.find(std::string(name)); it != m_proxy_workers.end())
    {
        std::string first;
        for (auto& sup : it->second)
            if (std::string e = sup->take_start_error(); !e.empty() && first.empty())
                first = std::move(e);
        return first;
    }

    return {};
}

// The reply a port client would have read, turned back into what the CLI
// promises: success is silent, and everything else is printed as it came.
int daemon_handler::run_cache_action(ipc_connection* conn, std::string_view name,
                                     std::string_view action,
                                     std::string_view command)
{
    auto it = m_proxy_workers.find(std::string(name));
    if (it == m_proxy_workers.end() || it->second.empty() || !it->second[0])
    {
        conn->write_buf = "could not reach the worker holding "
                        + std::string(name) + "\n";
        return 2;
    }

    const uint64_t ticket = proxy_supervisor::direct_ticket_bit
                          | ++m_direct_ticket_seq;

    uint8_t     st = 0;
    std::string reply;
    {
        // A ::poll inside a command handler, exactly as await_worker_startup
        // does it and for the reason stated there.
        const worker_wait_scope waiting{m_worker_wait_depth};

        // Marked as exactly one command: the CLI's own framing carries a
        // value with newlines in it, and the cache's line-split path would
        // read everything past the first one as further commands.
        const std::string framed = socketley::one_command(command);

        auto* sup = it->second[0].get();
        if (!sup->send_direct(ticket, framed)
            || !sup->await_direct(ticket, std::chrono::milliseconds(5000),
                                  st, reply))
        {
            conn->write_buf = "no answer from the worker holding "
                            + std::string(name) + "\n";
            return 2;
        }
    }

    if (st != static_cast<uint8_t>(request_status::ok))
    {
        conn->write_buf = "the worker holding " + std::string(name)
                        + " refused the command\n";
        return 2;
    }

    while (!reply.empty() && (reply.back() == '\n' || reply.back() == '\r'))
        reply.pop_back();

    // `ok` is the text protocol saying a mutation took, and this CLI does not
    // print that: success is silent.
    if (reply == "ok")
        return 0;

    // The one message the daemon says better, because it names the word that
    // was not understood instead of the fact that something was not.
    if (reply == "failed: unknown command")
    {
        conn->write_buf = "unknown action: " + std::string(action) + "\n";
        return 1;
    }

    conn->write_buf = reply;
    conn->write_buf += '\n';

    // Everything the protocol refuses, kept at exit 1 -- bad input, not a
    // fatal -- and told apart by the prefixes the cache itself uses.
    if (reply.starts_with("usage:") || reply.starts_with("denied:")
        || reply.starts_with("failed:") || reply.starts_with("error:")
        || reply.starts_with("ERR"))
        return 1;

    return 0;
}

int daemon_handler::await_worker_startup(std::string_view name, std::string& out,
                                         std::chrono::steady_clock::time_point deadline)
{
    auto it = m_proxy_workers.find(std::string(name));
    if (it == m_proxy_workers.end())
    {
        // Two unlike things shared this return, and one of them is a failure.
        // An in-daemon runtime has no worker BY DESIGN.  A runtime whose fork
        // failed has none because reconcile_proxy_workers() marked it failed
        // and erased the name -- and answering 0 for that told the operator
        // `start` had worked, with nothing on the terminal, `ls` reading
        // Failed and the state file carrying was_running:true.
        auto* inst = m_manager.get(name);
        if (inst && inst->is_out_of_process() &&
            inst->get_state() == runtime_failed)
        {
            // Not "did not accept its configuration": no worker ever read it.
            out += "runtime ";
            out += name;
            out += " could not start: no worker process was created "
                   "(the reason is in the daemon log)\n";

            // On the same reasoning as the refused branch below: a runtime
            // that never started must not be restored as running.
            if (m_persistence)
                m_persistence->set_was_running(name, false);
            return 1;
        }
        return 0;   // in-daemon: nothing in another process
    }

    // Whatever is left of the command's budget and never less than zero, which
    // costs nothing when the children ahead answered in 20 ms.
    auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now());
    if (left < std::chrono::milliseconds(0))
        left = std::chrono::milliseconds(0);

    // Every shard, and the worst verdict any of them gave in the order refused
    // > pending > serving, sharing one deadline so a wedged child cannot
    // multiply the bound.
    auto verdict = proxy_supervisor::startup::serving;
    {
        // Everything below is a ::poll inside a command handler, so nothing
        // the ring owes is dispatched while it runs, which is what tells
        // queue_map_request to serve where requests arrive.
        const worker_wait_scope waiting{m_worker_wait_depth};

        const size_t n = it->second.size();
        for (size_t k = 0; k < n; ++k)
        {
            // Re-found on every turn for the reason the re-take below gives:
            // await_startup() drains the control socket, and a publish coming
            // off it can run a subscriber that removes this very runtime.
            auto sit = m_proxy_workers.find(std::string(name));
            if (sit == m_proxy_workers.end() || k >= sit->second.size())
                break;

            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                           deadline - std::chrono::steady_clock::now());
            if (rem < std::chrono::milliseconds(0))
                rem = std::chrono::milliseconds(0);

            const auto v = sit->second[k]->await_startup(rem);
            if (v == proxy_supervisor::startup::refused)
                verdict = v;
            else if (v == proxy_supervisor::startup::pending &&
                     verdict != proxy_supervisor::startup::refused)
                verdict = v;
        }
    }

    // The iterator is re-taken rather than reused, because await_startup()
    // drains the control socket and a publish can reach a subscriber that
    // removes a runtime, which erases from this map.
    it = m_proxy_workers.find(std::string(name));
    if (it == m_proxy_workers.end())
        return 0;   // gone while we waited: nothing left to report on

    switch (verdict)
    {
        case proxy_supervisor::startup::serving:
        {
            // ─── EVERY SHARD THAT WAS FORKED, WHICH IS NOT EVERY SHARD ──────
            // The loop above asks it->second, the supervisors that exist.  A
            // fork that fails on the third of eight leaves the first two
            // serving, breaks out of the spawn loop and marks the runtime
            // failed -- and all of that was invisible here, because two
            // supervisors answering "serving" is a clean verdict.  `start`
            // returned 0 with nothing on the terminal, `ls` read Failed, and
            // the state file kept was_running:true, so the next daemon start
            // tried the same partial runtime again.
            //
            // The full failure has been reported since the top of this
            // function; this is the half of it that had nobody.
            if (auto* inst = m_manager.get(name))
            {
                const uint32_t want = inst->get_shards();
                if (want > 1 && it->second.size() < want)
                {
                    out += "runtime ";
                    out += name;
                    out += " could not start: only ";
                    out += std::to_string(it->second.size());
                    out += " of ";
                    out += std::to_string(want);
                    out += " shards were started (the reason is in the daemon "
                           "log); the ones that came up are taken down on the "
                           "next reconcile\n";

                    // Same reasoning as the refused branch: a runtime that did
                    // not come up whole must not be restored as running.
                    if (m_persistence)
                        m_persistence->set_was_running(name, false);
                    return 1;
                }
            }

            // The child is listening, so it becomes a group member here rather
            // than on the health tick, with the flag consumed from every shard
            // and one publish for however many reported it.
            {
                bool moved = false;
                for (auto& sup : it->second)
                    if (sup->take_reachability_change())
                        moved = true;
                if (moved)
                    m_manager.publish_endpoints();
            }
            return 0;
        }

        case proxy_supervisor::startup::refused:
        {
            // "Did not accept" rather than "refused its script", because two
            // different things reach this verdict and only one is a refusal in
            // the narrow sense -- exit 1 for both, because both are the
            // configuration that was handed in.
            // The child's own reason when it managed to send one, read from
            // the first shard that has one, because a configuration refusal is
            // the same for every shard.
            std::string why, failed;
            if (auto wit = m_proxy_workers.find(std::string(name));
                wit != m_proxy_workers.end())
                for (auto& sup : wit->second)
                {
                    std::string f = sup->take_start_error();
                    if (failed.empty())
                        failed = std::move(f);
                    if (why.empty())
                        why = sup->take_config_error();
                }

            out += "runtime ";
            out += name;
            // A configuration the worker accepted and a start that still failed (an address taken, a directory it
            // cannot make) is said as that start's own reason, not as a refused configuration.
            if (why.empty() && !failed.empty())
            {
                out += " could not start: ";
                out += failed;
                if (out.back() != '\n')
                    out += "\n";
                if (m_persistence)
                    m_persistence->set_was_running(name, false);
                return 1;
            }
            out += " could not start: the worker did not accept its "
                   "configuration";

            if (!why.empty())
            {
                out += ": ";
                out += why;
                if (out.back() != '\n')
                    out += "\n";
            }
            else
            {
                out += " (the reason is in the daemon log)\n";
            }

            // ─── AND IT IS NOT `was_running` ────────────────────────────────
            // was_running is cleared here, and only on `refused`, because two
            // commands set it before the child exists and a refused runtime
            // restored after a restart took a unix path from the runtime that
            // owned it in 22% of runs.
            if (m_persistence)
                m_persistence->set_was_running(name, false);
            return 1;
        }

        case proxy_supervisor::startup::pending:
            break;
    }

    // Neither answer inside the bound, reported as neither, because this side
    // does not know which it is and both wrong answers are worse than saying
    // what is known.
    out += "runtime ";
    out += name;
    out += " did not report back within 2s of starting; it is still being "
           "supervised -- check `socketley ls` for what it settled on\n";
    return 2;
}

void daemon_handler::watch_exit(pid_t pid)
{
    // A process already gone, or a kernel without pidfds, is left to the health tick's reap.
    const int fd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
    if (fd < 0)
        return;
    exit_watch& w = m_exit_watches.emplace_back();
    w.pidfd = fd;
    w.req   = { this, nullptr, fd, 0, op_poll };
    if (!m_loop.submit_poll_add(fd, POLLIN, &w.req))
    {
        ::close(fd);
        m_exit_watches.pop_back();
    }
}

void daemon_handler::on_exit_watch(const io_request* req)
{
    const auto w = std::find_if(m_exit_watches.begin(), m_exit_watches.end(),
                                [req](const exit_watch& x) { return &x.req == req; });
    if (w == m_exit_watches.end())
        return;
    if (w->pidfd >= 0)
        m_loop.close_fd(w->pidfd);
    m_exit_watches.erase(w);
    forget_settled_snapshots();
    if (m_torn_down || (m_spawn_waiting.empty() && m_deferred_starts.empty()))
        return;

    // The reconcile reaps the exited worker in predecessor_running() and forks whatever no longer waits.
    reconcile_proxy_workers();
    finish_deferred_starts(false);
}

bool daemon_handler::predecessor_running(const std::string& name)
{
    bool running = false;
    for (auto it = m_orphan_workers.begin(); it != m_orphan_workers.end();)
    {
        if (it->runtime != name)
        {
            ++it;
            continue;
        }
        if (reap_orphan(*it))
        {
            it = m_orphan_workers.erase(it);
            continue;
        }
        running = true;
        ++it;
    }
    return running;
}

bool daemon_handler::reap_orphan(const orphan_worker& o)
{
    // ECHILD as well as a positive pid: if it is not ours any more there is
    // nothing left to wait for, and keeping the entry would mean signalling
    // a number the kernel is free to hand to somebody else.
    int status = 0;
    const pid_t r = ::waitpid(o.pid, &status, WNOHANG);
    if (r == 0 || (r < 0 && errno != ECHILD))
        return false;
    if (r > 0)
        report_stop_exit(o.runtime, o.clients_block, status, o.killed, false);
    clear_clients_block(o.runtime, o.clients_block);
    return true;
}

void daemon_handler::report_stop_exit(const std::string& runtime, uint32_t shard, int status, bool killed, bool before)
{
    // Exit 0 is a clean stop, and SIGTERM the stop's own signal before the worker took it over.
    if ((WIFEXITED(status) && WEXITSTATUS(status) == 0) || (WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM))
        return;
    auto* inst = runtime.empty() ? nullptr : m_manager.get(runtime);
    std::string what = inst && inst->get_shards() > 1 ? "shard " + std::to_string(shard) + " " : std::string{};
    if (WIFEXITED(status))
        what += "exited with status " + std::to_string(WEXITSTATUS(status));
    else if (killed && WTERMSIG(status) == SIGKILL)
        what += "was killed when it did not exit on SIGTERM";
    // The worker's own alarm, armed at SIGTERM: its unwind outlasted the bound it gives itself.
    else if (WTERMSIG(status) == SIGALRM)
        what += "did not end within its exit bound";
    else
        what += "was killed by signal " + std::to_string(WTERMSIG(status)) + " (" + strsignal(WTERMSIG(status)) + ")";
    // A worker shutdown() found already gone ended before the stop, and a SIGKILL the daemon did not send came from
    // outside the worker: both are logged as check_liveness() logs a death, and neither is the stop's.
    if (before || (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && !killed))
    {
        LOG_WARN(("runtime '" + runtime + "': " + what + (before ? " before its stop" : " from outside, as it stopped")).c_str());
        return;
    }
    LOG_ERROR(("runtime '" + runtime + "': " + what + " while it stopped").c_str());
    if (inst)
        inst->set_stop_exit(std::move(what));
}

void daemon_handler::clear_clients_block(const std::string& runtime, uint32_t block)
{
    // Safe because nothing forks the runtime's next worker, which would adopt this block, while this one runs.
    if (const auto c = m_shard_client_regions.find(runtime);
        c != m_shard_client_regions.end() && block < c->second.count())
        c->second.clear_block(block);
}

bool daemon_handler::any_spawn_waiting(const std::vector<std::string>& names) const
{
    return std::any_of(names.begin(), names.end(),
                       [this](const std::string& n) { return m_spawn_waiting.contains(n); });
}

void daemon_handler::finish_deferred_starts(bool abandoned)
{
    // Taken out first, because a finish waits on workers, which serves map requests that may defer more.
    std::vector<deferred_start> ready;
    const auto now = std::chrono::steady_clock::now();
    const auto exiting = [this](const std::vector<std::string>& names) {
        bool any = false;
        for (const auto& n : names)
            any = predecessor_running(n) || any;   // each reaped where it has exited, so not cut short
        return any;
    };
    for (auto it = m_deferred_starts.begin(); it != m_deferred_starts.end();)
    {
        if (abandoned || (it->exits ? now >= it->until || !exiting(it->names) : !any_spawn_waiting(it->names)))
        {
            ready.push_back(std::move(*it));
            it = m_deferred_starts.erase(it);
        }
        else
            ++it;
    }
    for (auto& d : ready)
        d.finish(abandoned);
}

void daemon_handler::park_reply(ipc_connection* conn, std::vector<std::string> names,
                                std::function<int(ipc_connection*)> verdict, bool exits,
                                std::chrono::steady_clock::time_point until)
{
    const int      fd     = conn->fd;
    const uint64_t serial = conn->serial;
    m_deferred_starts.push_back({std::move(names), [this, fd, serial, verdict = std::move(verdict)](bool abandoned)
    {
        auto it = m_clients.find(fd);
        if (abandoned || it == m_clients.end() || it->second->serial != serial)
            return;
        const int rc = verdict(it->second.get());

        // Found again, since the wait inside the verdict serves map requests that may change the client map.
        it = m_clients.find(fd);
        if (it == m_clients.end() || it->second->serial != serial)
            return;
        ipc_connection* c = it->second.get();
        append_response(c, std::max(rc, c->parked_floor));
        c->parked_floor = 0;
        serve_commands(it, true);
    }, exits, until});
}

void daemon_handler::reap_orphan_workers()
{
    forget_settled_snapshots();
    if (m_orphan_workers.empty())
        return;

    const auto now = std::chrono::steady_clock::now();

    for (auto it = m_orphan_workers.begin(); it != m_orphan_workers.end();)
    {
        if (reap_orphan(*it))
        {
            it = m_orphan_workers.erase(it);
            continue;
        }

        if (!it->killed && now - it->signalled_at > it->grace)
        {
            const std::string note = "worker " + std::to_string(it->pid) +
                                     " did not exit on SIGTERM; killing it";
            LOG_WARN(note.c_str());
            ::kill(it->pid, SIGKILL);
            it->killed = true;
        }
        ++it;
    }
}

void daemon_handler::drain_retired_handlers()
{
    if (m_retired_handlers.empty())
        return;

    for (auto it = m_retired_handlers.begin(); it != m_retired_handlers.end();)
    {
        // The one question worth asking, which only the loop can answer: is
        // any completion still going to name the storage inside this object.
        if (m_loop.token_inflight(it->token) != 0)
        {
            ++it;
            continue;
        }

        // Zero, so nothing in the ring can reach it any more and the erase
        // below is what finally runs the destructor.
        it = m_retired_handlers.erase(it);
    }
}

void daemon_handler::check_managed_health()
{
    reap_orphan_workers();

    // Beside the pid graveyard, and drained the same way for the same reason:
    // both hold something a removal could not finish with, and the tick is a
    // later turn of the loop than the removal was.
    drain_retired_handlers();

    // The children first -- liveness, then whatever they have reported -- both
    // before the managed-runtime sweep, which can return early.
    bool routes_moved = false;

    for (auto& [worker_name, shards] : m_proxy_workers)
    for (auto& sup : shards)
    {
        // The child's own report, drained before liveness so a runtime that
        // failed to start reaches the state file on the same tick it was heard
        // about.
        if (sup->take_state_change() && m_persistence)
        {
            if (auto* inst = m_manager.get(worker_name))
                m_persistence->save_runtime(inst);
        }

        // A declaration that arrived since the last tick, where one publish
        // covers however many sent one because the whole table is rebuilt.
        if (sup->take_routes_change())
            routes_moved = true;

        // A child that has started listening since the last tick, folded into
        // the same republish as the backstop for every way a worker comes up
        // without something waiting on it.
        if (sup->take_reachability_change())
            routes_moved = true;

        // Before liveness, because that call can reap the child and clear the
        // pid this one reads.
        sup->check_wedged();

        if (sup->check_liveness())
        {
            // A child that died and was not restarted has moved the runtime to
            // `failed`; that has to reach the state file or a daemon restart
            // would bring back a runtime the operator was told had failed.
            if (m_persistence)
                if (auto* inst = m_manager.get(worker_name))
                    m_persistence->save_runtime(inst);

        }
    }
    // And every route in or out of a runtime whose child died, on this tick or in a wait since the last, because a
    // restarted worker comes back with an empty connection table -- noted by the death hook rather than fanned out
    // in the loop, since forget() runs on_disconnect and a script may remove a runtime from the map it walks.
    serve_route_deaths();

    poll_proxy_workers();
    reconcile_proxy_workers();

    if (routes_moved)
        m_manager.publish_endpoints();

    // The workers' replica refreshed for what no event announces -- a
    // connection count, and a runtime that reached `failed` through
    // mark_failed() -- unconditionally, because send_runtime_map() drops a
    // payload the child already has.
    publish_runtime_map_to_workers();

    // The cgroups of runtimes removed while their workers were on their way out, once those are gone.
    if (auto& cgroups = socketley::cgroup::host(); cgroups.active())
    {
        std::vector<std::string> keep;
        {
            std::shared_lock lock(m_manager.mutex);
            for (const auto& [n, inst] : m_manager.list())
                keep.push_back(socketley::cgroup::runtime_dir(n));
        }
        cgroups.sweep(keep);
    }

    // reconcile_proxy_workers() above has already refreshed the interest for
    // anything it changed; this catches what it cannot see -- a runtime the
    // daemon is running in-process reaching or leaving `running`.
    refresh_publish_interest();

    // And what the cluster looks like on the same tick, which is exactly the
    // cadence cluster_discovery re-scans the shared directory at.
    publish_cluster_view_to_workers();

    std::shared_lock lock(m_manager.mutex);
    for (auto& [name, inst] : m_manager.list())
    {
        // An attached runtime whose process has ended is stopped, where `ls` showed it up for as long as the daemon ran.
        if (inst->is_external() && !inst->is_managed() && inst->get_state() == runtime_running && inst->process_gone())
        {
            lock.unlock();
            inst->stop(m_loop);
            if (m_persistence)
                m_persistence->save_runtime(inst.get());
            return;
        }
        if (!inst->is_managed() || inst->get_state() != runtime_running)
            continue;
        pid_t pid = inst->get_pid();
        if (pid <= 0)
            continue;
        pid_t ret = waitpid(pid, nullptr, WNOHANG);
        if (ret <= 0)
            continue;  // still alive or error

        // Process died — stop and restart, unless it is dying faster than it
        // is running.  Without this an `add` runtime whose program exits at
        // once was forked again every two seconds for ever, and `ls` read `Up`
        // the whole time because m_manager.start() sets the state back before
        // the next tick finds the corpse.  The burst is the supervisor's, from
        // the same two constants, because both paths restart a child and owe
        // the operator one answer.
        const auto now = std::chrono::steady_clock::now();
        auto& burst = m_managed_restarts[std::string(name)];
        if (now - burst.last > restart_burst_window)
            burst.count = 0;
        burst.last = now;

        if (++burst.count > restart_burst_limit)
        {
            LOG_ERROR("managed runtime restarted too often, leaving it failed");
            lock.unlock();
            inst->mark_failed();
            if (m_persistence)
            {
                // Or the next daemon start brings back a program that has
                // already proved it cannot stay up.
                m_persistence->set_was_running(name, false);
                m_persistence->save_runtime(inst.get());
            }
            m_managed_restarts.erase(std::string(name));
            return;
        }

        LOG_WARN("managed runtime died, restarting");
        lock.unlock();
        inst->stop(m_loop);   // set state to stopped (no SIGTERM needed, process is dead)
        // A restart refused, an address now taken, is said and the runtime marked failed, not left stopped silently.
        if (std::string refusal; !m_manager.start(name, m_loop, &refusal))  // fork+exec again
        {
            LOG_ERROR(("managed runtime " + std::string(name) + " could not be started again" +
                       (refusal.empty() ? std::string() : ": " + refusal)).c_str());
            inst->mark_failed();
            if (m_persistence)
                m_persistence->save_runtime(inst.get());
            m_managed_restarts.erase(std::string(name));
            return;
        }
        // The count `stats` prints, which this path never touched: a runtime
        // that had been restarting every two seconds reported 0 restarts.
        inst->note_restart();
        if (m_persistence)
            m_persistence->save_runtime(inst.get());
        return;  // restart one at a time per health check cycle
    }
}

// One key:value line per figure, the shape `stats` gives a runtime, so a
// script reads both the same way.
int daemon_handler::cmd_daemon_stats(ipc_connection* conn)
{
    if (!conn)
        return 0;
    const socketley::fast_lo_figures f = socketley::fast_lo_now();
    std::ostringstream out;
    out << "fast_lo:" << f.mode << '\n';
    if (!f.reason.empty())
        out << "fast_lo_reason:" << f.reason << '\n';
    if (f.mode != "off" && f.mode != "unavailable")
    {
        out << "fast_lo_sockets_shortcut:" << f.sockets_shortcut << '\n'
            << "fast_lo_sockets_tcp:" << f.sockets_tcp << '\n'
            << "fast_lo_entered:" << f.entered << '\n'
            << "fast_lo_tainted_bound:" << f.tainted_bound << '\n'
            << "fast_lo_tainted_unanswered:" << f.tainted_unanswered << '\n'
            << "fast_lo_tainted_budget:" << f.tainted_budget << '\n'
            << "fast_lo_tainted_peer_off:" << f.tainted_peer_off << '\n'
            << "fast_lo_held_bytes:" << f.held_bytes << '\n'
            << "fast_lo_budget_bytes:" << f.budget_bytes << '\n'
            << "fast_lo_pair_limit_bytes:" << f.pair_bytes << '\n'
            << "fast_lo_over_budget:" << (f.over_budget ? 1 : 0) << '\n';
    }
    out << m_manager.requests().bound_stats();
    conn->write_buf = out.str();
    return 0;
}

// The same route a SIGTERM takes, because that path already stops every
// runtime, drains the ring and removes this daemon's entry -- a second way out
// would be a second thing to keep correct.
int daemon_handler::cmd_daemon_stop(ipc_connection* conn)
{
    (void)conn;
    ::kill(::getpid(), SIGTERM);
    return 0;
}

int daemon_handler::cmd_cluster_dir(ipc_connection* conn)
{
    if (!m_cluster)
    {
        conn->write_buf = cluster_off_reason();
        return 1;
    }

    conn->write_buf = std::string(m_cluster->get_cluster_dir()) + "\n";
    return 0;
}

// The local half of `socketley cluster`, because the one fact the shared
// directory cannot carry is whether this daemon is in the cluster and why not;
// always exits 0.
int daemon_handler::cmd_cluster_status(ipc_connection* conn)
{
    std::string out;

    if (m_cluster)
    {
        out += "cluster:on\n";
        out += "name:"  + std::string(m_cluster->get_daemon_name())  + "\n";
        out += "dir:"   + std::string(m_cluster->get_cluster_dir())  + "\n";
        out += "host:"  + std::string(m_cluster->get_cluster_addr()) + "\n";
        conn->write_buf = std::move(out);
        return 0;
    }

    out += "cluster:off\n";
    out += "name:" + (m_daemon_name.empty() ? std::string("-") : m_daemon_name) + "\n";
    out += "dir:"  + (m_cluster_want_dir.empty() ? std::string("-") : m_cluster_want_dir) + "\n";
    if (!m_cluster_error.empty())
        out += "error:" + m_cluster_error + "\n";

    conn->write_buf = std::move(out);
    return 0;
}

int daemon_handler::cmd_raft_status(ipc_connection* conn)
{
    if (!m_raft)
    {
        conn->write_buf = "raft is not enabled on this daemon (start it with socketley daemon --raft-listen <ip:port> ...)\n";
        return 1;
    }
    int code = 0;
    conn->write_buf = m_raft->status(code);
    return code;
}

void daemon_handler::set_raft(class raft_host* host)
{
    m_raft = host;
    if (!host)
        return;
    m_reconciler = std::make_unique<cluster_reconciler>(*this, m_manager, *host);
    host->set_on_tick([this] { m_reconciler->tick(); });
}

int daemon_handler::run_internal(const std::vector<std::string>& words, std::string& out, bool cluster_owned)
{
    if (words.empty() || words.size() > MAX_ARGS - 1)
    {
        out = "too many arguments\n";
        return 1;
    }
    parsed_args pa;
    for (const std::string& w : words)
    {
        pa.args[pa.count]   = w;
        pa.hashes[pa.count] = fnv1a(w);
        ++pa.count;
    }
    ipc_connection scratch{};
    scratch.fd = -1;
    const bool was_internal = m_cluster_internal;
    const bool was_creating = m_cluster_creating;
    m_cluster_internal = true;
    m_cluster_creating = cluster_owned;
    const int rc = process_parsed(&scratch, pa);
    m_cluster_internal = was_internal;
    m_cluster_creating = was_creating;
    out = std::move(scratch.write_buf);
    return rc;
}

std::string daemon_handler::worker_detail(const std::string& name) const
{
    auto it = m_proxy_workers.find(name);
    if (it == m_proxy_workers.end() || it->second.empty() || !it->second.front() || !it->second.front()->last_stats().seen)
        return {};
    return it->second.front()->last_stats().detail;
}

bool daemon_handler::send_replica_order(const std::string& name, std::string_view payload)
{
    auto it = m_proxy_workers.find(name);
    if (it == m_proxy_workers.end() || it->second.empty() || !it->second.front())
        return false;
    return it->second.front()->send_replica_order(payload);
}

size_t daemon_handler::withhold_cluster_names(std::vector<std::string>& names, const char* verb, ipc_connection* conn) const
{
    if (m_cluster_internal)
        return 0;
    size_t withheld = 0;
    std::erase_if(names, [&](const std::string& n)
    {
        auto* inst = m_manager.get(n);
        if (!inst || !inst->is_cluster_owned())
            return false;
        ++withheld;
        // The cluster runs it, so the way to end it is to tell the cluster, and the way to change it is to declare it again.
        conn->write_buf += n + " is a cluster runtime, placed here by the cluster: `" + verb + "` would be undone at the next tick.\n"
                           "  `socketley cluster remove " + n + "` ends it everywhere; `socketley cluster placement` shows where it runs.\n";
        return true;
    });
    return withheld;
}

namespace {

const char* raft_needed =
    "cluster runtimes need a Raft daemon: start it with socketley daemon --raft-listen <ip:port> "
    "and --raft-init or --raft-join\n";

// Proposes or forwards one command, and says why when it could not go anywhere.
int submit_cluster_command(raft_host& raft, const socketley::cluster::command& c, std::string& out)
{
    namespace cl = socketley::cluster;
    if (const std::string why = cl::refusal(c); !why.empty())
    {
        out = why + "\n";
        return 1;
    }
    if (const std::string why = cl::conflict(raft.cluster(), c); !why.empty())
    {
        out = why + "\n";
        return 1;
    }
    std::string err;
    if (!raft.submit(cl::encode(c), err))
    {
        out = err;
        return 2;
    }
    return 0;
}

}   // namespace

namespace {

// Every word of a cluster command from `from` on, as the CLI's quote_arg sent it, so a flag with a space in it is one
// argument here as on the command line.
bool unquote_words(const parsed_args& pa, size_t from, std::vector<std::string>& out)
{
    for (size_t i = from; i < pa.count; ++i)
    {
        std::string w;
        if (!socketley::cluster::unquote_arg(pa.args[i], w))
            return false;
        out.push_back(std::move(w));
    }
    return true;
}

// The spec `cluster create` and `cluster edit` take from the words after the name: --replicas, --on, --spread and
// --near are the cluster's, every other word is the runtime's flags.  Empty, or the operator's reason.
std::string parse_cluster_spec(const std::vector<std::string>& words, size_t from, socketley::cluster::spec& sp,
                               bool& counted)
{
    namespace cl = socketley::cluster;
    counted = false;
    for (size_t i = from; i < words.size(); ++i)
    {
        const std::string& arg = words[i];
        const bool has_value = i + 1 < words.size() && !words[i + 1].empty();
        // Its replicas over the nodes' --raft-zone first, and beside another runtime's.
        if (arg == "--spread" || arg == "--near")
        {
            if (!has_value || (arg == "--spread" && words[i + 1] != "zone"))
                return arg == "--spread" ? "--spread takes zone: --spread zone" : "--near takes a runtime's name";
            if (arg == "--spread")
                sp.spread = true;
            else
                sp.near = words[i + 1];
            ++i;
            continue;
        }
        // The nodes it may run on, as node names, which {node} would turn them into.
        if (arg == "--on")
        {
            if (!has_value)
                return "--on takes node names: --on vps1,vps2";
            const std::string& list = words[i + 1];
            for (size_t at = 0; at <= list.size();)
            {
                const size_t comma = std::min(list.find(',', at), list.size());
                if (comma > at)
                    sp.on.push_back(cl::node_label(list.substr(at, comma - at)));
                at = comma + 1;
            }
            ++i;
            continue;
        }
        if (arg != "--replicas")
        {
            sp.args.push_back(arg);
            continue;
        }
        counted = true;
        const std::string count = i + 1 < words.size() ? words[i + 1] : std::string();
        ++i;
        if (count == "all")
        {
            sp.every = true;
            continue;
        }
        // <n>..<max>: started with n, and scaled up to max while every replica runs at its limit.
        if (const size_t dots = count.find(".."); dots != std::string::npos)
        {
            uint32_t lo = 0, hi = 0;
            const std::string_view a(count.data(), dots), b(count.data() + dots + 2, count.size() - dots - 2);
            const auto [e1, c1] = std::from_chars(a.data(), a.data() + a.size(), lo);
            const auto [e2, c2] = std::from_chars(b.data(), b.data() + b.size(), hi);
            if (a.empty() || b.empty() || c1 != std::errc{} || c2 != std::errc{} || e1 != a.data() + a.size()
                || e2 != b.data() + b.size())
                return "--replicas takes a count, <n>..<max>, or all";
            sp.replicas     = lo;
            sp.replicas_min = lo;
            sp.replicas_max = hi;
            continue;
        }
        uint32_t n = 0;
        const auto [end, ec] = std::from_chars(count.data(), count.data() + count.size(), n);
        if (count.empty() || ec != std::errc{} || end != count.data() + count.size())
            return "--replicas takes a count, or all for one on every node";
        sp.replicas = n;
    }
    return {};
}

// The flags of a spec as one line, its secrets as ***.
std::string spec_line(const socketley::cluster::spec& sp)
{
    std::string out;
    for (const std::string& a : runtime_schema::redacted(sp.args))
        out += (out.empty() ? "" : " ") + a;
    out += std::string(out.empty() ? "" : " ") + "--replicas "
         + (sp.every ? std::string("all") : sp.replicas_max ? std::to_string(sp.replicas_min) + ".." + std::to_string(sp.replicas_max)
                                                            : std::to_string(sp.replicas));
    if (!sp.on.empty())
    {
        out += " --on ";
        for (size_t i = 0; i < sp.on.size(); ++i)
            out += (i ? "," : "") + sp.on[i];
    }
    if (sp.spread)
        out += " --spread zone";
    if (!sp.near.empty())
        out += " --near " + sp.near;
    return out;
}

}   // namespace

int daemon_handler::cluster_spec_of(const std::vector<std::string>& words, bool edit, socketley::cluster::command& c,
                                    std::string& out)
{
    namespace cl = socketley::cluster;
    // create <type> <name> [flags], edit <name> [flags]
    if (words.size() < (edit ? 2u : 3u))
    {
        out = edit ? "usage: cluster edit <name> [flags] [--replicas <n>]\n" : "usage: cluster create <type> <name> [flags] [--replicas <n>]\n";
        return 1;
    }
    c = {};
    c.op          = edit ? cl::op::edit : cl::op::create;
    c.name        = words[edit ? 1 : 2];
    c.sp.replicas = 1;
    const cl::spec* was = nullptr;
    if (edit)
    {
        const auto it = m_raft->cluster().specs.find(c.name);
        if (it == m_raft->cluster().specs.end())
        {
            out = "cluster runtime not found: " + c.name + "\n";
            return 1;
        }
        was       = &it->second;
        c.sp.type = was->type;
    }
    else
        c.sp.type = words[1];
    bool counted = false;
    if (const std::string why = parse_cluster_spec(words, edit ? 2 : 3, c.sp, counted); !why.empty())
    {
        out = why + "\n";
        return 1;
    }
    if (!edit)
        return 0;
    // The count is the fleet's, which scale and the autoscaler move, so an edit that names none keeps it.
    if (!counted)
    {
        c.sp.replicas     = was->replicas;
        c.sp.every        = was->every;
        c.sp.replicas_min = was->replicas_min;
        c.sp.replicas_max = was->replicas_max;
    }
    // A secret shown as *** keeps the value it had, so the flags a page or `cluster placement` showed can be sent back.
    auto old_value = [&](std::string_view flag) -> const std::string* {
        const std::string* v = nullptr;
        for (size_t i = 0; i + 1 < was->args.size(); ++i)
            if (was->args[i] == flag)
                v = &was->args[i + 1];
        return v;
    };
    for (size_t i = 0; i < c.sp.args.size(); ++i)
    {
        std::string& a = c.sp.args[i];
        const bool next_hidden = i + 1 < c.sp.args.size() && (runtime_schema::is_secret_flag(a) || a == "--relay");
        if (!next_hidden)
            continue;
        std::string& v = c.sp.args[i + 1];
        const std::string* had = old_value(a);
        const bool masked = a == "--relay" ? had && v == mail_redacted_relay(*had) && v != *had : v == "***";
        if (!masked)
            continue;
        if (!had)
        {
            out = "*** stands for the value " + a + " had, and " + c.name + " had none\n";
            return 1;
        }
        v = *had;
        ++i;
    }
    return 0;
}

int daemon_handler::cluster_flags_check(const socketley::cluster::command& c, std::string& out)
{
    namespace cl = socketley::cluster;
    // A runtime of this name here would keep the replica out, so it is said now and not found at the first tick.
    runtime_instance* here = m_manager.get(c.name);
    if (c.op == cl::op::create && here)
    {
        out = "a local runtime named " + c.name + " exists on this node, and a cluster runtime cannot take its name\n";
        return 1;
    }
    // The flags are run through `create --test` as this node would run them, so a typo is refused here and not on
    // every node at once; under a scratch name where this node runs a replica of it already.
    std::string scratch = c.name;
    if (here)
    {
        scratch = c.name.substr(0, std::min<size_t>(c.name.size(), 120)) + ".check";
        while (m_manager.get(scratch))
            scratch += '_';
    }
    std::vector<std::string> dry = {"create", c.sp.type, scratch};
    // Without --memory and --cpu where this node has no cgroups to hold them, as its replica would run.
    const std::vector<std::string> flags = socketley::cgroup::host().active() ? c.sp.args : cl::without_limits(c.sp.args);
    for (std::string& a : m_raft->expand_addr(cl::expand_args(flags, m_raft->node_name(m_raft->self()))))
        dry.push_back(std::move(a));
    dry.push_back("--test");
    std::string said;
    if (const int rc = run_internal(dry, said, false); rc != 0)
    {
        out = said.empty() ? "the flags were refused\n" : said;
        return rc;
    }
    return 0;
}

int daemon_handler::cmd_cluster_create(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    std::vector<std::string> words = {"create"};
    if (!unquote_words(pa, 1, words))
    {
        conn->write_buf = "a word of the command is not correctly quoted\n";
        return 1;
    }
    cl::command c;
    if (const int rc = cluster_spec_of(words, false, c, conn->write_buf); rc != 0)
        return rc;
    if (const std::string why = cl::refusal(c); !why.empty())
    {
        conn->write_buf = why + "\n";
        return 1;
    }
    if (const std::string why = cl::conflict(m_raft->cluster(), c); !why.empty())
    {
        conn->write_buf = why + "\n";
        return 1;
    }
    if (const int rc = cluster_flags_check(c, conn->write_buf); rc != 0)
        return rc;
    return submit_cluster_command(*m_raft, c, conn->write_buf);
}

// cluster edit <name> [flags]: the spec as cluster create takes it, rolled out a replica at a time.
int daemon_handler::cmd_cluster_edit(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    std::vector<std::string> words = {"edit"};
    if (!unquote_words(pa, 1, words))
    {
        conn->write_buf = "a word of the command is not correctly quoted\n";
        return 1;
    }
    cl::command c;
    if (const int rc = cluster_spec_of(words, true, c, conn->write_buf); rc != 0)
        return rc;
    if (const std::string why = cl::refusal(c); !why.empty())
    {
        conn->write_buf = why + "\n";
        return 1;
    }
    const cl::state& st = m_raft->cluster();
    if (const std::string why = cl::conflict(st, c); !why.empty())
    {
        conn->write_buf = why + "\n";
        return 1;
    }
    // A node of an older version cannot read the edit, and would skip it while the others apply it.
    for (const auto& [id, rec] : st.nodes)
        if (rec.version != SOCKETLEY_VERSION)
        {
            conn->write_buf = "cluster edit needs every node on " SOCKETLEY_VERSION ", and " + rec.name + " runs "
                            + (rec.version.empty() ? std::string("an older one") : rec.version)
                            + "\n  `socketley cluster update` brings the fleet to one version first\n";
            return 1;
        }
    if (const int rc = cluster_flags_check(c, conn->write_buf); rc != 0)
        return rc;
    const cl::spec was = st.specs.at(c.name);
    const size_t held = st.placed(c.name);
    if (const int rc = submit_cluster_command(*m_raft, c, conn->write_buf); rc != 0)
        return rc;
    conn->write_buf = c.name + ": " + spec_line(was) + "\n" + std::string(c.name.size() + 2, ' ') + spec_line(c.sp) + "\n";
    if (was.args != c.sp.args && held)
        conn->write_buf += held == 1 ? "its replica is made again with the new flags\n"
                                     : "its " + std::to_string(held) + " replicas are made again with the new flags, one at a time, each once the one before is ready\n";
    return 0;
}

// cluster plan [--json] <command> [; <command>]...: what the leader would do with the commands, proposed nowhere.
int daemon_handler::cmd_cluster_plan(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    std::vector<std::string> words;
    if (!unquote_words(pa, 1, words))
    {
        conn->write_buf = "a word of the command is not correctly quoted\n";
        return 1;
    }
    const bool json = !words.empty() && words[0] == "--json";
    if (json)
        words.erase(words.begin());
    std::vector<std::vector<std::string>> lines(1);
    for (std::string& w : words)
        if (w == ";")
            lines.emplace_back();
        else
            lines.back().push_back(std::move(w));
    std::erase_if(lines, [](const auto& l) { return l.empty(); });
    if (lines.empty())
    {
        conn->write_buf = "usage: cluster plan [--json] <create|edit|scale|remove|drain|undrain|rebalance ...> [; ...]\n";
        return 1;
    }
    std::vector<cl::preview_step> steps;
    std::vector<std::string> said;
    for (const auto& l : lines)
    {
        cl::preview_step step;
        cl::command c;
        std::string why;
        const std::string& verb = l[0];
        said.push_back([&] {
            std::string t = "cluster";
            for (const std::string& w : verb == "create" || verb == "edit" ? runtime_schema::redacted(l) : l)
                t += " " + w;
            return t;
        }());
        if (verb == "create" || verb == "edit")
        {
            if (cluster_spec_of(l, verb == "edit", c, why) == 0)
            {
                why.clear();
                if (std::string r = cl::refusal(c); !r.empty())
                    why = r + "\n";
                else if (cluster_flags_check(c, why) == 0)
                    why.clear();
            }
            step.commands.push_back(c);
        }
        else if (verb == "scale" && l.size() == 3)
        {
            c.op   = cl::op::scale;
            c.name = l[1];
            const auto [end, ec] = std::from_chars(l[2].data(), l[2].data() + l[2].size(), c.sp.replicas);
            if (ec != std::errc{} || end != l[2].data() + l[2].size())
                why = "scale takes a count\n";
            step.commands.push_back(c);
        }
        else if (verb == "remove" && l.size() == 2)
        {
            c.op   = cl::op::remove;
            c.name = l[1];
            step.commands.push_back(c);
        }
        else if ((verb == "drain" || verb == "undrain") && l.size() == 2)
        {
            c.op   = verb == "drain" ? cl::op::drain : cl::op::undrain;
            c.node = m_raft->find_node(l[1]);
            if (c.node == 0)
                why = "no node of this cluster is named " + l[1] + "\n";
            step.commands.push_back(c);
        }
        else if (verb == "rebalance" && l.size() == 1)
            step.rebalance = true;
        else
            why = "a plan holds create, edit, scale, remove, drain, undrain and rebalance, each as its cluster command takes it\n";
        while (!why.empty() && why.back() == '\n')
            why.pop_back();
        step.refused = std::move(why);
        steps.push_back(std::move(step));
    }
    const auto live = m_raft->live_nodes();
    const cl::preview p = cl::preview_of(m_raft->cluster(), live, steps);
    const bool leader = m_raft->leader_id() == m_raft->self();
    auto names = [&](const std::vector<cl::node_id>& ids) {
        std::vector<std::string> v;
        for (cl::node_id n : ids)
            v.push_back(m_raft->node_name(n));
        return v;
    };
    int rc = 0;
    for (const std::string& w : p.steps)
        rc = w.empty() ? rc : 1;
    std::string out;
    if (json)
    {
        using socketley::json::quote;
        auto list = [&](const std::vector<cl::node_id>& ids) {
            std::string o = "[";
            for (const std::string& n : names(ids))
                o += (o.size() > 1 ? "," : "") + quote(n);
            return o + "]";
        };
        out = "{\"judged_by\":" + quote(leader ? "leader" : "follower") + ",\"steps\":[";
        for (size_t i = 0; i < p.steps.size(); ++i)
            out += std::string(i ? "," : "") + "{\"command\":" + quote(said[i]) + ",\"ok\":" + (p.steps[i].empty() ? "true" : "false")
                 + ",\"why\":" + quote(p.steps[i]) + "}";
        out += "],\"runtimes\":[";
        for (size_t i = 0; i < p.runtimes.size(); ++i)
        {
            const cl::preview_runtime& r = p.runtimes[i];
            out += std::string(i ? "," : "") + "{\"name\":" + quote(r.name) + ",\"before\":" + list(r.before) + ",\"after\":"
                 + list(r.after) + ",\"leaving\":" + list(r.leaving) + ",\"why\":" + quote(r.why) + ",\"created\":"
                 + (r.created ? "true" : "false") + ",\"removed\":" + (r.removed ? "true" : "false") + ",\"edited\":"
                 + (r.edited ? "true" : "false") + "}";
        }
        out += "]}";
        conn->write_buf = std::move(out);
        return rc;
    }
    for (size_t i = 0; i < p.steps.size(); ++i)
        out += (p.steps[i].empty() ? "ok       " : "refused  ") + said[i] + (p.steps[i].empty() ? "" : "\n         " + p.steps[i]) + "\n";
    if (!p.runtimes.empty())
        out += "\n";
    auto join = [](const std::vector<std::string>& v) {
        std::string o;
        for (const std::string& s : v)
            o += (o.empty() ? "" : ", ") + s;
        return o.empty() ? std::string("nowhere") : o;
    };
    for (const cl::preview_runtime& r : p.runtimes)
    {
        out += r.name + ": " + (r.removed ? "removed from " + join(names(r.before)) : join(names(r.after)));
        if (!r.removed && !r.created && r.before != r.after)
            out += " (now " + join(names(r.before)) + ")";
        if (!r.leaving.empty())
            out += "; leaves " + join(names(r.leaving)) + " once replaced";
        if (r.edited)
            out += "; new flags";
        out += "\n";
        if (!r.why.empty())
            out += "  " + r.why + "\n";
    }
    if (!leader)
        out += "\njudged on a follower, which takes every voter for live; the leader may know one is down\n";
    conn->write_buf = std::move(out);
    return rc;
}

int daemon_handler::cmd_cluster_remove(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    if (pa.count != 2)
    {
        conn->write_buf = "usage: cluster remove <name>\n";
        return 1;
    }
    cl::command c;
    c.op   = cl::op::remove;
    c.name = std::string(pa.args[1]);
    return submit_cluster_command(*m_raft, c, conn->write_buf);
}

int daemon_handler::cmd_cluster_scale(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    uint32_t n = 0;
    const std::string_view v = pa.count == 3 ? pa.args[2] : std::string_view{};
    const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    if (pa.count != 3 || v.empty() || ec != std::errc{} || end != v.data() + v.size())
    {
        conn->write_buf = "usage: cluster scale <name> <replicas>\n";
        return 1;
    }
    cl::command c;
    c.op          = cl::op::scale;
    c.name        = std::string(pa.args[1]);
    c.sp.replicas = n;
    return submit_cluster_command(*m_raft, c, conn->write_buf);
}

// Whether this node has applied a runtime, silently, which is what the CLI polls to know its command has taken effect.
int daemon_handler::cmd_cluster_has(ipc_connection* conn, const parsed_args& pa)
{
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    // `cluster-has <name> edit <flags>`: the spec is the one this edit gives, which is how the CLI knows it is applied.
    if (pa.count >= 3 && pa.args[2] == "edit")
    {
        std::vector<std::string> words = {"edit"};
        socketley::cluster::command c;
        std::string ignored;
        if (!unquote_words(pa, 1, words))
            return 1;
        words.erase(words.begin() + 2);
        if (cluster_spec_of(words, true, c, ignored) != 0)
            return 1;
        const auto it = m_raft->cluster().specs.find(c.name);
        return it != m_raft->cluster().specs.end() && it->second == c.sp ? 0 : 1;
    }
    if (pa.count < 2 || pa.count > 3)
        return 1;
    const auto& specs = m_raft->cluster().specs;
    const auto it = specs.find(std::string(pa.args[1]));
    if (pa.count == 3 && pa.args[2] == "absent")
        return it == specs.end() ? 0 : 1;
    if (it == specs.end())
        return 1;
    if (pa.count == 3 && pa.args[2] == "all")
        return it->second.every ? 0 : 1;
    if (pa.count == 3 && pa.args[2].find("..") != std::string_view::npos)
        return it->second.replicas_max && std::to_string(it->second.replicas_min) + ".." + std::to_string(it->second.replicas_max)
                                              == pa.args[2] ? 0 : 1;
    if (pa.count == 3)
        return std::to_string(it->second.replicas) == pa.args[2] ? 0 : 1;
    return 0;
}

void daemon_handler::adopt_cluster_resolver(const std::string& name)
{
    // The configuration's own resolver is never replaced.
    if (!m_resolver_adopted && !m_resolver_name.empty())
        return;
    if (name == m_resolver_name)
        return;
    m_resolver_name     = name;
    m_resolver_adopted  = !name.empty();
    if (name.empty())
        ::unsetenv("SOCKETLEY_DNS_RESOLVER");
    else
        ::setenv("SOCKETLEY_DNS_RESOLVER", socketley::resolver_mailbox_dir(socket_path, name).c_str(), 1);
    LOG_INFO(name.empty() ? "cluster: no dns replica here any more; names are asked of /etc/resolv.conf again"
                          : ("cluster: the dns replica " + name + " is this node's resolver").c_str());
}

int daemon_handler::cmd_cluster_nodes(ipc_connection* conn)
{
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    conn->write_buf = m_raft->nodes();
    return 0;
}

int daemon_handler::cmd_cluster_drain(ipc_connection* conn, const parsed_args& pa, bool drain)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    const bool force = drain && pa.count == 3 && pa.args[2] == "--force";
    if (pa.count != 2 && !force)
    {
        conn->write_buf = drain ? "usage: cluster drain <node> [--wait] [--force]\n" : "usage: cluster undrain <node>\n";
        return 1;
    }
    cl::command c;
    c.op        = drain ? cl::op::drain : cl::op::undrain;
    c.node      = m_raft->find_node(std::string(pa.args[1]));
    c.rec.force = force;
    if (c.node == 0)
    {
        conn->write_buf = "no node of this cluster is named " + std::string(pa.args[1]) + "\n";
        return 1;
    }
    return submit_cluster_command(*m_raft, c, conn->write_buf);
}

namespace {

// The first line a program prints, which for a socketley binary run with --version is its version.
std::string first_line_of(const std::string& path, const char* arg)
{
    int fds[2] = {-1, -1};
    if (::pipe2(fds, O_CLOEXEC) != 0)
        return {};
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fds[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    char* const av[] = {const_cast<char*>(path.c_str()), const_cast<char*>(arg), nullptr};
    pid_t pid = 0;
    const int rc = ::posix_spawn(&pid, path.c_str(), &fa, nullptr, av, environ);
    posix_spawn_file_actions_destroy(&fa);
    ::close(fds[1]);
    std::string out;
    if (rc == 0)
    {
        char buf[256];
        ssize_t n;
        while (out.size() < 4096 && ((n = ::read(fds[0], buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR)))
            if (n > 0)
                out.append(buf, static_cast<size_t>(n));
        int st = 0;
        ::waitpid(pid, &st, 0);
    }
    ::close(fds[0]);
    return out.substr(0, out.find('\n'));
}

}   // namespace

// The moves that even the fleet out, each a replica placed again elsewhere before it goes, said one a line.
int daemon_handler::cmd_cluster_rebalance(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    const bool dry = pa.count == 2 && pa.args[1] == "--dry-run";
    if (pa.count > 1 && !dry)
    {
        conn->write_buf = "usage: cluster rebalance [--dry-run]\n";
        return 1;
    }
    const auto moves = cl::rebalance_moves(m_raft->cluster(), m_raft->voters());
    if (moves.empty())
    {
        conn->write_buf = "nothing to move: no replica would leave its two nodes less full than the fullest is\n";
        return 0;
    }
    if (dry)
    {
        // Where each would go is what the leader places it on next, as cluster plan works it out.
        cl::preview_step step;
        step.commands = moves;
        const cl::preview p = cl::preview_of(m_raft->cluster(), m_raft->live_nodes(), {step});
        for (const cl::command& c : moves)
        {
            std::string to;
            for (const cl::preview_runtime& r : p.runtimes)
                if (r.name == c.name)
                    for (cl::node_id n : r.after)
                        if (std::find(r.before.begin(), r.before.end(), n) == r.before.end())
                            to += (to.empty() ? "" : ", ") + m_raft->node_name(n);
            conn->write_buf += "would move " + c.name + " off " + m_raft->node_name(c.node) + (to.empty() ? "" : " to " + to) + "\n";
        }
        return 0;
    }
    for (const cl::command& c : moves)
    {
        std::string err;
        if (const int rc = submit_cluster_command(*m_raft, c, err); rc != 0)
        {
            conn->write_buf += err;
            return rc;
        }
        conn->write_buf += "moving " + c.name + " off " + m_raft->node_name(c.node) + "\n";
    }
    return 0;
}

// cluster update binary <path> | deb <path> <version> | release <version> | --status | --resume | --rollback
int daemon_handler::cmd_cluster_update(ipc_connection* conn, const parsed_args& pa)
{
    namespace cl = socketley::cluster;
    using step = cl::rollout_record::step;
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    const cl::state& st = m_raft->cluster();
    const std::string_view what = pa.count >= 2 ? pa.args[1] : std::string_view{};
    if (what == "--status")
    {
        conn->write_buf = m_raft->rollout_status();
        return 0;
    }
    // Whether this node applied the update its source or version names, or the resume: the CLI's declare() asks.
    if (what == "--applied" && pa.count == 3)
    {
        std::string w;
        if (!cl::unquote_arg(pa.args[2], w))
            return 1;
        if (w == "resumed")
            return st.rollout.now != step::halted && st.rollout.now != step::none ? 0 : 1;
        return st.rollout.now != step::none && (st.rollout.source == w || st.rollout.version == w) ? 0 : 1;
    }
    cl::command c;
    c.op = cl::op::rollout;
    if (what == "--resume")
    {
        if (st.rollout.now != step::halted)
        {
            conn->write_buf = "no update is halted\n";
            return 1;
        }
        c.roll     = st.rollout;
        c.roll.now = st.rollout.stopped_at;
        c.roll.why.clear();
        return submit_cluster_command(*m_raft, c, conn->write_buf);
    }
    if (what == "--rollback")
    {
        if (st.rollout.now == step::none || st.rollout.previous.empty())
        {
            conn->write_buf = "no update to roll back\n";
            return 1;
        }
        c.roll.version         = st.rollout.previous;
        c.roll.source          = st.rollout.previous_source;
        c.roll.sha256          = st.rollout.previous_sha256;
        c.roll.previous        = st.rollout.version;
        c.roll.previous_source = st.rollout.source;
        c.roll.previous_sha256 = st.rollout.sha256;
    }
    else
    {
        if (st.rollout.active())
        {
            conn->write_buf = "an update to " + st.rollout.version + " is in progress: socketley cluster update --status\n";
            return 1;
        }
        std::string path;
        if (pa.count >= 3 && !cl::unquote_arg(pa.args[2], path))
        {
            conn->write_buf = "a word of the command is not correctly quoted\n";
            return 1;
        }
        if (what == "binary" && pa.count == 3)
        {
            c.roll.source  = "binary:" + path;
            c.roll.sha256  = socketley::crypto::sha256_file(path);
            c.roll.version = first_line_of(path, "--version");
            if (c.roll.sha256.empty() || c.roll.version.empty() || c.roll.version.size() > 32
                || c.roll.version.find_first_not_of("0123456789.-+abcdefghijklmnopqrstuvwxyz") != std::string::npos)
            {
                conn->write_buf = path + " is not a socketley binary that says its version\n";
                return 1;
            }
        }
        else if (what == "deb" && pa.count == 4)
        {
            c.roll.source  = "deb:" + path;
            c.roll.sha256  = socketley::crypto::sha256_file(path);
            c.roll.version = std::string(pa.args[3]);
            if (c.roll.sha256.empty())
            {
                conn->write_buf = path + " cannot be read\n";
                return 1;
            }
        }
        else if (what == "release" && pa.count == 3)
        {
            c.roll.source  = "release";
            c.roll.version = path;
        }
        else
        {
            conn->write_buf = "usage: cluster update [--binary FILE | --deb FILE | --to VERSION | --status | --resume | --rollback]\n";
            return 1;
        }
        // Back to what runs now: this binary, or for a package the release it is.
        c.roll.previous = SOCKETLEY_VERSION;
        char exe[4096];
        const ssize_t n = ::readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (c.roll.source.starts_with("binary:") && n > 0)
        {
            c.roll.previous_source = "binary:" + std::string(exe, static_cast<size_t>(n));
            c.roll.previous_sha256 = socketley::crypto::sha256_file(c.roll.previous_source.substr(7));
        }
        else
            c.roll.previous_source = "release";
    }
    // Followers first, in id order, and the leader of now last, so it hands over once and not on every step.
    const auto voters = m_raft->voters();
    for (const auto id : voters)
        if (id != m_raft->leader_id())
            c.roll.order.push_back(id);
    if (m_raft->leader_id())
        c.roll.order.push_back(m_raft->leader_id());
    c.roll.now = step::draining;
    c.roll.at  = 0;
    return submit_cluster_command(*m_raft, c, conn->write_buf);
}

// Whether a drained node holds nothing any more, silent when it does not and saying what is left otherwise.
int daemon_handler::cmd_cluster_drained(ipc_connection* conn, const parsed_args& pa)
{
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    if (pa.count != 2 && pa.count != 3)
        return 1;
    const auto id = m_raft->find_node(std::string(pa.args[1]));
    const auto& st = m_raft->cluster();
    if (id == 0)
    {
        conn->write_buf = "no node of this cluster is named " + std::string(pa.args[1]) + "\n";
        return 2;
    }
    // `drain`, `force` or `undrain`: whether this node has applied that mark, whatever the node still holds.
    if (pa.count == 3)
    {
        const auto it = st.nodes.find(id);
        const bool drained = st.drained(id), forced = drained && it != st.nodes.end() && it->second.force;
        if (pa.args[2] == "undrain")
            return drained ? 1 : 0;
        return drained && forced == (pa.args[2] == "force") ? 0 : 1;
    }
    // The drain just asked for is in the log once this node has applied it.
    if (!st.drained(id))
    {
        conn->write_buf = std::string(pa.args[1]) + " is not drained yet\n";
        return 1;
    }
    std::string left;
    for (const auto& [name, held] : st.owners)
        if (held.count(id))
            left += (left.empty() ? "" : ", ") + name;
    if (left.empty())
        return 0;
    conn->write_buf = "still on " + std::string(pa.args[1]) + ": " + left + "\n";
    return 1;
}

int daemon_handler::cmd_cluster_placement(ipc_connection* conn)
{
    if (!m_raft)
    {
        conn->write_buf = raft_needed;
        return 1;
    }
    conn->write_buf = m_raft->placement();
    if (m_reconciler && !m_reconciler->report().empty())
    {
        conn->write_buf += "\nreplicas on this node:\n";
        size_t w = 0;
        for (const auto& r : m_reconciler->report())
            w = std::max(w, r.name.size());
        for (const auto& r : m_reconciler->report())
            conn->write_buf += "  " + r.name + std::string(w - r.name.size() + 2, ' ') + r.state
                             + (r.detail.empty() ? "" : "  " + r.detail) + "\n";
    }
    return 0;
}

void daemon_handler::stop_cluster()
{
    if (!m_owned_cluster)
        return;

    // Quarantined rather than reset, because cluster_discovery's publish timer
    // is an io_request inside the object and a reset would free storage a
    // completion still names.
    m_cluster = nullptr;
    m_manager.set_cluster_discovery(nullptr);

    const uint32_t tok = m_owned_cluster->retire();
    m_retired_handlers.push_back({std::move(m_owned_cluster), tok});
}

bool daemon_handler::start_cluster(const std::string& name, const std::string& dir)
{
    stop_cluster();

    m_cluster_want_dir = dir;

    auto cd = std::make_unique<cluster_discovery>(name, dir, socket_path, m_manager);
    cd->set_event_callback([this](const std::vector<cluster_event>& events) {
        m_manager.dispatch_cluster_events(events);

        // A daemon joining or leaving moves nothing in the local map, so a
        // script in a worker should not hear about it later than one in here
        // does.
        publish_cluster_view_to_workers();
    });

    if (!cd->start(m_loop))
    {
        m_cluster_error = cd->last_error();
        return false;
    }

    m_owned_cluster = std::move(cd);
    m_cluster = m_owned_cluster.get();
    m_manager.set_cluster_discovery(m_cluster);
    m_cluster_error.clear();
    return true;
}

// The sentence every surface gives when asked about clustering afterwards,
// because a daemon never given --cluster and one that could not honour it are
// two different states.
std::string daemon_handler::cluster_off_reason() const
{
    if (m_cluster_error.empty())
        return "daemon is not in cluster mode (use: daemon --name <n> --cluster <dir>)\n";

    return "cluster mode is off: " + m_cluster_error + "\n"
           "  this daemon is serving normally, but it publishes nothing into "
         + m_cluster_want_dir + " and no peer can see it.\n"
           "  give it a name no live daemon holds, or wait for the holder's "
           "heartbeat to age out, then: daemon --name <n> --cluster "
         + m_cluster_want_dir + "\n";
}

// One rule for a name that becomes a path component, here because a
// configuration file is a second way in and a second copy of it would drift.
static std::string daemon_name_refusal(const std::string& name)
{
    for (char c : name)
        if (c == '/' || c == '\\' || c == '\0')
            return "invalid daemon name: contains path separator\n";

    if (name == "." || name == ".." || name.empty())
        return "invalid daemon name\n";

    return {};
}

std::string daemon_handler::apply_startup_identity(const std::string& name,
                                                   const std::string& cluster_dir)
{
    if (!name.empty())
    {
        if (std::string why = daemon_name_refusal(name); !why.empty())
            return why;

        m_daemon_name = name;
        m_cluster_error.clear();
    }

    if (cluster_dir.empty())
        return {};

    // Named first for the same reason `daemon-cluster` asks for it: a cluster
    // directory identifies its members by name and this daemon has none yet.
    if (m_daemon_name.empty())
        return "cluster requires a daemon name: set both in the same table\n";

    if (!start_cluster(m_daemon_name, cluster_dir))
        return "cluster mode not enabled: " + m_cluster_error + "\n"
               "  this daemon keeps serving, but it publishes nothing into "
               + cluster_dir + " and no peer can see it.\n";

    return {};
}

int daemon_handler::cmd_daemon_name(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        if (m_daemon_name.empty())
        {
            conn->write_buf = "no daemon name set\n";
            return 1;
        }
        conn->write_buf = m_daemon_name + "\n";
        return 0;
    }

    std::string new_name(pa.args[1]);

    if (std::string why = daemon_name_refusal(new_name); !why.empty())
    {
        conn->write_buf = why;
        return 1;
    }

    // A rename the cluster cannot honour is refused whole, because keeping the
    // new name with clustering off cost the node its membership under a name
    // that was never in dispute.
    if (m_owned_cluster)
    {
        const std::string cluster_dir(m_owned_cluster->get_cluster_dir());
        const std::string old_name = m_daemon_name;

        m_daemon_name = new_name;
        if (start_cluster(new_name, cluster_dir))
            return 0;

        const std::string why = m_cluster_error;
        m_daemon_name = old_name;

        if (start_cluster(old_name, cluster_dir))
        {
            conn->write_buf = "rename refused: " + why + "\n"
                "  the daemon is still \"" + old_name + "\" and still in the cluster.\n";
        }
        else
        {
            conn->write_buf = "rename refused: " + why + "\n"
                "  and \"" + old_name + "\" could not be reclaimed either: "
                + m_cluster_error + "\n"
                "  cluster mode is now off; no peer can see this daemon.\n";
        }
        return 1;
    }

    // Not clustered, so nothing to republish, and any standing refusal named
    // the old name and stops describing this daemon.
    m_daemon_name = new_name;
    m_cluster_error.clear();
    return 0;
}

int daemon_handler::cmd_daemon_cluster(ipc_connection* conn, const parsed_args& pa)
{
    if (pa.count < 2)
    {
        if (!m_cluster)
        {
            conn->write_buf = "cluster not active\n";
            return 1;
        }
        conn->write_buf = std::string(m_cluster->get_cluster_dir()) + "\n";
        return 0;
    }

    if (m_daemon_name.empty())
    {
        conn->write_buf = "--cluster requires --name to be set first\n";
        return 1;
    }

    std::string cluster_dir(pa.args[1]);

    // Read before start_cluster(), which opens with stop_cluster() and so
    // unpublishes from whatever this daemon is in now.
    const std::string old_dir = m_owned_cluster
        ? std::string(m_owned_cluster->get_cluster_dir()) : std::string();

    // A flag that cannot be honoured is refused with the reason named, loudly
    // enough to survive the exit code, and accepting --cluster while running
    // without it is never on offer.
    if (!start_cluster(m_daemon_name, cluster_dir))
    {
        const std::string why = m_cluster_error;

        // Put back the way a refused `daemon --name` puts the old name back,
        // and for the sentence that refusal carries: the membership this
        // daemon already held was never in dispute.
        if (!old_dir.empty() && start_cluster(m_daemon_name, old_dir))
        {
            conn->write_buf = "cluster mode not enabled: " + why + "\n"
                "  nothing was published into " + cluster_dir +
                "; this daemon is still a member of " + old_dir + ".\n";
            return 1;
        }

        conn->write_buf = "cluster mode not enabled: " + why + "\n"
            "  this daemon keeps serving, but it publishes nothing into "
            + cluster_dir + " and no peer can see it.\n";
        if (!old_dir.empty())
            conn->write_buf += "  and " + old_dir + " could not be reclaimed "
                               "either: " + m_cluster_error + "\n";
        return 1;
    }

    return 0;
}

void daemon_handler::set_metrics_port(uint16_t port, bool bound)
{
    m_metrics_bound = bound;
    m_metrics_port = port;
}

void daemon_handler::set_config_path(std::string path)
{
    m_config_path = std::move(path);
}

// Named for what the caller means rather than exposing the reconciler itself,
// which is an invariant of this class and not a service it offers.
void daemon_handler::start_restored_workers()
{
    reconcile_proxy_workers();
}

// Every SOCKETLEY_* setting as this daemon and what it starts see it: its value and where that came from.
int daemon_handler::cmd_settings(ipc_connection* conn, const parsed_args& pa)
{
    namespace st = socketley::settings;
    bool all = false, json = false;
    for (size_t i = 1; i < pa.count; ++i)
    {
        switch (pa.hashes[i])
        {
            case fnv1a("-a"):
            case fnv1a("--all"):  all  = true; break;
            case fnv1a("-j"):
            case fnv1a("--json"): json = true; break;
            default:
                conn->write_buf = "unknown argument: " + std::string(pa.args[i]) +
                                  "\n  usage: socketley settings [-a|--all] [--json|-j]\n";
                return 1;
        }
    }
    static constexpr const char* audiences[] = {"tuning", "test", "command", "bootstrap", "internal"};
    struct row
    {
        std::string name, value, from;
        const st::setting* s;
    };
    std::vector<row> rows;
    size_t wn = 7, wv = 5;
    for (const st::setting& s : st::table)
    {
        if (!all && s.who != st::audience::tuning)
            continue;
        const char* v = std::getenv(std::string(s.name).c_str());
        row r{st::config_name(s), v && *v ? v : std::string(s.fallback),
              !(v && *v) ? "default" : st::from_file(s).load() ? "config" : "environment", &s};
        wn = std::max(wn, r.name.size());
        wv = std::max(wv, std::min<size_t>(r.value.size(), 40));
        rows.push_back(std::move(r));
    }
    std::string out;
    if (json)
    {
        out = "[";
        for (const row& r : rows)
        {
            out += out.size() > 1 ? "," : "";
            out += "{\"name\":" + socketley::json::quote(r.name) + ",\"env\":" + socketley::json::quote(std::string(r.s->name)) +
                   ",\"value\":" + socketley::json::quote(r.value) + ",\"from\":\"" + r.from + "\",\"for\":\"" +
                   audiences[static_cast<int>(r.s->who)] + "\",\"meaning\":" + socketley::json::quote(std::string(r.s->meaning)) +
                   "}";
        }
        out += "]\n";
    }
    else
    {
        const auto pad = [](std::string t, size_t w) { return t.size() >= w ? t + "  " : t + std::string(w - t.size() + 2, ' '); };
        out = pad("SETTING", wn) + pad("VALUE", wv) + pad("FROM", 11) + (all ? pad("FOR", 9) : std::string()) + "MEANING\n";
        for (const row& r : rows)
        {
            std::string value = r.value.size() > 40 ? r.value.substr(0, 37) + "..." : r.value;
            out += pad(r.name, wn) + pad(value, wv) + pad(r.from, 11) +
                   (all ? pad(audiences[static_cast<int>(r.s->who)], 9) : std::string()) + std::string(r.s->meaning) + "\n";
        }
    }
    conn->write_buf = std::move(out);
    return 0;
}

int daemon_handler::cmd_dashboard(ipc_connection* conn)
{
    if (m_metrics_port == 0)
    {
        // Named with the path and the table, because the message that stood
        // here sent the operator to `socketley.conf`, which is not the name of
        // any file this daemon reads, and to a bare assignment, which is a Lua
        // global the reader never looks at.  Following it produced this same
        // message again.
        conn->write_buf =
            "metrics endpoint not configured\n"
            "add this to " +
            (m_config_path.empty() ? std::string("the daemon's config.lua")
                                   : m_config_path) +
            " and restart the daemon:\n"
            "    daemon = { metrics_port = 9100 }\n";
        return 1;
    }

    // Named as this daemon's failure rather than printed as a URL, because the
    // process holding that port is almost always another daemon and its
    // dashboard is the one the operator would have been reading.
    if (!m_metrics_bound)
    {
        conn->write_buf =
            "metrics_port " + std::to_string(m_metrics_port) +
            " is configured but this daemon could not bind it\n"
            "something else holds it; `socketley daemons` lists the daemons "
            "running here\n";
        return 1;
    }

    conn->write_buf = "Dashboard: http://127.0.0.1:" + std::to_string(m_metrics_port) + "/\n";
    return 0;
}

// Frame one command's reply onto the outgoing stream, copied out of write_buf
// because that is scratch every cmd_* assigns to while out_buf is the only
// thing a write SQE is ever given.
void daemon_handler::append_response(ipc_connection* conn, int exit_code)
{
    conn->out_buf += static_cast<char>(exit_code);
    conn->out_buf += conn->write_buf;
    conn->out_buf += '\0';
}

// One write outstanding per connection with no read re-armed until it reports,
// which is what makes the buffer safe -- a write per command let a pipelined
// second command rebuild write_buf under the first, and left the two
// completions indistinguishable.
bool daemon_handler::send_response(ipc_connection* conn)
{
    char* base = conn->out_buf.data() + conn->write_off;
    const uint32_t len = static_cast<uint32_t>(conn->out_buf.size() - conn->write_off);

    conn->write_req.buffer = base;
    conn->write_req.length = len;

    // A link's end goes with the first byte of the reply, so the shell takes it in the read that starts the answer.
    if (conn->pass_fd >= 0 && conn->write_off == 0)
    {
        conn->pass_iov = {base, len};
        conn->pass_msg = {};
        conn->pass_msg.msg_iov = &conn->pass_iov;
        conn->pass_msg.msg_iovlen = 1;
        conn->pass_msg.msg_control = conn->pass_ctl;
        conn->pass_msg.msg_controllen = sizeof conn->pass_ctl;
        struct cmsghdr* c = CMSG_FIRSTHDR(&conn->pass_msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(c), &conn->pass_fd, sizeof(int));
        if (m_loop.submit_sendmsg(conn->fd, &conn->pass_msg, &conn->write_req))
        {
            conn->write_pending = true;
            return true;
        }
    }
    // Not sent with this reply, so the shell goes on through the daemon and the worker's end sees the link close.
    if (conn->pass_fd >= 0)
    {
        ::close(conn->pass_fd);
        conn->pass_fd = -1;
    }

    if (!m_loop.submit_write(conn->fd, base, len, &conn->write_req))
    {
        LOG_ERROR("daemon: a CLI reply could not be queued; closing the connection "
                  "rather than leaving the client waiting for it");
        return false;
    }

    conn->write_pending = true;
    return true;
}

bool daemon_handler::open_notifications(const std::string& webhook, const std::string& mail, const std::string& events,
                                        const std::string& state_dir, std::string& why)
{
    std::vector<socketley::notify_target> targets;
    m_alert_hook = !webhook.empty();
    m_alert_mail = !mail.empty();
    if (m_alert_mail)
    {
        // A mail runtime that mails every alert to its addresses, mail://<runtime>/<address>[,<address>...].
        std::vector<socketley::notify_target> one;
        if (!socketley::parse_notify_targets("alert-mail " + mail, one, why) || one.empty() ||
            one.front().k != socketley::notify_target::kind::mail)
        {
            why = "daemon.alert_mail is not mail://<runtime>/<address>: " + why;
            return false;
        }
        targets.push_back(std::move(one.front()));
        m_alert_out.set_runtimes(&m_manager, "daemon");
    }
    if (!webhook.empty())
    {
        socketley::notify_target t;
        t.name = "alerts";
        t.k    = socketley::notify_target::kind::webhook;
        if (!socketley::parse_http_url(webhook, t.http, why))
            return false;
        targets.push_back(std::move(t));
    }
    if (!events.empty())
    {
        // Every event is published under socketley/ on the broker, which may be made after the daemon starts: until
        // it runs, what is owed waits in the outbox.
        // A stream named by stream://<runtime>, or a runtime that is a stream, keeps them as records of the topic
        // socketley.events keyed by what they are about; a broker takes them under socketley/.
        socketley::notify_target t;
        t.name    = "events";
        t.k       = socketley::notify_target::kind::mqtt;
        t.runtime = events;
        t.topic   = "socketley";
        const runtime_instance* named = m_manager.get(events);
        if (events.starts_with("stream://") || (named && named->get_type() == runtime_stream))
        {
            t.k       = socketley::notify_target::kind::stream;
            t.runtime = events.starts_with("stream://") ? events.substr(9) : events;
            t.topic   = "socketley.events";
        }
        targets.push_back(std::move(t));
        m_alert_out.set_runtimes(&m_manager, "daemon");
        m_events = true;
    }
    m_alert_out.set_targets(std::move(targets));
    if (!m_alert_box.attach(m_fio))
    {
        why = "the alerts' handoff to the loop cannot be waited for";
        return false;
    }
    // An alert is never staged with a change, so a start has nothing to look for.
    return m_alert_out.open(state_dir, ".notify", 0, [](std::string_view) { return true; }, why);
}

int daemon_handler::resolver_cache_fd(std::string_view for_runtime)
{
    // The resolver's own shards share the region writable; everyone else reads it.
    if (m_resolver_name.empty() || for_runtime == m_resolver_name)
        return -1;
    const auto it = m_shared_regions.find(m_resolver_name);
    if (it == m_shared_regions.end() || it->second.fd() < 0)
        return -1;
    if (m_resolver_ro_of != it->second.fd() || m_resolver_ro_fd < 0)
    {
        if (m_resolver_ro_fd >= 0)
            ::close(m_resolver_ro_fd);
        // The same memfd opened again for reading alone, so a worker's map of it cannot be written.
        const std::string self = "/proc/self/fd/" + std::to_string(it->second.fd());
        m_resolver_ro_fd = ::open(self.c_str(), O_RDONLY | O_CLOEXEC);
        m_resolver_ro_of = it->second.fd();
    }
    return m_resolver_ro_fd;
}

void daemon_handler::send_alert(std::string body)
{
    m_alert_box.post_done([this, b = std::move(body)]() mutable {
        if (m_alert_mail)
            m_alert_out.add("alert-mail", b);
        if (m_alert_hook)
            m_alert_out.add("alerts", std::move(b));
    });
}

void daemon_handler::on_metrics_alert(proxy_supervisor* from, std::string_view payload)
{
    const runtime_instance* p = from ? from->placeholder() : nullptr;
    uint8_t to = 0;
    std::string_view sub, event, body;
    if (!p || !worker_proto::decode_alert_note(payload, to, sub, event, body))
        return;
    // A dns runtime tells events alone (its lists, its trust anchors, its zones' checks), under dns/<name>/.
    if (p->get_type() == runtime_dns)
    {
        const std::string mine = "dns/" + std::string(p->get_name()) + "/";
        if (m_events && (to & socketley::metrics::notify_events) && sub.starts_with(mine))
            send_event(std::string(sub), std::string(event));
        return;
    }
    // Only a metrics runtime raises alerts, so a frame from any other worker is not taken.
    if (p->get_type() != runtime_metrics)
        return;
    const bool hook = m_alert_hook && (to & socketley::metrics::notify_webhook);
    const bool mail = m_alert_mail && (to & socketley::metrics::notify_mail);
    if (hook || mail)
        m_alert_box.post_done([this, hook, mail, b = std::string(body)]() mutable {
            if (mail)
                m_alert_out.add("alert-mail", b);
            if (hook)
                m_alert_out.add("alerts", std::move(b));
        });
    if (m_events && (to & socketley::metrics::notify_events))
        send_event(std::string(sub), std::string(event));
}

void daemon_handler::send_event(std::string sub, std::string json)
{
    m_alert_box.post_done([this, s = std::move(sub), j = std::move(json)]() mutable
                          { m_alert_out.add("events", std::move(j), s, true); });
}

void daemon_handler::publish_runtime_events()
{
    if (!m_events)
        return;
    std::unordered_map<std::string, std::string, string_hash, string_equal> now;
    {
        std::shared_lock lock(m_manager.mutex);
        now.reserve(m_manager.list().size());
        for (const auto& [name, inst] : m_manager.list())
            now.emplace(name, "{\"name\":" + socketley::json::quote(name) + ",\"type\":" +
                                  socketley::json::quote(type_to_string(inst->get_type())) + ",\"state\":" +
                                  socketley::json::quote(state_to_string(inst->get_state())) +
                                  ",\"port\":" + std::to_string(inst->get_port()) + "}");
    }
    // Retained, so a subscriber that comes later reads how each runtime stands, and cleared for one that is gone.
    // A refused update leaves the old state recorded, so the next call sends it again.
    auto next = now;
    for (const auto& [name, json] : now)
        if (const auto it = m_event_states.find(name); it == m_event_states.end() || it->second != json)
            if (!m_alert_out.add("events", json, "runtimes/" + name + "/state", true))
            {
                if (it != m_event_states.end())
                    next[name] = it->second;
                else
                    next.erase(name);
            }
    for (const auto& [name, json] : m_event_states)
        if (!now.contains(name) && !m_alert_out.add("events", std::string(), "runtimes/" + name + "/state", true))
            next.emplace(name, json);
    m_event_states = std::move(next);
}
