#include "proxy_supervisor.h"
#include "../shared/runtime/cgroup.h"
#include "../shared/util/log_ring.h"
#include "../shared/net/fast_lo.h"
#include "../shared/ipc/worker_env.h"
#include "../shared/util/capabilities.h"

#include "../shared/ipc/peer_link.h"
#include "../shared/ipc/send_link.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "../shared/net/fd_placement.h"

#include <poll.h>

#include "../runtime/proxy/proxy_instance.h"
#include "../shared/loop/event_loop.h"
#include "../shared/util/logging.h"
#include "../shared/runtime/runtime_instance.h"
#include "../shared/persist/state_persistence.h"
#include "../shared/ipc/shard_target.h"
#include "../shared/ipc/worker_protocol.h"
#include "../shared/util/proc_stat.h"
#include "../shared/util/transparent_string.h"

namespace
{

// The descriptor the child finds its control socket on, fixed rather than
// passed in argv so its very first action can be a read.
constexpr int child_control_fd = 3;

// The shared aggregation table for a runtime that has one, at a fixed number
// both sides agree on, whose absence a worker reads as "not sharded" rather
// than as an error.
constexpr int child_shard_fd = 4;

// And the client-list region, at five for the reason four is four.
constexpr int child_clients_fd = 5;

// The map socket, separate from the control socket because a worker has to
// block for these answers, and tested rather than announced so a new worker
// under an old daemon degrades to its old refusals instead of hanging.
constexpr int child_map_fd = 6;

// And the shard mesh, one descriptor per sibling at slot j for shard j, so
// both sides do the same arithmetic and a child that finds none relays through
// the daemon.
// The grant channel, whose only cargo is the end of a link to another
// runtime's process; the control socket cannot carry one, because its reads
// are a standing recv and a recv with no control buffer drops the ancillary
// data a descriptor travels in.
constexpr int child_link_fd = 7;

constexpr int child_mesh_base = 8;

// The deadline line, past the whole mesh block so no shard count can reach it.
constexpr int child_deadline_fd = child_mesh_base + static_cast<int>(max_shards);

// The region every shard of a runtime maps (runtime_instance::shared_region_size()), one past the deadline line.
constexpr int child_shared_fd = child_deadline_fd + 1;

// daemon.resolver's cache region, read-only, one past it (worker_main's worker_resolver_cache_fd).
constexpr int child_resolver_cache_fd = child_shared_fd + 1;

// Every supervisor alive, for the sweep that reads all their lines at once,
// because the waits that block the daemon's loop sit inside one of them.
std::vector<proxy_supervisor*>& supervisors()
{
    static std::vector<proxy_supervisor*> all;
    return all;
}

std::function<void(proxy_supervisor*)>& wait_hook()
{
    static std::function<void(proxy_supervisor*)> h;
    return h;
}

std::function<void()>& spawn_hook()
{
    static std::function<void()> hook;
    return hook;
}

std::function<void(proxy_supervisor*)>& death_hook()
{
    static std::function<void(proxy_supervisor*)> hook;
    return hook;
}

std::string self_exe()
{
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0)
        return {};
    buf[n] = '\0';
    return std::string(buf);
}

} // namespace

proxy_supervisor::proxy_supervisor(runtime_instance* placeholder, std::string exec_path)
    : m_placeholder(placeholder)
    , m_exec_path(std::move(exec_path))
{
    if (m_exec_path.empty())
        m_exec_path = self_exe();
    supervisors().push_back(this);
}

proxy_supervisor::~proxy_supervisor()
{
    // A backstop for a supervisor destroyed without ever being retired, since
    // retire() gives up the placeholder and the channel while both are still
    // known to be alive.
    if (m_placeholder)
        m_placeholder->set_request_sink_override(nullptr);
    if (m_channel)
    {
        m_channel->drop_sink(this);
        m_channel->drop_origin(this);
    }
    shutdown();

    // After shutdown(), and giving the registration back is not what makes
    // this safe: a dropped completion still reads the owner token out of
    // m_poll_req, which is a member of the object being freed, so reaching
    // retire() first is what leaves nothing to be found.
    if (m_loop)
        m_loop->deregister_owner(this);

    auto& all = supervisors();
    all.erase(std::remove(all.begin(), all.end(), this), all.end());
}

void proxy_supervisor::set_event_loop(event_loop* loop)
{
    m_loop = loop;
    if (m_loop)
        m_owner_token = m_loop->register_owner(this);
}

uint32_t proxy_supervisor::retire()
{
    // The three holders the destructor lists, given up at the moment they are
    // all still known to exist, because the destructor now runs whenever the
    // ring finishes and cmd_remove frees the placeholder a few statements
    // after retiring.
    if (m_placeholder)
    {
        m_placeholder->set_request_sink_override(nullptr);
        m_placeholder = nullptr;
    }
    if (m_channel)
    {
        m_channel->drop_sink(this);
        m_channel->drop_origin(this);
        m_channel = nullptr;
    }

    // All three handlers, not just the publish, because a retired supervisor
    // still has whatever its child sent sitting in m_in and ingest() can still
    // walk it.
    m_on_publish = nullptr;
    m_on_deliver = nullptr;
    m_on_send_ref = nullptr;
    m_on_route   = nullptr;
    m_on_stats   = nullptr;

    // The deadline line goes now and not with the object, which waits out its last completions: a retired child is
    // watched by nobody, and its memfd would outlive the runtime by as long as that wait.
    m_deadline.close();
    set_placed({}, -1, -1);

    if (!m_loop)
        return 0;

    // Cancel the arm and let the descriptor go, because an arm nobody asked
    // back never reports and the count would never reach zero.
    close_control();

    event_loop* const loop = m_loop;
    const uint32_t    tok  = m_owner_token;

    // Cleared before the deregistration and never set again, which stops a
    // late arm putting this object back in the ring behind the quarantine's
    // back.
    m_loop        = nullptr;
    m_owner_token = 0;

    loop->deregister_owner(this);
    return tok;
}

void proxy_supervisor::arm_control_poll()
{
    if (!m_loop || m_control_fd < 0 || m_poll_armed)
        return;

    m_poll_mask  = POLLIN | (pending_out() ? POLLOUT : 0u);
    m_poll_req   = { this, nullptr, m_control_fd, 0, op_poll };
    m_poll_armed = m_loop->submit_poll_add(m_control_fd, m_poll_mask, &m_poll_req);

    // Not worth failing the runtime over, since the health tick still drains
    // this socket, but said out loud because that latency is two seconds.
    if (!m_poll_armed)
        LOG_WARN("proxy supervisor: could not arm the control socket; its "
                 "replies now wait for the health tick");
}

void proxy_supervisor::disarm_control_poll()
{
    if (!m_loop)
        return;

    // Cancel first and let the loop drop whatever still reports, or a
    // completion arriving after the close carries a token for an fd that may
    // belong to somebody else.
    if (m_poll_armed)
    {
        if (!m_loop->submit_poll_remove(&m_poll_req)) {}
        m_poll_armed = false;
    }
}

void proxy_supervisor::on_cqe(struct io_uring_cqe* cqe)
{
    // Which of the two descriptors reported, by the address of the request and
    // not the op type, since both are op_poll.
    if (static_cast<io_request*>(io_uring_cqe_get_data(cqe)) == &m_map_poll_req)
    {
        m_map_armed = false;
        poll_map();

        // Only if poll_map() did not close it, because re-arming on a worker's
        // EOF is a poll that reports readable for ever.
        arm_map_poll();
        return;
    }

    // Whatever the result this arm is spent, cleared before the drain so a
    // frame that writes back can re-arm rather than queue behind one that has
    // reported.
    m_poll_armed = false;
    m_poll_mask  = 0;

    // The backlog first, because the socket may have room now and a request
    // waiting in m_out is somebody's answer not yet asked for.
    flush_control();

    // Errors included: a poll that reports POLLHUP or an error is exactly the
    // case where the read below returns 0 and close_control() runs, which is
    // the death path this class already has.
    poll();

    arm_control_poll();
}

// Through the loop and not ::close(), because a descriptor the ring may still
// name is not the caller's to close -- and the immediacy shutdown() needs is
// still met, since the cancel's -ECANCELED lands on the next drain and SIGTERM
// follows on the next line.
void proxy_supervisor::close_control()
{
    // Here rather than at the eight call sites, because the three descriptors
    // have one lifetime between them -- though not the converse, since
    // poll_map() closes on its own EOF and leaves the control socket to report
    // it.
    close_map();
    close_link_chan();

    if (m_control_fd >= 0)
    {
        disarm_control_poll();
        if (m_loop)
            m_loop->close_fd(m_control_fd);
        else
            ::close(m_control_fd);
        m_control_fd = -1;

        // The outbound backlog dies with the socket it was addressed to, or it
        // is written to the next child ahead of that child's own config; m_in
        // deliberately does not go with it, because bytes read before the
        // child went away are complete frames still owed.
        m_out.clear();
        m_out_off = 0;
        m_out_owed.clear();
        m_out_lone.clear();
    }
}

// The same rule for the map socket, shorter because nothing is ever queued for
// it, and m_map_in goes with it since the only thing waiting on a partial
// request is the process that just died.
void proxy_supervisor::close_map()
{
    if (m_map_fd >= 0)
    {
        disarm_map_poll();
        if (m_loop)
            m_loop->close_fd(m_map_fd);
        else
            ::close(m_map_fd);
        m_map_fd = -1;
        m_map_in.clear();

        // A child that can no longer ask for the map is pushed the whole of it, which is what it asked for.
        if (!m_map_pushed)
        {
            m_map_pushed   = true;
            m_map_gen_held = 0;
        }
    }
}

// The grant channel goes the way the map socket does, and for the same reason:
// a descriptor left over from a previous child would be written to under a new
// child's number.
void proxy_supervisor::close_link_chan()
{
    if (m_link_chan_fd >= 0)
    {
        // Never armed on the ring -- the daemon only ever writes here -- so
        // this is a close and not a withdrawal.
        ::close(m_link_chan_fd);
        m_link_chan_fd = -1;
    }
}

bool proxy_supervisor::grant_peer_link(std::string_view peer, int fd)
{
    if (m_link_chan_fd < 0)
        return false;
    if (!socketley::peer_link::grant(m_link_chan_fd, peer, fd))
    {
        LOG_WARN(("peer links: could not hand " + std::string(peer)
                  + " to a worker; its crossings keep relaying").c_str());
        return false;
    }
    m_granted[std::string(peer)] = std::chrono::steady_clock::now();
    return true;
}

// The operator's terminal, handed over the same channel a peer link travels on
// and for the same reason: a descriptor cannot be pushed through the control
// socket's standing recv, which has no control buffer.
//
// Unlike a peer link this is not recorded in m_granted -- there is nothing to
// suppress a second grant of.  A session that outlives a worker is re-granted
// when the next one reports, because the descriptor belongs to the session and
// not to the process.
bool proxy_supervisor::grant_interactive(int fd)
{
    if (m_link_chan_fd < 0 || fd < 0)
        return false;
    if (!socketley::peer_link::grant(m_link_chan_fd,
                                     socketley::peer_link::interactive_marker, fd))
    {
        LOG_WARN("interactive: could not hand the session to a worker; what its "
                 "clients say will not reach the terminal");
        return false;
    }
    return true;
}

bool proxy_supervisor::grant_send_link(int fd)
{
    return m_link_chan_fd >= 0 && fd >= 0
           && socketley::peer_link::grant(m_link_chan_fd, socketley::send_link::marker, fd);
}

bool proxy_supervisor::grant_mesh_link(uint32_t shard, int fd)
{
    if (m_link_chan_fd < 0 || fd < 0)
        return false;
    if (!socketley::peer_link::grant(m_link_chan_fd, socketley::peer_link::mesh_name(shard), fd))
    {
        LOG_WARN((who() + "could not hand over the new link to shard " + std::to_string(shard)
                  + "; crossings to it keep relaying through the daemon").c_str());
        return false;
    }
    return true;
}

bool proxy_supervisor::grant_suppressed(std::string_view peer)
{
    // A plain unordered_map, so the key is built rather than looked up
    // through a transparent hash this one line does not justify.
    const auto it = m_granted.find(std::string(peer));
    if (it == m_granted.end())
        return false;

    // Long enough that a burst of relayed crossings produces one grant, short
    // enough that a link which failed to arrive is retried while the operator
    // is still looking at it.
    constexpr auto window = std::chrono::seconds(2);
    if (std::chrono::steady_clock::now() - it->second < window)
        return true;

    m_granted.erase(it);
    return false;
}

void proxy_supervisor::arm_map_poll()
{
    if (!m_loop || m_map_fd < 0 || m_map_armed)
        return;

    m_map_poll_req = { this, nullptr, m_map_fd, 0, op_poll };
    m_map_armed    = m_loop->submit_poll_add(m_map_fd, POLLIN, &m_map_poll_req);

    // Louder than the control socket's equivalent, because there is no health
    // tick behind this one: nothing else drains this descriptor, so a refused
    // arm is not latency, it is a worker blocked until its own deadline.
    if (!m_map_armed)
        LOG_WARN("proxy supervisor: could not arm the map socket; this "
                 "worker's socketley.create/start/stop/remove will time out");
}

void proxy_supervisor::disarm_map_poll()
{
    if (!m_loop)
        return;

    if (m_map_armed)
    {
        if (!m_loop->submit_poll_remove(&m_map_poll_req)) {}
        m_map_armed = false;
    }
}

// Whatever the child has asked for, handed on to be answered later, because
// `socketley.remove` of this worker's own runtime destroys this object inside
// its own completion.
void proxy_supervisor::poll_map()
{
    if (m_map_fd < 0)
        return;

    // MSG_DONTWAIT rather than O_NONBLOCK on the descriptor, because a flag on
    // the file description is shared by every dup of it and the two ends are
    // used in opposite ways.
    char buf[4096];
    for (;;)
    {
        const ssize_t n = ::recv(m_map_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0)
        {
            m_map_in.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0)
        {
            // The child let go of its end, which happens on every worker exit
            // and is reported by the control socket's own EOF.
            close_map();
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
        close_map();
        return;
    }

    worker_proto::frame_type type{};
    uint16_t                 ver   = 0;
    std::string              payload;
    bool                     fatal = false;

    while (worker_proto::take_frame(m_map_in, type, ver, payload, fatal))
    {
        if (type != worker_proto::frame_type::map_req || !m_on_map)
            continue;   // a frame this build cannot serve is skipped, not fatal

        uint64_t    ticket = 0;
        std::string op, name, config;
        if (!worker_proto::decode_map_request(payload, ticket, op, name, config))
            continue;

        // Answered here and now, because it changes nothing and the answer is what every later push is a delta onto.
        if (op == worker_proto::map_subscribe_op)
        {
            subscribe_map(ticket);
            continue;
        }

        // The dup the handler owns and closes, taken here while the descriptor
        // is certainly still open rather than on a later turn when this object
        // may be gone.
        const int reply_fd = ::fcntl(m_map_fd, F_DUPFD_CLOEXEC, 3);
        if (reply_fd < 0)
        {
            // Out of descriptors, and answering on m_map_fd directly is still
            // safe because nothing has been deferred yet.
            answer_map_request(m_map_fd, ticket, false,
                               "the daemon is out of file descriptors");
            continue;
        }

        m_on_map(ticket, reply_fd, std::move(op), std::move(name),
                 std::move(config));
    }

    if (fatal)
    {
        LOG_ERROR("proxy supervisor: malformed map frame from a worker");
        close_map();
    }
}

void proxy_supervisor::subscribe_map(uint64_t ticket)
{
    if (!m_map_source)
    {
        answer_map_request(m_map_fd, ticket, false, "this daemon does not hand out the runtime map");
        return;
    }
    const auto [full, gen] = m_map_source();
    m_map_pushed   = true;
    m_map_gen_held = gen;
    answer_map_request(m_map_fd, ticket, true, *full);
}

void proxy_supervisor::answer_map_request(int reply_fd, uint64_t ticket,
                                          bool ok, std::string_view err)
{
    if (reply_fd < 0)
        return;

    const std::string frame = worker_proto::frame(
        worker_proto::frame_type::map_rep,
        worker_proto::encode_map_reply(ticket, ok, err));

    // The send completes on its first attempt for any worker behaving as
    // workers behave, and the bound exists for one that writes requests and
    // never reads answers, which would otherwise stop the daemon's loop on its
    // behalf.
    static constexpr int reply_wait_ms = 250;

    size_t off = 0;
    while (off < frame.size())
    {
        const ssize_t n = ::send(reply_fd, frame.data() + off, frame.size() - off,
                                 MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0)
        {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            struct pollfd pfd{reply_fd, POLLOUT, 0};
            if (::poll(&pfd, 1, reply_wait_ms) > 0 && (pfd.revents & POLLOUT))
                continue;
            LOG_WARN("proxy supervisor: a worker would not take its map reply");
            break;
        }

        // The worker is gone.  There is nobody left to tell.
        break;
    }
}

// An explicit --cpus as cpuset.cpus takes it, and empty for every CPU.
static std::string cpu_list(const std::string& cpus)
{
    cpu_set_spec spec;
    std::string err;
    return !cpus.empty() && parse_cpu_set(cpus, spec, err) && !spec.all ? spec.to_string() : std::string();
}

// The lowest CPU of a sysfs CPU list (`0-7,16-23`), or `fallback` where the file is missing.
static uint32_t first_cpu_of(const std::string& path, uint32_t fallback)
{
    char buf[256];
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fallback;
    const ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    if (n <= 0 || buf[0] < '0' || buf[0] > '9')
        return fallback;
    buf[n] = 0;
    return static_cast<uint32_t>(std::strtoul(buf, nullptr, 10));
}

// The set's CPUs in the order shards take them, from the machine's topology in sysfs: one thread of every core
// before a second thread of any, and a last-level cache's cores before the next cache's.
static std::vector<uint32_t> shard_order(uint64_t mask)
{
    struct place
    {
        uint32_t cpu, core, llc;
        bool second;   // not the lowest thread of its core
    };
    std::vector<place> v;
    for (uint32_t c = 0; c < cpu_set_spec::max_cpus; ++c)
        if ((mask >> c) & 1)
        {
            const std::string dir = "/sys/devices/system/cpu/cpu" + std::to_string(c);
            const uint32_t core = first_cpu_of(dir + "/topology/thread_siblings_list", c);
            uint32_t llc = 0;
            for (int i = 3; i >= 2; --i)
                if (const std::string f = dir + "/cache/index" + std::to_string(i); first_cpu_of(f + "/level", 0) == 3)
                {
                    llc = first_cpu_of(f + "/shared_cpu_list", 0);
                    break;
                }
            v.push_back({c, core, llc, core != c});
        }
    std::stable_sort(v.begin(), v.end(), [](const place& a, const place& b) {
        return a.second != b.second ? !a.second : a.llc != b.llc ? a.llc < b.llc : a.cpu < b.cpu;
    });
    std::vector<uint32_t> out;
    out.reserve(v.size());
    for (const place& p : v)
        out.push_back(p.cpu);
    return out;
}

// A shard set that fits the daemon's CPUs gives each shard one of them, so two loops are never stacked on a core
// while another idles. A set starts where the CPUs carry the fewest shards of the other runtimes' sets alive now, so
// no two runtimes share a CPU while one is free and, where the set must wrap round, each CPU carries as few as the
// count allows; among those, on a CPU no other set's shard 0 is on (shard 0 carries most types' one-shard work), the
// round going on from the last set placed.
static cpu_set_spec shard_cpus(const cpu_set_spec& set, const std::string& name, uint32_t shards, uint32_t index,
                               proxy_supervisor* self)
{
    if (shards <= 1 || set.all || shards > set.count())
        return set;
    static uint32_t next = 0;
    const std::vector<uint32_t> order = shard_order(set.mask);
    const uint32_t n = static_cast<uint32_t>(order.size());
    int32_t base = -1;
    for (const proxy_supervisor* s : supervisors())
        if (s->placed_base() >= 0 && s->placed_name() == name)
        {
            base = s->placed_base();   // a shard started again, or a sibling, keeps the set where it is
            break;
        }
    if (base < 0)
    {
        uint32_t load[cpu_set_spec::max_cpus] = {};
        bool zero[cpu_set_spec::max_cpus] = {};
        for (const proxy_supervisor* s : supervisors())
            if (s != self && s->placed_cpu() >= 0 && s->placed_name() != name)
            {
                ++load[s->placed_cpu()];
                if (s->shard_index() == 0)
                    zero[s->placed_cpu()] = true;
            }
        uint64_t best = UINT64_MAX;
        for (uint32_t step = 0; step < n; ++step)
        {
            const uint32_t b = (next + step) % n;
            uint64_t cost = 0;
            for (uint32_t i = 0; i < shards; ++i)
                cost += load[order[(b + i) % n]];
            cost = cost * 2 + (zero[order[b]] ? 1 : 0);
            if (cost < best)
            {
                best = cost;
                base = static_cast<int32_t>(b);
            }
        }
        next = (static_cast<uint32_t>(base) + shards) % n;
    }
    const uint32_t cpu = order[(static_cast<uint32_t>(base) + index) % n];
    self->set_placed(name, base, static_cast<int32_t>(cpu));
    cpu_set_spec one;
    one.all = false;
    one.mask = uint64_t{1} << cpu;
    return one;
}

bool proxy_supervisor::spawn(const runtime_config& cfg)
{
    if (m_exec_path.empty())
    {
        LOG_ERROR("proxy supervisor: could not resolve own executable path");
        return false;
    }

    // The daemon's CPU set wherever this runtime asked for none of its own,
    // because a worker inherits the affinity mask in fact while its loop
    // believes otherwise.
    runtime_config effective = cfg;

    // Which of N this child is, the only field that differs between the N
    // frames, written into m_config_json so a restart replays the same index.
    effective.shard_index = m_shard_index;

    // Set here rather than carried over from the parsed config, because a
    // restart replays m_config_json and the ends this child was given have
    // been closed by then; a stale true would point it at its own descriptors.
    effective.mesh_wired = !m_mesh_fds.empty();

    if (m_loop)
    {
        if (effective.cpus.empty() && !m_loop->cpus().all)
            effective.cpus = shard_cpus(m_loop->cpus(), cfg.name, cfg.shards, m_shard_index, this).to_string();
    }

    // Keep the config so a restart can replay it without going back to disk,
    // which is the daemon's record for the child rather than for the operator.
    {
        state_persistence sp{std::filesystem::path{}};
        m_config_json = sp.format_json_pretty(effective);
    }

    // A fresh socketpair starts with an empty outbound buffer, or the first
    // thing the new child reads is frames addressed to the dead one.
    if (pending_out() != 0)
    {
        LOG_ERROR("proxy supervisor: outbound backlog survived into a new "
                  "worker's socket; dropping it");
        m_out.clear();
        m_out_off = 0;
        m_out_owed.clear();
        m_out_lone.clear();
    }

    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
    {
        LOG_ERROR("proxy supervisor: socketpair failed");
        return false;
    }

    // The control plane's own pair, whose failure is not a failure to spawn:
    // the worker keeps its refusals, which is a working proxy with four fewer
    // script calls.
    int mv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, mv) < 0)
    {
        LOG_WARN("proxy supervisor: no map socket for this worker; its "
                 "socketley.create/start/stop/remove will be refused");
        mv[0] = mv[1] = -1;
    }

    // The grant channel, SEQPACKET so two grants cannot arrive as one read and
    // leave the second one's descriptor behind.  Its failure is not a failure
    // to spawn: this runtime's crossings relay through the daemon, which is
    // what every crossing did before links existed.
    int lv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, lv) < 0)
    {
        LOG_WARN("proxy supervisor: no grant channel for this worker; its "
                 "crossings to other runtimes will relay through the daemon");
        lv[0] = lv[1] = -1;
    }

    // Whatever this class was still holding from a previous child, because a
    // leftover map descriptor would be armed on the ring under a new child's
    // number.
    close_map();
    close_link_chan();

    // A new child holds no links, so the record of who it has been introduced
    // to goes with the old one; keeping it would leave a restarted worker
    // relaying for ever, since the grant that would fix it is suppressed.
    m_granted.clear();

    // Before the fork, because after it only async-signal-safe calls are legal and this object allocates; the ring
    // probes' answers go with it, so a worker builds no throwaway rings to learn what the daemon already knows.
    const std::string ring_facts = event_loop::kernel_facts();
    const socketley::worker_env child_env(cfg.type == runtime_cache, {{"SOCKETLEY_RING_FACTS", ring_facts}});
    // Its stderr through a pipe of its own, so the daemon's recent log knows which runtime wrote each line.
    const int log_fd = log_ring::worker_pipe(cfg.name);
    // A mesh node's worker is given CAP_NET_ADMIN and CAP_NET_RAW, a shield's CAP_BPF and CAP_NET_ADMIN, decided here since
    // the child only makes calls.
    const socketley::caps::child_plan child_caps = socketley::caps::plan_for_worker(
        cfg.type == runtime_mesh && cfg.mesh_mode == 1 ? socketley::caps::role::mesh_node
        : cfg.type == runtime_shield                   ? socketley::caps::role::shield
                                                       : socketley::caps::role::other,
        m_exec_path.c_str());

    // The line this child's callbacks are watched through, made once and zeroed for every child, and not fatal when
    // it cannot be made: that child then watches itself and keeps its compiler closed under a limit.
    if (!m_deadline.mapped() && !m_deadline.create())
        LOG_WARN((who() + "no deadline line for this worker; a Lua callback with a deadline runs uncompiled there").c_str());
    m_deadline.reset();
    m_deadline_watch  = {};
    m_deadline_killed = false;

    // Its cgroup limited and opened before the fork, so the child starts inside it and is never without its limits.
    int cg_fd = -1;
    auto& cgroups = socketley::cgroup::host();
    std::string cg_err;
    if (cgroups.active())
    {
        if (cgroups.apply(cfg.name, socketley::cgroup::limits{cfg.memory_limit, cfg.cpu_limit, cpu_list(cfg.cpus)}, cg_err))
            cg_fd = cgroups.place(cfg.name, cfg.shards > 1 ? static_cast<int>(m_shard_index) : -1, cg_err);
    }
    else if (cfg.memory_limit || cfg.cpu_limit)
        cg_err = "--memory and --cpu need a cgroup delegated to the daemon, and " + cgroups.refusal();
    const bool cg_failed = cg_fd < 0 && !cg_err.empty();
    // What its cgroup has counted before this worker, so a kill is told from one before it.
    if (cg_fd >= 0 && m_oom_seen == UINT64_MAX)
        m_oom_seen = cgroups.read(cfg.name).events_oom_kill;

    const pid_t child = cg_failed ? -1 : socketley::cgroup::fork_into(cg_fd);
    const int fork_errno = errno;
    if (cg_fd >= 0 && child != 0)
        ::close(cg_fd);
    if (child < 0)
    {
        if (cg_failed)
            LOG_ERROR((who() + "not started: " + cg_err).c_str());
        else if (cg_fd >= 0)
            LOG_ERROR((who() + "could not be started in its cgroup: " + std::strerror(fork_errno)).c_str());
        if (log_fd >= 0) ::close(log_fd);
        ::close(sv[0]);
        ::close(sv[1]);
        if (mv[0] >= 0) ::close(mv[0]);
        if (mv[1] >= 0) ::close(mv[1]);
        if (lv[0] >= 0) ::close(lv[0]);
        if (lv[1] >= 0) ::close(lv[1]);
        LOG_ERROR("proxy supervisor: fork failed");
        return false;
    }

    if (child == 0)
    {
        // ── child ───────────────────────────────────────────────────────────
        // First, while no descriptor has been placed on a number it could take.
        if (log_fd >= 0 && ::dup2(log_fd, STDERR_FILENO) < 0) {}
        // Exactly four descriptors are meant to reach the worker -- /dev/null,
        // the daemon's stdout and stderr, and the control socket -- with the
        // fix at every creation site rather than here, because a descriptor
        // inheritable for a moment is inheritable during exactly this
        // function.
        ::close(sv[0]);
        if (mv[0] >= 0)
            ::close(mv[0]);
        if (lv[0] >= 0)
            ::close(lv[0]);

        // Every descriptor on its fixed number at once, so none is placed over another's source.
        socketley::fd_move moves[8 + max_shards];
        size_t n_moves = 0;
        moves[n_moves++] = {m_deadline.fd(), child_deadline_fd};
        moves[n_moves++] = {m_shared_fd, child_shared_fd};
        moves[n_moves++] = {m_resolver_cache_fd, child_resolver_cache_fd};
        moves[n_moves++] = {m_shard_region_fd, child_shard_fd};
        moves[n_moves++] = {m_shard_clients_fd, child_clients_fd};
        moves[n_moves++] = {lv[1], child_link_fd};
        moves[n_moves++] = {mv[1], child_map_fd};
        moves[n_moves++] = {sv[1], child_control_fd};
        if (m_mesh_fds.size() > max_shards)
            _exit(127);
        for (size_t j = 0; j < m_mesh_fds.size(); ++j)
            moves[n_moves++] = {m_mesh_fds[j], child_mesh_base + static_cast<int>(j)};
        if (!socketley::place_descriptors(moves, n_moves))
            _exit(127);

        // Its own session, so a Ctrl-C in the terminal that started the daemon
        // does not reach the worker before the daemon has stopped it properly.
        ::setsid();

        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0)
        {
            if (::dup2(devnull, STDIN_FILENO) < 0) {}
            if (devnull > 2)
                ::close(devnull);
        }

        socketley::caps::apply_in_child(child_caps);

        const char* path = m_exec_path.c_str();
        char* const argv[] = { const_cast<char*>(path),
                               const_cast<char*>("proxy-worker"), nullptr };
        ::execve(path, argv, child_env.envp());
        _exit(127);
    }

    // ── parent ──────────────────────────────────────────────────────────────
    if (log_fd >= 0)
        ::close(log_fd);
    ::close(sv[1]);
    if (mv[1] >= 0)
        ::close(mv[1]);
    if (lv[1] >= 0)
        ::close(lv[1]);
    m_pid          = child;
    socketley::fast_lo_adopt(child);
    if (spawn_hook())
        spawn_hook()();
    m_control_fd   = sv[0];
    m_map_fd       = mv[0];
    m_link_chan_fd = lv[0];

    // A new child has said nothing yet, or a restart would inherit the
    // previous one's report and await_startup() would answer for a process
    // that no longer exists.
    m_worker_state      = runtime_created;
    m_worker_state_seen = false;
    // The third of the family, left set by the previous child: it is what
    // decides whether the sentence naming worker_main() is produced, so a
    // replacement that is not a worker binary said nothing about why.
    m_saw_worker_frame  = false;

    // A new child starts with publish interest on, whatever the last one was told.
    m_publish_interest_sent = -1;

    const int fl = ::fcntl(m_control_fd, F_GETFL, 0);
    if (fl >= 0)
        if (::fcntl(m_control_fd, F_SETFL, fl | O_NONBLOCK) < 0) {}

    if (m_placeholder)
    {
        m_placeholder->set_pid(child);
        m_placeholder->set_shard_pid(m_shard_index, child);

        // Forked and not listening, lowered on every spawn and not only the
        // first, because a child being replaced re-enters exactly this window.
        m_placeholder->set_endpoint_live(false);
    }

    // The runtime map and the cluster view go before the config frame, because
    // the config frame runs the script and the cluster bindings decide once,
    // while they are built, whether a view exists.
    if (!m_cluster_view.empty())
        if (!write_frame(worker_proto::frame(worker_proto::frame_type::cluster,
                                             m_cluster_view))) {}

    // Only to a child with no map socket, because one with a socket asks when its runtime first reads the map.
    m_map_pushed   = m_map_fd < 0;
    m_map_gen_held = 0;
    if (m_map_pushed && m_map_source)
    {
        const auto [full, gen] = m_map_source();
        if (write_frame(worker_proto::frame(worker_proto::frame_type::runtime_map, *full)))
            m_map_gen_held = gen;
    }

    // The config is what the child waits for, and may be larger than the backlog a frame nobody waits on is held to
    // (a dns runtime of 100,000 zones: 5 MB of paths behind the map and the cluster view): admitted as one owed.
    if (std::string cfg = worker_proto::frame(worker_proto::frame_type::config, m_config_json);
        !write_frame(cfg, owed_cap(cfg.size())))
    {
        LOG_ERROR("proxy supervisor: could not send config to worker");
        shutdown();
        return false;
    }

    // After the config and not before it, unlike the two above, because only a
    // proxy is handed an endpoint table and the proxy does not exist until the
    // config has been read.
    m_endpoints_held = !m_endpoints.empty() &&
        write_frame(worker_proto::frame(worker_proto::frame_type::endpoints, m_endpoints));

    // Last, and only on the path that keeps the socket: an arm on a descriptor
    // a failed spawn is about to close is the completion-outliving-its-fd case
    // this file goes to some length to avoid.
    arm_control_poll();
    arm_map_poll();
    return true;
}

// ─── writing to the child ───────────────────────────────────────────────────
// Frames are queued and flushed as the socket takes them, because a dropped
// request frame answered `no such runtime` for a healthy runtime -- 298 of
// 10,000 pipelined `cache set` -- and the cap turns a real refusal into
// `overloaded`.
void proxy_supervisor::flush_control()
{
    while (m_out_off < m_out.size() && m_control_fd >= 0)
    {
        const ssize_t n = ::write(m_control_fd, m_out.data() + m_out_off,
                                  m_out.size() - m_out_off);
        if (n > 0)
        {
            m_out_off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;                       // the arm below waits for writability

        // Anything else is the child going away, which is close_control()'s
        // business and not a per-frame failure.
        close_control();
        return;
    }

    // Consumed prefix, dropped in one move rather than per write: erase(0, n) in
    // the loop is quadratic in the backlog, and the backlog is exactly the case
    // this exists for.
    if (m_out_off > 0)
    {
        if (m_out_off >= m_out.size())
        {
            m_out.clear();
            m_out_off = 0;
        }
        else if (m_out_off >= 64 * 1024)
        {
            m_out.erase(0, m_out_off);
            m_out_off = 0;
        }
    }

    // A backlog means the next thing worth waking for is writability, re-armed
    // rather than adjusted because the arm is one-shot.
    const unsigned want = POLLIN | (pending_out() ? POLLOUT : 0u);
    if (want != m_poll_mask)
    {
        disarm_control_poll();
        arm_control_poll();
    }
}

bool proxy_supervisor::write_frame(const std::string& framed, size_t cap)
{
    if (m_control_fd < 0 || framed.size() > worker_proto::part_limit)
        return false;

    const bool owed = cap != 0;
    const bool lone = owed && worker_proto::goes_in_pieces(framed.size());
    size_t queued = pending_out();
    if (!owed)
    {
        queued -= std::min(queued, m_out_owed.pending(m_out_total - pending_out()));
        cap = MAX_CONTROL_BACKLOG;
    }
    else if (!lone)
        queued -= std::min(queued, m_out_lone.pending(m_out_total - pending_out()));
    // A frame with nothing queued ahead of it goes at any size, as a worker's frame_writer lets one go: the cap
    // bounds a backlog, and a frame of max_payload past it would otherwise never reach the child.
    const size_t wire = worker_proto::wire_size(framed.size());
    if (queued != 0 &&
        !m_out_gate.admit(queued, wire, cap,
                          "proxy supervisor: control socket backlog full; the child "
                          "is not reading"))
        return false;

    worker_proto::append_wire(m_out, framed);
    m_out_total += wire;
    if (owed)
        m_out_owed.add(m_out_total, wire);
    if (lone)
        m_out_lone.add(m_out_total, wire);
    flush_control();
    // A flush that found the child gone closed the socket, and the frame went with it.
    return m_control_fd >= 0;
}

bool proxy_supervisor::send_deliver(std::string_view message)
{
    return write_frame(worker_proto::frame(worker_proto::frame_type::deliver,
                                           std::string(message)));
}

void proxy_supervisor::send_start()
{
    if (!write_frame(worker_proto::frame(worker_proto::frame_type::start, {}))) {}
}

void proxy_supervisor::send_reload(std::string_view lua_path)
{
    // Cleared at the ask rather than at the answer, because a clean reload
    // sends nothing and "no reload_err since the ask" is the only shape
    // success has.
    m_reload_error.clear();

    // The path goes with the ask.  The frame used to be empty, so the worker
    // reloaded the path it was SPAWNED with -- and `socketley edit NAME -r`,
    // which is dump, editor, import, reload-lua, changes exactly that path on
    // the placeholder.  The documented way to edit a script therefore reloaded
    // the old one.  An empty payload still means "the path you have", which is
    // what every caller that has nothing better to say sends.
    if (!write_frame(worker_proto::frame(worker_proto::frame_type::reload,
                                         lua_path))) {}
}

bool proxy_supervisor::send_replica_order(std::string_view payload)
{
    return write_frame(worker_proto::frame(worker_proto::frame_type::replica_order, payload));
}

void proxy_supervisor::send_config(std::string_view json)
{
    // Cleared at the ask for the reason send_reload() clears its own: a config
    // a worker took sends nothing back, so "no config_err since the ask" is the
    // only shape success has.
    m_config_error.clear();

    // The frame the worker was spawned with, sent again with the edited values
    // in it.  What the worker does with a second one is its decision and not
    // this side's: it takes the limits it reads per operation and leaves the
    // rest for the next start.
    if (std::string cfg = worker_proto::frame(worker_proto::frame_type::config, json);
        !write_frame(cfg, owed_cap(cfg.size()))) {}
}

void proxy_supervisor::send_publish_interest(bool on)
{
    // Dropped when the child already has it, the same way send_runtime_map()
    // drops a payload it has already sent: this is called on every health tick
    // and the answer changes only when a worker appears or leaves.
    const int want = on ? 1 : 0;
    if (m_publish_interest_sent == want)
        return;
    if (!write_frame(worker_proto::frame(worker_proto::frame_type::publish_interest,
                                         on ? "1" : "0")))
        return;
    m_publish_interest_sent = want;
}

std::string proxy_supervisor::take_reload_error()
{
    // Cleared explicitly rather than left to the move, because a moved-from
    // string is unspecified and empty here means the reload loaded.
    std::string out = std::move(m_reload_error);
    m_reload_error.clear();
    return out;
}

std::string proxy_supervisor::take_config_error()
{
    std::string out = std::move(m_config_error);
    m_config_error.clear();
    return out;
}

std::string proxy_supervisor::take_start_error()
{
    // Cleared explicitly for the reason take_reload_error() gives: a moved-from
    // string is valid but unspecified, and this member's whole meaning is
    // "empty means on_start ran".
    std::string out = std::move(m_start_error);
    m_start_error.clear();
    return out;
}

void proxy_supervisor::send_endpoints(const std::string& encoded_payload)
{
    // Dropped when this child already holds it, as send_runtime_map() drops a map it has sent.
    if (m_endpoints_held && encoded_payload == m_endpoints)
        return;
    m_endpoints = encoded_payload;
    m_endpoints_held = m_control_fd >= 0 &&
        write_frame(worker_proto::frame(worker_proto::frame_type::endpoints, m_endpoints));
}

void proxy_supervisor::send_runtime_map(const std::function<const std::string&()>& full, const std::string& delta,
                                        uint64_t gen)
{
    if (!m_map_pushed || gen == m_map_gen_held || m_control_fd < 0)
        return;

    // The delta only onto the generation it was taken against, and a frame that was not queued leaves the
    // child holding nothing this side knows of, so the next push is the whole map.
    const bool step = m_map_gen_held != 0 && m_map_gen_held + 1 == gen && !delta.empty();
    const bool sent = step
        ? write_frame(worker_proto::frame(worker_proto::frame_type::runtime_map_delta, delta))
        : write_frame(worker_proto::frame(worker_proto::frame_type::runtime_map, full()));
    m_map_gen_held = sent ? gen : 0;
}

void proxy_supervisor::send_cluster_event(const std::string& encoded_payload)
{
    if (encoded_payload.empty())
        return;
    if (!write_frame(worker_proto::frame(
            worker_proto::frame_type::cluster_ev, encoded_payload))) {}
}

void proxy_supervisor::send_cluster_view(const std::string& encoded_payload)
{
    // The same three rules as the map above, of which the middle one is what
    // makes the four cluster calls answerable in a script's top level.
    if (encoded_payload == m_cluster_view)
        return;

    if (m_control_fd < 0)
    {
        m_cluster_view = encoded_payload;
        return;
    }

    if (write_frame(worker_proto::frame(worker_proto::frame_type::cluster,
                                        encoded_payload)))
        m_cluster_view = encoded_payload;
}

void proxy_supervisor::send_publish(const std::string& encoded_payload)
{
    if (m_control_fd < 0)
        return;
    // A dropped frame is a message this worker's subscribers do not see, not
    // retried and not queued, because the alternative is an unbounded backlog
    // for messages whose value was being timely.
    if (!write_frame(worker_proto::frame(worker_proto::frame_type::publish, encoded_payload))) {}
}

void proxy_supervisor::shutdown()
{
    if (m_pid > 0)
    {
        // Ask first, because the worker stops its proxy while it still has a
        // ring to cancel into, which is the only way its connections close
        // cleanly.
        if (m_control_fd >= 0)
            if (!write_frame(worker_proto::frame(worker_proto::frame_type::shutdown, {}))) {}

        // Closing the socket is the backstop: a worker blocked somewhere that
        // never reads the frame still sees EOF and exits.
        close_control();

        ::kill(m_pid, SIGTERM);
        socketley::fast_lo_release(m_pid);

        // Reaped here if it has already gone and otherwise by the health
        // timer, because the daemon's event-loop thread does not block on a
        // child.
        if (::waitpid(m_pid, &m_stop_status, WNOHANG) > 0)
            m_pid = 0;

        // The placeholder stops naming a process the moment this supervisor
        // stops owning one, whether or not the reap succeeded.
        if (m_placeholder)
        {
            m_placeholder->set_pid(0);
            m_placeholder->set_shard_pid(m_shard_index, 0);
        }
    }
    close_control();
}

void proxy_supervisor::poll()
{
    // Retried here because nothing else would: on_cqe re-arms the map socket
    // from a completion that a refused submission never produces, and this
    // drain is the only thing the health tick calls.
    arm_map_poll();
    arm_control_poll();

    if (m_control_fd < 0)
        return;

    char buf[8192];
    for (size_t got = 0; got < max_read_per_poll;)
    {
        const ssize_t n = ::read(m_control_fd, buf, sizeof(buf));
        if (n > 0)
        {
            m_in.append(buf, static_cast<size_t>(n));
            got += static_cast<size_t>(n);
            continue;
        }
        if (n == 0)
        {
            // The child closed its end and is on its way out, though liveness
            // is still decided by waitpid so the policy runs in one place.
            close_control();
            break;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
        close_control();
        break;
    }

    ingest();
}

// Three things end this wait -- serving, refused, timeout -- all read with
// plain syscalls and none of them a waitpid of its own, because
// check_liveness() is the one place that reaps and the one place that applies
// the death policy.
proxy_supervisor::startup
proxy_supervisor::await_startup(std::chrono::milliseconds bound)
{
    const auto deadline = std::chrono::steady_clock::now() + bound;

    for (;;)
    {
        // Whatever is already buffered, before deciding anything, because on
        // the refusal path the frames and the EOF are both sitting in the
        // socket.
        poll();

        // And the map socket, which is what stops this being a deadlock: the
        // child's on_start is where the four map calls are written, so a
        // worker blocked on an answer would face a daemon blocked in this
        // loop.
        poll_map();

        if (m_placeholder && m_placeholder->get_state() == runtime_failed)
            return startup::refused;

        if (m_worker_state_seen && m_worker_state == runtime_running)
            return startup::serving;

        // The daemon's loop is held here while the child runs its top level
        // and on_start, so the deadline is watched from here meanwhile.
        sweep_deadlines();

        // Reaps, applies the policy, and may mark the placeholder failed or
        // fork a replacement, checked again at the top of the next turn.
        if (check_liveness())
            continue;

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return startup::pending;

        // Sleep on the descriptor rather than the clock, capped so a child
        // killed without closing its end is still noticed within a tick of the
        // cap.
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        int slice = static_cast<int>(std::min<std::chrono::milliseconds::rep>(
            remaining.count(), 20));
        if (slice < 0)
            slice = 0;

        if (m_control_fd >= 0 || m_map_fd >= 0)
        {
            // Both descriptors, because either can end this wait and watching
            // only the control socket cost the full slice on every turn.
            wait_on_sockets(slice);
        }
        else
        {
            // No socket left to wait on: the child is gone or never had one,
            // and the only thing that can still change is the reap above.
            // With no child either there is nothing for it to reap, so this
            // answers now rather than sleeping out the bound -- which is what
            // await_direct and await_routes already do, in the sentence one of
            // them puts on it: "waiting out the deadline for a corpse is the
            // difference between a refusal and a hang".
            if (m_pid <= 0)
                return startup::pending;
            struct timespec ts{0, static_cast<long>(slice) * 1000000L};
            if (::nanosleep(&ts, nullptr) < 0) {}
        }
    }
}

void proxy_supervisor::wait_on_sockets(int slice)
{
    // A frame larger than the socket takes waits in m_out, and nothing but this
    // loop runs while the daemon waits, so it is written on here or never.
    flush_control();
    struct pollfd pfds[2];
    nfds_t        n = 0;
    if (m_control_fd >= 0)
        pfds[n++] = {m_control_fd, static_cast<short>(POLLIN | (pending_out() ? POLLOUT : 0)), 0};
    if (m_map_fd >= 0)
        pfds[n++] = {m_map_fd, POLLIN, 0};
    if (n && ::poll(pfds, n, slice) < 0) {}
}

bool proxy_supervisor::send_direct(uint64_t ticket, std::string_view payload)
{
    if (!m_placeholder)
        return false;

    m_direct_ticket = ticket;
    m_direct_done   = false;
    m_direct_status = 0;
    m_direct_reply.clear();

    // The worker answers a chan_req by handing the payload to its own runtime,
    // so the target is this supervisor's own name and the frame is the one
    // serve_deferred writes.
    std::string f = worker_proto::frame(worker_proto::frame_type::chan_req,
                                        worker_proto::encode_chan_request(ticket, m_placeholder->get_name(), payload));
    const size_t cap = owed_cap(f.size());
    // A frame that did not go out is owed no answer: the slot left taken told every later command the child was busy,
    // its replacement included.
    if (!write_frame(std::move(f), cap))
    {
        m_direct_ticket = 0;
        return false;
    }
    return true;
}

bool proxy_supervisor::await_direct(uint64_t ticket,
                                    std::chrono::milliseconds bound,
                                    uint8_t& status, std::string& reply)
{
    const auto deadline = std::chrono::steady_clock::now() + bound;

    for (;;)
    {
        poll();

        // The map socket too, for the reason await_startup gives: a child
        // blocked on a map answer would face a daemon blocked here.
        poll_map();
        // And every other child, whose answers to this one's relayed crossings come on their own sockets.
        if (wait_hook())
            wait_hook()(this);

        if (m_direct_done && m_direct_ticket == ticket)
        {
            status = m_direct_status;
            reply  = m_direct_reply;
            m_direct_ticket = 0;
            m_direct_done   = false;
            return true;
        }

        sweep_deadlines();

        // An answer not waited for any longer frees the one slot: left taken, every later command for this child was
        // told it is busy, for as long as the child lived.
        const auto give_up = [this] {
            m_direct_ticket = 0;
            m_direct_done   = false;
            return false;
        };
        // A child that died owes nothing, and neither does its replacement, which was never asked.
        if (check_liveness())
            return give_up();
        if (m_control_fd < 0)
            return give_up();

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return give_up();

        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        int slice = static_cast<int>(std::min<std::chrono::milliseconds::rep>(
            remaining.count(), 20));
        if (slice < 0)
            slice = 0;

        wait_on_sockets(slice);
    }
}

// The reload half of the same idea, watching the declaration object the child
// installs rather than the flag beside it, which the health tick consumes --
// and a false here is not an error, because the declaration already held is
// still in force.
bool proxy_supervisor::await_routes(const void* previous,
                                    std::chrono::steady_clock::time_point deadline)
{
    for (;;)
    {
        poll();

        // The reload path reaches the script's top level again, so it reaches
        // the same four calls; see the note in await_startup().
        poll_map();

        if (m_placeholder && m_placeholder->worker_routes().get() != previous)
            return true;

        sweep_deadlines();

        // A child that has gone will never answer, checked after the drain so
        // a declaration sitting in the socket of an exited child is still
        // taken.
        if (check_liveness())
            continue;
        if (m_control_fd < 0 || m_pid <= 0)
            return false;

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return false;

        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        int slice = static_cast<int>(std::min<std::chrono::milliseconds::rep>(
            remaining.count(), 20));
        if (slice < 0)
            slice = 0;

        wait_on_sockets(slice);
    }
}

void proxy_supervisor::ingest()
{
    worker_proto::frame_type type{};
    uint16_t                 ver = 0;
    std::string_view         view;
    std::string              payload;
    bool                     fatal = false;

    // Walked by offset and cut once at the end, since erasing per frame moved the rest of the buffer for each.
    while (worker_proto::peek_frame(m_in, m_in_at, type, ver, view, fatal))
    {
        // Copied, since a handler that waits for a worker appends to m_in and moves what view points at.
        payload.assign(view.data(), view.size());
        // Any frame at all proves the child became a worker, which is the one
        // thing its exit status cannot tell us afterwards.
        m_saw_worker_frame = true;
        m_last_frame_at    = std::chrono::steady_clock::now();

        if (type == worker_proto::frame_type::mesh_part)
        {
            std::string whole;
            const auto step = m_part.take(payload, type, whole);
            if (step == worker_proto::part_joiner::step::broken)
            {
                fatal = true;
                break;
            }
            if (step == worker_proto::part_joiner::step::more)
                continue;
            payload.swap(whole);
        }

        switch (type)
        {
            case worker_proto::frame_type::stats:
                apply_stats(payload);
                // After the figures are in the placeholder and never before,
                // because the handler rebuilds the runtime map out of what
                // every runtime reports.
                if (m_on_stats)
                    m_on_stats();
                break;

            case worker_proto::frame_type::hello:
                break;

            case worker_proto::frame_type::series_pull:
                if (m_on_series)
                    m_on_series(this, std::move(payload));
                break;

            case worker_proto::frame_type::alert_note:
                if (m_on_alert)
                    m_on_alert(this, std::move(payload));
                break;

            case worker_proto::frame_type::routes:
            {
                // The declaration this child's script made, kept where
                // publish_endpoints() looks, with a republish asked for
                // because membership has not changed.
                auto rt = std::make_shared<route_table>();
                if (worker_proto::decode_routes(payload, *rt) && m_placeholder)
                {
                    m_placeholder->set_worker_routes(
                        std::shared_ptr<const route_table>(std::move(rt)));
                    m_routes_changed = true;
                }
                else
                {
                    LOG_WARN("worker sent a route declaration this build could "
                             "not read; the gateway in front keeps forwarding");
                }
                break;
            }

            case worker_proto::frame_type::reload_err:
                // Only sent when a reload failed and only between the ask and
                // the routes frame, so this is the answer cmd_reload_lua is
                // holding and it is read back there rather than logged.
                m_reload_error = payload;
                break;

            case worker_proto::frame_type::config_err:
                // Written by a child about to exit rather than serve, kept
                // rather than logged because the point of the frame is the
                // terminal that ran the command.
                m_config_error = payload;
                break;

            case worker_proto::frame_type::start_err:
                // The same shape one command along, sent only when on_start
                // raised and only before the `state` frame, so this is the
                // answer cmd_create is holding.
                m_start_error = payload;
                break;

            case worker_proto::frame_type::publish:
            {
                // The same frame this supervisor writes downward, arriving
                // from the other end, because a cache serving PUBLISH in a
                // worker has no other way to reach a subscriber.
                worker_proto::publish_wire p;
                if (m_on_publish && worker_proto::decode_publish(payload, p))
                    m_on_publish(this, p.cache_name, p.channel, p.message);
                break;
            }

            case worker_proto::frame_type::chan_rep:
            {
                // The answer to a request this supervisor put on the wire,
                // whose ticket is the channel's own, so nothing here has to
                // know what was asked.
                worker_proto::chan_reply_wire r;
                if (!worker_proto::decode_chan_reply(payload, r))
                    break;

                // A ticket the daemon minted for itself is answered into the
                // slot await_direct watches, and never into the channel, whose
                // parked table has no entry for it.
                if (r.ticket == m_direct_ticket && (r.ticket & direct_ticket_bit))
                {
                    m_direct_status = r.status;
                    m_direct_reply.assign(r.payload);
                    m_direct_done   = true;
                    break;
                }
                // The answer to a request of the daemon's own whose wait ended is nobody's.
                if (r.ticket & direct_ticket_bit)
                    break;

                if (m_channel &&
                    !m_channel->complete_deferred_from(this, r.ticket, static_cast<request_status>(r.status),
                                                       r.payload))
                    LOG_DEBUG((who() + "an answer named a request this worker was not asked; dropped").c_str());
                break;
            }

            case worker_proto::frame_type::chan_req:
                // A request from the worker's runtime for one it cannot see.
                on_chan_req(payload);
                break;

            case worker_proto::frame_type::deliver_to:
            {
                // `socketley.send` from the worker's script, or the sibling
                // half of a broadcast when the name is its own, routed by the
                // daemon with `this` passed so the sending shard is left out
                // of the fan-out.
                std::string name, message;
                if (m_on_deliver &&
                    worker_proto::decode_deliver_to(payload, name, message))
                    m_on_deliver(this, name, message);
                break;
            }

            case worker_proto::frame_type::send_ref:
            {
                // `self.send(handle, msg)` for a client one of this shard's
                // siblings holds, routed by the daemon, which holds every
                // shard's socket.
                conn_ref    ref{};
                std::string message;
                if (m_on_send_ref &&
                    worker_proto::decode_send_ref(payload, ref, message))
                    m_on_send_ref(this, ref, message);
                break;
            }

            case worker_proto::frame_type::route_up:
            {
                // A routing verb this child performed on a runtime it does not
                // hold, decoded here and resolved by the daemon, which holds
                // the map.
                std::string        to, frm, rp;
                worker_proto::route_op op{};
                conn_ref           ref{};
                if (m_on_route &&
                    worker_proto::decode_route_frame(payload, to, frm, op, ref, rp))
                    m_on_route(this, to, frm, op, ref, rp);
                break;
            }

            case worker_proto::frame_type::state:
                // created/running/stopped are still not adopted because the
                // daemon's record has one writer, but `failed` is: no command
                // causes it and this side cannot observe it, so a client whose
                // TLS cannot work read as Up in a worker and Failed in the
                // daemon -- and every state is remembered either way, which
                // await_startup() needs and writes nothing on.
                if (!payload.empty())
                {
                    m_worker_state =
                        static_cast<runtime_state>(static_cast<uint8_t>(payload[0]));
                    m_worker_state_seen = true;

                    // The one thing only the child can tell us -- the listener
                    // is up -- written through because the endpoint table is
                    // built from it, and raised once per transition so the
                    // caller republishes.
                    if (m_placeholder && m_worker_state == runtime_running &&
                        !m_placeholder->endpoint_live())
                    {
                        m_placeholder->set_endpoint_live(true);
                        m_reachability_changed = true;
                    }
                }

                if (!payload.empty() &&
                    static_cast<runtime_state>(static_cast<uint8_t>(payload[0]))
                        == runtime_failed &&
                    m_placeholder &&
                    m_placeholder->get_state() != runtime_failed)
                {
                    LOG_ERROR((who() + "the worker reported its runtime failed").c_str());
                    m_placeholder->mark_failed();
                    m_state_changed = true;   // collected by check_managed_health
                }
                break;

            default:
                break;   // unknown or wrong-direction frame: skipped by length
        }
    }

    if (fatal)
    {
        LOG_ERROR("proxy supervisor: malformed frame from worker, dropping control socket");
        close_control();
        m_in.clear();
        m_in_at = 0;
        m_part.clear();
    }
    else if (m_in_at > 0)
    {
        m_in.erase(0, m_in_at);
        m_in_at = 0;
    }
}

void proxy_supervisor::apply_stats(const std::string& payload)
{
    worker_proto::stats_wire s;
    if (!worker_proto::decode_stats(payload, s))
    {
        // Not a silent return, because a frame that will not decode makes
        // every later one suspect and the placeholder freezes on its last good
        // report.
        const std::string msg =
            "proxy supervisor: stats frame did not decode ("
            + std::to_string(payload.size())
            + " bytes); worker figures held at last good report";
        LOG_WARN(msg.c_str());
        return;
    }

    // Kept and not applied, because a placeholder stands for N processes and N
    // writers of one field means a reader sees whichever shard published most
    // recently; the sum is aggregate_worker_stats()'s to make, and these
    // figures are only the fallback for a runtime whose region could not be
    // created.
    m_last_stats.f      = s.f;
    m_last_stats.detail = std::move(s.detail);
    m_last_stats.seen   = true;
    m_figures_at        = std::chrono::steady_clock::now();
}

// Above lua_deadline::builtin_default_ms and its grace, 12.5 s, deliberately: a
// runaway callback is already ended by its own deadline, and reporting a wedge
// the runtime is about to resolve is noise.  What is left over is what no
// deadline covers -- a callback whose script set `callback_timeout_ms = 0`, and
// a loop that is not in Lua at all.
static constexpr auto wedge_silence = std::chrono::seconds(15);

// Half a core, sustained across the whole silent window.  A worker with nothing
// to do sits in poll_completions() and spends none.
static constexpr double wedge_cpu_share = 0.5;

void proxy_supervisor::check_wedged()
{
    if (m_pid <= 0)
    {
        m_wedged = false;
        return;
    }

    socketley::proc_stat st;
    if (!socketley::read_proc_stat(m_pid, st))
        return;   // the child is going away; check_liveness owns that
    const uint64_t ticks = st.utime + st.stime;

    const auto now = std::chrono::steady_clock::now();

    // The first sample establishes the baseline and accuses nobody, and so does
    // the first tick after a restart, which resets it.
    if (m_last_cpu_at.time_since_epoch().count() == 0)
    {
        m_last_cpu_ticks = ticks;
        m_last_cpu_at    = now;
        return;
    }

    const auto window = now - m_last_cpu_at;
    const double secs = std::chrono::duration<double>(window).count();
    const long   hz   = ::sysconf(_SC_CLK_TCK);
    const double cores = (secs > 0 && hz > 0)
        ? static_cast<double>(ticks - m_last_cpu_ticks) / static_cast<double>(hz) / secs
        : 0.0;

    m_last_cpu_ticks = ticks;
    m_last_cpu_at    = now;

    // A worker that has never spoken has no silence to measure yet; spawn()
    // stamps nothing and await_startup owns that window.
    const bool silent = m_last_frame_at.time_since_epoch().count() != 0
                     && now - m_last_frame_at > wedge_silence;

    // Once reported, a wedge ends with a frame, or with a whole silent window spent under the share, which is a
    // worker idle or blocked rather than the spin this reports; a dip of a second ends nothing.
    bool wedged = silent && (m_wedged || cores >= wedge_cpu_share);
    if (wedged && m_wedged)
    {
        if (cores >= wedge_cpu_share)
            m_cool_since = {};
        else if (m_cool_since.time_since_epoch().count() == 0)
            m_cool_since = now;
        else if (now - m_cool_since >= wedge_silence)
            wedged = false;
    }
    if (wedged == m_wedged)
        return;

    // On the edge only, because a stuck worker stays stuck and one line an
    // operator can find beats one a second they cannot.
    m_wedged = wedged;
    m_cool_since = {};
    if (m_placeholder)
        m_placeholder->set_unresponsive(wedged);

    const long long quiet = static_cast<long long>(
        std::chrono::duration_cast<std::chrono::seconds>(now - m_last_frame_at).count());
    char msg[256];
    if (wedged)
        snprintf(msg, sizeof(msg),
                 "worker pid %d has answered nothing for %llds while spending "
                 "%.2f cores; it is running and not serving",
                 static_cast<int>(m_pid), quiet, cores);
    else if (silent)
        snprintf(msg, sizeof(msg),
                 "worker pid %d has answered nothing for %llds and no longer spends "
                 "cpu; it is idle or blocked",
                 static_cast<int>(m_pid), quiet);
    else
        snprintf(msg, sizeof(msg), "worker pid %d is answering again",
                 static_cast<int>(m_pid));
    LOG_WARN((who() + msg).c_str());
}

void proxy_supervisor::check_deadline(uint64_t now_ns)
{
    deadline_slot::slot* line = m_deadline.get();
    if (m_pid <= 0 || !line || m_deadline_killed)
        return;

    deadline_slot::reading r;
    if (!deadline_slot::read(*line, r))
        return;

    switch (deadline_slot::judge(r, m_deadline_watch, now_ns))
    {
        case deadline_slot::verdict::none:
            return;

        case deadline_slot::verdict::stop:
            // To the thread that runs the loop, which is the one whose tid is the pid, and again on every sweep
            // until the callback ends, so a stop that landed between two invocations is not the last word.
            if (::syscall(SYS_tgkill, m_pid, m_pid, deadline_slot::stop_signal) < 0) {}
            return;

        case deadline_slot::verdict::replace:
        {
            // A trace the compiler made of the loop never reaches the hook, and this is the only way it ends.
            const std::string msg = who() + deadline_slot::named(*line) + " did not stop at its "
                                  + std::to_string(r.limit_ms) + "ms deadline; its worker is replaced";
            LOG_WARN(msg.c_str());
            ::kill(m_pid, SIGKILL);
            m_deadline_killed = true;
            return;
        }
    }
}

void proxy_supervisor::sweep_deadlines()
{
    static uint64_t last_ns = 0;
    const uint64_t now = deadline_slot::monotonic_ns();
    // A little under the period, so the timer's own sweep is never the one skipped.
    if (now - last_ns < uint64_t{deadline_slot::scan_ms} * 900000u)
        return;
    last_ns = now;
    for (proxy_supervisor* s : supervisors())
        s->check_deadline(now);
}

bool proxy_supervisor::any_watched()
{
    for (const proxy_supervisor* s : supervisors())
        if (s->m_pid > 0 && s->m_deadline.mapped())
            return true;
    return false;
}

bool proxy_supervisor::any_killed()
{
    for (const proxy_supervisor* s : supervisors())
        if (s->m_pid > 0 && s->m_deadline_killed)
            return true;
    return false;
}

void proxy_supervisor::set_wait_hook(std::function<void(proxy_supervisor*)> hook)
{
    wait_hook() = std::move(hook);
}

void proxy_supervisor::set_spawn_hook(std::function<void()> hook)
{
    spawn_hook() = std::move(hook);
}

void proxy_supervisor::set_death_hook(std::function<void(proxy_supervisor*)> hook)
{
    death_hook() = std::move(hook);
}

std::string proxy_supervisor::who() const
{
    std::string w = "runtime '";
    if (m_placeholder)
        w.append(m_placeholder->get_name());
    w += '\'';
    if (m_placeholder && m_placeholder->get_shards() > 1)
        w += " shard " + std::to_string(m_shard_index);
    w += ": ";
    return w;
}

bool proxy_supervisor::check_liveness()
{
    if (m_pid <= 0)
        return false;

    int   status = 0;
    const pid_t r = ::waitpid(m_pid, &status, WNOHANG);
    if (r <= 0)
        return false;      // still running, or not ours to reap

    socketley::fast_lo_release(m_pid);
    m_pid = 0;
    // The placeholder's copy goes with it: `stats` prints this number, and a pid
    // that has been reaped is worse than no pid at all — it is a number the
    // operator will go and look at, and by then it can belong to anything.
    if (m_placeholder)
    {
        m_placeholder->set_pid(0);
        m_placeholder->set_shard_pid(m_shard_index, 0);
    }
    close_control();
    m_in.clear();
    m_in_at = 0;
    m_part.clear();
    if (death_hook())
        death_hook()(this);

    // Every request handed to the dead child went with it, its answer included, so each is answered now and not
    // at the parked deadline thirty seconds on; a sibling shard waiting on them also waits to switch to its link.
    if (m_channel)
        if (const size_t gone = m_channel->drop_parked_for(this); gone > 0)
            LOG_WARN((who() + std::to_string(gone) + " request(s) it held were answered as dropped").c_str());

    // The binary and the status, because the usual cause is a worker binary
    // that never became a worker and the bare sentence sent operators looking
    // in the configuration path instead.
    {
        char msg[512];
        if (WIFEXITED(status))
            snprintf(msg, sizeof(msg),
                     "worker %s exited unexpectedly with status %d",
                     m_exec_path.c_str(), WEXITSTATUS(status));
        else if (WIFSIGNALED(status))
            snprintf(msg, sizeof(msg),
                     "worker %s was killed by signal %d (%s)",
                     m_exec_path.c_str(), WTERMSIG(status), strsignal(WTERMSIG(status)));
        else
            snprintf(msg, sizeof(msg), "worker %s exited unexpectedly",
                     m_exec_path.c_str());
        LOG_WARN((who() + msg).c_str());
    }

    // Killed at its --memory: counted, and a limit that kills it again and again leaves it failed instead of restarting.
    if (auto& cgroups = socketley::cgroup::host(); cgroups.active() && m_placeholder && WIFSIGNALED(status)
                                                   && WTERMSIG(status) == SIGKILL)
    {
        const uint64_t kills = cgroups.read(m_placeholder->get_name()).events_oom_kill;
        if (m_oom_seen != UINT64_MAX && kills > m_oom_seen)
        {
            const auto at = std::chrono::steady_clock::now();
            std::erase_if(m_oom_kills, [&](auto t) { return at - t > oom_kill_window; });
            m_oom_kills.push_back(at);
            LOG_WARN((who() + "killed by the kernel at its --memory " +
                      socketley::cgroup::format_memory(m_placeholder->get_memory_limit())).c_str());
            if (m_oom_kills.size() >= oom_kill_limit)
            {
                m_oom_seen = kills;
                LOG_ERROR((who() + "killed at its --memory " + std::to_string(oom_kill_limit) +
                           " times in five minutes, leaving it failed: give it more").c_str());
                m_placeholder->mark_failed();
                return true;
            }
        }
        m_oom_seen = kills;
    }

    // A child that died without ever answering a frame never read the config
    // it is about to be blamed for, and the one way to build that binary is to
    // leave `proxy-worker` undispatched.
    if (!m_saw_worker_frame && m_config_error.empty())
        m_config_error = m_exec_path +
                         " exited before it answered anything; a custom daemon "
                         "or worker binary must run worker_main() for argv[1] "
                         "== \"proxy-worker\"";

    // The one thing a child can tell us on the way out -- not a crash but a
    // configuration it will never accept -- so the runtime is left `failed`
    // where the operator can see it.
    if (WIFEXITED(status) && WEXITSTATUS(status) == worker_proto::exit_config_refused)
    {
        LOG_ERROR((who() + "the worker refused its configuration; not restarting it").c_str());
        if (m_placeholder)
            m_placeholder->mark_failed();
        return true;
    }

    // Restart, unless it is failing faster than it is serving.
    const auto now = std::chrono::steady_clock::now();
    if (now - m_last_restart > restart_burst_window)
        m_restarts = 0;
    m_last_restart = now;

    if (++m_restarts > restart_burst_limit)
    {
        LOG_ERROR((who() + "the worker restarted too often, leaving it failed").c_str());
        if (m_placeholder)
            m_placeholder->mark_failed();
        return true;
    }

    runtime_config cfg;
    {
        state_persistence sp{std::filesystem::path{}};
        if (!sp.parse_json_string(m_config_json, cfg))
        {
            if (m_placeholder)
                m_placeholder->mark_failed();
            return true;
        }
    }

    // New links to the siblings, which spawn() places in the child; the daemon's copies go once it has forked.
    if (m_on_respawn)
        m_on_respawn(this);
    const bool spawned = spawn(cfg);
    for (const int fd : m_mesh_fds)
        if (fd >= 0)
            ::close(fd);
    m_mesh_fds.clear();
    if (!spawned)
    {
        if (m_placeholder)
            m_placeholder->mark_failed();
        return true;
    }

    // The replacement is a different process with an empty store, so the
    // uptime restarts with it and the count is what tells an operator the
    // difference between a cache that has served all day and one that has not.
    if (m_placeholder)
    {
        m_placeholder->note_restart();
        m_placeholder->set_unresponsive(false);
    }
    m_wedged      = false;
    m_cool_since  = {};
    m_last_cpu_at = {};
    m_last_frame_at = {};

    send_start();
    return true;
}

// A write that does not queue means the child is gone or its backlog is full, and saying so
// keeps a ticket from being parked for something that will never answer.
bool proxy_supervisor::serve_deferred(uint64_t ticket, std::string_view target,
                                      std::string_view payload)
{
    if (!m_channel)
        return false;
    // `target` is this supervisor's own runtime by construction — the channel
    // only reaches here through the name this sink is registered under — but it
    // is sent rather than re-derived, so the two sides read the same field.
    // The channel's stamp goes along, so the worker's runtime knows who asks and whether it is a client's bytes.
    const request_stamp& stamp = request_channel::serving();
    std::string f = worker_proto::frame(worker_proto::frame_type::chan_req,
                                        worker_proto::encode_chan_request(ticket, target, payload, stamp.from,
                                                                          stamp.relayed));
    const size_t cap = owed_cap(f.size());
    return write_frame(std::move(f), cap);
}

std::string_view proxy_supervisor::request_from() const
{
    return m_placeholder ? std::string_view(m_placeholder->get_name()) : std::string_view();
}

request_status proxy_supervisor::refusal(std::string_view, size_t) const
{
    return m_channel && m_control_fd >= 0 ? request_status::overloaded : request_status::no_target;
}

// ─── the other direction ────────────────────────────────────────────────────

bool proxy_supervisor::send_deliver_ref(const conn_ref& ref,
                                       std::string_view message)
{
    return write_frame(worker_proto::frame(
        worker_proto::frame_type::deliver_ref,
        worker_proto::encode_send_ref(ref, message)));
}

bool proxy_supervisor::send_route(std::string_view to, std::string_view frm,
                                 worker_proto::route_op op, const conn_ref& ref,
                                 std::string_view payload)
{
    return write_frame(worker_proto::frame(
        worker_proto::frame_type::route_down,
        worker_proto::encode_route_frame(to, frm, op, ref, payload)));
}

void proxy_supervisor::on_chan_req(std::string_view payload)
{
    worker_proto::chan_request_wire q;
    if (!worker_proto::decode_chan_request(payload, q))
        return;

    const auto refuse = [&](request_status st) { write_answer(q.ticket, static_cast<uint8_t>(st), {}); };

    // The one cycle this arrangement can produce, cut here as the second lock
    // on a door the worker's own registration already closes.
    if (m_placeholder && q.target == m_placeholder->get_name())
    {
        refuse(request_status::no_target);
        return;
    }

    // The same door one notch finer, because `c#3` is not `c` and a shard
    // naming its own index would go straight back down the socket it came
    // from.
    {
        std::string_view base;
        uint32_t         idx = 0;
        if (m_placeholder && parse_shard_target(q.target, base, idx)
            && base == m_placeholder->get_name() && idx == m_shard_index)
        {
            LOG_WARN("a shard asked the daemon for its own slice; refused");
            refuse(request_status::no_target);
            return;
        }
    }

    // Stamped as this supervisor's runtime, whatever the frame says of its sender: the daemon knows which worker
    // asks. Whether the payload is a client's bytes passed on is the worker's to say.
    if (!m_channel ||
        !m_channel->post(this, q.ticket, q.target, q.payload, request_class::client, q.relayed))
    {
        // Nothing was taken, so no reply is coming and answering here is the
        // whole difference between a refusal and a hang; a channel that is
        // there refused it for being full.
        refuse(m_channel ? request_status::overloaded : request_status::no_target);
        return;
    }

    // This crossing was carried, which is the only evidence that exists that
    // the two processes have something to say to each other.  Asked after the
    // post so a target nothing answers for is never linked, and last so a
    // refusal to introduce them cannot cost the request that revealed them.
    if (m_on_peer)
        m_on_peer(this, std::string(q.target));
}

void proxy_supervisor::on_request_reply(uint64_t cookie, request_status st,
                                        std::string_view reply)
{
    write_answer(cookie, static_cast<uint8_t>(st), reply);
}

void proxy_supervisor::write_answer(uint64_t ticket, uint8_t status, std::string_view reply)
{
    std::string f   = worker_proto::frame(worker_proto::frame_type::chan_rep,
                                          worker_proto::encode_chan_reply(ticket, status, reply));
    const size_t cap = owed_cap(f.size());
    if (write_frame(std::move(f), cap) ||
        m_control_fd < 0)
        return;
    // An asker told nothing waits out its deadline, so past the room for answers it is told the way was full.
    if (m_channel)
        m_channel->note_overloaded(overload_bound::answer_way);
    if (!write_frame(worker_proto::frame(worker_proto::frame_type::chan_rep,
                                         worker_proto::encode_chan_reply(
                                             ticket, static_cast<uint8_t>(request_status::overloaded), {})),
                     SIZE_MAX)) {}
}
