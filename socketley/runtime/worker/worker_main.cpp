#include "worker_main.h"

#include <map>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <unordered_map>
#include <thread>
#include <vector>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "../proxy/proxy_instance.h"
#include "../server/server_instance.h"
#include "../client/client_instance.h"
#include "../../shared/crypto/cert_keeper.h"
#include "../../shared/crypto/scrypt.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/crypto/ticket_keys.h"
#include "../../shared/ipc/request_channel.h"
#include "../../shared/net/endpoint_table.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/turn_clock.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/heap_trim.h"
#include "../../shared/util/image_trim.h"
#include "../../shared/ipc/exit_bound.h"
#include "../../shared/ipc/memfd_region.h"
#include <sys/mman.h>
#include "../../shared/dns/cache.h"
#include "../../shared/net/dns_client.h"
#include "../../shared/lua/lua_context.h"
#include "../../shared/runtime/runtime_config_apply.h"
#include "../../shared/ipc/route_relay.h"
#include "../../shared/runtime/runtime_factory.h"
#include "../../shared/runtime/type_registry.h"
#include "../../shared/runtime/runtime_instance.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/persist/state_persistence.h"
#include "../../shared/loop/frame_writer.h"
#include "../../shared/ipc/peer_link.h"
#include "../../shared/ipc/send_link_server.h"
#include "../../shared/ipc/shard_mesh.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/ipc/worker_protocol.h"
#include "../../shared/ipc/deadline_slot.h"

namespace
{

// How often the worker publishes its figures, defined in worker_protocol.h
// because the daemon coalesces its map pushes to the same period -- and the
// shard table's descriptor number, named on both sides on purpose, because the
// number is the whole of the contract between two processes.
constexpr int worker_shard_fd = 4;

// And the client-list region, on the same contract and named on both sides for
// the same reason.
constexpr int worker_clients_fd = 5;

// The control plane, a second socket because this process has to block on the
// answer and the control socket's writes queue for the ring while its reads
// are a standing recv -- absent is not an error but the refusal an older
// daemon's worker has always had.
constexpr int worker_map_fd = 6;

// The grant channel, read here in the constructor rather than at the point of
// use, because by then this process has a ring and an eventfd of its own and
// one of them is sitting on this number.
constexpr int worker_link_fd = 7;

// And the mesh block, which must agree with proxy_supervisor's
// child_mesh_base.  Whether the block is there at all is read from the config
// and never from the descriptors: with no mesh the loop's own eventfd lands on
// this number, and a worker that probed it armed a recv on its own wakeup and
// then closed it.
constexpr int worker_mesh_base = 8;

// Which slots of the block hold a socketpair end at exec, read before this process opens a descriptor of its own: a
// shard restarted while a sibling would not take its new end has a hole in the block, and the loop's eventfd lands in it.
uint64_t g_inherited_mesh = 0;

void note_inherited_mesh()
{
    static_assert(max_shards <= 64, "one bit per slot");
    for (uint32_t j = 0; j < max_shards; ++j)
    {
        const int fd = worker_mesh_base + static_cast<int>(j);
        int type = 0;
        socklen_t tlen = sizeof type;
        struct sockaddr_storage sa{};
        socklen_t alen = sizeof sa;
        if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tlen) == 0 && type == SOCK_STREAM
            && ::getsockname(fd, reinterpret_cast<struct sockaddr*>(&sa), &alen) == 0 && sa.ss_family == AF_UNIX)
            g_inherited_mesh |= uint64_t{1} << j;
    }
}

// The line the daemon watches this worker's Lua callbacks through, past the
// whole mesh block so no shard count can reach it, agreeing with
// proxy_supervisor's child_deadline_fd.
constexpr int worker_deadline_fd = worker_mesh_base + static_cast<int>(max_shards);

// The region every shard of this runtime maps, agreeing with proxy_supervisor's child_shared_fd.
constexpr int worker_shared_fd = worker_deadline_fd + 1;

// daemon.resolver's cache region, read-only, agreeing with proxy_supervisor's child_resolver_cache_fd.
constexpr int worker_resolver_cache_fd = worker_shared_fd + 1;

constexpr auto stats_interval =
    std::chrono::milliseconds(worker_proto::stats_interval_ms);

// A backstop and not a schedule: a worker with nothing to say has no deadline,
// and poll_completions() has no infinite wait, so thirty seconds is 0.03
// wakeups a second against the cost of sleeping through a frame for ever.
constexpr int idle_wait_ms = 30000;

// The longest the loop will wait when it has no notification it can trust,
// kept as a constant so the fallback and the thing it replaces are visibly the
// same number.
constexpr int ctl_fallback_ms = 20;

// How long a map call may hold this worker's loop, above the daemon's own 2000
// ms bound because timing out cancels nothing -- the create still happens and
// the script is told false for something that succeeded.
constexpr int map_wait_ms = 5000;

// SIGTERM asked for and not yet acted on, caught rather than ignored so the
// shutdown frame and the signal take one path out -- with the default
// disposition the worker died mid-unwind and on_stop never ran.
volatile sig_atomic_t g_term_requested = 0;

// How long an unwind may take before this process stops waiting for itself,
// five seconds because that is already the supervisor's escalation -- what the
// alarm changes is who enforces it when the daemon is what died.
constexpr unsigned worker_term_grace_sec = 5;

// Re-armed only once a stop has been asked for, so a dump outside an exit
// arms nothing.
void worker_widen_exit_bound(unsigned seconds)
{
    if (g_term_requested)
        ::alarm(seconds);
}

extern "C" void worker_on_term(int)
{
    g_term_requested = 1;

    // A stop that was asked for unwinds on the alarm below and not on the
    // daemon's lifetime, which in a graceful shutdown ends while this unwinds.
    if (::prctl(PR_SET_PDEATHSIG, 0) < 0) {}

    // The flag only ends a worker that reaches the top of its loop, so a
    // wedged one keeps its share of the listening socket, and alarm(2) is
    // async-signal-safe with a default action that terminates.
    // A runtime holding its exit when the signal comes keeps the bound it widened to.
    ::alarm(socketley::hold_exit ? socketley::leave_exit_bound_sec : worker_term_grace_sec);
}

// ─── Whose worker is this ───────────────────────────────────────────────────
// The creator of my control socket must still be my parent, proved by
// SO_PEERCRED against getppid() at startup and again before the bind, with
// PR_SET_PDEATHSIG holding the rule for the rest of the worker's life -- and
// the signal is SIGKILL because a SIGSTOPped shard runs no handler, made safe
// by clearing it only for a stop the daemon asked for.
pid_t control_socket_creator(int fd)
{
    struct ucred cr{};
    socklen_t    len = sizeof(cr);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) < 0)
        return -1;
    return static_cast<pid_t>(cr.pid);
}

bool claim_current_daemon(int control_fd)
{
    const pid_t creator = control_socket_creator(control_fd);
    if (creator <= 0)
        return false;
    return ::getppid() == creator;
}

// The worker's writer and the shard mesh's links share one bounded-backlog
// writer, because two of them is two places to get the EAGAIN case wrong.
using control_writer = frame_writer;
// A request or an answer to the daemon is let past the writer's cap as the daemon lets one past its own.
constexpr size_t owed_backlog = frame_writer::MAX_BACKLOG + worker_proto::owed_backlog;
// What a request or answer of `size` is admitted under, past which the asker is told the way was full.
constexpr size_t owed_cap(size_t size) { return frame_writer::MAX_BACKLOG + worker_proto::owed_cap_for(size); }
static_assert(request_channel::MAX_PENDING_CLIENT_BYTES >= worker_proto::part_limit,
              "a request the daemon leg carries in pieces must fit the channel's queue");

// Every runtime this process does not hold, as the mirror of
// proxy_supervisor's sink: the request goes out on the control socket, the
// daemon resolves the name, and the answer comes back as a chan_rep.
class remote_sink : public deferred_request_sink
{
public:
    explicit remote_sink(control_writer* w) : m_w(w) {}

    bool serve_deferred(uint64_t ticket, std::string_view target,
                        std::string_view payload) override
    {
        // The name travels with the request because this process cannot
        // resolve it, and false means the backlog is full, so the channel
        // answers the origin rather than parking a ticket nothing will
        // complete.  One past max_payload goes in pieces.
        // The stamp goes along; the daemon takes the relayed bit from it and names the sender itself.
        const request_stamp& stamp = request_channel::serving();
        const size_t size = worker_proto::chan_request_frame_size(target, payload, stamp.from);
        if (!worker_proto::write_wire(*m_w, size, [&](std::string& out) {
                worker_proto::append_chan_request_frame(out, ticket, target, payload, stamp.from, stamp.relayed);
            }, owed_cap(size)))
            return false;
        m_w->note_owed(worker_proto::wire_size(size), worker_proto::goes_in_pieces(size));
        return true;
    }

    // It carries a relayed request on, stamp and all, and the runtime that serves it judges.
    bool takes_relayed() const override { return true; }

    // What one frame holds, which a runtime that sizes its own crossings keeps to, though a longer request goes in pieces.
    size_t request_room(std::string_view target) const override
    {
        const size_t envelope = worker_proto::chan_request_frame_size(target, {}) - worker_proto::header_size;
        return envelope < worker_proto::max_payload ? worker_proto::max_payload - envelope : 0;
    }

    // Refused with the daemon still there is the way being full, which is not the target being gone.
    request_status refusal(std::string_view, size_t) const override
    {
        return m_w->dead() ? request_status::no_target : request_status::overloaded;
    }

private:
    control_writer* m_w;
};

// Arming the control fd on this worker's own ring makes the wait end when the
// frame arrives, which took a cross-process `cache set` from 20.00 ms to the
// cost of the command.
class worker : public io_handler, public route_relay::sink,
               public request_origin
{
public:
    explicit worker(int control_fd)
        : m_fd(control_fd), m_writer(control_fd), m_remote(&m_writer)
    {
        // Before the first frame is read, because a runtime_map frame can be
        // the first and writing to that map here would build a runtime that
        // exists in this process alone.
        m_manager.mark_replica();

        // The map sink is installed in the constructor rather than in
        // on_config(), because lua_context decides at binding time whether the
        // four calls are refused and the script's table is built during the
        // config frame's load.
        // Taken here for the reason stated at worker_link_fd: this is the last
        // moment the number can only be what the daemon placed.
        if (::fcntl(worker_link_fd, F_GETFD, 0) >= 0)
            m_link_chan_fd = worker_link_fd;

        if (::fcntl(worker_map_fd, F_GETFD, 0) >= 0)
        {
            m_map_fd = worker_map_fd;
            m_manager.set_map_sink(
                [this](std::string_view op, std::string_view name,
                       std::string_view config, std::string& err) -> bool
                {
                    if (!map_request(op, name, config, err))
                        return false;

                    // A script that stops its own runtime runs on_stop()'s
                    // body here, because the daemon has stopped the
                    // placeholder and this process's object has not -- so the
                    // next line armed a timer that can never fire and was
                    // answered with a live id.
                    if (m_rt && name == m_rt->get_name() &&
                        (op == "stop" || op == "remove"))
                        on_stop();

                    return true;
                });

            // And routing, under the same condition and for the same
            // binding-time reason, because its verbs are frames on the control
            // socket and `open` starts with a question the map socket alone
            // can answer.
            m_manager.set_route_sink(this);

            // The map asked for at its first read, and only with a map socket, because without one the daemon
            // pushes it as it always has.
            m_manager.set_replica_fill([this] { fill_replica(); });
        }
    }

    // The control socket's recv and the control writer's send, told apart by
    // the request address rather than the op type, because two submissions of
    // the same shape are otherwise indistinguishable.
    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (!req)
            return;

        if (m_writer.owns_request(req))
        {
            m_writer.on_send_cqe(cqe->res);
            return;
        }

        if (req != &m_ctl_req)
            return;

        // A recv and not a readiness notification, so the bytes are already
        // here and the read that used to follow the poll is what this
        // replaces.
        m_ctl_armed = false;

        const int res = cqe->res;
        if (res > 0)
        {
            m_in.append(m_ctl_buf, static_cast<size_t>(res));
            return;
        }

        if (res == 0)
        {
            m_ctl_eof = true;                 // the daemon closed
            return;
        }

        // Nothing arrived and nothing is wrong: re-armed at the end of the
        // turn, and the wait before it is clamped because m_ctl_armed is false.
        if (res == -EAGAIN || res == -EWOULDBLOCK || res == -EINTR ||
            res == -ECANCELED)
            return;

        // A recv that failed for any other reason is the socket, and the socket
        // is the only thing this worker is reachable through.
        LOG_ERROR("proxy worker: the control socket could not be read");
        m_ctl_eof = true;
    }

    int run()
    {
        // The daemon may die while we are serving, and this makes a write to
        // the closed control socket end the process instead of raising
        // SIGPIPE.
        signal(SIGPIPE, SIG_IGN);

        // Before anything is bound, so the window between the fork and the
        // first frame is covered too.
        {
            struct sigaction sa{};
            sa.sa_handler = worker_on_term;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;              // no SA_RESTART: a slow poll should
                                          // return so the loop can see the flag
            if (::sigaction(SIGTERM, &sa, nullptr) < 0) {}
        }
        socketley::widen_exit_bound = worker_widen_exit_bound;

        // No ring yet, because io_uring fixes a ring's flags at creation and
        // the config frame is the only thing that tells a worker anything --
        // so on_config() builds the ring.
        set_nonblocking(m_fd);
        send_hello();

        auto last_stats = std::chrono::steady_clock::now();

        // The one clock read a turn, the loop's own when it dispatched, carried
        // into the next turn's wait, because three reads a turn were 3% of a
        // worker answering one connection.
        auto now = last_stats;

        // The publish is on-change now rather than a heartbeat, because the
        // counters live in shared memory and an idle worker's turn that
        // delivered no completion cannot have produced anything worth saying
        // -- which gives up only a figure that moves with the clock alone, and
        // every candidate is driven by an SQE in this ring.
        bool stats_dirty = true;

        while (!m_done && !g_term_requested)
        {
            // One drain pass waiting until the next thing this loop owes
            // somebody, because a flat 20 ms was a 50 Hz clock costing 0.13%
            // of a core per idle runtime -- with the fallback constant
            // covering exactly the two states where no arm stands: a
            // submission the ring refused, and an arm whose mask predates what
            // is now being waited for.
            int wait_ms = idle_wait_ms;
            if (stats_dirty)
            {
                const auto since = now - last_stats;
                wait_ms = 0;
                if (since < stats_interval)
                    wait_ms = static_cast<int>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            stats_interval - since).count()) + 1;   // round up:
                                                            // a truncated 0
                                                            // would spin
            }
            // A certificate watched on disk or an --acme issue in progress is looked at on time, not at the next completion.
            if (const int due = cert_keeper::due_in_ms(); due >= 0)
                wait_ms = std::min(wait_ms, due);

            // Before the ring exists poll_completions() returns at once
            // whatever timeout it is handed, so the wait comes from a poll on
            // the control socket, which is its own notification.
            if (m_loop.ring_open())
            {
                // The two states the ring cannot end on its own -- no recv
                // standing, or bytes queued with no send standing -- since an
                // in-flight send ends with a completion.
                if (!m_ctl_armed || m_writer.needs_retry())
                    wait_ms = std::min(wait_ms, ctl_fallback_ms);

                // The grant channel too: a refused submission leaves this
                // worker deaf to the link that would end its relaying.
                if (m_link_recv && !m_link_recv->armed())
                    wait_ms = std::min(wait_ms, ctl_fallback_ms);

                // The same two states per link, because a standing recv is
                // ended by a peer's frame and only a submission get_sqe()
                // refused needs a clamp.  Through for_each_link(), because the
                // pump below uses it and a clamp that walked the mesh alone
                // slept up to thirty seconds on a peer link the same refusal
                // had left unarmed -- and a one-shard worker has no mesh at
                // all, so the walk was over nothing.
                if (m_waker && m_waker->needs_wake())
                    wait_ms = std::min(wait_ms, ctl_fallback_ms);
                for_each_link([&](shard_link& link) {
                    if (link.needs_wake())
                        wait_ms = std::min(wait_ms, ctl_fallback_ms);
                    // A link that a burst grew is woken for when it has been quiet long enough to give that back.
                    if (const int due = link.trim_due_ms(now); due >= 0)
                        wait_ms = std::min(wait_ms, due);
                });

                // The turn did something exactly when the ring delivered
                // something, taken here rather than inferred from a counter,
                // because a completion that changes nothing visible still ran
                // code in this process.
                if (m_loop.poll_completions(wait_ms) > 0)
                {
                    stats_dirty = true;
                }
                else
                {
                    // A turn with nothing dispatched is still the start of
                    // whatever Lua runs below, which is dated from this stamp.
                    socketley::turn_clock::stamp();
                }

                // Dispatched here rather than in on_cqe(), because on_config()
                // is one of these frames and it builds this ring, and the
                // reload and stop handlers reach into the runtime.
                if (!drain_frames())
                    break;
            }
            else
            {
                // No ring yet, so the notification comes from the descriptor
                // itself, which costs nothing measurable in a window before
                // this worker has a runtime, a port or a sibling.
                wait_for_control(wait_ms, m_writer.pending());
                // The script's top level runs inside this pump, dated from here.
                socketley::turn_clock::stamp();
                if (!pump_control())
                    break;

                // Unconditionally for the window this branch covers, because
                // there is no runtime to have figures about and the first
                // publish is what says this worker answers for one.
                stats_dirty = true;
            }

            // Every turn has read the clock once by now, and its stamp is the turn's time.
            now = socketley::turn_clock::now();

            // Whatever the socket would not take last turn, because a reply
            // sitting here is somebody's answer.
            m_writer.flush();
            if (m_writer.dead())
                break;

            // After the drain and not before, because an arm placed while a
            // frame is buffered fires at once and wastes the turn; skipped
            // once the worker has decided to exit.
            if (!m_done)
                arm_control();

            // The same two steps per sibling link, once per turn because a
            // send per frame produces a completion per crossing -- 5,920 ring
            // entries against 61,221 on the control socket -- and
            // unconditional, since a dying link still owes what it has queued.
            for_each_link([&](shard_link& link) {
                link.pump();
                if (link.settle(now))
                    stats_dirty = true;
            });
            if (m_link_recv)
                m_link_recv->pump();
            if (m_waker)
                m_waker->arm();

            // Once per turn, because the condition it waits for is a property
            // of this turn and not of any one completion.
            arm_pending_peers();
            reap_retired_peers();
            arm_pending_mesh();

            // And whatever the runtime itself has that no completion returns
            // for, which today is a listener the ring refused to arm.
            // Two statements now, so braces: without them the second one left
            // the guard and ran on a null runtime, which -Wmisleading-indentation
            // caught before any measurement did.
            if (m_rt)
            {
                // Before the runtime's own turn, because the pacing point is
                // derived from the live connection count and this is the one
                // place that runs every turn for every runtime type.
                m_rt->refresh_pacing_watermark(now);
                m_rt->on_loop_turn();
                // Certificates replaced on disk, and the runtime's own --acme renewals, for every type alike.
                cert_keeper::tick();
                // What a burst freed, handed back once it has been idle a while, so the figure shows what is used.
                heap_trim::tick(now);
                // The scrypt tables a sign-in burst kept, given back once sign-ins stop.
                socketley::crypto::scrypt::tick(now);
                // Strangers' failed handshakes, as one line a minute rather than one each.
                tls_context::report_inbound_failures();
                // Session ticket keys past their two periods, wiped although no handshake came to do it.
                ticket_keys::tick();
                // What the runtime's own turn queued for the daemon or a sibling goes now, not after the 20 ms fallback.
                m_writer.flush();
                for_each_link([](shard_link& link) { link.pump(); });
            }

            // A state the runtime reached on its own, reported as soon as it
            // changes.  send_state() ran on start, stop and config and nowhere
            // else, so a mark_failed() out here was worker-local and the daemon
            // went on printing `Up` -- runtime_instance.cpp names exactly that
            // gap where it calls mark_failed().  One comparison per turn.
            if (m_rt && m_rt->get_state() != m_last_sent_state)
                send_state();

            if (stats_dirty && now - last_stats >= stats_interval)
            {
                // The safety pump is gone with the poll it was watching,
                // because a recv is not a claim about the socket: the bytes
                // are in the completion, and the only way to have no recv
                // standing is a submission the next turn resubmits.

                // Cleared when nothing remains to publish, but never for a
                // frame the writer refused, because the figures are still owed
                // and the flag staying up is what brings this loop back to
                // retry.
                if (push_stats())
                    stats_dirty = false;
                last_stats  = now;
            }

            // This shard's line, once per turn and at the end of it, so every
            // drain's work is counted before the loop comes round -- and every
            // summable counter is stored here rather than at the 34 sites
            // where one moves, because the daemon reads them when it prints.
            if (m_rt && m_rt->shard_stats_table().mapped())
            {
                m_rt->shard_stats_table().publish(
                    m_rt->counted_figures(static_cast<uint64_t>(m_rt->get_connection_count())));
            }
        }

        // Every way out of the loop arrives here, which makes this the one
        // place to give the parent-death kill back -- for a stop the daemon
        // asked for, by a frame or SIGTERM, whose handler gives it back too.
        // An end of input nobody announced is a dying daemon, which closes this
        // socket before the kernel sends the signal, so the kill stays armed
        // through the unwind or a worker that read the EOF first outlives it.
        if (m_done || g_term_requested)
            if (::prctl(PR_SET_PDEATHSIG, 0) < 0) {}

        // And the one place to say that a sibling going is no longer news,
        // before the drain below -- which is where a sibling's end of input
        // used to arrive and be logged as a mesh failure on every clean stop.
        for_each_link([](shard_link& link) { link.expect_peer_exit(); });

        // Same order the daemon uses: stop the runtime while there is still a
        // ring for teardown() to cancel into, and only then end the ring --
        // with a stamp of its own, since on_stop is dated from it.
        socketley::turn_clock::stamp();
        if (m_rt && m_rt->get_state() == runtime_running)
            m_rt->stop(m_loop);

        // The cancellations stop() just submitted have to be reaped here, or
        // every armed timer stays allocated -- measured at 176 bytes per
        // worker -- and it is bounded at ten milliseconds because the
        // supervisor kills a worker that will not finish anyway.
        for (int i = 0; i < 10; ++i)
            if (m_loop.poll_completions(1) == 0)
                break;

        // A runtime that holds its exit (socketley::hold_exit) is turned until it lets go, its drain asked each turn.
        if (m_rt && socketley::hold_exit)
        {
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(socketley::leave_exit_bound_sec - 1);
            while (socketley::hold_exit && std::chrono::steady_clock::now() < until)
            {
                // Completions alone, the runtime being stopped: its conversation goes by them (a proposal's commit
                // comes back on its links), and its drain is what moves a step it put off.
                m_loop.poll_completions(1);
                (void)m_rt->runs_drained();
            }
        }

        // A test's end held here, the window in which a shell's line reaches a worker that runs nothing any more.
        if (const auto v = socketley::settings::number<long>("SOCKETLEY_WORKER_END_HOLD_MS"))
            std::this_thread::sleep_for(std::chrono::milliseconds(*v));

        // A shell's line still queued on a link is answered not_taken, and any after it refused, now that nothing runs.
        for (const auto& l : m_send_links)
            l->refuse_rest();

        // The links come off the ring before the ring goes, through die(),
        // which sweeps the crossings each was carrying and answers them
        // `no_target` -- before requests().detach(), which would answer them
        // `dropped` instead.
        for_each_link([](shard_link& link) {
            link.die("this worker is shutting down", /*expected=*/true);
        });

        // Before the ring, like every other owner registration: detach answers
        // whatever is still queued `dropped` and gives the owner token back.
        m_manager.requests().detach();

        // The writer comes off the ring before the ring goes, with a bounded
        // chance for an in-flight send because stop() can still have written a
        // frame, and leave_ring() refuses to guess about one that does not
        // finish.
        for (int i = 0; i < 20 && m_writer.send_in_flight(); ++i)
            m_loop.poll_completions(1);
        m_writer.leave_ring();
        m_writer.flush();

        // A recv, so poll_remove no longer names it, and cancelling by
        // descriptor covers both it and any send leave_ring() gave up on.
        if (m_ctl_armed || m_writer.send_in_flight())
        {
            if (!m_loop.submit_cancel_fd(m_fd)) {}
            m_ctl_armed = false;
        }
        m_loop.deregister_owner(this);
        m_loop.shutdown_ring();

        return m_exit_code;
    }

private:
    static void set_nonblocking(int fd)
    {
        const int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0)
            if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {}
    }

    // Block until the control socket has something or will take what is
    // waiting, used only before there is a ring, with POLLOUT asked for only
    // when there is something to send.
    void wait_for_control(int timeout_ms, bool want_write) const
    {
        struct pollfd pfd{m_fd,
                          static_cast<short>(POLLIN | (want_write ? POLLOUT : 0)),
                          0};
        if (::poll(&pfd, 1, timeout_ms) < 0) {}
    }

    // ── The recv that used to be a poll ─────────────────────────────────────
    // A recv rather than a poll plus a read, which took one shard from 50,600
    // write() and 14,984 read() calls to 7 and 9 over 200,000 GETs -- and
    // one-shot rather than multishot, because the re-arm is an SQE and a
    // provided-buffer group on this socket is a trade with no number asking
    // for it.
    void arm_control()
    {
        if (!m_loop.ring_open() || m_ctl_armed)
            return;
        m_ctl_req   = { this, nullptr, m_fd, sizeof(m_ctl_buf), op_read };
        m_ctl_armed = m_loop.submit_read(m_fd, m_ctl_buf, sizeof(m_ctl_buf),
                                         &m_ctl_req);
    }

    void send_hello()
    {
        std::string payload;
        socketley::bytes::append32(payload, static_cast<uint32_t>(::getpid()));
        if (!m_writer.write(worker_proto::frame(worker_proto::frame_type::hello, payload))) {}
    }

    // What the daemon has last been told this runtime's state is.
    runtime_state m_last_sent_state{runtime_created};

    void send_state()
    {
        // Recorded here and not at the call sites, so the per-turn check below
        // and the start/stop/config reports cannot disagree about what the
        // daemon has been told.
        const runtime_state s = m_rt ? m_rt->get_state() : runtime_created;
        std::string payload;
        payload.push_back(static_cast<char>(static_cast<uint8_t>(s)));
        if (!m_writer.write(worker_proto::frame(worker_proto::frame_type::state, payload)))
            return;

        // Committed after the write and not before, exactly as push_stats does
        // it and for a worse reason: the per-turn check re-sends only while
        // this disagrees with the runtime, so a refused frame left the daemon
        // printing Up for a runtime that had failed and never asked again.
        m_last_sent_state = s;
    }

    // True when nothing remains to publish, false only for a frame the writer
    // refused, because swallowing that after m_last_pub had been updated
    // recorded a lost frame as delivered.
    bool push_stats()
    {
        // No runtime, so nothing published and nothing changed — and reporting
        // "still owed" here would hold the interval at its floor for a worker
        // that has nothing to say.
        if (!m_rt)
            return true;

        // Built on the event-loop thread, the only one allowed to walk the
        // connection tables, carrying what the daemon cannot compute -- the
        // ring's granted flags and this runtime's own figures -- plus the five
        // counters as the fallback for a worker whose region could not be
        // made.
        worker_proto::stats_wire s;
        s.f      = m_rt->counted_figures(static_cast<uint64_t>(m_rt->get_connection_count()));
        s.detail = m_rt->stats_ring() + m_rt->stats_lines();

        // The two numbers that make a mesh measurement mean anything, sent
        // unconditionally including by a shard with no links, because the
        // absence of a line made "never connected" indistinguishable from
        // "quiet".
        {
            uint64_t direct = 0, relayed = 0;
            mesh_counts(direct, relayed);
            // A link counts while it lives, so a sibling that died is not still one of them.
            size_t live = 0;
            for (const auto& sk : m_mesh_sinks)
                if (sk->link() && sk->link()->alive())
                    ++live;
            s.detail += "mesh_links:"   + std::to_string(live) + "\n";
            s.detail += "mesh_direct:"  + std::to_string(direct)  + "\n";
            s.detail += "mesh_relayed:" + std::to_string(relayed) + "\n";
            size_t held = 0;
            for (const auto& link : m_mesh_links)
                held += link->held();
            s.detail += "mesh_held:"    + std::to_string(held) + "\n";
            size_t rings = 0;
            uint64_t ring_frames = 0;
            for (const auto& link : m_mesh_links)
            {
                rings += link->ring_up() ? 1 : 0;
                ring_frames += link->ring_frames();
            }
            s.detail += "mesh_rings:"       + std::to_string(rings) + "\n";
            s.detail += "mesh_ring_frames:" + std::to_string(ring_frames) + "\n";
            s.detail += "mesh_ring_wakes:"  + std::to_string(m_waker ? m_waker->wakes() : 0) + "\n";

            // The same three for other runtimes, separate lines because a
            // sibling crossing and a cross-runtime one are answered by
            // different processes and only one of them has a mesh.
            uint64_t pdirect = 0, prelayed = 0;
            peer_counts(pdirect, prelayed);
            s.detail += "peer_links:"   + std::to_string(m_peer_links.size()) + "\n";
            s.detail += "peer_direct:"  + std::to_string(pdirect)  + "\n";
            s.detail += "peer_relayed:" + std::to_string(prelayed) + "\n";
        }
        s.detail += m_manager.requests().bound_stats();
        // Answers to other runtimes move no figure of the runtime's own, and this line moving is what makes the
        // daemon hear from a runtime that answers nothing else, as its watchdog counts silence from the last frame.
        s.detail += "requests_answered:" + std::to_string(m_answered) + "\n";

        // Did anything the daemon can see actually move, which now decides
        // whether there is a publish at all rather than how far it backs off.
        const bool changed = !m_have_last || s.f != m_last_pub.f || s.detail != m_last_pub.detail;

        // Only when it changed, because the daemon's copy already says the
        // last thing that was true -- which is why the heartbeat could be
        // removed rather than slowed.
        if (!changed)
            return true;

        if (!m_writer.write(worker_proto::frame(worker_proto::frame_type::stats,
                                                 worker_proto::encode_stats(s))))
            return false;

        // Committed only once the frame is queued, because recording it first
        // made a refused frame permanent: the next interval compared against
        // figures the daemon never received.
        m_last_pub  = std::move(s);
        m_have_last = true;
        return true;
    }

    // Returns false when the control socket is gone, which is the worker's
    // instruction to exit: a proxy whose supervisor has died has nobody to
    // report to and nobody to stop it.
    worker_proto::stats_wire m_last_pub{};
    bool m_have_last{false};

    // Bytes off the descriptor for the one window with no ring to read them
    // with, which under load is not reached at all.
    bool pump_control()
    {
        char buf[4096];
        for (;;)
        {
            const ssize_t n = ::read(m_fd, buf, sizeof(buf));
            if (n > 0)
            {
                m_in.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n == 0)
                return false;                       // daemon closed
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;                              // nothing more for now
            return false;
        }
        return drain_frames();
    }

    // Whole frames out of m_in, where false is the instruction to exit, with
    // the EOF test first and stopping before dispatch because acting on a
    // frame from a daemon that has gone would be a new behaviour.
    bool drain_frames()
    {
        if (m_ctl_eof)
            return false;

        worker_proto::frame_type type{};
        uint16_t                 ver = 0;
        std::string_view         view;
        std::string              payload;
        bool                     fatal = false;
        size_t                   off   = 0;

        // Copied, since a handler that turns the loop appends to m_in and moves what view points at.
        while (worker_proto::peek_frame(m_in, off, type, ver, view, fatal))
        {
            if (type == worker_proto::frame_type::mesh_part)
            {
                const auto step = m_part.take(view, type, payload);
                if (step == worker_proto::part_joiner::step::broken)
                    fatal = true;
                if (step != worker_proto::part_joiner::step::whole)
                {
                    if (fatal)
                        break;
                    continue;
                }
            }
            else
                payload.assign(view.data(), view.size());
            handle(type, payload);
        }
        m_in.erase(0, off);

        if (fatal)
        {
            LOG_ERROR("proxy worker: malformed control frame, exiting");
            return false;
        }
        return true;
    }

    void handle(worker_proto::frame_type type, const std::string& payload)
    {
        switch (type)
        {
            case worker_proto::frame_type::config:    on_config(payload);    break;
            case worker_proto::frame_type::deliver_ref: on_deliver_ref(payload); break;
            case worker_proto::frame_type::route_down: on_route_down(payload); break;
            case worker_proto::frame_type::endpoints: on_endpoints(payload); break;
            case worker_proto::frame_type::runtime_map: on_runtime_map(payload); break;
            case worker_proto::frame_type::runtime_map_delta: on_runtime_map_delta(payload); break;
            case worker_proto::frame_type::cluster:   on_cluster_view(payload); break;
            case worker_proto::frame_type::cluster_ev: on_cluster_event(payload); break;
            case worker_proto::frame_type::publish:   on_publish(payload);   break;
            case worker_proto::frame_type::publish_interest:
                // Narrowing only: true is what this process starts with, so a
                // daemon that never sends this leaves the old behaviour intact.
                m_publish_interest = !payload.empty() && payload[0] != '0';
                break;
            case worker_proto::frame_type::chan_req:  on_chan_req(payload);  break;
            case worker_proto::frame_type::chan_rep:  on_chan_rep(payload);  break;
            case worker_proto::frame_type::deliver:   on_deliver(payload);   break;
            case worker_proto::frame_type::start:     on_start();            break;
            case worker_proto::frame_type::stop:      on_stop();             break;
            case worker_proto::frame_type::reload:    on_reload(payload);    break;
            case worker_proto::frame_type::replica_order:
                if (m_rt)
                    m_rt->on_replica_order(payload);
                break;
            case worker_proto::frame_type::series_feed:
                if (m_rt)
                    m_rt->on_series_feed(payload);
                break;
            // Said here as well as at the way out of the loop, because the
            // daemon tells every shard in one turn: a sibling can be gone
            // before this one has finished the turn it was told in.
            case worker_proto::frame_type::shutdown:
                m_done = true;
                for_each_link([](shard_link& link) { link.expect_peer_exit(); });
                break;

            // Anything else is a frame this build predates or one that only
            // travels the other way, skipped and not fatal, which is the point
            // of the length in the header.
            default: break;
        }
    }

    void on_config(const std::string& json)
    {
        runtime_config cfg;
        state_persistence sp{std::filesystem::path{}};   // parser only; writes nothing
        if (!sp.parse_json_string(json, cfg))
        {
            LOG_ERROR("proxy worker: could not parse config");
            return;
        }

        // A second config is an `edit` on a runtime that is already serving.
        // Rebuilding here is not on the table -- a port is a bound socket, TLS
        // is a context the open handshakes used, backends are open connections
        // -- so what a live worker takes is the set of limits it reads at the
        // moment it uses them, and the rest keeps waiting for the next start.
        //
        // The frame used to be dropped with a warning, which is why `edit
        // NAME --max-connections 1` answered 0, made `show` report 1, and left
        // the worker holding the port enforcing 10.
        if (m_rt)
        {
            apply_live_config(*m_rt, cfg);
            LOG_INFO("worker: applied an edit to the running runtime "
                     "(connection, rate and idle limits; the rest waits for a restart)");
            return;
        }

        // The ring is built between the parse and the init, which is the only
        // window where the config has been read and nothing has submitted --
        // otherwise `--cpus 0-1` pinned no thread while `stats` reported
        // cpus:0-1.
        if (!cfg.cpus.empty())
        {
            cpu_set_spec spec;
            std::string  err;
            if (parse_cpu_set(cfg.cpus, spec, err))
            {
                m_loop.set_cpus(spec);
                // A shard's set can be one CPU the daemon placed its loop on, which is no place for its helpers.
                if (cfg.shards > 1)
                    m_loop.keep_helpers_wide();
            }
            else
                LOG_WARN("proxy worker: unusable --cpus in its config, ignored");
        }
        // Guarded on ring_open() rather than on reaching here once, because a
        // config that built a ring and then failed to build a proxy must not
        // get a second ring from the next frame.
        if (!m_loop.ring_open() && !m_loop.init())
        {
            LOG_ERROR("proxy worker: could not initialise io_uring");
            m_exit_code = 2;
            m_done = true;
            return;
        }

        // Registered with the ring here and not further down, because a
        // submission made without a registration has its completion dropped --
        // for the recv that means the worker is deaf to its daemon for the
        // rest of its life.
        m_loop.register_owner(this);

        // And the frames going the other way go on the ring too, after the
        // registration and not before.
        m_writer.use_ring(&m_loop, this);

        // A type name this binary cannot resolve is refused rather than
        // repaired, because str_to_type falls back to runtime_server and a
        // custom worker must not build a server nobody asked for.
        if (!cfg.type_name.empty() && cfg.type_name != type_to_string(cfg.type))
        {
            const std::string why = "this worker binary has no runtime type "
                                    "called \"" + cfg.type_name + "\"";
            LOG_ERROR(why.c_str());
            if (!m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::config_err, why))) {}
            m_exit_code = worker_proto::exit_config_refused;
            m_done      = true;
            return;
        }

        // The type comes from the frame the daemon sent rather than from this
        // file, so a worker is not a proxy worker any more.
        auto inst = create_runtime(cfg.type, cfg.name);
        if (!inst)
        {
            // A name this process interned off a map but never registered a
            // factory for lands here, which for a custom binary means
            // register_type was not called before run().
            const std::string why = "this worker binary cannot build a \"" +
                                    cfg.type_name + "\" runtime";
            LOG_ERROR(why.c_str());
            if (!m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::config_err, why))) {}
            m_exit_code = worker_proto::exit_config_refused;
            m_done      = true;
            return;
        }
        // Its lookups name it to daemon.resolver, whose query log says which runtime asked.
        socketley::dns_client::name_runtime(cfg.name);
        logger::g_prefix = cfg.type_name + " '" + cfg.name + "'" +
            (cfg.shards > 1 ? " shard " + std::to_string(cfg.shard_index) : std::string{}) + ": ";
        m_owned = std::move(inst);
        m_rt    = m_owned.get();
        m_proxy = (cfg.type == runtime_proxy)
                    ? static_cast<proxy_instance*>(m_owned.get()) : nullptr;

        m_rt->set_event_loop(&m_loop);
        m_rt->set_id(cfg.id);

        // Both halves from the same file the daemon's restore path uses,
        // because the hand-written list here was missing seventeen fields and
        // reported nothing, every setter it did call having succeeded.
        apply_common_config(*m_rt, cfg);
        apply_typed_config(*m_rt, cfg);

        // Adopted before the script loads, because a top level may call
        // self.connections() and an unattached runtime answers with a fraction
        // -- and tested with looks_like_region() rather than "is fd 4 open",
        // since adopt() takes ownership and a guess closes somebody else's
        // descriptor.
        if (shard_stats::looks_like_region(worker_shard_fd))
        {
            if (!m_rt->shard_stats_table().adopt(worker_shard_fd,
                                                 m_rt->get_shard_index()))
                LOG_WARN("proxy worker: the shared shard table could not be "
                         "mapped; this shard will answer only for itself");
        }

        // The region its type asks its shards to share, taken only when the descriptor is the memfd of that name, whose
        // own size is the region's: the daemon made it from the config at the first start, an edit since may differ.
        if (m_rt->shared_region_size() > 0)
        {
            const size_t len = memfd_region::size_of(worker_shared_fd);
            if (len > 0 && memfd_region::is_named(worker_shared_fd, m_rt->shared_region_name(), len))
            {
                void* base = memfd_region::map(worker_shared_fd, len);
                if (!base || !m_rt->adopt_shared_region(base, len))
                {
                    if (base)
                        ::munmap(base, len);
                    LOG_WARN("proxy worker: the region the shards share could not be mapped; this shard keeps its own");
                }
                ::close(worker_shared_fd);
            }
        }

        // daemon.resolver's cache, mapped for reading alone, which this process's own lookups (dns_client) read in
        // place before they ask the resolver's mailbox; the descriptor is the memfd of that name or nothing is taken.
        if (const size_t len = ::fcntl(worker_resolver_cache_fd, F_GETFD, 0) >= 0
                                   ? memfd_region::size_of(worker_resolver_cache_fd)
                                   : 0;
            len > 0)
        {
            if (memfd_region::is_named(worker_resolver_cache_fd, "socketley-dns-cache", len))
                if (void* base = ::mmap(nullptr, len, PROT_READ, MAP_SHARED, worker_resolver_cache_fd, 0);
                    base != MAP_FAILED)
                {
                    static socketley::dns::cache view;
                    if (view.attach_readonly(base, len))
                        socketley::dns_client::use_cache_reader([](std::string_view wire, uint16_t qtype, uint8_t* out,
                                                        size_t question_end, size_t cap, uint8_t& rcode, bool& ad) {
                            socketley::dns::cache::hit_info info;
                            const size_t n = view.lookup(socketley::dns::cache::key{wire, qtype}, out, question_end,
                                                         cap, socketley::dns::cache::now(), info, false);
                            rcode = info.rcode;
                            ad = info.ad;
                            return n;
                        });
                    else
                        ::munmap(base, len);
                }
            ::close(worker_resolver_cache_fd);
        }

        // And the client list, adopted here with the same guard, because a top
        // level may call self.clients().
        if (cfg.shards > 1 && ::fcntl(worker_clients_fd, F_GETFD, 0) >= 0)
        {
            if (!m_rt->shard_clients_table().adopt(worker_clients_fd,
                                                   m_rt->get_shard_index(),
                                                   cfg.shards))
                LOG_WARN("proxy worker: the shared client list could not be "
                         "mapped; this shard will list only its own clients");

            // Where a message for a sibling's connection goes, which the
            // daemon resolves from the ref itself, so it is one hop to one
            // process.
            m_rt->set_ref_sink(
                [this](const conn_ref& r, std::string_view message)
                {
                    const std::string payload = worker_proto::encode_send_ref(r, message);
                    if (shard_link* link = note_link(conn_ref_shard(r));
                        link && link->send_note(worker_proto::frame_type::deliver_ref, payload))
                        return;
                    if (!m_writer.write(worker_proto::frame(
                            worker_proto::frame_type::send_ref, payload))) {}
                });
        }

        // ── The shard mesh ─────────────────────────────────────────────────
        // Built before the channel is attached, because these sinks must be in
        // the table by the first request, with the links themselves attached
        // once the ring exists -- and a child the daemon did not wire relays
        // rather than errors.
        if (cfg.shards > 1 && cfg.mesh_wired)
        {
            const uint32_t me = m_rt->get_shard_index();
            m_mesh_wired  = true;
            m_mesh_shards = std::min(cfg.shards, max_shards);
            // Read once, here: a cache's links carry client descriptors unless the operator said 0.
            m_hand_off = cfg.type == runtime_cache && socketley::settings::flag("SOCKETLEY_CACHE_HANDOFF", true);
            // Each link's frames through rings in shared memory unless the operator said 0; a ring's size shares
            // 4 MiB a shard among its siblings, between 64 KiB and 1 MiB.
            if (socketley::settings::flag("SOCKETLEY_MESH_RING", true))
            {
                auto waker = std::make_unique<mesh_waker>();
                if (waker->open())
                {
                    m_waker = std::move(waker);
                    const size_t share = (size_t{4} << 20) / std::max<uint32_t>(1, m_mesh_shards - 1);
                    m_ring_cap = size_t{64} << 10;
                    while (m_ring_cap * 2 <= std::min(share, size_t{1} << 20))
                        m_ring_cap *= 2;
                }
            }
            for (uint32_t j = 0; j < m_mesh_shards; ++j)
            {
                if (j == me || (g_inherited_mesh & (uint64_t{1} << j)) == 0)
                    continue;
                m_mesh_links.push_back(make_mesh_link(worker_mesh_base + static_cast<int>(j), j));
            }
            // Spent: a later config frame is the same process, whose block was taken here.
            g_inherited_mesh = 0;
            if (m_hand_off)
            {
                m_rt->set_handoff_sink([this](uint32_t shard, std::string_view payload, int fd) {
                    for (auto& link : m_mesh_links)
                        if (link->peer() == shard)
                            switch (link->send_with_fd(worker_proto::frame_type::conn_handoff, payload, fd))
                            {
                                case shard_link::fd_send::sent: return runtime_instance::handoff_send::sent;
                                case shard_link::fd_send::busy: return runtime_instance::handoff_send::busy;
                                case shard_link::fd_send::gone: return runtime_instance::handoff_send::gone;
                            }
                    return runtime_instance::handoff_send::gone;
                });
                m_rt->set_handoff_probe([this](uint32_t shard) {
                    for (auto& link : m_mesh_links)
                        if (link->peer() == shard)
                            return link->alive();
                    return false;
                });
            }
            m_rt->set_shard_note_sink([this](uint32_t shard, std::string_view payload) {
                bool sent = false;
                for (auto& link : m_mesh_links)
                    if ((shard == UINT32_MAX || link->peer() == shard) && link->alive())
                        sent = link->send_note(worker_proto::frame_type::shard_note, payload) || sent;
                return sent;
            });
            m_rt->set_siblings_probe([this] { return note_link(UINT32_MAX) != nullptr; });
            m_rt->set_sibling_level_probe([this](uint32_t shard) {
                for (auto& link : m_mesh_links)
                    if (link->peer() == shard)
                        return link->peer_level();
                return uint32_t{0};
            });
            m_notes_direct = m_mesh_links.size() + 1 == cfg.shards;
            if (!m_mesh_links.empty())
                LOG_INFO(("shard mesh: " + std::to_string(m_mesh_links.size())
                          + " direct link(s) to siblings").c_str());
        }

        // ── the channel, both directions ────────────────────────────────────
        // The manager's map is a replica that answers no requests, so the sink
        // table is built by hand from this worker's own runtime, with its own
        // name registered so a request for it is served here rather than
        // routed back through the daemon.

        m_manager.requests().attach(m_loop);
        if (auto* sink = m_rt->as_request_sink())
            m_manager.requests().register_sink(cfg.name, sink);
        m_manager.requests().set_default_sink(&m_remote);

        // `name#j` for every sibling of a meshed shard, registered after the default sink, with no link yet where
        // the daemon gave none, so a sibling's crossings are counted by route and its link can arrive later.
        for (auto& link : m_mesh_links)
            link->attach(m_loop);
        if (m_waker)
        {
            m_waker->attach(m_loop);
            m_loop.set_idle_watch(&m_ring_idle);
        }
        if (m_mesh_wired)
            for (uint32_t j = 0; j < m_mesh_shards; ++j)
            {
                if (j == m_rt->get_shard_index())
                    continue;
                shard_link* link = nullptr;
                for (auto& l : m_mesh_links)
                    if (l->peer() == j)
                        link = l.get();
                m_mesh_sinks.push_back(std::make_unique<mesh_sink>(link, &m_remote, &m_manager.requests(), j));
                m_manager.requests().register_sink(shard_target(cfg.name, j), m_mesh_sinks.back().get());
            }

        // ── Links to other runtimes ────────────────────────────────────────
        // After the default sink, like the mesh's, so a peer this worker has
        // not been introduced to is absent from the table and falls through to
        // the daemon -- which is also what tells the daemon to introduce them.
        if (m_link_chan_fd >= 0)
        {
            m_link_recv = std::make_unique<socketley::peer_link::receiver>(
                m_link_chan_fd,
                [this](std::string peer, int fd) {
                    // The one cargo on this channel that is not a peer: an
                    // operator's terminal, so notify_interactive() can reach
                    // it from here.  Before this the descriptor was registered
                    // on the DAEMON's placeholder, whose m_interactive_fds
                    // nothing ever fires -- every message a client sent went
                    // to a list in the wrong process.
                    if (peer == socketley::peer_link::interactive_marker)
                    {
                        if (m_rt)
                            m_rt->add_interactive_fd(fd);
                        else
                            ::close(fd);
                        return;
                    }
                    if (peer == socketley::send_link::marker)
                    {
                        adopt_send_link(fd);
                        return;
                    }
                    if (uint32_t shard = 0; socketley::peer_link::mesh_index(peer, shard))
                    {
                        adopt_mesh_link(shard, fd);
                        return;
                    }
                    adopt_peer_link(std::move(peer), fd);
                });
            if (!m_link_recv->attach(m_loop))
                LOG_WARN("peer links: the grant channel could not be armed; "
                         "crossings to other runtimes will relay through the daemon");
        }
        m_rt->set_runtime_manager(&m_manager);
        m_rt->set_daemon_sink([this](const std::string& frame) { return m_writer.write(frame); });

        // ── and a send on its way out ───────────────────────────────────────
        // The mirror of the daemon's deliver sink, answering this worker's own
        // runtime locally rather than through a round trip -- with the sibling
        // fan-out in one place, guarded on the shard count inside
        // fanout_to_siblings() so a one-shard worker writes no frame at all.
        m_rt->set_sibling_sink(
            [this](std::string_view message)
            {
                // A sibling whose link has just ended misses this one message, the way its own clients went with it.
                if (note_link(UINT32_MAX))
                {
                    for (auto& link : m_mesh_links)
                        if (!link->send_note(worker_proto::frame_type::deliver, message)) {}
                    return;
                }
                if (!m_writer.write(worker_proto::frame(
                        worker_proto::frame_type::deliver_to,
                        worker_proto::encode_deliver_to(m_rt->get_name(),
                                                        message)))) {}
            });

        m_manager.set_deliver_sink(
            [this](std::string_view name, std::string_view message) -> bool
            {
                if (m_rt && name == m_rt->get_name())
                {
                    // The local half stays local, because a round trip through
                    // the daemon would make the commonest send in a worker's
                    // script the slowest one.
                    deliver_local(message);

                    // And the half that is not local, which did not exist
                    // while a runtime was one process: `socketley.send` to
                    // one's own name reached a quarter of the clients on four
                    // shards.
                    m_rt->fanout_to_siblings(message);
                    return true;
                }
                return m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::deliver_to,
                    worker_proto::encode_deliver_to(name, message)));
            });

        // ── and a publish on its way out ────────────────────────────────────
        // The mirror of the publish frame this worker receives, out of the
        // process first and the local runtime second, because a subscriber may
        // call back into the manager and a frame already written cannot be
        // affected.
        m_manager.set_publish_sink(
            [this](std::string_view cache_name, std::string_view channel,
                   std::string_view message)
            {
                // Skipped when the daemon has said there is nobody on the
                // other side, and built in place past the backlog check, so a
                // frame costs one copy and a refused one none.
                if (m_publish_interest &&
                    !m_writer.write_with(
                        worker_proto::publish_frame_size(cache_name, channel, message),
                        [&](std::string& out) {
                            worker_proto::append_publish_frame(out, cache_name, channel, message);
                        })) {}

                // The daemon fans this back out to every worker EXCEPT this
                // one, so delivering here is not a duplicate — it is the only
                // delivery this process gets.
                if (m_rt)
                    m_rt->on_publish_dispatch(cache_name, channel, message);
            });

        // A script that does not load is a configuration this worker cannot
        // serve, so it exits with exit_config_refused rather than relaying
        // with none of the filters, routes or callbacks the operator wrote.
        lua_diag::clear();
        if (!cfg.lua_script.empty() && !m_rt->load_lua_script(cfg.lua_script))
        {
            std::string why = lua_diag::text();
            if (why.empty())
                why = "the script did not load";
            // The reason is deliberately not repeated here, because it is
            // already in this worker's stderr and now travels up the control
            // socket, and a third copy made it appear twice in the daemon's
            // log.
            LOG_ERROR("proxy worker: lua script did not load; refusing to serve "
                      "without it (the script's own error is above)");

            // Up the control socket as well as into the log, written before
            // m_done so the frame is queued while the writer still runs and
            // outlives this process in the socket.
            if (!m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::config_err, why))) {}

            m_exit_code = worker_proto::exit_config_refused;
            m_done      = true;
            return;
        }

        // A table that arrived before the config is held and applied here, and
        // the route declaration goes up once and only when there is something
        // to send.
        if (const auto* lctx = m_rt->lua(); lctx && lctx->has_routes())
        {
            if (!m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::routes,
                    worker_proto::encode_routes(lctx->declared_routes())))) {}
        }

        if (m_pending_endpoints)
        {
            // Only a proxy routes by name, so only a proxy is handed the table.
            if (m_proxy) m_proxy->set_endpoints(std::move(m_pending_endpoints));
            m_pending_endpoints.reset();
        }

        // A runtime that is handed every push reads the map by definition, so it asks for it now.
        if (m_rt->wants_runtime_map() && m_manager.replica_unfilled())
            fill_replica();

        send_state();
    }

    // A row of the daemon's map as the manager takes it, false for a kind this build has no type or state for:
    // the type arrives by name and is interned to a local id, so a registered type this binary cannot build
    // still shows up under its own name, and a runtime reported as the wrong kind is worse than one not reported.
    static bool replica_row(const worker_proto::runtime_wire& w, runtime_manager::replica_entry& e)
    {
        runtime_type wtype;
        if (!type_registry::intern(w.type, wtype) ||
            w.state > static_cast<uint8_t>(runtime_failed))
        {
            LOG_WARN("proxy worker: runtime map entry of an unknown kind, skipped");
            return false;
        }
        e.name        = w.name;
        e.type        = wtype;
        e.state       = static_cast<runtime_state>(w.state);
        e.port        = w.port;
        e.connections = w.connections;
        e.owner       = w.owner;
        e.group       = w.group;
        return true;
    }

    // The whole of m_map_rows into the manager, remembered as owed when a script frame refused it.
    void install_map_rows()
    {
        std::vector<runtime_manager::replica_entry> entries;
        entries.reserve(m_map_rows.size());
        for (const auto& [_, w] : m_map_rows)
            if (runtime_manager::replica_entry e; replica_row(w, e))
                entries.push_back(std::move(e));
        m_replica_behind = !m_manager.install_replica(entries);
    }

    // The map handed to a runtime that reads it, rebuilt from the rows only when one does.
    void map_to_runtime(const std::string_view* payload)
    {
        if (!m_rt || !m_rt->wants_runtime_map())
            return;
        if (payload)
        {
            m_rt->on_runtime_map(*payload);
            return;
        }
        std::vector<worker_proto::runtime_wire> all;
        all.reserve(m_map_rows.size());
        for (const auto& [_, w] : m_map_rows)
            all.push_back(w);
        m_rt->on_runtime_map(worker_proto::encode_runtime_map(all));
    }

    // The whole map, from the daemon when this worker's runtime first reads it, and blocking, because the read that
    // asked is waiting for the answer.
    void fill_replica()
    {
        std::string reply;
        if (!map_request(worker_proto::map_subscribe_op, {}, {}, reply))
        {
            // Still owed, so the next read asks again.
            LOG_WARN(("proxy worker: the runtime map could not be fetched: " + reply).c_str());
            return;
        }
        on_runtime_map(reply);
    }

    // The daemon's map decoded into the manager, so every reader works out
    // here exactly as it does in the daemon -- with this worker's own runtime
    // present as a replica, because putting the live object in would deliver
    // every PUBLISH to it twice.
    void on_runtime_map(const std::string& payload)
    {
        uint64_t gen = 0;
        std::string_view body;
        std::vector<worker_proto::runtime_wire> wire;
        if (!worker_proto::split_generation(payload, gen, body) || !worker_proto::decode_runtime_map(body, wire))
        {
            LOG_WARN("proxy worker: malformed runtime map, keeping the previous one");
            return;
        }

        // A push older than the map this worker asked for, written before the daemon answered the ask.
        if (gen <= m_map_gen && !m_manager.replica_unfilled())
            return;
        m_map_gen = gen;

        m_map_rows.clear();
        for (auto& w : wire)
            m_map_rows.insert_or_assign(w.name, std::move(w));
        install_map_rows();
        map_to_runtime(&body);

        if (logger::g_level <= log_debug)
        {
            std::string msg = "proxy worker: runtime map replica now holds "
                            + std::to_string(m_map_rows.size()) + " runtime(s)";
            LOG_DEBUG(msg.c_str());
        }
    }

    // The rows that moved since the map this worker holds, which the daemon sends only onto that map.
    void on_runtime_map_delta(const std::string& payload)
    {
        uint64_t gen = 0;
        std::string_view body;
        std::vector<worker_proto::runtime_wire> upserts;
        std::vector<std::string> removed;
        if (!worker_proto::split_generation(payload, gen, body) ||
            !worker_proto::decode_runtime_map_delta(body, upserts, removed))
        {
            LOG_WARN("proxy worker: malformed runtime map delta, keeping the previous map");
            return;
        }

        // Nothing to apply it onto, or a delta the map asked for already holds.
        if (m_manager.replica_unfilled() || gen <= m_map_gen)
            return;

        // A delta that skips one leaves this worker not knowing its map, so it asks for the whole of it -- when it
        // can: one without a map socket applies what it is pushed, as every worker did before it could ask.
        if (gen != m_map_gen + 1 && m_manager.replica_can_fill())
        {
            m_manager.replica_owe();
            if (m_rt && m_rt->wants_runtime_map())
                fill_replica();
            return;
        }
        m_map_gen = gen;

        std::vector<runtime_manager::replica_entry> entries;
        entries.reserve(upserts.size());
        for (auto& w : upserts)
        {
            if (runtime_manager::replica_entry e; replica_row(w, e))
                entries.push_back(std::move(e));
            m_map_rows.insert_or_assign(w.name, std::move(w));
        }
        for (const auto& n : removed)
            m_map_rows.erase(n);

        // A replica a script frame kept from an earlier push is behind by more than these rows.
        if (m_replica_behind)
            install_map_rows();
        else
            m_replica_behind = !m_manager.apply_replica_delta(entries, removed);
        map_to_runtime(nullptr);
    }

    // The cluster view, installed on lua_context because it is a property of
    // the process, held by shared_ptr and never mutated -- and an empty daemon
    // name is a withdrawal that clears it so the four calls refuse again.
    void on_cluster_view(const std::string& payload)
    {
        auto view = std::make_shared<cluster_view>();
        if (!worker_proto::decode_cluster_view(payload, *view))
        {
            LOG_WARN("proxy worker: malformed cluster view, keeping the previous one");
            return;
        }

        if (view->daemon_name.empty())
        {
            lua_context::set_cluster_view(nullptr);
            LOG_DEBUG("proxy worker: cluster view withdrawn");
            return;
        }

        const size_t remote = view->remote.size();
        lua_context::set_cluster_view(std::move(view));

        if (logger::g_level <= log_debug)
        {
            std::string msg = "proxy worker: cluster view installed, "
                            + std::to_string(remote) + " remote daemon(s)";
            LOG_DEBUG(msg.c_str());
        }
    }

    void on_endpoints(const std::string& payload)
    {
        std::vector<worker_proto::endpoint_wire> names, groups;
        worker_proto::route_decl_wire name_routes, group_routes;
        if (!worker_proto::decode_endpoints(payload, names, groups,
                                            name_routes, group_routes))
        {
            LOG_WARN("proxy worker: malformed endpoint table, keeping the previous one");
            return;
        }

        auto tbl = std::make_shared<endpoint_table>();
        for (const auto& e : names)
            tbl->set_name(e.name, runtime_endpoint{e.host, e.port, e.unix_paths});
        for (const auto& e : groups)
            tbl->add_to_group(e.name, runtime_endpoint{e.host, e.port, e.unix_paths});
        for (auto& [n, rt] : name_routes)
            tbl->set_name_routes(n, std::move(rt));
        for (auto& [g, rt] : group_routes)
            tbl->set_group_routes(g, std::move(rt));

        // Immutable from here, exactly as on the daemon side, with the braces
        // load-bearing: without them the `else` bound to the inner `if` and a
        // table arriving before the config was dropped instead of stashed.
        if (!m_rt)
            m_pending_endpoints = std::move(tbl);   // no runtime yet; keep it
        else if (m_proxy)
            m_proxy->set_endpoints(std::move(tbl)); // only a proxy routes by name
        // else: a runtime that does not route.  Nothing to hand it.
    }

    // A message for this shard's clients from a sibling, the frame the daemon would otherwise have sent.
    static void worker_mesh_note(void* ctx, worker_proto::frame_type type, std::string_view payload)
    {
        auto* self = static_cast<worker*>(ctx);
        if (type == worker_proto::frame_type::shard_note)
        {
            if (self->m_rt && self->m_rt->get_state() == runtime_running)
                self->m_rt->on_shard_note(payload);
        }
        else if (type == worker_proto::frame_type::deliver)
            self->deliver_local(payload);
        else
            self->on_deliver_ref(std::string(payload));
    }

    // A sibling's client connection arriving, answered on the link it came by whatever the runtime made of it; or
    // the answer to one this shard gave.
    static void worker_mesh_handoff(void* ctx, shard_link* from, worker_proto::frame_type type,
                                    std::string_view payload, int fd)
    {
        auto* self = static_cast<worker*>(ctx);
        worker_proto::reader r(payload.data(), payload.size());
        const uint64_t id = r.u64();
        if (type == worker_proto::frame_type::conn_handoff_ack)
        {
            const uint8_t taken = r.u8();
            if (r.ok && self->m_rt)
                self->m_rt->on_handoff_answer(from->peer(), id, taken != 0);
            return;
        }
        bool taken = false;
        if (r.ok && self->m_rt)
            taken = self->m_rt->adopt_handoff(from->peer(), payload, fd);
        else if (fd >= 0)
            ::close(fd);
        std::string ack;
        socketley::bytes::append64(ack, id);
        ack.push_back(taken ? 1 : 0);
        if (!from->send_note(worker_proto::frame_type::conn_handoff_ack, ack)) {}
    }

    // Which link a message for sibling `shard`'s clients takes -- UINT32_MAX asks for every sibling at once -- or
    // null for the daemon.  Both kinds go one way, so a broadcast cannot overtake a send to one client or be
    // overtaken by it, and the way only ever changes from the links to the daemon, which cannot overtake them.
    shard_link* note_link(uint32_t shard)
    {
        if (!m_notes_direct)
            return nullptr;
        shard_link* found = nullptr;
        for (auto& link : m_mesh_links)
        {
            if (!link->alive())
            {
                m_notes_direct = false;
                return nullptr;
            }
            if (link->peer() == shard || shard == UINT32_MAX)
                found = link.get();
        }
        return found;
    }

    // A publish delivered through the same entry point an in-process dispatch
    // uses and dropped when there is no proxy yet -- and a request from
    // another runtime, whose payload is handed over untouched and whose ticket
    // goes back with the answer, on this turn or a later one.
    static mesh_verdict worker_serve_mesh(void* ctx, shard_link* from,
                                          uint64_t ticket,
                                          std::string_view target,
                                          std::string_view payload,
                                          std::string& reply)
    {
        auto* self = static_cast<worker*>(ctx);
        if (!self || !self->m_rt)
            return mesh_verdict::refused;
        // A client's bytes a sibling passed on reach no verb, and only a sink that serves clients' commands; the
        // stamp is the one shard_link::handle() set from the frame.
        if (request_channel::serving().relayed &&
            (worker_proto::is_verb(payload) || !self->m_rt->as_request_sink() ||
             !self->m_rt->as_request_sink()->takes_relayed()))
            return mesh_verdict::refused;
        if (worker_proto::is_verb(payload))
            return self->take_verb(ticket, from->serial(), payload) == request_status::ok ? mesh_verdict::deferred
                                                                                           : mesh_verdict::overloaded;
        auto* sink = self->m_rt->as_request_sink();
        if (!sink)
            return mesh_verdict::refused;
        if (sink->serves_inline())
        {
            sink->serve_request(payload, reply);
            ++self->m_answered;
            return mesh_verdict::served;
        }
        switch (self->defer_request(sink, ticket, from->serial(), target, payload))
        {
            case request_status::ok:         return mesh_verdict::deferred;
            case request_status::overloaded: return mesh_verdict::overloaded;
            default:                         return mesh_verdict::refused;
        }
    }

    // A request the runtime answers on a later turn, parked on this worker's
    // own channel so the answer comes back through on_request_reply() with a
    // cookie naming the socket it goes out on.  Anything but ok means nothing
    // was taken, and is what the caller answers.
    request_status defer_request(request_sink* sink, uint64_t wire_ticket,
                                 uint64_t link_serial, std::string_view target,
                                 std::string_view payload)
    {
        auto& ch = m_manager.requests();
        const uint64_t cookie = m_next_deferred++;
        // Counted apart from this worker's own requests, which answering it may take.
        const uint64_t ticket = ch.park_served(this, cookie, sink);
        if (ticket == 0)
            return request_status::overloaded;
        m_deferred.emplace(cookie, deferred_reply{wire_ticket, link_serial, link_serial == 0 && m_daemon_asking});
        if (sink->serve_deferred(ticket, target, payload))
            return request_status::ok;
        ch.withdraw(ticket);
        m_deferred.erase(cookie);
        const request_status st = sink->refusal(target, payload.size());
        if (st == request_status::overloaded)
            ch.note_overloaded(overload_bound::way);
        return st;
    }

    // A verb of the runtime's own, ahead of any sink so no runtime's protocol ever reads one, parked like a deferred
    // request so its answer leaves through on_request_reply() the way it came.
    request_status take_verb(uint64_t wire_ticket, uint64_t link_serial, std::string_view payload)
    {
        auto& ch = m_manager.requests();
        const uint64_t cookie = m_next_deferred++;
        const uint64_t ticket = ch.park_served(this, cookie, nullptr);
        if (ticket == 0)
            return request_status::overloaded;
        m_deferred.emplace(cookie, deferred_reply{wire_ticket, link_serial, link_serial == 0 && m_daemon_asking});
        worker_proto::verb_call call;
        if (!worker_proto::decode_verb(payload, call))
            ch.complete_deferred(ticket, request_status::ok, "error: the verb did not arrive whole");
        else if (!m_rt->run_verb(ticket, call))
            ch.complete_deferred(ticket, request_status::ok,
                                 "error: " + call.words[0] + " is no verb of " + std::string(m_rt->get_name()) +
                                     "; socketley " + std::string(m_rt->get_name()) + " help lists them");
        return request_status::ok;
    }

    // The runtime is done with a request that came in from outside, and the
    // answer leaves the way the request arrived.
    void on_request_reply(uint64_t cookie, request_status st,
                          std::string_view reply) override
    {
        const auto it = m_deferred.find(cookie);
        if (it == m_deferred.end())
            return;
        const deferred_reply to = it->second;
        m_deferred.erase(it);

        if (to.link_serial == 0)
        {
            // Past what the daemon joins from pieces, which it would take for a corrupt stream, the answer is said to be
            // too large.
            std::string too_large;
            if (worker_proto::chan_reply_frame_size(reply) > worker_proto::part_limit)
            {
                too_large = "error: the answer is " + std::to_string(reply.size()) +
                            " bytes, more than a worker may send (" +
                            std::to_string(worker_proto::part_limit >> 20) + " MiB)";
                reply = too_large;
            }
            if (to.daemon_asked)
                stats_before_answer();
            answer_daemon(to.wire_ticket, static_cast<uint8_t>(st), reply);
            return;
        }

        // A link that went while the answer was in flight answered its
        // asker's tickets as it died, so there is nobody left to tell.
        if (shard_link* link = find_link(to.link_serial))
            if (link->send_reply(to.wire_ticket, st, reply))
                ++m_answered;
    }

    // One frame to the daemon, which a runtime that sizes its own answers keeps to, though a longer answer goes in
    // pieces; a link carries what its backlog takes.
    size_t reply_room(uint64_t cookie) const override
    {
        const auto it = m_deferred.find(cookie);
        if (it == m_deferred.end())
            return 0;
        const size_t envelope = worker_proto::chan_reply_frame_size({});
        if (it->second.link_serial == 0)
        {
            // Within what the writer still lets an answer past, as one past it is refused and its asker told nothing.
            const size_t queued = m_writer.pending();
            const size_t free = queued == 0 ? SIZE_MAX : queued < owed_backlog ? owed_backlog - queued : 0;
            const size_t frame = worker_proto::max_payload + worker_proto::header_size;
            return std::min(frame, free) > envelope ? std::min(frame, free) - envelope : 0;
        }
        const shard_link* link = const_cast<worker*>(this)->find_link(it->second.link_serial);
        return link ? link->reply_room(envelope) : 0;
    }

    shard_link* find_link(uint64_t serial)
    {
        shard_link* found = nullptr;
        for_each_link([&](shard_link& link)
        {
            if (link.serial() == serial)
                found = &link;
        });
        return found;
    }

    // Every link this worker holds, siblings and other runtimes alike, so the
    // three places the loop touches them cannot come to disagree about which
    // kinds there are.
    template <typename F>
    void for_each_link(F&& f)
    {
        for (auto& link : m_mesh_links)
            f(*link);
        for (auto& link : m_mesh_pending)
            f(*link);
        for (auto& link : m_mesh_retired)
            f(*link);
        for (auto& e : m_peer_links)
            if (e.link)
                f(*e.link);
    }

    // One link to sibling `peer`, as the fork placed it or a grant handed it over, not yet attached.
    std::unique_ptr<shard_link> make_mesh_link(int fd, uint32_t peer)
    {
        auto link = std::make_unique<shard_link>(fd, peer, &m_manager.requests(), &worker_serve_mesh, this);
        link->set_noter(&worker_mesh_note);
        if (m_hand_off)
            link->enable_fd_passing(&worker_mesh_handoff);
        if (m_waker)
            link->enable_ring(m_waker.get(), m_ring_cap);
        return link;
    }

    mesh_sink* mesh_sink_for(uint32_t peer)
    {
        for (auto& sk : m_mesh_sinks)
            if (sk->peer() == peer)
                return sk.get();
        return nullptr;
    }

    // A link to sibling `peer`, which the daemon has just forked again with the other end.  Read from at once, since
    // the new process writes to it from its start; written to only once arm_pending_mesh() switches it in.
    void adopt_mesh_link(uint32_t peer, int fd)
    {
        if (!m_rt || !m_mesh_wired || peer >= m_mesh_shards || peer == m_rt->get_shard_index() || !mesh_sink_for(peer))
        {
            ::close(fd);
            return;
        }
        // Granted without close-on-exec, and a program a script starts must not hold a sibling's link open.
        if (::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {}

        // The end to the process that died, if this shard has not read its close yet, since nothing more comes on it.
        for (auto& link : m_mesh_links)
            if (link->peer() == peer && link->alive())
                link->die("its shard was restarted");
        // And an earlier grant not yet switched in, which was to a process that has been replaced as well.
        for (size_t i = 0; i < m_mesh_pending.size(); )
        {
            if (m_mesh_pending[i]->peer() != peer)
            {
                ++i;
                continue;
            }
            m_mesh_pending[i]->die("replaced by a newer link", /*expected=*/true);
            m_mesh_retired.push_back(std::move(m_mesh_pending[i]));
            m_mesh_pending.erase(m_mesh_pending.begin() + static_cast<std::ptrdiff_t>(i));
        }

        auto link = make_mesh_link(fd, peer);
        if (!link->attach(m_loop))
            LOG_WARN(("shard mesh: could not arm the new link to shard " + std::to_string(peer)
                      + "; its crossings keep relaying").c_str());
        mesh_sink_for(peer)->hold_for(link.get());
        m_mesh_pending.push_back(std::move(link));
    }

    // A restarted sibling's link, switched in once nothing relayed to that sibling is unanswered, which the sink
    // holds new crossings for; see mesh_sink::hold_for().
    void arm_pending_mesh()
    {
        for (size_t i = 0; i < m_mesh_pending.size(); )
        {
            shard_link* fresh = m_mesh_pending[i].get();
            mesh_sink*  sink  = mesh_sink_for(fresh->peer());
            if (fresh->alive() && sink && sink->relays_owed())
            {
                ++i;
                continue;
            }
            std::unique_ptr<shard_link> taken = std::move(m_mesh_pending[i]);
            m_mesh_pending.erase(m_mesh_pending.begin() + static_cast<std::ptrdiff_t>(i));
            if (!taken->alive() || !sink)
            {
                // It ended before it carried anything of this shard's, and what was kept for it goes the long way.
                if (sink && sink->held_for() == taken.get())
                    sink->give_up_hold();
                m_mesh_retired.push_back(std::move(taken));
                continue;
            }
            bool placed = false;
            for (auto& link : m_mesh_links)
                if (link->peer() == taken->peer())
                {
                    link->die("replaced by a fresh link", /*expected=*/true);
                    m_mesh_retired.push_back(std::move(link));
                    link   = std::move(taken);
                    placed = true;
                    break;
                }
            if (!placed)
                m_mesh_links.push_back(std::move(taken));
            sink->switch_to(mesh_link_to(sink->peer()));
            LOG_INFO(("shard mesh: the link to shard " + std::to_string(sink->peer()) + " is back").c_str());
        }

        // The ends replaced, freed once nothing in the ring names them; see reap_retired_peers() for why that is the
        // licence and why a full owner table is not.
        if (m_mesh_retired.empty() || m_loop.owner_table_full())
            return;
        std::erase_if(m_mesh_retired, [this](const auto& l) { return m_loop.owner_inflight(l.get()) == 0; });
    }

    shard_link* mesh_link_to(uint32_t peer)
    {
        for (auto& link : m_mesh_links)
            if (link->peer() == peer)
                return link.get();
        return nullptr;
    }

    // A shell's link for `socketley send`, served until the shell closes it; the ended ones are freed here, once the
    // ring has nothing of theirs left.
    void adopt_send_link(int fd)
    {
        if (!m_loop.owner_table_full())
            std::erase_if(m_send_links, [this](const auto& l) { return l->ended() && m_loop.owner_drained(l.get()); });
        if (m_send_links.size() >= socketley::send_link::max_links)
        {
            ::close(fd);
            return;
        }
        // Granted without close-on-exec, and a program a script starts must not hold the shell's link open.
        if (::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {}
        auto link = std::make_unique<socketley::send_link::server>(
            fd, [this](std::string_view message) { return link_deliver(message); });
        // Kept even when the ring refused it: it has ended then, and the next adoption frees it.
        if (!link->attach(m_loop)) {}
        m_send_links.push_back(std::move(link));
    }

    // What cmd_send() answers for a line, decided here because the link has no daemon in it: a sharded runtime's
    // line is for every shard, which only the daemon reaches, so it is not taken and the shell asks the daemon.
    uint8_t link_deliver(std::string_view message)
    {
        if (!m_rt || m_rt->get_state() != runtime_running || m_rt->get_shards() > 1
            || (m_rt->get_type() != runtime_server && m_rt->get_type() != runtime_client))
            return socketley::send_link::not_taken;
        deliver_local(message);
        return socketley::send_link::delivered;
    }

    // One link to another runtime's process, as the daemon handed it over.
    // Registering under the peer's NAME is the whole change: the request
    // channel then finds this sink instead of falling through to the default
    // one, which is the socket to the daemon.
    void adopt_peer_link(std::string peer, int fd)
    {
        if (peer.empty() || fd < 0)
            return;
        if (m_rt && peer == m_rt->get_name())
        {
            // The daemon refuses this too; said here as well because a link to
            // oneself would answer every request by asking itself for it.
            ::close(fd);
            return;
        }

        // One grant at a time per peer.  A worker that never falls quiet keeps
        // relaying, so the daemon keeps offering, and without this every offer
        // would leave behind a link attached to the ring that nothing can free.
        for (const auto& e : m_peer_links)
            if (e.name == peer && !e.live)
            {
                ::close(fd);
                return;
            }

        // An earlier LIVE link to the same peer is left in place and in the
        // table: it is either still carrying, or dead and relaying, and both
        // are answers.  arm_pending_peers() retires it at the moment the new
        // one takes over, which is a moment with nothing in flight.
        peer_entry e;
        e.name = peer;
        e.link = std::make_unique<shard_link>(fd, 0, &m_manager.requests(),
                                              &worker_serve_mesh, this,
                                              "runtime " + peer,
                                              &worker_serve_route);
        // What comes over it is served as the peer, not as whoever its frames name.
        e.link->set_peer_runtime(peer);
        if (!e.link->attach(m_loop))
        {
            // Not fatal: an unattached link never carries and the requests
            // keep relaying, which is what was happening anyway.
            LOG_WARN(("peer links: could not arm the link to " + peer
                      + "; crossings keep relaying").c_str());
        }
        e.sink = std::make_unique<mesh_sink>(e.link.get(), &m_remote);
        m_peer_links.push_back(std::move(e));
    }

    // A link is two routes to one runtime, and the moment it starts being used
    // is the moment they both have traffic on them: a request handed to the
    // daemon is ~12 us behind one sent direct, so a `get` posted after the
    // switch can be answered before a `set` posted just before it.
    //
    // So the switch waits for a turn with nothing outstanding anywhere -- no
    // queued request and no parked ticket -- at which point there is nothing
    // for a direct crossing to overtake.  A worker that never falls quiet
    // never switches, and keeps exactly the behaviour it has today.
    void arm_pending_peers()
    {
        if (m_peer_links.empty())
            return;

        bool any = false;
        for (const auto& e : m_peer_links)
            if (!e.live) { any = true; break; }
        if (!any)
            return;

        auto& ch = m_manager.requests();
        if (ch.parked_count() != 0 || ch.pending() != 0)
            return;
        // The names waiting, taken before anything is erased.
        //
        // This was a range-for over m_peer_links with an inner loop erasing
        // from the SAME vector and `e` held across it.  erase() moves the
        // later elements down and destroys the last slot -- and that is always
        // the slot `e` named, because adopt_peer_link() pushes a fresh grant
        // BEHIND the live link it replaces, so the entry being erased is
        // always at the lower index.  The three statements after the inner
        // loop then read and wrote a moved-from entry: the replacement never
        // got live = true, its sink was never registered -- register_sink
        // refuses an empty name -- and the log line printed no runtime at all.
        // Crossings to that peer went on relaying through the daemon for the
        // rest of the worker's life, which is the behaviour a fresh link
        // exists to end.
        std::vector<std::string> pending;
        for (const auto& e : m_peer_links)
            if (!e.live && e.sink)
                pending.push_back(e.name);

        for (const std::string& peer : pending)
        {
            // Found afresh, because the pass below moves the table under
            // itself.  At most two entries share a name -- an older live one
            // and this grant -- since adopt_peer_link() refuses a second grant
            // while a pending one exists.
            size_t keep = m_peer_links.size();
            for (size_t i = 0; i < m_peer_links.size(); ++i)
                if (!m_peer_links[i].live && m_peer_links[i].sink
                    && m_peer_links[i].name == peer)
                {
                    keep = i;
                    break;
                }
            if (keep == m_peer_links.size())
                continue;
            // A routed connection pinned direct would have its stream over two sockets, which the far side reads in
            // either order, so a live link is not replaced under one.
            if (m_pinned_direct != 0
                && std::any_of(m_peer_links.begin(), m_peer_links.end(),
                               [&](const peer_entry& o) { return o.live && o.name == peer; }))
                continue;

            // Any earlier link to the same runtime leaves the table first, or
            // register_sink would replace it while its object still owns the
            // name it was registered under.  By index, with nothing held
            // across the erase.
            for (size_t i = 0; i < m_peer_links.size(); )
            {
                if (i == keep || m_peer_links[i].name != peer)
                {
                    ++i;
                    continue;
                }
                peer_entry& victim = m_peer_links[i];
                if (victim.sink)
                    ch.drop_sink(victim.sink.get());
                if (victim.link)
                    victim.link->die("replaced by a fresh link", /*expected=*/true);
                m_retired_peers.push_back(std::move(victim));
                m_peer_links.erase(m_peer_links.begin()
                                   + static_cast<std::ptrdiff_t>(i));
                // The survivor moved down with everything above the hole, and
                // `i` stays put because the element that slid into this slot
                // has not been looked at yet.
                if (keep > i)
                    --keep;
            }

            peer_entry& e = m_peer_links[keep];
            ch.register_sink(e.name, e.sink.get());
            e.live = true;
            LOG_INFO(("peer links: " + e.name + " is now one socket away").c_str());
        }
    }

    // A link retired by arm_pending_peers() is held until the ring has
    // finished with it, and it used to be held FOR EVER: the vector was
    // pushed to and never read except to sum its counters.  Every peer
    // restart -- and the supervisor's policy is restart -- left behind a
    // 16 KiB read buffer, a shard_link and a mesh_sink, so a cache that fell
    // a thousand times cost its server 16 MiB.
    //
    // owner_inflight() reaching zero without a deregistration is exactly the
    // licence to free the storage, which event_loop.h says in those words.
    // The counters are folded into a running total first, because `stats`
    // reports crossings over the life of the runtime and a freed link's share
    // of them is not less true for the link being gone.
    void reap_retired_peers()
    {
        if (m_retired_peers.empty())
            return;

        // Once the owner table has run out, handlers share an identity and a
        // zero here proves nothing -- so nothing is freed, and the leak is
        // back to what it was rather than becoming a use-after-free.
        if (m_loop.owner_table_full())
            return;

        for (auto it = m_retired_peers.begin(); it != m_retired_peers.end(); )
        {
            if (it->link && m_loop.owner_inflight(it->link.get()) != 0)
            {
                ++it;
                continue;
            }
            if (it->sink)
            {
                m_retired_direct  += it->sink->stat_direct();
                m_retired_relayed += it->sink->stat_relayed();
            }
            it = m_retired_peers.erase(it);
        }
    }

    // A routing frame that came over a link rather than down from the daemon,
    // applied by the same function either way.
    static void worker_serve_route(void* ctx, std::string_view payload)
    {
        auto* self = static_cast<worker*>(ctx);
        if (self)
            self->on_route_down(std::string(payload));
    }

    // A live link to `peer`, or null.  Not gated on the sink table's `live`
    // flag: that gate exists for requests, which have no order between them
    // and therefore need a quiet moment, while a routed connection is pinned
    // to one path for its whole life and needs no moment at all.
    shard_link* live_peer_link(std::string_view peer)
    {
        for (auto& e : m_peer_links)
            if (e.name == peer && e.link && e.link->alive())
                return e.link.get();
        return nullptr;
    }

    // The link to `peer` for a connection this ref names, which for a SHARDED
    // peer is not the same question as "a link to that name".  Each shard of a
    // sharded runtime holds its own link to this process, and the daemon named
    // them `peer#k` because N links under one bare name are N answers to one
    // question.  conn_ref carries the minting shard in the top six bits of its
    // serial, so the ref itself says which one.
    //
    // One pass and no allocation: this runs per frame on a pinned connection,
    // and building the qualified name would put a string on that path.
    shard_link* live_peer_link_for(std::string_view peer, const conn_ref& ref)
    {
        const uint32_t want = conn_ref_shard(ref);
        shard_link* bare = nullptr;
        for (auto& e : m_peer_links)
        {
            if (!e.link || !e.link->alive())
                continue;
            if (e.name.size() > peer.size() + 1 &&
                e.name.compare(0, peer.size(), peer.data(), peer.size()) == 0 &&
                e.name[peer.size()] == '#')
            {
                uint32_t k = 0;
                const char* first = e.name.data() + peer.size() + 1;
                const char* last  = e.name.data() + e.name.size();
                if (std::from_chars(first, last, k).ec == std::errc{} && k == want)
                    return e.link.get();
            }
            else if (!bare && e.name.size() == peer.size() &&
                     e.name.compare(0, peer.size(), peer.data(), peer.size()) == 0)
            {
                // The unsharded peer, and the fallback for a ref whose shard
                // has no link of its own.
                bare = e.link.get();
            }
        }
        return bare;
    }

    // Which way this connection's frames go, decided once and kept.
    //
    // The decision cannot be made per frame: a link is ~12 us faster than the
    // daemon, so a frame sent direct would overtake one sent a moment earlier
    // the long way, and a routed connection is a stream where that is a
    // corruption rather than a reordering.  Pinned per conn_ref, it cannot
    // happen -- and the one permitted change, direct to relay after a link
    // dies, is safe in the direction it goes: the slow path cannot overtake
    // the fast one.
    enum : uint8_t { pin_direct = 1, pin_relay = 2 };

    shard_link* route_path(std::string_view to, const conn_ref& ref)
    {
        const auto it = m_route_pin.find(ref);
        if (it != m_route_pin.end())
            return it->second == pin_direct ? live_peer_link_for(to, ref) : nullptr;

        shard_link* link = live_peer_link_for(to, ref);
        m_route_pin.emplace(ref, link ? pin_direct : pin_relay);
        m_pinned_direct += link ? 1 : 0;
        return link;
    }

    // Crossings by route, told apart from the mesh's because the two answer
    // different questions: one is about shards of this runtime, the other
    // about other runtimes entirely.
    void peer_counts(uint64_t& direct, uint64_t& relayed) const
    {
        direct = relayed = 0;
        for (const auto& e : m_peer_links)
            if (e.sink)
            {
                direct  += e.sink->stat_direct();
                relayed += e.sink->stat_relayed();
            }
        for (const auto& e : m_retired_peers)
            if (e.sink)
            {
                direct  += e.sink->stat_direct();
                relayed += e.sink->stat_relayed();
            }
        // And the ones already freed, whose crossings happened all the same.
        direct  += m_retired_direct;
        relayed += m_retired_relayed;
    }

    // Crossings by route summed over this shard's links, reported because the
    // relay fallback makes a mesh that never connects look exactly like one
    // that made no difference.
    void mesh_counts(uint64_t& direct, uint64_t& relayed) const
    {
        direct = relayed = 0;
        for (const auto& sk : m_mesh_sinks)
        {
            direct  += sk->stat_direct();
            relayed += sk->stat_relayed();
        }
    }

    void on_chan_req(const std::string& payload)
    {
        worker_proto::chan_request_view q;
        if (!worker_proto::decode_chan_request(payload, q))
            return;   // a frame this build cannot read is skipped, not fatal

        // request_status::no_target when there is nothing to ask, which the
        // daemon cannot know because the placeholder exists whether or not
        // this worker built its runtime.
        uint8_t     st = 1;   // no_target
        std::string reply;
        // Who asks, as the daemon stamped it; a client's bytes a runtime passed on reach no verb, and only a sink
        // that serves clients' commands.
        const request_stamp stamp{std::string(q.from), q.relayed};
        const request_channel::stamp_scope serving(stamp);
        // The daemon's or its CLI's own request, which a `stats` right after its answer is to see the effect of.
        const bool daemon_asked = q.from.empty() && !q.relayed;
        m_daemon_asking = daemon_asked;
        struct asking_reset
        {
            bool& flag;
            ~asking_reset() { flag = false; }
        } reset_asking{m_daemon_asking};
        if (q.relayed && (worker_proto::is_verb(q.payload) || !m_rt || !m_rt->as_request_sink() ||
                          !m_rt->as_request_sink()->takes_relayed()))
        {
            answer_daemon(q.ticket, st, reply);
            return;
        }
        // The daemon reading the figures for a `stats`: published as they stand, then answered, in that order.
        if (daemon_asked && q.payload == worker_proto::figures_request)
        {
            stats_before_answer();
            answer_daemon(q.ticket, 0, reply);
            return;
        }
        if (m_rt && worker_proto::is_verb(q.payload))
        {
            const request_status took = take_verb(q.ticket, 0, q.payload);
            if (took == request_status::ok)
                return;
            st = static_cast<uint8_t>(took);
        }
        else if (m_rt)
        {
            if (auto* sink = m_rt->as_request_sink())
            {
                // A runtime that answers on a later turn writes its chan_rep
                // from on_request_reply() with the daemon's ticket carried
                // through, so nothing is written here unless it was not even
                // taken.
                if (!sink->serves_inline())
                {
                    const request_status took = defer_request(sink, q.ticket, 0, q.target, q.payload);
                    if (took == request_status::ok)
                        return;
                    st = static_cast<uint8_t>(took);
                }
                else
                {
                    sink->serve_request(q.payload, reply);
                    st = 0;       // ok
                }
            }
        }

        if (daemon_asked)
            stats_before_answer();
        answer_daemon(q.ticket, st, reply);
    }

    // The figures, when they moved, queued ahead of an answer to the daemon's own request: the two go out in order on
    // the one socket, so the daemon has read the change before its asker hears the answer, and a `stats` right after
    // a command no longer reads the frame from before it, held back by the publish interval (stats_interval).
    void stats_before_answer()
    {
        if (!push_stats()) {}
    }

    // Let past the backlog's cap as far as owed_cap, as the daemon lets an answer go on to the asker; past that
    // the asker is told the way was overloaded, since one told nothing waits out its deadline.
    void answer_daemon(uint64_t ticket, uint8_t st, std::string_view reply)
    {
        ++m_answered;
        const size_t size = worker_proto::chan_reply_frame_size(reply);
        if (worker_proto::write_wire(m_writer, size, [&](std::string& out) {
                    worker_proto::append_chan_reply_frame(out, ticket, st, reply);
                }, owed_cap(size)))
        {
            m_writer.note_owed(worker_proto::wire_size(size), worker_proto::goes_in_pieces(size));
            return;
        }
        m_manager.requests().note_overloaded(overload_bound::answer_way);
        const auto overloaded = static_cast<uint8_t>(request_status::overloaded);
        if (m_writer.write_with(
                worker_proto::chan_reply_frame_size({}), [&](std::string& out) {
                    worker_proto::append_chan_reply_frame(out, ticket, overloaded, {});
                }, SIZE_MAX))
            m_writer.note_owed(worker_proto::chan_reply_frame_size({}));
    }

    // The answer to something this worker's runtime asked, whose ticket this
    // process issued, so the two namespaces never meet and neither needs a
    // tag.
    void on_chan_rep(const std::string& payload)
    {
        worker_proto::chan_reply_view p;
        if (!worker_proto::decode_chan_reply(payload, p))
            return;

        m_manager.requests().complete_deferred(
            p.ticket, static_cast<request_status>(p.status), p.payload);
    }

    // The only place in this process that blocks its own event loop, bounded
    // by map_wait_ms, at the same cost socketley.http() already imposes for a
    // round trip three orders of magnitude longer.
    bool map_request(std::string_view op, std::string_view name,
                     std::string_view config, std::string& err)
    {
        if (m_map_fd < 0)
        {
            err = "this daemon does not serve map calls from a worker";
            return false;
        }

        // Ticketed because frames interleave in one direction too: a reply to a
        // call that already gave up is still in the socket, and reading it as
        // the answer to this one would report another call's verdict.
        const uint64_t ticket = ++m_map_ticket;

        const std::string out = worker_proto::frame(
            worker_proto::frame_type::map_req,
            worker_proto::encode_map_request(ticket, op, name, config));

        const auto deadline = std::chrono::steady_clock::now()
                            + std::chrono::milliseconds(map_wait_ms);

        if (!map_write(out, deadline))
        {
            err = "the daemon could not be reached";
            return false;
        }

        for (;;)
        {
            // Whatever is already buffered, before deciding anything — the same
            // shape proxy_supervisor::await_startup uses, for the same reason:
            // the answer may already be here.
            worker_proto::frame_type type{};
            uint16_t                 ver   = 0;
            std::string              payload;
            bool                     fatal = false;

            while (worker_proto::take_frame(m_map_in, type, ver, payload, fatal))
            {
                if (type != worker_proto::frame_type::map_rep)
                    continue;

                uint64_t    t  = 0;
                bool        ok = false;
                std::string reason;
                if (!worker_proto::decode_map_reply(payload, t, ok, reason))
                    continue;
                if (t != ticket)
                    continue;   // an answer to a call that has already given up

                err = std::move(reason);
                return ok;
            }

            if (fatal)
            {
                LOG_ERROR("proxy worker: malformed map reply; closing the "
                          "control plane");
                close_map();
                err = "the daemon sent an answer this build cannot read";
                return false;
            }

            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
            {
                // Said as what it is, because the daemon may still be doing
                // the work and a script told "it failed" would be told
                // something this side cannot know.
                err = "the daemon did not answer within "
                    + std::to_string(map_wait_ms) + " ms";
                return false;
            }

            struct pollfd pfd{m_map_fd, POLLIN, 0};
            const int slice = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - now).count());
            const int r = ::poll(&pfd, 1, slice);
            if (r < 0)
            {
                if (errno == EINTR)
                    continue;
                close_map();
                err = "the control plane could not be waited on";
                return false;
            }
            if (r == 0)
                continue;       // the deadline is tested at the top

            char          buf[4096];
            const ssize_t n = ::recv(m_map_fd, buf, sizeof(buf), MSG_DONTWAIT);
            if (n > 0)
            {
                m_map_in.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                continue;

            // Zero is the daemon letting go and anything else is the socket,
            // so every later call says so at once rather than waiting five
            // seconds.
            close_map();
            err = "the daemon closed the control plane";
            return false;
        }
    }

    // The request out, bounded by the same deadline the wait is, because a
    // full socketpair buffer means the daemon has stopped reading.
    bool map_write(const std::string& frame,
                   std::chrono::steady_clock::time_point deadline)
    {
        size_t off = 0;
        while (off < frame.size())
        {
            const ssize_t n = ::send(m_map_fd, frame.data() + off,
                                     frame.size() - off,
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
                const auto now = std::chrono::steady_clock::now();
                struct pollfd pfd{m_map_fd, POLLOUT, 0};
                const int slice = now >= deadline ? 0 : static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        deadline - now).count());
                if (now >= deadline || (::poll(&pfd, 1, slice) < 0 && errno != EINTR))
                {
                    // Half a frame in the stream would make the daemon read the next one wrong, so the channel goes.
                    if (off > 0)
                        close_map();
                    return false;
                }
                continue;
            }

            close_map();
            return false;
        }
        return true;
    }

    // The control plane is gone, and the sink stays installed so every later
    // call is refused truthfully by the m_map_fd test at the top of
    // map_request().
    void close_map()
    {
        if (m_map_fd >= 0)
        {
            ::close(m_map_fd);
            m_map_fd = -1;
        }
        m_map_in.clear();
    }

    // `socketley send` reaching the process that holds the connections, with
    // the same two calls and the same mode test cmd_send() makes on an
    // in-process runtime.
    void on_deliver(const std::string& message)
    {
        deliver_local(message);
    }

    // The two calls cmd_send() makes, reached from both a `deliver` frame and
    // this worker's own script, in one body so the two cannot disagree about
    // what `send` does to a runtime in `in` mode.
    void deliver_local(std::string_view message)
    {
        if (!m_rt || m_rt->get_state() != runtime_running)
            return;

        switch (m_rt->get_type())
        {
            case runtime_server:
            {
                auto* srv = static_cast<server_instance*>(m_rt);
                if (srv->get_mode() != mode_in)
                    srv->broadcast(message);
                break;
            }
            case runtime_client:
            {
                auto* cli = static_cast<client_instance*>(m_rt);
                if (cli->get_mode() != client_mode_in)
                    cli->lua_send(message);
                break;
            }
            default:
                break;   // send is a server/client verb; cmd_send says so
        }
    }

    // A message for one of this shard's connections sent by a sibling, through
    // write_to_ref(), which already checks that the name is ours, still
    // resolves, and names the connection it was minted for.
    void on_deliver_ref(const std::string& payload)
    {
        if (!m_rt || m_rt->get_state() != runtime_running)
            return;

        conn_ref    ref{};
        std::string message;
        if (!worker_proto::decode_send_ref(payload, ref, message))
        {
            LOG_WARN("proxy worker: malformed deliver_ref frame, dropped");
            return;
        }

        auto* srv = m_rt->as_server();
        if (!srv)
            return;   // only a server has clients named this way
        if (!srv->write_to_ref(ref, message))
            LOG_DEBUG("proxy worker: a sibling's message named a connection "
                      "this shard no longer has");
    }

    // A connection being routed here, or a message for one this runtime routed
    // away coming back, with which of the five it is carried on the frame.
    void on_route_down(const std::string& payload)
    {
        std::string            to, frm, msg;
        worker_proto::route_op op{};
        conn_ref               ref{};
        if (!worker_proto::decode_route_frame(payload, to, frm, op, ref, msg))
        {
            LOG_WARN("proxy worker: malformed route frame, dropped");
            return;
        }

        if (!m_rt || m_rt->get_state() != runtime_running)
            return;

        // Against m_rt's own name and not the manager's map, because the map
        // out here holds a replica of this runtime, which is not the object
        // holding the connections.
        if (to != m_rt->get_name())
        {
            LOG_WARN("proxy worker: a routing frame named another runtime; "
                     "dropped");
            return;
        }

        auto* srv = m_rt->as_server();
        if (!srv)
            return;   // only a server routes or is routed to

        switch (op)
        {
            case worker_proto::route_op::open:
                // Refused here is not refused at the origin, which was told
                // yes from the map, so the unwind travels back as a `drop` --
                // one path, already tested.
                if (srv->accept_routed(ref, frm) < 0)
                    post(frm, to, worker_proto::route_op::drop, ref, {});
                break;
            case worker_proto::route_op::data:
                srv->deliver_routed(ref, msg);
                break;
            case worker_proto::route_op::close:
                srv->release_routed(ref);
                break;
            case worker_proto::route_op::write:
                if (!srv->write_to_ref(ref, msg))
                    LOG_DEBUG("proxy worker: a routed message named a "
                              "connection this runtime no longer has");
                break;
            case worker_proto::route_op::drop:
                srv->drop_route(ref);
                break;
            case worker_proto::route_op::write_many:
            {
                std::vector<conn_ref> refs;
                std::string_view one;
                if (!worker_proto::decode_route_refs(msg, refs, one))
                {
                    LOG_WARN("proxy worker: malformed route frame, dropped");
                    break;
                }
                for (const auto& r : refs)
                    if (!srv->write_to_ref(r, one))
                        LOG_DEBUG("proxy worker: a routed message named a "
                                  "connection this runtime no longer has");
                break;
            }
            case worker_proto::route_op::broadcast:
                // Unconditional, with `--mode in` deliberately not consulted,
                // because that flag says whether socketley.send reaches this
                // runtime and not whether a sub-server may answer its clients.
                srv->broadcast(msg);
                break;
            case worker_proto::route_op::forget:
                // `frm` is the runtime that went away rather than one that
                // asked for something, named because it is the kind of
                // difference a reader supplies from the lines above it.
                srv->forget_runtime(frm);
                // And its pins, which neither verb that erases them reaches:
                // forget_route_pin() answers to close and drop, and a peer
                // that went away sends neither.  conn_ref carries the minting
                // runtime in `owner`, so the departed name names them all.
                forget_pins_of(frm);
                break;
        }

        // The other side of forget_route_pin's job: a route ends for both
        // processes, and only one of them sent the frame that ended it.
        forget_route_pin(op, ref);
    }

    // Everything this runtime does to another leaves here as a frame, `open`
    // included, so the pin below is made by the first frame of a connection
    // and every later one follows it.
    void post(std::string_view to, std::string_view frm,
              worker_proto::route_op op, const conn_ref& ref,
              std::string_view payload) override
    {
        const std::string frame =
            worker_proto::encode_route_frame(to, frm, op, ref, payload);

        // A broadcast names no connection, so there is no stream for a faster
        // frame to overtake and no ref to pin the decision to; it keeps the
        // daemon's leg, which is also the only one that reaches a peer this
        // worker has no link to.
        const bool pinnable = ref.valid() &&
                              op != worker_proto::route_op::broadcast;

        if (pinnable)
            if (shard_link* link = route_path(to, ref))
                if (link->send_route(frame))
                {
                    forget_route_pin(op, ref);
                    return;
                }

        // Either no link, or one that gave up holding this very frame -- and
        // the daemon's leg is slower, so a frame that changes route here
        // arrives after the ones that went direct rather than before them.
        if (pinnable)
        {
            uint8_t& pin = m_route_pin[ref];
            m_pinned_direct -= pin == pin_direct ? 1 : 0;
            pin = pin_relay;
        }

        if (!m_writer.write(worker_proto::frame(
                worker_proto::frame_type::route_up, frame))) {}
        forget_route_pin(op, ref);
    }

    // A broadcast's writes to many connections of one origin, as one frame per path they are pinned to, each carrying
    // the message once: each connection's write still goes the way the frames before and after it go.
    void post_many(std::string_view to, std::string_view frm, const conn_ref* refs, size_t n,
                   std::string_view msg) override
    {
        // A mebibyte of refs a frame, far under what a reader takes and a link's backlog holds.
        constexpr size_t per_frame = (size_t{1} << 20) / conn_ref_wire_size;
        std::vector<std::pair<shard_link*, std::vector<conn_ref>>> paths;
        for (size_t i = 0; i < n; ++i)
        {
            if (!refs[i].valid())
                continue;
            shard_link* link = route_path(to, refs[i]);
            auto it = std::find_if(paths.begin(), paths.end(), [&](const auto& p) { return p.first == link; });
            if (it == paths.end())
                it = paths.insert(paths.end(), {link, {}});
            it->second.push_back(refs[i]);
        }
        for (auto& [link, group] : paths)
            for (size_t at = 0; at < group.size(); at += per_frame)
            {
                const size_t k = std::min(per_frame, group.size() - at);
                const std::string frame = worker_proto::encode_route_refs(to, frm, group.data() + at, k, msg);
                if (link && link->send_route(frame))
                    continue;
                // The same move post() makes for one: the daemon's leg is slower, so it cannot overtake.
                for (size_t j = at; j < at + k; ++j)
                {
                    uint8_t& pin = m_route_pin[group[j]];
                    m_pinned_direct -= pin == pin_direct ? 1 : 0;
                    pin = pin_relay;
                }
                if (!m_writer.write(worker_proto::frame(
                        worker_proto::frame_type::route_up, frame))) {}
            }
    }

    // Every pin for connections a departed runtime minted.  Without it the map
    // grew by one entry per routed connection that ended in a `forget` and
    // never shrank.
    void forget_pins_of(std::string_view runtime_id)
    {
        if (runtime_id.empty() || m_route_pin.empty())
            return;
        const uint64_t owner = conn_owner_key(runtime_id);
        for (auto it = m_route_pin.begin(); it != m_route_pin.end(); )
        {
            if (it->first.owner != owner)
            {
                ++it;
                continue;
            }
            m_pinned_direct -= it->second == pin_direct ? 1 : 0;
            it = m_route_pin.erase(it);
        }
    }

    // A route that has ended takes its pin with it, on whichever side sent the
    // frame that ended it.
    void forget_route_pin(worker_proto::route_op op, const conn_ref& ref)
    {
        if (op != worker_proto::route_op::close && op != worker_proto::route_op::drop)
            return;
        if (const auto it = m_route_pin.find(ref); it != m_route_pin.end())
        {
            m_pinned_direct -= it->second == pin_direct ? 1 : 0;
            m_route_pin.erase(it);
        }
    }

    // The map's verdict first, up the only descriptor this process may block
    // on, and then the open as a frame on the connection's own path -- not
    // dispatched by the daemon, whose leg into the target is a second socket
    // that the first `data` over a link was seen to overtake.
    bool open(std::string_view target, const conn_ref& ref,
              std::string_view origin, std::string& err) override
    {
        if (!map_request("route", target, {}, err))
            return false;
        post(target, origin, worker_proto::route_op::open, ref, {});
        return true;
    }

    void forget(std::string_view) override
    {
        // Nothing, structurally: this is called from runtime_manager::stop and
        // ::remove, both of which refuse in a replica, and the daemon is what
        // tells everyone.
    }

    // One cluster event as the daemon resolved it, because a script that only
    // reads the snapshot can never see a change it slept through -- and all
    // three callbacks fired nowhere before this frame existed.
    void on_cluster_event(const std::string& payload)
    {
        if (!m_rt || m_rt->get_state() != runtime_running)
            return;

        cluster_ev_wire w;
        if (!worker_proto::decode_cluster_event(payload, w))
        {
            LOG_WARN("proxy worker: malformed cluster event, dropped");
            return;
        }

        if (auto* lua = m_rt->lua())
            lua->dispatch_cluster_event(w);
    }

    void on_publish(const std::string& payload)
    {
        if (!m_rt)
            return;

        worker_proto::publish_wire p;
        if (!worker_proto::decode_publish(payload, p))
        {
            LOG_WARN("proxy worker: malformed publish frame, dropped");
            return;
        }

        m_rt->on_publish_dispatch(p.cache_name, p.channel, p.message);
    }

    void on_start()
    {
        // A worker that has decided to exit must not bind anything on the way
        // out, because start and config arrive together and without the guard
        // it took the port and then exited.
        if (m_done || !m_rt || m_rt->get_state() == runtime_running)
            return;

        // The second ownership check, at the bind, because a bind is what
        // joins the SO_REUSEPORT group and everything since the fork is time
        // the daemon can die in -- refused rather than deferred, since there
        // is nothing left to wait for.
        if (!claim_current_daemon(m_fd))
        {
            LOG_ERROR("proxy worker: the daemon that forked this worker is gone; "
                      "refusing to bind");
            m_done      = true;
            m_exit_code = 2;
            return;
        }

        if (!m_rt->start(m_loop))
        {
            LOG_ERROR("proxy worker: proxy failed to start");
            // Before the state that ends the daemon's wait, so the command that started it says why.
            if (const std::string& why = m_rt->start_failure(); !why.empty())
                if (!m_writer.write(worker_proto::frame(worker_proto::frame_type::start_err, why))) {}
        }

        // A raise in on_start does not stop this runtime serving, but `create
        // -s` is holding the operator's terminal, so the reason is written
        // before send_state(), which ends the daemon's wait.
        if (const std::string& why = m_rt->last_on_start_error(); !why.empty())
        {
            LOG_WARN(("proxy worker: " + why).c_str());
            if (!m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::start_err, why))) {}
        }

        // The first figures ahead of the state that ends the daemon's wait, so a `stats` after `start` reads this worker.
        if (!push_stats()) {}
        send_state();

        // Configuring, the script's loading and the start ran code that serving does not run again.
        image_trim::release();
    }

    void on_stop()
    {
        if (!m_rt || m_rt->get_state() != runtime_running)
            return;
        m_rt->stop(m_loop);
        send_state();
    }

    // `reload-lua` reached this runtime, and the answer goes back
    // unconditionally -- unlike on_config() -- because an empty frame is what
    // withdraws a declaration the script has removed.
    void on_reload(std::string_view lua_path)
    {
        if (!m_rt)
            return;

        // A path on the frame replaces the one this worker was spawned with.
        // Without it, `socketley edit NAME -r` -- dump, editor, import,
        // reload-lua -- reloaded the script the worker already had, because
        // import changes the path on the PLACEHOLDER and nothing carried it
        // down.  Empty means "keep yours", which is what a plain `reload-lua`
        // sends.
        if (!lua_path.empty() && lua_path != m_rt->get_lua_script_path())
            if (!m_rt->load_lua_script(lua_path))
                LOG_WARN("proxy worker: the new script path did not load; "
                         "the previous script stays in force");

        if (m_rt->get_lua_script_path().empty())
            return;
        // A script that will not compile leaves the previous one in force, so
        // the declaration below is still the right answer, but the reason goes
        // up the control socket too, and the warning no longer claims
        // survival, which is true of only one of the two ways here.
        lua_diag::clear();
        if (!m_rt->reload_lua_script())
        {
            std::string why = lua_diag::text();
            if (why.empty())
                why = "the script did not load";
            LOG_WARN(("proxy worker: reload-lua did not complete: " + why).c_str());
            if (!m_writer.write(worker_proto::frame(
                    worker_proto::frame_type::reload_err, std::move(why)))) {}
        }
        send_routes();
    }

    void send_routes()
    {
        const auto* lctx = m_rt ? m_rt->lua() : nullptr;
        route_table decl;
        if (lctx && lctx->has_routes())
            decl = lctx->declared_routes();
        if (!m_writer.write(worker_proto::frame(
                worker_proto::frame_type::routes,
                worker_proto::encode_routes(decl)))) {}
    }

    int                                    m_fd;
    event_loop                             m_loop;
    // Before m_remote, which holds a pointer to it.
    control_writer                         m_writer;
    // A frame from the daemon past max_payload, while its pieces come in.
    worker_proto::part_joiner              m_part;
    std::vector<std::unique_ptr<shard_link>> m_mesh_links;
    // Messages for a sibling's clients go over the links while every sibling has one that lives.
    bool m_notes_direct{false};
    std::vector<std::unique_ptr<mesh_sink>>  m_mesh_sinks;
    // Whether this shard was forked into a mesh, of how many, and whether its links carry client descriptors.
    bool     m_mesh_wired{false};
    uint32_t m_mesh_shards{0};
    bool     m_hand_off{false};
    // The eventfd the siblings wake this shard by when a ring of its says it sleeps, and each ring's size.
    std::unique_ptr<mesh_waker> m_waker;
    size_t   m_ring_cap{0};
    // What the loop asks of every link's ring before it spins or sleeps.
    struct ring_idle final : idle_watch
    {
        worker* w;
        explicit ring_idle(worker* owner) : w(owner) {}
        bool ready() override
        {
            bool r = false;
            w->for_each_link([&](shard_link& l) { r = r || l.ring_ready(); });
            return r;
        }
        bool sleep() override
        {
            bool ok = true;
            w->for_each_link([&](shard_link& l) { ok = ok && l.ring_sleep(); });
            if (!ok)
                woke();
            return ok;
        }
        void woke() override
        {
            w->for_each_link([](shard_link& l) { l.ring_woke(); });
        }
    } m_ring_idle{this};
    // Links to restarted siblings, read from at once and written to once arm_pending_mesh() switches them in; and
    // the ends they replaced, freed once the ring is done with them.
    std::vector<std::unique_ptr<shard_link>> m_mesh_pending;
    std::vector<std::unique_ptr<shard_link>> m_mesh_retired;

    // ── Links to other runtimes' processes ─────────────────────────────────
    // The same two objects the mesh uses, keyed by a runtime name instead of a
    // shard index, and arriving one at a time on the grant channel rather than
    // all at once at the fork -- two runtimes are created at different
    // moments, and there is no instant at which both processes exist and
    // neither has started.
    struct peer_entry
    {
        std::string                 name;
        std::unique_ptr<shard_link> link;
        std::unique_ptr<mesh_sink>  sink;

        // Whether this link is in the sink table yet.  See arm_pending_peers()
        // for what has to be true first, which is the whole reason a grant and
        // its first use are two separate moments.
        bool                        live{false};
    };
    std::vector<peer_entry> m_peer_links;

    // A replaced link is kept rather than freed: its registration is still on
    // the ring, and a dropped completion reads the owner token out of the
    // object it names.
    std::vector<peer_entry> m_retired_peers;

    // What the retired links carried before they were freed, so `stats` keeps
    // reporting crossings over the life of the runtime.
    uint64_t m_retired_direct{0};
    uint64_t m_retired_relayed{0};

    int m_link_chan_fd{-1};
    std::unique_ptr<socketley::peer_link::receiver> m_link_recv;
    std::vector<std::unique_ptr<socketley::send_link::server>> m_send_links;

    // One entry per routed connection this worker has sent a frame for, gone
    // when the route closes; bounded by the routes that are open, which is
    // what the server's own table is bounded by.
    std::unordered_map<conn_ref, uint8_t, conn_ref_hash> m_route_pin;
    // The entries of m_route_pin that are pin_direct, which a link being replaced would split across two sockets.
    size_t m_pinned_direct{0};
    remote_sink                            m_remote;

    // Where a deferred answer goes back out, by the cookie the channel hands
    // back: the control socket when the link serial is 0, else the link it
    // came in on.
    struct deferred_reply
    {
        uint64_t wire_ticket{0};
        uint64_t link_serial{0};
        // Asked by the daemon or its CLI (no runtime stamped it): answered after the figures it changed.
        bool     daemon_asked{false};
    };
    // The chan_req being taken now is the daemon's or its CLI's own (on_chan_req).
    bool                                         m_daemon_asking{false};
    std::unordered_map<uint64_t, deferred_reply> m_deferred;
    uint64_t                                     m_next_deferred{1};
    // Requests of other runtimes this one has answered, over the daemon or a link, inline or from a later turn.
    uint64_t                                     m_answered{0};
    // A replica of the daemon's map and a live channel, declared before the
    // runtime so it outlives it: a runtime revokes its origin as it is
    // destroyed and that call needs a channel that is still there.
    runtime_manager                        m_manager;
    std::unique_ptr<runtime_instance>       m_owned;
    // The runtime this worker owns and the same pointer narrowed when it is a
    // proxy, with m_proxy only for the two things only a proxy has.
    runtime_instance*                      m_rt{nullptr};
    proxy_instance*                        m_proxy{nullptr};
    std::shared_ptr<const endpoint_table>  m_pending_endpoints;
    // The daemon's map as this worker holds it, which a delta is applied to, and whether the manager's
    // replica still owes a push a script frame refused.
    std::map<std::string, worker_proto::runtime_wire, std::less<>> m_map_rows;
    bool                                   m_replica_behind{false};
    // The generation of the map m_map_rows is, 0 before the first.
    uint64_t                               m_map_gen{0};
    std::string                            m_in;
    io_request                             m_ctl_req{};
    bool                                   m_ctl_armed{false};
    // Where the ring's recv puts the frame, 16 KiB rather than the read loop's
    // 4096 because a recv does not go round again and a short buffer is a
    // second completion and a second turn.
    char                                   m_ctl_buf[16 * 1024];
    // The daemon closed, or the recv failed for a reason that will not get
    // better, set in on_cqe() and acted on by drain_frames().
    bool                                   m_ctl_eof{false};
    bool                                   m_done{false};

    // Whether a publish leaving this process has anywhere to go, which only
    // the daemon can see.  True until told otherwise, because the failure that
    // costs a message is sending too little and the one that costs cycles is
    // sending too much.
    bool                                   m_publish_interest{true};
    int                                    m_exit_code{0};

    // ── The control plane ───────────────────────────────────────────────────
    // -1 when this daemon does not serve map calls, never armed on the ring
    // and never touched from on_cqe, because the whole point is a descriptor
    // the loop does not own.
    int                                    m_map_fd{-1};
    std::string                            m_map_in;
    uint64_t                               m_map_ticket{0};
};

} // namespace

int worker_main(int control_fd)
{
    if (control_fd < 0)
        return 2;
    note_inherited_mesh();

    // Ask the kernel to signal on the parent's death first and only then check
    // the parent, because a daemon that died before the prctl produces no
    // signal and the getppid() check is what catches that window.
    if (::prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {}

    if (!claim_current_daemon(control_fd))
        return 2;

#if defined(__GLIBC__)
    // No fastbins: their chunks are coalesced only by the next large request, which after a mass free walks all of
    // them on the loop -- 46-58 ms after FLUSHALL of 200,000 keys on a Cortex-A78.
    mallopt(M_MXFAST, 0);
#endif

    // Before the first line this process might log, because a worker reads no
    // configuration file and every LOG_DEBUG out here would otherwise be
    // unreachable.
    inherit_log_level();

    // Before any interpreter exists, because it decides what one is built
    // with: this process has no map of runtimes and says so rather than
    // answering nothing.
    lua_context::set_worker_process(true);
    // The same fact in the bit that survives a SOCKETLEY_NO_LUA build, read by
    // the --shards placement rule, which would otherwise refuse every shard
    // the daemon had just accepted.
    set_worker_process(true);

    // Before any interpreter exists too, because the compiler is opened only
    // where the daemon can end a callback a compiled trace keeps from the hook.
    if ([[maybe_unused]] deadline_slot::slot* line = deadline_slot::adopt(worker_deadline_fd))
    {
#ifndef SOCKETLEY_NO_LUA
        lua_deadline::watch(line);
#endif
    }

    // The daemon's answers to the ring probes, so this process asks the kernel none of them again.
    if (const char* facts = socketley::settings::text("SOCKETLEY_RING_FACTS"))
    {
        event_loop::assume_kernel_facts(facts);
        ::unsetenv("SOCKETLEY_RING_FACTS");
    }

    worker w(control_fd);
    return w.run();
}
