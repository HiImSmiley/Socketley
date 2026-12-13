#pragma once
// A crossing between two shards of one runtime without the daemon in the
// middle, as a mesh_sink that resolves `name#j` in this process's own sink
// table and delegates to the daemon relay whenever no link is usable, so
// correctness never depends on the mesh and every crossing is counted by
// route.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <chrono>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include <optional>

#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../loop/event_loop.h"
#include "../loop/event_loop_definitions.h"
#include "../loop/eventfd_wake.h"
#include "../loop/frame_writer.h"
#include "../util/logging.h"
#include "request_channel.h"
#include "shard_ring.h"
#include "worker_protocol.h"

class shard_link;

// The eventfd a worker's siblings write when they put a frame into a ring of this worker's that said it sleeps,
// read through the ring so the write ends the loop's wait; one for all of the worker's links.
class mesh_waker : public io_handler
{
public:
    mesh_waker() = default;
    mesh_waker(const mesh_waker&) = delete;
    mesh_waker& operator=(const mesh_waker&) = delete;
    ~mesh_waker() override
    {
        if (m_loop)
            m_loop->deregister_owner(this);
        if (m_fd >= 0)
        {
            if (m_loop)
                m_loop->close_fd(m_fd);
            else
                ::close(m_fd);
        }
    }

    bool open()
    {
        m_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        return m_fd >= 0;
    }
    int fd() const { return m_fd; }

    void attach(event_loop& loop)
    {
        m_loop = &loop;
        loop.register_owner(this);
        arm();
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        m_armed = false;
        // Withdrawn because the ring is going, which is no wake to read again.
        if (cqe->res == -ECANCELED)
            return;
        if (cqe->res > 0)
            ++m_wakes;
        // Anything else is armed again by the loop's next turn, not here, so a read that fails cannot spin.
        if (cqe->res > 0 || cqe->res == -EINTR)
            arm();
    }

    // A read the ring refused, which the owner's loop clamps its wait for and arms again.
    bool needs_wake() const { return m_fd >= 0 && m_loop && !m_armed; }
    void arm()
    {
        if (m_armed || m_fd < 0 || !m_loop || !m_loop->ring_open())
            return;
        // A read and not submit_read()'s recv, which an eventfd answers with -ENOTSOCK.
        m_req   = { this, nullptr, m_fd, sizeof m_buf, op_read };
        m_armed = m_loop->submit_file_read(m_fd, m_buf, sizeof m_buf, 0, &m_req);
    }
    uint64_t wakes() const { return m_wakes; }

private:
    event_loop* m_loop{nullptr};
    io_request  m_req{};
    char        m_buf[8]{};
    int         m_fd{-1};
    bool        m_armed{false};
    uint64_t    m_wakes{0};
};

// What a served request came to: `deferred` means the answer is written later
// through shard_link::send_reply() on the link it arrived on.
enum class mesh_verdict : uint8_t { served, deferred, refused, overloaded };

// What a link hands a request to once it has arrived from a sibling, supplied
// by the worker because the link knows nothing about runtimes.
using shard_mesh_server = mesh_verdict (*)(void* ctx, shard_link* from,
                                           uint64_t ticket,
                                           std::string_view target,
                                           std::string_view payload,
                                           std::string& reply);

// And what it hands a routing frame to.  Null for a sibling link, which never
// carries one: a shard set routes through the daemon exactly as it did before
// the mesh, and only a link between two runtimes has routes to carry.
using shard_mesh_router = void (*)(void* ctx, std::string_view payload);

// And what it hands a message for this shard's clients to, a deliver or a deliver_ref, which wants no answer.
using shard_mesh_noter = void (*)(void* ctx, worker_proto::frame_type type, std::string_view payload);

// And what it hands a client connection a sibling gave this shard to, with the descriptor that came with it (-1 when
// none did, which the callee refuses), or that sibling's answer to one this shard gave, with -1.
using shard_mesh_handoff = void (*)(void* ctx, shard_link* from, worker_proto::frame_type type,
                                    std::string_view payload, int fd);

// One link, to one sibling.
class shard_link : public io_handler
{
public:
    // `label` names the far end in the one place a reader meets it, a log
    // line; empty means a sibling shard, which is what this class was for
    // before a link could also reach another runtime.
    shard_link(int fd, uint32_t peer_index, request_channel* channel,
               shard_mesh_server server, void* server_ctx,
               std::string label = {}, shard_mesh_router router = nullptr)
        : m_writer(fd), m_fd(fd), m_peer(peer_index),
          m_label(label.empty() ? "shard " + std::to_string(peer_index)
                                : std::move(label)),
          m_channel(channel), m_server(server), m_ctx(server_ctx),
          m_router(router)
    {
        // Non-blocking, because a blocking descriptor here would stall this
        // shard's event loop on a sibling's scheduling.
        const int fl = ::fcntl(m_fd, F_GETFL, 0);
        if (fl >= 0)
            if (::fcntl(m_fd, F_SETFL, fl | O_NONBLOCK) < 0) {}
    }

    ~shard_link() override
    {
        // The owner slot attach() claimed, given back here because nothing
        // else gave it back at all: register_owner() re-uses a slot only once
        // its token is cleared, and MAX_OWNERS is 1024, so a peer restart --
        // which retires one link and attaches another -- cost one of them
        // permanently.  Safe with completions still in the ring: the token
        // goes now and the slot stays claimed until they have drained.
        if (m_loop)
            m_loop->deregister_owner(this);
        drop_passed_fds();
        if (m_peer_waker >= 0)
            ::close(m_peer_waker);
        // A link retired before its grace ran out still says it ended unexplained.
        if (!m_held_warning.empty())
            LOG_WARN(m_held_warning.c_str());
        // A link never die()d still has its descriptor, which the loop closes once nothing in the ring names it.
        if (m_fd >= 0)
        {
            if (m_loop)
                m_loop->close_fd(m_fd);
            else
                ::close(m_fd);
        }
    }

    // A link to another runtime of the daemon, which its requests are served as.
    void set_peer_runtime(std::string name) { m_peer_runtime = std::move(name); }

    shard_link(const shard_link&)            = delete;
    shard_link& operator=(const shard_link&) = delete;

    // register_owner() first, then the writer, then the arm, because a
    // submission made before the registration has its completion dropped and
    // the recv then never reports.
    bool attach(event_loop& loop)
    {
        m_loop = &loop;
        loop.register_owner(this);

        // Nothing is queued on a link this new, so this only installs the
        // ring.
        m_writer.use_ring(&loop, this);

        // First on the link, and skipped by a build that does not know it.
        std::string hello;
        append_header(hello, worker_proto::frame_type::mesh_hello, 8);
        socketley::bytes::append32(hello, worker_proto::mesh_level);
        socketley::bytes::append32(hello, m_ring_cap ? worker_proto::mesh_ring_ok : 0u);
        if (!m_writer.write(hello, BACKLOG)) {}

        arm();
        return m_armed;
    }

    bool alive() const { return !m_dead && m_fd >= 0 && !m_writer.dead(); }
    uint32_t peer() const { return m_peer; }
    // The far end's mesh_level, 0 until its hello arrives and from a build that sends none.
    uint32_t peer_level() const { return alive() ? m_peer_level : 0; }

    // A number no other link in this process has had, so a deferred answer
    // can name the link it belongs on without holding a pointer to it.
    uint64_t serial() const { return m_serial; }

    // A link's queue is held to what the asker's parked tickets bound and not to the writer's cap, which one turn of
    // large values passes before its flush and which ended the link for good.
    static constexpr size_t BACKLOG = worker_proto::part_limit;

    // The longest answer of `envelope` bytes besides itself that put() takes now, its pieces' headers counted.
    size_t reply_room(size_t envelope) const
    {
        if (!alive())
            return 0;
        const size_t queued = m_writer.pending();
        return worker_proto::wire_room(queued < BACKLOG ? BACKLOG - queued : 0, envelope);
    }

    // One answer back to the asker, with a write the link cannot take ending
    // it exactly as an inline answer's would.
    bool send_reply(uint64_t ticket, request_status st, std::string_view reply)
    {
        if (!alive())
            return false;
        if (!put(worker_proto::chan_reply_frame_size(reply), [&](std::string& out) {
                    worker_proto::append_chan_reply_frame(
                        out, ticket, static_cast<uint8_t>(st), reply);
                }))
        {
            die("could not answer a sibling: the backlog is full");
            return false;
        }
        return true;
    }

    // Send one request to the sibling, returning false so the caller can relay
    // it instead.
    bool send_request(uint64_t ticket, std::string_view target,
                      std::string_view payload)
    {
        if (!alive())
            return false;

        // The channel's stamp goes along: the sibling serves it as who asked here.
        const request_stamp& stamp = request_channel::serving();
        if (!put(worker_proto::chan_request_frame_size(target, payload, stamp.from),
                [&](std::string& out) {
                    worker_proto::append_chan_request_frame(out, ticket, target, payload, stamp.from,
                                                            stamp.relayed);
                }))
        {
            // The backlog is full or the socket is gone, and either way this
            // link is not carrying anything more.
            die("the backlog to a sibling filled or its socket went");
            return false;
        }

        if (m_writer.dead())
        {
            die("writing to a sibling failed");
            return false;
        }

        m_owed.insert(ticket);
        return true;
    }

    // A message for the sibling's clients, in the frame the daemon would have sent it, answered by nobody; false
    // means the caller sends it the long way, which cannot overtake what went this way before it.
    bool send_note(worker_proto::frame_type type, std::string_view payload)
    {
        if (!alive())
            return false;
        if (!put(worker_proto::header_size + payload.size(), [&](std::string& out) {
                    append_header(out, type, payload.size());
                    out.append(payload);
                }))
        {
            die("the backlog to a sibling filled or its socket went");
            return false;
        }
        return !m_writer.dead();
    }

    void set_noter(shard_mesh_noter noter) { m_noter = noter; }

    // Reads become recvmsg with room for a descriptor, before attach(), because a plain read of a stream socket
    // closes any descriptor riding on the bytes it takes.
    void enable_fd_passing(shard_mesh_handoff cb)
    {
        m_pass_fds = true;
        m_handoff  = cb;
    }

    // Frames to this sibling through a ring of `capacity` bytes in shared memory once it offers one, and one of
    // that size offered to it, before attach(); the socket stays for descriptors, a frame too long for the ring or
    // one that finds it full, and for telling that the sibling is gone.
    void enable_ring(mesh_waker* waker, size_t capacity)
    {
        m_pass_fds = true;
        m_waker    = waker;
        m_ring_cap = capacity;
    }

    // A ring frame waiting, asked by the loop before it sleeps and while it spins.
    bool ring_ready() const { return m_rx && m_rx->ready(); }
    // Said before the loop sleeps: false when a frame came in meanwhile.
    bool ring_sleep() { return !m_rx || m_dead || m_rx->sleep(); }
    void ring_woke()
    {
        if (m_rx)
            m_rx->woke();
    }
    // Frames this side sent through the ring, and whether it reads one.
    uint64_t ring_frames() const { return m_ring_frames; }
    bool     ring_up()     const { return m_tx.has_value() && m_rx.has_value(); }

    enum class fd_send : uint8_t { sent, busy, gone };

    // One frame and one descriptor in a single sendmsg while the writer owes nothing, since the frame must not land
    // inside one the writer has half sent; what the socket does not take goes to the writer, which has nothing ahead
    // of it.  Behind a busy writer the frame is queued and the descriptor rides on the writer's next send.
    fd_send send_with_fd(worker_proto::frame_type type, std::string_view payload, int fd)
    {
        if (!alive() || fd < 0)
            return fd_send::gone;

        std::string frame;
        frame.reserve(worker_proto::header_size + payload.size());
        append_header(frame, type, payload.size());
        frame.append(payload);
        // Behind every frame already in the ring, which the far end reads before this one.
        publish_ring();

        if (m_writer.pending() != 0 || m_writer.send_in_flight())
        {
            if (!m_writer.on_ring() || m_writer.fd_waiting() || !m_writer.write(frame, BACKLOG))
                return fd_send::busy;
            return m_writer.attach_fd(fd) ? fd_send::sent : fd_send::gone;
        }

        struct iovec iov{ frame.data(), frame.size() };
        alignas(struct cmsghdr) char ctl[CMSG_SPACE(sizeof(int))]{};
        struct msghdr msg{};
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = ctl;
        msg.msg_controllen = sizeof ctl;
        struct cmsghdr* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type  = SCM_RIGHTS;
        c->cmsg_len   = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(c), &fd, sizeof(int));

        ssize_t n;
        do { n = ::sendmsg(m_fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT); }
        while (n < 0 && errno == EINTR);
        if (n < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return fd_send::busy;
            die("passing a connection to a sibling failed");
            return fd_send::gone;
        }
        m_sock_direct += static_cast<uint64_t>(n);
        if (static_cast<size_t>(n) < frame.size() &&
            !m_writer.write(std::string_view(frame).substr(static_cast<size_t>(n)), BACKLOG))
        {
            die("the backlog to a sibling filled or its socket went");
            return fd_send::sent;          // the descriptor left with the first byte, and the far end has it or nothing
        }
        return fd_send::sent;
    }

    // One routing frame to the peer, in the encoding the daemon's own leg uses,
    // so the far side reads it with the function it already had.  False means
    // this link is not carrying it and the caller sends it the long way --
    // which is later and therefore still in order, since the slow route cannot
    // overtake the fast one.
    bool send_route(std::string_view payload)
    {
        if (!alive())
            return false;

        publish_ring();
        if (!m_writer.write(worker_proto::frame(
                worker_proto::frame_type::route_down, payload), BACKLOG))
        {
            die("the backlog to a peer filled or its socket went");
            return false;
        }
        if (m_writer.dead())
        {
            die("writing to a peer failed");
            return false;
        }
        return true;
    }

    // The recv and the writer's send, told apart by the request address rather
    // than the op type, which cannot separate two submissions of the same
    // shape.
    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (!req)
            return;

        ++m_activity;
        if (m_writer.owns_request(req))
        {
            m_writer.on_send_cqe(cqe->res);
            if (m_writer.dead())
                die("sending to a sibling failed");
            return;
        }

        if (req != &m_req)
            return;

        m_armed = false;
        const bool trimmed = std::exchange(m_trimming, false);
        if (m_dead)
            return;

        const int res = cqe->res;
        if (res > 0)
        {
            // A recv and not a readiness notification, so the bytes are
            // already here and no second syscall follows.
            if (m_pass_fds)
                take_passed_fds();
            m_in.append(m_rbuf.get(), static_cast<size_t>(res));
            // A read that filled the buffer left more behind it, and a link that streams is read in larger pieces.
            if (static_cast<size_t>(res) == m_rsize)
            {
                m_read_filled = true;
                if (m_rsize < max_read_bytes)
                {
                    m_rsize *= 2;
                    m_rbuf = std::make_unique<char[]>(m_rsize);
                }
            }
            else if (m_shrink_read && static_cast<size_t>(res) < first_read_bytes)
            {
                m_shrink_read = false;
                m_rsize = first_read_bytes;
                m_rbuf  = std::make_unique<char[]>(m_rsize);
            }
            take_frames();
            return;                    // re-armed by pump(), at the end of the turn
        }

        // Any end of input is the peer going away, because both directions
        // carry traffic for the whole life of a link and this protocol has no
        // graceful half-close.
        if (res == 0)
        {
            die("a sibling closed its end", m_peer_exit_expected);
            return;
        }

        // Withdrawn by trim(): pump() arms it again on the first read size, with nothing lost, since nothing was read.
        if (trimmed && res == -ECANCELED)
        {
            m_rsize = first_read_bytes;
            m_rbuf  = std::make_unique<char[]>(m_rsize);
            return;
        }

        // Nothing arrived and nothing is wrong, since -ECANCELED is this ring
        // going down or close_fd() withdrawing the arm.
        if (res == -EAGAIN || res == -EWOULDBLOCK || res == -EINTR ||
            res == -ECANCELED)
            return;

        die("reading from a sibling failed", m_peer_exit_expected);
    }

    // This process is leaving, so a sibling that goes first is the order of an
    // ordinary stop and not a mesh that broke -- which is the difference
    // between a log where a real mesh failure is visible and one where every
    // stop says the same thing.
    void expect_peer_exit()
    {
        m_peer_exit_expected = true;
        // A sibling seen to go just before this process heard it was stopping was the same stop, told in another order.
        if (!m_held_warning.empty())
            LOG_DEBUG(m_held_warning.c_str());
        m_held_warning.clear();
    }

    // A link's unexpected end said once it has stayed unexplained past the grace, since the daemon tells every
    // shard to stop in one turn and a sibling can be gone before this one has read that it is going too.
    // True when it gave back what a burst grew, which the owner's figures then say.
    bool settle(std::chrono::steady_clock::time_point now)
    {
        if (!m_held_warning.empty() && now - m_held_at >= peer_exit_grace)
        {
            LOG_WARN(m_held_warning.c_str());
            m_held_warning.clear();
        }
        // A link still busy but past its burst gives back what the burst grew, since a busy link is never quiet and
        // the heap it held kept every allocation after it scattered.
        bool gave = false;
        const bool bursting = m_read_filled || m_writer.pending() > keep || m_in.size() > keep;
        m_read_filled = false;
        if (bursting)
        {
            m_burst_at    = now;
            m_shrink_read = false;
        }
        else if (now - m_burst_at >= burst_trim && grown() && !m_dead && !m_taking)
        {
            const size_t before = held();
            trim_busy();
            gave = held() < before;
        }
        if (m_activity != m_activity_seen)
        {
            m_activity_seen = m_activity;
            m_quiet_since   = now;
            m_trimmed       = false;
        }
        else if (!m_trimmed && now - m_quiet_since >= quiet_trim)
        {
            const bool grown_before = grown();
            trim();
            return grown_before || gave;
        }
        return gave;
    }

    // How long the owner's loop may sleep before trim() is due, or -1 when nothing a burst grew is waiting for it.
    int trim_due_ms(std::chrono::steady_clock::time_point now) const
    {
        if (m_trimmed || m_dead || !grown())
            return -1;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(m_quiet_since + quiet_trim - now);
        return left.count() <= 0 ? 0 : static_cast<int>(left.count()) + 1;
    }

    // What the link's buffers hold, in capacity, which a burst grows and a quiet link gives back.
    size_t held() const
    {
        return m_rsize + m_in.capacity() + m_walk.capacity() + m_part.capacity() + m_writer.capacity();
    }

    // ── Once per turn of the owner's loop ───────────────────────────────────
    // The two things a completion cannot do for itself -- put this turn's
    // frames on the wire and replace a recv that is no longer standing -- done
    // once per turn, because per-frame submission turned 5,920 ring entries
    // into 61,221.
    void pump()
    {
        if (m_dead)
            return;

        drain_ring();
        if (m_dead)
            return;
        if (m_offer != offer_step::none || m_offer_fd >= 0)
            offer_ring();
        publish_ring();
        m_writer.flush();
        if (m_writer.dead())
        {
            die("flushing to a sibling failed");
            return;
        }
        arm();
    }

    // States the ring cannot end on its own -- no recv standing, or bytes
    // queued with no send standing -- which the owner's loop asks before it
    // sleeps.
    bool needs_wake() const
    {
        return (!m_dead && (!m_armed || m_writer.needs_retry() || m_offer != offer_step::none || m_offer_fd >= 0))
            || !m_held_warning.empty();
    }

    // The one function that ends a link, ordered flag then tickets then
    // descriptor so no step can be reached twice, with `expected` covering the
    // N-1 links every clean stop retires.
    void die(const char* why, bool expected = false)
    {
        if (m_dead)
            return;
        m_dead = true;
        m_writer.mark_dead();

        // Every crossing this link was carrying, answered now rather than left
        // for a deadline that does not exist.
        if (m_channel)
            for (const uint64_t t : m_owed)
                m_channel->complete_deferred(t, request_status::no_target, {});
        const size_t swept = m_owed.size();
        m_owed.clear();
        drop_passed_fds();
        drop_rings();

        if (m_fd >= 0)
        {
            // close_fd() and not poll_remove(), because a recv and a send are
            // withdrawn by descriptor, and the writer is left on the ring
            // since mark_dead() makes every later flush() a no-op.
            if (m_loop)
                m_loop->close_fd(m_fd);
            else
                ::close(m_fd);
            m_fd = -1;
        }

        const std::string note =
            "shard mesh: the link to " + m_label
            + " is down (" + std::string(why) + "); " + std::to_string(swept)
            + " crossing(s) answered, the rest relay through the daemon";
        // An expected end that dropped work is still worth a line, because a
        // stop that answered crossings `no_target` is a thing a caller saw;
        // an expected end with nothing in flight is only bookkeeping.
        if (expected && swept > 0)
            LOG_INFO(note.c_str());
        else if (expected)
            LOG_DEBUG(note.c_str());
        else
        {
            m_held_warning = note;
            m_held_at = std::chrono::steady_clock::now();
        }
    }

    size_t owed() const { return m_owed.size(); }

private:
    static void append_header(std::string& out, worker_proto::frame_type type, size_t len)
    {
        socketley::bytes::append32(out, static_cast<uint32_t>(len));
        worker_proto::put_u16(out, worker_proto::version);
        worker_proto::put_u16(out, static_cast<uint16_t>(type));
    }

    // One frame of `size` bytes onto the link, in pieces when it is past what a reader takes as one: a sibling's
    // answer of large values is as long as the values, and a single shard writes such an answer to its client whole.
    // What a burst grew, given back once the link has been quiet for quiet_trim, as a conn_server connection does:
    // strings past 64 KiB of capacity once nothing is owed, and a grown read buffer by withdrawing its standing read.
    static constexpr size_t keep = 64 * 1024;

    bool grown() const
    {
        return m_rsize > first_read_bytes || m_in.capacity() > keep || m_walk.capacity() > keep ||
               m_writer.capacity() > 2 * keep;
    }

    // What can go while frames still flow: the empty strings now, and the read buffer at the next read too short
    // to have needed it.
    void trim_busy()
    {
        m_writer.trim(keep);
        if (m_in.empty() && m_in.capacity() > keep)
            std::string().swap(m_in);
        if (m_walk.capacity() > keep)
            std::string().swap(m_walk);
        if (m_rsize > first_read_bytes)
            m_shrink_read = true;
    }

    void trim()
    {
        m_trimmed = true;
        if (m_dead || m_taking)
            return;
        m_writer.trim(keep);
        if (m_in.empty() && m_in.capacity() > keep)
            std::string().swap(m_in);
        if (m_walk.capacity() > keep)
            std::string().swap(m_walk);
        if (m_armed && !m_trimming && m_rsize > first_read_bytes && m_loop && m_loop->submit_cancel_request(&m_req))
            m_trimming = true;
    }

    // What one recvmsg brought besides bytes, in arrival order; -1 for a set the kernel cut, so the frames that
    // follow still meet their own descriptors.
    void take_passed_fds()
    {
        for (struct cmsghdr* c = CMSG_FIRSTHDR(&m_msg); c; c = CMSG_NXTHDR(&m_msg, c))
        {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
                continue;
            const size_t n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (size_t i = 0; i < n; ++i)
            {
                int fd = -1;
                std::memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
                if (fd >= 0 && ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {}
                m_fds.push_back(fd);
            }
        }
        if (m_msg.msg_flags & MSG_CTRUNC)
        {
            LOG_WARN("shard mesh: a connection passed by a sibling arrived without its descriptor");
            m_fds.push_back(-1);
        }
    }

    void drop_passed_fds()
    {
        for (const int fd : m_fds)
            if (fd >= 0)
                ::close(fd);
        m_fds.clear();
    }

    // A larger frame goes by the socket, since writing it into lines the reader's core holds costs more than the
    // syscalls it saves.
    static constexpr size_t ring_frame_max = 64 * 1024;

    template <class Fill>
    bool put(size_t size, Fill&& fill)
    {
        // Into the ring while every socket frame sent before has been read, so none of them is overtaken; to a far
        // end that sleeps by the socket, whose read wakes it inside the turn's one entry where the ring needs a write.
        if (m_tx && size <= ring_frame_max && size <= m_tx->max_frame() && !m_tx->peer_sleeps())
        {
            const uint64_t sent = m_writer.total() + m_sock_direct;
            if (m_done_seen != sent)
                m_done_seen = m_tx->sock_done();
            if (m_done_seen == sent)
            {
                m_scratch.clear();
                fill(m_scratch);
                if (char* at = m_tx->reserve(m_scratch.size()))
                {
                    std::memcpy(at, m_scratch.data(), m_scratch.size());
                    m_tx->commit();
                    ++m_ring_frames;
                    return true;
                }
                publish_ring();
                return m_writer.write(m_scratch, BACKLOG);
            }
        }
        publish_ring();
        return worker_proto::write_wire(m_writer, size, std::forward<Fill>(fill), BACKLOG);
    }

    // What this turn put into the ring made visible, and the far end woken if it said it sleeps.
    void publish_ring()
    {
        if (m_tx && m_tx->publish() && m_peer_waker >= 0)
            socketley::eventfd_bump(m_peer_waker);
    }

    // Every frame the sibling has put into this side's ring, handled in place and in order.
    void drain_ring()
    {
        if (!m_rx || m_draining || m_dead)
            return;
        m_draining = true;
        bool broken = false;
        const size_t n = m_rx->drain([&](std::string_view frame) {
            size_t off = 0;
            worker_proto::frame_type type{};
            uint16_t ver = 0;
            std::string_view view;
            bool fatal = false;
            if (!worker_proto::peek_frame(frame, off, type, ver, view, fatal) || off != frame.size())
            {
                broken = true;
                return false;
            }
            handle(type, view);
            return !m_dead;
        });
        m_draining = false;
        if (n)
            ++m_activity;
        if (broken || m_rx->broken())
            die("a sibling's ring holds a frame this build cannot read");
    }

    // The ring this side reads, made for a sibling that takes one, and offered to it over the socket.
    void open_rx_ring()
    {
        if (m_rx || !m_ring_cap || !m_waker || m_waker->fd() < 0 || !m_rx_region.create(m_ring_cap))
            return;
        m_rx.emplace(m_rx_region);
        m_rx->sock_done(m_sock_handled);
        m_offer = offer_step::ring;
    }

    // The region's descriptor, then the waker's, each riding a frame of its own as a handed-off connection does,
    // the region's kept open until the writer has sent it.
    void offer_ring()
    {
        for (;;)
        {
            if (m_offer_fd >= 0 && m_offer != offer_step::ring && !m_writer.fd_waiting())
                ::close(std::exchange(m_offer_fd, -1));
            if (m_offer == offer_step::ring)
            {
                if (m_offer_fd < 0)
                    m_offer_fd = m_rx_region.release_fd();
                std::string cap;
                socketley::bytes::append64(cap, m_rx_region.capacity());
                const fd_send r = send_with_fd(worker_proto::frame_type::mesh_ring, cap, m_offer_fd);
                if (r == fd_send::busy)
                    return;
                m_offer = r == fd_send::sent ? offer_step::wake : offer_step::none;
                continue;
            }
            if (m_offer == offer_step::wake)
            {
                const fd_send r = send_with_fd(worker_proto::frame_type::mesh_wake, {}, m_waker->fd());
                if (r == fd_send::busy)
                    return;
                m_offer = offer_step::none;
                continue;
            }
            return;
        }
    }

    void drop_rings()
    {
        m_tx.reset();
        m_rx.reset();
        m_tx_region.reset();
        m_rx_region.reset();
        if (m_offer_fd >= 0)
            ::close(std::exchange(m_offer_fd, -1));
        if (m_peer_waker >= 0)
            ::close(std::exchange(m_peer_waker, -1));
        m_offer = offer_step::none;
    }

    void arm()
    {
        if (m_dead || !m_loop || m_armed || m_fd < 0 || !m_loop->ring_open())
            return;
        // The request carries its own owner, and one left empty matches no
        // live registration, so the completion is dropped and every crossing
        // hangs.
        if (m_pass_fds)
        {
            m_iov = { m_rbuf.get(), m_rsize };
            m_msg = {};
            m_msg.msg_iov        = &m_iov;
            m_msg.msg_iovlen     = 1;
            m_msg.msg_control    = m_ctl;
            m_msg.msg_controllen = sizeof m_ctl;
            m_req   = { this, nullptr, m_fd, static_cast<uint32_t>(m_rsize), op_recvmsg };
            m_armed = m_loop->submit_recvmsg(m_fd, &m_msg, &m_req);
            return;
        }
        m_req   = { this, nullptr, m_fd, static_cast<uint32_t>(m_rsize), op_read };
        m_armed = m_loop->submit_read(m_fd, m_rbuf.get(), static_cast<uint32_t>(m_rsize), &m_req);
        // A submission the ring refused is not a dead link, so needs_wake()
        // clamps the wait and pump() tries again next turn.
    }

    // Act on every whole frame the recv completions have delivered so far.
    void take_frames()
    {
        // A turn of the loop inside handle() lands here again, and the outer walk already reaches what it appended.
        if (m_taking)
            return;
        m_taking = true;

        worker_proto::frame_type type{};
        uint16_t                 ver = 0;
        std::string_view         view;
        bool                     fatal = false;

        for (;;)
        {
            // Walked out of a buffer of its own, so handle() reads each frame in place: a turn of the loop inside it
            // appends to m_in, which cannot move what the walk is reading.
            m_walk.clear();
            m_walk.swap(m_in);
            size_t off = 0;
            for (size_t at = 0; worker_proto::peek_frame(m_walk, off, type, ver, view, fatal); at = off)
            {
                // What the sibling put into the ring before it wrote this frame comes first.
                drain_ring();
                if (!m_dead)
                    handle(type, view);
                if (m_dead)
                {
                    m_taking = false;
                    return;    // handle() gave up on the link; m_in goes with it
                }
                m_sock_handled += off - at;
            }
            if (m_rx)
                m_rx->sock_done(m_sock_handled);
            m_walk.erase(0, off);
            // Nothing came in during the walk, so what is left is the start of a frame still on its way.
            if (m_in.empty())
            {
                m_in.swap(m_walk);
                break;
            }
            // What the walk left goes back ahead of what came in during it, and both are walked again.
            m_walk.append(m_in);
            m_in.swap(m_walk);
            if (fatal)
                break;
        }
        m_taking = false;

        if (fatal)
            die("a sibling sent a frame this build cannot read");
    }

    void handle(worker_proto::frame_type type, std::string_view payload)
    {
        // Two frame types and no others, where a chan_req's ticket belongs to
        // the sibling and a chan_rep's to this process, so the two spaces
        // never meet.
        if (type == worker_proto::frame_type::chan_req)
        {
            worker_proto::chan_request_view q;
            if (!worker_proto::decode_chan_request(payload, q))
            {
                // Answered as dropped when its ticket can be read, or the sender holds the crossing for good.
                worker_proto::reader r(payload.data(), payload.size());
                if (const uint64_t ticket = r.u64(); r.ok)
                    send_reply(ticket, request_status::dropped, {});
                return;
            }

            std::string reply;
            // Served as who asked on the sibling's side, which its channel stamped; over a link to another runtime as
            // that runtime, whatever its frame says: the far end is known (the daemon introduced it), and its frame
            // names whom it is serving at the time, nobody at all for a request its own script makes, which would be
            // served as the daemon's (any verb, any topic) as the daemon's relay never serves it.
            const request_stamp stamp{m_peer_runtime.empty() ? std::string(q.from) : m_peer_runtime, q.relayed};
            const request_channel::stamp_scope serving(stamp);
            const mesh_verdict v = m_server
                ? m_server(m_ctx, this, q.ticket, q.target, q.payload, reply)
                : mesh_verdict::refused;

            // The runtime answers on a later turn through send_reply(), so
            // nothing is written for it here.
            if (v == mesh_verdict::deferred)
                return;

            send_reply(q.ticket,
                       v == mesh_verdict::served       ? request_status::ok
                       : v == mesh_verdict::overloaded ? request_status::overloaded
                                                       : request_status::no_target,
                       reply);
            return;
        }

        if (type == worker_proto::frame_type::chan_rep)
        {
            worker_proto::chan_reply_view p;
            if (!worker_proto::decode_chan_reply(payload, p))
                return;

            // Only a request this link carried, whatever ticket the far side names.
            if (m_owed.erase(p.ticket) == 0)
                return;
            if (m_channel)
                m_channel->complete_deferred(
                    p.ticket, static_cast<request_status>(p.status), p.payload);
        }
        if (type == worker_proto::frame_type::mesh_part)
        {
            worker_proto::frame_type inner{};
            std::string whole;
            const auto step = m_part.take(payload, inner, whole);
            if (step == worker_proto::part_joiner::step::broken)
                die("a sibling sent a frame in pieces that do not make one");
            else if (step == worker_proto::part_joiner::step::whole)
                handle(inner, whole);
            return;
        }
        if (type == worker_proto::frame_type::conn_handoff || type == worker_proto::frame_type::conn_handoff_ack)
        {
            // A descriptor arrives with the first bytes of its frame, so it is queued by the time the frame is whole.
            int fd = -1;
            if (type == worker_proto::frame_type::conn_handoff && !m_fds.empty())
            {
                fd = m_fds.front();
                m_fds.pop_front();
            }
            if (m_handoff)
                m_handoff(m_ctx, this, type, payload, fd);
            else if (fd >= 0)
                ::close(fd);
            return;
        }
        if (type == worker_proto::frame_type::deliver || type == worker_proto::frame_type::deliver_ref ||
            type == worker_proto::frame_type::shard_note)
        {
            if (m_noter)
                m_noter(m_ctx, type, payload);
            return;
        }
        if (type == worker_proto::frame_type::mesh_hello)
        {
            worker_proto::reader r(payload.data(), payload.size());
            const uint32_t level = r.u32();
            if (!r.ok)
                return;
            m_peer_level = level;
            const uint32_t flags = r.u32();
            if (r.ok && (flags & worker_proto::mesh_ring_ok))
                open_rx_ring();
            return;
        }
        if (type == worker_proto::frame_type::mesh_ring || type == worker_proto::frame_type::mesh_wake)
        {
            int fd = -1;
            if (!m_fds.empty())
            {
                fd = m_fds.front();
                m_fds.pop_front();
            }
            if (fd < 0)
                return;
            if (!m_ring_cap || m_tx)
            {
                ::close(fd);
                return;
            }
            if (type == worker_proto::frame_type::mesh_ring)
            {
                if (!m_tx_region.adopt(fd))
                    LOG_WARN(("shard mesh: the ring " + m_label + " offered could not be mapped; its frames go by "
                              "the socket").c_str());
                return;
            }
            // The waker comes second, and with it the ring is written to.
            if (!m_tx_region.mapped())
            {
                ::close(fd);
                return;
            }
            if (m_peer_waker >= 0)
                ::close(m_peer_waker);
            m_peer_waker = fd;
            m_tx.emplace(m_tx_region);
            return;
        }
        if (type == worker_proto::frame_type::route_down)
        {
            // Applied by the far side with the same function the daemon's leg
            // ends in, so a routed connection cannot behave differently
            // depending on which way its bytes came.
            if (m_router)
                m_router(m_ctx, payload);
            return;
        }

        // Anything else travels the daemon's wire, not this one, and is skipped
        // rather than fatal — the length in the header is what makes that safe.
    }

    frame_writer m_writer;
    int          m_fd{-1};
    uint32_t     m_peer{0};
    uint32_t     m_peer_level{0};
    std::string  m_label;
    // The runtime at the far end of a link to another runtime (empty: a sibling shard of this one).
    std::string  m_peer_runtime;
    uint64_t     m_serial{next_serial()};

    static uint64_t next_serial()
    {
        static uint64_t n = 0;
        return ++n;
    }

    request_channel*  m_channel{nullptr};
    shard_mesh_server m_server{nullptr};
    void*             m_ctx{nullptr};
    shard_mesh_router m_router{nullptr};
    shard_mesh_noter  m_noter{nullptr};
    shard_mesh_handoff m_handoff{nullptr};
    // Set by enable_fd_passing(): the standing read is a recvmsg into m_msg, and m_fds holds what it brought.
    bool              m_pass_fds{false};
    struct iovec      m_iov{};
    struct msghdr     m_msg{};
    alignas(struct cmsghdr) char m_ctl[CMSG_SPACE(4 * sizeof(int))]{};
    std::deque<int>   m_fds;
    // The rings, each way: this side's to read (made here) and its sibling's to write (offered by it).
    mesh_waker*       m_waker{nullptr};
    size_t            m_ring_cap{0};
    shard_ring::region m_rx_region, m_tx_region;
    std::optional<shard_ring::consumer> m_rx;
    std::optional<shard_ring::producer> m_tx;
    int               m_peer_waker{-1};
    enum class offer_step : uint8_t { none, ring, wake };
    offer_step        m_offer{offer_step::none};
    int               m_offer_fd{-1};
    bool              m_draining{false};
    // Socket bytes sent past the writer, socket bytes handled, the far end's figure for the latter last read, and
    // the frames sent through the ring.
    uint64_t          m_sock_direct{0};
    uint64_t          m_sock_handled{0};
    uint64_t          m_done_seen{0};
    uint64_t          m_ring_frames{0};
    std::string       m_scratch;
    // What has come of a frame sent in pieces, until its last.
    worker_proto::part_joiner m_part;

    event_loop* m_loop{nullptr};
    io_request  m_req{};
    bool        m_armed{false};
    bool        m_dead{false};
    bool        m_taking{false};

    // Set by expect_peer_exit(); false means a sibling going is news.
    bool        m_peer_exit_expected{false};
    // An unexpected end waiting out the grace before it is said, and when it came.
    std::string m_held_warning;
    std::chrono::steady_clock::time_point m_held_at{};
    static constexpr std::chrono::milliseconds peer_exit_grace{1500};

    // What a standing recv writes into, one at a time and named by m_req.
    // 64 KiB was measured against this and is the same: a cache sharded two
    // ways, 64 KiB values crossing, three passes each -- 248/230/197 us a GET
    // at 16 KiB against 242/165/266 at 64 KiB, spread wider than the
    // difference.  That quarters the reads AND the submissions for the same
    // bytes, so it bounds a multishot recv here as well; the crossing's cost
    // is the hop, not the read.  Measured at one request in flight per
    // connection, which is where a per-turn quantum would show worst: with
    // many queued, one read already drains many frames.
    //
    // Doubled whenever a read fills it, since one recv a turn would otherwise hold a streaming link to 16 KiB a turn.
    static constexpr size_t first_read_bytes = 16 * 1024;
    static constexpr size_t max_read_bytes = 256 * 1024;
    size_t                  m_rsize{first_read_bytes};
    std::unique_ptr<char[]> m_rbuf{std::make_unique<char[]>(first_read_bytes)};
    std::string m_in;
    // The bytes take_frames() is walking, swapped out of m_in so a nested read cannot move them.
    std::string m_walk;

    // Completions seen, and the turn the count last moved, so settle() can tell a quiet link from a busy one.
    static constexpr std::chrono::seconds quiet_trim{5};
    // How long a busy link must go without a burst -- a full read, or more than `keep` queued either way -- before
    // trim_busy(), and whether a read since the last turn filled the buffer.
    static constexpr std::chrono::seconds burst_trim{1};
    std::chrono::steady_clock::time_point m_burst_at{};
    bool        m_read_filled{false};
    bool        m_shrink_read{false};
    uint64_t    m_activity{0};
    uint64_t    m_activity_seen{0};
    std::chrono::steady_clock::time_point m_quiet_since{};
    bool        m_trimmed{false};
    // A standing recv withdrawn by trim(), whose -ECANCELED shrinks the buffer instead of meaning the ring is going.
    bool        m_trimming{false};

    std::unordered_set<uint64_t> m_owed;
};

// What `name#j` resolves to in a shard's own sink table, registered under the
// qualified name so the lookup hits here instead of falling through to the
// daemon.
class mesh_sink : public deferred_request_sink
{
public:
    // `owed_in` is the channel whose tickets this sink is handed, given for a sibling's sink so its link can be
    // replaced (hold_for()); `peer` is that sibling.
    mesh_sink(shard_link* link, request_sink* relay, request_channel* owed_in = nullptr, uint32_t peer = 0)
        : m_link(link), m_relay(relay), m_owed_in(owed_in), m_peer(peer) {}

    bool serve_deferred(uint64_t ticket, std::string_view target,
                        std::string_view payload) override
    {
        if (m_link && m_link->send_request(ticket, target, payload))
        {
            ++m_direct;
            return true;
        }

        // Kept for the new link rather than relayed, so the relayed ones only drain and the switch cannot be put
        // off for as long as crossings keep coming; one past the bound sends what is kept the long way first.
        if (m_next && m_next->alive() && m_owed_in)
        {
            if (m_held_bytes + payload.size() <= hold_bytes && m_held.size() < request_channel::MAX_PARKED)
            {
                m_held.push_back({ticket, std::string(target), std::string(payload), request_channel::serving()});
                m_held_bytes += target.size() + payload.size();
                return true;
            }
            m_next = nullptr;
            release_held();
        }

        // No link, or a link that has just given up, so the crossing is slower
        // here and never lost.
        return relay(ticket, target, payload);
    }

    shard_link* link() const { return m_link; }
    uint32_t    peer() const { return m_peer; }

    // A new link to the sibling, written to once every crossing relayed before it has been answered, since one
    // relayed is ~12 us behind one sent direct and a `get` over the link could be answered before the `set` relayed
    // just ahead of it.  Until then the crossings are kept here.
    void hold_for(shard_link* next)
    {
        if (m_next && m_next != next)
            release_held();
        m_next = next;
    }
    shard_link* held_for() const { return m_next; }

    // Whether a crossing relayed is still unanswered, which is all switch_to() waits for.
    bool relays_owed()
    {
        prune_relayed();
        return !m_relayed_tickets.empty();
    }

    // The link from here on, with what was kept sent over it ahead of anything later.
    void switch_to(shard_link* link)
    {
        m_link = link;
        m_next = nullptr;
        release_held();
    }

    // The new link ended before it was switched in, so what was kept goes the long way.
    void give_up_hold()
    {
        m_next = nullptr;
        release_held();
    }

    // It carries a relayed request on to the sibling, stamp and all, and the runtime there judges it.
    bool takes_relayed() const override { return true; }

    size_t request_room(std::string_view target) const override
    {
        if ((m_link && m_link->alive()) || (m_next && m_next->alive()))
            return SIZE_MAX;
        return m_relay ? m_relay->request_room(target) : 0;
    }

    // The relay was the last way tried, so its reason is the one that holds.
    request_status refusal(std::string_view target, size_t size) const override
    {
        return m_relay ? m_relay->refusal(target, size) : request_status::no_target;
    }

    uint64_t stat_direct()  const { return m_direct; }
    uint64_t stat_relayed() const { return m_relayed; }

private:
    bool relay(uint64_t ticket, std::string_view target, std::string_view payload)
    {
        if (!m_relay || !m_relay->serve_deferred(ticket, target, payload))
            return false;
        ++m_relayed;
        if (m_owed_in)
        {
            // Pruned when it doubles past what can be parked at once, so it stays bounded by that.
            if (m_relayed_tickets.size() >= 2 * request_channel::MAX_PARKED)
                prune_relayed();
            m_relayed_tickets.push_back(ticket);
        }
        return true;
    }

    // What was kept, in the order it came, over the link when it takes it and the long way when not; one neither
    // takes was already accepted, so it is answered here.
    void release_held()
    {
        std::deque<held> out;
        out.swap(m_held);
        m_held_bytes = 0;
        for (const held& h : out)
        {
            // Sent as who asked when it was kept, since nobody is asking now.
            const request_channel::stamp_scope serving(h.stamp);
            if (m_link && m_link->send_request(h.ticket, h.target, h.payload))
            {
                ++m_direct;
                continue;
            }
            if (relay(h.ticket, h.target, h.payload))
                continue;
            if (m_owed_in)
                m_owed_in->complete_deferred(h.ticket, refusal(h.target, h.payload.size()), {});
        }
    }

    void prune_relayed()
    {
        if (m_owed_in)
            std::erase_if(m_relayed_tickets, [this](uint64_t t) { return !m_owed_in->parked(t); });
    }

    struct held
    {
        uint64_t    ticket;
        std::string target;
        std::string payload;
        request_stamp stamp;
    };
    // What a client's pipeline sends between a sibling's restart and its link's switch, which is one round trip.
    static constexpr size_t hold_bytes = request_channel::MAX_PENDING_BYTES;

    shard_link*   m_link{nullptr};
    request_sink* m_relay{nullptr};
    request_channel* m_owed_in{nullptr};
    uint32_t      m_peer{0};
    uint64_t      m_direct{0};
    uint64_t      m_relayed{0};
    std::vector<uint64_t> m_relayed_tickets;
    shard_link*   m_next{nullptr};
    std::deque<held> m_held;
    size_t        m_held_bytes{0};
};
