#pragma once
// Frames out of a process, queued behind a cap so a peer that stopped reading
// cannot grow it; past the cap write() refuses and the caller must act on that.
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

#include "backlog_gate.h"
#include "event_loop.h"
#include "event_loop_definitions.h"
#include "../util/logging.h"

class frame_writer
{
public:
    static constexpr size_t MAX_BACKLOG = 4u << 20;
    // The cap when none is named: MAX_BACKLOG of frames nobody waits on, counted beside what note_owed() named.
    static constexpr size_t UNOWED = 0;

    // Caps the 32-bit SQE length against an unbounded backlog.
    static constexpr size_t MAX_SEND = 1u << 20;

    explicit frame_writer(int fd) : m_fd(fd) {}

    void set_fd(int fd) { m_fd = fd; }
    int  fd() const     { return m_fd; }

    // Only after register_owner(), after which the owner must flush() once per
    // turn because write() only queues.
    void use_ring(event_loop* loop, io_handler* owner)
    {
        if (!loop || !owner || m_loop)
            return;
        m_loop  = loop;
        m_owner = owner;
        flush();
    }

    // An in-flight send is abandoned rather than rewritten, since a duplicated
    // prefix is a malformed frame.
    void leave_ring()
    {
        if (!m_loop)
            return;
        // A descriptor still waiting for its send would reach the far end after its frame, and with the wrong one.
        if (m_send_armed || m_fd_next >= 0)
            m_dead = true;
        else if (m_wire_off < m_wire.size())
            m_out.insert(m_off, m_wire, m_wire_off, std::string::npos);
        m_wire.clear();
        m_wire_off = 0;
        m_loop  = nullptr;
        m_owner = nullptr;
    }

    bool on_ring()        const { return m_loop != nullptr; }
    bool send_in_flight() const { return m_send_armed; }

    // Is this completion the one this writer submitted, asked instead of
    // dispatching on the op type, which the owner's own submissions would also
    // match.
    bool owns_request(const io_request* r) const { return r == &m_send_req; }

    // `res` is a count, not a verdict: short sends are ordinary here.
    void on_send_cqe(int res)
    {
        m_send_armed = false;

        // A completion for a send abandoned by leave_ring(); m_wire is gone.
        if (!m_loop)
            return;

        if (res > 0)
        {
            // The descriptor went with the send's first byte, however few of them the socket took.
            if (m_fd_in_send)
                m_fd_next = -1;
            m_fd_in_send = false;
            m_wire_off += static_cast<size_t>(res);
            flush();                 // the rest of it, or the next batch
            return;
        }

        // Retried from the loop's next flush(): -EAGAIN is the socket being
        // full and -ECANCELED is this ring going down.
        if (res == -EAGAIN || res == -EWOULDBLOCK || res == -EINTR ||
            res == -ENOBUFS || res == -ECANCELED)
            return;

        // Everything else, including a zero-length send of a non-empty buffer,
        // is the peer being gone.
        m_fd_in_send = false;
        m_dead = true;
    }

    // A descriptor for the frame just queued, sent with the next send of this writer: that send starts at or before
    // the frame, so the far end, which queues descriptors as they come and hands each frame the oldest, has it by the
    // time the frame is whole.  One at a time, as the far end reads them; false while one still waits.
    bool attach_fd(int fd)
    {
        if (!m_loop || m_fd_next >= 0 || fd < 0)
            return false;
        m_fd_next = fd;
        return true;
    }
    bool fd_waiting() const { return m_fd_next >= 0; }

    bool write(std::string_view framed, size_t cap = UNOWED)
    {
        if (!admit(framed.size(), cap))
            return false;
        m_out.append(framed);
        m_total += framed.size();

        // Queue only: submitting per frame ends the ring's wait for a
        // completion nobody needed, and the loop stops batching.
        if (!m_loop)
            blocking_flush();
        return true;
    }

    // write() for a frame built straight into the queue: `fill` appends
    // exactly `size` bytes, and is not called for a frame the cap refuses.
    template <class Fill>
    bool write_with(size_t size, Fill&& fill, size_t cap = UNOWED, bool lone = false)
    {
        if (!admit(size, cap, lone))
            return false;
        fill(m_out);
        m_total += size;
        if (!m_loop)
            blocking_flush();
        return true;
    }

    // A frame with nothing queued ahead of it goes at any size: the cap bounds a backlog, and one frame is none.
    // An owed frame that is not `lone` is counted without the lone ones queued, which have room of their own.
    bool admit(size_t size, size_t cap = UNOWED, bool lone = false)
    {
        size_t queued = pending();
        if (cap == UNOWED)
        {
            queued -= std::min(queued, m_owed.pending(m_total - pending()));
            cap = MAX_BACKLOG;
        }
        else if (!lone)
            queued -= std::min(queued, m_lone.pending(m_total - pending()));
        return queued == 0 ||
               m_gate.admit(queued, size, cap, "frame writer: backlog full; the peer is not reading");
    }

    // The frame of `n` bytes just written is owed to an asker, and bounded by the cap it was written under.
    void note_owed(size_t n, bool lone = false)
    {
        m_owed.add(m_total, n);
        if (lone)
            m_lone.add(m_total, n);
    }

    void flush()
    {
        if (m_loop)
            ring_flush();
        else
            blocking_flush();
    }

    // Everything this writer still owes the wire, in both buffers, so a byte
    // sitting in an in-flight send counts.
    size_t pending() const
    {
        return (m_out.size() - m_off) + (m_wire.size() - m_wire_off);
    }

    // Queued with nothing in the ring to move it; what a loop clamps its wait
    // on, because a refused submission is the only case needing a timeout.
    bool needs_retry() const
    {
        return m_loop && !m_send_armed && !m_dead && pending() > 0;
    }

    bool   dead()    const { return m_dead; }
    // Every byte ever queued, sent or not.
    uint64_t total() const { return m_total; }
    void   mark_dead()     { m_dead = true; }

    size_t capacity() const { return m_out.capacity() + m_wire.capacity(); }

    // Each buffer past `keep` that holds nothing owed is given back, which a burst grew and a writer past it never
    // needs: the queue whenever it is empty, the wire once no send is reading it.
    void trim(size_t keep)
    {
        if (m_off >= m_out.size() && m_out.capacity() > keep)
        {
            std::string().swap(m_out);
            m_off = 0;
        }
        if (!m_send_armed && m_wire_off >= m_wire.size() && m_wire.capacity() > keep)
        {
            std::string().swap(m_wire);
            m_wire_off = 0;
        }
    }

private:
    void ring_flush()
    {
        // One send at a time, because two outstanding on one stream socket is
        // not a faster writer but an unordered one.
        if (m_dead || m_send_armed)
            return;

        if (m_wire_off >= m_wire.size())
        {
            m_wire.clear();
            m_wire_off = 0;
            if (m_off >= m_out.size())
            {
                m_out.clear();
                m_off = 0;
                return;                       // nothing owed
            }
            // Swapped, not copied: the drained m_wire hands its capacity to the next batch.
            m_wire.swap(m_out);
            m_wire_off = m_off;
            m_off      = 0;
        }

        const size_t   left = m_wire.size() - m_wire_off;
        const uint32_t len  = static_cast<uint32_t>(std::min(left, MAX_SEND));

        m_send_req = { m_owner, nullptr, m_fd, len, op_write };
        if (m_fd_next >= 0)
        {
            m_iov = { m_wire.data() + m_wire_off, len };
            m_msg = {};
            m_msg.msg_iov        = &m_iov;
            m_msg.msg_iovlen     = 1;
            m_msg.msg_control    = m_ctl;
            m_msg.msg_controllen = sizeof m_ctl;
            struct cmsghdr* c = CMSG_FIRSTHDR(&m_msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type  = SCM_RIGHTS;
            c->cmsg_len   = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(c), &m_fd_next, sizeof(int));
            if (!m_loop->submit_sendmsg(m_fd, &m_msg, &m_send_req))
                return;
            m_fd_in_send = true;
        }
        else if (!m_loop->submit_write(m_fd, m_wire.data() + m_wire_off, len, &m_send_req))
            return;   // the submission queue had nothing to give; needs_retry()

        m_send_armed = true;
    }

    void blocking_flush()
    {
        while (m_off < m_out.size())
        {
            const ssize_t n = ::write(m_fd, m_out.data() + m_off, m_out.size() - m_off);
            if (n > 0) { m_off += static_cast<size_t>(n); continue; }
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                break;
            m_dead = true;          // the peer is gone; the read side ends it
            return;
        }

        // Compacted in one move: erasing the written prefix on every pass is
        // quadratic in exactly the backlog this exists to hold.
        if (m_off >= m_out.size())      { m_out.clear(); m_off = 0; }
        else if (m_off >= 64 * 1024)    { m_out.erase(0, m_off); m_off = 0; }
    }

    int          m_fd;
    std::string  m_out;
    size_t       m_off{0};
    backlog_gate m_gate;
    bool         m_dead{false};
    // Every byte ever queued, of which the first m_total - pending() have gone.
    uint64_t     m_total{0};
    owed_bytes   m_owed;
    // Those of them that went in pieces, under a cap of their own.
    owed_bytes   m_lone;

    // Null until use_ring(); everything above works without it.
    event_loop* m_loop{nullptr};
    io_handler* m_owner{nullptr};
    io_request  m_send_req{};
    bool        m_send_armed{false};

    // What a submitted send is reading from, never touched while m_send_armed.
    std::string m_wire;
    size_t      m_wire_off{0};

    // The descriptor the next send carries, and whether the one in flight carries it; the message it is read from.
    int           m_fd_next{-1};
    bool          m_fd_in_send{false};
    struct iovec  m_iov{};
    struct msghdr m_msg{};
    alignas(struct cmsghdr) char m_ctl[CMSG_SPACE(sizeof(int))]{};
};
