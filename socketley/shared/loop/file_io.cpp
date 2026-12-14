#include "file_io.h"

#include <cerrno>
#include <cstring>
#include <utility>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

namespace socketley
{

struct file_io::op
{
    // Its `buffer` field carries this op, which is how a completion finds it
    // again -- the loop never reads that field.
    io_request req{};
    op_type    kind{op_nop};
    done       cb;

    int         fd{-1};
    int         fd2{-1};
    std::string path;
    std::string path2;
    int         flags{0};
    // A read's preadv2 or a write's pwritev2 flags.
    int         rw_flags{0};
    // A socket's read or write as recv or send.
    bool        net{false};
    mode_t      mode{0};
    bool        datasync{false};
    // A sync the runtime's durability mode may skip.
    bool        skippable{false};
    bool        skipped{false};

    char*       rbuf{nullptr};
    const char* wbuf{nullptr};
    uint32_t    len{0};
    uint64_t    off{0};
    // A fallocate's length, which a range of a large file needs past 32 bits.
    uint64_t    len64{0};
    // What a write has put on disk so far, because a short write continues.
    uint32_t    written{0};
    // The result of a call the loop made itself, which a nop's completion hands to the callback.
    int64_t     inline_res{0};
    bool        inlined{false};

    struct sockaddr_storage addr{};
    socklen_t   addr_len{0};

    struct __kernel_timespec ts{};
    // A futex wait's word, its value the one in `len`.
    uint32_t*   word{nullptr};

    // The pool's links: the next free op while this one is free, and whether a completion may still name it.
    op*         next_free{nullptr};
    bool        live{false};
};

file_io::file_io(event_loop& loop, io_handler* owner) : m_loop(&loop), m_owner(owner)
{
    m_loop->register_owner(owner);
}

file_io::~file_io() = default;

file_io::op* file_io::acquire()
{
    if (!m_free)
    {
        // A chunk at a time, each twice the last up to a cap, so an operation costs no allocation once the pool has
        // grown to the most in flight, and owns() looks through few chunks.
        const size_t n = chunk_size(m_chunks.size());
        m_chunks.push_back(std::make_unique<op[]>(n));
        op* c = m_chunks.back().get();
        for (size_t i = n; i-- > 0;)
        {
            c[i].next_free = m_free;
            m_free = &c[i];
        }
    }
    op* o = m_free;
    m_free = o->next_free;
    o->next_free = nullptr;
    o->live = true;
    ++m_inflight;
    return o;
}

void file_io::release(op* o)
{
    // Back to its defaults, which also lets go of what its callback held.
    *o = op{};
    o->next_free = m_free;
    m_free = o;
    --m_inflight;
}

bool file_io::pooled(const void* p) const
{
    const auto a = reinterpret_cast<uintptr_t>(p);
    for (size_t k = 0; k < m_chunks.size(); ++k)
    {
        const auto c = reinterpret_cast<uintptr_t>(m_chunks[k].get());
        if (a >= c && a < c + chunk_size(k) * sizeof(op))
            return (a - c) % sizeof(op) == 0 && reinterpret_cast<const op*>(p)->live;
    }
    return false;
}

bool file_io::run_here(op* o)
{
    inline_gate& gate = m_loop->disk_gate();
    if (!gate.open())
        return false;
    int64_t r = 0;
    const uint64_t began = turn_clock::read_ns();
    switch (o->kind)
    {
        case op_openat:
        {
            // The ring tries an open that makes nothing without waiting itself (cached lookup, O_NONBLOCK taken off in
            // the kernel) and sends only one that creates or truncates to io-wq: that one alone is worth making here.
            constexpr int tmpfile = O_TMPFILE & ~O_DIRECTORY;
            if (!(o->flags & (O_CREAT | O_TRUNC | tmpfile)))
                return false;
            // A file made new is no FIFO and holds no lease, so only an open of what may exist is made non-blocking,
            // and the caller's own status flags are put back on what it opened.
            const bool fresh = (o->flags & O_CREAT && o->flags & O_EXCL) || (o->flags & tmpfile);
            r = ::openat(o->fd, o->path.c_str(), o->flags | O_CLOEXEC | (fresh ? 0 : O_NONBLOCK), o->mode);
            if (r >= 0 && !fresh && !(o->flags & O_NONBLOCK) && ::fcntl(static_cast<int>(r), F_SETFL, o->flags) < 0)
            {
                ::close(static_cast<int>(r));
                r = -1;
                errno = EAGAIN;
            }
            else if (r < 0 && errno == ENXIO)
                errno = EAGAIN;
            break;
        }
        case op_mkdir:
            r = ::mkdirat(o->fd, o->path.c_str(), o->mode);
            break;
        case op_unlink:
            r = ::unlinkat(o->fd, o->path.c_str(), o->flags);
            break;
        case op_rename:
            r = ::renameat2(o->fd, o->path.c_str(), o->fd2, o->path2.c_str(), static_cast<unsigned>(o->flags));
            break;
        case op_link:
            r = ::linkat(o->fd, o->path.c_str(), o->fd2, o->path2.c_str(), 0);
            break;
        case op_file_write:
        {
            // A socket's write and a large one stay on the ring: the one waits on a peer, the other costs more here.
            const uint32_t left = o->len - o->written;
            if (o->net || o->off == at_stream || left > inline_gate::write_max)
                return false;
            struct iovec v{const_cast<char*>(o->wbuf + o->written), left};
            r = ::pwritev2(o->fd, &v, 1, static_cast<off_t>(o->off + o->written), o->rw_flags);
            break;
        }
        default:
            return false;
    }
    const int e = errno;
    gate.took(began, turn_clock::read_ns() - began);
    if (r < 0)
    {
        // One the kernel would not do without waiting goes to the ring as before.
        if (e == EAGAIN || e == EINTR)
            return false;
        r = -e;
    }
    else if (o->kind == op_file_write)
    {
        o->written += static_cast<uint32_t>(r);
        // The rest of a short one from the ring, from where this one stopped.
        if (o->written < o->len && r > 0)
            return false;
        r = o->written == o->len ? static_cast<int64_t>(o->len) : -EIO;
    }
    o->inline_res = r;
    o->inlined = true;
    return true;
}

bool file_io::submit(op* o)
{
    o->req        = io_request{};
    o->req.owner  = m_owner;
    o->req.type   = o->kind;
    o->req.buffer = reinterpret_cast<char*>(o);

    // A call the loop made itself answers through a nop, so its callback still runs from a completion as every
    // other's does and never inside the call that queued it.
    // The nop's room is taken first, so a call made here is never one the caller is then told did not happen.
    if (!o->inlined && m_loop->reserve_sqes(1) && run_here(o))
    {
        if (m_loop->submit_nop(&o->req))
            return true;
        // A descriptor opened here and never handed over is closed again, the caller told nothing was done.
        if (o->kind == op_openat && o->inline_res >= 0)
            ::close(static_cast<int>(o->inline_res));
        return false;
    }

    bool queued = false;
    switch (o->kind)
    {
        case op_openat:
            queued = m_loop->submit_openat(o->fd, o->path.c_str(), o->flags, o->mode, &o->req);
            break;
        case op_mkdir:
            queued = m_loop->submit_mkdirat(o->fd, o->path.c_str(), o->mode, &o->req);
            break;
        case op_unlink:
            queued = m_loop->submit_unlinkat(o->fd, o->path.c_str(), &o->req, o->flags);
            break;
        case op_rename:
            queued = m_loop->submit_renameat(o->fd, o->path.c_str(), o->fd2, o->path2.c_str(),
                                             &o->req, false, static_cast<unsigned>(o->flags));
            break;
        case op_link:
            queued = m_loop->submit_linkat(o->fd, o->path.c_str(), o->fd2, o->path2.c_str(), &o->req);
            break;
        case op_fsync:
            o->skipped = o->skippable && m_relaxed;
            queued = o->skipped ? m_loop->submit_nop(&o->req)
                                : m_loop->submit_fsync(o->fd, o->datasync, &o->req, false);
            break;
        case op_file_read:
            queued = o->net ? m_loop->submit_read(o->fd, o->rbuf, o->len, &o->req)
                            : m_loop->submit_file_read(o->fd, o->rbuf, o->len, o->off, &o->req, o->rw_flags);
            break;
        case op_file_write:
            if (o->net)
            {
                queued = m_loop->submit_write(o->fd, o->wbuf + o->written, o->len - o->written, &o->req);
                break;
            }
            queued = m_loop->submit_file_write(o->fd, o->wbuf + o->written, o->len - o->written,
                                               o->off == at_stream ? at_stream : o->off + o->written, &o->req, false,
                                               o->rw_flags);
            break;
        case op_connect:
            queued = m_loop->submit_connect(o->fd, reinterpret_cast<const struct sockaddr*>(&o->addr), o->addr_len,
                                            &o->req);
            break;
        case op_io_splice:
            queued = o->off == at_stream ? m_loop->submit_splice(o->fd, o->fd2, o->len, &o->req, op_io_splice)
                                         : m_loop->submit_splice_file(o->fd, o->off, o->fd2, o->len, &o->req, op_io_splice);
            break;
        case op_file_timer:
            queued = m_loop->submit_timeout(&o->ts, &o->req);
            break;
        case op_file_poll:
            queued = m_loop->submit_poll_add(o->fd, static_cast<unsigned>(o->flags), &o->req);
            break;
        case op_file_fallocate:
            queued = m_loop->submit_fallocate(o->fd, o->flags, o->off, o->len64, &o->req);
            break;
        case op_file_sync_range:
            queued = m_loop->submit_sync_file_range(o->fd, o->off, o->len, static_cast<unsigned>(o->flags), &o->req);
            break;
        case op_file_futex:
            queued = m_loop->submit_futex_wait(o->word, o->len, &o->req);
            break;
        default:
            break;
    }
    return queued;
}

bool file_io::openat(int dirfd, std::string path, int flags, mode_t mode, done cb)
{
    op* o = acquire();
    o->kind = op_openat;
    o->fd = dirfd;
    o->path = std::move(path);
    o->flags = flags;
    o->mode = mode;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::mkdirat(int dirfd, std::string path, mode_t mode, done cb)
{
    op* o = acquire();
    o->kind = op_mkdir;
    o->fd = dirfd;
    o->path = std::move(path);
    o->mode = mode;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::unlinkat(int dirfd, std::string path, int flags, done cb)
{
    op* o = acquire();
    o->kind = op_unlink;
    o->fd = dirfd;
    o->path = std::move(path);
    o->flags = flags;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::renameat(int olddirfd, std::string oldpath, int newdirfd, std::string newpath, done cb, unsigned flags)
{
    op* o = acquire();
    o->kind = op_rename;
    o->flags = static_cast<int>(flags);
    o->fd = olddirfd;
    o->fd2 = newdirfd;
    o->path = std::move(oldpath);
    o->path2 = std::move(newpath);
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::linkat(int olddirfd, std::string oldpath, int newdirfd, std::string newpath, done cb)
{
    op* o = acquire();
    o->kind = op_link;
    o->fd = olddirfd;
    o->fd2 = newdirfd;
    o->path = std::move(oldpath);
    o->path2 = std::move(newpath);
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::fsync(int fd, bool datasync, done cb)
{
    op* o = acquire();
    o->kind = op_fsync;
    o->fd = fd;
    o->datasync = datasync;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::fallocate(int fd, int mode, uint64_t off, uint64_t len, done cb)
{
    op* o = acquire();
    o->kind = op_file_fallocate;
    o->fd = fd;
    o->flags = mode;
    o->off = off;
    o->len64 = len;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::sync_range(int fd, uint64_t off, uint32_t len, unsigned flags, done cb)
{
    op* o = acquire();
    o->kind = op_file_sync_range;
    o->fd = fd;
    o->flags = static_cast<int>(flags);
    o->off = off;
    o->len = len;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::sync(int fd, bool datasync, done cb)
{
    op* o = acquire();
    o->kind = op_fsync;
    o->fd = fd;
    o->datasync = datasync;
    o->skippable = true;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::pread(int fd, char* buf, uint32_t len, uint64_t off, done cb, int rw_flags)
{
    op* o = acquire();
    o->kind = op_file_read;
    o->rw_flags = rw_flags;
    o->fd = fd;
    o->rbuf = buf;
    o->len = len;
    o->off = off;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::pwrite(int fd, const char* buf, uint32_t len, uint64_t off, done cb, int rw_flags)
{
    op* o = acquire();
    o->kind = op_file_write;
    o->fd = fd;
    o->wbuf = buf;
    o->len = len;
    o->off = off;
    o->rw_flags = rw_flags;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::recv(int fd, char* buf, uint32_t len, done cb)
{
    op* o = acquire();
    o->kind = op_file_read;
    o->net = true;
    o->fd = fd;
    o->rbuf = buf;
    o->len = len;
    o->off = at_stream;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::send(int fd, const char* buf, uint32_t len, done cb)
{
    op* o = acquire();
    o->kind = op_file_write;
    o->net = true;
    o->fd = fd;
    o->wbuf = buf;
    o->len = len;
    o->off = at_stream;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::after(std::chrono::nanoseconds wait, done cb)
{
    op* o = acquire();
    o->kind       = op_file_timer;
    o->ts.tv_sec  = wait.count() / 1000000000;
    o->ts.tv_nsec = wait.count() % 1000000000;
    o->cb         = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::wait_word(std::atomic<uint32_t>& word, uint32_t seen, done cb)
{
    static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t) && std::atomic<uint32_t>::is_always_lock_free);
    op* o = acquire();
    o->kind = op_file_futex;
    o->word = reinterpret_cast<uint32_t*>(&word);
    o->len  = seen;
    o->cb   = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::poll(int fd, unsigned mask, done cb)
{
    op* o = acquire();
    o->kind  = op_file_poll;
    o->fd    = fd;
    o->flags = static_cast<int>(mask);
    o->cb    = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::splice(int fd_in, uint64_t off, int fd_out, uint32_t len, done cb)
{
    op* o = acquire();
    o->kind = op_io_splice;
    o->fd   = fd_in;
    o->fd2  = fd_out;
    o->off  = off;
    o->len  = len;
    o->cb   = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

bool file_io::connect(int fd, const struct sockaddr* addr, socklen_t len, done cb)
{
    if (len > sizeof(sockaddr_storage))
        return false;
    op* o = acquire();
    o->kind = op_connect;
    o->fd = fd;
    std::memcpy(&o->addr, addr, len);
    o->addr_len = len;
    o->cb = std::move(cb);
    if (!submit(o))
    {
        release(o);
        return false;
    }
    return true;
}

void file_io::finish(op* o, int64_t res)
{
    // Out of the set and freed before the callback, because the callback is
    // free to queue the next step of its chain.
    done cb = std::move(o->cb);
    if (o->kind == op_fsync)
    {
        if (o->skipped)
            ++m_skipped;
        else if (res >= 0)
            ++m_syncs;
    }
    release(o);
    if (cb)
        cb(res);
}

void file_io::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (!pooled(req->buffer))
        return;
    auto* o = reinterpret_cast<op*>(req->buffer);
    if (o->inlined)
    {
        finish(o, o->inline_res);
        return;
    }
    const int64_t res = cqe->res;
    if (o->kind == op_file_write && res >= 0)
    {
        // A write that took less than it was given continues where it stopped,
        // and one that took nothing is a device that will not, not a reason to
        // spin.
        o->written += static_cast<uint32_t>(res);
        if (o->written < o->len)
        {
            if (res == 0 || !submit(o))
            {
                finish(o, res == 0 ? -EIO : -ENOBUFS);
                return;
            }
            return;
        }
        finish(o, static_cast<int64_t>(o->len));
        return;
    }
    // A timeout that ran its course says -ETIME, and a word changed before the wait began -EAGAIN: each op's success.
    finish(o, (o->kind == op_file_timer && res == -ETIME) || (o->kind == op_file_futex && res == -EAGAIN) ? 0 : res);
}

}   // namespace socketley
