#pragma once
// Disk operations on a runtime's own ring, each with a completion callback, so
// a runtime that serves files never blocks its loop on the disk.
#include <atomic>
#include <cstdint>
#include <chrono>
#include <string>
#include <memory>
#include <vector>

#include <sys/types.h>

#include "event_loop.h"
#include "../util/inline_fn.h"

namespace socketley
{

class file_io
{
public:
    // The completion's result as the kernel reported it: a byte count, a
    // descriptor or zero on success, and a negative errno otherwise.
    // Held inside the operation when its captures fit, so an operation costs no allocation of its own.
    using done = inline_fn<void(int64_t res)>;

    // `owner` is the io_handler whose on_cqe() forwards every completion of the
    // types owns() recognises back here, so one registration serves a runtime's
    // sockets and its files.
    file_io(event_loop& loop, io_handler* owner);

    // The caller frees this only once the loop owes its owner nothing, because
    // an operation in flight names memory this object holds.
    ~file_io();

    file_io(const file_io&)            = delete;
    file_io& operator=(const file_io&) = delete;

    // False from every call below means nothing was queued and `cb` will never
    // run, which a caller answers as its own failure.
    bool openat(int dirfd, std::string path, int flags, mode_t mode, done cb);
    bool mkdirat(int dirfd, std::string path, mode_t mode, done cb);
    bool unlinkat(int dirfd, std::string path, int flags, done cb);
    // `flags` as renameat2(2)'s: RENAME_EXCHANGE swaps the two names (both must exist), RENAME_NOREPLACE refuses one
    // that exists.
    bool renameat(int olddirfd, std::string oldpath, int newdirfd, std::string newpath, done cb, unsigned flags = 0);
    bool linkat(int olddirfd, std::string oldpath, int newdirfd, std::string newpath, done cb);
    bool fsync(int fd, bool datasync, done cb);
    // The same for a sync that only makes an answered write survive a crash of the machine, which a runtime that
    // traded that away makes a no-op with set_relaxed(); a crash of the process loses nothing either way.
    bool sync(int fd, bool datasync, done cb);
    void set_relaxed(bool relaxed) { m_relaxed = relaxed; }
    // fallocate(2) on the ring: space for `len` bytes at `off`, or with FALLOC_FL_PUNCH_HOLE | KEEP_SIZE a hole there
    // and with FALLOC_FL_ZERO_RANGE zeros; 0 or a negative errno (EOPNOTSUPP on a file system without the mode).
    bool fallocate(int fd, int mode, uint64_t off, uint64_t len, done cb);
    // sync_file_range(2) on the ring: with SYNC_FILE_RANGE_WRITE the writeback of `len` bytes at `off` begun, so a later
    // sync finds them on their way; 0 or a negative errno.
    bool sync_range(int fd, uint64_t off, uint32_t len, unsigned flags, done cb);
    bool relaxed() const { return m_relaxed; }
    // The syncs that ran and succeeded, and those set_relaxed() skipped.
    uint64_t syncs() const { return m_syncs; }
    uint64_t skipped_syncs() const { return m_skipped; }

    // One read, short at the end of the file, and the whole of the range or an
    // error for the write, which is continued across a short count.
    // `rw_flags` as preadv2 takes them: RWF_DONTCACHE for a read that should leave the page cache as it found it.
    bool pread(int fd, char* buf, uint32_t len, uint64_t off, done cb, int rw_flags = 0);
    // `rw_flags` as pwritev2 takes them: RWF_DONTCACHE for data seldom read again (shared/persist/page_cache.h).
    bool pwrite(int fd, const char* buf, uint32_t len, uint64_t off, done cb, int rw_flags = 0);

    // A socket's read and write as net operations (recv, send), which wait on a socket made non-blocking for sendfile
    // (shared/net/file_send.h) where a ring read or write answers -EAGAIN on an older kernel; the write is continued
    // across a short count as pwrite's is.
    bool recv(int fd, char* buf, uint32_t len, done cb);
    bool send(int fd, const char* buf, uint32_t len, done cb);

    // The offset of a descriptor with no position of its own, a socket's, which a continued write keeps.
    static constexpr uint64_t at_stream = UINT64_MAX;

    // A socket's connect, the address copied so the caller need not keep it.
    bool connect(int fd, const struct sockaddr* addr, socklen_t len, done cb);

    // Moves up to `len` bytes from a file at `off` into a pipe, or from a pipe into a socket when `off` is at_stream,
    // without their passing through this process.
    bool splice(int fd_in, uint64_t off, int fd_out, uint32_t len, done cb);

    // `cb` with the events once `fd` is ready for those in `mask` (POLLOUT, POLLIN), or with a negative errno.
    bool poll(int fd, unsigned mask, done cb);

    // `cb` once `wait` has passed, with 0.
    bool after(std::chrono::nanoseconds wait, done cb);

    // `cb` with 0 once a futex wake reaches `word` (any process's, the word in memory they share) or it no longer
    // holds `seen`; only where can_wait_word() says the kernel has the op.
    bool wait_word(std::atomic<uint32_t>& word, uint32_t seen, done cb);
    static bool can_wait_word() { return event_loop::supports_futex_wait(); }

    // Whether a completion of this kind is one of this object's.
    static bool owns_type(uint8_t type)
    {
        return type == op_file_read || type == op_file_write || type == op_fsync ||
               type == op_rename || type == op_unlink || type == op_openat ||
               type == op_mkdir || type == op_link || type == op_connect || type == op_io_splice ||
               type == op_file_timer || type == op_file_poll || type == op_file_fallocate ||
               type == op_file_sync_range || type == op_file_futex;
    }

    // Runs the callback of the operation `cqe` completes.
    void on_cqe(struct io_uring_cqe* cqe);
    // Whether `req` is one of this object's operations, for an owner whose other parts submit the same kinds
    // (a conn_server's op_connect).
    bool owns(const io_request* req) const
    {
        return owns_type(req->type) && pooled(req->buffer);
    }

    size_t inflight() const { return m_inflight; }

private:
    struct op;
    bool submit(op* o);
    // Makes an open, a mkdir, an unlink, a rename, a link or a short file write here while the ring's disk gate is
    // open (inline_gate.h); false leaves it to the ring.
    bool run_here(op* o);
    void finish(op* o, int64_t res);
    op* acquire();
    void release(op* o);
    // Whether `p` is an op of this pool's that is in flight.
    bool pooled(const void* p) const;

    // The ops of the pool's k-th chunk: 32, doubling up to 4096.
    static constexpr size_t chunk_size(size_t k) { return size_t{32} << (k < 7 ? k : 7); }

    event_loop*         m_loop;
    io_handler*         m_owner;
    std::vector<std::unique_ptr<op[]>> m_chunks;
    op*                 m_free{nullptr};
    size_t              m_inflight{0};
    bool                m_relaxed{false};
    uint64_t            m_syncs{0};
    uint64_t            m_skipped{0};
};

}   // namespace socketley
