#pragma once
// Sending a file to a plain TCP socket from the event loop, as nginx does: sendfile(2) on the loop thread, where an
// io_uring splice is a hand-off to an io-wq worker per operation (event_loop.h, at submit_splice).  The decisions and
// the syscalls only; each runtime keeps its own write queue and its own wait for room on the socket.
//
// The socket stays blocking for the ring's own writes, which would answer -EAGAIN on an O_NONBLOCK one, and is
// non-blocking for the sendfile call alone -- safe because nothing of the ring runs on it meanwhile: the ring is
// SINGLE_ISSUER with DEFER_TASKRUN, so its work happens on this thread, between calls like this one.
#include <cstdint>
#include <string_view>

#include <sys/types.h>

namespace socketley::file_send
{

// At most this much one call sends before the loop turns.  The socket's send buffer is left to autotune: a size set
// on it locks it, which at a stock net.core.wmem_max is ~416 KiB, a WAN download's cap per round trip.
inline constexpr uint64_t burst_max = 4u << 20;

// Whether the burst [off, off + min(left, burst_max)) ends out of the page cache, where sendfile would hold the loop on
// the disk; the caller then reads that window through the ring, which also has the kernel read ahead.  tmpfs, which
// cannot be asked (EOPNOTSUPP), is always in memory and counts as warm.
bool cold(int file_fd, uint64_t off, uint64_t left);

// What cold() last found for a file a runtime keeps open across requests: the byte it probed, warm until `until_ns`.
struct warm_memo
{
    uint64_t last{UINT64_MAX};
    uint64_t until_ns{0};
};

// How long a window found warm is taken as warm without asking again.
inline constexpr uint64_t warm_for_ns = 1'000'000'000;

// cold() for a kept file: the same window found warm within warm_for_ns is warm without a probe, so a hot file costs
// no syscall a request for it; a page evicted within that second is read by sendfile on the loop, as one in the middle
// of a window the probe does not look at always was.
bool cold(int file_fd, uint64_t off, uint64_t left, warm_memo& memo);

enum class burst
{
    done,    // `left` reached 0
    more,    // the socket is full or the burst ran out: wait for POLLOUT, then call again
    failed,  // the client is gone, or the file shrank under a length already promised: end the connection
};

// One burst of sendfile from `file_fd` at `off` to `sock`, advancing `off` and `left` and adding to `sent`.
// `sock_flags` is the socket's F_GETFL, read here on first use (-1) and kept by the caller for the connection; a socket
// stay_nonblocking() made non-blocking is sent to as it is, without the two fcntl calls a burst costs otherwise.
burst send(int sock, int& sock_flags, int file_fd, uint64_t& off, uint64_t& left, uint64_t& sent);

// The socket made non-blocking for as long as it lives, for a connection whose ring operations on it are all net
// operations (send, recv, poll): those wait for room or bytes on a non-blocking socket as on a blocking one, where a
// ring read, write or splice answers -EAGAIN on a kernel before 6.x.  False when fcntl failed.
bool stay_nonblocking(int sock, int& sock_flags);

// Blocking again, before a ring operation that is no net operation (a splice) goes on a socket stay_nonblocking() set.
bool back_to_blocking(int sock, int& sock_flags);

// The head of a file answer sent at once, held for the file's first bytes (MSG_MORE) so they travel together: the
// bytes the socket took, which may be fewer, or -1 when the client is gone.  Only when nothing else is queued.
ssize_t send_head(int sock, std::string_view head);

}   // namespace socketley::file_send
