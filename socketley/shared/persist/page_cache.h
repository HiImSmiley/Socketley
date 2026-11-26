#pragma once
// Data written once and seldom read again let go of the page cache, so it does not push out what is read: a raft WAL
// (read only at recovery), a stream's segment once it is in the bucket, an object once stored. A write with
// RWF_DONTCACHE (Linux 6.14) is written back and dropped by the kernel itself; where the filesystem does not take it,
// the range is let go after it is written back, by posix_fadvise(DONTNEED), which drops only clean pages.
#include <cstdint>

#include <sys/uio.h>

#ifndef RWF_DONTCACHE
#define RWF_DONTCACHE 0x00000080
#endif

namespace socketley::page_cache
{

// Whether `fd`'s filesystem takes RWF_DONTCACHE, asked once a filesystem: a kernel before 6.14, or a filesystem
// without it, refuses a one-byte read with EOPNOTSUPP. A write-only `fd` is asked through a read-only one of its own.
bool dontcache(int fd);

// RWF_DONTCACHE when `fd` takes it, else 0: the flags a write that is seldom read again goes out with.
inline int write_flags(int fd) { return dontcache(fd) ? RWF_DONTCACHE : 0; }

// [off, off + len) of `fd` (len 0: to the end) written back and let go of the cache. It may wait on the disk for what
// is still dirty, so a loop runs it on a thread of its own unless the range is known written back (after its fsync).
void drop(int fd, uint64_t off, uint64_t len, bool written_back = false);

}   // namespace socketley::page_cache
