#pragma once
// Whether the disk under a directory is low on room, as statvfs tells it. A filesystem that reports no size at
// all (f_blocks 0: a FUSE filesystem without a statfs of its own, LazyFS among them) is never low: it says nothing of
// its room, and a guard that took its zeros for "nothing free" would refuse every write for as long as it runs.
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <string>
#include <sys/statvfs.h>
#include <unistd.h>

namespace socketley
{

inline bool disk_sized(const struct statvfs& fs)
{
    return fs.f_blocks > 0;
}

inline bool disk_low(const struct statvfs& fs, uint64_t min_free)
{
    return disk_sized(fs) && static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize < min_free;
}

// The bytes free under `dir`, or UINT64_MAX where the filesystem does not say.
inline uint64_t disk_room(const std::string& dir)
{
    struct statvfs fs{};
    if (::statvfs(dir.c_str(), &fs) != 0 || !disk_sized(fs))
        return UINT64_MAX;
    return static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize;
}

// Whether the disk under `dir` refuses `bytes` more now: what statvfs cannot see -- a user's quota, the inodes of a
// filesystem whose blocks are free -- asked of the filesystem itself with a nameless file it gives back at once.
inline bool disk_refuses(const std::string& dir, uint64_t bytes)
{
    const int fd = ::open(dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
        return errno == ENOSPC || errno == EDQUOT;
    const int r = ::posix_fallocate(fd, 0, static_cast<off_t>(bytes));
    ::close(fd);
    return r == ENOSPC || r == EDQUOT;
}

}   // namespace socketley
