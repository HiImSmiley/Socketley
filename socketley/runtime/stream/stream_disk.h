#pragma once
// Whether the disk under a stream's --dir is low on room, as statvfs tells it. A filesystem that reports no size at
// all (f_blocks 0: a FUSE filesystem without a statfs of its own, LazyFS among them) is never low: it says nothing of
// its room, and a guard that took its zeros for "nothing free" would refuse every produce for as long as it runs.
#include <cstdint>
#include <sys/statvfs.h>

namespace socketley::stream
{

inline bool disk_sized(const struct statvfs& fs)
{
    return fs.f_blocks > 0;
}

inline bool disk_low(const struct statvfs& fs, uint64_t min_free)
{
    return disk_sized(fs) && static_cast<uint64_t>(fs.f_bavail) * fs.f_frsize < min_free;
}

}   // namespace socketley::stream
