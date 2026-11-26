#include "page_cache.h"

#include <mutex>
#include <string>
#include <unordered_map>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace socketley::page_cache
{

bool dontcache(int fd)
{
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0)
        return false;
    static std::mutex m;
    static std::unordered_map<dev_t, bool> known;
    {
        std::lock_guard lock(m);
        if (const auto it = known.find(st.st_dev); it != known.end())
            return it->second;
    }
    // The probe is a read, so it is made on a descriptor open for reading: a write-only one (a WAL's segment) fails
    // it with EBADF whatever the filesystem. Such a one is opened again for reading through /proc. Any refusal is a
    // no: a write with a flag the filesystem does not take fails, one without it only stays in the cache.
    const int mode = ::fcntl(fd, F_GETFL);
    if (mode < 0)
        return false;
    int rd = -1;
    if ((mode & O_ACCMODE) == O_WRONLY)
    {
        rd = ::open(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_RDONLY | O_CLOEXEC);
        if (rd < 0)
            return false;
    }
    char b;
    iovec v{&b, 1};
    const bool takes = ::preadv2(rd >= 0 ? rd : fd, &v, 1, 0, RWF_DONTCACHE) >= 0;
    if (rd >= 0)
        ::close(rd);
    std::lock_guard lock(m);
    known.emplace(st.st_dev, takes);
    return takes;
}

void drop(int fd, uint64_t off, uint64_t len, bool written_back)
{
    if (fd < 0)
        return;
    // DONTNEED drops clean pages alone; what is still dirty is written back first, or it would stay.
    if (!written_back)
        (void)::sync_file_range(fd, static_cast<off_t>(off), static_cast<off_t>(len),
                                SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER);
    (void)::posix_fadvise(fd, static_cast<off_t>(off), static_cast<off_t>(len), POSIX_FADV_DONTNEED);
}

}   // namespace socketley::page_cache
