#pragma once

// replace_file()'s data_and_dir on a runtime's ring, for a loop that must not wait for the disk: the small write lands
// in the page cache at the call, the file's sync and the directory's run on the ring, and the rename between them.

#include "replaced_file.h"
#include "../loop/file_io.h"

#include <functional>
#include <memory>

namespace socketley
{

// `data` as the whole of `path`; `done` gets 0 once the new content and its name are on the disk, a negative errno at
// the step that failed (the file beside it taken away), or 1 when `keep`, asked once the data is down, said a newer
// write has taken over.  False where nothing was queued and `done` never runs, errno set.  The caller keeps itself
// alive for `keep` and `done` or checks that it is in them.
inline bool replace_file_on_ring(file_io& io, const std::string& path, std::string_view data, std::function<bool()> keep,
                                 std::function<void(int)> done, mode_t mode = 0600)
{
    static std::atomic<uint64_t> next{0};
    auto tmp = std::make_shared<std::string>(path + "." + std::to_string(::getpid()) + "." +
                                             std::to_string(next.fetch_add(1, std::memory_order_relaxed)) + ".tmp");
    const int fd = ::open(tmp->c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0)
        return false;
    if (!write_all(fd, data.data(), data.size()))
    {
        const int err = errno;
        ::close(fd);
        ::unlink(tmp->c_str());
        errno = err;
        return false;
    }
    auto synced = [&io, path, tmp, fd, keep = std::move(keep), done = std::move(done)](int64_t res) mutable {
        ::close(fd);
        if (res < 0 || (keep && !keep()))
        {
            ::unlink(tmp->c_str());
            return done(res < 0 ? static_cast<int>(res) : 1);
        }
        if (::rename(tmp->c_str(), path.c_str()) != 0)
        {
            const int err = errno;
            ::unlink(tmp->c_str());
            return done(-err);
        }
        const int dfd = ::open(replaced_writer::dir_of(path).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0)
            return done(-errno);
        auto d = std::make_shared<std::function<void(int)>>(std::move(done));
        if (!io.fsync(dfd, false, [dfd, d](int64_t r) {
                ::close(dfd);
                (*d)(r < 0 ? static_cast<int>(r) : 0);
            }))
        {
            ::close(dfd);
            (*d)(-EAGAIN);
        }
    };
    if (!io.fsync(fd, false, std::move(synced)))
    {
        ::close(fd);
        ::unlink(tmp->c_str());
        errno = EAGAIN;
        return false;
    }
    return true;
}

}   // namespace socketley
