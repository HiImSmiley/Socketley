#pragma once

// A small file a runtime keeps beside its data, read whole and written whole:
// the new content goes to a file beside it and is renamed over it, so a reader
// in any process sees the old content or the new and never part of either.
//
// Every runtime, the daemon and the CLI write their whole files here, at a
// durability each call names.

#include "../loop/blocking_write.h"
#include "read_file.h"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace socketley
{

// How far a replaced file is on the disk when replace_file() returns, said at every call.
enum class durability : uint8_t
{
    none,           // the page cache: a dead process keeps it, a dead machine may not
    data,           // the new bytes synced before the rename
    data_and_dir,   // and the rename synced into the directory, so a crash brings neither the old file back nor half
};

// A file written in pieces and put in place whole: the pieces go to a file beside it, which commit() syncs as asked
// and renames over the path, so a reader in any process sees the old content or the new and never part of either.
// The file beside it is made new, never through a link someone left at its name: under a name no other writer uses,
// or, given `fixed`, at the path with `fixed` after it, whatever a run cut short left there taken away first, for a
// directory others write in, where leftovers of crashes must not pile up.  Abandoned unless committed.
class replaced_writer
{
public:
    replaced_writer() = default;
    replaced_writer(const replaced_writer&) = delete;
    replaced_writer& operator=(const replaced_writer&) = delete;
    ~replaced_writer() { abandon(); }

    // False with errno where the file beside the path cannot be made.
    bool open(const std::string& path, mode_t mode = 0600, std::string_view fixed = {})
    {
        abandon();
        m_path = path;
        if (fixed.empty())
        {
            static std::atomic<uint64_t> next{0};
            // Ending in .tmp, which is how a start that finds one a crash left recognises it.
            m_tmp = path + "." + std::to_string(::getpid()) + "." +
                    std::to_string(next.fetch_add(1, std::memory_order_relaxed)) + ".tmp";
        }
        else
        {
            m_tmp = path + std::string(fixed);
            if (::unlink(m_tmp.c_str()) != 0) {}
        }
        m_fd = ::open(m_tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (m_fd < 0)
        {
            const int err = errno;
            m_tmp.clear();
            errno = err;
            return false;
        }
        return true;
    }
    // The next piece; false with errno where it could not be written.
    bool write(std::string_view data) { return m_fd >= 0 && write_all(m_fd, data.data(), data.size()); }
    // The file beside the path, for its mode, owner and times before it takes the name.
    int fd() const { return m_fd; }
    const std::string& tmp_path() const { return m_tmp; }
    // Synced as `sync` says, closed and renamed over the path; false with errno and `step` the one that failed
    // ("write" for the sync, "close", "rename", or "sync" for the directory's, the new content already in place), the
    // file beside it taken away.
    bool commit(durability sync, const char** step = nullptr)
    {
        const auto fail = [&](const char* s) {
            const int err = errno;
            if (m_fd >= 0)
                ::close(m_fd);
            m_fd = -1;
            ::unlink(m_tmp.c_str());
            m_tmp.clear();
            errno = err;
            if (step)
                *step = s;
            return false;
        };
        if (m_fd < 0)
        {
            errno = EBADF;
            if (step)
                *step = "write";
            return false;
        }
        if (sync != durability::none && ::fsync(m_fd) != 0)
            return fail("write");
        const int fd = m_fd;
        m_fd = -1;
        if (::close(fd) != 0)
            return fail("close");
        if (::rename(m_tmp.c_str(), m_path.c_str()) != 0)
            return fail("rename");
        m_tmp.clear();
        if (sync != durability::data_and_dir)
            return true;
        const int dfd = ::open(dir_of(m_path).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        const bool synced = dfd >= 0 && ::fsync(dfd) == 0;
        const int err = errno;
        if (dfd >= 0)
            ::close(dfd);
        errno = err;
        if (!synced && step)
            *step = "sync";
        return synced;
    }
    // Closed and the file beside the path taken away, errno as it was.
    void abandon()
    {
        const int err = errno;
        if (m_fd >= 0)
            ::close(m_fd);
        m_fd = -1;
        if (!m_tmp.empty())
            ::unlink(m_tmp.c_str());
        m_tmp.clear();
        errno = err;
    }
    static std::string dir_of(const std::string& path)
    {
        const size_t slash = path.rfind('/');
        return slash == std::string::npos ? std::string(".") : path.substr(0, slash ? slash : 1);
    }

private:
    std::string m_path, m_tmp;
    int m_fd{-1};
};

// `data` as the whole of `path`, written beside it under a name no other writer uses and renamed over it, so a reader
// in any process sees the old content or the new; false with `why` at the step that failed. With data_and_dir a
// failed directory sync is false after the new content is already in place. An owner other than -1 is given to the
// new file before it takes the name, where this process may give it.
inline bool replace_file(const std::string& path, std::string_view data, durability sync, std::string* why = nullptr,
                         mode_t mode = 0600, uid_t owner = static_cast<uid_t>(-1), gid_t group = static_cast<gid_t>(-1))
{
    replaced_writer w;
    const auto failed = [&](const char* step, const std::string& tmp) {
        if (why)
            *why = std::string(step) + " failed for " + tmp + ": " + std::strerror(errno);
        return false;
    };
    if (!w.open(path, mode))
        return failed("open", path + ".<pid>.<n>.tmp");
    const std::string tmp = w.tmp_path();
    if ((owner != static_cast<uid_t>(-1) || group != static_cast<gid_t>(-1)) && ::fchown(w.fd(), owner, group) != 0) {}
    if (::fchmod(w.fd(), mode) != 0 || !w.write(data))
    {
        w.abandon();
        return failed("write", tmp);
    }
    const char* step = nullptr;
    if (w.commit(sync, &step))
        return true;
    const int err = errno;
    if (why)
    {
        if (std::string_view(step) == "rename")
            *why = "rename failed for " + tmp + " to " + path + ": " + std::strerror(err);
        else if (std::string_view(step) == "sync")
            *why = "sync failed for the directory " + replaced_writer::dir_of(path) + ": " + std::strerror(err);
        else
            *why = std::string(step) + " failed for " + tmp + ": " + std::strerror(err);
    }
    return false;
}

// `data` as `path` unless a file is there already, which then stays as it is: written whole under a name no other
// writer uses, synced and linked into place, so of writers racing one file wins whole and every one reads it after.
// False with `why` when there is neither; `made` says whether this call's is the one there.
inline bool create_file_once(const std::string& path, std::string_view data, std::string* why = nullptr,
                             mode_t mode = 0600, bool* made = nullptr)
{
    static std::atomic<uint64_t> next{0};
    if (made)
        *made = false;
    const std::string tmp = path + "." + std::to_string(::getpid()) + "." +
                            std::to_string(next.fetch_add(1, std::memory_order_relaxed)) + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0)
    {
        if (why)
            *why = "cannot create " + tmp + ": " + std::strerror(errno);
        return false;
    }
    const bool whole = ::fchmod(fd, mode) == 0 && write_all(fd, data.data(), data.size()) && ::fsync(fd) == 0;
    const int werr = errno;
    const bool closed = ::close(fd) == 0;
    // Taken before the unlink, which may change errno even when it succeeds.
    const int cerr = errno;
    if (!whole || !closed)
    {
        ::unlink(tmp.c_str());
        if (why)
            *why = "cannot write " + tmp + ": " + std::strerror(whole ? cerr : werr);
        return false;
    }
    const bool linked = ::link(tmp.c_str(), path.c_str()) == 0;
    const int lerr = errno;
    ::unlink(tmp.c_str());
    if (!linked)
    {
        if (lerr == EEXIST)
            return true;
        if (why)
            *why = "cannot link " + path + ": " + std::strerror(lerr);
        return false;
    }
    if (made)
        *made = true;
    const size_t slash = path.rfind('/');
    const std::string dir = slash == std::string::npos ? std::string(".") : path.substr(0, slash ? slash : 1);
    if (const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dfd >= 0)
    {
        if (::fsync(dfd) != 0) {}
        ::close(dfd);
    }
    return true;
}

}   // namespace socketley
