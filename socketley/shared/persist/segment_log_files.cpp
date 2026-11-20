#include "segment_log_files.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include "mutation_journal.h"
#include "record_frames.h"
#include "../loop/blocking_write.h"

namespace socketley::persist
{

namespace
{

std::string head_of(const segment_layout& l)
{
    std::string h(l.magic, sizeof l.magic);
    h.append(segment_files::header_bytes - sizeof l.magic, '\0');
    return h;
}

bool sync_dir(const std::string& dir)
{
    const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return false;
    const bool ok = ::fsync(dfd) == 0;
    ::close(dfd);
    return ok;
}

// What a room is written from.
const char zeros[64 << 10] = {};
// How far past the records a room begins when none is ready, so the loop's next records stay below it.
constexpr uint64_t room_lead = 512u << 10;
// How far ahead of a segment's end the next one is made, at 200 MB/s eighty milliseconds.
constexpr uint64_t next_lead = 16ull << 20;
// The next segment while it is made, a name a start deletes.
constexpr const char* next_name = "next-segment.tmp";

bool pread_all(int fd, char* buf, size_t n, uint64_t off)
{
    size_t got = 0;
    while (got < n)
    {
        const ssize_t r = ::pread(fd, buf + got, n - got, static_cast<off_t>(off + got));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

}   // namespace

std::string segment_files::path_of(uint32_t seg) const
{
    char name[32];
    std::snprintf(name, sizeof name, "/seg-%08u.log", seg);
    return m_dir + name;
}

bool segment_files::scan_file(const segment_layout& layout, const std::string& path, const visitor& each,
                              bool cut_torn_tail, std::string& why)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        why = path + " cannot be read";
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0)
    {
        ::close(fd);
        why = path + " cannot be read";
        return false;
    }
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    char head[header_bytes];
    if (size < header_bytes || !pread_all(fd, head, header_bytes, 0) || std::memcmp(head, layout.magic, sizeof layout.magic) != 0)
    {
        ::close(fd);
        why = path + " is not a segment of " + std::string(layout.what);
        return false;
    }
    // Read a window at a time, so a segment is never held whole.
    std::string buf;
    uint64_t base = header_bytes;
    uint64_t at = header_bytes;
    bool ok = true;
    while (at < size)
    {
        if (size - at < record_head)
            break;
        // The window holds [base, base + buf.size()).
        if (at + record_head > base + buf.size())
        {
            buf.erase(0, static_cast<size_t>(at - base));
            base = at;
            const size_t want = static_cast<size_t>(std::min<uint64_t>(size - base, 4u << 20));
            const size_t had = buf.size();
            if (want > had)
            {
                buf.resize(want);
                if (!pread_all(fd, buf.data() + had, want - had, base + had))
                {
                    ok = false;
                    break;
                }
            }
        }
        const char* h = buf.data() + (at - base);
        uint32_t len = 0, crc = 0;
        persist::frame_header(h, len, crc);
        // No record is empty, so a length of 0 is the room past the last one.
        if (len == 0 || len > layout.max_record || at + record_head + len > size)
            break;
        if (at + record_head + len > base + buf.size())
        {
            buf.erase(0, static_cast<size_t>(at - base));
            base = at;
            const size_t had = buf.size();
            buf.resize(record_head + len);
            if (!pread_all(fd, buf.data() + had, buf.size() - had, base + had))
            {
                ok = false;
                break;
            }
        }
        const std::string_view payload(buf.data() + (at - base) + record_head, len);
        if (persist::frame_sum(persist::frame_crc::crc32, payload) != crc)
            break;
        if (!each(0, at + record_head, payload))
        {
            ::close(fd);
            why = path + " holds a record this build cannot read";
            return false;
        }
        at += record_head + len;
    }
    ::close(fd);
    if (!ok)
    {
        why = path + " cannot be read";
        return false;
    }
    if (at < size)
    {
        if (!cut_torn_tail)
        {
            why = path + " is damaged at byte " + std::to_string(at) + "; restore a backup";
            return false;
        }
        // A record the crash cut short is no record: the file ends where the last whole one does.
        if (::truncate(path.c_str(), static_cast<off_t>(at)) != 0)
        {
            why = path + " has a torn tail that cannot be cut";
            return false;
        }
    }
    return true;
}

bool segment_files::open(const std::string& dir, const visitor& each, std::string& why)
{
    close();
    m_dir = dir;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (!std::filesystem::is_directory(dir, ec))
    {
        why = "the data directory " + dir + " cannot be made";
        return false;
    }
    if (::chmod(dir.c_str(), 0700) != 0) {}
    std::vector<uint32_t> found;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec))
    {
        const std::string name = e.path().filename().string();
        // A file a merge or a backup was writing when the process died is no segment.
        if (name.ends_with(".tmp"))
        {
            std::filesystem::remove(e.path(), ec);
            continue;
        }
        unsigned n = 0;
        if (std::sscanf(name.c_str(), "seg-%08u.log", &n) == 1 && name.size() == 16)
            found.push_back(n);
    }
    std::sort(found.begin(), found.end());
    for (size_t i = 0; i < found.size(); ++i)
    {
        const uint32_t seg = found[i];
        const bool last = i + 1 == found.size();
        if (!scan_file(m_layout, path_of(seg), [&](uint32_t, uint64_t off, std::string_view p) { return each(seg, off, p); }, last,
                       why))
            return false;
        struct stat st{};
        if (::stat(path_of(seg).c_str(), &st) != 0)
        {
            why = path_of(seg) + " cannot be read";
            return false;
        }
        m_segs[seg].size = static_cast<uint64_t>(st.st_size);
        m_highest = std::max(m_highest, seg);
    }
    if (found.empty())
        return begin(1, why);
    m_active = found.back();
    m_fd = ::open(path_of(m_active).c_str(), O_RDWR | O_CLOEXEC);
    if (m_fd < 0)
    {
        why = path_of(m_active) + " cannot be opened to write";
        return false;
    }
    m_written = m_alloc = m_segs[m_active].size;
    return true;
}

bool segment_files::begin(uint32_t seg, std::string& why)
{
    end_room();
    end_seal();
    end_next();
    const std::string path = path_of(seg);
    // Made under a name no start reads, so a crash before the header is down leaves no segment too short to open.
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    const std::string head = head_of(m_layout);
    if (fd < 0 || !write_all(fd, head.data(), head.size()) || ::fdatasync(fd) != 0 ||
        ::rename(tmp.c_str(), path.c_str()) != 0 || !sync_dir(m_dir))
    {
        if (fd >= 0)
        {
            ::close(fd);
            ::unlink(tmp.c_str());
        }
        why = path + " cannot be written";
        return false;
    }
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = fd;
    m_active = seg;
    m_highest = std::max(m_highest, seg);
    m_segs[seg].size = header_bytes;
    ++m_changes;
    m_written = m_alloc = header_bytes;
    m_room_failed = false;
    m_pending.clear();
    return true;
}

void segment_files::close()
{
    end_seal();
    end_next();
    end_room();
    // A file stopped cleanly ends at its last record, the room this log made cut; one a crash left with its room is cut
    // by the next open.
    if (m_fd >= 0 && !m_failed && m_alloc > m_written && ::ftruncate(m_fd, static_cast<off_t>(m_written)) != 0) {}
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = -1;
    for (auto& [n, s] : m_segs)
        if (s.fd >= 0)
            ::close(s.fd);
    m_segs.clear();
    m_pending.clear();
    m_active = m_highest = 0;
    m_written = m_alloc = 0;
    m_failed = m_room_failed = m_follow = false;
}

segment_location segment_files::append(std::string_view payload)
{
    const uint64_t off = m_written + m_pending.size() + record_head;
    persist::append_frame(m_pending, persist::frame_crc::crc32, payload);
    m_segs[m_active].size = m_written + m_pending.size();
    return segment_location{m_active, off, static_cast<uint32_t>(payload.size())};
}

bool segment_files::flush()
{
    if (m_failed)
        return false;
    if (m_pending.empty())
        return true;
    // Records never land where zeros are still to be written: a room is stopped only when they reach past what it zeroed.
    if (m_room)
    {
        const uint64_t end = m_written + m_pending.size();
        if (m_room->done.load(std::memory_order_acquire) ||
            records_reach_room(end, m_room->from, m_room->zeroed.load(std::memory_order_acquire), m_room->to))
            end_room();
    }
    // At the end the bytes before it name, so a write cut short and tried again cannot land twice.
    size_t done = 0;
    while (done < m_pending.size())
    {
        const ssize_t n = ::pwrite(m_fd, m_pending.data() + done, m_pending.size() - done,
                                   static_cast<off_t>(m_written + done));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            m_failed = true;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    m_written += m_pending.size();
    m_pending.clear();
    plan_room();
    if (!m_next && !m_seal && m_written + next_lead >= m_layout.segment_bytes)
        start_next();
    return true;
}

void segment_files::plan_room()
{
    if (m_room || m_room_failed || m_fd < 0 || m_alloc >= m_layout.segment_bytes || m_alloc >= m_written + m_layout.room_bytes / 2)
        return;
    auto job = std::make_unique<room_job>();
    job->from = std::max(m_alloc, (m_written + room_lead + 4095) / 4096 * 4096);
    job->to = job->from + m_layout.room_bytes;
    job->zeroed.store(job->from, std::memory_order_relaxed);
    // A descriptor of its own, so a seal or a close of the segment's never pulls it from under the thread.
    job->fd = ::dup(m_fd);
    if (job->fd < 0)
    {
        m_room_failed = true;
        return;
    }
    room_job* j = job.get();
    j->th = std::thread([j] {
        bool wrote = true;
        uint64_t at = j->from;
        while (wrote && at < j->to && !j->stop.load(std::memory_order_relaxed))
        {
            const ssize_t n = ::pwrite(j->fd, zeros, static_cast<size_t>(std::min<uint64_t>(sizeof zeros, j->to - at)),
                                       static_cast<off_t>(at));
            if (n < 0 && errno == EINTR)
                continue;
            wrote = n > 0;
            if (wrote)
            {
                at += static_cast<uint64_t>(n);
                j->zeroed.store(at, std::memory_order_release);
            }
        }
        j->ok = wrote && at == j->to && ::fdatasync(j->fd) == 0;
        j->failed = !wrote || (at == j->to && !j->ok);
        ::close(j->fd);
        j->done.store(true, std::memory_order_release);
    });
    m_room = std::move(job);
}

void segment_files::end_room()
{
    if (!m_room)
        return;
    m_room->stop.store(true, std::memory_order_relaxed);
    m_room->th.join();
    // Zeros a stopped room wrote are file it made, synced or not.
    m_alloc = std::max(m_alloc, m_room->ok ? m_room->to : m_room->zeroed.load(std::memory_order_relaxed));
    m_room_failed = m_room->failed;
    m_room.reset();
}

void segment_files::start_next()
{
    auto job = std::make_unique<next_job>();
    next_job* j = job.get();
    const std::string path = m_dir + "/" + next_name;
    j->th = std::thread([j, path, head = head_of(m_layout)] {
        j->fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        j->ok = j->fd >= 0 && write_all(j->fd, head.data(), head.size()) && ::fdatasync(j->fd) == 0;
        j->done.store(true, std::memory_order_release);
    });
    m_next = std::move(job);
}

void segment_files::end_next()
{
    if (!m_next)
        return;
    if (m_next->th.joinable())
        m_next->th.join();
    if (m_next->fd >= 0)
        ::close(m_next->fd);
    ::unlink((m_dir + "/" + next_name).c_str());
    m_next.reset();
}

void segment_files::end_seal()
{
    if (!m_seal)
        return;
    m_seal->th.join();
    m_failed = m_failed || !m_seal->ok;
    m_seal.reset();
}

bool segment_files::sealing()
{
    if (!m_seal)
        return false;
    if (!m_seal->done.load(std::memory_order_acquire))
        return true;
    end_seal();
    return false;
}

bool segment_files::sync()
{
    end_seal();
    return flush() && m_fd >= 0 && ::fdatasync(m_fd) == 0;
}

int segment_files::fd_of(uint32_t seg)
{
    if (seg == m_active)
        return m_fd;
    const auto it = m_segs.find(seg);
    if (it == m_segs.end())
    {
        // A reader of another's log takes a segment it had not seen the first time it is asked for, and keeps it.
        if (!m_follow)
            return -1;
        const int fd = ::open(path_of(seg).c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return -1;
        m_segs[seg].fd = fd;
        m_highest = std::max(m_highest, seg);
        return fd;
    }
    if (it->second.fd < 0)
        it->second.fd = ::open(path_of(seg).c_str(), O_RDONLY | O_CLOEXEC);
    return it->second.fd;
}

bool segment_files::read(const segment_location& at, std::string& out)
{
    out.resize(at.len);
    if (at.seg == m_active && at.off >= m_written)
    {
        const uint64_t from = at.off - m_written;
        if (from + at.len > m_pending.size())
            return false;
        std::memcpy(out.data(), m_pending.data() + from, at.len);
        return true;
    }
    const int fd = fd_of(at.seg);
    return fd >= 0 && pread_all(fd, out.data(), at.len, at.off);
}

int segment_files::read_cached(const segment_location& at, std::string& out)
{
    if (at.seg == m_active && at.off >= m_written)
        return read(at, out) ? 1 : -1;
    const int fd = fd_of(at.seg);
    if (fd < 0)
        return -1;
    out.resize(at.len);
    size_t got = 0;
    while (got < at.len)
    {
        struct iovec v{out.data() + got, at.len - got};
        const ssize_t r = ::preadv2(fd, &v, 1, static_cast<off_t>(at.off + got), RWF_NOWAIT);
        if (r < 0 && errno == EINTR)
            continue;
        // A part not in the page cache stops it short, as an EAGAIN does the whole; a file that cannot be asked so is
        // read as before.
        if (r < 0 && errno == EAGAIN)
            return 0;
        if (r < 0 && errno == EOPNOTSUPP)
            return pread_all(fd, out.data() + got, at.len - got, at.off + got) ? 1 : -1;
        if (r <= 0)
            return -1;
        got += static_cast<size_t>(r);
    }
    return 1;
}

int segment_files::dup_fd_of(const segment_location& at)
{
    if (at.seg == m_active && at.off >= m_written)
        return -1;
    const int fd = fd_of(at.seg);
    return fd < 0 ? -1 : ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
}

bool segment_files::roll_if_full(std::string& why)
{
    if (m_segs[m_active].size < m_layout.segment_bytes)
        return true;
    // A seal still running, or a next segment still being made, lets this one grow past its size a little longer.
    if (sealing() || (m_next && !m_next->done.load(std::memory_order_acquire)))
        return true;
    if (!m_next || !m_next->ok)
        return roll_here(why);
    if (!flush())
    {
        why = "the segment could not be written to the disk";
        return false;
    }
    m_next->th.join();
    auto job = std::make_unique<seal_job>();
    job->seg = m_active;
    job->end = m_written;
    job->fd = ::dup(m_fd);
    if (job->fd < 0)
        return roll_here(why);
    job->room = std::move(m_room);
    const uint32_t seg = reserve();
    job->from = m_dir + "/" + next_name;
    job->to = path_of(seg);
    job->dir = m_dir;
    seal_job* j = job.get();
    // The order a crash leaves readable: the full segment's records and end on the disk, and only then the next named,
    // so a start finds either the full one newest or both whole; until then the next's records are told to no one.
    j->th = std::thread([j] {
        if (j->room)
        {
            j->room->stop.store(true, std::memory_order_relaxed);
            j->room->th.join();
        }
        j->ok = ::fdatasync(j->fd) == 0 && ::ftruncate(j->fd, static_cast<off_t>(j->end)) == 0 && ::fsync(j->fd) == 0 &&
                ::rename(j->from.c_str(), j->to.c_str()) == 0 && sync_dir(j->dir);
        ::close(j->fd);
        j->done.store(true, std::memory_order_release);
    });
    m_seal = std::move(job);
    m_segs[m_active].fd = m_fd;
    m_fd = m_next->fd;
    m_next.reset();
    m_active = seg;
    m_segs[seg].size = header_bytes;
    ++m_changes;
    m_written = m_alloc = header_bytes;
    m_room_failed = false;
    return true;
}

bool segment_files::roll_here(std::string& why)
{
    end_next();
    // The sealed segment's records, and its end at the last of them, are on the disk before a newer one seals it.
    const bool synced = sync();
    // Zeros a room wrote after the cut would lengthen it again.
    end_room();
    if (!synced || ::ftruncate(m_fd, static_cast<off_t>(m_written)) != 0 || ::fsync(m_fd) != 0)
    {
        why = "the segment could not be written to the disk";
        return false;
    }
    const uint32_t sealed = m_active;
    const int fd = m_fd;
    m_fd = -1;
    if (!begin(reserve(), why))
    {
        m_fd = fd;
        m_active = sealed;
        return false;
    }
    m_segs[sealed].fd = fd;
    return true;
}

std::vector<uint32_t> segment_files::sealed() const
{
    std::vector<uint32_t> out;
    for (const auto& [n, s] : m_segs)
        if (n != m_active)
            out.push_back(n);
    return out;
}

uint64_t segment_files::size_of(uint32_t seg) const
{
    const auto it = m_segs.find(seg);
    return it == m_segs.end() ? 0 : it->second.size;
}

uint64_t segment_files::total_bytes() const
{
    uint64_t t = 0;
    for (const auto& [n, s] : m_segs)
        t += s.size;
    return t;
}

bool segment_files::adopt(uint32_t seg, std::string& why)
{
    struct stat st{};
    if (::stat(path_of(seg).c_str(), &st) != 0)
    {
        why = path_of(seg) + " is not there";
        return false;
    }
    m_segs[seg].size = static_cast<uint64_t>(st.st_size);
    m_highest = std::max(m_highest, seg);
    ++m_changes;
    return true;
}

void segment_files::remove(uint32_t seg)
{
    if (m_seal && m_seal->seg == seg)
        end_seal();
    const auto it = m_segs.find(seg);
    if (it == m_segs.end() || seg == m_active)
        return;
    if (it->second.fd >= 0)
        ::close(it->second.fd);
    ::unlink(path_of(seg).c_str());
    m_segs.erase(it);
    ++m_changes;
}

bool segment_files::clear(std::string& why)
{
    const std::vector<uint32_t> all = [&] {
        std::vector<uint32_t> v;
        for (const auto& [n, s] : m_segs)
            v.push_back(n);
        return v;
    }();
    const uint32_t next = reserve();
    if (!begin(next, why))
        return false;
    for (const uint32_t n : all)
        remove(n);
    sync_dir(m_dir);
    return true;
}

bool segment_files::follow_open(const std::string& dir, std::string& why)
{
    close();
    m_dir = dir;
    m_follow = true;
    for (const uint32_t n : listed())
    {
        const int fd = ::open(path_of(n).c_str(), O_RDONLY | O_CLOEXEC);
        char head[header_bytes];
        if (fd < 0 || !pread_all(fd, head, header_bytes, 0) || std::memcmp(head, m_layout.magic, sizeof m_layout.magic) != 0)
        {
            if (fd >= 0)
                ::close(fd);
            why = path_of(n) + " is not a segment of " + std::string(m_layout.what);
            return false;
        }
        m_segs[n].fd = fd;
        m_highest = std::max(m_highest, n);
    }
    return true;
}

std::vector<uint32_t> segment_files::listed() const
{
    std::vector<uint32_t> out;
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(m_dir, ec))
    {
        const std::string name = e.path().filename().string();
        unsigned n = 0;
        if (name.size() == 16 && std::sscanf(name.c_str(), "seg-%08u.log", &n) == 1)
            out.push_back(n);
    }
    std::sort(out.begin(), out.end());
    return out;
}

uint64_t segment_files::read_records(uint32_t seg, uint64_t off,
                              const std::function<bool(uint64_t payload_off, std::string_view payload)>& each)
{
    const int fd = fd_of(seg);
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0)
        return off;
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    // A window at a time, as a scan reads, so a long tail is not one read a record; the first is small and each
    // after it twice the last, since the active segment's zeroed room past its records counts in its size.
    std::string buf;
    uint64_t base = off;
    uint64_t window = 16u << 10;
    while (off + record_head <= size)
    {
        if (off + record_head > base + buf.size())
        {
            buf.erase(0, static_cast<size_t>(std::min<uint64_t>(off - base, buf.size())));
            base = off;
            const size_t want = static_cast<size_t>(std::min<uint64_t>(size - base, window));
            window = std::min<uint64_t>(window * 2, 1u << 20);
            const size_t had = buf.size();
            if (want > had)
            {
                buf.resize(want);
                if (!pread_all(fd, buf.data() + had, want - had, base + had))
                    break;
            }
        }
        const char* h = buf.data() + (off - base);
        uint32_t len = 0, crc = 0;
        persist::frame_header(h, len, crc);
        if (len == 0 || len > m_layout.max_record || off + record_head + len > size)
            break;
        if (off + record_head + len > base + buf.size())
        {
            buf.erase(0, static_cast<size_t>(off - base));
            base = off;
            const size_t had = buf.size();
            buf.resize(record_head + len);
            if (!pread_all(fd, buf.data() + had, buf.size() - had, base + had))
                break;
        }
        const std::string_view payload(buf.data() + (off - base) + record_head, len);
        if (persist::frame_sum(persist::frame_crc::crc32, payload) != crc || !each(off + record_head, payload))
            break;
        off += record_head + len;
    }
    m_segs[seg].size = std::max(m_segs[seg].size, off);
    return off;
}

void segment_files::forget(uint32_t seg)
{
    const auto it = m_segs.find(seg);
    if (it == m_segs.end())
        return;
    if (it->second.fd >= 0)
        ::close(it->second.fd);
    m_segs.erase(it);
}

bool segment_files::write_file(const segment_layout& layout, const std::string& path,
                               const std::vector<std::string>& payloads, std::vector<uint64_t>& offs, std::string& why)
{
    const std::string tmp = path + ".tmp";
    // A backup goes where the operator names, which others may write in: what lies at the name beforehand, a link
    // among them, is taken away and never written through, and a file made there meanwhile fails the copy.
    if (::unlink(tmp.c_str()) != 0 && errno != ENOENT) {}
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        why = tmp + " cannot be written";
        return false;
    }
    std::string buf = head_of(layout);
    uint64_t at = 0;
    bool ok = true;
    offs.clear();
    offs.reserve(payloads.size());
    for (const auto& p : payloads)
    {
        offs.push_back(at + buf.size() + record_head);
        persist::append_frame(buf, persist::frame_crc::crc32, p);
        if (buf.size() >= (1u << 20))
        {
            ok = ok && write_all(fd, buf.data(), buf.size());
            at += buf.size();
            buf.clear();
        }
    }
    ok = ok && write_all(fd, buf.data(), buf.size()) && ::fsync(fd) == 0;
    ::close(fd);
    const std::string dir = std::filesystem::path(path).parent_path().string();
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0 || !sync_dir(dir))
    {
        ::unlink(tmp.c_str());
        why = path + " could not be written to the disk";
        return false;
    }
    return true;
}

}   // namespace socketley::persist
