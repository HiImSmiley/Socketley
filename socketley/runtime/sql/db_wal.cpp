#include "db_wal.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../../shared/loop/file_io.h"
#include "../../shared/persist/record_frames.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::sql::db
{

namespace
{

// A segment's first bytes: what it is, then the LSN its first record begins at.
constexpr char magic[8] = {'S', 'K', 'L', 'S', 'Q', 'L', 'W', '2'};
constexpr size_t header = wal::header_bytes;
// A record: the persist frame (u32 length | u32 CRC-32C) around the LSN it begins at and the bundle.
constexpr size_t record_over = persist::frame_head + 8;
// Spare segments kept for reuse, past which a dropped one is unlinked.
constexpr size_t max_spares = 4;

}   // namespace

std::vector<uint64_t> wal::segments(const std::string& dir)
{
    std::vector<uint64_t> out;
    DIR* d = ::opendir(dir.c_str());
    if (!d)
        return out;
    while (const dirent* e = ::readdir(d))
    {
        const std::string_view n(e->d_name);
        if (n.size() != 20 || !n.ends_with(".seg"))
            continue;
        uint64_t v = 0;
        bool ok = true;
        for (const char c : n.substr(0, 16))
        {
            const int x = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (x < 0)
            {
                ok = false;
                break;
            }
            v = v << 4 | static_cast<uint64_t>(x);
        }
        if (ok)
            out.push_back(v);
    }
    ::closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}

namespace
{

// The spare segments in `dir`, by name.
std::vector<std::string> spares(const std::string& dir)
{
    std::vector<std::string> out;
    DIR* d = ::opendir(dir.c_str());
    if (!d)
        return out;
    while (const dirent* e = ::readdir(d))
        if (std::string_view(e->d_name).starts_with("spare."))
            out.emplace_back(e->d_name);
    ::closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}

bool read_file(const std::string& path, std::string& out)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st{};
    if (::fstat(fd, &st) != 0)
    {
        ::close(fd);
        return false;
    }
    out.resize(static_cast<size_t>(st.st_size));
    size_t got = 0;
    while (got < out.size())
    {
        const ssize_t n = ::pread(fd, out.data() + got, out.size() - got, static_cast<off_t>(got));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        got += static_cast<size_t>(n);
    }
    ::close(fd);
    out.resize(got);
    return true;
}

bool write_all(int fd, const char* p, size_t n, uint64_t at)
{
    while (n)
    {
        const ssize_t w = ::pwrite(fd, p, n, static_cast<off_t>(at));
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return false;
        p += w;
        n -= static_cast<size_t>(w);
        at += static_cast<uint64_t>(w);
    }
    return true;
}

uint64_t now_us()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

bool sync_dir(const std::string& dir)
{
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return false;
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
}

}   // namespace

wal::wal() = default;

wal::~wal()
{
    close();
}

std::string wal::segment_name(uint64_t start)
{
    char b[24];
    std::snprintf(b, sizeof b, "%016llx.seg", static_cast<unsigned long long>(start));
    return b;
}

bool wal::replay(const std::string& dir, uint64_t from,
                 const std::function<void(uint64_t, std::string_view)>& apply, uint64_t& end, std::string& why)
{
    const std::vector<uint64_t> segs = segments(dir);
    end = segs.empty() ? from : segs.front();
    std::string data;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        // A segment begins where the one before it ended; one that does not leaves a gap no replay can bridge.
        if (segs[i] != end && !(i == 0 && segs[i] <= from))
        {
            why = dir + "/" + segment_name(segs[i]) + " begins at " + std::to_string(segs[i]) + " where the log before " +
                  "it ended at " + std::to_string(end);
            return false;
        }
        const std::string path = dir + "/" + segment_name(segs[i]);
        if (!read_file(path, data))
        {
            why = path + " could not be read: " + std::strerror(errno);
            return false;
        }
        uint64_t at = segs[i];
        const bool headed = data.size() >= header && std::memcmp(data.data(), magic, sizeof magic) == 0;
        if (!headed)
        {
            // The newest segment cut before its header was written holds nothing; any other is not this log's.
            if (i + 1 == segs.size() && std::all_of(data.begin(), data.end(), [](char c) { return c == 0; }))
            {
                end = at;
                continue;
            }
            why = path + " is not a segment of this log";
            return false;
        }
        if (socketley::bytes::load64(data.data() + 8) != segs[i])
        {
            why = path + " names another start than its file name";
            return false;
        }
        // Records until zeros, a torn one, or one a reused segment held before (its LSN is not the next one).
        persist::walk_frames(std::string_view(data), header, persist::frame_crc::crc32c, persist::frame_limits{8, UINT32_MAX},
                             [&](std::string_view payload, size_t) {
                                 if (socketley::bytes::load64(payload.data()) != at)
                                     return false;
                                 at += record_over + payload.size() - 8;
                                 if (at > from)
                                     apply(at, payload.substr(8));
                                 return true;
                             });
        end = at;
    }
    if (end < from)
        end = from;
    return true;
}

bool wal::read_segment(const std::string& dir, uint64_t start, uint64_t from,
                       const std::function<void(uint64_t, std::string_view)>& apply, uint64_t& end, std::string& why)
{
    const std::string path = dir + "/" + segment_name(start);
    std::string data;
    end = start;
    if (!read_file(path, data))
        return why = path + " could not be read: " + std::strerror(errno), false;
    if (data.size() < header || std::memcmp(data.data(), magic, sizeof magic) != 0 ||
        socketley::bytes::load64(data.data() + 8) != start)
        return why = path + " is not a segment of this log", false;
    persist::walk_frames(std::string_view(data), header, persist::frame_crc::crc32c, persist::frame_limits{8, UINT32_MAX},
                         [&](std::string_view payload, size_t) {
                             if (socketley::bytes::load64(payload.data()) != end)
                                 return false;
                             end += record_over + payload.size() - 8;
                             if (end > from)
                                 apply(end, payload.substr(8));
                             return true;
                         });
    return true;
}

bool wal::cut_at(const std::string& dir, const std::function<bool(std::string_view)>& keep, std::string& why)
{
    const std::vector<uint64_t> segs = segments(dir);
    std::string data;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        const std::string path = dir + "/" + segment_name(segs[i]);
        if (!read_file(path, data))
            return why = path + " could not be read: " + std::strerror(errno), false;
        if (data.size() < header || std::memcmp(data.data(), magic, sizeof magic) != 0)
            return why = path + " is not a segment of this log", false;
        uint64_t at = segs[i];
        size_t cut = std::string::npos;
        persist::walk_frames(std::string_view(data), header, persist::frame_crc::crc32c,
                                                persist::frame_limits{8, UINT32_MAX}, [&](std::string_view payload, size_t off) {
                                                    if (socketley::bytes::load64(payload.data()) != at)
                                                        return false;
                                                    if (!keep(payload.substr(8)))
                                                    {
                                                        cut = off - persist::frame_head;
                                                        return false;
                                                    }
                                                    at += record_over + payload.size() - 8;
                                                    return true;
                                                });
        if (cut == std::string::npos)
            continue;
        // Zeros from the cut to the old end, so nothing a reader walks past it is a record.
        if (::truncate(path.c_str(), static_cast<off_t>(cut)) != 0 || ::truncate(path.c_str(), static_cast<off_t>(data.size())) != 0)
            return why = path + " could not be cut: " + std::strerror(errno), false;
        for (size_t j = i + 1; j < segs.size(); ++j)
            if (::unlink((dir + "/" + segment_name(segs[j])).c_str()) != 0)
                return why = dir + "/" + segment_name(segs[j]) + " could not be removed: " + std::strerror(errno), false;
        return sync_dir(dir) || (why = dir + " could not be synced", false);
    }
    return true;
}

bool wal::open_segment(uint64_t start, uint64_t at, std::string& why)
{
    const std::string path = m_dir + "/" + segment_name(start);
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT)
    {
        // A spare's blocks are written already: renamed and headed anew, its old records end where the new LSNs do
        // not match. Without one the segment is made whole of zeros once, as Postgres' XLogFileInit makes it, so no
        // sync after this one changes the file's size or blocks (an ext4 journal commit each, else).
        const std::vector<std::string> sp = spares(m_dir);
        if (!sp.empty() && ::rename((m_dir + "/" + sp.front()).c_str(), path.c_str()) == 0)
            fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
        else
        {
            fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd >= 0)
            {
                static const std::string zeros(1u << 20, '\0');
                for (uint64_t o = 0; o < segment_bytes; o += zeros.size())
                    if (!write_all(fd, zeros.data(), static_cast<size_t>(std::min<uint64_t>(zeros.size(), segment_bytes - o)), o))
                    {
                        why = path + ": " + std::strerror(errno);
                        ::close(fd);
                        ::unlink(path.c_str());
                        return false;
                    }
            }
        }
        if (fd >= 0)
        {
            char h[header];
            std::memcpy(h, magic, sizeof magic);
            socketley::bytes::store64(h + 8, start);
            if (!write_all(fd, h, header, 0) || ::fdatasync(fd) != 0 || !sync_dir(m_dir))
            {
                // A segment without its header is none: the next open would write records into it.
                why = path + ": " + std::strerror(errno);
                ::close(fd);
                ::unlink(path.c_str());
                return false;
            }
        }
    }
    if (fd < 0)
    {
        why = path + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    m_room = ::fstat(fd, &st) == 0 ? static_cast<uint64_t>(st.st_size) : 0;
    m_fd = fd;
    m_start = start;
    m_offset = header + (at - start);
    return true;
}

bool wal::open(const std::string& dir, uint64_t end, socketley::file_io* io, std::string& why)
{
    close();
    m_dir = dir;
    m_io = io;
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        why = dir + ": " + std::strerror(errno);
        return false;
    }
    const std::vector<uint64_t> segs = segments(dir);
    // The newest segment goes on where replay found its end; with none, a first one begins there.
    if (!open_segment(segs.empty() || segs.back() > end ? end : segs.back(), end, why))
        return false;
    m_end = m_flushed = m_durable = end;
    m_broken = false;
    ++m_gen;
    return true;
}

void wal::close()
{
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = -1;
    for (const int fd : m_retired)
        ::close(fd);
    m_retired.clear();
    m_sync.reset();
    ++m_gen;
}

uint64_t wal::append(std::string_view bundle, std::string& why)
{
    if (m_broken || m_fd < 0)
    {
        why = "the log takes no more after the disk refused it";
        return 0;
    }
    const size_t len = record_over + bundle.size();
    // A record that would pass the segment's written blocks goes to the next segment, when this one holds any.
    if (m_offset + len > m_room && m_end > m_start && len + header <= segment_bytes && !rotate(why))
        return 0;
    std::string rec;
    rec.reserve(len);
    char lsn[8];
    socketley::bytes::store64(lsn, m_end);
    std::string payload(lsn, 8);
    payload.append(bundle);
    persist::append_frame(rec, persist::frame_crc::crc32c, payload);
    if (!write_all(m_fd, rec.data(), rec.size(), m_offset))
    {
        // What was written of it is no record: the next append writes over it.
        why = std::string("the log could not be written: ") + std::strerror(errno);
        return 0;
    }
    m_offset += rec.size();
    m_room = std::max(m_room, m_offset);
    m_end += len;
    m_flushed = m_end;
    m_sync.changed();
    if (!m_io && !m_lazy)
    {
        const bool ok = ::fdatasync(m_fd) == 0;
        if (ok)
            m_durable = m_end;
        else
            m_broken = true;
        m_sync.ran(ok);
        if (!ok)
        {
            why = std::string("the log could not be synced: ") + std::strerror(errno);
            return 0;
        }
    }
    else if (!m_lazy)
        m_sync.sync_soon();
    return m_end;
}

void wal::start_sync(std::function<void(bool)> done)
{
    const uint64_t upto = m_flushed;
    const uint64_t gen = m_gen;
    if (!m_io)
    {
        // No ring (recovery, tests): the sync is done here.
        const bool ok = ::fdatasync(m_fd) == 0;
        if (ok)
            m_durable = std::max(m_durable, upto);
        else
            m_broken = true;
        done(ok);
        return;
    }
    const uint64_t t0 = now_us();
    if (!m_io->sync(m_fd, true, [this, upto, gen, done, t0, alive = std::weak_ptr<bool>(m_alive)](int64_t res) {
            if (!alive.lock())
                return;
            ++m_syncs;
            m_sync_us += now_us() - t0;
            // A segment since rotated was synced whole before the next one began: what this sync covers is durable.
            if (gen != m_gen)
                return done(true);
            if (res >= 0)
                m_durable = std::max(m_durable, upto);
            else
            {
                m_broken = true;
                m_error = std::string("the log could not be synced: ") + std::strerror(static_cast<int>(-res));
            }
            done(res >= 0);
        }))
    {
        // The ring has no room for it now: synced here, as without a ring, rather than given up.
        const bool ok = ::fdatasync(m_fd) == 0;
        if (ok)
            m_durable = std::max(m_durable, upto);
        else
        {
            m_broken = true;
            m_error = std::string("the log could not be synced: ") + std::strerror(errno);
        }
        done(ok);
    }
}

void wal::when_durable(std::function<void(bool)> then)
{
    if (!m_sync.pending())
    {
        then(!m_broken);
        return;
    }
    m_sync.when_synced(std::move(then));
}

bool wal::rotate(std::string& why)
{
    if (m_end == m_start)
        return true;   // the open segment holds nothing yet
    // What the old segment holds is synced before the new one begins, so a later segment never follows a lost record.
    if (m_fd >= 0 && ::fdatasync(m_fd) != 0)
    {
        m_broken = true;
        why = std::string("the log could not be synced: ") + std::strerror(errno);
        return false;
    }
    m_durable = m_end;
    // An in-flight sync of the old segment holds its descriptor until it completes, so its number is not reused.
    m_retired.push_back(m_fd);
    m_fd = -1;
    ++m_gen;
    // Every change so far is on the disk now: its waiters are answered so, not failed.
    m_sync.ran(true);
    return open_segment(m_end, m_end, why);
}

size_t wal::first_needed(const std::vector<uint64_t>& starts, uint64_t lsn)
{
    // The one holding `lsn` may begin before it; each before that one ends where the next begins, at or before it.
    const auto after = std::upper_bound(starts.begin(), starts.end(), lsn);
    return after == starts.begin() ? 0 : static_cast<size_t>(after - starts.begin()) - 1;
}

void wal::drop_before(uint64_t lsn)
{
    const std::vector<uint64_t> segs = segments(m_dir);
    size_t kept = spares(m_dir).size();
    // A segment wholly before `lsn` is kept as a spare to reuse.
    const size_t slots = m_keep_slots == UINT64_MAX ? segs.size() : first_needed(segs, m_keep_slots);
    for (size_t i = 0, need = std::min(first_needed(segs, lsn), slots); i < need; ++i)
        if (segs[i] != m_start && segs[i] < m_keep_from)
        {
            const std::string path = m_dir + "/" + segment_name(segs[i]);
            if (kept < max_spares && ::rename(path.c_str(), (m_dir + "/spare." + segment_name(segs[i])).c_str()) == 0)
                ++kept;
            else if (::unlink(path.c_str()) != 0) {}
        }
    // The descriptors of rotated segments: their syncs are long done once a checkpoint passed them.
    for (const int fd : m_retired)
        ::close(fd);
    m_retired.clear();
}

}   // namespace socketley::sql::db
