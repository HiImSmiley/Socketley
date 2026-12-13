#include "segment_log.h"
#include "../util/string_fill.h"

#include "segment_log_codec.h"
#include "segment_log_files.h"
#include "segment_log_recover.h"
#include "../util/logging.h"
#include "../util/nh_hash.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <thread>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <iterator>

#include <unordered_map>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

namespace socketley::seglog
{

namespace
{
// The batch boundaries of the active segment kept in memory, so a reader at the tail finds its batch without the disk.
constexpr size_t recent_max = 4096;
// Writes one chain carries; the rest go in the next.
constexpr size_t chain_max = 64;

bool parse_base(const char* name, const char* ext, int64_t& base)
{
    const size_t n = std::strlen(name), e = std::strlen(ext);
    if (n != 20 + e || std::strcmp(name + 20, ext) != 0)
        return false;
    int64_t v = 0;
    for (int i = 0; i < 20; ++i)
    {
        if (name[i] < '0' || name[i] > '9')
            return false;
        v = v * 10 + (name[i] - '0');
    }
    base = v;
    return true;
}

bool write_all(int fd, const std::string& s)
{
    size_t off = 0;
    while (off < s.size())
    {
        const ssize_t n = ::write(fd, s.data() + off, s.size() - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool read_file(const std::string& path, std::string& out)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    char buf[65536];
    out.clear();
    for (;;)
    {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            ::close(fd);
            return n == 0;
        }
        out.append(buf, static_cast<size_t>(n));
    }
}
}   // namespace

// ─── ring_owner ─────────────────────────────────────────────────────────────

// A path removed through the ring, kept until the ring answers.
struct ring_unlink
{
    io_request req{};
    std::string path;
};

ring_owner::ring_owner(event_loop& loop) : m_loop(loop) {}

ring_owner::~ring_owner()
{
    m_retired.clear();
    m_loop.deregister_owner(this);
}

void ring_owner::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req || !req->buffer)
        return;
    if (req->type == op_file_read)
        return read_done(req->buffer, cqe->res);
    if (req->type == op_unlink)
    {
        delete reinterpret_cast<ring_unlink*>(req->buffer);
        return;
    }
    auto* f = reinterpret_cast<log::flight*>(req->buffer);
    f->owner->on_cqe(f, req, cqe->res);
}

void ring_owner::unlink_later(std::string path)
{
    auto* u = new ring_unlink;
    u->path = std::move(path);
    u->req.owner = this;
    u->req.buffer = reinterpret_cast<char*>(u);
    if (!m_loop.submit_unlinkat(AT_FDCWD, u->path.c_str(), &u->req))
    {
        ::unlink(u->path.c_str());
        delete u;
    }
}

void ring_owner::retire(std::unique_ptr<log> l)
{
    if (l && l->in_flight())
        m_retired.push_back(std::move(l));
}

void ring_owner::reap()
{
    std::erase_if(m_retired, [](const std::unique_ptr<log>& l) { return !l->in_flight(); });
}

bool ring_owner::drained() const
{
    return m_loop.owner_drained(this);
}

void ring_owner::want_turn(log* l)
{
    if (l->m_in_turn)
        return;
    l->m_in_turn = true;
    m_turn.push_back(l);
}

void ring_owner::forget(log* l)
{
    std::erase(m_unsynced, l);
    for (auto& s : m_syncing)
        if (s.first == l)
            s.first = nullptr;
    if (!l->m_in_turn)
        return;
    l->m_in_turn = false;
    std::erase(m_turn, l);
}

void ring_owner::note_unsynced(log* l)
{
    if (std::find(m_unsynced.begin(), m_unsynced.end(), l) == m_unsynced.end())
        m_unsynced.push_back(l);
}

void ring_owner::interval_sync(int64_t now_ms)
{
    if (m_syncfs_busy || m_unsynced.empty())
        return;
    bool due = false;
    int fd = -1;
    for (log* l : m_unsynced)
        if (now_ms - l->m_last_sync_ms >= l->m_opt.flush_ms)
            due = true;
    if (!due)
        return;
    // Every log written past its sync rides along: one syncfs covers the filesystem, the earliest due or not.
    for (log* l : m_unsynced)
    {
        m_syncing.emplace_back(l, l->m_written);
        if (fd < 0 && !l->m_segs.empty())
            fd = ::dup(l->m_segs.back().fd);
    }
    m_unsynced.clear();
    m_syncfs_busy = true;
    auto ok = std::make_shared<bool>(false);
    std::weak_ptr<bool> alive = m_alive;
    room_runner(
        [fd, ok] {
            *ok = fd >= 0 && ::syncfs(fd) == 0;
            if (fd >= 0)
                ::close(fd);
        },
        [this, ok, alive, now_ms] {
            if (!alive.lock())
                return;
            m_syncfs_busy = false;
            ++syncfs_runs;
            ++fsyncs;
            auto syncing = std::move(m_syncing);
            m_syncing.clear();
            for (auto& [l, written] : syncing)
            {
                if (!l)
                    continue;
                if (!*ok)
                {
                    ++write_errors;
                    l->go_offline("syncfs failed: " + std::string(std::strerror(errno)));
                    continue;
                }
                l->m_synced = std::max(l->m_synced, written);
                l->m_last_sync_ms = now_ms;
                if (l->m_written > l->m_synced)
                    note_unsynced(l);
            }
        });
}

void ring_owner::end_of_turn(int64_t now_ms)
{
    if (!m_unsynced.empty() && syncs_by_fs())
        interval_sync(now_ms);
    if (m_turn.empty())
        return;
    // Taken out first: a log asks to be visited again by want_turn(), during its turn or later.
    m_turning.swap(m_turn);
    for (log* l : m_turning)
        l->m_in_turn = false;
    for (log* l : m_turning)
    {
        l->end_of_turn(now_ms);
        if (l->needs_turn())
            want_turn(l);
    }
    m_turning.clear();
}

// ─── open and recovery ──────────────────────────────────────────────────────

// Zeros written over [from, to) of a segment by the shard's room thread, through a descriptor of its own.
struct log::room
{
    int64_t base{0};
    int fd{-1};
    uint64_t from{0}, to{0};
    // Batches below `zeroed` go on while the rest is written, since no zero is written there again.
    std::atomic<uint64_t> zeroed{0};
    std::atomic<bool> stop{false};
    bool ok{false};
    bool failed{false};
};

namespace
{
// Whether a batch's offsets lie within its segment's range: from the base up to INT32_MAX past it, which the index's
// 32-bit relative offsets hold and append() rolls before. Its base offset is outside the CRC, so a changed one (a bad
// disk) reads as a whole batch; past the range the index would place its lookups wrongly, and a read would skip
// batches. Kafka's recovery refuses one too (LogSegmentOffsetOverflowException). Below `below` too, the next segment's
// base: a sealed segment's batch reaching into the next one (a base changed by fewer bits) gave two batches one offset.
bool in_range(const segment& s, const batch_view& b, int64_t below)
{
    return b.base_offset >= s.base && b.base_offset - s.base <= INT32_MAX - b.last_offset_delta &&
           b.base_offset < below && below - b.base_offset > b.last_offset_delta;
}

// A batch header of zeros where a batch would begin: the room past a segment's batches, never a batch, whose length is
// at least its header's.
bool zero_prefix(int fd, uint64_t pos)
{
    char h[batch_prefix];
    if (::pread(fd, h, sizeof h, static_cast<off_t>(pos)) != static_cast<ssize_t>(sizeof h))
        return false;
    for (const char c : h)
        if (c)
            return false;
    return true;
}
}   // namespace

log::log(ring_owner& ring, std::string dir, const options& o) : m_ring(ring), m_dir(std::move(dir)), m_opt(o) {}

log::~log()
{
    m_ring.forget(this);
    *m_alive = false;
    if (m_room)
        m_room->stop.store(true, std::memory_order_relaxed);
    for (auto& s : m_segs)
        if (s.fd >= 0)
            ::close(s.fd);
    for (auto& [at, s] : m_doomed)
        if (s.fd >= 0)
            ::close(s.fd);
}

std::string log::path_of(int64_t base, const char* ext) const
{
    char name[40];
    std::snprintf(name, sizeof name, "%020" PRId64 "%s", base, ext);
    return m_dir + "/" + name;
}

const std::string& log::index_path(segment& s) const
{
    if (s.index_path.empty())
        s.index_path = path_of(s.base, ".index");
    return s.index_path;
}

const std::string& log::tindex_path(segment& s) const
{
    if (s.tindex_path.empty())
        s.tindex_path = path_of(s.base, ".timeindex");
    return s.tindex_path;
}

std::unique_ptr<log> log::open(ring_owner& ring, const std::string& dir, const options& o, recovered& out,
                               std::string& why, const header_fn& headers)
{
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        why = dir + ": " + std::strerror(errno);
        return nullptr;
    }
    std::unique_ptr<log> l(new log(ring, dir, o));
    if (!l->load(out, why, headers))
        return nullptr;
    return l;
}

bool log::load(recovered& out, std::string& why, const header_fn& headers)
{
    DIR* d = ::opendir(m_dir.c_str());
    if (!d)
    {
        why = m_dir + ": " + std::strerror(errno);
        return false;
    }
    std::vector<int64_t> bases;
    while (const dirent* e = ::readdir(d))
    {
        int64_t b = 0;
        const std::string name = e->d_name;
        // What a crash left between two steps: a segment let go, or an index half written; a cleaned segment whole
        // and synced (.swap) takes its old one's place, its index rebuilt below.
        if (name.ends_with(".log.swap"))
        {
            const std::string to = m_dir + "/" + name.substr(0, name.size() - 5);
            const std::string stem = to.substr(0, to.size() - 4);
            ::unlink((stem + ".index").c_str());
            ::unlink((stem + ".timeindex").c_str());
            if (::rename((m_dir + "/" + name).c_str(), to.c_str()) == 0 && parse_base(name.substr(0, name.size() - 5).c_str(), ".log", b) &&
                std::find(bases.begin(), bases.end(), b) == bases.end())
                bases.push_back(b);
        }
        else if (name.ends_with(".deleted") || name.ends_with(".tmp") || name.ends_with(".cleaned"))
            ::unlink((m_dir + "/" + name).c_str());
        else if (parse_base(e->d_name, ".log", b) && std::find(bases.begin(), bases.end(), b) == bases.end())
            bases.push_back(b);
    }
    ::closedir(d);
    std::sort(bases.begin(), bases.end());

    std::string start_text;
    if (read_file(m_dir + "/log-start-offset", start_text))
        m_start = std::strtoll(start_text.c_str(), nullptr, 10);
    std::string cleaned_text;
    if (read_file(m_dir + "/cleaned-to", cleaned_text))
        m_cleaned_to = std::strtoll(cleaned_text.c_str(), nullptr, 10);
    std::string epochs_text, point_text;
    if (read_file(m_dir + "/leader-epoch-checkpoint", epochs_text) && !m_epochs.load(epochs_text))
        m_epochs = {};
    std::vector<std::vector<int64_t>> point;
    if (read_file(m_dir + "/recovery-point-offset-checkpoint", point_text) && parse_checkpoint(point_text, 1, point) &&
        !point.empty())
        m_recovery_point = point[0][0];
    // A clean stop's mark, taken away now: a crash from here on finds none.
    const bool was_clean = ::unlink((m_dir + "/.clean").c_str()) == 0;
    m_skip_crc = was_clean;

    for (size_t i = 0; i < bases.size(); ++i)
    {
        segment s;
        s.base = bases[i];
        s.fd = ::open(path_of(s.base, ".log").c_str(), O_RDWR | O_CLOEXEC);
        struct stat st{};
        if (s.fd < 0 || ::fstat(s.fd, &st) != 0)
        {
            why = path_of(s.base, ".log") + ": " + std::strerror(errno);
            if (s.fd >= 0)
                ::close(s.fd);
            return false;
        }
        s.size = static_cast<uint64_t>(st.st_size);
        const bool last = i + 1 == bases.size();
        m_scan_below = last ? INT64_MAX : bases[i + 1];
        if (last)
        {
            if (!scan_active(s, out, headers, why))
            {
                ::close(s.fd);
                return false;
            }
        }
        else
        {
            s.sealed = true;
            // After an unclean stop, a segment reaching past the recovery point may hold what never reached the disk:
            // read batch by batch with its CRC as the last one is, and if it tears, it is the last from here on.
            if (!was_clean && bases[i + 1] > m_recovery_point)
            {
                const uint64_t had = s.size;
                if (!scan_active(s, out, headers, why))
                {
                    ::close(s.fd);
                    return false;
                }
                if (s.size == had)
                {
                    s.sealed = true;
                    finish_index(s);
                    if (write_index_files(s))
                        s.ix.to_file();
                    m_segs.push_back(std::move(s));
                    continue;
                }
                s.sealed = false;
                for (size_t j = i + 1; j < bases.size(); ++j)
                {
                    ::unlink(path_of(bases[j], ".log").c_str());
                    ::unlink(path_of(bases[j], ".index").c_str());
                    ::unlink(path_of(bases[j], ".timeindex").c_str());
                }
                m_segs.push_back(std::move(s));
                break;
            }
            if (!walk_sealed(s, {}))
            {
                // A crash before the segment after it was answered for: read as the last, cut where it tears, and
                // the later ones, of which nothing can have been answered, let go.
                s.sealed = false;
                s.ix.index.clear();
                s.ix.tindex.clear();
                s.since_index = 0;
                s.max_ts = s.first_ts = -1;
                if (!scan_active(s, out, headers, why))
                {
                    ::close(s.fd);
                    return false;
                }
                for (size_t j = i + 1; j < bases.size(); ++j)
                {
                    ::unlink(path_of(bases[j], ".log").c_str());
                    ::unlink(path_of(bases[j], ".index").c_str());
                    ::unlink(path_of(bases[j], ".timeindex").c_str());
                }
                m_segs.push_back(std::move(s));
                break;
            }
            // A sealed segment's index lives on its files: written when they were rebuilt, then read a page at a time.
            if (!s.index_files_ok)
                finish_index(s);
            if (s.index_files_ok || write_index_files(s))
                s.ix.to_file();
        }
        m_segs.push_back(std::move(s));
    }
    m_scan_below = INT64_MAX;
    out.segments = static_cast<uint32_t>(m_segs.size());
    if (m_segs.empty())
    {
        if (!open_segment(m_start, why))
            return false;
        m_end = m_start;
    }
    if (m_start < m_segs.front().base)
        m_start = m_segs.front().base;
    if (m_start > m_end)
        m_start = m_end;
    m_written = m_durable = m_synced = m_end;
    m_durable_seg = m_segs.back().base;
    m_durable_pos = m_segs.back().size;
    return true;
}

namespace
{
// Kafka's TimeIndex.maybeAppend: the highest timestamp so far, at its batch's last offset, when it is past the last
// entry's (an empty index's is -1).
void time_entry_if_newer(std::vector<std::pair<int64_t, uint32_t>>& tindex, int64_t base, int64_t max_ts, int64_t max_ts_last)
{
    if (max_ts_last >= base && max_ts > (tindex.empty() ? -1 : tindex.back().first))
        tindex.emplace_back(max_ts, static_cast<uint32_t>(max_ts_last - base));
}
}   // namespace

void log::index_batch(segment& s, const batch_view& b, uint32_t pos)
{
    // Kafka's LogSegment.append, so the files are Kafka's bytes (test_kafka_golden): the highest timestamp first, then,
    // once more than index_interval bytes went by since the last entry, an entry for this batch -- its last offset
    // and where it begins -- and the time index's.
    if (b.max_ts > s.max_ts)
    {
        s.max_ts = b.max_ts;
        s.max_ts_last = b.last_offset();
    }
    if (s.since_index > m_opt.index_interval)
    {
        s.ix.index.emplace_back(static_cast<uint32_t>(b.last_offset() - s.base), pos);
        time_entry_if_newer(s.ix.tindex, s.base, s.max_ts, s.max_ts_last);
        s.since_index = 0;
    }
    s.since_index += b.size();
    if (s.first_ts < 0)
        s.first_ts = b.max_ts;
}

void log::finish_index(segment& s)
{
    // A segment rolled or closed: its highest timestamp once more, as Kafka's onBecomeInactiveSegment and close do.
    time_entry_if_newer(s.ix.tindex, s.base, s.max_ts, s.max_ts_last);
}

bool log::scan_active(segment& s, recovered& out, const header_fn& headers, std::string& why)
{
    // Batch by batch with its CRC, cut at the first that is torn, so nothing is appended behind a hole.
    std::string buf;
    uint64_t pos = 0;
    int64_t next = s.base;
    m_recent.clear();
    m_recent_from_base = true;
    std::string chunk(1u << 20, '\0');
    uint64_t chunk_at = 0;
    size_t chunk_len = 0;
    const char* reason = nullptr;
    // Below the recovery point every byte was synced: its batches are walked by their headers alone, nothing else
    // read, as a sealed segment's are; from it on, batch by batch with the CRC. W11 under --fsync always (kill -9, 40
    // GiB in 100 partitions never rolled) read all of it at the start: 82 s to the first Metadata answer.
    if (!m_skip_crc && m_recovery_point > s.base)
    {
        char h[batch_header];
        while (pos + batch_header <= s.size &&
               ::pread(s.fd, h, batch_header, static_cast<off_t>(pos)) == static_cast<ssize_t>(batch_header))
        {
            batch_view b;
            if (!batch_view::parse_header(h, b) || b.last_offset() >= m_recovery_point || b.base_offset < next ||
                pos + b.size() > s.size || !in_range(s, b, m_scan_below))
                break;
            index_batch(s, b, static_cast<uint32_t>(pos));
            if (headers)
                headers(b);
            pos += b.size();
            next = b.last_offset() + 1;
            m_recent.emplace_back(next, pos);
            if (m_recent.size() > recent_max)
            {
                m_recent.pop_front();
                m_recent_from_base = false;
            }
        }
    }
    while (pos < s.size)
    {
        if (s.size - pos < batch_prefix)
        {
            reason = "a batch cut off in its length";
            break;
        }
        // The batch whole in memory: from the chunk when it lies in it, else read by itself.
        char prefix[batch_prefix];
        if (pos < chunk_at || pos + batch_prefix > chunk_at + chunk_len)
        {
            chunk_at = pos;
            const ssize_t n = ::pread(s.fd, chunk.data(), chunk.size(), static_cast<off_t>(pos));
            chunk_len = n > 0 ? static_cast<size_t>(n) : 0;
        }
        if (pos + batch_prefix > chunk_at + chunk_len)
        {
            reason = "a batch cut off in its length";
            break;
        }
        std::memcpy(prefix, chunk.data() + (pos - chunk_at), batch_prefix);
        const int32_t len = load_be32(prefix + 8);
        const uint64_t whole = static_cast<uint64_t>(batch_prefix) + static_cast<uint64_t>(len < 0 ? 0 : len);
        if (len < static_cast<int32_t>(batch_header - batch_prefix) || pos + whole > s.size || whole > (256u << 20))
        {
            reason = "a batch whose length runs past the end";
            break;
        }
        const char* p = nullptr;
        if (pos >= chunk_at && pos + whole <= chunk_at + chunk_len)
            p = chunk.data() + (pos - chunk_at);
        else
        {
            buf.resize(whole);
            if (::pread(s.fd, buf.data(), whole, static_cast<off_t>(pos)) != static_cast<ssize_t>(whole))
            {
                reason = "a batch that could not be read";
                break;
            }
            p = buf.data();
        }
        batch_view b;
        const char* bad = nullptr;
        if (!batch_view::parse(p, whole, b, bad))
        {
            reason = bad;
            break;
        }
        if (b.base_offset < next)
        {
            reason = "a batch whose offsets do not follow on";
            break;
        }
        if (!in_range(s, b, m_scan_below))
        {
            reason = "a batch whose offsets run past its segment's range";
            break;
        }
        // A clean stop's active segment was whole when it was closed: its batches are taken as they are.
        if (!m_skip_crc && !b.crc_ok(p))
        {
            reason = "a batch whose CRC does not match";
            break;
        }
        index_batch(s, b, static_cast<uint32_t>(pos));
        if (headers)
            headers(b);
        pos += whole;
        next = b.last_offset() + 1;
        m_recent.emplace_back(next, pos);
        if (m_recent.size() > recent_max)
        {
            m_recent.pop_front();
            m_recent_from_base = false;
        }
    }
    // Zeros where the next batch would begin are the room a stop did not cut, cut now and nothing torn.
    if (reason && zero_prefix(s.fd, pos))
        reason = "";
    if (reason)
    {
        if (*reason)
        {
            out.torn_bytes += s.size - pos;
            out.note = std::string(reason) + " at " + std::to_string(pos) + " of " + path_of(s.base, ".log");
        }
        if (::ftruncate(s.fd, static_cast<off_t>(pos)) != 0)
        {
            why = path_of(s.base, ".log") + ": the torn end could not be cut off: " + std::strerror(errno);
            return false;
        }
        s.size = pos;
    }
    m_end = next;
    return true;
}

bool log::walk_sealed(segment& s, const header_fn& headers)
{
    // The index files as written at sealing when they agree with the segment, else its batch headers walked.
    std::string idx, tidx;
    if (read_file(path_of(s.base, ".index"), idx) && read_file(path_of(s.base, ".timeindex"), tidx) &&
        idx.size() % 8 == 0 && tidx.size() % 12 == 0 && !idx.empty() && !headers)
    {
        bool sane = true;
        for (size_t i = 0; i < idx.size(); i += 8)
        {
            const auto rel = static_cast<uint32_t>(load_be32(idx.data() + i));
            const auto pos = static_cast<uint32_t>(load_be32(idx.data() + i + 4));
            if (pos >= s.size || (!s.ix.index.empty() && (rel <= s.ix.index.back().first || pos <= s.ix.index.back().second)))
            {
                sane = false;
                break;
            }
            s.ix.index.emplace_back(rel, pos);
        }
        for (size_t i = 0; sane && i < tidx.size(); i += 12)
            s.ix.tindex.emplace_back(load_be64(tidx.data() + i), static_cast<uint32_t>(load_be32(tidx.data() + i + 8)));
        if (sane)
        {
            s.max_ts = s.ix.tindex.empty() ? -1 : s.ix.tindex.back().first;
            m_end = std::max(m_end, s.base);
            // The batches after the last indexed one walked to the end, which a room's zeros a crash left may follow.
            uint64_t pos = s.ix.index.back().second;
            char h[batch_header];
            while (pos + batch_header <= s.size &&
                   ::pread(s.fd, h, batch_header, static_cast<off_t>(pos)) == static_cast<ssize_t>(batch_header))
            {
                batch_view b;
                if (!batch_view::parse_header(h, b) || pos + b.size() > s.size || !in_range(s, b, m_scan_below))
                    break;
                pos += b.size();
            }
            if (pos < s.size && zero_prefix(s.fd, pos) && ::ftruncate(s.fd, static_cast<off_t>(pos)) == 0)
                s.size = pos;
            if (pos == s.size)
            {
                s.index_files_ok = true;
                return true;
            }
        }
        s.ix.index.clear();
        s.ix.tindex.clear();
    }
    uint64_t pos = 0;
    char h[batch_header];
    while (pos + batch_header <= s.size)
    {
        if (::pread(s.fd, h, batch_header, static_cast<off_t>(pos)) != static_cast<ssize_t>(batch_header))
            return false;
        batch_view b;
        if (!batch_view::parse_header(h, b) || pos + b.size() > s.size || !in_range(s, b, m_scan_below))
            break;
        index_batch(s, b, static_cast<uint32_t>(pos));
        if (headers)
            headers(b);
        pos += b.size();
        m_end = std::max(m_end, b.last_offset() + 1);
    }
    if (pos < s.size && zero_prefix(s.fd, pos) && ::ftruncate(s.fd, static_cast<off_t>(pos)) == 0)
        s.size = pos;
    return pos == s.size;
}

bool log::open_segment(int64_t base, std::string& why)
{
    segment s;
    s.base = base;
    s.fd = ::open(path_of(base, ".log").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (s.fd < 0)
    {
        why = path_of(base, ".log") + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(s.fd, &st) == 0 && st.st_size > 0)
    {
        // A segment of this base already there is one a crash left before its first batch was answered.
        if (::ftruncate(s.fd, 0) != 0) {}
    }
    m_segs.push_back(std::move(s));
    m_recent.clear();
    m_recent_from_base = true;
    m_alloc = 0;
    m_room_failed = false;
    return true;
}

bool log::seal(segment& s)
{
    s.sealed = true;
    cut_room(s);
    finish_index(s);
    return write_index_files(s);
}

bool log::write_index_files(const segment& s)
{
    const std::string idx = encode_index(s.ix.index), tidx = encode_tindex(s.ix.tindex);
    bool all = true;
    // Written by name and renamed, so a crash leaves the old file or the whole new one; a lost one is rebuilt.
    for (const auto& [ext, text] : {std::pair<const char*, const std::string*>{".index", &idx}, {".timeindex", &tidx}})
    {
        const std::string path = path_of(s.base, ext);
        const std::string tmp = path + ".tmp";
        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0)
        {
            all = false;
            continue;
        }
        const bool ok = write_all(fd, *text);
        ::close(fd);
        if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0)
        {
            ::unlink(tmp.c_str());
            all = false;
        }
    }
    return all;
}

// ─── appending ──────────────────────────────────────────────────────────────

bool log::append(char* batch, uint32_t len, int32_t leader_epoch, int64_t now_ms, bool log_append_time,
                 std::shared_ptr<const void> keep, appended& out)
{
    return queue(batch, len, {}, std::move(keep), now_ms, leader_epoch, log_append_time, out);
}

bool log::append_as_is(std::string batch, int64_t now_ms, appended& out)
{
    const auto len = static_cast<uint32_t>(batch.size());
    return queue(nullptr, len, std::move(batch), {}, now_ms, 0, false, out, true);
}

void log::sealed_now(segment& s)
{
    if (seal(s))
        s.ix.to_file();
    // Synced off the loop and then the recovery point moved to its end, as Kafka flushes a segment it rolls: a start
    // after a crash then reads in full only what came after it.
    if (m_opt.sync != sync_policy::always && m_ring.room_runner)
    {
        const int fd = ::dup(s.fd);
        const int64_t end = m_end;
        auto ok = std::make_shared<bool>(false);
        std::weak_ptr<bool> alive = m_alive;
        m_ring.room_runner(
            [fd, ok] {
                *ok = fd >= 0 && ::fdatasync(fd) == 0;
                if (fd >= 0)
                    ::close(fd);
            },
            [this, alive, ok, end] {
                if (const auto a = alive.lock(); a && *a && *ok)
                    set_recovery_point(end);
            });
    }
    else if (m_opt.sync == sync_policy::always)
        set_recovery_point(m_durable);
    if (m_on_sealed)
        m_on_sealed(s.base, m_end, path_of(s.base, ".log"));
}

void log::advance_recovery_point()
{
    if (m_opt.sync == sync_policy::always && !m_offline && !m_destroyed && !m_segs.empty())
        set_recovery_point(m_durable);
}

void log::set_recovery_point(int64_t offset)
{
    if (offset <= m_recovery_point)
        return;
    m_recovery_point = offset;
    write_file_atomic(m_dir + "/recovery-point-offset-checkpoint", checkpoint_text({{offset}}), false);
}

bool log::roll(std::string& why)
{
    if (m_offline || m_destroyed || m_segs.empty() || m_segs.back().size == 0)
        return true;
    sealed_now(m_segs.back());
    if (!open_segment(m_end, why))
    {
        go_offline(why);
        return false;
    }
    return true;
}

std::vector<log::segment_info> log::segments() const
{
    std::vector<segment_info> out;
    out.reserve(m_segs.size());
    for (const auto& s : m_segs)
        out.push_back({s.base, s.size, s.sealed, s.max_ts, path_of(s.base, ".log")});
    return out;
}

int log::segment_fd(int64_t base) const
{
    for (const auto& s : m_segs)
        if (s.base == base)
            return s.fd;
    return -1;
}

std::string log::segment_path(int64_t base) const
{
    return path_of(base, ".log");
}

bool log::start_at(int64_t offset)
{
    if (m_offline || m_destroyed || in_flight() || !m_queued.empty() || m_room || offset < 0)
        return false;
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count() + m_opt.delete_delay_ms;
    while (!m_segs.empty())
    {
        segment gone = std::move(m_segs.back());
        m_segs.pop_back();
        ::unlink(path_of(gone.base, ".log").c_str());
        ::unlink(path_of(gone.base, ".index").c_str());
        ::unlink(path_of(gone.base, ".timeindex").c_str());
        gone.base = -1;
        m_doomed.emplace_back(now, std::move(gone));
    }
    std::string why;
    if (!open_segment(offset, why))
    {
        go_offline(why);
        return false;
    }
    m_start = m_end = m_written = m_synced = m_durable = offset;
    m_durable_seg = offset;
    m_durable_pos = 0;
    m_recent.clear();
    m_recent_from_base = true;
    for (auto& cur : m_cursor)
        cur = {};
    m_waiters.erase_if([&](auto& w) {
        w.second(false);
        return true;
    });
    m_epochs.truncate_from_end(0);
    write_file_atomic(m_dir + "/leader-epoch-checkpoint", m_epochs.text(), true);
    write_file_atomic(m_dir + "/log-start-offset", std::to_string(offset) + "\n", true);
    prune_snapshots(m_dir, -1, 0);
    m_recovery_point = offset;
    write_file_atomic(m_dir + "/recovery-point-offset-checkpoint", checkpoint_text({{offset}}), false);
    return true;
}

bool log::truncate_to(int64_t offset, int64_t& new_end)
{
    new_end = m_end;
    if (m_offline || m_destroyed || in_flight() || !m_queued.empty() || m_room || offset < m_start)
        return false;
    if (offset >= m_end)
        return true;
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count() + m_opt.delete_delay_ms;
    // Whole segments from `offset` on let go (the first is kept, cut below), their descriptors closed after the delay.
    while (m_segs.size() > 1 && m_segs.back().base >= offset)
    {
        segment gone = std::move(m_segs.back());
        m_segs.pop_back();
        ::unlink(path_of(gone.base, ".log").c_str());
        ::unlink(path_of(gone.base, ".index").c_str());
        ::unlink(path_of(gone.base, ".timeindex").c_str());
        gone.base = -1;
        m_doomed.emplace_back(now, std::move(gone));
    }
    segment& s = m_segs.back();
    // The batch holding `offset` goes with what follows it, as Kafka's truncateTo cuts at the batch's start.
    uint64_t pos = 0, cut = s.size;
    int64_t end = s.base;
    char h[batch_header];
    while (pos + batch_header <= s.size &&
           ::pread(s.fd, h, batch_header, static_cast<off_t>(pos)) == static_cast<ssize_t>(batch_header))
    {
        batch_view b;
        if (!batch_view::parse_header(h, b))
            break;
        if (b.last_offset() >= offset)
        {
            cut = pos;
            break;
        }
        end = b.last_offset() + 1;
        pos += b.size();
        cut = pos;
    }
    if (::ftruncate(s.fd, static_cast<off_t>(cut)) != 0)
    {
        go_offline(path_of(s.base, ".log") + ": could not be cut to " + std::to_string(offset) + ": " + std::strerror(errno));
        return false;
    }
    ::unlink(path_of(s.base, ".index").c_str());
    ::unlink(path_of(s.base, ".timeindex").c_str());
    // Active again, its index rebuilt in memory from what is left.
    s.size = cut;
    s.sealed = false;
    s.ix = {};
    s.index_files_ok = false;
    s.since_index = 0;
    s.max_ts = s.first_ts = -1;
    for (uint64_t at = 0; at + batch_header <= cut &&
                          ::pread(s.fd, h, batch_header, static_cast<off_t>(at)) == static_cast<ssize_t>(batch_header);)
    {
        batch_view b;
        if (!batch_view::parse_header(h, b))
            break;
        index_batch(s, b, static_cast<uint32_t>(at));
        at += b.size();
    }
    m_end = std::max(end, s.base);
    m_written = std::min(m_written, m_end);
    m_synced = std::min(m_synced, m_end);
    if (m_durable > m_end)
    {
        m_durable = m_end;
        m_durable_seg = s.base;
        m_durable_pos = cut;
    }
    m_recent.clear();
    m_recent_from_base = false;
    for (auto& cur : m_cursor)
        cur = {};
    m_alloc = 0;
    // What waited on offsets now gone is told no.
    m_waiters.erase_if([&](auto& w) {
        if (w.first <= m_end)
            return false;
        w.second(false);
        return true;
    });
    m_epochs.truncate_from_end(m_end);
    write_file_atomic(m_dir + "/leader-epoch-checkpoint", m_epochs.text(), true);
    prune_snapshots(m_dir, m_end, 2);
    new_end = m_end;
    return true;
}

std::pair<int32_t, int64_t> log::end_offset_for_epoch(int32_t epoch) const
{
    return m_epochs.end_offset_for(epoch, m_end);
}

bool log::replace(int64_t base, const std::string& file, int64_t now_ms, std::string& why)
{
    segment* s = nullptr;
    for (auto& seg : m_segs)
        if (seg.base == base && seg.sealed)
            s = &seg;
    if (!s || m_destroyed || m_offline)
    {
        why = "no sealed segment of base " + std::to_string(base);
        return false;
    }
    const std::string path = path_of(base, ".log");
    ::unlink(path_of(base, ".index").c_str());
    ::unlink(path_of(base, ".timeindex").c_str());
    if (::rename(file.c_str(), path.c_str()) != 0)
    {
        why = file + " could not take the place of " + path + ": " + std::strerror(errno);
        return false;
    }
    const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0)
    {
        if (fd >= 0)
            ::close(fd);
        go_offline(path + " could not be opened after it was replaced: " + std::strerror(errno));
        return false;
    }
    segment old = *s;
    old.base = -1;
    m_doomed.emplace_back(now_ms + m_opt.delete_delay_ms, std::move(old));
    s->fd = fd;
    s->size = static_cast<uint64_t>(st.st_size);
    s->ix = {};
    s->index_files_ok = false;
    s->since_index = 0;
    s->max_ts = -1;
    s->max_ts_last = -1;
    if (!walk_sealed(*s, {}))
    {
        go_offline(path + ": the segment that replaced it does not read whole");
        return false;
    }
    if (!s->index_files_ok)
        finish_index(*s);
    if (s->index_files_ok || write_index_files(*s))
        s->ix.to_file();
    for (auto& cur : m_cursor)
        cur = {};
    return true;
}

namespace
{
struct async_read
{
    io_request req{};
    int fd{-1};
    std::string buf;
    std::function<void(read_status, std::string)> done;
};
}   // namespace

void log::read_async(int64_t offset, uint32_t max_bytes, std::function<void(read_status, std::string)> done)
{
    span sp;
    const read_status st = read(offset, max_bytes, sp);
    if (st != read_status::ok || sp.len == 0)
        return done(st, {});
    auto* r = new async_read;
    r->fd = ::dup(sp.fd);
    socketley::string_room(r->buf, sp.len);
    r->done = std::move(done);
    r->req.owner = &m_ring;
    r->req.buffer = reinterpret_cast<char*>(r);
    r->req.type = op_file_read;
    r->req.fd = r->fd;
    r->req.length = sp.len;
    if (r->fd < 0 || !m_ring.loop().submit_file_read(r->fd, r->buf.data(), sp.len, sp.pos, &r->req))
    {
        // No ring to take it: read here, as read() would have.
        const bool ok = r->fd >= 0 && ::pread(r->fd, r->buf.data(), sp.len, static_cast<off_t>(sp.pos)) ==
                                          static_cast<ssize_t>(sp.len);
        if (r->fd >= 0)
            ::close(r->fd);
        auto fn = std::move(r->done);
        std::string buf = std::move(r->buf);
        delete r;
        return fn(ok ? read_status::ok : read_status::offline, ok ? std::move(buf) : std::string());
    }
}

void ring_owner::read_done(char* p, int res)
{
    auto* r = reinterpret_cast<async_read*>(p);
    ::close(r->fd);
    const bool ok = res == static_cast<int>(r->buf.size());
    auto fn = std::move(r->done);
    std::string buf = ok ? std::move(r->buf) : std::string();
    delete r;
    fn(ok ? read_status::ok : read_status::offline, std::move(buf));
}

bool log::append_copy(std::string batch, int64_t now_ms, appended& out)
{
    const auto len = static_cast<uint32_t>(batch.size());
    return queue(nullptr, len, std::move(batch), {}, now_ms, 0, false, out);
}

bool log::queue(char* data, uint32_t len, std::string owned, std::shared_ptr<const void> keep, int64_t now_ms,
                int32_t epoch, bool append_time, appended& out, bool as_is)
{
    if (m_offline || m_destroyed)
        return false;
    pending p;
    p.owned = std::move(owned);
    p.data = data ? data : p.owned.data();
    p.len = len;
    p.keep = std::move(keep);
    batch_view b;
    const char* why = nullptr;
    if (!batch_view::parse(p.data, len, b, why) || b.size() != len)
        return false;
    // As another log wrote it: its own offsets, at or past the end (a compacted log's batches leave gaps), and its CRC
    // whole, since nothing here reseals it.
    if (as_is && (b.base_offset < m_end || !b.crc_ok(p.data)))
        return false;
    const int64_t base = as_is ? b.base_offset : m_end;

    segment* active = &m_segs.back();
    const bool too_big = active->size > 0 && active->size + len > m_opt.segment_bytes;
    const bool too_old = active->size > 0 && active->first_ts >= 0 && now_ms - active->first_ts >= m_opt.segment_ms;
    const bool too_far = base + b.last_offset_delta - active->base > INT32_MAX;
    // An index past what the active segment keeps in memory rolls it, as segment.index.bytes does in Kafka.
    const bool too_indexed = active->size > 0 && active->ix.memory_bytes() + time_entry_bytes >= m_opt.index_bytes_max;
    if (too_big || too_old || too_far || too_indexed)
    {
        std::string err;
        sealed_now(*active);
        if (!open_segment(base, err))
        {
            go_offline(err);
            return false;
        }
        active = &m_segs.back();
    }

    // The offsets and the epoch lie before the CRC, so only a stamped time reseals it.
    if (!as_is)
    {
        store_be64(p.data, m_end);
        store_be32(p.data + 12, epoch);
    }
    if (append_time && !as_is)
    {
        store_be16(p.data + 21, static_cast<int16_t>(b.attributes | attr::log_append_time));
        store_be64(p.data + 27, now_ms);
        store_be64(p.data + 35, now_ms);
        reseal(p.data, len);
        b.attributes = static_cast<int16_t>(b.attributes | attr::log_append_time);
        b.base_ts = b.max_ts = now_ms;
    }
    if (!as_is)
    {
        b.base_offset = m_end;
        b.leader_epoch = epoch;
    }
    // A batch of a newer epoch starts it here: kept for OffsetForLeaderEpoch and a follower's truncation.
    if (m_epochs.assign(b.leader_epoch, base))
        write_file_atomic(m_dir + "/leader-epoch-checkpoint", m_epochs.text(), true);

    p.fd = active->fd;
    p.pos = active->size;
    index_batch(*active, b, static_cast<uint32_t>(active->size));
    active->size += len;
    out.base = base;
    out.last = b.last_offset();
    out.seg = active->base;
    out.pos = p.pos;
    m_end = b.last_offset() + 1;
    p.end = m_end;
    m_recent.emplace_back(m_end, active->size);
    if (m_recent.size() > recent_max)
    {
        m_recent.pop_front();
        m_recent_from_base = false;
    }
    m_ring.note_append(p.len, now_ms);
    m_queued.push_back(std::move(p));
    m_ring.want_turn(this);
    return true;
}

bool log::needs_turn() const
{
    if (m_offline || m_destroyed || in_flight())
        return false;
    // Under `interval` a ring that syncs by syncfs keeps the log among its unsynced; one that does not visits it.
    return !m_queued.empty() ||
           (m_opt.sync == sync_policy::interval && m_written > m_synced && !m_ring.syncs_by_fs());
}

void log::when_durable(int64_t end, std::function<void(bool)> fn)
{
    if (m_offline || m_destroyed)
        return fn(false);
    if (end <= m_durable)
        return fn(true);
    m_waiters.emplace_back(end, std::move(fn));
}

void log::end_of_turn(int64_t now_ms)
{
    if (m_offline || m_destroyed || in_flight())
        return;
    const bool always = m_opt.sync == sync_policy::always;
    // Past the ring's bound of unwritten bytes, a log starts its writeback now, and one whose writeback runs waits.
    if (!always && m_ring.dirty_limit && m_ring.dirty_out > m_ring.dirty_limit && !m_queued.empty())
    {
        maybe_writeback();
        if (m_wb_busy)
        {
            ++m_ring.dirty_waits;
            return;
        }
    }
    const bool sync_due = m_opt.sync == sync_policy::interval && !m_ring.syncs_by_fs() && m_written > m_synced &&
                          now_ms - m_last_sync_ms >= m_opt.flush_ms;
    if (m_queued.empty() && !sync_due)
        return;
    const size_t n = std::min(m_queued.size(), chain_max);
    if (m_room && !m_queued.empty())
    {
        uint64_t end = 0;
        for (size_t i = 0; i < n; ++i)
            if (m_queued[i].fd == m_segs.back().fd)
                end = std::max(end, m_queued[i].pos + m_queued[i].len);
        if (waits_for_room(end))
            return;
    }
    auto f = m_spare_flight ? std::move(m_spare_flight) : std::make_unique<flight>();
    f->owner = this;
    f->writes.reserve(n);
    for (size_t i = 0; i < n; ++i)
        f->writes.push_back(std::move(m_queued[i]));
    m_queued.erase(m_queued.begin(), m_queued.begin() + static_cast<std::ptrdiff_t>(n));
    std::vector<int>& fds = m_sync_fds;
    fds.clear();
    if (always || sync_due)
    {
        for (const auto& w : f->writes)
            if (std::find(fds.begin(), fds.end(), w.fd) == fds.end())
                fds.push_back(w.fd);
        // An interval's sync covers what was written since the last one, a segment that rolled meanwhile included.
        if (sync_due)
            for (size_t i = m_segs.size() >= 2 ? m_segs.size() - 2 : 0; i < m_segs.size(); ++i)
                if (std::find(fds.begin(), fds.end(), m_segs[i].fd) == fds.end())
                    fds.push_back(m_segs[i].fd);
    }
    f->end = f->writes.empty() ? m_written : f->writes.back().end;
    event_loop& loop = m_ring.loop();
    // At most every write, every sync and a nop, whichever of them go to the ring.
    if (!loop.reserve_sqes(static_cast<unsigned>(f->writes.size() + fds.size() + 1)))
    {
        // Put back for the next turn, in order.
        for (size_t i = f->writes.size(); i-- > 0;)
            m_queued.insert(m_queued.begin(), std::move(f->writes[i]));
        return;
    }
    // A small append is written here while the ring's gate is open (shared/loop/inline_gate.h).
    size_t first_ring = 0;
    uint64_t small = 0;
    for (const auto& w : f->writes)
        small += w.len;
    inline_gate& gate = loop.disk_gate();
    if (small <= inline_gate::write_max && gate.open())
        for (; first_ring < f->writes.size(); ++first_ring)
        {
            pending& w = f->writes[first_ring];
            const uint64_t began = turn_clock::read_ns();
            const ssize_t r = ::pwrite(w.fd, w.data, w.len, static_cast<off_t>(w.pos));
            const int e = errno;
            if (gate.took(began, turn_clock::read_ns() - began))
                ++m_ring.slow_inline;
            if (r == static_cast<ssize_t>(w.len))
            {
                ++m_ring.inline_writes;
                continue;
            }
            if (r < 0 && e != EAGAIN && e != EINTR)
            {
                f->ok = false;
                f->why = std::string("write failed: ") + std::strerror(e);
                first_ring = f->writes.size();
                fds.clear();
                break;
            }
            // What was not written goes to the ring, from where this write stopped.
            if (r > 0)
            {
                w.data += r;
                w.pos += static_cast<uint64_t>(r);
                w.len -= static_cast<uint32_t>(r);
            }
            break;
        }
    const size_t ring_writes = f->writes.size() - first_ring;
    const bool nop = ring_writes == 0 && fds.empty();
    const size_t ops = ring_writes + fds.size() + (nop ? 1 : 0);
    f->reqs.resize(ops);
    f->remaining = static_cast<uint32_t>(ops);
    m_ring.ring_writes += ring_writes;
    size_t k = 0;
    for (size_t i = first_ring; i < f->writes.size(); ++i)
    {
        const pending& w = f->writes[i];
        io_request& r = f->reqs[k];
        r.owner = &m_ring;
        r.buffer = reinterpret_cast<char*>(f.get());
        r.type = op_file_write;
        r.length = w.len;
        ++k;
        loop.submit_file_write(w.fd, w.data, w.len, w.pos, &r, !fds.empty() && k < ops);
    }
    // Everything written here and nothing to sync: the flight ends through the ring all the same, on a later turn.
    if (nop)
    {
        io_request& r = f->reqs[k];
        r.owner = &m_ring;
        r.buffer = reinterpret_cast<char*>(f.get());
        r.type = op_nop;
        ++k;
        loop.submit_nop(&r);
    }
    for (const int fd : fds)
    {
        io_request& r = f->reqs[k];
        r.owner = &m_ring;
        r.buffer = reinterpret_cast<char*>(f.get());
        r.type = op_fsync;
        ++k;
        loop.submit_fsync(fd, true, &r, k < ops);
    }
    if (!fds.empty())
        m_last_sync_ms = now_ms;
    m_flight = std::move(f);
}

void log::on_cqe(flight* f, io_request* req, int res)
{
    if (f != m_flight.get())
        return;
    if (res < 0)
    {
        if (f->ok)
            f->why = std::string(req->type == op_fsync ? "fdatasync" : "write") + " failed: " + std::strerror(-res);
        f->ok = false;
    }
    else if (req->type == op_file_write && static_cast<uint32_t>(res) != req->length)
    {
        if (f->ok)
            f->why = "a short write of " + std::to_string(res) + " of " + std::to_string(req->length) + " bytes";
        f->ok = false;
    }
    else if (req->type == op_fsync)
        ++m_ring.fsyncs;
    if (--f->remaining == 0)
        flight_done(f);
}

// What a log writes before it has it written back, past the ring's bound or not.
static constexpr uint64_t writeback_piece = 4u << 20;

void log::maybe_writeback()
{
    if (m_wb_busy || !m_wb_pending || !m_ring.room_runner || m_offline || m_destroyed || m_segs.empty())
        return;
    const bool over = m_ring.dirty_limit && m_ring.dirty_out > m_ring.dirty_limit;
    if (m_wb_pending < writeback_piece && !over)
        return;
    // The active segment and the one before it, a segment that rolled since the last writeback included.
    std::vector<int> fds;
    for (size_t i = m_segs.size() >= 2 ? m_segs.size() - 2 : 0; i < m_segs.size(); ++i)
        if (m_segs[i].fd >= 0)
            if (const int fd = ::dup(m_segs[i].fd); fd >= 0)
                fds.push_back(fd);
    if (fds.empty())
        return;
    m_wb_busy = true;
    m_wb_pending = 0;
    const uint64_t covered = m_dirty;
    ++m_ring.writebacks;
    std::weak_ptr<bool> alive = m_alive;
    m_ring.room_runner(
        [fds] {
            for (const int fd : fds)
            {
                ::sync_file_range(fd, 0, 0, SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER);
                ::close(fd);
            }
        },
        [this, alive, covered] {
            const auto a = alive.lock();
            if (!a || !*a)
                return;
            // Everything written when it began is written back now (and what came after it, perhaps, counted next time).
            const uint64_t done = std::min(covered, m_dirty);
            m_dirty -= done;
            m_ring.dirty_out -= std::min(done, m_ring.dirty_out);
            m_wb_busy = false;
            maybe_writeback();
            if (needs_turn())
                m_ring.want_turn(this);
        });
}

void log::flight_done(flight* f)
{
    std::unique_ptr<flight> done = std::move(m_flight);
    if (m_destroyed)
    {
        destroy();
        return;
    }
    if (!done->ok)
    {
        ++m_ring.write_errors;
        go_offline(done->why);
        return;
    }
    const bool synced = !done->reqs.empty() && done->reqs.back().type == op_fsync;
    if (!done->writes.empty() && m_opt.sync != sync_policy::always && m_ring.dirty_limit && m_ring.room_runner)
    {
        uint64_t bytes = 0;
        for (const pending& w : done->writes)
            bytes += w.len;
        m_dirty += bytes;
        m_wb_pending += bytes;
        m_ring.dirty_out += bytes;
    }
    if (!done->writes.empty())
    {
        m_written = done->end;
        if (m_opt.sync == sync_policy::interval && m_ring.syncs_by_fs() && m_written > m_synced)
            m_ring.note_unsynced(this);
        const pending& last = done->writes.back();
        for (const auto& s : m_segs)
            if (s.fd == last.fd)
            {
                m_durable_seg = s.base;
                break;
            }
        m_durable_pos = last.pos + last.len;
        m_durable = done->end;
    }
    if (synced)
    {
        // The bytes this sync covered, its flight's writes (under always each flight syncs its own).
        uint64_t covered = 0;
        for (const pending& w : done->writes)
            covered += w.len;
        // Slow to rise, quick to fall: a light log's burst does not take its room of zeros away, and a log whose syncs
        // grow small again has zeros written ahead of it after a sync or two.
        m_sync_bytes_avg = !m_sync_bytes_avg           ? covered
                         : covered > m_sync_bytes_avg ? m_sync_bytes_avg + (covered - m_sync_bytes_avg) / 8
                                                      : (m_sync_bytes_avg + covered) / 2;
        m_synced = done->end;
    }
    (void)f;
    // What its writes kept alive goes now; the room of its vectors stays for the next flight.
    done->writes.clear();
    done->reqs.clear();
    done->remaining = 0;
    m_spare_flight = std::move(done);
    if (m_destroyed)
    {
        destroy();
        return;
    }
    maybe_writeback();
    plan_room();
    // What queued meanwhile goes in the next flight, and an interval's sync is still to come.
    if (needs_turn())
        m_ring.want_turn(this);
    answer_waiters();
}

// ─── the room of zeros ──────────────────────────────────────────────────────

// Far enough past the end that batches arriving while it is made land before it.
static constexpr uint64_t room_lead = 256u << 10;
// What the thread writes at a time, and so how long a stop waits for it at most.
static constexpr size_t room_chunk = 256u << 10;

uint64_t log::room_ahead() const
{
    if (m_segs.empty())
        return 0;
    const uint64_t zeroed = m_room ? std::max(m_alloc, m_room->zeroed.load(std::memory_order_relaxed)) : m_alloc;
    return zeroed > m_segs.back().size ? zeroed - m_segs.back().size : 0;
}

void log::plan_room()
{
    if (m_room || m_room_failed || !m_ring.room_runner || m_opt.room_bytes == 0 || m_opt.sync != sync_policy::always ||
        m_segs.empty() || m_offline || m_destroyed)
        return;
    // Syncs of large writes: writing the zeros would cost more than the allocation they spare, and allocating the
    // space instead (posix_fallocate) cost more still on btrfs, so such a log has no room and appends (measured: the
    // broker's CPU on batched 100 B and batched 16 KB acks=all both better without, the unbatched 16 KB tail the same).
    if (m_sync_bytes_avg > m_opt.room_sync_bytes_max)
        return;
    if (m_opt.room_rate_max && m_ring.sustained_rate() > m_opt.room_rate_max)
    {
        ++m_ring.rooms_skipped;
        return;
    }
    segment& s = m_segs.back();
    const uint64_t size = m_opt.room_bytes;
    if (s.sealed || s.size < m_opt.room_after || m_alloc >= m_opt.segment_bytes || m_alloc >= s.size + size / 2)
        return;
    auto r = std::make_shared<room>();
    r->base = s.base;
    r->from = std::max(m_alloc, (s.size + room_lead + 4095) / 4096 * 4096);
    r->to = std::min(r->from + size, std::max(m_opt.segment_bytes, r->from));
    if (r->to <= r->from)
        return;
    r->zeroed.store(r->from, std::memory_order_relaxed);
    r->fd = ::dup(s.fd);
    if (r->fd < 0)
    {
        m_room_failed = true;
        return;
    }
    m_room = r;
    ++m_ring.rooms;
    std::weak_ptr<bool> alive = m_alive;
    m_ring.room_runner(
        [r] {
            static const std::string zeros(room_chunk, '\0');
            bool wrote = true;
            uint64_t at = r->from;
            while (wrote && at < r->to && !r->stop.load(std::memory_order_relaxed))
            {
                const ssize_t n = ::pwrite(r->fd, zeros.data(), static_cast<size_t>(std::min<uint64_t>(room_chunk, r->to - at)),
                                           static_cast<off_t>(at));
                if (n < 0 && errno == EINTR)
                    continue;
                wrote = n > 0;
                if (wrote)
                {
                    at += static_cast<uint64_t>(n);
                    r->zeroed.store(at, std::memory_order_release);
                }
            }
            r->ok = wrote && at == r->to && ::fdatasync(r->fd) == 0;
            r->failed = !wrote || (at == r->to && !r->ok);
            ::close(r->fd);
            r->fd = -1;
        },
        [this, r, alive] {
            if (const auto a = alive.lock(); a && *a)
                room_done(r);
        });
}

void log::room_done(const std::shared_ptr<room>& r)
{
    if (m_room == r)
        m_room.reset();
    // A destroyed log's descriptors are closed, and their numbers may be another file's by now.
    if (m_destroyed)
        return;
    for (auto& s : m_segs)
        if (s.base == r->base)
        {
            if (!s.sealed && &s == &m_segs.back())
            {
                // Zeros a stopped room wrote are file it made, synced or not.
                const uint64_t made = r->ok ? r->to : r->zeroed.load(std::memory_order_relaxed);
                m_alloc = std::max(m_alloc, made);
                m_room_failed = r->failed;
            }
            else
                cut_room(s);
            break;
        }
    plan_room();
}

bool log::waits_for_room(uint64_t end)
{
    if (!m_room || m_room->base != m_segs.back().base ||
        !persist::records_reach_room(end, m_room->from, m_room->zeroed.load(std::memory_order_acquire), m_room->to))
        return false;
    // Batches never land where zeros are still to be written: the room stops, and they go once it has.
    m_room->stop.store(true, std::memory_order_relaxed);
    return true;
}

void log::cut_room(segment& s)
{
    // A room still writing into it is stopped, and the cut made when it is done.
    if (m_room && m_room->base == s.base)
    {
        m_room->stop.store(true, std::memory_order_relaxed);
        return;
    }
    if (s.fd < 0)
        return;
    struct stat st{};
    if (::fstat(s.fd, &st) == 0 && static_cast<uint64_t>(st.st_size) > s.size)
        if (::ftruncate(s.fd, static_cast<off_t>(s.size)) != 0) {}
}

void log::answer_waiters()
{
    if (m_waiters.empty() || m_waiters.front().first > m_durable)
        return;
    // Taken out first, so a callback that lets the log go leaves nothing here to read; one alone needs no vector.
    auto first = std::move(m_waiters.front().second);
    m_waiters.pop_front();
    if (m_waiters.empty() || m_waiters.front().first > m_durable)
    {
        first(true);
        return;
    }
    // Vectors the thread keeps, each taken for one answering, so a callback that answers another log takes its own.
    thread_local std::vector<std::vector<std::function<void(bool)>>> spare;
    std::vector<std::function<void(bool)>> ready;
    if (!spare.empty())
    {
        ready = std::move(spare.back());
        spare.pop_back();
    }
    ready.push_back(std::move(first));
    while (!m_waiters.empty() && m_waiters.front().first <= m_durable)
    {
        ready.push_back(std::move(m_waiters.front().second));
        m_waiters.pop_front();
    }
    for (auto& fn : ready)
        fn(true);
    ready.clear();
    if (spare.size() < 4)
        spare.push_back(std::move(ready));
}

void log::abandon()
{
    m_queued.clear();
    auto waiters = std::move(m_waiters);
    m_waiters.clear();
    for (auto& [end, fn] : waiters)
        fn(false);
}

void log::go_offline(const std::string& why)
{
    if (m_offline)
        return;
    m_offline = true;
    m_offline_why = why;
    // Said once, where an operator looks: a log that takes no more writes is not something to find in the stats only.
    LOG_ERROR(("segment log " + m_dir + " is offline: " + why).c_str());
    m_queued.clear();
    auto waiters = std::move(m_waiters);
    m_waiters.clear();
    for (auto& [end, fn] : waiters)
        fn(false);
}

// ─── reading ────────────────────────────────────────────────────────────────

size_t log::segment_of(int64_t offset) const
{
    auto it = std::upper_bound(m_segs.begin(), m_segs.end(), offset,
                               [](int64_t o, const segment& s) { return o < s.base; });
    return it == m_segs.begin() ? 0 : static_cast<size_t>(it - m_segs.begin()) - 1;
}

uint64_t log::readable(size_t i) const
{
    const segment& s = m_segs[i];
    if (s.base > m_durable_seg)
        return 0;
    if (s.base == m_durable_seg)
        return std::min(s.size, m_durable_pos);
    return s.size;
}

bool log::read_at(int fd, char* buf, size_t n, uint64_t pos)
{
    iovec v{buf, n};
    ssize_t r = ::preadv2(fd, &v, 1, static_cast<off_t>(pos), RWF_NOWAIT);
    if (r == static_cast<ssize_t>(n))
        return true;
    // Out of the page cache, or a file system that cannot be asked (tmpfs answers EOPNOTSUPP and is in memory anyway).
    if (r < 0 && errno == EAGAIN)
        ++m_cold_reads;
    r = ::pread(fd, buf, n, static_cast<off_t>(pos));
    return r == static_cast<ssize_t>(n);
}

read_status log::read(int64_t offset, uint32_t max_bytes, span& out)
{
    out = span{};
    if (m_offline || m_destroyed || m_segs.empty())
        return read_status::offline;
    if (offset < m_start || offset > m_durable)
        return read_status::out_of_range;
    out.first = offset;
    if (offset == m_durable)
    {
        out.next = offset;
        return read_status::ok;
    }
    size_t si = segment_of(offset);
    uint64_t pos = 0;
    bool found = false;
    for (const auto& [next, where] : m_cursor)
        if (next == offset && where.second > 0)
        {
            for (size_t i = 0; i < m_segs.size(); ++i)
                if (m_segs[i].base == where.first)
                {
                    si = i;
                    pos = where.second;
                    found = pos < m_segs[i].size || i + 1 == m_segs.size();
                    if (pos >= m_segs[i].size && i + 1 < m_segs.size())
                    {
                        si = i + 1;
                        pos = 0;
                        found = true;
                    }
                    break;
                }
            break;
        }
    if (!found && si + 1 == m_segs.size() && !m_recent.empty())
    {
        // The batch holding `offset` starts where the last batch ending at or before it ended.
        auto it = std::upper_bound(m_recent.begin(), m_recent.end(), offset,
                                   [](int64_t o, const std::pair<int64_t, uint64_t>& e) { return o < e.first; });
        if (it != m_recent.begin())
        {
            pos = std::prev(it)->second;
            found = true;
        }
        else if (m_recent_from_base)
        {
            pos = 0;
            found = true;
        }
    }
    char h[27];
    batch_view b;
    for (;;)
    {
        segment& s = m_segs[si];
        const uint64_t limit = readable(si);
        if (!found)
        {
            pos = s.ix.position_for(static_cast<uint32_t>(std::max<int64_t>(0, offset - s.base)), m_ring.pages,
                                    index_path(s));
        }
        // Forward over the batch headers to the one holding `offset`.
        bool here = false;
        while (pos + batch_prefix <= limit)
        {
            if (!read_at(s.fd, h, sizeof h, pos))
                return read_status::offline;
            const int64_t base = load_be64(h);
            const int32_t len = load_be32(h + 8);
            const int32_t delta = load_be32(h + 23);
            if (len <= 0)
                return read_status::offline;
            if (base + delta >= offset)
            {
                here = true;
                b.base_offset = base;
                b.length = len;
                break;
            }
            pos += batch_prefix + static_cast<uint64_t>(len);
        }
        if (here)
        {
            const uint64_t first = batch_prefix + static_cast<uint64_t>(b.length);
            const uint64_t want = std::max<uint64_t>(max_bytes, first);
            uint64_t len = std::min(limit - pos, want);
            int64_t next = -1;
            if (pos + len == limit)
                next = si + 1 < m_segs.size() && s.base != m_durable_seg ? m_segs[si + 1].base : m_durable;
            else if (si + 1 == m_segs.size() && !m_recent.empty())
            {
                // Cut at the last whole batch it reaches, so the reader's next offset is known.
                auto it = std::upper_bound(m_recent.begin(), m_recent.end(), pos + len,
                                           [](uint64_t p, const std::pair<int64_t, uint64_t>& e) { return p < e.second; });
                if (it != m_recent.begin() && std::prev(it)->second > pos && std::prev(it)->second >= pos + first)
                {
                    len = std::prev(it)->second - pos;
                    next = std::prev(it)->first;
                }
            }
            out.fd = s.fd;
            out.pos = pos;
            out.len = static_cast<uint32_t>(len);
            out.next = next;
            out.seg = s.base;
            if (next >= 0)
            {
                m_cursor[m_cursor_next] = {next, {s.base, pos + len}};
                m_cursor_next = (m_cursor_next + 1) % 8;
            }
            return read_status::ok;
        }
        // Past this segment's batches: the offset lies in a later one.
        if (si + 1 >= m_segs.size() || m_segs[si + 1].base > m_durable)
        {
            out.next = m_durable;
            return read_status::ok;
        }
        ++si;
        pos = 0;
        found = true;
    }
}

void log::replay(const std::function<void(const char* batch, const batch_view&)>& fn)
{
    std::string buf;
    for (const auto& s : m_segs)
    {
        buf.resize(s.size);
        if (s.size && ::pread(s.fd, buf.data(), s.size, 0) != static_cast<ssize_t>(s.size))
            continue;
        size_t at = 0;
        while (at + batch_header <= buf.size())
        {
            batch_view b;
            const char* why = nullptr;
            if (!batch_view::parse(buf.data() + at, buf.size() - at, b, why))
                break;
            if (b.last_offset() >= m_start)
                fn(buf.data() + at, b);
            at += b.size();
        }
    }
}

int64_t log::offset_for_time(int64_t ts)
{
    for (size_t si = 0; si < m_segs.size(); ++si)
    {
        segment& s = m_segs[si];
        if (s.max_ts < ts)
            continue;
        uint64_t pos = 0;
        uint32_t rel = 0;
        if (s.ix.before_time(ts, m_ring.pages, tindex_path(s), rel))
            pos = s.ix.position_for(rel, m_ring.pages, index_path(s));
        const uint64_t limit = readable(si);
        char h[43];
        while (pos + batch_prefix <= limit)
        {
            if (!read_at(s.fd, h, sizeof h, pos))
                break;
            const int64_t base = load_be64(h);
            const int32_t len = load_be32(h + 8);
            if (len <= 0)
                break;
            if (load_be64(h + 35) >= ts)
                return std::max(base, m_start);
            pos += batch_prefix + static_cast<uint64_t>(len);
        }
    }
    return m_durable;
}

std::pair<int64_t, int64_t> log::max_timestamp() const
{
    int64_t best = -1, off = -1;
    // A segment's highest timestamp and its batch's last offset are kept as it is written; a sealed one read back has
    // them from its time index. The active segment of a small log has no time-index entry yet, and asked only by
    // the index it answered -1 (ListOffsets' max timestamp, KIP-734).
    for (const auto& s : m_segs)
        if (s.max_ts > best && (s.max_ts_last >= 0 || s.ix.has_time()))
        {
            best = s.max_ts;
            off = s.max_ts_last >= 0 ? s.max_ts_last : s.base + s.ix.last_time().second;
        }
    return {best, off};
}

uint64_t log::bytes() const
{
    uint64_t n = 0;
    for (const auto& s : m_segs)
        n += s.size;
    return n;
}

// ─── compaction ─────────────────────────────────────────────────────────────

compaction::~compaction()
{
    for (auto& s : sealed)
        if (s.fd >= 0)
            ::close(s.fd);
    if (active.fd >= 0)
        ::close(active.fd);
}

std::unique_ptr<compaction> log::plan_compaction(int64_t now_ms, int64_t delete_retention_ms, int64_t min_lag_ms) const
{
    if (m_offline || m_destroyed || m_segs.size() < 2)
        return nullptr;
    auto c = std::make_unique<compaction>();
    c->dir = m_dir;
    c->index_interval = m_opt.index_interval;
    c->tombstone_horizon_ms = now_ms - std::max<int64_t>(0, delete_retention_ms);
    // Every sealed segment below the durable end, each through a descriptor of the plan's own.
    for (size_t i = 0; i + 1 < m_segs.size(); ++i)
    {
        const segment& s = m_segs[i];
        if (s.base >= m_durable_seg || (min_lag_ms > 0 && s.max_ts > now_ms - min_lag_ms))
            break;
        // An empty segment has nothing to read or clean.
        if (s.size == 0)
            continue;
        c->sealed.push_back({s.base, ::dup(s.fd), s.size, m_segs[i + 1].base});
        c->bytes_before += s.size;
    }
    if (c->sealed.empty())
        return nullptr;
    const size_t last = segment_of(m_durable > 0 ? m_durable - 1 : 0);
    c->active = {m_segs[last].base, ::dup(m_segs[last].fd), readable(last), INT64_MAX};
    for (const auto& s : c->sealed)
        if (s.fd < 0)
            return nullptr;
    return c;
}

namespace
{
// Every batch of `fd` up to `size`, read whole: fn(p, view) for each.
template <class F>
bool each_batch(int fd, uint64_t size, F&& fn)
{
    std::string buf(size, '\0');
    if (size && ::pread(fd, buf.data(), size, 0) != static_cast<ssize_t>(size))
        return false;
    size_t at = 0;
    while (at + batch_header <= buf.size())
    {
        batch_view b;
        const char* why = nullptr;
        if (!batch_view::parse(buf.data() + at, buf.size() - at, b, why))
            return false;
        fn(buf.data() + at, b);
        at += b.size();
    }
    return true;
}

}   // namespace

void compaction::run()
{
    // The newest offset of every key, over the sealed segments and what of the active one was durable, by the key's
    // 128-bit keyed hash, so a pass holds 24 bytes a key however long the keys a client chose.
    struct by_hash
    {
        size_t operator()(const socketley::nh128& h) const noexcept { return static_cast<size_t>(h.lo); }
    };
    std::unordered_map<socketley::nh128, int64_t, by_hash> newest;
    uint64_t key_bytes = 0;
    bool over = false;
    std::string opened;
    // The aborted transactions by producer, so a record is looked up among its own producer's few.
    std::unordered_map<int64_t, std::vector<std::pair<int64_t, int64_t>>> aborted_of;
    for (const auto& a : aborted)
        aborted_of[a.producer_id].emplace_back(a.first, a.last);
    const auto was_aborted = [&](const batch_view& b, int64_t offset) {
        if (!b.transactional() || aborted_of.empty())
            return false;
        const auto it = aborted_of.find(b.producer_id);
        return it != aborted_of.end() && std::any_of(it->second.begin(), it->second.end(), [&](const auto& r) {
                   return offset >= r.first && offset <= r.second;
               });
    };
    const auto note = [&](const char* p, const batch_view& b) {
        // A batch that does not open gives no key to the table and is kept whole below.
        std::string_view records;
        const char* bad = nullptr;
        if (b.control() || !open_records(p, b, opened, records, bad))
            return;
        for_each_record(p, b, [&](const record_view& r) {
            // A record of a transaction that is open or was aborted is no key's newest (Kafka's cleaner likewise).
            if (r.key_null || r.offset >= stable_end || was_aborted(b, r.offset))
                return;
            auto [it, fresh] = newest.try_emplace(socketley::nh_hash128(r.key), r.offset);
            if (fresh)
                key_bytes += 64;
            else if (r.offset > it->second)
                it->second = r.offset;
            over = over || key_bytes > key_budget;
        }, records);
    };
    for (const auto& s : sealed)
        if (!each_batch(s.fd, s.size, note))
        {
            why = "a sealed segment does not read";
            return;
        }
    if (active.fd >= 0 && !each_batch(active.fd, active.size, note))
    {
        why = "the active segment does not read";
        return;
    }
    if (over)
    {
        why = "more keys than the compaction's memory holds";
        return;
    }
    // Cleaned up to the first segment an open transaction reaches into, as Kafka stops at the first unstable offset.
    size_t clean = 0;
    while (clean < sealed.size() && sealed[clean].next <= stable_end)
        ++clean;
    for (size_t i = clean; i < sealed.size(); ++i)
    {
        if (sealed[i].fd >= 0)
            ::close(sealed[i].fd);
        bytes_before -= sealed[i].size;
    }
    sealed.resize(clean);
    for (const auto& s : sealed)
    {
        output o;
        o.base = s.base;
        o.old_size = s.size;
        std::string file;
        uint64_t since_index = 0;
        bool dropped = false;
        const auto add = [&](const char* p, uint32_t len, const batch_view& b) {
            // The indexes by Kafka's rule, as index_batch keeps them.
            const auto pos = static_cast<uint32_t>(file.size());
            if (b.max_ts > o.max_ts)
            {
                o.max_ts = b.max_ts;
                o.max_ts_last = b.last_offset();
            }
            if (since_index > index_interval)
            {
                o.index.emplace_back(static_cast<uint32_t>(b.last_offset() - s.base), pos);
                time_entry_if_newer(o.tindex, s.base, o.max_ts, o.max_ts_last);
                since_index = 0;
            }
            since_index += len;
            file.append(p, len);
        };
        const bool read = each_batch(s.fd, s.size, [&](const char* p, const batch_view& b) {
            // What cannot be read record by record is kept whole: a control batch, one that does not open.
            std::string_view batch_records;
            const char* bad = nullptr;
            if (b.control() || !open_records(p, b, opened, batch_records, bad))
                return add(p, b.size(), b);
            std::string records;
            int32_t kept = 0, total = 0;
            size_t at = 0;
            for_each_record(p, b, [&](const record_view& r) {
                // Each record's bytes, walked again alongside the views, so a kept one is copied as it was.
                record_reader rr(batch_records.data(), batch_records.size());
                rr.seek(at);
                const int32_t len = rr.varint();
                const size_t end = rr.pos() + static_cast<size_t>(len);
                const bool newest_of_key = r.key_null || newest[socketley::nh_hash128(r.key)] == r.offset;
                const bool live_tombstone = !r.value_null || b.max_ts >= tombstone_horizon_ms;
                if (newest_of_key && live_tombstone && !was_aborted(b, r.offset))
                {
                    records.append(batch_records.data() + at, end - at);
                    ++kept;
                }
                ++total;
                at = end;
            }, batch_records);
            if (kept == total)
                return add(p, b.size(), b);
            dropped = true;
            if (kept == 0)
                return;
            // The batch again with the records kept, its base offset, last offset delta and producer as they were,
            // packed again in its codec (zstd, which has no writer here, as lz4).
            std::string nb(p, batch_header);
            codec c = b.compression();
            std::string packed;
            const bool repack = c != codec::none && compress_records(c, records, packed);
            nb[22] = static_cast<char>((static_cast<uint8_t>(nb[22]) & ~attr::codec_mask) |
                                       (repack ? static_cast<uint8_t>(c) : 0));
            nb += repack ? packed : records;
            store_be32(nb.data() + 8, static_cast<int32_t>(nb.size() - batch_prefix));
            store_be32(nb.data() + 57, kept);
            reseal(nb.data(), static_cast<uint32_t>(nb.size()));
            batch_view v = b;
            v.length = static_cast<int32_t>(nb.size() - batch_prefix);
            add(nb.data(), static_cast<uint32_t>(nb.size()), v);
        });
        if (!read)
        {
            why = "a sealed segment does not read";
            return;
        }
        // A segment that lost no record stays as it is: no file is written or synced for it.
        if (!dropped)
        {
            bytes_after += s.size;
            continue;
        }
        char name[40];
        std::snprintf(name, sizeof name, "%020" PRId64 ".log.cleaned", s.base);
        const std::string path = dir + "/" + name;
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0 || !write_all(fd, file) || ::fdatasync(fd) != 0)
        {
            if (fd >= 0)
                ::close(fd);
            ::unlink(path.c_str());
            why = path + ": " + std::strerror(errno);
            return;
        }
        ::close(fd);
        // Sealed as it was: the highest timestamp once more (Kafka's at a roll).
        time_entry_if_newer(o.tindex, s.base, o.max_ts, o.max_ts_last);
        o.size = file.size();
        bytes_after += o.size;
        out.push_back(std::move(o));
        throttle(s.size + o.size);
    }
    ok = true;
}

void compaction::throttle(uint64_t bytes)
{
    if (io_bytes_per_sec == 0)
        return;
    if (m_began.time_since_epoch().count() == 0)
        m_began = std::chrono::steady_clock::now();
    m_io += bytes;
    // As far behind the clock as the bytes say it should be: the cleaner thread sleeps the difference.
    const auto due = m_began + std::chrono::microseconds(m_io * 1000000 / io_bytes_per_sec);
    const auto now = std::chrono::steady_clock::now();
    if (due > now)
        std::this_thread::sleep_for(due - now);
}

bool log::apply_compaction(compaction& c, int64_t now_ms)
{
    bool any = false;
    for (auto& o : c.out)
    {
        char name[40];
        std::snprintf(name, sizeof name, "%020" PRId64 ".log.cleaned", o.base);
        const std::string cleaned = m_dir + "/" + name;
        segment* s = nullptr;
        for (auto& seg : m_segs)
            if (seg.base == o.base)
                s = &seg;
        // A segment let go meanwhile, or one that changed, keeps what it is.
        if (!c.ok || !s || s->size != o.old_size || m_destroyed || o.size == o.old_size)
        {
            ::unlink(cleaned.c_str());
            continue;
        }
        const std::string path = path_of(o.base, ".log");
        // A cleaned file is whole and synced; named .swap it is one a start puts in the segment's place, so a crash
        // between here and the rename below leaves either segment, never neither.
        const std::string swap = path + ".swap";
        if (::rename(cleaned.c_str(), swap.c_str()) != 0)
        {
            ::unlink(cleaned.c_str());
            continue;
        }
        // The old indexes go first, so a crash before the new ones are written leaves none to mislead a start.
        ::unlink(path_of(o.base, ".index").c_str());
        ::unlink(path_of(o.base, ".timeindex").c_str());
        if (::rename(swap.c_str(), path.c_str()) != 0)
        {
            ::unlink(swap.c_str());
            continue;
        }
        const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0)
        {
            go_offline(path + " could not be opened after its compaction: " + std::strerror(errno));
            return any;
        }
        // The descriptor a send may still be reading from is closed only after the delay, its file already replaced.
        segment old = *s;
        old.base = -1;
        m_doomed.emplace_back(now_ms + m_opt.delete_delay_ms, std::move(old));
        s->fd = fd;
        s->size = o.size;
        s->max_ts = o.max_ts;
        s->ix = {};
        s->ix.index = std::move(o.index);
        s->ix.tindex = std::move(o.tindex);
        if (seal(*s))
            s->ix.to_file();
        any = true;
    }
    // An empty sealed segment goes, the first kept so the log starts where it did, its descriptor after the delay.
    for (size_t i = 1; c.drop_empty && i + 1 < m_segs.size();)
    {
        segment& s = m_segs[i];
        if (s.size != 0 || !s.sealed || s.base >= m_durable_seg)
        {
            ++i;
            continue;
        }
        m_ring.unlink_later(path_of(s.base, ".index"));
        m_ring.unlink_later(path_of(s.base, ".timeindex"));
        m_ring.unlink_later(path_of(s.base, ".log"));
        segment gone = std::move(s);
        gone.base = -1;
        m_doomed.emplace_back(now_ms + m_opt.delete_delay_ms, std::move(gone));
        m_segs.erase(m_segs.begin() + static_cast<std::ptrdiff_t>(i));
        any = true;
    }
    if (any)
    {
        for (auto& cur : m_cursor)
            cur = {};
        // What this pass covered is clean: every sealed segment it took, up to the next one's base.
        if (!c.sealed.empty())
        {
            int64_t to = c.sealed.back().base;
            for (size_t i = 0; i + 1 < m_segs.size(); ++i)
                if (m_segs[i].base == c.sealed.back().base)
                    to = m_segs[i + 1].base;
            set_cleaned_to(to);
        }
    }
    return any;
}

// ─── retention ──────────────────────────────────────────────────────────────

bool log::retain_due(int64_t now_ms) const
{
    for (const auto& d : m_doomed)
        if (d.first <= now_ms)
            return true;
    if (m_offline || m_destroyed || m_segs.size() < 2)
        return false;
    const segment& f = m_segs.front();
    if (m_opt.retention_ms >= 0 && f.max_ts >= 0 && f.max_ts < now_ms - m_opt.retention_ms)
        return true;
    if (m_opt.retention_bytes >= 0 && bytes() - f.size >= static_cast<uint64_t>(m_opt.retention_bytes))
        return true;
    return m_segs[1].base <= m_start;
}

void log::reap_doomed(int64_t now_ms)
{
    for (auto it = m_doomed.begin(); it != m_doomed.end();)
    {
        if (it->first > now_ms)
        {
            ++it;
            continue;
        }
        if (it->second.fd >= 0)
            ::close(it->second.fd);
        // A descriptor kept for a compacted segment (base -1) has no file left to remove.
        if (it->second.base >= 0)
            m_ring.unlink_later(path_of(it->second.base, ".log") + ".deleted");
        it = m_doomed.erase(it);
    }
}

int64_t log::doomed_due() const
{
    int64_t due = INT64_MAX;
    for (const auto& d : m_doomed)
        due = std::min(due, d.first);
    return due;
}

void log::retain(int64_t now_ms)
{
    reap_doomed(now_ms);
    if (m_offline || m_destroyed)
        return;
    std::vector<retention_facts> facts;
    facts.reserve(m_segs.size());
    for (const auto& s : m_segs)
        facts.push_back({s.base, s.size, s.max_ts});
    size_t n = segments_to_let_go(facts, m_start, m_durable_seg, now_ms, m_opt.retention_ms, m_opt.retention_bytes);
    // A segment not yet in the tier stays, whatever its age.
    while (n > 0 && m_segs[n].base > m_retain_limit)
        --n;
    for (size_t i = 0; i < n; ++i)
    {
        segment& s = m_segs.front();
        const int64_t next_base = m_segs[1].base;
        // Renamed now and unlinked later, so a send still reading its descriptor finishes.
        const std::string path = path_of(s.base, ".log");
        if (::rename(path.c_str(), (path + ".deleted").c_str()) != 0) {}
        m_ring.unlink_later(path_of(s.base, ".index"));
        m_ring.unlink_later(path_of(s.base, ".timeindex"));
        for (auto& c : m_cursor)
            if (c.second.first == s.base)
                c = {};
        m_doomed.emplace_back(now_ms + m_opt.delete_delay_ms, std::move(s));
        m_segs.erase(m_segs.begin());
        if (m_start < next_base)
            m_start = next_base;
    }
    if (n)
    {
        const auto before = m_epochs.entries().size();
        m_epochs.truncate_from_start(m_start);
        if (m_epochs.entries().size() != before)
            write_file_atomic(m_dir + "/leader-epoch-checkpoint", m_epochs.text(), true);
    }
}

void log::set_cleaned_to(int64_t offset)
{
    m_cleaned_to = offset;
    // Kept across a restart (Kafka's cleaner-offset-checkpoint), so a start does not count the whole log dirty.
    const std::string path = m_dir + "/cleaned-to";
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    const bool ok = write_all(fd, std::to_string(offset) + "\n");
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0)
        ::unlink(tmp.c_str());
}

double log::dirty_ratio() const
{
    uint64_t clean = 0, dirty = 0;
    for (size_t i = 0; i + 1 < m_segs.size(); ++i)
    {
        const segment& s = m_segs[i];
        if (s.base >= m_durable_seg)
            break;
        (s.base >= m_cleaned_to ? dirty : clean) += s.size;
    }
    return clean + dirty == 0 ? 0.0 : static_cast<double>(dirty) / static_cast<double>(clean + dirty);
}

bool log::delete_before(int64_t offset)
{
    if (offset < 0 || offset > m_durable)
        return false;
    if (offset <= m_start)
        return true;
    m_start = offset;
    const std::string path = m_dir + "/log-start-offset";
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0)
    {
        const bool ok = write_all(fd, std::to_string(offset) + "\n") && ::fdatasync(fd) == 0;
        ::close(fd);
        if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0)
            ::unlink(tmp.c_str());
    }
    return true;
}

void log::destroy()
{
    m_destroyed = true;
    m_ring.dirty_out -= std::min(m_dirty, m_ring.dirty_out);
    m_dirty = 0;
    if (m_room)
        m_room->stop.store(true, std::memory_order_relaxed);
    m_queued.clear();
    // The descriptors a chain still writes through are closed once it has answered.
    if (in_flight())
        return;
    for (auto& s : m_segs)
    {
        if (s.fd >= 0)
            ::close(s.fd);
        s.fd = -1;
    }
    for (auto& [at, s] : m_doomed)
        if (s.fd >= 0)
        {
            ::close(s.fd);
            s.fd = -1;
        }
    m_segs.clear();
    m_doomed.clear();
    if (DIR* d = ::opendir(m_dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
            if (std::strcmp(e->d_name, ".") != 0 && std::strcmp(e->d_name, "..") != 0)
                ::unlink((m_dir + "/" + e->d_name).c_str());
        ::closedir(d);
    }
    ::rmdir(m_dir.c_str());
    auto waiters = std::move(m_waiters);
    m_waiters.clear();
    for (auto& [end, fn] : waiters)
        fn(false);
}

void log::checkpoint()
{
    if (m_segs.empty() || m_destroyed || m_offline)
        return;
    write_index_files(m_segs.back());
    // Below the durable end every byte was synced under `always`; under the others a recovery point would claim more.
    if (m_opt.sync == sync_policy::always)
        set_recovery_point(m_durable);
}

void log::close_clean()
{
    if (!m_segs.empty() && !m_destroyed)
    {
        segment& s = m_segs.back();
        struct stat before{}, after{};
        const bool room = m_room && m_room->base == s.base;
        const bool sized = s.fd >= 0 && ::fstat(s.fd, &before) == 0;
        seal(s);
        // A sync only where one is owed, records past the last one or the room ahead cut off: a stop of a node of
        // many idle partitions synced each twice, seconds on a busy disk while the node was leaving its cluster.
        const bool owed = m_synced < m_end || room || !sized || ::fstat(s.fd, &after) != 0 ||
                          after.st_size != before.st_size;
        // Everything on the disk, then said so: the next start trusts the active segment and reads nothing again.
        if (s.fd >= 0 && (!owed || ::fdatasync(s.fd) == 0))
        {
            m_recovery_point = -1;
            set_recovery_point(m_end);
            // Written after the records are on the disk, so it needs no sync of its own: lost, the next start reads.
            write_file_atomic(m_dir + "/.clean", "", false);
        }
    }
    if (!m_segs.empty())
        m_segs.back().sealed = false;
}

}   // namespace socketley::seglog
