#include "db_wal.h"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../../shared/loop/file_io.h"
#include "../../shared/persist/record_frames.h"

namespace socketley::sql::db
{

namespace
{

// What a segment's header names as its writer, so a file of another kind at the name is refused.
constexpr std::string_view owner = "socketley sql wal 1";

// The segments in `dir` by the LSN they begin at, oldest first.
std::vector<uint64_t> segments(const std::string& dir)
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
    for (size_t i = 0; i < segs.size(); ++i)
    {
        // A segment begins where the one before it ended; one that does not leaves a gap no replay can bridge.
        if (segs[i] != end && !(i == 0 && segs[i] <= from))
        {
            why = dir + "/" + segment_name(segs[i]) + " begins at " + std::to_string(segs[i]) + " where the log before " +
                  "it ended at " + std::to_string(end);
            return false;
        }
        uint64_t at = segs[i];
        mutation_journal::replay_stats st;
        const std::string path = dir + "/" + segment_name(segs[i]);
        const bool ok = mutation_journal::replay(
            path,
            [&](std::string_view rec) {
                at += persist::frame_head + rec.size();
                if (at > from)
                    apply(at, rec);
            },
            st);
        if (!ok)
        {
            why = st.damaged ? mutation_journal::damage_text(path, st.damaged_at) : path + " could not be read";
            return false;
        }
        // Only the newest segment may end torn: a cut older one lost records a later one builds on.
        if ((st.dropped_bytes || st.hole) && i + 1 < segs.size())
        {
            why = path + " ends torn but a later segment follows it";
            return false;
        }
        end = at;
    }
    if (end < from)
        end = from;
    return true;
}

bool wal::open_segment(uint64_t start, std::string& why)
{
    const std::string path = m_dir + "/" + segment_name(start);
    if (!m_journal.open_append(path, owner))
    {
        why = path + ": " + (m_journal.refusal().empty() ? std::string(std::strerror(errno)) : m_journal.refusal());
        return false;
    }
    m_start = start;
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
    if (!open_segment(segs.empty() ? end : segs.back(), why))
        return false;
    m_end = m_flushed = m_durable = end;
    m_broken = false;
    ++m_gen;
    return true;
}

void wal::close()
{
    if (m_journal.is_open())
        m_journal.close();
    m_sync.reset();
    ++m_gen;
}

uint64_t wal::append(std::string_view bundle, std::string& why)
{
    if (m_broken || !m_journal.is_open())
    {
        why = "the log takes no more after the disk refused it";
        return 0;
    }
    const uint64_t before = m_journal.bytes();
    m_journal.append(bundle);
    if (!m_journal.flush())
    {
        if (!m_journal.rewind(before))
            m_broken = true;
        why = std::string("the log could not be written: ") + std::strerror(errno);
        return 0;
    }
    m_end += persist::frame_head + bundle.size();
    m_flushed = m_end;
    m_sync.changed();
    if (!m_io && !m_lazy)
    {
        const bool ok = ::fdatasync(m_journal.fd()) == 0;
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
        const bool ok = ::fdatasync(m_journal.fd()) == 0;
        if (ok)
            m_durable = std::max(m_durable, upto);
        else
            m_broken = true;
        done(ok);
        return;
    }
    if (!m_io->sync(m_journal.fd(), true, [this, upto, gen, done](int64_t res) {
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
        const bool ok = ::fdatasync(m_journal.fd()) == 0;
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
    // What the old segment holds is synced before the new one begins, so only the newest can end torn.
    if (m_journal.is_open() && ::fdatasync(m_journal.fd()) != 0)
    {
        m_broken = true;
        why = std::string("the log could not be synced: ") + std::strerror(errno);
        return false;
    }
    m_durable = m_end;
    m_journal.close();
    ++m_gen;
    // Every change so far is on the disk now: its waiters are answered so, not failed.
    m_sync.ran(true);
    return open_segment(m_end, why);
}

void wal::drop_before(uint64_t lsn)
{
    const std::vector<uint64_t> segs = segments(m_dir);
    // A segment is wholly before `lsn` when the next one begins at or before it.
    for (size_t i = 0; i + 1 < segs.size(); ++i)
        if (segs[i + 1] <= lsn && segs[i] != m_start)
            if (::unlink((m_dir + "/" + segment_name(segs[i])).c_str()) != 0) {}
}

}   // namespace socketley::sql::db
