#include "durable_journal.h"

#include <algorithm>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../loop/event_loop.h"
#include "../loop/file_io.h"
#include "replaced_file.h"

namespace socketley
{

namespace
{

// A rename kept by syncing the directory that holds it.
void sync_dir(const std::string& dir)
{
    if (const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dfd >= 0)
    {
        if (::fsync(dfd) != 0) {}
        ::close(dfd);
    }
}

}   // namespace

struct durable_journal::compaction
{
    uint64_t gen{0};
    // The snapshot walked a piece a completion, each as it is then, which the tail replayed over it leaves as it is.
    bool more{true};
    std::string text;
    uint64_t at{0};
    uint64_t written{0};
    int fd{-1};
    int dir{-1};
    size_t tail_in{0};
    mutation_journal fresh;
};

durable_journal::~durable_journal()
{
    close();
}

void durable_journal::configure(std::string dir, std::string journal, std::string snapshot, std::string owner,
                                uint64_t compact_after, snapshot_source source)
{
    m_dir = std::move(dir);
    m_journal_name = std::move(journal);
    m_snapshot_name = std::move(snapshot);
    m_owner = std::move(owner);
    m_compact_after = compact_after;
    m_source = std::move(source);
}

bool durable_journal::open(uint64_t records, std::string& why)
{
    if (!m_journal.open_append(journal_path(), m_owner))
    {
        why = m_journal.refusal().empty() ? journal_path() + " cannot be opened for writing" : m_journal.refusal();
        return false;
    }
    m_records = records;
    note_journal();
    if (m_compact_after && m_records >= m_compact_after && !compact(why))
        return false;
    return true;
}

void durable_journal::note_journal()
{
    struct stat st{};
    if (m_journal.fd() >= 0 && ::fstat(m_journal.fd(), &st) == 0)
    {
        m_journal_id = static_cast<uint64_t>(st.st_ino);
        m_journal_end = static_cast<uint64_t>(st.st_size);
    }
}

void durable_journal::close()
{
    ++m_gen;
    auto waiting = std::move(m_waiting);
    m_waiting.clear();
    for (auto& [seq, then] : waiting)
        then(false);
    if (m_loop && m_syncing)
        m_loop->close_fd(m_journal.release());
    m_journal.close();
    if (m_compacting && m_source.end)
        m_source.end();
    m_syncing = false;
    m_committed = m_synced = m_syncing_upto = m_synced_old = m_compact_from = 0;
    m_broken = false;
    m_compacting = false;
    m_tail.clear();
    m_compact_ready.reset();
    m_records = 0;
    m_journal_id = 0;
    m_journal_end = 0;
}

bool durable_journal::commit_many(const std::vector<std::string>& records, const std::function<void()>& apply,
                                  std::string& why)
{
    if (!m_journal.is_open())
    {
        why = "the journal is not open";
        return false;
    }
    if (m_broken)
    {
        why = "the disk refused a change, so nothing more is taken until a restart";
        return false;
    }
    const uint64_t before = m_journal.written();
    for (const auto& r : records)
        m_journal.append(r);
    if (!m_journal.flush())
    {
        // A change refused is in no later flush and no replay: what of it reached the file is cut off again, and
        // where that fails the journal takes no more.
        if (!m_journal.rewind(before))
            m_broken = true;
        why = "the change could not be written to the disk";
        return false;
    }
    // In the journal's file and so in what a restart replays; on the disk once the sync it goes in is done, which the
    // answer to it waits for (when_durable), while the loop goes on.
    struct stat st{};
    if (::fstat(m_journal.fd(), &st) == 0)
        m_flushed_end = static_cast<uint64_t>(st.st_size);
    if (apply)
        apply();
    if (m_compacting)
        m_tail.insert(m_tail.end(), records.begin(), records.end());
    m_records += records.size();
    ++m_committed;
    if (!m_io)
    {
        // No ring to sync through: the commit's own.
        const bool ok = ::fdatasync(m_journal.fd()) == 0;
        if (ok)
            m_journal_end = m_flushed_end;
        m_syncing_upto = m_committed;
        synced(ok);
        if (!ok)
        {
            why = "the change could not be written to the disk";
            return false;
        }
        return true;
    }
    if (!m_lazy)
        sync_next();
    return true;
}

bool durable_journal::sync_now()
{
    if (!m_journal.is_open() || m_synced >= m_committed)
        return !m_broken;
    return ::fdatasync(m_journal.fd()) == 0;
}

void durable_journal::when_durable(std::function<void(bool)> then)
{
    if (m_synced >= m_committed)
    {
        then(!m_broken);
        return;
    }
    m_waiting.emplace_back(m_committed, std::move(then));
    sync_next();
}

void durable_journal::sync_next()
{
    if (m_syncing || !m_io || m_synced >= m_committed || !m_journal.is_open())
        return;
    m_syncing = true;
    m_syncing_upto = m_committed;
    const uint64_t end = m_flushed_end;
    const uint64_t gen = m_gen;
    if (!m_io->sync(m_journal.fd(), true, [this, end, gen](int64_t res) {
            if (gen != m_gen)
                return;
            m_syncing = false;
            if (res >= 0)
                m_journal_end = end;
            synced(res >= 0);
        }))
    {
        m_syncing = false;
        synced(false);
    }
}

void durable_journal::synced(bool ok)
{
    if (ok)
        m_synced_old = m_syncing_upto;
    else
        m_broken = true;
    m_synced = m_compacting ? std::min(m_synced_old, m_compact_from) : m_synced_old;
    // A compaction's fresh journal goes in once no sync names the old one.
    if (ok && m_compact_ready && !m_syncing)
    {
        auto job = std::move(m_compact_ready);
        compact_step(job, 7);
        // A fresh journal that would not go in has answered every waiter, refused; else this sync's are answered below.
        ok = !m_broken;
    }
    else if (ok && !m_compacting && m_compact_after && m_records >= m_compact_after)
        compact_async();
    std::vector<std::pair<uint64_t, std::function<void(bool)>>> due;
    for (auto it = m_waiting.begin(); it != m_waiting.end();)
        if (!ok || it->first <= m_synced)
        {
            due.push_back(std::move(*it));
            it = m_waiting.erase(it);
        }
        else
            ++it;
    for (auto& [seq, then] : due)
        then(ok);
    if (ok)
        sync_next();
}

bool durable_journal::compact(std::string& why)
{
    if (m_compacting || m_syncing)
    {
        why = "a compaction or a sync is under way";
        return false;
    }
    // Written beside and renamed into place after its bytes are on the disk, so a crash leaves the old one or the new.
    if (!m_source.whole || !replace_file(snapshot_path(), m_source.whole(), durability::data_and_dir))
    {
        why = snapshot_path() + " could not be written";
        return false;
    }
    // A new journal behind the snapshot that now holds the old one's effects, put in its place, so a reader still
    // reading the old one reads it to its end; a crash before this replays records the snapshot holds, which changes
    // nothing, since a record sets values rather than adding to them.
    const std::string jpath = journal_path();
    const std::string fresh = jpath + ".new";
    ::unlink(fresh.c_str());
    m_journal.close();
    if (!m_journal.open_append(fresh, m_owner) || !m_journal.sync() || ::rename(fresh.c_str(), jpath.c_str()) != 0)
    {
        ::unlink(fresh.c_str());
        if (!m_journal.open_append(jpath, m_owner))
            why = "the journal could not be opened again after the snapshot";
        else
            why = "the journal could not be begun again behind the snapshot";
        note_journal();
        return false;
    }
    sync_dir(m_dir);
    note_journal();
    m_records = 0;
    return true;
}

void durable_journal::compact_async()
{
    if (m_compacting || m_compact_ready || !m_io || !m_loop || !m_journal.is_open() || !m_source.next)
        return;
    auto job = std::make_shared<compaction>();
    job->gen = m_gen;
    if (m_source.begin)
        m_source.begin();
    job->text = m_source.header;
    m_compacting = true;
    m_compact_from = m_committed;
    m_tail.clear();
    compact_step(job, 0);
}

// One step a completion: the snapshot written beside and synced, the old journal synced, the snapshot renamed and its
// directory synced; the fresh journal with the tail, synced, renamed and the directory synced; and, on the loop, the
// fresh journal taken.
void durable_journal::compact_step(const std::shared_ptr<compaction>& job, int step)
{
    // A journal closed meanwhile: what the compaction holds open goes, and nothing else of it is done.
    if (job->gen != m_gen)
    {
        for (int* fd : {&job->fd, &job->dir})
            if (*fd >= 0)
            {
                ::close(*fd);
                *fd = -1;
            }
        return;
    }
    const std::string snap = snapshot_path(), jpath = journal_path();
    const auto next = [this, job](int s) {
        return [this, job, s](int64_t res) {
            if (job->gen != m_gen)
            {
                if (s == 1 && res >= 0)
                    ::close(static_cast<int>(res));
                compact_step(job, -1);
                return;
            }
            if (res < 0)
            {
                compact_done(job, false);
                return;
            }
            if (s == 1)
                job->fd = static_cast<int>(res);
            if (s == 2)
                job->written += static_cast<uint64_t>(res);
            compact_step(job, s);
        };
    };
    bool queued = true;
    switch (step)
    {
        case 0:
            queued = m_io->openat(AT_FDCWD, snap + ".new", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600, next(1));
            break;
        case 1:
        case 2:
            // The next piece once this one is out, so the loop is held for a piece and not for the whole.
            while (job->written == job->text.size() && job->more)
            {
                if (m_source.intact && !m_source.intact())
                {
                    compact_done(job, false);
                    return;
                }
                job->at += job->written;
                job->written = 0;
                job->text.clear();
                job->more = m_source.next(job->text);
            }
            if (job->written < job->text.size())
            {
                const auto n = static_cast<uint32_t>(std::min<uint64_t>(job->text.size() - job->written, 1u << 30));
                queued = m_io->pwrite(job->fd, job->text.data() + job->written, n, job->at + job->written, next(2));
                break;
            }
            queued = m_io->sync(job->fd, true, next(3));
            break;
        case 3:
            m_loop->close_fd(job->fd);
            job->fd = -1;
            // The snapshot holds what commits made while it was walked; none of it takes the snapshot's name before
            // the journal that holds those commits is on the disk, or a crash would keep a change its commit lost.
            queued = m_io->sync(m_journal.fd(), true, next(8));
            break;
        case 8:
            queued = m_io->renameat(AT_FDCWD, snap + ".new", AT_FDCWD, snap, next(4));
            break;
        case 4:
        case 6:
            job->dir = ::open(m_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            queued = job->dir >= 0 && m_io->sync(job->dir, false, [this, job, step](int64_t res) {
                if (job->gen != m_gen)
                {
                    compact_step(job, -1);
                    return;
                }
                m_loop->close_fd(job->dir);
                job->dir = -1;
                if (res < 0)
                    compact_done(job, false);
                else
                    compact_step(job, step + 1);
            });
            break;
        case 5:
        {
            // The fresh journal begins with what was committed since the snapshot was taken.
            ::unlink((jpath + ".new").c_str());
            if (!job->fresh.open_append(jpath + ".new", m_owner))
            {
                compact_done(job, false);
                return;
            }
            for (; job->tail_in < m_tail.size(); ++job->tail_in)
                job->fresh.append(m_tail[job->tail_in]);
            if (!job->fresh.flush())
            {
                compact_done(job, false);
                return;
            }
            queued = m_io->sync(job->fresh.fd(), true, [this, job, jpath](int64_t res) {
                if (job->gen != m_gen)
                    return;
                if (res < 0)
                {
                    compact_done(job, false);
                    return;
                }
                m_loop->close_fd(job->fresh.release());
                if (!m_io->renameat(AT_FDCWD, jpath + ".new", AT_FDCWD, jpath, [this, job](int64_t r) {
                        if (job->gen != m_gen)
                            return;
                        if (r < 0)
                            compact_done(job, false);
                        else
                            compact_step(job, 6);
                    }))
                    compact_done(job, false);
            });
            break;
        }
        case 7:
            // Taken on the loop once no sync names the old journal, which the rename has unlinked.
            if (m_syncing)
            {
                m_compact_ready = job;
                return;
            }
            compact_done(job, true);
            return;
        default:
            return;
    }
    if (!queued)
        compact_done(job, false);
}

void durable_journal::compact_done(const std::shared_ptr<compaction>& job, bool ok)
{
    if (m_source.end)
        m_source.end();
    if (job->fd >= 0)
        m_loop->close_fd(job->fd);
    if (job->dir >= 0)
        m_loop->close_fd(job->dir);
    job->fd = job->dir = -1;
    if (job->fresh.is_open())
        m_loop->close_fd(job->fresh.release());
    if (ok)
    {
        // The fresh journal, under the journal's name, with the rest of the tail behind what it was begun with.
        m_loop->close_fd(m_journal.release());
        ok = m_journal.open_append(journal_path(), m_owner);
        if (ok)
        {
            struct stat st{};
            if (::fstat(m_journal.fd(), &st) == 0)
            {
                m_journal_id = static_cast<uint64_t>(st.st_ino);
                m_journal_end = static_cast<uint64_t>(st.st_size);
            }
            for (size_t i = job->tail_in; i < m_tail.size(); ++i)
                m_journal.append(m_tail[i]);
            ok = m_journal.flush();
            if (::fstat(m_journal.fd(), &st) == 0)
                m_flushed_end = static_cast<uint64_t>(st.st_size);
            m_records = m_tail.size();
        }
        if (!ok)
            m_broken = true;
    }
    else
    {
        ::unlink((snapshot_path() + ".new").c_str());
        ::unlink((journal_path() + ".new").c_str());
    }
    m_compacting = false;
    m_tail.clear();
    if (m_broken)
    {
        synced(false);
        return;
    }
    // Where it went in, what was committed before it began is in the snapshot, and what came after is in the fresh
    // journal, on the disk once the next sync, of the fresh one, says so; where it failed, the old journal's syncs
    // stand as they were.
    if (ok)
        m_synced_old = m_compact_from;
    m_synced = m_synced_old;
    sync_next();
}

}   // namespace socketley
