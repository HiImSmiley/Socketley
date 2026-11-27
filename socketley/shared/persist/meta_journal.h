#pragma once
// A journal whose changes are answered once they are on the disk, without the loop ever waiting for the disk: records
// go to the file at once (the page cache: a dead process loses nothing), and one fdatasync on the ring covers every
// change made since the last one began -- a group commit, as the idp's accounts commit (idp_accounts.cpp), lifted so
// the stream's metadata and others share it. A bare mutation_journal syncs on the loop (mutation_journal::sync).
//
// Compaction writes the state as a snapshot of records beside the journal, syncs that on the ring and renames it in;
// records committed meanwhile go to the old journal and are written again behind the snapshot before the rename, so
// nothing committed is ever only in a file that is about to be replaced.
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "mutation_journal.h"
#include "../loop/file_io.h"

namespace socketley
{

class meta_journal
{
public:
    using apply_fn = std::function<void(std::string_view)>;

    meta_journal() = default;
    meta_journal(const meta_journal&) = delete;
    meta_journal& operator=(const meta_journal&) = delete;
    ~meta_journal() { close(); }

    // The journal at `path` replayed into `replay` and opened for appending, made with `owner` when there is none;
    // `io` syncs it on the ring, or, null, each commit syncs at once. False with `why` for a file that is another's
    // journal or cannot be read or opened.
    bool open(const std::string& path, std::string_view owner, file_io* io, const apply_fn& replay, std::string& why)
    {
        close();
        m_path = path;
        m_owner = std::string(owner);
        m_io = io;
        std::string found;
        switch (mutation_journal::probe(path, found))
        {
            case mutation_journal::probe_result::not_a_journal:
                why = path + " is not a journal";
                return false;
            case mutation_journal::probe_result::unreadable:
                why = path + " cannot be read";
                return false;
            case mutation_journal::probe_result::has_records:
            case mutation_journal::probe_result::empty:
                if (found != m_owner)
                {
                    why = path + " is the journal of another owner";
                    return false;
                }
                break;
            case mutation_journal::probe_result::absent:
                break;
        }
        mutation_journal::replay_stats st;
        if (::access(path.c_str(), F_OK) == 0 && !mutation_journal::replay(path, replay, st))
        {
            why = st.damaged ? mutation_journal::damage_text(path, st.damaged_at) : path + " cannot be replayed";
            return false;
        }
        m_records = st.records;
        if (!m_file.open_append(path, m_owner))
        {
            why = path + " cannot be opened to append to";
            return false;
        }
        return true;
    }

    bool is_open() const { return m_file.is_open(); }
    // The ring to sync through from now on: a journal opened before its owner's ring was ready syncs inline till then.
    void set_io(file_io* io) { m_io = io; }
    // A sync or write the disk refused: nothing more is taken until the owner opens it again.
    bool broken() const { return m_broken; }
    // Records in the journal since it was opened or last compacted.
    uint64_t records() const { return m_records; }

    // The records written to the file, durable once the next sync is done; false with `why` when the disk refused.
    bool commit(const std::vector<std::string>& records, std::string& why)
    {
        if (!m_file.is_open() || m_broken)
        {
            why = m_broken ? "the disk refused an earlier change, so no more are taken until a restart"
                           : "the journal is not open";
            return false;
        }
        for (const auto& r : records)
            m_file.append(r);
        if (!m_file.flush())
        {
            m_broken = true;
            why = "the change could not be written to the disk";
            return false;
        }
        if (m_compacting)
            m_tail.insert(m_tail.end(), records.begin(), records.end());
        m_records += records.size();
        ++m_committed;
        if (!m_io)
        {
            const bool ok = ::fdatasync(m_file.fd()) == 0;
            m_synced = m_committed;
            if (!ok)
                m_broken = true;
            answer(ok);
            if (!ok)
                why = "the change could not be synced to the disk";
            return ok;
        }
        sync_next();
        return true;
    }

    // `then(ok)` once everything committed so far is on the disk, or the disk refused it.
    void when_durable(std::function<void(bool)> then)
    {
        if (m_synced >= m_committed)
            return then(!m_broken);
        m_waiting.emplace_back(m_committed, std::move(then));
        sync_next();
    }

    // The journal replaced by `snapshot`, records that rebuild the state as it is now: written beside it, synced on
    // the ring, the records committed meanwhile written behind it, then renamed in and its directory synced. False
    // when one is already under way or the file could not be written; the journal then goes on as it was.
    bool compact(const std::vector<std::string>& snapshot)
    {
        if (m_compacting || !m_file.is_open() || m_broken || !m_io)
            return false;
        const std::string fresh = m_path + ".new";
        auto next = std::make_shared<mutation_journal>();
        ::unlink(fresh.c_str());
        if (!next->open_append(fresh, m_owner))
            return false;
        for (const auto& r : snapshot)
            next->append(r);
        if (!next->flush())
        {
            next->close();
            ::unlink(fresh.c_str());
            return false;
        }
        m_compacting = true;
        m_tail.clear();
        const uint64_t gen = m_gen;
        const uint64_t snap = snapshot.size();
        if (!m_io->fsync(next->fd(), true, [this, next, fresh, gen, snap](int64_t res) {
                if (gen != m_gen)
                    return;
                finish_compaction(*next, fresh, res >= 0, snap);
            }))
        {
            m_compacting = false;
            next->close();
            ::unlink(fresh.c_str());
            return false;
        }
        return true;
    }

    void close()
    {
        ++m_gen;
        m_file.close();
        m_compacting = false;
        m_tail.clear();
        answer(false);
        m_committed = m_synced = 0;
        m_syncing = false;
        m_dir_pending = false;
        m_broken = false;
    }

private:
    void sync_next()
    {
        if (m_syncing || m_dir_pending || !m_io || m_synced >= m_committed || !m_file.is_open())
            return;
        m_syncing = true;
        const uint64_t upto = m_committed;
        const uint64_t gen = m_gen, file = m_file_gen;
        if (!m_io->sync(m_file.fd(), true, [this, upto, gen, file](int64_t res) {
                if (gen != m_gen)
                    return;
                m_syncing = false;
                // A sync of the journal a compaction since replaced proves nothing of the file that holds the records
                // now: the next one covers them.
                if (file != m_file_gen)
                    return sync_next();
                if (res >= 0)
                    m_synced = std::max(m_synced, upto);
                else
                    m_broken = true;
                answer(res >= 0);
                sync_next();
            }))
        {
            m_syncing = false;
            m_broken = true;
            answer(false);
        }
    }

    // Waiters whose commits are synced answered, or every one when the disk refused.
    void answer(bool ok)
    {
        std::vector<std::function<void(bool)>> due;
        while (!m_waiting.empty() && (!ok || m_waiting.front().first <= m_synced))
        {
            due.push_back(std::move(m_waiting.front().second));
            m_waiting.pop_front();
        }
        for (auto& f : due)
            f(ok);
    }

    void finish_compaction(mutation_journal& next, const std::string& fresh, bool synced, uint64_t snap)
    {
        m_compacting = false;
        if (!synced)
        {
            next.close();
            ::unlink(fresh.c_str());
            m_tail.clear();
            return;
        }
        // What was committed while the snapshot synced goes behind it, then the snapshot takes the journal's name.
        for (const auto& r : m_tail)
            next.append(r);
        const uint64_t tail = m_tail.size();
        m_tail.clear();
        if (!next.flush() || ::rename(fresh.c_str(), m_path.c_str()) != 0)
        {
            next.close();
            ::unlink(fresh.c_str());
            return;
        }
        // The old descriptor's records are all in the new file; commits from here on go to it, and the sync after
        // them, with the directory's, makes the rename and the tail durable before any later commit is answered.
        const int old = m_file.release();
        if (old >= 0)
            ::close(old);
        m_file.close();
        if (!m_file.open_append(m_path, m_owner))
        {
            m_broken = true;
            answer(false);
            return;
        }
        next.close();
        m_records = snap + tail;
        // Whatever was committed and not yet synced is in the new file now: synced again through it, once the
        // directory holds the rename, so no answer comes before the name points at the file that has the record.
        ++m_file_gen;
        const std::string dir = m_path.substr(0, m_path.rfind('/'));
        const int dfd = ::open(dir.empty() ? "/" : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        const uint64_t gen = m_gen;
        m_dir_pending = dfd >= 0 && m_io->fsync(dfd, false, [this, dfd, gen](int64_t res) {
            ::close(dfd);
            if (gen != m_gen)
                return;
            m_dir_pending = false;
            if (res < 0)
            {
                m_broken = true;
                return answer(false);
            }
            sync_next();
        });
        if (!m_dir_pending)
        {
            if (dfd >= 0)
                ::close(dfd);
            sync_next();
        }
    }

    std::string m_path, m_owner;
    file_io* m_io{nullptr};
    mutation_journal m_file;
    uint64_t m_records{0};
    uint64_t m_committed{0}, m_synced{0};
    bool m_syncing{false};
    bool m_broken{false};
    bool m_compacting{false};
    bool m_dir_pending{false};
    std::vector<std::string> m_tail;
    std::deque<std::pair<uint64_t, std::function<void(bool)>>> m_waiting;
    // Moves on close, so a completion for a journal since closed or reopened does nothing; and when a compaction
    // swaps the file, so a sync of the old one is not taken for the new.
    uint64_t m_gen{0};
    uint64_t m_file_gen{0};
};

}   // namespace socketley
