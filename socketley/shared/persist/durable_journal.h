#pragma once
// A journal of records, each change one or more of them, made durable by a group sync through the ring: the changes
// committed while a sync is in flight go in the next one, and each waiter runs once its own are on the disk.  Once it
// holds enough records it is folded into a snapshot, written beside it through the ring a piece at a time while
// commits go on, and begun again behind it with the records committed meanwhile.
//
// The owner reads the snapshot and replays the journal at start, applies each record it commits, and says how its
// snapshot is made.  A record must set values rather than add to them: a crash between the snapshot and the fresh
// journal replays records the snapshot holds already.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "group_sync.h"
#include "mutation_journal.h"

class event_loop;

namespace socketley
{

class file_io;

class durable_journal
{
public:
    // How the owner's snapshot is made: as a header and then pieces, walked while commits go on, or whole at once.
    struct snapshot_source
    {
        std::string header;
        // Before the first piece and after the last (or once the walk is abandoned).
        std::function<void()> begin, end;
        // Appends the next piece to `out`; false once the walk is over, the last piece maybe appended with it.
        std::function<bool(std::string& out)> next;
        // False where what is walked changed under the walk, which abandons the snapshot.
        std::function<bool()> intact;
        // The snapshot's whole text, header included, for compact().
        std::function<std::string()> whole;
    };

    durable_journal();
    ~durable_journal();
    durable_journal(const durable_journal&) = delete;
    durable_journal& operator=(const durable_journal&) = delete;

    // The files in `dir` (the journal's and the snapshot's names), the owner a journal names, and the records past
    // which it is folded into a snapshot.
    void configure(std::string dir, std::string journal, std::string snapshot, std::string owner,
                   uint64_t compact_after, snapshot_source source);
    // The ring a commit's sync and a compaction go through, and the loop that closes the files they leave; without
    // them each commit is synced in itself and a compaction is made at once.
    void set_io(file_io* io, event_loop* loop)
    {
        m_io = io;
        m_loop = loop;
    }
    std::string journal_path() const { return m_dir + "/" + m_journal_name; }
    std::string snapshot_path() const { return m_dir + "/" + m_snapshot_name; }

    // Opened for appending, once the owner replayed what it held: `records` of them.
    bool open(uint64_t records, std::string& why);
    // Its waiters answered, refused; a sync still in flight finds a journal of another generation.
    void close();
    bool is_open() const { return m_journal.is_open(); }

    // `records` written and flushed, `apply` then run (the owner's state takes them), and made durable at once or by
    // the next group sync; false with `why` where they could not be written, or the disk refused one before.
    bool commit_many(const std::vector<std::string>& records, const std::function<void()>& apply, std::string& why);
    // `then` once every change committed so far is on the disk, false when the disk refused it -- from then on the
    // journal takes no change, the owner's memory being ahead of its disk until a restart replays it.
    void when_durable(std::function<void(bool)> then);
    // The snapshot written now, on the loop, and the journal begun again behind it.
    bool compact(std::string& why);

    // The journal written, by its inode, which a compaction changes; and its length on the disk.
    uint64_t journal_id() const { return m_journal_id; }
    uint64_t journal_end() const { return m_journal_end; }
    // Records since the last snapshot.
    uint64_t records() const { return m_records; }
    bool compacting() const { return m_compacting; }
    bool broken() const { return m_broken; }
    // Commits that begin no sync of their own, for an owner whose answers do not wait for the disk (--fsync interval
    // or never): a waiter's sync, sync_soon or sync_now puts them there.
    void set_lazy(bool lazy) { m_lazy = lazy; }
    // A sync of what is committed begun now, through the ring, waited for by no one.
    void sync_soon() { m_sync.sync_soon(); }
    // What is committed synced before this returns, for a stop; false where the disk refused it.
    bool sync_now();

private:
    struct compaction;
    void note_journal();
    // group_sync's sync, of the journal on the ring; and what a sync done does before its waiters are answered.
    void start_sync(std::function<void(bool)> done);
    bool settle(bool ok);
    void compact_async();
    void compact_step(const std::shared_ptr<compaction>& job, int step);
    void compact_done(const std::shared_ptr<compaction>& job, bool ok);

    std::string m_dir, m_journal_name, m_snapshot_name, m_owner;
    uint64_t m_compact_after{0};
    snapshot_source m_source;
    file_io* m_io{nullptr};
    event_loop* m_loop{nullptr};
    mutation_journal m_journal;
    uint64_t m_records{0};
    uint64_t m_journal_id{0};
    uint64_t m_journal_end{0};
    // Bumped by close(), so a sync that ends after it finds the journal it was made for gone.
    uint64_t m_gen{0};
    // The group commit: one sync of the journal at a time, the commits made meanwhile in the next.
    persist::group_sync m_sync{[this](std::function<void(bool)> done) { start_sync(std::move(done)); }};
    uint64_t m_flushed_end{0};
    bool m_broken{false};
    bool m_lazy{false};
    // A compaction under way: the commits made since it began, and the one durable point its waiters stop at (the
    // sync's hold) until the fresh journal that holds them is on the disk -- the old one is unlinked by the rename.
    bool m_compacting{false};
    uint64_t m_compact_from{0};
    std::vector<std::string> m_tail;
    std::shared_ptr<compaction> m_compact_ready;
};

}   // namespace socketley
