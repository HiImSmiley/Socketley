#pragma once
// A database's write-ahead log (plan sqldb_P61 8.5): its commit bundles as framed records, each with the LSN it begins
// at, in segments of 16 MiB named by the position they begin at, written into the newest, made durable by a group sync
// through the ring.  A position (LSN) is
// the byte after a record in the log's whole stream, so a bundle's LSN orders it and a checkpoint at LSN L needs only
// the records after L.  A checkpoint begins a new segment; the ones wholly before its LSN are kept as spares to reuse
// (four at most) or unlinked.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/persist/group_sync.h"

namespace socketley
{
class file_io;
}

namespace socketley::sql::db
{

class wal
{
public:
    wal();
    ~wal();
    wal(const wal&) = delete;
    wal& operator=(const wal&) = delete;

    // The records of the segments in `dir` after `from`, in order, each with its LSN; `end` the LSN after the last.
    // A torn tail of the newest segment ends the log there; damage anywhere else is false with `why`.
    static bool replay(const std::string& dir, uint64_t from,
                       const std::function<void(uint64_t lsn, std::string_view bundle)>& apply, uint64_t& end,
                       std::string& why);
    // One segment's records after `from`, as replay reads them; `end` the LSN after its last whole one.  False with
    // `why` when the file does not read or is not that segment.
    static bool read_segment(const std::string& dir, uint64_t start, uint64_t from,
                             const std::function<void(uint64_t lsn, std::string_view bundle)>& apply, uint64_t& end,
                             std::string& why);
    // The log in `dir` cut before its first record whose bundle `keep` refuses: that segment truncated there, every
    // later one unlinked (a restore to a point in time).  False with `why` for a segment that does not read.
    static bool cut_at(const std::string& dir, const std::function<bool(std::string_view bundle)>& keep, std::string& why);

    // Appending from here: the newest segment in `dir`, or a first one at `end` (replay's).  With `io` the syncs go
    // through the ring, else each append syncs at once.
    bool open(const std::string& dir, uint64_t end, socketley::file_io* io, std::string& why);
    void close();
    bool is_open() const { return m_fd >= 0; }
    // A segment's size: made whole of zeros once (or a spare reused), so appends write into blocks already there.
    static constexpr uint64_t segment_bytes = 16u << 20;

    // A bundle written to the newest segment; its LSN, or 0 with `why` when the disk refused it (53100 to the
    // commit, the database read-only until there is room).
    uint64_t append(std::string_view bundle, std::string& why);
    // `then(ok)` once every bundle appended so far is on the disk.
    void when_durable(std::function<void(bool)> then);
    // Answers that do not wait for the disk (--fsync interval, never): a sync only when asked for or when_durable.
    void set_lazy(bool lazy) { m_lazy = lazy; }
    void sync_soon() { m_sync.sync_soon(); }

    // A new segment from the current end, for the checkpoint about to begin.
    bool rotate(std::string& why);
    // The segments wholly before `lsn` unlinked (a checkpoint at `lsn` is durable), none from `keep_from()` on.
    void drop_before(uint64_t lsn);
    // The segments from `lsn` on stay until the archive has them; UINT64_MAX keeps none for it.
    void keep_from(uint64_t lsn) { m_keep_from = lsn; }
    // The segment holding `lsn` and every later one stay for the replication slots (logical_log::floor); UINT64_MAX
    // keeps none for them.
    void keep_for_slots(uint64_t lsn) { m_keep_slots = lsn; }
    // The LSN the open segment begins at, and the log's directory.
    uint64_t open_start() const { return m_start; }
    const std::string& dir() const { return m_dir; }

    uint64_t end() const { return m_end; }
    uint64_t durable() const { return m_durable; }
    // Syncs the log ran and the microseconds they took together, so a commit's wait shows its share of the disk.
    uint64_t syncs() const { return m_syncs; }
    uint64_t sync_us() const { return m_sync_us; }
    bool broken() const { return m_broken; }
    // Whether a sync is in flight or a change waits for one.
    bool syncing() const { return m_sync.running() || m_sync.pending(); }
    // What broke it, for the log.
    const std::string& error() const { return m_error; }
    static std::string segment_name(uint64_t start);
    // The segments in `dir` by the LSN they begin at, oldest first.
    static std::vector<uint64_t> segments(const std::string& dir);
    // Of segments by the LSN they begin at, the first a replay from `lsn` reads: the one holding it.
    static size_t first_needed(const std::vector<uint64_t>& starts, uint64_t lsn);
    // A segment's header: its magic and the LSN it begins at.
    static constexpr size_t header_bytes = 16;

private:
    // The segment beginning at `start`, its next record at `at`: the one there, a spare renamed, or a new one.
    bool open_segment(uint64_t start, uint64_t at, std::string& why);
    void start_sync(std::function<void(bool)> done);

    std::string m_dir;
    socketley::file_io* m_io{nullptr};
    int m_fd{-1};
    std::vector<int> m_retired;   // rotated segments' descriptors, closed once a checkpoint passed them
    uint64_t m_start{0};      // the LSN the open segment begins at
    uint64_t m_offset{0};     // where in its file the next record goes
    uint64_t m_room{0};       // the file's size: written blocks up to here
    uint64_t m_end{0};        // the LSN after the last record appended
    uint64_t m_flushed{0};    // the LSN the file holds, which a sync begun now covers
    uint64_t m_durable{0};
    uint64_t m_keep_from{UINT64_MAX};
    uint64_t m_keep_slots{UINT64_MAX};
    uint64_t m_gen{0};
    uint64_t m_syncs{0}, m_sync_us{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};   // a sync in flight outlives a dropped database's log
    bool m_lazy{false}, m_broken{false};
    std::string m_error;
    persist::group_sync m_sync{[this](std::function<void(bool)> done) { start_sync(std::move(done)); }};
};

}   // namespace socketley::sql::db
