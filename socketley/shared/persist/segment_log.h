#pragma once
// An appended log of RecordBatch v2 batches in numbered segment files, in Kafka's own layout so kafka-dump-log.sh reads
// it: offsets assigned by the log, a sparse offset and time index, retention by time and size, a torn end cut off at
// start, durability chosen per log, and reads handed out as spans of a file that go to a socket by sendfile.
//
// Under `always`, a log that is being written has a room of zeros made ahead of its end, written and synced off the
// loop, so a sync of batches into it changes neither the file's size nor its blocks, which on ext4 spares the sync a
// journal commit (an append and fdatasync 14.9 ms, a write into written space 6.4 ms, measured with fio). A log whose
// syncs carry large writes has no room (room_sync_bytes_max): the zeros would be every byte written twice, and
// allocating the space instead cost more than appending.
//
// Writes and syncs go over the ring: one chain per log per loop turn, its writes linked ahead of one fdatasync, and at
// most one chain in flight per log, so a sync covers every write before it. A failed write or sync takes the log
// offline until a restart, since after a failed fsync what the page cache holds is unknown.
#include <chrono>
#include <cstdint>
#include <deque>
#include <atomic>
#include <array>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../loop/event_loop.h"
#include "../loop/event_loop_definitions.h"
#include "segment_log_batch.h"
#include "segment_log_index.h"
#include "segment_log_retention.h"
#include "../util/ring_queue.h"
#include "segment_log_recover.h"

namespace socketley::seglog
{

enum class sync_policy : uint8_t { always, interval, never };

struct options
{
    uint64_t segment_bytes = 1ull << 30;
    int64_t segment_ms = 7ll * 86400 * 1000;
    uint32_t index_interval = 4096;
    // The active segment's index entries kept in memory at most; the segment rolls when they would be more, as
    // Kafka's segment.index.bytes rolls it (8 bytes an offset entry, 12 a time entry).
    uint32_t index_bytes_max = 512u << 10;
    sync_policy sync = sync_policy::always;
    // With `interval`, how often the written end is synced.
    int64_t flush_ms = 1000;
    // -1 keeps forever.
    int64_t retention_ms = 7ll * 86400 * 1000;
    int64_t retention_bytes = -1;
    int64_t delete_delay_ms = 60000;
    // The room of zeros made ahead at a time, once the segment holds room_after bytes; 0 makes none.
    uint64_t room_bytes = 8u << 20;
    uint64_t room_after = 1u << 20;
    // Rooms of written zeros for a log whose syncs carry less than this on average: a sync into written space spares
    // the filesystem an allocation, which is much of a small sync's cost. Above it the zeros would be every byte
    // written twice for little, and the log appends.
    uint64_t room_sync_bytes_max = 256u << 10;
    // No room begun while the owner's logs, all its shards together (ring_owner::owner_rate), take more than this a
    // second: at that rate the disk's bandwidth is what binds, and the zeros would halve it (W2k under --fsync always:
    // 1.88 bytes to the disk for each byte written).
    uint64_t room_rate_max = 64u << 20;
};

// Where bytes of the log lie: `len` bytes of `fd` at `pos`, the descriptor valid until the log's next retain() after
// delete_delay_ms; `next` is the offset after them, -1 when the span ends inside a batch.
struct span
{
    int fd{-1};
    uint64_t pos{0};
    uint32_t len{0};
    int64_t first{0};
    int64_t next{-1};
    // The base of the segment `fd` is.
    int64_t seg{0};
};

enum class read_status : uint8_t { ok, out_of_range, offline };

class log;

// The one io_handler of a shard's logs, so the loop's owner table holds one entry however many partitions there are;
// it outlives every log that submitted through it.
class ring_owner : public io_handler
{
public:
    explicit ring_owner(event_loop& loop);
    ~ring_owner() override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    event_loop& loop() { return m_loop; }
    const event_loop& loop() const { return m_loop; }
    // A log let go while its chain is in flight, freed once the ring has answered it.
    void retire(std::unique_ptr<log> l);
    void reap();
    bool drained() const;

    // The logs that have something to do at the end of a turn (writes queued, or under `interval` an end not yet
    // synced), so a shard of thousands of partitions visits the few it wrote rather than every one, every turn.
    void want_turn(log* l);
    void forget(log* l);
    void end_of_turn(int64_t now_ms);
    // A log's read_async come back.
    void read_done(char* p, int res);
    // `path` removed through the ring, so the loop does not wait on the filesystem's journal; at once when it cannot.
    void unlink_later(std::string path);
    // Under `interval`, a log written past its last sync: one syncfs a shard covers every such log once the earliest
    // is due (flush.ms), run where the rooms are (room_runner), so a shard of many partitions syncs once, not each.
    void note_unsynced(log* l);
    // Whether this ring syncs `interval` logs by syncfs (it has a thread to run it on); else each log syncs its own.
    bool syncs_by_fs() const { return static_cast<bool>(room_runner); }
    uint64_t syncfs_runs{0};

    // Where a log's room of zeros is written: `work` run off the loop, `done` back on it; unset, no log makes one.
    std::function<void(std::function<void()> work, std::function<void()> done)> room_runner;

    uint64_t fsyncs{0};
    // Sealed segments' index pages, read on a lookup and kept within their budget (16 MiB).
    index_pages pages;
    uint64_t rooms{0};
    uint64_t write_errors{0};
    // Appends written from the loop, those left to the ring, and inline ones the loop's disk gate counted as slow.
    uint64_t inline_writes{0}, ring_writes{0}, slow_inline{0};
    // What this shard's logs take a second, counted over windows of rate_window_ms: the last whole window's, or the
    // current one's once it is larger, as a rate a second. A short window, so a burst past room_rate_max is let go of
    // within half a second after it and the rooms of the quieter writes after it begin again (the 16 KB fsync tail
    // row after its 650 MB/s burst).
    static constexpr int64_t rate_window_ms = 250;
    void note_append(uint64_t n, int64_t now_ms)
    {
        if (now_ms - m_rate_since_ms >= rate_window_ms)
        {
            m_rate_last = now_ms - m_rate_since_ms < 2 * rate_window_ms ? m_rate_now * (1000 / rate_window_ms) : 0;
            m_rate_now = 0;
            m_rate_since_ms = now_ms;
            if (others_rate)
                m_others = others_rate(m_rate_last);
            m_window_rates[m_window_at] = m_rate_last + m_others;
            m_window_at = (m_window_at + 1) % sustained_windows;
            if (m_window_count < sustained_windows)
                ++m_window_count;
        }
        m_rate_now += n;
    }
    uint64_t write_rate() const
    {
        const uint64_t now = m_rate_now * (1000 / rate_window_ms);
        return now > m_rate_last ? now : m_rate_last;
    }
    // What the rings beside this one write a second (a stream's other shards, on the same disks), asked once a window
    // with this ring's last whole window's rate, which the owner gives them in turn; unset for a ring that writes alone.
    std::function<uint64_t(uint64_t own_last)> others_rate;
    // What the owner's logs take a second, all its shards together: this ring's own and the others' last told.
    uint64_t owner_rate() const { return write_rate() + m_others; }
    // The owner's rate held through each of the last sustained_windows whole windows (2 s), the least of them: what
    // the room bound looks at, so a burst (the 16 KB fsync tail row's 0.4 s at 650 MB/s) never stops the rooms its
    // quieter writes after it need, while a load at the disk's speed (W2k) does, and the first quiet window ends it.
    static constexpr size_t sustained_windows = 8;
    uint64_t sustained_rate() const
    {
        if (m_window_count < sustained_windows)
            return 0;
        uint64_t least = m_window_rates[0];
        for (const uint64_t r : m_window_rates)
            least = r < least ? r : least;
        return least;
    }
    // Rooms not begun while the shard writes past room_rate_max a second (bounded by the disk, not the syncs).
    uint64_t rooms_skipped{0};

    // Under never and interval: what this ring's logs wrote that is not yet known written back. A write through the
    // ring is not held back by the kernel's dirty throttling as a write() is (its io-wq workers dirty the pages
    // first), so under a cgroup's memory.max the page cache filled with dirty pages and the next charge, a socket's or
    // a page's, was the OOM killer's. Each log has what it wrote written back on room_runner (sync_file_range), a
    // piece at a time, or at once while the ring holds more than dirty_limit, and a log whose writeback runs starts
    // no write until it is done while the ring is past the limit: its produces wait, and so do their producers.
    // 0: no bound. dirty_waits counts the turns a log waited.
    uint64_t dirty_limit{0};
    uint64_t dirty_out{0};
    uint64_t writebacks{0}, dirty_waits{0};

private:
    uint64_t m_rate_now{0}, m_rate_last{0}, m_others{0};
    std::array<uint64_t, sustained_windows> m_window_rates{};
    size_t m_window_at{0}, m_window_count{0};
    int64_t m_rate_since_ms{0};
    void interval_sync(int64_t now_ms);
    std::vector<log*> m_unsynced;
    // The logs a running syncfs covers and what each had written when it began.
    std::vector<std::pair<log*, int64_t>> m_syncing;
    bool m_syncfs_busy{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};

    event_loop& m_loop;
    std::vector<std::unique_ptr<log>> m_retired;
    std::vector<log*> m_turn;
    // The turn's logs while they are visited, kept with its room for the next turn.
    std::vector<log*> m_turning;
};

struct segment
{
    int64_t base{0};
    int fd{-1};
    uint64_t size{0};
    int64_t max_ts{-1};
    // The last offset of the batch that carries max_ts (Kafka's shallow offset of the max timestamp).
    int64_t max_ts_last{-1};
    // The first batch's timestamp, from which segment_ms counts.
    int64_t first_ts{-1};
    // As Kafka's: before a batch, once more than index_interval bytes went by since the last entry, the batch's last
    // offset less the base and its position; with it the highest timestamp so far and its batch's last offset less
    // the base, when it rose, and that once more when the segment is sealed. In memory while the segment is active,
    // on its files once sealed (segment_log_index.h).
    segment_index ix;
    // The index files read at start agreed with the segment, so they need not be written again.
    bool index_files_ok{false};
    uint64_t since_index{0};
    bool sealed{false};
    // Its index files' paths, made the first time a read needs them rather than formatted at every read.
    std::string index_path, tindex_path;
};

// A compaction of a log's sealed segments, made on the loop, run on a thread, applied on the loop: every segment is
// written again with only the newest record of each key (and a tombstone only until its horizon), its offsets kept.
struct compaction
{
    struct input
    {
        int64_t base{0};
        int fd{-1};
        uint64_t size{0};
        // The base of the segment after it, which its offsets stay below.
        int64_t next{0};
    };
    // A producer's aborted transaction, its first offset to its marker's.
    struct aborted_range
    {
        int64_t producer_id{0};
        int64_t first{0};
        int64_t last{0};
    };
    struct output
    {
        int64_t base{0};
        uint64_t old_size{0};
        uint64_t size{0};
        int64_t max_ts{-1};
        int64_t max_ts_last{-1};
        std::vector<std::pair<uint32_t, uint32_t>> index;
        std::vector<std::pair<int64_t, uint32_t>> tindex;
    };
    std::string dir;
    std::vector<input> sealed;
    // The segment being written, read only for its keys, up to what was durable when the plan was made.
    input active;
    int64_t tombstone_horizon_ms{0};
    uint32_t index_interval{4096};
    uint64_t key_budget{128u << 20};
    // An owner with transactions sets both: records from `stable_end` on belong to transactions still open, so they
    // are no key's newest yet and their segments are left alone, and a record of `aborted` never is and is let go.
    int64_t stable_end{INT64_MAX};
    std::vector<aborted_range> aborted;
    // The cleaner's reads and writes kept to this a second (0: as fast as they go), as log.cleaner.io.max.bytes.per.second.
    uint64_t io_bytes_per_sec{0};
    // A sealed segment the compaction leaves empty is let go of, its offsets with it (a store that finds its records by
    // place, never by offset, sets this; a Kafka log keeps every segment, as its fetches walk the offsets).
    bool drop_empty{false};
    void throttle(uint64_t bytes);
    std::chrono::steady_clock::time_point m_began{};
    uint64_t m_io{0};
    std::vector<output> out;
    uint64_t bytes_before{0}, bytes_after{0};
    std::string why;
    bool ok{false};

    ~compaction();
    // The thread's half: read, decide, write the .cleaned files.
    void run();
};

// What recovery saw of a batch header, for a caller that rebuilds state from them (producers, epochs).
using header_fn = std::function<void(const batch_view&)>;

class log
{
public:
    struct recovered
    {
        uint64_t torn_bytes{0};
        uint32_t segments{0};
        std::string note;
    };

    // `dir` is made when missing; the segments in it are read, the active one batch by batch with its CRC, and cut at
    // the first that is torn or does not follow on. False with `why` when the directory cannot be used.
    static std::unique_ptr<log> open(ring_owner& ring, const std::string& dir, const options& o, recovered& out,
                                     std::string& why, const header_fn& headers = {});
    ~log();
    log(const log&) = delete;
    log& operator=(const log&) = delete;

    struct appended
    {
        int64_t base{0};
        int64_t last{0};
        // Where the batch lies: the base of its segment and its position there.
        int64_t seg{0};
        uint64_t pos{0};
    };
    // The batch at `batch` takes the next offsets and `leader_epoch`, written into it in place; it must stay valid,
    // and `keep` alive, until when_durable() has answered for `last`. LogAppendTime stamps `now_ms` and reseals it.
    bool append(char* batch, uint32_t len, int32_t leader_epoch, int64_t now_ms, bool log_append_time,
                std::shared_ptr<const void> keep, appended& out);
    // The same for bytes the log keeps itself, copied.
    bool append_copy(std::string batch, int64_t now_ms, appended& out);
    // A batch as another log wrote it (a follower, a mirror): its offsets and epoch kept, its CRC checked, taken when
    // its base is at or past the end, which then moves past its last offset.
    bool append_as_is(std::string batch, int64_t now_ms, appended& out);
    // The log cut back to below `offset`: the batch holding it and all after it let go, as Kafka's truncateTo does (a
    // follower whose log diverged). False while a write or a room is in flight, the caller to ask again; `new_end`
    // the end it was cut to, which is at most `offset`.
    bool truncate_to(int64_t offset, int64_t& new_end);
    // Every segment let go and the log begun again, empty, at `offset` (Kafka's truncateFullyAndStartAt): a follower
    // whose leader's log starts past this one's end. False while a write or a room is in flight, to ask again.
    bool start_at(int64_t offset);
    // Nothing written, queued or being made room for: the log may be closed and opened by another owner.
    bool settled() const { return !in_flight() && m_queued.empty() && !m_room; }
    // The active segment sealed now and a new one begun (an empty one stays).
    bool roll(std::string& why);
    struct segment_info
    {
        int64_t base;
        uint64_t size;
        bool sealed;
        int64_t max_ts;
        std::string path;
    };
    std::vector<segment_info> segments() const;
    // The descriptor of the segment whose base is named, -1 when there is none; valid as a span's is.
    int segment_fd(int64_t base) const;
    // The file of the segment whose base is named.
    std::string segment_path(int64_t base) const;
    // Told each segment sealed, its base, the log's end then (what it holds is below) and its file, after its index
    // went to its files: tiered storage uploads it, an owner snapshots its producers at the end.
    void on_sealed(std::function<void(int64_t base, int64_t end, const std::string& path)> fn) { m_on_sealed = std::move(fn); }
    // OffsetForLeaderEpoch: the largest epoch at most `epoch` this log has and the offset after its last batch (the
    // next epoch's start, or the end), {-1, -1} for an epoch below every one kept.
    std::pair<int32_t, int64_t> end_offset_for_epoch(int32_t epoch) const;
    int32_t latest_epoch() const { return m_epochs.latest(); }
    int64_t recovery_point() const { return m_recovery_point; }
    // Under `always`, the recovery point moved to the durable end, as Kafka's log.flush.offset.checkpoint.interval.ms
    // does, so that after a crash a start walks the headers alone of what lies below it. A log that is never rolled
    // has none otherwise.
    void advance_recovery_point();
    // A sealed segment's file replaced by `file` (moved into place): its index rebuilt and written, the old
    // descriptor closed after delete_delay_ms. False with `why` when there is no such segment or the file will not do.
    bool replace(int64_t base, const std::string& file, int64_t now_ms, std::string& why);
    // read(), the bytes then read through the ring into memory: `done` on the loop with them (a TLS send, a reader
    // with no descriptor to send from, a copy to another node).
    void read_async(int64_t offset, uint32_t max_bytes, std::function<void(read_status, std::string)> done);
    // `fn(ok)` once every offset below `end` is durable as the log's policy has it, or the log went offline.
    void when_durable(int64_t end, std::function<void(bool)> fn);
    // Submits what this turn appended: called at the end of a loop turn, for a log that asked (ring_owner::want_turn).
    void end_of_turn(int64_t now_ms);
    // Whether end_of_turn() has anything to do: writes queued, or an end an interval sync is still to cover. One in
    // flight is asked again when its flight is done.
    bool needs_turn() const;
    // Whether it is among the logs the ring owner visits at the end of the next turn.
    bool in_turn() const { return m_in_turn; }

    int64_t start() const { return m_start; }
    int64_t end() const { return m_end; }
    int64_t high_watermark() const { return m_durable; }
    bool offline() const { return m_offline; }
    const std::string& offline_why() const { return m_offline_why; }
    uint64_t bytes() const;
    size_t segment_count() const { return m_segs.size(); }
    const std::string& dir() const { return m_dir; }
    const options& opts() const { return m_opt; }
    void set_options(const options& o) { m_opt = o; }

    // Every batch from the start, read with blocking reads: for a log read whole at start, before anything is served.
    void replay(const std::function<void(const char* batch, const batch_view&)>& fn);
    // From `offset` at most `max_bytes`, the first batch whole however large, never past the high watermark.
    read_status read(int64_t offset, uint32_t max_bytes, span& out);
    // The first offset whose batch's highest timestamp is at or past `ts`, or end() when none is.
    int64_t offset_for_time(int64_t ts);
    // The newest timestamp and the offset of its batch, or -1 for both when the log is empty.
    std::pair<int64_t, int64_t> max_timestamp() const;

    // Segments wholly older than the retention, or beyond its size, and those below `start`, let go.
    void retain(int64_t now_ms);
    // Whether retain() has anything to do now: a segment let go whose delay is over, or one past the time or the
    // size the log keeps, or below its start. Cheap (no allocation), for a caller that looks often.
    bool retain_due(int64_t now_ms) const;
    // The descriptors of segments let go whose delay is over closed, nothing else of retain() done.
    void reap_doomed(int64_t now_ms);
    // When the first descriptor of a segment let go may be closed, INT64_MAX when none waits.
    int64_t doomed_due() const;
    // Retention lets go only of segments wholly below `offset` (tiered storage: what is uploaded); INT64_MAX: no limit.
    void set_retain_limit(int64_t offset) { m_retain_limit = offset; }
    // DeleteRecords: the log starts at `offset` (bounded by the high watermark); false when it is out of range.
    bool delete_before(int64_t offset);
    // A compaction of the sealed segments, null when there are none; its descriptors are its own.
    // Only sealed segments whose every record is at least `min_lag_ms` old are taken (min.compaction.lag.ms).
    std::unique_ptr<compaction> plan_compaction(int64_t now_ms, int64_t delete_retention_ms, int64_t min_lag_ms = 0) const;
    // The cleaned segments swapped in for those that are still as the plan saw them; false when nothing was.
    bool apply_compaction(compaction& c, int64_t now_ms);
    // The share of the sealed segments' bytes past what the last compaction covered (min.cleanable.dirty.ratio
    // chooses by it), 0 for a log with nothing sealed.
    double dirty_ratio() const;
    int64_t cleaned_to() const { return m_cleaned_to; }
    // Let go by a shard that no longer leads it: what waits is told no, what is queued is not written.
    void abandon();
    // Every segment closed and its directory removed, for a deleted topic.
    void destroy();
    // A clean stop: the indexes of the active segment written.
    void close_clean();
    // For a copy taken while it runs (export --full): the active segment's indexes and the recovery point written,
    // nothing synced that the policy did not sync already.
    void checkpoint();

    // Bytes read through blocking pread because the page cache did not have them.
    uint64_t cold_reads() const { return m_cold_reads; }
    // Zeros on the disk past the active segment's batches, which a sync of the next ones needs no journal commit for.
    uint64_t room_ahead() const;

private:
    struct pending
    {
        char* data{nullptr};
        uint32_t len{0};
        int fd{-1};
        uint64_t pos{0};
        int64_t end{0};
        std::string owned;
        std::shared_ptr<const void> keep;
    };
    struct flight
    {
        log* owner{nullptr};
        std::vector<pending> writes;
        std::vector<io_request> reqs;
        int64_t end{0};
        uint32_t remaining{0};
        bool ok{true};
        std::string why;
    };
    friend class ring_owner;

    log(ring_owner& ring, std::string dir, const options& o);
    bool load(recovered& out, std::string& why, const header_fn& headers);
    bool scan_active(segment& s, recovered& out, const header_fn& headers, std::string& why);
    bool walk_sealed(segment& s, const header_fn& headers);
    bool open_segment(int64_t base, std::string& why);
    // Sealed, its room cut and its index files written: true when they were.
    bool seal(segment& s);
    bool write_index_files(const segment& s);
    // The time index's last entry at a seal (Kafka's at a roll and a clean close).
    void finish_index(segment& s);
    void index_batch(segment& s, const batch_view& b, uint32_t pos);
    void on_cqe(flight* f, io_request* req, int res);
    void flight_done(flight* f);
    void go_offline(const std::string& why);
    void answer_waiters();
    bool queue(char* data, uint32_t len, std::string owned, std::shared_ptr<const void> keep, int64_t now_ms,
               int32_t epoch, bool append_time, appended& out, bool as_is = false);
    // Sealed with its index sent to file, and on_sealed told.
    void sealed_now(segment& s);
    std::function<void(int64_t base, int64_t end, const std::string& path)> m_on_sealed;
    leader_epoch_cache m_epochs;
    int64_t m_retain_limit{INT64_MAX};
    // Below it every byte was synced (the file recovery-point-offset-checkpoint); a start after a crash reads in
    // full the segments from it on.
    int64_t m_recovery_point{0};
    // A clean stop left the active segment whole: its batches are not checked again at start.
    bool m_skip_crc{false};
    void set_recovery_point(int64_t offset);
    // The segment holding `offset`, by its base.
    size_t segment_of(int64_t offset) const;
    // How far the segment at `i` may be read: its size, or the durable end's position in it.
    uint64_t readable(size_t i) const;
    // Header bytes at `pos` of `fd`, read without blocking on the disk where the page cache has them.
    bool read_at(int fd, char* buf, size_t n, uint64_t pos);
    std::string path_of(int64_t base, const char* ext) const;
    // A segment's .index or .timeindex path, kept with it once made.
    const std::string& index_path(segment& s) const;
    const std::string& tindex_path(segment& s) const;
    bool in_flight() const { return m_flight != nullptr; }
    friend class ring_owner;
    bool m_in_turn{false};
    // A room asked for when the active segment's end nears what is zeroed, and one that is done taken in.
    struct room;
    void plan_room();
    void room_done(const std::shared_ptr<room>& r);
    // Whether a write chain ending at `end` of the active segment would land where the room still writes zeros.
    bool waits_for_room(uint64_t end);
    // A segment past its batches cut to them, once no room writes zeros into it.
    void cut_room(segment& s);

    ring_owner& m_ring;
    std::string m_dir;
    options m_opt;
    std::vector<segment> m_segs;
    int64_t m_start{0};
    int64_t m_end{0};
    int64_t m_written{0};
    int64_t m_durable{0};
    // The position of the durable end, and of the written end, in the segment whose base is named.
    int64_t m_durable_seg{0};
    uint64_t m_durable_pos{0};
    std::vector<pending> m_queued;
    std::unique_ptr<flight> m_flight;
    // The last flight once it landed, its vectors' room kept for the next.
    std::unique_ptr<flight> m_spare_flight;
    std::vector<int> m_sync_fds;
    ring_queue<std::pair<int64_t, std::function<void(bool)>>> m_waiters;
    // Batch boundaries of the active segment, offset after a batch and its end position, the newest last.
    ring_queue<std::pair<int64_t, uint64_t>> m_recent;
    // Segments let go and their descriptors, closed and unlinked once delete_delay_ms has passed.
    std::vector<std::pair<int64_t, segment>> m_doomed;
    // The ends of recent reads, so a reader that goes on where it stopped needs no index.
    std::pair<int64_t, std::pair<int64_t, uint64_t>> m_cursor[8]{};
    unsigned m_cursor_next{0};
    int64_t m_last_sync_ms{0};
    // Bytes a sync covered, as a moving average slow to rise (an eighth) and quick to fall (half), which decides how a
    // log's room is made.
    uint64_t m_sync_bytes_avg{0};
    // Under never and interval (ring_owner::dirty_limit): written and not known written back, the part of it written
    // since the last writeback began, and whether one runs.
    uint64_t m_dirty{0}, m_wb_pending{0};
    bool m_wb_busy{false};
    void maybe_writeback();
    int64_t m_synced{0};
    // Up to here the log was compacted (the file cleaned-to); what is past it counts as dirty.
    int64_t m_cleaned_to{0};
    // While a start reads a segment, the next one's base, which its batches stay below.
    int64_t m_scan_below{INT64_MAX};
    void set_cleaned_to(int64_t offset);
    // m_recent reaches back to the first batch of the active segment.
    bool m_recent_from_base{true};
    bool m_offline{false};
    std::string m_offline_why;
    uint64_t m_cold_reads{0};
    bool m_destroyed{false};
    // The room being written, and below m_alloc the active segment's file is batches or synced zeros.
    std::shared_ptr<room> m_room;
    uint64_t m_alloc{0};
    bool m_room_failed{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::seglog
