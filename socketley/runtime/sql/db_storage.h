#pragma once
// One database on the disk (plan sqldb_P61 8.2-8.5): the store of db_store.h over the page file, the log and
// `control`.  A commit goes into the log as one bundle with the others of its turn, its pages are brought in while the
// log syncs, it is applied copy-on-write in log order, and it is published -- readable by new snapshots and answered
// -- once the log has it on the disk.  A checkpoint writes the new pages at their places, syncs, writes `control` and
// drops the log before it; recovery reads `control` and applies the log's bundles after it.
#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "db_btree.h"
#include "db_buffer.h"
#include "db_bulk.h"
#include "db_checkpoint.h"
#include "db_store.h"
#include "db_versions.h"
#include "db_wal.h"

namespace socketley
{
class file_io;
}

namespace socketley::sql::db
{

// The wall clock a logged bundle was written at, in microseconds since the epoch; 0 for one logged before it was kept.
bool bundle_wall_us(std::string_view bundle, uint64_t& wall_us);

class turn_slice;

// A bundle written a piece at a time: the bytes of the whole, cut anywhere.
class bundle_encoder
{
public:
    bundle_encoder(const std::vector<db::commit>& commits, uint64_t first_ts, uint64_t wall_us)
        : m_commits(commits), m_first_ts(first_ts), m_wall_us(wall_us) {}
    // Bytes added to `out` until it holds `want` or the bundle ends (done()); false when the slice ended first.
    bool fill(std::string& out, size_t want, tree_id next_tree, turn_slice* slice);
    bool done() const { return m_step == step::end; }

private:
    enum class step : uint8_t { head, commit, changes, lists, tail, end };
    const std::vector<db::commit>& m_commits;
    uint64_t m_first_ts, m_wall_us;
    step m_step{step::head};
    size_t m_c{0}, m_x{0};
};

// A bundle read as its pieces come, a change at a time: a change a piece's end cuts waits for the next piece.
class bundle_decoder
{
public:
    explicit bundle_decoder(std::vector<db::commit>& out) : m_out(out) {}
    // The whole bundle `whole`, which outlives this, read without a copy.
    bundle_decoder(std::vector<db::commit>& out, std::string_view whole) : m_out(out), m_view(whole), m_last(true) {}
    void add(std::string piece);
    void last() { m_last = true; }
    // Bytes added and not yet read.
    size_t pending() const
    {
        size_t n = m_buf.size();
        for (const std::string& p : m_pieces)
            n += p.size();
        return n;
    }
    enum class state : uint8_t { more, done, bad };
    // Read until the pieces so far end or the slice is spent (more), to the bundle's end, or to bytes that do not read.
    state run(turn_slice* slice);
    uint64_t first_ts{0};
    tree_id next_tree{0};
    uint64_t wall_us{0};

private:
    enum class step : uint8_t { head, commit, changes, lists, tail, end };
    // One item at m_at: true and past it, false short of bytes or with m_bad.
    bool item();
    std::vector<db::commit>& m_out;
    std::deque<std::string> m_pieces;
    std::string m_buf;
    std::string_view m_view;
    size_t m_at{0}, m_c{0}, m_n{0};
    step m_step{step::head};
    bool m_last{false}, m_bad{false}, m_in_order{true};
};

// The log a database's bundles go to on a node of a cluster (--nodes), in place of db::wal: its Raft group's
// (sql_nodes.h), whose index orders a bundle as an LSN does.
class replicated_log
{
public:
    virtual ~replicated_log() = default;
    // `bundle` proposed, this node leading its group; false with the sqlstate and message of the refusal.
    virtual bool propose(std::string bundle, uint64_t& index, uint64_t& term, std::string& sqlstate,
                         std::string& message) = 0;
    // A bundle goes whole in one entry ('B' before its bytes) or in pieces of this size ('F', 'P', 'L' for its
    // first, middle and last): one bundle's pieces are consecutive entries of one term, membership changes aside.
    // Before a bundle that names delta trees, 'R' entries of the same term carry their cells, from which every other
    // node builds the same trees on its own pages.
    static constexpr size_t piece_bytes = 1u << 20;
    // One entry of `kind` ('B', 'F', 'P', 'L', 'R') proposed.
    virtual bool propose_piece(std::string piece, char kind, uint64_t& index, uint64_t& term, std::string& sqlstate,
                               std::string& message) = 0;
    // How many more entries the log takes before it waits for commits; 0 holds the next piece back.
    virtual size_t room() const { return SIZE_MAX; }
    // A checkpoint through `index` is durable: the log up to it may go.
    virtual void checkpointed(uint64_t index) = 0;
    // Whether this node leads the group and takes writes.
    virtual bool leads() const = 0;
    // Where the leader is, for a refusal's hint: "node <name> at <host:port>", empty while none is known.
    virtual std::string leader() const = 0;
    // `done(true)` once this node has published every commit the leader answered before the call (ReadIndex); false
    // when no leader is known or it did not answer in time.
    virtual void read_index(std::function<void(bool)> done) = 0;
};

// A bundle of the log (as wal::replay hands it) read back into its commits, their feeds with them.
bool read_bundle(std::string_view bundle, std::vector<db::commit>& out, uint64_t* wall_us = nullptr);
// Commits as a bundle of the log holds them, for a record kept beside it (a prepared transaction's).
std::string write_bundle(const std::vector<db::commit>& commits);

class disk_store final : public store, private load_pages
{
public:
    struct options
    {
        std::string dir;                        // db/<oid>: data, wal/, control
        size_t cache_bytes{256u << 20};
        bool sync_each_commit{true};            // --fsync always; else the answers do not wait for the disk
        uint64_t checkpoint_bytes{64u << 20};   // log written since the last checkpoint that begins the next
        size_t checkpoint_born_share{1};        // or pages made since it over 1/share of the file's; 0: the log alone
        uint32_t shared_frames{0};              // frames in shared memory other shards read the pages in, 0 for none
        uint32_t shard{0};                      // the shard this owner runs on, its slot in the shared pages
        bool archived{false};                   // --archive: every row in the log, no load's pages instead
        replicated_log* replicated{nullptr};    // --nodes: bundles to the database's Raft group, not db::wal
        uint64_t keep_for_slots{UINT64_MAX};    // the log from here on stays for the replication slots (keep_for_slots)
    };
    // The log from `lsn` on stays for the replication slots; UINT64_MAX lets it go.
    void keep_for_slots(uint64_t lsn) { m_wal.keep_for_slots(lsn); }
    // The log's directory.
    const std::string& wal_dir() const { return m_wal.dir(); }

    disk_store();
    ~disk_store() override;

    // Opened and recovered: `control`'s state with the log after it applied.  With `io` the reads, writes and syncs go
    // through the ring; recovery itself reads and applies before the ring is used.
    bool open(const options& o, socketley::file_io* io, std::string& why);
    // Another shard's view of the database at `dir`, read through the owner's shared pages behind `pages_fd` (which
    // this takes): it reads published states alone and writes nothing.
    bool open_mirror(const std::string& dir, int pages_fd, uint32_t shard, std::string& why);
    bool mirror() const { return m_reader != nullptr; }
    void close();
    // The commits still waiting on the log answered as failed, before what their answers release goes.
    void fail_pending();

    // ── store ────────────────────────────────────────────────────────────────
    snapshot latest() override;
    // On a mirror, the state `v` another shard took and keeps until this returned; an empty snapshot for none.
    snapshot taken_at(const shared_pages::published& v);
    snapshot taken_at(const root& r, uint64_t version) override;
    bool shown_at(uint64_t version, uint64_t& schema_gen) const override;
    step get(const snapshot& s, tree_id t, std::string_view key, row_view& out, std::function<void()> ready) override;
    // The pages tree `t` holds at `s` (btree::count_pages); `end` for a tree not made durable yet.
    step tree_pages(const snapshot& s, tree_id t, uint64_t& pages, std::function<void()> ready);
    step split_keys(const snapshot& s, tree_id t, size_t want, std::string_view lo, std::string_view hi,
                    size_t min_leaves, std::vector<std::string>& out, std::function<void()> ready) override;
    std::unique_ptr<cursor> scan(const snapshot& s, tree_id t, std::string_view from, bool reverse) override;
    step newest_ts(tree_id t, std::string_view key, uint64_t& commit_ts, std::function<void()> ready) override;
    tree_id new_tree() override;
    void commit(std::vector<db::commit> commits, std::function<void(bool, std::vector<uint64_t>)> done) override;
    void pending(tree_id t, std::string_view prefix, bool exact,
                 const std::function<bool(const pending_row&)>& each) override;
    std::shared_ptr<bulk_load> load(bool ascending) override;
    bool takes_loads() const override { return !m_reader && m_pool && !m_opts.archived; }
    std::shared_ptr<bulk_load> spill_run() override;
    bool takes_runs() const override { return !m_reader && m_pool; }
    bool held_back() const override { return m_pool && m_pool->held_back(); }
    void when_caught_up(std::function<void()> then) override
    {
        if (m_pool)
            return m_pool->when_caught_up(std::move(then));
        then();
    }
    bool logs_rows() const override { return m_opts.archived; }
    bool streams_runs() const override { return m_opts.replicated != nullptr; }
    uint64_t answer_lsn() const override { return m_answer_lsn; }
    step get_at(uint32_t root, std::string_view key, row_view& out, std::function<void()> ready) override;
    std::unique_ptr<cursor> scan_at(uint32_t root, std::string_view from, bool reverse) override;
    void sync_loads(std::function<void(bool)> then) override;
    // Pages of loads not yet carried by a checkpoint's root.
    size_t load_pages_open() const;
    // A commit() that returned without answering wrote its bundle to the log, its rows in m_inflight.
    // Not a commit staged (stage()): its rows are on their way before its index is known.
    bool pending_at_log() const override { return !m_reader && !m_last_staged; }
    void next_turn(std::function<void()> f) override;
    void when_durable(uint64_t lsn, std::function<void(bool)> then) override;
    // Pages waiting only for the next checkpoint are not the version store: no snapshot ended would free them.
    uint64_t snapshot_pins() const override { return m_versions ? m_versions->pins() : 0; }
    size_t oldest_snapshot_pins() const override { return m_versions ? m_versions->oldest_pins() : 0; }
    uint64_t retained_bytes() const override { return m_versions ? m_versions->snapshot_pages() * page_size : 0; }
    uint64_t retained_bound() const override { return m_opts.cache_bytes / 4; }
    uint64_t oldest_snapshot_ts() const override { return m_versions ? m_versions->oldest_pinned_ts() : 0; }
    bool all_read_from(uint64_t version) const override;
    bool failure(std::string& sqlstate, std::string& message) override;
    bool commit_refusal(std::string& sqlstate, std::string& message) const override;

    // ── a node of a cluster (--nodes) ────────────────────────────────────────
    // A committed entry of the database's log, in order: a bundle this node proposed in that term is durable, another
    // node's is applied as recovery applies one, an entry at or before the checkpoint opened from is passed over.
    // `bundle` empty for an entry that holds none (a leader's no-op, a membership change).
    // `kind` as replicated_log's entries: 'B', 'F', 'P', 'L', 'R', or 0 for an entry that holds none of them.
    void committed(uint64_t index, uint64_t term, char kind, std::string_view bytes);
    void committed(uint64_t index, uint64_t term, std::string_view bundle)
    {
        committed(index, term, bundle.empty() ? '\0' : 'B', bundle);
    }
    // This node's proposals not yet committed, answered 40003 now (its leadership lost, their fate unknown); they
    // stay in line, applied if the log commits them after all.
    void abandon_pending(const std::string& why);
    // `then` once every bundle through `index` is published (a read round's index, ReadIndex).
    void when_published(uint64_t index, std::function<void()> then);
    // The newest index committed() was given, and the checkpoint's this store opened from or restored.
    uint64_t seen_index() const { return m_seen_index; }
    // Told after another node's bundle that changed the catalog is published, so the catalog is read again.
    std::function<void()> on_foreign_catalog;
    // Each commit as it is published, with its commit_ts: what an index kept in memory follows (db_hnsw.h).
    std::function<void(const db::commit&, uint64_t commit_ts)> on_published;
    // Each record of a prepared transaction another node's bundle wrote (its row) or removed (none), as published.
    std::function<void(std::string_view key, const std::optional<std::string>& row)> on_foreign_prepared;
    uint64_t checkpoint_index() const { return m_ckpt_lsn; }

    // ── upkeep, on the owner's loop turns ────────────────────────────────────
    // Frames trimmed, freed pages taken back, a checkpoint begun when the log or the pages made since ask for one.
    void tick();
    // A checkpoint now; `done(ok)` once `control` holds it.  One at a time.  A paced one spreads its writes until the
    // next is due, and goes at once when another is asked for.
    void checkpoint(std::function<void(bool ok)> done, bool paced = false);
    bool checkpointing() const { return m_ckpt_running; }
    // A checkpoint begun after the running one, if any, so it holds every commit answered before the call.
    void checkpoint_after(std::function<void(bool ok)> done);
    // VACUUM FULL's end: a checkpoint frees what the rebuilt trees replaced, the free pages at the file's end are given
    // up, a second checkpoint records the shorter file and the file is cut to it; `done(ok)`.
    void shrink(std::function<void(bool ok)> done);
    // While held (a base backup copies the last checkpoint's pages), no checkpoint runs: those asked for wait for the
    // last release.
    void hold_checkpoints();
    void release_checkpoints();
    // The log, for the archive: its directory, segments and what is durable.
    wal& log() { return m_wal; }
    const std::string& dir() const { return m_opts.dir; }

    // Why the database takes no more writes (the disk refused one, a page did not read), empty while it does.
    const std::string& broken() const { return m_broken; }
    // Why the database takes no commits for now (a write found the disk full), empty while it does: reads go on, and
    // tick() takes commits again once the disk has room.
    const std::string& read_only() const { return m_full; }
    uint64_t commits() const { return m_commits; }
    uint64_t checkpoints() const { return m_checkpoints; }
    // Where a commit's answer waits, summed in microseconds over its bundles: from the log to the disk, and to the
    // answer (published, in log order); applies that waited for a page read; the log's syncs and their time.
    struct timing
    {
        uint64_t bundles, log_to_durable_us, log_to_answer_us, apply_waits, apply_tries, syncs, sync_us;
    };
    timing commit_timing() const
    {
        return {m_bundles, m_log_to_durable_us, m_log_to_answer_us, m_apply_waits, m_apply_tries, m_wal.syncs(), m_wal.sync_us()};
    }
    uint64_t wal_end() const { return m_opts.replicated ? m_seen_index : m_wal.end(); }
    // Another node's committed entries handed here and not yet read into pages, which a leader paces by; its peak.
    size_t apply_backlog() const;
    size_t apply_backlog_peak() const { return m_backlog_peak; }
    // The rows applies read from delta trees: each once, however often an apply waits for pages.
    uint64_t delta_rows_read() const { return m_delta_rows; }
    // The leader's pace let the next pieces go again.
    void room_opened() { stage(); }
    // The commits logged and not yet answered, those of them not yet on the disk, whether an apply waits for pages
    // and whether the log's sync runs or is owed: where a commit that is not answered stands.
    struct queue
    {
        uint64_t jobs, not_durable;
        bool apply_waiting, wal_syncing;
    };
    queue commit_queue() const
    {
        uint64_t nd = 0;
        for (const auto& j : m_jobs)
            nd += !j->durable;
        return {m_jobs.size(), nd, m_apply_reading, m_wal.syncing()};
    }
    // What the database takes on the disk: the page file and the log a recovery would read.
    uint64_t bytes() const { return (m_pool ? uint64_t(m_pool->file_pages()) * page_size : 0) + log_since_checkpoint(); }
    // What --max-bytes counts: the page file less its free pages, which a write takes before it grows the file, and the log.
    uint64_t used_bytes() const
    {
        return (m_pool ? uint64_t(m_pool->file_pages() - m_pool->free_count()) * page_size : 0) + log_since_checkpoint();
    }
    const buffer_pool& pool() const { return *m_pool; }
    const root& published() const { return m_versions->current(); }
    // The region other shards read this database's published pages in, null without one.
    shared_pages* shared() const { return m_shared.get(); }
    // The owner: pages another shard read from the file, brought into the shared frames.
    void warm(const std::vector<page_no>& pages);
    // A mirror: the catalog generation of the state latest() took last, and the pages it read from the file.
    uint64_t taken_gen() const override { return m_taken_gen; }
    uint64_t taken_schema_gen() const override { return m_taken_schema_gen; }
    // The owner: the schema generation of the version published last, which latest() takes.
    uint64_t schema_gen() const override { return m_schema_gen; }
    // A mirror: the generation the owner has published now, without pinning anything.
    uint64_t published_gen() const { return m_shared ? m_shared->read_root().catalog_gen : 0; }
    std::vector<page_no> take_warm() { return m_reader ? m_reader->take_warm() : std::vector<page_no>{}; }
    const shared_reader* reader() const { return m_reader.get(); }
    // A mirror's: a pidfd on the shard whose pages it maps, -1 once that one has ended.
    int open_owner() const { return m_reader && m_shared ? m_shared->open_owner() : -1; }

private:
    std::shared_ptr<bulk_load> new_load(bool ascending);
    friend class disk_cursor;
    void release(uint64_t epoch) override;

    // One bundle on its way: in the log, then applied, then durable and published.
    struct job
    {
        std::vector<db::commit> commits;
        std::vector<uint64_t> ts;
        uint64_t lsn{0};
        uint64_t term{0};   // --nodes: the term this node proposed it in, 0 for another node's
        bool own{false};      // --nodes: this node's commit
        bool staged{false};   // --nodes: not wholly in the log yet, its pieces proposed by stage()
        uint64_t first_lsn{0}, last_piece{0};   // --nodes: its first entry's index and its last one's proposed so far
        bool runs_out{false}, bundle_begun{false};   // --nodes, own: its delta trees all in 'R' entries; its bundle begun
        std::vector<std::shared_ptr<bulk_load>> loads;   // --nodes, another node's: the delta trees built from its 'R' entries
        uint64_t wall_us{0};
        bool applied{false}, durable{false}, failed{false}, waited{false}, merged{false};
        uint64_t logged_us{0};
        root after{};
        uint64_t version{0};
        std::vector<page_no> replaced;
        std::function<void(bool, std::vector<uint64_t>)> done;
    };

    // The root of tree `t` in the state of catalog root `catalog`; `wait` with `missing` while a catalog page is out.
    step root_of(page_no catalog, tree_id t, page_no& out, page_no& missing);
    // root_of for published state `version`, remembered: every publish (a relocation too) takes a new version.
    step root_at(const root& at, uint64_t version, tree_id t, page_no& out, page_no& missing);
    // Applies `commits` with their commit_ts to `base`; false with the pages to bring in first, or false with `why`
    // for a failure.  A bundle is applied a span of keys at a time, so its pages need not fit the pool at once: the
    // spans done stay done for the next try of the same batch.
    bool apply_bundle(const root& base, const std::vector<db::commit>& commits, const std::vector<uint64_t>& ts,
                      uint64_t lsn, root& out, std::vector<page_no>& missing, std::string& why);
    bool apply_bundle(const root& base, const std::vector<const db::commit*>& commits, const std::vector<uint64_t>& ts,
                      uint64_t lsn, root& out, std::vector<page_no>& missing, std::string& why);
    void pump();
    // --nodes: this node's proposals from `from` on, which the log no longer holds, answered with `sqlstate`.
    void fail_own_from(size_t from, const char* sqlstate, const std::string& why);
    void settle_reads();
    // The log written since the last checkpoint, which begins the next one when over --checkpoint's bytes.
    uint64_t log_since_checkpoint() const { return m_opts.replicated ? m_repl_bytes : m_wal.end() - m_ckpt_lsn; }
    // Pages free to reuse given to the pool.
    void release_pages(const std::vector<page_no>& freed);
    void fail_all(const std::string& why);
    // A write the disk refused: read-only while the disk is full, broken for any other cause or for a failed sync.
    void refused(const std::string& why);
    // `p` brought in, then `then`; a page that does not read breaks the database.
    void bring(page_no p, std::function<void()> then);
    void note_born(page_no p, uint64_t version);
    // ── load_pages ───────────────────────────────────────────────────────────
    char* take(uint64_t load, page_no& p) override;
    void write(page_no p, std::function<void(bool)> done) override;
    page_source& source() override { return *m_pool; }
    void fetch(page_no p, std::function<void()> then) override { bring(p, std::move(then)); }
    void give_back(uint64_t load, const std::vector<page_no>& pages) override;

    options m_opts;
    socketley::file_io* m_io{nullptr};
    std::unique_ptr<shared_pages> m_shared;
    uint64_t m_catalog_gen{0}, m_schema_gen{0};
    std::unique_ptr<shared_reader> m_reader;   // a mirror's pages
    uint64_t m_taken_gen{0}, m_taken_schema_gen{0};
    page_source& src() { return m_reader ? static_cast<page_source&>(*m_reader) : static_cast<page_source&>(*m_pool); }
    // A mirror's page that did not come: an error, as nothing is brought in on a mirror.
    step settled(step st) const { return st == step::wait && m_reader ? step::error : st; }
    std::unique_ptr<buffer_pool> m_pool;
    // The published state into the shared region, and the pages no version or other shard reads freed.
    void show_published();
    void collect();
    std::unique_ptr<versions> m_versions;
    wal m_wal;
    std::string m_control_path;
    tree_id m_next_tree{catalog_tree + 1};
    uint64_t m_next_ts{1};
    std::deque<std::shared_ptr<job>> m_jobs;
    root m_working{};              // the newest applied state, published or not
    uint64_t m_next_version{2};    // the version the next applied bundle will publish as
    // The rows of commits on their way, by tree and key, for newest_ts and pending(); each points into its job.
    struct inflight
    {
        uint64_t commit_ts{0}, lsn{0};
        const std::optional<std::string>* row{nullptr};
    };
    std::map<std::string, inflight, std::less<>> m_inflight;
    // A commit of many changes in (tree, key) order is looked up in its job instead of copied key by key above.
    struct inflight_run
    {
        const job* j{nullptr};
        size_t i{0};
    };
    static constexpr size_t inflight_run_min = 1024;
    // --nodes: a commit of this many changes goes into the log a piece at a time, a slice of a turn each, and every
    // commit after it while it does; one this large in key order is also applied alone, from its own changes.
    static constexpr size_t stage_min_changes = 4096;
    static bool big(const job& j)
    {
        return j.commits.size() == 1 && j.commits[0].in_order && j.commits[0].changes.size() >= stage_min_changes;
    }
    void stage();
    // The first staged job's delta trees into the log as 'R' entries: done, waiting (the window, a page, the next
    // turn: stage() is called again then) or failed (the job with it).
    enum class streamed : uint8_t { done, waiting, next_turn, failed };
    streamed stream_runs(const std::shared_ptr<job>& j, turn_slice& slice);
    struct run_out
    {
        size_t c{0}, d{0};   // the commit and delta tree read now
        std::unique_ptr<cursor> cur;
        std::string buf;
        bool waiting{false};
    };
    std::unique_ptr<run_out> m_rout;
    // Another node's 'R' entries, read a slice at a time into delta trees for the bundle that follows them.
    struct run_in
    {
        uint64_t term{0}, key{0}, gen{0};
        std::deque<std::string> chunks;
        size_t at{0};
        std::shared_ptr<bulk_load> cur;
        std::vector<std::shared_ptr<bulk_load>> loads;
        std::vector<tree_id> trees;
        std::weak_ptr<job> j;   // the bundle naming them, once it began
        bool bound{false}, decoded{false}, paused{false}, sealing{false};
    };
    // Oldest first, each built in turn; only the last is still without its bundle.
    std::deque<std::unique_ptr<run_in>> m_rins;
    uint64_t m_rin_gen{0};
    size_t m_backlog_peak{0};
    // A bundle in the log not yet applied whole: another node's being read or built, or one of this node's staged.
    bool log_open() const
    {
        return m_in || !m_rins.empty() ||
               std::any_of(m_jobs.begin(), m_jobs.end(), [](const std::shared_ptr<job>& j) { return j->staged; });
    }
    bool m_compact_owed{false};   // a checkpoint whose log was not cut, as a bundle was open
    std::string m_cell;
    void read_runs_in();
    void drop_runs_in(const run_in* r);
    // The last stream, still without its bundle, given to job `j` that begins in `term`.
    void bind_open_runs(const std::shared_ptr<job>& j, uint64_t term);
    void runs_in_written(uint64_t gen, bool ok);
    // A bundle of another node read whole: false when it names delta trees no 'R' entries before it built, a bundle
    // its leader gave up; else it waits until they are built.
    bool bind_runs(const std::shared_ptr<job>& j);
    void fail_staged(const std::shared_ptr<job>& j, const std::string& sqlstate, const std::string& why);
    std::unique_ptr<bundle_encoder> m_enc;   // the first staged job's, with what it wrote not yet proposed
    std::string m_enc_buf;
    size_t m_enc_off{0};
    bool m_stage_queued{false}, m_last_staged{false};
    // The pieces of a bundle this node gave up after proposing some: passed over when the log commits them.
    struct piece_range
    {
        uint64_t term{0}, first{0}, last{0};
    };
    piece_range m_dropped_pieces;
    // Another node's bundle whose pieces are committing, read a slice at a time into its job in m_jobs.
    struct incoming
    {
        uint64_t term{0};
        std::shared_ptr<job> j;
        std::unique_ptr<bundle_decoder> dec;
    };
    std::unique_ptr<incoming> m_in;
    bool m_decode_queued{false};
    void decode_incoming();
    // Another node's job read whole: its commit stamps from `first_ts`, the next tree number past its trees.
    void took_foreign(job& j, uint64_t first_ts, tree_id next_tree);
    void drop_incoming();
    // Commits whose changes are freed a slice at a time once answered: a million rows' free holds no turn either.
    std::deque<std::vector<db::commit>> m_graveyard;
    bool m_burying{false};
    void bury(std::vector<db::commit> commits);
    void free_some();
    std::vector<inflight_run> m_inflight_runs;
    // Takes job `j`'s changes out of the rows on their way, once it is applied or failed.
    void drop_inflight(const job& j);
    // Puts job `j`'s changes among the rows on their way.
    void hold_inflight(const job& j);
    // Pages made since the last checkpoint and the version that made them, for the free list `control` records.
    std::unordered_map<page_no, uint64_t> m_born;
    uint64_t m_ckpt_lsn{0};
    uint64_t m_answer_lsn{0};
    bool m_ckpt_running{false};
    std::shared_ptr<std::function<bool(bool hurry)>> m_ckpt_pace;   // the running checkpoint's next writes; false once all are sent
    void pace_checkpoint(bool hurry);
    uint64_t m_ckpt_version{0};   // the version the running checkpoint writes
    std::string m_broken;
    std::string m_full;
    std::vector<std::function<void(bool)>> m_ckpt_next;   // CHECKPOINTs waiting for the running one to end
    uint32_t m_ckpt_holds{0};
    std::vector<std::function<void(bool)>> m_ckpt_held;   // checkpoints asked for while held
    std::string m_row;             // the bytes a get() answered, valid until the next call
    struct root_hit
    {
        uint64_t version{0};
        page_no catalog{0};
        tree_id tree{0};
        page_no page{0};
    };
    root_hit m_roots[16]{};        // root_at's, by tree; version 0 is no published state
    uint64_t m_commits{0}, m_checkpoints{0};
    uint64_t m_bundles{0}, m_log_to_durable_us{0}, m_log_to_answer_us{0}, m_apply_waits{0};
    uint64_t m_apply_tries{0};             // applies that stopped for pages to read, each try counted
    uint64_t m_delta_rows{0};
    bool m_apply_reading{false};           // an apply's pages (or its early writes) are on their way: only their end tries it again
    uint64_t m_heap_owed{0};               // heap frames evicted since the last malloc_trim
    bool m_pause_off{false};
    bool m_apply_yield{false};             // an apply stopped between spans past the turn's budget, to go on next turn               // an early write of a paused apply failed: it goes on over the bound
    // A dropped tree's pages found so far, by its root, kept across the tries its reads take (btree::gather).
    struct drop_walk
    {
        std::vector<page_no> todo, all;
    };
    std::map<page_no, drop_walk> m_drop_walks;
    // VACUUM FULL's move of the small trees past the limit, run once no bundle is being applied.
    void relocate_when_idle();
    bool relocate_small(uint32_t limit, std::vector<page_no>& missing, std::string& why);
    std::function<void(bool)> m_relocated;
    uint32_t m_relocate_limit{0};
    uint32_t m_relocate_tries{0};
    page_no m_drop_base{0};
    // The batch being applied in spans: each tree's changes, views into the batch's commits, how far each is done and
    // the roots that made.  A 200k-row UPDATE over a table four times the pool waited 6 min for all its pages at once.
    struct partial
    {
        uint64_t lsn{0};
        page_no base_catalog{0};
        std::map<tree_id, std::vector<tree_change>> changes;
        std::set<tree_id> created, dropped;
        std::map<tree_id, const loaded_tree*> loaded;
        std::map<tree_id, page_no> roots;
        std::map<tree_id, size_t> done;
        // Each tree's delta trees with their commit_ts, applied in order before its changes; the one being applied
        // and the span of it read so far.
        std::map<tree_id, std::vector<std::pair<const loaded_tree*, uint64_t>>> deltas;
        std::map<tree_id, size_t> delta_at;
        struct delta_span
        {
            std::string from;                        // the key the span starts at
            std::vector<std::string> keys, cells;    // its rows, a cell without its mark; written over by the next span
            std::vector<char> rows;                  // per row: a row, or a delete
            size_t n{0};                             // rows read
            bool end{false};                         // the delta tree ends within it
        };
        // Kept across tries: a try that waits for a page reads none of the span's rows before it again.
        std::map<tree_id, delta_span> spans;
        // A batch of one large commit in key order: each tree's changes are a range of its own, read in place.
        const db::commit* sole{nullptr};
        uint64_t sole_ts{0};
        std::map<tree_id, std::pair<size_t, size_t>> ranges;
    };
    std::unique_ptr<partial> m_partial;
    // The pages of each open load; a commit's are kept by the version that published it until a checkpoint holds
    // that version, and `control` counts both as free, since no root it records reaches them.
    uint64_t m_next_load{0};
    std::unordered_map<uint64_t, std::unordered_set<page_no>> m_load_pages;
    std::vector<std::pair<uint64_t, std::vector<page_no>>> m_loads_published;
    // --nodes: the newest index committed() was given, the bundles' bytes since the last checkpoint, the waiters
    // for durable indexes and for published ones, and the refusal a commit's done(false) reads.
    uint64_t m_seen_index{0};
    uint64_t m_repl_bytes{0};
    std::multimap<uint64_t, std::function<void(bool)>> m_durable_waits;
    std::multimap<uint64_t, std::function<void()>> m_read_waits;
    std::string m_refusal_state, m_refusal_message;
    std::set<uint64_t> m_failed_own;   // indexes of this node's proposals the log did not keep, until a checkpoint passes
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql::db
