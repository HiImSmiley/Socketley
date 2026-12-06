#pragma once
// A database's logical replication to the outside (plan sqldb_P61 P3, pgoutput): its replication slots, the newest
// committed changes as their rows are stored, and the walsender that renders them as pgoutput.  The LSN of a commit is
// the store's log position after its bundle, as pg_current_wal_lsn() counts; a slot's confirmed_flush is one.  A
// stream behind the in-memory changes reads them from the log, where each commit names its changes beside its rows.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/sql/pg_logical.h"
#include "db_catalog.h"
#include "db_storage.h"
#include "db_txn.h"
#include "db_types.h"

namespace socketley::sql::db
{

class db_engine;
class walsender;

struct replication_slot
{
    std::string name, plugin{"pgoutput"};
    bool temporary{false}, two_phase{false}, failover{false};
    uint64_t confirmed{0};   // confirmed_flush_lsn: every commit up to it the subscriber has
    uint64_t restart{0};     // restart_lsn: the log from here on stays for it
    uint32_t active_pid{0};  // the connection streaming it, 0 for none
    uint32_t owner_pid{0};   // a temporary slot's connection, which drops it at its end
    // pg_stat_replication_slots' counts since the start or a reset: transactions decoded for the slot's streams, and
    // those past the memory bound, sent from their file (spill) or in blocks before their commit (stream).
    struct counts
    {
        uint64_t spill_txns{0}, spill_count{0}, spill_bytes{0};
        uint64_t stream_txns{0}, stream_count{0}, stream_bytes{0};
        uint64_t total_txns{0}, total_bytes{0};
        int64_t reset_us{0};   // pg_stat_reset_replication_slot's time, 0 for never
    } stats;
};

// A table's shape as a Relation message names it and as its stored rows decode, kept while a change of it is unsent.
struct logical_rel
{
    oid id{0};
    std::string schema, table;
    char replica_identity{'d'};
    struct column
    {
        std::string name;
        uint32_t type_oid{0};
        int32_t typmod{-1};
        bool key{false};
    };
    std::vector<column> columns;
    uint64_t version{0};   // a new one each time the table's columns change
    // Its stored rows: each stored column's type and the column of `columns` it is (-1: dropped), and what a row
    // stored before ADD COLUMN reads for the columns it lacks.
    std::vector<type_ref> types;
    std::vector<uint16_t> all;
    std::vector<int> column_of;
    std::shared_ptr<const missing_values> missing;
};

// A committed transaction's changes moved to a file past txn::capture_bound (txn::capture_spill's records), kept
// until every slot has confirmed its commit.
struct logical_spill
{
    std::string path;
    uint64_t count{0}, bytes{0};
    std::unordered_map<tree_id, std::shared_ptr<const logical_rel>> rels;   // by the tree its changes name
};

// One row change of a committed transaction, its rows as stored.
struct logical_change
{
    uint64_t lsn{0};   // its commit's
    uint64_t xid{0};
    int64_t ts_us{0};
    char op{'c'};   // c insert, u update, d delete, x: the changes of `spill`, before the ones after it
    bool last{false};
    std::shared_ptr<const logical_rel> rel;
    std::string before, after;   // empty: none
    // Per publication with a row filter on the table when it committed: 1 the old row passed it, 2 the new one.
    std::vector<std::pair<uint32_t, uint8_t>> passes;
    std::shared_ptr<const logical_spill> spill;
    size_t bytes() const { return before.size() + after.size() + 8 * passes.size() + sizeof(logical_change); }
};

class logical_log
{
public:
    explicit logical_log(db_engine& e) : m_e(e) {}
    ~logical_log();
    logical_log(const logical_log&) = delete;
    logical_log& operator=(const logical_log&) = delete;

    // The slots of the database's directory read back at its start; their streams read what they lack from the log.
    void open(std::string dir);
    // The oldest place a durable slot of the directory's needs the log from, UINT64_MAX for none.
    static uint64_t restart_of(const std::string& dir);
    const std::map<std::string, replication_slot>& slots() const { return m_slots; }
    // pg_stat_reset_replication_slot: the slot's counts, or every slot's for none, set to 0 at `now` (Postgres' epoch,
    // µs); false where no slot has that name.
    bool reset_stats(const std::optional<std::string>& name, int64_t now);
    // The streams running, for pg_stat_replication.
    const std::set<walsender*>& senders() const { return m_senders; }
    replication_slot* slot(std::string_view name);
    // Whether the log no longer holds what the slot needs (Postgres' wal_status "lost").
    bool lost(const replication_slot& s) const;

    // A new slot at the newest commit, once every transaction begun before its changes were kept has ended: `done`
    // with its consistent point, or an error.
    void create(replication_slot s, std::function<void(db_error, uint64_t consistent)> done);
    db_error drop(std::string_view name);
    // The connection `pid` ended: its temporary slots go and its streams let go of theirs.
    void session_ended(uint32_t pid);
    // A subscriber's standby status: every commit up to `lsn` is safe there.
    void confirm(std::string_view name, uint64_t lsn);

    // What a transaction's commit writes into the log for the slots (db::commit::feed): its changes by key, the rows
    // its bundle does not hold beside them, and the file of its oldest changes if it spilled; made before it commits.
    struct encoded
    {
        std::string feed;
        bool whole{true};
        int64_t at_us{0};
        std::vector<std::shared_ptr<const logical_rel>> rels;   // per captured change kept, its shape
        std::unique_ptr<txn::capture_spill> file;
        std::shared_ptr<logical_spill> spill;
    };
    // `inline_rows`: the commit's bundle may not hold its rows as captured (a DDL rewrote them, pages hold them).
    void encode(txn& t, const std::shared_ptr<const catalog_view>& view, bool inline_rows, encoded& out);
    // A transaction committed at `lsn`, its changes kept while a slot exists (`take`: their rows may be moved from).
    void committed(uint64_t lsn, uint64_t xid, encoded* e, std::vector<txn::captured>& cs, bool take);
    bool on() const { return !m_slots.empty(); }
    // Whether a commit's changes are encoded: a slot exists or is being made.
    bool wants() const { return !m_slots.empty() || !m_pending.empty(); }
    // The newest commit's LSN, and the log's end (pg_current_wal_lsn()).
    uint64_t head() const { return m_head; }
    uint64_t wal_end() const;
    // Every commit after it is in the ring; a stream from before it reads the log.
    uint64_t from() const { return m_from; }
    const std::deque<logical_change>& ring() const { return m_ring; }
    size_t kept_bytes() const { return m_bytes; }
    // Streams come back for more when a commit lands.
    uint64_t listen(std::function<void()> f);
    void unlisten(uint64_t id);
    // The runtime's tick: slots' confirmed positions written, the ring and the log trimmed to what a slot still needs.
    void tick();

    // The ring's bound: past it the oldest changes go, and a stream behind them reads the log.
    static constexpr size_t max_ring_bytes = 64u << 20;

    // A commit's feed read back from the log at `lsn`, logged at `at_us`: its changes onto `out`, the rows it names by
    // their place among the bundle's changes.  False with `why` when it does not read or says the changes were lost.
    bool read_feed(uint64_t lsn, const db::commit& c, int64_t at_us, std::deque<logical_change>& out, std::string& why);
    // The shape a feed names by number, from the file of shapes.
    std::shared_ptr<const logical_rel> shape(uint64_t version) const;
    const std::string& dir() const { return m_dir; }

private:
    struct shape_cache
    {
        std::shared_ptr<const logical_rel> rel;
        std::shared_ptr<const catalog_view> held;
        const relation_desc* seen{nullptr};
    };
    std::shared_ptr<const logical_rel> shape_of(const relation_desc& r, const std::shared_ptr<const catalog_view>& view);
    void capture(bool on);
    // The slots file written whole and made durable before this returns: a slot made or dropped is on disk when answered.
    void save();
    // The same off the loop, for the confirmed positions a tick writes: the syncs on the ring, the rename once the data is down.
    void save_async();
    // The slots' text, and the positions a restart reads back from it.
    std::string slots_text(uint64_t& restart, uint64_t& confirmed) const;
    // The shapes a feed names, in <dir>/slot_shapes: each made durable before a commit's feed can name it.
    void load_shapes();
    void save_shape(const logical_rel& r);
    void trim();
    void tell();
    void tell_now();
    // The spill files no slot needs any more (every one confirmed past their commit) unlinked.
    void drop_spills(uint64_t confirmed);

    db_engine& m_e;
    std::string m_dir;
    std::map<std::string, replication_slot> m_slots;
    bool m_dirty{false};
    int64_t m_saved_us{0};
    uint64_t m_saved_restart{UINT64_MAX}, m_saved_confirmed{UINT64_MAX};
    static constexpr int64_t save_every_us = 5'000'000;
    // Every save takes the next number; one on the ring renames only if no save began after it.
    uint64_t m_save_gen{0};
    bool m_saving{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::deque<logical_change> m_ring;
    size_t m_bytes{0};
    uint64_t m_from{0}, m_head{0};
    uint64_t m_versions{0};
    std::unordered_map<oid, shape_cache> m_shapes;
    // Shapes the file holds: by number (logical_rel::version), and each relation's newest.
    std::unordered_map<uint64_t, std::shared_ptr<const logical_rel>> m_saved;
    std::unordered_map<oid, std::shared_ptr<const logical_rel>> m_saved_of;
    int m_shapes_fd{-1};
    bool m_shapes_broken{false};   // a shape the file could not take: what names it cannot be read back
    // The spill files of committed transactions by their commit's LSN (UINT64_MAX: one found at the start).
    std::multimap<uint64_t, std::string> m_spills;
    bool m_telling{false};
    std::map<uint64_t, std::function<void()>> m_listeners;
    uint64_t m_next_listener{1};
    // Slots being made: each waits for the transactions begun before its changes were kept.
    struct pending
    {
        replication_slot s;
        uint64_t before{0};
        std::function<void(db_error, uint64_t)> done;
    };
    std::vector<pending> m_pending;
    friend class walsender;
    std::set<walsender*> m_senders;   // ticked for their keepalives
};

// One START_REPLICATION: the slot's changes after `from`, as pgoutput inside XLogData, to `send` (a CopyData body);
// the subscriber's standby status through feedback().
class walsender
{
public:
    struct options
    {
        std::string slot;
        uint64_t from{0};
        int proto{1};
        std::vector<std::string> publications;
        bool messages{false};
        bool streaming{false};   // streaming on or parallel: a spilled transaction goes in blocks before its commit
        uint32_t pid{0};
        // Who streams, for pg_stat_replication.
        std::string user, application, client;
        int32_t port{-1};
    };
    walsender(db_engine& e, options o, std::function<void(std::string_view)> send, std::function<bool()> room,
              std::function<void(db_error)> ended);
    ~walsender();
    // Refused before it streams: the slot taken, gone, or lost; empty when it may begin.
    db_error check() const;
    void start();
    // The client's CopyData while it streams ('r' standby status, 'h' hot standby feedback).
    void feedback(std::string_view body);
    // Sends what follows the stream's place, while the connection has room.
    void pump();
    // The runtime's tick: a keepalive asking for an answer once the stream was quiet ten seconds.
    void tick(int64_t now_us);
    void stop();

    // pg_stat_replication's row of this stream: what was sent, what the subscriber says it wrote, flushed and applied,
    // and when its last status was sent (Postgres' epoch, µs).
    struct state
    {
        uint64_t sent{0}, write{0}, flush{0}, apply{0};
        int64_t reply_us{0}, start_us{0};
    };
    const options& opts() const { return m_o; }
    state progress() const;
    bool caught_up() const;

    // A spilled transaction goes in pieces this large, and in blocks of this many bytes when streamed.
    static constexpr size_t spill_read_bytes = 4u << 20;

private:
    // Whether `rel` of the commit's catalog is published to this stream, and which of its operations.
    struct published
    {
        bool any{false}, insert{false}, update{false}, remove{false}, truncate{false};
        std::vector<bool> columns;   // empty: every column
        // Per operation (insert, update, delete): the publications whose row filter a row must pass, one of them;
        // UINT32_MAX first when a publication of that operation has none.
        std::vector<uint32_t> filters[3];
    };
    static bool passes(const published& p, int op, const logical_change& c, uint8_t side);
    const published& publication_of(const logical_rel& rel);
    void keepalive(bool reply);
    // The changes of the log after m_sent into m_cold, a segment at a time; false: the stream ended with an error.
    bool read_cold();
    // One change sent (false: not published here); `lsn` its commit's.
    void send_change(const logical_change& c, uint64_t lsn);
    // The pgoutput message in m_buf as one XLogData at `lsn`.
    void xlog(uint64_t lsn, bool ends = false);
    // What the stream has sent through: past the last commit sent while no commit after it publishes anything.
    uint64_t sent_through() const;
    // The next piece of the spilled transaction `c`, after m_spill_done of its changes, into m_spill_part.
    bool read_spill(const logical_change& c);
    void fail(db_error e);

    db_engine& m_e;
    options m_o;
    state m_state;
    replication_slot* m_slot{nullptr};   // the slot streamed, which cannot be dropped while it is active
    uint64_t m_txn_bytes{0};             // what the transaction being sent has sent so far
    std::function<void(std::string_view)> m_send;
    std::function<bool()> m_room;
    std::function<void(db_error)> m_ended;
    uint64_t m_listener{0};
    uint64_t m_sent{0};      // the last commit sent whole
    // The transaction being sent: its commit's LSN, how many of its entries are sent, and whether it began.
    uint64_t m_txn{0};
    size_t m_entry{0};
    bool m_begun{false}, m_streamed{false}, m_in_block{false};
    uint32_t m_blocks{0};
    std::unordered_map<oid, uint64_t> m_stream_told;   // Relation messages of the streamed transaction
    // In a spilled entry: its changes sent so far, the file offset after them, and the piece read.
    uint64_t m_spill_done{0}, m_spill_at{0};
    std::deque<logical_change> m_spill_part;
    // Behind the ring: the log's changes read ahead, and the log position read up to.
    std::deque<logical_change> m_cold;
    uint64_t m_cold_at{0};
    std::unordered_map<oid, uint64_t> m_told;   // relation -> the version its Relation message named
    std::unordered_map<oid, published> m_pub;
    std::shared_ptr<const catalog_view> m_pub_view;
    int64_t m_last_us{0};
    bool m_stopped{false};
    bool m_pumping{false};
    std::string m_buf, m_msg, m_text;
    std::vector<std::pair<uint32_t, uint32_t>> m_cols;
    std::vector<pg::tuple_value> m_row, m_old;
    std::vector<datum> m_vals;
    std::unique_ptr<bool[]> m_nulls;
    size_t m_nulls_n{0};
    arena m_arena;
    zone m_utc;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql::db
