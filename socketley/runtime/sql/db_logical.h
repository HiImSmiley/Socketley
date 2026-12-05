#pragma once
// A database's logical replication to the outside (plan sqldb_P61 P3, pgoutput): its replication slots, the committed
// changes no slot has confirmed yet as Postgres' text values, and the walsender that sends them as pgoutput.
// The LSN of a commit is its commit ts, which grows across restarts; a slot's confirmed_flush is one.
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
    uint64_t restart{0};     // restart_lsn: the oldest change it may still be sent
    uint32_t active_pid{0};  // the connection streaming it, 0 for none
    uint32_t owner_pid{0};   // a temporary slot's connection, which drops it at its end
};

// A table's shape as a Relation message names it, kept while a change of it is in the ring.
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
};

// One row change of a committed transaction, its values as Postgres' text output.
struct logical_change
{
    static constexpr uint32_t null_len = 0xffffffffu;
    uint64_t ts{0};
    uint64_t xid{0};
    int64_t ts_us{0};
    char op{'c'};   // c insert, u update, d delete, t truncate
    bool last{false};
    std::shared_ptr<const logical_rel> rel;
    std::vector<std::pair<uint32_t, uint32_t>> before, after;   // per column of rel: offset and length in blob
    std::string blob;
    // Per publication with a row filter on the table when it committed: 1 the old row passed it, 2 the new one.
    std::vector<std::pair<uint32_t, uint8_t>> passes;
    size_t bytes() const
    {
        return blob.size() + 8 * (before.size() + after.size() + passes.size()) + sizeof(logical_change);
    }
};

class logical_log
{
public:
    explicit logical_log(db_engine& e) : m_e(e) {}
    ~logical_log();
    logical_log(const logical_log&) = delete;
    logical_log& operator=(const logical_log&) = delete;

    // The slots of the database's directory read back at its start, their ring rebuilt from the feeds the store read
    // from the log after floor_of(dir) (`whole` false: the log no longer reaches back that far).
    void open(std::string dir, std::vector<disk_store::fed_commit> feeds, bool whole);
    // The log position the slots' feeds are kept from (written beside the slots), 0 for none.
    static uint64_t floor_of(const std::string& dir);
    const std::map<std::string, replication_slot>& slots() const { return m_slots; }
    replication_slot* slot(std::string_view name);

    // A new slot at the newest commit, once every transaction begun before its changes were kept has ended: `done`
    // with its consistent point, or an error.
    void create(replication_slot s, std::function<void(db_error, uint64_t consistent)> done);
    db_error drop(std::string_view name);
    // The connection `pid` ended: its temporary slots go and its streams let go of theirs.
    void session_ended(uint32_t pid);
    // A subscriber's standby status: every commit up to `lsn` is safe there.
    void confirm(std::string_view name, uint64_t lsn);

    // A transaction's changes as text against `view`, before it commits: the ring's entries and the feed its commit
    // writes into the log, which a restart reads back without the catalog of that time.
    struct encoded
    {
        std::vector<logical_change> changes;
        std::string feed;
        bool whole{true};
    };
    void encode(bool whole, const std::vector<txn::captured>& cs, const std::shared_ptr<const catalog_view>& view,
                encoded& out);
    // A transaction committed at `ts`, its changes kept while a slot exists (null: encoded by no one, none kept).
    void committed(uint64_t ts, uint64_t xid, encoded* e);
    bool on() const { return !m_slots.empty(); }
    // Whether a commit's changes are encoded: a slot exists or is being made.
    bool wants() const { return !m_slots.empty() || !m_pending.empty(); }
    uint64_t head() const { return m_head; }
    // Every commit after it is in the ring; a stream from before it cannot be served.
    uint64_t from() const { return m_from; }
    const std::deque<logical_change>& ring() const { return m_ring; }
    size_t kept_bytes() const { return m_bytes; }
    // Streams come back for more when a commit lands.
    uint64_t listen(std::function<void()> f);
    void unlisten(uint64_t id);
    // The runtime's tick: slots' confirmed positions written, the ring trimmed to what a slot still needs.
    void tick();

    // The ring's bound: past it the oldest slot loses its place (Postgres' max_slot_wal_keep_size).
    static constexpr size_t max_ring_bytes = 256u << 20;

private:
    struct shape
    {
        std::shared_ptr<const logical_rel> rel;
        std::shared_ptr<const catalog_view> held;
        const relation_desc* seen{nullptr};
        std::vector<type_ref> types;
        std::vector<uint16_t> all;
        std::vector<int> column_of;
        std::shared_ptr<const missing_values> missing;
    };
    shape* shape_of(const relation_desc& r, const std::shared_ptr<const catalog_view>& view);
    bool values_of(const shape& s, std::string_view row, std::vector<std::pair<uint32_t, uint32_t>>& side,
                   std::string& blob);
    void capture(bool on);
    void save();
    // A feed read back (encode's format) appended to the ring at `ts`; false when it names a shape no file holds.
    bool replay(uint64_t ts, uint64_t xid, int64_t at_us, std::string_view feed);
    // The shapes a feed names, in <dir>/slot_shapes: each made durable before a commit's feed can name it.
    void load_shapes();
    void save_shape(const logical_rel& r);
    // The floor moved on to the newest checkpoint at or before every durable slot's confirmed position.
    void advance_floor();
    void trim();
    void tell();

    db_engine& m_e;
    std::string m_dir;
    std::map<std::string, replication_slot> m_slots;
    bool m_dirty{false};
    std::deque<logical_change> m_ring;
    size_t m_bytes{0};
    uint64_t m_from{0}, m_head{0};
    uint64_t m_versions{0};
    std::unordered_map<oid, shape> m_shapes;
    // Shapes the file holds: by number (logical_rel::version), and each relation's newest.
    std::unordered_map<uint64_t, std::shared_ptr<const logical_rel>> m_saved;
    std::unordered_map<oid, std::shared_ptr<const logical_rel>> m_saved_of;
    int m_shapes_fd{-1};
    bool m_shapes_broken{false};   // a shape the file could not take: a restart loses the ring from there
    // The log position the feeds are kept from, and the checkpoints since (position, commit_ts) that may move it.
    uint64_t m_floor{0};
    std::deque<std::pair<uint64_t, uint64_t>> m_ckpts;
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
    zone m_utc;
    arena m_arena;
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
        uint32_t pid{0};
    };
    walsender(db_engine& e, options o, std::function<void(std::string_view)> send, std::function<bool()> room,
              std::function<void(db_error)> ended);
    ~walsender();
    // Refused before it streams: the slot taken, gone, or behind the ring; empty when it may begin.
    db_error check() const;
    void start();
    // The client's CopyData while it streams ('r' standby status, 'h' hot standby feedback).
    void feedback(std::string_view body);
    // Sends what the ring holds past the stream's place, while the connection has room.
    void pump();
    // The runtime's tick: a keepalive asking for an answer once the stream was quiet ten seconds.
    void tick(int64_t now_us);
    void stop();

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
    // Whether a row passes the stream's filters of operation `op` (0 insert, 1 update, 2 delete): `side` 1 the old
    // row, 2 the new one.
    static bool passes(const published& p, int op, const logical_change& c, uint8_t side);
    published publication_of(const logical_rel& rel);
    void keepalive(bool reply);

    db_engine& m_e;
    options m_o;
    std::function<void(std::string_view)> m_send;
    std::function<bool()> m_room;
    std::function<void(db_error)> m_ended;
    uint64_t m_listener{0};
    uint64_t m_sent{0};      // the last commit sent whole
    size_t m_at{0};          // the ring's index of the next change, valid while m_sent is the ring's
    std::unordered_map<oid, uint64_t> m_told;   // relation -> the version its Relation message named
    std::unordered_map<oid, published> m_pub;
    std::shared_ptr<const catalog_view> m_pub_view;
    int64_t m_last_us{0};
    bool m_stopped{false};
    bool m_pumping{false};
    std::string m_buf;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql::db
