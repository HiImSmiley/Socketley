#pragma once
// A topic written from a db's changes (CDC): its settings `source` (the db's address), `source.collection` and
// `source.key` (a file holding a key of the db's --keys) make shard 0 follow the db's /_replicate, as a replica of the
// db follows it, and write each change of the collection as Debezium writes one: the key {"id": ...}, the value
// {"before","after","source","op","ts_ms"}, a tombstone after a delete. Where it stands is the db's change number; a
// db that no longer holds the changes after it sends everything again, which comes as a snapshot (op "r").
#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "../../shared/http/sse.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/sql/change_event.h"

namespace socketley::stream
{

struct db_change
{
    uint64_t seq{0};
    bool del{false};
    // Part of the whole copy a db sends a follower it has no history for.
    bool snapshot{false};
    // Where that copy ends: nothing to write, and the topic stands at `seq` from here.
    bool synced{false};
    std::string id, owner, doc;
    // The document before the change (a db asked ?before=1 gives it), empty when the db did not say.
    std::string before;
    uint64_t version{0};
    // A sql source's record, made whole by its reader: `id` the key (none when key_null), `doc` the value; and where
    // the topic stands, (seq, skip), once a marker of it is reached.  `truncate`: every row of the table is gone.
    bool rendered{false};
    bool key_null{false};
    bool truncate{false};
    uint32_t skip{0};
};

// The record Debezium's envelope makes of a change of `collection` in the db named `db`.
// `server` is the logical name Debezium's topic.prefix gives (source.name): the envelope's source.name and the
// schemas' prefix; empty, the db's address names both.
void debezium_record(const db_change& c, std::string_view db, std::string_view server, std::string_view collection,
                     int64_t now_ms, bool schemas, std::string& key, std::string& value);

// What a follower makes of the db's /_replicate, apart from the connection: one collection's changes in order, the end
// of a snapshot, and the change number to ask from when it connects again.
class cdc_reader
{
public:
    // From the change after `since`, or with no `since` from a snapshot of what the db holds (Debezium's initial).
    cdc_reader(std::string collection, std::optional<uint64_t> since);

    // One event of the stream; the changes it makes are appended to `out`.
    void take(const socketley::http::sse::received& ev, std::vector<db_change>& out);
    // What `since=` asks for: the last change number seen, or one the db never reached, which it answers with a copy.
    std::string since_query() const;
    uint64_t since() const { return m_since; }
    bool in_snapshot() const { return m_snapshot; }

private:
    void synced(uint64_t at, std::vector<db_change>& out);

    std::string m_collection;
    uint64_t m_since{0};
    bool m_fresh{false};
    bool m_snapshot{false};
    uint64_t m_reset_at{0};
};

// A sql runtime's changes (source=sql://<runtime>/<database>[/<schema.table>,...]) as Debezium's Postgres connector
// writes them with its defaults: per table a key of its primary key's columns (null without one) and the envelope
// {"before","after","source","transaction","op","ts_ms","ts_us","ts_ns"}, a key's change as d, its tombstone and c,
// a truncate as op t.  Where it stands is the feed's (since, skip): each page ends with a marker of its next place,
// so a restart in a page reads it again (at least once, as Debezium).
class sql_cdc_reader
{
public:
    // From the place `at` (since, skip), or with none from a copy of the tables (Debezium's initial snapshot).
    // `rows`: a search index's form instead, a row's key as `id` (its columns' values joined by '-'), its new row as
    // `doc` as to_json writes it, a delete as `del`, a truncate as `truncate`.
    explicit sql_cdc_reader(std::optional<std::pair<uint64_t, uint32_t>> at, bool rows = false);

    // The cdc call's question for the next page.
    std::string query(std::string_view db, std::string_view tables) const;
    // One page's answer: its records appended to `out`, then the marker of its next place.  `server` names the
    // schemas and the source (Debezium's topic.prefix).
    void take(const socketley::json::jvalue& body, std::string_view server, bool schemas, int64_t now_ms,
              std::vector<db_change>& out, std::string& why);
    bool in_snapshot() const { return m_snapshot; }
    bool more() const { return m_more; }
    // The last page began a copy (a reset).
    bool reset_seen() const { return m_reset_seen; }

private:
    struct table
    {
        std::vector<socketley::sql::change_column> columns;
        std::string server;                   // the schemas below are for it
        std::string key_schema, value_schema;
        // Per column what a null is written as: its default, or a NOT NULL column's zero; empty for null itself.
        std::vector<std::string> instead_of_null;
    };
    void record(const socketley::sql::change_record& r, std::string_view server, bool schemas, int64_t now_ms,
                std::vector<db_change>& out);
    void row(const socketley::sql::change_record& r, std::vector<db_change>& out);
    table* table_of(const socketley::sql::change_record& r, std::string_view server);

    bool m_rows{false};
    uint64_t m_since{0};
    uint32_t m_skip{0};
    bool m_fresh{false};
    std::string m_after;
    uint64_t m_at{0};
    bool m_snapshot{false};
    bool m_first{false};
    bool m_more{false};
    bool m_reset_seen{false};
    uint64_t m_last_commit{0};
    std::map<std::string, table> m_tables;
};

// One db followed on a thread of its own; the loop takes what came.
class db_follower
{
public:
    // From the change after `since`, or with no `since` from a snapshot of what the db holds (Debezium's initial).
    db_follower(std::string url, std::string collection, std::string key_file, std::optional<uint64_t> since);
    ~db_follower();
    db_follower(const db_follower&) = delete;
    db_follower& operator=(const db_follower&) = delete;

    // The changes of the collection that came since the last take, in order, at most `most`.
    std::vector<db_change> take(size_t most);
    // Following, or why not.
    std::string state();
    // How many changes wait to be taken, which the thread keeps below a bound before it reads further.
    size_t waiting();

private:
    void main();

    std::string m_url, m_key_file;
    cdc_reader m_reader;
    std::atomic<bool> m_stop{false};
    std::mutex m_mu;
    std::deque<db_change> m_queue;
    std::string m_state{"starting"};
    std::thread m_thread;
};

}   // namespace socketley::stream
