#pragma once
// A topic written from a db's changes (CDC): its settings `source` (the db's address), `source.collection` and
// `source.key` (a file holding a key of the db's --keys) make shard 0 follow the db's /_replicate, as a replica of the
// db follows it, and write each change of the collection as Debezium writes one: the key {"id": ...}, the value
// {"before","after","source","op","ts_ms"}, a tombstone after a delete. Where it stands is the db's change number; a
// db that no longer holds the changes after it sends everything again, which comes as a snapshot (op "r").
#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "../../shared/http/sse.h"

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
