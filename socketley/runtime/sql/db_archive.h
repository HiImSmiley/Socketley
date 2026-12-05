#pragma once
// A sql runtime's archive (--archive, plan sqldb_P61 db_backup): each database's log segments and base backups in an
// S3 bucket, and a restore from them into an empty runtime, to the newest state archived or to a point in time.
//
// Under the archive's prefix each database (`global`, `db/<oid>`) keeps `wal/<segment>`, the log as it is on the disk
// (a segment whole once the next one began, the open one's durable part every ten seconds), and
// `base/<label>/data` with `base/<label>/done`: the page file of a checkpoint and, written last, what makes it whole
// (the checkpoint's `control`, its LSN, its wall clock).  A base without `done` was cut short and is never restored.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/storage/s3_client.h"

class event_loop;
namespace socketley
{
class file_io;
class hash_pool;
}

namespace socketley::sql::db
{

class disk_store;

// A base backup's `done`: what restores its page file.
struct base_done
{
    uint64_t lsn{0}, wall_us{0}, data_bytes{0};
    std::string control;
};
std::string encode_base_done(const base_done& d);
bool decode_base_done(std::string_view text, base_done& out);

// Where an archive URL points: the client's endpoint (no path), the bucket and the prefix (empty or ending in '/').
struct archive_place
{
    socketley::http_target target;
    std::string bucket, prefix;
};
bool parse_archive_url(std::string_view url, archive_place& out, std::string& why);

class archive
{
public:
    archive(event_loop& loop, socketley::file_io& io, socketley::hash_pool& resolver, std::string owner);
    ~archive();
    archive(const archive&) = delete;
    archive& operator=(const archive&) = delete;

    bool configure(std::string_view url, std::string credentials, std::string& why);
    void stop();

    // Each tick, for each database this shard writes: its segments uploaded in order, its first base taken, a base
    // asked for begun, and while none is copied its checkpoints let go again.
    void tick(const std::string& key, disk_store& st);
    // A base backup of `key` on its next tick.
    void ask_base(const std::string& key);
    // The databases not in `live` are gone: nothing more of them is uploaded.
    void keep_only(const std::set<std::string>& live);
    // One line for `backups`: key, newest base, its state, the LSN archived to, the log's durable end, the last error.
    std::string row(const std::string& key, disk_store& st) const;
    bool busy() const;

private:
    struct engine
    {
        bool loaded{false};
        uint64_t archived_end{0};      // complete segments archived up to here
        uint64_t partial_sent{0};      // the open segment's durable end last uploaded
        int64_t partial_at_ms{0};      // the open segment's part goes again no sooner
        int64_t retry_at_ms{0};        // after a failure, nothing is tried before
        bool uploading{false};
        std::string base;              // the newest base whose `done` is in the bucket
        bool base_asked{false}, base_running{false}, release{false};
        bool base_failed{false};       // the last base taken did not reach its `done`
        uint64_t bases{0};
        std::string error;
    };
    void load(engine& e, disk_store& st);
    void save(const std::string& dir, const engine& e) const;
    void upload_segment(const std::string& key, engine& e, disk_store& st, uint64_t start, uint64_t length, uint64_t upto,
                        bool whole);
    void start_base(const std::string& key, engine& e, disk_store& st);
    bool credentials();
    std::string object(const std::string& key, std::string_view rest) const { return m_place.prefix + key + "/" + std::string(rest); }

    event_loop& m_loop;
    socketley::file_io& m_io;
    socketley::hash_pool& m_resolver;
    std::string m_owner;
    archive_place m_place;
    std::string m_credentials;
    std::unique_ptr<socketley::storage::s3_client> m_client;
    std::map<std::string, engine> m_engines;
    std::map<std::string, std::string> m_dirs;   // each key's directory, for saving its state after an upload
    bool m_said{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

// A restore of every database the archive holds into the empty directory `dir`: for each, the newest base at or
// before `at_us` (0: the newest), its log after it, cut before the first bundle logged after `at_us`.
class restore
{
public:
    restore(event_loop& loop, socketley::file_io& io, socketley::hash_pool& resolver, std::string owner);
    ~restore();
    restore(const restore&) = delete;
    restore& operator=(const restore&) = delete;

    void start(std::string_view url, const std::string& credentials, uint64_t at_us, std::string dir,
               std::function<void(bool ok, std::string why)> done);
    // What it is doing, for `backups`.
    const std::string& step() const { return m_step; }
    // The keys it restored (`global`, `db/<oid>`).
    const std::vector<std::string>& restored() const { return m_restored; }

private:
    struct one
    {
        std::string key, label;
        std::vector<uint64_t> segments;
        std::map<uint64_t, uint64_t> segment_bytes;   // each one's size as the listing gave it
    };
    void listed(const std::vector<std::pair<std::string, uint64_t>>& keys);
    void next();
    void fetch_done(one o);
    void fetch_data(one o, base_done d, uint64_t at, int fd);
    void fetch_segments(one o, size_t i);
    void finish(bool ok, std::string why);

    event_loop& m_loop;
    socketley::file_io& m_io;
    socketley::hash_pool& m_resolver;
    std::string m_owner;
    archive_place m_place;
    std::unique_ptr<socketley::storage::s3_client> m_client;
    uint64_t m_at{0};
    std::string m_dir, m_step;
    std::vector<one> m_todo;
    std::vector<std::string> m_restored;
    std::function<void(bool, std::string)> m_done;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql::db
