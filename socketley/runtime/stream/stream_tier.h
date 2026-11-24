#pragma once
// Tiered storage (P3, 6.9, 8.6; Kafka's KIP-405): the sealed segments of a topic with remote.storage.enable=true copied
// to a bucket (--storage, --credentials) as objects with their indexes, producer snapshot and leader epochs, a
// manifest a partition in the bucket naming them, the local log kept for local.retention.* and only what is in the
// bucket let go; a fetch below the local start read back from the bucket in pieces cached on the disk (--cache), sent
// by sendfile from the cache; the retention of the topic applied to the bucket too.
//
// Objects: <cluster id>/<topic>-<topic id>/<partition>/<base, 20 digits>-<leader epoch>.{log,index,timeindex,snapshot,
// epochs} and <cluster id>/<topic>-<topic id>/<partition>/manifest.json. The manifest alone lets a topic be restored
// from the bucket (`tier restore`).
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "stream_tier_manifest.h"
#include "stream_topics.h"
#include "../../shared/persist/segment_log.h"
#include "../../shared/storage/s3_client.h"
#include "../../shared/storage/storage_target.h"
#include "../../shared/util/lru_index.h"

class event_loop;
class file_io;
class hash_pool;

namespace socketley::stream
{

class stream_run;
struct partition;

class tier
{
public:
    tier(stream_run& run, event_loop& loop, file_io& io, hash_pool& resolver, socketley::storage::storage_target target,
         socketley::storage::storage_credentials cred, std::string data_dir, uint64_t cache_bytes, std::string cluster_id,
         std::string owner);
    ~tier();
    tier(const tier&) = delete;
    tier& operator=(const tier&) = delete;

    void stop();
    // Each of the run's ticks: the client made once the storage's address is known, uploads moved on, the bucket's
    // retention, the partitions' manifests read where they are not.
    void tick(int64_t now_ms);

    // A partition kept here of a tiered topic: its manifest read (then its retention limit set and, when this shard
    // leads it, its sealed segments queued); `leads` false for a follower, which only keeps its limit.
    void watch(const topic_meta& t, partition& p, bool leads);
    // A partition no longer kept here, or a topic no longer tiered.
    void forget(const std::string& topic, int32_t index);
    void sealed(const std::string& topic, int32_t index, int64_t base, int64_t end, const std::string& path);

    // Offsets in the bucket: the first, the last (-1 for none), and the end of what was uploaded (-1 none).
    int64_t remote_start(const std::string& topic, int32_t index) const;
    int64_t remote_last(const std::string& topic, int32_t index) const;
    int64_t remote_bytes(const std::string& topic, int32_t index) const;
    // The first offset of the remote segment holding a timestamp at or past `ts`, -1 for none.
    int64_t offset_for_time(const std::string& topic, int32_t index, int64_t ts) const;

    enum class got : uint8_t { ok, pending, none };
    // The bytes from the batch holding `offset`, out of the cache; pending while they are fetched (`wake` then).
    got read(const std::string& topic, int32_t index, int64_t offset, uint32_t max, seglog::span& out,
             std::function<void()> wake);

    // `tier status`: a line a partition watched here.
    std::string status() const;
    // The cluster's id once its controller's log names it, under which this stream's own objects are kept.
    void set_cluster_id(std::string id) { m_cluster_id = std::move(id); }
    // `tier restore`: the manifests in the bucket for `topic` (empty: every topic), each one's topic id, partitions and
    // range, as lines "<topic> <topic id> <partitions>"; `done` with the lines or an error.
    // With `cluster`, only that cluster's manifests (a read replica's origin).
    void find_manifests(const std::string& topic, std::function<void(bool, std::string)> done,
                        const std::string& cluster = {});

    uint64_t uploaded_bytes{0}, upload_failures{0}, reads{0}, cache_bytes{0};
    uint64_t backlog() const;

private:
    struct part_state
    {
        std::string topic, topic_id;
        // The cluster id its objects are kept under when not this stream's: a read replica's origin (P4), or the
        // cluster a restore found them under (remote.storage.cluster).
        std::string cluster;
        int32_t index{0};
        // A read replica: none of its objects uploaded or let go by this stream, its manifest reloaded often.
        bool replica{false};
        bool leads{false}, loaded{false}, loading{false}, uploading{false};
        tier_manifest m;
        std::deque<std::pair<int64_t, int64_t>> queue;   // sealed segments to upload, [base, end)
        std::map<int64_t, std::string> paths;            // their files
        int64_t last_reload_ms{0};
        // Each remote segment's offset index, as fetched.
        std::map<int64_t, std::vector<std::pair<int32_t, int32_t>>> indexes;
        // The indexes being fetched, and the fetches woken when each is here.
        std::map<int64_t, std::vector<std::function<void()>>> index_loading;
    };
    struct cache_entry
    {
        int fd{-1};
        std::string path;
        uint64_t start{0}, len{0};
    };

    static std::string key_of(std::string_view topic, int32_t index);
    std::string prefix_of(const part_state& s) const;
    part_state* state(const std::string& topic, int32_t index);
    const part_state* state(const std::string& topic, int32_t index) const;
    bool ready();
    void load_manifest(part_state& s);
    void set_limit(part_state& s);
    void upload_next(part_state& s);
    void retain(part_state& s, int64_t now_ms);
    void fetch_index(part_state& s, const remote_segment& seg, std::function<void()> wake);
    // A piece of `size` bytes from `pos` (or the one on its way that holds it), and `ahead` more after it as each comes.
    void fetch_piece(part_state& s, const remote_segment& seg, uint64_t pos, uint64_t size, std::function<void()> wake,
                     unsigned ahead);
    // The piece from `pos` on unless on the disk or on its way: past the segment's end, the next segment's index and
    // first piece.
    void read_ahead(part_state& s, const remote_segment& seg, uint64_t pos, unsigned ahead);
    const cache_entry* cached(const std::string& prefix, uint64_t pos, std::string* key);
    void evict();

    stream_run& m_run;
    event_loop& m_loop;
    file_io& m_io;
    hash_pool& m_resolver;
    socketley::storage::storage_target m_target;
    socketley::storage::storage_credentials m_cred;
    std::string m_cache_dir;
    uint64_t m_cache_limit;
    std::string m_cluster_id, m_owner;
    std::unique_ptr<socketley::storage::s3_client> m_client;
    std::map<std::string, part_state> m_parts;
    // key "<topic>/<partition>/<base>/<start>" → a piece of a remote segment on the disk.
    socketley::util::lru_index<cache_entry> m_cache;
    struct in_flight
    {
        uint64_t start{0}, size{0};
        std::vector<std::function<void()>> wakes;
    };
    // Pieces on their way, by the key their cache entry will have, and the fetches woken when each is on the disk.
    std::map<std::string, in_flight> m_fetching;
    int64_t m_last_retain_ms{0};
    bool m_told_unreachable{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::stream
