#pragma once
#include "../../shared/persist/segment_log_batch.h"
// What a stream knows of its topics, shared by every shard: each topic's id, its partitions and the shard that leads
// each, and the settings given it, kept in <state>/stream/<name>/meta/topics, which shard 0 writes and the others
// read again when it tells them it changed.
#include <atomic>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kafka/kafka_wire.h"
#include "../../shared/persist/segment_log.h"
#include "../../shared/persist/replaced_file.h"

namespace socketley::stream
{

// One topic setting of Kafka's TopicConfig: its name, its default as text, and whether its value is a number.
struct config_key
{
    const char* name;
    const char* fallback;
    enum kind : uint8_t { number, text, boolean, policy, list } type;
};
const std::vector<config_key>& topic_config_keys();
const config_key* find_config_key(std::string_view name);
// A setting no answer shows the value of, as Kafka hides a password: the inbox's secret.
inline bool config_is_secret(std::string_view name) { return name == "inbox.secret"; }
// The broker's own topics, which a client neither makes nor writes: __ as Kafka's, and socketley.* where the daemon's
// events and audit go.
inline bool topic_is_daemons(std::string_view name) { return name.starts_with("__") || name.starts_with("socketley."); }
// Settings that name an address, a file or a secret of the operator's: set from the CLI only, never by a client's
// CreateTopics or AlterConfigs.
inline bool config_is_operators(std::string_view name)
{
    return name == "source" || name.starts_with("source.") || name == "inbox" || name.starts_with("inbox.") ||
           name == "mirror" || name.starts_with("mirror.") || name == "remote.storage.cluster";
}
// Why `value` is no value for the setting, empty when it is.
std::string config_value_refusal(const config_key& k, std::string_view value);

struct topic_meta;
// A topic's settings, looked up by a literal key without a std::string made for it on every request.
using topic_configs = std::map<std::string, std::string, std::less<>>;
// The codec compression.type names for batches the stream builds itself (none for producer and uncompressed).
socketley::seglog::codec built_codec(const topic_meta& t);
// compression.type=uncompressed: a produced compressed batch is kept opened.
bool compression_is_uncompressed(const topic_meta& t);

struct topic_meta
{
    std::string name;
    socketley::kafka::uuid id{};
    // The broker that leads each partition (1000 × node + shard; on one node, the shard).
    std::vector<int32_t> owners;
    // In a cluster (P2): each partition's replicas (the first its preferred leader), its in-sync replicas, and its
    // leader epoch; empty where a partition has its leader alone at epoch 0, as on one node.
    std::vector<std::vector<int32_t>> replicas, isr;
    std::vector<int32_t> epochs;
    // A reassignment under way (AlterPartitionReassignments): the replicas each partition gains and loses; while it
    // runs `replicas` holds the target's followed by those it loses, and once every one it gains is in sync the
    // ones it loses leave (Kafka's adding and removing replicas). Empty where none runs.
    std::vector<std::vector<int32_t>> adding, removing;
    // KIP-966's eligible leader replicas: those that left the in-sync set while it was under min.insync.replicas,
    // which hold every record up to the watermark and may lead cleanly when no in-sync replica lives.
    std::vector<std::vector<int32_t>> elr;
    // The settings given explicitly; the rest are the broker's.
    topic_configs configs;
    bool internal{false};
};

inline std::vector<int32_t> replicas_of(const topic_meta& t, size_t p)
{
    return p < t.replicas.size() && !t.replicas[p].empty() ? t.replicas[p] : std::vector<int32_t>{t.owners[p]};
}
inline std::vector<int32_t> isr_of(const topic_meta& t, size_t p)
{
    return p < t.isr.size() && !t.isr[p].empty() ? t.isr[p] : std::vector<int32_t>{t.owners[p]};
}
inline size_t replica_count(const topic_meta& t, size_t p)
{
    return p < t.replicas.size() && !t.replicas[p].empty() ? t.replicas[p].size() : 1;
}
inline size_t isr_count(const topic_meta& t, size_t p)
{
    return p < t.isr.size() && !t.isr[p].empty() ? t.isr[p].size() : 1;
}
inline int32_t epoch_of(const topic_meta& t, size_t p) { return p < t.epochs.size() ? t.epochs[p] : 0; }
inline std::vector<int32_t> adding_of(const topic_meta& t, size_t p)
{
    return p < t.adding.size() ? t.adding[p] : std::vector<int32_t>{};
}
inline std::vector<int32_t> removing_of(const topic_meta& t, size_t p)
{
    return p < t.removing.size() ? t.removing[p] : std::vector<int32_t>{};
}
// The cluster's lists made as long as the partitions, each empty one filled with what the default says, before one of
// them is set.
inline void fill_cluster_lists(topic_meta& t)
{
    const size_t n = t.owners.size();
    t.replicas.resize(n);
    t.isr.resize(n);
    t.epochs.resize(n);
    t.adding.resize(n);
    t.removing.resize(n);
    for (size_t i = 0; i < n; ++i)
    {
        if (t.replicas[i].empty())
            t.replicas[i] = {t.owners[i]};
        if (t.isr[i].empty())
            t.isr[i] = {t.owners[i]};
    }
}
inline std::vector<int32_t> elr_of(const topic_meta& t, size_t p)
{
    return p < t.elr.size() ? t.elr[p] : std::vector<int32_t>{};
}
// The eligible leader replicas after the in-sync set went from `before` to `after`: those back in sync leave it; those
// that left while the set is under min.insync.replicas join it; a set at min.insync.replicas or more needs none.
void update_elr(topic_meta& t, size_t p, const std::vector<int32_t>& before, const std::vector<int32_t>& after);
inline bool reassigning(const topic_meta& t, size_t p) { return !adding_of(t, p).empty() || !removing_of(t, p).empty(); }
// min.insync.replicas: the in-sync replicas acks=all needs, 1 unless the topic says more.
inline int64_t min_insync(const topic_meta& t)
{
    const auto it = t.configs.find("min.insync.replicas");
    int64_t v = 1;
    if (it != t.configs.end())
        std::from_chars(it->second.data(), it->second.data() + it->second.size(), v);
    return v < 1 ? 1 : v;
}

struct broker_defaults
{
    int64_t retention_ms{7ll * 86400 * 1000};
    int64_t retention_bytes{-1};
    int64_t segment_bytes{1ll << 30};
    int32_t partitions{1};
    seglog::sync_policy sync{seglog::sync_policy::always};
    int64_t flush_ms{1000};
};

// A topic's setting as given, or as the broker has it.
std::string config_value(const topic_meta& t, const broker_defaults& d, const config_key& k);
// remote.storage.enable=true on a topic that is not compacted nor internal (KIP-405 tiers no compacted topic).
bool tiered(const topic_meta& t);
// The segment log's options for a topic's partitions.
seglog::options log_options(const topic_meta& t, const broker_defaults& d);
int32_t max_message_bytes(const topic_meta& t);
// cleanup.policy names compact, so every record needs a key and the cleaner keeps the newest of each.
bool compacted(const topic_meta& t);
bool log_append_time(const topic_meta& t);

class topic_store
{
public:
    // The file the topics are kept in, read now; false with `why` when it exists and cannot be read.
    bool load(const std::string& path, std::string& why);
    // Written whole and renamed over the old one, synced with its directory unless `sync` says less (shard 0's
    // journal is then what holds the topics on the disk, and this file what its siblings read).
    bool save(std::string& why, socketley::durability sync = socketley::durability::data_and_dir) const;
    // One topic as a line of the file, and back.
    static std::string line_of(const topic_meta& t);
    static bool parse_line(std::string_view line, topic_meta& t);
    void set_path(std::string path) { m_path = std::move(path); }
    const std::string& path() const { return m_path; }

    const topic_meta* find(std::string_view name) const;
    const topic_meta* find(const socketley::kafka::uuid& id) const;
    topic_meta* find_mut(std::string_view name);
    const std::map<std::string, topic_meta>& all() const { return m_topics; }
    // The broker's settings a client changed (leader.replication.throttled.rate and the follower's), kept with the
    // topics as `broker <key>=<value>` lines so every shard and node reads the same.
    const topic_configs& broker() const { return m_broker; }
    void set_broker(const std::string& key, std::string value)
    {
        if (value.empty())
            m_broker.erase(key);
        else
            m_broker[key] = std::move(value);
    }
    void put(topic_meta t)
    {
        std::string n = t.name;
        m_topics[n] = std::move(t);
        m_generation = next_generation();
    }
    bool erase(std::string_view name)
    {
        m_generation = next_generation();
        return m_topics.erase(std::string(name)) > 0;
    }
    // Moves whenever the set of topics may have changed, so what was resolved against them is resolved again. Drawn
    // from one count for the process, so a store loaded afresh and moved in (topics_changed) never repeats a value
    // an earlier set had.
    uint64_t generation() const { return m_generation; }
    static uint64_t next_generation()
    {
        static std::atomic<uint64_t> count{0};
        return count.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    // Why `name` is no topic name Kafka takes, empty when it is.
    static std::string name_refusal(std::string_view name);
    static socketley::kafka::uuid new_id();
    static std::string id_text(const socketley::kafka::uuid& id);
    // Kafka's shortened base64 of a topic id, as its tools print it.
    static std::string id_base64(const socketley::kafka::uuid& id);

private:
    std::string m_path;
    std::map<std::string, topic_meta> m_topics;
    topic_configs m_broker;
    uint64_t m_generation{next_generation()};
};

// A topic as a --topics file declares it: `topic <name> [setting=value …] [compact] [delete]` a line, '#' a comment.
// Any Kafka topic key is a setting; besides them `partitions=<n>`, `replicas=<n>`, `keep=<duration>|forever`
// (retention.ms), the word `compact` (cleanup.policy=compact), and the inbox's `header=`, `fields=`, `secret=`,
// `prefix=`, `encoding=`, `tolerance=` for inbox.*. The word `delete` lets the topic go; nothing else does.
struct declared_topic
{
    std::string name;
    int32_t partitions{0};   // 0: the broker's --partitions when made, unchanged after
    int32_t replicas{0};     // 0: the broker's --replicas
    bool remove{false};
    topic_configs configs;
    size_t line{0};
};
// The file's topics; false with `why` naming the line, the first refused.
bool parse_declared_topics(std::string_view text, std::vector<declared_topic>& out, std::string& why);

// The record Kafka keeps a committed offset in (__consumer_offsets key v1, value v3), so the file reads as Kafka's.
std::string offset_key(std::string_view group, std::string_view topic, int32_t partition);
std::string offset_value(int64_t offset, int32_t leader_epoch, std::string_view metadata, int64_t commit_ms);
bool parse_offset_key(std::string_view key, std::string& group, std::string& topic, int32_t& partition);
bool parse_offset_value(std::string_view value, int64_t& offset, int32_t& leader_epoch, std::string& metadata,
                        int64_t& commit_ms);

}   // namespace socketley::stream
