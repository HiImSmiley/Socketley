#pragma once
// Mirrors between sites (P3, 6.10): a topic configured `mirror=<source>:<topic>` is a copy of that topic of a source
// named in --replicate, kept with the same offsets — the source's batches appended byte for byte as a follower appends
// its leader's — its partitions grown as the source's grow, and its consumer groups' offsets carried over where the
// local group has no members, so a consumer moved here goes on at the same place. A mirror is read-only until
// `mirror promote` makes it a topic of its own. The source may be any Kafka-compatible cluster.
//
// --replicate  <name>=<host:port>[,<name>=<host:port>…]   (a source without a name is named by its address)
// --replicate-key a file of lines `<name> [mechanism=PLAIN|SCRAM-SHA-256|SCRAM-SHA-512] [user=…] [password=…]
//                 [tls=true] [ca=<file>]`, '#' a comment.
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "stream_kafka_client.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/net/reconnect_policy.h"

class event_loop;

namespace socketley::stream
{

class stream_run;

struct mirror_source
{
    std::string name, host;
    uint16_t port{0};
    kafka_client_auth auth;
    bool tls{false};
    std::string ca;
};

// The sources --replicate and --replicate-key name; false with `why`.
bool parse_mirror_sources(std::string_view list, std::string_view key_file, std::vector<mirror_source>& out,
                          std::string& why);

class mirror
{
public:
    mirror(stream_run& run, event_loop& loop, std::vector<mirror_source> sources);
    ~mirror();
    mirror(const mirror&) = delete;
    mirror& operator=(const mirror&) = delete;

    void stop();
    bool drained() const;
    // Each of the run's ticks: links made, metadata asked, partitions fetched; at shard 0 the mirrors grown and the
    // groups' offsets carried over every minute.
    void tick(int64_t now_ms);

    // `mirror list`: a line a mirrored partition led here: topic, partition, source:topic, local end, source end, lag.
    std::string list() const;
    // The source topic's partition count, asked of the source (for `mirror add`), and the cluster its records were
    // first written at: the topic's own mirror.origin when it is a mirror itself, else the source's cluster id (empty
    // when the source names none); -1 with `why`.
    void partitions_of(const std::string& source, const std::string& topic,
                       std::function<void(int32_t, std::string, std::string)> done);
    bool has_source(std::string_view name) const;

    uint64_t lag() const;
    uint64_t bytes{0}, batches{0}, failures{0}, offsets_carried{0}, checkpoints_carried{0};

private:
    struct broker
    {
        std::string host;
        uint16_t port{0};
    };
    struct link_state
    {
        std::unique_ptr<kafka_client> conn;
        bool fetching{false};
        int64_t dial_after_ms{0};
        // mesh L6's backoff: 200 ms doubling to 30 s, back to the first after an answer.
        socketley::reconnect_policy backoff{200, 30000};
    };
    struct source_state
    {
        mirror_source cfg;
        tls_context tls;
        bool tls_ready{false};
        std::unique_ptr<kafka_client> boot;
        int64_t boot_after_ms{0};
        socketley::reconnect_policy backoff{200, 30000};
        int64_t meta_ms{0};
        bool meta_asked{false};
        std::map<int32_t, broker> brokers;
        // (source topic, partition) → leader id; and each source topic's partition count.
        std::map<std::pair<std::string, int32_t>, int32_t> leaders;
        std::map<std::string, int32_t> counts;
        std::map<std::pair<std::string, int32_t>, int64_t> source_end;
        std::map<int32_t, link_state> links;
        int64_t groups_ms{0};
        bool groups_busy{false};
    };
    // The local mirror topics of a source, source topic → local topic.
    std::map<std::string, std::string> topics_of(const std::string& source) const;
    std::unique_ptr<kafka_client> dial(source_state& s, const std::string& host, uint16_t port);
    void ask_metadata(source_state& s, int64_t now_ms);
    void fetch_from(source_state& s, int32_t broker_id);
    void apply(source_state& s, int32_t broker_id, std::string_view body);
    void grow(source_state& s);
    void carry_groups(source_state& s);
    // MirrorMaker 2's checkpoints (P4): a topic <source>.checkpoints.internal here, which MM2 wrote while it copied
    // that source to this stream, read on from where it was, each group's upstream offset of a mirrored topic
    // committed on the mirror (whose offsets are the source's) where the group has none there yet, so a move from
    // MM2 to these mirrors takes the groups along.
    void import_checkpoints(source_state& s);
    std::map<std::pair<std::string, int32_t>, int64_t> m_checkpoints_read;

    stream_run& m_run;
    event_loop& m_loop;
    std::map<std::string, std::unique_ptr<source_state>> m_sources;
    std::vector<std::unique_ptr<kafka_client>> m_dead;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::stream
