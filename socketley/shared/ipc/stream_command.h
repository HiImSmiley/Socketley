#pragma once
// The words the daemon, a sibling shard and other runtimes send a stream's worker over the request channel: a frame
// opening with command_prefix, a verb byte, then its fields as socketley::bytes writes them.
#include "daemon_request.h"
#include <cstdint>
#include <string>
#include <vector>
#include <string_view>

#include "../util/byte_codec.h"
#include "call_markers.h"

namespace socketley::stream
{

enum class verb : uint8_t
{
    topics = 1,          // -> a line per topic
    topic_create = 2,    // name, partitions, "k=v" lines -> "ok" or "error: ..."
    topic_delete = 3,    // name
    topic_show = 4,      // name -> its partitions and settings
    where = 5,           // topic, partition (or all ones for "pick by key"), key -> "<partition> <shard>"
    produce = 6,         // topic, partition, key, key null, value, "k=v" header lines [, value null] -> "<partition> <offset>"
    consume = 7,         // topic, partition, from (as text), count [, wait ms [, hold ms]] -> records
    groups = 8,          // -> a line per group
    group_show = 9,      // name -> members and offsets with lag
    topics_changed = 10, // shard 0 to a sibling: read the topics file again
    kafka = 11,          // a sibling to shard 0: a Kafka request only it answers, as bytes -> the answer's bytes
    publish = 12,        // another runtime's record: topic, key, key null, value, "k=v" header lines [, value null] -> "<p> <offset>"
    lag = 13,            // group or "" -> "group\ttopic\tpartition\tcommitted\tend" lines, end -1 when led elsewhere
    end = 14,            // topic, partition -> "<high watermark>"
    commit = 15,         // group, topic, partition, offset, metadata -> "ok" or "error: ...", at the group's shard
    lag_all = 16,        // group or "" -> lag's lines from every shard, each end from the shard that leads it
    ends = 17,           // -> "topic\tpartition\tend" a line, for the partitions this shard leads
    spans = 18,          // wait ms, then topic, partition, offset, max bytes each -> where each one's records lie
    checkpoint = 19,     // hold seconds -> "ok": checkpoints written, retention and compaction swaps held that long
    topic_alter = 20,    // name, partitions (0: as they are), "k=v" lines, "k=" to take one away -> "ok" or "error: ..."
    group_delete = 21,   // group -> "ok" or "error: ...", at the group's shard
    acl_list = 22,       // -> the --acl file's rules and the API's, a line each as the file has them
    verify = 23,         // topic or "" -> a line per segment whose CRC fails, then "checked <segments> <batches>"
    routes_list = 26,    // -> a line a rule: n, text, delivered, retried, dead letters, records behind, last error
    route_retry = 27,    // n -> "ok": the rule's waits and tries cleared, what it stands at sent again now
    records_delete = 28, // topic, partition, offset -> "ok": the log starts there (DeleteRecords), at the leader
    acl_add = 29,        // a rule line as --acl has it -> "ok": kept with the API's rules (meta/acl)
    acl_remove = 30,     // a rule line -> "ok" or "error: ..."
    user_set = 31,       // name, password -> "ok": SCRAM-SHA-256 and -512 credentials in meta/scram
    user_del = 32,       // name -> "ok" or "error: ..."
    user_list = 33,      // -> a name a line, with the mechanisms it has
    partitions = 34,     // -> a line per partition this shard leads: topic, partition, start, end, bytes, offline
    export_records = 35, // topic, storage runtime, bucket, prefix, from (as consume), to offset (-1 none) -> "<objects> <records>"
    cluster_isr = 36,    // topic, partition, leader broker, n, n brokers -> "ok": a leader's in-sync replicas changed, at shard 0
    producer_ids = 37,   // -> "<first>": a block of 1000 producer ids, claimed in the controller's log
    partition_release = 38,   // topic, partition -> "ok": the shard lets the partition go for a move (closed clean)
    partition_move = 39,      // topic, partition, to shard -> "ok": at shard 0, the partition moved to another shard
    shard_load = 40,          // -> "<topic>\t<p>\t<bytes>\n" each partition the shard leads, bytes since the last ask
    nodes_list = 41,          // -> a line a node: name, number, client, node, rack, voter|learner, up|down|self, controller|-
    nodes_promote = 42,       // -> "ok": this node made the controller's only voter (two nodes whose voter is gone)
    elect = 43,               // topic ("" every), partition (u32, ~0 every), flag unclean -> a line each "<t>\t<p>\t<result>"
    reassign = 44,            // topic, partition, n, n brokers -> "ok": its replicas moved (a shard of this node: a move)
    lease = 45,               // u64 until (wall ms) -> "ok": shard 0 tells a sibling how long the node may lead
    relay = 46,               // u32 node, u32 shard, payload -> its answer: a command for a broker of any node
    txn_allow = 47,           // topic, partition, u64 pid, u16 epoch -> "ok": the coordinator lets a transaction in
    txn_marker = 48,          // topic, partition, u64 pid, u16 epoch, flag commit, u32 coordinator epoch -> "ok"
    txn_group_marker = 49,    // group, u64 pid, u16 epoch, flag commit -> "ok": at the group's coordinator
    txn_topic = 50,           // -> "ok": __transaction_state made where it is made (shard 0, the controller)
    internal_topic = 51,      // name -> "ok": an internal topic (__share_group_state) made where it is made
    share_state_read = 52,    // key -> "v<state>" or "none", at the leader of the key's __share_group_state partition
    share_state_write = 53,   // key, state (empty: forget it) -> "ok" once replicated
    share_reset = 54,         // key -> "ok": a share-partition's leader reads its state again
    tier_status = 55,         // -> a line a tiered partition: topic, partition, role, segments, bytes, range, backlog, state
    tier_restore = 56,        // topic ("" every) -> "<n> topics": topics made from the manifests in the bucket
    mirror_list = 57,         // -> a line a mirrored partition led here
    mirror_add = 58,          // topic, source, source topic -> "ok": a mirror made with the source's partitions
    mirror_promote = 59,      // topic -> "ok": a mirror made a topic of its own, writable
    txn_add = 60,             // id, u64 pid, u32 epoch, n × (topic, partition), n × group -> "ok" or "error <code>":
                              // KIP-890 part 2, a leader or group coordinator adding to a transaction at its coordinator
    replica_sizes = 61,       // -> a line each replica the shard holds: topic, partition, bytes, bytes written since open
    node_sizes = 62,          // -> the same for every shard of the node, at its shard 0
    nodes_reload = 63,        // flag every node -> a line a node: "<name> ok" or "<name> error: ...": the nodes file read again
    nodes_drain = 64,         // name, flag undrain, i64 throttle -> "ok ...": at the controller, the node's replicas move off
    nodes_remove = 65,        // name -> "ok": at the controller, a drained node no longer one of the cluster's
    nodes_balance = 66,       // flag dry run, i64 throttle -> the moves planned, a line each: replicas spread by bytes
    share_groups = 67,        // group ("" all) -> "group <g>\t<members>\t<epoch>" for the groups coordinated here and
                              // "part <g>\t<topic>/<p>\t<start>\t<in flight>\t<acquired>\t<archived>" for its share-partitions
    nats_ws = 68,             // u8 op, u32 shard, u64 conn, bytes -> "ok": NATS over --web's WebSocket between a shard
                              // and shard 0 (1 open with the peer, 2 bytes in, 3 closed; 4 bytes out, 5 close)
    streams_purge = 69,       // group, topic, u32 partition, u64 offset, principal, host -> "ok" or "no: ...": at a
                              // Streams group's coordinator, whether its member may DeleteRecords on its repartition topic
    web_consumer = 120,       // principal, flag admin, peer, method, path, query, body, accept, content type, flag keep
                              // alive, cors -> the whole HTTP answer of a REST consumer instance kept on this shard
    lag_time = 25,       // topic, partition, offset -> the time of the batch holding it in ms, or -1
    publish_batch = 24,  // topic, n, then n times key, key null, value, "k=v" header lines, value null
                         // -> a line each in order, "<p> <offset>" or "error: ..."
};

// What a stream's own shards and nodes say to each other, taken from them (and the daemon) alone: another runtime
// naming one would write a transaction's markers, let a partition go, or forge a lease (B.90).
constexpr bool internal_verb(verb v)
{
    switch (v)
    {
        case verb::topics_changed: case verb::cluster_isr: case verb::producer_ids: case verb::partition_release:
        case verb::shard_load: case verb::lease: case verb::relay: case verb::txn_allow: case verb::txn_marker:
        case verb::txn_group_marker: case verb::txn_topic: case verb::internal_topic: case verb::share_state_read:
        case verb::share_state_write: case verb::share_reset: case verb::txn_add: case verb::replica_sizes:
        case verb::node_sizes: case verb::streams_purge:
            return true;
        default:
            return false;
    }
}

// Whether the runtime the request channel stamped (`from`, empty for the daemon) may send `v` to the stream `owner`:
// a public verb any runtime, an internal one the stream's own shards and nodes (stamped with its name) and the daemon.
inline bool may_send(verb v, std::string_view from, std::string_view owner)
{
    return !internal_verb(v) || from.empty() || from == owner;
}

inline std::string command(verb v)
{
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(v));
    return w.take();
}

// Records another runtime hands a stream at once, each placed as publish_request() places one.
struct batch_record
{
    std::string key, value, headers;
    bool key_null{true}, value_null{false};
};
inline std::string publish_batch_request(std::string_view topic, const std::vector<batch_record>& records)
{
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::publish_batch));
    w.bytes(topic);
    w.u32(static_cast<uint32_t>(records.size()));
    for (const auto& r : records)
    {
        w.bytes(r.key);
        w.flag(r.key_null);
        w.bytes(r.value);
        w.bytes(r.headers);
        w.flag(r.value_null);
    }
    return w.take();
}

// A record another runtime hands a stream (an mqtt route, a notification, the daemon's events): the stream picks the
// partition by the key, as the Java client would, and the shard that leads it appends it. A topic named socketley.*
// is made on first use.
// A null value, a compacted topic's tombstone, says so after the headers.
inline std::string publish_request(std::string_view topic, std::string_view key, bool key_null, std::string_view value,
                                   std::string_view header_lines = {}, bool value_null = false)
{
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::publish));
    w.bytes(topic);
    w.bytes(key);
    w.flag(key_null);
    w.bytes(value);
    w.bytes(header_lines);
    if (value_null)
        w.flag(true);
    return w.take();
}

// How long the daemon waits on a stream's worker for a verb, and a CLI that sends one waits for its answer a little longer.
constexpr int ask_s = long_ask_s;
constexpr int answer_s = long_answer_s;

// A record for a partition moving between directories is answered this at once, nothing written, and sent again by
// its sender: the daemon waits on each ask, so one held through the move held every command behind it.
constexpr std::string_view dir_moving_reply = "is moving to another directory; nothing was written, send it again";

}   // namespace socketley::stream
