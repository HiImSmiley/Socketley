#pragma once
// A stream shard's running half: its Kafka listeners and connections, the partitions it leads and their segment logs,
// the producers they have seen, fetches waiting for records, the consumer groups it coordinates and their offsets.
//
// Every shard is a broker of its own, at -p plus one plus its index when there are several, and every shard answers
// the bootstrap port with the whole metadata, so a client sends each partition to the shard that leads it and no byte
// of a record crosses between shards. Shard 0 writes the topics file; the others are told to read it again.
//
// Under --no-cluster every shard answers as broker 0 on -p: what another shard leads is asked of it as a Kafka request
// of its own, and a fetch has the leading shard name the span of its file, which this shard then sends by sendfile.
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <deque>
#include <set>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <tuple>
#include <utility>
#include <vector>

#include <unistd.h>

#include "stream_acl.h"
#include "stream_groups.h"
#include "stream_quota.h"
#include "stream_routes.h"
#include "stream_cdc.h"
#include "../../shared/http/outbound_http.h"
#include "../../shared/http/notifier.h"
#include "../../shared/net/reconnect_policy.h"
#include "stream_scram.h"
#include "stream_tokens.h"
#include "stream_topics.h"
#include "stream_txn.h"
#include "stream_share.h"
#include "stream_tier.h"
#include "stream_mirror.h"
#include "stream_nats.h"
#include "stream_amqp.h"
#include "stream_principal_map.h"
#include "stream_nodes.h"
#include "stream_replica.h"
#include "stream_web.h"
#include "kafka/kafka_messages.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/crypto/password_file.h"
#include "../../shared/crypto/service_keys.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/crypto/sasl.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/ipc/request_channel.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/persist/segment_log.h"
#include "../../shared/persist/watched_file.h"
#include "../../shared/persist/meta_journal.h"
#include "../../shared/http/session_verifier.h"

class stream_instance;

namespace socketley::stream
{

class stream_cluster;
class replica_fetcher;

// What a producer last wrote to a partition: its epoch and its last five batches, so a retry is answered with the
// offsets the first try took and a gap is refused.
struct producer_entry
{
    int16_t epoch{-1};
    struct batch
    {
        int32_t first_seq, last_seq;
        int64_t base, last;
    };
    std::deque<batch> recent;
    int64_t last_ts{-1};
    // The first offset of its transaction open in the partition, -1 for none (Kafka's currentTxnFirstOffset).
    int64_t txn_first{-1};
};

struct fetch_wait;

struct partition
{
    std::string topic;
    int32_t index{0};
    std::unique_ptr<seglog::log> log;
    std::unordered_map<int64_t, producer_entry> producers;
    // In a cluster (P2): whether this shard leads it or follows it as a replica, and the broker that leads it.
    bool leader{true};
    int32_t leader_broker{-1};
    // Being let go for a move to another shard (no writes taken), and the bytes produced since shard 0 last asked.
    bool releasing{false};
    // Whether refresh_roles has set its role once (a partition opened here starts led until then).
    bool role_known{false};
    // Transactions (P3): the producers allowed a transaction here by its coordinator (AddPartitionsToTxn), each with
    // its epoch and the first offset it wrote (-1 none yet), which holds the last stable offset back; and the
    // aborted ones a read_committed fetch is told of (kept in <dir>/aborted-txns).
    struct open_txn
    {
        int16_t epoch;
        int64_t first{-1};
    };
    std::map<int64_t, open_txn> txns;
    std::vector<txn::aborted> aborted;
    uint64_t bytes_in{0};
    // Every byte a client wrote here since it opened, for the balance across nodes (bytes_in is the shards').
    uint64_t bytes_in_total{0};
    // The replicated high watermark, the least end of the in-sync replicas, which consumers read up to; -1 for a
    // partition of one replica, which reads to its log's.
    int64_t hw{-1};
    // On its leader: each follower's end as its last fetch said, when it last reached the leader's end, and the
    // acks=all answers waiting for the watermark to pass their records.
    std::map<int32_t, int64_t> follower_leo;
    std::map<int32_t, int64_t> follower_caught_ms;
    // Each waits for the watermark to pass `end`; told 0 then, or an error: REQUEST_TIMED_OUT past `deadline_ms`
    // (the produce's timeout), NOT_ENOUGH_REPLICAS_AFTER_APPEND when the in-sync set fell under
    // min.insync.replicas meanwhile, NOT_LEADER_OR_FOLLOWER when the partition left this shard.
    struct hw_wait
    {
        int64_t end;
        std::function<void(int16_t)> fn;
        int64_t deadline_ms;
    };
    std::vector<hw_wait> hw_waiters;
    std::vector<std::weak_ptr<fetch_wait>> waiting;
};

// Memory, or a span of a segment through a descriptor of its own (a dup), so a topic deleted or compacted while the
// answer is still going out leaves the send reading the file it began with.
struct piece
{
    std::string mem;
    int fd{-1};
    uint64_t pos{0};
    uint64_t len{0};

    piece() = default;
    explicit piece(std::string m) : mem(std::move(m)) {}
    piece(int file, uint64_t at, uint64_t n) : fd(::dup(file)), pos(at), len(n) {}
    piece(piece&& o) noexcept : mem(std::move(o.mem)), fd(std::exchange(o.fd, -1)), pos(o.pos), len(o.len) {}
    piece& operator=(piece&& o) noexcept
    {
        if (this != &o)
        {
            if (fd >= 0)
                ::close(fd);
            mem = std::move(o.mem);
            fd = std::exchange(o.fd, -1);
            pos = o.pos;
            len = o.len;
        }
        return *this;
    }
    piece(const piece&) = delete;
    piece& operator=(const piece&) = delete;
    ~piece()
    {
        if (fd >= 0)
            ::close(fd);
    }
};

struct kconn : socketley::http::server_conn
{
    bool authed{false};
    std::string principal;
    int64_t opened_ms{0};
    // The request being answered later, its bytes held at the front of `in`.
    uint32_t held_frame{0};
    // Produce requests taken while an earlier one waits for its batches to be durable, in the order they came: the
    // correlation id each answers and, once given, the answer, which goes out only after every one before it. Their
    // batches join the same sync as the first's, so a client that keeps several requests in flight pays one sync
    // for all of them rather than one each.
    struct pending_answer
    {
        int32_t correlation{0};
        bool ready{false};
        std::string frame;
    };
    std::deque<pending_answer> answers_in_order;
    // What goes after `out`: memory and spans of segment files, in order.
    std::deque<piece> pieces;
    int sock_flags{-1};
    std::string client_id;
    // ApiVersions v3's client software (KIP-511), and its KIP-714 instance id once one is given.
    std::string software_name, software_version;
    socketley::kafka::uuid telemetry_id{};
    // The address it reached this shard at, which the metadata names when --domain does not.
    std::string local_host;
    // Accepted on this shard's own broker port rather than the bootstrap port.
    bool on_own{false};
    // `pieces` are being sent, and no request is read until they have gone.
    bool pumping{false};
    // Reads of the front piece out of the disk, in flight or done and waiting for an earlier one: given to `out` in
    // their order, each moved, not copied. `cold_ahead` is how far past the piece's position they reach.
    struct cold_read
    {
        std::string buf;
        uint64_t pos{0};
        bool done{false};
        bool ok{true};
    };
    std::deque<std::shared_ptr<cold_read>> cold;
    uint64_t cold_ahead{0};
    // A request a sibling shard passed on, answered into `out` and not to a socket.
    bool forwarded{false};
    // A Produce v12 waits for its transaction's coordinator to add its partitions; nothing after it is taken meanwhile.
    bool txn_adding{false};
    // The SASL mechanism SaslHandshake agreed (0 none, 1 PLAIN, 2 SCRAM-SHA-256, 3 SCRAM-SHA-512, 4 OAUTHBEARER),
    // and its exchange.
    uint8_t sasl{0};
    std::unique_ptr<socketley::sasl::scram_server> scram;
    // SaslHandshake v0 agreed a mechanism, so the frames that follow are bare SASL tokens until it is done.
    bool bare_sasl{false};
    // Signed in by a delegation token (P4): its id, while it stands; such a connection makes and renews no token.
    std::string token_id;
    // The peer is this machine, where PLAIN on a port without TLS gives the password to nobody else.
    bool loopback{false};
    // When the access token it signed in with expires, after which it must sign in again (KIP-368); 0 for never.
    int64_t session_ends_ms{0};
    // A person's sign-in by token, which ends the connection when the account no longer stands.
    std::string idp_sub, idp_sid;
    int64_t idp_signed_in_ms{0};
    // The throttle its next answer carries, and until when no request of it is read after (KIP-219).
    int64_t throttle_ms{0};
    int64_t muted_until_ms{0};
    bool muted{false};
    // Signed in by an idp token of an admin account, which without --acl may do the cluster's administration.
    bool idp_admin{false};
    // Handed over by another node's shard 0 (the controller's node answers it).
    bool from_node{false};
    // Signed in as another node of the cluster (its fetchers' `__node.<name>`), which alone fetches as a replica.
    bool node_peer{false};
    // The idp account's groups at its sign-in, each a principal Group:<name> an --acl may name.
    std::vector<std::string> groups;
    // Signed in by an account whose --users or --keys line says admin, which without --acl administers the stream.
    bool admin{false};
    // Where the account it signed in with stands (1 --users, 2 --keys, 3 the SCRAM API), and a fingerprint of what its
    // line held then (no secret kept per connection): a line changed or removed ends the connection.
    uint8_t account_from{0};
    uint64_t account_print{0};
    // A forwarded request's ticket on the channel, or with `on_done` the shard's own sub-request it answers.
    uint64_t ticket{0};
    std::function<void(bool, std::string_view)> on_done;
};

// What the shard leading a partition named of it for a fetch: its marks, and the span of the file the records are in,
// this shard's own descriptor of it.
struct part_got
{
    int16_t error{0};
    int64_t hw{-1}, start{-1};
    int fd{-1};
    uint64_t pos{0};
    uint32_t len{0};
    // For read_committed: the last stable offset and the aborted transactions in the span, (producer, first).
    int64_t lso{-1};
    std::vector<std::pair<int64_t, int64_t>> aborted;

    part_got() = default;
    part_got(part_got&& o) noexcept
        : error(o.error), hw(o.hw), start(o.start), fd(std::exchange(o.fd, -1)), pos(o.pos), len(o.len), lso(o.lso),
          aborted(std::move(o.aborted)) {}
    part_got& operator=(part_got&& o) noexcept
    {
        if (this != &o)
        {
            if (fd >= 0)
                ::close(fd);
            error = o.error;
            hw = o.hw;
            start = o.start;
            fd = std::exchange(o.fd, -1);
            pos = o.pos;
            len = o.len;
            lso = o.lso;
            aborted = std::move(o.aborted);
        }
        return *this;
    }
    part_got(const part_got&) = delete;
    part_got& operator=(const part_got&) = delete;
    ~part_got()
    {
        if (fd >= 0)
            ::close(fd);
    }
};

// A fetch session (KIP-227): the partitions a consumer fetches and what it was last told of each, so its next fetch
// names only what changed on its side and is answered only with what changed on ours.
// The partition of an internal topic (__consumer_offsets, __transaction_state, __share_group_state) a key's state is
// kept in and whose leader coordinates it: FNV-1a 64 of the key, as FindCoordinator answers and the coordinator checks.
inline size_t internal_partition_of(std::string_view key, size_t partitions)
{
    uint64_t h = 14695981039346656037ull;
    for (const char c : key)
    {
        h ^= static_cast<uint8_t>(c);
        h *= 1099511628211ull;
    }
    return partitions ? static_cast<size_t>(h % partitions) : 0;
}

struct fetch_session
{
    int32_t id{0};
    // The epoch the next incremental fetch must carry, once the full answer that opened the session advanced it to 1.
    int32_t epoch{0};
    int64_t last_used_ms{0};
    // The shard's count of session uses at this one's last use: which was used least recently, exactly (the coarse
    // clock gives many sessions the same millisecond).
    uint64_t last_use{0};
    struct entry
    {
        std::string topic;
        socketley::kafka::uuid topic_id{};
        int32_t partition{0};
        int32_t max_bytes{0};
        int64_t fetch_offset{0};
        int32_t current_leader_epoch{-1};
        // What the last answer said of it; -2 before any, so a partition new to the session is answered once.
        int64_t hw{-2}, start{-2};
    };
    std::vector<entry> parts;
    // The session's partitions as a request's topics, viewing `parts`' names: built again after each change.
    std::vector<socketley::kafka::FetchRequest::FetchTopic> view;
    // Where each partition stands in `parts`, so a request of n partitions costs n lookups, not n times the session.
    struct name_hash
    {
        using is_transparent = void;
        size_t operator()(std::string_view v) const noexcept { return std::hash<std::string_view>{}(v); }
    };
    std::unordered_map<std::string, std::unordered_map<int32_t, uint32_t>, name_hash, std::equal_to<>> at;
    entry* find(std::string_view topic, int32_t partition);
    void add(entry e);
    // `view` and `at` made again from `parts`, sorted by topic first when partitions came or went.
    void rebuild(bool reshaped = true);
};
// The partitions one session holds at most, which is what one request may name (the decoder's bound on elements).
inline constexpr size_t max_session_partitions = size_t{1} << 18;

struct fetch_wait
{
    std::weak_ptr<kconn> conn;
    int16_t version{0};
    int32_t correlation{0};
    socketley::kafka::FetchRequest req;
    int64_t deadline_ms{0};
    bool done{false};
    // In the list of fetches to look at again this turn.
    bool queued{false};
    // A partition answered with an error, which a fetch answers at once rather than waiting.
    bool has_error{false};
    // Under --no-cluster, what other shards answered for the partitions they lead, by topic and partition index.
    std::shared_ptr<std::map<std::pair<uint32_t, uint32_t>, part_got>> remote;
    // Woken by records or its deadline without a fetch of its own to answer: a sibling's ask, or a gathered fetch.
    std::function<void()> on_wake;
    // Its fetch session, whose partitions `req` was made to name; `full` when the answer names every one (a session
    // just made), else only those that changed.
    std::shared_ptr<fetch_session> session;
    bool session_full{false};
    // What the answer's leader hints point into (leader_hints), kept until it is written.
    std::vector<std::shared_ptr<std::string>> keep;
};

// A fetch under --no-cluster naming partitions other shards lead: their spans asked of them once at once, and when
// that is not enough, once more with the fetch's wait while this shard's own partitions wait here.
struct fetch_gather
{
    std::shared_ptr<fetch_wait> w;
    std::map<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>> by_shard;
    size_t pending{0};
    bool second{false};
    bool done{false};
    int64_t deadline_ms{0};
    std::shared_ptr<fetch_wait> local;
};

// The file bytes of one answer past which a TLS client's send key goes to the kernel: a start, to be measured as
// 17e4948e5 measured each runtime's (loopback, one core, SOCKETLEY_KERNEL_TLS=0/1 interleaved).
inline constexpr uint64_t kernel_tls_min = 64u << 10;
// The producers one partition remembers at most: Produce takes any producer id, so their number is the client's choice.
inline constexpr size_t max_producers_per_partition = size_t{1} << 15;
// Kafka's producer.id.expiration.ms: a producer silent this long is forgotten.
inline constexpr int64_t producer_id_expiration_ms = 86400000;
// Kafka's offsets.retention.minutes (7 days): the committed offsets of a group without members kept this long.
inline constexpr int64_t offsets_retention_ms = 7ll * 86400000;
// The bounds a client's requests are held to (plan 9): partitions a shard and a runtime lead, a group's members, new
// producer ids a principal is given a minute, new connections an address opens a second, and the free disk under
// --dir below which produce is refused rather than the disk filled.
inline constexpr size_t max_partitions_per_shard = 10000;
inline constexpr size_t max_partitions_per_runtime = 100000;
inline constexpr size_t max_group_members = 1000;
inline constexpr uint32_t max_producer_ids_per_minute = 100;
inline constexpr uint32_t max_connections_per_second = 50;
inline constexpr uint64_t min_free_disk_bytes = 256ull << 20;
inline constexpr size_t max_fetch_sessions = 1000;
// How long a heartbeat's answer lets a node lead replicated partitions: the controller's session (9 s, Kafka's
// broker.session.timeout.ms) less 2 s, counted from when the heartbeat was sent.
inline constexpr int64_t lease_ms = 7000;

// A produce request's answer while its partitions' records become durable (stream_kafka.cpp).
struct produce_op;

class stream_run : public io_handler, public socketley::http::conn_hooks, public request_origin
{
    friend class web_front;
    friend class stream_cluster;
    friend class replica_fetcher;
    friend class tier;
    friend class mirror;
    friend class nats_front;
    friend class amqp_front;
    friend class amqp10_session;

public:
    stream_run(stream_instance& owner, event_loop& loop);
    ~stream_run() override;

    bool start(std::string& why);
    // One Kafka request (the frame after its length) answered with no socket: `done` gets the answer's bytes,
    // empty for a request that is answered with nothing (acks=0) or ends the connection. A fuzzer and a unit test
    // drive the protocol through this, the run started with stream_instance::set_serve_without_ports().
    void serve_local(std::string frame, std::function<void(std::string_view)> done,
                     std::string principal = "User:ANONYMOUS", bool admin = true);
    void stop();
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    // False while the run is still owed completions, and while a node leaving its cluster waits for the controller
    // to lead its partitions elsewhere (controlled shutdown).
    bool drained();
    size_t conn_count() const;
    std::string stats() const;
    // A request on the channel: the CLI's verbs, a sibling shard's, another runtime's records.
    void command(uint64_t ticket, std::string_view payload);
    void on_request_reply(uint64_t cookie, request_status st, std::string_view reply) override;
    // This runtime's name, which the request channel stamps on what it asks.
    std::string_view request_from() const override;

private:
    // conn_hooks
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
    // While a log of the shard syncs every write (--fsync always, or a topic's flush.messages=1), a producer's next
    // requests are read while the ones before wait for their sync (librdkafka keeps five of up to 1 MiB in flight),
    // so they go into the sync after it together rather than one a sync. Otherwise a produce waits for its write
    // alone and nothing is read beside it.
    size_t waiting_read_max(const socketley::http::server_conn&) const override
    {
        return m_walked.always ? waiting_read_bytes : 0;
    }
    static constexpr size_t waiting_read_bytes = 8u << 20;
    // And a shard's connections 16 MiB together, each its share of it: W2k's 16 producers connect to every shard,
    // and 8 MiB beside each of 128 connections (and the room `in` grew to once it was joined) took the broker's
    // 4 GiB scope past its limit, under the page cache the scope holds, where the kernel killed it.
    size_t waiting_read_total() const override { return waiting_read_shard_bytes; }
    static constexpr size_t waiting_read_shard_bytes = 16u << 20;

    socketley::http::conn_server* server_of(const std::shared_ptr<kconn>& c);
    // One request, answered now (true) or later through finish() (false).
    bool handle(const std::shared_ptr<kconn>& c, std::string_view frame);
    // The answer in the request's version, with a flexible header where the version has one; ApiVersions always
    // answers with header v0, so a client that asked too new can still read it.
    template <class M>
    void respond(const std::shared_ptr<kconn>& c, int16_t api, int16_t version, int32_t correlation, const M& body)
    {
        // One writer for every answer, its room kept from the last one (send_frame copies the bytes out).
        socketley::kafka::writer& w = m_reply;
        w.clear();
        body.encode(w, version);
        if constexpr (requires { body.throttle_time_ms; })
            if (!c->forwarded && !m_quota.all().empty())
            {
                // A fetch is metered by the bytes it answers; any answer carries what the client is to wait.
                const int64_t t = std::max(c->throttle_ms, api == 1 ? quota_record(*c, quota_kind::fetch, w.size()) : 0);
                c->throttle_ms = 0;
                if (t > 0)
                {
                    M again = body;
                    again.throttle_time_ms = static_cast<int32_t>(std::max<int64_t>(again.throttle_time_ms, t));
                    w = socketley::kafka::writer();
                    again.encode(w, version);
                    mute(*c, t);
                }
            }
        const bool flexible = api != 18 && M::first_flexible >= 0 && version >= M::first_flexible;
        send_frame(c, api, version, correlation, w, flexible);
        if (w.out().capacity() > reply_room_kept)
            w = socketley::kafka::writer();
    }
    socketley::kafka::writer m_reply;
    static constexpr size_t reply_room_kept = 1u << 20;
    // A produce request decoded into the room of the one before (produce is not entered again while it decodes).
    socketley::kafka::ProduceRequest m_produce_req;
    // The ops of the last produce requests, each taken again once answered, so an answer's vectors keep their room.
    std::vector<std::shared_ptr<produce_op>> m_produce_ops{std::vector<std::shared_ptr<produce_op>>(64)};
    size_t m_produce_op_at{0};
    std::shared_ptr<produce_op> take_produce_op();
    // A partition's wait for its records to be durable, kept here so its callbacks carry only the slot.
    struct durable_wait
    {
        std::shared_ptr<produce_op> op;
        std::string topic;
        int32_t index{0};
        uint32_t ti{0}, pi{0};
        bool acks_all{false};
        int64_t wait_end{0}, deadline{0};
    };
    std::deque<durable_wait> m_durable_waits;
    std::vector<uint32_t> m_durable_free;
    uint32_t park_durable();
    // Quotas: `amount` of `kind` metered against the bound that applies to the connection, and the throttle it asks.
    int64_t quota_record(const kconn& c, quota_kind kind, double amount);
    // No request of the connection is read for `ms` once its answer has gone (KIP-219).
    void mute(kconn& c, int64_t ms);
    void load_quotas();

    // --routes: each rule reads the partitions this shard leads from where it stood and hands each record on.
    struct route_cursor
    {
        int64_t next{-1};
        bool busy{false};
        bool to_dlq{false};
        int tries{0};
        int64_t retry_at_ms{0};
        std::string why;
        socketley::reconnect_policy pause{250, 8000};
    };
    struct route_count
    {
        uint64_t delivered{0}, retried{0}, dead{0};
        std::string last_error;
    };
    // The --routes file read again when it changed; at the start, one that does not read stops it with `why`.
    bool load_routes(bool first, std::string* why = nullptr);
    void pump_routes(int64_t now_ms);
    // The record at or after `from` of a partition, with its headers; false when there is none yet.
    bool route_read(partition& p, int64_t from, route_record& out);
    void route_send(size_t i, partition& p, route_cursor& c, route_record rec);
    // The outcome of one delivery: taken, worth another try, or refused for good.
    void route_done(size_t i, const std::string& topic, int32_t part, int64_t offset, socketley::reply_verdict v,
                    std::string why);
    void route_dead(size_t i, const std::string& topic, int32_t part, route_record rec, std::string why);
    void save_route_cursors();

    // Topics written from a db's changes, followed by shard 0: the follower, what it brought, where it stands.
    struct cdc_topic
    {
        std::string url, collection, key_file;
        // source.schemas: the envelope with Kafka Connect's schema beside it.
        bool schemas{false};
        // source.name: the logical name of the db in the envelope and the schemas (Debezium's topic.prefix).
        std::string server;
        // An http(s) source: followed on a thread of its own.
        std::unique_ptr<db_follower> follower;
        // A db of this daemon by name: asked over the request channel, its answers read as the thread's are.
        std::string runtime;
        std::unique_ptr<cdc_reader> reader;
        // A sql runtime's database by name (sql://): its tables, and where the topic stands, (written, written_skip).
        std::unique_ptr<sql_cdc_reader> sql;
        std::string tables;
        uint32_t written_skip{0};
        bool asking{false};
        int64_t ask_at_ms{0};
        std::string after;
        uint64_t at{0};
        std::string state{"starting"};
        std::deque<db_change> pending;
        bool inflight{false};
        uint64_t written{0};
        bool dirty{false};
    };
    void pump_cdc(int64_t now_ms);
    // A topic fed from a storage bucket's objects (source=storage://<runtime>/<bucket>[/<prefix>]): listed every five
    // seconds after the last key taken, each new object read and its records published, the last key kept.
    struct bucket_source
    {
        std::string runtime, bucket, prefix, after;
        bool busy{false};
        int64_t next_ms{0};
        uint64_t objects{0}, records{0};
        std::string state{"starting"};
        // The last object passed over for being past what one get carries.
        std::string skipped;
    };
    std::map<std::string, bucket_source> m_bucket_sources;
    void pump_bucket_sources(int64_t now_ms);
    // In a cluster, where a source stands kept in the controller's metadata too (`cursor.<topic>` among the broker
    // settings, at most every five seconds), so the node that leads the topic next goes on from there.
    std::map<std::string, int64_t> m_cursor_shared_ms;
    void share_cursor(const std::string& topic, const std::string& value);
    std::string shared_cursor(const std::string& topic) const;
    void bucket_object(const std::string& topic, std::vector<std::string> keys);
    void publish_chunks(const std::string& topic, std::shared_ptr<std::vector<batch_record>> records, size_t at,
                        std::function<void(bool, std::string_view)> done);
    void cdc_next(const std::string& topic);
    void save_cdc(const std::string& topic, cdc_topic& t);
    // The next page of a db of this daemon's changes, asked by its name.
    void ask_cdc(const std::string& topic, cdc_topic& t);
    void took_cdc(const std::string& topic, request_status st, std::string_view reply);
    std::unordered_map<uint64_t, std::string> m_cdc_asks;
    std::map<std::string, cdc_topic> m_cdc;
    int64_t m_cdc_saved_ms{0};
    uint64_t m_cdc_records{0};
    // The ACLs and SCRAM credentials the admin APIs gave, from shard 0's meta files, read again when they changed.
    void load_meta();
    // An administrative act (topics deleted, settings, partitions, records deleted, quotas, ACLs, SCRAM): the ACL
    // file's say over the resource with --acl, and without it an admin account's alone (--users or --keys admin, an
    // idp admin).
    bool administers(const kconn& c, acl_op op, acl_resource res, std::string_view name) const;
    bool admin_may(const kconn& c, acl_op op) const;
    // A request that does not decode ends its connection, as Kafka ends one.
    bool bad_request(const std::shared_ptr<kconn>& c);
    void send_frame(const std::shared_ptr<kconn>& c, int16_t api, int16_t version, int32_t correlation,
                    const socketley::kafka::writer& body, bool flexible);
    // A request answered later: its bytes let go, and the connection takes the next.
    void finish(const std::shared_ptr<kconn>& c);
    // Whether a produce that waits for durability lets the connection's next produce in behind it.
    bool pipelines(const kconn& c) const;
    // The answers at the front of answers_in_order that are given, onto `out` in order.
    void send_ready_answers(kconn& c);
    // How many produce requests a connection may have waiting at once.
    static constexpr size_t max_pipelined = 128;
    // The next piece after `out`: false when none is left.
    bool pump(const std::shared_ptr<kconn>& c);
    // Reads of the front piece out of the disk: as many more as there is room for; and those done, in their order.
    void cold_fill(const std::shared_ptr<kconn>& c);
    // Whether this kernel takes RWF_DONTCACHE on a segment's reads (asked once).
    static bool uncached_reads(int fd);
    void cold_deliver(const std::shared_ptr<kconn>& c);
    void pump_later(const std::shared_ptr<kconn>& c);
    // Run once the loop turn ends, so no answer re-enters what produced it.
    void later(std::function<void()> fn) { m_later.push_back(std::move(fn)); }

    // The APIs.
    bool api_versions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool metadata(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool produce(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool fetch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool list_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool offset_for_leader_epoch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool find_coordinator(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool join_group(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool sync_group(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool leave_group(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool offset_commit(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool offset_fetch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool offset_delete(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_groups(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool list_groups(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool delete_groups(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool consumer_group_heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool consumer_group_describe(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool init_producer_id(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool create_topics(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool delete_topics(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool create_partitions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool delete_records(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_configs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool alter_configs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r, bool incremental);
    bool describe_cluster(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_log_dirs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_producers(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_topic_partitions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool elect_leaders(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool alter_reassignments(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool list_reassignments(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_acls(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_client_quotas(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool alter_client_quotas(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool create_acls(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool delete_acls(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_scram(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool alter_scram(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool sasl_handshake(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool sasl_authenticate(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool sasl_token(const std::shared_ptr<kconn>& c, std::string_view frame);
    // One SASL token taken, its answer (an error, a message, the token back) given to `answer`, now or later.
    using sasl_answer = std::function<void(const std::shared_ptr<kconn>&, int16_t, const std::string&, const std::string&)>;
    bool sasl_step(const std::shared_ptr<kconn>& c, std::string_view token, const sasl_answer& answer);

    // Idempotence: NONE, with `is_dup` and the batch it repeats when it is a retry; else why it is refused.
    int16_t check_producer(partition& p, const seglog::batch_view& b, producer_entry::batch& dup, bool& is_dup);
    void note_producer(partition& p, const seglog::batch_view& b, int64_t base, int64_t last);
    // A partition at max_producers_per_partition forgets the producers silent longest, as their expiry would later.
    void trim_producers(partition& p);
    // The topics file written after a change of settings, the logs given them, and the siblings told.
    void topics_saved();

    // Fetch: the answer as far as the logs have records now, and its bytes.
    size_t fill_fetch(fetch_wait& w, socketley::kafka::FetchResponse& out);
    void answer_fetch(const std::shared_ptr<fetch_wait>& w);
    void wake_fetches(partition& p);

    // Topics and partitions.
    bool open_partitions(std::string& why);
    partition* local(std::string_view topic, int32_t index);
    // The topic created with its partitions spread over the shards; an error code, with `why` for the client.
    int16_t create_topic(std::string_view name, int32_t partitions, const topic_configs& configs,
                         bool validate_only, std::string& why, int32_t replication = -1);
    // A partition's replicas in a cluster: its leader, then `rf` - 1 brokers on other nodes, a rack not yet used
    // first, the fewest replicas first; `load` counts each broker's replicas and is moved.
    std::vector<int32_t> place_replicas(int32_t leader, int32_t rf, std::map<int32_t, size_t>& load) const;
    std::map<int32_t, size_t> replica_loads() const;
    int16_t delete_topic(std::string_view name, std::string& why);
    // `t`'s partitions grown to `count`, each new one given the shard leading the fewest.
    void grow_topic(topic_meta& t, int32_t count);
    // Partitions each broker leads now (every node's in a cluster), and the least of them taken for one more.
    std::map<int32_t, size_t> broker_loads() const;
    static int32_t least_loaded(std::map<int32_t, size_t>& load);
    // Shard 0's metadata journal (8.5, one node): `<state>/meta/journal`, a record a topic changed or gone, replayed
    // at start, synced on the ring; meta/topics is then written without a sync, for the siblings to read.
    bool open_meta(std::string& why);
    // The topics as they are now made durable: the journal's records for what changed and the siblings' file, or
    // on a shard without the journal the file synced as before.
    bool save_topics(std::string& why);
    // A Kafka answer that changed metadata, sent once the journal has it on the disk; false when it went to wait.
    template <class R>
    bool answer_after_meta(const std::shared_ptr<kconn>& c, int16_t api, int16_t v, int32_t corr, R resp,
                           std::deque<std::string> keep);
    // Whether `more` partitions fit under the bounds a shard and the runtime hold; `why` when they do not.
    bool partitions_fit(size_t more, std::string& why) const;
    // Directories of deleted partitions removed off the loop; at start, those a stop left behind.
    void remove_doomed(std::vector<std::string> dirs);
    void sweep_doomed();
    // KIP-227: the request's session looked up, made, closed or brought up to date, and `w.req` made to name every
    // partition of it; an error code for the whole fetch when the session or epoch is not one this shard has.
    int16_t open_fetch_session(fetch_wait& w);
    // The answer cut to what changed for an incremental fetch, the session told what was said, and its id set.
    void close_fetch_answer(fetch_wait& w, socketley::kafka::FetchResponse& resp);
    // KIP-951: each partition answered NOT_LEADER_OR_FOLLOWER or FENCED_LEADER_EPOCH told its leader as it is now, and
    // the answer that leader's endpoint (Produce from v10, Fetch's leader from v12 and endpoint from v16), so a client
    // goes there without a Metadata first. The endpoints' strings held in `keep` until the answer is written.
    void leader_hints(const kconn* c, int16_t v, socketley::kafka::ProduceResponse& resp,
                      std::vector<std::shared_ptr<std::string>>& keep) const;
    void leader_hints(const kconn* c, int16_t v, socketley::kafka::FetchResponse& resp,
                      std::vector<std::shared_ptr<std::string>>& keep) const;
    std::unordered_map<int32_t, std::shared_ptr<fetch_session>> m_sessions;
    uint64_t m_session_uses{0};
    // A new producer id for `principal` within its 100 a minute; false with how long it is to wait.
    bool producer_id_allowed(const std::string& principal, int32_t& throttle_ms);
    // Within the new connections its address may open this second.
    bool connection_allowed(const kconn& c);
    // A produced batch built again with its records compressed by `c` (none: uncompressed), its producer fields
    // and other attributes kept; null when its records do not read.
    std::shared_ptr<std::string> repack_batch(const char* batch, const seglog::batch_view& b, seglog::codec c);
    // Whether the runtime the channel stamped on the request being served may do `op` (S10): the daemon and this
    // stream's own shards always, any other as `Runtime:<name>` under --acl; `why` when it may not.
    bool runtime_may(acl_op op, acl_resource kind, std::string_view name, std::string& why) const;
    // The same for making, changing and deleting topics, which without --acl no other runtime may.
    bool runtime_admin_may(acl_op op, acl_resource kind, std::string_view name, std::string& why) const;
    // --topics read again when it changed and the topics made, grown, set or deleted to match; false with `why` when
    // the file is refused, what it declared before then standing.
    bool apply_declared(std::string& why);
    // The topics file changed: partitions this shard now leads opened, those it no longer has closed.
    void topics_changed();
    void tell_siblings();
    // `<state>/partitions`: each topic's partitions and the shard leading each, for other runtimes' processes
    // (shared/ipc/stream_partition_map.h); written by whichever shard changed the topics, and by shard 0 at start.
    void write_partition_map();
    // A topic's event (created, grown, deleted) to --notify-targets, the broker's own topics left out.
    void notify_topic(std::string_view event, std::string_view topic, size_t partitions, std::string_view more = {});
    // One of the stream's own events to every --notify-targets target: `event` and the JSON fields after it.
    void notify(std::string_view event, std::string_view fields);
    void add_partition_dir(partition& p);
    std::string partition_dir(std::string_view topic, int32_t index) const;
    // JBOD (P3): every --dir, the first m_data_dir; where each partition's directory lies, found or chosen on first use
    // (the directory holding the fewest of this shard's partitions, of those the one with the most room), and how many
    // each directory holds.
    std::vector<std::string> m_data_dirs;
    mutable std::map<std::string, std::string> m_part_dirs;
    mutable std::map<std::string, size_t> m_dir_parts;
    void place_partition(const std::string& name, const std::string& dir) const;
    // AlterReplicaLogDirs: partitions moving to another directory, let go here, copied off the loop, opened again.
    struct dir_move
    {
        std::string topic;
        int32_t index;
        std::string to;
        int64_t since_ms;
        uint8_t phase{0};   // 0 asked, 1 let go and copying, 2 done
        std::string error;
    };
    std::vector<dir_move> m_dir_moves;
    bool dir_moving(std::string_view topic, int32_t index) const;
    void pump_dir_moves(int64_t now_ms);
    bool alter_replica_log_dirs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_quorum(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool update_features(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    // --scrub: every sealed segment read back and its batches' CRCs checked over the interval, a segment at a time.
    struct scrub_state
    {
        std::vector<std::pair<std::string, std::string>> queue;   // (which, path)
        bool running{false};
        int64_t pass_started_ms{0};
        uint64_t errors{0}, segments{0}, bytes{0};
    };
    scrub_state m_scrub;
    void scrub_tick(int64_t now_ms);
    // The features ApiVersions reports: each one's served range and its level now (UpdateFeatures' or the default).
    struct feature_row
    {
        std::string_view name;
        int16_t min, max, finalized;
    };
    static constexpr feature_row feature_table[] = {
        {"metadata.version", 7, 21, 21},   // 3.9-IV0
        {"kraft.version", 0, 0, 0},
        {"group.version", 0, 1, 1},        // KIP-848's ConsumerGroupHeartbeat is served
        {"transaction.version", 0, 2, 2},  // KIP-890 part 2: every end raises the epoch, Produce v12 adds
        {"eligible.leader.replicas.version", 0, 1, 1},   // KIP-966's ELR is kept
        {"share.version", 0, 1, 1},        // KIP-932's share groups are served
        {"streams.version", 0, 1, 1},      // KIP-1071's streams groups are served
    };
    bool feature_range(std::string_view name, int16_t& min, int16_t& max, int16_t& now) const;
    void recover_producer(partition& p, const seglog::batch_view& b);
    // The producers again from the log, after a start cut it below the snapshot they were taken from.
    void rebuild_producers(partition& p, const std::string& dir);

    // Brokers as the metadata names them.
    // A partition's leader as topic_meta::owners holds it: a broker id, 1000 × node + shard (one node: the shard).
    uint32_t shard_of_owner(int32_t o) const { return shard_of_broker(o) % m_shards; }
    bool led_on_this_node(int32_t o) const { return node_of_broker(o) == m_node_number; }
    int32_t leader_broker(int32_t o) const
    {
        return broker_of(node_of_broker(o), m_one_broker ? 0 : shard_of_owner(o));
    }
    int32_t broker_id(uint32_t shard) const
    {
        return broker_of(m_node_number, m_one_broker ? 0 : shard);
    }
    // What topic_meta::owners holds for a partition this node's `shard` leads: the shard, under --no-cluster too,
    // where broker_id names the one broker clients are told of.
    int32_t owner_of_shard(uint32_t shard) const { return broker_of(m_node_number, shard); }
    // The cluster (--nodes): every node's brokers as clients reach them, this node's own first-hand; one node
    // without it. Each node runs as many shards as this one.
    struct broker_entry
    {
        int32_t id;
        std::string host;
        uint16_t port;
        std::string rack;
    };
    std::vector<broker_entry> cluster_brokers(const kconn* c) const;
    nodes_config m_nodes;
    bool m_clustered{false};
    uint32_t m_node_number{0};
    // A follower's fetchers, one a leading broker it follows partitions of, and the client addresses of the nodes.
    std::map<int32_t, std::unique_ptr<replica_fetcher>> m_fetchers;
    std::vector<std::unique_ptr<replica_fetcher>> m_dead_fetchers;
    std::map<uint32_t, std::pair<sockaddr_storage, socklen_t>> m_node_client_addr;
    std::map<uint32_t, int64_t> m_node_addr_tried_ms;
    tls_context m_node_client_tls;
    bool m_node_client_tls_on{false};
    // The nodes a replica would have had to follow in cleartext over a public address, said once each.
    std::set<uint32_t> m_cleartext_said;
    int64_t m_last_isr_check_ms{0}, m_last_heartbeat_ms{0};
    // The controller's leader: when each node was last heard from, and the nodes it fenced.
    std::map<uint32_t, int64_t> m_node_seen;
    std::set<uint32_t> m_fenced;

    // ─── nodes added, drained, removed and balanced (P3) ───
public:
    // A node's state as the controller's metadata holds it (`node.<name>` among the broker settings): "" serving,
    // "draining" (its replicas moving off, nothing new placed there) or "removed" (no longer one of the cluster's).
    std::string node_state(uint32_t number) const;
    // A group's most members: group.max.size as an admin set it among the broker settings, else max_group_members.
    size_t group_max_size() const
    {
        const auto it = m_topics.broker().find("group.max.size");
        size_t n = 0;
        if (it == m_topics.broker().end() ||
            std::from_chars(it->second.data(), it->second.data() + it->second.size(), n).ec != std::errc() || n == 0)
            return max_group_members;
        return n;
    }
    bool node_removed(uint32_t number) const { return node_state(number) == "removed"; }
    // Whether new replicas may go to the node: serving, not fenced.
    bool node_placeable(uint32_t number) const;
private:
    struct balance_move
    {
        std::string topic;
        int32_t partition;
        uint32_t from_node;
        int32_t to_broker;
    };
    std::deque<balance_move> m_balance_moves;
    std::map<std::pair<std::string, int32_t>, std::pair<uint64_t, int64_t>> m_balance_seen;
    std::set<std::pair<std::string, int32_t>> m_drain_stuck;
    int64_t m_last_node_tick_ms{0};
    // At the controller's leader every two seconds: the replicas of draining nodes and the planned balance moves
    // reassigned, a few at a time under the replication throttle, which an automatic one is let go of after.
    void node_tick(int64_t now_ms);
    // The replicas this node's shards hold, a line each: topic, partition, bytes, bytes written there since it
    // opened; asked of every node for `nodes balance`.
    void collect_node_sizes(std::function<void(std::string)> done);
    void plan_balance(bool dry_run, int64_t throttle, std::function<void(std::string)> done);
    // The replication throttle a move by drain or balance runs under: the rate given, or 100 MiB/s where none is set.
    void ensure_move_throttle(int64_t rate);
    void nodes_verb(uint64_t ticket, std::string_view payload);
    // The fetch a follower sends a leader, and what its answer brings applied to the local replicas.
    // `syncing`: a partition left out because its newest records are still going to the disk (--fsync always), whose
    // end is told once they are there.
    std::string build_replica_fetch(int32_t leader, int32_t self_broker, int16_t v, bool& syncing);
    void apply_replica_fetch(int32_t leader, std::string_view body, int16_t v);
    // Each partition's role on this shard set again from the topics (after any change of them).
    void refresh_roles();
    // The fetchers this shard needs started, the ones it no longer needs stopped.
    void pump_fetchers(int64_t now_ms);
    // The leader's high watermark moved on as its in-sync replicas' ends allow; acks=all answers released.
    void advance_hw(partition& p);
    // A leader's in-sync replicas shrunk or grown, proposed through shard 0 to the controller.
    void check_isr(int64_t now_ms);
    // The controller's leader: nodes silent past the session fenced, their partitions given new leaders; every five
    // minutes each partition led elsewhere than its preferred replica given back to it (auto.leader.rebalance).
    void watch_nodes(int64_t now_ms);
    int64_t m_last_rebalance_ms{0};
    // At the controller's leader: node `number`'s partitions led by others from their in-sync replicas (unclean where
    // a topic allows), and it out of every in-sync set; true when the topics changed.
    bool fence_node(uint32_t number, const std::string& name);
    // Controlled shutdown: a node that stops asks the controller to fence it at once ('S'), and keeps its link until
    // the metadata leads none of its replicated partitions here, 5 s at most.
    bool m_leaving{false};
    int64_t m_leave_deadline_ms{0};
    // A node that follows says it stops again every 250 ms until the controller answers ('s'), a lost 'S' costing a
    // 9 s session otherwise.
    void say_stopping(int64_t now_ms);
    // Every partition's log closed clean, at the stop or, for a node that leaves, once it has left.
    void close_logs();
    int64_t m_leave_said_ms{0};
    int64_t m_leave_ticked_ms{0};
    bool leads_replicated_here() const;
    // Whether a replica of this node is in an in-sync set with another node's (a stop takes it out first).
    bool in_sync_sets_here() const;
    // Whether this node holds a replica of a partition that has more than one.
    bool replicas_here() const;
    // A node that stopped in a controlled shutdown, as the metadata keeps it ("stopped.<name>=1" among the broker
    // settings) until the node is heard from again: every controller knows it, not only the one it told.
    bool node_stopped(uint32_t number) const;
    void mark_stopped(uint32_t number, bool stopped);
    // The controller's own node, stopping: its fence and stop proposed, and the leave counted committed once they are;
    // a node that follows counts it committed once the controller answers its 'S'.
    void propose_leave();
    bool m_leave_committed{true};
    // The controller's own node, its leave committed, while the voter it handed its leadership to has not taken it.
    bool m_leave_handing{false};
    // The lease: until when this node may take writes for a partition with more replicas than its leader, renewed
    // by the controller's answer to each heartbeat (from when it was sent, the session less 2 s), so a node cut off
    // stops writing before the controller hands its partitions to others.
    int64_t m_lease_until_ms{0};
    // A lease the controller offered, taken once this node has applied the controller's log up to the commit it named:
    // a node whose view of the metadata is behind (a restart, a long pause) leads and writes nothing on it meanwhile.
    uint64_t m_lease_commit{0};
    int64_t m_lease_offered_until{0};
    // Whether this node has caught up with the controller's metadata once since it started: until then it leads no
    // partition, whatever its own (perhaps stale) copy says, as a Kafka broker stays fenced until it has caught up.
    bool m_meta_caught_up{false};
    void take_offered_lease();
    void renew_lease(int64_t until_ms);
    // Where a reader other than a replica stops: the replicated watermark in a cluster, else the log's durable end.
    static int64_t readable_end(const partition& p)
    {
        return p.hw >= 0 ? std::min(p.hw, p.log->high_watermark()) : p.log->high_watermark();
    }
    // A partition handed from one shard of this node to another without a copy (its directory is the node's): the
    // shard leading it lets it go, closed clean, then the topics name the other, which opens it; at shard 0, `done`
    // once the topics say so.
    void move_partition(const std::string& topic, int32_t p, uint32_t to_shard, std::function<void(bool, std::string)> done);
    struct release_wait
    {
        std::string topic;
        int32_t index;
        uint64_t ticket;
        int64_t since_ms;
    };
    std::vector<release_wait> m_releases;
    // Partitions this shard let go for a move, not opened again while the topics still name it (30 s at most).
    std::map<std::pair<std::string, int32_t>, int64_t> m_released;
    void pump_releases(int64_t now_ms);
    // Shard 0, every five minutes: the shards' produced bytes asked, and a partition moved from the busiest shard to
    // the idlest when one carries half again the mean, or when a shard leads two fewer partitions than another (one
    // --shards added).
    void balance_shards(int64_t now_ms);
    int64_t m_last_balance_ms{0};
    bool m_balancing{false};
    std::pair<std::string, int32_t> m_compacting_part;
    // ElectLeaders for one partition: `type` 0 its preferred replica, 1 an unclean election where no leader lives;
    // the error Kafka names for it, `t` changed only on none.
    int16_t elect_partition(topic_meta& t, size_t p, int8_t type);
    // A reassignment of one partition to `target` (null: the one under way cancelled); the error, `why` its words,
    // `changed` when `t` was.
    int16_t reassign_partition(topic_meta& t, size_t p, const std::vector<int32_t>* target, bool allow_rf,
                               std::string& why, bool& changed);
    // A reassignment whose added replicas are all in sync made whole: the removed ones leave, the leader moves when
    // it was one of them. False when it is not yet done.
    bool finish_reassignment(topic_meta& t, size_t p);
    // A broker id the cluster has (as Metadata names it).
    bool broker_known(int32_t b) const;
    // leader.replication.throttled.rate and follower.replication.throttled.rate: the bytes a second this shard
    // serves to, and fetches as, a replica of a throttled partition (listed in the topic's
    // *.replication.throttled.replicas, or one a reassignment adds).
    struct byte_bucket
    {
        double tokens{0};
        int64_t at_ms{-1};
        // What may go now under `rate` bytes a second, a second's worth at most held.
        double room(int64_t now_ms, double rate)
        {
            if (at_ms < 0)
                tokens = rate;
            else
                tokens = std::min(rate, tokens + rate * static_cast<double>(now_ms - at_ms) / 1000.0);
            at_ms = now_ms;
            return tokens;
        }
    };
    byte_bucket m_leader_throttle, m_follower_throttle;
    double throttle_rate(const char* key) const;
    // Whether `mover`'s copy of partition `p` is throttled: one a reassignment adds, or `listed` named in `key`.
    bool replica_throttled(const topic_meta& t, int32_t p, int32_t mover, int32_t listed, const char* key) const;
    // Shard 0's node link and controller, in a cluster.
    std::unique_ptr<stream_cluster> m_cluster;
    // A client's request another node's shard 0 handed this one (the controller's node), its answer to `done`.
    // `peer` is the client's address there, which an --acl rule naming a host is judged by.
    void serve_for_node(std::string principal, bool admin, const sockaddr_storage& peer, std::string frame,
                        std::function<void(bool, std::string_view)> done);
    // A stream command run here for another node, its answer to `done`.
    void run_verb_local(std::string payload, std::function<void(bool, std::string_view)> done);
    // A frame of the replication between nodes; false ends the link.
    bool on_node_frame(uint32_t from, char tag, std::string_view body);
    // A committed metadata record of the controller applied to the topics, saved for the siblings.
    void apply_meta_record(std::string_view rec);
    // At the controller's leader, before a record is proposed (stream_cluster::vet).
    bool vet_meta_record(std::string& rec);
    // In a cluster, the id its controller's log committed first (the broker setting cluster.id) taken as this
    // node's and shard's: every node of a cluster is one Kafka cluster to its clients, its tier and its mirrors.
    void adopt_cluster_id();
    // `fn(ok)` once the metadata changes made so far are durable: the local journal's sync, or in a cluster their
    // commit in the controller's log.
    void when_meta_done(std::function<void(bool)> fn);
    size_t m_meta_inflight{0};
    bool m_meta_failed{false};
    std::vector<std::function<void(bool)>> m_meta_waiters;
    uint16_t broker_port(uint32_t shard) const;
    std::string advertised_host(const kconn& c) const;
    // A script's read at the end of a partition, answered when records come or its wait runs out.
    struct consume_wait
    {
        uint64_t ticket;
        std::string topic;
        int32_t part;
        int64_t from;
        uint32_t count;
        int64_t deadline_ms;
        // Held until its deadline rather than woken by records: asked again for records already there.
        bool hold;
    };
    // lag_all's answers from the shards, gathered under the ticket that asked.
    struct lag_gather
    {
        uint64_t ticket;
        size_t pending;
        std::string committed, ends;
        // Set for the stats' own gather: the lines handed here, no request answered.
        std::function<void(const std::string&)> done;
    };
    // Every few seconds: the lag of the groups this shard coordinates, each partition's end from its leader, for stats.
    void gather_lag_stats();
    int64_t m_last_lag_ms{0};
    int64_t m_last_producer_expiry_ms{0};
    // producer.id.expiration.ms and offsets.retention.minutes, Kafka's unless a test shortens them (settings.h).
    int64_t m_producer_expiry_ms{producer_id_expiration_ms}, m_offsets_retention_ms{offsets_retention_ms};
    int64_t m_last_offset_expiry_ms{0};
    // New producer ids a principal was given this minute, and new connections an address opened this second.
    std::unordered_map<std::string, std::pair<int64_t, uint32_t>> m_pid_rate, m_conn_rate;
    // The disk under --dir has less than min_free_disk_bytes free, as last looked at.
    bool m_disk_low{false};
    // Its filesystem reports no size (stream_disk.h), said once.
    bool m_disk_unsized_said{false};
    uint64_t m_lag_sum{0}, m_lag_max{0}, m_lag_partitions{0};
    // The lag of each (group, topic) this shard coordinates, as of the last gather, for the labelled family.
    std::map<std::pair<std::string, std::string>, uint64_t> m_lag_by;
    // Lag in record time, by group, topic and partition, as of the last gather, and those over their topic's
    // lag.alert.ms already said; a partition's offline state as last seen, for on_partition.
    std::map<std::tuple<std::string, std::string, int32_t>, int64_t> m_lag_ms;
    std::set<std::tuple<std::string, std::string, int32_t>> m_lag_alerted;
    std::set<std::pair<std::string, int32_t>> m_offline_said;
    void lag_times(std::vector<std::tuple<std::string, std::string, int32_t, int64_t, int64_t>> behind);
    void lag_checked(const std::string& group, const std::string& topic, int32_t part, int64_t lag, int64_t lag_ms);
    // The script's on_lag(group, topic, partition, lag, lag_ms) and on_partition(event, topic, partition).
    void tell_lag(const std::string& group, const std::string& topic, int32_t part, int64_t lag, int64_t lag_ms);
    void tell_partition(std::string_view event, const std::string& topic, int32_t part);
    // A validate=lua topic's batch given to the script's on_produce(topic, records): -2 when it takes them all, -1
    // when it refuses the batch, or the index of the first record it refuses; `why` its reason when it gave one.
    int32_t ask_on_produce(const std::string& topic, const char* batch, const seglog::batch_view& b,
                           std::string_view records, std::string& why);
    // Requests by API key, errors answered by API and code, and bytes in and out by topic: the labelled families of
    // the metrics catalog (S11), each written as a prefixed key of the stats text.
    std::array<uint64_t, 128> m_api_requests{};
    std::map<uint32_t, uint64_t> m_api_errors;
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> m_topic_bytes;
    std::map<std::string, uint64_t> m_auth_failed_by;
    // Decisions of the ACL that said no, and the free bytes under --dir as last looked at.
    mutable uint64_t m_acl_denied{0};
    uint64_t m_disk_free{0};
    void count_error(int16_t api, int16_t code)
    {
        if (code != 0)
            ++m_api_errors[(static_cast<uint32_t>(static_cast<uint16_t>(api)) << 16) | static_cast<uint16_t>(code)];
    }
    // The shard of this node that coordinates a group; in a cluster, the shard leading the group's partition of
    // __consumer_offsets when this node leads it, else m_shards (no shard here: another node coordinates it).
    uint32_t coordinator_shard(std::string_view group) const;
    // In a cluster (8.5): the coordinators follow the leaders of the internal topics' partitions, replicated like any
    // other; a group's is partition fnv(group) % 50 of __consumer_offsets.
    static constexpr int32_t offsets_partitions = 50;
    int32_t offsets_partition_of(std::string_view group) const;
    // The broker coordinating a key of an internal topic (`topic` __consumer_offsets or __transaction_state), -1 when
    // the topic is not there yet.
    int32_t coordinator_broker(std::string_view topic, std::string_view key) const;
    // The partition of an internal topic (__consumer_offsets, __transaction_state, __share_group_state) that holds a
    // key: one hash for FindCoordinator, the coordinators and the state they write.
    static size_t key_partition(std::string_view key, size_t partitions);
    // At the controller's leader: the internal topics made when the cluster has none (compacted, 50 partitions, as
    // many replicas as min(3, nodes)).
    void ensure_internal_topics();
    // A partition of __consumer_offsets this shard came to lead: its groups' offsets read from it; one it stopped
    // leading: its groups let go. Offsets a stream made a cluster had on a node are written into the partitions this
    // node leads, once.
    void took_offsets_partition(partition& p);
    void left_offsets_partition(const partition& p);
    std::map<std::string, std::string> m_legacy_offsets;

    // ─── transactions (P3) ───
    // A command for the broker `broker` of whichever node: a shard here, or through shard 0's node link.
    void ask_broker(int32_t broker, std::string payload, std::function<void(bool, std::string_view)> done);
    // The last stable offset: the least first offset of a transaction open in the partition, else its readable end.
    static int64_t stable_end(const partition& p);
    void load_aborted(partition& p);
    // A follower's log cut back to where it and its leader agree: its producers, open transactions and aborted ones
    // as of the new end, so none holds a batch that is gone (one sent again to it as leader is no duplicate).
    void cut_back(partition& p);
    // A marker written to a partition led here: its producer's transaction there ends; an abort is remembered.
    void write_marker(partition& p, int64_t pid, int16_t epoch, bool commit, int32_t coordinator_epoch,
                      std::function<void(bool)> done);
    // The coordinator: the ids whose partition of __transaction_state this shard leads, their state written there.
    std::map<std::string, txn::meta> m_txns;
    std::set<std::string> m_txn_marking;
    int64_t m_last_txn_tick_ms{0};
    int64_t m_last_txn_timeout_check_ms{0};
    uint64_t m_txn_aborted{0}, m_txn_committed{0};
    bool coordinates_txn(std::string_view id) const;
    void ensure_txn_topic(std::function<void(bool)> done);
    void make_internal_topic(const std::string& name, int32_t partitions);
    void persist_txn(const txn::meta& m, std::function<void(bool)> done);
    void took_txn_partition(partition& p);
    void left_txn_partition(const partition& p);
    // A prepared transaction's markers written to every partition and group it touched, then its end written.
    void write_markers(const std::string& id);
    void txn_tick(int64_t now_ms);
    // A transaction aborted by the coordinator (timeout, or a producer starting again), its epoch raised.
    void abort_by_coordinator(const std::string& id, bool bump);
    // A group's coordinator: transactional offsets held until their transaction's marker, by producer id.
    struct txn_offset
    {
        std::string group, topic;
        int32_t partition;
        committed c;
    };
    std::map<int64_t, std::vector<txn_offset>> m_txn_offsets;
    void apply_offset_batch(const char* p, const seglog::batch_view& b, std::string& opened);
    bool add_partitions_to_txn(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    // One transaction of an AddPartitionsToTxn: checked, then its partitions added, or with verify_only (v4, a
    // broker's) only looked up in it; `done` given each topic's results, in the order asked.
    using txn_topic_results = std::vector<socketley::kafka::AddPartitionsToTxnResponse::AddPartitionsToTxnTopicResult>;
    void add_partitions_one(const std::shared_ptr<kconn>& c, int16_t v, const std::string& id, int64_t pid, int16_t epoch,
                            bool verify_only, const std::vector<std::pair<std::string, std::vector<int32_t>>>& topics,
                            const std::shared_ptr<std::deque<std::string>>& keep,
                            std::function<void(txn_topic_results)> done);
    bool add_offsets_to_txn(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool end_txn(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool txn_offset_commit(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    void hold_txn_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr,
                          std::shared_ptr<socketley::kafka::TxnOffsetCommitResponse> resp,
                          std::shared_ptr<std::deque<std::string>> keep, int64_t pid, int16_t epoch,
                          std::vector<std::pair<std::string, std::string>> records, std::vector<txn_offset> held);
    // The core of AddPartitionsToTxn at the coordinator, which Produce v12 and TxnOffsetCommit v5 reach by txn_add
    // (KIP-890 part 2): each partition's leader told before `done`, with the worst error and each partition's.
    void add_to_txn(const std::string& id, int64_t pid, int16_t epoch, std::vector<txn::topic_part> parts,
                    std::vector<std::string> groups, bool tv2,
                    std::function<void(int16_t, const std::map<txn::topic_part, int16_t>&)> done);
    // Produce v12's transactional batches at partitions their transaction has not reached: added at its coordinator,
    // then the request taken again from its bytes. False when nothing was to add.
    bool add_implicitly(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, std::string_view body,
                        const socketley::kafka::ProduceRequest& q);
    bool m_txn_rerun{false};
    bool describe_transactions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool list_transactions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    // WriteTxnMarkers, which kafka-transactions.sh abort sends a partition's leader for a transaction left open.
    bool write_txn_markers(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool init_transactional(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr,
                            const socketley::kafka::InitProducerIdRequest& q);
    // relay, txn_allow, txn_marker, txn_group_marker, txn_add, txn_topic.
    void txn_verb(uint64_t ticket, std::string_view payload);
    // ─── client telemetry (P3, KIP-714) ───
    bool get_telemetry_subscriptions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool push_telemetry(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool list_config_resources(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    // The subscriptions a client matches: their metric prefixes, the shortest interval, and an id for the set.
    struct telemetry_plan
    {
        std::vector<std::string> metrics;
        int32_t interval_ms{300000};
        int32_t id{0};
    };
    telemetry_plan telemetry_for(const kconn& c) const;
    uint64_t m_telemetry_pushes{0}, m_telemetry_bytes{0};
    // ─── NATS (P3) ───
    std::unique_ptr<nats_front> m_nats;
    // NATS over --web's WebSocket (P4): a web port's client to shard 0's NATS front (op 1 open with `peer`, 2 bytes,
    // 3 closed), and shard 0's answer back to the shard holding it.
    void nats_ws_in(uint8_t op, uint64_t id, std::string_view bytes, const sockaddr_storage* peer);
    void nats_ws_out(uint32_t shard, uint64_t id, std::string_view bytes, bool close);
    void nats_ws_verb(uint64_t ticket, std::string_view payload);
    // ─── AMQP 0-9-1 (P4) ───
    std::unique_ptr<amqp_front> m_amqp;
    // ─── mirrors (P3) ───
    std::unique_ptr<mirror> m_mirror;
    void mirror_verb(uint64_t ticket, std::string_view payload);
    // ─── tiered storage (P3) ───
    std::unique_ptr<tier> m_tier;
    int64_t m_last_tier_watch_ms{0};
    // The partition's first offset anywhere: the bucket's for a tiered one, else the disk's.
    int64_t log_start(const partition& p) const;
    void watch_tier(int64_t now_ms);
    void tier_verb(uint64_t ticket, std::string_view payload);
    // ─── share groups (P3, KIP-932) ───
    // A group's settings a client set (IncrementalAlterConfigs on a GROUP): share.*, errors.deadletterqueue.*.
    std::string group_config(std::string_view group, std::string_view key, std::string_view fallback) const;
    share::limits share_limits(std::string_view group) const;
    // At the group's coordinator: its members, what each subscribes to and is assigned.
    struct share_member
    {
        int32_t epoch{0};
        std::vector<std::string> topics;
        std::string rack, client_id;
        int64_t last_heard_ms{0};
        std::map<std::string, std::vector<int32_t>> assignment;
        bool told{false};
    };
    struct share_group
    {
        int32_t epoch{0}, assignment_epoch{0};
        std::map<std::string, share_member> members;
        std::map<std::string, int32_t> layout;
    };
    std::map<std::string, share_group> m_share_groups;
    void reassign_share(const std::string& group, share_group& g);
    // At a partition's leader: each group's share-partition, read from __share_group_state on first use.
    struct share_part
    {
        share::partition_state st;
        bool loaded{false}, loading{false}, writing{false}, dirty{false};
        std::vector<std::function<void(bool)>> waiters;
    };
    std::map<std::string, share_part> m_share_parts;
    struct share_session
    {
        int32_t epoch{0};
        std::set<std::pair<std::string, int32_t>> parts;
        int64_t last_ms{0};
    };
    std::map<std::pair<std::string, std::string>, share_session> m_share_sessions;
    // At the leader of a __share_group_state partition: each key's latest state.
    std::map<std::string, std::string> m_share_states;
    // `share-groups`: this shard's share groups and share-partitions, a line each.
    std::string share_listing(std::string_view group) const;
    int64_t m_last_share_tick_ms{0};
    share_part* share_part_of(const std::string& group, const std::string& topic, int32_t index, partition& p);
    void save_share_part(const std::string& key, std::function<void(bool)> done);
    void share_state_write(const std::string& key, std::string value, std::function<void(bool)> done);
    void share_state_read(const std::string& key, std::function<void(bool, std::string)> done);
    void ensure_internal(const std::string& name, std::function<void(bool)> done);
    void took_share_state_partition(partition& p);
    void left_share_state_partition(const partition& p);
    std::vector<share::batch_span> share_batches(partition& p, int64_t from, int64_t end, size_t max_bytes);
    void share_dead_letters(const std::string& group, partition& p, const std::vector<int64_t>& offsets);
    int16_t share_ack(const std::string& group, const std::string& member, const std::string& topic, int32_t index,
                      const std::vector<std::tuple<int64_t, int64_t, std::vector<int8_t>>>& batches,
                      std::vector<std::string>& to_save);
    void share_tick(int64_t now_ms);
    void share_verb(uint64_t ticket, std::string_view payload);
    bool share_group_heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool share_group_describe(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool share_fetch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool share_acknowledge(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool describe_share_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool alter_share_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r,
                             bool remove);
    // A batch a follower appended as its leader wrote it: its producer noted, a marker ending its transaction.
    void track_replicated(partition& p, const char* batch, const seglog::batch_view& b);
    // Up to `count` records from `from`: u32 n, u64 next, then each u64 offset, u64 timestamp, bytes key, bytes value,
    // and with `headers` a u32 count and each header's key and value after it.
    std::string consume_records(partition& p, int64_t from, uint32_t count, uint32_t& n, int64_t& next,
                                bool headers = false);
    void wake_consumes(partition& p);
    void expire_consumes(int64_t now);
    std::string lag_lines(std::string_view group);
    std::string end_lines() const;
    // Shard `s`'s answer to `payload`, gathered into `g`; this shard's own computed in place.
    void gather_from(const std::shared_ptr<lag_gather>& g, uint32_t s, std::string payload, bool ends);
    void gather_done(const std::shared_ptr<lag_gather>& g);

    // A request only shard 0 answers, passed on to it; false when it could not be.
    bool forward(const std::shared_ptr<kconn>& c, std::string_view frame);
    bool forward_to(const std::shared_ptr<kconn>& c, uint32_t s, std::string_view frame);
    // A Kafka request asked of shard `s` as the client `from` would ask it, `done` called on a later turn with the
    // answer's frame, or with false when the shard did not answer.
    using sub_done = std::function<void(bool, std::string_view)>;
    void sub_request(const kconn& from, uint32_t s, std::string frame, sub_done done);
    // A request a sibling passed on, or this shard's own sub-request, handled as if its client had asked here.
    void run_forwarded(const std::shared_ptr<kconn>& c);
    void deliver(const std::shared_ptr<kconn>& c);
    // Under --no-cluster: a request about what another shard leads or coordinates, passed on or gathered; -1 when
    // this shard answers it alone.
    int route(const std::shared_ptr<kconn>& c, int16_t api, int16_t v, int32_t corr, socketley::kafka::reader r);
    // The request asked whole of each of `shards`, this one among them, and the answers made one by `merge`.
    using merge_fn = std::function<void(const std::shared_ptr<kconn>&, std::map<uint32_t, std::string>&)>;
    void gather_whole(const std::shared_ptr<kconn>& c, std::vector<uint32_t> shards, merge_fn merge);
    // The shard leading a topic's partition, or this one for a partition that does not exist.
    uint32_t owner_shard(std::string_view topic, int32_t index) const;
    // The header of a request in the client's version and correlation, before a body of the shard's own.
    std::string request_head(const kconn& c, int16_t api, int16_t v, int32_t corr) const;
    bool fetch_across(const std::shared_ptr<fetch_wait>& w,
                      std::map<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>> by_shard);
    void ask_spans(const std::shared_ptr<fetch_gather>& g, uint32_t s, int64_t wait_ms);
    void took_spans(const std::shared_ptr<fetch_gather>& g, uint32_t s, std::string_view reply);
    void gathered_once(const std::shared_ptr<fetch_gather>& g);
    void finish_gather(const std::shared_ptr<fetch_gather>& g);
    // A sibling's ask for spans: answered now, or when records come or its wait runs out.
    void spans(uint64_t ticket, std::string_view payload);
    // The segment a sibling named, opened here and checked to be the file it read, or -1.
    int foreign_fd(const std::string& path, uint64_t dev, uint64_t ino);

    // Offsets: the shard's own log of commits, read back at start.
    bool open_offsets(std::string& why);
    // Offset records written to the group's log; a transaction's (TxnOffsetCommit) carry the producer's id and epoch
    // and are marked transactional, a marker is one control record.
    void persist_offsets(std::vector<std::pair<std::string, std::string>> records, std::function<void(bool)> done,
                         int64_t pid = -1, int16_t epoch = -1, bool control = false);

    int64_t next_producer_id();
    // The --users file read again when it changed; a file that does not read keeps the accounts it had.
    void load_users(bool first);
    // Where an account stands, which sign_in keeps and the sweep compares.
    static constexpr uint8_t from_users = 1, from_keys = 2, from_api = 3, from_idp = 4, from_token = 5, from_cert = 6;
    // Whether a delegation token's owner may still act through it: an owner the stream knows only by an account
    // (--users, --keys, the SCRAM API) is gone once that account is; one --idp or a client certificate may sign in has
    // no line here to look at, and its tokens run to their expiry.
    bool token_owner_stands(const std::string& owner) const;
    // Signed in as `user`; false when the stream's script's on_auth refused it, the connection then not signed in.
    bool sign_in(const std::shared_ptr<kconn>& c, std::string user, uint8_t from);
    // socketley.audit (P2): who changed what, and who was refused administering, a record each keyed by the principal,
    // gathered here and published each second through this shard's own channel.
    void audit(std::string_view action, std::string_view resource, bool allowed) const;
    void flush_audit();
    mutable std::vector<std::string> m_audit_pending;
    // The answers export_records waits for from the storage runtime, by cookie.
    std::unordered_map<uint64_t, std::function<void(request_status, std::string_view)>> m_export_asks;
    // Who the request being served is: a client's principal, or Runtime:<name> for another runtime's.
    std::string m_actor;
    // socketley.stream.transform: each transform the stream's script declared reads the partitions this shard leads
    // of its `from`, calls its function on each record and publishes what it returns; its place, by group, topic and
    // partition, moves once every output is taken (at least once), kept in meta/transforms-<shard> and committed as
    // group __transform.<group>.
    struct transform_cursor
    {
        int64_t next{-1};
        bool busy{false};
    };
    std::map<std::tuple<std::string, std::string, int32_t>, transform_cursor> m_tx_cursors;
    uint64_t m_tx_done{0}, m_tx_dropped{0}, m_tx_failed{0};
    bool m_tx_dirty{false}, m_tx_loaded{false};
    int64_t m_tx_saved_ms{0};
    void pump_transforms(int64_t now_ms);
    void save_transform_cursors();
    // `export`: the records of this shard's partitions of a topic in a range, as NDJSON objects of at most ~900 KiB put
    // into a storage runtime's bucket, `<prefix><topic>-<partition>-<first offset>.ndjson`; `done` with the counts.
    void export_records(const std::string& topic, const std::string& storage, const std::string& bucket,
                        const std::string& prefix, const std::string& from, int64_t to, uint64_t ticket);
    // The stream's own script told: on_topic(event, topic), on_group(event, group).
    void tell_script(bool topic, std::string_view event, std::string_view name);
    // A fingerprint of what `user`'s line in its table holds now, 0 when it has none.
    uint64_t account_print(std::string_view user, uint8_t from) const;
    void load_keys(bool first);
    std::unordered_map<std::string, socketley::service_key> m_keys;
    std::string m_keys_stamp;
    // The --acl file read again when it changed; one that does not read keeps the rules it had.
    void load_acl(bool first);
    // Whether the connection's principal may do `op` to the resource; everything when there is no --acl.
    bool may(const kconn& c, acl_op op, acl_resource kind, std::string_view name) const;
    bool may_as(std::string_view principal, const sockaddr_storage& peer, acl_op op, acl_resource kind,
                std::string_view name, const std::vector<std::string>* groups = nullptr) const;
    // A principal and its idp groups as the one field a sibling or the controller's node is passed, and back.
    static std::string with_groups(std::string_view principal, const std::vector<std::string>& groups);
    static void split_groups(std::string& principal, std::vector<std::string>& groups);
    // A word of the channel asked of shard `s`, `done` called with its answer on a later turn; this shard's own
    // asked under a local ticket, as the channel takes no word to the shard that sends it.
    void ask(uint32_t s, std::string payload, sub_done done);
    // A word's answer: over the channel, or to the ask() a local ticket is.
    void complete(uint64_t ticket, std::string_view reply);
    static constexpr uint64_t local_ticket = 1ull << 63;
    std::unordered_map<uint64_t, sub_done> m_local_asks;
    // A record from another runtime appended here, or passed on to the shard that leads its partition.
    void publish(uint64_t ticket, std::string_view payload);
    // Empty when `bytes` more may be written to this shard's logs, else why not (the free-disk floor, --max-bytes,
    // the first refusal of which sends stream.storage.full): every write checks here, a client's and the stream's own.
    std::string no_room_for(size_t bytes);
    // One record built and appended to a partition this shard leads, `ticket` answered once it is durable.
    void append_one(uint64_t ticket, partition& p, std::string_view key, bool key_null, std::string_view value,
                    std::string_view header_lines, bool value_null = false);
    // The same, `done` called with "<partition> <offset>" or "error: ..." once the record is durable.
    void append_one(partition& p, std::string_view key, bool key_null, std::string_view value,
                    std::string_view header_lines, std::function<void(std::string)> done, bool value_null = false);
    void tick();
    // One compaction of a compacted topic's partition at a time, its files read and written on a thread.
    void compact_next(int64_t now_ms);
    void arm_tick();

    stream_instance& m_owner;
    event_loop& m_loop;
    socketley::file_io m_io;
    seglog::ring_owner m_ring;
    socketley::http::conn_server m_boot;
    // --web: the REST Proxy, server-sent events and the webhook inbox.
    std::unique_ptr<web_front> m_web;
    std::unique_ptr<socketley::http::conn_server> m_own;
    topic_store m_topics;
    broker_defaults m_defaults;
    std::map<std::string, std::vector<std::unique_ptr<partition>>> m_parts;
    group_coordinator m_groups;
    std::unique_ptr<seglog::log> m_offsets;
    std::vector<std::shared_ptr<fetch_wait>> m_fetch_wake;
    // Fetches waiting for records or their deadline.
    std::vector<std::shared_ptr<fetch_wait>> m_parked;
    // The request being handled, which an API only shard 0 answers passes on whole.
    std::string_view m_frame;
    // What the logs of this shard hold, for --max-bytes.
    uint64_t m_total_bytes{0};
    // Sub-requests asked of siblings, by the cookie their answer comes back with.
    std::unordered_map<uint64_t, sub_done> m_subs;
    // Forwarded requests answered on a later turn, kept until they are.
    std::unordered_set<std::shared_ptr<kconn>> m_inbound;
    // Spans asked of a sibling for a gathered fetch, by cookie: the fetch and the shard.
    std::unordered_map<uint64_t, std::pair<std::weak_ptr<fetch_gather>, uint32_t>> m_span_asks;
    std::unordered_set<std::shared_ptr<fetch_gather>> m_fetch_gathers;
    // Siblings' segment files this shard has opened, by path, with the device and inode they were.
    std::unordered_map<std::string, std::pair<int, std::pair<uint64_t, uint64_t>>> m_foreign_fds;
    // --no-cluster with more than one shard: one broker, 0, on -p.
    bool m_one_broker{false};
    // Another runtime's records passed on to the shard leading their partition, by cookie, and the ticket they answer.
    std::unordered_map<uint64_t, uint64_t> m_relays;
    std::vector<consume_wait> m_consume_waits;
    std::unordered_map<uint64_t, std::shared_ptr<lag_gather>> m_gathers;
    std::unordered_map<uint64_t, bool> m_gather_kind;
    uint64_t m_round_robin{0};
    uint64_t m_next_cookie{1};
    std::vector<std::function<void()>> m_later;
    std::string m_state_dir;
    std::string m_data_dir;
    std::string m_cluster_id;
    uint32_t m_shard{0};
    uint32_t m_shards{1};
    uint16_t m_port{9092};
    int64_t m_pid_next{0};
    int64_t m_pid_limit{0};
    // In a cluster: the block of producer ids this shard hands out and the next one asked for ahead (-1 none); at the
    // controller, the first id no block has yet (committed) and the first no claim has (its leader's, proposed).
    int64_t m_pid_spare{-1};
    bool m_pid_asking{false};
    int64_t m_pid_block_next{int64_t{1} << 50};
    int64_t m_pid_block_claimed{0};
    void ask_producer_ids();
    bool m_stopped{false};
    // The certificate every port presents with --tls, and with --ca the clients' it checks.
    tls_context m_tls;
    socketley::meta_journal m_meta;
    // Each topic's line as the journal last has it, so a save writes only what changed.
    std::map<std::string, std::string> m_meta_lines;
    // A broker setting's place among m_meta_lines; no topic name holds a ':'.
    static constexpr std::string_view meta_broker_key = "broker:";
    // The records that bring the journal or the controller from m_meta_lines to the topics and broker settings now,
    // `now` the lines they leave; and every record that makes the metadata whole, for a snapshot.
    std::vector<std::string> meta_changes(std::map<std::string, std::string>& now) const;
    std::vector<std::string> meta_records() const;
    // --topics, as last read.
    socketley::watched<std::vector<declared_topic>> m_declared;
    uint64_t m_declared_reads{0};
    // --notify-targets: the outbox and its targets' names; whether this shard said its logs are full.
    std::unique_ptr<socketley::notifier> m_notify;
    std::vector<std::string> m_notify_names;
    bool m_full_said{false};
    // export --full's hold: until then no segment is let go and no compaction swapped in, those finished meanwhile
    // swapped in after.
    int64_t m_hold_until_ms{0};
    std::vector<std::function<void()>> m_after_hold;
    bool m_mtls{false};
    // --principal-rules, read at start; empty for the common name.
    std::vector<principal_rule> m_principal_rules;
    // Client quotas, kept by shard 0 in <state>/stream/<name>/meta/quotas and metered by each shard on its own.
    quota_table m_quota;
    quota_meter m_meter;
    std::string m_quota_stamp;
    std::vector<stream_route> m_routes;
    std::string m_routes_stamp;
    std::map<std::tuple<size_t, std::string, int32_t>, route_cursor> m_route_cursors;
    std::vector<route_count> m_route_counts;
    std::vector<std::unique_ptr<socketley::http_peer>> m_route_peers;
    // A delivery asked of another runtime, by cookie: its rule, partition and record.
    struct route_ask
    {
        size_t rule;
        std::string topic;
        int32_t part;
        int64_t offset;
    };
    std::unordered_map<uint64_t, route_ask> m_route_asks;
    bool m_routes_dirty{false};
    int64_t m_routes_saved_ms{0};
    socketley::hash_pool m_resolver{1};
    socketley::user_table m_users;
    // --idp: the access tokens OAUTHBEARER takes, a person's or a service's.
    std::unique_ptr<socketley::idp::session_verifier> m_idp;
    acl_table m_acl;
    std::string m_acl_stamp;
    // The rules CreateAcls gave, and those with the file's, which a request is checked against.
    acl_table m_acl_api, m_acl_all;
    // Decisions of m_acl_all by principal, operation, resource and address, let go whenever the rules change.
    mutable std::unordered_map<std::string, bool> m_acl_decisions;
    std::string m_acl_api_stamp;
    scram_store m_scram;
    // Delegation tokens (P4), kept by shard 0 in meta/tokens and read by every shard; the HMAC key in
    // meta/token-secret, shard 0's alone.
    token_store m_tokens;
    std::string m_tokens_stamp, m_token_secret;
    int64_t m_last_token_sweep_ms{0};
    bool save_tokens(const token_store& next, std::string& why);
    bool create_token(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool renew_token(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r, bool expire);
    bool describe_tokens(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    // Kafka Streams groups (P4, KIP-1071) at their coordinator.
    bool streams_group_heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    bool streams_group_describe(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, socketley::kafka::reader& r);
    // Whether DeleteRecords before `before` on `topic`/`part` is a Streams group's own purge of its repartition topic,
    // asked at the group's coordinator: "ok", or "no: " and the condition that failed.
    std::string streams_may_purge(const std::string& gid, const std::string& topic, int32_t part, int64_t before,
                                  std::string_view principal, std::string_view host) const;
    // Members silent past the session leave; groups whose internal topics are still missing ask for them again.
    void streams_tick(int64_t now_ms);
    // A group's topology laid against the topics: tasks counted, missing internal topics asked of shard 0, and a
    // new target when the tasks or members changed.
    void streams_refresh(const std::string& id, streams::group& g, bool members_changed);
    std::set<std::string> m_streams_creating;
    int64_t m_last_streams_tick_ms{0};
    std::string m_scram_stamp;
    std::string m_users_stamp;
    // A hash no password matches, checked for a name nobody has so it costs what a real one does.
    std::string m_stand_in_hash;
    std::string m_stand_in_secret;
    socketley::hash_pool m_pool{1};
    socketley::hash_pool m_cleaner{1};
    // The thread that writes the logs' rooms of zeros, one shard's logs one after another.
    socketley::hash_pool m_rooms{1};
    bool m_compacting{false};
    uint64_t m_compactions{0}, m_compacted_bytes{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    socketley::failure_bar m_misses{10, std::chrono::minutes(5)};
    int64_t m_last_second_ms{0};
    // SOCKETLEY_STREAM_LOSE_ANSWERS, and the answers to its topics counted against it.
    std::string m_lose_prefix;
    // For a test: how long the controller's own node waits, once stopped, before it proposes its fence and stop
    // (SOCKETLEY_STREAM_LEAVE_SLOW_MS), as a slow disk or core makes it wait; and when it is to propose them.
    int64_t m_leave_slow_ms{0};
    int64_t m_leave_propose_at_ms{0};
    uint64_t m_produce_answers{0};
    bool m_tick_armed{false};
    int64_t m_last_retain_ms{0};
    int64_t m_last_retention_ms{0};
    int64_t m_last_recovery_point_ms{0};
    // The last of the once-a-second walks over every partition (tick), and what it found for stats.
    int64_t m_last_walk_ms{0};
    struct walked
    {
        size_t parts{0}, segments{0}, offline{0}, producers{0};
        // Logs that sync every write (sync_policy::always).
        size_t always{0};
        uint64_t log_bytes{0}, cold{0}, room{0};
        std::map<std::string, uint64_t> sizes;
    };
    walked m_walked;
    // Partitions opened or let go of this turn (a topic made, grown, deleted or moved): their count in m_walked is
    // made again at the turn's end, so stats and ps --json say it at once rather than at the next walk.
    bool m_parts_changed{false};
    void recount_parts();

    struct counters
    {
        uint64_t requests{0}, request_errors{0}, bytes_in{0}, bytes_out{0}, records_in{0}, batches_in{0};
        uint64_t zero_copy_bytes{0}, copied_bytes{0}, duplicates{0}, offset_commits{0}, fetch_waits{0};
        uint64_t txn_implicit_adds{0};
        uint64_t storage_errors{0}, torn_bytes{0}, auth_failed{0};
        // Questions a DeleteRecords asked Streams groups' coordinators, whether a member purges its repartition topic.
        uint64_t streams_purge_asks{0};
        // Produce requests taken behind one waiting for its sync, to share it.
        uint64_t produce_pipelined{0};
        // Under --no-cluster: client requests that needed another shard, and the record bytes that went across or
        // were sent here from another shard's files.
        uint64_t relayed_requests{0}, relayed_bytes{0};
        // Answers that asked a client to wait for a quota, and the milliseconds asked in all.
        uint64_t throttled{0}, throttle_ms{0};
    } m_c;
};

}   // namespace socketley::stream
