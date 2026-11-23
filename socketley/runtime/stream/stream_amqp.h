#pragma once
// AMQP 0-9-1 on the stream's log (P4, 6.13): RabbitMQ's clients (pika, amqplib, Spring AMQP, Celery's kombu) on
// --amqp. A queue is the topic amqp.<vhost>.<queue> of one partition and the share group of the same name, so its
// records are handed out, acknowledged, released and rejected as a share consumer's are, and a Kafka share consumer of
// that group takes from the same queue; exchanges and bindings are routing rules kept beside the topics.
//
// What maps where: x-message-ttl and a message's expiration drop it at delivery or from the head, x-max-length and
// x-max-length-bytes drop the head or refuse the publish (x-overflow), and every dropped, expired or rejected message
// goes to the queue's dead-letter exchange with RabbitMQ's x-death; x-queue-type=stream is read like a topic, each
// consumer from its x-stream-offset. A vhost is a prefix of the topic names, which an --acl judges.
//
// It runs on shard 0, which leads every amqp.* topic, as NATS does.
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "amqp/amqp_wire.h"
#include "stream_acl.h"
#include "stream_share.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/key_bar.h"

namespace socketley::stream
{

class stream_run;
struct partition;
class amqp10_session;

struct aconsumer;

struct achannel
{
    uint16_t id{0};
    bool closing{false};
    // A publish whose content is still coming: its method, then the header, then body frames.
    struct incoming
    {
        bool on{false}, have_header{false}, mandatory{false};
        std::string exchange, rk, props, body;
        uint64_t size{0};
    } in;
    // Publisher confirms: the next sequence, those not yet answered, those answered out of turn and held back.
    bool confirm{false};
    uint64_t next_seq{1}, confirmed_upto{0};
    std::set<uint64_t> outstanding, done_early;
    // A transaction's publishes and acknowledgements, applied at commit.
    bool tx{false};
    struct staged_ack
    {
        uint32_t method;
        uint64_t tag;
        bool multiple, requeue;
    };
    struct staged_publish
    {
        std::string exchange, rk, props, body;
        bool mandatory;
    };
    std::vector<staged_publish> tx_publishes;
    std::vector<staged_ack> tx_acks;
    // basic.qos: each new consumer's prefetch (global=false), the channel's over all of them (global=true).
    uint32_t prefetch_consumer{0}, prefetch_channel{0};
    uint64_t next_tag{1};
    struct unacked
    {
        std::string queue;   // the queue's key
        int64_t offset;
        std::string ctag, member;
        bool stream;
        int64_t since_ms;
    };
    std::map<uint64_t, unacked> pending;
    std::map<std::string, std::shared_ptr<aconsumer>> consumers;
    bool flow{true};
    std::string last_queue;   // the queue a declare named last, for an empty name after it
    std::string reply_token;  // direct reply-to
};

struct aconn : socketley::http::server_conn
{
    // The connection's own number (an exclusive queue's owner): server_conn's `id` is its conn_server's key.
    uint64_t serial{0};
    // header, start sent, tune sent (signed in), open, closing (connection.close sent).
    enum class phase : uint8_t { header, start, tune, open, closing } ph{phase::header};
    uint16_t channel_max{2047};
    uint32_t frame_max{131072};
    uint16_t heartbeat{60};
    std::string principal, user, vhost, client, name;
    bool admin{false};
    bool cancel_notify{false}, auth_failure_close{false};
    int64_t last_in_ms{0}, last_out_ms{0}, closing_since_ms{0};
    std::map<uint16_t, std::unique_ptr<achannel>> channels;
    // A connection that opened with AMQP 1.0's header (P5) speaks it instead.
    std::unique_ptr<amqp10_session> v10;
    ~aconn() override;
};

struct aconsumer
{
    std::string tag, queue;   // the queue's key
    std::weak_ptr<aconn> conn;
    uint16_t channel{0};
    bool no_ack{false}, exclusive{false};
    uint32_t prefetch{0}, out{0};
    // A stream queue's reader: the next offset it delivers.
    bool stream{false};
    int64_t next{0};
    std::string member;
    // Direct reply-to: the consumer of amq.rabbitmq.reply-to, which takes no queue.
    bool reply_to{false};
};

class amqp_front : public socketley::http::conn_hooks
{
    friend class amqp10_session;

public:
    explicit amqp_front(stream_run& run);
    ~amqp_front() override;
    bool start(uint16_t port, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn();
    size_t size() const;
    void tick(int64_t now_ms);
    // Records came to a partition led here: the consumers of its queue deliver on.
    void appended(const partition& p);
    // The share limits of a group that is a queue: no lock ends while its consumer lives (30 minutes, RabbitMQ's
    // consumer_timeout), as many deliveries as x-delivery-limit allows; null for any other group.
    const share::limits* limits_for(std::string_view group) const;

    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
    bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
        void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;

    uint64_t published{0}, delivered{0}, acknowledged{0}, dead_lettered{0}, returned{0}, refused{0};
    size_t queue_count() const { return m_queues.size(); }
    size_t channel_count() const;

    // A queue's or exchange's place among the topic names: [A-Za-z0-9-] as they are, every other byte _ and two hex
    // digits ('.' too in a vhost, so the vhost ends at the second dot).
    static std::string escape(std::string_view s, bool dots);
    static std::string topic_of(std::string_view vhost, std::string_view queue);

    // A message as a queue keeps it: what AMQP published, or a Kafka record's key, value and headers.
    struct stored
    {
        int64_t ts{0};
        std::string exchange, rk, props, body;
        // An AMQP 1.0 message's own sections after its header, given back to a 1.0 receiver as they came.
        std::string v10;
    };

    // For AMQP 1.0 (P5), which publishes to and consumes from the same queues and exchanges.
    struct route_result
    {
        std::vector<std::string> queues;   // keys
        bool routed{false};
    };
    // Each queue a message published to `exchange` in `vhost` with `rk` and `props` reaches.
    route_result route(const std::string& vhost, const std::string& exchange, const std::string& rk,
                       const amqp::properties& props);
    bool exchange_exists(const std::string& vhost, const std::string& name) const;
    std::string queue_key(std::string_view vhost, std::string_view name) const;
    bool queue_exists(const std::string& key) const { return m_queues.contains(key); }

    // A published message for its queues, its confirmation told through `done` once every queue has it durable (or
    // any refused it).
    void enqueue(const std::vector<std::string>& queues, const std::string& exchange, const std::string& rk,
                 std::string props, std::string body, std::function<void(bool)> done, std::string v10 = {});
    // A sign-in by name and password: a --keys key at once, a --users account by scrypt off the loop (the
    // connection reads nothing meanwhile); `c`'s principal set when it holds.
    void authenticate(const std::shared_ptr<aconn>& c, const std::string& user, const std::string& pass,
                      std::function<void(bool)> done);
    // A classic queue of `c`'s vhost made when there is none (AMQP 1.0's bare names and dynamic sources); false with
    // `why` when the --acl refuses it or it cannot be made.
    bool ensure_queue(const std::shared_ptr<aconn>& c, const std::string& name, bool exclusive, std::string& why);
    // Appends gathered while the connections were read, made one batch a queue.
    void flush_pending();

    // A queue's record for a reader that is not an AMQP 0-9-1 consumer (AMQP 1.0), its share member `member`: up to
    // `n` records acquired and handed to `each`; acknowledged by settle().
    struct taken
    {
        int64_t offset;
        int16_t deliveries;
        std::shared_ptr<const stored> msg;
    };
    std::vector<taken> take(const std::string& key, const std::string& member, uint32_t n);
    // The queue's ready count, -1 while its state loads.
    int64_t ready_count(const std::string& key);
    // 1 accept, 2 release, 3 reject (dead-lettered), 4 renew.
    bool settle(const std::string& key, const std::string& member, int64_t offset, int8_t how);
    void release_member(const std::string& key, const std::string& member);
    // A listener of a queue (AMQP 1.0's links) called when it may take again.
    void watch(const std::string& key, const void* who, std::function<void()> fn);
    void unwatch(const void* who);
    bool may(const std::string& principal, bool admin, const sockaddr_storage& peer, acl_op op, std::string_view topic) const;

private:
    struct queue;
    struct exchange;
    struct binding;
    struct pending_rec;

    // A connection's frames: false when the bytes of the next are not all there yet.
    bool frame(const std::shared_ptr<aconn>& c, std::string_view& in);
    void method(const std::shared_ptr<aconn>& c, uint16_t ch, uint32_t id, std::string_view args);
    void channel_method(const std::shared_ptr<aconn>& c, achannel& ch, uint32_t id, std::string_view args);
    void content(const std::shared_ptr<aconn>& c, achannel& ch, uint8_t type, std::string_view payload);
    void send(const std::shared_ptr<aconn>& c, uint16_t ch, uint32_t id, std::string_view args);
    void close_connection(const std::shared_ptr<aconn>& c, uint16_t code, std::string_view text, uint32_t cause);
    void close_channel(const std::shared_ptr<aconn>& c, achannel& ch, uint16_t code, std::string_view text, uint32_t cause);
    // A channel let go: its consumers cancelled and what it held handed back.
    void drop_channel(const std::shared_ptr<aconn>& c, achannel& ch);
    void start_ok(const std::shared_ptr<aconn>& c, std::string_view args);
    void signed_in(const std::shared_ptr<aconn>& c, std::string principal, bool admin, std::string user);
    void refuse_login(const std::shared_ptr<aconn>& c, std::string_view mechanism);

    // Topology.
    void exchange_declare(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    void exchange_delete(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    void exchange_bind(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r, bool bind);
    void queue_declare(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    void queue_bind(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r, bool bind);
    void queue_purge(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    void queue_delete(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    bool make_queue_topic(queue& q, std::string& why);
    void delete_queue(const std::string& key, bool tell_consumers);
    void save_definitions(bool now = false);
    void load_definitions();
    std::string exchange_key(std::string_view vhost, std::string_view name) const;
    void route_into(const std::string& vhost, const std::string& exchange, const std::string& rk,
                    const amqp::properties& props, std::set<std::string>& queues, std::set<std::string>& seen, int depth);

    // Messages.
    void publish(const std::shared_ptr<aconn>& c, achannel& ch);
    // A whole message of the channel routed and queued: false when the channel was closed for it.
    bool publish_one(const std::shared_ptr<aconn>& c, achannel& ch, const std::string& exchange, const std::string& rk,
                     std::string props, std::string body, bool mandatory, std::function<void(bool)> done);
    void confirmed(const std::weak_ptr<aconn>& wc, uint16_t ch, uint64_t seq, bool ok);
    void consume(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    void cancel(const std::shared_ptr<aconn>& c, achannel& ch, const std::string& tag, bool tell);
    void get(const std::shared_ptr<aconn>& c, achannel& ch, amqp::reader& r);
    void ack(const std::shared_ptr<aconn>& c, achannel& ch, uint32_t method, uint64_t tag, bool multiple, bool requeue);
    // Records of a queue acknowledged by its member: 1 accept, 2 release, 3 reject (to the dead letters), 0 a gap.
    void settle_offsets(queue& q, const std::string& member, const std::vector<std::pair<int64_t, int8_t>>& offs,
                        std::string_view reason);
    void pump(queue& q);
    void pump_stream(queue& q, partition& p);
    bool deliver(const std::shared_ptr<aconn>& c, achannel& ch, aconsumer& k, queue& q, int64_t offset,
                 int16_t deliveries, const stored& m, bool stream);
    std::string deliver_frames(const aconn& c, uint16_t ch, const std::string& ctag, uint64_t tag, bool redelivered,
                               const stored& m, std::string_view extra_props = {});
    // The message at `offset`, from what was published here or read from the log; null when there is none.
    std::shared_ptr<const stored> message(queue& q, partition& p, int64_t offset);
    void fill_cache(queue& q, partition& p, int64_t from);
    void uncache(queue& q, int64_t below_or_at, int64_t only = -1);
    // Whether the message has outlived its queue's x-message-ttl or its own expiration.
    bool expired(const queue& q, const stored& m, int64_t now_ms) const;
    // Records of a queue dropped (expired, maxlen, rejected) sent to its dead-letter exchange.
    void dead_letter(queue& q, partition& p, const std::vector<int64_t>& offsets, std::string_view reason);
    void drop_head(queue& q, partition& p);
    void expire_head(queue& q, partition& p, int64_t now_ms);
    void trim(queue& q, partition& p);
    // Where a queue's consumers read to: on one node the log's end, as RabbitMQ delivers before its fsync and confirms
    // after it; with replicas the replicated watermark. What lies past the durable end is read from the cache alone.
    static int64_t deliver_end(const partition& p);
    share::partition_state* state(queue& q, partition& p);
    void save_state(queue& q);
    std::vector<share::batch_span> spans(queue& q, partition& p, int64_t from, int64_t end, size_t max);
    void flush_touched();
    bool may_conn(const aconn& c, acl_op op, std::string_view topic) const;

    stream_run& m_run;
    socketley::http::conn_server m_server;
    std::vector<std::weak_ptr<aconn>> m_conns;
    uint64_t m_next_conn{1};
    std::map<std::string, std::unique_ptr<queue>> m_queues;   // by key: vhost, NUL, name
    std::unordered_map<std::string, std::string> m_queue_by_topic;
    std::map<std::string, std::unique_ptr<exchange>> m_exchanges;
    std::vector<binding> m_bindings;
    std::map<std::string, std::vector<pending_rec>> m_pending;
    std::set<std::shared_ptr<aconn>> m_touched;
    std::map<std::string, std::weak_ptr<aconsumer>> m_reply_to;   // token → its consumer
    std::map<std::string, share::limits> m_limits;   // by group (the queue's topic)
    std::multimap<std::string, std::pair<const void*, std::function<void()>>> m_watchers;
    size_t m_cache_bytes{0};
    bool m_defs_dirty{false};
    socketley::http::key_bar m_bar;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::stream
