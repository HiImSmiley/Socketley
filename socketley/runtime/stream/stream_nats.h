#pragma once
// NATS on the stream's log (P3, 6.13): the core protocol on --nats (INFO, CONNECT, PUB/HPUB, SUB/UNSUB, MSG/HMSG,
// PING/PONG, +OK/-ERR; subjects with * and >, queue groups, request and reply, headers), signed in by --users or --keys,
// and JetStream's API on $JS.API.> over the same topics: a JetStream stream is the topic nats.<stream> of one partition,
// its sequence the offset plus one, a message's subject the record's key and its headers the record's headers, so a
// Kafka consumer reads what a NATS client published and the other way round.
//
// It runs on shard 0, which leads every nats.* topic; a stream of several nodes serves NATS on each, a JetStream stream
// on the node that leads it.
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

#include "../../shared/http/conn_server.h"
#include "../../shared/http/key_bar.h"

namespace socketley::stream
{

class stream_run;
struct partition;

// What a NATS client may be owed before it is let go as a slow consumer (nats-server's max_pending, 64 MiB): the
// messages others publish to its subjects are queued to it whether or not it reads, and without a bound a client that
// stops reading would hold them all in the broker's memory.
inline constexpr size_t nats_max_pending = 64u << 20;

struct nconn : socketley::http::server_conn
{
    bool connected{false};
    // The client_id INFO names: a number of its own, server_conn's `id` being the key its conn_server finds it by.
    uint64_t serial{0};
    bool verbose{false}, pedantic{false}, headers{false}, no_responders{false}, echo{true};
    std::string principal;
    bool admin{false};
    // Which file its account is a line of and that line's print at the sign-in: the line gone or changed ends it.
    uint8_t account_from{0};
    uint64_t account_print{0};
    int64_t opened_ms{0};
    std::string client;
    struct sub
    {
        std::string subject, queue;
        uint64_t max{0}, got{0};
    };
    std::map<std::string, sub> subs;   // sid → subscription
    int64_t last_ping_ms{0}, pings_out{0};
    // Told an error it does not outlive (-ERR with close): let go once that line is written.
    bool closing{false};
    // Owed more than nats_max_pending: sent nothing more, closed once the delivery that found it is done.
    bool slow{false};
    // A client over --web's WebSocket (P4): no socket here, what it is sent handed to the shard holding its
    // connection, and its INFO without TLS, which the web port's entrance gives.
    std::function<void(nconn&)> bridge;
};

class nats_front : public socketley::http::conn_hooks
{
public:
    explicit nats_front(stream_run& run);
    ~nats_front() override;
    bool start(uint16_t port, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn();
    size_t size() const;
    void tick(int64_t now_ms);
    // Records came to a partition led here: the JetStream consumers of its stream deliver on.
    void appended(const partition& p);
    // NATS over --web's WebSocket: a client held by `shard`'s web port, by its id there; its bytes in, and its end.
    void bridge_open(uint32_t shard, uint64_t id, const sockaddr_storage& peer);
    void bridge_in(uint32_t shard, uint64_t id, std::string_view bytes);
    void bridge_closed(uint32_t shard, uint64_t id);

    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
    // Open while the client is, until an error closes it (err with close).
    bool keeps_open(const socketley::http::server_conn& c) const override
    {
        return !static_cast<const nconn&>(c).closing;
    }
    void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;

    uint64_t messages_in{0}, messages_out{0}, js_stored{0}, js_acks{0}, slow_consumers{0};

    // Subject matching, for a test: `subject` against a pattern of tokens, * one and > the rest.
    static bool matches(std::string_view pattern, std::string_view subject);
    static bool valid_subject(std::string_view s, bool wildcards);

private:
    struct js_consumer;
    struct js_stream;

    // One operation of a connection, false when its bytes are not all there yet.
    bool op(const std::shared_ptr<nconn>& c, std::string_view& in);
    void connect(const std::shared_ptr<nconn>& c, std::string_view json);
    void publish(const std::shared_ptr<nconn>& from, const std::string& subject, const std::string& reply,
                 std::string_view hdr, std::string_view payload);
    void deliver(const std::string& subject, const std::string& reply, std::string_view hdr, std::string_view payload,
                 const nconn* skip);
    void send_msg(const std::shared_ptr<nconn>& c, const std::string& sid, const std::string& subject,
                  const std::string& reply, std::string_view hdr, std::string_view payload);
    void err(const std::shared_ptr<nconn>& c, std::string_view why, bool close);
    void ok(const std::shared_ptr<nconn>& c);
    std::string info(const nconn& c) const;
    bool allowed(const nconn& c, bool write, std::string_view subject) const;
    // What `c` was answered sent: on its socket, or to the web port holding a WebSocket client.
    void flush_conn(const std::shared_ptr<nconn>& c);
    std::map<std::pair<uint32_t, uint64_t>, std::shared_ptr<nconn>> m_bridged;

    // JetStream.
    void js_api(const std::shared_ptr<nconn>& c, const std::string& subject, const std::string& reply,
                std::string_view body);
    void js_ack(const std::string& subject, const std::string& reply, std::string_view body);
    void js_store(js_stream& s, const std::shared_ptr<nconn>& from, const std::string& subject, const std::string& reply,
                  std::string_view hdr, std::string_view payload);
    void reply_json(const std::string& reply, const std::string& json);
    js_stream* stream_named(const std::string& name);
    js_stream* stream_for(std::string_view subject);
    void load_streams();
    void save_consumers(js_stream& s);
    void pump(js_stream& s);
    void pump_consumer(js_stream& s, js_consumer& k, int64_t now_ms);
    // The record at `seq`, or the next one after it the deleted set does not hold.
    bool read_at(js_stream& s, uint64_t seq, std::string& subject, std::string& hdr, std::string& data, int64_t& ts,
                 uint64_t& got_seq);
    void enforce_limits(js_stream& s);
    // KV and the object store (P4): each subject's sequences, kept for a stream that limits messages a subject,
    // rolls up, or is read directly; a sequence let go of as a MSG.DELETE does it.
    void build_index(js_stream& s);
    uint64_t last_of(const js_stream& s, const std::string& subject) const;
    void forget_seq(js_stream& s, uint64_t seq);
    void save_deleted(js_stream& s);
    void direct_get(const std::shared_ptr<nconn>& c, const std::string& subject, const std::string& reply,
                    std::string_view body);
    // The message a MSG.GET or DIRECT.GET asks for: by sequence, the newest of a subject, or the next of a subject
    // from a sequence on.
    bool find_msg(js_stream& s, uint64_t seq, const std::string& last_by_subj, const std::string& next_by_subj,
                  std::string& subject, std::string& hdr, std::string& data, int64_t& ts, uint64_t& got);
    std::string stream_info(const js_stream& s) const;
    std::string consumer_info(const js_stream& s, const js_consumer& k) const;

    stream_run& m_run;
    socketley::http::conn_server m_server;
    std::vector<std::weak_ptr<nconn>> m_conns;
    // Slow consumers found by a delivery, closed when it is done (let_go_slow).
    std::vector<std::shared_ptr<nconn>> m_slow;
    void let_go_slow();
    uint64_t m_next_conn{1};
    std::map<std::string, size_t> m_queue_rr;
    std::map<std::string, std::unique_ptr<js_stream>> m_streams;
    int64_t m_last_streams_ms{0};
    socketley::http::key_bar m_bar;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::stream
