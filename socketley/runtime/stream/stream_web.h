#pragma once
// A stream's --web port, HTTP on 127.0.0.1 behind the entrance: Confluent's REST Proxy to read the topics and produce
// (v2 and v3), /~sse/<topic> for a browser to follow a topic, and /~in/<topic>, a webhook's way in, signed by the
// service that sends it. Every shard answers it; a record goes to the shard that leads its partition, and a stream
// reads each partition from the shard that leads it, through the words the CLI and scripts use.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/http/conn_server.h"
#include "../../shared/http/cors.h"
#include "../../shared/http/key_bar.h"
#include "stream_acl.h"
#include "stream_web_parse.h"

namespace socketley::stream
{

class stream_run;
struct partition;

struct wconn : socketley::http::server_conn
{
    // Who the request is from, as the ACL file names it, and the CORS lines its answer carries.
    std::string principal;
    std::string cors;
    // A browser's stream: its topic, each partition's next offset and whether its read is out, the key it keeps to.
    bool sse{false};
    std::string topic;
    std::vector<int64_t> next;
    std::vector<uint8_t> asking;
    std::string key_filter;
    bool key_given{false};
    int64_t last_sent_s{0};
    std::string client;
    // The address ACL rules are judged by: the peer, or behind the entrance the client it names.
    sockaddr_storage acl_peer{};
    // Signed in by an admin account (a --users or --keys line's admin, an idp admin).
    bool admin{false};
    // A sign-in by the idp's cookie or a person's token, which the stream ends with.
    std::string idp_sub, idp_sid;
    int64_t idp_signed_in_ms{0};
    // The idp account's groups, each a principal Group:<name> an --acl may name.
    std::vector<std::string> groups;
    // NATS over WebSocket (P4, /~nats): its frames' bytes go to shard 0's NATS front, which answers through this.
    bool nats_ws{false};
    // A request another shard passed on (a REST consumer instance kept here): no socket, its answer handed back.
    std::function<void(std::string)> relayed;
};

class web_front : public socketley::http::conn_hooks
{
public:
    explicit web_front(stream_run& run);
    ~web_front() override;
    bool start(uint16_t port, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn();
    size_t size() const;
    // A tick of the shard: streams read further, kept alive, and ended when their sign-in no longer holds.
    void tick(int64_t now_ms);

    // conn_hooks
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    bool keeps_open(const socketley::http::server_conn& c) const override;
    bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
    // What shard 0's NATS front sent a WebSocket client of this port, or its end.
    void nats_out(uint64_t id, std::string_view bytes, bool close);

    // A REST consumer instance's request passed on by the shard it arrived at, answered here as if it had come here;
    // `done` hears the whole HTTP answer.
    void serve_relayed(std::string principal, bool admin, const sockaddr_storage& peer, web_request rq, bool keep_alive,
                       std::string cors, std::function<void(std::string)> done);
private:
    // Whether the request's principal, with its groups and from its address, may do `op` to the resource.
    bool permits(const wconn& c, acl_op op, acl_resource kind, std::string_view name) const;
    // The webhooks taken, by their signature, until their time is past: a delivery sent again is answered and not
    // written twice, as Standard Webhooks asks of a receiver.
    std::unordered_map<std::string, int64_t> m_delivered;
    std::deque<std::pair<int64_t, std::string>> m_delivered_order;
    static constexpr size_t max_delivered = 100000;
    // Failed sign-ins per client, the bar db, mcp and metrics keep.
    socketley::http::key_bar m_bar;
    void handle(const std::shared_ptr<wconn>& c, web_request rq);
    void route(const std::shared_ptr<wconn>& c, const web_request& rq);
    void respond(const std::shared_ptr<wconn>& c, int status, std::string_view body,
                 std::string_view type = "application/json", std::string_view extra = {});
    // Answered later: the connection takes its next request once this is sent.
    void finish(const std::shared_ptr<wconn>& c);

    // The REST Proxy.
    void v3(const std::shared_ptr<wconn>& c, const web_request& rq, std::string_view rest);
    void v2_topics(const std::shared_ptr<wconn>& c, const web_request& rq, std::string_view rest);
    // REST Proxy v2 consumer instances: made by POST /consumers/<group>, subscribed, read with GET .../records,
    // committed, sought and deleted; they live on the shard that made them, and one idle five minutes is let go.
    struct rest_consumer
    {
        std::string group, id, format{"binary"}, reset{"latest"}, principal;
        bool auto_commit{true};
        std::vector<std::string> topics;
        // Each partition's next offset; -1 earliest, -2 latest, absent: the group's committed or the reset.
        std::map<std::pair<std::string, int32_t>, int64_t> pos;
        int64_t last_used_ms{0};
    };
    std::map<std::string, rest_consumer> m_consumers;
    // Requests passed on from other shards, kept until answered (their callbacks hold them weakly).
    std::vector<std::shared_ptr<wconn>> m_relayed;
    void v2_consumers(const std::shared_ptr<wconn>& c, const web_request& rq, std::string_view rest);
    void v2_records(const std::shared_ptr<wconn>& c, rest_consumer& rc, size_t max_bytes);
    std::string v3_topic(std::string_view topic) const;
    std::string v3_cluster() const;
    // Records produced to `topic`, each answered by `one` in the order given, then `all` with the answers.
    struct produced
    {
        int16_t error{0};
        std::string message;
        int32_t partition{-1};
        int64_t offset{-1};
        int64_t timestamp{0};
    };
    struct to_produce
    {
        int32_t partition{-1};
        std::string key;
        bool key_null{true};
        std::string value;
        bool value_null{false};
        std::vector<std::pair<std::string, std::string>> headers;
        std::string refused;
    };
    void produce(const std::shared_ptr<wconn>& c, const std::string& topic, std::vector<to_produce> records,
                 std::function<void(const std::shared_ptr<wconn>&, const std::vector<produced>&)> all);

    // /~sse/<topic> and /~in/<topic>.
    void open_sse(const std::shared_ptr<wconn>& c, const web_request& rq, const std::string& topic);
    void pump_sse(const std::shared_ptr<wconn>& c);
    void took_records(const std::shared_ptr<wconn>& c, uint32_t part, std::string_view reply);
    void inbox(const std::shared_ptr<wconn>& c, const web_request& rq, const std::string& topic);
    // /~nats: the WebSocket handshake, then the client's frames read.
    void open_nats(const std::shared_ptr<wconn>& c, const web_request& rq);
    void nats_read(const std::shared_ptr<wconn>& c);
    std::map<uint64_t, std::weak_ptr<wconn>> m_nats_ws;
    uint64_t m_next_ws{1};

    stream_run& m_run;
    socketley::http::conn_server m_http;
    socketley::http::cors::origins m_origins;
    std::vector<std::weak_ptr<wconn>> m_streams;
    // The second the connections were last swept in.
    int64_t m_swept_s{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::stream
