#pragma once
// The stream runtime: a durable event log in topics and partitions on disk, spoken to with the Kafka protocol, so
// librdkafka, the Java client, franz-go, kafka-python and the tools built on them work unchanged. Each shard is a
// broker of its own; records are written straight from the request into Kafka's own segment files and sent to a
// consumer with sendfile.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/ipc/request_channel.h"
#include "../../shared/runtime/run_holder.h"
#include "../../shared/runtime/runtime_instance.h"

namespace socketley::stream
{
class stream_run;
}

// <state>/stream/<name>, where the topics, the cluster id and, without --dir, the data are kept.
std::string stream_state_dir(std::string_view runtime_name);

class stream_instance : public runtime_instance, public deferred_request_sink
{
public:
    explicit stream_instance(std::string_view name);
    ~stream_instance() override;

    // The accounts SASL signs in, `socketley mqtt-passwd` lines with their SCRAM fields (--users).
    void set_users(std::string_view path) { m_users = std::string(path); }
    std::string_view get_users() const { return m_users; }
    // Who may do what to which topic, group or the cluster, a rule a line (--acl).
    void set_acl(std::string_view path) { m_acl = std::string(path); }
    std::string_view get_acl() const { return m_acl; }
    // Where a topic's records go besides their consumers, a rule a line (--routes).
    void set_routes(std::string_view path) { m_routes = std::string(path); }
    std::string_view get_routes() const { return m_routes; }
    // Keys a client signs in with by PLAIN, `name secret [admin]` a line (--keys).
    void set_keys(std::string_view path) { m_keys = std::string(path); }
    std::string_view get_keys() const { return m_keys; }
    // The idp runtime whose access tokens sign clients in by OAUTHBEARER, and the clients whose tokens are taken.
    void set_idp(std::string_view n) { m_idp = std::string(n); }
    std::string_view get_idp() const { return m_idp; }
    void set_idp_audience(std::string_view a) { m_idp_audience = std::string(a); }
    std::string_view get_idp_audience() const { return m_idp_audience; }
    // HTTP on 127.0.0.1 behind the entrance: the REST Proxy, server-sent events and the webhook inbox (--web), and
    // the pages of other sites that may call it from a browser (--origins).
    void set_web_port(uint16_t p) { m_web = p; }
    uint16_t get_web_port() const { return m_web; }
    // --scrub: how long a pass reading back every sealed segment and checking its CRCs takes; 0 for none.
    void set_scrub_ms(int64_t ms) { m_scrub_ms = ms; }
    int64_t get_scrub_ms() const { return m_scrub_ms; }
    // KIP-714: the metrics runtime Kafka clients' own metrics go to; none, and no client is asked for any.
    void set_client_metrics(std::string_view s) { m_client_metrics = std::string(s); }
    std::string_view get_client_metrics() const { return m_client_metrics; }
    // NATS (P3): the core protocol and JetStream on this port, on shard 0; 0 for none.
    void set_nats_port(uint16_t p) { m_nats = p; }
    uint16_t get_nats_port() const { return m_nats; }
    // AMQP 0-9-1 (P4): exchanges and queues on the log on this port, on shard 0; 0 for none.
    void set_amqp_port(uint16_t p) { m_amqp = p; }
    uint16_t get_amqp_port() const { return m_amqp; }
    uint16_t web_port() const override { return m_web; }
    void set_origins(std::string_view o) { m_origins = std::string(o); }
    std::string_view get_origins() const { return m_origins; }
    void set_anonymous(bool on) { m_anonymous = on; }
    bool get_anonymous() const { return m_anonymous; }
    // The data directory, absolute; empty for <state>/stream/<name>/data.
    void set_dir(std::string_view d) { m_dir = std::string(d); }
    std::string_view get_dir() const { return m_dir; }
    // retention.ms of a topic that sets none, -1 for forever (--keep).
    void set_keep_ms(int64_t ms) { m_keep_ms = ms; }
    int64_t get_keep_ms() const { return m_keep_ms; }
    // always, interval or never (--fsync), and how often `interval` syncs.
    void set_fsync(std::string_view m) { m_fsync = std::string(m); }
    std::string_view get_fsync() const { return m_fsync; }
    void set_fsync_interval_secs(uint32_t s) { m_fsync_interval = s; }
    uint32_t get_fsync_interval_secs() const { return m_fsync_interval; }
    // How long a new consumer group waits for more members before its first assignment (--group-delay).
    void set_group_delay_secs(uint32_t s) { m_group_delay = s; }
    uint32_t get_group_delay_secs() const { return m_group_delay; }
    // Partitions of a topic created without saying how many (--partitions).
    void set_partitions(uint32_t n) { m_partitions = n; }
    uint32_t get_partitions() const { return m_partitions; }
    // Who is told of the stream's own events: topics made, grown and deleted, the logs full (--notify-targets).
    void set_notify_targets(std::string_view path) { m_notify = std::string(path); }
    std::string_view get_notify_targets() const { return m_notify; }
    // The cluster this stream is a node of (--nodes, P2): a file of its nodes, voters and key.
    void set_nodes(std::string_view path) { m_nodes = std::string(path); }
    std::string_view get_nodes() const { return m_nodes; }
    // How a client certificate's subject becomes its principal, Kafka's ssl.principal.mapping.rules
    // (--principal-rules); empty for its common name.
    void set_principal_rules(std::string_view r) { m_principal_rules = std::string(r); }
    std::string_view get_principal_rules() const { return m_principal_rules; }
    // The dns runtime whose entrance's certificate the Kafka ports present under --tls without --cert (--dns).
    void set_dns(std::string_view rt) { m_dns = std::string(rt); }
    std::string_view get_dns() const { return m_dns; }
    // The replication factor of a topic created without saying (--replicas); 1 on a stream of one node.
    void set_replicas(uint32_t n) { m_replicas = n; }
    uint32_t get_replicas() const { return m_replicas; }
    // Topics declared in a file, made and changed to match at start and whenever it changes (--topics).
    void set_topics(std::string_view path) { m_topics = std::string(path); }
    std::string_view get_topics() const { return m_topics; }
    // Topics made on first use, as Kafka's auto.create.topics.enable (--auto-create).
    void set_auto_create(bool on) { m_auto_create = on; }
    bool get_auto_create() const { return m_auto_create; }
    // The largest request a client may send (--max-packet).
    void set_max_packet(uint32_t n) { m_max_packet = n; }
    uint32_t get_max_packet() const { return m_max_packet; }
    // Bytes the logs may hold before a produce is refused, 0 for no bound (--max-bytes).
    void set_max_bytes(uint64_t n) { m_max_bytes = n; }
    uint64_t get_max_bytes() const { return m_max_bytes; }
    // Tiered storage (P3): the bucket sealed segments of remote.storage.enable topics go to (the one --storage grammar),
    // the credentials signing for it, and the disk kept for pieces read back from it (default 1 GiB).
    void set_tier_storage(std::string_view s) { m_tier_storage = std::string(s); }
    std::string_view get_tier_storage() const { return m_tier_storage; }
    void set_tier_credentials(std::string_view s) { m_tier_credentials = std::string(s); }
    std::string_view get_tier_credentials() const { return m_tier_credentials; }
    void set_tier_cache(uint64_t n) { m_tier_cache = n; }
    // Mirrors (P3): the sources topics configured mirror=<source>:<topic> copy from, and their credentials.
    void set_replicate(std::string_view s) { m_replicate = std::string(s); }
    std::string_view get_replicate() const { return m_replicate; }
    void set_replicate_key(std::string_view s) { m_replicate_key = std::string(s); }
    std::string_view get_replicate_key() const { return m_replicate_key; }
    uint64_t get_tier_cache() const { return m_tier_cache; }
    // Every shard answers as one broker on -p, passing on what another shard leads, for a network with one port open.
    void set_no_cluster(bool on) { m_no_cluster = on; }
    bool get_no_cluster() const { return m_no_cluster; }

    std::string data_dir() const;
    std::vector<std::string> data_dirs() const;
    // For a fuzzer or a unit test that drives the run through stream_run::serve_local(): no port is listened on.
    void set_serve_without_ports(bool on) { m_no_ports = on; }
    bool serves_without_ports() const { return m_no_ports; }
    socketley::stream::stream_run* run() { return m_run ? m_run.get() : nullptr; }

    std::string config_refusal() const override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool setup(event_loop& loop) override;
    void teardown(event_loop& loop) override;
    void on_loop_turn() override;
    bool runs_drained() override;
    size_t get_connection_count() const override;
    std::string stats_lines() const override;
    void listen_addresses(std::vector<std::string>& out) const override;
    uint16_t effective_port() const override;

    // `socketley <stream> ...`, a sibling shard's word and other runtimes' records arrive as requests on the channel.
    request_sink* as_request_sink() override { return sink_or(this); }
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload) override;

private:
    bool m_anonymous{false};
    std::string m_users;
    std::string m_acl;
    std::string m_routes;
    std::string m_keys;
    std::string m_idp;
    std::string m_idp_audience;
    uint16_t m_web{0};
    std::string m_origins;
    std::string m_dir;
    int64_t m_keep_ms{7ll * 86400 * 1000};
    std::string m_fsync{"always"};
    uint32_t m_fsync_interval{1};
    uint32_t m_group_delay{3};
    uint32_t m_partitions{1};
    uint32_t m_replicas{1};
    std::string m_dns;
    std::string m_notify;
    std::string m_principal_rules;
    std::string m_nodes;
    std::string m_topics;
    bool m_auto_create{false};
    uint32_t m_max_packet{100u << 20};
    uint64_t m_max_bytes{0};
    std::string m_tier_storage, m_tier_credentials;
    std::string m_replicate, m_replicate_key;
    uint16_t m_nats{0};
    std::string m_client_metrics;
    int64_t m_scrub_ms{0};
    uint16_t m_amqp{0};
    uint64_t m_tier_cache{1ull << 30};
    bool m_no_cluster{false};
    bool m_no_ports{false};

    // The run, and those torn down that the ring still owes completions.
    socketley::run_holder<socketley::stream::stream_run> m_run;
};
