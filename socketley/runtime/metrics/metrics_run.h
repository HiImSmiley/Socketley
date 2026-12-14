#pragma once
// The metrics runtime's running half: its store, the one timer that is due at the next sample or the store's next
// work, this daemon's series pulled at each tick, the targets it scrapes, and the Prometheus HTTP API on its port.
//
// Every sample carries the time its tick was due, not the time it was read, so a series' samples lie exactly an
// interval apart and compress to a bit or two each.
#include <cstdint>
#include <chrono>
#include <deque>
#include <memory>
#include <optional>
#include <unordered_map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <linux/time_types.h>

#include "metrics_archive.h"
#include "metrics_collect.h"
#include "metrics_journal.h"
#include "metrics_local.h"
#include "metrics_query.h"
#include "metrics_remote.h"
#include "metrics_rules.h"
#include "metrics_scrape.h"
#include "metrics_statsd.h"
#include "metrics_store.h"
#include "../../shared/crypto/service_keys.h"
#include "../../shared/http/session_verifier.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/key_bar.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/net/rate_bucket.h"
#include "../../shared/net/udp_port.h"
#include "../../shared/persist/watched_file.h"

class metrics_instance;

namespace socketley::metrics
{

// A request's parameters, from its query string and a form body, in order, a name given more than once kept each time.
struct api_params
{
    std::vector<std::pair<std::string, std::string>> kv;

    // The first value of `name`, and whether there was one.
    bool get(std::string_view name, std::string_view& out) const;
    void all(std::string_view name, std::vector<std::string_view>& out) const;
    // `name=value&...` decoded and appended; false for an escape that is no escape.
    bool add_form(std::string_view form);
};

struct api_reply
{
    int status{200};
    std::string body;
    std::string_view type{"application/json"};
    // The answer comes on a later turn, from a query that goes on a slice at a time.
    bool deferred{false};
};

class metrics_run : public io_handler, public socketley::http::conn_hooks
{
public:
    metrics_run(metrics_instance& owner, event_loop& loop);
    ~metrics_run() override;

    bool start(std::string& why);
    void stop();
    bool drained() const;
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    size_t conn_count() const { return m_http.size(); }
    std::string stats() const;
    std::string statsd_stats() const;

    void on_series_feed(std::string_view payload);
    void on_runtime_map(std::string_view payload);
    // The daemon's `metrics` command: `text|json`, a newline, the API path, a newline and its form; answered under
    // `ticket` as the HTTP status, a newline and the body.
    void call(uint64_t ticket, std::string_view payload);
    // Another runtime's OTLP metrics (a stream's Kafka clients, KIP-714), taken under --receive.
    void otlp(uint64_t ticket, std::string_view payload);

    // One API request answered, as JSON in Prometheus's envelope or, for the CLI, as lines to read.
    void api(std::string_view path, const api_params& p, api_reply& out, bool text);

private:
    struct request
    {
        std::string method;
        std::string path;
        std::string query;
        std::string body;
        std::string authorization;
        std::string cookie;
        std::string content_type;
        std::string forwarded_for;
        // Expect: 100-continue, which libcurl sends before a body of a length it does not know.
        bool expect_continue{false};
    };
    // A field of a request's head the API answers by, kept in `rq`.
    static void take_field(request& rq, std::string_view f, std::string_view value);

    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    // systemd-journal-upload's POST /upload, its body read as it comes: -1 when the request at the front of the
    // connection is another, 0 when its head is not whole yet, 1 when it was taken up or refused.
    int start_upload(const std::shared_ptr<socketley::http::server_conn>& c);
    // The upload's next bytes read; true once it is answered and the connection may go on to its next request.
    bool upload_more(const std::shared_ptr<socketley::http::server_conn>& c);
    void upload_entry(const journal::entry& e);
    void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;

    int take_request(const std::shared_ptr<socketley::http::server_conn>& c, request& rq, int& refusal);
    // admitted() with a wrong key counted against its address; false when the request was refused and answered.
    bool let_in(const std::shared_ptr<socketley::http::server_conn>& c, const request& rq, bool& admin);
    void handle(const std::shared_ptr<socketley::http::server_conn>& c, request& rq);
    void respond(socketley::http::server_conn& c, int status, std::string_view type, std::string_view body,
                 std::string_view extra = {});
    // Whether the request may read the store: a key's secret by Bearer or Basic, or a sign-in of the idp, which reads
    // the log only as an admin (`admin`), as at the dashboard.
    bool admitted(const request& rq, bool& admin);

    // The timer, due at whichever comes first: a sample of this daemon, a target's scrape, or the store's work.
    void arm_tick();
    void tick();
    void pull_local(int64_t stamp, bool extra, int64_t now);
    // StatsD's port (--statsd), its datagrams taken many at a time, and what they add up to written at each flush.
    bool start_statsd(std::string& why);
    // A StatsD socket open_udp_plan bound made ready: its receive buffer, GRO and the hook its datagrams go to.
    void statsd_ready(socketley::net::udp_port& p);
    void statsd_got(socketley::net::udp_port& p, std::string_view first);
    void statsd_take(const sockaddr_storage& from, msghdr& m, uint8_t* data, size_t n);
    // The built-in rules and --rules read again when the file changed; false with `why` when they do not read.
    bool load_rules(std::string& why);
    void on_alert(const alert_event& e);
    // A remote_write body's samples stored (--receive); false with `why` when it is no WriteRequest.
    bool receive(std::string_view body, std::string& why);
    // A Loki push's lines kept (--receive with --logs); false with `why` when the body is no push.
    bool push(std::string_view body, bool json, std::string& why);
    // An alert as the dashboard and the notifications have always carried one.
    std::string alert_json(const alert_event& e) const;
public:
    // The dashboard's alerts: `{"active":[...],"recent":[...]}`, the recent newest first.
    void dashboard_alerts(std::string& out) const;
private:

    // The API's parts, in metrics_api.cpp.
    void api_query(const api_params& p, api_reply& out, bool text, bool range);
    // What a query came to, as the API says it.
    void answer_query(bool ok, const query_result& r, const query_error& err, const query_stats& st, bool text,
                      api_reply& out);
    // The pages a query's read left mapped let go, where it read much of the store.
    void pages_read(const query_stats& st);
    // A query that outran its slice on the loop: it goes on on a thread of its own, which runs only while the loop
    // waits for it and gives the loop back every slice, so the store is read by one of the two at any moment.
    struct sliced_query;
    void begin_sliced(std::shared_ptr<sliced_query> job, api_reply& out);
    // One slice of the query whose turn it is, and its answer once it has one.
    void pump_sliced();
    void arm_sliced(std::chrono::microseconds wait = std::chrono::microseconds(100));
    void end_sliced();
    std::deque<std::shared_ptr<sliced_query>> m_sliced;
    bool m_sliced_armed{false};
    // Who asks the request being answered: its connection, for as long as handle() answers it, or the ticket of a
    // command's.
    const std::shared_ptr<socketley::http::server_conn>* m_asking{nullptr};
    uint64_t m_asking_ticket{0};
    bool m_asking_call{false};
    void api_series(const api_params& p, api_reply& out, bool text);
    void api_labels(const api_params& p, api_reply& out, std::string_view name);
    void api_metadata(const api_params& p, api_reply& out);
    void api_targets(api_reply& out, bool text);
    void api_stats(api_reply& out, bool text);
    // Loki's API over the kept log lines: query_range, query, labels, label values; `text` the CLI's lines.
    void api_logs(std::string_view path, const api_params& p, api_reply& out, bool text);
    void self_metrics(api_reply& out);
    // The ids every match[] selects in [mint, maxt], false with the reply filled in when one does not parse.
    bool matched(const api_params& p, int64_t mint, int64_t maxt, std::vector<uint32_t>& ids, api_reply& out,
                 bool& any);
    bool time_range(const api_params& p, int64_t& mint, int64_t& maxt, api_reply& out);

    metrics_instance& m_owner;
    event_loop& m_loop;
    file_io m_io;
    // The certificate its port and its syslog+tls:// ports present (--tls --cert --key, with --ca the senders'), before
    // the servers that hold it.
    std::unique_ptr<tls_context> m_tls;
    socketley::http::conn_server m_http;
    // The thread a target's host is resolved on, started by its first name.
    hash_pool m_resolver{1};
    store m_store;
    query_engine m_engine;
    local_feed m_local;
    scraper m_scrape;
    archiver m_archive;
    int64_t m_archive_due{INT64_MAX};
    uint64_t m_blocks_seen{0};
    std::unique_ptr<rule_engine> m_rules;
    remote::write_decoder m_remote;
    log_store m_logs;
    int64_t m_logs_retained{0};
    // The journal, log files and syslog the --scrape file names, collected into m_logs; after it, so it goes first.
    std::unique_ptr<log_collector> m_collect;
    uint64_t m_collect_gen{0};
    // The log sources the --scrape file names now taken up; false with `why` when one cannot start.
    bool collect(std::string& why);
    std::optional<socketley::file_stamp> m_rules_stamp;
    std::optional<socketley::file_stamp> m_rules_refused;
    int64_t m_rules_due{0};
    int64_t m_rules_checked{0};
    // The notifications of late, kept for the dashboard.
    struct told
    {
        int64_t at;
        bool raised;
        std::string alert;
    };
    std::deque<told> m_recent;
    static constexpr size_t max_recent = 50;
    // This machine's name, which a notification of an alert over its own series begins with.
    std::string m_host;
    socketley::idp::session_verifier m_idp;
    socketley::watched<std::vector<socketley::service_key>> m_keys;
    int64_t m_keys_checked{0};
    socketley::http::key_bar m_wrong_keys;

    socketley::net::udp_ports m_udp{m_loop, *this};
    // A socket a family, as the API listens: IPv4 and IPv6 loopback, or --bind's address.
    std::unique_ptr<socketley::net::udp_port> m_statsd_port;
    std::unique_ptr<socketley::net::udp_port> m_statsd_port6;
    statsd_into_store m_statsd_store{m_store};
    std::unique_ptr<statsd_agg> m_statsd;
    struct statsd_batch;
    std::unique_ptr<statsd_batch> m_statsd_rx;
    socketley::rate_table m_statsd_rates{4096};
    int64_t m_statsd_next{INT64_MAX};

    int64_t m_every_ms{10'000};
    int64_t m_local_next{0};
    // A lifecycle change seen while a pull for one was still out, asked again once it is answered.
    bool m_extra_owed{false};
    int64_t m_store_due{0};
    int64_t m_started_ms{0};

    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    int64_t m_tick_at{0};
    bool m_stopped{false};
    bool m_opened{false};

    struct counters
    {
        uint64_t requests{0}, queries{0}, refused{0}, unauthorized{0}, ticks{0}, received{0}, received_refused{0};
        uint64_t pushed{0}, push_refused{0}, uploaded{0}, upload_refused{0};
    } m_c;
    // The streams of uploaded entries by their labels, as long as the store's stream ids hold.
    std::unordered_map<std::string, uint32_t> m_upload_streams;
    uint64_t m_upload_epoch{UINT64_MAX};
};

}   // namespace socketley::metrics
