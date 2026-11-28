#pragma once
// A search runtime: indexes an application fills and searches over the Meilisearch API, on one port, with the
// keys of a --keys file as Meilisearch's master key and the keys made through /keys beside them.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/ipc/request_channel.h"
#include "../../shared/persist/sync_mode.h"
#include "../../shared/runtime/runtime_instance.h"
#include "shared/runtime/retired_runs.h"

namespace socketley::search
{
class search_run;
}

class search_instance : public runtime_instance, public deferred_request_sink
{
public:
    explicit search_instance(std::string_view name);
    ~search_instance() override;

    // The file of keys (--keys), `name secret [admin]` a line, an admin key a master key, read again when it changes.
    void set_keys_path(std::string_view p) { m_keys = std::string(p); }
    std::string_view get_keys_path() const { return m_keys; }
    // Asked by anyone, with no key (--anonymous), as Meilisearch without a master key.
    void set_anonymous(bool on) { m_anonymous = on; }
    bool get_anonymous() const { return m_anonymous; }
    // The web origins a browser may call it from (--origins), comma-separated; * for any.
    void set_origins(std::string_view list) { m_origins = std::string(list); }
    std::string_view get_origins() const { return m_origins; }
    // Where the indexes, the task list and the keys made through the API are kept (--dir).
    void set_dir(std::string_view d) { m_dir = std::string(d); }
    std::string_view get_dir() const { return m_dir; }
    std::string data_dir() const;
    // When a write is on the disk before its task succeeds (--fsync): always, interval or never.
    void set_fsync(std::string_view m) { m_fsync = std::string(m); }
    std::string_view get_fsync() const { return m_fsync; }
    // The mode --fsync names, always for none the runtime would not have taken.
    socketley::persist::sync_mode fsync_mode() const
    {
        socketley::persist::sync_mode m = socketley::persist::sync_mode::always;
        socketley::persist::parse_sync_mode(m_fsync, m);
        return m;
    }
    // The largest request body (--max-packet), Meilisearch's 100 MB by default.
    void set_max_packet(uint64_t n) { m_max_packet = n; }
    uint64_t get_max_packet() const { return m_max_packet; }
    // The longest a search may take (--query-timeout), in milliseconds; searchCutoffMs stays below it.
    void set_query_timeout_ms(uint32_t ms) { m_query_timeout_ms = ms; }
    // How long an index named by a day (logs-2026.11.22) is kept after that day (--keep), in seconds; 0 forever.
    void set_keep_s(int64_t s) { m_keep_s = s; }
    int64_t get_keep_s() const { return m_keep_s; }
    // The search runtime this one is a copy of (--replicate), an http or https address, and the file holding the key
    // it asks with (--replicate-key); a replica answers searches and refuses writes.
    void set_replicate(std::string_view url) { m_replicate = std::string(url); }
    std::string_view get_replicate() const { return m_replicate; }
    void set_replicate_key(std::string_view path) { m_replicate_key = std::string(path); }
    std::string_view get_replicate_key() const { return m_replicate_key; }
    // The S3 bucket the indexes' files are copied to (--archive) and the file of its keys (--archive-credentials).
    void set_archive(std::string_view u) { m_archive = std::string(u); }
    std::string_view get_archive() const { return m_archive; }
    void set_archive_credentials(std::string_view p) { m_archive_credentials = std::string(p); }
    std::string_view get_archive_credentials() const { return m_archive_credentials; }
    // The file naming this node, every node of its cluster and the key they speak with (--nodes, a storage's form).
    void set_nodes_file(std::string_view f) { m_nodes = std::string(f); }
    std::string_view get_nodes_file() const { return m_nodes; }
    // How long a pass reading every segment file back takes (--scrub), in seconds; 0 never.
    void set_scrub_s(int64_t s) { m_scrub_s = s; }
    int64_t get_scrub_s() const { return m_scrub_s; }
    uint32_t get_query_timeout_ms() const { return m_query_timeout_ms; }
    // The search APIs the port speaks (--apis), comma-separated: meilisearch, elasticsearch, typesense.
    void set_apis(std::string_view list) { m_apis = std::string(list); }
    std::string_view get_apis() const { return m_apis; }
    // The documents opened from disk a worker keeps in memory (--cache), in bytes.
    void set_cache_bytes(uint64_t n) { m_cache_bytes = n; }
    uint64_t get_cache_bytes() const { return m_cache_bytes; }
    // The most every index may take on the disk together (--max-bytes); 0 for no bound.
    void set_max_bytes(uint64_t n) { m_max_bytes = n; }
    uint64_t get_max_bytes() const { return m_max_bytes; }
    // Who is told of each task that ends, and of the bound reached (--notify-targets).
    void set_notify_targets(std::string_view p) { m_notify_targets = std::string(p); }
    std::string_view get_notify_targets() const { return m_notify_targets; }
    // The idp runtime whose tokens act as tenant tokens (--idp), and the clients whose tokens it takes
    // (--idp-audience).
    void set_idp(std::string_view n) { m_idp = std::string(n); }
    std::string_view get_idp() const { return m_idp; }
    void set_idp_audience(std::string_view a) { m_idp_audience = std::string(a); }
    std::string_view get_idp_audience() const { return m_idp_audience; }
    // The indexes declared in a file (--schema), one a line; read again when it changes.
    void set_schema_path(std::string_view p) { m_schema = std::string(p); }
    std::string_view get_schema_path() const { return m_schema; }

    socketley::search::search_run* run() const { return m_run.get(); }

    // socketley.search's calls, from a script of any runtime, on the request channel.
    request_sink* as_request_sink() override { return sink_or(this); }
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload) override;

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

    // Counters the stats line and the metrics read; added on the loop.
    uint64_t m_stat_searches{0}, m_stat_writes{0}, m_stat_tasks_failed{0}, m_stat_refused{0};

private:
    std::string m_keys;
    bool m_anonymous{false};
    std::string m_origins;
    std::string m_dir;
    std::string m_fsync{"always"};
    uint64_t m_max_packet{100ull * 1024 * 1024};
    uint32_t m_query_timeout_ms{5000};
    int64_t m_keep_s{0};
    std::string m_replicate, m_replicate_key;
    std::string m_archive, m_archive_credentials;
    std::string m_nodes;
    int64_t m_scrub_s{0};
    std::string m_apis{"meilisearch,elasticsearch"};
    // 0: the machine's (an eighth of its memory, 256 MiB to 8 GiB), as an index of a million documents reads more
    // pages than 256 MiB hold.
    uint64_t m_cache_bytes{0}, m_cache_applied{UINT64_MAX};
    uint64_t m_max_bytes{0};
    std::string m_notify_targets;
    std::string m_idp, m_idp_audience;
    std::string m_schema;

    std::unique_ptr<socketley::search::search_run> m_run;
    socketley::retired_runs<socketley::search::search_run> m_graveyard;
};
