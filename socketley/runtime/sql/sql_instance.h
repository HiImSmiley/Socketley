#pragma once
// A sql runtime: a SQL database of its own that Postgres' clients, drivers and ORMs speak to (plan sqldb_P61).
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/ipc/request_channel.h"
#include "../../shared/runtime/run_holder.h"
#include "../../shared/runtime/runtime_instance.h"

namespace socketley::sql
{
class sql_run;
}

class sql_instance : public runtime_instance, public deferred_request_sink
{
public:
    enum class protocol : uint8_t { postgres, mysql };

    explicit sql_instance(std::string_view name);
    ~sql_instance() override;

    // What the port speaks (--protocol): Postgres' protocol, or MySQL's over the schemas of database postgres.
    void set_protocol(protocol p) { m_protocol = p; }
    protocol get_protocol() const { return m_protocol; }
    static const char* protocol_name(protocol p) { return p == protocol::mysql ? "mysql" : "postgres"; }
    static bool protocol_of(std::string_view s, protocol& out);
    // The accounts (--users) and the statement rules (--rules), each a file read again when it changes.
    void set_users_path(std::string_view p) { m_users = std::string(p); }
    std::string_view get_users_path() const { return m_users; }
    void set_rules_path(std::string_view p) { m_rules = std::string(p); }
    std::string_view get_rules_path() const { return m_rules; }
    // The idp runtime whose access tokens sign clients in (--idp), and the clients whose tokens it takes.
    void set_idp(std::string_view n) { m_idp = std::string(n); }
    std::string_view get_idp() const { return m_idp; }
    void set_idp_audience(std::string_view a) { m_idp_audience = std::string(a); }
    std::string_view get_idp_audience() const { return m_idp_audience; }
    // The longest a statement may run (--query-timeout), in seconds; 0 for no bound.
    void set_query_timeout(uint32_t s) { m_query_timeout_s = s; }
    uint32_t get_query_timeout() const { return m_query_timeout_s; }
    // Statements longer than this are logged (--slow), in milliseconds; 0 for none.
    void set_slow_ms(uint32_t ms) { m_slow_ms = ms; }
    uint32_t get_slow_ms() const { return m_slow_ms; }
    // Which statements go to --notify-targets as audit records (--audit): none, those refused, or all of them.
    enum class audit : uint8_t { none, refused, all };
    void set_audit(audit a) { m_audit = a; }
    audit get_audit() const { return m_audit; }
    static std::string_view audit_name(audit a) { return a == audit::all ? "all" : a == audit::refused ? "refused" : ""; }
    // Who is told of the runtime's events, one `name url` a line (--notify-targets).
    void set_notify_targets(std::string_view p) { m_notify_targets = std::string(p); }
    std::string_view get_notify_targets() const { return m_notify_targets; }

    // The database's files (--dir), absolute; empty for the state directory's sql/<name>.
    void set_dir(std::string_view d) { m_dir = std::string(d); }
    std::string_view get_dir() const { return m_dir; }
    std::string data_dir() const;
    // --fsync always, interval or never: whether an answer waits for its commit on the disk.
    void set_fsync(std::string_view m) { m_fsync = std::string(m); }
    std::string_view get_fsync() const { return m_fsync; }
    // --cache: the pages kept in memory, 0 for 256 MiB.
    void set_cache_bytes(uint64_t b) { m_cache_bytes = b; }
    uint64_t get_cache_bytes() const { return m_cache_bytes; }
    // --max-tx-bytes: the open write sets' memory past it ends with 54000, 0 for half the machine's memory.
    void set_max_tx_bytes(uint64_t b) { m_max_tx_bytes = b; }
    uint64_t get_max_tx_bytes() const { return m_max_tx_bytes; }
    // --max-prepared-transactions: PREPARE TRANSACTION's slots, 0 (Postgres' default) refusing it with 55000.
    void set_max_prepared(uint32_t n) { m_max_prepared = n; }
    uint32_t get_max_prepared() const { return m_max_prepared; }
    // --max-bytes: past it the database's files take no more writes (53100) until deletes free room; 0 for no bound.
    void set_max_bytes(uint64_t b) { m_max_bytes = b; }
    uint64_t get_max_bytes() const { return m_max_bytes; }
    // --anonymous: a connection over the Unix socket or loopback signs in by its name alone.
    void set_anonymous(bool on) { m_anonymous = on; }
    bool get_anonymous() const { return m_anonymous; }
    // --archive: the S3 bucket each database's log and base backups go to, a metrics runtime's names and form.
    void set_archive(std::string_view url) { m_archive = std::string(url); }
    std::string_view get_archive() const { return m_archive; }
    void set_archive_credentials(std::string_view p) { m_archive_credentials = std::string(p); }
    std::string_view get_archive_credentials() const { return m_archive_credentials; }
    // --nodes: the cluster this runtime is a node of, a file of its nodes, voters and key (shared/cluster/nodes_file.h).
    void set_nodes(std::string_view path) { m_nodes = std::string(path); }
    std::string_view get_nodes() const { return m_nodes; }

    // --web: the port of /_changes, HTTP on 127.0.0.1 behind the entrance; 0 for none.
    void set_web_port(uint16_t p) { m_web = p; }
    uint16_t get_web_port() const { return m_web; }
    uint16_t web_port() const override { return m_web; }
    // --keys: the keys a reader of /_changes shows as Bearer, `name secret` a line.
    void set_keys_path(std::string_view p) { m_keys = std::string(p); }
    std::string_view get_keys_path() const { return m_keys; }

    socketley::sql::sql_run* run() const { return m_run.get(); }

    // socketley.sql's calls and the shards' own (cancel, budgets, console), on the request channel.
    request_sink* as_request_sink() override { return sink_or(this); }
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload) override;

    // sessions, kill-session, top, slow, databases, locks and checkpoint, each shard answering its share.
    bool run_verb(uint64_t ticket, const worker_proto::verb_call& call) override;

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

private:
    protocol m_protocol{protocol::postgres};
    std::string m_users, m_rules;
    std::string m_idp, m_idp_audience;
    uint32_t m_query_timeout_s{0};
    uint32_t m_slow_ms{1000};
    audit m_audit{audit::none};
    std::string m_notify_targets;
    std::string m_dir, m_fsync{"always"};
    uint64_t m_cache_bytes{0}, m_max_tx_bytes{0}, m_max_bytes{0};
    uint32_t m_max_prepared{0};
    bool m_anonymous{false};
    std::string m_archive, m_archive_credentials;
    std::string m_nodes;
    uint16_t m_web{0};
    std::string m_keys;

    socketley::run_holder<socketley::sql::sql_run> m_run;
};
