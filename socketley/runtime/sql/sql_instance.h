#pragma once
// A sql runtime: a pooler and proxy in front of Postgres or MySQL servers it does not run, handing many client
// connections a few server connections by session, transaction or statement.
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
    enum class pool_mode : uint8_t { session, transaction, statement };
    enum class health : uint8_t { tcp, query };

    explicit sql_instance(std::string_view name);
    ~sql_instance() override;

    // What the port and the servers behind it speak (--protocol).
    void set_protocol(protocol p) { m_protocol = p; }
    protocol get_protocol() const { return m_protocol; }
    static const char* protocol_name(protocol p) { return p == protocol::mysql ? "mysql" : "postgres"; }
    static bool protocol_of(std::string_view s, protocol& out);
    // The servers (--backend): host:port, unix:/path, a runtime or @group, in the order given.
    void add_backend(std::string_view b) { m_backends.emplace_back(b); }
    void clear_backends() { m_backends.clear(); }
    const std::vector<std::string>& get_backends() const { return m_backends; }
    // Connecting and signing in to a server, in seconds (--backend-timeout); 0 waits for ever.
    void set_backend_timeout(int s) { m_backend_timeout_s = s; }
    int get_backend_timeout() const { return m_backend_timeout_s; }
    // How a server is checked (--health-check), how often in seconds and after how many failures it is out.
    void set_health_check(health h) { m_health = h; }
    health get_health_check() const { return m_health; }
    static const char* health_name(health h) { return h == health::tcp ? "tcp" : "query"; }
    void set_health_interval(int s) { m_health_interval_s = s; }
    int get_health_interval() const { return m_health_interval_s; }
    void set_health_threshold(int n) { m_health_threshold = n; }
    int get_health_threshold() const { return m_health_threshold; }
    // The pooling mode a database takes when --databases names none (--pool).
    void set_pool(pool_mode m) { m_pool = m; }
    pool_mode get_pool() const { return m_pool; }
    static const char* pool_name(pool_mode m);
    static bool pool_of(std::string_view s, pool_mode& out);
    // Server connections for each database and user over every shard (--pool-size).
    void set_pool_size(uint32_t n) { m_pool_size = n; }
    uint32_t get_pool_size() const { return m_pool_size; }
    // The client accounts (--users), the pooler's own server passwords (--credentials), the databases (--databases)
    // and the statement rules (--rules), each a file read again when it changes.
    void set_users_path(std::string_view p) { m_users = std::string(p); }
    std::string_view get_users_path() const { return m_users; }
    void set_credentials_path(std::string_view p) { m_credentials = std::string(p); }
    std::string_view get_credentials_path() const { return m_credentials; }
    void set_databases_path(std::string_view p) { m_databases = std::string(p); }
    std::string_view get_databases_path() const { return m_databases; }
    void set_rules_path(std::string_view p) { m_rules = std::string(p); }
    std::string_view get_rules_path() const { return m_rules; }
    // The idp runtime whose access tokens sign clients in (--idp), and the clients whose tokens it takes.
    void set_idp(std::string_view n) { m_idp = std::string(n); }
    std::string_view get_idp() const { return m_idp; }
    void set_idp_audience(std::string_view a) { m_idp_audience = std::string(a); }
    std::string_view get_idp_audience() const { return m_idp_audience; }
    // The longest a statement may run with its wait for a server (--query-timeout), in seconds; 0 for no bound.
    void set_query_timeout(uint32_t s) { m_query_timeout_s = s; }
    uint32_t get_query_timeout() const { return m_query_timeout_s; }
    // Statements longer than this are logged (--slow), in milliseconds; 0 for none.
    void set_slow_ms(uint32_t ms) { m_slow_ms = ms; }
    uint32_t get_slow_ms() const { return m_slow_ms; }

    socketley::sql::sql_run* run() const { return m_run.get(); }

    // socketley.sql's calls and the shards' own (cancel, budgets, console), on the request channel.
    request_sink* as_request_sink() override { return sink_or(this); }
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload) override;

    // pools, clients, servers, pause, resume, reconnect and kill-client, each shard answering its share.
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
    std::vector<std::string> m_backends;
    int m_backend_timeout_s{2};
    health m_health{health::query};
    int m_health_interval_s{5};
    int m_health_threshold{3};
    pool_mode m_pool{pool_mode::session};
    uint32_t m_pool_size{20};
    std::string m_users, m_credentials, m_databases, m_rules;
    std::string m_idp, m_idp_audience;
    uint32_t m_query_timeout_s{0};
    uint32_t m_slow_ms{1000};

    socketley::run_holder<socketley::sql::sql_run> m_run;
};
