#pragma once
// What a sql runtime runs on its worker: the protocol-free core.  Its clients and its server connections are each a
// conn_server's (accept, TLS, reads into one input, writes, idle, drain); the pools, the queues, the deadlines, the
// checks of the servers and the rules are here; the bytes' meaning is the adapter's (sql_adapter.h).
#include <sys/socket.h>

#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "sql_adapter.h"
#include "sql_databases.h"
#include "sql_lua.h"
#include "sql_rules.h"
#include "sql_stmt_stats.h"
#include "../../shared/crypto/password_file.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/net/backend_health.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/persist/watched_file.h"

class sql_instance;

namespace socketley::sql
{

class sql_run;
struct pool;
struct server_link;
struct core_call;

using clock = std::chrono::steady_clock;

// A client connection: conn_server's, with the session and what the core knows of it.
struct client_link final : socketley::http::server_conn, client_core
{
    explicit client_link(sql_run& r) : run(r) {}
    sql_run& run;
    bool flush_queued{false};
    std::unique_ptr<client_session> s;
    bool local{false};
    std::string net;              // the address_key of the peer, for the sign-in bar
    bool signed_in_ok{false};
    sign_in who;
    pool* p{nullptr};
    server_link* srv{nullptr};
    bool queued{false};           // in its pool's queue for a server
    bool console{false};          // signed in to the admin console, answered by the core
    bool pinned{false};
    session_change pin_reason{session_change::other};
    uint32_t secret{0};           // the cancel key's secret half
    uint32_t number{0};           // the connection's number, the shard in its top byte
    clock::time_point since{}, wait_since{}, stmt_since{};
    bool running{false};          // a statement is in flight: asked and not yet answered ready
    bool cancel_asked{false};     // the deadline's cancel already went for this statement
    uint32_t timeout_ms{0};       // the statement's deadline from a rule, 0 for --query-timeout
    uint8_t log{0};               // the statement's log level from a rule (sql::log_level)
    uint64_t fingerprint{0};
    std::string last_text;        // the statement's normalized text, for the slow log

    // client_core
    void to_client(std::string_view bytes) override;
    bool start_tls(std::string_view plain_answer) override;
    std::string_view alpn() const override;
    std::string certificate_user() const override;
    bool tls_available() const override;
    bool is_tls() const override { return ssl && handshaken; }
    bool is_local() const override { return local; }
    uint32_t connection_id() const override { return number; }
    std::string_view channel_binding() const override { return {}; }
    client_credential credential_of(std::string_view user) override;
    void check_password(std::string_view user, std::string_view password,
                        std::function<void(bool ok, std::string groups)> done) override;
    bool may_sign_in() override;
    void sign_in_failed(std::string_view user, std::string_view method) override;
    void signed_in(sign_in w) override;
    void admit(sign_in w);
    judgement judge(const statement_facts& facts) override;
    void want_server(const statement_facts& facts) override;
    void statement(const statement_facts& facts) override;
    void to_server(std::string_view bytes) override;
    void session_changed(session_change c) override;
    void cancel(std::string_view key) override;
    bool kill(uint32_t connection_id, bool whole) override;
    void quit() override;
    void violation(std::string_view why) override;
};

// A server connection: dialled by conn_server, signed in by the adapter's server session, lent to clients by its pool.
struct server_link final : socketley::http::server_conn, server_core
{
    enum class state : uint8_t { connecting, signing_in, idle, busy, resetting, aborting, closing };
    explicit server_link(sql_run& r) : run(r) {}
    sql_run& run;
    bool flush_queued{false};
    std::unique_ptr<server_session> s;
    state st{state::connecting};
    pool* p{nullptr};
    client_link* client{nullptr};
    size_t backend{0};
    std::string key;              // the server's cancel key
    clock::time_point born{}, idle_since{};
    clock::duration lifetime{};
    bool reset_after{false};      // once the abort is done, a reset too (session mode, a pinned client)
    bool core_query{false};       // running a statement of the core's own (a role check, socketley.sql)
    core_call* call{nullptr};     // the socketley.sql call it serves
    tx_state last_tx{tx_state::idle};
    uint64_t sid{0};              // its number in `servers`

    // server_core
    void to_server(std::string_view bytes) override;
    bool tls_wanted() const override { return false; }
    bool start_tls() override { return false; }
    std::string_view channel_binding() const override { return {}; }
    void ready(std::string_view key) override;
    void failed(failure f, std::string_view why) override;
    void to_client(std::string_view bytes) override;
    void tx_end(tx_state s) override;
    void statement_done(uint64_t rows, std::string_view error_class) override;
    void session_changed(session_change c) override;
    void async_to_client(std::string_view bytes) override;
    void reset_done() override;
};

// The server connections of one (database, user, variant) on this shard, and the clients waiting for one.
struct pool
{
    std::string alias;                        // the name the clients asked for
    std::string database, user, variant;      // what the server connections sign in to
    uint8_t mode{0};                          // sql_instance::pool_mode
    uint32_t budget{1};                       // this shard's share of --pool-size
    uint32_t open{0};                         // connections counted against the budget, connecting ones too
    std::vector<server_link*> idle;           // most recently used last, taken first (LIFO)
    std::deque<client_link*> waiters;
    std::deque<core_call*> calls;             // socketley.sql's, served after the clients waiting
    uint32_t active_clients{0};
    bool probe{false};                        // a server's check connection, never a client's
    uint64_t transactions{0}, queries{0}, waits{0}, wait_us{0}, max_wait_us{0};
};

// This shard's share of a runtime's pool size: shard i of n takes ceil or floor, together exactly `size`, at least 1.
uint32_t shard_budget(uint32_t size, uint32_t shards, uint32_t shard);

// One server address from --backend, and what its checks found.
struct backend
{
    std::string spec;
    sockaddr_storage addr{};
    socklen_t len{0};
    socketley::net::backend_health health;
    bool primary{false};
    bool known{false};            // a check has answered at least once
    bool checking{false};
    clock::time_point next_check{};
    pool* probe{nullptr};         // the pool of its one check connection
};

// One socketley.sql call: its statements run on one server connection, a batch inside BEGIN and COMMIT.
struct core_call final : query_sink
{
    explicit core_call(sql_run& r) : run(r) {}
    sql_run& run;
    uint64_t ticket{0};
    struct stmt
    {
        std::string sql;
        std::vector<std::string> params;
        std::vector<char> nulls;
    };
    std::vector<stmt> stmts;
    bool batch{false}, rows_wanted{true};
    uint8_t phase{0};             // 0 BEGIN, 1 the statements, 2 COMMIT or ROLLBACK
    size_t at{0};
    uint32_t max_rows{10000};
    clock::time_point since{}, deadline{};
    bool cancel_asked{false};
    pool* p{nullptr};
    server_link* s{nullptr};
    // What came back.
    bool failed{false};
    std::string code, message, tag;
    uint64_t count{0};
    std::vector<std::string> names;
    std::vector<uint32_t> types;
    std::string rows;
    size_t row_count{0};
    void columns(const std::string_view* n, const uint32_t* t, size_t k) override;
    void row(const std::string_view* values, const bool* nulls, size_t k) override;
    void done(bool ok, std::string_view tag, uint64_t rows, std::string_view code, std::string_view message) override;
};

class sql_run : public io_handler
{
public:
    sql_run(sql_instance& owner, event_loop& loop);
    ~sql_run() override;
    sql_run(const sql_run&) = delete;
    sql_run& operator=(const sql_run&) = delete;

    bool start(std::string& why);
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool drained() const;
    // No new work from here; the ring's completions still owed are taken until drained().
    void stop();

    size_t conn_count() const { return m_clients.size(); }
    std::string stats() const;
    // The CLI's verbs: whether `v` is one, the header of its table, and this shard's rows (or "error: ..." text).
    static bool is_verb(std::string_view v);
    static std::string verb_header(std::string_view v);
    std::string verb(const std::vector<std::string>& words);
    // A call of socketley.sql or of a sibling shard; false for a payload that is not one.
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload);

private:
    friend struct client_link;
    friend struct server_link;

    // conn_server's word on each side's connections.
    struct front_hooks final : socketley::http::conn_hooks
    {
        explicit front_hooks(sql_run& r) : run(r) {}
        sql_run& run;
        std::shared_ptr<socketley::http::server_conn> make_conn() override;
        void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
        void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool keeps_open(const socketley::http::server_conn&) const override { return true; }
        bool closes_idle(const socketley::http::server_conn& c) const override;
        void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool exchange_of(const socketley::http::server_conn& c, bool& half_closed, bool& answer_owed) const override;
    };
    struct back_hooks final : socketley::http::conn_hooks
    {
        explicit back_hooks(sql_run& r) : run(r) {}
        sql_run& run;
        std::shared_ptr<socketley::http::server_conn> make_conn() override;
        void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool keeps_open(const socketley::http::server_conn&) const override { return true; }
        bool closes_idle(const socketley::http::server_conn&) const override { return false; }
        void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
        void connected(const std::shared_ptr<socketley::http::server_conn>& c, int res) override;
    };

    void begin_accepting();
    bool listen_unix(uint16_t port, std::string& why);
    void close_client(client_link& c);
    void close_server(server_link& s);
    void client_gone(client_link& c);
    void server_gone(server_link& s);
    void later_resume(socketley::http::server_conn& c, bool front);
    void flush_later(socketley::http::server_conn& c, bool front);
    std::shared_ptr<socketley::http::server_conn> shared_of(socketley::http::server_conn& c, bool front);

    pool& pool_of(const std::string& db, const std::string& user, const std::string& variant,
                  const database_entry* e = nullptr);
    void give_server(client_link& c);
    void open_server(pool& p, size_t backend_index = SIZE_MAX);
    void server_free(server_link& s);
    void release(client_link& c);
    void dequeue(client_link& c);
    void fail_waiters(pool& p, failure f, std::string_view why);
    void send_cancel(server_link& s);
    void check_backends(clock::time_point now);
    void checked(size_t bi, bool ok, bool primary);
    size_t first_up() const;
    bool paused(const pool& p) const;
    void tick();
    void arm_tick();
    void refresh_files();
    std::string cancel_key(const client_link& c) const;
    friend struct core_call;
    void start_call(server_link& s, core_call& c);
    void call_next(core_call& c);
    void run_stmt(core_call& c);
    void finish_call(core_call& c);
    void answer_call(core_call& c, std::string reply);
    std::unordered_map<core_call*, std::unique_ptr<core_call>> m_calls;
    // A statement of the admin console answered (sql_console.cpp); false when it is no console statement.
    bool console(client_link& c, std::string_view text);

    bool load_files(std::string& why);
    std::string_view password_for(std::string_view user) const;

    sql_instance& m_owner;
    event_loop& m_loop;
    file_io m_fio;
    hash_pool m_hash{1};
    std::unique_ptr<adapter> m_adapter;
    front_hooks m_front_hooks{*this};
    back_hooks m_back_hooks{*this};
    socketley::http::conn_server m_front;
    socketley::http::conn_server m_back;
    std::unique_ptr<tls_context> m_tls;
    bool m_stopped{false};
    bool m_accepting{false};
    clock::time_point m_warm_until{};
    std::string m_first_user;
    std::string m_unix_path;

    uint32_t m_next_number{1};
    uint64_t m_next_server{1};
    std::unordered_map<uint32_t, std::shared_ptr<client_link>> m_clients;   // by connection number
    std::unordered_map<server_link*, std::shared_ptr<server_link>> m_servers;
    std::unordered_map<std::string, std::unique_ptr<pool>> m_pools;
    std::vector<backend> m_backends;
    size_t m_primary{0};
    // Connections whose reading waited on the other side's queue, taken up again at the next loop turn.
    std::vector<std::pair<std::weak_ptr<socketley::http::server_conn>, bool>> m_resume;

    user_table m_users;
    std::unordered_map<std::string, std::string> m_credentials;
    socketley::failure_bar m_bar;
    watched<rules> m_rules;
    watched<databases> m_databases;
    std::string m_databases_error;
    std::string m_rules_error;
    clock::time_point m_next_refresh{};
    stmt_stats m_stmts;
    sql_lua m_lua;
    // Pools of these databases (all when it holds "") give no server until resumed.
    std::vector<std::string> m_paused;

    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};

    struct counters
    {
        uint64_t accepted{0}, signed_in{0}, auth_failures{0}, transactions{0}, queries{0};
        uint64_t server_connects{0}, server_failures{0}, waits{0}, wait_timeouts{0}, query_timeouts{0};
        uint64_t cancels{0}, kills{0}, pinned{0}, slow{0}, violations{0}, rule_refusals{0};
    } m_c;
};

}   // namespace socketley::sql
