#pragma once
// What a sql runtime runs on its worker: the shell around the database (plan sqldb_P61 8.13).  Its clients are a
// conn_server's (accept, TLS, reads into one input, writes, idle, drain); shared/sql/pg_server speaks the protocol;
// the accounts, the rules, the Lua hooks, the statistics, the verbs and socketley.sql's calls are here.
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "db_engine.h"
#include "sql_lua.h"
#include "sql_rules.h"
#include "sql_session.h"
#include "sql_stmt_stats.h"
#include "../../shared/crypto/password_file.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/persist/watched_file.h"
#include "../../shared/sql/pg_server.h"

class sql_instance;

namespace socketley::sql
{

class sql_run;
struct core_call;

// A client connection: conn_server's, with the protocol's session and what the runtime knows of it.
struct client_link final : socketley::http::server_conn, pg::server_io
{
    explicit client_link(sql_run& r) : run(r) {}
    sql_run& run;
    std::unique_ptr<pg::server_session> s;
    sql_session* exec{nullptr};   // the session's executor when it is the database's, not the console's
    bool flush_queued{false};
    bool ending{false};           // closes once what is queued is sent
    bool tls_asked{false};        // start_tls() was asked inside feed(), begun once its bytes are consumed
    std::string tls_plain;
    bool local{false};
    std::string net;              // the address_key of the peer, for the sign-in bar
    std::string addr;             // the peer's address as text, "local" for the unix socket
    bool signed_in_ok{false};
    std::string user, database;
    uint32_t number{0};           // the connection's number, the shard in its top byte
    std::string key_secret;       // the cancel key's secret, 32 bytes, of which a 3.0 client gets the first four
    mutable std::string binding;  // tls-server-end-point of the runtime's certificate, once the handshake is done
    clock::time_point since{};

    // pg::server_io
    void send(std::string_view bytes) override;
    bool start_tls(std::string_view plain_answer) override;
    bool tls_available() const override;
    bool is_tls() const override { return ssl && handshaken; }
    bool is_local() const override { return local; }
    std::string_view alpn() const override;
    std::string certificate_user() const override;
    std::string_view channel_binding() const override;
    pg::account account_of(std::string_view user) override;
    void check_password(std::string_view user, std::string_view password, std::function<void(bool ok)> done) override;
    bool may_sign_in() override;
    void sign_in_failed(std::string_view user, std::string_view method) override;
    void open(std::string_view user, std::string_view database, std::string_view method,
              std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done) override;
    uint32_t process_id() const override { return number; }
    std::string_view secret() const override { return key_secret; }
    void cancel(uint32_t pid, std::string_view secret) override;
    void wake() override;
    void close() override;

    // The executor for a session signed in as `user` to `database`: the console's or the database's.
    std::unique_ptr<pg::executor> executor_for(std::string_view user, std::string_view database,
                                               pg::sql_error& refusal);
};

class sql_run : public io_handler, public db::cluster_host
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
    // A call of socketley.sql; false for a payload that is not one.
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload);

    // What sessions share: the rules, the hooks, the statistics, the owner.
    const rules& current_rules() const { return m_rules.value(); }
    sql_lua& lua() { return m_lua; }
    stmt_stats& statements() { return m_stmts; }
    sql_instance& owner() { return m_owner; }
    const user_table& users() const { return m_users; }
    // The engine of database `name` for a session, which keeps it open; null with `refusal` (3D000 for one that does
    // not exist, 55000 for one that takes no connections, 53300 past its limit, which a superuser may pass).
    std::shared_ptr<db::db_engine> engine_of(std::string_view name, bool superuser, pg::sql_error& refusal);
    // db::cluster_host: socketley_global's view, CREATE and DROP DATABASE.
    std::shared_ptr<const db::catalog_view> global_view() const override;
    void create_database(db::database_desc d, const std::string& from, uint32_t pid,
                         std::function<void(db::db_error)> done) override;
    void drop_database(const std::string& name, bool force, uint32_t pid,
                       std::function<void(db::db_error)> done) override;
    void write_global(std::vector<db::catalog_change> changes, std::function<void(db::db_error)> done) override;
    struct counters
    {
        uint64_t accepted{0}, signed_in{0}, auth_failures{0}, transactions{0}, queries{0}, query_timeouts{0};
        uint64_t cancels{0}, kills{0}, slow{0}, violations{0}, rule_refusals{0}, calls{0};
    };
    counters& counts() { return m_c; }

private:
    friend struct client_link;
    friend struct core_call;
    friend class console_session;

    struct front_hooks final : socketley::http::conn_hooks
    {
        explicit front_hooks(sql_run& r) : run(r) {}
        sql_run& run;
        std::shared_ptr<socketley::http::server_conn> make_conn() override;
        void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
        void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool keeps_open(const socketley::http::server_conn& c) const override;
        bool closes_idle(const socketley::http::server_conn& c) const override;
        void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool exchange_of(const socketley::http::server_conn& c, bool& half_closed, bool& answer_owed) const override;
    };

    bool listen_unix(uint16_t port, std::string& why);
    void end_client(client_link& c);
    void close_client(client_link& c);
    void flush_later(client_link& c);
    std::shared_ptr<client_link> shared_of(client_link& c);
    void tick();
    void arm_tick();
    void refresh_files();
    bool load_users(std::string& why);
    void next_call_step(core_call& c);
    // An engine on the runtime's ring and timers, opened and recovered.
    bool open_engine(db::db_engine& e, const db::engine_options& o, std::string& why);
    // Database `d`'s engine at <dir>/db/<oid>, made on first open; its files go when it is dropped and let go.
    std::shared_ptr<db::db_engine> open_database(const db::database_desc& d, std::string& why);
    // socketley_global's catalog is read: the first start's databases written, every database opened, clients taken.
    void databases_ready();
    template <class F>
    void each_engine(F f) const
    {
        if (m_global)
            f(*m_global);
        for (auto& [name, e] : m_dbs)
            f(*e);
    }
    // The live sessions on database `name` other than `pid`'s, and whether `pid`'s is still there to be answered.
    std::vector<client_link*> sessions_on(std::string_view name, uint32_t pid, bool& asker) const;
    // 55006 with Postgres' DETAIL for `n` other sessions.
    static db::db_error in_use(std::string message, size_t n);
    // CREATE DATABASE ... TEMPLATE `from` once nobody else uses it, which waits for them as Postgres does.
    void copy_attempt(db::database_desc d, const std::string& from, uint32_t pid, int tries,
                      std::function<void(db::db_error)> done);
    // The new database's row written, its engine opened; `made` is a copied directory to remove on failure.
    void finish_create(db::database_desc d, bool made, std::function<void(db::db_error)> done);
    // One look at who else uses the database DROP DATABASE is to remove, which waits for them as Postgres does.
    void drop_attempt(const std::string& name, bool force, uint32_t pid, int tries,
                      std::function<void(db::db_error)> done);
    void answer_call(core_call& c, std::string reply);

    sql_instance& m_owner;
    event_loop& m_loop;
    file_io m_fio;
    hash_pool m_hash{1};
    front_hooks m_front_hooks{*this};
    socketley::http::conn_server m_front;
    std::unique_ptr<tls_context> m_tls;
    bool m_stopped{false};
    std::string m_unix_path;

    uint32_t m_next_number{1};
    std::unordered_map<uint32_t, std::shared_ptr<client_link>> m_clients;   // by connection number
    // Connections whose session took up work again on a later turn, fed at the next loop turn.
    std::vector<std::weak_ptr<client_link>> m_resume;
    std::unordered_map<core_call*, std::unique_ptr<core_call>> m_calls;

    user_table m_users;
    socketley::failure_bar m_bar;
    watched<rules> m_rules;
    std::string m_rules_error;
    clock::time_point m_next_refresh{};
    stmt_stats m_stmts;
    sql_lua m_lua;
    // The runtime's databases (plan 8.1/8.2): socketley_global's engine holds their rows, each has an engine.
    db::engine_options m_eo;                    // what each database's engine opens with, its directory aside
    std::unique_ptr<db::db_engine> m_global;
    std::map<std::string, std::shared_ptr<db::db_engine>, std::less<>> m_dbs;   // by name
    std::map<std::string, std::shared_ptr<bool>, std::less<>> m_dropped;        // an open database's dropped flag
    // Engines their last session let go, freed on the next loop turn rather than inside one of their own callbacks.
    struct retired_db
    {
        std::unique_ptr<db::db_engine> e;
        std::string dir;
        std::shared_ptr<bool> dropped;
    };
    std::shared_ptr<std::vector<retired_db>> m_retired{std::make_shared<std::vector<retired_db>>()};
    void free_retired();
    std::set<std::string, std::less<>> m_making;  // names CREATE DATABASE is making
    bool m_accepting{false};

    io_request m_tick_req{};
    // The database's timers (pg_sleep): each a timeout on the ring with what runs when it ends.
    struct timer
    {
        io_request req{};
        __kernel_timespec ts{};
        std::function<void()> f;
    };
    std::unordered_map<io_request*, std::unique_ptr<timer>> m_timers;
    // A no-op on the ring, so the database's parked work runs on the next turn rather than at the next tick.
    io_request m_later_req{};
    bool m_later_armed{false};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    counters m_c;
};

}   // namespace socketley::sql
