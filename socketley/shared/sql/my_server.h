#pragma once
// The server's side of MySQL's protocol, as a session over bytes: the greeting and TLS, caching_sha2_password (its
// fast path, and its full path over TLS or the RSA exchange), the text protocol with several statements and results,
// prepared statements in the binary protocol, and the other commands a client sends.  Neither a socket nor an engine
// is known here: bytes come in through feed(), go out through server_io, and every statement goes to an executor
// that speaks the MySQL dialect.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "my_auth.h"
#include "my_wire.h"
#include "pg_server.h"

namespace socketley::sql::my
{

// What the MySQL side asks of an executor beyond Postgres' protocol.
class executor : public pg::executor
{
public:
    // What the last statement left for its OK packet: the AUTO_INCREMENT value it generated first (0 for none), its
    // warnings, and the text of its info ("Rows matched: 1  Changed: 1  Warnings: 0"), empty for none.
    virtual uint64_t insert_id() const = 0;
    virtual uint16_t warning_count() const = 0;
    virtual std::string_view info() const { return {}; }
    virtual bool autocommit() const = 0;
    // The current database (a schema), empty for none.
    virtual std::string_view schema() const = 0;
    // COM_INIT_DB: the current database becomes `schema`, false with `err` for one that does not exist.
    virtual bool use(std::string_view schema, pg::sql_error& err) = 0;
    // COM_RESET_CONNECTION: the session as it was after sign-in, its database kept.
    virtual void reset() = 0;
    // A result column as MySQL's column definition; `names` holds what its views point into.
    virtual void describe(const pg::column& c, column_def& out, std::string& names) = 0;
    // UPDATE's affected rows count the rows it found rather than those it changed (CLIENT_FOUND_ROWS).
    virtual void found_rows(bool on) = 0;
    // What a session moving to another shard takes beside its statements: its variables and settings; resume() is
    // that state applied to a fresh executor there, false for one it cannot read.
    virtual std::string move_state() const { return {}; }
    virtual bool resume(std::string_view state) { return state.empty(); }
};

// The connection a session runs on and the runtime around it.
class server_io
{
public:
    virtual ~server_io() = default;
    virtual void send(std::string_view bytes) = 0;
    // Switch to TLS after the client's SSL request; every byte not consumed is the handshake's.
    virtual bool start_tls() = 0;
    virtual bool tls_available() const = 0;
    virtual bool is_tls() const = 0;
    virtual bool is_local() const = 0;
    // The account: unknown, a sign-in by the name alone, or one with a password to check.
    virtual pg::account account_of(std::string_view user) = 0;
    virtual void check_password(std::string_view user, std::string_view password,
                                std::function<void(bool ok)> done) = 0;
    // caching_sha2_password's cache: SHA256(SHA256(password)) of the account's last full sign-in, null for none.
    virtual const std::string* sha2_cached(std::string_view user) = 0;
    virtual void sha2_cache(std::string_view user, std::string verifier) = 0;
    // The key a client without TLS encrypts its password with, null where none is offered.
    virtual const auth::rsa_key* rsa() = 0;
    virtual bool may_sign_in() = 0;
    virtual void sign_in_failed(std::string_view user, std::string_view method) = 0;
    // Signed in as `user` with `database` (a schema, empty for none) current: `done` gets the executor, or null and
    // the refusal; it may run inside the call or later, never after the session is gone.
    virtual void open(std::string_view user, std::string_view database,
                      std::function<void(std::unique_ptr<executor> exec, pg::sql_error refusal)> done) = 0;
    virtual uint32_t connection_id() const = 0;
    // KILL [QUERY] `id` from this session's user: false where no such connection is hers to kill.
    virtual void kill(uint32_t id, bool query_only, std::function<void(bool found)> done) = 0;
    virtual void wake() = 0;
    virtual void close() = 0;
    // A session that keeps its command (keep_commands): an error the runtime answers by moving the connection to
    // another shard, which runs the command again; true when it took it, and the session then sends nothing more.
    virtual bool redirect(pg::sql_error& /*e*/) { return false; }
    // A command's last answer went out.
    virtual void command_done() {}
};

// What the greeting says the server is: clients read the leading version for the features they may use.
inline constexpr std::string_view server_version = "8.4.0-socketley";
// A packet past this is refused (max_allowed_packet), and the connection ends.
inline constexpr size_t max_packet = 64u << 20;
inline constexpr size_t max_statements = 1u << 16;

// A server error in MySQL's terms.
struct error_info
{
    uint16_t code{1105};
    std::string sqlstate{"HY000"};
    std::string message;
};

// Postgres' error as MySQL reports the same condition: its number, its SQLSTATE and, for the common ones, its text.
error_info error_of(const pg::sql_error& e, std::string_view schema);

class server_session final : private pg::result_sink
{
public:
    explicit server_session(server_io& io);
    ~server_session() override;
    server_session(const server_session&) = delete;
    server_session& operator=(const server_session&) = delete;

    // The greeting; sent once, before any feed().
    void start();
    // A connection the server's limits turned away: an ERR in place of the handshake, then the end.
    void refuse(const pg::sql_error& e);
    // The bytes the client sent and the session has not consumed; how many of them this call consumed.  While a
    // statement runs nothing is consumed; server_io::wake says when to feed again.
    size_t feed(std::string_view bytes);
    // KILL QUERY or a cancel from elsewhere: the running statement is asked to stop.
    void cancel();
    // The session ends with `why` (a shutdown, a KILL), its running statement cancelled.
    void terminate(const pg::sql_error& why);
    // KILL: a running statement interrupted (1317), an idle connection closed unanswered, as MySQL ends them.
    void kill();

    // A session moved here from another shard: signed in as `state` (move_state()) says, without a greeting.
    void resume(std::string_view state);
    // The session as another shard rebuilds it: the capabilities, the account, the database, its prepared statements
    // under their numbers and the executor's own state; empty where it cannot be told.
    std::string move_state() const;
    // Each command's bytes are kept until it is answered, for a move to another shard.
    void keep_commands() { m_keep = true; }
    const std::string& command_bytes() const { return m_command; }

    bool busy() const { return m_phase == phase::running || m_phase == phase::checking; }
    bool closed() const { return m_phase == phase::closed; }
    bool signed_in() const { return m_phase == phase::ready || m_phase == phase::running; }
    const std::string& user() const { return m_user; }
    const std::string& database() const { return m_database; }

private:
    enum class phase : uint8_t { greeting, auth, checking, opening, ready, running, closed, moved };

    struct statement
    {
        std::string name;
        uint16_t params{0};
        std::vector<column_def> columns;
        std::string types;            // the parameter types of the execution that last bound them
        std::string text;             // prepared again where a bound type does not fit the one inferred
        std::vector<uint32_t> inferred, param_oids;   // the Postgres types of the first preparation, and of the last
        bool named{false};
        std::vector<std::string> long_data;   // COM_STMT_SEND_LONG_DATA, by parameter
    };

    bool packet(std::string_view payload, uint8_t seq);
    bool handshake_response(std::string_view payload);
    void auth_data(std::string_view payload);
    // An account with a client_ed25519 key signs in by it, as MariaDB switches to its plugin: a 32-byte nonce goes
    // out in an AuthSwitchRequest and the 64-byte signature comes back; false for an account without one.
    bool switch_ed25519(const pg::account& a);
    void sha2_next(auth::sha2_server::next n);
    void check(std::string password);
    void signed_in_ok();
    void deny(std::string_view method = auth::caching_sha2_password);
    bool command(std::string_view payload);
    void query(std::string_view text);
    void prepare(std::string_view text);
    void execute(std::string_view payload);
    bool fit_params(statement& st);
    void field_list(std::string_view payload);
    void change_user(std::string_view payload);

    void send_payload(std::string_view payload);
    void send_ok(uint64_t affected, std::string_view info, uint8_t header = 0x00);
    void send_err(uint16_t code, std::string_view sqlstate, std::string_view message);
    void send_error(const pg::sql_error& e);
    void send_eof();
    uint16_t status() const;
    void flush_pending(bool more);
    void row_text(std::span<const pg::text_value> values);
    void row_binary(std::span<const pg::text_value> values);
    std::span<const pg::text_value> as_mysql(std::span<const pg::text_value> values);

    // pg::result_sink, for the statement running now.
    void columns(std::span<const pg::column> cols) override;
    void row(std::span<const pg::text_value> values) override;
    void complete(std::string_view tag) override;
    void suspended() override;
    void empty() override;
    void notice(const pg::sql_error& n) override;
    void error(const pg::sql_error& e) override;
    void error_sent(const pg::sql_error& e);
    std::string state_now() const;
    void copy_in(uint16_t columns, bool binary) override;
    void copy_out(uint16_t columns, bool binary) override;
    void copy_data(std::string_view bytes) override;
    void finished() override;

    server_io& m_io;
    phase m_phase{phase::greeting};
    std::unique_ptr<executor> m_exec;
    std::string m_nonce;
    uint64_t m_caps{0};          // what both sides speak
    uint8_t m_seq{0};            // the next packet's sequence number
    bool m_tls_asked{false};
    std::string m_user, m_database;
    std::string m_plugin;
    std::unique_ptr<auth::sha2_server> m_sha2;
    bool m_switched{false};      // an AuthSwitchRequest went out
    std::string m_ed_key, m_ed_nonce;   // client_ed25519's key and nonce while its signature is awaited
    bool m_changing{false};      // COM_CHANGE_USER: the executor is replaced once signed in
    std::string m_scratch, m_out, m_payload;
    // The running statement's results: its columns as defined and as Postgres named their types, whether rows are
    // binary, the packet that ends it held until it is known whether another result follows, and an error seen.
    std::vector<column_def> m_cols;
    std::vector<uint32_t> m_col_types;
    std::vector<int32_t> m_col_mods;   // their typmods: a datetime(n)'s fraction is written to n digits
    bool m_binary{false};
    bool m_in_rows{false};
    bool m_failed{false};
    std::string m_pending;       // non-empty while a result's last packet waits
    bool m_pending_rows{false};  // it ends rows (EOF, or OK 0xfe)
    uint64_t m_pending_affected{0};
    uint64_t m_pending_insert_id{0};
    // A row's values as MySQL writes them (1 and 0 for a boolean, a bytea's bytes, the zero date), and their text.
    std::vector<pg::text_value> m_values;
    std::vector<std::string> m_value_text;
    std::string m_pending_info;
    std::unordered_map<uint32_t, statement> m_stmts;
    uint32_t m_next_stmt{1};
    bool m_keep{false};
    std::string m_command;   // keep_commands: the running command's packet as the client sent it
    uint32_t m_long_id{0};   // keep_commands: the statement whose long data the running command took
    std::vector<std::string> m_long_kept;
    std::string m_start_state;   // keep_commands: the session as a command of several statements found it
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql::my
