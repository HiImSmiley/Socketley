#pragma once
// The server's side of Postgres' protocol, as a session over bytes: the startup and its TLS, the sign-in, the simple
// and the extended query protocol with named and unnamed statements and portals, COPY, notifications and cancel.
// Neither a socket nor an engine is known here: bytes come in through feed(), go out through server_io, and every
// statement goes to an executor.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <map>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "pg_auth.h"
#include "pg_wire.h"

namespace socketley::sql::pg
{

// A statement's error as Postgres reports it.
struct sql_error
{
    std::string sqlstate{"XX000"};
    std::string message;
    std::string detail, hint;
    uint32_t position{0};   // 1-based in the statement's text, 0 for none
    std::string context{};  // the W field: where it happened ("COPY t, line 3")
    bool warning{false};    // a notice sent as WARNING, not NOTICE
    std::string column{};   // the column a value failed in, for MySQL's message; never on Postgres' wire
    uint64_t row{0};        // and the statement's row, 1-based
    std::string internal_query{};   // the q field: a function's statement, which `position` then counts in
};

// A result column.
struct column
{
    std::string name;
    uint32_t type_oid{25};
    int16_t type_len{-1};
    int32_t type_mod{-1};
    uint32_t table_oid{0};
    uint16_t table_column{0};
};

// A value as it crosses to and from the executor: SQL NULL, or Postgres' text form of the value.
struct text_value
{
    bool null{true};
    std::string_view text;
    std::string_view binary{};   // the binary form the executor made itself (a record's, whose text names no types)
};

// What a statement is before it runs: its parameters' types and the columns it returns (none for one that returns
// no rows).
struct statement_shape
{
    std::vector<uint32_t> param_types;
    std::vector<column> columns;
    bool rows{false};   // returns rows, though perhaps of no columns (`SELECT FROM t`)
};

// Where the engine reports a running statement.  A simple query of several statements reports each in turn:
// columns (when it returns rows), its rows, then complete; error ends the whole query.  An Execute with a row limit
// that stops short reports suspended instead of complete.  A COPY reports copy_in, after which the session hands the
// engine the client's data, or copy_out and its data before complete.  The engine may report now or later (a page
// from the disk, a lock), on the same thread; nothing more is read from the client until finished().
class result_sink
{
public:
    virtual ~result_sink() = default;
    virtual void columns(std::span<const column> cols) = 0;
    virtual void row(std::span<const text_value> values) = 0;
    virtual void complete(std::string_view tag) = 0;
    virtual void suspended() = 0;
    virtual void empty() = 0;   // an empty statement (only white space or comments)
    virtual void notice(const sql_error& n) = 0;
    virtual void error(const sql_error& e) = 0;
    virtual void copy_in(uint16_t columns, bool binary) = 0;
    virtual void copy_out(uint16_t columns, bool binary) = 0;
    virtual void copy_data(std::string_view bytes) = 0;
    // START_REPLICATION on a replication connection: both sides send CopyData until one sends CopyDone; the client's
    // reach the executor's copy_data and copy_done, as a COPY FROM's do.
    virtual void copy_both() {}
    // A COPY FROM's statement took the data held past copy_full(): the session reads the client again.
    virtual void copy_drained() {}
    // The statement (or the whole simple query) is over; the session answers the next message.
    virtual void finished() = 0;
};

// The engine's side of one session: its settings, its transaction, and its prepared statements and portals, which
// are the engine's (SQL PREPARE and DISCARD ALL reach them too), never the protocol's.
class executor
{
public:
    virtual ~executor() = default;
    // A simple query, which may hold several statements; it ends the unnamed statement and portal.
    virtual void run(std::string_view sql, result_sink& sink) = 0;
    // Parse: the statement `name` ("" the unnamed one, replaced) of `sql` with the client's parameter types (0 for
    // one to infer); its shape, or false with `err` (42P05 for a name that exists, a syntax error, ...).
    virtual bool prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> param_types,
                         statement_shape& out, sql_error& err) = 0;
    // Describe of a statement: its shape, false for one that does not exist.
    virtual bool statement(std::string_view name, statement_shape& out) = 0;
    // Bind: the portal `portal` of statement `statement` with `params` in text form; false with `err`.
    virtual bool bind(std::string_view portal, std::string_view statement, std::span<const text_value> params,
                      sql_error& err) = 0;
    // Describe of a portal: the columns it returns and whether it returns rows, false for none such.
    virtual bool portal(std::string_view name, statement_shape& out) = 0;
    // Execute: up to `max_rows` rows (0 for all) of the portal, reported to `sink`.
    virtual void execute(std::string_view portal, uint32_t max_rows, result_sink& sink) = 0;
    // Close of a statement ('S') or a portal ('P'); one that does not exist is no error.
    virtual void close(char kind, std::string_view name) = 0;
    // Sync: an implicit transaction of the extended protocol ends here.
    virtual void sync() = 0;
    // The data of a COPY FROM STDIN, then its end (`fail` with the client's message for CopyFail).
    virtual void copy_data(std::string_view bytes) = 0;
    virtual void copy_done(bool fail, std::string_view message) = 0;
    // Enough COPY data waits for the statement: the client's next messages stay where they are until copy_drained().
    virtual bool copy_full() const { return false; }
    // Where the session's transaction stands: 'I' idle, 'T' in a transaction, 'E' in a failed one.
    virtual char tx_status() const = 0;
    // The settings Postgres reports as they change (GUC_REPORT), as they are now: the session sends ParameterStatus
    // for each that changed since it last did, before ReadyForQuery, as ReportChangedGUCOptions does.
    // The views stay good until the executor is called again.
    virtual void reported(std::vector<std::pair<std::string_view, std::string_view>>& out) const { (void)out; }
    // Whether reported() may differ from its last answer; asked at each ReadyForQuery before reported() is.
    virtual bool take_report_pending() { return true; }
    // The client asked to stop the running statement (its cancel key matched).
    virtual void cancel() = 0;
    // A type the binary format does not know whose binary form is its text (an enum, or an array of one with
    // `element` set to it, else 0); false for any other.
    virtual bool text_binary(uint32_t type_oid, uint32_t& element)
    {
        (void)type_oid;
        (void)element;
        return false;
    }
};

// One account as the session checks a sign-in against it.
struct account
{
    bool known{false};
    std::string scram_sha256;    // crypto/sasl's scram_text form, empty when the account has none
    bool password_hash{false};   // a cleartext password can be checked (scrypt line, idp token)
    bool trust{false};           // signed in by the name alone (Postgres' trust method)
    bool oauth{false};           // no password here, an idp's token by OAUTHBEARER instead
    std::string ed25519;         // MySQL clients: MariaDB's client_ed25519 key (32 bytes), the plugin they sign in by
};

// The connection a session runs on and the runtime around it.
class server_io
{
public:
    virtual ~server_io() = default;
    virtual void send(std::string_view bytes) = 0;
    // Switch to TLS: `plain_answer` goes out in the clear first, every byte not consumed is the handshake's.
    virtual bool start_tls(std::string_view plain_answer) = 0;
    virtual bool tls_available() const = 0;
    virtual bool is_tls() const = 0;
    virtual bool is_local() const = 0;
    virtual std::string_view alpn() const = 0;
    virtual std::string certificate_user() const = 0;
    virtual std::string_view channel_binding() const = 0;
    // The accounts.
    virtual account account_of(std::string_view user) = 0;
    virtual void check_password(std::string_view user, std::string_view password,
                                std::function<void(bool ok)> done) = 0;
    // OAUTHBEARER: whether `token` is an access token of `user`, and what a client without one is told.
    virtual void check_token(std::string_view user, std::string_view token, std::function<void(bool ok)> done)
    {
        (void)user;
        (void)token;
        done(false);
    }
    virtual std::string oauth_error() { return {}; }
    virtual bool may_sign_in() = 0;
    virtual void sign_in_failed(std::string_view user, std::string_view method) = 0;
    // A server of several shards takes the connection to the one that owns `database` once its startup packet is read;
    // true when it goes there, and this session ends without a word, its packet and what follows not consumed.
    virtual bool hand_over(std::string_view /*database*/) { return false; }
    // The FATAL a connection the server's limits turned away is answered with once its startup packet is read; none
    // for one it took.
    virtual const sql_error* turned_away() const { return nullptr; }
    // A session that keeps its pipeline (keep_pipeline): an error the runtime answers by moving the connection
    // elsewhere, which then never reaches the client; true when it is so taken, else the error as it is to be sent.
    virtual bool redirect(sql_error& /*e*/) { return false; }
    // What a sign-in that succeeded is warned of (a password near its VALID UNTIL), sent before ReadyForQuery.
    virtual std::vector<sql_error> sign_in_warnings() { return {}; }
    // Its pipeline ended with ReadyForQuery, or a Flush sent what it answered so far.
    virtual void pipeline_done() {}
    virtual void pipeline_flushed() {}
    // Signed in as `user` to `database`: `done` gets the executor to run its statements, or null and the refusal;
    // it may run inside the call or later (a hook that decides the sign-in), never after the session is gone.
    virtual void open(std::string_view user, std::string_view database, std::string_view method,
                      std::function<void(std::unique_ptr<executor> exec, sql_error refusal)> done) = 0;
    // The key this session hands its client, and a key some client sent to cancel a statement of whichever session
    // holds it.
    virtual uint32_t process_id() const = 0;
    virtual std::string_view secret() const = 0;
    virtual void cancel(uint32_t pid, std::string_view secret) = 0;
    // The session took everything it can now; call feed() again with what was not consumed.
    virtual void wake() = 0;
    // End the connection once what was sent is out.
    virtual void close() = 0;
};

// Bounds: the messages a session takes whole, the portals whose formats it keeps.
inline constexpr size_t max_message = 256u << 20;
inline constexpr size_t max_portals = 1000;

class server_session final : private result_sink
{
public:
    explicit server_session(server_io& io);
    ~server_session() override;
    server_session(const server_session&) = delete;
    server_session& operator=(const server_session&) = delete;

    // The bytes the client sent and the session has not consumed; how many of them this call consumed.  While a
    // statement runs nothing is consumed; server_io::wake says when to feed again.
    size_t feed(std::string_view bytes);
    // A notification for a channel this session listens on, sent when it is not in a transaction.
    void notify(uint32_t pid, std::string_view channel, std::string_view payload);
    // Another shard's session, signed in there as `method` with `startup_packet`: signed in here without asking again.
    void resume(std::string_view startup_packet, std::string_view method);
    // The messages since the last ReadyForQuery and the prepared statements before them are kept, so the pipeline can
    // run again elsewhere: the Parse messages of the statements before it (`parsed`), what of it a Flush answered
    // (`answered`), and what it did not (`live`).
    void keep_pipeline() { m_keep = true; }
    void pipeline(std::string& parsed, std::string& answered, std::string& live) const;
    const std::string& startup_raw() const { return m_startup_raw; }
    bool moved() const { return m_phase == phase::moved; }
    // The client's cancel key matched: the running statement is asked to stop.
    void cancel();
    // The session ends with `why` as a FATAL error (a shutdown, a kill), its running statement cancelled.
    void terminate(const sql_error& why);

    // A statement runs or a sign-in is being checked: nothing more is consumed until server_io::wake.
    bool busy() const { return m_phase == phase::running || m_phase == phase::checking || m_copy_paused; }
    bool closed() const { return m_phase == phase::closed; }
    // How much of server_io::secret() the client was handed: four bytes under 3.0, all of it under 3.2.
    size_t key_bytes(size_t secret_size) const { return m_version >= version_3_2 ? secret_size : 4; }
    bool signed_in() const { return m_phase == phase::ready || m_phase == phase::running || m_phase == phase::copy; }
    const std::string& user() const { return m_user; }
    const std::string& database() const { return m_database; }
    // The parameters the startup asked for (application_name, client_encoding, DateStyle, options' -c ...).
    const std::unordered_map<std::string, std::string>& startup_params() const { return m_startup; }
    // The startup asked for replication=database: a walsender's commands as well as SQL.
    bool replication() const { return m_replication; }

private:
    enum class phase : uint8_t { startup, auth, checking, ready, running, copy, closed, moved };

    // What the wire keeps of a portal: the result formats its Bind asked for and the types they apply to.
    struct wire_portal
    {
        std::vector<uint16_t> formats;
        std::vector<uint32_t> types;
    };

    size_t startup_bytes(std::string_view in);
    bool startup_packet(std::string_view packet);
    void begin_auth();
    void auth_step(auth_server::step s, std::string& out);
    void signed_in_as(std::string_view method);
    void opened(std::unique_ptr<executor> exec, const sql_error& refusal);
    bool message(char type, std::string_view body);
    bool simple_query(std::string_view text);
    bool parse(std::string_view body);
    bool bind(std::string_view body);
    bool describe(std::string_view body);
    bool execute(std::string_view body);
    bool close_target(std::string_view body);
    void sync();
    void fail_extended(const sql_error& e);
    void send_error(const sql_error& e, bool fatal = false);
    void send_ready();
    void flush_notifications();
    void send_row(std::span<const text_value> values);
    uint16_t format_of(size_t column) const;

    // result_sink, for the statement the session runs now.
    void columns(std::span<const column> cols) override;
    void row(std::span<const text_value> values) override;
    void complete(std::string_view tag) override;
    void suspended() override;
    void empty() override;
    void notice(const sql_error& n) override;
    void error(const sql_error& e) override;
    void copy_in(uint16_t columns, bool binary) override;
    void copy_out(uint16_t columns, bool binary) override;
    void copy_data(std::string_view bytes) override;
    void copy_both() override;
    void copy_drained() override;
    void finished() override;

    server_io& m_io;
    phase m_phase{phase::startup};
    std::unique_ptr<executor> m_exec;
    auth_server m_auth;
    std::string m_user, m_database, m_application, m_method;
    std::unordered_map<std::string, std::string> m_startup;
    std::vector<std::pair<std::string, std::string>> m_reported;   // what ParameterStatus last said, by name
    std::vector<std::pair<std::string_view, std::string_view>> m_reported_now;   // the executor's answer, its room kept
    std::string* last_reported(std::string_view name);
    uint32_t m_version{0};
    bool m_copy_out{false};   // CopyOutResponse sent: CopyDone goes before the statement's CommandComplete
    bool m_copy_both{false};  // CopyBothResponse sent: the client's CopyData reach the executor until its CopyDone
    bool m_copy_paused{false};   // COPY FROM's data waits for its statement: the client is not read meanwhile
    bool m_replication{false};
    bool m_direct_tls{false};
    bool m_handed{false};
    bool m_resuming{false};
    std::string m_startup_raw;
    // keep_pipeline: the messages since ReadyForQuery, how many of their bytes a Flush answered, and the Parse
    // messages of the statements that live past them (with this pipeline's Parses and Closes, applied at its end).
    bool m_keep{false};
    std::string m_pipeline;
    size_t m_flushed{0};
    std::unordered_map<std::string, std::string> m_parsed;
    std::vector<std::pair<std::string, std::optional<std::string>>> m_parsed_now;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::string m_out;

    std::unordered_map<std::string, wire_portal> m_portals;
    // After an error in the extended protocol, everything up to the next Sync is skipped.
    bool m_skip_to_sync{false};
    // What the running statement is: a simple query, or an Execute of a portal whose formats apply.
    bool m_simple{false};
    const wire_portal* m_running{nullptr};
    std::vector<column> m_cols;
    struct notification
    {
        uint32_t pid;
        std::string channel, payload;
    };
    std::deque<notification> m_notifications;
};

}   // namespace socketley::sql::pg
