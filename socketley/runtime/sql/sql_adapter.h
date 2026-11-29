#pragma once
// The seam between the pooler's core and a wire protocol.  The core owns every socket, read, write, TLS session,
// pool, queue, deadline, budget, route, rule, cache, Lua hook, metric and the credential store; an adapter owns the
// bytes' meaning: it frames what arrives, answers the handshakes, and tells the core facts and events through the
// sinks below.  The core never asks which protocol it serves, so a second adapter plugs in without a change to it.
//
// Bytes handed to an adapter are views valid for the call only.  Bytes an adapter hands back through a sink are
// either views into what it was just given (the core may then lend the ring's buffer instead of copying) or the
// adapter's own, valid until the call returns; the core copies what it cannot send at once.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace socketley::sql
{

// ── facts the core decides on ────────────────────────────────────────────────

// Where a client's session stands when the server says it is ready for the next statement.
enum class tx_state : uint8_t { idle, in_tx, failed };

// What a statement did to the session that a server connection keeps.  `carried` changes the adapter replays on
// another server connection itself; the others tie the client to its server connection (pinning) or need a reset.
enum class session_change : uint8_t
{
    param_set,       // SET / SET SESSION / RESET, a session variable (carried)
    prepared,        // a protocol-level prepared statement (carried by the adapter's name map)
    prepared_sql,    // SQL PREPARE / MySQL user variables (pins until P2 carries it)
    listen,          // LISTEN (pins until the listen hub of P2)
    temp_table,      // CREATE TEMP, pins
    advisory_lock,   // a session-level advisory lock / GET_LOCK / LOCK TABLES, pins
    with_hold,       // DECLARE ... WITH HOLD, pins
    role,            // SET ROLE / SET SESSION AUTHORIZATION / COM_CHANGE_USER, pins
    load,            // LOAD, pins
    other,           // anything the server reports changed that the adapter cannot carry, pins
};
inline bool pins(session_change c)
{
    return c != session_change::param_set && c != session_change::prepared;
}
const char* session_change_name(session_change c);

// The kinds of refusal and failure the core answers a client with; the adapter writes each in its protocol
// (SQLSTATE for Postgres, error numbers for MySQL).
enum class failure : uint8_t
{
    too_many_connections,   // 53300 / 1040
    auth_failed,            // 28P01 / 1045
    not_authorized,         // 28000 / 1045
    no_database,            // 3D000 / 1049
    canceled,               // 57014 / 1317
    timeout,                // 57014 / 1317, with "statement timeout"
    shutting_down,          // 57P01 / 1053
    server_lost,            // 08006 / 2013
    no_server,              // 08006 / 2003: no server could be had within the deadline
    not_supported,          // 0A000 / 1235
    refused,                // 42501 / 1105: a rule, the firewall, a hook
    protocol_violation,     // 08P01 / 1047
    blocked,                // 28000 / 1129: too many failed sign-ins from the address
};

// What a statement is, for routing, rules, statistics and hooks; filled by the adapter from its lexer.
struct statement_facts
{
    uint64_t fingerprint{0};
    std::string_view text;           // the statement's text as sent, empty for one sent before by name
    uint8_t kind{0};                 // sql::kind
    bool read_only{false};           // one SELECT without FOR UPDATE and side effects, or a READ ONLY transaction
    bool begins_tx{false};           // opens a transaction (BEGIN, START TRANSACTION, or autocommit off)
    bool unanalysed{false};
    size_t statements{1};            // in one simple query
    std::string_view tables;         // comma-separated, as the lexer found them
    std::string_view hint;           // /* socketley: ... */
};

// The client a session signed in as, and what it asked for.
struct sign_in
{
    std::string user;            // the account whose credential passed, never a second name the client gave
    std::string database;
    std::string application;
    std::string method;          // "scram-sha-256", "scram-sha-256-plus", "password", "token", "cert", "peer"
    bool replication{false};     // a replication connection: session-pooled, to the primary
    std::string groups;          // an idp token's groups, comma-separated, for --databases' roles=
};

// One credential the core holds for a client account, as the adapter needs it to check a sign-in.
struct client_credential
{
    bool known{false};
    std::string scram_sha256;    // crypto/sasl's scram_text form, empty when the account has none
    bool password_hash{false};   // a $scrypt$ line exists: a cleartext password over TLS can be checked
};

// ── what the core gives an adapter ───────────────────────────────────────────

// The core's side of one client connection, as an adapter's client session sees it.
class client_core
{
public:
    virtual ~client_core() = default;

    // Bytes to the client, in order.
    virtual void to_client(std::string_view bytes) = 0;
    // Switch the connection to TLS now; the bytes after the handshake come through client_bytes as before.  False
    // when the runtime has no TLS (the adapter then answers in its protocol that it has none).
    virtual bool start_tls() = 0;
    virtual bool is_tls() const = 0;
    virtual bool is_local() const = 0;   // the unix socket or loopback: cleartext passwords may pass here
    // tls-server-end-point of the runtime's certificate for SCRAM-PLUS, empty without TLS.
    virtual std::string_view channel_binding() const = 0;

    // The credential store: an account's stored credential, and an asynchronous check of a cleartext password
    // (scrypt, on the hash pool) or an idp token; `done` runs on the loop later, never inside the call.
    virtual client_credential credential_of(std::string_view user) = 0;
    virtual void check_password(std::string_view user, std::string_view password,
                                std::function<void(bool ok, std::string groups)> done) = 0;
    // Whether this address may try to sign in at all (ten failures in fifteen minutes bar it), and a failure counted.
    virtual bool may_sign_in() = 0;
    virtual void sign_in_failed(std::string_view user, std::string_view method) = 0;

    // The client is who `who` says; the core checks the database, limits and on_auth, then answers with
    // client_session::signed_in or with a failure through client_session::fail.
    virtual void signed_in(sign_in who) = 0;

    // A statement that needs a server connection (the first of a transaction, or any in statement mode); the core
    // routes it, applies rules and hooks, takes a server from the pool or waits for one, then calls
    // client_session::bound, or client_session::fail.  Bytes the adapter receives meanwhile it keeps.
    virtual void want_server(const statement_facts& facts) = 0;
    // A later statement inside the bound transaction, for statistics, rules and the slow log.
    virtual void statement(const statement_facts& facts) = 0;
    // Bytes to the bound server, in order; only between bound() and the release.
    virtual void to_server(std::string_view bytes) = 0;
    // The session changed in a way that ties it to its server connection for good.
    virtual void session_changed(session_change c) = 0;

    // A cancel request for the session the client's key names; the core finds it on whichever shard holds it.
    virtual void cancel(std::string_view key) = 0;
    // The client is gone or asked to go: the core ends the connection after what is queued is sent.
    virtual void quit() = 0;
    // The client broke the protocol; the core closes once what the adapter wrote before (its error) is sent.
    virtual void violation(std::string_view why) = 0;
};

// The core's side of one server connection.
class server_core
{
public:
    virtual ~server_core() = default;

    virtual void to_server(std::string_view bytes) = 0;
    virtual bool start_tls() = 0;
    // tls-server-end-point of the server's certificate, empty without TLS.
    virtual std::string_view channel_binding() const = 0;

    // Signed in and ready; `key` is the cancel key the server gave (for the core to pass to send_cancel later).
    virtual void ready(std::string_view key) = 0;
    // Could not sign in, or the server failed; the core closes the connection and answers who waited.
    virtual void failed(failure f, std::string_view why) = 0;

    // Bytes for the bound client, in order.
    virtual void to_client(std::string_view bytes) = 0;
    // The server is ready for the next statement: the transaction ended (idle), or goes on (in_tx, failed).  Only
    // when no answer the client asked for is still owed; the core releases an idle connection in transaction mode.
    virtual void tx_end(tx_state s) = 0;
    // A statement's end, for statistics: rows it touched, its error class (empty for none).
    virtual void statement_done(uint64_t rows, std::string_view error_class) = 0;
    // The server says the session changed in a way the adapter cannot carry.
    virtual void session_changed(session_change c) = 0;
    // An asynchronous message for the client with no statement asked (a NOTIFY, a notice, a parameter's new value).
    virtual void async_to_client(std::string_view bytes) = 0;
    // The reset after a session (DISCARD ALL, COM_RESET_CONNECTION) is done; the connection may serve another.
    virtual void reset_done() = 0;
};

// What an adapter's client session does for the core.
class client_session
{
public:
    virtual ~client_session() = default;

    // Bytes the client sent, in order, as the ring delivered them.
    virtual void client_bytes(std::string_view bytes) = 0;
    // The core's answer to signed_in: the client may go on (`cancel_key` is the key to hand it, made by the core and
    // carrying the shard).
    virtual void accepted(std::string_view cancel_key) = 0;
    // A server connection is bound to this session: the adapter brings the server's session state up to the
    // client's (parameters, prepared statements, the role) and sends what it kept, through client_core::to_server.
    virtual void bound(class server_session& server) = 0;
    // The server connection was taken back (transaction mode at idle) or lost.
    virtual void unbound() = 0;
    // Answer the client with `f` (and `detail`, a rule's text); `fatal` ends the session after it.
    virtual void fail(failure f, std::string_view detail, bool fatal) = 0;
    // The state the session is in, for the console and the dashboard.
    virtual tx_state state() const = 0;
};

// What an adapter's server session does for the core.
class server_session
{
public:
    virtual ~server_session() = default;

    // Begin signing in as `user` to `database` with `password` (from --credentials; empty for trust or peer).
    virtual void start(std::string_view user, std::string_view database, std::string_view password) = 0;
    virtual void server_bytes(std::string_view bytes) = 0;
    // Make the connection fit for another session (session mode at the end, or after pinning); reset_done follows.
    virtual void reset() = 0;
    // The client went away mid-transaction: roll back so the connection can serve another; tx_end(idle) follows,
    // or failed().
    virtual void abort_tx() = 0;
    // The bytes of a cancel request for this connection's current statement, to send on a connection of its own to
    // the same server (Postgres), or the statement to send on another connection (MySQL's KILL QUERY).
    virtual std::string cancel_request(std::string_view key) const = 0;
    virtual bool cancel_is_query() const = 0;
};

// One protocol: makes the sessions and tells the core the protocol's few constants.
class adapter
{
public:
    virtual ~adapter() = default;

    virtual const char* name() const = 0;   // "postgres", "mysql"
    virtual uint16_t default_port() const = 0;
    // A session for a client just accepted; one whose protocol greets first (MySQL) writes its greeting here.
    virtual std::unique_ptr<client_session> open_client(client_core& core) = 0;
    virtual std::unique_ptr<server_session> open_server(server_core& core) = 0;
    // The statement whose one-row answer tells a server's role, and how to read it: true for a primary.
    virtual std::string_view role_query() const = 0;
    virtual bool is_primary(std::string_view first_column) const = 0;
};

// The adapters this build has; nullptr for a protocol it lacks.  Each adapter's file defines its factory.
std::unique_ptr<adapter> make_adapter(std::string_view protocol);
std::unique_ptr<adapter> make_postgres_adapter();   // sql_pg_adapter.cpp
std::unique_ptr<adapter> make_mysql_adapter();      // sql_my_adapter.cpp

}   // namespace socketley::sql
