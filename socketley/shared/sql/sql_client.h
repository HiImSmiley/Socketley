#pragma once
// An asynchronous client of a Postgres or MySQL/MariaDB server on the event loop: connect over TCP or a unix socket,
// TLS, sign in, simple and extended queries (MySQL: text queries) with rows as callbacks, cancel, deadlines.  The pooler's data path does not
// use it; health checks, lag, the catalog, the exporter and socketley.sql do.
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "pg_repl.h"

class event_loop;

namespace socketley::sql
{

enum class proto : uint8_t { postgres, mysql };
enum class tls_mode : uint8_t { off, prefer, require, verify };

struct target
{
    proto p{proto::postgres};
    std::string host_or_path;   // a host name or address, or /path for a unix socket (Postgres: its directory)
    uint16_t port{5432};        // MySQL's is 3306
    std::string user, db, password;
    tls_mode tls{tls_mode::off};
    std::string application_name{"socketley"};
    // A logical replication connection (Postgres' replication=database): IDENTIFY_SYSTEM and the slot commands as
    // queries, then start_replication.
    bool replication{false};
};

// A parameter of an extended query: text, or SQL NULL.
struct param
{
    std::string_view text;
    bool null{false};
};

// A row's columns as views valid only during the call; `nulls[i]` marks a NULL.
struct row_view
{
    const std::string_view* values{nullptr};
    const bool* nulls{nullptr};
    size_t count{0};
};
struct column_desc
{
    std::string_view name;
    uint32_t type_oid{0};
};

// How a query ended: ok with the command tag and rows affected, or the server's error (SQLSTATE and message), or the
// client's own (`sqlstate` 08006 for a lost connection, 57014 for a deadline).
struct result
{
    bool ok{false};
    std::string tag;
    uint64_t rows{0};
    std::string sqlstate, message;
};

using columns_fn = std::function<void(std::span<const column_desc>)>;
using row_fn = std::function<void(const row_view&)>;
using done_fn = std::function<void(const result&)>;
// One XLogData of a replication stream: where its WAL begins and ends, and the pgoutput message it carries.
using xlog_fn = std::function<void(uint64_t wal_start, uint64_t wal_end, std::string_view data)>;

class sql_client
{
public:
    sql_client(event_loop& loop, target t);
    ~sql_client();
    sql_client(const sql_client&) = delete;
    sql_client& operator=(const sql_client&) = delete;
    // Expires once the connection is freed, which outlives this client until the ring owes it nothing.
    std::weak_ptr<const void> lifetime() const;

    // One query; with params it is Parse/Bind/Execute/Sync of an unnamed statement, without, a simple Query.  Queries
    // given while one runs wait their turn.  `on_done` is called once, also on error and on close.
    void query(std::string_view sql, std::span<const param> params, columns_fn on_columns, row_fn on_row,
               done_fn on_done, uint32_t timeout_ms);
    // Asks the server to cancel the query that runs now, over a connection of its own.
    void cancel();
    // On a replication connection: START_REPLICATION of `spec` from `from_lsn`, each XLogData to `on_xlog`, keepalives
    // that ask answered at once and a standby status every 10 s; `on_end` once the stream ends (the server's error,
    // a lost connection, close()).
    void start_replication(const pg::slot_spec& spec, uint64_t from_lsn, xlog_fn on_xlog, done_fn on_end);
    // The WAL up to `lsn` is the owner's for good: reported flushed and applied, so the server may let it go.
    void confirm(uint64_t lsn);
    // Ends the connection; queries still waiting are done with 08006.
    void close();

    bool connected() const;
    bool idle() const;
    // The server's parameters it reported (server_version, ...), empty for one it did not.
    std::string_view server_param(std::string_view name) const;

    struct impl;

private:
    std::unique_ptr<impl> m;
};

}   // namespace socketley::sql
