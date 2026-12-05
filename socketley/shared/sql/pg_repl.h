#pragma once
// The replication protocol around pgoutput: what a walsender sends inside CopyData (XLogData, keepalives), the standby
// status a client answers with, LSNs as text, Postgres' clock, and the commands that make and start a logical slot.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql::pg
{

// Microseconds between 1970-01-01 and 2000-01-01, the epoch of every time a walsender sends.
inline constexpr int64_t pg_epoch_offset_us = 946684800LL * 1000000;

// "16/B374D848": the high and the low 32 bits in hex; false for anything else.
bool parse_lsn(std::string_view text, uint64_t& out);
std::string format_lsn(uint64_t lsn);

// A CopyData body from the walsender: 'w' XLogData (its WAL start, end, clock and the payload), 'k' a keepalive
// (the end of WAL, the clock, and whether it wants an answer now).
struct repl_msg
{
    char type{0};
    uint64_t wal_start{0}, wal_end{0};
    int64_t clock{0};
    bool reply_now{false};
    std::string_view data;
};
bool read_repl(std::string_view body, repl_msg& out);

// The client's 'r' Standby Status Update as a CopyData body: written, flushed and applied up to these LSNs.
std::string build_standby_status(uint64_t written, uint64_t flushed, uint64_t applied, int64_t clock_us,
                                 bool reply_now);

// An identifier as Postgres quotes it, doubling any double quote; a literal likewise with single quotes.
std::string quote_ident(std::string_view name);
std::string quote_literal(std::string_view text);

struct slot_spec
{
    std::string slot;
    std::vector<std::string> publications;
    int proto_version{4};
    // off, on, or parallel (Postgres 16 and later); a streamed transaction arrives before it commits.
    std::string streaming{"on"};
    bool messages{true};
    bool binary{false};
    bool two_phase{false};
    bool failover{false};   // Postgres 17: the slot is synchronised to standbys
};
// CREATE_REPLICATION_SLOT ... LOGICAL pgoutput, exporting a snapshot when `export_snapshot` is set.
std::string create_slot_command(const slot_spec& s, bool export_snapshot);
// START_REPLICATION SLOT ... LOGICAL <lsn> (proto_version ..., publication_names ..., ...).
std::string start_command(const slot_spec& s, uint64_t from);

// IDENTIFY_SYSTEM's one row: systemid, timeline, xlogpos, dbname; false when xlogpos is no LSN.
struct system_id
{
    std::string systemid;
    uint32_t timeline{0};
    uint64_t xlogpos{0};
    std::string dbname;
};
bool read_identify_system(const std::vector<std::string_view>& row, system_id& out);

// A walsender's command on a replication connection, as repl_gram.y reads it; SHOW and SQL are none of these.
struct repl_command
{
    enum class kind : uint8_t { none, identify_system, read_slot, timeline_history, create_slot, drop_slot, alter_slot,
                                start_logical, start_physical, base_backup, upload_manifest };
    kind k{kind::none};
    std::string slot, plugin;
    bool temporary{false}, logical{false}, wait{false};
    uint64_t lsn{0};
    uint32_t timeline{0};
    // CREATE's and ALTER's options (SNAPSHOT 'use', TWO_PHASE, FAILOVER, RESERVE_WAL), START's plugin options, each
    // name in lower case; a name without a value has an empty one.  The old CREATE words count as options too.
    std::vector<std::pair<std::string, std::string>> options;
    const std::string* option(std::string_view name) const;
};
// False with `why` for a walsender command that does not read; a text that is no such command is kind none.
bool read_repl_command(std::string_view text, repl_command& out, std::string& why);

}   // namespace socketley::sql::pg
