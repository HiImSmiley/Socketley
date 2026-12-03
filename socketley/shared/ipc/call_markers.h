#pragma once
// Every marker that begins a request channel or command payload, in one list: a sink takes a payload when it
// starts with its marker, so no marker may begin another, which the check at the end holds the list to.
#include <string_view>

namespace socketley
{

// What marks a cache payload as exactly one command, whose value may hold newlines that the cache's line-split text
// protocol would otherwise read as further commands.
inline constexpr std::string_view one_command_marker = "\x01skl-one\n";

}   // namespace socketley

namespace worker_proto
{

// ── A runtime's own verb ────────────────────────────────────────────────────
// `socketley <name> <verb> ...` for what a runtime holds in its worker, carried as a chan_req whose payload opens with
// verb_prefix, so the daemon knows no runtime's verbs. Every shard is asked once; with more than one, shard 0 is asked
// again with every shard's answer to say the one the CLI prints.
inline constexpr std::string_view verb_prefix = "\x02skl-verb\n";

// ── The figures, now ────────────────────────────────────────────────────────
// The daemon's request that a worker publish its figures as they stand before it answers, for a `stats` or a
// `ps --json` that reads them: a client's change is otherwise in the daemon's copy up to a publish interval later.
// No runtime sees it; the worker answers it itself, with nothing.
inline constexpr std::string_view figures_request = "\x02skl-figures\n";

}   // namespace worker_proto

namespace socketley::mqtt
{

inline constexpr std::string_view command_prefix = "\x02skl-mqtt\n";

// One shard's word to another, which no command starts with.
inline constexpr std::string_view shard_prefix = "\x02skl-mqtt-shard\n";

}   // namespace socketley::mqtt

namespace socketley::stream
{

inline constexpr std::string_view command_prefix = "\x02skl-stream\n";

}   // namespace socketley::stream

namespace socketley::mail
{

inline constexpr std::string_view command_prefix = "\x02skl-mail\n";

}   // namespace socketley::mail

namespace socketley::db
{

inline constexpr std::string_view call_marker = "\x02skl-db\n";

// A write another shard takes to shard 0, in the asker's principal; the marker tells it from a script's call.
inline constexpr std::string_view cross_marker = "\x02skl-db-shard\n";

// Shard 0's word to the others that more of its log is on the disk, answered at once.
inline constexpr std::string_view nudge_marker = "\x02skl-db-nudge\n";

}   // namespace socketley::db

namespace socketley::idp
{

// What marks a request channel payload as a `socketley idp-user` command, its arguments a line each after it.
inline constexpr std::string_view command_marker = "\x02skl-idp\n";
// What find-users answers a user who searched too often in a minute.
inline constexpr std::string_view people_slow_down = "error: too many searches of people; wait a minute";

// What marks a request channel payload as one shard's question to another.
inline constexpr std::string_view cross_marker = "\x02skl-idp-shard\n";

}   // namespace socketley::idp

namespace socketley::mesh
{

// The daemon's verbs to a coordination's or node's worker begin with this.
inline constexpr std::string_view call_marker = "\x02skl-mesh\n";

}   // namespace socketley::mesh

namespace socketley::metrics
{

// The marker a CLI command from the daemon begins with, so no other runtime's request is taken for one.
inline constexpr std::string_view call_marker = "\x1fmetrics\x1f";

}   // namespace socketley::metrics

namespace socketley::search
{

inline constexpr std::string_view call_marker = "\x02skl-search\n";

// One shard of a search runtime's request to another (runtime/search/search_shards.h).
inline constexpr std::string_view shard_marker = "\x02skl-search-shard\n";

}   // namespace socketley::search

namespace socketley::sql
{

// socketley.sql's calls to a sql runtime: the marker, then a JSON object (op, sql, params, options).
inline constexpr std::string_view call_marker = "\x02skl-sql\n";
// One shard's word to another: socketley_global's rows, its writes, a database made or dropped, a cancel.
inline constexpr std::string_view shard_marker = "\x02skl-sql-shard\n";

}   // namespace socketley::sql

namespace socketley::storage
{

// What a sibling shard's request opens with: the shard protocol's magic as it is sent (storage/shard_wire.h).
inline constexpr std::string_view shard_marker = "STG1";

}   // namespace socketley::storage

namespace socketley::call_markers
{

inline constexpr std::string_view all[] = {
    socketley::one_command_marker,
    ::worker_proto::verb_prefix,
    ::worker_proto::figures_request,
    socketley::mqtt::command_prefix,
    socketley::mqtt::shard_prefix,
    socketley::stream::command_prefix,
    socketley::mail::command_prefix,
    socketley::db::call_marker,
    socketley::db::cross_marker,
    socketley::db::nudge_marker,
    socketley::idp::command_marker,
    socketley::idp::cross_marker,
    socketley::mesh::call_marker,
    socketley::metrics::call_marker,
    socketley::search::call_marker,
    socketley::search::shard_marker,
    socketley::sql::shard_marker,
    socketley::storage::shard_marker,
};

constexpr bool apart()
{
    for (const auto& a : all)
        for (const auto& b : all)
            if (&a != &b && b.starts_with(a))
                return false;
    return true;
}

static_assert(apart(), "a call marker begins another, so a sink would take the other's payloads");

}   // namespace socketley::call_markers
