#pragma once
// A lexer for Postgres and MySQL text: what a statement is, enough for pooling, routing, rules and statistics.  It
// knows no grammar beyond keywords, parentheses and identifiers: it says "looks like a SELECT without FOR UPDATE",
// never "is correct".  Linear in the text, without backtracking, with bounds on nesting and length.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql
{

enum class dialect : uint8_t { postgres, mysql };

// The kind of a statement by its first keyword, as --rules' `kind` selects it.
enum class kind : uint8_t { select, insert, update, remove, ddl, copy, begin, commit, rollback, set, show, listen,
                            other, empty };
const char* kind_name(kind k);

// Why a statement ties its client to its server connection for the rest of the session (plan 6.4).
enum class pin : uint8_t { none, temp_table, advisory_lock, with_hold, load, set_role, listen, prepare_sql,
                           lock_tables, user_variable, found_rows };   // the last three MySQL's (plan 6.13)
const char* pin_name(pin p);

// A SET, SET SESSION or RESET the pooler carries between server connections; SET LOCAL is never one.
struct set_stmt
{
    std::string_view name;    // lower-cased by the caller when compared; as written here
    std::string_view value;   // the text after = or TO, trimmed; empty for RESET
    bool reset{false};        // RESET name, or RESET ALL with an empty name
    bool all{false};
};

inline constexpr size_t max_tables = 8;
inline constexpr size_t max_sets = 4;
inline constexpr size_t max_lex_bytes = 1u << 20;   // longer text goes through unanalysed (plan 9.3)
inline constexpr int max_comment_depth = 64;

struct table_ref
{
    std::string_view schema, name;
};

struct statement_info
{
    kind first{kind::empty};
    size_t statements{0};             // how many the text holds, ;-separated outside quotes and comments
    bool unanalysed{false};           // over max_lex_bytes, or nesting over its bound
    bool read_only_candidate{false};  // one SELECT (or WITH ... SELECT) without FOR UPDATE/SHARE and without DML
    bool for_update{false};
    bool has_volatile_call{false};    // nextval, setval, pg_advisory_*, lo_*, txid_current, pg_notify, ...
    bool begin_read_only{false};      // BEGIN READ ONLY, START TRANSACTION READ ONLY
    pin pins{pin::none};
    table_ref tables[max_tables]{};
    size_t table_count{0};
    set_stmt sets[max_sets]{};
    size_t set_count{0};
    std::string_view listen_channel;  // LISTEN/UNLISTEN's channel, "*" for UNLISTEN *
    std::string_view hint;            // a /* socketley: ... */ comment's inside
    std::string_view sqlcommenter;    // a trailing /*key='value',...*/ comment's inside
    uint64_t fingerprint{0};          // xxhash64 of the normalised text
};

// Fills `out` for `text`; false only for text that cannot be read at all (an unterminated quote is still read).
bool analyze(std::string_view text, dialect d, statement_info& out);

// A Postgres statement's text as a plan cache keys it: words lower-cased, one blank between tokens, comments dropped,
// and each literal that stands where an expression's value goes lifted out as $1.., its class in `classes` ('i'
// int4, 'l' int8, 'n' numeric, 's' a plain string) and its text in `values` (a string's quotes undone).  A literal in
// a place that is no value's -- a typmod, an ORDER BY, GROUP BY or DISTINCT ON item, LIMIT, a typed literal's string
// -- stays written in the key, so statements that differ in their values alone share one key.
struct plan_text
{
    static constexpr size_t max_key = 16u << 10;
    static constexpr size_t max_values = 1000;
    std::string key;
    std::string classes;
    std::vector<std::string> values;   // the first classes.size() are this text's; the rest keep their capacity
    bool usable{false};                // one statement, of no $n of its own, under max_key
};
// analyze() and, in the same pass over the text, the normalised text (`normalized`, as normalize() gives it) and the
// plan key (`plan`, Postgres only; usable false for MySQL).
bool analyze(std::string_view text, dialect d, statement_info& out, std::string* normalized, plan_text* plan);
// The text with literals as $1.. (postgres) or ? (mysql), whitespace folded and comments dropped: what statistics
// and the slow log show, and what the fingerprint is the hash of.
std::string normalize(std::string_view text, dialect d);
uint64_t fingerprint(std::string_view text, dialect d);

}   // namespace socketley::sql
