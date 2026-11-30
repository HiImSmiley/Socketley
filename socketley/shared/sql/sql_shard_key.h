#pragma once
// Where a statement says which shard it belongs to (plan 6.8): a /* socketley: shard_key=... */ hint, SET
// socketley.shard_key, `<key> = $n` or `<key> = <literal>` in its text, or the key's place in an INSERT's column
// list; and the shard a key value goes to, by Postgres' own hash partitioning.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "sql_lex.h"

namespace socketley::sql
{

struct shard_key
{
    enum class from : uint8_t { none, hint, set, param, literal, insert };
    from how{from::none};
    std::string value;   // the value's text, for hint, set, literal and insert
    int param{0};        // the $n whose Bind value is the key, for param (and an INSERT of $n)
};

// The first place `text` names `key_column` (unqualified or table.column, any case) with a value; `info` is the
// lexer's analysis of the same text, for its hint and its SETs.
shard_key find_shard_key(std::string_view text, const statement_info& info, std::string_view key_column);

// The shard of `shards` a key value in text form belongs to when the key column is of `type_oid` (int2/int4/int8,
// text, varchar, bpchar), as PARTITION BY HASH with MODULUS shards places it; nothing for a value that is no valid
// value of the type, or a type it does not hash.
std::optional<uint32_t> shard_of(std::string_view value, uint32_t type_oid, uint32_t shards);

}   // namespace socketley::sql
