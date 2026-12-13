#pragma once
// What COMMAND answers and how every command names its keys, generated from Redis 8.12.2 (with its modules) by
// ~/socketley-prof/redis8/tools/gencmds.py: a cluster client builds its key routing from this, and the tracking,
// WATCH and the FT.* indexes learn the keys a write names from it.  Do not edit by hand.
//
// Arity counts the command name; negative means "at least".  Key positions are first, last (-1 the last argument)
// and step, 0 0 0 a command with no fixed key; `specs` are Redis's key specs for the rest.
#include <cstdint>
#include <string_view>

struct resp_key_spec
{
    uint8_t          bs;          // begin search: 1 index, 2 keyword, 0 unknown
    int16_t          bs_index;    // the index to begin at, or the keyword's startfrom
    std::string_view keyword;
    uint8_t          fk;          // find keys: 1 range, 2 keynum, 0 unknown
    int16_t          p1, p2, p3;  // range: lastkey keystep limit; keynum: keynumidx firstkey keystep
    bool             write;       // the keys may be written (RW, OW, RM, INSERT, DELETE, UPDATE)
    std::string_view sflags;      // the spec's flags as COMMAND GETKEYSANDFLAGS lists them
};

struct resp_command_info
{
    std::string_view name;        // lower case; a subcommand as "container|sub"
    int32_t          arity;
    std::string_view flags;       // space-separated, as the reply lists them
    int32_t          first_key;
    int32_t          last_key;
    int32_t          step;
    const resp_key_spec* specs;
    uint8_t          nspecs;
    std::string_view info3;       // COMMAND INFO's entry under RESP3
    std::string_view docs3;       // COMMAND DOCS's name and entry under RESP3
    std::string_view help3;       // a container's HELP reply under RESP3, empty for others
};

// Redis 8.12.2's CONFIG GET * under RESP3: every parameter and its default.
// (redis_config_defaults_v, in redis_commands.inc)

#include "redis_commands.inc"
