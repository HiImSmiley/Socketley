#pragma once
// DO's code in the part of PL/pgSQL that ORMs send (Rails' create_enum): a block of SQL statements, PERFORM, NULL,
// nested BEGIN ... END and IF / ELSIF / ELSE over SQL conditions.  Anything else is refused with 0A000 by name.

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "db_txn.h"

namespace socketley::sql::db
{

struct do_step
{
    enum class kind : uint8_t { sql, if_ } k{kind::sql};
    std::string sql;   // sql: one statement, without its semicolon
    // if_: each condition, an SQL boolean expression, with the steps it runs; then what runs when none holds
    std::vector<std::pair<std::string, std::vector<do_step>>> branches;
    std::vector<do_step> otherwise;
};

// The block `code` as steps; 42601 for code that is not a block, 0A000 for PL/pgSQL beyond the part above.
bool parse_do_block(std::string_view code, std::vector<do_step>& out, db_error& err);

}   // namespace socketley::sql::db
