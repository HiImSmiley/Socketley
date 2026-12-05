#pragma once
// PL/pgSQL's part that DO blocks and trigger functions are written in, read once into a tree: DECLARE, BEGIN ... END,
// assignments, IF / ELSIF / ELSE, RETURN, RAISE, ASSERT, PERFORM, SELECT ... INTO and SQL statements (CALL, COMMIT
// and ROLLBACK among them).  Loops and EXCEPTION are refused with 0A000 by name.  The session runs the tree
// (db_session), the executor a trigger's BEFORE ROW body and a function a query calls compiled to programs (db_plan,
// db_exec_modify).

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "db_txn.h"

namespace socketley::sql::db
{

struct pl_stmt
{
    enum class kind : uint8_t { sql, perform, assign, if_, return_, raise, select_into, assert_ } k{kind::sql};
    // sql: one statement without its semicolon; perform: its query as a SELECT; assign: the value's expression;
    // return_: the expression, empty for none; select_into: the statement with its INTO clause taken out;
    // assert_: the condition.
    std::string text;
    // assign: the variable or field (new.x) set; select_into: the targets in order.
    std::vector<std::string> targets;
    bool strict{false};                     // INTO STRICT
    std::vector<std::pair<std::string, std::vector<pl_stmt>>> branches;   // if_: condition, steps
    std::vector<pl_stmt> otherwise;
    // raise: its level (exception, warning, notice, info, log, debug), its condition (a name, or SQLSTATE's five
    // characters), its format with its % arguments, and USING's options by lower-case name (errcode, message, detail,
    // hint ...); assert_ keeps its message in `args[0]` when it has one.
    std::string level, condition;
    std::optional<std::string> format;
    std::vector<std::string> args;
    std::vector<std::pair<std::string, std::string>> options;
};

struct pl_var
{
    std::string name;
    std::string type;                       // as written: int, numeric(10,2), t.col%TYPE
    std::optional<std::string> init;        // := / DEFAULT, an expression
    bool constant{false}, not_null{false};
};

struct pl_block
{
    std::vector<pl_var> vars;               // the DECLAREs of the block and of the blocks inside it
    std::vector<pl_stmt> body;
};

// `code` as a block; 42601 for text that is not one, 0A000 for PL/pgSQL beyond the part above.
bool parse_plpgsql(std::string_view code, pl_block& out, db_error& err);

// A RAISE's message: its format with each % replaced by the next argument's text (NULL for a NULL), %% a %.
std::string pl_format(std::string_view format, const std::vector<std::optional<std::string>>& args);
// The SQLSTATE of a condition name PL/pgSQL's RAISE takes (unique_violation, raise_exception ...); empty for none.
std::string pl_condition_state(std::string_view name);

}   // namespace socketley::sql::db
