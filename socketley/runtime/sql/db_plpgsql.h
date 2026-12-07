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
    enum class kind : uint8_t { sql, perform, assign, if_, return_, raise, select_into, assert_, return_next,
                                return_query } k{kind::sql};
    // sql: one statement without its semicolon; perform: its query as a SELECT; assign: the value's expression;
    // return_, return_next: the expression, empty for none; return_query: the query; select_into: the statement with its INTO clause taken out;
    // assert_: the condition.
    std::string text;
    // assign: the variable or field (new.x) set; select_into: the targets in order.
    std::vector<std::string> targets;
    std::string lead;   // assign: the statement as written before its value ("NEW.k := "), as CONTEXT shows it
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
    uint32_t line{0};                       // its first line in the body's text, from 1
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
    uint32_t line{0};                       // where the outer block begins, for an error in its declarations
};

// `code` as a block; 42601 for text that is not one, 0A000 for PL/pgSQL beyond the part above.
bool parse_plpgsql(std::string_view code, pl_block& out, db_error& err);

// A RAISE's message: its format with each % replaced by the next argument's text (NULL for a NULL), %% a %.
std::string pl_format(std::string_view format, const std::vector<std::optional<std::string>>& args);
// The SQLSTATE of a condition name PL/pgSQL's RAISE takes (unique_violation, raise_exception ...); empty for none.
std::string pl_condition_state(std::string_view name);

// The name PL/pgSQL gives a statement of `k` in CONTEXT: assignment, IF, RETURN, RAISE, ASSERT, PERFORM, SQL statement.
std::string_view pl_stmt_name(pl_stmt::kind k);
// An error's CONTEXT with PL/pgSQL's lines for the statement it failed at: the query a SQL statement ran (left out
// where the error points into it, which Postgres shows as its QUERY), then "PL/pgSQL function <function> line <n> at
// <what>", below the lines of what the statement called.
void pl_add_context(db_error& e, std::string_view function, uint32_t line, std::string_view what,
                    std::string_view query = {});

// How an expression's error while it is planned names it: Postgres' line ("PL/pgSQL assignment"), the text, and
// where the expression starts in that text and in the statement run for it.
struct pl_shown
{
    std::string_view kind;
    std::string text;
    uint32_t text_at{0};
    uint32_t run_at{0};
};
// `line` below the error's CONTEXT lines.
void pl_add_line(db_error& e, std::string line);
// The line naming an expression in CONTEXT: kind "PL/pgSQL expression" or "PL/pgSQL assignment", then the text quoted.
std::string pl_expr_line(std::string_view kind, std::string_view text);
// An error the expression's planning raised: its position moved into the shown text, which becomes its QUERY, or
// without one a line naming the expression.
void pl_expr_error(db_error& e, const pl_shown& s);

}   // namespace socketley::sql::db
