#pragma once
// MySQL's dialect written as Postgres': a translation over sql_token's lexer that keeps every name as MySQL spells it
// (quoted where Postgres would fold it), reads MySQL's strings, comments, `?` parameters, LIMIT a,b, operators and
// functions, and turns the statements Postgres has no word for (SHOW, DESCRIBE, USE, SET of variables, MySQL's
// CREATE TABLE with its keys and AUTO_INCREMENT, INSERT ... ON DUPLICATE KEY UPDATE, REPLACE, DELETE and UPDATE over
// several tables or with LIMIT) into statements over the catalog and the session.  What it cannot translate is
// refused with the statement's position, never run as something else.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "pg_server.h"

namespace socketley::sql::my
{

// A value the session knows, as a literal goes into the translation.
struct var_value
{
    bool known{false};
    bool null{true};
    bool number{false};   // written bare rather than quoted
    std::string text;
};

// What a translation reads of the session.
struct dialect_context
{
    std::string_view schema;    // DATABASE()
    std::string_view user;      // USER(), CURRENT_USER()
    uint32_t connection_id{0};
    uint64_t last_insert_id{0};
    uint64_t found_rows{0};
    int64_t row_count{-1};
    bool ansi_quotes{false};        // sql_mode ANSI_QUOTES: "x" names, not strings
    bool pipes_as_concat{false};    // sql_mode PIPES_AS_CONCAT
    bool backslash_escapes{true};   // no NO_BACKSLASH_ESCAPES
    bool fk_checks{true};           // foreign_key_checks: off, a foreign key may name a table not made yet
    bool ci{true};                  // collation_connection is a _ci one: REGEXP on constants ignores case
    // @@name (scope "global", "session" or empty) and @name.
    std::function<var_value(std::string_view scope, std::string_view name)> sys_var;
    std::function<var_value(std::string_view name)> user_var;
    // The columns of `schema`.`table` in order, false where there is no such table.
    std::function<bool(std::string_view schema, std::string_view table, std::vector<std::string>& out)> columns;
    // The primary key's columns of `schema`.`table`, none for a table without one (its rows are found by ctid).
    std::function<void(std::string_view schema, std::string_view table, std::vector<std::string>& out)> primary_key;
};

// A MySQL type Postgres has no name for, as a domain of schema mysql over Postgres' type: its name is the type as
// DESCRIBE shows it ("tinyint unsigned"), its CHECK MySQL's range or length.  A name past Postgres' 63 bytes (a long
// enum) is "enum#<hash>", and DESCRIBE reads the type back from the CHECK.
struct type_domain
{
    std::string name, base, check;
};

// What MySQL declared of a column that Postgres' type does not say.
struct column_extra
{
    std::string name;
    std::string type;          // "bigint unsigned", "varchar(191)", "longtext", "tinyint(1)", "enum('a','b')"
    bool auto_increment{false};
    bool on_update_now{false}; // ON UPDATE CURRENT_TIMESTAMP
    std::string default_sql;   // DEFAULT's and ON UPDATE's values in Postgres' text, empty for none
    std::string on_update_sql;
    bool ci{false};            // a text type, then one compared without regard to case or accents (a _ci collation)
    type_domain domain;        // name empty for a type Postgres names itself
};

enum class action : uint8_t
{
    sql,        // run `sql`
    use,        // the current database becomes `name`
    set,        // assign `sets` in order
    kill,       // KILL [QUERY] `id`
    show,       // SHOW `show` (DESCRIBE too), answered from the catalog
};

// What a SHOW asks for.
struct show_what
{
    enum class kind : uint8_t
    {
        databases, tables, columns, index, create_table, create_database, variables, status, warnings, errors,
        table_status, processlist, engines, collation, charset, grants, triggers, create_view, count_warnings,
        count_errors, replica_status,
    } k{kind::tables};
    bool full{false};
    bool global{false};
    std::string schema, table, column;   // schema empty for the current one; column: DESCRIBE t c
    std::string like;                    // LIKE's pattern, empty for none
    bool has_like{false};
    std::string where;                   // WHERE's condition in Postgres' text over the answer's columns
};

struct set_item
{
    enum class scope : uint8_t { session, global, user } s{scope::session};
    std::string name;   // lower case for a system variable
    std::string expr;   // Postgres' text of the value, evaluated as SELECT <expr>; empty for DEFAULT
};

struct translated
{
    action a{action::sql};
    std::string sql;
    bool report{true};            // its result is the client's; a helper statement's is not
    bool ddl{false};              // commits the transaction around it first, as MySQL's DDL does
    bool found_rows{false};       // SQL_CALC_FOUND_ROWS: the session counts the rows without LIMIT
    bool late{false};             // reads LAST_INSERT_ID(), FOUND_ROWS() or ROW_COUNT() as the socketley_my settings
    bool discard{false};          // DO: its values are computed and dropped, the client gets an OK
    // A foreign key made with foreign_key_checks off: kept for later where the table it references does not exist.
    bool fk_pending{false};
    // DROP TABLE with foreign_key_checks off: the tables, whose referencing foreign keys are kept to be made again.
    std::vector<std::pair<std::string, std::string>> drops;
    std::vector<std::string> into;   // SELECT ... INTO @a, @b: the user variables its one row goes to
    std::string count_sql;        // ... with this statement
    std::string name;             // USE's database
    uint64_t id{0};               // KILL's connection
    bool query_only{false};       // KILL QUERY
    std::vector<set_item> sets;
    show_what show;
    // CREATE TABLE and ALTER TABLE: the table and what MySQL declared of its columns.
    std::string table_schema, table;
    std::vector<column_extra> columns;
    std::vector<type_domain> domains;   // the domains its columns are declared with, made first where missing
    uint64_t auto_increment{0};   // AUTO_INCREMENT=n
    // ALTER TABLE ADD FOREIGN KEY: its columns, the name of the index InnoDB makes for them where no key starts with
    // them, and whether the session names it <table>_ibfk_<n> (its name in `sql` then the byte 0x03).
    std::vector<std::string> fk_columns;
    std::string fk_index;
    bool fk_unnamed{false};
    // Where each piece of `sql` came from: (offset in sql, offset in the MySQL text), ascending in both.
    std::vector<std::pair<uint32_t, uint32_t>> map;
    uint32_t params{0};
    // The MySQL statement it came from: its first byte and the byte after its semicolon (or the text's end).
    uint32_t from{0}, to{0};
};

// The statements of `text` from byte `from` on, in order; false with `err` (42601 at a 1-based character of the whole
// text, 0A000 for what is not translated) at the first that cannot be, `out` holding those before it.
bool translate(std::string_view text, const dialect_context& cx, std::vector<translated>& out, pg::sql_error& err,
               size_t from = 0);

// The 1-based character of the MySQL text that `pg_position` (1-based, in t.sql) came from.
uint32_t source_position(const translated& t, std::string_view mysql_text, uint32_t pg_position);

// A MySQL column type as Postgres' type, and what of it Postgres keeps aside; false for a type not translated.  A
// text of a _ci collation (`ci`) is a domain over text_ai_ci, which compares as MySQL's utf8mb4_0900_ai_ci does.
bool declared_type(std::string_view mysql_type, std::string& pg_type, column_extra& extra, bool ci = true);

}   // namespace socketley::sql::my
