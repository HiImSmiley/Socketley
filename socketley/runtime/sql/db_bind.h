#pragma once
// The binder (plan sqldb_P61 8.7.1): sql_parse's tree against a catalog view into a bound query, every name resolved
// to a relation and a column, every expression typed with its functions, operators and casts chosen by Postgres'
// rules (db_types' resolve_*), aggregates and windows found, permissions checked.  The planner (db_plan) builds
// db_exec's nodes from it.  Errors carry Postgres' SQLSTATE, message and position.
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "db_acl.h"
#include "db_catalog.h"
#include "db_types.h"
#include "../../shared/sql/sql_parse.h"

namespace socketley::sql::db
{

class partition_router;

struct query;

namespace bound
{

enum class kind : uint8_t
{
    column,       // a column of a range entry, at some query level
    constant,     // a typed value in its text form, or NULL
    param,        // $n
    call,         // a function or an operator, resolved
    cast,         // a cast chosen by find_cast, or a typmod coercion
    and_, or_, not_,
    case_,        // CASE [arg] WHEN ... THEN ... ELSE ... END (a simple CASE bound to its comparisons)
    coalesce, nullif, greatest, least,
    null_test,    // IS [NOT] NULL
    bool_test,    // IS [NOT] TRUE/FALSE/UNKNOWN
    distinct,     // IS [NOT] DISTINCT FROM
    in_list,      // x IN (a, b, c) as an = ANY over the list
    any_all,      // x op ANY/ALL (array)
    sublink,      // EXISTS, IN/op ANY/ALL (SELECT), scalar (SELECT), ARRAY(SELECT)
    array,        // ARRAY[...]
    row,          // ROW(...)
    subscript,    // x[i], x[i:j]
    field,        // (x).f
    aggregate,    // an aggregate call of this query level
    window,       // a window function call of this query level
    default_,     // DEFAULT in VALUES or SET, filled by the column's default when planned
    grouping,     // GROUPING(a, b): a bit per argument, set where the row's grouping set leaves it out (a list)
};

struct expr
{
    kind k;
    type_ref type;
    ast::loc_t loc{0};
    bool explicit_coll{false};   // type.coll came from COLLATE, which wins over a column's (Postgres' strength)
    ast::loc_t coll_loc{0};      // that COLLATE's place, where 42P21 points
    explicit expr(kind kk) : k(kk) {}
    virtual ~expr() = default;
};
using expr_ptr = std::unique_ptr<expr>;

struct column final : expr
{
    uint16_t rte{0};          // the range entry's index in its query's range table
    uint16_t attno{0};        // 1-based, among the entry's columns
    uint16_t levels_up{0};    // 0 for this query, 1 for the one around it (a correlated subquery)
    column() : expr(kind::column) {}
};

struct constant final : expr
{
    bool null{false};
    std::string text;         // the value's text form, read by db_types::from_text when planned
    bool explicit_cast{false};   // made its type by CAST or ::, so varchar(n) cuts it instead of refusing
    bool from_unknown{false};    // an unknown literal ROW() made text, which a cast of the row to a composite retypes
    constant() : expr(kind::constant) {}
};

struct param final : expr
{
    int number{0};
    param() : expr(kind::param) {}
};

struct domain_rule;

struct call final : expr
{
    const func_info* func{nullptr};
    std::vector<expr_ptr> args;   // casts already wrapped around the arguments that needed them
    std::string op;               // the operator's name when it was one, for EXPLAIN and deparse
    std::string user_op;          // the name of the operator of CREATE OPERATOR this call of its function came from
    bool variadic_array{false};   // the last argument is VARIADIC arr: its elements are the variadic arguments
    int out_column{-1};           // (srf(...)).col of a set-returning function of several columns: that column
    oid arg_domain{0};            // pg_typeof: the domain its argument was declared with, whose base type it carries
    // json_populate_record: the rules of the domains its result's fields reach, which it checks as it builds them;
    // `arg_domain` the domain of its result.
    std::vector<std::shared_ptr<const domain_rule>> domains;
    call() : expr(kind::call) {}
};

// Column i of a set-returning function of several columns, anyelement taken as its array argument's element.
type_ref srf_column_type(const call& c, size_t i);

// A domain's NOT NULL and CHECKs as a cast to it holds them, each CHECK bound over VALUE as column 1 of range entry 0.
struct domain_rule
{
    oid domain{0};
    std::string name;
    type_ref base;
    bool not_null{false};
    std::vector<std::pair<std::string, expr_ptr>> checks;   // constraint name, condition
    std::shared_ptr<const domain_rule> elements;   // a domain AS d[]: d's rule, held by each element after these
};

struct cast final : expr
{
    const cast_info* how{nullptr};   // null for a typmod alone or a binary-coercible relabel
    expr_ptr arg;
    bool explicit_{false};
    bool bytewise{false};   // MySQL's COLLATE x_bin: the text compares by its bytes, before any _ci side
    // A cast to a domain with constraints (CoerceToDomain): its value, or with `domain_elements` each element of the
    // array, checked against them; `type` stays the base type.
    std::shared_ptr<const domain_rule> domain;
    // A record whose fields (or theirs, through arrays) are of domains: each held to its rule, as record_in's input
    // functions hold them; the value itself unchanged.
    std::vector<std::shared_ptr<const domain_rule>> field_domains;
    bool domain_elements{false};
    uint32_t domain_position{0};   // a string literal's, where Postgres' domain_in reports a failure (1-based)
    cast() : expr(kind::cast) {}
};

struct list final : expr   // and_, or_, not_, coalesce, nullif, greatest, least, array, row, grouping
{
    std::vector<expr_ptr> args;
    std::vector<std::string> names;   // row: its fields' names, f1, f2 ... for ROW(...), the columns' for a whole row
    uint16_t levels_up{0}, outer_id{0};   // grouping of an outer level: see aggregate
    explicit list(kind kk) : expr(kk) {}
};

struct case_ final : expr
{
    std::vector<std::pair<expr_ptr, expr_ptr>> whens;   // (condition, result), the condition boolean
    expr_ptr otherwise;                                  // null for ELSE NULL
    case_() : expr(kind::case_) {}
};

struct test final : expr   // null_test, bool_test, distinct
{
    expr_ptr arg, other;      // other: distinct's right side
    const func_info* cmp{nullptr};   // distinct: the = it is decided by
    bool negated{false};
    enum class what : uint8_t { null, true_, false_, unknown } w{what::null};
    explicit test(kind kk) : expr(kk) {}
};

struct quantified final : expr   // in_list, any_all
{
    expr_ptr left;
    std::vector<expr_ptr> items;   // in_list's
    expr_ptr array;                // any_all's
    const func_info* cmp{nullptr}; // the comparison each item is tested with
    bool all{false};               // ALL (and NOT IN as <> ALL)
    std::string op;                // the operator's name (=, <, ...)
    explicit quantified(kind kk) : expr(kk) {}
};

struct sublink final : expr
{
    enum class form : uint8_t { exists, any, all, scalar, array } t{form::exists};
    expr_ptr test;                 // any/all: the left side
    const func_info* cmp{nullptr}; // any/all: the operator
    std::string op;                // any/all: its name (=, <, ...)
    std::unique_ptr<query> sub;
    // A volatile function's call (LANGUAGE sql or plpgsql, which `sub` runs): each row runs it again rather than
    // reusing a run of the same arguments.
    bool rerun{false};
    // A LANGUAGE sql function's call of itself, inside its body: `sub` is empty and the call runs the body's subplan.
    oid again{0};
    // The body of LANGUAGE sql function `body_of`, which a call inside it runs again.
    oid body_of{0};
    // What Postgres' stack holds for this level: a subquery, a function's call (in FROM too), or nothing of its own.
    enum class frame : uint8_t { query, sql_call, pl_call, inner } level{frame::query};
    bool in_from{false};
    sublink();
    ~sublink() override;
};

struct subscript final : expr
{
    expr_ptr base;
    std::vector<std::pair<expr_ptr, expr_ptr>> ranges;   // [lower] or [lower:upper], a bound left out null
    std::vector<bool> slices;                            // per range: written with a colon
    subscript() : expr(kind::subscript) {}
};

struct field final : expr
{
    expr_ptr base;
    uint16_t attno{0};            // 0-based, among the record's fields
    std::string name;             // for EXPLAIN
    field() : expr(kind::field) {}
};

// The range entry number an outer level's aggregate is read under, as a column whose attno is its outer_id.
constexpr uint16_t outer_column = 0xFFFF;

struct aggregate final : expr
{
    const func_info* func{nullptr};
    std::vector<expr_ptr> args;
    bool star{false}, distinct{false};
    expr_ptr filter;
    std::vector<std::pair<expr_ptr, bool>> order;   // ORDER BY inside the call, desc
    std::vector<bool> order_nulls_first;            // per key: NULLS FIRST, as given or DESC's default
    uint16_t index{0};             // its place in the query's aggregates
    // An aggregate of the level `levels_up` out, whose columns are all there: that level computes its twin
    // (query::outer_owned) and this one reads it as the column (outer_column, outer_id) of that level.
    uint16_t levels_up{0}, outer_id{0};
    aggregate() : expr(kind::aggregate) {}
};

struct window final : expr
{
    const func_info* func{nullptr};
    std::vector<expr_ptr> args;
    bool star{false};
    expr_ptr filter;
    uint16_t clause{0};            // its window in the query's windows
    uint8_t nulls{0};              // 0 no null treatment, 1 IGNORE NULLS, 2 RESPECT NULLS
    window() : expr(kind::window) {}
};

struct default_ final : expr
{
    default_() : expr(kind::default_) {}
};

}   // namespace bound

// A sort or distinct key: an expression of the target list, its direction and where its NULLs go.
struct order_key
{
    uint16_t target{0};            // index into query::targets
    bool desc{false};
    bool nulls_first{false};
    const func_info* cmp{nullptr}; // the ordering (the type's btree order, or USING op)
};

// One item of a query's FROM: a relation, a subquery, VALUES, a function, a join of two others, or a CTE.
struct range_entry
{
    enum class type : uint8_t { relation, subquery, values, function, join, cte } t{type::relation};
    std::string alias;                       // the name it is referred to by
    std::vector<std::string> names;          // its columns' names as the query sees them
    std::vector<type_ref> types;
    std::shared_ptr<const relation_desc> rel;   // relation
    std::unique_ptr<query> sub;              // subquery, cte (a copy is planned per reference when inlined)
    int cte_index{-1};                       // cte: which of cte_owner's ctes
    const query* cte_owner{nullptr};         // cte: the query whose WITH holds it, this one or one around it
    // cte: the recursive term's reference to its own WITH RECURSIVE query, which reads the last round's rows
    bool worktable{false};
    uint16_t hidden{0};           // trailing columns * passes over (a WITH query's SEARCH/CYCLE ones, in its own term)
    std::string cte_name;
    std::vector<std::vector<bound::expr_ptr>> values;   // values: its rows
    std::vector<bound::expr_ptr> functions;  // function: ROWS FROM's calls
    bool ordinality{false};
    bool record_columns{false};   // its names and types are a column definition list's, json_to_record's keys
    bool expand_row{false};       // function: its one value is a record whose fields are the columns
    std::vector<std::string> routine_names;   // function: a CREATE FUNCTION one's columns by its own names
    bool lateral{false};
    // function: a LANGUAGE sql or plpgsql call, its one value the row (or, of a set, its array the rows)
    bool routine_value{false}, routine_set{false};
    std::string function_name;               // function: that call's, for EXPLAIN
    bool in_from{true};                      // false for the target of UPDATE/DELETE when not also in FROM
    bool wants_row_id{false};                // relation: ctid is read, so its scan gives the row id
    bool proposed{false};                    // ON CONFLICT's EXCLUDED: a row not stored, without system columns
    // join: its two sides, type and condition; USING's and NATURAL's merged columns are its own columns
    enum class join_type : uint8_t { inner, left, right, full, cross } jt{join_type::inner};
    uint16_t left{0}, right{0};
    bound::expr_ptr quals;
    // the columns a join's merged column comes from, per its column: (left attno, right attno), 0 for none
    std::vector<std::pair<uint16_t, uint16_t>> join_from;
    uint32_t required_rights{0};             // the ACL bits the query needs on it, checked at bind
    // relation: its row security policies' USING, each a condition every row read must meet, before any other.
    std::vector<bound::expr_ptr> security_quals;
    // subquery: the view it expands, whose SELECT the reader needs and whose owner's rights its query runs with
    std::shared_ptr<const relation_desc> view;
    // relation, the target of INSERT/UPDATE/DELETE through an automatically updatable view: that view, whose rights
    // the statement needs while its owner's reach the table, and its columns as expressions over the table's row.
    std::shared_ptr<const relation_desc> through_view;
    std::shared_ptr<const relation_desc> owner_view;   // the view directly over the table, whose owner needs its rights
    std::vector<std::string> view_names;
    std::vector<bound::expr_ptr> view_exprs;
    std::string view_from_alias;             // the table's name in the view's FROM, as EXPLAIN shows the scan
    // A view straight over the table: its parsed query, and per column the expression a sub-select is bound from again.
    std::shared_ptr<const std::vector<ast::statement_ptr>> view_query;
    std::vector<const ast::expr*> view_sources;
    // relation, a partitioned table: its leaf partitions, each a range entry of its own read in its place, with per
    // parent column the leaf's column index (-1 none), and the router that prunes them; a leaf names its parent.
    std::vector<uint16_t> inh_children;
    std::vector<std::vector<int16_t>> inh_maps;
    std::shared_ptr<const partition_router> router;
    int inh_parent{-1};
    // relation, a partitioned table read as its leaves: the hidden trailing column each leaf fills with its oid, 0 none.
    uint16_t tableoid_attno{0};
};

// The join tree: the FROM list's top-level items (cross-joined) and WHERE.
struct from_tree
{
    std::vector<uint16_t> items;             // range entries (a join entry stands for its whole subtree)
    bound::expr_ptr where;
};

struct target_entry
{
    bound::expr_ptr e;
    std::string name;                        // the output column's name ("?column?" where Postgres says so)
    bool junk{false};                        // only for ORDER BY / GROUP BY, not returned
    // where it came from, for RowDescription's table OID and column number
    oid source_table{0};
    int16_t source_column{0};
};

struct window_clause
{
    std::vector<uint16_t> partition;         // targets
    std::vector<order_key> order;
    ast::window_def::frame mode{ast::window_def::frame::none};
    ast::frame_bound::type start{ast::frame_bound::type::unbounded_preceding};
    ast::frame_bound::type end{ast::frame_bound::type::current_row};
    bound::expr_ptr start_offset, end_offset;
    ast::window_def::exclude excl{ast::window_def::exclude::none};
};

struct cte_entry
{
    std::string name;
    std::unique_ptr<query> q;
    bool materialize{false};                 // MATERIALIZED, several references, or DML: computed once
    bool recursive{false};                   // WITH RECURSIVE's non-recursive UNION [ALL] recursive term
    uint16_t references{0};
    // SEARCH/CYCLE: the columns they add, which its own term sees by name but not through *; `added` is for the
    // binding as written, where the query does not make them yet, `hidden` counts them where it does.
    std::vector<std::pair<std::string, type_ref>> added;
    uint16_t hidden{0};
};

struct conflict_clause
{
    // The arbiters: indexes of the target relation, -1 for the primary key; with no target, every unique one.
    std::vector<int> arbiters;
    std::vector<std::vector<bound::expr_ptr>> guards;   // per arbiter, the equalities its predicate needs of the run
    bool do_update{false};
    bool do_select{false};
    std::optional<ast::locking::strength> lock;   // DO SELECT FOR ...
    bool untargeted{false};   // no target and no constraint: every unique index arbitrates, EXPLAIN names none
    std::vector<std::pair<uint16_t, bound::expr_ptr>> set;   // column (0-based) and value; EXCLUDED is range entry `excluded`
    bound::expr_ptr where;
    uint16_t excluded{0};
};

struct query
{
    enum class command : uint8_t { select, insert, update, delete_, values } cmd{command::select};
    std::vector<range_entry> rtable;
    from_tree from;
    std::vector<target_entry> targets;
    // set operations: this query is `left op right` of two others when op is set
    std::optional<ast::select_stmt::set_op> set_op;
    bool set_all{false};
    std::unique_ptr<query> set_left, set_right;
    std::vector<uint16_t> group_by;          // targets
    std::vector<std::vector<uint16_t>> grouping_sets;   // empty for a plain GROUP BY
    bound::expr_ptr having;
    std::vector<bound::aggregate*> aggregates;   // into the expressions, in order of their index
    // The aggregates and GROUPINGs of this level a sublink inside it calls, bound here, each with its outer_id.
    std::vector<std::pair<uint16_t, bound::expr_ptr>> outer_owned;
    std::vector<window_clause> windows;
    std::vector<order_key> order_by;
    bool distinct{false};
    std::vector<order_key> distinct_on;
    // MySQL's DISTINCT with an ORDER BY of what it does not select: one row per distinct output, the first of the
    // ORDER BY, the result sorted by the ORDER BY after.
    bool distinct_resort{false};
    bound::expr_ptr limit, offset;
    bool with_ties{false};
    std::vector<cte_entry> ctes;
    // DML: the target, its columns' values, RETURNING
    uint16_t result_rte{0};
    std::vector<uint16_t> insert_columns;    // 0-based table columns the targets fill, in target order
    std::vector<std::pair<uint16_t, bound::expr_ptr>> set;   // update: column (0-based) and value
    std::optional<conflict_clause> on_conflict;
    std::vector<target_entry> returning;
    // INSERT/UPDATE through a view WITH CHECK OPTION: each such view's condition over the new row, by the view's name.
    std::vector<std::pair<std::string, bound::expr_ptr>> view_checks;
    // Row security's conditions on the target's rows, before the table's own checks: `relation`'s policy `policy` (empty
    // for the permissive ones together) over the new row, or over the existing row an ON CONFLICT DO UPDATE meets.
    struct policy_check
    {
        std::string relation, policy;
        enum class when : uint8_t { row, conflict_existing, conflict_new } w{when::row};
        bound::expr_ptr cond;
    };
    std::vector<policy_check> policy_checks;
    // FOR UPDATE/SHARE: the range entries locked and how
    struct lock
    {
        uint16_t rte;
        ast::locking::strength strength;
        ast::locking::wait wait;
    };
    std::vector<lock> locks;
    bool has_aggregates{false}, has_windows{false}, has_sublinks{false};
    std::vector<type_ref> param_types;       // $n's types, as given or as inferred
    std::vector<const query*> sublinks;      // the queries of its expressions' sublinks, for the rights they need
    // A PL/pgSQL function's call: its frame (arguments, FOUND, variables) is the one row this query gives, and the
    // planner runs the function's body over it (a routine node).
    const function_desc* routine{nullptr};
    type_ref routine_result{};               // its result's type, the polymorphic ones made the call's
};

// The variables of a PL/pgSQL function a statement or an expression of its body reads, each a parameter ($n for slot
// n - 1): a name alone (a declared variable, TG_OP, FOUND) or a record's field (new.x); a record (NEW, OLD) read
// whole is the row of its fields.
struct pl_frame
{
    struct slot
    {
        std::string record;                  // "new", "old", or empty for a variable
        std::string name;
        type_ref type;
    };
    std::vector<slot> slots;
    // A record whose fields are slots: NEW and OLD, a %ROWTYPE variable, a RECORD variable once a row was put in it
    // (`shaped` false before: its fields are not known yet).
    struct record
    {
        std::string name;
        oid row_type{0};
        size_t first{0}, count{0};
        bool shaped{true};
    };
    std::vector<record> records;
    // The record of `name`, null for none.
    const record* record_of(std::string_view name) const
    {
        for (const record& r : records)
            if (r.name == name)
                return &r;
        return nullptr;
    }
    record* record_of(std::string_view name)
    {
        for (record& r : records)
            if (r.name == name)
                return &r;
        return nullptr;
    }
    // A slot of no name a statement can read: a record variable's own, a loop's variable outside its loop, a field
    // of a record's earlier shape.
    static constexpr std::string_view hidden{"\x01"};
    // The slot of `record.name` (record empty: a variable), -1 for none.
    int find(std::string_view rec, std::string_view name) const
    {
        for (size_t i = slots.size(); i-- > 0;)
            if (slots[i].record == rec && slots[i].name == name)
                return static_cast<int>(i);
        return -1;
    }
};

// What the binder needs of the session.
struct bind_context
{
    const catalog_view* catalog{nullptr};
    std::vector<std::string> search_path{"public"};
    std::string user;
    bool superuser{false};
    routine_runner* routines{nullptr};   // what runs LANGUAGE lua, from the engine's options
    // The current role and every role whose rights it uses; filled by binding(), or from user/superuser when empty.
    principal who;
    std::string session_user;                // who signed in, for SESSION_USER
    std::string database_name;               // the session's database, as GRANT ... ON DATABASE names it
    std::shared_ptr<const catalog_view> global;           // socketley_global's catalog: roles, databases
    std::shared_ptr<const std::vector<account_role>> accounts;   // --users' accounts, roles beside the catalog's
    // The idp groups of the account signed in, roles it is a member of; null for none.
    std::shared_ptr<const std::vector<std::string>> groups;
    bool row_security{true};                 // the row_security setting: off refuses what a policy would filter
    // A session of the MySQL front: ON CONFLICT DO UPDATE without a target is ON DUPLICATE KEY UPDATE, every unique
    // index its arbiter.
    bool mysql{false};
    bool mysql_full_group_by{false};   // its sql_mode's ONLY_FULL_GROUP_BY
    bool fk_checks{true};              // its foreign_key_checks
    bool ci_literals{false};           // its collation_connection is a _ci one: string constants compare without case
    std::vector<type_oid> param_types;       // as the client sent them; 0 for one to infer
    const zone* time_zone{nullptr};
    // The session's temporary schema (pg_temp_N), whether made yet or not; empty for a session that has none.
    std::string temp_schema;
    // Each table a FROM of the statement itself names and what it found, for pg_get_viewdef to name it again.
    std::function<void(const ast::table_ref&, const relation_desc&)> on_relation;
    // Each column reference of the statement itself that names a relation's column, with that column's attnum.
    std::function<void(const ast::column_ref&, const relation_desc&, int16_t)> on_column;
    bool fill_view{false};                   // the INSERT CREATE MATERIALIZED VIEW and REFRESH fill one with
    const pl_frame* frame{nullptr};          // a function body's statement: its variables, read as parameters
    struct routine_pick* calling{nullptr};   // CALL's: the statement's outermost call resolved as a procedure, here
};

// The procedure a CALL resolves to, and the SQL of each argument it is called with, in its parameters' order (OUT
// ones too, as Postgres 14 on takes them), each cast to its parameter's type.
struct routine_pick
{
    bool function{false};   // a function a top-level SELECT runs as CALL runs a procedure
    const function_desc* func{nullptr};
    type_ref result{};
    std::vector<std::string> args_sql;
};

// What Postgres calls a relation of this kind in its messages: table, view, sequence ...
std::string relation_kind_name(const relation_desc& r);
// The principal `cx` binds as: cx.who, or one made of cx.user and cx.superuser in `scratch`.
const principal& who_of(const bind_context& cx, principal& scratch);
// Whether cx's principal holds `rights` (db_acl.h's bits) on `r` and USAGE on its schema; false with 42501 in `err`.
struct bind_error;
bool check_relation_rights(const bind_context& cx, const relation_desc& r, uint32_t rights, bind_error& err);
// Whether row security filters `r` for cx's principal; false with 42501 where it would and row_security is off.
bool row_security_applies(const bind_context& cx, const relation_desc& r, bool& on, bind_error& err);

// A schema by the name a statement wrote: pg_temp is the session's temporary schema; null for none.
const schema_desc* find_schema(const bind_context& cx, std::string_view name);
// A collation by the name COLLATE gives it: schema-qualified, else a predefined one (pg_catalog's) and then the search
// path's; "default" is 0; false for none.
bool collation_named(const bind_context& cx, const ast::qname& n, oid& out);
// Whether `name` is the temporary schema of another session, whose relations this one may not touch (0A000).
bool other_temp_schema(const bind_context& cx, std::string_view name);

struct bind_error
{
    std::string sqlstate, message, detail, hint;
    uint32_t position{0};                    // 1-based in the statement's text
};

// Where a catalog expression stands, for what it may hold and the messages, as Postgres' ParseExprKind.
// plpgsql: an expression of a function's body, which may hold subqueries as a query's target list may.
enum class expression_kind : uint8_t { check, column_default, index_expression, index_predicate, generated, copy_where,
                                       plpgsql, partition_key };

// An expression kept as text in the catalog (a column's DEFAULT, a CHECK, an index's WHERE) bound over `rel`'s columns
// as range entry 0, made `want` by an assignment cast when `want` is given.
// Whether a view is automatically updatable, as INSERT, UPDATE and DELETE through it find it, with per column whether
// it is a column of the table under it (pg_relation_is_updatable, information_schema's is_updatable).
bool view_updatability(const std::shared_ptr<const relation_desc>& v, const bind_context& cx, std::vector<bool>& columns,
                       std::string* why = nullptr);
// The tables and views a view's query names, not what those views read in turn: what Postgres records its _RETURN
// rule as depending on, and pg_dump orders views by. Empty when it no longer binds.
std::vector<oid> view_references(const relation_desc& v, const bind_context& cx);
bool bind_expression(std::string_view sql, std::shared_ptr<const relation_desc> rel, const bind_context& cx,
                     std::optional<type_ref> want, bound::expr_ptr& out, bind_error& err,
                     expression_kind kind = expression_kind::check);
// Domain `d`'s NOT NULL and CHECKs bound for a cast to it; null `out` for a domain without any.
bool domain_rule_of(const domain_desc& d, const bind_context& cx, std::shared_ptr<const bound::domain_rule>& out,
                    bind_error& err);
// A conjunct `x = <parameter or literal>` of a WHERE against a predicate's `x = <literal>`: the two values, equal only
// once the run's parameters are known, as Postgres proves it over a custom plan's constants.
struct pending_equal
{
    const ast::expr* have;
    std::string need_sql;
};
// A partial index's predicate (its catalog text) implied by `where`: each of its conjuncts is one of where's; with
// `pending`, also those that hold where the values it collects are equal.
bool implies(const ast::expr& where, const std::string& predicate_sql, std::vector<pending_equal>* pending = nullptr);
// The same over the expression as the client wrote it, its errors placed in that statement.
bool bind_expression(const ast::expr& e, std::shared_ptr<const relation_desc> rel, const bind_context& cx,
                     std::optional<type_ref> want, bound::expr_ptr& out, bind_error& err, expression_kind kind);

// An expression of PL/pgSQL function `fn`'s body over `frame` one level out: the arguments (the first `params`, $n the
// n-th), FOUND and the variables; made `want` by an assignment cast, its sub-selects checked with the caller's rights.
// A volatile function's sub-selects run again for each call.
bool bind_body_expression(std::string_view sql, const pl_frame& frame, size_t params, std::string_view fn,
                          bool volatile_, const bind_context& cx, std::optional<type_ref> want, bound::expr_ptr& out,
                          bind_error& err);

// SELECT, INSERT, UPDATE, DELETE and VALUES; false with `err`.  Other statements are executed by the session (DDL,
// utility statements) and never bound here.
bool bind(const ast::statement& s, const bind_context& cx, std::unique_ptr<query>& out, bind_error& err);

}   // namespace socketley::sql::db
