#pragma once
// SQL in Postgres' dialect parsed into a tree the sql database plans from: DDL (tables, indexes, sequences, views,
// schemas), DML (INSERT with ON CONFLICT, UPDATE ... FROM, DELETE ... USING, RETURNING, COPY), SELECT in full (joins,
// subqueries, recursive CTEs, grouping, windows, set operations, DISTINCT ON, locking), and the transaction, session
// and prepared-statement commands.  A recursive-descent parser over sql_token's lexer, with Postgres' operator
// precedence and keyword classes; an error is SQLSTATE 42601 at a character position, as Postgres reports it.
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql::ast
{

// A byte offset into the statement's text.
using loc_t = uint32_t;

// A name's most bytes; the parser cuts a longer one, as Postgres cuts at NAMEDATALEN - 1.
inline constexpr size_t max_name = 63;

// A possibly qualified name, its parts folded to lower case unless they were quoted.
struct qname
{
    std::vector<std::string> parts;
    loc_t loc{0};
    std::string last() const { return parts.empty() ? std::string() : parts.back(); }
};

// A role as GRANT, OWNER TO and the role statements name one: a name, PUBLIC, or the session's own.
struct role_spec
{
    enum class type : uint8_t { name, public_, current_user, current_role, session_user } t{type::name};
    std::string name;
    loc_t loc{0};
};

struct expr;
using expr_ptr = std::unique_ptr<expr>;
struct select_stmt;
using select_ptr = std::unique_ptr<select_stmt>;
struct statement;
using statement_ptr = std::unique_ptr<statement>;

// A type as written: its name (int4 for INTEGER, varchar for CHARACTER VARYING, ...), its modifiers, array bounds.
struct type_name
{
    qname name;
    std::vector<expr_ptr> mods;
    int array_dims{0};
    bool setof{false};
    // INTERVAL's fields as written (YEAR TO MONTH ...), empty for none.
    std::string interval_fields;
    loc_t loc{0};
};

// ── expressions ──────────────────────────────────────────────────────────────

enum class expr_kind : uint8_t
{
    column,      // a.b.c, a.*
    constant,
    param,       // $n
    op,          // an operator, binary or prefix
    and_,
    or_,
    not_,
    func,
    cast,        // x::t, CAST(x AS t), t 'literal'
    case_,
    sublink,     // EXISTS, IN (SELECT), op ANY/ALL (SELECT), (SELECT), ARRAY(SELECT)
    in_list,
    between,
    null_test,   // IS [NOT] NULL, ISNULL, NOTNULL
    bool_test,   // IS [NOT] TRUE/FALSE/UNKNOWN
    distinct,    // IS [NOT] DISTINCT FROM
    like,        // [NOT] LIKE / ILIKE / SIMILAR TO ... [ESCAPE]
    any_all,     // op ANY/ALL (array)
    array,       // ARRAY[...]
    row,         // ROW(...), (a, b)
    subscript,   // x[i], x[i:j]
    field,       // (x).f, (x).*
    collate,
    default_,    // DEFAULT in VALUES or SET
    at_time_zone,
    star,        // * in a target list or count(*)
};

struct expr
{
    expr_kind kind;
    loc_t loc{0};
    explicit expr(expr_kind k, loc_t l = 0) : kind(k), loc(l) {}
    virtual ~expr() = default;
};

struct column_ref final : expr
{
    std::vector<std::string> fields;   // folded; the last "*" for a.*
    column_ref() : expr(expr_kind::column) {}
};

struct constant final : expr
{
    enum class type : uint8_t { integer, numeric, string, bit_string, boolean, null };
    type t{type::null};
    std::string value;   // the digits, the string decoded, "t"/"f"
    constant() : expr(expr_kind::constant) {}
};

struct param_ref final : expr
{
    int number{0};
    param_ref() : expr(expr_kind::param) {}
};

struct op_expr final : expr
{
    std::string op;            // "+", "=", "||", "~~"..., or OPERATOR(schema.op)'s name
    qname op_schema;           // OPERATOR(pg_catalog.+)
    expr_ptr left, right;      // left null for a prefix operator
    op_expr() : expr(expr_kind::op) {}
};

struct bool_expr final : expr
{
    std::vector<expr_ptr> args;   // AND and OR flattened; NOT one
    explicit bool_expr(expr_kind k) : expr(k) {}
};

struct sort_by;
struct window_def;

struct func_call final : expr
{
    qname name;
    std::vector<expr_ptr> args;
    std::vector<std::string> arg_names;   // name => value / name := value, "" for a positional one
    bool agg_star{false};                 // count(*)
    bool agg_distinct{false};
    bool variadic{false};
    std::vector<sort_by> agg_order;       // inside the parentheses, or WITHIN GROUP's
    bool within_group{false};
    expr_ptr filter;
    enum class nulls : uint8_t { unsaid, ignore, respect } null_treatment{nulls::unsaid};   // before OVER
    std::unique_ptr<window_def> over;
    func_call();
    ~func_call() override;
};

struct cast_expr final : expr
{
    expr_ptr arg;
    type_name type;
    cast_expr() : expr(expr_kind::cast) {}
};

struct case_expr final : expr
{
    expr_ptr arg;
    std::vector<std::pair<expr_ptr, expr_ptr>> whens;
    expr_ptr otherwise;
    case_expr() : expr(expr_kind::case_) {}
};

struct sublink_expr final : expr
{
    enum class type : uint8_t { exists, any, all, scalar, array };
    type t{type::scalar};
    std::string op;      // = for IN, the operator of ANY/ALL
    expr_ptr test;       // the left side of IN / ANY / ALL
    bool negated{false}; // NOT IN
    select_ptr sub;
    sublink_expr();
    ~sublink_expr() override;
};

struct in_expr final : expr
{
    expr_ptr arg;
    std::vector<expr_ptr> list;
    bool negated{false};
    in_expr() : expr(expr_kind::in_list) {}
};

struct between_expr final : expr
{
    expr_ptr arg, low, high;
    bool negated{false}, symmetric{false};
    between_expr() : expr(expr_kind::between) {}
};

struct test_expr final : expr
{
    expr_ptr arg;
    bool negated{false};
    enum class what : uint8_t { null, true_, false_, unknown } w{what::null};
    explicit test_expr(expr_kind k) : expr(k) {}
};

struct distinct_expr final : expr
{
    expr_ptr left, right;
    bool negated{false};   // IS NOT DISTINCT FROM
    distinct_expr() : expr(expr_kind::distinct) {}
};

struct like_expr final : expr
{
    enum class type : uint8_t { like, ilike, similar };
    type t{type::like};
    bool negated{false};
    expr_ptr arg, pattern, escape;
    like_expr() : expr(expr_kind::like) {}
};

struct any_all_expr final : expr
{
    std::string op;
    bool all{false};
    expr_ptr left, right;
    any_all_expr() : expr(expr_kind::any_all) {}
};

struct list_expr final : expr
{
    std::vector<expr_ptr> items;
    bool explicit_row{false};   // ROW(...) rather than (a, b)
    explicit list_expr(expr_kind k) : expr(k) {}
};

struct subscript_expr final : expr
{
    expr_ptr arg, lower, upper;
    bool slice{false};
    subscript_expr() : expr(expr_kind::subscript) {}
};

struct field_expr final : expr
{
    expr_ptr arg;
    std::string field;   // "*" for (x).*
    field_expr() : expr(expr_kind::field) {}
};

struct collate_expr final : expr
{
    expr_ptr arg;
    qname collation;
    collate_expr() : expr(expr_kind::collate) {}
};

struct zone_expr final : expr
{
    expr_ptr arg, zone;   // zone null for AT LOCAL
    zone_expr() : expr(expr_kind::at_time_zone) {}
};

struct leaf_expr final : expr
{
    explicit leaf_expr(expr_kind k) : expr(k) {}
};

// ── SELECT and its parts ─────────────────────────────────────────────────────

struct sort_by
{
    expr_ptr e;
    enum class dir : uint8_t { none, asc, desc, using_ } d{dir::none};
    std::string using_op;
    enum class nulls : uint8_t { none, first, last } n{nulls::none};
};

struct frame_bound
{
    enum class type : uint8_t { unbounded_preceding, preceding, current_row, following, unbounded_following };
    type t{type::current_row};
    expr_ptr offset;
};

struct window_def
{
    std::string name;   // WINDOW w AS (...)'s name
    std::string ref;    // OVER (w ...) or OVER w
    std::vector<expr_ptr> partition;
    std::vector<sort_by> order;
    enum class frame : uint8_t { none, rows, range, groups } mode{frame::none};
    frame_bound start, end;
    bool has_end{false};
    enum class exclude : uint8_t { none, current_row, group, ties, no_others } excl{exclude::none};
};

struct target
{
    expr_ptr value;
    std::string alias;
    loc_t loc{0};
};

struct alias_clause
{
    std::string name;
    std::vector<std::string> columns;
    bool present() const { return !name.empty(); }
};

enum class from_kind : uint8_t { table, subselect, function, join };

struct from_item
{
    from_kind kind;
    loc_t loc{0};
    alias_clause alias;
    bool lateral{false};
    explicit from_item(from_kind k) : kind(k) {}
    virtual ~from_item() = default;
};
using from_ptr = std::unique_ptr<from_item>;

struct table_ref final : from_item
{
    qname name;
    bool only{false};   // ONLY t, or t without its descendants
    // TABLESAMPLE method(args) [REPEATABLE (seed)]
    qname sample_method;
    std::vector<expr_ptr> sample_args;
    expr_ptr sample_seed;
    table_ref() : from_item(from_kind::table) {}
};

struct subselect_ref final : from_item
{
    select_ptr sub;
    subselect_ref();
    ~subselect_ref() override;
};

struct column_def;

struct function_ref final : from_item
{
    std::vector<expr_ptr> funcs;   // ROWS FROM (f(), g()) or the one function
    bool rows_from{false};
    bool ordinality{false};
    std::vector<std::pair<std::string, type_name>> column_types;   // AS t(a int, b text)
    // ROWS FROM (f() AS (a int), g()): each function's own column definitions, empty where none
    std::vector<std::vector<std::pair<std::string, type_name>>> func_column_types;
    function_ref() : from_item(from_kind::function) {}
};

struct join_ref final : from_item
{
    enum class type : uint8_t { inner, left, right, full, cross };
    type t{type::inner};
    bool natural{false};
    from_ptr left, right;
    expr_ptr on;
    std::vector<std::string> using_cols;
    std::string using_alias;   // USING (a) AS j
    join_ref() : from_item(from_kind::join) {}
};

// SEARCH {DEPTH | BREADTH} FIRST BY cols SET column, after a recursive query.
struct cte_search
{
    bool breadth{false};
    std::vector<std::string> by;
    std::string set;
    loc_t loc{0};
};

// CYCLE cols SET mark [TO value DEFAULT value] USING path; the values are true and false when left out.
struct cte_cycle
{
    std::vector<std::string> cols;
    std::string mark, path;
    expr_ptr to, dflt;   // null when left out
    loc_t loc{0};
};

struct cte
{
    std::string name;
    std::vector<std::string> columns;
    enum class mat : uint8_t { none, yes, no } materialized{mat::none};
    statement_ptr query;   // SELECT, or INSERT/UPDATE/DELETE with RETURNING
    loc_t loc{0};
    std::unique_ptr<cte_search> search;
    std::unique_ptr<cte_cycle> cycle;
};

struct with_clause
{
    bool recursive{false};
    std::vector<cte> ctes;
};

struct grouping
{
    enum class type : uint8_t { expr, rollup, cube, sets, empty } t{type::expr};
    expr_ptr e;                   // for expr
    std::vector<grouping> items;  // for rollup, cube and sets
};

struct locking
{
    enum class strength : uint8_t { update, no_key_update, share, key_share } s{strength::update};
    std::vector<qname> of;
    enum class wait : uint8_t { block, nowait, skip_locked } w{wait::block};
};

struct select_stmt
{
    enum class type : uint8_t { simple, values, set_op } t{type::simple};
    loc_t loc{0};
    std::unique_ptr<with_clause> with;

    // simple
    enum class distinct : uint8_t { none, all, distinct, on } dist{distinct::none};
    std::vector<expr_ptr> distinct_on;
    std::vector<target> targets;
    std::unique_ptr<qname> into;   // SELECT ... INTO t
    bool into_temp{false}, into_unlogged{false};
    std::vector<from_ptr> from;
    expr_ptr where;
    bool group_distinct{false};
    std::vector<grouping> group_by;
    expr_ptr having;
    std::vector<window_def> windows;

    // values
    std::vector<std::vector<expr_ptr>> values;

    // set_op
    enum class set_op : uint8_t { union_, intersect, except } op{set_op::union_};
    bool set_all{false};
    select_ptr left, right;

    // all
    std::vector<sort_by> order_by;
    expr_ptr limit;     // null for none; a null constant for LIMIT ALL
    expr_ptr offset;
    bool fetch_with_ties{false};
    std::vector<locking> locks;
};

// ── statements ───────────────────────────────────────────────────────────────

enum class stmt_kind : uint8_t
{
    select, insert, update, delete_, copy,
    create_table, create_index, create_sequence, create_view, create_schema,
    alter_table, alter_sequence, alter_rename, drop, truncate,
    transaction, set, reset, show, explain, prepare, execute, deallocate,
    comment, discard, listen, notify, set_constraints, create_extension, do_, vacuum,
    grant, grant_role, role, create_database, declare_cursor, fetch, close_cursor, create_type, alter_type,
    checkpoint, lock, wait,
    create_domain, alter_domain, refresh_matview, create_function, create_trigger, alter_function, policy, call,
    publication, create_collation, create_operator, create_cast, create_opclass,
};

struct statement
{
    stmt_kind kind;
    loc_t loc{0};
    uint32_t len{0};   // the statement's bytes in the text
    explicit statement(stmt_kind k) : kind(k) {}
    virtual ~statement() = default;
};

struct select_statement final : statement
{
    select_ptr select;
    select_statement() : statement(stmt_kind::select) {}
};

struct set_clause
{
    std::vector<std::string> columns;   // one, or (a, b) = ...
    std::vector<std::vector<expr_ptr>> indirection;   // a[1], a.b per column
    expr_ptr value;                     // a value, a ROW or a sub-select for several columns
    loc_t loc{0};
};

// A generic option: a name and its value as text (COPY's, a sequence's, WITH (...) of a table or an index).
struct option
{
    std::string name;    // folded; dotted for a namespaced one (toast.fillfactor)
    enum class kind : uint8_t { none, string, number, word, list, star } k{kind::none};
    std::string value;   // the string decoded, the number's digits, the word folded
    std::vector<std::string> list;   // FORCE_QUOTE (a, b)
    loc_t loc{0};                    // where its value was written, where an error about it points
};

// A column or an expression of an index, of ON CONFLICT's target, of PARTITION BY.
struct index_elem
{
    std::string column;   // or empty for an expression
    expr_ptr e;
    qname collation;
    qname opclass;
    std::vector<option> opclass_options;
    sort_by::dir d{sort_by::dir::none};
    sort_by::nulls n{sort_by::nulls::none};
    loc_t loc{0};
};

struct returning_list
{
    std::vector<target> targets;
    std::string old_alias, new_alias;   // RETURNING WITH (OLD AS o, NEW AS n)
};

struct on_conflict
{
    // ON CONFLICT (a, b) WHERE ... / ON CONSTRAINT name, or no target at all
    std::vector<index_elem> target;   // index elements: columns or (expressions)
    expr_ptr target_where;
    std::string constraint;
    bool do_update{false};
    bool do_select{false};   // DO SELECT, which returns the existing row, locked with `lock` when given
    std::optional<locking::strength> lock;
    std::vector<set_clause> set;
    expr_ptr where;
    loc_t loc{0};   // ON CONFLICT's own, where Postgres points at a DO UPDATE without a target
};

struct insert_statement final : statement
{
    std::unique_ptr<with_clause> with;
    qname table;
    std::string alias;
    std::vector<std::string> columns;
    std::vector<loc_t> column_locs;   // where each listed column is named, for an error that points at it
    std::vector<std::vector<expr_ptr>> column_indirection;
    enum class overriding : uint8_t { none, system, user } over{overriding::none};
    bool default_values{false};
    select_ptr source;   // VALUES or a SELECT
    std::unique_ptr<on_conflict> conflict;
    returning_list returning;
    insert_statement() : statement(stmt_kind::insert) {}
};

struct update_statement final : statement
{
    std::unique_ptr<with_clause> with;
    qname table;
    bool only{false};
    std::string alias;
    std::vector<set_clause> set;
    std::vector<from_ptr> from;
    expr_ptr where;
    std::string current_of;   // WHERE CURRENT OF cursor
    returning_list returning;
    update_statement() : statement(stmt_kind::update) {}
};

struct delete_statement final : statement
{
    std::unique_ptr<with_clause> with;
    qname table;
    bool only{false};
    std::string alias;
    std::vector<from_ptr> using_;
    expr_ptr where;
    std::string current_of;
    returning_list returning;
    delete_statement() : statement(stmt_kind::delete_) {}
};

struct copy_statement final : statement
{
    qname table;
    std::vector<std::string> columns;
    select_ptr query;   // COPY (SELECT ...) TO
    statement_ptr dml;  // COPY (INSERT ... RETURNING) TO
    bool from{true};    // FROM; false for TO
    enum class where_ : uint8_t { file, stdio, program } w{where_::stdio};
    std::string file;
    std::vector<option> options;
    expr_ptr where;     // COPY ... FROM ... WHERE
    copy_statement() : statement(stmt_kind::copy) {}
};

struct sequence_options
{
    std::vector<option> items;   // as type, increment by, minvalue / no minvalue, maxvalue, start with, restart, cache,
                                 // cycle / no cycle, owned by
};

struct constraint
{
    enum class type : uint8_t { null, not_null, default_, check, unique, primary_key, foreign_key, generated,
                                identity, exclude, collate, on_update } t{type::null};
    std::string name;
    loc_t loc{0};
    expr_ptr e;                       // DEFAULT's value, CHECK's condition, GENERATED's expression, ON UPDATE's value
    bool no_inherit{false};
    std::vector<std::string> columns; // of a table constraint (UNIQUE (a, b), PRIMARY KEY (...), FOREIGN KEY (...))
    std::vector<std::string> include;
    bool nulls_not_distinct{false};
    // REFERENCES
    qname ref_table;
    std::vector<std::string> ref_columns;
    enum class match : uint8_t { simple, full, partial } m{match::simple};
    enum class action : uint8_t { none, no_action, restrict, cascade, set_null, set_default } on_delete{action::none},
        on_update{action::none};
    std::vector<std::string> on_delete_columns;   // ON DELETE SET NULL (a)
    // GENERATED ALWAYS AS (e) STORED; GENERATED {ALWAYS | BY DEFAULT} AS IDENTITY (options)
    bool always{true};
    bool stored{true};
    sequence_options identity;
    qname collation;
    bool deferrable{false}, initially_deferred{false}, not_valid{false}, not_enforced{false};
    loc_t enforced_loc{0};        // where NOT ENFORCED was written, for its refusal
    std::vector<option> with;     // WITH (fillfactor = 70) of an index constraint
    std::string tablespace;
    std::string using_index;      // PRIMARY KEY / UNIQUE USING INDEX name
    // EXCLUDE USING method (elem WITH op, ...) [WHERE (e)]
    std::string method;
    std::vector<index_elem> exclude;
    std::vector<std::string> exclude_ops;
};

struct column_def
{
    std::string name;
    type_name type;
    std::vector<constraint> constraints;
    loc_t loc{0};
    std::string compression;   // COMPRESSION m, as written; empty for none
    loc_t compression_loc{0};
};

// A partition's bound (FOR VALUES ... or DEFAULT): its values as expressions, MINVALUE and MAXVALUE as the names.
struct partition_bound_spec
{
    enum class kind : uint8_t { none, default_, list, range, hash } k{kind::none};
    std::vector<expr_ptr> in, from, to;
    std::string modulus, remainder;   // WITH (MODULUS m, REMAINDER r), as written
    loc_t loc{0};
};

struct create_table_statement final : statement
{
    qname name;
    bool if_not_exists{false};
    enum class persistence : uint8_t { permanent, temp, unlogged } p{persistence::permanent};
    std::vector<column_def> columns;
    std::vector<constraint> constraints;
    std::vector<qname> inherits;
    std::vector<std::pair<qname, std::string>> like;   // LIKE t INCLUDING ALL / EXCLUDING ...
    std::vector<size_t> like_at;                       // how many columns precede each LIKE
    // PARTITION BY RANGE (a) / PARTITION OF parent FOR VALUES ...
    std::string partition_by;   // as written after PARTITION BY, kept as text
    std::string partition_strategy;           // range, list or hash, as written
    std::vector<index_elem> partition_key;    // its columns and expressions
    loc_t partition_loc{0};
    qname partition_of;
    std::string partition_bound;   // FOR VALUES ... or DEFAULT, as written
    partition_bound_spec bound;
    std::string access_method;
    std::vector<option> with;
    enum class on_commit : uint8_t { none, preserve_rows, delete_rows, drop } commit{on_commit::none};
    std::string tablespace;
    select_ptr as_query;          // CREATE TABLE ... AS SELECT
    statement_ptr as_execute;     // CREATE TABLE ... AS EXECUTE
    bool with_no_data{false};
    create_table_statement() : statement(stmt_kind::create_table) {}
};

struct create_index_statement final : statement
{
    std::string name;   // empty for one the server names
    bool unique{false}, concurrently{false}, if_not_exists{false}, only{false};
    qname table;
    std::string method;   // btree, hash, gist, gin, ... empty for the default
    std::vector<index_elem> elems;
    std::vector<std::string> include;
    bool nulls_not_distinct{false};
    std::vector<option> with;
    std::string tablespace;
    expr_ptr where;
    create_index_statement() : statement(stmt_kind::create_index) {}
};

struct create_sequence_statement final : statement
{
    qname name;
    bool if_not_exists{false}, temp{false}, unlogged{false};
    sequence_options options;
    create_sequence_statement() : statement(stmt_kind::create_sequence) {}
};

struct alter_sequence_statement final : statement
{
    qname name;
    bool if_exists{false};
    sequence_options options;
    alter_sequence_statement() : statement(stmt_kind::alter_sequence) {}
};

struct create_view_statement final : statement
{
    qname name;
    bool or_replace{false}, temp{false}, recursive{false}, materialized{false}, if_not_exists{false};
    std::vector<std::string> columns;
    std::vector<option> with;
    select_ptr query;
    enum class check : uint8_t { none, local, cascaded } check_option{check::none};
    bool with_no_data{false};
    create_view_statement() : statement(stmt_kind::create_view) {}
};

struct create_schema_statement final : statement
{
    std::string name;
    std::string authorization;
    bool if_not_exists{false};
    std::vector<statement_ptr> elements;   // CREATE TABLE / VIEW / INDEX / SEQUENCE inside it
    create_schema_statement() : statement(stmt_kind::create_schema) {}
};

struct alter_table_cmd
{
    enum class type : uint8_t
    {
        add_column, drop_column, alter_type, set_default, drop_default, set_not_null, drop_not_null,
        add_identity, set_identity, drop_identity, drop_expression, set_statistics,
        add_constraint, drop_constraint, validate_constraint,
        rename_column, rename_constraint, rename_table, set_schema, owner_to,
        set_options, reset_options, replica_identity, set_logged, set_unlogged, cluster_on, set_tablespace,
        enable_trigger, disable_trigger, attach_partition, detach_partition, inherit, no_inherit,
        set_without_cluster, set_without_oids, alter_constraint, row_security, set_storage, set_compression,
        set_on_update, drop_on_update,
    } t{type::add_column};
    std::string name;          // the column, constraint or new name
    std::string new_name;
    bool if_exists{false}, if_not_exists{false}, cascade{false};
    column_def column;         // ADD COLUMN
    constraint con;            // ADD constraint
    type_name new_type;        // ALTER COLUMN TYPE
    qname collation;
    expr_ptr e;                // SET DEFAULT, USING, SET STATISTICS
    sequence_options identity;
    bool always{true};
    std::vector<option> options;
    qname target;              // ATTACH PARTITION, INHERIT, SET SCHEMA
    role_spec owner;           // OWNER TO
    std::string text;          // what a command keeps as written (a partition bound, a replica identity)
    partition_bound_spec bound;   // ATTACH PARTITION's
    // ALTER CONSTRAINT: which clauses were written, as alter_attr bits.
    unsigned attrs{0};
    enum alter_attr : unsigned { deferrability = 1, enforceability = 2, not_valid = 4, inheritability = 8 };
};

struct alter_table_statement final : statement
{
    // `type`: ALTER TYPE's ADD, DROP, ALTER and RENAME ATTRIBUTE, a composite type's columns.
    enum class object : uint8_t { table, index, view, materialized_view, sequence, foreign_table, type } obj{object::table};
    qname name;
    bool if_exists{false}, only{false};
    std::vector<alter_table_cmd> cmds;
    alter_table_statement() : statement(stmt_kind::alter_table) {}
};

// ALTER SCHEMA / INDEX / SEQUENCE / VIEW ... RENAME TO, which take no other command here.
struct alter_rename_statement final : statement
{
    std::string object;   // "schema", "trigger", "collation"
    qname name;
    qname on;                  // a trigger's table
    std::string new_name;      // RENAME TO, empty for OWNER TO
    std::optional<role_spec> owner;
    std::string new_schema;    // a collation's SET SCHEMA
    bool refresh_version{false};   // a collation's REFRESH VERSION
    bool if_exists{false};
    alter_rename_statement() : statement(stmt_kind::alter_rename) {}
};

struct drop_statement final : statement
{
    std::string object;   // "table", "index", "sequence", "view", "materialized view", "schema", "type", ...
    std::vector<qname> names;
    // DROP FUNCTION: per name its argument types when written, as (type, ...); DROP TRIGGER: the table it is ON;
    // DROP OPERATOR: per operator its left (NONE as no parts) and right type; DROP CAST: its source and target.
    std::vector<std::optional<std::vector<type_name>>> signatures;
    qname on;
    bool if_exists{false}, cascade{false}, restrict{false}, concurrently{false};
    bool force{false};    // DROP DATABASE ... WITH (FORCE)
    drop_statement() : statement(stmt_kind::drop) {}
};

// CREATE DATABASE name [WITH] [OWNER x] [TEMPLATE t] [ENCODING e] ... as options; CONNECTION LIMIT as connection_limit.
struct create_database_statement final : statement
{
    std::string name;
    std::vector<option> options;
    create_database_statement() : statement(stmt_kind::create_database) {}
};

struct truncate_statement final : statement
{
    std::vector<qname> tables;
    bool only{false}, restart_identity{false}, cascade{false};
    truncate_statement() : statement(stmt_kind::truncate) {}
};

// REFRESH MATERIALIZED VIEW [CONCURRENTLY] name [WITH [NO] DATA].
struct refresh_statement final : statement
{
    qname name;
    bool concurrently{false}, no_data{false};
    refresh_statement() : statement(stmt_kind::refresh_matview) {}
};

struct transaction_statement final : statement
{
    enum class type : uint8_t { begin, start, commit, rollback, savepoint, release, rollback_to, prepare,
                                commit_prepared, rollback_prepared } t{type::begin};
    std::string isolation;   // "serializable", "repeatable read", "read committed", "read uncommitted"
    enum class rw : uint8_t { none, read_only, read_write } access{rw::none};
    enum class deferrable_ : uint8_t { none, yes, no } deferrable{deferrable_::none};
    std::string savepoint;   // or the global id of PREPARE TRANSACTION
    bool chain{false};
    transaction_statement() : statement(stmt_kind::transaction) {}
};

struct set_statement final : statement
{
    enum class scope : uint8_t { session, local } s{scope::session};
    std::string name;         // folded, dotted for a custom one; "timezone" for TIME ZONE, ...
    std::vector<expr_ptr> values;
    bool to_default{false};
    bool from_current{false};
    // SET TRANSACTION / SET SESSION CHARACTERISTICS AS TRANSACTION
    std::unique_ptr<transaction_statement> transaction;
    bool characteristics{false};
    set_statement() : statement(stmt_kind::set) {}
};

struct reset_statement final : statement
{
    std::string name;   // empty for ALL
    reset_statement() : statement(stmt_kind::reset) {}
};

struct show_statement final : statement
{
    std::string name;   // "all" for ALL
    show_statement() : statement(stmt_kind::show) {}
};

struct explain_statement final : statement
{
    std::vector<option> options;   // ANALYZE, VERBOSE and the parenthesised list, folded
    statement_ptr stmt;
    explain_statement() : statement(stmt_kind::explain) {}
};

struct prepare_statement final : statement
{
    std::string name;
    std::vector<type_name> types;
    statement_ptr stmt;
    prepare_statement() : statement(stmt_kind::prepare) {}
};

struct execute_statement final : statement
{
    std::string name;
    std::vector<expr_ptr> params;
    execute_statement() : statement(stmt_kind::execute) {}
};

// DECLARE name [BINARY] [INSENSITIVE] [[NO] SCROLL] CURSOR [WITH[OUT] HOLD] FOR query
struct declare_cursor_statement final : statement
{
    std::string name;
    bool binary{false}, scroll{false}, no_scroll{false}, hold{false};
    statement_ptr query;   // a SELECT or VALUES
    declare_cursor_statement() : statement(stmt_kind::declare_cursor) {}
};

// FETCH and MOVE: a count forward or backward (ALL as `all`), or a row by its place from the start or the cursor.
struct fetch_statement final : statement
{
    enum class dir : uint8_t { forward, backward, absolute, relative };
    dir d{dir::forward};
    int64_t count{1};
    bool all{false};
    bool move{false};
    std::string name;
    fetch_statement() : statement(stmt_kind::fetch) {}
};

struct close_cursor_statement final : statement
{
    std::string name;   // empty for ALL
    close_cursor_statement() : statement(stmt_kind::close_cursor) {}
};

struct deallocate_statement final : statement
{
    std::string name;   // empty for ALL
    deallocate_statement() : statement(stmt_kind::deallocate) {}
};

struct comment_statement final : statement
{
    std::string object;   // "table", "column", "index", ...
    qname name;
    std::string constraint;   // COMMENT ON CONSTRAINT c ON t, COMMENT ON TRIGGER c ON t
    std::string text;
    bool null_text{false};
    comment_statement() : statement(stmt_kind::comment) {}
};

// VACUUM and ANALYZE: what they are asked to do, and the tables (with their columns), none for all.
struct vacuum_statement final : statement
{
    bool vacuum{false};            // VACUUM; false for ANALYZE alone
    bool full{false}, freeze{false}, analyze{false}, verbose{false};
    std::vector<std::pair<qname, std::vector<std::string>>> tables;
    // REPACK and CLUSTER: VACUUM FULL's rewrite under their own name, their (...) checked when they run.
    // REINDEX: the indexes of `target` ("index", "table", "schema", "database", "system") built again.
    enum class command : uint8_t { vacuum, repack, cluster, reindex } cmd{command::vacuum};
    std::string target;
    bool concurrently{false};   // REINDEX: set from its options when it runs
    std::vector<option> options;
    std::optional<std::string> index;   // USING INDEX name, "" for USING INDEX alone (CLUSTER without USING)
    vacuum_statement() : statement(stmt_kind::vacuum) {}
};

// WAIT FOR LSN 'lsn' [WITH (...)]: until the log reaches that position, its options checked when it runs.
struct wait_statement final : statement
{
    std::string lsn;
    std::vector<option> options;
    wait_statement() : statement(stmt_kind::wait) {}
};

// LOCK [TABLE] [ONLY] name [*], ... [IN <mode> MODE] [NOWAIT]; mode as Postgres spells it, lower case
// ("access exclusive" when none is given).
struct lock_statement final : statement
{
    std::vector<qname> tables;
    std::string mode{"access exclusive"};
    bool nowait{false};
    lock_statement() : statement(stmt_kind::lock) {}
};

// CHECKPOINT: the database's pages written now, as Postgres' forced checkpoint.
struct checkpoint_statement final : statement
{
    std::vector<option> options;   // (MODE FAST | SPREAD, FLUSH_UNLOGGED [bool])
    checkpoint_statement() : statement(stmt_kind::checkpoint) {}
};

struct discard_statement final : statement
{
    std::string what;   // "all", "plans", "sequences", "temp"
    discard_statement() : statement(stmt_kind::discard) {}
};

struct listen_statement final : statement
{
    bool unlisten{false};
    std::string channel;   // "*" for UNLISTEN *
    listen_statement() : statement(stmt_kind::listen) {}
};

struct notify_statement final : statement
{
    std::string channel;
    std::string payload;
    bool has_payload{false};
    notify_statement() : statement(stmt_kind::notify) {}
};

struct set_constraints_statement final : statement
{
    std::vector<qname> names;   // empty for ALL
    bool deferred{false};
    set_constraints_statement() : statement(stmt_kind::set_constraints) {}
};

// CREATE PUBLICATION and ALTER PUBLICATION (Postgres 18): FOR ALL TABLES, or tables with their columns and row
// filters and schemas; WITH (publish = '...', publish_via_partition_root = ...).
struct publication_object
{
    bool schema{false};                     // TABLES IN SCHEMA
    qname name;                             // the table, or the schema (empty parts: CURRENT_SCHEMA)
    bool only{false};
    std::vector<std::string> columns;
    expr_ptr where;
};

struct publication_statement final : statement
{
    enum class act : uint8_t { create, add, set, drop, options, owner, rename } a{act::create};
    std::string name, new_name;
    bool all_tables{false}, all_sequences{false};
    std::vector<publication_object> objects;
    std::vector<option> options;
    role_spec owner;
    publication_statement() : statement(stmt_kind::publication) {}
};

struct create_extension_statement final : statement
{
    std::string name, schema, version;
    bool if_not_exists{false}, cascade{false};
    create_extension_statement() : statement(stmt_kind::create_extension) {}
};

// CREATE TYPE name AS ENUM ('label', ...), AS (attribute type [COLLATE c], ...) or AS RANGE (SUBTYPE = t, ...); the
// parser refuses the others.
struct create_type_statement final : statement
{
    qname name;
    bool composite{false};
    std::vector<std::string> labels;
    std::vector<column_def> attributes;   // a composite type's, COLLATE their one constraint
    // AS RANGE's parameters: those not given have no parts.
    bool range{false};
    std::optional<type_name> subtype;
    qname subtype_opclass, collation, canonical, subtype_diff, multirange_name;
    std::vector<std::string> unknown;     // AS RANGE's attributes Postgres does not know
    // CREATE TYPE name: a shell; CREATE TYPE name (INPUT = f, OUTPUT = f, ...): a base type, its parameters as written.
    bool shell{false}, base{false};
    struct base_param
    {
        std::string name;
        std::string text;                 // a string's contents, a number's digits, a name's last part
        qname q;                          // the name, for a function or a type
        bool has_value{false};
        loc_t loc{0};
    };
    std::vector<base_param> params;
    create_type_statement() : statement(stmt_kind::create_type) {}
};

// CREATE OPERATOR [schema.]op (FUNCTION = f, LEFTARG = t, RIGHTARG = t, COMMUTATOR = op, NEGATOR = op, RESTRICT = f,
// JOIN = f, HASHES, MERGES).
struct create_operator_statement final : statement
{
    qname name;                          // its schema (if written) and the operator as the last part
    qname function, restrict_, join;
    std::optional<type_name> left, right;
    qname commutator, negator;           // an operator, OPERATOR(schema.op) or bare, the last part the symbol
    bool hashes{false}, merges{false};
    std::vector<std::string> unknown;    // attributes Postgres does not know, warned of
    create_operator_statement() : statement(stmt_kind::create_operator) {}
};

// CREATE OPERATOR CLASS name [DEFAULT] FOR TYPE t USING method [FAMILY f] AS OPERATOR n op [(l, r)], FUNCTION n
// [(types)] f(args), STORAGE t, ...
struct create_opclass_statement final : statement
{
    qname name, family;
    bool is_default{false};
    type_name type;
    std::string method;
    struct item
    {
        enum class what : uint8_t { op, function, storage } k{what::op};
        int number{0};
        qname name;                                     // the operator or the function
        std::optional<std::vector<type_name>> types;   // OPERATOR's (l, r), FUNCTION's argument types
        type_name storage;
        loc_t loc{0};
        bool order_by{false};                           // OPERATOR n op FOR ORDER BY family
    };
    std::vector<item> items;
    create_opclass_statement() : statement(stmt_kind::create_opclass) {}
};

// CREATE CAST (source AS target) WITH FUNCTION f[(types)] | WITHOUT FUNCTION | WITH INOUT [AS ASSIGNMENT | AS IMPLICIT].
struct create_cast_statement final : statement
{
    type_name source, target;
    enum class method : uint8_t { function, binary, inout } how{method::function};
    qname function;
    std::optional<std::vector<type_name>> signature;
    char context{'e'};                   // e explicit, a assignment, i implicit
    create_cast_statement() : statement(stmt_kind::create_cast) {}
};

// CREATE DOMAIN name [AS] type, then DEFAULT, COLLATE, NOT NULL, NULL and CHECK as a column takes them.
struct create_domain_statement final : statement
{
    qname name;
    type_name type;
    std::vector<constraint> constraints;
    create_domain_statement() : statement(stmt_kind::create_domain) {}
};

// CREATE COLLATION [IF NOT EXISTS] name (provider = icu, locale = '...', ...) or FROM another.
struct create_collation_statement final : statement
{
    qname name;
    bool if_not_exists{false};
    std::optional<qname> from;
    std::vector<option> options;
    create_collation_statement() : statement(stmt_kind::create_collation) {}
};

// ALTER DOMAIN name SET/DROP DEFAULT, SET/DROP NOT NULL, ADD/DROP/RENAME/VALIDATE CONSTRAINT, RENAME TO, OWNER TO.
struct alter_domain_statement final : statement
{
    enum class action : uint8_t
    {
        set_default, drop_default, set_not_null, drop_not_null, add_constraint, drop_constraint, rename_constraint,
        validate_constraint, rename, owner
    } act{action::set_default};
    qname name;
    expr_ptr value;          // SET DEFAULT's
    constraint con;          // ADD CONSTRAINT's
    std::string target;      // the constraint DROP, RENAME or VALIDATE names
    std::string new_name;    // RENAME's, RENAME CONSTRAINT's
    std::optional<role_spec> owner;
    bool if_exists{false}, cascade{false};
    alter_domain_statement() : statement(stmt_kind::alter_domain) {}
};

// ALTER TYPE name ADD VALUE, RENAME VALUE, RENAME TO, OWNER TO or SET SCHEMA.
struct alter_type_statement final : statement
{
    enum class action : uint8_t { add_value, rename_value, rename, owner, set_schema } act{action::add_value};
    qname name;
    std::string value;      // the label ADD VALUE adds or RENAME VALUE renames
    std::string neighbor;   // ADD VALUE's BEFORE or AFTER label, empty for the end
    std::string new_name;   // RENAME VALUE's new label, RENAME TO's name, SET SCHEMA's schema
    std::optional<role_spec> owner;
    bool if_not_exists{false}, after{false};
    alter_type_statement() : statement(stmt_kind::alter_type) {}
};

// ALTER FUNCTION | PROCEDURE name[(args)] OWNER TO | RENAME TO | SET SCHEMA.
struct alter_function_statement final : statement
{
    enum class action : uint8_t { owner, rename, set_schema } act{action::owner};
    bool procedure{false};
    qname name;
    std::optional<std::vector<type_name>> signature;
    std::string new_name;   // RENAME TO's name, SET SCHEMA's schema
    std::optional<role_spec> owner;
    alter_function_statement() : statement(stmt_kind::alter_function) {}
};

// DO [LANGUAGE l] 'code': the code kept as a string, which the language's own parser reads.
// CREATE [OR REPLACE] FUNCTION name (args) RETURNS type | TABLE (...) with its options in any order, AS 'body'.
struct function_arg
{
    std::string name;                        // empty when not named
    enum class mode : uint8_t { in, out, inout, variadic } m{mode::in};
    type_name type;
    expr_ptr default_;                       // DEFAULT or = expr
};
struct create_function_statement final : statement
{
    bool or_replace{false};
    bool procedure{false};
    qname name;
    std::vector<function_arg> args;
    std::optional<type_name> returns;        // none for a procedure, or RETURNS TABLE (its columns as OUT args)
    bool returns_table{false};
    std::string language;                    // as written, lower case
    std::optional<std::string> body;         // AS 'body'
    std::string sql_body;                    // RETURN expr or BEGIN ATOMIC ... END, as text
    char volatility{0};                      // 'i', 's', 'v', 0 for not written
    int8_t strict{-1};                       // 1 STRICT / RETURNS NULL ON NULL INPUT, 0 CALLED ON NULL INPUT
    int8_t security_definer{-1};
    int8_t leakproof{-1};
    std::string parallel;
    std::optional<double> cost, rows;
    std::vector<std::pair<std::string, std::string>> set;   // SET name = value, as written
    create_function_statement() : statement(stmt_kind::create_function) {}
};

// CREATE [OR REPLACE] [CONSTRAINT] TRIGGER name {BEFORE | AFTER | INSTEAD OF} event [OR ...] ON table
// [REFERENCING ...] [FOR [EACH] {ROW | STATEMENT}] [WHEN (cond)] EXECUTE {FUNCTION | PROCEDURE} f(args).
struct create_trigger_statement final : statement
{
    bool or_replace{false}, constraint{false};
    std::string name;
    enum class timing : uint8_t { before, after, instead_of } when_{timing::after};
    // Postgres' TRIGGER_TYPE bits of the events: insert 4, delete 8, update 16, truncate 32.
    uint16_t events{0};
    std::vector<std::string> update_columns;   // UPDATE OF
    qname table;
    std::vector<std::pair<bool, std::string>> referencing;   // (NEW TABLE?, its name)
    bool row{false};
    expr_ptr when;
    qname function;
    std::vector<std::string> args;             // as text, string literals unquoted
    bool deferrable{false}, initially_deferred{false};
    loc_t when_loc{0};
    create_trigger_statement() : statement(stmt_kind::create_trigger) {}
};

// CREATE POLICY, and ALTER POLICY whose clauses not given stay as they were.
struct policy_statement final : statement
{
    bool create{true};
    std::string name;
    qname table;
    std::string new_name;                      // ALTER POLICY ... RENAME TO
    bool restrictive{false};
    char command{'*'};                         // pg_policy.polcmd: '*' ALL, r SELECT, a INSERT, w UPDATE, d DELETE
    std::optional<std::vector<role_spec>> roles;
    expr_ptr using_, check;
    loc_t using_loc{0}, check_loc{0};
    policy_statement() : statement(stmt_kind::policy) {}
};

// CALL procedure(args).
struct call_statement final : statement
{
    expr_ptr call;   // the func_call
    call_statement() : statement(stmt_kind::call) {}
};

struct do_statement final : statement
{
    std::string language;   // empty for the default, plpgsql
    std::string code;
    do_statement() : statement(stmt_kind::do_) {}
};

// GRANT/REVOKE of privileges on objects.
struct grant_statement final : statement
{
    bool grant{true};
    // As Postgres names them (select, insert, update, delete, truncate, references, trigger, usage, create, connect,
    // temporary, execute, maintain); empty for ALL [PRIVILEGES].
    std::vector<std::string> privileges;
    std::vector<std::vector<std::string>> columns;   // per privilege its columns, empty for the whole object
    enum class target : uint8_t
    {
        table, sequence, schema, database, function, type, domain, language, all_tables, all_sequences, all_functions,
    } on{target::table};
    std::vector<qname> objects;                      // the objects, or the schemas of ALL ... IN SCHEMA
    std::vector<role_spec> grantees;
    bool grant_option{false};                        // WITH GRANT OPTION, REVOKE GRANT OPTION FOR
    std::optional<role_spec> granted_by;
    bool cascade{false}, restrict{false};
    grant_statement() : statement(stmt_kind::grant) {}
};

// GRANT/REVOKE of roles to roles.
struct grant_role_statement final : statement
{
    bool grant{true};
    std::vector<std::string> roles;
    std::vector<role_spec> grantees;
    bool admin_option{false};                        // WITH ADMIN OPTION, REVOKE ADMIN OPTION FOR
    bool no_inherit{false}, no_set{false};           // WITH INHERIT FALSE, WITH SET FALSE (and REVOKE ... OPTION FOR)
    std::optional<role_spec> granted_by;
    bool cascade{false}, restrict{false};
    grant_role_statement() : statement(stmt_kind::grant_role) {}
};

// CREATE ROLE/USER/GROUP, ALTER ROLE/USER, DROP ROLE/USER/GROUP.
struct role_statement final : statement
{
    enum class type : uint8_t { create, alter, drop, drop_owned, reassign_owned } t{type::create};
    bool user{false};                                // CREATE USER: LOGIN unless it says NOLOGIN
    std::vector<role_spec> names;                    // one, or DROP's list
    std::string new_name;                            // ALTER ROLE r RENAME TO n
    bool if_exists{false};
    // superuser, nosuperuser, login, nologin, createdb, createrole, inherit, replication, bypassrls (and their no-
    // forms), password (string, or none for NULL), valid until (string), connection limit (number), in role, role,
    // admin (lists), sysid (number); ALTER ROLE ... SET/RESET as "set" with the setting's name and value in list.
    std::vector<option> options;
    role_spec to;                                    // REASSIGN OWNED BY ... TO
    role_statement() : statement(stmt_kind::role) {}
};

// ── parsing ──────────────────────────────────────────────────────────────────

struct parse_error
{
    std::string sqlstate{"42601"};
    std::string message;   // "syntax error at or near \"FROM\"", "syntax error at end of input", ...
    uint32_t position{0};  // the character (not byte) where it was found, from 1, as Postgres' error position
    std::string hint;      // the HINT Postgres gives with it, if any
    std::string detail;
    // An identifier past 63 bytes, cut as Postgres' scanner cuts it: each with the name it became (NOTICE 42622).
    std::vector<std::pair<std::string, std::string>> truncated;
    // The scanner's WARNINGs (22P06, a backslash in '' with standard_conforming_strings off), each at its literal.
    struct warning
    {
        std::string message, hint;
        uint32_t position{0};
    };
    std::vector<warning> warnings;
};

// The session's settings the scanner reads.
struct parse_options
{
    bool standard_strings{true};   // standard_conforming_strings
    bool escape_warning{true};     // escape_string_warning
};

// Every statement of `text`, separated by semicolons; false with `err` at the first that is not SQL.
bool parse(std::string_view text, std::vector<statement_ptr>& out, parse_error& err);
bool parse(std::string_view text, std::vector<statement_ptr>& out, parse_error& err, const parse_options& o);

// The statement written back as SQL, in one canonical spelling: what it parses back to is the same tree.
std::string to_sql(const statement& s);
std::string to_sql(const expr& e);
std::string to_sql(const type_name& t);
std::string to_sql(const select_stmt& s);

}   // namespace socketley::sql::ast
