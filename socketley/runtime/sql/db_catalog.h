#pragma once
// A database's catalog (plan sqldb_P61 8.9): schemas, relations, columns, indexes, constraints, sequences, enum types,
// views, comments and privileges, kept as ordinary rows of the catalog tree (db_store.h's catalog_tree) under keys of
// their own kind, so DDL is transactional like any write (8.4).  Readers -- the binder, the planner, the executor's
// changes, pg_catalog's views -- take a catalog_view: the descriptors of one catalog state, built once per state and
// shared, never changed.  OIDs are stable per object, user objects from 16384 as in Postgres.
#include <cctype>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "db_store.h"
#include "db_types.h"

namespace socketley::sql::db
{

using oid = uint32_t;
inline constexpr oid first_user_oid = 16384;
inline constexpr oid pg_catalog_namespace = 11;
inline constexpr oid public_namespace = 2200;
inline constexpr oid information_schema_namespace = 13000;

// What ANALYZE found of a table (pg_statistic's figures): its rows, and per column the NULL share, the distinct
// values, the most common values with their shares and a histogram's bounds over the rest, values in text form.
struct table_stats
{
    double rows{-1};                       // -1: never analyzed
    double pages{0};
    struct column
    {
        double null_frac{0};
        double distinct{0};                // n_distinct as Postgres keeps it: < 0 a fraction of the rows, 0 unknown
        std::vector<std::string> common;   // most common values, their text forms
        std::vector<double> common_freq;
        std::vector<std::string> bounds;   // the histogram's bounds over the rest
    };
    std::vector<column> columns;           // per table column, dropped ones included
};

struct schema_desc
{
    oid id{0};
    std::string name;
    std::string owner;
};

struct column_desc
{
    std::string name;
    int16_t attnum{0};                     // 1-based, as pg_attribute counts; a dropped column keeps its number
    type_ref type;
    bool not_null{false};
    bool dropped{false};
    std::optional<std::string> default_sql;    // the DEFAULT expression's text, bound where it is used
    enum class identity : uint8_t { none, always, by_default } ident{identity::none};
    std::optional<std::string> generated_sql;  // GENERATED ALWAYS AS (...) STORED
    oid collation{0};                       // 0 for the type's default (C)
    // A column ADD COLUMN gave a default without rewriting the rows: what rows stored before it read as (Postgres'
    // attmissingval), in its text form; none reads NULL.
    std::optional<std::string> missing_text;
    oid domain{0};                          // the domain the column was declared with; `type` is its base type
    char compression{0};                    // pg_attribute.attcompression: 'p', 'l', or 0 for the setting's
    std::optional<std::string> on_update_sql;   // MySQL's ON UPDATE CURRENT_TIMESTAMP: set when an UPDATE changes the row
};

struct relation_desc;
// The attmissingval of `r`'s columns, decoded for decode_row; null when no column has one.
std::shared_ptr<const missing_values> missing_values_of(const relation_desc& r);

struct index_desc
{
    oid id{0};
    std::string name;
    tree_id tree{0};
    // The key's parts in order: a column's attnum, or 0 for an expression in `exprs` at the same place.
    std::vector<int16_t> columns;
    std::vector<std::string> exprs;
    std::vector<bool> desc;
    std::vector<bool> nulls_first;          // per part, as declared (empty when every part takes its default)
    std::vector<std::string> options;       // WITH (fillfactor=50), as reloptions lists them
    std::vector<std::string> opclass;       // per part, empty for the type's default (pg_dump and \d show them)
    std::vector<std::string> collation;     // per part, empty for the column's (COLLATE "C")
    std::vector<int16_t> include;           // INCLUDE columns, kept in the leaves
    bool unique{false}, primary{false}, nulls_not_distinct{false};
    std::optional<std::string> where_sql;   // a partial index
    bool valid{true};                       // false while CREATE INDEX builds it
    std::string method;                     // "hash" for USING hash, which the same B+-tree serves; empty for btree
    // EXCLUDE USING btree or hash: the method declared, served by GiST's keyed layout of scalars (`method` "gist").
    std::string am;
    oid parent{0};                          // a partition's index: the partitioned table's index it is part of
};

// pgvector's access methods: their tree holds an entry per row under its table key, never in the order of a value.
inline bool vector_method(const index_desc& x) { return x.method == "hnsw" || x.method == "ivfflat"; }

enum class fk_action : uint8_t { no_action, restrict, cascade, set_null, set_default };

// A table's or view's row type and its array, as pg_class.reltype and pg_type list them: above the range the catalog
// hands out (2^31 on), even, its array the odd one after it.
struct relation_desc;
oid row_type_of(const relation_desc& r);
inline oid row_array_of(const relation_desc& r) { return row_type_of(r) + 1; }
// A new relation's row type in database `db`: 0x80000000 | the database's 14 bits << 17 | a slot of 16 bits << 1.
inline oid row_type_in(oid db, uint32_t slot) { return 0x80000000u | ((db % 16383 + 1) << 17) | ((slot & 0xffffu) << 1); }

// pg_get_indexdef's text of an index expression: a call as it is, anything else in parentheses.
inline std::string index_expression_text(const std::string& sql)
{
    size_t i = 0;
    while (i < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[i])) || sql[i] == '_' || sql[i] == '.'))
        ++i;
    // A call, or the expression already in its own parentheses.
    if (i < sql.size() && sql[i] == '(')
    {
        int depth = 0;
        size_t j = i;
        for (; j < sql.size(); ++j)
        {
            depth += sql[j] == '(' ? 1 : sql[j] == ')' ? -1 : 0;
            if (depth == 0)
                break;
        }
        if (j + 1 == sql.size())
            return sql;
    }
    return "(" + sql + ")";
}

struct constraint_desc
{
    oid id{0};
    std::string name;
    enum class kind : uint8_t { primary, unique, check, foreign, not_null, exclusion } k{kind::check};
    std::vector<int16_t> columns;
    oid index{0};                           // primary, unique, exclusion: the index that holds it
    // exclusion: per part of its index the operator (pg_constraint.conexclop) and its name.
    std::vector<oid> exclude_ops;
    std::vector<std::string> exclude_names;
    std::optional<std::string> check_sql;
    // foreign: the referenced relation and its columns (a unique index's), the actions, the deferral.
    oid ref_relation{0};
    std::vector<int16_t> ref_columns;
    fk_action on_delete{fk_action::no_action}, on_update{fk_action::no_action};
    std::vector<int16_t> set_columns;       // ON DELETE SET NULL (a): the columns it sets, empty for all
    bool match_full{false};
    bool deferrable{false}, initially_deferred{false};
    bool validated{true};
    bool enforced{true};                    // check, foreign: NOT ENFORCED is never checked, and never validated
    // foreign: the key this one clones (conparentid): its table's, held by a partition, or one of its own table's
    // referencing a partitioned table, held for a partition of that.
    oid parent{0};
};

struct sequence_desc
{
    int64_t start{1}, increment{1}, min{1}, max{INT64_MAX}, cache{1};
    bool cycle{false};
    type_ref type;                          // int2, int4 or int8
    oid owned_by_relation{0};
    int16_t owned_by_column{0};
    tree_id state{0};                       // the tree holding its last value (not transactional, as in Postgres)
};

// A trigger of a table (pg_trigger): its function run before or after each row or statement of the events it names.
struct trigger_desc
{
    oid id{0};
    std::string name;
    oid function{0};
    // Postgres' tgtype bits: row 1, before 2, insert 4, delete 8, update 16, truncate 32, instead 64.
    uint16_t type{0};
    std::vector<int16_t> columns;           // UPDATE OF, by attnum
    std::optional<std::string> when_sql;    // WHEN, over NEW and OLD as written
    std::vector<std::string> args;
    char enabled{'O'};                      // O origin, D disabled, R replica, A always
};
// A row security policy of a table (pg_policy): which rows the roles it names see and may write.
struct policy_desc
{
    oid id{0};
    std::string name;
    char command{'*'};                      // '*' ALL, r SELECT, a INSERT, w UPDATE, d DELETE
    bool permissive{true};
    std::vector<std::string> roles;         // empty for PUBLIC
    std::optional<std::string> using_sql;   // over the table's columns as written
    std::optional<std::string> check_sql;
};

inline constexpr uint16_t trigger_row = 1, trigger_before = 2, trigger_insert = 4, trigger_delete = 8,
                          trigger_update = 16, trigger_truncate = 32, trigger_instead = 64;

// PARTITION BY (pg_partitioned_table): r range, l list or h hash, over a key whose parts are columns by attnum, or 0
// for the next of `exprs` (an expression over the table's columns as written, its type, and the columns it reads),
// each part compared in its collation (partcollation, 0 for the default or a type that has none).
struct partition_key
{
    char strategy{'r'};
    std::vector<int16_t> columns;
    std::vector<std::string> exprs;
    std::vector<type_ref> expr_types;
    std::vector<int16_t> expr_columns;
    std::vector<uint32_t> collations;
};
// A partition's bound (relpartbound): per key part a value in its type's text form, NULL as none; a range's sides
// take MINVALUE (inf -1) and MAXVALUE (inf 1).
struct partition_bound
{
    enum class kind : uint8_t { none, default_, list, range, hash } k{kind::none};
    struct value
    {
        std::optional<std::string> text;
        int8_t inf{0};
        bool operator==(const value&) const = default;
    };
    std::vector<value> in;            // list
    std::vector<value> from, to;      // range, one per key part
    uint32_t modulus{0}, remainder{0};   // hash
};

struct relation_desc
{
    oid id{0};
    oid schema{public_namespace};
    std::string name;
    // system: a catalog of Postgres' made from the descriptors when read (db_pgcatalog), never stored.
    // composite: CREATE TYPE AS, a row type with no rows (relkind c).
    // partitioned: PARTITION BY, a table whose rows are its partitions' (relkind p), with no tree of its own.
    enum class kind : uint8_t { table, view, materialized_view, sequence, system, composite, partitioned } k{kind::table};
    std::string owner;
    tree_id tree{0};                        // a table's rows by its primary key, or by its hidden row id without one
    bool hidden_key{false};                 // no PRIMARY KEY: the rows' key is a 64-bit row id ctid is made from
    tree_id rowid_state{0};                 // and the tree holding the next row id, given out in blocks
    std::vector<column_desc> columns;       // in attnum order, dropped ones included
    std::vector<index_desc> indexes;        // the primary key's first when there is one
    std::vector<constraint_desc> constraints;
    std::optional<sequence_desc> sequence;
    std::string view_sql;                   // a view's query, as deparsed (sql_deparse)
    enum class check : uint8_t { none, local, cascaded } check_option{check::none};   // a view's WITH CHECK OPTION
    bool temporary{false};
    bool populated{true};                   // a materialized view's rows are its query's (relispopulated)
    // ALTER TABLE ... DISABLE TRIGGER ALL: its foreign keys go unchecked, as Postgres' RI triggers on it then are.
    bool triggers_disabled{false};
    // REPLICA IDENTITY: d its key, f the whole row, n nothing, i an index (relreplident); what a change's before holds.
    char replica_identity{'d'};
    oid replica_index{0};                   // REPLICA IDENTITY USING INDEX: that index (pg_index.indisreplident)
    oid cluster_index{0};                   // CLUSTER ON, or the index REPACK last ordered by (pg_index.indisclustered)
    // ENABLE and FORCE ROW LEVEL SECURITY, and its policies by name.
    bool row_security{false}, force_row_security{false};
    std::vector<policy_desc> policies;
    // What ANALYZE found (db_stats): rows and pages, for the planner and pg_class.reltuples.
    double rows{-1};
    uint64_t pages{0};
    // Its row type's OID (pg_class.reltype), the database's own in its bits, as db_types knows a type for every
    // database of the process; 0 for a relation stored before row format 8, whose row type is 0x80000000 + 2 * id.
    oid row_type{0};
    std::vector<trigger_desc> triggers;     // in the order of their names, as Postgres fires them
    std::optional<partition_key> partitioning;   // partitioned: how its rows go to its partitions
    oid partition_of{0};                    // a partition: the table it is one of (pg_inherits), with its bound
    partition_bound bound;
    // --shards: the shard slot + 1 of the participant database holding a partition's rows, 0 for the database itself.
    uint32_t place{0};

    const column_desc* column(std::string_view name) const;
    // With `fold` (a MySQL session) the name compares without case, as MySQL's column names do.
    const column_desc* column(std::string_view name, bool fold) const;
    const index_desc* primary() const;
    // The index whose columns identify a row to a subscriber: the key's, USING INDEX's, none for NOTHING.
    const index_desc* identity_index() const;
};

// Two names equal letter by letter after Unicode's simple case folding, as MySQL compares column names.
bool fold_equal(std::string_view a, std::string_view b);

struct enum_desc
{
    oid id{0};
    oid array_id{0};                        // its array type, _name, as Postgres makes one with every type
    oid schema{public_namespace};
    std::string name;
    std::vector<std::string> labels;        // in sort order
    // Each label's datum, rising: stored rows and index keys hold it, so ADD VALUE BEFORE or AFTER changes no row.
    std::vector<int32_t> positions;
    std::string owner{"socketley"};         // db_acl.h's bootstrap_role, who owned the types made before owners were kept
};

// A range type CREATE TYPE AS RANGE made, with the multirange and the two arrays made with it.
struct range_desc
{
    oid id{0}, array_id{0}, multi_id{0}, multi_array_id{0};
    oid schema{public_namespace};
    std::string name, multi_name;
    type_ref subtype;
    oid collation{0};
    oid canonical{0}, subtype_diff{0};      // pg_proc OIDs, 0 for none
    std::string owner{"socketley"};
};
// Registers the range type, its multirange and their arrays with db_range, for this process.
void register_range_type(const range_desc& r);

// An operator CREATE OPERATOR made; a shell, named as a COMMUTATOR or NEGATOR before it was made, has no function.
struct operator_desc
{
    oid id{0};
    oid schema{public_namespace};
    std::string name;
    type_oid left{0}, right{0}, result{0};   // left 0 for a prefix operator
    oid function{0};                          // a CREATE FUNCTION routine, or a built-in's pg_proc OID
    oid commutator{0}, negator{0};
    std::string restrict_, join;              // the selectivity estimators by name, kept for pg_operator
    bool hashes{false}, merges{false};
    std::string owner{"socketley"};
};

// A cast CREATE CAST made.
struct cast_desc
{
    oid id{0};
    type_oid source{0}, target{0};
    oid function{0};                          // for method 'f'
    char method{'f'};                         // f a function, b binary-coercible, i through the text forms
    char context{'e'};                        // e explicit, a assignment, i implicit
};

// A base type CREATE TYPE (INPUT = f, OUTPUT = f ...) made, its values the bytes INPUT returns; a shell (CREATE TYPE
// name;) has no input yet.
struct base_type_desc
{
    oid id{0}, array_id{0};
    oid schema{public_namespace};
    std::string name, owner{"socketley"};
    oid input{0}, output{0}, receive{0}, send{0}, typmod_in{0}, typmod_out{0}, analyze{0};   // functions, 0 for none
    int16_t length{-1};
    char category{'U'}, align{'i'}, storage{'p'}, delimiter{','};
    bool preferred{false}, by_value{false}, collatable{false};
    oid element{0};
    std::optional<std::string> default_;
    bool shell() const { return input == 0; }
};

// An operator class CREATE OPERATOR CLASS made: its operators by strategy, its support functions by number.
struct opclass_desc
{
    oid id{0};
    oid schema{public_namespace};
    std::string name, family, method, owner{"socketley"};
    type_oid type{0};
    bool is_default{false};
    std::vector<std::pair<int16_t, oid>> operators, functions;
    std::vector<int16_t> ordering;          // the operators FOR ORDER BY (a GiST class's distances), by number
    oid function_of(int16_t n) const
    {
        for (const auto& [k, f] : functions)
            if (k == n)
                return f;
        return 0;
    }
};

// The datum of an enum's k-th label as CREATE TYPE makes it: a gap of 65536 on either side for ADD VALUE.
inline int32_t enum_position(size_t k) { return static_cast<int32_t>((k + 1) * 65536); }
// Registers the enum and its array type with db_types, for this process; every view that holds it does so.
void register_enum(const enum_desc& e);
// Whether a relation has a row type: a table, a view, a materialized view, a composite type.
bool has_row_type(const relation_desc& r);
// Registers a relation's row type and its array with db_types, its fields the columns not dropped.
void register_row_type(const relation_desc& r);

// A domain (CREATE DOMAIN): a column declared with it stores its base type and is held to its NOT NULL and CHECKs,
// and takes its default when it has none of its own.
struct domain_desc
{
    oid id{0};
    oid array_id{0};
    oid schema{public_namespace};
    std::string name, owner;
    type_ref base;
    oid base_domain{0};                     // AS d[]: the domain each element of `base` is held to as well
    oid collation{0};
    bool not_null{false};
    oid not_null_id{0};                     // NOT NULL's pg_constraint row, named not_null_name
    std::string not_null_name;
    std::optional<std::string> default_sql;
    struct check
    {
        oid id{0};
        std::string name, sql;              // the condition over VALUE, as pg_get_constraintdef shows it
        bool validated{true};
    };
    std::vector<check> checks;
};
// Registers the domain's name and its array type's with db_types, for format_type and regtype.
void register_domain(const domain_desc& d);
struct relation_desc;
// What a domain's CHECK binds over: a relation of one column, value, of its base type.
std::shared_ptr<const relation_desc> domain_value_relation(const domain_desc& d);
// A domain CHECK's text as Postgres shows it, the bare word value spelled VALUE.
std::string domain_check_text(std::string_view sql);

// A collation CREATE COLLATION made (pg_collation): an ICU locale with its rules, deterministic or not.
struct collation_desc
{
    oid id{0};
    oid schema{public_namespace};
    std::string name, owner;
    char provider{'i'};
    bool deterministic{true};
    std::string locale, rules, version;     // colllocale, collicurules, collversion
};
// Registers the collation's collator under its oid, replacing one an earlier collation of that oid had; false where
// ICU cannot open its locale or read its rules.
bool register_collation(const collation_desc& d, std::string& why);

// A function CREATE FUNCTION made (pg_proc): its arguments, its result, its language and its body as written.
struct function_desc
{
    oid id{0};
    oid schema{public_namespace};
    std::string name, owner;
    struct arg
    {
        std::string name;
        type_ref type;
        char mode{'i'};                     // i, o, b (INOUT), v (VARIADIC), t (a RETURNS TABLE column)
        std::optional<std::string> default_sql;
    };
    std::vector<arg> args;
    type_ref result;                        // trigger (2279), void (2278), record for several OUT, or a type
    bool returns_set{false};
    bool procedure{false};
    std::string language;                   // plpgsql, sql, lua, luau
    std::string body;
    char volatility{'v'};
    bool strict{false}, security_definer{false}, leakproof{false};
    char parallel{'u'};
    double cost{100}, rows{0};
    std::vector<std::string> config;        // SET name=value
    // LANGUAGE lua or luau: a function the routine runner calls.
    bool lua() const { return language == "lua" || language == "luau"; }
    // The input arguments' types, as the signature that names it.
    std::vector<type_oid> signature() const
    {
        std::vector<type_oid> out;
        for (const arg& a : args)
            if (a.mode == 'i' || a.mode == 'b' || a.mode == 'v')
                out.push_back(a.type.oid);
        return out;
    }
};
inline constexpr type_oid trigger_type_oid = 2279, void_type_oid = 2278;

// What a trigger's function is called with: the trigger, and its rows as values of the table's columns.
struct trigger_args
{
    std::string_view name, when, level, op, table, schema;
    std::span<const std::string> args, columns;
    std::span<const type_ref> types;
    bool has_new{false}, has_old{false};
    std::vector<datum> new_values, old_values;
    std::vector<bool> new_nulls, old_nulls;
};

// A statement a run in Lua asks its session for: sql.query's or sql.exec's text and parameters.
struct routine_ask
{
    std::string sql;
    std::vector<std::optional<std::string>> params;   // as text, nullopt for NULL
    bool rows{true};                                  // sql.query; sql.exec answers without them
    std::vector<type_oid> types;                      // the parameters' types where known, else inferred
};

// What the session answers a routine_ask with: the statement's columns, its rows as text, its tag and the rows it
// counts.
struct routine_answer
{
    std::vector<std::pair<std::string, type_oid>> columns;
    std::vector<std::vector<std::optional<std::string>>> rows;
    std::string tag;
    uint64_t count{0};
};

// A run that may stop to ask its session for a statement (DO, a procedure, an AFTER or statement trigger): its state
// lives in the runner, and dropping the handle ends it.
class routine_task
{
public:
    virtual ~routine_task() = default;
};

enum class routine_step : uint8_t { done, asks, failed };

// What runs the functions CREATE FUNCTION made in a language the engine does not run itself (LANGUAGE lua), handed
// to the engine by the runtime that opens it; without one they are refused.
class routine_runner
{
public:
    virtual ~routine_runner() = default;
    // The body compiled with the function's argument names: false with 42P13 and the compiler's words.
    virtual bool check(const function_desc& f, db_error& err) = 0;
    // One call, the arguments of the function's input types (cx.types), the result of its result type in cx.out.
    virtual bool call(const function_desc& f, eval_context& cx, std::span<const datum> args,
                      std::span<const bool> nulls, datum& out, bool& out_null, db_error& err) = 0;
    // A call in FROM: a set's rows, else its one row, each `cols` values (a table's fields by `names` where it names
    // them) flat in `values` and `out_nulls`, their bytes in cx.out.
    virtual bool call_rows(const function_desc& f, eval_context& cx, std::span<const datum> args,
                           std::span<const bool> nulls, std::span<const std::string> names,
                           std::span<const type_ref> cols, std::vector<datum>& values, std::vector<bool>& out_nulls,
                           db_error& err) = 0;
    // Its calls over the rows at[0..n) of a batch, as session_host::call_routine_batch; false where it has no such
    // form, and the session calls it row by row.
    virtual bool call_batch(const function_desc& f, eval_context& cx, std::span<const datum* const> args,
                            std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, datum* out,
                            uint64_t* out_nulls, size_t& done, db_error& err, bool& had)
    {
        (void)f, (void)cx, (void)args, (void)nulls, (void)at, (void)out, (void)out_nulls, (void)done, (void)err;
        had = false;
        return true;
    }
    // A trigger's function: `skip` when it drops the row, else the row it keeps in `row` and `nulls` (BEFORE ROW).
    virtual bool call_trigger(const function_desc& f, eval_context& cx, const trigger_args& t, std::vector<datum>& row,
                              std::vector<bool>& nulls, bool& skip, db_error& err) = 0;
    // A run that may ask: DO's block, a trigger's function whose result nobody reads, or a procedure with its
    // arguments (cx.types); null with the compiler's error.
    virtual std::unique_ptr<routine_task> start_block(std::string_view language, std::string_view code,
                                                      db_error& err) = 0;
    virtual std::unique_ptr<routine_task> start_trigger(const function_desc& f, eval_context& cx, const trigger_args& t,
                                                        db_error& err) = 0;
    virtual std::unique_ptr<routine_task> start_call(const function_desc& f, eval_context& cx,
                                                     std::span<const datum> args, std::span<const bool> nulls,
                                                     db_error& err) = 0;
    // The task run on, with the answer to what it asked (null at its start), until it ends or asks again in `ask`.
    virtual routine_step resume(routine_task& t, eval_context& cx, const routine_answer* answer, routine_ask& ask,
                                db_error& err) = 0;
    // A procedure's OUT and INOUT values from what its ended task returned: by `names` from a table, in their order,
    // or the one value itself.
    virtual bool results(routine_task& t, eval_context& cx, std::span<const std::string> names,
                         std::span<const type_ref> cols, std::vector<datum>& values, std::vector<bool>& nulls,
                         db_error& err) = 0;
};
// pg_language's row of plpgsql as Postgres 18 numbers it (its extension 13677, its handlers 13678-13680).
inline constexpr oid plpgsql_language_oid = 13681;
// pg_language's row of LANGUAGE lua.
inline constexpr oid lua_language_oid = 13700;
// pg_language's row of LANGUAGE luau, Lua with the compiler, the machine's files and, with --lua-ffi, ffi.
inline constexpr oid luau_language_oid = 13701;
// The func_info a call of `f` binds to: one per version of a function (its body, arguments and result), kept for
// the process so the plans that hold it never outlive it.
const func_info* routine_info(const function_desc& f);
// Postgres' polymorphic pseudo-types a function CREATE FUNCTION made may take: the any family (anyelement, anyarray,
// anynonarray, anyenum) bound to one type, the anycompatible family to the common type of its arguments.
bool polymorphic_any(type_oid t);
bool polymorphic_compatible(type_oid t);
// The concrete type `t` stands for in a call whose polymorphic parameters `params` took values of `actual` types
// (the any family's element and the anycompatible family's, each from the first argument that sets it); `t` itself
// when it is not polymorphic, 0 when the call does not decide it.
type_oid polymorphic_type(type_oid t, std::span<const type_oid> params, std::span<const type_oid> actual);

// An extension CREATE EXTENSION recorded (pg_extension): one of those built in, with the schema it was put in.
struct extension_desc
{
    oid id{0};
    std::string name, owner, version;
    oid schema{public_namespace};
};

// The extensions built in (plan 6.2), at the version Postgres 18 ships (btree_gist Postgres 19's), with pg_available_extensions' comment.
struct builtin_extension
{
    std::string_view name, version, comment;
};
inline constexpr builtin_extension builtin_extensions[] = {
    {"btree_gist", "1.9", "support for indexing common datatypes in GiST"},
    {"citext", "1.8", "data type for case-insensitive character strings"},
    {"pgcrypto", "1.3", "cryptographic functions"},
    {"plpgsql", "1.0", "PL/pgSQL procedural language"},
    {"uuid-ossp", "1.1", "generate universally unique identifiers (UUIDs)"},
    {"vector", "0.8.7", "vector data type and ivfflat and hnsw access methods"}};

// A publication (pg_publication) with its tables (pg_publication_rel: columns, row filter) and schemas
// (pg_publication_namespace), each with an OID of its own as Postgres gives them.
struct publication_desc
{
    oid id{0};
    std::string name, owner;
    bool all_tables{false}, all_sequences{false};
    bool insert{true}, update{true}, remove{true}, truncate{true};
    bool via_root{false};
    char generated{'n'};                    // publish_generated_columns: 'n' none, 's' stored
    struct table
    {
        oid id{0};
        oid relation{0};
        std::vector<int16_t> columns;       // empty: every column
        std::optional<std::string> where;   // the row filter as Postgres prints it
    };
    std::vector<table> tables;
    std::vector<std::pair<oid, oid>> schemas;   // (its OID, the schema's)
};

// The comments (COMMENT ON) and privileges (GRANT) of an object, for pg_description and the binder's checks.
struct comment_desc
{
    oid object{0};
    int16_t sub{0};                         // a column's attnum, 0 for the object itself
    std::string text;
};

// One aclitem of an object's ACL (db_acl.h's bits); an object with none has its kind's default ACL.
struct privilege_desc
{
    oid object{0};
    std::string grantee;                    // a role, or "" for PUBLIC
    std::string grantor;
    uint32_t rights{0};                     // Postgres' ACL bits: SELECT, INSERT, UPDATE, DELETE, TRUNCATE, ...
    uint32_t grant_options{0};              // the rights of them the grantee may grant on
    uint32_t order{0};                      // its place in the ACL as Postgres shows it, the owner's first
    bool by_grantee_key{false};             // read from a row keyed by its grantee alone, as before grantors kept apart
};

// A role CREATE ROLE made (pg_authid), with the roles that are members of it (pg_auth_members).
struct role_desc
{
    oid id{0};
    std::string name;
    bool superuser{false}, inherit{true}, createrole{false}, createdb{false}, login{false}, replication{false},
        bypassrls{false};
    int32_t connection_limit{-1};
    std::string password;                   // a SCRAM-SHA-256 verifier in Postgres' form, empty for none
    std::optional<std::string> valid_until; // as written, NULL for no end
    std::vector<std::string> config;        // ALTER ROLE ... SET: "name=value"
    struct member
    {
        std::string name;
        std::string grantor;
        bool admin{false}, inherit{true}, set{true};
    };
    std::vector<member> members;
};

// A database of the runtime, a row of socketley_global's catalog (plan 8.1): pg_database's columns we keep.
struct database_desc
{
    oid id{0};
    std::string name, owner;
    int32_t encoding{6};                    // UTF8, the one there is
    std::string collate{"C"}, ctype{"C"};
    bool is_template{false}, allow_connections{true};
    int32_t connection_limit{-1};
    uint32_t shard{0};                      // the shard that owns it, modulo the shards the runtime runs with (8.1)
    oid part_of{0};                         // a participant: the database whose partitions it holds, hidden from clients
};

// A partition's table in its participant, named by its oid, which a rename leaves alone.
inline std::string part_table(oid leaf)
{
    return "p" + std::to_string(leaf);
}
// The type a partition's column is stored as in its participant: a built-in type itself, any other as its text.
std::string part_type(type_ref t);
// A commit over several shards that committed (plan P3): its gid kept in the catalog tree, before every catalog kind,
// until its participants have committed, so one that restarts in doubt learns the outcome there.
std::string part_decision_key(std::string_view gid);
bool is_part_decision_key(std::string_view key);

// A participant database's name: the database it serves and its slot, never one a client names.
inline std::string participant_name(oid of, uint32_t slot)
{
    return "\x1f" + std::to_string(of) + "." + std::to_string(slot);
}

// template1 and template0 are rows alone, with no engine: a database made from them starts empty.
inline bool row_only(const database_desc& d)
{
    return d.id == 1 || d.id == 4;
}

// The descriptors of one catalog state, built once and shared by every statement that reads that state.
class catalog_view
{
public:
    uint64_t commit_ts() const { return m_commit_ts; }

    const schema_desc* schema(std::string_view name) const;
    const schema_desc* schema(oid id) const;
    const relation_desc* relation(oid id) const;
    const relation_desc* relation(oid schema, std::string_view name) const;
    // `name` by the search path, as Postgres resolves an unqualified name (pg_catalog first unless the path names it).
    const relation_desc* resolve(std::string_view name, const std::vector<std::string>& search_path) const;
    const relation_desc* by_tree(tree_id t) const;
    // The relation whose row type, or its array, `t` is; null for another type.
    const relation_desc* by_row_type(oid t) const;
    const enum_desc* enum_type(oid id) const;
    const enum_desc* enum_type(oid schema, std::string_view name) const;
    // A range type by any of its four OIDs, or by its name or its multirange's.
    const range_desc* range_type(oid id) const;
    const range_desc* range_type(oid schema, std::string_view name) const;
    const std::vector<range_desc>& ranges() const { return m_ranges; }
    const std::vector<operator_desc>& operators() const { return m_operators; }
    const operator_desc* operator_(oid id) const;
    const operator_desc* operator_(oid schema, std::string_view name, type_oid left, type_oid right) const;
    // Whether some operator CREATE OPERATOR made is named `name`, which the binder asks before it looks further.
    bool has_operator(std::string_view name) const;
    const std::vector<cast_desc>& casts() const { return m_casts; }
    // A base type or a shell by its OID or its array's, or by its name.
    const base_type_desc* base_type(oid id) const;
    const base_type_desc* base_type(oid schema, std::string_view name) const;
    const std::vector<base_type_desc>& base_types() const { return m_base_types; }
    const std::vector<opclass_desc>& opclasses() const { return m_opclasses; }
    const opclass_desc* opclass(oid id) const;
    const opclass_desc* opclass(oid schema, std::string_view name, std::string_view method) const;
    // The DEFAULT class of `type` for `method`; null for none.
    const opclass_desc* default_opclass(type_oid type, std::string_view method) const;
    const cast_desc* cast(type_oid source, type_oid target) const;
    const domain_desc* domain(oid id) const;
    const domain_desc* domain(oid schema, std::string_view name) const;
    const collation_desc* collation(oid id) const;
    const collation_desc* collation(oid schema, std::string_view name) const;
    const std::vector<collation_desc>& collations() const { return m_collations; }
    // A partitioned table's partitions, in the order they were made; none for another relation.
    std::vector<const relation_desc*> partitions(oid parent) const;
    // The relations whose foreign keys reference `id`, for the actions of a delete or an update of it.
    std::vector<const relation_desc*> referencing(oid id) const;
    std::vector<const comment_desc*> comments(oid object) const;
    const std::vector<comment_desc>& comments() const { return m_comments; }
    std::vector<const privilege_desc*> privileges(oid object) const;
    const std::vector<privilege_desc>& all_privileges() const { return m_privileges; }
    const table_stats* statistics(oid relation) const;
    const role_desc* role(std::string_view name) const;
    const role_desc* role(oid id) const;
    const std::vector<role_desc>& roles() const { return m_roles; }

    const std::vector<schema_desc>& schemas() const { return m_schemas; }
    const std::vector<std::shared_ptr<const relation_desc>>& relations() const { return m_relations; }
    const std::vector<enum_desc>& enums() const { return m_enums; }
    const std::vector<domain_desc>& domains() const { return m_domains; }
    const std::vector<function_desc>& functions() const { return m_functions; }
    const function_desc* function(oid id) const;
    const std::vector<extension_desc>& extensions() const { return m_extensions; }
    const extension_desc* extension(std::string_view name) const;
    const std::vector<publication_desc>& publications() const { return m_publications; }
    const publication_desc* publication(std::string_view name) const;
    // socketley_global's: the runtime's databases.
    const std::vector<database_desc>& databases() const { return m_databases; }
    const database_desc* database(std::string_view name) const;
    // socketley_global's: per database, how many of its objects each role owns or holds rights on (pg_shdepend's rows
    // of that database, counted), so a DROP ROLE elsewhere sees them.
    using role_refs = std::vector<std::pair<std::string, uint32_t>>;
    const role_refs* refs_of(oid database) const;
    oid next_oid() const { return m_next_oid; }

private:
    friend class catalog;
    uint64_t m_commit_ts{0};
    std::vector<schema_desc> m_schemas;
    std::vector<std::shared_ptr<const relation_desc>> m_relations;
    std::vector<enum_desc> m_enums;
    std::vector<range_desc> m_ranges;
    std::vector<operator_desc> m_operators;
    std::vector<cast_desc> m_casts;
    std::vector<base_type_desc> m_base_types;
    std::vector<opclass_desc> m_opclasses;
    std::vector<domain_desc> m_domains;
    std::vector<collation_desc> m_collations;
    std::vector<function_desc> m_functions;
    std::vector<extension_desc> m_extensions;
    std::vector<publication_desc> m_publications;
    std::vector<comment_desc> m_comments;
    std::vector<privilege_desc> m_privileges;
    std::vector<role_desc> m_roles;
    std::vector<database_desc> m_databases;
    std::unordered_map<oid, role_refs> m_refs;
    std::unordered_map<oid, table_stats> m_stats;
    std::unordered_map<oid, size_t> m_by_oid;
    std::unordered_map<tree_id, size_t> m_by_tree;
    std::unordered_map<oid, size_t> m_by_row_type;
    std::unordered_map<oid, std::vector<size_t>> m_partitions;
    oid m_next_oid{first_user_oid};
};

// What runs the functions of base types for this process (the runtime's LANGUAGE lua), set on the thread they run on.
void set_type_routines(routine_runner* r);
// Registers `v`'s base types and shells with db_types: their I/O over their functions, and the order of their default
// btree class (FUNCTION 1, or FUNCTION 99 for a key), all as `v` holds them.
void register_base_types(const catalog_view& v);

// Postgres' system catalogs and information_schema's views a client reads (pg_class, pg_attribute, columns ...),
// with Postgres' OIDs and columns; null for a name that is none.
std::shared_ptr<const relation_desc> system_relation(oid schema, std::string_view name);
std::shared_ptr<const relation_desc> system_relation(oid id);

// A change of the catalog as rows of the catalog tree, for a transaction's write set (db_txn).
struct catalog_change
{
    std::string key;
    std::optional<std::string> row;
};

// Whether `changes` write or delete an enum's row.
bool changes_enums(std::span<const catalog_change> changes);

// Reading and writing the catalog.  A view is built from the catalog tree at a snapshot and cached by its commit_ts;
// a DDL statement turns its new or changed descriptors into catalog_changes the transaction writes and, for its own
// later statements, a view of its own with them applied.
class catalog
{
public:
    explicit catalog(store& s) : m_store(s) {}

    // A new object's OID, not transactional (as in Postgres): one of the store's tree numbers past first_user_oid, so
    // a relation's OID and the number of the tree made with it can be one call.
    oid new_oid() { return first_user_oid + m_store.new_tree(); }
    static tree_id tree_of(oid id) { return id - first_user_oid; }

    // The view at `s`: `wait` with `ready` called while a page is read; `error` for rows that do not decode.
    step view_at(const snapshot& s, std::shared_ptr<const catalog_view>& out, std::function<void()> ready);
    // Why the last view_at was `error`: a row that does not decode (its kind and OID), or the tree that does not read.
    const std::string& error() const { return m_error; }

    // The rows a descriptor is kept as, written or deleted.
    static void put_schema(const schema_desc& d, std::vector<catalog_change>& out);
    static void put_relation(const relation_desc& d, std::vector<catalog_change>& out);
    static void drop_relation(const relation_desc& d, std::vector<catalog_change>& out);
    static void put_enum(const enum_desc& d, std::vector<catalog_change>& out);
    static void drop_enum(oid id, std::vector<catalog_change>& out);
    static void put_range(const range_desc& d, std::vector<catalog_change>& out);
    static void drop_range(oid id, std::vector<catalog_change>& out);
    static void put_operator(const operator_desc& d, std::vector<catalog_change>& out);
    static void drop_operator(oid id, std::vector<catalog_change>& out);
    static void put_cast(const cast_desc& d, std::vector<catalog_change>& out);
    static void drop_cast(oid id, std::vector<catalog_change>& out);
    static void put_base_type(const base_type_desc& d, std::vector<catalog_change>& out);
    static void drop_base_type(oid id, std::vector<catalog_change>& out);
    static void put_opclass(const opclass_desc& d, std::vector<catalog_change>& out);
    static void drop_opclass(oid id, std::vector<catalog_change>& out);
    static void put_domain(const domain_desc& d, std::vector<catalog_change>& out);
    static void drop_domain(oid id, std::vector<catalog_change>& out);
    static void put_collation(const collation_desc& d, std::vector<catalog_change>& out);
    static void drop_collation(oid id, std::vector<catalog_change>& out);
    static void put_function(const function_desc& d, std::vector<catalog_change>& out);
    static void drop_function(oid id, std::vector<catalog_change>& out);
    static void put_extension(const extension_desc& d, std::vector<catalog_change>& out);
    static void drop_extension(oid id, std::vector<catalog_change>& out);
    static void put_publication(const publication_desc& d, std::vector<catalog_change>& out);
    static void drop_publication(oid id, std::vector<catalog_change>& out);
    static void put_comment(const comment_desc& d, std::vector<catalog_change>& out);
    // A privilege row; one with no rights stays, as what makes an object's empty ACL differ from its default one.
    static void put_privilege(const privilege_desc& d, std::vector<catalog_change>& out);
    static void drop_privilege(const privilege_desc& d, std::vector<catalog_change>& out);
    static void put_role(const role_desc& d, std::vector<catalog_change>& out);
    static void drop_role(const role_desc& d, std::vector<catalog_change>& out);
    static void put_database(const database_desc& d, std::vector<catalog_change>& out);
    // Database `db`'s relations stored before row format 8 given a row type of the database's own, and the columns
    // and domains of that type moved with them: their 0x80000000 + 2 * id is the same in every database of the process.
    static void own_row_types(const catalog_view& v, oid db, std::vector<catalog_change>& out);
    static void drop_database(oid id, std::vector<catalog_change>& out);
    // Database `db`'s role counts in socketley_global; empty ones drop the row.
    static void put_refs(oid db, const catalog_view::role_refs& refs, std::vector<catalog_change>& out);
    // ANALYZE's figures of a relation; rows < 0 deletes them.
    static void put_statistics(oid relation, const table_stats& d, std::vector<catalog_change>& out);
    // A view of `base` with `changes` applied: what a transaction's later statements see of its own DDL.
    static std::shared_ptr<const catalog_view> with(const catalog_view& base, const std::vector<catalog_change>& changes);
    // socketley_global's rows of `v` (databases, roles, privileges, comments): what the other shards' copy is made of.
    static std::vector<catalog_change> global_rows(const catalog_view& v);

    // The objects every database has: pg_catalog, public, information_schema.
    static void initial(std::vector<catalog_change>& out);

private:
    std::string m_error;
    // One catalog row into `v`, or out of it for none; false for a row that does not decode.
    static bool apply_row(catalog_view& v, std::string_view key, const std::string* row);
    // The lookups rebuilt after rows changed.
    static void reindex(catalog_view& v);

    store& m_store;
    std::shared_ptr<const catalog_view> m_cached;
    // A view being read: its rows so far and the cursor reading them, kept over a wait.
    std::shared_ptr<catalog_view> m_building;
    std::unique_ptr<cursor> m_reading;
    uint64_t m_building_ts{0};
};

}   // namespace socketley::sql::db
