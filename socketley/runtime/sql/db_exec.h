#pragma once
// The execution side of a sql database (plan sqldb_P61 8.7.3, 8.7.4): the physical plan the planner hands over, the
// bytecode its expressions are written in, the batches of up to 256 rows its operators pass up, and the statement
// driver that runs a plan in the loop -- until it ends, waits for a page or a lock, or spends its 2 ms budget, then
// parks and goes on when called back.  The planner builds these structures (db_plan); this file and db_exec.cpp run
// them.
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "db_slice.h"
#include "db_catalog.h"
#include "db_copy.h"
#include "db_gin.h"
#include "db_exclude.h"
#include "db_hnsw.h"
#include "db_relstats.h"
#include "db_locks.h"
#include "db_store.h"
#include "db_txn.h"
#include "db_types.h"

namespace socketley
{
class file_io;
}

namespace socketley::sql::db
{

class partition_router;

inline constexpr uint16_t batch_rows = 256;

// ── batches ─────────────────────────────────────────────────────────────────

// One column of a batch: its values, and which of them are NULL.
struct column
{
    // The values stay as they are: a column is filled before it is read, so 4 KB are not zeroed per column made.
    column() noexcept {}
    type_ref type;
    datum values[batch_rows];
    uint64_t nulls[batch_rows / 64]{};   // bit i set: row i is NULL
    // The row a row-free value that only row-free steps read sits in alone; `spread` for a column filled row by row.
    static constexpr uint16_t spread = UINT16_MAX;
    uint16_t lone{spread};
    bool null(uint16_t i) const { return (nulls[i >> 6] >> (i & 63)) & 1; }
    void set_null(uint16_t i, bool n)
    {
        if (n)
            nulls[i >> 6] |= uint64_t{1} << (i & 63);
        else
            nulls[i >> 6] &= ~(uint64_t{1} << (i & 63));
    }
};

// Up to 256 rows of an operator's output, column by column; bytes and numerics point into `values`.
struct batch
{
    uint16_t rows{0};
    std::vector<column> cols;
    arena values;
    batch() = default;
    batch(batch&&) = default;
    batch& operator=(batch&&) = default;
    ~batch();
    void reset(size_t ncols);
};

// Column vectors of batches and evaluators that ended, kept within the thread for the next statement's: a column's
// 4 KB is then neither allocated nor zeroed again.  take_columns gives `n` columns, give_columns keeps `v`'s.
std::vector<column> take_columns(size_t n);
void give_columns(std::vector<column>& v);

// ── expressions ─────────────────────────────────────────────────────────────

// A register of a program: a column of the batch it runs over.
using reg = uint16_t;
constexpr reg no_bound = UINT16_MAX;   // a subscript's bound left out, as in a[:2]

enum class opcode : uint8_t
{
    // loading
    column,        // r[a] = input column b
    outer,         // r[a] = the outer row's column b (the inner side of a nested loop, a correlated subplan)
    param,         // r[a] = parameter b ($n, 0-based)
    constant,      // r[a] = constant b of the program
    // the call of a resolved function or cast, over `args`; a strict one gives NULL for any NULL argument
    call,          // r[a] = func(args...)
    cast,          // r[a] = cast(r[b]) to `type`, then held to its typmod
    // typed fast paths the binder may pick instead of `call`: the comparisons' `type` is their operands' (the result is
    // bool), the arithmetic's both the operands' and the result's
    eq, ne, lt, le, gt, ge,
    add, sub, mul, div, mod, neg,
    // logic with SQL's three values
    and_, or_, not_,
    is_null, is_not_null, is_true, is_not_true, is_false, is_not_false, is_unknown, is_not_unknown,
    is_distinct, is_not_distinct,
    // rows a later step may not see: the mask stack (CASE, AND, OR, COALESCE evaluate a branch only where it counts,
    // so 1/x under WHEN x <> 0 never divides by zero)
    mask_true,     // push: rows where r[a] is true
    mask_not_true, // push: rows where r[a] is false or NULL
    mask_null,     // push: rows where r[a] is NULL
    mask_pop,
    choose,        // r[a] = rows of the top mask take r[b], others keep r[a] (CASE's branches merged)
    copy,          // r[a] = r[b]
    // the rest Postgres' expression nodes need
    like, ilike, similar,                 // r[a] = r[b] LIKE r[c] (escape in d, or none)
    in_list,                              // r[a] = r[b] = ANY (args...) by `func`, or with d 1 <> ALL (NOT IN)
    any_op, all_op,                       // r[a] = r[b] op ANY/ALL (array r[c]), op in `func`
    array_build,                          // r[a] = ARRAY[args...] of `type`
    row_build,                            // r[a] = ROW(args...), a record with fields `names`
    subscript,                            // r[a] = r[b][r[c]]; c = UINT32_MAX: args bound pairs, d the slice mask
    subplan_exists, subplan_scalar, subplan_any, subplan_array,   // subplan b of the root, args as its outer row
    row_compare,                          // (args) op (args), for row constructors
    current_setting,                      // a GUC by name, for current_setting() and SHOW
    domain_check,                         // r[a] = r[b], held to the domain rule c of the program (CoerceToDomain)
    field_domains,                        // r[a] = r[b], a record whose fields are held to the call's domain rules
    record_field,                         // r[a] = field c of the record in r[b] (FieldSelect)
};

struct instruction
{
    opcode op{opcode::copy};
    bool once{false};                     // reads only what no row changes: one row computes it, the batch copies it
    bool spread{true};                    // once: its value copied to the batch's rows, false where only once steps read it
    reg a{0};
    // subplans: d's bit 0 ALL, bit 1 run again per row, bits 8 up the stack Postgres spends on the level (pg_depth)
    uint32_t b{0}, c{0}, d{0};
    const resolved* func{nullptr};        // call, any_op, all_op
    const cast_info* cast{nullptr};       // cast
    type_ref type;                        // the result's type
    std::vector<reg> args;                // call, in_list, array_build, row_build, row_compare, subplans
    std::vector<std::string> names;       // row_build
    // call: the program's domain rules the function checks the values it builds by, `b` its result's domain
    uint32_t domains_from{0}, domains_to{0};
    uint32_t coll{0};                     // call and the comparisons: the input collation, 0 for the default
};

struct domain_program;

// The stack a Postgres backend spends per nested level, in 2^-24 of max_stack_depth (2 MB), measured on Postgres 19's
// deepest sumto, psum, (SELECT ...) and FROM calls: 54001 comes at the depth it comes there.
namespace pg_depth
{
constexpr uint32_t budget = 1u << 24, query = 5780, sql_call = 2443, pl_call = 23383, in_from = 511;
}

// A compiled expression: its constants, its registers' types, its steps, and the register that holds the result.
struct program
{
    program() = default;
    // A copy takes its constants' bytes into its own arena, so it outlives the original.
    program(const program& o);
    program& operator=(const program& o);
    program(program&&) = default;
    program& operator=(program&&) = default;

    std::vector<type_ref> regs;
    std::vector<std::pair<datum, bool>> constants;   // value, is NULL
    arena constant_values;
    std::vector<instruction> code;
    reg result{0};
    type_ref type;
    bool volatile_{false};                // random(), nextval() ...: not folded, not cached
    std::vector<std::shared_ptr<const domain_program>> domains;   // domain_check's rules
};

// A domain's constraints as domain_check runs them: each CHECK a program over a batch whose column 0 is the value.
struct domain_program
{
    type_oid id{0};
    std::string name;
    bool not_null{false};
    bool elements{false};                 // the value is an array of the domain: each element is checked
    uint32_t position{0};                 // the error's place in the statement, for a string literal's
    type_ref base;
    std::vector<std::pair<std::string, program>> checks;
    std::shared_ptr<const domain_program> each;   // a domain AS d[]: d's, held by each element after these checks
};

// A program that reads no row, parameter, subplan or setting and calls only immutable functions (no cast through a
// date or time type, which reads TimeZone and DateStyle), run once: its value, its bytes in `a`. False for any other
// program, and for one that fails, whose error is left to the run (Postgres' eval_const_expressions).  True: `p` is
// now the one constant.
bool fold_constant(program& p, const zone* tz, db_error* err = nullptr);

// A program over parameters that needs no statement around it: no input column, subplan, setting, domain rule or
// volatile, aggregate, window or set-returning call (Postgres' exec_simple_check_plan).
bool simple_program(const program& p);
// A simple_program's evaluation, its statement state and registers made once for every call after.
class simple_evaluator
{
public:
    simple_evaluator();
    ~simple_evaluator();
    simple_evaluator(const simple_evaluator&) = delete;
    simple_evaluator& operator=(const simple_evaluator&) = delete;
    // `p` over `params` ($1 ...) in context `cx` (its `out` takes the value's bytes): false with `err` when it fails,
    // cx.deadline_us bounding it.
    bool eval(const program& p, std::span<const std::pair<datum, bool>> params, const eval_context& cx, datum& out,
              bool& null, db_error& err);

private:
    struct state;
    std::unique_ptr<state> m;
};

// A simple program over one row with no batch around it: its registers on the stack, each step's function called
// directly, the typed operators resolved once.  make() gives none for a step only the batch evaluator runs.
class scalar_program
{
public:
    static constexpr size_t max_regs = 48;
    static std::unique_ptr<scalar_program> make(const program& p);
    // `params` are what param steps read, `outer` what outer steps read; the value's bytes go to `cx.out`.
    bool run(std::span<const std::pair<datum, bool>> params, const std::vector<datum>* outer_values,
             const std::vector<bool>* outer_nulls, eval_context& cx, datum& out, bool& null, db_error& err) const;

private:
    // A built-in integer operator over two registers, run inline: its kind, the operands' and the result's widths.
    struct int_step
    {
        enum class kind : uint8_t { none, add, sub, mul, eq, ne, lt, le, gt, ge };
        kind k{kind::none};
        uint8_t wa{0}, wb{0}, wt{0};
        uint16_t ra{0}, rb{0};
    };
    const program* m_p{nullptr};
    std::vector<resolved> m_ops;                  // the typed arithmetic's operator, by step
    std::vector<std::vector<type_oid>> m_types;   // a call's argument types, by step
    std::vector<int_step> m_ints;                 // by step
};

// Marks `once` on each step of a call, cast or typed operator whose inputs are constants, parameters, the outer row or
// other such steps, and whose function is not volatile: stable `'...'::timestamptz + :m * interval` in a scan.
void mark_row_free(program& p);

// ── plans ───────────────────────────────────────────────────────────────────

enum class node_kind : uint8_t
{
    scan, index_scan, function_scan, values, project, filter, nested_loop, hash_join, merge_join, hash_agg,
    sort_agg, sort, top_n, limit, append, set_op, lock_rows, insert, update, delete_, window, materialize,
    cte_scan, result, recursive_union, worktable_scan, system_scan, copy_source, zip, unique, gin_scan, gin_index,
    routine, vector_scan,
};

struct node
{
    node_kind kind;
    std::vector<type_ref> out;            // the columns it gives
    double rows{0};                       // the planner's estimate, for EXPLAIN
    double cost{0};
    uint16_t width{0};                    // the planner's bytes per row, for EXPLAIN
    std::string label;                    // EXPLAIN's text after the node's name ("on t", "using t_pkey on t")
    std::vector<std::string> details;     // EXPLAIN's lines under it ("Filter: (a > 5)", "Hash Cond: ...")
    // what the run did, for EXPLAIN ANALYZE: the rows over all loops, the loops, the time inside and to the first batch
    mutable uint64_t actual_rows{0}, loops{0};
    mutable double actual_ms{0}, actual_first_ms{0};
    mutable uint64_t removed{0};          // rows its Filter took out
    // A MySQL UPDATE's input: the rows read before the last filtered batch, and where its kept rows were read.
    mutable bool track_reads{false};
    mutable uint64_t read_base{0}, read{0};
    mutable std::vector<uint16_t> read_at;
    std::vector<std::unique_ptr<node>> children;
    explicit node(node_kind k) : kind(k) {}
    virtual ~node() = default;
};
using node_ptr = std::unique_ptr<node>;

// A range of a tree's keys: each bound a key built at open from programs over the parameters and the outer row.
// A bound of fewer columns than the key stands for every key it is a prefix of; a column that is NULL leaves no rows.
struct key_bound
{
    std::vector<program> columns;         // the first columns of the key, encoded with db_keys
    bool inclusive{true};
};
// Bound columns that take one of several values (IN, = ANY, a row IN): each probe of the scan takes one of its tuples.
struct key_list
{
    uint16_t at{0};                          // the first bound column it gives (a bound's program there is empty)
    std::vector<std::vector<program>> rows;  // IN's items: per tuple its values in the key's column order
    std::optional<program> array;            // = ANY (array): each element one key of one column
};
struct key_range
{
    std::optional<key_bound> lower, upper;   // none: from the start / to the end
    std::vector<bool> desc;                  // per bound column: encoded descending, as the tree's key is
    std::vector<key_list> lists;             // the scan probes each combination of their keys, in the tree's order
    uint16_t prefix{0};                      // with lists: the bound columns that are equalities, lists among them
};

// A table read by its primary key: the range, the columns decoded (indexes into the table's columns), the filter
// applied to each batch, and (FOR UPDATE ...) the lock each row takes.
// A `columns` entry for a table without a primary key: its hidden 64-bit row id (int8), the key UPDATE and DELETE use.
inline constexpr uint16_t hidden_row_id = UINT16_MAX;
// A column nothing reads, given as NULL by an index-only scan whose entry does not hold it.
inline constexpr uint16_t absent_column = UINT16_MAX - 1;

struct scan_node final : node
{
    tree_id tree{0};
    std::vector<type_ref> table_columns;  // the stored row's columns, to decode it
    std::shared_ptr<const missing_values> missing;   // what rows stored before an ADD COLUMN read for it
    std::vector<uint16_t> columns;        // which of them it gives, in this order; hidden_row_id the row's key
    key_range range;
    bool reverse{false};
    bool point{false};                    // the range is one whole primary key, read by a lookup, not a cursor
    std::optional<program> filter;
    std::vector<bool> unread;             // per given column: nothing reads it, so it stays NULL undecoded
    uint32_t yield_at{0};                 // the rows a LIMIT above takes: a batch goes up once it has them
    // A partition held on another shard (plan P3): its participant's slot + 1 (0: here), its table there, each
    // column's quoted name, and the primary key's columns its rows come ordered by, as a read by the key expects.
    uint32_t remote{0};
    std::string remote_table;
    std::vector<std::string> remote_names, remote_order;
    scan_node() : node(node_kind::scan) {}
};

// A secondary index read, then (unless the index holds every column asked for) the table row by its primary key.
struct index_scan_node final : node
{
    tree_id index{0}, table{0};
    std::vector<type_ref> index_columns;  // the entry's columns, then the primary key's (the row id without one)
    std::vector<type_ref> table_columns;
    std::shared_ptr<const missing_values> missing;
    std::vector<uint16_t> columns;        // of the table row (hidden_row_id too), or of the entry when index_only
    bool index_only{false};
    bool key_only{false};                 // the index's own columns hold all it reads: Postgres' Index Only Scan
    key_range range;
    bool reverse{false};
    std::optional<program> filter;
    std::vector<bool> unread;             // per given column of the table row: as scan_node's, MySQL's EXPLAIN reads it too
    uint32_t yield_at{0};                 // as scan_node's
    index_scan_node() : node(node_kind::index_scan) {}
};

// pgvector's Index Scan with Order By over an hnsw index: the graph's nearest table keys to `query` (with the
// transaction's own entries of the index), each row read as the transaction sees it, given nearest first by `order`
// (the ORDER BY's distance on the row), then `filter`.  hnsw.ef_search rows at most, more with hnsw.iterative_scan.
struct vector_scan_node final : node
{
    tree_id index{0}, table{0};
    std::vector<type_ref> table_columns;
    std::shared_ptr<const missing_values> missing;
    std::vector<uint16_t> columns;        // of the table row, hidden_row_id its key
    vec::opclass cls;
    std::vector<std::string> options;     // the index's WITH, for a graph built at the first read
    program query;                        // the value the rows are nearest to, over no row
    program order;                        // the distance, over a row as `columns` give it
    std::optional<program> filter;
    uint32_t yield_at{0};                 // as scan_node's
    // A GiST index's KNN read instead (point_ops, box_ops): its part's class and place, the column it keys.
    bool gist{false};
    gin::opclass gist_cls{};
    uint8_t part{0};
    uint16_t column{0};
    vector_scan_node() : node(node_kind::vector_scan) {}
};

// A GIN index read (Postgres' Bitmap Heap Scan): each condition's items looked up in its index, their table keys
// intersected or united, the rows read in table key order and checked by `filter`, which holds the conditions again.
// The conditions of one arm meet in one leapfrog over every index they read (BitmapAnd); arms are united (BitmapOr).
struct gin_scan_node final : node
{
    tree_id table{0};
    struct condition
    {
        tree_id index{0};
        uint8_t part{0};
        gin::opclass cls{};
        std::string op;
        type_oid type{0};
        program value;
        bool spans{false};   // the index's entries carry their range's span (gist::entry_span)
    };
    std::vector<condition> conds;
    std::vector<uint16_t> arm_end;   // where each arm's conditions end in `conds`; empty for one arm
    // A BitmapOr's arm read from a B-tree's range instead of by conditions: an index's entries or the table's keys.
    struct tree_read
    {
        tree_id tree{0};
        bool index{false};
        key_range range;
    };
    std::vector<std::optional<tree_read>> arm_trees;   // per arm; none for an arm of conditions
    std::vector<type_ref> table_columns;
    std::shared_ptr<const missing_values> missing;
    std::vector<uint16_t> columns;
    std::optional<program> filter;
    gin_scan_node() : node(node_kind::gin_scan) {}
};
// Its one child, which EXPLAIN shows as the Bitmap Index Scan, or as a BitmapAnd/BitmapOr over one such per index or
// arm; the scan above counts its rows into them.
struct gin_index_node final : node
{
    enum class combine : uint8_t { none, and_, or_ } how{combine::none};
    gin_index_node() : node(node_kind::gin_index) {}
};

// A set-returning function in FROM (generate_series, unnest, json_each ...), WITH ORDINALITY as a last column.
struct function_scan_node final : node
{
    const func_info* func{nullptr};
    std::vector<program> args;
    bool ordinality{false};
    std::vector<std::string> record_names;   // a record function's columns by name (json_to_record's keys)
    bool expand_row{false};                  // the function's one value is a record, its fields the columns
    std::vector<std::shared_ptr<const domain_program>> domains;   // json_populate_recordset's, as a call's
    type_oid result_domain{0};
    // A LANGUAGE sql or plpgsql call: its value over the outer row is the row, or with `elements` its array the rows.
    std::optional<program> value;
    bool elements{false};
    function_scan_node() : node(node_kind::function_scan) {}
};

// Its children read in step, one row of each per row out, a child past its end giving NULLs, until all have ended:
// ROWS FROM of several functions, and the set-returning functions of a select list (Postgres' ProjectSet).
struct zip_node final : node
{
    bool ordinality{false};
    bool project_set{false};              // EXPLAIN's name: ProjectSet, else Function Scan
    zip_node() : node(node_kind::zip) {}
};

struct values_node final : node
{
    std::vector<std::vector<program>> rows;
    values_node() : node(node_kind::values) {}
};

struct project_node final : node
{
    std::vector<program> exprs;           // over the child's columns
    project_node() : node(node_kind::project) {}
};

struct filter_node final : node
{
    program predicate;
    filter_node() : node(node_kind::filter) {}
};

enum class join_type : uint8_t { inner, left, right, full, semi, anti };

// For each outer row the inner child runs again with that row, then the loop's own outer row, as its `outer`.
struct nested_loop_node final : node
{
    join_type type{join_type::inner};
    std::optional<program> on;            // over the outer and inner columns: outer first, then inner
    bool inner_reads_left{true};          // false: the inner child was planned against the loop's own outer row alone
    nested_loop_node() : node(node_kind::nested_loop) {}
};

// The right child built into a table by its keys, the left probing it; `extra` the rest of the ON clause.
struct hash_join_node final : node
{
    join_type type{join_type::inner};
    std::vector<program> left_keys, right_keys;
    std::optional<program> extra;
    bool null_aware{false};               // NOT IN's anti join: a NULL key on the right means no row
    std::vector<bool> unread;             // per given column: nothing reads it, so it is not written
    hash_join_node() : node(node_kind::hash_join) {}
};

// Both children come sorted on their keys.
struct merge_join_node final : node
{
    join_type type{join_type::inner};
    std::vector<program> left_keys, right_keys;
    std::vector<bool> desc;
    std::optional<program> extra;
    merge_join_node() : node(node_kind::merge_join) {}
};

struct agg_call
{
    const func_info* func{nullptr};
    std::vector<program> args;            // over the child's columns
    bool distinct{false};
    std::optional<program> filter;        // FILTER (WHERE ...)
    std::vector<program> order;           // ORDER BY inside the call (string_agg, array_agg)
    std::vector<bool> order_desc;
    std::vector<bool> order_nulls_first;
    type_ref result;
};

// The groups' keys, then the aggregates' results; no keys is one group (and one row even of no input).
struct aggregate_node final : node
{
    std::vector<program> keys;
    std::vector<agg_call> aggs;
    // Grouping sets, each the keys it holds; a row joins a group of each, its other keys NULL and set_keys[set]'s
    // numbers appended as further keys.  Empty: the keys are one set.
    std::vector<std::vector<uint16_t>> grouping_sets;
    std::vector<std::vector<int32_t>> set_keys;
    bool groups_counted{false};   // rows is the key columns' distinct values, no guess for an expression or a set
    explicit aggregate_node(node_kind k) : node(k) {}    // hash_agg or sort_agg (input sorted on the keys)
};

struct sort_key
{
    program expr;
    bool desc{false};
    bool nulls_first{false};
};

// sort; top_n keeps the first `count` rows of the order only (ORDER BY ... LIMIT n).
struct sort_node final : node
{
    std::vector<sort_key> keys;
    std::optional<program> count;         // top_n
    std::optional<program> offset;        // top_n under OFFSET: the rows skipped are among those it keeps
    // EXPLAIN ANALYZE's "Sort Method" of the last run: a top-n that dropped rows, all rows in memory, or spilled runs
    enum class method : uint8_t { none, top_n, quicksort, external_merge };
    mutable method used{method::none};
    mutable uint64_t space_kb{0};         // the most it held in memory, or what it wrote to disk
    explicit sort_node(node_kind k) : node(k) {}
};

// DISTINCT ON over rows sorted by its keys first: the first row of each run of rows equal on `on`.
struct unique_node final : node
{
    std::vector<sort_key> on;
    unique_node() : node(node_kind::unique) {}
};

struct limit_node final : node
{
    std::optional<program> count, offset;   // count NULL means all
    bool with_ties{false};
    std::vector<sort_key> ties_on;
    limit_node() : node(node_kind::limit) {}
};

// A window's frame, as OVER (... ROWS|RANGE|GROUPS BETWEEN ... EXCLUDE ...) gives it.
struct frame_edge
{
    enum class kind : uint8_t { unbounded_preceding, preceding, current_row, following, unbounded_following } k{
        kind::current_row};
    std::optional<program> offset;        // preceding and following: rows, groups, or the range's distance
};
struct window_spec
{
    std::vector<program> partition;
    std::vector<sort_key> order;
    enum class mode : uint8_t { range, rows, groups } frame_mode{mode::range};
    frame_edge start{frame_edge::kind::unbounded_preceding, std::nullopt}, end{frame_edge::kind::current_row, std::nullopt};
    enum class exclude : uint8_t { none, current_row, group, ties } excl{exclude::none};
};
// A window function (row_number, rank, lag, first_value ...) or an aggregate over a window.
struct window_call
{
    const func_info* func{nullptr};
    std::vector<program> args;
    std::optional<program> filter;
    uint16_t window{0};                   // index into window_node::windows
    uint8_t nulls{0};                     // as bound::window's
    type_ref result;
};
// The child's rows, sorted by the planner on each window's partition and order, then one column per call.
struct window_node final : node
{
    std::vector<window_spec> windows;
    std::vector<window_call> calls;
    window_node() : node(node_kind::window) {}
};

// A child computed once into batches that spill to temp_dir past work_mem, then read as often as asked: a CTE used
// more than once, MATERIALIZED, or holding DML.
struct materialize_node final : node
{
    materialize_node() : node(node_kind::materialize) {}
};
// The rows of a materialize_node of plan.subplans, read from the start.
struct cte_scan_node final : node
{
    uint32_t subplan{0};
    bool correlated{false};   // its query reads an outer row: run again over each one, not kept for the statement
    cte_scan_node() : node(node_kind::cte_scan) {}
};

// WITH RECURSIVE: the first child's rows, then the second child run again over the rows the last round gave (its
// worktable_scan of the same id), until a round gives none; without `all` a row seen before is not given again.
struct recursive_union_node final : node
{
    bool all{false};
    uint32_t id{0};
    recursive_union_node() : node(node_kind::recursive_union) {}
};
// COPY ... FROM STDIN's rows for the insert above it: read from the CopyData the session hands the statement
// (statement_run::copy_data), each field by its column's input function and typmod (`out`).  Without `columns`
// given every column of the table in order; the insert's `columns` say where they go.
struct copy_source_node final : node
{
    copy_options options;
    std::vector<bool> force_not_null, force_null;   // per column of `out`
    std::vector<std::string> names;               // the columns, for HEADER MATCH and the messages
    std::string relation;
    std::optional<program> where;                 // COPY FROM ... WHERE, over the row
    std::vector<std::optional<program>> defaults; // DEFAULT 'x': per column of `out`, none for NULL
    std::vector<std::string> domain_not_null;     // per column of `out`: its NOT NULL domain, whose input refuses NULL
    // A domain's CHECK over a column of `out` (its value at column 0), held as its input function holds it.
    struct domain_check
    {
        uint16_t column;
        std::string domain, name;
        program expr;
    };
    std::vector<domain_check> domain_checks;
    copy_source_node() : node(node_kind::copy_source) {}
};

// A system catalog's rows, as the session makes them from the statement's catalog (session_host::system_rows), each
// read by its column's input function.
struct system_scan_node final : node
{
    uint32_t relation{0};
    system_scan_node() : node(node_kind::system_scan) {}
};

// The rows the last round of recursive_union `id` gave.
struct worktable_scan_node final : node
{
    uint32_t id{0};
    worktable_scan_node() : node(node_kind::worktable_scan) {}
};

// UNION ALL of its children; set_op the rest of the set operations.
struct append_node final : node
{
    // A partitioned table's leaves pruned once the parameters are known (Postgres' initial run-time pruning): the key's
    // conditions on them, and each child's leaf among the router's.
    struct by_param
    {
        uint16_t column{0};                 // of the partitioned table
        char op{'='};                       // '=', '<', 'l' (<=), '>', 'g' (>=)
        uint32_t param{0};                  // its index among the parameters
    };
    std::shared_ptr<const partition_router> router;
    std::vector<by_param> by_params;
    std::vector<type_ref> key_types;        // the partitioned table's columns
    std::vector<uint32_t> leaf_of;          // per child
    append_node() : node(node_kind::append) {}
};
struct set_op_node final : node
{
    enum class op_kind : uint8_t { union_, intersect, except } op{op_kind::union_};
    bool all{false};
    set_op_node() : node(node_kind::set_op) {}
};

// SELECT ... FOR UPDATE/SHARE: each row of the child locked by its table and key columns; READ COMMITTED's newer row
// is tested against `recheck` again, and a row gone or skipped leaves the output.
struct lock_rows_node final : node
{
    struct target
    {
        tree_id tree;
        std::vector<uint16_t> key_columns;   // of the child's output
        std::vector<type_ref> key_types;
        std::vector<uint16_t> row_columns;   // where the table's columns sit in the output, to put the newer row
        std::vector<type_ref> table_columns;
        std::shared_ptr<const missing_values> missing;
    };
    std::vector<target> targets;
    row_mode mode{row_mode::update};
    lock_wait wait{lock_wait::block};
    std::optional<program> recheck;
    // The rows a LIMIT above takes at most: given as soon as that many are kept, so the rest is not locked unless
    // asked for, as Postgres' LockRows is pulled a row at a time (0: no bound).
    uint64_t budget{0};
    lock_rows_node() : node(node_kind::lock_rows) {}
};

// The table a change goes to: its trees, columns, defaults, constraints and indexes, as the binder found them in
// db_catalog.
struct target_table
{
    tree_id tree{0};
    tree_id rowid_state{0};                           // without a primary key: where its row ids come from
    std::vector<type_ref> columns;
    std::shared_ptr<const missing_values> missing;   // what rows stored before an ADD COLUMN read for it
    std::vector<uint16_t> key;                        // the primary key's columns
    std::vector<bool> key_desc;
    struct index
    {
        tree_id tree;
        std::vector<uint16_t> columns;
        std::vector<bool> desc;
        bool unique;
        bool nulls_not_distinct;
        std::optional<program> where;               // a partial index
        std::string name;
        bool deferrable{false}, initially_deferred{false};   // its UNIQUE or EXCLUDE constraint's
        std::vector<gin::opclass> gin;              // a GIN index: each part's class (empty for a B+-tree's)
        std::shared_ptr<const exclusion_spec> exclude;   // the EXCLUDE constraint it holds
        bool vector{false};                         // hnsw or ivfflat: one entry per row under its table key
    };
    std::vector<index> indexes;
    // An index's expression (lower(email)): its value is the row's slot columns.size() + its place here.
    struct expression
    {
        program p;
        type_ref type;
    };
    std::vector<expression> exprs;
    std::vector<type_ref> slot_types;                 // the columns', then the expressions'
    std::vector<std::string> slot_names;              // likewise, an expression's text for the messages
    struct check
    {
        program expr;
        std::string name;
        std::string domain;                           // a domain's CHECK over its column, named in the message
        std::string column;                           // and that column
        std::string view;                             // a view's WITH CHECK OPTION, named in the message
        // Row security's: the policy named in the message (empty for the permissive ones together), and on which
        // rows it runs, 1 a row inserted or updated, 2 the row ON CONFLICT DO UPDATE makes.
        bool rls{false};
        std::string policy;
        uint8_t paths{3};
        // A partition's bound over the row ON CONFLICT DO UPDATE makes: a row that would leave it is refused.
        bool stays{false};
        // A partition's bound over a row written into it by name, refused as Postgres' ExecPartitionCheck does.
        bool partition{false};
    };
    std::vector<check> checks;
    std::vector<std::string> domain_not_null;         // per column, its domain's name when the domain is NOT NULL
    // A stored generated column and its expression over the new row, run before the checks.
    std::vector<std::pair<uint16_t, program>> generated;
    // MySQL's ON UPDATE CURRENT_TIMESTAMP: a column an UPDATE does not assign, set when it changes the row.
    std::vector<std::pair<uint16_t, program>> on_update;
    // The row filters of the publications that name the table (CREATE PUBLICATION ... WHERE): each publication's
    // OID and its condition over a row, run on a change's rows for the replication slots.
    std::vector<std::pair<oid, program>> row_filters;
    bool full_identity{false};                        // REPLICA IDENTITY FULL: a slot sends every update's old row
    std::vector<bool> not_null;
    std::vector<bool> dropped;                        // a dropped column, left out of a failing row's text
    std::vector<std::string> names;                   // the columns', for the messages
    std::string relation;
    // A partition held on another shard (plan P3): its participant's slot + 1 (0: here), its table there, and per
    // column its quoted name and the type it is stored as there (empty for a dropped one).
    uint32_t remote{0};
    std::string remote_table;
    std::vector<std::string> remote_names, remote_types;

    // This table's foreign keys: a new or changed row's columns must be found in the referenced unique key (23503),
    // at the statement's end, or at commit when deferred.
    struct foreign_key
    {
        std::string name;
        std::vector<uint16_t> columns;                // of this table, in the referenced key's order
        tree_id ref_tree{0};                          // the referenced table's tree, or its unique index's
        bool ref_primary{true};                       // ref_tree is the table's own (its primary key)
        std::vector<type_ref> ref_types;              // the referenced key's columns
        std::vector<bool> ref_desc;
        bool match_full{false};                       // MATCH FULL: all columns NULL or none
        bool deferrable{false}, initially_deferred{false};
        std::string ref_relation;
        // A partitioned referenced table: the key is looked up in the leaf the router names for it.
        std::shared_ptr<const partition_router> ref_router;
        std::vector<uint16_t> ref_at;                 // each key column's column in the referenced table
        std::vector<std::pair<tree_id, bool>> ref_leaves;   // per leaf: ref_tree and ref_primary there
    };
    std::vector<foreign_key> foreign_keys;
    // The foreign keys of other tables that reference this one: what a delete, or an update of the referenced key,
    // does to their rows.
    struct referencing
    {
        std::string name;
        std::vector<uint16_t> key;                    // this table's referenced columns
        std::shared_ptr<target_table> child;          // the referencing table, for its follow-on changes
        std::vector<uint16_t> child_columns;          // its foreign key's columns, in `key`'s order
        tree_id child_index{0};                       // an index of the child over those columns, 0 for a scan
        std::vector<type_ref> child_index_columns;    // that index's entry, then the child's primary key
        fk_action on_delete{fk_action::no_action}, on_update{fk_action::no_action};
        std::vector<uint16_t> set_columns;            // ON DELETE SET NULL (a): the columns it sets, empty for all
        std::vector<std::pair<uint16_t, program>> defaults;   // SET DEFAULT: the key columns' defaults
        bool deferrable{false}, initially_deferred{false};
        std::string child_relation;                   // the referencing table as messages name it (a partitioned one)
        bool cloned{false};                           // through a key referencing a table this one is a partition of
        std::vector<std::pair<oid, std::string>> levels;   // cloned: the key's name at each table it references above
    };
    std::vector<referencing> referenced_by;
};

// A trigger function's step compiled for a change to run it per row (BEFORE ROW): programs over the trigger's frame,
// which the run gives as the parameters $1 ... (NEW's columns, OLD's, TG_*, FOUND, the declared variables).
struct pl_step
{
    enum class kind : uint8_t { assign, if_, return_new, return_old, return_null, raise, assert_, perform, into,
                                return_value, return_next, return_query, block, loop, while_, for_int, for_rows,
                                foreach_, exit_, continue_ } k{kind::assign};
    uint32_t slot{0};                     // assign: the frame's slot it sets; for_int, foreach_: the loop variable's
    // assign: the value; if_, assert_: unused; perform: the rows' count; return_value: a function's result;
    // return_next: a row of a set; return_query: the array of a query's rows
    program value;
    std::vector<std::pair<program, std::vector<pl_step>>> branches;   // if_: condition, steps
    std::vector<pl_step> otherwise;
    // raise: its level, the SQLSTATE of its condition, its format's arguments and USING's options; assert_: the
    // condition in `branches[0].first` and the message in `args`.
    std::string level, sqlstate;
    std::optional<std::string> format;
    std::vector<program> args;
    std::vector<std::pair<std::string, program>> options;
    // into: each target's slot with the value its query gives, then FOUND's, and with STRICT the rows' count (to 2)
    std::vector<std::pair<uint32_t, program>> into;
    // block and the loops: the steps inside and the label; exit_, continue_: the label named (empty: the innermost
    // loop) and WHEN's condition in `cond`; while_: its condition in `cond`. for_int: the lower bound in `value`, the
    // upper and BY in `args`; for_rows: the rows as an array of records in `value`, each field to `slots` in order;
    // foreach_: the array in `value`, its elements (`slice` 0) or slices to `slot`.
    std::vector<pl_step> body;
    std::string label;
    std::optional<program> cond;
    std::vector<uint32_t> slots;
    bool reverse{false};
    int slice{0};
    std::optional<program> found, strict_count;
    // What an error's CONTEXT names it by: its line, PL/pgSQL's word for it, and the query a SQL statement ran.
    uint32_t line{0};
    std::string_view what;
    std::string query;
    std::string folds;   // the line naming an expression whose constant part fails, as Postgres plans it
};

// A PL/pgSQL body compiled over a frame: its steps, the frame's types, the declared variables' first slot (FOUND is
// the slot before it) and their initial values.
struct pl_body
{
    std::vector<pl_step> body;
    std::vector<type_ref> frame;
    uint32_t vars_first{0};
    std::vector<std::optional<program>> var_init;
    std::vector<bool> var_not_null;
    std::vector<std::string> var_names;
    std::string label;                    // CONTEXT's name of the function, f(integer)
    uint32_t line{0};                     // its outer block's line
    std::string init_folds;               // pl_step::folds of the first initial value with one
    // A set-returning function's: its RETURN NEXT and RETURN QUERY rows are `elem` values, its result their array.
    bool set{false};
    type_ref elem{};
};

// A trigger as a change runs it; a BEFORE ROW one's body reads its frame as the statement's parameters.
struct row_trigger : pl_body
{
    oid id{0}, function{0}, relation{0};
    std::string name, function_name;
    uint16_t type{0};                     // tgtype bits (db_catalog.h's trigger_*)
    bool on_update{true};                 // an UPDATE OF trigger that the statement's SET reaches
    std::vector<std::string> args;
    std::optional<program> when;          // over the frame
    // The plan's subplans its programs call, read again for each row, whose frame differs.
    uint32_t subplans_from{0}, subplans_to{0};
    // TG_TABLE_NAME, TG_TABLE_SCHEMA
    std::string table, schema;
    // A BEFORE ROW trigger's LANGUAGE lua function, which the session's host runs with the row by column names.
    const function_desc* lua{nullptr};
    std::vector<std::string> columns;
};

// What an AFTER trigger's call carries to the session, which runs its function once the statement ends: the trigger
// and its table, the operation, and the rows as text (none for a statement-level one).
struct trigger_event
{
    oid function{0}, relation{0};
    std::string name;
    uint16_t type{0};
    char op{'I'};                         // I, U, D, T
    std::vector<std::string> args;
    std::vector<std::optional<std::string>> new_row, old_row;
};

// A PL/pgSQL function's call (a sublink's subplan): the child gives its frame (the arguments, FOUND, the variables),
// the body runs over it as its outer row, and the one row given holds the result, kept in the frame's last slot.
struct routine_node final : node
{
    pl_body pl;
    const routine_node* same{nullptr};    // a call inside the function's own body, which runs that body's `pl`
    std::string name;                     // for 2F005's message
    routine_node() : node(node_kind::routine) {}
};

// insert: the child's rows (VALUES or a query) are the new rows' `columns`, the rest take `defaults`.  update: the
// child gives the old rows (their key columns at `key_from`) and `set` computes the new values.  delete: the child
// gives the rows' keys.  RETURNING over the new (old for delete) row.
struct modify_node final : node
{
    target_table table;
    std::vector<uint16_t> columns;        // insert: which table column each child column fills
    std::vector<std::optional<program>> defaults;   // per table column, for those not given
    std::vector<std::pair<uint16_t, program>> set;  // update: a table column and its new value over the child's row
    std::vector<uint16_t> key_from;       // update, delete: the child columns of the primary key
    std::vector<uint16_t> row_from;       // update: the child columns of the whole old row, in table order
    std::optional<program> recheck;       // update, delete under READ COMMITTED: the WHERE on a newer row
    struct conflict
    {
        std::vector<int> indexes;         // the arbiters: indexes of `table`, -1 for the primary key
        std::vector<std::vector<program>> guards;   // per arbiter, what must be true of the parameters for it to count
        bool do_update{false};
        bool do_select{false};
        std::optional<row_mode> lock;     // DO SELECT FOR ...: the lock on the existing row it returns
        std::vector<std::pair<uint16_t, program>> set;   // over the existing row, then EXCLUDED's columns
        std::optional<program> where;
        // Row security's UPDATE (and SELECT) USING over the existing row, before SET: a row it hides is an error.
        std::vector<target_table::check> existing;
    };
    std::optional<conflict> on_conflict;
    // EXPLAIN ANALYZE of ON CONFLICT: the rows inserted and those that met an existing row ("Conflicting Tuples").
    mutable uint64_t inserted{0}, conflicting{0};
    std::vector<program> returning;
    // UPDATE ... FROM or DELETE ... USING whose RETURNING reads another table: it runs over the row, then the child's.
    bool returning_joined{false};
    // UPDATE of a leaf: RETURNING per leaf a row may move to, by its oid, when it reads tableoid.
    std::vector<std::pair<oid, std::vector<program>>> returning_moved;
    // COPY's: an empty table it fills may be loaded from the bottom under a lock that keeps other writers out.
    bool copy{false};
    std::vector<row_trigger> before_row, after_row;   // in the order of their names
    // INSERT into a partitioned table: its child gives every column of the table, each row goes to the leaf the
    // router names, as a row of that leaf's columns (per leaf, its column per table column, -1 none), whose own
    // insert writes it.
    std::vector<std::unique_ptr<modify_node>> leaves;
    std::shared_ptr<const partition_router> router;
    std::vector<program> key_exprs;   // the router's expressions over the table's row, their values after its columns
    std::optional<program> bound;     // a routed table that is itself a partition: the rows its bound takes
    std::vector<std::vector<int16_t>> leaf_maps;
    // UPDATE of a leaf whose SET reaches the partition key: a row the router sends to another leaf leaves this one and
    // is inserted by `move`, the table's routed insert; `move_map` is this leaf's column per table column.
    std::shared_ptr<const modify_node> move;
    std::vector<int16_t> move_map;
    int move_leaf{-1};
    explicit modify_node(node_kind k) : node(k) {}   // insert, update or delete_
};

// The root: the statement's result columns, its subplans (sublinks the programs call by index), and its parameters'
// types.
// The tables a statement's foreign key actions change, each planned once; they may reference each other in a cycle
// (a self-referencing table), which is cut when the plan goes.
struct fk_target_set
{
    std::vector<std::shared_ptr<target_table>> all;
    fk_target_set() = default;
    fk_target_set(fk_target_set&&) = default;
    fk_target_set& operator=(fk_target_set&&) = default;
    ~fk_target_set()
    {
        for (const auto& t : all)
            t->referenced_by.clear();
    }
};

struct plan
{
    node_ptr root;
    std::vector<std::string> names;
    std::vector<type_ref> types;
    std::vector<node_ptr> subplans;
    std::vector<uint32_t> first;          // the subplans of WITH's changes, run to their end before the root
    std::vector<uint32_t> after;          // and those nothing reads, run after it
    fk_target_set fk_targets;
    std::vector<type_ref> params;
    std::string tag;                      // the command tag's word: SELECT, INSERT, UPDATE, DELETE
    bool mysql{false};                    // planned for a MySQL session: an unchanged row is not written
    bool writes{false};                   // changes a table that is not temporary (in WITH too)
    bool writes_temp{false};              // changes a temporary table
    std::string unpopulated;              // a materialized view it reads that has no rows yet: 55000 when run
    // The participants (plan P3) its scans read, by slot: the statement takes their snapshots before its own.
    std::vector<uint32_t> part_slots;
    std::vector<uint32_t> part_reads;   // of them, those a scan reads
    // The enable_* switches that were off when it was made (bits as db_plan.cpp's disabled_bit), for EXPLAIN.
    uint8_t disabled{0};
    // Statement-level triggers of its changes: the session runs the first before the statement, the second after it.
    std::vector<trigger_event> before_statement, after_statement;
};

// The bytes every statement of the process spilled to temp files so far (metrics, EXPLAIN ANALYZE).
uint64_t spill_bytes_written();
// The ranges of splits this process ran for other shards, and those whose rows other shards sent it.
uint64_t ranges_run_for_others();
uint64_t ranges_run_elsewhere();
// The statements this process cut into ranges: a scan the planner expected large and that read more than a few leaves.
uint64_t splits_run();
// The ranges sent to another shard that it did not run, run here instead (no mirror ready, another plan, ...).
uint64_t ranges_refused();
// Why the last of them was not run there, as the other shard said it.
const std::string& ranges_refused_why();
// Whether a run of `p` may cut a scan the planner expects at least `min_rows` rows of into ranges: a plan that writes
// nothing, with an aggregate or a top-n over one scan.  The session asks the other shards for no other plan.
bool plan_splits(const plan& p, bool analyze, double min_rows);

// ── index entries ───────────────────────────────────────────────────────────

// A secondary index's entry for a table row, as db_exec writes and reads it and as CREATE INDEX builds it: the key is
// the index's columns (in their directions) then the table's key; the row is the table key's length (a varint) and
// bytes, then the index's columns and the primary key's columns (the int8 row id without one) as a stored row.
void index_entry(const target_table::index& ix, std::span<const type_ref> table_types, std::span<const datum> row,
                 std::span<const bool> nulls, std::span<const uint16_t> key_columns, std::string_view table_key,
                 std::string& key, std::string& entry);
// A GIN index's keys for a table row (db_gin.h), sorted, each with the table key after it; the entry is the table
// key's length and bytes, then for an EXCLUDE's index the parts' values (db_exclude.h), whose composite key it gets too.
void gin_entries(const target_table::index& ix, std::span<const type_ref> table_types, std::span<const datum> row,
                 std::span<const bool> nulls, std::string_view table_key, std::vector<std::string>& keys,
                 std::string& entry);
// The index's columns alone, as a unique index checks them (txn::check_unique's prefix).
std::string unique_prefix(const target_table::index& ix, std::span<const type_ref> table_types, std::span<const datum> row,
                          std::span<const bool> nulls);

// A stored row's entry in index `x` of `t`, its expressions and partial predicate run as a change runs them (CREATE
// INDEX over existing rows): `takes` false when the predicate leaves the row out, `unique` whether a unique index
// checks it (no NULL, or NULLS NOT DISTINCT), `prefix` what it checks.  False with `err` when an expression fails.
bool stored_index_entry(const target_table& t, size_t x, std::string_view table_key, std::string_view row,
                        eval_context cx, std::shared_ptr<txn> tx, bool& takes, bool& unique, std::string& prefix,
                        std::string& key, std::string& entry, db_error& err,
                        std::vector<std::string>* gin_keys = nullptr);
// "Key (cols)=(values) <tail>" of index `x` over a stored row, for CREATE UNIQUE INDEX's duplicate.
std::string stored_key_detail(const target_table& t, size_t x, std::string_view table_key, std::string_view row,
                              eval_context cx, std::shared_ptr<txn> tx, const std::string& tail);

// ── running ─────────────────────────────────────────────────────────────────

// Where a statement's rows go: the columns once, then each batch, then the end with the row count for the tag.
class sink
{
public:
    virtual ~sink() = default;
    virtual void columns(const std::vector<std::string>& names, const std::vector<type_ref>& types) = 0;
    // The batch is taken either way; false: the client does not read now, so the statement parks until the
    // function given to when_writable is called.
    virtual bool rows(const batch& b) = 0;
    virtual void when_writable(std::function<void()> resume) = 0;
};

struct exec_options
{
    uint64_t budget_us{turn_budget_us};   // the turn's share before a statement parks
    uint64_t work_mem{64u << 20};         // a sort, hash or aggregate past it spills, or ends with 53200
    uint64_t hash_mem{0};                 // a hash aggregate's instead: work_mem times hash_mem_multiplier
    std::string temp_dir;                 // where it spills
    std::function<uint64_t()> now_us;     // the clock of the budget and of statement_timeout
    uint64_t deadline_us{0};              // statement_timeout: 57014 past it, 0 for none
    std::function<void(std::function<void()>)> later;   // runs a parked statement again on a later loop turn
    socketley::file_io* io{nullptr};      // the spill files' reads and writes on the ring; none: plain calls
    bool analyze{false};                  // EXPLAIN ANALYZE: each node counts its rows, loops and time
    uint32_t split{0};                    // a read-only plan's largest scan cut into up to this many key ranges, 0: none
    // The hnsw graphs (null on a mirror, which asks its owner's through `owner_graphs`) and pgvector's settings.
    vec::hnsw_registry* vectors{nullptr};
    vec::remote_graphs* owner_graphs{nullptr};
    uint32_t ef_search{40};
    uint8_t iterative_scan{0};            // 0 off, 1 relaxed_order, 2 strict_order
    uint64_t max_scan_tuples{20000};
    rel_stats_maps* stats{nullptr};       // pg_stat's counters the scans add to; none: not counted
    double split_rows{0};                 // only a scan the planner expects at least this many rows of
    // A split's ranges past the first run on other shards: `run` answers a range's rows of the split's top (named by its
    // preorder index and the plan's print) as encode_row strings behind a u32 length each, or false when no shard took
    // it, and the range then runs here; `cancel` ends the ranges still running elsewhere.
    struct remote_ranges
    {
        std::function<void(uint32_t top, uint64_t print, std::string lo, std::string hi,
                           std::function<void(bool ok, std::string rows)> done)> run;
        std::function<void()> cancel;
    };
    std::shared_ptr<remote_ranges> remote;
    // A range of another shard's split: only the split's top runs, over [lo, hi) of its scan.
    struct fragment_range
    {
        uint32_t top{0};
        uint64_t print{0};
        std::string lo, hi;
    };
    std::optional<fragment_range> fragment;
};

// A plan's shape as a fragment checks it (node kinds and scanned trees in preorder), and `top`'s preorder index.
uint64_t plan_print(const node& root, const node* top, uint32_t& index);
// A split's top rows as a fragment sends them back, and as split_op reads them.
void put_rows(const batch& b, std::string& out);
bool get_rows(std::string_view in, const std::vector<type_ref>& types, batch& b, size_t& at);

// A statement being run: start() runs it as far as it goes in this turn; `done` runs once, with the row count or the
// error, after the transaction's state for it is set (an error aborts it as db_txn says).
class statement_run
{
public:
    statement_run(const plan& p, txn& t, std::vector<std::pair<datum, bool>> params, eval_context cx,
                  exec_options o, sink& out);
    ~statement_run();
    void start(std::function<void(db_error, uint64_t rows)> done);
    // Ends it at its next step with 57014 (a cancel request).
    void cancel(bool deadline = false);
    // COPY FROM STDIN: the bytes of a CopyData, the end of the data (CopyDone), or the client's failure (CopyFail,
    // which ends the statement with 57014 "COPY from stdin failed: <message>").
    void copy_data(std::string_view bytes);
    void copy_done();
    void copy_fail(std::string message);
    // The COPY data handed over and not yet taken has reached its room; `drained` is called once it was taken.
    bool copy_full() const;
    void on_copy_drained(std::function<void()> drained);
    // The AFTER ROW triggers' calls its changes queued, in their order, taken once it ended.
    std::vector<trigger_event> take_events();
    // MySQL's affected rows: inserted and deleted ones, updated ones only when changed, an ON DUPLICATE KEY UPDATE's 2.
    uint64_t changed() const;

private:
    struct state;
    std::unique_ptr<state> m;
};

// ── point reads ─────────────────────────────────────────────────────────────

// A SELECT of plain columns WHERE the whole primary key = $n (plan sqldb_P61 4.5): one lookup in the table's tree,
// without operators, batches or the statement's driver.
inline constexpr size_t point_key_columns = 32;
struct point_read
{
    tree_id tree{0};
    std::vector<type_ref> key_types;
    bool key_desc[point_key_columns]{};
    std::vector<uint32_t> key_params;     // the parameter each key column is
    std::vector<type_ref> table_columns;
    std::shared_ptr<const missing_values> missing;
    std::vector<uint16_t> stored;         // the table columns decoded
    std::vector<uint16_t> pick;           // per output column, its place in `stored`
    std::vector<type_ref> types;          // the output columns'
    mutable rel_stats* counted[2]{};      // its table's and key's pg_stat entries, once counted
};
// The point read plan `p` is, or null for any other plan.
std::unique_ptr<point_read> point_read_of(const plan& p);
enum class point_step : uint8_t { row, none, wait, error };
// The row the parameters' key names as `t` sees it within a statement begun: each output column's text, or NULL.  wait:
// its page is not in memory, so nothing was read.
point_step run_point_read(const point_read& r, txn& t, std::span<const std::pair<datum, bool>> params, const zone* tz,
                          std::vector<std::string>& text, std::vector<bool>& null, db_error& err);

// An UPDATE WHERE the whole primary key = $n whose SET reads the row and the parameters alone and leaves the key,
// indexed, foreign and referenced columns as they are, a point read FOR UPDATE/SHARE that waits on no lock, or an
// INSERT of VALUES rows (plan sqldb_P61 4.5): the rows read, locked, made and written without operators or the
// statement's driver.  A table with triggers, checks, row security, generated or ON UPDATE columns, publication row
// filters, foreign keys or (INSERT) a unique or partial index goes the executor's way, as does a volatile value.
struct point_write
{
    point_read read;                      // the key; FOR UPDATE: the columns given
    const plan* p{nullptr};
    const modify_node* update{nullptr};   // UPDATE's node
    const modify_node* insert{nullptr};   // INSERT's node
    const values_node* values{nullptr};   // INSERT: its rows
    const project_node* shape{nullptr};   // INSERT: the projection over them, or null
    std::vector<uint16_t> child_columns;  // UPDATE: the table column of each column its program read
    row_mode mode{row_mode::update};
    table_mode lock{table_mode::row_exclusive};
    tree_id table{0};                     // the table it locks
    // Once run: the rows changed, inserted or locked, and FOR UPDATE's row.
    uint64_t count{0};
    std::vector<std::string> text;
    std::vector<bool> null;
    struct scratch;
    std::unique_ptr<scratch> s;           // the run's environment and rows, kept for the next run
    point_write();
    ~point_write();
};
// The point write plan `p` is, or null for any other plan.
std::unique_ptr<point_write> point_write_of(const plan& p);
// `done` once, maybe from a later turn: row (`count` rows changed, inserted or locked), none, error, or wait when the
// executor must run the statement instead (a lock held by another, a newer version of the row, a page not in memory, a
// row id not reserved yet), with nothing done but a row lock the executor takes too.
void run_point_write(point_write& w, txn& t, std::span<const std::pair<datum, bool>> params, eval_context cx,
                     std::function<void(point_step, db_error)> done);
// The point reads and writes this process ran without the executor (metrics).
uint64_t point_statements_run();

}   // namespace socketley::sql::db
