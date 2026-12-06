#pragma once
// The planner (plan sqldb_P61 8.7.2): a bound query into db_exec's plan -- each relation's access path (its primary
// key or an index, with the key range WHERE gives, or a whole scan), the join order and method (an index lookup in a
// nested loop, a hash join, a merge join on sorted sides), aggregation by hash or by sort, windows, ORDER BY with
// LIMIT as top-n, set operations, CTEs and sublinks as subplans, and the changes with their target tables.  Its
// expressions are compiled to db_exec's programs.  Costs come from db_stats when ANALYZE has run, Postgres' default
// selectivities before.
#include <memory>
#include <string>

#include "db_bind.h"
#include "db_exec.h"

namespace socketley::sql::db
{

// Statistics other than the catalog's (a test's); absent, the planner reads the catalog's.
class stats_source
{
public:
    virtual ~stats_source() = default;
    virtual const table_stats* stats(oid relation) const = 0;
};

struct plan_error;

struct plan_options
{
    const stats_source* stats{nullptr};
    // The session's binding, for what the catalog keeps as text: defaults, checks, partial indexes' WHERE.
    const bind_context* bind{nullptr};
    const zone* time_zone{nullptr};
    // The prepared statement's generic plan: parameters are not looked at for the costs.
    bool generic{false};
    uint64_t work_mem{64u << 20};
    bool enable_hashjoin{true}, enable_mergejoin{true}, enable_nestloop{true}, enable_seqscan{true},
        enable_indexscan{true}, enable_sort{true}, enable_hashagg{true};
    // Parse's plan: a constant that does not compute goes here, left to the run, and the plan is made without it.
    plan_error* fold_error{nullptr};
};

struct plan_error
{
    std::string sqlstate, message;
    uint32_t position{0};
    std::string detail, hint, context;   // a constant's input error's own
    std::string internal_query;          // a PL/pgSQL expression the position counts in
};

// The plan of `q`; false with `err` (a constant that does not read, a feature not built).
bool make_plan(const query& q, const plan_options& o, plan& out, plan_error& err);

// The table a change to `r` goes to, as a plan's modify node holds it (CREATE INDEX fills its index entries so).
bool target_of(const relation_desc& r, const plan_options& o, target_table& out, plan_error& err);

// COPY r (columns) FROM STDIN: an insert over the rows the client sends, `where` (bound over r as range entry 0)
// filtering them; columns 0-based, the table's order.
bool make_copy_plan(const relation_desc& r, const std::vector<uint16_t>& columns, const copy_options& opts,
                    const bound::expr* where, const plan_options& o, plan& out, plan_error& err);

// The plan as EXPLAIN prints it, Postgres' text format (costs and rows; with `analyze` the actual figures the run
// left in the nodes).
enum class explain_format : uint8_t { text, json, xml, yaml, mysql };   // mysql: MySQL's table, by the MySQL front
// One line per node for text; the structured formats are one document, as EXPLAIN (FORMAT ...) gives them.
std::string explain(const plan& p, bool costs, bool analyze, explain_format f = explain_format::text);
// EXPLAIN's options; `summary` adds the planning and execution times, `timing` the actual times of each node.
struct explain_options
{
    bool costs{true}, analyze{false}, timing{true}, summary{false};
    double planning_ms{0}, execution_ms{0};
    explain_format format{explain_format::text};
    uint8_t disabled{0};   // plan::disabled, filled in by explain()
};
std::string explain(const plan& p, const explain_options& eo);

}   // namespace socketley::sql::db
