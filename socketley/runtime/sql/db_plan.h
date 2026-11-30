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

// What a table's statistics say, for the costs (db_stats fills it; absent: Postgres' defaults).
struct table_stats
{
    double rows{-1};                       // -1: never analyzed
    double pages{0};
    struct column
    {
        double null_frac{0};
        double distinct{-1};               // n_distinct as Postgres keeps it: < 0 a fraction of the rows
        std::vector<std::string> common;   // most common values, their text forms
        std::vector<double> common_freq;
        std::vector<std::string> bounds;   // the histogram's bounds over the rest
    };
    std::vector<column> columns;
};

class stats_source
{
public:
    virtual ~stats_source() = default;
    virtual const table_stats* stats(oid relation) const = 0;
};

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
};

struct plan_error
{
    std::string sqlstate, message;
    uint32_t position{0};
};

// The plan of `q`; false with `err` (a constant that does not read, a feature not built).
bool make_plan(const query& q, const plan_options& o, plan& out, plan_error& err);

// The plan as EXPLAIN prints it, Postgres' text format (costs and rows; with `analyze` the actual figures the run
// left in the nodes).
std::string explain(const plan& p, bool costs, bool analyze);

}   // namespace socketley::sql::db
