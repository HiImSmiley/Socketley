#pragma once
// The cumulative statistics Postgres' pg_stat_*_tables and pg_stat_*_indexes show, per table or index tree, counted
// since the process began, as Postgres' are after a start without a clean shutdown.
#include <cstdint>
#include <unordered_map>

#include "db_store.h"

namespace socketley::sql::db
{

struct rel_stats
{
    uint64_t seq_scan{0}, seq_tup_read{0};   // reads of the whole table (Seq Scan)
    uint64_t idx_scan{0};                     // reads by a key, of the table or through the index
    uint64_t idx_tup_read{0}, idx_tup_fetch{0};   // an index's entries read; the table rows its scans fetched
    uint64_t n_tup_ins{0}, n_tup_upd{0}, n_tup_del{0};
    uint64_t n_live_tup{0}, n_dead_tup{0}, n_mod_since_analyze{0}, n_ins_since_vacuum{0};
    uint64_t vacuum_count{0}, autovacuum_count{0}, analyze_count{0}, autoanalyze_count{0};
    double total_vacuum_ms{0}, total_autovacuum_ms{0}, total_analyze_ms{0}, total_autoanalyze_ms{0};
    // µs since 2000-01-01 UTC, as timestamptz holds it; 0 for never (NULL)
    int64_t last_seq_scan{0}, last_idx_scan{0}, last_vacuum{0}, last_autovacuum{0}, last_analyze{0},
        last_autoanalyze{0}, stats_reset{0};
};

// By tree; a node's address stays put and none is erased (tree numbers are never reused), so a plan may keep a pointer.
// Tables and indexes apart: a primary key's index is its table's tree.
using rel_stats_map = std::unordered_map<tree_id, rel_stats>;
struct rel_stats_maps
{
    rel_stats_map tables, indexes;
};

// A primary key lookup of tree `t` that found `found` rows; `at` keeps the two entries for the statement's next run.
inline void count_key_read(rel_stats_maps& m, rel_stats* (&at)[2], tree_id t, uint64_t found, int64_t ts)
{
    if (!at[0])
    {
        at[0] = &m.tables[t];
        at[1] = &m.indexes[t];
    }
    for (rel_stats* s : at)
    {
        ++s->idx_scan;
        s->last_idx_scan = ts;
        s->idx_tup_fetch += found;
    }
    at[1]->idx_tup_read += found;
}

}   // namespace socketley::sql::db
