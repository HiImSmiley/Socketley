#pragma once
// ANALYZE (plan sqldb_P61 8.7.2): a table's rows counted, a sample kept, and per column the NULL share, the distinct
// values (HyperLogLog over every row), the most common values and a histogram over the rest, as pg_statistic keeps
// them; and the shares of a table's rows a condition leaves, which the planner's costs read from those figures.
#include <array>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include "db_catalog.h"
#include "db_store.h"
#include "db_types.h"

namespace socketley::sql::db
{

class txn;
class txn_cursor;

// As Postgres samples with default_statistics_target 100: 300 rows per target, 100 common values and buckets.
inline constexpr size_t stats_sample_rows = 30000;
inline constexpr size_t stats_target = 100;

// The distinct values of a column from the hashes of all of them: 2^14 registers, about 1 % off.
class distinct_counter
{
public:
    void add(uint64_t hash);
    double estimate() const;

private:
    std::array<uint8_t, 1u << 14> m_reg{};
};

// The figures of one table from each of its stored rows, given once.
class analyzer
{
public:
    explicit analyzer(std::shared_ptr<const relation_desc> r, uint64_t seed = 0x5ca1ab1e);
    // false for bytes that are no row of the table.
    bool add(std::string_view stored_row);
    table_stats finish(double pages) const;
    uint64_t rows() const { return m_rows; }

private:
    std::shared_ptr<const relation_desc> m_r;
    std::vector<type_ref> m_types;
    std::shared_ptr<const missing_values> m_missing;
    std::vector<uint16_t> m_all;
    uint64_t m_rows{0};
    std::vector<uint64_t> m_nulls;
    std::vector<distinct_counter> m_distinct;
    std::vector<std::string> m_sample;   // reservoir sampling (Algorithm R)
    std::mt19937_64 m_rng;
    arena m_arena;
    std::vector<datum> m_values;
    std::unique_ptr<bool[]> m_null_flags;
};

// ANALYZE of a table: its rows up to its last key at the start, at a newer snapshot every renew_rows rows so that a
// long run holds no old version the bound would have to end transactions for.
class analyze_run
{
public:
    static constexpr uint32_t renew_rows = 4096;
    // `own`: the transaction ANALYZE runs in changed the table, so its rows are read as that transaction sees them.
    analyze_run(store& st, std::shared_ptr<const relation_desc> r, std::shared_ptr<txn> own = nullptr);
    ~analyze_run();
    // row: done, result() holds the figures; wait: `ready` runs when a page is read, then run() again; error: a row
    // that does not decode.
    step run(std::function<void()> ready);
    const table_stats& result() const { return m_result; }

private:
    store& m_store;
    snapshot m_snap;
    std::shared_ptr<const relation_desc> m_r;
    analyzer m_an;
    std::unique_ptr<cursor> m_cur;
    std::shared_ptr<txn> m_own;
    std::unique_ptr<txn_cursor> m_own_cur;
    std::optional<std::string> m_end;   // the table's last key when the run began
    std::string m_after;      // the last key read, where the scan goes on at the next snapshot
    bool m_skip{false};       // the scan begins at m_after, which was counted already
    uint32_t m_since{0};
    uint64_t m_bytes{0};
    table_stats m_result;
};

// The positive count of a column's distinct values.
double distinct_values(const table_stats& s, uint16_t column);
// The share of rows where `column` = `value` (its text form); none: a value the plan does not know (a parameter).
double eq_share(const table_stats& s, uint16_t column, type_ref t, const std::optional<std::string>& value,
                const zone* tz = nullptr);
// The share of rows where `column` is past `lo` and before `hi` (none: open), as the histogram and the common values
// say.
double range_share(const table_stats& s, uint16_t column, type_ref t, const std::optional<std::string>& lo,
                   bool lo_inclusive, const std::optional<std::string>& hi, bool hi_inclusive, const zone* tz = nullptr);

}   // namespace socketley::sql::db
