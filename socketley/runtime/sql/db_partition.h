#pragma once
// Partitioned tables (plan sqldb_P61 P3): a partition's bound as order-preserving keys, the checks a new bound passes
// against its siblings', the text Postgres shows for bounds and keys, and the router that names the partition a row
// goes to -- range by binary search over the lower bounds, list by its values, hash by Postgres' own row hash.
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "db_catalog.h"
#include "db_types.h"

namespace socketley::sql::db
{

// A bound value's place in a range: MINVALUE, a value (its key after the tag), MAXVALUE; NULL has none.
std::string range_part_key(type_ref t, const partition_bound::value& v, const zone* tz);
// A row's key column as a range or list bound compares it: tag and key, as range_part_key makes a value's.
void row_part_key(type_ref t, const datum& d, std::string& out);

// Postgres' extended hash of a key column's value under HASH_PARTITION_SEED; false for a type it does not hash here.
bool partition_hash(type_ref t, const datum& d, uint64_t& out);
// Whether `t` can be a hash partition key here.
bool hashable_for_partitions(type_ref t);

// relpartbound as pg_get_expr shows it: FOR VALUES FROM (1) TO (10), IN ('a', NULL), WITH (modulus 4, remainder 0),
// DEFAULT.
std::string bound_text(const relation_desc& parent, const partition_bound& b);
// pg_get_partkeydef's: RANGE (a, b).
std::string partition_key_text(const relation_desc& parent);

// " COLLATE <name>" as ruleutils writes it, empty for no collation or one not known.
std::string collate_clause(uint32_t coll);

// A partition's constraint as SQL over the key's columns (get_qual_from_partbound): the rows bound `b` takes, never
// NULL; a DEFAULT bound's is what none of the other partitions (all but `self`) take.
std::string bound_condition(const catalog_view& cat, const relation_desc& parent, const partition_bound& b, oid self);

// pg_get_partition_constraintdef's text: its ancestors' constraints then its own, as get_qual_from_partbound builds and
// ruleutils prints them; nullopt for a relation that is not a partition.
std::optional<std::string> partition_constraint_def(const catalog_view& cat, const relation_desc& rel);

// satisfies_hash_partition: whether the key values (text, NULL for none) hash to `remainder` under `modulus` as the
// router hashes a row of `parent`; false with `err` for a value that does not read as its key column's type.
bool satisfies_hash(const relation_desc& parent, uint32_t modulus, uint32_t remainder,
                    std::span<const std::optional<std::string>> values, const zone* tz, bool& out, db_error& err);

// Whether `b` may join `parent`'s partitions (all but `self`): "" when it may, else the partition it overlaps (its
// name) or why it is empty; `code` the SQLSTATE, `detail` Postgres' DETAIL.
bool bound_fits(const catalog_view& cat, const relation_desc& parent, const partition_bound& b, oid self,
                const std::string& name, const zone* tz, std::string& code, std::string& message, std::string& detail);

// The leaf partitions of a partitioned table, and which one a row goes to.  Built once per plan from the catalog.
class partition_router
{
public:
    // `parent` partitioned; its key and every level below resolved by name to the parent's columns.
    static std::shared_ptr<const partition_router> build(const catalog_view& cat, const relation_desc& parent,
                                                         const zone* tz);
    // The leaves, each a table with its column per parent column (attnum - 1 in the leaf, -1 for none).
    struct leaf
    {
        std::shared_ptr<const relation_desc> rel;
        std::vector<int16_t> from_parent;   // per parent column index: the leaf's column index
    };
    const std::vector<leaf>& leaves() const { return m_leaves; }
    // The key's expressions of every level, over the parent's columns: a row routed carries their values after its
    // columns, the i-th at the parent's column count + i.
    struct key_expression
    {
        std::string sql;
        type_ref type;
    };
    const std::vector<key_expression>& expressions() const { return m_exprs; }
    struct level;
    // The leaf a row of the parent's columns goes to, or -1 (no partition takes it; `failed` the level that did not).
    int route(std::span<const datum> row, std::span<const bool> nulls, const level** failed = nullptr) const;
    const relation_desc& parent() const { return *m_parent; }

    // What a query's conditions say of the parent's columns: per column an equal value, or a lower and upper limit
    // as row_part_key makes them (empty for none).
    struct limits
    {
        std::vector<bool> eq_known;
        std::vector<datum> eq;
        std::vector<std::string> lo, hi;
        std::vector<bool> lo_incl, hi_incl;
        explicit limits(size_t n) : eq_known(n), eq(n), lo(n), hi(n), lo_incl(n), hi_incl(n) {}
    };
    // Which leaves rows meeting `l` can be in (Postgres' partition pruning at plan time).
    std::vector<bool> prune(const limits& l) const;
    // Whether a condition on parent column `column` compared in collation `coll` may prune: every key part over the
    // column compares in that collation (Postgres' PartCollMatchesExprColl).
    bool prunes_in(size_t column, uint32_t coll) const;

    const level& top() const { return *m_top; }

private:
    std::shared_ptr<const relation_desc> m_parent;
    std::vector<leaf> m_leaves;
    std::vector<key_expression> m_exprs;
    std::shared_ptr<level> m_top;
};

// One partitioned table's partitions, as the router walks them.
struct partition_router::level
{
    const relation_desc* rel{nullptr};
    char strategy{'r'};
    std::vector<uint16_t> key;          // the key's columns as indexes of the TOP parent's columns (past them: expressions)
    std::vector<type_ref> key_types;
    std::vector<uint16_t> reads;        // the TOP parent's columns its key's expressions read
    struct part
    {
        const relation_desc* rel{nullptr};
        partition_bound bound;
        std::string lower, upper;       // range: the bound's keys
        std::string lower1, upper1;     // range: their first key column's part
        bool upper1_open{true};         // the first column never reaches upper1 (one column, or MINVALUE after it)
        int leaf{-1};                   // a table: its index in leaves()
        std::unique_ptr<level> sub;     // a partitioned partition
    };
    std::vector<part> parts;            // range: by lower bound; else as made
    int default_part{-1};
    std::unordered_map<std::string, int> list;   // list: a value's key -> part
    int null_part{-1};                  // list: the part that takes NULL
    std::unordered_map<uint64_t, std::unordered_map<uint64_t, int>> hash;   // modulus -> remainder -> part
};

}   // namespace socketley::sql::db
