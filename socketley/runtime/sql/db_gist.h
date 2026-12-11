#pragma once
// GiST indexes (plan sqlext_P58 6.4) on the GIN pattern: per value one key in the index's B+-tree, the cell of a
// hierarchical grid that holds it (a range's bounds on a line, a box's corners in the plane, a point's Z-order code),
// so a search reads a few key ranges per level and the rows they find are rechecked.  btree_gist's classes key a
// scalar by its column encoding, for EXCLUDE's `=`.
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "db_gin.h"

namespace socketley::sql::db::gist
{

// The class of an index part of type `t`: the one `named`, else the type's default; the scalar classes only with
// btree_gist created.  False with Postgres' refusal in `sqlstate`/`message`.
bool class_for(const std::string& named, type_oid t, const std::string& type_name, bool btree_gist,
               gin::opclass& out, std::string& sqlstate, std::string& message);
uint32_t class_oid(gin::opclass c, type_oid t);
std::string class_name(gin::opclass c, type_oid t);
inline bool is_gist(gin::opclass c) { return c >= gin::opclass::range_ops; }

void value_items(gin::opclass c, uint8_t part, type_oid t, const datum& v, std::vector<std::string>& out);
// A non-empty range's or multirange's span of positions, appended to its index entry so a scan drops the far rows of a
// cell without reading them; nothing for an empty one.
void entry_span(type_oid t, const datum& v, std::string& out);
// Whether an index of these parts' classes gets entry_span's span in its entries (an EXCLUDE's carries its values).
inline bool spans_in_entry(std::span<const gin::opclass> c)
{
    return c.size() == 1 && (c[0] == gin::opclass::range_ops || c[0] == gin::opclass::multirange_ops);
}
// Whether an entry's span (its values, as entry_span wrote them; none in an entry written before) can meet the search's.
bool span_meets(const gin::search& q, std::string_view values);
bool operator_serves(gin::opclass c, std::string_view op);
// Whether `column op value` with a value of type `value` is one the class reads (an element beside a range, a box
// beside a point).
bool accepts(gin::opclass c, std::string_view op, type_oid column, type_oid value);
// The key ranges of `column op value`: any_of with `ends` beside `keys`, everything or nothing.
void query(gin::opclass c, uint8_t part, std::string_view op, type_oid t, const datum& value, gin::search& out);

// KNN (ORDER BY col <-> point) over a point_ops or box_ops part: a best-first walk of its cells by their least
// distance to the point, a cell read whole once it holds few entries and split in four otherwise.
struct knn_cell
{
    uint8_t level{0};    // a box's level; 0 for points
    uint8_t size{0};     // log2 of its side in the level's grid
    uint64_t x{0}, y{0};
};
// The cells a walk starts from.
void knn_roots(gin::opclass c, std::vector<knn_cell>& out);
// A cell's key range in the part's keys.
void knn_range(gin::opclass c, uint8_t part, const knn_cell& k, std::string& from, std::string& to);
// The least distance from `q` to anything a cell's entries hold.
double knn_bound(gin::opclass c, const knn_cell& k, double qx, double qy);
// An entry of the index (its B+-tree key): the least distance its cell allows, its table key after the cell.
double knn_entry(gin::opclass c, std::string_view key, double qx, double qy, std::string_view& table_key);
inline bool knn_serves(gin::opclass c) { return c == gin::opclass::point_ops || c == gin::opclass::box_ops; }
// A point_ops walk started near `q`: the index key of q's own code (where the density probe reads), and, once the probe
// read `n` entries over `span` codes, q's cell of about `per` entries with the three siblings of each cell on its path
// to the root, which together cover the plane.
void knn_probe_key(uint8_t part, double qx, double qy, std::string& out);
uint64_t knn_code(std::string_view key);
void knn_start(uint64_t span, size_t n, size_t per, double qx, double qy, std::vector<knn_cell>& out);
// Around knn_start's own cell `c` (size under 32): its ring `r` of cells on its grid (the 8r inside the plane), and the
// least distance from q to anything outside rings 0..r, infinity once they cover the plane.
void knn_ring(const knn_cell& c, uint32_t r, std::vector<knn_cell>& out);
double knn_beyond(const knn_cell& c, uint32_t r, double qx, double qy);

// EXCLUDE's locks of a value on a part of class `c` (a range's, a point's or a box's): on a coarse grid every few
// levels, the cells the value reaches at the finest level where they are at most two per axis in update mode and the
// cells over them at the coarser levels in key share mode, so two values that may overlap take two locks that
// conflict.  Each key is appended to `head`; false for a class without a grid (a scalar's).
struct exclusion_lock
{
    std::string key;
    bool exclusive{false};
};
bool exclusion_locks(gin::opclass c, type_oid t, const datum& v, std::string_view head, std::vector<exclusion_lock>& out);
// The item of a scalar part's value, which prefixes EXCLUDE's composite keys and locks.
void scalar_key(uint8_t part, type_oid t, const datum& v, std::string& out);

// An index whose parts' values are kept as items of a class: GIN's and GiST's.
inline bool keyed_items(std::string_view method) { return method == "gin" || method == "gist"; }
// The class of an index part by the index's method; EXCLUDE's btree or hash keys every part as a scalar.
inline bool index_class(std::string_view method, const std::string& named, type_oid t, const std::string& type_name,
                        bool btree_gist, gin::opclass& out, std::string& sqlstate, std::string& message)
{
    if (method == "btree" || method == "hash")
        return out = gin::opclass::scalar_ops, true;
    return method == "gist" ? class_for(named, t, type_name, btree_gist, out, sqlstate, message)
                            : gin::class_for(named, t, type_name, out, sqlstate, message);
}

}   // namespace socketley::sql::db::gist
