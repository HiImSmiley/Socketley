#pragma once
// Range and multirange types (plan sqlext_P58 6.1): the built-in ones over int4, int8, numeric, timestamp,
// timestamptz and date, and those CREATE TYPE AS RANGE makes.  A range datum is a flags byte and its finite bounds in
// the subtype's stored form; a multirange datum is its ranges, sorted and merged, each behind its length.
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "db_types.h"

namespace socketley::sql::db
{

struct range_value;

// What a range type is: its subtype, its multirange, and the functions CREATE TYPE AS RANGE named (0 for none).
struct range_shape
{
    type_oid oid{0}, subtype{0}, multirange{0}, array{0}, multirange_array{0};
    std::string name, multirange_name;
    uint32_t collation{0};
    uint32_t canonical{0}, subtype_diff{0};   // pg_proc OIDs; the built-in discrete types canonicalize themselves
    bool discrete{false};                     // int4, int8, date: [) is the canonical form
    // CANONICAL's function over a made range that is not empty, and the version of it the hook calls.
    std::function<bool(range_value& v, arena& a, db_error& e)> canon;
    const void* canon_fn{nullptr};
};

// Registers a range type, its multirange and their arrays for this process (db_catalog calls it for a user one).
void register_range(std::shared_ptr<const range_shape> s);
void unregister_range(type_oid range);
// The shape of a range or a multirange type; null for any other type.
const range_shape* range_of(type_oid t);
bool is_range(type_oid t);
// The built-in range types and those registered, by OID.
std::vector<const range_shape*> range_shapes();
bool is_multirange(type_oid t);

// The flags byte, as Postgres' range_send writes it.
namespace range_flags
{
inline constexpr uint8_t empty = 0x01, lb_inc = 0x02, ub_inc = 0x04, lb_inf = 0x08, ub_inf = 0x10;
}

struct range_bound
{
    datum v{};
    bool inf{true}, inc{false}, lower{true};
};

struct range_value
{
    bool empty{true};
    range_bound lo{{}, true, false, true}, hi{{}, true, false, false};
};

// The bytes of a built-in subtype that is stored as a signed integer and ordered as one, 0 for any other.
inline size_t fixed_width(type_oid t)
{
    switch (t)
    {
    case types::int4: case types::date: return 4;
    case types::int8: case types::timestamp: case types::timestamptz: return 8;
    default: return 0;
    }
}

// Two bounds of such a subtype in range_bound_cmp's order, inline: infinities outside, then the value, then an
// exclusive upper bound before the inclusive one and an exclusive lower bound after it.
inline int fixed_bound_cmp(size_t w, const range_bound& a, const range_bound& b)
{
    const int ca = a.inf ? (a.lower ? -1 : 1) : 0, cb = b.inf ? (b.lower ? -1 : 1) : 0;
    if (ca != cb || ca)
        return (ca > cb) - (ca < cb);
    const int64_t x = w == 4 ? a.v.i32 : a.v.i64, y = w == 4 ? b.v.i32 : b.v.i64;
    if (x != y)
        return x < y ? -1 : 1;
    const int ra = a.inc ? 0 : a.lower ? 1 : -1, rb = b.inc ? 0 : b.lower ? 1 : -1;
    return (ra > rb) - (ra < rb);
}

// range_read of a range whose subtype has fixed_width `w`, inline.
inline bool range_read_fixed(size_t w, bytes_view d, range_value& out)
{
    if (d.n == 0)
        return false;
    const uint8_t f = static_cast<uint8_t>(d.p[0]);
    out = range_value{};
    out.empty = f & range_flags::empty;
    if (out.empty)
        return d.n == 1;
    out.lo = range_bound{{}, (f & range_flags::lb_inf) != 0, (f & range_flags::lb_inc) != 0, true};
    out.hi = range_bound{{}, (f & range_flags::ub_inf) != 0, (f & range_flags::ub_inc) != 0, false};
    if (d.n != 1 + (out.lo.inf ? 0 : w) + (out.hi.inf ? 0 : w))
        return false;
    const char* at = d.p + 1;
    const auto get = [&](datum& v) {
        if (w == 4)
            std::memcpy(&v.i32, at, 4);
        else
            std::memcpy(&v.i64, at, 8);
        at += w;
    };
    if (!out.lo.inf)
        get(out.lo.v);
    if (!out.hi.inf)
        get(out.hi.v);
    return true;
}

// The relations the boolean range operators answer (&&, @>, <@, <<, >>, &<, &>, -|-).
enum class range_relation : uint8_t { overlaps, contains, contained, before, after, overleft, overright, adjacent };

struct func_info;
namespace fn
{
// The relation a built-in range operator's function answers over two ranges (not -|-); false for any other function.
bool range_relation_of(const func_info& f, range_relation& k);
}

// A range of a fixed-width subtype with each bound as one unsigned key in range_bound_cmp's order: its class (lower
// infinity, a value, upper infinity), the value with its sign bit flipped, then its rank at that value (an exclusive
// upper bound, an inclusive one, an exclusive lower one).
template <size_t W>
struct range_keys
{
    using key = std::conditional_t<W == 4, uint64_t, unsigned __int128>;
    static constexpr unsigned cls = 8 * W + 2;
    key lo{0}, hi{0};
    bool empty{true};

    static key of(const char* p, unsigned rank)
    {
        if constexpr (W == 4)
        {
            uint32_t v;
            std::memcpy(&v, p, 4);
            return (key{1} << cls) | (key{v ^ 0x80000000u} << 2) | rank;
        }
        else
        {
            uint64_t v;
            std::memcpy(&v, p, 8);
            return (key{1} << cls) | (key{v ^ 0x8000000000000000u} << 2) | rank;
        }
    }

    // range_read_fixed's reading: bytes no range of this width holds read as empty.
    [[gnu::always_inline]] void read(bytes_view d)
    {
        empty = true;
        if (d.n == 0)
            return;
        const uint8_t f = static_cast<uint8_t>(d.p[0]);
        const bool li = f & range_flags::lb_inf, ui = f & range_flags::ub_inf;
        if ((f & range_flags::empty) || d.n != 1 + (li ? 0 : W) + (ui ? 0 : W))
            return;
        empty = false;
        lo = li ? key{0} : of(d.p + 1, (f & range_flags::lb_inc) ? 1u : 2u);
        hi = ui ? key{2} << cls : of(d.p + 1 + (li ? 0 : W), (f & range_flags::ub_inc) ? 1u : 0u);
    }
};

// Relation k of two ranges as keys, range_overlaps ... over them; -|- is no relation of the keys' order alone.
template <size_t W>
[[gnu::always_inline]] inline bool key_relation(range_relation k, const range_keys<W>& x, const range_keys<W>& y)
{
    switch (k)
    {
    case range_relation::contains: return y.empty || (!x.empty && x.lo <= y.lo && x.hi >= y.hi);
    case range_relation::contained: return x.empty || (!y.empty && y.lo <= x.lo && y.hi >= x.hi);
    default: break;
    }
    if (x.empty || y.empty)
        return false;
    switch (k)
    {
    case range_relation::overlaps: return (x.lo >= y.lo && x.lo <= y.hi) || (y.lo >= x.lo && y.lo <= x.hi);
    case range_relation::before: return x.hi < y.lo;
    case range_relation::after: return x.lo > y.hi;
    case range_relation::overleft: return x.hi <= y.hi;
    case range_relation::overright: return x.lo >= y.lo;
    default: return false;
    }
}

// A range datum's parts; bound values that are bytes point into `d`'s bytes or `a`.  False for bytes no range holds.
bool range_read(type_oid subtype, bytes_view d, arena& a, range_value& out);
// The datum of a canonical range (range_make first for one that may not be).
bytes_view range_write(type_oid subtype, const range_value& v, arena& a);
void range_write(type_oid subtype, const range_value& v, std::string& out);
// make_range: infinite bounds made exclusive, a discrete subtype's bounds made [), an empty result marked so; 22000
// when the lower bound is above the upper.
bool range_make(const range_shape& s, range_value& v, arena& a, db_error& e);

// range_cmp_bounds and range_cmp.
int range_bound_cmp(type_ref sub, const range_bound& a, const range_bound& b);
int range_cmp(type_ref sub, const range_value& a, const range_value& b);
// The comparison and hash of two range or multirange datums of type `t`.
int range_compare(type_oid t, const datum& a, const datum& b);
uint64_t range_hash(type_oid t, const datum& d);
// The key bytes whose memcmp order is range_cmp's (multirange_cmp's), without a column tag.
void range_key(type_oid t, const datum& d, std::string& out);

// range_in/range_out and multirange_in/multirange_out.
bool range_from_text(type_oid t, std::string_view text, arena& a, datum& out, db_error& e, const zone* tz);
void range_to_text(type_oid t, const datum& d, std::string& out, const zone* tz);

// A multirange's ranges, in order.
bool multirange_read(type_oid subtype, bytes_view d, arena& a, std::vector<range_value>& out);
// The datum of `ranges` sorted, merged and stripped of empties.
bytes_view multirange_write(type_ref sub, std::vector<range_value> ranges, arena& a);

// The operations behind the operators, over parts.
bool range_contains(type_ref sub, const range_value& a, const range_value& b);
bool range_contains_elem(type_ref sub, const range_value& r, const datum& v);
bool range_overlaps(type_ref sub, const range_value& a, const range_value& b);
bool range_before(type_ref sub, const range_value& a, const range_value& b);   // <<
bool range_after(type_ref sub, const range_value& a, const range_value& b);    // >>
bool range_overleft(type_ref sub, const range_value& a, const range_value& b);    // &<
bool range_overright(type_ref sub, const range_value& a, const range_value& b);   // &>
bool range_adjacent(const range_shape& s, const range_value& a, const range_value& b);   // -|-
// The smallest range holding both (range_merge); `strict` refuses a gap between them (+, 22000).
bool range_union(const range_shape& s, const range_value& a, const range_value& b, bool strict, range_value& out,
                 db_error& e);
range_value range_intersect(type_ref sub, const range_value& a, const range_value& b);
// a - b: two pieces where b lies inside a, which `-` refuses (22000) and range_minus_multi returns.
void range_minus(type_ref sub, const range_value& a, const range_value& b, std::vector<range_value>& out);

// The type a range's bounds compare by: its subtype with the range's collation.
type_ref range_subtype(const range_shape& s);

}   // namespace socketley::sql::db
