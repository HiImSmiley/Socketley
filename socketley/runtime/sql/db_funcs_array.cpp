// Arrays' and enums' operators, functions and aggregates (plan sqldb_P61 6.3), as Postgres' arrayfuncs.c,
// array_userfuncs.c and enum.c answer them; the element type comes from the call's argument types.
#include <algorithm>

#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

type_oid arg_type(eval_context& cx, size_t i) { return i < cx.types.size() ? cx.types[i] : types::text; }

type_oid element_of(type_oid array_type)
{
    const type_info* i = type_of(array_type);
    return i ? i->element : 0;
}

bool read_array(const datum& d, arena& a, array_value& v) { return array_read(d.s, a, v); }

datum array_out(eval_context& cx, const array_value& v)
{
    datum d{};
    d.s = array_write(v, *cx.out);
    return d;
}

array_value empty_of(type_oid elem)
{
    array_value v;
    v.elem = elem;
    return v;
}

// Two elements equal by their type's order, NULL never equal (the containment operators).
bool same(type_oid t, const array_value& x, size_t i, const array_value& y, size_t j)
{
    return !x.nulls[i] && !y.nulls[j] && compare(t, x.items[i], y.items[j]) == 0;
}

template <int OP>
ROW_FN(array_cmp)
{
    UNUSED_ROW;
    const int c = compare(arg_type(cx, 0), a[0], a[1]);
    o.b = OP == 0 ? c == 0 : OP == 1 ? c != 0 : OP == 2 ? c < 0 : OP == 3 ? c <= 0 : OP == 4 ? c > 0 : c >= 0;
    return true;
}

// a @> b: every element of b is in a; a && b: one is in both.
template <int OP>
ROW_FN(array_contains)
{
    UNUSED_ROW;
    arena ar;
    array_value x, y;
    read_array(a[0], ar, x);
    read_array(a[1], ar, y);
    const type_oid t = element_of(arg_type(cx, 0));
    const auto in = [&](const array_value& hay, const array_value& needles, size_t j) {
        for (size_t i = 0; i < hay.items.size(); ++i)
            if (same(t, hay, i, needles, j))
                return true;
        return false;
    };
    if (OP == 2)
    {
        bool any = false;
        for (size_t j = 0; j < y.items.size() && !any; ++j)
            any = in(x, y, j);
        o.b = any;
        return true;
    }
    const array_value &hay = OP == 0 ? x : y, &needles = OP == 0 ? y : x;
    bool all = true;
    for (size_t j = 0; j < needles.items.size() && all; ++j)
        all = in(hay, needles, j);
    o.b = all;
    return true;
}

bool one_dim(const array_value& v) { return v.dims.size() <= 1; }

// array || array, Postgres' array_cat: an empty side gives the other, equal ranks join along the first dimension,
// one rank less is added as an element of the other.
bool cat(const array_value& x, const array_value& y, array_value& r, db_error& e)
{
    if (y.dims.empty())
        return r = x, true;
    if (x.dims.empty())
        return r = y, true;
    r.elem = x.elem;
    r.items = x.items;
    r.nulls = x.nulls;
    r.items.insert(r.items.end(), y.items.begin(), y.items.end());
    r.nulls.insert(r.nulls.end(), y.nulls.begin(), y.nulls.end());
    if (x.dims.size() == y.dims.size())
    {
        if (!std::equal(x.dims.begin() + 1, x.dims.end(), y.dims.begin() + 1))
        {
            e = err("2202E", "cannot concatenate incompatible arrays");
            return false;
        }
        r.dims = x.dims;
        r.lbounds = x.lbounds;
        r.dims[0] += y.dims[0];
        return true;
    }
    if (x.dims.size() == y.dims.size() + 1 && std::equal(y.dims.begin(), y.dims.end(), x.dims.begin() + 1))
    {
        r.dims = x.dims;
        r.lbounds = x.lbounds;
        ++r.dims[0];
        return true;
    }
    if (y.dims.size() == x.dims.size() + 1 && std::equal(x.dims.begin(), x.dims.end(), y.dims.begin() + 1))
    {
        r.dims = y.dims;
        r.lbounds = y.lbounds;
        ++r.dims[0];
        return true;
    }
    e = err("2202E", "cannot concatenate incompatible arrays");
    return false;
}

// array_cat is not strict: a NULL side is the empty array.
ROW_FN(array_cat_fn)
{
    UNUSED_ROW;
    if (n[0] && n[1])
        return on = true, true;
    arena ar;
    array_value x = empty_of(element_of(arg_type(cx, n[0] ? 1 : 0))), y = x, r;
    if (!n[0])
        read_array(a[0], ar, x);
    if (!n[1])
        read_array(a[1], ar, y);
    if (!cat(x, y, r, e))
        return false;
    o = array_out(cx, r);
    return true;
}

// array_append and array_prepend: not strict, a NULL array taken as empty, a NULL element added as NULL.
template <bool APPEND>
ROW_FN(array_add_fn)
{
    UNUSED_ROW;
    const size_t ai = APPEND ? 0 : 1, ei = APPEND ? 1 : 0;
    arena ar;
    array_value v = empty_of(arg_type(cx, ei));
    if (!n[ai])
        read_array(a[ai], ar, v);
    v.elem = arg_type(cx, ei);
    if (!one_dim(v))
    {
        e = err("22000", "argument must be empty or one-dimensional array");
        return false;
    }
    if (v.dims.empty())
    {
        v.dims = {0};
        v.lbounds = {1};
    }
    const datum x = n[ei] ? datum{} : a[ei];
    if (APPEND)
    {
        v.items.push_back(x);
        v.nulls.push_back(n[ei]);
    }
    else
    {
        v.items.insert(v.items.begin(), x);
        v.nulls.insert(v.nulls.begin(), n[ei]);
    }
    ++v.dims[0];
    o = array_out(cx, v);
    return true;
}

// a[i] = x and a[i:j] = b in SET, Postgres' array_set_element and array_set_slice for one dimension: a NULL or
// empty array starts at the subscript, one past either end pads with NULLs; a slice's missing bound is the array's.
template <bool SLICE>
ROW_FN(array_assign_fn)
{
    const size_t src = SLICE ? 3 : 2;
    const type_oid elem = SLICE ? element_of(arg_type(cx, 3)) : arg_type(cx, 2);
    if (n[1] || (SLICE && n[2]))
    {
        e = err("22004", "array subscript in assignment must not be null");
        return false;
    }
    arena ar;
    array_value v = empty_of(elem);
    if (!n[0])
        read_array(a[0], ar, v);
    v.elem = elem;
    if (v.dims.size() > 1)
    {
        e = err("0A000", "assigning to a part of a multidimensional array is not supported");
        return false;
    }
    const bool empty = v.dims.empty() || v.dims[0] == 0;
    int64_t lo = a[1].i32, hi = SLICE ? a[2].i32 : a[1].i32;
    array_value from;
    if (SLICE)
    {
        const bool open_lo = lo == INT32_MIN, open_hi = hi == INT32_MAX;
        if ((open_lo || open_hi) && empty)
        {
            e = err("2202E", "array slice subscript must provide both boundaries");
            e.detail = "When assigning to a slice of an empty array value, slice boundaries must be fully specified.";
            return false;
        }
        if (open_lo)
            lo = v.lbounds[0];
        if (open_hi)
            hi = static_cast<int64_t>(v.lbounds[0]) + v.dims[0] - 1;
        // An empty array takes an empty slice as its new size: none at all, or one that does not exist.
        if (hi < lo && empty && hi == lo - 1)
        {
            o = array_out(cx, empty_of(elem));
            return true;
        }
        if (hi < lo)
        {
            e = empty ? err("54000", "array size exceeds the maximum allowed (134217727)")
                      : err("2202E", "upper bound cannot be less than lower bound");
            return false;
        }
        // A NULL source leaves the array as it was.
        if (n[src])
        {
            if (n[0])
                return on = true, true;
            o = a[0];
            return true;
        }
        read_array(a[src], ar, from);
        if (static_cast<int64_t>(from.items.size()) < hi - lo + 1)
        {
            e = err("2202E", "source array too small");
            return false;
        }
    }
    const int64_t lb = empty ? lo : std::min<int64_t>(lo, v.lbounds[0]);
    const int64_t ub = empty ? hi : std::max<int64_t>(hi, static_cast<int64_t>(v.lbounds[0]) + v.dims[0] - 1);
    constexpr int64_t max_array = 134217727;
    if (ub - lb + 1 > max_array || ub > INT32_MAX)
    {
        e = err("54000", "array size exceeds the maximum allowed (134217727)");
        return false;
    }
    if (empty)
    {
        v.items.assign(static_cast<size_t>(ub - lb + 1), datum{});
        v.nulls.assign(v.items.size(), true);
    }
    else
    {
        const size_t before = static_cast<size_t>(v.lbounds[0] - lb);
        v.items.insert(v.items.begin(), before, datum{});
        v.nulls.insert(v.nulls.begin(), before, true);
        v.items.resize(static_cast<size_t>(ub - lb + 1), datum{});
        v.nulls.resize(v.items.size(), true);
    }
    v.dims = {static_cast<int32_t>(ub - lb + 1)};
    v.lbounds = {static_cast<int32_t>(lb)};
    for (int64_t i = lo; i <= hi; ++i)
    {
        const size_t at = static_cast<size_t>(i - lb);
        if (SLICE)
        {
            const size_t k = static_cast<size_t>(i - lo);
            v.items[at] = from.items[k];
            v.nulls[at] = from.nulls[k];
        }
        else
        {
            v.items[at] = n[src] ? datum{} : a[src];
            v.nulls[at] = n[src];
        }
    }
    o = array_out(cx, v);
    return true;
}

template <int WHAT>
ROW_FN(array_dim_fn)
{
    UNUSED_ROW;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    const int32_t d = a.size() > 1 ? a[1].i32 : 1;
    if (d < 1 || d > static_cast<int32_t>(v.dims.size()))
        return on = true, true;
    const size_t k = static_cast<size_t>(d - 1);
    o.i32 = WHAT == 0 ? v.dims[k] : WHAT == 1 ? v.lbounds[k] + v.dims[k] - 1 : v.lbounds[k];
    return true;
}

ROW_FN(array_ndims_fn)
{
    UNUSED_ROW;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    if (v.dims.empty())
        return on = true, true;
    o.i32 = static_cast<int32_t>(v.dims.size());
    return true;
}

ROW_FN(cardinality_fn)
{
    UNUSED_ROW;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    o.i32 = static_cast<int32_t>(v.items.size());
    return true;
}

ROW_FN(array_dims_fn)
{
    UNUSED_ROW;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    if (v.dims.empty())
        return on = true, true;
    std::string s;
    for (size_t i = 0; i < v.dims.size(); ++i)
        s += "[" + std::to_string(v.lbounds[i]) + ":" + std::to_string(v.lbounds[i] + v.dims[i] - 1) + "]";
    o = bytes_out(cx, std::move(s));
    return true;
}

// Whether element i of v is the searched value, NULL matching NULL (IS NOT DISTINCT FROM), as array_position.
bool matches(type_oid t, const array_value& v, size_t i, const datum& x, bool x_null)
{
    if (v.nulls[i] || x_null)
        return v.nulls[i] && x_null;
    return compare(t, v.items[i], x) == 0;
}

template <bool ALL>
ROW_FN(array_position_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    if (!one_dim(v))
    {
        e = err("0A000", "searching for elements in multidimensional arrays is not supported");
        return false;
    }
    const type_oid t = element_of(arg_type(cx, 0));
    const int32_t lb = v.lbounds.empty() ? 1 : v.lbounds[0];
    size_t from = 0;
    if (!ALL && a.size() > 2)
    {
        if (n[2])
            return on = true, true;
        from = static_cast<size_t>(std::max<int64_t>(int64_t{a[2].i32} - lb, 0));
    }
    array_value found = empty_of(types::int4);
    for (size_t i = from; i < v.items.size(); ++i)
        if (matches(t, v, i, a[1], n[1]))
        {
            datum d{};
            d.i32 = static_cast<int32_t>(i) + lb;
            if (!ALL)
            {
                o = d;
                return true;
            }
            found.items.push_back(d);
            found.nulls.push_back(false);
        }
    if (!ALL)
        return on = true, true;
    if (!found.items.empty())
    {
        found.dims = {static_cast<int32_t>(found.items.size())};
        found.lbounds = {1};
    }
    o = array_out(cx, found);
    return true;
}

template <bool REPLACE>
ROW_FN(array_remove_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    if (!one_dim(v))
    {
        e = err("0A000", REPLACE ? "replacing elements in multidimensional arrays is not supported"
                                 : "removing elements from multidimensional arrays is not supported");
        return false;
    }
    const type_oid t = element_of(arg_type(cx, 0));
    array_value r = empty_of(v.elem);
    for (size_t i = 0; i < v.items.size(); ++i)
    {
        const bool hit = matches(t, v, i, a[1], n[1]);
        if (hit && !REPLACE)
            continue;
        r.items.push_back(hit ? (REPLACE && !n[2] ? a[2] : datum{}) : v.items[i]);
        r.nulls.push_back(hit ? n[2] : v.nulls[i]);
    }
    if (!r.items.empty())
    {
        r.dims = {static_cast<int32_t>(r.items.size())};
        r.lbounds = {v.lbounds.empty() ? 1 : v.lbounds[0]};
    }
    o = array_out(cx, r);
    return true;
}

ROW_FN(array_to_string_fn)
{
    UNUSED_ROW;
    if (n[0] || n[1])
        return on = true, true;
    arena ar;
    array_value v;
    read_array(a[0], ar, v);
    const type_oid t = element_of(arg_type(cx, 0));
    const bool has_null_text = a.size() > 2 && !n[2];
    std::string s;
    bool first = true;
    for (size_t i = 0; i < v.items.size(); ++i)
    {
        if (v.nulls[i] && !has_null_text)
            continue;
        if (!first)
            s.append(sv(a[1]));
        first = false;
        if (v.nulls[i])
            s.append(sv(a[2]));
        else
            to_text(type_ref{t, -1}, v.items[i], s, &session_zone(cx));
    }
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(string_to_array_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    const std::string_view s = sv(a[0]);
    std::vector<std::string_view> parts;
    if (!s.empty())
    {
        if (n[1])
        {
            for (size_t i = 0; i < s.size();)
            {
                const size_t l = std::min(char_len(static_cast<unsigned char>(s[i])), s.size() - i);
                parts.push_back(s.substr(i, l));
                i += l;
            }
        }
        else if (sv(a[1]).empty())
            parts.push_back(s);
        else
        {
            const std::string_view d = sv(a[1]);
            size_t i = 0;
            for (size_t at; (at = s.find(d, i)) != std::string_view::npos; i = at + d.size())
                parts.push_back(s.substr(i, at - i));
            parts.push_back(s.substr(i));
        }
    }
    array_value v = empty_of(types::text);
    for (const std::string_view p : parts)
    {
        const bool null = a.size() > 2 && !n[2] && p == sv(a[2]);
        datum d{};
        if (!null)
            d.s = cx.out->copy(p);
        v.items.push_back(d);
        v.nulls.push_back(null);
    }
    if (!v.items.empty())
    {
        v.dims = {static_cast<int32_t>(v.items.size())};
        v.lbounds = {1};
    }
    o = array_out(cx, v);
    return true;
}

// array_agg over elements: the state is the array so far.
ROW_FN(array_agg_step)
{
    UNUSED_ROW;
    arena ar;
    array_value v = empty_of(arg_type(cx, 0));
    if (!n[0])
        read_array(a[0], ar, v);
    v.items.push_back(n[1] ? datum{} : a[1]);
    v.nulls.push_back(n[1]);
    v.dims = {static_cast<int32_t>(v.items.size())};
    v.lbounds = {1};
    o = array_out(cx, v);
    return true;
}

// array_agg over arrays: one dimension more, every input of the same shape.
ROW_FN(array_agg_array_step)
{
    UNUSED_ROW;
    if (n[1])
    {
        e = err("22004", "cannot accumulate null arrays");
        return false;
    }
    arena ar;
    array_value x;
    read_array(a[1], ar, x);
    if (x.dims.empty())
    {
        e = err("2202E", "cannot accumulate empty arrays");
        return false;
    }
    array_value v;
    if (n[0])
    {
        v.elem = x.elem;
        v.dims.push_back(0);
        v.lbounds.push_back(1);
        v.dims.insert(v.dims.end(), x.dims.begin(), x.dims.end());
        v.lbounds.insert(v.lbounds.end(), x.lbounds.begin(), x.lbounds.end());
    }
    else
    {
        read_array(a[0], ar, v);
        if (!std::equal(v.dims.begin() + 1, v.dims.end(), x.dims.begin(), x.dims.end()))
        {
            e = err("2202E", "cannot accumulate arrays of different dimensionality");
            return false;
        }
    }
    v.items.insert(v.items.end(), x.items.begin(), x.items.end());
    v.nulls.insert(v.nulls.end(), x.nulls.begin(), x.nulls.end());
    ++v.dims[0];
    o = array_out(cx, v);
    return true;
}

// enum_first, enum_last, enum_range: an enum's labels in their order; the argument's value is not read.
template <int WHAT>
ROW_FN(enum_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    if (const auto fresh = enum_pending(t))
    {
        e = db_error{"55P04", "unsafe use of new value \"" + *fresh + "\" of enum type " +
                                      std::string(type_of(t) ? type_of(t)->name : "")};
        e.hint = "New enum values must be committed before they can be used.";
        return false;
    }
    const enum_values* labels = enum_labels(t);
    if (!labels || labels->positions.empty())
        return on = true, true;
    if (WHAT < 2)
    {
        o.i32 = WHAT == 0 ? labels->positions.front() : labels->positions.back();
        return true;
    }
    array_value v = empty_of(t);
    for (const int32_t p : labels->positions)
    {
        datum d{};
        d.i32 = p;
        v.items.push_back(d);
        v.nulls.push_back(false);
    }
    v.dims = {static_cast<int32_t>(v.items.size())};
    v.lbounds = {1};
    o = array_out(cx, v);
    return true;
}

template <int OP>
ROW_FN(enum_cmp)
{
    UNUSED_ROW;
    o.b = OP == 0 ? a[0].i32 == a[1].i32 : OP == 1 ? a[0].i32 != a[1].i32 : OP == 2 ? a[0].i32 < a[1].i32
        : OP == 3 ? a[0].i32 <= a[1].i32 : OP == 4 ? a[0].i32 > a[1].i32 : a[0].i32 >= a[1].i32;
    return true;
}

template <bool MAX>
ROW_FN(enum_minmax)
{
    UNUSED_ROW;
    o.i32 = n[0] ? a[1].i32 : MAX ? std::max(a[0].i32, a[1].i32) : std::min(a[0].i32, a[1].i32);
    return true;
}

}   // namespace

void register_arrays(registry& g)
{
    using namespace types;
    const char* cmp[] = {"=", "<>", "<", "<=", ">", ">="};
    const char* comm[] = {"=", "<>", ">", ">=", "<", "<="};
    const char* neg[] = {"<>", "=", ">=", ">", "<=", "<"};
    const row_fn array_fns[] = {array_cmp<0>, array_cmp<1>, array_cmp<2>, array_cmp<3>, array_cmp<4>, array_cmp<5>};
    const row_fn enum_fns[] = {enum_cmp<0>, enum_cmp<1>, enum_cmp<2>, enum_cmp<3>, enum_cmp<4>, enum_cmp<5>};
    for (int i = 0; i < 6; ++i)
    {
        add_op(g, cmp[i], anyarray, anyarray, bool_, array_fns[i], comm[i], neg[i]);
        add_op(g, cmp[i], anyenum, anyenum, bool_, enum_fns[i], comm[i], neg[i]);
    }
    add_agg(g, "min", {anyenum}, anyenum, type_ref{anyenum, -1}, enum_minmax<false>, nullptr, true);
    add_agg(g, "max", {anyenum}, anyenum, type_ref{anyenum, -1}, enum_minmax<true>, nullptr, true);
    add_fn(g, "enum_first", {anyenum}, anyenum, enum_fn<0>, false, volatility::stable);
    add_fn(g, "enum_last", {anyenum}, anyenum, enum_fn<1>, false, volatility::stable);
    add_fn(g, "enum_range", {anyenum}, anyarray, enum_fn<2>, false, volatility::stable);
    add_op(g, "@>", anyarray, anyarray, bool_, array_contains<0>, "<@");
    add_op(g, "<@", anyarray, anyarray, bool_, array_contains<1>, "@>");
    add_op(g, "&&", anyarray, anyarray, bool_, array_contains<2>, "&&");
    // Not strict: || with a NULL array or element is the other, as array_cat and array_append are declared.
    const type_oid ca = anycompatiblearray, ce = anycompatible;
    const func_info* f = add_fn(g, "||", {ca, ca}, ca, array_cat_fn, false);
    g.ops.push_back(operator_info{"||", ca, ca, ca, f->oid, {}, {}});
    f = add_fn(g, "||", {ca, ce}, ca, array_add_fn<true>, false);
    g.ops.push_back(operator_info{"||", ca, ce, ca, f->oid, {}, {}});
    f = add_fn(g, "||", {ce, ca}, ca, array_add_fn<false>, false);
    g.ops.push_back(operator_info{"||", ce, ca, ca, f->oid, {}, {}});
    add_fn(g, "array_cat", {ca, ca}, ca, array_cat_fn, false);
    add_fn(g, "array_append", {ca, ce}, ca, array_add_fn<true>, false);
    add_fn(g, "array_prepend", {ce, ca}, ca, array_add_fn<false>, false);
    add_fn(g, "array_assign", {anyarray, int4, anyelement}, anyarray, array_assign_fn<false>, false);
    add_fn(g, "array_assign_slice", {anyarray, int4, int4, anyarray}, anyarray, array_assign_fn<true>, false);
    add_fn(g, "array_length", {anyarray, int4}, int4, array_dim_fn<0>);
    add_fn(g, "array_upper", {anyarray, int4}, int4, array_dim_fn<1>);
    add_fn(g, "array_lower", {anyarray, int4}, int4, array_dim_fn<2>);
    add_fn(g, "array_ndims", {anyarray}, int4, array_ndims_fn);
    add_fn(g, "array_dims", {anyarray}, text, array_dims_fn);
    add_fn(g, "cardinality", {anyarray}, int4, cardinality_fn);
    add_fn(g, "array_position", {ca, ce}, int4, array_position_fn<false>, false);
    add_fn(g, "array_position", {ca, ce, int4}, int4, array_position_fn<false>, false);
    add_fn(g, "array_positions", {ca, ce}, int4_array, array_position_fn<true>, false);
    add_fn(g, "array_remove", {ca, ce}, ca, array_remove_fn<false>, false);
    add_fn(g, "array_replace", {ca, ce, ce}, ca, array_remove_fn<true>, false);
    add_fn(g, "array_to_string", {anyarray, text}, text, array_to_string_fn, false, volatility::stable);
    add_fn(g, "array_to_string", {anyarray, text, text}, text, array_to_string_fn, false, volatility::stable);
    add_fn(g, "string_to_array", {text, text}, text_array, string_to_array_fn, false);
    add_fn(g, "string_to_array", {text, text, text}, text_array, string_to_array_fn, false);
    add_agg(g, "array_agg", {anynonarray}, anyarray, type_ref{anyarray, -1}, array_agg_step, nullptr, true, false);
    add_agg(g, "array_agg", {anyarray}, anyarray, type_ref{anyarray, -1}, array_agg_array_step, nullptr, true, false);
    add_srf(g, "generate_subscripts", {anyarray, int4}, int4);
    // information_schema's: each element with its place from 1, as pgjdbc's getPrimaryKeys and getIndexInfo read keys.
    add_srf(g, "_pg_expandarray", {anyarray}, record);
    const_cast<func_info&>(*g.by_name["_pg_expandarray"].back()).out_columns = {{"x", anyelement}, {"n", int4}};
}

}   // namespace socketley::sql::db::fn
