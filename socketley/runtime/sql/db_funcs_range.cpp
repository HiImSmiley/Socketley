// The range and multirange functions, operators, aggregates and casts (plan sqlext_P58 6.1).
#include <algorithm>
#include <cstring>
#include <type_traits>

#include "db_funcs_registry.h"
#include "db_range.h"

namespace socketley::sql::db::fn
{

namespace
{

type_oid arg_of(const eval_context& cx, size_t i) { return i < cx.types.size() ? cx.types[i] : 0; }

const range_shape* shape_at(const eval_context& cx, size_t i, db_error& e)
{
    const range_shape* s = range_of(arg_of(cx, i));
    if (!s)
        e = err("42804", "could not determine polymorphic range type");
    return s;
}

// A range or a multirange argument as its ranges: an empty range as none.
void ranges_of(const range_shape& s, type_oid t, const datum& d, arena& a, std::vector<range_value>& out)
{
    if (t == s.oid)
    {
        range_value r;
        range_read(s.subtype, d.s, a, r);
        out.clear();
        if (!r.empty)
            out.push_back(r);
        return;
    }
    multirange_read(s.subtype, d.s, a, out);
}

range_value span_of(const std::vector<range_value>& v)
{
    range_value r;
    if (v.empty())
        return r;
    r.empty = false;
    r.lo = v.front().lo;
    r.hi = v.back().hi;
    return r;
}

// The relations the boolean operators answer, over two sides of ranges.
enum class rel : uint8_t { overlaps, contains, contained, before, after, overleft, overright, adjacent };

bool relation(rel k, const range_shape& s, const std::vector<range_value>& l, const std::vector<range_value>& r)
{
    const type_ref sub = range_subtype(s);
    switch (k)
    {
    case rel::overlaps:
    {
        // Both sorted and apart: the side that ends first moves on.
        size_t i = 0, j = 0;
        while (i < l.size() && j < r.size())
        {
            if (range_overlaps(sub, l[i], r[j]))
                return true;
            if (range_bound_cmp(sub, l[i].hi, r[j].hi) < 0)
                ++i;
            else
                ++j;
        }
        return false;
    }
    case rel::contains:
    case rel::contained:
    {
        const auto& big = k == rel::contains ? l : r;
        const auto& small = k == rel::contains ? r : l;
        if (small.empty())
            return true;
        size_t i = 0;
        for (const range_value& x : small)
        {
            // The one range that may hold x is the first that does not end before it.
            while (i < big.size() && range_bound_cmp(sub, big[i].hi, x.hi) < 0)
                ++i;
            if (i == big.size() || !range_contains(sub, big[i], x))
                return false;
        }
        return true;
    }
    default: break;
    }
    if (l.empty() || r.empty())
        return false;
    const range_value a = span_of(l), b = span_of(r);
    switch (k)
    {
    case rel::before: return range_before(sub, a, b);
    case rel::after: return range_after(sub, a, b);
    case rel::overleft: return range_overleft(sub, a, b);
    case rel::overright: return range_overright(sub, a, b);
    case rel::adjacent: return range_adjacent(s, a, b);
    default: return false;
    }
}

// Relation K of two ranges read already, with `cmp` as range_bound_cmp: db_range's range_overlaps ... spelled once
// over the comparison, so the built-in fixed subtypes compare inline.
template <rel K, typename R, typename C>
bool rel_of(const range_shape& s, C&& cmp, const R& x, const R& y)
{
    if (K == rel::contains || K == rel::contained)
    {
        const R& a = K == rel::contains ? x : y;
        const R& b = K == rel::contains ? y : x;
        return b.empty || (!a.empty && cmp(a.lo, b.lo) <= 0 && cmp(a.hi, b.hi) >= 0);
    }
    if (x.empty || y.empty)
        return false;
    switch (K)
    {
    case rel::overlaps:
        return (cmp(x.lo, y.lo) >= 0 && cmp(x.lo, y.hi) <= 0) || (cmp(y.lo, x.lo) >= 0 && cmp(y.lo, x.hi) <= 0);
    case rel::before: return cmp(x.hi, y.lo) < 0;
    case rel::after: return cmp(x.lo, y.hi) > 0;
    case rel::overleft: return cmp(x.hi, y.hi) <= 0;
    case rel::overright: return cmp(x.lo, y.lo) >= 0;
    case rel::adjacent:
        if constexpr (std::is_same_v<R, range_value>)
            return range_adjacent(s, x, y);
        return false;
    default: return false;
    }
}

// A range of a fixed-width subtype with each bound as one unsigned key in range_bound_cmp's order: its class (lower
// infinity, a value, upper infinity), the value with its sign bit flipped, then its rank at that value (an exclusive
// upper bound, an inclusive one, an exclusive lower one).
template <size_t W>
struct key_range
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

template <rel K>
ROW_FN(range_rel)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    const type_oid lt = arg_of(cx, 0), rt = arg_of(cx, 1);
    arena ar;
    // Two ranges: no lists.
    if (lt == s->oid && rt == s->oid)
    {
        range_value x, y;
        range_read(s->subtype, a[0].s, ar, x);
        range_read(s->subtype, a[1].s, ar, y);
        const type_ref sub = range_subtype(*s);
        o.b = rel_of<K>(*s, [&](const range_bound& p, const range_bound& q) { return range_bound_cmp(sub, p, q); }, x, y);
        return true;
    }
    std::vector<range_value> l, r;
    ranges_of(*s, lt, a[0], ar, l);
    ranges_of(*s, rt, a[1], ar, r);
    o.b = relation(K, *s, l, r);
    return true;
}

// Relation K over a batch's rows of two fixed-width ranges, each bound one key; a side whose bytes repeat (the
// row-free one) is read once.
template <rel K, size_t W>
void range_rel_fixed(const range_shape& s, std::span<const datum* const> a, const uint16_t* at, size_t n, datum* o)
{
    using kr = key_range<W>;
    // -|- asks whether nothing lies between two bounds, which the subtype's step answers, not the keys' order.
    using R = std::conditional_t<K == rel::adjacent, range_value, kr>;
    const auto cmp = [](const auto& p, const auto& q) {
        if constexpr (K == rel::adjacent)
            return fixed_bound_cmp(W, p, q);
        else
            return (p > q) - (p < q);
    };
    R x, y;
    bytes_view xs{nullptr, 0}, ys{nullptr, 0};
    for (size_t i = 0; i < n; ++i)
    {
        const uint16_t r = at[i];
        const bytes_view l = a[0][r].s, h = a[1][r].s;
        if (l.p != xs.p || l.n != xs.n)
        {
            if constexpr (K == rel::adjacent)
                range_read_fixed(W, l, x);
            else
                x.read(l);
            xs = l;
        }
        if (h.p != ys.p || h.n != ys.n)
        {
            if constexpr (K == rel::adjacent)
                range_read_fixed(W, h, y);
            else
                y.read(h);
            ys = h;
        }
        datum d{};
        d.b = rel_of<K>(s, cmp, x, y);
        o[r] = d;
    }
}

template <rel K>
bool range_rel_rows(eval_context& cx, std::span<const datum* const> a, const uint16_t* at, size_t n, datum* o, db_error& e)
{
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    if (arg_of(cx, 0) == s->oid && arg_of(cx, 1) == s->oid)
        switch (fixed_width(s->subtype))
        {
        case 4: return range_rel_fixed<K, 4>(*s, a, at, n, o), true;
        case 8: return range_rel_fixed<K, 8>(*s, a, at, n, o), true;
        default: break;
        }
    // Any other subtype or a multirange side: row by row.
    for (size_t i = 0; i < n; ++i)
    {
        const datum args[2] = {a[0][at[i]], a[1][at[i]]};
        const bool nulls[2] = {false, false};
        bool on = false;
        o[at[i]] = datum{};
        if (!range_rel<K>(cx, args, nulls, o[at[i]], on, e))
            return false;
    }
    return true;
}

// range @> element, element <@ range, and the multirange forms; `elem_first` for <@.
template <bool ElemFirst>
ROW_FN(range_elem)
{
    UNUSED_ROW;
    const size_t ri = ElemFirst ? 1 : 0;
    const range_shape* s = shape_at(cx, ri, e);
    if (!s)
        return false;
    arena ar;
    std::vector<range_value> rs;
    ranges_of(*s, arg_of(cx, ri), a[ri], ar, rs);
    const type_ref sub = range_subtype(*s);
    const datum& v = a[ElemFirst ? 0 : 1];
    // The one range that may hold v is the first that does not end below it.
    const auto it = std::partition_point(rs.begin(), rs.end(), [&](const range_value& x) {
        return !x.hi.inf && (compare(sub, x.hi.v, v) < 0 || (compare(sub, x.hi.v, v) == 0 && !x.hi.inc));
    });
    o.b = it != rs.end() && range_contains_elem(sub, *it, v);
    return true;
}

template <int Op>   // the comparison: 0 =, 1 <>, 2 <, 3 <=, 4 >, 5 >=
ROW_FN(range_cmp_op)
{
    UNUSED_ROW;
    const int c = range_compare(arg_of(cx, 0), a[0], a[1]);
    switch (Op)
    {
    case 0: o.b = c == 0; break;
    case 1: o.b = c != 0; break;
    case 2: o.b = c < 0; break;
    case 3: o.b = c <= 0; break;
    case 4: o.b = c > 0; break;
    default: o.b = c >= 0; break;
    }
    return true;
}

ROW_FN(range_cmp_fn)
{
    UNUSED_ROW;
    o.i32 = range_compare(arg_of(cx, 0), a[0], a[1]);
    return true;
}

// A range result into the call's arena, canonical first.
bool range_result(eval_context& cx, const range_shape& s, range_value r, datum& o, db_error& e)
{
    if (!range_make(s, r, *cx.out, e))
        return false;
    o.s = range_write(s.subtype, r, *cx.out);
    return true;
}

ROW_FN(range_plus)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    range_value x, y, r;
    range_read(s->subtype, a[0].s, ar, x);
    range_read(s->subtype, a[1].s, ar, y);
    if (!range_union(*s, x, y, true, r, e))
        return false;
    return range_result(cx, *s, r, o, e);
}

ROW_FN(range_merge2)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    range_value x, y, r;
    range_read(s->subtype, a[0].s, ar, x);
    range_read(s->subtype, a[1].s, ar, y);
    range_union(*s, x, y, false, r, e);
    return range_result(cx, *s, r, o, e);
}

ROW_FN(range_times)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    range_value x, y;
    range_read(s->subtype, a[0].s, ar, x);
    range_read(s->subtype, a[1].s, ar, y);
    return range_result(cx, *s, range_intersect(range_subtype(*s), x, y), o, e);
}

ROW_FN(range_minus_fn)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    range_value x, y;
    range_read(s->subtype, a[0].s, ar, x);
    range_read(s->subtype, a[1].s, ar, y);
    std::vector<range_value> parts;
    range_minus(range_subtype(*s), x, y, parts);
    if (parts.size() > 1)
    {
        e = err("22000", "result of range difference would not be contiguous");
        return false;
    }
    return range_result(cx, *s, parts.empty() ? range_value{} : parts[0], o, e);
}

// Each piece made canonical, the empty ones dropped.
bool canonical(const range_shape& s, std::vector<range_value>& v, arena& a, db_error& e)
{
    for (range_value& r : v)
        if (!range_make(s, r, a, e))
            return false;
    std::erase_if(v, [](const range_value& r) { return r.empty; });
    return true;
}

std::vector<range_value> mr_intersect(type_ref sub, const std::vector<range_value>& l, const std::vector<range_value>& r)
{
    std::vector<range_value> out;
    size_t i = 0, j = 0;
    while (i < l.size() && j < r.size())
    {
        const range_value x = range_intersect(sub, l[i], r[j]);
        if (!x.empty)
            out.push_back(x);
        if (range_bound_cmp(sub, l[i].hi, r[j].hi) < 0)
            ++i;
        else
            ++j;
    }
    return out;
}

bool mr_minus(const range_shape& s, const std::vector<range_value>& l, const std::vector<range_value>& r,
              std::vector<range_value>& out, arena& a, db_error& e)
{
    const type_ref sub = range_subtype(s);
    out.clear();
    std::vector<range_value> pieces, next, part;
    for (const range_value& x : l)
    {
        pieces.assign(1, x);
        for (const range_value& y : r)
        {
            if (!range_overlaps(sub, x, y))
                continue;
            next.clear();
            for (const range_value& p : pieces)
            {
                range_minus(sub, p, y, part);
                next.insert(next.end(), part.begin(), part.end());
            }
            if (!canonical(s, next, a, e))
                return false;
            pieces.swap(next);
        }
        out.insert(out.end(), pieces.begin(), pieces.end());
    }
    return true;
}

template <int Op>   // 0 +, 1 *, 2 -
ROW_FN(multirange_set)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    std::vector<range_value> l, r, out;
    ranges_of(*s, arg_of(cx, 0), a[0], ar, l);
    ranges_of(*s, arg_of(cx, 1), a[1], ar, r);
    const type_ref sub = range_subtype(*s);
    if (Op == 0)
    {
        out = std::move(l);
        out.insert(out.end(), r.begin(), r.end());
    }
    else if (Op == 1)
        out = mr_intersect(sub, l, r);
    else if (!mr_minus(*s, l, r, out, ar, e))
        return false;
    o.s = multirange_write(sub, std::move(out), *cx.out);
    return true;
}

// lower, upper and their kin over a range or a multirange: 0 lower, 1 upper, 2 isempty, 3 lower_inc, 4 upper_inc,
// 5 lower_inf, 6 upper_inf.
template <int K>
ROW_FN(range_part)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    std::vector<range_value> rs;
    ranges_of(*s, arg_of(cx, 0), a[0], *cx.out, rs);
    const range_value r = span_of(rs);
    switch (K)
    {
    case 0:
    case 1:
    {
        const range_bound& b = K == 0 ? r.lo : r.hi;
        if (r.empty || b.inf)
            return on = true, true;
        o = b.v;
        return true;
    }
    case 2: o.b = r.empty; return true;
    case 3: o.b = !r.empty && r.lo.inc; return true;
    case 4: o.b = !r.empty && r.hi.inc; return true;
    case 5: o.b = !r.empty && r.lo.inf; return true;
    default: o.b = !r.empty && r.hi.inf; return true;
    }
}

ROW_FN(multirange_merge)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    std::vector<range_value> rs;
    multirange_read(s->subtype, a[0].s, ar, rs);
    return range_result(cx, *s, span_of(rs), o, e);
}

ROW_FN(multirange_of_range)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    std::vector<range_value> rs;
    ranges_of(*s, s->oid, a[0], ar, rs);
    o.s = multirange_write(range_subtype(*s), std::move(rs), *cx.out);
    return true;
}

// int4range(lower, upper [, flags]) and its kin: a NULL bound is infinite.
template <type_oid R>
ROW_FN(range_construct)
{
    UNUSED_ROW;
    const range_shape* s = range_of(R);
    std::string_view flags = "[)";
    if (a.size() > 2)
    {
        if (n[2])
        {
            e = err("22000", "range constructor flags argument must not be null");
            return false;
        }
        flags = sv(a[2]);
        if (flags.size() != 2 || (flags[0] != '[' && flags[0] != '(') || (flags[1] != ']' && flags[1] != ')'))
        {
            e = err("42601", "invalid range bound flags");
            e.hint = "Valid values are \"[]\", \"[)\", \"(]\", and \"()\".";
            return false;
        }
    }
    range_value r;
    r.empty = false;
    r.lo = range_bound{n[0] ? datum{} : a[0], n[0], flags[0] == '[', true};
    r.hi = range_bound{n[1] ? datum{} : a[1], n[1], flags[1] == ']', false};
    return range_result(cx, *s, r, o, e);
}

// int4multirange() (Kind 0), (range) (1), (VARIADIC range[]) (2).
template <type_oid M, int Kind>
ROW_FN(multirange_construct)
{
    UNUSED_ROW;
    const range_shape* s = range_of(M);
    arena ar;
    std::vector<range_value> rs;
    if (Kind != 0)
    {
        if (Kind == 1)
            ranges_of(*s, s->oid, a[0], ar, rs);
        else
            // VARIADIC: each argument one range, an array spread by the plan.
            for (size_t i = 0; i < a.size(); ++i)
            {
                if (n[i])
                {
                    e = err("22004", "multirange values cannot contain null members");
                    return false;
                }
                range_value r;
                range_read(s->subtype, a[i].s, ar, r);
                rs.push_back(r);
            }
    }
    o.s = multirange_write(range_subtype(*s), std::move(rs), *cx.out);
    return true;
}

// range_agg: the state is each range's bytes behind its length, merged once at the end.
ROW_FN(range_agg_step)
{
    UNUSED_ROW;
    std::string scratch;
    if (n[1])
    {
        if (n[0])
            return on = true, true;
        o = a[0];
        return true;
    }
    std::string& st = agg_target(cx, a[0], n[0], {}, scratch);
    const range_shape* s = range_of(arg_of(cx, 0));
    if (!s)
        return e = err("42804", "could not determine polymorphic range type"), false;
    const auto put = [&](std::string_view b) {
        uint64_t v = b.size();
        while (v >= 0x80)
            st += static_cast<char>(v | 0x80), v >>= 7;
        st += static_cast<char>(v);
        st += b;
    };
    if (arg_of(cx, 0) == s->oid)
        put(sv(a[1]));
    else
    {
        arena ar;
        std::vector<range_value> rs;
        multirange_read(s->subtype, a[1].s, ar, rs);
        std::string one;
        for (const range_value& r : rs)
        {
            one.clear();
            range_write(s->subtype, r, one);
            put(one);
        }
    }
    o = agg_out(cx, st, scratch);
    return true;
}

// range_agg's final over a fixed-width subtype: each range as its two keys, sorted and merged as multirange_write
// merges (the next one starting at most one rank past where the last ends touches it), written back.
template <size_t W>
bytes_view range_agg_fixed(std::string_view st, arena& out)
{
    using kr = key_range<W>;
    using key = typename kr::key;
    std::vector<std::pair<key, key>> v;
    for (size_t at = 0; at < st.size();)
    {
        uint64_t len = 0;
        for (int shift = 0; at < st.size(); shift += 7)
        {
            const uint8_t b = static_cast<uint8_t>(st[at++]);
            len |= uint64_t{b & 0x7fu} << shift;
            if (!(b & 0x80))
                break;
        }
        kr x;
        x.read(bytes_view{st.data() + at, static_cast<uint32_t>(len)});
        if (!x.empty)
            v.emplace_back(x.lo, x.hi);
        at += len;
    }
    std::sort(v.begin(), v.end());
    size_t n = 0;
    for (const auto& r : v)
    {
        if (n && r.first <= v[n - 1].second + 1)
            v[n - 1].second = std::max(v[n - 1].second, r.second);
        else
            v[n++] = r;
    }
    const auto varint = [](std::string& s, uint64_t x) {
        while (x >= 0x80)
            s += static_cast<char>(x | 0x80), x >>= 7;
        s += static_cast<char>(x);
    };
    const auto value = [](std::string& s, key k) {
        const uint64_t u = static_cast<uint64_t>(k >> 2) ^ (W == 4 ? 0x80000000u : 0x8000000000000000u);
        char b[8];
        std::memcpy(b, &u, 8);
        s.append(b, W);
    };
    std::string s;
    varint(s, n);
    for (size_t i = 0; i < n; ++i)
    {
        const key lo = v[i].first, hi = v[i].second;
        const bool li = lo == 0, ui = hi == key{2} << kr::cls;
        uint8_t f = 0;
        if (li)
            f |= range_flags::lb_inf;
        else if ((lo & 3) == 1)
            f |= range_flags::lb_inc;
        if (ui)
            f |= range_flags::ub_inf;
        else if ((hi & 3) == 1)
            f |= range_flags::ub_inc;
        varint(s, 1 + (li ? 0 : W) + (ui ? 0 : W));
        s += static_cast<char>(f);
        if (!li)
            value(s, lo);
        if (!ui)
            value(s, hi);
    }
    return out.copy(s);
}

ROW_FN(range_agg_final)
{
    UNUSED_ROW;
    const range_shape* s = range_of(arg_of(cx, 0));
    if (!s)
        return e = err("42804", "could not determine polymorphic range type"), false;
    switch (fixed_width(s->subtype))
    {
    case 4: return o.s = range_agg_fixed<4>(sv(a[0]), *cx.out), true;
    case 8: return o.s = range_agg_fixed<8>(sv(a[0]), *cx.out), true;
    default: break;
    }
    arena ar;
    std::vector<range_value> rs;
    const std::string_view st = sv(a[0]);
    for (size_t at = 0; at < st.size();)
    {
        uint64_t len = 0;
        for (int shift = 0; at < st.size(); shift += 7)
        {
            const uint8_t b = static_cast<uint8_t>(st[at++]);
            len |= uint64_t{b & 0x7fu} << shift;
            if (!(b & 0x80))
                break;
        }
        range_value r;
        range_read(s->subtype, bytes_view{st.data() + at, static_cast<uint32_t>(len)}, ar, r);
        rs.push_back(r);
        at += len;
    }
    o.s = multirange_write(range_subtype(*s), std::move(rs), *cx.out);
    return true;
}

ROW_FN(range_intersect_agg_step)
{
    UNUSED_ROW;
    if (n[1] || n[0])
    {
        o = n[1] ? a[0] : a[1];
        on = n[1] && n[0];
        if (!on)
            o.s = cx.out->copy(sv(o));
        return true;
    }
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    const type_ref sub = range_subtype(*s);
    if (arg_of(cx, 0) == s->oid)
    {
        range_value x, y;
        range_read(s->subtype, a[0].s, ar, x);
        range_read(s->subtype, a[1].s, ar, y);
        return range_result(cx, *s, range_intersect(sub, x, y), o, e);
    }
    std::vector<range_value> l, r;
    multirange_read(s->subtype, a[0].s, ar, l);
    multirange_read(s->subtype, a[1].s, ar, r);
    o.s = multirange_write(sub, mr_intersect(sub, l, r), *cx.out);
    return true;
}

// The constructor of a range CREATE TYPE AS RANGE made: its first argument a NULL of the range, which types it.
ROW_FN(range_construct_user)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    std::string_view flags = "[)";
    if (n[3])
    {
        e = err("22000", "range constructor flags argument must not be null");
        return false;
    }
    flags = sv(a[3]);
    if (flags.size() != 2 || (flags[0] != '[' && flags[0] != '(') || (flags[1] != ']' && flags[1] != ')'))
    {
        e = err("42601", "invalid range bound flags");
        e.hint = "Valid values are \"[]\", \"[)\", \"(]\", and \"()\".";
        return false;
    }
    range_value r;
    r.empty = false;
    r.lo = range_bound{n[1] ? datum{} : a[1], n[1], flags[0] == '[', true};
    r.hi = range_bound{n[2] ? datum{} : a[2], n[2], flags[1] == ']', false};
    return range_result(cx, *s, r, o, e);
}

// A multirange with one range more, for the constructors of a multirange CREATE TYPE AS RANGE made.
ROW_FN(multirange_add)
{
    UNUSED_ROW;
    const range_shape* s = shape_at(cx, 0, e);
    if (!s)
        return false;
    arena ar;
    std::vector<range_value> l, r;
    ranges_of(*s, s->multirange, a[0], ar, l);
    ranges_of(*s, s->oid, a[1], ar, r);
    l.insert(l.end(), r.begin(), r.end());
    o.s = multirange_write(range_subtype(*s), std::move(l), *cx.out);
    return true;
}

}   // namespace

void register_ranges(registry& g)
{
    using namespace types;
    constexpr type_oid R = anyrange, M = anymultirange, E = anyelement;
    // The comparisons and the relations, each under the name Postgres' pg_operator gives it.
    const auto cmp_ops = [&](type_oid t) {
        add_op(g, "=", t, t, bool_, range_cmp_op<0>, "=", "<>");
        add_op(g, "<>", t, t, bool_, range_cmp_op<1>, "<>", "=");
        add_op(g, "<", t, t, bool_, range_cmp_op<2>, ">", ">=");
        add_op(g, "<=", t, t, bool_, range_cmp_op<3>, ">=", ">");
        add_op(g, ">", t, t, bool_, range_cmp_op<4>, "<", "<=");
        add_op(g, ">=", t, t, bool_, range_cmp_op<5>, "<=", "<");
    };
    cmp_ops(R);
    cmp_ops(M);
    add_fn(g, "range_cmp", {R, R}, int4, range_cmp_fn);
    add_fn(g, "multirange_cmp", {M, M}, int4, range_cmp_fn);
    for (const auto& [l, r] : {std::pair{R, R}, std::pair{R, M}, std::pair{M, R}, std::pair{M, M}})
    {
        add_op(g, "&&", l, r, bool_, range_rel<rel::overlaps>, "&&");
        add_op(g, "@>", l, r, bool_, range_rel<rel::contains>, "<@");
        add_op(g, "<@", l, r, bool_, range_rel<rel::contained>, "@>");
        add_op(g, "<<", l, r, bool_, range_rel<rel::before>, ">>");
        add_op(g, ">>", l, r, bool_, range_rel<rel::after>, "<<");
        add_op(g, "&<", l, r, bool_, range_rel<rel::overleft>);
        add_op(g, "&>", l, r, bool_, range_rel<rel::overright>);
        add_op(g, "-|-", l, r, bool_, range_rel<rel::adjacent>, "-|-");
    }
    // Their batch forms, on every function registered above with one of them.
    const auto batch = [&]<rel K>() {
        for (func_info& f : g.funcs)
            if (f.fn == range_rel<K>)
                f.batch = range_rel_rows<K>;
    };
    batch.operator()<rel::overlaps>();
    batch.operator()<rel::contains>();
    batch.operator()<rel::contained>();
    batch.operator()<rel::before>();
    batch.operator()<rel::after>();
    batch.operator()<rel::overleft>();
    batch.operator()<rel::overright>();
    batch.operator()<rel::adjacent>();
    add_op(g, "@>", R, E, bool_, range_elem<false>, "<@");
    add_op(g, "<@", E, R, bool_, range_elem<true>, "@>");
    add_op(g, "@>", M, E, bool_, range_elem<false>, "<@");
    add_op(g, "<@", E, M, bool_, range_elem<true>, "@>");
    add_op(g, "+", R, R, R, range_plus, "+");
    add_op(g, "*", R, R, R, range_times, "*");
    add_op(g, "-", R, R, R, range_minus_fn);
    add_op(g, "+", M, M, M, multirange_set<0>, "+");
    add_op(g, "*", M, M, M, multirange_set<1>, "*");
    add_op(g, "-", M, M, M, multirange_set<2>);

    add_fn(g, "lower", {R}, E, range_part<0>);
    add_fn(g, "upper", {R}, E, range_part<1>);
    add_fn(g, "isempty", {R}, bool_, range_part<2>);
    add_fn(g, "lower_inc", {R}, bool_, range_part<3>);
    add_fn(g, "upper_inc", {R}, bool_, range_part<4>);
    add_fn(g, "lower_inf", {R}, bool_, range_part<5>);
    add_fn(g, "upper_inf", {R}, bool_, range_part<6>);
    add_fn(g, "lower", {M}, E, range_part<0>);
    add_fn(g, "upper", {M}, E, range_part<1>);
    add_fn(g, "isempty", {M}, bool_, range_part<2>);
    add_fn(g, "lower_inc", {M}, bool_, range_part<3>);
    add_fn(g, "upper_inc", {M}, bool_, range_part<4>);
    add_fn(g, "lower_inf", {M}, bool_, range_part<5>);
    add_fn(g, "upper_inf", {M}, bool_, range_part<6>);
    add_fn(g, "range_merge", {R, R}, R, range_merge2);
    add_fn(g, "range_merge", {M}, R, multirange_merge);
    add_fn(g, "multirange", {R}, M, multirange_of_range);
    add_srf(g, "unnest", {M}, R);
    add_agg(g, "range_agg", {R}, M, type_ref{bytea, -1}, range_agg_step, range_agg_final, true, false);
    add_agg(g, "range_agg", {M}, M, type_ref{bytea, -1}, range_agg_step, range_agg_final, true, false);
    add_agg(g, "range_intersect_agg", {R}, R, type_ref{bytea, -1}, range_intersect_agg_step, nullptr, true, false);
    add_agg(g, "range_intersect_agg", {M}, M, type_ref{bytea, -1}, range_intersect_agg_step, nullptr, true, false);

    add_fn(g, "socketley_range_construct", {R, E, E, text}, R, range_construct_user, false);
    add_fn(g, "socketley_multirange_add", {M, R}, M, multirange_add);
    // The constructors, not strict: a NULL bound is an infinite one.
    add_fn(g, "int4range", {int4, int4}, int4range, range_construct<int4range>, false);
    add_fn(g, "int4range", {int4, int4, text}, int4range, range_construct<int4range>, false);
    add_fn(g, "int8range", {int8, int8}, int8range, range_construct<int8range>, false);
    add_fn(g, "int8range", {int8, int8, text}, int8range, range_construct<int8range>, false);
    add_fn(g, "numrange", {types::numeric, types::numeric}, numrange, range_construct<numrange>, false);
    add_fn(g, "numrange", {types::numeric, types::numeric, text}, numrange, range_construct<numrange>, false);
    add_fn(g, "tsrange", {timestamp, timestamp}, tsrange, range_construct<tsrange>, false);
    add_fn(g, "tsrange", {timestamp, timestamp, text}, tsrange, range_construct<tsrange>, false);
    add_fn(g, "tstzrange", {timestamptz, timestamptz}, tstzrange, range_construct<tstzrange>, false);
    add_fn(g, "tstzrange", {timestamptz, timestamptz, text}, tstzrange, range_construct<tstzrange>, false);
    add_fn(g, "daterange", {date, date}, daterange, range_construct<daterange>, false);
    add_fn(g, "daterange", {date, date, text}, daterange, range_construct<daterange>, false);
    const auto mctor = [&](std::string_view name, type_oid m, type_oid r, row_fn none, row_fn one, row_fn many) {
        add_fn(g, name, {}, m, none);
        add_fn(g, name, {r}, m, many, false, volatility::immutable, true);
        add_cast(g, r, m, cast_context::explicit_, one);
    };
#define MULTIRANGE_CTOR(name, r)                                                                                       \
    mctor(#name "multirange", name##multirange, r, multirange_construct<name##multirange, 0>,                        \
          multirange_construct<name##multirange, 1>, multirange_construct<name##multirange, 2>)
    MULTIRANGE_CTOR(int4, int4range);
    MULTIRANGE_CTOR(int8, int8range);
    MULTIRANGE_CTOR(num, numrange);
    MULTIRANGE_CTOR(ts, tsrange);
    MULTIRANGE_CTOR(tstz, tstzrange);
    MULTIRANGE_CTOR(date, daterange);
#undef MULTIRANGE_CTOR
}

}   // namespace socketley::sql::db::fn
