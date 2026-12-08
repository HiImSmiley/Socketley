// The functions, operators and casts of point and box (plan sqlext_P58 6.4), as Postgres' geo_ops.c answers them.
#include "db_funcs_registry.h"
#include "db_geo.h"

namespace socketley::sql::db::fn
{

namespace
{

using geo::fp_eq, geo::fp_ge, geo::fp_gt, geo::fp_le, geo::fp_lt;

geo_point pt(const datum& d) { return geo_point_of(d.s); }
geo_box bx(const datum& d) { return geo_box_of(d.s); }

bool put(eval_context& cx, datum& o, const geo_point& p) { return o.s = geo_point_put(p, *cx.out), true; }
bool put(eval_context& cx, datum& o, const geo_box& b) { return o.s = geo_box_put(b, *cx.out), true; }

geo_point mul(const geo_point& a, const geo_point& b) { return {a.x * b.x - a.y * b.y, a.x * b.y + a.y * b.x}; }

bool div(const geo_point& a, const geo_point& b, geo_point& out, db_error& e)
{
    const double d = b.x * b.x + b.y * b.y;
    if (d == 0.0)
    {
        e = err("22012", "division by zero");
        return false;
    }
    out = {(a.x * b.x + a.y * b.y) / d, (a.y * b.x - a.x * b.y) / d};
    return true;
}

ROW_FN(point_make)
{
    UNUSED_ROW;
    return put(cx, o, geo_point{a[0].f64, a[1].f64});
}

ROW_FN(box_make)
{
    UNUSED_ROW;
    return put(cx, o, geo::make_box(pt(a[0]), pt(a[1])));
}

ROW_FN(box_of_point)
{
    UNUSED_ROW;
    const geo_point p = pt(a[0]);
    return put(cx, o, geo_box{p, p});
}

ROW_FN(box_center_fn)
{
    UNUSED_ROW;
    return put(cx, o, geo::center(bx(a[0])));
}

// area, width, height.
template <int K>
ROW_FN(box_measure)
{
    UNUSED_ROW;
    const geo_box b = bx(a[0]);
    o.f64 = K == 0 ? geo::area(b) : K == 1 ? geo::width(b) : geo::height(b);
    return true;
}

ROW_FN(bound_box_fn)
{
    UNUSED_ROW;
    const geo_box l = bx(a[0]), r = bx(a[1]);
    return put(cx, o, geo_box{{std::fmax(l.high.x, r.high.x), std::fmax(l.high.y, r.high.y)},
                              {std::fmin(l.low.x, r.low.x), std::fmin(l.low.y, r.low.y)}});
}

// point + - * / point.
template <char K>
ROW_FN(point_arith)
{
    UNUSED_ROW;
    const geo_point l = pt(a[0]), r = pt(a[1]);
    geo_point p;
    switch (K)
    {
    case '+': p = {l.x + r.x, l.y + r.y}; break;
    case '-': p = {l.x - r.x, l.y - r.y}; break;
    case '*': p = mul(l, r); break;
    default:
        if (!div(l, r, p, e))
            return false;
    }
    return put(cx, o, p);
}

// box + - * / point: each corner moved, then the corners sorted again.
template <char K>
ROW_FN(box_arith)
{
    UNUSED_ROW;
    const geo_box b = bx(a[0]);
    const geo_point r = pt(a[1]);
    geo_point h, l;
    switch (K)
    {
    case '+': h = {b.high.x + r.x, b.high.y + r.y}, l = {b.low.x + r.x, b.low.y + r.y}; break;
    case '-': h = {b.high.x - r.x, b.high.y - r.y}, l = {b.low.x - r.x, b.low.y - r.y}; break;
    case '*': h = mul(b.high, r), l = mul(b.low, r); break;
    default:
        if (!div(b.high, r, h, e) || !div(b.low, r, l, e))
            return false;
    }
    return put(cx, o, geo::make_box(h, l));
}

// The relations of two points.
enum class prel : uint8_t { left, right, below, above, same, vertical, horizontal };

template <prel K>
ROW_FN(point_rel)
{
    UNUSED_ROW;
    const geo_point l = pt(a[0]), r = pt(a[1]);
    switch (K)
    {
    case prel::left: o.b = fp_lt(l.x, r.x); break;
    case prel::right: o.b = fp_gt(l.x, r.x); break;
    case prel::below: o.b = fp_lt(l.y, r.y); break;
    case prel::above: o.b = fp_gt(l.y, r.y); break;
    case prel::same: o.b = geo::same(l, r); break;
    case prel::vertical: o.b = fp_eq(l.x, r.x); break;
    default: o.b = fp_eq(l.y, r.y); break;
    }
    return true;
}

ROW_FN(point_distance)
{
    UNUSED_ROW;
    o.f64 = geo::distance(pt(a[0]), pt(a[1]));
    return true;
}

// The relations of two boxes.
enum class brel : uint8_t
{
    overlaps, contains, contained, left, overleft, right, overright, below, overbelow, above, overabove, below_eq,
    above_eq, same, lt, le, eq, gt, ge
};

template <brel K>
ROW_FN(box_rel)
{
    UNUSED_ROW;
    const geo_box l = bx(a[0]), r = bx(a[1]);
    switch (K)
    {
    case brel::overlaps: o.b = geo::overlaps(l, r); break;
    case brel::contains: o.b = geo::contains(l, r); break;
    case brel::contained: o.b = geo::contains(r, l); break;
    case brel::left: o.b = fp_lt(l.high.x, r.low.x); break;
    case brel::overleft: o.b = fp_le(l.high.x, r.high.x); break;
    case brel::right: o.b = fp_gt(l.low.x, r.high.x); break;
    case brel::overright: o.b = fp_ge(l.low.x, r.low.x); break;
    case brel::below: o.b = fp_lt(l.high.y, r.low.y); break;
    case brel::overbelow: o.b = fp_le(l.high.y, r.high.y); break;
    case brel::above: o.b = fp_gt(l.low.y, r.high.y); break;
    case brel::overabove: o.b = fp_ge(l.low.y, r.low.y); break;
    case brel::below_eq: o.b = fp_le(l.high.y, r.low.y); break;
    case brel::above_eq: o.b = fp_ge(l.low.y, r.high.y); break;
    case brel::same: o.b = geo::same(l.high, r.high) && geo::same(l.low, r.low); break;
    case brel::lt: o.b = fp_lt(geo::area(l), geo::area(r)); break;
    case brel::le: o.b = fp_le(geo::area(l), geo::area(r)); break;
    case brel::eq: o.b = fp_eq(geo::area(l), geo::area(r)); break;
    case brel::gt: o.b = fp_gt(geo::area(l), geo::area(r)); break;
    default: o.b = fp_ge(geo::area(l), geo::area(r)); break;
    }
    return true;
}

// box # box: the overlap, NULL where there is none.
ROW_FN(box_intersect_fn)
{
    UNUSED_ROW;
    const geo_box l = bx(a[0]), r = bx(a[1]);
    if (!geo::overlaps(l, r))
        return on = true, true;
    return put(cx, o, geo_box{{std::fmin(l.high.x, r.high.x), std::fmin(l.high.y, r.high.y)},
                              {std::fmax(l.low.x, r.low.x), std::fmax(l.low.y, r.low.y)}});
}

// box <-> box: the distance of the centers.
ROW_FN(box_distance)
{
    UNUSED_ROW;
    o.f64 = geo::distance(geo::center(bx(a[0])), geo::center(bx(a[1])));
    return true;
}

// point <@ box, box @> point; point <-> box, box <-> point.
template <bool BoxFirst>
ROW_FN(point_in_box)
{
    UNUSED_ROW;
    o.b = geo::contains(bx(a[BoxFirst ? 0 : 1]), pt(a[BoxFirst ? 1 : 0]));
    return true;
}

template <bool BoxFirst>
ROW_FN(point_box_distance)
{
    UNUSED_ROW;
    o.f64 = geo::distance(pt(a[BoxFirst ? 1 : 0]), bx(a[BoxFirst ? 0 : 1]));
    return true;
}

// The assignments point[k] = x and box[k] = p of an UPDATE.
ROW_FN(point_assign)
{
    UNUSED_ROW;
    if (n[0] || n[1] || n[2])
        return on = n[0], o = a[0], true;
    geo_point p = pt(a[0]);
    const int32_t k = a[1].i32;
    if (k != 0 && k != 1)
    {
        e = err("2202E", "array subscript out of range");
        return false;
    }
    (k == 0 ? p.x : p.y) = a[2].f64;
    return put(cx, o, p);
}

ROW_FN(box_assign)
{
    UNUSED_ROW;
    if (n[0] || n[1] || n[2])
        return on = n[0], o = a[0], true;
    geo_box b = bx(a[0]);
    const int32_t k = a[1].i32;
    if (k != 0 && k != 1)
    {
        e = err("2202E", "array subscript out of range");
        return false;
    }
    (k == 0 ? b.high : b.low) = pt(a[2]);
    return put(cx, o, b);
}

}   // namespace

void register_geo(registry& g)
{
    using namespace types;
    constexpr type_oid P = point, B = box, F = float8;
    add_fn(g, "point", {F, F}, P, point_make);
    add_fn(g, "point", {B}, P, box_center_fn);
    add_fn(g, "box", {P, P}, B, box_make);
    add_fn(g, "box", {P}, B, box_of_point);
    add_fn(g, "area", {B}, F, box_measure<0>);
    add_fn(g, "width", {B}, F, box_measure<1>);
    add_fn(g, "height", {B}, F, box_measure<2>);
    add_fn(g, "center", {B}, P, box_center_fn);
    add_fn(g, "bound_box", {B, B}, B, bound_box_fn);
    add_fn(g, "box_intersect", {B, B}, B, box_intersect_fn);
    add_fn(g, "array_assign", {P, int4, F}, P, point_assign, false);
    add_fn(g, "array_assign", {B, int4, P}, B, box_assign, false);
    add_cast(g, B, P, cast_context::explicit_, box_center_fn);
    add_cast(g, P, B, cast_context::explicit_, box_of_point);

    add_op(g, "+", P, P, P, point_arith<'+'>, "+");
    add_op(g, "-", P, P, P, point_arith<'-'>);
    add_op(g, "*", P, P, P, point_arith<'*'>, "*");
    add_op(g, "/", P, P, P, point_arith<'/'>);
    add_op(g, "<->", P, P, F, point_distance, "<->");
    add_op(g, "<<", P, P, bool_, point_rel<prel::left>, ">>");
    add_op(g, ">>", P, P, bool_, point_rel<prel::right>, "<<");
    add_op(g, "<<|", P, P, bool_, point_rel<prel::below>, "|>>");
    add_op(g, "|>>", P, P, bool_, point_rel<prel::above>, "<<|");
    add_op(g, "<^", P, P, bool_, point_rel<prel::below>, ">^");
    add_op(g, ">^", P, P, bool_, point_rel<prel::above>, "<^");
    add_op(g, "~=", P, P, bool_, point_rel<prel::same>, "~=");
    add_op(g, "?|", P, P, bool_, point_rel<prel::vertical>, "?|");
    add_op(g, "?-", P, P, bool_, point_rel<prel::horizontal>, "?-");
    add_op(g, "<@", P, B, bool_, point_in_box<false>, "@>");
    add_op(g, "@>", B, P, bool_, point_in_box<true>, "<@");
    add_op(g, "<->", P, B, F, point_box_distance<false>, "<->");
    add_op(g, "<->", B, P, F, point_box_distance<true>, "<->");

    add_op(g, "&&", B, B, bool_, box_rel<brel::overlaps>, "&&");
    add_op(g, "@>", B, B, bool_, box_rel<brel::contains>, "<@");
    add_op(g, "<@", B, B, bool_, box_rel<brel::contained>, "@>");
    add_op(g, "<<", B, B, bool_, box_rel<brel::left>);
    add_op(g, "&<", B, B, bool_, box_rel<brel::overleft>);
    add_op(g, ">>", B, B, bool_, box_rel<brel::right>);
    add_op(g, "&>", B, B, bool_, box_rel<brel::overright>);
    add_op(g, "<<|", B, B, bool_, box_rel<brel::below>);
    add_op(g, "&<|", B, B, bool_, box_rel<brel::overbelow>);
    add_op(g, "|>>", B, B, bool_, box_rel<brel::above>);
    add_op(g, "|&>", B, B, bool_, box_rel<brel::overabove>);
    add_op(g, "<^", B, B, bool_, box_rel<brel::below_eq>);
    add_op(g, ">^", B, B, bool_, box_rel<brel::above_eq>);
    add_op(g, "~=", B, B, bool_, box_rel<brel::same>, "~=");
    add_op(g, "<", B, B, bool_, box_rel<brel::lt>, ">", ">=");
    add_op(g, "<=", B, B, bool_, box_rel<brel::le>, ">=", ">");
    add_op(g, "=", B, B, bool_, box_rel<brel::eq>, "=");
    add_op(g, ">", B, B, bool_, box_rel<brel::gt>, "<", "<=");
    add_op(g, ">=", B, B, bool_, box_rel<brel::ge>, "<=", "<");
    add_op(g, "#", B, B, B, box_intersect_fn, "#");
    add_op(g, "<->", B, B, F, box_distance, "<->");
    add_op(g, "@@", 0, B, P, box_center_fn);
    add_op(g, "+", B, P, B, box_arith<'+'>);
    add_op(g, "-", B, P, B, box_arith<'-'>);
    add_op(g, "*", B, P, B, box_arith<'*'>);
    add_op(g, "/", B, P, B, box_arith<'/'>);
}

}   // namespace socketley::sql::db::fn
