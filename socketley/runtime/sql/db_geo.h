#pragma once
// The geometric types point and box (plan sqlext_P58 6.4): a point is two float8, a box its high and then its low
// corner, kept in the datum's bytes as the host writes doubles.  The relations follow Postgres' geo_ops.c, fuzzy by
// its EPSILON where it is.
#include <cmath>
#include <cstring>
#include <string>
#include <string_view>

#include "db_types.h"

namespace socketley::sql::db
{

struct geo_point
{
    double x{0}, y{0};
};

struct geo_box
{
    geo_point high, low;
};

inline bool is_geometric(type_oid t) { return t == types::point || t == types::box; }

inline geo_point geo_point_of(bytes_view b)
{
    geo_point p;
    if (b.n >= sizeof p)
        std::memcpy(&p, b.p, sizeof p);
    return p;
}

inline geo_box geo_box_of(bytes_view b)
{
    geo_box x;
    if (b.n >= sizeof x)
        std::memcpy(&x, b.p, sizeof x);
    return x;
}

inline bytes_view geo_point_put(const geo_point& p, arena& a)
{
    return a.copy(std::string_view(reinterpret_cast<const char*>(&p), sizeof p));
}

inline bytes_view geo_box_put(const geo_box& x, arena& a)
{
    return a.copy(std::string_view(reinterpret_cast<const char*>(&x), sizeof x));
}

namespace geo
{

inline constexpr double epsilon = 1.0e-06;

inline bool fp_eq(double a, double b) { return a == b || std::fabs(a - b) <= epsilon; }
inline bool fp_lt(double a, double b) { return b - a > epsilon; }
inline bool fp_le(double a, double b) { return a - b <= epsilon; }
inline bool fp_gt(double a, double b) { return a - b > epsilon; }
inline bool fp_ge(double a, double b) { return b - a <= epsilon; }

// float8_lt and float8_gt: NaN above every other value.
inline bool f8_lt(double a, double b) { return std::isnan(b) ? !std::isnan(a) : !std::isnan(a) && a < b; }
inline bool f8_gt(double a, double b) { return std::isnan(a) ? !std::isnan(b) : !std::isnan(b) && a > b; }
inline bool f8_eq(double a, double b) { return std::isnan(a) ? std::isnan(b) : !std::isnan(b) && a == b; }

// pg_hypot, which Postgres 19 answers with the C library's hypot.
inline double hypot(double x, double y) { return std::hypot(x, y); }

inline double distance(const geo_point& a, const geo_point& b) { return hypot(a.x - b.x, a.y - b.y); }
inline bool same(const geo_point& a, const geo_point& b)
{
    return (fp_eq(a.x, b.x) && fp_eq(a.y, b.y)) || (f8_eq(a.x, b.x) && f8_eq(a.y, b.y));
}

// box_construct: the corners of two points, the greater of each coordinate the high one.
inline geo_box make_box(const geo_point& a, const geo_point& b)
{
    geo_box x;
    x.high.x = f8_gt(a.x, b.x) ? a.x : b.x;
    x.low.x = f8_gt(a.x, b.x) ? b.x : a.x;
    x.high.y = f8_gt(a.y, b.y) ? a.y : b.y;
    x.low.y = f8_gt(a.y, b.y) ? b.y : a.y;
    return x;
}

inline geo_point center(const geo_box& b) { return {(b.high.x + b.low.x) / 2.0, (b.high.y + b.low.y) / 2.0}; }
inline double width(const geo_box& b) { return b.high.x - b.low.x; }
inline double height(const geo_box& b) { return b.high.y - b.low.y; }
inline double area(const geo_box& b) { return width(b) * height(b); }

inline bool overlaps(const geo_box& a, const geo_box& b)
{
    return fp_le(a.low.x, b.high.x) && fp_le(b.low.x, a.high.x) && fp_le(a.low.y, b.high.y) && fp_le(b.low.y, a.high.y);
}
inline bool contains(const geo_box& a, const geo_box& b)
{
    return fp_ge(a.high.x, b.high.x) && fp_le(a.low.x, b.low.x) && fp_ge(a.high.y, b.high.y) && fp_le(a.low.y, b.low.y);
}
inline bool contains(const geo_box& b, const geo_point& p)
{
    return b.high.x >= p.x && b.low.x <= p.x && b.high.y >= p.y && b.low.y <= p.y;
}
// The distance from a point to the nearest point of a box, 0 inside it.
inline double distance(const geo_point& p, const geo_box& b)
{
    if (contains(b, p))
        return 0.0;
    const geo_point c{std::fmin(std::fmax(p.x, b.low.x), b.high.x), std::fmin(std::fmax(p.y, b.low.y), b.high.y)};
    return distance(c, p);
}

}   // namespace geo

// point_in and box_in into a datum of `t`; false with Postgres' refusal.
bool geo_from_text(type_oid t, std::string_view text, arena& a, datum& out, db_error& e);
// point_out and box_out.
void geo_to_text(type_oid t, const datum& d, std::string& out, const zone* tz);

}   // namespace socketley::sql::db
