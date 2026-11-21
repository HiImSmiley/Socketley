#pragma once
// Distances and areas on the earth as Meilisearch reckons them: a sphere of 6,371 km, a box given by its north-east
// and south-west corners (which may cross the antimeridian), and a polygon by its corners.
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <vector>

namespace socketley::search::geo
{

inline constexpr double earth_m = 6371000.0;

inline double haversine_m(double lat1, double lng1, double lat2, double lng2)
{
    constexpr double rad = 3.14159265358979323846 / 180.0;
    const double dlat = (lat2 - lat1) * rad, dlng = (lng2 - lng1) * rad;
    const double a = std::sin(dlat / 2) * std::sin(dlat / 2) +
                     std::cos(lat1 * rad) * std::cos(lat2 * rad) * std::sin(dlng / 2) * std::sin(dlng / 2);
    return 2 * earth_m * std::asin(std::min(1.0, std::sqrt(a)));
}

inline bool in_box(double top, double right, double bottom, double left, double lat, double lng)
{
    if (lat > top || lat < bottom)
        return false;
    return left <= right ? (lng >= left && lng <= right) : (lng >= left || lng <= right);
}

// `poly` holds lat, lng pairs; the ray test, with the border inside.
inline bool in_polygon(const std::vector<double>& poly, double lat, double lng)
{
    const size_t n = poly.size() / 2;
    bool in = false;
    for (size_t i = 0, j = n - 1; i < n; j = i++)
    {
        const double yi = poly[2 * i], xi = poly[2 * i + 1], yj = poly[2 * j], xj = poly[2 * j + 1];
        if ((yi > lat) != (yj > lat) && lng < (xj - xi) * (lat - yi) / (yj - yi) + xi)
            in = !in;
        if (yi == lat && xi == lng)
            return true;
    }
    return in;
}

}   // namespace socketley::search::geo
