// GEO, as Redis keeps it: points in a sorted set, each scored by its 52-bit geohash (latitude and longitude of
// 26 bits each, interleaved), searched by the cell holding the centre and its eight neighbours at a step chosen from
// the radius, distances by the haversine formula on a sphere of Redis's radius.  Written from the geohash scheme as
// Redis documents it, so the scores, the cells walked and the order of an unsorted answer are Redis's.
#include "cache_instance.h"
#include "cache_ext_impl.h"

#include <algorithm>
#include <cstdio>

namespace
{

constexpr double lat_min = -85.05112878, lat_max = 85.05112878, lon_min = -180, lon_max = 180;
constexpr int step_max = 26;
constexpr double earth_r = 6372797.560856;
constexpr double mercator_max = 20037726.37;
constexpr double d_r = 3.14159265358979323846 / 180.0;

double deg_rad(double a) { return a * d_r; }
double rad_deg(double a) { return a / d_r; }

// The bits of x on the even positions and of y on the odd ones.
uint64_t spread(uint32_t v)
{
    uint64_t x = v;
    x = (x | (x << 16)) & 0x0000FFFF0000FFFFULL;
    x = (x | (x << 8)) & 0x00FF00FF00FF00FFULL;
    x = (x | (x << 4)) & 0x0F0F0F0F0F0F0F0FULL;
    x = (x | (x << 2)) & 0x3333333333333333ULL;
    x = (x | (x << 1)) & 0x5555555555555555ULL;
    return x;
}
uint32_t squash(uint64_t x)
{
    x &= 0x5555555555555555ULL;
    x = (x | (x >> 1)) & 0x3333333333333333ULL;
    x = (x | (x >> 2)) & 0x0F0F0F0F0F0F0F0FULL;
    x = (x | (x >> 4)) & 0x00FF00FF00FF00FFULL;
    x = (x | (x >> 8)) & 0x0000FFFF0000FFFFULL;
    x = (x | (x >> 16)) & 0x00000000FFFFFFFFULL;
    return static_cast<uint32_t>(x);
}

struct cell
{
    uint64_t bits{0};
    int step{0};
    bool zero() const { return bits == 0 && step == 0; }
};
struct area
{
    double lat_lo, lat_hi, lon_lo, lon_hi;
};

bool encode(double lon, double lat, int step, cell& out, double la_lo = lat_min, double la_hi = lat_max,
            double lo_lo = lon_min, double lo_hi = lon_max)
{
    if (lon > lon_max || lon < lon_min || lat > lat_max || lat < lat_min) return false;
    if (lat < la_lo || lat > la_hi || lon < lo_lo || lon > lo_hi) return false;
    const double lat_off = (lat - la_lo) / (la_hi - la_lo) * static_cast<double>(1ULL << step);
    const double lon_off = (lon - lo_lo) / (lo_hi - lo_lo) * static_cast<double>(1ULL << step);
    out.step = step;
    out.bits = spread(static_cast<uint32_t>(lat_off)) | (spread(static_cast<uint32_t>(lon_off)) << 1);
    return true;
}

area decode(const cell& c)
{
    const uint32_t ilat = squash(c.bits), ilon = squash(c.bits >> 1);
    const double n = static_cast<double>(1ULL << c.step);
    return { lat_min + (ilat * 1.0 / n) * (lat_max - lat_min), lat_min + ((ilat + 1) * 1.0 / n) * (lat_max - lat_min),
             lon_min + (ilon * 1.0 / n) * (lon_max - lon_min), lon_min + ((ilon + 1) * 1.0 / n) * (lon_max - lon_min) };
}

// A score's point: the centre of its 52-bit cell, held to the range.
void point_of(double score, double& lon, double& lat)
{
    const area a = decode({ static_cast<uint64_t>(score), step_max });
    lon = std::clamp((a.lon_lo + a.lon_hi) / 2, lon_min, lon_max);
    lat = std::clamp((a.lat_lo + a.lat_hi) / 2, lat_min, lat_max);
}

double score_of(double lon, double lat)
{
    cell c;
    encode(lon, lat, step_max, c);
    return static_cast<double>(c.bits);
}

// One cell over in longitude (the odd bits) or latitude (the even ones), wrapping.
void move(cell& c, int d, bool along_lon)
{
    if (d == 0) return;
    const uint64_t odd = 0xaaaaaaaaaaaaaaaaULL, even = 0x5555555555555555ULL;
    const uint64_t mine = along_lon ? odd : even, other = along_lon ? even : odd;
    uint64_t v = c.bits & mine;
    const uint64_t rest = c.bits & other;
    const uint64_t fill = other >> (64 - c.step * 2);
    if (d > 0) v = v + (fill + 1);
    else v = (v | fill) - (fill + 1);
    v &= mine >> (64 - c.step * 2);
    c.bits = v | rest;
}

double lat_distance(double lat1, double lat2) { return earth_r * std::fabs(deg_rad(lat2) - deg_rad(lat1)); }

double distance(double lon1, double lat1, double lon2, double lat2)
{
    const double v = std::sin((deg_rad(lon2) - deg_rad(lon1)) / 2);
    if (v == 0.0) return lat_distance(lat1, lat2);
    const double u = std::sin((deg_rad(lat2) - deg_rad(lat1)) / 2);
    const double a = u * u + std::cos(deg_rad(lat1)) * std::cos(deg_rad(lat2)) * v * v;
    return 2.0 * earth_r * std::asin(std::sqrt(a));
}

int steps_for(double range, double lat)
{
    if (range == 0) return 26;
    int step = 1;
    while (range < mercator_max)
    {
        range *= 2;
        ++step;
    }
    step -= 2;
    if (lat > 66 || lat < -66)
    {
        --step;
        if (lat > 80 || lat < -80) --step;
    }
    return std::clamp(step, 1, 26);
}

struct shape
{
    double lon{0}, lat{0};
    bool box{false};
    double radius{0}, width{0}, height{0};
    double unit{1};
};

// The centre's cell and its eight neighbours, in Redis's order (centre, N, S, E, W, NE, NW, SE, SW), the ones the
// shape cannot reach cleared.
void cells_for(const shape& s, cell out[9])
{
    const double h = s.unit * (s.box ? s.height / 2 : s.radius);
    const double w = s.unit * (s.box ? s.width / 2 : s.radius);
    const double lat_delta = rad_deg(h / earth_r);
    const double lon_top = rad_deg(w / earth_r / std::cos(deg_rad(s.lat + lat_delta)));
    const double lon_bottom = rad_deg(w / earth_r / std::cos(deg_rad(s.lat - lat_delta)));
    const bool south = s.lat < 0;
    const double min_lon = south ? s.lon - lon_bottom : s.lon - lon_top;
    const double max_lon = south ? s.lon + lon_bottom : s.lon + lon_top;
    const double min_lat = s.lat - lat_delta, max_lat = s.lat + lat_delta;
    const double r = s.unit * (s.box ? std::sqrt((s.width / 2) * (s.width / 2) + (s.height / 2) * (s.height / 2))
                                     : s.radius);
    int steps = steps_for(r, s.lat);
    cell c{}, nb[8];
    area a{};
    const auto around = [&] {
        encode(s.lon, s.lat, steps, c);
        // N, S, E, W, NE, NW, SE, SW.
        static constexpr int dx[8] = { 0, 0, 1, -1, 1, -1, 1, -1 }, dy[8] = { 1, -1, 0, 0, 1, 1, -1, -1 };
        for (int i = 0; i < 8; ++i)
        {
            nb[i] = c;
            move(nb[i], dx[i], true);
            move(nb[i], dy[i], false);
        }
        a = decode(c);
    };
    around();
    const area n = decode(nb[0]), so = decode(nb[1]), e = decode(nb[2]), wv = decode(nb[3]);
    const bool decrease = n.lat_hi < max_lat || so.lat_lo > min_lat || e.lon_hi < max_lon || wv.lon_lo > min_lon;
    if (steps > 1 && decrease)
    {
        --steps;
        around();
    }
    if (steps >= 2)
    {
        if (a.lat_lo < min_lat) nb[1] = nb[7] = nb[6] = cell{};
        if (a.lat_hi > max_lat) nb[0] = nb[4] = nb[5] = cell{};
        if (a.lon_lo < min_lon) nb[3] = nb[7] = nb[5] = cell{};
        if (a.lon_hi > max_lon) nb[2] = nb[6] = nb[4] = cell{};
    }
    out[0] = c;
    for (int i = 0; i < 8; ++i) out[i + 1] = nb[i];
}

struct hit
{
    std::string member;
    double score, dist, lon, lat;
};

bool within(const shape& s, double score, hit& h)
{
    point_of(score, h.lon, h.lat);
    if (!s.box)
    {
        h.dist = distance(s.lon, s.lat, h.lon, h.lat);
        return h.dist <= s.radius * s.unit;
    }
    if (lat_distance(h.lat, s.lat) > s.height * s.unit / 2) return false;
    if (distance(h.lon, h.lat, s.lon, h.lat) > s.width * s.unit / 2) return false;
    h.dist = distance(s.lon, s.lat, h.lon, h.lat);
    return true;
}

void search(ext_ctx& c, std::string_view key, const shape& s, size_t limit, std::vector<hit>& out)
{
    cell cells[9];
    cells_for(s, cells);
    int last = 0;
    std::vector<std::pair<std::string_view, double>> range;
    for (int i = 0; i < 9; ++i)
    {
        if (cells[i].zero()) continue;
        if (last && cells[i].bits == cells[last].bits && cells[i].step == cells[last].step) continue;
        if (!out.empty() && limit && out.size() >= limit) break;
        const int shift = 52 - cells[i].step * 2;
        const double lo = static_cast<double>(cells[i].bits << shift);
        const double hi = static_cast<double>((cells[i].bits + 1) << shift);
        range.clear();
        c.st.zrangebyscore(key, lo, hi, true, false, false, range);
        for (const auto& [m, sc] : range)
        {
            hit h;
            if (!within(s, sc, h)) continue;
            h.member.assign(m);
            h.score = sc;
            out.push_back(std::move(h));
            if (limit && out.size() >= limit) break;
        }
        last = i;
    }
}

bool zset_or_wrongtype(ext_ctx& c, std::string_view key)
{
    c.st.check_expiry(key);
    if (c.st.holds_other_type(key, 'z'))
    {
        c.out.wrongtype();
        return false;
    }
    return true;
}

bool lonlat(ext_ctx& c, std::string_view a, std::string_view b, double& lon, double& lat)
{
    if (!pf64(a, lon) || !pf64(b, lat))
    {
        c.out.err("ERR value is not a valid float");
        return false;
    }
    if (lon < lon_min || lon > lon_max || lat < lat_min || lat > lat_max)
    {
        char buf[160];
        std::snprintf(buf, sizeof buf, "ERR invalid longitude,latitude pair %f,%f", lon, lat);
        c.out.err(buf);
        return false;
    }
    return true;
}

double unit_of(ext_ctx& c, std::string_view u)
{
    if (ieq(u, "m")) return 1;
    if (ieq(u, "km")) return 1000;
    if (ieq(u, "ft")) return 0.3048;
    if (ieq(u, "mi")) return 1609.34;
    c.out.err("ERR unsupported unit provided. please use M, KM, FT, MI");
    return -1;
}

std::string fixed4(double d)
{
    char buf[400];
    const int n = std::snprintf(buf, sizeof buf, "%.4f", d);
    return std::string(buf, static_cast<size_t>(n));
}

void cmd_geoadd(ext_ctx& c)
{
    if (c.n < 5) return c.out.arity("geoadd");
    int at = 2;
    bool nx = false, xx = false;
    std::vector<std::string_view> z{ "zadd", c.a[1] };
    while (at < c.n)
    {
        if (ieq(c.a[at], "nx")) nx = true;
        else if (ieq(c.a[at], "xx")) xx = true;
        else if (!ieq(c.a[at], "ch")) break;
        z.push_back(c.a[at]);
        ++at;
    }
    if ((c.n - at) % 3 || (nx && xx)) return c.out.syntax();
    std::vector<std::string> scores;
    scores.reserve(static_cast<size_t>((c.n - at) / 3));
    for (int i = at; i < c.n; i += 3)
    {
        double lon = 0, lat = 0;
        if (!lonlat(c, c.a[i], c.a[i + 1], lon, lat)) return;
        scores.push_back(std::to_string(static_cast<uint64_t>(score_of(lon, lat))));
    }
    for (int i = at, k = 0; i < c.n; i += 3, ++k)
    {
        z.push_back(scores[static_cast<size_t>(k)]);
        z.push_back(c.a[i + 2]);
    }
    // Redis runs it as the ZADD it is: its reply, its replication, its notification.
    c.core(z);
}

void cmd_geohash(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("geohash");
    if (!zset_or_wrongtype(c, c.a[1])) return;
    static constexpr char alphabet[] = "0123456789bcdefghjkmnpqrstuvwxyz";
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        double sc = 0;
        if (!c.st.zscore(c.a[1], c.a[i], sc)) { c.out.null(); continue; }
        double lon = 0, lat = 0;
        point_of(sc, lon, lat);
        cell h;
        encode(lon, lat, 26, h, -90, 90, -180, 180);
        char buf[11];
        for (int j = 0; j < 11; ++j)
            buf[j] = alphabet[j == 10 ? 0 : (h.bits >> (52 - (j + 1) * 5)) & 0x1f];
        c.out.bulk(std::string_view(buf, 11));
    }
}

void cmd_geopos(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("geopos");
    if (!zset_or_wrongtype(c, c.a[1])) return;
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        double sc = 0;
        if (!c.st.zscore(c.a[1], c.a[i], sc)) { c.out.null_array(); continue; }
        double lon = 0, lat = 0;
        point_of(sc, lon, lat);
        c.out.arr(2);
        c.out.dbl(lon);
        c.out.dbl(lat);
    }
}

void cmd_geodist(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("geodist");
    double unit = 1;
    if (c.n == 5)
    {
        unit = unit_of(c, c.a[4]);
        if (unit < 0) return;
    }
    else if (c.n > 5)
        return c.out.syntax();
    if (!zset_or_wrongtype(c, c.a[1])) return;
    double s1 = 0, s2 = 0;
    if (!c.st.zscore(c.a[1], c.a[2], s1) || !c.st.zscore(c.a[1], c.a[3], s2)) return c.out.null();
    double x1, y1, x2, y2;
    point_of(s1, x1, y1);
    point_of(s2, x2, y2);
    c.out.bulk(fixed4(distance(x1, y1, x2, y2) / unit));
}

enum : int
{
    by_coords = 1,    // GEORADIUS
    by_member = 2,    // GEORADIUSBYMEMBER
    by_search = 4,    // GEOSEARCH
    search_store = 8, // GEOSEARCHSTORE
    no_store = 16     // the _RO forms
};

bool distance_arg(ext_ctx& c, std::string_view d, std::string_view u, double& radius, double& unit)
{
    if (!pf64(d, radius)) { c.out.err("ERR need numeric radius"); return false; }
    if (radius < 0) { c.out.err("ERR radius cannot be negative"); return false; }
    unit = unit_of(c, u);
    return unit >= 0;
}

void radius_generic(ext_ctx& c, int src, int flags)
{
    const std::string_view key = c.a[src];
    std::string_view store;
    bool storedist = false;
    c.st.check_expiry(key);
    if (c.st.holds_other_type(key, 'z')) return c.out.wrongtype();
    const bool exists = c.st.zcard(key) > 0;
    shape s;
    int base = 0;
    if (flags & by_coords)
    {
        base = 6;
        if (c.n < 6) return c.out.arity(lower(c.a[0]));
        if (!lonlat(c, c.a[2], c.a[3], s.lon, s.lat)) return;
        if (!distance_arg(c, c.a[4], c.a[5], s.radius, s.unit)) return;
    }
    else if (flags & by_member)
    {
        base = 5;
        if (c.n < 5) return c.out.arity(lower(c.a[0]));
        if (exists)
        {
            double sc = 0;
            if (!c.st.zscore(key, c.a[2], sc)) return c.out.err("ERR could not decode requested zset member");
            point_of(sc, s.lon, s.lat);
            if (!distance_arg(c, c.a[3], c.a[4], s.radius, s.unit)) return;
        }
    }
    else
    {
        base = (flags & search_store) ? 3 : 2;
        if (flags & search_store) store = c.a[1];
    }
    bool withdist = false, withhash = false, withcoord = false, any = false;
    bool frommember = false, fromloc = false, byradius = false, bybox = false;
    int sort = 0;   // 1 asc, 2 desc
    int64_t count = 0;
    const int rem = c.n - base;
    for (int i = 0; i < rem; ++i)
    {
        const std::string_view a = c.a[base + i];
        if (ieq(a, "withdist")) withdist = true;
        else if (ieq(a, "withhash")) withhash = true;
        else if (ieq(a, "withcoord")) withcoord = true;
        else if (ieq(a, "any")) any = true;
        else if (ieq(a, "asc")) sort = 1;
        else if (ieq(a, "desc")) sort = 2;
        else if (ieq(a, "count") && i + 1 < rem)
        {
            if (!pi64(c.a[base + i + 1], count)) return c.out.not_int();
            if (count <= 0) return c.out.err("ERR COUNT must be > 0");
            ++i;
        }
        else if ((ieq(a, "store") || ieq(a, "storedist")) && i + 1 < rem && !(flags & no_store) &&
                 !(flags & by_search))
        {
            store = c.a[base + i + 1];
            storedist = ieq(a, "storedist");
            ++i;
        }
        else if (ieq(a, "storedist") && (flags & by_search) && (flags & search_store))
            storedist = true;
        else if (ieq(a, "frommember") && i + 1 < rem && (flags & by_search) && !fromloc)
        {
            if (exists)
            {
                double sc = 0;
                if (!c.st.zscore(key, c.a[base + i + 1], sc))
                    return c.out.err("ERR could not decode requested zset member");
                point_of(sc, s.lon, s.lat);
            }
            frommember = true;
            ++i;
        }
        else if (ieq(a, "fromlonlat") && i + 2 < rem && (flags & by_search) && !frommember)
        {
            if (!lonlat(c, c.a[base + i + 1], c.a[base + i + 2], s.lon, s.lat)) return;
            fromloc = true;
            i += 2;
        }
        else if (ieq(a, "byradius") && i + 2 < rem && (flags & by_search) && !bybox)
        {
            if (!distance_arg(c, c.a[base + i + 1], c.a[base + i + 2], s.radius, s.unit)) return;
            s.box = false;
            byradius = true;
            i += 2;
        }
        else if (ieq(a, "bybox") && i + 3 < rem && (flags & by_search) && !byradius)
        {
            double w = 0, h = 0;
            if (!pf64(c.a[base + i + 1], w)) return c.out.err("ERR need numeric width");
            if (!pf64(c.a[base + i + 2], h)) return c.out.err("ERR need numeric height");
            if (h < 0 || w < 0) return c.out.err("ERR height or width cannot be negative");
            s.unit = unit_of(c, c.a[base + i + 3]);
            if (s.unit < 0) return;
            s.width = w;
            s.height = h;
            s.box = true;
            bybox = true;
            i += 3;
        }
        else
            return c.out.syntax();
    }
    if (!store.empty() && (withdist || withhash || withcoord))
        return c.out.err(std::string("ERR ") +
                         ((flags & search_store) ? "GEOSEARCHSTORE" : "STORE option in GEORADIUS") +
                         " is not compatible with WITHDIST, WITHHASH and WITHCOORD options");
    if ((flags & by_search) && !(frommember || fromloc))
        return c.out.err("ERR exactly one of FROMMEMBER or FROMLONLAT can be specified for " + std::string(c.a[0]));
    if ((flags & by_search) && !(byradius || bybox))
        return c.out.err("ERR exactly one of BYRADIUS and BYBOX can be specified for " + std::string(c.a[0]));
    if (any && !count) return c.out.err("ERR the ANY argument requires COUNT argument");
    if (!store.empty() && c.readonly_refused()) return;
    if (!store.empty())
    {
        c.st.check_expiry(store);
    }
    if (!exists)
    {
        if (store.empty()) return c.out.arr(0);
        if (c.st.del(store))
        {
            c.notify('g', "del", store);
            c.repl_key(store);
        }
        return c.out.integer(0);
    }
    if (count != 0 && sort == 0 && !any) sort = 1;
    std::vector<hit> hits;
    search(c, key, s, any ? static_cast<size_t>(count) : 0, hits);
    if (hits.empty() && store.empty()) return c.out.arr(0);
    const size_t returned = (count == 0 || hits.size() < static_cast<size_t>(count)) ? hits.size()
                                                                                    : static_cast<size_t>(count);
    if (sort)
    {
        const auto cmp = [sort](const hit& a, const hit& b) { return sort == 1 ? a.dist < b.dist : a.dist > b.dist; };
        if (returned == hits.size()) std::stable_sort(hits.begin(), hits.end(), cmp);
        else std::partial_sort(hits.begin(), hits.begin() + static_cast<long>(returned), hits.end(), cmp);
    }
    if (store.empty())
    {
        const size_t opts = withdist + withcoord + withhash;
        c.out.arr(returned);
        for (size_t i = 0; i < returned; ++i)
        {
            const hit& h = hits[i];
            if (opts) c.out.arr(opts + 1);
            c.out.bulk(h.member);
            if (withdist) c.out.bulk(fixed4(h.dist / s.unit));
            if (withhash) c.out.integer(static_cast<int64_t>(h.score));
            if (withcoord)
            {
                c.out.arr(2);
                c.out.dbl(h.lon);
                c.out.dbl(h.lat);
            }
        }
        return;
    }
    // The store replaces whatever the key held with the result, or deletes it for an empty one.
    if (c.st.holds_other_type(store, 'z') || c.st.exists(store)) c.st.del(store);
    for (size_t i = 0; i < returned; ++i)
        c.st.zadd(store, storedist ? hits[i].dist / s.unit : hits[i].score, hits[i].member);
    if (returned) c.notify('z', (flags & by_search) ? "geosearchstore" : "georadiusstore", store);
    else c.notify('g', "del", store);
    c.out.integer(static_cast<int64_t>(returned));
    c.ready(store);
    c.repl_key(store);
}

void cmd_georadius(ext_ctx& c) { radius_generic(c, 1, by_coords); }
void cmd_georadius_ro(ext_ctx& c) { radius_generic(c, 1, by_coords | no_store); }
void cmd_georadiusbymember(ext_ctx& c) { radius_generic(c, 1, by_member); }
void cmd_georadiusbymember_ro(ext_ctx& c) { radius_generic(c, 1, by_member | no_store); }
void cmd_geosearch(ext_ctx& c)
{
    if (c.n < 7) return c.out.arity("geosearch");
    radius_generic(c, 1, by_search);
}
void cmd_geosearchstore(ext_ctx& c)
{
    if (c.n < 8) return c.out.arity("geosearchstore");
    radius_generic(c, 2, by_search | search_store);
}

constexpr ext_cmd cmds[] = {
    {"geoadd", cmd_geoadd, xf_write},
    {"geohash", cmd_geohash, 0},
    {"geopos", cmd_geopos, 0},
    {"geodist", cmd_geodist, 0},
    {"georadius", cmd_georadius, 0},
    {"georadius_ro", cmd_georadius_ro, 0},
    {"georadiusbymember", cmd_georadiusbymember, 0},
    {"georadiusbymember_ro", cmd_georadiusbymember_ro, 0},
    {"geosearch", cmd_geosearch, 0},
    {"geosearchstore", cmd_geosearchstore, xf_write},
};

}   // namespace

ext_family ext_family_geo()
{
    return { cmds, std::size(cmds) };
}
