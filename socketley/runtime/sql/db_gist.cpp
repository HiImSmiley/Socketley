#include "db_gist.h"

#include <algorithm>
#include <cstring>
#include <iterator>

#include "db_geo.h"
#include "db_gist_tree.h"
#include "db_keys.h"
#include "db_numeric.h"
#include "db_range.h"

namespace socketley::sql::db::gist
{

namespace
{

using gin::opclass;

// The category byte after the part's: a cell, the mark of an empty range, a scalar's encoding.
constexpr char cell_key = 0x01;
constexpr char empty_key = 0x02;
constexpr char scalar_key = 0x03;

std::string prefix(uint8_t part, char category)
{
    std::string k;
    k += static_cast<char>(part);
    k += category;
    return k;
}

void put_be64(std::string& out, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
        out += static_cast<char>(v >> (i * 8));
}

constexpr uint64_t sign = 1ull << 63;

// A double's bits in the order of its values, NaN above infinity.
uint64_t ordered(double v)
{
    if (std::isnan(v))
        return ~0ull;
    if (v == 0)
        v = 0;   // -0 beside 0
    uint64_t b;
    std::memcpy(&b, &v, 8);
    return b & sign ? ~b : b | sign;
}

// A bound's position on the line: its value's order in 64 bits, the same position for values a position cannot tell
// apart (a subtype with no such order has one position, so every range sits in one cell).
uint64_t position(type_oid sub, const datum& v)
{
    switch (sub)
    {
    case types::int2: return static_cast<uint64_t>(int64_t{v.i16}) ^ sign;
    case types::int4:
    case types::date: return static_cast<uint64_t>(int64_t{v.i32}) ^ sign;
    case types::int8:
    case types::timestamp:
    case types::timestamptz:
    case types::time:
    case types::money: return static_cast<uint64_t>(v.i64) ^ sign;
    case types::float4: return ordered(v.f32);
    case types::float8: return ordered(v.f64);
    case types::numeric: return v.num ? ordered(v.num->to_double()) : 0;
    default: return 0;
    }
}

// ── ranges: 17 levels of cells 16^L positions wide; a range keyed by the first of the at most two cells it spans ──

constexpr int range_levels = 17;

uint64_t cell_of(uint64_t p, int level) { return level >= 16 ? 0 : p >> (4 * level); }

struct span
{
    bool empty{true};
    uint64_t lo{0}, hi{0};
};

span span_of(type_oid sub, const range_value& lo, const range_value& hi)
{
    span s;
    s.empty = lo.empty;
    if (s.empty)
        return s;
    s.lo = lo.lo.inf ? 0 : position(sub, lo.lo.v);
    s.hi = hi.hi.inf ? ~0ull : position(sub, hi.hi.v);
    if (s.hi < s.lo)
        s.hi = s.lo;
    return s;
}

// A range's or a multirange's span; an element's single position.
bool value_span(type_oid t, const datum& v, type_oid column, span& out)
{
    arena a;
    if (const range_shape* r = range_of(t))
    {
        if (t == r->oid)
        {
            range_value x;
            if (!range_read(r->subtype, v.s, a, x))
                return false;
            out = span_of(r->subtype, x, x);
            return true;
        }
        std::vector<range_value> rs;
        if (!multirange_read(r->subtype, v.s, a, rs))
            return false;
        out = rs.empty() ? span{} : span_of(r->subtype, rs.front(), rs.back());
        return true;
    }
    const range_shape* c = range_of(column);
    out.empty = false;
    out.lo = out.hi = position(c ? c->subtype : t, v);
    return true;
}

void range_item(uint8_t part, const span& s, std::string& out)
{
    if (s.empty)
    {
        out = prefix(part, empty_key);
        return;
    }
    int level = 0;
    while (level < 16 && cell_of(s.hi, level) - cell_of(s.lo, level) > 1)
        ++level;
    out = prefix(part, cell_key);
    out += static_cast<char>(level);
    put_be64(out, cell_of(s.lo, level));
}

// The keys of the cells [from, to] of one level.
void add_cells(uint8_t part, int level, uint64_t from, uint64_t to, gin::search& out)
{
    std::string k = prefix(part, cell_key);
    k += static_cast<char>(level);
    std::string e = k;
    put_be64(k, from);
    if (to == ~0ull)
        e.back() = static_cast<char>(level + 1);
    else
        put_be64(e, to + 1);
    out.keys.push_back(std::move(k));
    out.ends.push_back(std::move(e));
}

// Every level's cells a range may start in to touch positions [lo, hi]: one cell left of lo's for those that span two.
void range_overlap_cells(uint8_t part, uint64_t lo, uint64_t hi, gin::search& out)
{
    for (int l = 0; l < range_levels; ++l)
    {
        const uint64_t a = cell_of(lo, l), b = cell_of(hi, l);
        add_cells(part, l, a ? a - 1 : 0, b, out);
    }
}

void range_query(uint8_t part, std::string_view op, type_oid t, const datum& value, gin::search& out)
{
    span q;
    if (!value_span(t, value, t, q))
    {
        out.k = gin::search::kind::everything;
        return;
    }
    out.k = gin::search::kind::any_of;
    if (q.empty)
    {
        // Every range holds the empty one; only an empty range is in it or equals it; it overlaps none.
        if (op == "@>")
            out.k = gin::search::kind::everything;
        else if (op == "<@" || op == "=")
            out.keys.push_back(prefix(part, empty_key)), out.ends.push_back(keys::prefix_end(out.keys.back()));
        else
            out.k = gin::search::kind::nothing;
        return;
    }
    if (op == "&&" || op == "@>" || op == "=" || op == "-|-")
    {
        range_overlap_cells(part, q.lo, q.hi, out);
        out.span = true, out.lo = q.lo, out.hi = q.hi;
    }
    else if (op == "<@")
    {
        out.span = true, out.lo = q.lo, out.hi = q.hi;
        for (int l = 0; l < range_levels; ++l)
            add_cells(part, l, cell_of(q.lo, l), cell_of(q.hi, l), out);
        out.keys.push_back(prefix(part, empty_key));
        out.ends.push_back(keys::prefix_end(out.keys.back()));
    }
    else if (op == "<<" || op == "&<")
    {
        // Ranges that start at or before the value's lower (<<) or upper (&<) bound.
        const uint64_t p = op == "<<" ? q.lo : q.hi;
        for (int l = 0; l < range_levels; ++l)
            add_cells(part, l, 0, cell_of(p, l), out);
    }
    else
    {
        // >> and &>: ranges that start at or after the value's upper (>>) or lower (&>) bound.
        const uint64_t p = op == ">>" ? q.hi : q.lo;
        for (int l = 0; l < range_levels; ++l)
            add_cells(part, l, cell_of(p, l), ~0ull, out);
    }
}

// ── the plane: a coordinate's order in 32 bits, Z-order codes, a box keyed by the cell its low corner is in ──

uint32_t coord(double v) { return static_cast<uint32_t>(ordered(v) >> 32); }

uint64_t spread(uint32_t v)
{
    uint64_t x = v;
    x = (x | (x << 16)) & 0x0000FFFF0000FFFFull;
    x = (x | (x << 8)) & 0x00FF00FF00FF00FFull;
    x = (x | (x << 4)) & 0x0F0F0F0F0F0F0F0Full;
    x = (x | (x << 2)) & 0x3333333333333333ull;
    x = (x | (x << 1)) & 0x5555555555555555ull;
    return x;
}

uint64_t morton(uint32_t x, uint32_t y) { return spread(x) | (spread(y) << 1); }

// A rectangle of cells, inclusive.
struct rect
{
    uint64_t x0, y0, x1, y1;
};

// The Z-order ranges covering `r` in a grid of `bits` bits per axis: quadrants split while the cover stays within
// `budget` cells, the rest kept whole (their rows rechecked).
void z_ranges(const rect& r, int bits, size_t budget, std::vector<std::pair<uint64_t, uint64_t>>& out)
{
    struct cell
    {
        uint64_t x, y;
        int size;   // log2 of its side in grid cells
    };
    std::vector<cell> cur{{0, 0, bits}}, next, done;
    const auto inside = [&](const cell& c) {
        const uint64_t s = (1ull << c.size) - 1;
        return c.x >= r.x0 && c.x + s <= r.x1 && c.y >= r.y0 && c.y + s <= r.y1;
    };
    const auto touches = [&](const cell& c) {
        const uint64_t s = (1ull << c.size) - 1;
        return c.x <= r.x1 && c.x + s >= r.x0 && c.y <= r.y1 && c.y + s >= r.y0;
    };
    while (!cur.empty())
    {
        next.clear();
        size_t parts = 0;
        for (const cell& c : cur)
            parts += c.size > 0 && !inside(c) ? 4 : 1;
        if (done.size() + parts > budget)
            break;
        for (const cell& c : cur)
        {
            if (c.size == 0 || inside(c))
            {
                done.push_back(c);
                continue;
            }
            const uint64_t h = 1ull << (c.size - 1);
            for (int q = 0; q < 4; ++q)
            {
                const cell k{c.x + (q & 1 ? h : 0), c.y + (q & 2 ? h : 0), c.size - 1};
                if (touches(k))
                    next.push_back(k);
            }
        }
        cur.swap(next);
    }
    done.insert(done.end(), cur.begin(), cur.end());
    out.clear();
    for (const cell& c : done)
    {
        const uint64_t from = morton(static_cast<uint32_t>(c.x), static_cast<uint32_t>(c.y));
        const uint64_t n = c.size >= 32 ? ~0ull : (1ull << (2 * c.size)) - 1;
        out.emplace_back(from, from + n);
    }
    std::sort(out.begin(), out.end());
    // Ranges that meet are one.
    size_t w = 0;
    for (size_t i = 0; i < out.size(); ++i)
        if (w > 0 && out[w - 1].second != ~0ull && out[i].first <= out[w - 1].second + 1)
            out[w - 1].second = std::max(out[w - 1].second, out[i].second);
        else
            out[w++] = out[i];
    out.resize(w);
}

void add_z(std::string_view head, const std::vector<std::pair<uint64_t, uint64_t>>& zs, gin::search& out)
{
    for (const auto& [a, b] : zs)
    {
        std::string k(head), e(head);
        put_be64(k, a);
        if (b == ~0ull)
            e = keys::prefix_end(head);
        else
            put_be64(e, b + 1);
        out.keys.push_back(std::move(k));
        out.ends.push_back(std::move(e));
    }
}

// A region of the plane in coordinates, inclusive; infinite where a side is open.
struct region
{
    double x0{-INFINITY}, y0{-INFINITY}, x1{INFINITY}, y1{INFINITY};
};

constexpr int box_levels = 17;   // cells 4^L wide per axis... of 2^(2L) coordinates, level 16 the whole plane
constexpr size_t point_budget = 64, box_budget = 16;

void point_items(uint8_t part, const geo_point& p, std::string& out)
{
    out = prefix(part, cell_key);
    put_be64(out, morton(coord(p.x), coord(p.y)));
}

void point_region(uint8_t part, const region& g, gin::search& out)
{
    const rect r{coord(g.x0), coord(g.y0), coord(g.x1), coord(g.y1)};
    std::vector<std::pair<uint64_t, uint64_t>> zs;
    z_ranges(r, 32, point_budget, zs);
    add_z(prefix(part, cell_key), zs, out);
}

int box_level(uint32_t lx, uint32_t ly, uint32_t hx, uint32_t hy)
{
    int level = 0;
    while (level < 16 && (((hx >> (2 * level)) - (lx >> (2 * level))) > 1 || ((hy >> (2 * level)) - (ly >> (2 * level))) > 1))
        ++level;
    return level;
}

void box_item(uint8_t part, const geo_box& b, std::string& out)
{
    const uint32_t lx = coord(b.low.x), ly = coord(b.low.y), hx = coord(b.high.x), hy = coord(b.high.y);
    const int l = box_level(lx, ly, hx, hy);
    out = prefix(part, cell_key);
    out += static_cast<char>(l);
    put_be64(out, l >= 16 ? 0 : morton(lx >> (2 * l), ly >> (2 * l)));
}

// Boxes whose low corner lies in `starts` (in coordinates): per level the cells of it, one more to the left and below
// where `reach` says a box that starts there may reach in.
void box_region(uint8_t part, const region& starts, bool reach, gin::search& out)
{
    const uint32_t x0 = coord(starts.x0), y0 = coord(starts.y0), x1 = coord(starts.x1), y1 = coord(starts.y1);
    std::vector<std::pair<uint64_t, uint64_t>> zs;
    for (int l = 0; l < box_levels; ++l)
    {
        std::string head = prefix(part, cell_key);
        head += static_cast<char>(l);
        if (l >= 16)
        {
            add_z(head, {{0, 0}}, out);
            continue;
        }
        const int s = 2 * l;
        rect r{x0 >> s, y0 >> s, x1 >> s, y1 >> s};
        if (reach)
        {
            r.x0 = r.x0 ? r.x0 - 1 : 0;
            r.y0 = r.y0 ? r.y0 - 1 : 0;
        }
        z_ranges(r, 32 - s, box_budget, zs);
        add_z(head, zs, out);
    }
}

region box_reach(const geo_box& b)
{
    // The operators compare within Postgres' EPSILON.
    return {b.low.x - geo::epsilon, b.low.y - geo::epsilon, b.high.x + geo::epsilon, b.high.y + geo::epsilon};
}

void box_query(uint8_t part, std::string_view op, const geo_box& q, gin::search& out)
{
    const region near = box_reach(q);
    region g;
    bool reach = false;
    if (op == "&&" || op == "@>" || op == "~=")
        g = near, reach = true;
    else if (op == "<@")
        g = near;
    else if (op == "<<" || op == "&<")
        g.x1 = (op == "<<" ? q.low.x : q.high.x) + geo::epsilon;
    else if (op == ">>" || op == "&>")
        g.x0 = (op == ">>" ? q.high.x : q.low.x) - geo::epsilon;
    else if (op == "<<|" || op == "&<|")
        g.y1 = (op == "<<|" ? q.low.y : q.high.y) + geo::epsilon;
    else
        g.y0 = (op == "|>>" ? q.high.y : q.low.y) - geo::epsilon;   // |>> and |&>
    box_region(part, g, reach, out);
}

void point_query(uint8_t part, std::string_view op, type_oid t, const datum& value, gin::search& out)
{
    region g;
    if (t == types::box)
    {
        const geo_box b = geo_box_of(value.s);
        g = {b.low.x, b.low.y, b.high.x, b.high.y};
    }
    else
    {
        const geo_point p = geo_point_of(value.s);
        if (op == "~=")
            g = {p.x - geo::epsilon, p.y - geo::epsilon, p.x + geo::epsilon, p.y + geo::epsilon};
        else if (op == "<<")
            g.x1 = p.x;
        else if (op == ">>")
            g.x0 = p.x;
        else if (op == "<<|" || op == "<^")
            g.y1 = p.y;
        else
            g.y0 = p.y;
    }
    point_region(part, g, out);
}

// The scalar classes of btree_gist, by their type.
struct scalar_class
{
    type_oid type;
    const char* name;
};
constexpr scalar_class scalar_classes[] = {
    {types::oid, "gist_oid_ops"},       {types::int2, "gist_int2_ops"},
    {types::int4, "gist_int4_ops"},     {types::int8, "gist_int8_ops"},
    {types::float4, "gist_float4_ops"}, {types::float8, "gist_float8_ops"},
    {types::timestamp, "gist_timestamp_ops"}, {types::timestamptz, "gist_timestamptz_ops"},
    {types::time, "gist_time_ops"},     {types::timetz, "gist_timetz_ops"},
    {types::date, "gist_date_ops"},     {types::interval, "gist_interval_ops"},
    {types::money, "gist_cash_ops"},    {types::macaddr, "gist_macaddr_ops"},
    {types::text, "gist_text_ops"},     {types::bpchar, "gist_bpchar_ops"},
    {types::bytea, "gist_bytea_ops"},   {types::numeric, "gist_numeric_ops"},
    {types::bit, "gist_bit_ops"},       {types::varbit, "gist_vbit_ops"},
    {types::uuid, "gist_uuid_ops"},     {types::macaddr8, "gist_macaddr8_ops"},
    {types::bool_, "gist_bool_ops"},    {types::varchar, "gist_text_ops"},
};

const scalar_class* scalar_of(type_oid t)
{
    for (const scalar_class& c : scalar_classes)
        if (c.type == t)
            return &c;
    const type_info* ti = type_of(t);
    if (ti && ti->cat == category::enumeration)
    {
        static constexpr scalar_class e{types::anyenum, "gist_enum_ops"};
        return &e;
    }
    return nullptr;
}

void scalar_item(uint8_t part, type_oid t, const datum& v, std::string& out)
{
    out = prefix(part, scalar_key);
    const type_ref ty{t, -1};
    const bool no = false;
    encode_key(std::span<const type_ref>(&ty, 1), std::span<const datum>(&v, 1), std::span<const bool>(&no, 1),
               std::span<const bool>(&no, 1), out);
}

uint64_t compact(uint64_t x)
{
    x &= 0x5555555555555555ull;
    x = (x | (x >> 1)) & 0x3333333333333333ull;
    x = (x | (x >> 2)) & 0x0F0F0F0F0F0F0F0Full;
    x = (x | (x >> 4)) & 0x00FF00FF00FF00FFull;
    x = (x | (x >> 8)) & 0x0000FFFF0000FFFFull;
    x = (x | (x >> 16)) & 0x00000000FFFFFFFFull;
    return x;
}

uint64_t be64(std::string_view b)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8 && i < b.size(); ++i)
        v = v << 8 | static_cast<uint8_t>(b[i]);
    return v;
}

// The doubles at the ends of the coordinates [from, to]: the least whose order has `from` on top, the greatest with
// `to`; the open sides infinite.
double coord_low(uint64_t from)
{
    const uint64_t o = from << 32;
    uint64_t b = o & sign ? o & ~sign : ~o;
    double v;
    std::memcpy(&v, &b, 8);
    return std::isnan(v) ? -INFINITY : v;
}

double coord_high(uint64_t to)
{
    const uint64_t o = to << 32 | 0xFFFFFFFFull;
    uint64_t b = o & sign ? o & ~sign : ~o;
    double v;
    std::memcpy(&v, &b, 8);
    return std::isnan(v) ? INFINITY : v;
}

double rect_distance(double x0, double y0, double x1, double y1, double qx, double qy)
{
    const double dx = std::max({x0 - qx, qx - x1, 0.0}), dy = std::max({y0 - qy, qy - y1, 0.0});
    return geo::hypot(dx, dy);
}

int grid_bits(gin::opclass c, int level) { return c == gin::opclass::point_ops ? 32 : level >= 16 ? 0 : 32 - 2 * level; }

}   // namespace

void knn_roots(gin::opclass c, std::vector<knn_cell>& out)
{
    out.clear();
    if (c == gin::opclass::point_ops)
        return out.push_back({0, 32, 0, 0});
    for (int l = 0; l < box_levels; ++l)
        out.push_back({static_cast<uint8_t>(l), static_cast<uint8_t>(grid_bits(c, l)), 0, 0});
}

void knn_range(gin::opclass c, uint8_t part, const knn_cell& k, std::string& from, std::string& to)
{
    from = prefix(part, cell_key);
    if (c == gin::opclass::box_ops)
        from += static_cast<char>(k.level);
    to = from;
    const uint64_t first = morton(static_cast<uint32_t>(k.x), static_cast<uint32_t>(k.y));
    const uint64_t n = k.size >= 32 ? ~0ull : (1ull << (2 * k.size)) - 1;
    put_be64(from, first);
    if (first + n == ~0ull || (n == ~0ull))
        to = keys::prefix_end(to);
    else
        put_be64(to, first + n + 1);
}

double knn_bound(gin::opclass c, const knn_cell& k, double qx, double qy)
{
    const uint64_t side = (k.size >= 32 ? 0x100000000ull : 1ull << k.size);
    uint64_t x0 = k.x, y0 = k.y, x1 = k.x + side - 1, y1 = k.y + side - 1;
    if (c == gin::opclass::box_ops)
    {
        if (k.level >= 16)
            return 0;
        // In coordinates, one cell more up and right: a box that starts in a cell reaches into the next.
        const int s = 2 * k.level;
        x0 <<= s, y0 <<= s;
        x1 = std::min<uint64_t>(((x1 + 2) << s) - 1, 0xFFFFFFFFull);
        y1 = std::min<uint64_t>(((y1 + 2) << s) - 1, 0xFFFFFFFFull);
    }
    return rect_distance(coord_low(x0), coord_low(y0), coord_high(x1), coord_high(y1), qx, qy);
}

double knn_entry(gin::opclass c, std::string_view key, double qx, double qy, std::string_view& table_key)
{
    const size_t head = c == gin::opclass::box_ops ? 3 : 2;
    if (key.size() < head + 8)
    {
        table_key = {};
        return 0;
    }
    const uint64_t m = be64(key.substr(head, 8));
    table_key = key.substr(head + 8);
    knn_cell k{c == gin::opclass::box_ops ? static_cast<uint8_t>(key[2]) : uint8_t{0}, 0, compact(m), compact(m >> 1)};
    return knn_bound(c, k, qx, qy);
}

void knn_probe_key(uint8_t part, double qx, double qy, std::string& out)
{
    out = prefix(part, cell_key);
    put_be64(out, morton(coord(qx), coord(qy)));
}

uint64_t knn_code(std::string_view key)
{
    return key.size() < 10 ? 0 : be64(key.substr(2, 8));
}

void knn_start(uint64_t span, size_t n, size_t per, double qx, double qy, std::vector<knn_cell>& out)
{
    out.clear();
    // The cell side whose area in codes holds about `per` entries at the probe's density.
    const double want = n ? static_cast<double>(span) * static_cast<double>(per) / static_cast<double>(n) : 0;
    uint8_t s = 0;
    while (s < 32 && std::ldexp(1.0, 2 * s) < want)
        ++s;
    const uint32_t x = coord(qx), y = coord(qy);
    for (uint8_t size = s; size < 32; ++size)
    {
        const uint64_t px = (uint64_t{x} >> size) << size, py = (uint64_t{y} >> size) << size;
        if (size == s)
            out.push_back({0, size, px, py});
        const uint64_t h = uint64_t{1} << size, ppx = px & ~h, ppy = py & ~h;
        for (int q4 = 0; q4 < 4; ++q4)
        {
            const uint64_t cx = ppx + (q4 & 1 ? h : 0), cy = ppy + (q4 & 2 ? h : 0);
            if (cx != px || cy != py)
                out.push_back({0, size, cx, cy});
        }
    }
    if (s == 32)
        out.push_back({0, 32, 0, 0});
}

void knn_ring(const knn_cell& c, uint32_t r, std::vector<knn_cell>& out)
{
    out.clear();
    const int64_t n = int64_t{1} << (32 - c.size), cx = static_cast<int64_t>(c.x >> c.size),
                  cy = static_cast<int64_t>(c.y >> c.size), d = r;
    for (int64_t iy = cy - d; iy <= cy + d; ++iy)
        for (int64_t ix = cx - d; ix <= cx + d; ix += (iy == cy - d || iy == cy + d) ? 1 : 2 * d)
            if (ix >= 0 && ix < n && iy >= 0 && iy < n)
                out.push_back({0, c.size, static_cast<uint64_t>(ix) << c.size, static_cast<uint64_t>(iy) << c.size});
}

double knn_beyond(const knn_cell& c, uint32_t r, double qx, double qy)
{
    const int64_t n = int64_t{1} << (32 - c.size), cx = static_cast<int64_t>(c.x >> c.size),
                  cy = static_cast<int64_t>(c.y >> c.size), d = r;
    double least = INFINITY;
    if (cx - d > 0)
        least = std::min(least, qx - coord_low(static_cast<uint64_t>(cx - d) << c.size));
    if (cx + d < n - 1)
        least = std::min(least, coord_high((static_cast<uint64_t>(cx + d + 1) << c.size) - 1) - qx);
    if (cy - d > 0)
        least = std::min(least, qy - coord_low(static_cast<uint64_t>(cy - d) << c.size));
    if (cy + d < n - 1)
        least = std::min(least, coord_high((static_cast<uint64_t>(cy + d + 1) << c.size) - 1) - qy);
    return std::max(least, 0.0);
}

bool class_for(const std::string& named, type_oid t, const std::string& tname, bool btree_gist, gin::opclass& out,
               std::string& sqlstate, std::string& message)
{
    const range_shape* r = range_of(t);
    const bool multi = r && t != r->oid;
    const scalar_class* sc = btree_gist ? scalar_of(t) : nullptr;
    const auto lua = gist_tree::class_of(t);
    opclass own{};
    bool has = true;
    if (lua)
        own = opclass::lua_ops;
    else if (r)
        own = multi ? opclass::multirange_ops : opclass::range_ops;
    else if (t == types::point)
        own = opclass::point_ops;
    else if (t == types::box)
        own = opclass::box_ops;
    else if (sc)
        own = opclass::scalar_ops;
    else
        has = false;
    if (named.empty())
    {
        if (!has)
        {
            sqlstate = "42704";
            message = "data type " + tname + " has no default operator class for access method \"gist\"";
            return false;
        }
        out = own;
        return true;
    }
    if (lua && named == lua->name)
        return out = opclass::lua_ops, true;
    static constexpr std::pair<std::string_view, opclass> named_classes[] = {
        {"range_ops", opclass::range_ops}, {"multirange_ops", opclass::multirange_ops},
        {"point_ops", opclass::point_ops}, {"box_ops", opclass::box_ops}};
    for (const auto& [n, c] : named_classes)
        if (named == n)
        {
            if (has && own == c)
                return out = c, true;
            sqlstate = "42804";
            message = "operator class \"" + named + "\" does not accept data type " + tname;
            return false;
        }
    const bool scalar_named = named == "gist_enum_ops" ||
                              std::any_of(std::begin(scalar_classes), std::end(scalar_classes),
                                          [&](const scalar_class& c) { return named == c.name; });
    if (btree_gist && scalar_named)
    {
        if (sc && named == sc->name)
            return out = opclass::scalar_ops, true;
        sqlstate = "42804";
        message = "operator class \"" + named + "\" does not accept data type " + tname;
        return false;
    }
    sqlstate = "42704";
    message = "operator class \"" + named + "\" does not exist for access method \"gist\"";
    return false;
}

uint32_t class_oid(gin::opclass c, type_oid t)
{
    switch (c)
    {
    case opclass::range_ops: return 10080;
    case opclass::multirange_ops: return 10084;
    case opclass::point_ops: return 10063;
    case opclass::box_ops: return 10062;
    case opclass::lua_ops:
    {
        const auto lua = gist_tree::class_of(t);
        return lua ? lua->id : 0;
    }
    default:
    {
        const scalar_class* s = scalar_of(t);
        return s ? 9900 + static_cast<uint32_t>(s - scalar_classes) : 9900 + std::size(scalar_classes);
    }
    }
}

std::string class_name(gin::opclass c, type_oid t)
{
    switch (c)
    {
    case opclass::range_ops: return "range_ops";
    case opclass::multirange_ops: return "multirange_ops";
    case opclass::point_ops: return "point_ops";
    case opclass::box_ops: return "box_ops";
    case opclass::lua_ops:
    {
        const auto lua = gist_tree::class_of(t);
        return lua ? lua->name : std::string();
    }
    default:
    {
        const scalar_class* s = scalar_of(t);
        return s ? s->name : "gist_enum_ops";
    }
    }
}

void entry_span(type_oid t, const datum& v, std::string& out)
{
    span s;
    if (!value_span(t, v, t, s) || s.empty)
        return;
    put_be64(out, s.lo);
    put_be64(out, s.hi);
}

bool span_meets(const gin::search& q, std::string_view values)
{
    if (!q.span || values.size() != 16)
        return true;
    uint64_t lo = 0, hi = 0;
    for (size_t i = 0; i < 8; ++i)
    {
        lo = lo << 8 | static_cast<uint8_t>(values[i]);
        hi = hi << 8 | static_cast<uint8_t>(values[8 + i]);
    }
    // Positions keep the order of values, so spans apart in positions are apart in values; equal ones may still touch.
    return hi >= q.lo && lo <= q.hi;
}

void value_items(gin::opclass c, uint8_t part, type_oid t, const datum& v, std::vector<std::string>& out)
{
    std::string k;
    switch (c)
    {
    case opclass::range_ops:
    case opclass::multirange_ops:
    {
        span s;
        if (!value_span(t, v, t, s))
            return;
        range_item(part, s, k);
        break;
    }
    case opclass::point_ops: point_items(part, geo_point_of(v.s), k); break;
    case opclass::box_ops: box_item(part, geo_box_of(v.s), k); break;
    case opclass::lua_ops: return;   // a tree's (db_gist_tree.h), not items
    default: scalar_item(part, t, v, k); break;
    }
    out.push_back(std::move(k));
}

bool operator_serves(gin::opclass c, std::string_view op)
{
    switch (c)
    {
    case opclass::range_ops:
    case opclass::multirange_ops:
        return op == "&&" || op == "@>" || op == "<@" || op == "=" || op == "-|-" || op == "<<" || op == ">>" ||
               op == "&<" || op == "&>";
    case opclass::point_ops:
        return op == "<<" || op == ">>" || op == "<<|" || op == "|>>" || op == "<^" || op == ">^" || op == "~=" ||
               op == "<@";
    case opclass::box_ops:
        return op == "&&" || op == "@>" || op == "<@" || op == "~=" || op == "<<" || op == "&<" || op == ">>" ||
               op == "&>" || op == "<<|" || op == "&<|" || op == "|>>" || op == "|&>";
    case opclass::lua_ops: return true;   // by its type's class (accepts)
    default: return op == "=";
    }
}

bool accepts(gin::opclass c, std::string_view op, type_oid column, type_oid value)
{
    switch (c)
    {
    case opclass::range_ops:
    case opclass::multirange_ops:
    {
        const range_shape* r = range_of(column);
        if (!r)
            return false;
        // A range or a multirange of the same subtype, or for @> an element.
        if (value == r->oid || value == r->multirange)
            return true;
        return op == "@>" && value == r->subtype;
    }
    case opclass::point_ops: return op == "<@" ? value == types::box : value == types::point;
    case opclass::box_ops: return value == types::box;
    case opclass::lua_ops:
    {
        const auto lua = gist_tree::class_of(column);
        return lua && value == column && lua->strategy(op, false) != 0;
    }
    default: return value == column;
    }
}

void scalar_key(uint8_t part, type_oid t, const datum& v, std::string& out) { scalar_item(part, t, v, out); }

bool exclusion_locks(gin::opclass c, type_oid t, const datum& v, std::string_view head, std::vector<exclusion_lock>& out)
{
    // Every second level of the grid: a lock per level and per cell at most, sixteen at the most for a value.
    constexpr int step = 2;
    const auto add = [&](int level, uint64_t cell, bool exclusive) {
        exclusion_lock l;
        l.key.assign(head);
        l.key += static_cast<char>(level);
        put_be64(l.key, cell);
        l.exclusive = exclusive;
        out.push_back(std::move(l));
    };
    if (c == opclass::range_ops || c == opclass::multirange_ops)
    {
        span s;
        if (!value_span(t, v, t, s))
            return false;
        if (s.empty)
        {
            // An empty range conflicts only with another one (=).
            exclusion_lock l;
            l.key.assign(head);
            l.key += static_cast<char>(0x7f);
            l.exclusive = true;
            out.push_back(std::move(l));
            return true;
        }
        bool found = false;
        for (int level = step; level <= 16; level += step)
        {
            const uint64_t a = cell_of(s.lo, level), b = cell_of(s.hi, level);
            if (!found && level < 16 && b - a > 1)
                continue;
            const bool exclusive = !found;
            found = true;
            for (uint64_t k = a;; ++k)
            {
                add(level, k, exclusive);
                if (k == b)
                    break;
            }
        }
        return true;
    }
    if (c != opclass::point_ops && c != opclass::box_ops)
        return false;
    // A point as the box around it its EPSILON reaches; a box as its own reach.
    region g;
    if (c == opclass::point_ops)
    {
        const geo_point p = geo_point_of(v.s);
        g = {p.x - geo::epsilon, p.y - geo::epsilon, p.x + geo::epsilon, p.y + geo::epsilon};
    }
    else
        g = box_reach(geo_box_of(v.s));
    const uint32_t x0 = coord(g.x0), y0 = coord(g.y0), x1 = coord(g.x1), y1 = coord(g.y1);
    bool found = false;
    for (int level = step; level <= 16; level += step)
    {
        const int sh = 2 * level;
        const uint64_t ax = level >= 16 ? 0 : x0 >> sh, bx = level >= 16 ? 0 : x1 >> sh;
        const uint64_t ay = level >= 16 ? 0 : y0 >> sh, by = level >= 16 ? 0 : y1 >> sh;
        if (!found && level < 16 && (bx - ax > 1 || by - ay > 1))
            continue;
        const bool exclusive = !found;
        found = true;
        for (uint64_t x = ax; x <= bx; ++x)
            for (uint64_t y = ay; y <= by; ++y)
                add(level, morton(static_cast<uint32_t>(x), static_cast<uint32_t>(y)), exclusive);
    }
    return true;
}

void query(gin::opclass c, uint8_t part, std::string_view op, type_oid t, const datum& value, gin::search& out)
{
    out = gin::search{};
    out.k = gin::search::kind::any_of;
    switch (c)
    {
    case opclass::range_ops:
    case opclass::multirange_ops: range_query(part, op, t, value, out); break;
    case opclass::point_ops: point_query(part, op, t, value, out); break;
    case opclass::box_ops: box_query(part, op, geo_box_of(value.s), out); break;
    case opclass::lua_ops: out.k = gin::search::kind::everything; break;   // searched as a tree
    default:
    {
        std::string k;
        scalar_item(part, t, value, k);
        out.keys.push_back(std::move(k));
        out.k = gin::search::kind::all_of;
        break;
    }
    }
}

}   // namespace socketley::sql::db::gist
