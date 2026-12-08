// point_in, point_out, box_in and box_out as Postgres' geo_ops.c reads and writes them.
#include "db_geo.h"

#include <cctype>
#include <cerrno>
#include <cstdlib>

#include "db_txn.h"

namespace socketley::sql::db
{

namespace
{

bool space(char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; }

// The reader of one value's text: `s` the NUL-terminated copy, `at` its place in it.
struct geo_reader
{
    const std::string& s;
    size_t at{0};
    const char* type;
    std::string_view orig;
    db_error& e;

    bool bad()
    {
        e = db_error{"22P02", std::string("invalid input syntax for type ") + type + ": \"" + std::string(orig) + "\""};
        return false;
    }
    void blanks()
    {
        while (at < s.size() && space(s[at]))
            ++at;
    }
    // float8in_internal with an end pointer: blanks, strtod's number, blanks.
    bool number(double& out)
    {
        blanks();
        if (at >= s.size())
            return bad();
        const char* num = s.c_str() + at;
        char* end = nullptr;
        errno = 0;
        const double v = std::strtod(num, &end);
        if (end == num)
            return bad();
        if (errno == ERANGE && (v == 0.0 || std::isinf(v)))
        {
            e = db_error{"22003", "\"" + std::string(num, static_cast<size_t>(end - num)) +
                                      "\" is out of range for type double precision"};
            return false;
        }
        out = v;
        at = static_cast<size_t>(end - s.c_str());
        blanks();
        return true;
    }
    // pair_decode: an optional "(", x, ",", y, and its ")".
    bool pair(geo_point& p)
    {
        blanks();
        const bool delim = at < s.size() && s[at] == '(';
        if (delim)
            ++at;
        if (!number(p.x))
            return false;
        if (at >= s.size() || s[at++] != ',')
            return bad();
        if (!number(p.y))
            return false;
        if (delim)
        {
            if (at >= s.size() || s[at++] != ')')
                return bad();
            blanks();
        }
        return true;
    }
};

void put_float(double v, std::string& out, const zone* tz) { out += float8_text(v, tz ? tz->extra_float_digits : 1); }

void put_point(const geo_point& p, std::string& out, const zone* tz)
{
    out += '(';
    put_float(p.x, out, tz);
    out += ',';
    put_float(p.y, out, tz);
    out += ')';
}

}   // namespace

bool geo_from_text(type_oid t, std::string_view text, arena& a, datum& out, db_error& e)
{
    const std::string s(text);
    geo_reader r{s, 0, t == types::point ? "point" : "box", text, e};
    if (t == types::point)
    {
        geo_point p;
        if (!r.pair(p))
            return false;
        if (r.at != s.size())
            return r.bad();
        out.s = geo_point_put(p, a);
        return true;
    }
    // path_decode of two points: one "(" around them both, either before a "(" or as the only one.
    int depth = 0;
    r.blanks();
    if (r.at < s.size() && s[r.at] == '[')
        return r.bad();
    if (r.at < s.size() && s[r.at] == '(')
    {
        size_t cp = r.at + 1;
        while (cp < s.size() && space(s[cp]))
            ++cp;
        if ((cp < s.size() && s[cp] == '(') || s.rfind('(') == r.at)
        {
            ++depth;
            r.at = cp;
        }
    }
    geo_point p[2];
    for (geo_point& x : p)
    {
        if (!r.pair(x))
            return false;
        if (r.at < s.size() && s[r.at] == ',')
            ++r.at;
    }
    for (; depth > 0; --depth)
    {
        if (r.at >= s.size() || s[r.at] != ')')
            return r.bad();
        ++r.at;
        r.blanks();
    }
    if (r.at != s.size())
        return r.bad();
    geo_box b{p[0], p[1]};
    if (geo::f8_lt(b.high.x, b.low.x))
        std::swap(b.high.x, b.low.x);
    if (geo::f8_lt(b.high.y, b.low.y))
        std::swap(b.high.y, b.low.y);
    out.s = geo_box_put(b, a);
    return true;
}

void geo_to_text(type_oid t, const datum& d, std::string& out, const zone* tz)
{
    if (t == types::point)
        return put_point(geo_point_of(d.s), out, tz);
    const geo_box b = geo_box_of(d.s);
    put_point(b.high, out, tz);
    out += ',';
    put_point(b.low, out, tz);
}

}   // namespace socketley::sql::db
