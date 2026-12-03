#include "db_json.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <functional>

#include "../../shared/json/json_escape.h"
#include "db_datetime.h"
#include "db_numeric.h"

namespace socketley::sql::db::jsonb
{

namespace
{

using jv = json::jvalue;
using kind = json::jvalue::kind;

void string_into(std::string_view s, std::string& out)
{
    out += '"';
    json::escape_into(out, s);
    out += '"';
}

// An object's members as jsonb keeps them: the last of a duplicate, shorter keys first, then by bytes.
std::vector<const std::pair<std::string, jv>*> members(const jv& v)
{
    std::vector<const std::pair<std::string, jv>*> m;
    for (const auto& p : v.members)
    {
        auto it = std::find_if(m.begin(), m.end(), [&](const auto* x) { return x->first == p.first; });
        if (it != m.end())
            *it = &p;
        else
            m.push_back(&p);
    }
    std::sort(m.begin(), m.end(), [](const auto* a, const auto* b) {
        return a->first.size() != b->first.size() ? a->first.size() < b->first.size() : a->first < b->first;
    });
    return m;
}

void write_impl(const jv& v, std::string& out, bool normal)
{
    switch (v.k)
    {
    case kind::null: out += "null"; break;
    case kind::boolean: out += v.b ? "true" : "false"; break;
    case kind::number:
    {
        // A number as numeric writes it: 1.0 stays 1.0, 1e2 becomes 100.
        numeric n;
        if (numeric::parse(v.s, n))
            out += normal ? n.canonical().text() : n.text();
        else
            out += v.s;
        break;
    }
    case kind::string: string_into(v.s, out); break;
    case kind::array:
        out += '[';
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += ", ";
            write_impl(v.items[i], out, normal);
        }
        out += ']';
        break;
    case kind::object:
    {
        const auto m = members(v);
        out += '{';
        for (size_t i = 0; i < m.size(); ++i)
        {
            if (i)
                out += ", ";
            string_into(m[i]->first, out);
            out += ": ";
            write_impl(m[i]->second, out, normal);
        }
        out += '}';
        break;
    }
    }
}

int rank(kind k)
{
    switch (k)
    {
    case kind::null: return 0;
    case kind::string: return 1;
    case kind::number: return 2;
    case kind::boolean: return 3;
    case kind::array: return 4;
    case kind::object: return 5;
    }
    return 0;
}

int scalar_compare(const jv& a, const jv& b)
{
    switch (a.k)
    {
    case kind::null: return 0;
    case kind::boolean: return a.b == b.b ? 0 : a.b ? 1 : -1;
    case kind::number:
    {
        numeric x, y;
        numeric::parse(a.s, x);
        numeric::parse(b.s, y);
        return x.compare(y);
    }
    case kind::string:
    {
        const int c = a.s.compare(b.s);
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    default: return 0;
    }
}

int compare_impl(const jv& a, const jv& b)
{
    if (a.k != b.k)
        return rank(a.k) > rank(b.k) ? 1 : -1;
    if (a.k == kind::array)
    {
        if (a.items.size() != b.items.size())
            return a.items.size() > b.items.size() ? 1 : -1;
        for (size_t i = 0; i < a.items.size(); ++i)
            if (const int c = compare_impl(a.items[i], b.items[i]))
                return c;
        return 0;
    }
    if (a.k == kind::object)
    {
        const auto ma = members(a), mb = members(b);
        if (ma.size() != mb.size())
            return ma.size() > mb.size() ? 1 : -1;
        for (size_t i = 0; i < ma.size(); ++i)
        {
            // Keys in their stored order, each before its value.
            const int k = ma[i]->first.compare(mb[i]->first);
            if (k)
                return k < 0 ? -1 : 1;
            if (const int c = compare_impl(ma[i]->second, mb[i]->second))
                return c;
        }
        return 0;
    }
    return scalar_compare(a, b);
}

bool scalar(const jv& v) { return v.k != kind::array && v.k != kind::object; }

bool equal_scalar(const jv& a, const jv& b) { return a.k == b.k && scalar_compare(a, b) == 0; }

bool contains_impl(const jv& a, const jv& b)
{
    if (b.k == kind::object)
    {
        if (a.k != kind::object)
            return false;
        const auto ma = members(a);
        for (const auto* m : members(b))
        {
            const auto it = std::find_if(ma.begin(), ma.end(), [&](const auto* x) { return x->first == m->first; });
            if (it == ma.end())
                return false;
            const jv &have = (*it)->second, &want = m->second;
            if (scalar(want) ? !equal_scalar(have, want) : (have.k != want.k || !contains_impl(have, want)))
                return false;
        }
        return true;
    }
    if (b.k == kind::array)
    {
        if (a.k != kind::array)
            return false;
        for (const jv& want : b.items)
        {
            bool found = false;
            for (const jv& have : a.items)
            {
                found = scalar(want) ? equal_scalar(have, want) : (have.k == want.k && contains_impl(have, want));
                if (found)
                    break;
            }
            if (!found)
                return false;
        }
        return true;
    }
    return equal_scalar(a, b);
}

void write_json_impl(const jv& v, std::string& out)
{
    switch (v.k)
    {
    case kind::null: out += "null"; break;
    case kind::boolean: out += v.b ? "true" : "false"; break;
    case kind::number: out += v.s; break;
    case kind::string: string_into(v.s, out); break;
    case kind::array:
        out += '[';
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += ',';
            write_json_impl(v.items[i], out);
        }
        out += ']';
        break;
    case kind::object:
        out += '{';
        for (size_t i = 0; i < v.members.size(); ++i)
        {
            if (i)
                out += ',';
            string_into(v.members[i].first, out);
            out += ':';
            write_json_impl(v.members[i].second, out);
        }
        out += '}';
        break;
    }
}

jv string_value(std::string s)
{
    jv v;
    v.k = kind::string;
    v.s = std::move(s);
    return v;
}

// A timestamp as JSON writes it (XSD): the ISO text with a T, a zone as +hh:mm.
std::string xsd_timestamp(int64_t us, const zone* tz)
{
    if (us == dt::ts_pos_inf)
        return "infinity";
    if (us == dt::ts_neg_inf)
        return "-infinity";
    int32_t off = 0;
    if (tz)
    {
        const int64_t secs = us >= 0 ? us / dt::usecs_per_sec : (us - dt::usecs_per_sec + 1) / dt::usecs_per_sec;
        off = dt::utc_offset(*tz, secs + 10957LL * 86400);
    }
    std::string s = dt::timestamp_text(us + static_cast<int64_t>(off) * dt::usecs_per_sec);
    const bool bc = s.ends_with(" BC");
    if (bc)
        s.resize(s.size() - 3);
    const size_t sp = s.find(' ');
    if (sp != std::string::npos)
        s[sp] = 'T';
    if (tz)
    {
        const int32_t a = off < 0 ? -off : off;
        char buf[16];
        if (a % 60)
            std::snprintf(buf, sizeof buf, "%c%02d:%02d:%02d", off < 0 ? '-' : '+', a / 3600, a / 60 % 60, a % 60);
        else
            std::snprintf(buf, sizeof buf, "%c%02d:%02d", off < 0 ? '-' : '+', a / 3600, a / 60 % 60);
        s += buf;
    }
    if (bc)
        s += " BC";
    return s;
}

}   // namespace

bool read(std::string_view text, json::jvalue& out)
{
    json::json_policy p;
    p.object_root = false;
    p.unique_names = false;
    p.max_depth = 6400;
    json::json_reader r(text, p);
    return r.document(out);
}

void write(const json::jvalue& v, std::string& out) { write_impl(v, out, false); }

void write_normal(const json::jvalue& v, std::string& out) { write_impl(v, out, true); }

void write_json(const json::jvalue& v, std::string& out) { write_json_impl(v, out); }

int compare(const json::jvalue& a, const json::jvalue& b)
{
    // A top-level scalar is kept as an array of one: against an array, the scalar sorts first unless the counts
    // differ, which decide then (so [] sorts before any scalar).
    const bool sa = scalar(a), sb = scalar(b);
    if ((sa || a.k == kind::array) && (sb || b.k == kind::array) && !(sa && sb))
    {
        const size_t na = sa ? 1 : a.items.size(), nb = sb ? 1 : b.items.size();
        if (na != nb)
            return na > nb ? 1 : -1;
        if (sa != sb)
            return sa ? -1 : 1;
    }
    return compare_impl(a, b);
}

bool contains(const json::jvalue& a, const json::jvalue& b)
{
    // A top-level array contains a scalar it holds; a top-level scalar contains only itself.
    if (scalar(b) && a.k == kind::array)
        return std::any_of(a.items.begin(), a.items.end(), [&](const jv& x) { return equal_scalar(x, b); });
    if (scalar(a) && !scalar(b))
        return false;
    return contains_impl(a, b);
}

void from_datum(type_oid t, const datum& d, const zone* tz, json::jvalue& out, bool as_json)
{
    out = jv{};
    const type_info* info = type_of(t);
    if (info && info->cat == category::array)
    {
        arena a;
        array_value v;
        array_read(d.s, a, v);
        // Nested arrays by dimension, the elements row-major.
        std::vector<size_t> sizes(v.dims.begin(), v.dims.end());
        size_t at = 0;
        const std::function<void(size_t, jv&)> build = [&](size_t dim, jv& into) {
            into.k = kind::array;
            for (int32_t i = 0; i < v.dims[dim]; ++i)
            {
                jv item;
                if (dim + 1 < v.dims.size())
                    build(dim + 1, item);
                else
                {
                    if (!v.nulls[at])
                        from_datum(v.elem, v.items[at], tz, item, as_json);
                    ++at;
                }
                into.items.push_back(std::move(item));
            }
        };
        if (v.dims.empty())
            out.k = kind::array;
        else
            build(0, out);
        return;
    }
    if (t == types::record)
    {
        // A record is an object of its fields by name, as row_to_json makes it.
        arena a;
        record_value r;
        record_read(d.s, a, r);
        out.k = kind::object;
        for (size_t i = 0; i < r.values.size(); ++i)
        {
            jv f;
            const type_oid ft = r.types[i].oid;
            if (!r.nulls[i] && as_json && (ft == types::json || ft == types::jsonb))
            {
                // json and jsonb keep their own text inside to_json's, which a number's text is written as.
                f.k = kind::number;
                to_text(r.types[i], r.values[i], f.s, tz);
            }
            else if (!r.nulls[i])
                from_datum(ft, r.values[i], tz, f, as_json);
            out.members.emplace_back(r.names[i], std::move(f));
        }
        return;
    }
    std::string s;
    switch (t)
    {
    case types::bool_:
        out.k = kind::boolean;
        out.b = d.b;
        return;
    case types::int2:
    case types::int4:
    case types::int8:
    case types::oid:
        out.k = kind::number;
        to_text(type_ref{t, -1}, d, out.s);
        return;
    case types::float4:
    case types::float8:
    {
        const double f = t == types::float4 ? d.f32 : d.f64;
        to_text(type_ref{t, -1}, d, s);
        if (std::isnan(f) || std::isinf(f))
            out = string_value(std::move(s));
        else
        {
            out.k = kind::number;
            out.s = std::move(s);
        }
        return;
    }
    case types::numeric:
        s = d.num->text();
        if (!d.num->finite())
            out = string_value(std::move(s));
        else
        {
            out.k = kind::number;
            out.s = std::move(s);
        }
        return;
    case types::json:
    case types::jsonb:
        if (!read(d.s.view(), out))
            out = jv{};
        return;
    case types::date:
        out = string_value(dt::date_text(d.i32));
        return;
    case types::timestamp:
        out = string_value(xsd_timestamp(d.i64, nullptr));
        return;
    case types::timestamptz:
    {
        static const zone utc = [] {
            zone z;
            dt::load_zone("UTC", z);
            return z;
        }();
        out = string_value(xsd_timestamp(d.i64, tz ? tz : &utc));
        return;
    }
    default:
        to_text(type_ref{t, -1}, d, s, tz);
        out = string_value(std::move(s));
        return;
    }
}

}   // namespace socketley::sql::db::jsonb
