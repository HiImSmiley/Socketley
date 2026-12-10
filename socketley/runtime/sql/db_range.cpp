#include "db_range.h"

#include "../../shared/sql/pg_format.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <map>
#include <mutex>

#include "db_datetime.h"
#include "db_keys.h"
#include "db_txn.h"
#include "db_numeric.h"

namespace socketley::sql::db
{

namespace
{

db_error err(std::string state, std::string msg) { return db_error{std::move(state), std::move(msg)}; }

void put_varint(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out += static_cast<char>(v | 0x80);
        v >>= 7;
    }
    out += static_cast<char>(v);
}

bool get_varint(std::string_view s, size_t& at, uint64_t& v)
{
    v = 0;
    for (int shift = 0; at < s.size() && shift < 64; shift += 7)
    {
        const uint8_t b = static_cast<uint8_t>(s[at++]);
        v |= uint64_t{b & 0x7fu} << shift;
        if (!(b & 0x80))
            return true;
    }
    return false;
}

// The built-in range types as pg_range rows them.
const range_shape builtin_ranges[] = {
    {types::int4range, types::int4, types::int4multirange, types::int4range_array, types::int4multirange_array,
     "int4range", "int4multirange", 0, 3914, 3922, true, {}, nullptr},
    {types::numrange, types::numeric, types::nummultirange, types::numrange_array, types::nummultirange_array,
     "numrange", "nummultirange", 0, 0, 3924, false, {}, nullptr},
    {types::tsrange, types::timestamp, types::tsmultirange, types::tsrange_array, types::tsmultirange_array,
     "tsrange", "tsmultirange", 0, 0, 3929, false, {}, nullptr},
    {types::tstzrange, types::timestamptz, types::tstzmultirange, types::tstzrange_array,
     types::tstzmultirange_array, "tstzrange", "tstzmultirange", 0, 0, 3930, false, {}, nullptr},
    {types::daterange, types::date, types::datemultirange, types::daterange_array, types::datemultirange_array,
     "daterange", "datemultirange", 0, 3915, 3925, true, {}, nullptr},
    {types::int8range, types::int8, types::int8multirange, types::int8range_array, types::int8multirange_array,
     "int8range", "int8multirange", 0, 3928, 3923, true, {}, nullptr},
};

struct user_ranges
{
    std::mutex m;
    std::map<type_oid, std::shared_ptr<const range_shape>> by_oid;   // a range's and its multirange's OID alike
    // Shapes another registration replaced, kept: a pointer range_of gave may still be read.
    std::vector<std::shared_ptr<const range_shape>> retired;
    std::atomic<size_t> count{0};
};

bool same_shape(const range_shape& a, const range_shape& b)
{
    return a.oid == b.oid && a.subtype == b.subtype && a.multirange == b.multirange && a.array == b.array &&
           a.multirange_array == b.multirange_array && a.name == b.name && a.multirange_name == b.multirange_name &&
           a.collation == b.collation && a.canonical == b.canonical && a.subtype_diff == b.subtype_diff &&
           a.discrete == b.discrete && a.canon_fn == b.canon_fn;
}

user_ranges& users()
{
    static user_ranges u;
    return u;
}

const range_shape* builtin_range(type_oid t)
{
    switch (t)
    {
    case types::int4range: case types::int4multirange: return &builtin_ranges[0];
    case types::numrange: case types::nummultirange: return &builtin_ranges[1];
    case types::tsrange: case types::tsmultirange: return &builtin_ranges[2];
    case types::tstzrange: case types::tstzmultirange: return &builtin_ranges[3];
    case types::daterange: case types::datemultirange: return &builtin_ranges[4];
    case types::int8range: case types::int8multirange: return &builtin_ranges[5];
    default: return nullptr;
    }
}

uint64_t mix(uint64_t h)
{
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return h;
}

// range_cmp_bound_values: the bounds' values alone, an infinite one before or after every value.
int bound_values_cmp(type_ref sub, const range_bound& a, const range_bound& b)
{
    if (a.inf && b.inf)
        return a.lower == b.lower ? 0 : a.lower ? -1 : 1;
    if (a.inf)
        return a.lower ? -1 : 1;
    if (b.inf)
        return b.lower ? 1 : -1;
    return compare(sub, a.v, b.v);
}

bool is_space(char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; }

bool starts_empty(std::string_view s, size_t at)
{
    static constexpr std::string_view word = "empty";
    if (s.size() - at < word.size())
        return false;
    for (size_t i = 0; i < word.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(s[at + i])) != word[i])
            return false;
    return true;
}

db_error malformed(std::string_view what, std::string_view text, const char* detail)
{
    db_error e = err("22P02", "malformed " + std::string(what) + " literal: \"" + std::string(text) + "\"");
    e.detail = detail;
    return e;
}

// range_parse_bound: the bound's text unquoted and unescaped from `at` to its ',' ')' or ']'; none for an infinite one.
bool parse_bound(std::string_view s, size_t& at, std::string& out, bool& inf, db_error& e)
{
    out.clear();
    if (at < s.size() && (s[at] == ',' || s[at] == ')' || s[at] == ']'))
    {
        inf = true;
        return true;
    }
    inf = false;
    bool quoted = false;
    while (quoted || at >= s.size() || !(s[at] == ',' || s[at] == ')' || s[at] == ']'))
    {
        if (at >= s.size())
        {
            e = malformed("range", s, "Unexpected end of input.");
            return false;
        }
        const char c = s[at++];
        if (c == '\\')
        {
            if (at >= s.size())
            {
                e = malformed("range", s, "Unexpected end of input.");
                return false;
            }
            out += s[at++];
        }
        else if (c == '"')
        {
            if (!quoted)
                quoted = true;
            else if (at < s.size() && s[at] == '"')
                out += s[at++];
            else
                quoted = false;
        }
        else
            out += c;
    }
    return true;
}

void escape_bound(std::string_view v, std::string& out)
{
    bool quote = v.empty();
    for (const char c : v)
        if (c == '"' || c == '\\' || c == '(' || c == ')' || c == '[' || c == ']' || c == ',' || is_space(c))
        {
            quote = true;
            break;
        }
    if (quote)
        out += '"';
    for (const char c : v)
    {
        if (c == '"' || c == '\\')
            out += c;
        out += c;
    }
    if (quote)
        out += '"';
}

// One bound's value moved one step for a discrete subtype: false past its range (22003, 22008).
bool step_bound(type_oid sub, datum& v, db_error& e)
{
    switch (sub)
    {
    case types::int4:
        if (v.i32 == INT32_MAX)
            return e = err("22003", "integer out of range"), false;
        ++v.i32;
        return true;
    case types::int8:
        if (v.i64 == INT64_MAX)
            return e = err("22003", "bigint out of range"), false;
        ++v.i64;
        return true;
    case types::date:
        // An infinite date stays itself, as daterange_canonical leaves it.
        if (v.i32 == dt::date_neg_inf || v.i32 == dt::date_pos_inf)
            return true;
        if (v.i32 == dt::date_pos_inf - 1)
            return e = err("22008", "date out of range"), false;
        ++v.i32;
        return true;
    default: return true;
    }
}

bool finite_date(type_oid sub, const datum& v)
{
    return sub != types::date || (v.i32 != dt::date_neg_inf && v.i32 != dt::date_pos_inf);
}

}   // namespace

// ── shapes ──────────────────────────────────────────────────────────────────

void register_range(std::shared_ptr<const range_shape> s)
{
    // A shell this range filled is no base type now.
    unregister_base_type(s->oid);
    // The wire's binary forms read a user range's subtype from here.
    pg::set_range_lookup([](uint32_t t, bool& multi) -> uint32_t {
        const range_shape* r = range_of(t);
        multi = r && r->multirange == t;
        return r ? r->subtype : 0;
    });
    {
        // Registered again as it is (a session binding the type's name does so): the shape in place is kept.
        user_ranges& u = users();
        std::lock_guard<std::mutex> g(u.m);
        if (const auto it = u.by_oid.find(s->oid); it != u.by_oid.end() && same_shape(*it->second, *s))
            return;
    }
    type_info r{};
    r.oid = s->oid;
    r.name = s->name;
    r.cat = category::range;
    r.rep = phys::bytes;
    r.array = s->array;
    r.length = -1;
    register_type(r);
    type_info m = r;
    m.oid = s->multirange;
    m.name = s->multirange_name;
    m.array = s->multirange_array;
    register_type(m);
    const std::string ra = "_" + s->name, ma = "_" + s->multirange_name;
    type_info a{};
    a.cat = category::array;
    a.rep = phys::bytes;
    a.length = -1;
    if (s->array)
    {
        a.oid = s->array;
        a.name = ra;
        a.element = s->oid;
        register_type(a);
    }
    if (s->multirange_array)
    {
        a.oid = s->multirange_array;
        a.name = ma;
        a.element = s->multirange;
        register_type(a);
    }
    user_ranges& u = users();
    std::lock_guard<std::mutex> g(u.m);
    if (const auto it = u.by_oid.find(s->oid); it != u.by_oid.end())
        u.retired.push_back(it->second);
    u.by_oid[s->oid] = s;
    u.by_oid[s->multirange] = s;
    u.count.store(u.by_oid.size(), std::memory_order_relaxed);
}

void unregister_range(type_oid range)
{
    user_ranges& u = users();
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.by_oid.find(range);
    if (it == u.by_oid.end())
        return;
    const type_oid multi = it->second->multirange;
    u.retired.push_back(it->second);
    u.by_oid.erase(range);
    u.by_oid.erase(multi);
    u.count.store(u.by_oid.size(), std::memory_order_relaxed);
}

const range_shape* range_of(type_oid t)
{
    if (const range_shape* b = builtin_range(t))
        return b;
    user_ranges& u = users();
    if (t < 16384 || u.count.load(std::memory_order_relaxed) == 0)
        return nullptr;
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.by_oid.find(t);
    // The shape lives while its type is registered; a dropped type's values are no longer read.
    return it == u.by_oid.end() ? nullptr : it->second.get();
}

std::vector<const range_shape*> range_shapes()
{
    std::vector<const range_shape*> out;
    for (const range_shape& s : builtin_ranges)
        out.push_back(&s);
    user_ranges& u = users();
    std::lock_guard<std::mutex> g(u.m);
    for (const auto& [t, s] : u.by_oid)
        if (t == s->oid)
            out.push_back(s.get());
    std::sort(out.begin(), out.end(), [](const range_shape* a, const range_shape* b) { return a->oid < b->oid; });
    return out;
}

bool is_range(type_oid t)
{
    const range_shape* s = range_of(t);
    return s && s->oid == t;
}

bool is_multirange(type_oid t)
{
    const range_shape* s = range_of(t);
    return s && s->multirange == t;
}

type_ref range_subtype(const range_shape& s) { return type_ref{s.subtype, -1, s.collation}; }

namespace
{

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

}   // namespace

// ── datums ──────────────────────────────────────────────────────────────────

bool range_read(type_oid subtype, bytes_view d, arena& a, range_value& out)
{
    const std::string_view s = d.view();
    if (s.empty())
        return false;
    const uint8_t f = static_cast<uint8_t>(s[0]);
    out = range_value{};
    out.empty = f & range_flags::empty;
    if (out.empty)
        return s.size() == 1;
    size_t at = 1;
    out.lo = range_bound{{}, (f & range_flags::lb_inf) != 0, (f & range_flags::lb_inc) != 0, true};
    out.hi = range_bound{{}, (f & range_flags::ub_inf) != 0, (f & range_flags::ub_inc) != 0, false};
    // The built-in subtypes of 4 and 8 bytes read in place, without their type's lookup.
    if (const size_t w = fixed_width(subtype))
    {
        const size_t n = 1 + (out.lo.inf ? 0 : w) + (out.hi.inf ? 0 : w);
        if (s.size() != n)
            return false;
        const auto get = [&](datum& v) {
            if (w == 4)
                std::memcpy(&v.i32, s.data() + at, 4);
            else
                std::memcpy(&v.i64, s.data() + at, 8);
            at += w;
        };
        if (!out.lo.inf)
            get(out.lo.v);
        if (!out.hi.inf)
            get(out.hi.v);
        return true;
    }
    if (!out.lo.inf && !value_read(subtype, s, at, a, out.lo.v))
        return false;
    if (!out.hi.inf && !value_read(subtype, s, at, a, out.hi.v))
        return false;
    return at == s.size();
}

void range_write(type_oid subtype, const range_value& v, std::string& out)
{
    if (v.empty)
    {
        out += static_cast<char>(range_flags::empty);
        return;
    }
    uint8_t f = 0;
    if (v.lo.inf)
        f |= range_flags::lb_inf;
    else if (v.lo.inc)
        f |= range_flags::lb_inc;
    if (v.hi.inf)
        f |= range_flags::ub_inf;
    else if (v.hi.inc)
        f |= range_flags::ub_inc;
    out += static_cast<char>(f);
    if (!v.lo.inf)
        value_write(subtype, v.lo.v, out);
    if (!v.hi.inf)
        value_write(subtype, v.hi.v, out);
}

bytes_view range_write(type_oid subtype, const range_value& v, arena& a)
{
    std::string s;
    range_write(subtype, v, s);
    return a.copy(s);
}

bool range_make(const range_shape& s, range_value& v, arena& a, db_error& e)
{
    (void)a;
    if (v.empty)
        return true;
    v.lo.lower = true;
    v.hi.lower = false;
    if (v.lo.inf)
        v.lo.inc = false;
    if (v.hi.inf)
        v.hi.inc = false;
    const type_ref sub = range_subtype(s);
    if (!v.lo.inf && !v.hi.inf)
    {
        const int c = compare(sub, v.lo.v, v.hi.v);
        if (c > 0)
        {
            e = err("22000", "range lower bound must be less than or equal to range upper bound");
            return false;
        }
        if (c == 0 && !(v.lo.inc && v.hi.inc))
        {
            v = range_value{};
            return true;
        }
    }
    if (!s.discrete)
    {
        // CANONICAL's function, and not again on the range it returns, as range_serialize does not call it.
        static thread_local bool canonicalizing = false;
        if (!s.canon || canonicalizing)
            return true;
        canonicalizing = true;
        const bool ok = s.canon(v, a, e);
        canonicalizing = false;
        return ok;
    }
    // int4range_canonical and its kin: [) with the bounds moved one step, then empty where they now meet.
    if (!v.lo.inf && !v.lo.inc && finite_date(s.subtype, v.lo.v))
    {
        if (!step_bound(s.subtype, v.lo.v, e))
            return false;
        v.lo.inc = true;
    }
    if (!v.hi.inf && v.hi.inc && finite_date(s.subtype, v.hi.v))
    {
        if (!step_bound(s.subtype, v.hi.v, e))
            return false;
        v.hi.inc = false;
    }
    if (!v.lo.inf && !v.hi.inf)
    {
        const int c = compare(sub, v.lo.v, v.hi.v);
        if (c > 0 || (c == 0 && !(v.lo.inc && v.hi.inc)))
            v = range_value{};
    }
    return true;
}

// ── order ───────────────────────────────────────────────────────────────────

int range_bound_cmp(type_ref sub, const range_bound& a, const range_bound& b)
{
    if (const size_t w = fixed_width(sub.oid))
        return fixed_bound_cmp(w, a, b);
    if (a.inf && b.inf)
        return a.lower == b.lower ? 0 : a.lower ? -1 : 1;
    if (a.inf)
        return a.lower ? -1 : 1;
    if (b.inf)
        return b.lower ? 1 : -1;
    const int c = compare(sub, a.v, b.v);
    if (c != 0)
        return c;
    if (!a.inc && !b.inc)
        return a.lower == b.lower ? 0 : a.lower ? 1 : -1;
    if (!a.inc)
        return a.lower ? 1 : -1;
    if (!b.inc)
        return b.lower ? -1 : 1;
    return 0;
}

int range_cmp(type_ref sub, const range_value& a, const range_value& b)
{
    if (a.empty || b.empty)
        return a.empty == b.empty ? 0 : a.empty ? -1 : 1;
    const int c = range_bound_cmp(sub, a.lo, b.lo);
    return c != 0 ? c : range_bound_cmp(sub, a.hi, b.hi);
}

int range_compare(type_oid t, const datum& a, const datum& b)
{
    const range_shape* s = range_of(t);
    if (!s)
        return a.s.view().compare(b.s.view()) < 0 ? -1 : a.s.view() == b.s.view() ? 0 : 1;
    const type_ref sub = range_subtype(*s);
    arena ar;
    if (t == s->oid)
    {
        range_value x, y;
        range_read(s->subtype, a.s, ar, x);
        range_read(s->subtype, b.s, ar, y);
        return range_cmp(sub, x, y);
    }
    // multirange_cmp: range by range, the one that runs out first before the other.
    std::vector<range_value> x, y;
    multirange_read(s->subtype, a.s, ar, x);
    multirange_read(s->subtype, b.s, ar, y);
    for (size_t i = 0; i < x.size() && i < y.size(); ++i)
        if (const int c = range_cmp(sub, x[i], y[i]))
            return c;
    return x.size() == y.size() ? 0 : x.size() < y.size() ? -1 : 1;
}

uint64_t range_hash(type_oid t, const datum& d)
{
    const range_shape* s = range_of(t);
    if (!s)
        return 0;
    arena ar;
    const auto one = [&](const range_value& r) {
        uint64_t h = r.empty ? 1 : 2;
        h = h * 31 + (r.lo.inf ? 3 : r.lo.inc ? 5 : 7);
        h = h * 31 + (r.hi.inf ? 3 : r.hi.inc ? 5 : 7);
        if (!r.empty && !r.lo.inf)
            h = h * 31 + hash(s->subtype, r.lo.v);
        if (!r.empty && !r.hi.inf)
            h = h * 31 + hash(s->subtype, r.hi.v);
        return h;
    };
    if (t == s->oid)
    {
        range_value r;
        range_read(s->subtype, d.s, ar, r);
        return mix(one(r));
    }
    std::vector<range_value> rs;
    multirange_read(s->subtype, d.s, ar, rs);
    uint64_t h = rs.size();
    for (const range_value& r : rs)
        h = h * 31 + one(r);
    return mix(h);
}

namespace
{

// A bound as key bytes: an infinite lower one first, an infinite upper one last, an exclusive lower one after the
// inclusive one of its value, an exclusive upper one before it.
void bound_key(type_ref sub, const range_bound& b, std::string& out)
{
    if (b.inf)
    {
        out += static_cast<char>(b.lower ? 0x00 : 0x02);
        return;
    }
    out += '\x01';
    const bool no_null = false;
    encode_key(std::span<const type_ref>(&sub, 1), std::span<const datum>(&b.v, 1), std::span<const bool>(&no_null, 1),
               {}, out);
    out += static_cast<char>(b.lower ? (b.inc ? 0x01 : 0x02) : (b.inc ? 0x02 : 0x01));
}

void one_key(type_ref sub, const range_value& r, std::string& out)
{
    bound_key(sub, r.lo, out);
    bound_key(sub, r.hi, out);
}

}   // namespace

void range_key(type_oid t, const datum& d, std::string& out)
{
    const range_shape* s = range_of(t);
    if (!s)
        return;
    const type_ref sub = range_subtype(*s);
    arena ar;
    if (t == s->oid)
    {
        range_value r;
        range_read(s->subtype, d.s, ar, r);
        if (r.empty)
            out += '\x00';
        else
            out += '\x01', one_key(sub, r, out);
        return;
    }
    std::vector<range_value> rs;
    multirange_read(s->subtype, d.s, ar, rs);
    for (const range_value& r : rs)
        out += '\x01', one_key(sub, r, out);
    out += '\x00';
}

// ── text ────────────────────────────────────────────────────────────────────

namespace
{

bool range_parse(const range_shape& s, std::string_view text, arena& a, range_value& out, db_error& e,
                 const zone* tz)
{
    size_t at = 0;
    while (at < text.size() && is_space(text[at]))
        ++at;
    out = range_value{};
    if (starts_empty(text, at))
    {
        at += 5;
        while (at < text.size() && is_space(text[at]))
            ++at;
        if (at != text.size())
        {
            e = malformed("range", text, "Junk after \"empty\" key word.");
            return false;
        }
        return true;
    }
    out.empty = false;
    if (at < text.size() && text[at] == '[')
        out.lo.inc = true, ++at;
    else if (at < text.size() && text[at] == '(')
        ++at;
    else
    {
        e = malformed("range", text, "Missing left parenthesis or bracket.");
        return false;
    }
    std::string lo, hi;
    if (!parse_bound(text, at, lo, out.lo.inf, e))
        return false;
    if (at < text.size() && text[at] == ',')
        ++at;
    else
    {
        e = malformed("range", text, "Missing comma after lower bound.");
        return false;
    }
    if (!parse_bound(text, at, hi, out.hi.inf, e))
        return false;
    if (at < text.size() && text[at] == ']')
        out.hi.inc = true, ++at;
    else if (at < text.size() && text[at] == ')')
        ++at;
    else
    {
        e = malformed("range", text, "Too many commas.");
        return false;
    }
    while (at < text.size() && is_space(text[at]))
        ++at;
    if (at != text.size())
    {
        e = malformed("range", text, "Junk after right parenthesis or bracket.");
        return false;
    }
    const type_ref sub = range_subtype(s);
    if (!out.lo.inf && !from_text(sub, lo, a, out.lo.v, e, tz))
        return false;
    if (!out.hi.inf && !from_text(sub, hi, a, out.hi.v, e, tz))
        return false;
    return range_make(s, out, a, e);
}

void range_out(const range_shape& s, const range_value& r, std::string& out, const zone* tz)
{
    if (r.empty)
    {
        out += "empty";
        return;
    }
    const type_ref sub = range_subtype(s);
    out += r.lo.inc ? '[' : '(';
    std::string v;
    if (!r.lo.inf)
    {
        to_text(sub, r.lo.v, v, tz);
        escape_bound(v, out);
    }
    out += ',';
    if (!r.hi.inf)
    {
        v.clear();
        to_text(sub, r.hi.v, v, tz);
        escape_bound(v, out);
    }
    out += r.hi.inc ? ']' : ')';
}

}   // namespace

bool range_from_text(type_oid t, std::string_view text, arena& a, datum& out, db_error& e, const zone* tz)
{
    const range_shape* s = range_of(t);
    if (!s)
    {
        e = err("42704", "type with OID " + std::to_string(t) + " does not exist");
        return false;
    }
    if (t == s->oid)
    {
        range_value r;
        if (!range_parse(*s, text, a, r, e, tz))
            return false;
        out.s = range_write(s->subtype, r, a);
        return true;
    }
    // multirange_in: each range literal found by its brackets and quotes, then read as range_in reads it.
    enum class st : uint8_t { before, in, escaped, quoted, quoted_escaped, after, done };
    size_t at = 0;
    while (at < text.size() && is_space(text[at]))
        ++at;
    if (at >= text.size() || text[at] != '{')
    {
        e = malformed("multirange", text, "Missing left brace.");
        return false;
    }
    ++at;
    std::vector<range_value> ranges;
    size_t seen = 0, begin = 0;
    st state = st::before;
    for (; state != st::done; ++at)
    {
        if (at >= text.size())
        {
            e = malformed("multirange", text, "Unexpected end of input.");
            return false;
        }
        const char c = text[at];
        if (is_space(c))
            continue;
        switch (state)
        {
        case st::before:
            if (c == '[' || c == '(')
                begin = at, state = st::in;
            else if (c == '}' && seen == 0)
                state = st::done;
            else if (starts_empty(text, at))
                ++seen, at += 4, state = st::after;
            else
            {
                e = malformed("multirange", text, "Expected range start.");
                return false;
            }
            break;
        case st::in:
            if (c == ']' || c == ')')
            {
                ++seen;
                range_value r;
                if (!range_parse(*s, text.substr(begin, at - begin + 1), a, r, e, tz))
                    return false;
                if (!r.empty)
                    ranges.push_back(r);
                state = st::after;
            }
            else if (c == '"')
                state = st::quoted;
            else if (c == '\\')
                state = st::escaped;
            break;
        case st::escaped: state = st::in; break;
        case st::quoted:
            if (c == '"')
            {
                if (at + 1 < text.size() && text[at + 1] == '"')
                    ++at;
                else
                    state = st::in;
            }
            else if (c == '\\')
                state = st::quoted_escaped;
            break;
        case st::quoted_escaped: state = st::quoted; break;
        case st::after:
            if (c == ',')
                state = st::before;
            else if (c == '}')
                state = st::done;
            else
            {
                e = malformed("multirange", text, "Expected comma or end of multirange.");
                return false;
            }
            break;
        case st::done: break;
        }
    }
    while (at < text.size() && is_space(text[at]))
        ++at;
    if (at != text.size())
    {
        e = malformed("multirange", text, "Junk after closing right brace.");
        return false;
    }
    out.s = multirange_write(range_subtype(*s), std::move(ranges), a);
    return true;
}

void range_to_text(type_oid t, const datum& d, std::string& out, const zone* tz)
{
    const range_shape* s = range_of(t);
    if (!s)
        return;
    arena a;
    if (t == s->oid)
    {
        range_value r;
        if (range_read(s->subtype, d.s, a, r))
            range_out(*s, r, out, tz);
        return;
    }
    std::vector<range_value> rs;
    multirange_read(s->subtype, d.s, a, rs);
    out += '{';
    for (size_t i = 0; i < rs.size(); ++i)
    {
        if (i)
            out += ',';
        range_out(*s, rs[i], out, tz);
    }
    out += '}';
}

// ── multiranges ─────────────────────────────────────────────────────────────

bool multirange_read(type_oid subtype, bytes_view d, arena& a, std::vector<range_value>& out)
{
    out.clear();
    const std::string_view s = d.view();
    size_t at = 0;
    uint64_t n = 0;
    if (!get_varint(s, at, n) || n > s.size())
        return false;
    out.reserve(n);
    for (uint64_t i = 0; i < n; ++i)
    {
        uint64_t len = 0;
        if (!get_varint(s, at, len) || at + len > s.size())
            return false;
        range_value r;
        if (!range_read(subtype, bytes_view{s.data() + at, static_cast<uint32_t>(len)}, a, r))
            return false;
        out.push_back(r);
        at += len;
    }
    return at == s.size();
}

bytes_view multirange_write(type_ref sub, std::vector<range_value> ranges, arena& a)
{
    // multirange_canonicalize: sorted, empties dropped, ranges that overlap or touch merged into one.
    std::erase_if(ranges, [](const range_value& r) { return r.empty; });
    if (const size_t w = fixed_width(sub.oid))
        std::sort(ranges.begin(), ranges.end(), [w](const range_value& x, const range_value& y) {
            const int c = fixed_bound_cmp(w, x.lo, y.lo);
            return c != 0 ? c < 0 : fixed_bound_cmp(w, x.hi, y.hi) < 0;
        });
    else
        std::sort(ranges.begin(), ranges.end(),
                  [&](const range_value& x, const range_value& y) { return range_cmp(sub, x, y) < 0; });
    std::vector<range_value> merged;
    merged.reserve(ranges.size());
    for (const range_value& r : ranges)
    {
        if (!merged.empty())
        {
            range_value& last = merged.back();
            // The next starts at or before where the last ends, or right after it: one range.
            const int c = bound_values_cmp(sub, last.hi, r.lo);
            const bool touch = c > 0 || (c == 0 && (last.hi.inc || r.lo.inc));
            if (touch)
            {
                if (range_bound_cmp(sub, r.hi, last.hi) > 0)
                    last.hi = r.hi;
                continue;
            }
        }
        merged.push_back(r);
    }
    std::string s;
    put_varint(s, merged.size());
    std::string one;
    for (const range_value& r : merged)
    {
        one.clear();
        range_write(sub.oid, r, one);
        put_varint(s, one.size());
        s += one;
    }
    return a.copy(s);
}

// ── operations ──────────────────────────────────────────────────────────────

bool range_contains(type_ref sub, const range_value& a, const range_value& b)
{
    if (b.empty)
        return true;
    if (a.empty)
        return false;
    return range_bound_cmp(sub, a.lo, b.lo) <= 0 && range_bound_cmp(sub, a.hi, b.hi) >= 0;
}

bool range_contains_elem(type_ref sub, const range_value& r, const datum& v)
{
    if (r.empty)
        return false;
    if (!r.lo.inf)
    {
        const int c = compare(sub, r.lo.v, v);
        if (c > 0 || (c == 0 && !r.lo.inc))
            return false;
    }
    if (!r.hi.inf)
    {
        const int c = compare(sub, r.hi.v, v);
        if (c < 0 || (c == 0 && !r.hi.inc))
            return false;
    }
    return true;
}

bool range_overlaps(type_ref sub, const range_value& a, const range_value& b)
{
    if (a.empty || b.empty)
        return false;
    if (range_bound_cmp(sub, a.lo, b.lo) >= 0 && range_bound_cmp(sub, a.lo, b.hi) <= 0)
        return true;
    return range_bound_cmp(sub, b.lo, a.lo) >= 0 && range_bound_cmp(sub, b.lo, a.hi) <= 0;
}

bool range_before(type_ref sub, const range_value& a, const range_value& b)
{
    return !a.empty && !b.empty && range_bound_cmp(sub, a.hi, b.lo) < 0;
}

bool range_after(type_ref sub, const range_value& a, const range_value& b)
{
    return !a.empty && !b.empty && range_bound_cmp(sub, a.lo, b.hi) > 0;
}

bool range_overleft(type_ref sub, const range_value& a, const range_value& b)
{
    return !a.empty && !b.empty && range_bound_cmp(sub, a.hi, b.hi) <= 0;
}

bool range_overright(type_ref sub, const range_value& a, const range_value& b)
{
    return !a.empty && !b.empty && range_bound_cmp(sub, a.lo, b.lo) >= 0;
}

namespace
{

// bounds_adjacent: an upper bound and a lower one with nothing of the subtype between them.
bool bounds_adjacent(const range_shape& s, range_bound upper, range_bound lower)
{
    const type_ref sub = range_subtype(s);
    const int c = bound_values_cmp(sub, upper, lower);
    if (c == 0)
        return upper.inc != lower.inc;
    if (c > 0 || !s.discrete)
        return false;
    // A discrete subtype: adjacent when the range between them holds nothing.
    range_value between;
    between.empty = false;
    between.lo = upper;
    between.lo.inc = !upper.inc;
    between.hi = lower;
    between.hi.inc = !lower.inc;
    arena a;
    db_error e;
    return range_make(s, between, a, e) && between.empty;
}

}   // namespace

bool range_adjacent(const range_shape& s, const range_value& a, const range_value& b)
{
    if (a.empty || b.empty)
        return false;
    return bounds_adjacent(s, a.hi, b.lo) || bounds_adjacent(s, b.hi, a.lo);
}

bool range_union(const range_shape& s, const range_value& a, const range_value& b, bool strict, range_value& out,
                 db_error& e)
{
    const type_ref sub = range_subtype(s);
    if (a.empty)
        return out = b, true;
    if (b.empty)
        return out = a, true;
    if (strict && !range_overlaps(sub, a, b) && !range_adjacent(s, a, b))
    {
        e = err("22000", "result of range union would not be contiguous");
        return false;
    }
    out.empty = false;
    out.lo = range_bound_cmp(sub, a.lo, b.lo) <= 0 ? a.lo : b.lo;
    out.hi = range_bound_cmp(sub, a.hi, b.hi) >= 0 ? a.hi : b.hi;
    return true;
}

range_value range_intersect(type_ref sub, const range_value& a, const range_value& b)
{
    if (a.empty || b.empty || !range_overlaps(sub, a, b))
        return range_value{};
    range_value r;
    r.empty = false;
    r.lo = range_bound_cmp(sub, a.lo, b.lo) >= 0 ? a.lo : b.lo;
    r.hi = range_bound_cmp(sub, a.hi, b.hi) <= 0 ? a.hi : b.hi;
    return r;
}

void range_minus(type_ref sub, const range_value& a, const range_value& b, std::vector<range_value>& out)
{
    out.clear();
    if (a.empty || b.empty)
    {
        if (!a.empty)
            out.push_back(a);
        return;
    }
    const int l1l2 = range_bound_cmp(sub, a.lo, b.lo), l1u2 = range_bound_cmp(sub, a.lo, b.hi);
    const int u1l2 = range_bound_cmp(sub, a.hi, b.lo), u1u2 = range_bound_cmp(sub, a.hi, b.hi);
    if (l1u2 > 0 || u1l2 < 0)
    {
        out.push_back(a);
        return;
    }
    const auto left = [&] {
        range_value r = a;
        r.hi = b.lo;
        r.hi.inc = !b.lo.inc;
        r.hi.lower = false;
        return r;
    };
    const auto right = [&] {
        range_value r = a;
        r.lo = b.hi;
        r.lo.inc = !b.hi.inc;
        r.lo.lower = true;
        return r;
    };
    if (l1l2 < 0 && u1u2 > 0)
    {
        out.push_back(left());
        out.push_back(right());
        return;
    }
    if (l1l2 >= 0 && u1u2 <= 0)
        return;
    if (l1l2 <= 0 && u1l2 >= 0 && u1u2 <= 0)
        out.push_back(left());
    else if (l1l2 >= 0 && u1u2 >= 0 && l1u2 <= 0)
        out.push_back(right());
}

}   // namespace socketley::sql::db
