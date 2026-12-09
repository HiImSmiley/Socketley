// The built-in casts, operators, functions and aggregates of db_types.h, and Postgres' rules for which one a name and
// argument types resolve to (plan sqldb_P61 6.3, 8.8).
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <sys/random.h>
#include <ctime>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <unordered_map>

#include "../../shared/util/unicode.h"
#include "db_collation.h"
#include "db_datetime.h"
#include "db_funcs_registry.h"
#include "db_range.h"
#include "db_vector.h"
#include <tuple>
#include "db_txn.h"
#include "db_types.h"
#include "db_uca900.h"

namespace socketley::sql::db
{

namespace fn
{

std::string text_lower(std::string_view s)
{
    std::string r;
    if (!unicode::fold(s, r))
        r.assign(s);
    return r;
}

std::string text_upper(std::string_view s)
{
    std::string r;
    if (!unicode::upcase(s, r))
        r.assign(s);
    return r;
}

std::string text_replace(std::string_view s, std::string_view from, std::string_view to)
{
    if (from.empty())
        return std::string(s);
    std::string r;
    size_t i = 0;
    for (size_t at; (at = s.find(from, i)) != std::string_view::npos; i = at + from.size())
        r.append(s.substr(i, at - i)).append(to);
    r.append(s.substr(i));
    return r;
}

std::string_view text_trim(std::string_view s, std::string_view set, int side)
{
    // By characters of the set, not bytes, since a set may hold multi-byte ones.
    const auto in_set = [&](std::string_view ch) { return set.find(ch) != std::string_view::npos; };
    if (side != 2)
        while (!s.empty())
        {
            const size_t l = std::min<size_t>(char_len(static_cast<unsigned char>(s[0])), s.size());
            if (!in_set(s.substr(0, l)))
                break;
            s.remove_prefix(l);
        }
    if (side != 1)
        while (!s.empty())
        {
            size_t l = 1;
            while (l < s.size() && (static_cast<unsigned char>(s[s.size() - l]) & 0xc0) == 0x80)
                ++l;
            if (!in_set(s.substr(s.size() - l)))
                break;
            s.remove_suffix(l);
        }
    return s;
}

std::string_view text_split_part(std::string_view s, std::string_view d, int32_t k)
{
    std::vector<std::string_view> parts;
    if (d.empty())
        parts.push_back(s);
    else
    {
        size_t i = 0;
        for (size_t at; (at = s.find(d, i)) != std::string_view::npos; i = at + d.size())
            parts.push_back(s.substr(i, at - i));
        parts.push_back(s.substr(i));
    }
    const int64_t idx = k > 0 ? int64_t{k} - 1 : static_cast<int64_t>(parts.size()) + k;
    return idx >= 0 && idx < static_cast<int64_t>(parts.size()) ? parts[static_cast<size_t>(idx)] : std::string_view();
}

} // namespace fn

namespace
{

using namespace fn;

registry& reg();

// ── arithmetic ──────────────────────────────────────────────────────────────

bool int_range(type_oid t, __int128 v, int64_t& out, db_error& e)
{
    const __int128 lo = t == types::int2 ? -32768 : t == types::int4 ? INT32_MIN : static_cast<__int128>(INT64_MIN);
    const __int128 hi = t == types::int2 ? 32767 : t == types::int4 ? INT32_MAX : static_cast<__int128>(INT64_MAX);
    if (v < lo || v > hi)
    {
        e = err("22003", t == types::int2 ? "smallint out of range" : t == types::int4 ? "integer out of range"
                                                                                       : "bigint out of range");
        return false;
    }
    out = static_cast<int64_t>(v);
    return true;
}

int64_t get_int(type_oid t, const datum& d) { return t == types::int2 ? d.i16 : t == types::int4 ? d.i32 : d.i64; }

void set_int(type_oid t, datum& d, int64_t v)
{
    if (t == types::int2)
        d.i16 = static_cast<int16_t>(v);
    else if (t == types::int4)
        d.i32 = static_cast<int32_t>(v);
    else
        d.i64 = v;
}

// int24pl and its kin: the operands of two widths, the result in the wider.
template <type_oid L, type_oid R, type_oid T, char OP>
ROW_FN(int_op2)
{
    UNUSED_ROW;
    const __int128 x = get_int(L, a[0]), y = get_int(R, a[1]);
    __int128 r = 0;
    if constexpr (OP == '+')
        r = x + y;
    else if constexpr (OP == '-')
        r = x - y;
    else if constexpr (OP == '*')
        r = x * y;
    else
    {
        if (y == 0)
        {
            e = err("22012", "division by zero");
            return false;
        }
        r = OP == '/' ? x / y : x % y;
    }
    int64_t v = 0;
    if (!int_range(T, r, v, e))
        return false;
    set_int(T, o, v);
    return true;
}

template <type_oid T, char OP>
ROW_FN(int_op)
{
    return int_op2<T, T, T, OP>(cx, a, n, o, on, e);
}

template <type_oid T>
ROW_FN(int_neg)
{
    UNUSED_ROW;
    int64_t v = 0;
    if (!int_range(T, -static_cast<__int128>(get_int(T, a[0])), v, e))
        return false;
    set_int(T, o, v);
    return true;
}

template <type_oid T>
ROW_FN(int_abs)
{
    UNUSED_ROW;
    int64_t v = 0;
    const __int128 x = get_int(T, a[0]);
    if (!int_range(T, x < 0 ? -x : x, v, e))
        return false;
    set_int(T, o, v);
    return true;
}

template <type_oid T, char OP>
ROW_FN(int_bit)
{
    UNUSED_ROW;
    const int64_t x = get_int(T, a[0]), y = OP == '~' ? 0 : get_int(OP == '<' || OP == '>' ? types::int4 : T, a[1]);
    int64_t r = 0;
    if constexpr (OP == '<' || OP == '>')
    {
        // C's shift on the machine, as Postgres runs it: the count taken modulo the width (32 for int2 and int4).
        if constexpr (T == types::int8)
            r = OP == '<' ? static_cast<int64_t>(static_cast<uint64_t>(x) << (y & 63)) : x >> (y & 63);
        else
        {
            const auto v = static_cast<int32_t>(x);
            r = OP == '<' ? static_cast<int32_t>(static_cast<uint32_t>(v) << (y & 31)) : v >> (y & 31);
        }
    }
    else
        r = OP == '&' ? (x & y) : OP == '|' ? (x | y) : OP == '#' ? (x ^ y) : ~x;
    set_int(T, o, r);
    return true;
}

bool float_check(double r, bool inputs_inf, bool zero_ok, db_error& e)
{
    if (std::isinf(r) && !inputs_inf)
    {
        e = err("22003", "value out of range: overflow");
        return false;
    }
    if (r == 0 && !zero_ok)
    {
        e = err("22003", "value out of range: underflow");
        return false;
    }
    return true;
}

template <type_oid L, type_oid R, type_oid T, char OP>
ROW_FN(float_op2)
{
    UNUSED_ROW;
    const double x = L == types::float4 ? a[0].f32 : a[0].f64, y = R == types::float4 ? a[1].f32 : a[1].f64;
    double r = 0;
    if constexpr (OP == '/')
    {
        // NaN over zero is NaN, as float8div lets it through.
        if (y == 0 && !std::isnan(x))
        {
            e = err("22012", "division by zero");
            return false;
        }
        r = x / y;
    }
    else
        r = OP == '+' ? x + y : OP == '-' ? x - y : x * y;
    const bool inf_in = std::isinf(x) || std::isinf(y);
    if (T == types::float4)
    {
        const float f = static_cast<float>(r);
        if (!float_check(f, inf_in, OP == '+' || OP == '-' || x == 0 || y == 0, e))
            return false;
        o.f32 = f;
    }
    else
    {
        if (!float_check(r, inf_in, OP == '+' || OP == '-' || x == 0 || std::isinf(y) || (OP == '*' && y == 0), e))
            return false;
        o.f64 = r;
    }
    return true;
}

template <type_oid T, char OP>
ROW_FN(float_op)
{
    return float_op2<T, T, T, OP>(cx, a, n, o, on, e);
}

template <type_oid T>
ROW_FN(float_neg)
{
    UNUSED_ROW;
    if (T == types::float4)
        o.f32 = -a[0].f32;
    else
        o.f64 = -a[0].f64;
    return true;
}

template <char OP>
ROW_FN(numeric_op)
{
    UNUSED_ROW;
    numeric r;
    const numeric &x = *a[0].num, &y = *a[1].num;
    if constexpr (OP == '+')
        r = numeric::add(x, y);
    else if constexpr (OP == '-')
        r = numeric::sub(x, y);
    else if constexpr (OP == '*')
        r = numeric::mul(x, y);
    else if constexpr (OP == '/')
    {
        if (!numeric::div(x, y, r))
        {
            e = err("22012", "division by zero");
            return false;
        }
    }
    else
    {
        if (!numeric::mod(x, y, r))
        {
            e = err("22012", "division by zero");
            return false;
        }
    }
    o.num = cx.out->own(std::move(r));
    return true;
}

ROW_FN(numeric_neg)
{
    UNUSED_ROW;
    o.num = cx.out->own(a[0].num->neg());
    return true;
}

// One instantiation per type keeps a comparison's row function a plain pointer.
template <type_oid T, int OP>
ROW_FN(compare_fn)
{
    UNUSED_ROW;
    const int c = cx.coll ? compare(type_ref{T, -1, cx.coll}, a[0], a[1]) : compare(T, a[0], a[1]);
    o.b = OP == 0 ? c == 0 : OP == 1 ? c != 0 : OP == 2 ? c < 0 : OP == 3 ? c <= 0 : OP == 4 ? c > 0 : c >= 0;
    return true;
}

// record_eq, record_lt ... and the *= family of record_image_eq: field by field, NULL after any value, 42804 for
// fields of dissimilar types.
template <bool IMAGE, int OP>
ROW_FN(record_cmp_fn)
{
    UNUSED_ROW;
    int c = 0;
    if (!(IMAGE ? record_image_compare(a[0].s, a[1].s, c, e) : record_compare(a[0].s, a[1].s, c, e)))
        return false;
    o.b = OP == 0 ? c == 0 : OP == 1 ? c != 0 : OP == 2 ? c < 0 : OP == 3 ? c <= 0 : OP == 4 ? c > 0 : c >= 0;
    return true;
}

ROW_FN(btrecordcmp_fn)
{
    UNUSED_ROW;
    int c = 0;
    if (!record_compare(a[0].s, a[1].s, c, e))
        return false;
    o.i32 = c;
    return true;
}

// A comparison across two types: both made the wider one `W` by their casts, then compared as it.
template <type_oid L, type_oid R, type_oid W, int OP>
ROW_FN(cross_cmp)
{
    static const row_fn to_l = L == W ? nullptr : find_cast(L, W)->fn;
    static const row_fn to_r = R == W ? nullptr : find_cast(R, W)->fn;
    datum x = a[0], y = a[1];
    bool null = false;
    if (to_l && !to_l(cx, std::span<const datum>(&a[0], 1), n.first(1), x, null, e))
        return false;
    if (to_r && !to_r(cx, std::span<const datum>(&a[1], 1), n.subspan(1, 1), y, null, e))
        return false;
    const datum both[2] = {x, y};
    return compare_fn<W, OP>(cx, both, n, o, on, e);
}

// ── text ────────────────────────────────────────────────────────────────────

ROW_FN(text_cat)
{
    UNUSED_ROW;
    std::string s(sv(a[0]));
    s.append(sv(a[1]));
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(length_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(chars(sv(a[0])));
    return true;
}

ROW_FN(octet_length_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(a[0].s.n);
    return true;
}

// MySQL's string as a number: the number it begins with (spaces before it skipped), 0 for none.
ROW_FN(my_double_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
        ++i;
    const size_t from = i;
    if (i < s.size() && (s[i] == '-' || s[i] == '+'))
        ++i;
    const size_t digits = i;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9')
        ++i;
    if (i < s.size() && s[i] == '.')
        for (++i; i < s.size() && s[i] >= '0' && s[i] <= '9';)
            ++i;
    if (i > digits && i < s.size() && (s[i] == 'e' || s[i] == 'E'))
    {
        size_t j = i + 1;
        if (j < s.size() && (s[j] == '-' || s[j] == '+'))
            ++j;
        if (j < s.size() && s[j] >= '0' && s[j] <= '9')
        {
            while (j < s.size() && s[j] >= '0' && s[j] <= '9')
                ++j;
            i = j;
        }
    }
    const std::string num(s.substr(from, i - from));
    o.f64 = i > digits && !(i == digits + 1 && s[digits] == '.') ? std::strtod(num.c_str(), nullptr) : 0.0;
    return true;
}

// upper() and lower() by an ICU collation's locale (tr: i to İ); false where the collation is the bytes'.
bool case_by_collation(eval_context& cx, std::string_view v, int how, std::string& out)
{
    if (!cx.coll || bytewise_collation(cx.coll))
        return false;
    const collator* c = collator_of(cx.coll);
    return c && icu_case_map(*c, v, how, out);
}

ROW_FN(lower_fn)
{
    UNUSED_ROW;
    std::string s;
    if (case_by_collation(cx, sv(a[0]), 0, s))
        return o = bytes_out(cx, std::move(s)), true;
    o = bytes_out(cx, fn::text_lower(sv(a[0])));
    return true;
}

ROW_FN(upper_fn)
{
    UNUSED_ROW;
    std::string s;
    if (case_by_collation(cx, sv(a[0]), 1, s))
        return o = bytes_out(cx, std::move(s)), true;
    o = bytes_out(cx, fn::text_upper(sv(a[0])));
    return true;
}

// substring(s, from [, for]) by characters, 1-based, as Postgres' text_substr.
ROW_FN(substr_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    const int64_t start = a[1].i32;
    int64_t end = INT64_MAX;
    if (a.size() > 2)
    {
        if (a[2].i32 < 0)
        {
            e = err("22011", "negative substring length not allowed");
            return false;
        }
        end = start + a[2].i32;
    }
    const int64_t from = std::max<int64_t>(start, 1);
    if (end <= from)
    {
        o = bytes_out(cx, {});
        return true;
    }
    const size_t b = offset_of(s, from - 1), f = end == INT64_MAX ? s.size() : offset_of(s, end - 1);
    o = bytes_out(cx, std::string(s.substr(b, f - b)));
    return true;
}

ROW_FN(position_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]), needle = sv(a[1]);
    const size_t at = s.find(needle);
    o.i32 = at == std::string_view::npos ? 0 : static_cast<int32_t>(chars(s.substr(0, at)) + 1);
    return true;
}

ROW_FN(replace_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, fn::text_replace(sv(a[0]), sv(a[1]), sv(a[2])));
    return true;
}

template <int SIDE>
ROW_FN(trim_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, std::string(fn::text_trim(sv(a[0]), a.size() > 1 ? sv(a[1]) : std::string_view(" "), SIDE)));
    return true;
}

ROW_FN(split_part_fn)
{
    UNUSED_ROW;
    if (a[2].i32 == 0)
    {
        e = err("22023", "field position must not be zero");
        return false;
    }
    o = bytes_out(cx, std::string(fn::text_split_part(sv(a[0]), sv(a[1]), a[2].i32)));
    return true;
}

ROW_FN(left_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    const int64_t k = a[1].i32, len = static_cast<int64_t>(chars(s));
    const int64_t take = k >= 0 ? std::min(k, len) : std::max<int64_t>(len + k, 0);
    o = bytes_out(cx, std::string(s.substr(0, offset_of(s, take))));
    return true;
}

ROW_FN(right_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    const int64_t k = a[1].i32, len = static_cast<int64_t>(chars(s));
    const int64_t skip = k >= 0 ? std::max<int64_t>(len - k, 0) : std::min(-k, len);
    o = bytes_out(cx, std::string(s.substr(offset_of(s, skip))));
    return true;
}

template <bool LEFT>
ROW_FN(pad_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    const std::string_view fill = a.size() > 2 ? sv(a[2]) : std::string_view(" ");
    const int64_t want = std::max<int32_t>(a[1].i32, 0), len = static_cast<int64_t>(chars(s));
    if (len >= want || fill.empty())
    {
        o = bytes_out(cx, std::string(s.substr(0, offset_of(s, want))));
        return true;
    }
    std::string pad;
    const int64_t fl = static_cast<int64_t>(chars(fill));
    for (int64_t k = 0; k < want - len; ++k)
    {
        const size_t b = offset_of(fill, k % fl), f = offset_of(fill, k % fl + 1);
        pad.append(fill.substr(b, f - b));
    }
    o = bytes_out(cx, LEFT ? pad + std::string(s) : std::string(s) + pad);
    return true;
}

ROW_FN(repeat_fn)
{
    UNUSED_ROW;
    std::string r;
    for (int32_t k = 0; k < a[1].i32; ++k)
        r.append(sv(a[0]));
    o = bytes_out(cx, std::move(r));
    return true;
}

ROW_FN(reverse_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    std::string r;
    for (size_t i = s.size(); i > 0;)
    {
        size_t l = 1;
        while (l < i && (static_cast<unsigned char>(s[i - l]) & 0xc0) == 0x80)
            ++l;
        r.append(s.substr(i - l, l));
        i -= l;
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

ROW_FN(starts_with_fn)
{
    UNUSED_ROW;
    o.b = sv(a[0]).starts_with(sv(a[1]));
    return true;
}

ROW_FN(strpos_fn) { return position_fn(cx, a, n, o, on, e); }

// LIKE's walk: % and _ by characters, a literal character matched where `same` says the two are one.
template <class Same>
bool like_walk(std::string_view s, std::string_view p, char esc, bool bytes, Same same)
{
    const auto clen = [bytes](std::string_view x, size_t i) -> size_t {
        if (bytes)
            return 1;
        const auto c = static_cast<unsigned char>(x[i]);
        return std::min<size_t>(c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : 4, x.size() - i);
    };
    // Iterative with one backtrack point per %, which is linear enough for LIKE's patterns.
    size_t si = 0, pi = 0, star_p = std::string_view::npos, star_s = 0;
    while (si < s.size())
    {
        if (pi < p.size())
        {
            const char pc = p[pi];
            if (pc == '%')
            {
                star_p = ++pi;
                star_s = si;
                continue;
            }
            const size_t sl = clen(s, si);
            if (pc == '_')
            {
                si += sl;
                ++pi;
                continue;
            }
            size_t pl = clen(p, pi), from = pi;
            if (pc == esc && esc != 0 && pi + 1 < p.size())
            {
                from = pi + 1;
                pl = clen(p, from);
            }
            if (same(s.substr(si, sl), p.substr(from, pl)))
            {
                si += sl;
                pi = from + pl;
                continue;
            }
        }
        if (star_p == std::string_view::npos)
            return false;
        star_s += clen(s, star_s);
        si = star_s;
        pi = star_p;
    }
    while (pi < p.size() && p[pi] == '%')
        ++pi;
    return pi == p.size();
}

// LIKE with % and _ by characters, the escape `\` unless another is given.
bool like_match(std::string_view s, std::string_view p, char esc, bool fold, bool bytes = false)
{
    // A pattern of one literal between optional %s is a search for it (a literal of whole characters can only
    // match at a character's start).
    if (!fold && p.find('_') == std::string_view::npos &&
        (esc == 0 || p.find(esc) == std::string_view::npos))
    {
        const bool lead = !p.empty() && p.front() == '%', trail = p.size() > 1 && p.back() == '%';
        const std::string_view lit = p.substr(lead ? 1 : 0, p.size() - (lead ? 1 : 0) - (trail ? 1 : 0));
        if (lit.find('%') == std::string_view::npos)
        {
            if (lead && trail)
                return s.find(lit) != std::string_view::npos;
            if (lead)
                return s.ends_with(lit);
            if (trail)
                return s.starts_with(lit);
            return s == lit;
        }
    }
    const auto same = [fold](std::string_view x, std::string_view y) {
        if (!fold)
            return x == y;
        std::string fx, fy;
        return (unicode::fold(x, fx) ? std::string_view(fx) : x) == (unicode::fold(y, fy) ? std::string_view(fy) : y);
    };
    return like_walk(s, p, esc, bytes, same);
}

// LIKE under a nondeterministic collation (PostgreSQL 18): a run of literal characters matches a piece of the text the
// collation calls equal to it, _ one character, % any piece.
bool like_nondeterministic(std::string_view s, std::string_view p, char esc, const collator& c)
{
    const auto clen = [](std::string_view x, size_t i) -> size_t {
        const auto b = static_cast<unsigned char>(x[i]);
        return std::min<size_t>(b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : 4, x.size() - i);
    };
    if (p.empty())
        return s.empty();
    if (p[0] == '%')
    {
        while (!p.empty() && p[0] == '%')
            p.remove_prefix(1);
        if (p.empty())
            return true;
        for (size_t i = 0;; i += clen(s, i))
        {
            if (like_nondeterministic(s.substr(i), p, esc, c))
                return true;
            if (i >= s.size())
                return false;
        }
    }
    if (p[0] == '_')
        return !s.empty() && like_nondeterministic(s.substr(clen(s, 0)), p.substr(clen(p, 0)), esc, c);
    std::string lit;
    size_t pi = 0;
    while (pi < p.size())
    {
        if (p[pi] == esc && esc != 0 && pi + 1 < p.size())
            ++pi;
        else if (p[pi] == '%' || p[pi] == '_')
            break;
        const size_t l = clen(p, pi);
        lit.append(p.substr(pi, l));
        pi += l;
    }
    const std::string_view rest = p.substr(pi);
    for (size_t k = 0;; k += clen(s, k))
    {
        if (c.equal(s.substr(0, k), lit) && like_nondeterministic(s.substr(k), rest, esc, c))
            return true;
        if (k >= s.size())
            return false;
    }
}

template <bool FOLD, bool NOT>
ROW_FN(like_fn)
{
    UNUSED_ROW;
    const char esc = a.size() > 2 ? (a[2].s.n ? a[2].s.p[0] : 0) : '\\';
    if (cx.coll && !bytewise_collation(cx.coll))
        if (const collator* c = collator_of(cx.coll); c && !c->deterministic)
            return o.b = like_nondeterministic(sv(a[0]), sv(a[1]), esc, *c) != NOT, true;
    o.b = like_match(sv(a[0]), sv(a[1]), esc, FOLD) != NOT;
    return true;
}

// LIKE of a case-insensitive text: both sides as it compares them, so LIKE agrees with = and with the index.
template <type_oid T, bool NOT>
ROW_FN(ci_like_fn)
{
    UNUSED_ROW;
    const char esc = a.size() > 2 ? (a[2].s.n ? a[2].s.p[0] : 0) : '\\';
    // MySQL's _ai_ci matches character by character, each by its weights: 'ß' is not 'ss' there, 'Ä' is 'a'.
    if constexpr (T == types::text_ai_ci)
    {
        o.b = like_walk(sv(a[0]), sv(a[1]), esc, false,
                        [](std::string_view x, std::string_view y) { return x == y || uca900_compare(x, y) == 0; }) != NOT;
        return true;
    }
    std::string x, y;
    o.b = like_match(ci_fold(T, sv(a[0]), x), ci_fold(T, sv(a[1]), y), esc, false) != NOT;
    return true;
}

ROW_FN(bytea_cat) { return text_cat(cx, a, n, o, on, e); }

// bytea LIKE: by bytes.
template <bool NOT>
ROW_FN(bytea_like_fn)
{
    UNUSED_ROW;
    o.b = like_match(sv(a[0]), sv(a[1]), '\\', false, true) != NOT;
    return true;
}

// substring(s from pattern): the first match of a regular expression, or its first group where it has one.
ROW_FN(regex_substring_fn)
{
    UNUSED_ROW;
    std::shared_ptr<const are::program> re;
    std::vector<int> g;
    bool found = false;
    if (!re_compile(sv(a[1]), are::flags{}, re, e) || !re_exec(*re, sv(a[0]), 0, g, 2, re_limits(cx), found, e))
        return false;
    if (!found)
        return on = true, true;
    const int k = are::group_count(*re) > 0 ? 1 : 0;
    if (g[2 * k] < 0)
        return on = true, true;
    o = bytes_out(cx, std::string(sv(a[0]).substr(g[2 * k], g[2 * k + 1] - g[2 * k])));
    return true;
}

// A SQL regular expression (SIMILAR TO) as a regular expression, Postgres' similar_escape_internal: anchored, the
// part before a first escaped double quote preferring the shortest match, the part between it and a second one group 1.
bool similar_regex(std::string_view p, std::string_view esc, std::string& re, int& separators, db_error& e)
{
    if (chars(esc) > 1)
    {
        e = err("22025", "invalid escape string");
        e.hint = "Escape string must be empty or one character.";
        return false;
    }
    re = "^(?:";
    separators = 0;
    bool after = false;
    int depth = 0, class_pos = 0;
    for (size_t i = 0; i < p.size();)
    {
        const auto c = static_cast<unsigned char>(p[i]);
        const size_t len = std::min<size_t>(c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : 4, p.size() - i);
        const std::string_view ch = p.substr(i, len);
        i += len;
        if (len > 1)
        {
            if (after)
            {
                re += '\\';
                re.append(ch);
                after = false;
            }
            else if (ch == esc)
                after = true;
            else
                re.append(ch);
            continue;
        }
        const char pc = ch[0];
        if (after)
        {
            if (pc == '"' && depth < 1)
            {
                if (separators == 0)
                    re += "){1,1}?(";
                else if (separators == 1)
                    re += "){1,1}(?:";
                else
                {
                    e = err("2201B", "SQL regular expression may not contain more than two escape-double-quote separators");
                    return false;
                }
                ++separators;
            }
            else
            {
                re += '\\';
                re += pc;
                class_pos = 3;
            }
            after = false;
        }
        else if (!esc.empty() && ch == esc)
            after = true;
        else if (depth > 0)
        {
            if (pc == '\\')
                re += '\\';
            re += pc;
            if (pc == ']' && class_pos > 2)
                --depth;
            else if (pc == '[')
            {
                ++depth;
                class_pos = 3;
            }
            else if (pc == '^')
                ++class_pos;
            else
                class_pos = 3;
        }
        else if (pc == '[')
        {
            re += pc;
            depth = 1;
            class_pos = 1;
        }
        else if (pc == '%')
            re += ".*";
        else if (pc == '_')
            re += '.';
        else if (pc == '(')
            re += "(?:";
        else if (pc == '\\' || pc == '.' || pc == '^' || pc == '$')
        {
            re += '\\';
            re += pc;
        }
        else
            re += pc;
    }
    re += ")$";
    return true;
}

// substring(s similar pattern escape e): the part between the escaped double quotes, or the whole match.
ROW_FN(similar_substring_fn)
{
    UNUSED_ROW;
    std::string re;
    int separators = 0;
    if (!similar_regex(sv(a[1]), sv(a[2]), re, separators, e))
    {
        // Postgres' substring(... SIMILAR ...) is an SQL function, which its errors name.
        e.context = "SQL function \"substring\" statement 1";
        return false;
    }
    std::shared_ptr<const are::program> rx;
    std::vector<int> g;
    bool found = false;
    if (!re_compile(re, are::flags{}, rx, e) || !re_exec(*rx, sv(a[0]), 0, g, 2, re_limits(cx), found, e))
        return false;
    if (!found)
        return on = true, true;
    const int k = separators ? 1 : 0;
    if (g[2 * k] < 0)
        return on = true, true;
    o = bytes_out(cx, std::string(sv(a[0]).substr(g[2 * k], g[2 * k + 1] - g[2 * k])));
    return true;
}

// similar_to_escape(pattern [, escape]): the regular expression `x SIMILAR TO p` is run as.
ROW_FN(similar_to_escape_fn)
{
    UNUSED_ROW;
    std::string re;
    int separators = 0;
    if (!similar_regex(sv(a[0]), a.size() > 1 ? sv(a[1]) : std::string_view("\\"), re, separators, e))
        return false;
    o = bytes_out(cx, std::move(re));
    return true;
}

// like_escape(pattern, escape): the pattern with its escape made the backslash, as Postgres' like_escape.
ROW_FN(like_escape_fn)
{
    UNUSED_ROW;
    const std::string_view p = sv(a[0]), esc = sv(a[1]);
    if (chars(esc) > 1)
    {
        e = err("22025", "invalid escape string");
        e.hint = "Escape string must be empty or one character.";
        return false;
    }
    std::string r;
    if (esc.empty())
    {
        // No escape at all: every backslash doubled.
        for (const char c : p)
            r += c == '\\' ? std::string("\\\\") : std::string(1, c);
    }
    else if (esc == "\\")
        r.assign(p);
    else
    {
        // The escape becomes a backslash, a backslash is doubled unless it follows an escape.
        bool after = false;
        for (size_t i = 0; i < p.size();)
        {
            if (!after && p.substr(i).starts_with(esc))
            {
                r += '\\';
                i += esc.size();
                after = true;
            }
            else if (p[i] == '\\')
            {
                r += after ? "\\" : "\\\\";
                ++i;
                after = false;
            }
            else
            {
                r += p[i++];
                after = false;
            }
        }
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

// text ~ pattern and its kin: a search for the regular expression anywhere in the string.
template <bool FOLD, bool NOT>
ROW_FN(regex_match_fn)
{
    UNUSED_ROW;
    // The last pattern compiled is kept, since a column is mostly matched against one constant.
    thread_local std::string last;
    thread_local std::shared_ptr<const are::program> re;
    if (!re || last != sv(a[1]))
    {
        are::flags f;
        f.icase = FOLD;
        f.nosub = true;
        re.reset();
        if (!re_compile(sv(a[1]), f, re, e))
            return false;
        last.assign(sv(a[1]));
    }
    std::vector<int> g;
    bool found = false;
    if (!re_exec(*re, sv(a[0]), 0, g, 0, re_limits(cx), found, e))
        return false;
    o.b = found != NOT;
    return true;
}

// ── numbers ─────────────────────────────────────────────────────────────────

// i8tooid: an unsigned 32-bit value, kept in the int32's bits.
// smallint to oid, implicit as in Postgres (psycopg sends a small Python int as int2): widened as int4 is.
ROW_FN(int2_to_oid)
{
    UNUSED_ROW;
    o.i32 = a[0].i16;
    return true;
}

// oid (and a reg* type) to bigint, zero-extended: an oid is unsigned and four bytes wide, so the eight its datum shares
// with int8 are not all written; read as they lie, the upper four held whatever was there (c.oid::int8 on pg_class gave
// 96757023260674 for 16386 in a G++ 15 build, the right value only by chance in a G++ 13 one).
ROW_FN(oid_to_int8)
{
    UNUSED_ROW;
    o.i64 = static_cast<int64_t>(static_cast<uint32_t>(a[0].i32));
    return true;
}

ROW_FN(int8_to_oid)
{
    UNUSED_ROW;
    if (a[0].i64 < 0 || a[0].i64 > 4294967295LL)
    {
        e = err("22003", "OID out of range");
        return false;
    }
    o.i32 = static_cast<int32_t>(static_cast<uint32_t>(a[0].i64));
    return true;
}

ROW_FN(numeric_round)
{
    UNUSED_ROW;
    numeric r = a[0].num->round(a.size() > 1 ? a[1].i32 : 0);
    if (r.overflows())
    {
        e = err("22003", "value overflows numeric format");
        return false;
    }
    o.num = cx.out->own(std::move(r));
    return true;
}

ROW_FN(numeric_trunc)
{
    UNUSED_ROW;
    o.num = cx.out->own(a[0].num->trunc(a.size() > 1 ? a[1].i32 : 0));
    return true;
}

ROW_FN(numeric_ceil)
{
    UNUSED_ROW;
    o.num = cx.out->own(a[0].num->ceil());
    return true;
}

ROW_FN(numeric_floor)
{
    UNUSED_ROW;
    o.num = cx.out->own(a[0].num->floor());
    return true;
}

ROW_FN(numeric_abs)
{
    UNUSED_ROW;
    o.num = cx.out->own(a[0].num->abs());
    return true;
}

ROW_FN(numeric_sign)
{
    UNUSED_ROW;
    o.num = cx.out->own(a[0].num->what() == numeric::kind::nan ? numeric(*a[0].num) : numeric::from_int(a[0].num->sign()));
    return true;
}

template <double (*F)(double)>
ROW_FN(float_unary)
{
    UNUSED_ROW;
    o.f64 = F(a[0].f64);
    return true;
}

ROW_FN(float_round)
{
    UNUSED_ROW;
    o.f64 = std::rint(a[0].f64);
    return true;
}

ROW_FN(float_abs)
{
    UNUSED_ROW;
    o.f64 = std::fabs(a[0].f64);
    return true;
}

// numeric's power, sqrt, exp, ln and logarithms.
template <int F>
ROW_FN(numeric_math)
{
    UNUSED_ROW;
    numeric r;
    std::string state, msg;
    bool ok = false;
    const numeric::watch w(cx.deadline_us, cx.now_us);
    switch (F)
    {
    case 0: ok = numeric::power(*a[0].num, *a[1].num, r, state, msg); break;
    case 1: ok = numeric::sqrt(*a[0].num, r, state, msg); break;
    case 2: ok = numeric::exp(*a[0].num, r, state, msg); break;
    case 3: ok = numeric::ln(*a[0].num, r, state, msg); break;
    case 4: ok = numeric::log(numeric::from_int(10), *a[0].num, r, state, msg); break;
    default: ok = numeric::log(*a[0].num, *a[1].num, r, state, msg); break;
    }
    if (!ok)
    {
        e = err(std::move(state), std::move(msg));
        // Postgres' log(numeric) is the SQL function log(10, $1), which its errors name.
        if (F == 4 && e.sqlstate != "57014")
            e.context = "SQL function \"log\" statement 1";
        return false;
    }
    o.num = cx.out->own(std::move(r));
    return true;
}

ROW_FN(float_cbrt)
{
    UNUSED_ROW;
    o.f64 = std::cbrt(a[0].f64);
    return true;
}

// float8send and float4send: the IEEE bits, most significant byte first, as the binary protocol sends them.
template <bool DOUBLE>
ROW_FN(float_send)
{
    UNUSED_ROW;
    uint64_t bits = 0;
    if constexpr (DOUBLE)
        std::memcpy(&bits, &a[0].f64, 8);
    else
    {
        uint32_t b32 = 0;
        std::memcpy(&b32, &a[0].f32, 4);
        bits = uint64_t{b32} << 32;
    }
    std::string s;
    for (int i = 0; i < (DOUBLE ? 8 : 4); ++i)
        s += static_cast<char>(bits >> (56 - 8 * i));
    o = bytes_out(cx, std::move(s));
    return true;
}

// nextval, setval, currval, lastval: through the session, which keeps the blocks and what it used last.
template <int F>
ROW_FN(sequence_fn)
{
    UNUSED_ROW;
    if (!cx.host)
    {
        e = err("0A000", "sequences need a session");
        return false;
    }
    session_host::answer r = session_host::answer::ok;
    switch (F)
    {
    case 0: r = cx.host->nextval(static_cast<uint32_t>(a[0].i32), o.i64, e, cx.ready); break;
    case 1:
    case 2:
        r = cx.host->setval(static_cast<uint32_t>(a[0].i32), a[1].i64, F == 1 ? true : a[2].b, e, cx.ready);
        o.i64 = a[1].i64;
        break;
    case 3: return cx.host->currval(static_cast<uint32_t>(a[0].i32), o.i64, e);
    default: return cx.host->lastval(o.i64, e);
    }
    if (r == session_host::answer::wait)
    {
        e = err("!wait", "");
        return false;
    }
    return r == session_host::answer::ok;
}

// MySQL's AUTO_INCREMENT over sequence a[1]: a NULL or 0 takes its next value, any other moves it past that value.
template <bool Raise>   // an UPDATE's value: 0 and NULL stay, a greater one moves the counter
ROW_FN(my_auto_fn)
{
    UNUSED_ROW;
    if (Raise && (n[0] || a[0].i64 <= 0))
    {
        on = n[0];
        o.i64 = a[0].i64;
        return true;
    }
    if (!cx.host)
    {
        e = err("0A000", "sequences need a session");
        return false;
    }
    const auto seq = static_cast<uint32_t>(a[1].i32);
    session_host::answer r = session_host::answer::ok;
    if (n[0] || a[0].i64 == 0)
        r = cx.host->nextval(seq, o.i64, e, cx.ready);
    else
    {
        o.i64 = a[0].i64;
        std::optional<int64_t> last;
        bool called = false;
        r = cx.host->sequence_data(seq, last, called, e, cx.ready);
        if (r == session_host::answer::ok && o.i64 > 0 && (!called || !last || *last < o.i64))
            r = cx.host->setval(seq, o.i64, true, e, cx.ready);
    }
    on = false;
    if (r == session_host::answer::wait)
    {
        e = err("!wait", "");
        return false;
    }
    return r == session_host::answer::ok;
}

ROW_FN(pg_notify_fn)
{
    UNUSED_ROW;
    if (!cx.host)
    {
        e = err("0A000", "NOTIFY needs a session");
        return false;
    }
    // NULL channel is refused, a NULL payload is the empty one, as Postgres' pg_notify reads them.
    if (n[0])
    {
        e = err("22023", "channel name cannot be empty");
        return false;
    }
    on = true;   // pg_notify returns void
    o = datum{};
    return cx.host->notify(sv(a[0]), n[1] ? std::string_view() : sv(a[1]), e);
}

// An advisory lock's key: one bigint (form 1) or two ints (form 2), Postgres' two key spaces.
uint32_t advisory_key(A a, char (&key)[8])
{
    if (a.size() == 1)
    {
        std::memcpy(key, &a[0].i64, 8);
        return 1;
    }
    std::memcpy(key, &a[0].i32, 4);
    std::memcpy(key + 4, &a[1].i32, 4);
    return 2;
}

// pg_[try_]advisory_[xact_]lock[_shared]: TRY answers whether it got the lock, the others wait for it.
template <bool SESSION, bool SHARED, bool TRY>
ROW_FN(advisory_lock_fn)
{
    UNUSED_ROW;
    if (!cx.host)
    {
        e = err("0A000", "advisory locks need a session");
        return false;
    }
    char key[8];
    const uint32_t form = advisory_key(a, key);
    bool got = false;
    switch (cx.host->advisory_lock(form, {key, 8}, SHARED, SESSION, !TRY, got, e, cx.ready))
    {
    case session_host::answer::wait: e = err("!wait", ""); return false;
    case session_host::answer::error: return false;
    case session_host::answer::ok: break;
    }
    o = datum{};
    if (TRY)
        o.b = got;
    return true;
}

// pg_advisory_unlock[_shared]: whether the session held the lock; pg_advisory_unlock_all (no arguments): void.
template <bool SHARED>
ROW_FN(advisory_unlock_fn)
{
    UNUSED_ROW;
    if (!cx.host)
    {
        e = err("0A000", "advisory locks need a session");
        return false;
    }
    char key[8] = {};
    const uint32_t form = a.empty() ? 0 : advisory_key(a, key);
    bool got = false;
    if (!cx.host->advisory_unlock(form, {key, 8}, SHARED, a.empty(), got, e))
        return false;
    o = datum{};
    if (!a.empty())
        o.b = got;
    return true;
}

ROW_FN(current_setting_fn)
{
    UNUSED_ROW;
    std::string v;
    if (!cx.host || !cx.host->setting(sv(a[0]), v))
    {
        // current_setting(name, missing_ok): NULL for one that does not exist.
        if (a.size() > 1 && !n[1] && a[1].b)
            return on = true, true;
        e = err("42704", "unrecognized configuration parameter \"" + std::string(sv(a[0])) + "\"");
        return false;
    }
    o = bytes_out(cx, std::move(v));
    return true;
}

// set_config(name, value, is_local): strict on the name only, a NULL value resetting it as SET ... TO DEFAULT.
ROW_FN(set_config_fn)
{
    UNUSED_ROW;
    if (n[0])
    {
        e = err("22023", "SET requires parameter name");
        return false;
    }
    std::string v;
    const bool local = !n[2] && a[2].b;
    const std::optional<std::string_view> value = n[1] ? std::nullopt : std::optional<std::string_view>(sv(a[1]));
    if (!cx.host || !cx.host->set_setting(sv(a[0]), value, local, v, e))
    {
        if (!cx.host)
            e = err("0A000", "set_config is not available here");
        return false;
    }
    o = bytes_out(cx, std::move(v));
    return true;
}

ROW_FN(float_sign)
{
    UNUSED_ROW;
    o.f64 = a[0].f64 > 0 ? 1.0 : a[0].f64 < 0 ? -1.0 : a[0].f64 == 0 ? 0.0 : a[0].f64;
    return true;
}

ROW_FN(float_sqrt)
{
    UNUSED_ROW;
    if (a[0].f64 < 0)
    {
        e = err("2201F", "cannot take square root of a negative number");
        return false;
    }
    o.f64 = std::sqrt(a[0].f64);
    return true;
}

ROW_FN(float_pow)
{
    UNUSED_ROW;
    // Postgres' dpow: NaN and the infinities by the C standard's rules, the errors it names before pow runs.
    const double x = a[0].f64, y = a[1].f64;
    if (std::isnan(x))
        return o.f64 = (std::isnan(y) || y != 0) ? x : 1.0, true;
    if (std::isnan(y))
        return o.f64 = x != 1.0 ? y : 1.0, true;
    if (x == 0 && y < 0)
    {
        e = err("2201F", "zero raised to a negative power is undefined");
        return false;
    }
    if (x < 0 && std::floor(y) != y)
    {
        e = err("2201F", "a negative number raised to a non-integer power yields a complex result");
        return false;
    }
    double r = 0;
    if (std::isinf(y))
    {
        const double ax = std::fabs(x);
        r = ax == 1.0 ? 1.0 : y > 0 ? (ax > 1.0 ? y : 0.0) : (ax > 1.0 ? 0.0 : -y);
    }
    else if (std::isinf(x))
    {
        if (y == 0)
            r = 1.0;
        else if (x > 0)
            r = y > 0 ? x : 0.0;
        else
        {
            const double half = y / 2;
            const bool odd = std::floor(half) != half;
            r = y > 0 ? (odd ? x : -x) : (odd ? -0.0 : 0.0);
        }
    }
    else
    {
        r = std::pow(x, y);
        if (std::isinf(r))
        {
            e = err("22003", "value out of range: overflow");
            return false;
        }
        if (r == 0 && x != 0)
        {
            e = err("22003", "value out of range: underflow");
            return false;
        }
    }
    o.f64 = r;
    return true;
}

ROW_FN(float_ln)
{
    UNUSED_ROW;
    if (a[0].f64 <= 0)
    {
        e = err("2201E", a[0].f64 == 0 ? "cannot take logarithm of zero" : "cannot take logarithm of a negative number");
        return false;
    }
    o.f64 = std::log(a[0].f64);
    return true;
}

ROW_FN(float_log10)
{
    UNUSED_ROW;
    if (a[0].f64 <= 0)
    {
        e = err("2201E", a[0].f64 == 0 ? "cannot take logarithm of zero" : "cannot take logarithm of a negative number");
        return false;
    }
    o.f64 = std::log10(a[0].f64);
    return true;
}

ROW_FN(float_exp)
{
    UNUSED_ROW;
    const double r = std::exp(a[0].f64);
    if (!float_check(r, std::isinf(a[0].f64), std::isinf(a[0].f64) || a[0].f64 == 0, e))
        return false;
    o.f64 = r;
    return true;
}

// random()'s generator: xoroshiro128** (Blackman and Vigna) seeded through splitmix64, as Postgres seeds its own,
// so setseed(x) gives the same values there and here.
uint64_t splitmix64(uint64_t& x)
{
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

void prng_seed(uint64_t* s, uint64_t seed)
{
    s[0] = splitmix64(seed);
    s[1] = splitmix64(seed);
}

// The next 64 bits of the session's state (seeded from the kernel on its first use).
uint64_t prng_next(eval_context& cx)
{
    thread_local uint64_t own[2]{0, 0};
    uint64_t* s = cx.host && cx.host->prng() ? cx.host->prng() : own;
    if (s[0] == 0 && s[1] == 0)
    {
        uint64_t seed = 0;
        if (getrandom(&seed, sizeof seed, 0) != static_cast<ssize_t>(sizeof seed))
            seed = static_cast<uint64_t>(std::time(nullptr)) ^ reinterpret_cast<uintptr_t>(s);
        prng_seed(s, seed);
    }
    const auto rotl = [](uint64_t x, int k) { return (x << k) | (x >> (64 - k)); };
    const uint64_t s0 = s[0];
    uint64_t s1 = s[1];
    const uint64_t r = rotl(s0 * 5, 7) * 9;
    s1 ^= s0;
    s[0] = rotl(s0, 24) ^ s1 ^ (s1 << 16);
    s[1] = rotl(s1, 37);
    return r;
}

// A double in [0, 1) of 52 random bits.
double prng_double(eval_context& cx) { return std::ldexp(static_cast<double>(prng_next(cx) >> 12), -52); }

// lo + an offset in [0, hi - lo] by masked draws, each redrawn while past the range, as Postgres' generator does.
uint64_t prng_u64_range(eval_context& cx, uint64_t lo, uint64_t hi)
{
    if (hi <= lo)
        return lo;
    const uint64_t range = hi - lo;
    const int shift = std::countl_zero(range);
    uint64_t v = 0;
    do
        v = prng_next(cx) >> shift;
    while (v > range);
    return lo + v;
}

int64_t prng_i64_range(eval_context& cx, int64_t lo, int64_t hi)
{
    if (hi <= lo)
        return lo;
    const uint64_t u = static_cast<uint64_t>(lo) + prng_u64_range(cx, 0, static_cast<uint64_t>(hi) - static_cast<uint64_t>(lo));
    return static_cast<int64_t>(u);
}

bool range_bounds_ok(bool ordered, db_error& e)
{
    if (!ordered)
        e = err("22023", "lower bound must be less than or equal to upper bound");
    return ordered;
}

// random(min, max) over int4, int8, date, timestamp and timestamptz: an integer of the type's own steps.
template <type_oid T>
ROW_FN(random_range_fn)
{
    UNUSED_ROW;
    if constexpr (T == types::int4)
    {
        if (!range_bounds_ok(a[0].i32 <= a[1].i32, e))
            return false;
        o.i32 = static_cast<int32_t>(prng_i64_range(cx, a[0].i32, a[1].i32));
    }
    else if constexpr (T == types::date)
    {
        if (!range_bounds_ok(a[0].i32 <= a[1].i32, e))
            return false;
        if (a[0].i32 == dt::date_neg_inf || a[1].i32 == dt::date_pos_inf)
            return e = err("22023", "lower and upper bounds must be finite"), false;
        o.i32 = static_cast<int32_t>(prng_i64_range(cx, a[0].i32, a[1].i32));
    }
    else
    {
        if (!range_bounds_ok(a[0].i64 <= a[1].i64, e))
            return false;
        if (T != types::int8 && (a[0].i64 == dt::ts_neg_inf || a[1].i64 == dt::ts_pos_inf))
            return e = err("22023", "lower and upper bounds must be finite"), false;
        o.i64 = prng_i64_range(cx, a[0].i64, a[1].i64);
    }
    return true;
}

// random(min, max) over numeric as Postgres draws it: max - min in base-10000 groups, the leading four groups from one
// draw and the rest four at a time, the last a multiple of the scale's step, drawn again while past max - min.
ROW_FN(random_numeric_fn)
{
    UNUSED_ROW;
    const numeric& lo = *a[0].num;
    const numeric& hi = *a[1].num;
    for (const auto& [v, side] : {std::pair<const numeric*, const char*>{&lo, "lower"}, {&hi, "upper"}})
        if (!v->finite())
            return e = err("22023", std::string(side) + " bound cannot be " +
                                        (v->what() == numeric::kind::nan ? "NaN" : "infinity")),
                   false;
    const int32_t rscale = std::max(lo.scale(), hi.scale());
    const numeric len = numeric::sub(hi, lo);
    if (!range_bounds_ok(!len.negative(), e))
        return false;
    if (len.zero())
    {
        o.num = cx.out->own(lo.round(rscale));
        return true;
    }
    // len's groups of four digits around the point, without leading or trailing zero groups.
    std::string t = len.text();
    const size_t dot = t.find('.');
    std::string whole = t.substr(0, dot), frac = dot == std::string::npos ? std::string() : t.substr(dot + 1);
    whole.insert(0, (4 - whole.size() % 4) % 4, '0');
    frac.append((4 - frac.size() % 4) % 4, '0');
    std::vector<uint32_t> g;
    for (size_t i = 0; i < whole.size(); i += 4)
        g.push_back(static_cast<uint32_t>(std::stoul(whole.substr(i, 4))));
    for (size_t i = 0; i < frac.size(); i += 4)
        g.push_back(static_cast<uint32_t>(std::stoul(frac.substr(i, 4))));
    int weight = static_cast<int>(whole.size() / 4) - 1;
    size_t first = 0;
    while (first < g.size() && g[first] == 0)
        ++first, --weight;
    while (!g.empty() && g.back() == 0)
        g.pop_back();
    g.erase(g.begin(), g.begin() + static_cast<std::ptrdiff_t>(first));
    const int frac_groups = (rscale + 3) / 4;
    const int res_n = weight + 1 + frac_groups;
    uint64_t pow10 = 1;
    for (int i = 0; i < frac_groups * 4 - rscale; ++i)
        pow10 *= 10;
    uint64_t lead = g[0];
    int lead_n = 1;
    for (; lead_n < res_n && lead_n < 4; ++lead_n)
        lead = lead * 10000 + (static_cast<size_t>(lead_n) < g.size() ? g[static_cast<size_t>(lead_n)] : 0);
    std::vector<uint32_t> r(static_cast<size_t>(res_n));
    numeric got;
    do
    {
        uint64_t v = lead_n == res_n && pow10 != 1 ? prng_u64_range(cx, 0, lead / pow10) * pow10
                                                   : prng_u64_range(cx, 0, lead);
        for (int i = lead_n - 1; i >= 0; --i, v /= 10000)
            r[static_cast<size_t>(i)] = static_cast<uint32_t>(v % 10000);
        const int full = res_n - (pow10 != 1 ? 1 : 0);
        int i = lead_n;
        for (; i < full - 3; i += 4)
        {
            v = prng_u64_range(cx, 0, uint64_t{10000} * 10000 * 10000 * 10000 - 1);
            for (int k = 0; k < 4; ++k, v /= 10000)
                r[static_cast<size_t>(i + k)] = static_cast<uint32_t>(v % 10000);
        }
        for (; i < full; ++i)
            r[static_cast<size_t>(i)] = static_cast<uint32_t>(prng_u64_range(cx, 0, 9999));
        if (i < res_n)
            r[static_cast<size_t>(i)] = static_cast<uint32_t>(prng_u64_range(cx, 0, 10000 / pow10 - 1) * pow10);
        // The groups back to decimal text: group k stands at weight - k.
        std::string w, f;
        for (int k = 0; k < res_n; ++k)
        {
            char d4[8];
            std::snprintf(d4, sizeof d4, "%04u", r[static_cast<size_t>(k)]);
            (weight - k >= 0 ? w : f) += d4;
        }
        for (int k = weight; k < -1; ++k)
            f.insert(0, "0000");
        numeric::parse((w.empty() ? std::string("0") : w) + (f.empty() ? std::string() : "." + f), got);
    } while (got.compare(len) > 0);
    o.num = cx.out->own(numeric::add(got, lo).round(rscale));
    return true;
}

ROW_FN(random_fn)
{
    UNUSED_ROW;
    o.f64 = prng_double(cx);
    return true;
}

ROW_FN(setseed_fn)
{
    UNUSED_ROW;
    const double x = a[0].f64;
    if (!(x >= -1.0 && x <= 1.0))
    {
        char buf[64];
        std::snprintf(buf, sizeof buf, "%g", x);
        e = err("22003", std::string("setseed parameter ") + buf + " is out of allowed range [-1,1]");
        return false;
    }
    uint64_t* s = cx.host ? cx.host->prng() : nullptr;
    if (s)
        prng_seed(s, static_cast<uint64_t>(static_cast<int64_t>(static_cast<double>((uint64_t{1} << 52) - 1) * x)));
    o = datum{};
    on = true;
    return true;
}

// Box-Muller over two draws taken from (0, 1].
ROW_FN(random_normal_fn)
{
    UNUSED_ROW;
    const double mean = n.size() > 0 ? a[0].f64 : 0.0, stddev = n.size() > 1 ? a[1].f64 : 1.0;
    const double u1 = 1.0 - prng_double(cx), u2 = 1.0 - prng_double(cx);
    o.f64 = mean + stddev * (std::sqrt(-2.0 * std::log(u1)) * std::sin(2.0 * M_PI * u2));
    return true;
}

ROW_FN(gen_uuid_fn)
{
    UNUSED_ROW;
    // getrandom: no file opened per row.
    for (size_t got = 0; got < 16;)
    {
        const ssize_t r = getrandom(o.uuid + got, 16 - got, 0);
        if (r <= 0)
        {
            if (r < 0 && errno == EINTR)
                continue;
            e = err("58000", "could not read random bytes");
            return false;
        }
        got += static_cast<size_t>(r);
    }
    o.uuid[6] = static_cast<uint8_t>((o.uuid[6] & 0x0f) | 0x40);
    o.uuid[8] = static_cast<uint8_t>((o.uuid[8] & 0x3f) | 0x80);
    return true;
}

// ── time ────────────────────────────────────────────────────────────────────

ROW_FN(now_fn)
{
    UNUSED_ROW;
    o.i64 = cx.xact_ts;
    return true;
}

ROW_FN(statement_timestamp_fn)
{
    UNUSED_ROW;
    o.i64 = cx.statement_ts ? cx.statement_ts : cx.xact_ts;
    return true;
}

template <bool TZ, int SIGN>
ROW_FN(ts_interval)
{
    UNUSED_ROW;
    interval_v iv = a[1].iv;
    if (SIGN < 0 && !dt::interval_negate(a[1].iv, iv))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    if (!dt::add_interval(a[0].i64, iv, TZ ? &session_zone(cx) : nullptr, o.i64))
    {
        e = err("22008", "timestamp out of range");
        return false;
    }
    return true;
}

ROW_FN(ts_minus_ts)
{
    UNUSED_ROW;
    // timestamp_mi: the same infinity twice, or a difference past int64, is out of range.
    int64_t diff = 0;
    const bool finite = a[0].i64 != dt::ts_pos_inf && a[0].i64 != dt::ts_neg_inf && a[1].i64 != dt::ts_pos_inf &&
                        a[1].i64 != dt::ts_neg_inf;
    if ((a[0].i64 == a[1].i64 && !finite) || (finite && __builtin_sub_overflow(a[0].i64, a[1].i64, &diff)))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    o.iv = dt::subtract(a[0].i64, a[1].i64);
    return true;
}

template <int SIGN>
ROW_FN(date_int)
{
    UNUSED_ROW;
    if (a[0].i32 == dt::date_pos_inf || a[0].i32 == dt::date_neg_inf)
        return o.i32 = a[0].i32, true;
    const int64_t r = static_cast<int64_t>(a[0].i32) + SIGN * static_cast<int64_t>(a[1].i32);
    if (r < -2451545 || r > 2147483494LL)
    {
        e = err("22008", "date out of range");
        return false;
    }
    o.i32 = static_cast<int32_t>(r);
    return true;
}

ROW_FN(date_minus_date)
{
    UNUSED_ROW;
    const auto inf = [](int32_t d) { return d == dt::date_pos_inf || d == dt::date_neg_inf; };
    if (inf(a[0].i32) || inf(a[1].i32))
    {
        e = err("22008", "cannot subtract infinite dates");
        return false;
    }
    o.i32 = a[0].i32 - a[1].i32;
    return true;
}

template <int SIGN>
ROW_FN(interval_addsub)
{
    UNUSED_ROW;
    if (!(SIGN > 0 ? dt::interval_add(a[0].iv, a[1].iv, o.iv) : dt::interval_sub(a[0].iv, a[1].iv, o.iv)))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    return true;
}

ROW_FN(interval_negate)
{
    UNUSED_ROW;
    if (!dt::interval_negate(a[0].iv, o.iv))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    return true;
}

template <bool DIV>
ROW_FN(interval_scale)
{
    UNUSED_ROW;
    double f = a[1].f64;
    if (DIV)
    {
        if (f == 0)
        {
            e = err("22012", "division by zero");
            return false;
        }
        f = 1 / f;
    }
    if (!dt::interval_mul(a[0].iv, f, o.iv))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    return true;
}

template <bool TZ>
ROW_FN(date_trunc_fn)
{
    UNUSED_ROW;
    return dt::trunc(sv(a[0]), a[1].i64, TZ ? &session_zone(cx) : nullptr, o.i64, e);
}

template <dt::what W>
ROW_FN(extract_fn)
{
    UNUSED_ROW;
    std::string text;
    const int64_t v = W == dt::what::date ? a[1].i32 : a[1].i64;
    if (!dt::extract(sv(a[0]), W, v, &session_zone(cx), text, e))
        return false;
    if (text.empty())
        return on = true, true;
    numeric r;
    numeric::parse(text, r);
    o.num = cx.out->own(std::move(r));
    return true;
}

ROW_FN(extract_interval_fn)
{
    UNUSED_ROW;
    std::string text;
    if (!dt::extract_interval(sv(a[0]), a[1].iv, text, e))
        return false;
    if (text.empty())
        return on = true, true;
    numeric r;
    numeric::parse(text, r);
    o.num = cx.out->own(std::move(r));
    return true;
}

// age(ts): from midnight of the session's today, as timestamp_age(date2timestamp(current_date), ts).
template <bool TZ>
ROW_FN(age1_fn)
{
    UNUSED_ROW;
    const zone& z = session_zone(cx);
    constexpr int64_t unix_shift = 10957LL * 86400;   // 1970 to 2000 in seconds
    const auto fdiv = [](int64_t x, int64_t y) { return x / y - ((x % y != 0) && ((x < 0) != (y < 0))); };
    const int64_t now_s = fdiv(cx.xact_ts, dt::usecs_per_sec);
    const int64_t local_day = fdiv(now_s + dt::utc_offset(z, now_s + unix_shift), 86400);
    int64_t midnight = local_day * dt::usecs_per_day;
    if (TZ)
        midnight = (dt::local_to_utc(z, local_day * 86400 + unix_shift) - unix_shift) * dt::usecs_per_sec;
    if (midnight == a[0].i64 && (a[0].i64 == dt::ts_pos_inf || a[0].i64 == dt::ts_neg_inf))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    o.iv = dt::age(midnight, a[0].i64, TZ ? &z : nullptr);
    return true;
}

template <bool TZ>
ROW_FN(age_fn)
{
    UNUSED_ROW;
    if (a[0].i64 == a[1].i64 && (a[0].i64 == dt::ts_pos_inf || a[0].i64 == dt::ts_neg_inf))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    o.iv = dt::age(a[0].i64, a[1].i64, TZ ? &session_zone(cx) : nullptr);
    return true;
}

ROW_FN(justify_interval_fn)
{
    UNUSED_ROW;
    bool overflow = false;
    o.iv = dt::justify_interval(a[0].iv, &overflow);
    if (overflow)
    {
        e = err("22008", "interval out of range");
        return false;
    }
    return true;
}

ROW_FN(justify_days_fn)
{
    UNUSED_ROW;
    bool overflow = false;
    o.iv = dt::justify_days(a[0].iv, &overflow);
    if (overflow)
    {
        e = err("22008", "interval out of range");
        return false;
    }
    return true;
}

ROW_FN(justify_hours_fn)
{
    UNUSED_ROW;
    bool overflow = false;
    o.iv = dt::justify_hours(a[0].iv, &overflow);
    if (overflow)
    {
        e = err("22008", "interval out of range");
        return false;
    }
    return true;
}

// A zone by name for AT TIME ZONE, kept once loaded.
// A zone by name as timezone() reads it, kept per session zone (its abbreviations come first), with the
// abbreviation when it names a zone dynamically (MSK: Moscow's +03 whatever Moscow kept then).
struct named_zone
{
    zone z;
    std::string abbrev;
};

const named_zone* zone_named(std::string_view name, const zone& session, db_error& e)
{
    thread_local std::map<std::string, named_zone, std::less<>> zones;
    const std::string key = session.name + '\x1f' + std::string(name);
    const auto it = zones.find(key);
    if (it != zones.end())
        return &it->second;
    named_zone n;
    if (!dt::zone_by_name(name, &session, n.z, e, &n.abbrev))
        return nullptr;
    return &zones.emplace(key, std::move(n)).first->second;
}

// timezone(zone, timestamptz): the local time there; timezone(zone, timestamp): that local time's instant.
template <bool FROM_TZ>
ROW_FN(timezone_fn)
{
    UNUSED_ROW;
    const int64_t us = a[1].i64;
    if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
        return o.i64 = us, true;
    const named_zone* nz = zone_named(sv(a[0]), session_zone(cx), e);
    if (!nz)
        return false;
    const zone* z = &nz->z;
    const int64_t secs = us >= 0 ? us / dt::usecs_per_sec : (us - dt::usecs_per_sec + 1) / dt::usecs_per_sec;
    constexpr int64_t unix_shift = 10957LL * 86400;
    if constexpr (FROM_TZ)
    {
        int32_t east = dt::utc_offset(*z, secs + unix_shift);
        if (!nz->abbrev.empty())
            dt::abbrev_offset(*z, nz->abbrev, secs + unix_shift, east);
        o.i64 = us + static_cast<int64_t>(east) * dt::usecs_per_sec;
    }
    else
    {
        int64_t utc = dt::local_to_utc(*z, secs + unix_shift);
        // A dynamic abbreviation: its meaning at the instant the zone's own reading gives.
        if (int32_t east = 0; !nz->abbrev.empty() && dt::abbrev_offset(*z, nz->abbrev, utc, east))
            utc = secs + unix_shift - east;
        o.i64 = (utc - unix_shift) * dt::usecs_per_sec + (us - secs * dt::usecs_per_sec);
    }
    return true;
}

// timezone(x), x AT LOCAL: timezone() in the session's zone.
template <bool FROM_TZ>
ROW_FN(timezone_local_fn)
{
    UNUSED_ROW;
    const int64_t us = a[0].i64;
    if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
        return o.i64 = us, true;
    const zone& z = session_zone(cx);
    const int64_t secs = us >= 0 ? us / dt::usecs_per_sec : (us - dt::usecs_per_sec + 1) / dt::usecs_per_sec;
    constexpr int64_t unix_shift = 10957LL * 86400;
    if constexpr (FROM_TZ)
        o.i64 = us + static_cast<int64_t>(dt::utc_offset(z, secs + unix_shift)) * dt::usecs_per_sec;
    else
        o.i64 = (dt::local_to_utc(z, secs + unix_shift) - unix_shift) * dt::usecs_per_sec + (us - secs * dt::usecs_per_sec);
    return true;
}

// date_trunc(unit, timestamptz, zone): truncated as a local time of that zone.
ROW_FN(date_trunc_zone_fn)
{
    UNUSED_ROW;
    const named_zone* nz = zone_named(sv(a[2]), session_zone(cx), e);
    return nz && dt::trunc(sv(a[0]), a[1].i64, &nz->z, o.i64, e);
}

// date_add and date_subtract (timestamptz, interval [, zone]): the interval's days and months in that zone.
template <int SIGN>
ROW_FN(date_add_fn)
{
    UNUSED_ROW;
    const zone* z = &session_zone(cx);
    if (a.size() > 2)
    {
        const named_zone* nz = zone_named(sv(a[2]), session_zone(cx), e);
        if (!nz)
            return false;
        z = &nz->z;
    }
    interval_v iv = a[1].iv;
    if (SIGN < 0 && !dt::interval_negate(a[1].iv, iv))
    {
        e = err("22008", "interval out of range");
        return false;
    }
    if (!dt::add_interval(a[0].i64, iv, z, o.i64))
    {
        e = err("22008", "timestamp out of range");
        return false;
    }
    return true;
}

// interval_hash: the hash equal intervals share (30 days and 1 month), as the hash join uses it.
ROW_FN(interval_hash_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(hash(types::interval, a[0]));
    return true;
}

ROW_FN(date_trunc_interval_fn)
{
    UNUSED_ROW;
    return dt::trunc_interval(sv(a[0]), a[1].iv, o.iv, e);
}

// ── casts ───────────────────────────────────────────────────────────────────

template <type_oid FROM, type_oid TO>
ROW_FN(int_to_int)
{
    UNUSED_ROW;
    int64_t v = 0;
    if (!int_range(TO, get_int(FROM, a[0]), v, e))
        return false;
    set_int(TO, o, v);
    return true;
}

template <type_oid FROM, type_oid TO>
ROW_FN(int_to_float)
{
    UNUSED_ROW;
    if (TO == types::float4)
        o.f32 = static_cast<float>(get_int(FROM, a[0]));
    else
        o.f64 = static_cast<double>(get_int(FROM, a[0]));
    return true;
}

template <type_oid FROM, type_oid TO>
ROW_FN(float_to_int)
{
    UNUSED_ROW;
    // rint, then the range: half to even, as Postgres' dtoi4.
    const double v = std::rint(FROM == types::float4 ? a[0].f32 : a[0].f64);
    const double lo = TO == types::int2 ? -32768.0 : TO == types::int4 ? -2147483648.0 : -9223372036854775808.0;
    if (std::isnan(v) || v < lo || v >= -lo)
    {
        e = err("22003", TO == types::int2 ? "smallint out of range" : TO == types::int4 ? "integer out of range"
                                                                                         : "bigint out of range");
        return false;
    }
    set_int(TO, o, static_cast<int64_t>(v));
    return true;
}

ROW_FN(float8_to_float4)
{
    UNUSED_ROW;
    const float f = static_cast<float>(a[0].f64);
    if (!float_check(f, std::isinf(a[0].f64), a[0].f64 == 0, e))
        return false;
    o.f32 = f;
    return true;
}

ROW_FN(float4_to_float8)
{
    UNUSED_ROW;
    o.f64 = a[0].f32;
    return true;
}

template <type_oid FROM>
ROW_FN(int_to_numeric)
{
    UNUSED_ROW;
    o.num = cx.out->own(numeric::from_int(get_int(FROM, a[0])));
    return true;
}

template <type_oid TO>
ROW_FN(numeric_to_int)
{
    UNUSED_ROW;
    int64_t v = 0;
    if (!a[0].num->finite())
    {
        e = err("0A000", std::string("cannot convert ") + (a[0].num->what() == numeric::kind::nan ? "NaN" : "infinity") +
                             " to " + (TO == types::int2 ? "smallint" : TO == types::int4 ? "integer" : "bigint"));
        return false;
    }
    if (!a[0].num->to_int64(v) || !int_range(TO, v, v, e))
    {
        e = err("22003", TO == types::int2 ? "smallint out of range" : TO == types::int4 ? "integer out of range"
                                                                                         : "bigint out of range");
        return false;
    }
    set_int(TO, o, v);
    return true;
}

template <type_oid FROM>
ROW_FN(float_to_numeric)
{
    UNUSED_ROW;
    o.num = cx.out->own(numeric::from_double(FROM == types::float4 ? a[0].f32 : a[0].f64, FROM == types::float4 ? 6 : 15));
    return true;
}

template <type_oid TO>
ROW_FN(numeric_to_float)
{
    UNUSED_ROW;
    const double v = a[0].num->to_double();
    if (TO == types::float4)
    {
        const float f = static_cast<float>(v);
        if (std::isinf(f) && a[0].num->finite())
        {
            e = err("22003", "value out of range: overflow");
            return false;
        }
        o.f32 = f;
    }
    else
        o.f64 = v;
    return true;
}

ROW_FN(int4_to_bool)
{
    UNUSED_ROW;
    o.b = a[0].i32 != 0;
    return true;
}

ROW_FN(bool_to_int4)
{
    UNUSED_ROW;
    o.i32 = a[0].b ? 1 : 0;
    return true;
}

ROW_FN(bool_to_text)
{
    UNUSED_ROW;
    o = bytes_out(cx, a[0].b ? "true" : "false");
    return true;
}

ROW_FN(bpchar_to_text)
{
    UNUSED_ROW;
    std::string_view s = sv(a[0]);
    while (!s.empty() && s.back() == ' ')
        s.remove_suffix(1);
    o = bytes_out(cx, std::string(s));
    return true;
}

ROW_FN(date_to_timestamp)
{
    UNUSED_ROW;
    if (a[0].i32 == dt::date_pos_inf || a[0].i32 == dt::date_neg_inf)
        return o.i64 = a[0].i32 == dt::date_pos_inf ? dt::ts_pos_inf : dt::ts_neg_inf, true;
    if (a[0].i32 >= dt::ts_end_days)
    {
        e = err("22008", "date out of range for timestamp");
        return false;
    }
    o.i64 = static_cast<int64_t>(a[0].i32) * dt::usecs_per_day;
    return true;
}

// timestamp's local time read in the session's zone.
ROW_FN(timestamp_to_tz)
{
    UNUSED_ROW;
    const int64_t us = a[0].i64;
    if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
        return o.i64 = us, true;
    const int64_t secs = us >= 0 ? us / dt::usecs_per_sec : (us - dt::usecs_per_sec + 1) / dt::usecs_per_sec;
    const int64_t frac = us - secs * dt::usecs_per_sec;
    o.i64 = (dt::local_to_utc(session_zone(cx), secs + 10957LL * 86400) - 10957LL * 86400) * dt::usecs_per_sec + frac;
    return true;
}

ROW_FN(date_to_timestamptz)
{
    datum t{};
    if (!date_to_timestamp(cx, a, n, t, on, e))
        return false;
    const datum args[1] = {t};
    return timestamp_to_tz(cx, args, n, o, on, e);
}

ROW_FN(tz_to_timestamp)
{
    UNUSED_ROW;
    const int64_t us = a[0].i64;
    if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
        return o.i64 = us, true;
    const int64_t secs = us >= 0 ? us / dt::usecs_per_sec : (us - dt::usecs_per_sec + 1) / dt::usecs_per_sec;
    o.i64 = us + static_cast<int64_t>(dt::utc_offset(session_zone(cx), secs + 10957LL * 86400)) * dt::usecs_per_sec;
    return true;
}

ROW_FN(timestamp_to_date)
{
    UNUSED_ROW;
    const int64_t us = a[0].i64;
    if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
        return o.i32 = us > 0 ? dt::date_pos_inf : dt::date_neg_inf, true;
    o.i32 = static_cast<int32_t>(us >= 0 ? us / dt::usecs_per_day : (us - dt::usecs_per_day + 1) / dt::usecs_per_day);
    return true;
}

ROW_FN(tz_to_date)
{
    datum local{};
    tz_to_timestamp(cx, a, n, local, on, e);
    const datum args[1] = {local};
    return timestamp_to_date(cx, args, n, o, on, e);
}

ROW_FN(timestamp_to_time)
{
    UNUSED_ROW;
    o.i64 = ((a[0].i64 % dt::usecs_per_day) + dt::usecs_per_day) % dt::usecs_per_day;
    return true;
}

ROW_FN(tz_to_time)
{
    datum local{};
    tz_to_timestamp(cx, a, n, local, on, e);
    const datum args[1] = {local};
    return timestamp_to_time(cx, args, n, o, on, e);
}

ROW_FN(time_to_interval)
{
    UNUSED_ROW;
    o.iv = interval_v{a[0].i64, 0, 0};
    return true;
}

ROW_FN(interval_to_time)
{
    UNUSED_ROW;
    if (dt::interval_infinite(a[0].iv))
    {
        e = err("22008", "cannot convert infinite interval to time");
        return false;
    }
    o.i64 = ((a[0].iv.micros % dt::usecs_per_day) + dt::usecs_per_day) % dt::usecs_per_day;
    return true;
}

ROW_FN(json_to_jsonb)
{
    UNUSED_ROW;
    datum d{};
    if (!from_text(type_ref{types::jsonb, -1}, sv(a[0]), *cx.out, d, e))
        return false;
    o = d;
    return true;
}

// date + interval and the like: the date read as a timestamp at midnight.
template <int SIGN, bool SWAP>
ROW_FN(date_interval)
{
    datum args[2];
    const datum d[1] = {a[SWAP ? 1 : 0]};
    if (!date_to_timestamp(cx, d, n, args[0], on, e))
        return false;
    args[1] = a[SWAP ? 0 : 1];
    return ts_interval<false, SIGN>(cx, args, n, o, on, e);
}

template <bool SWAP>
ROW_FN(date_plus_time)
{
    UNUSED_ROW;
    const int32_t day = a[SWAP ? 1 : 0].i32;
    if (day == dt::date_pos_inf || day == dt::date_neg_inf)
        return o.i64 = day > 0 ? dt::ts_pos_inf : dt::ts_neg_inf, true;
    if (day >= dt::ts_end_days)
    {
        e = err("22008", "date out of range for timestamp");
        return false;
    }
    o.i64 = static_cast<int64_t>(day) * dt::usecs_per_day + a[SWAP ? 0 : 1].i64;
    return true;
}

template <int SIGN>
ROW_FN(time_interval)
{
    UNUSED_ROW;
    if (dt::interval_infinite(a[1].iv))
    {
        e = err("22008", SIGN > 0 ? "cannot add infinite interval to time" : "cannot subtract infinite interval from time");
        return false;
    }
    const int64_t r = (a[0].i64 + SIGN * a[1].iv.micros) % dt::usecs_per_day;
    o.i64 = r < 0 ? r + dt::usecs_per_day : r;
    return true;
}

ROW_FN(time_minus_time)
{
    UNUSED_ROW;
    o.iv = interval_v{a[0].i64 - a[1].i64, 0, 0};
    return true;
}

template <bool TZ>
ROW_FN(interval_plus_ts)
{
    const datum args[2] = {a[1], a[0]};
    return ts_interval<TZ, 1>(cx, args, n, o, on, e);
}

ROW_FN(int_plus_date)
{
    const datum args[2] = {a[1], a[0]};
    return date_int<1>(cx, args, n, o, on, e);
}

ROW_FN(interval_plus_time)
{
    const datum args[2] = {a[1], a[0]};
    return time_interval<1>(cx, args, n, o, on, e);
}

ROW_FN(float_times_interval)
{
    const datum args[2] = {a[1], a[0]};
    return interval_scale<false>(cx, args, n, o, on, e);
}

ROW_FN(float4_abs)
{
    UNUSED_ROW;
    o.f32 = std::fabs(a[0].f32);
    return true;
}

template <type_oid T>
ROW_FN(identity)
{
    UNUSED_ROW;
    o = a[0];
    return true;
}

// date_part: extract's answer as a double.
template <int W>
ROW_FN(date_part_fn)
{
    std::string text;
    if constexpr (W < 0)
    {
        if (!dt::extract_interval(sv(a[0]), a[1].iv, text, e))
            return false;
    }
    else
    {
        // A date's parts are read off its midnight, as Postgres casts it to a timestamp first.
        const dt::what w = static_cast<dt::what>(W);
        const int32_t day = a[1].i32;
        if (w == dt::what::date && day != dt::date_pos_inf && day >= dt::ts_end_days)
        {
            e = err("22008", "date out of range for timestamp");
            return false;
        }
        const int64_t v = w != dt::what::date ? a[1].i64
                        : day == dt::date_pos_inf ? dt::ts_pos_inf
                        : day == dt::date_neg_inf ? dt::ts_neg_inf : static_cast<int64_t>(day) * dt::usecs_per_day;
        if (!dt::extract(sv(a[0]), w == dt::what::date ? dt::what::timestamp : w, v, &session_zone(cx), text, e))
            return false;
    }
    (void)n;
    if (text.empty())
        return on = true, true;
    numeric r;
    numeric::parse(text, r);
    o.f64 = r.to_double();
    return true;
}

// ── aggregates ──────────────────────────────────────────────────────────────

ROW_FN(count_step)
{
    UNUSED_ROW;
    o.i64 = (n[0] ? 0 : a[0].i64) + 1;
    return true;
}

// count(x): only the rows where x is not NULL; strictness skips the others before the step.
ROW_FN(count_any_step)
{
    UNUSED_ROW;
    o.i64 = (n[0] ? 0 : a[0].i64) + 1;
    return true;
}

// sum(int2/int4) in int8; sum(int8) and sum(numeric) in numeric; the state starts NULL and takes the first value.
template <type_oid T>
ROW_FN(sum_int_step)
{
    UNUSED_ROW;
    const int64_t v = get_int(T, a[1]);
    if (n[0])
        return o.i64 = v, true;
    if (__builtin_add_overflow(a[0].i64, v, &o.i64))
    {
        e = err("22003", "bigint out of range");
        return false;
    }
    return true;
}

template <type_oid T>
ROW_FN(sum_numeric_step)
{
    UNUSED_ROW;
    numeric v = T == types::numeric ? *a[1].num : numeric::from_int(get_int(T, a[1]));
    o.num = cx.out->own(n[0] ? v : numeric::add(*a[0].num, v));
    return true;
}

template <type_oid T>
ROW_FN(sum_float_step)
{
    UNUSED_ROW;
    if (T == types::float4)
        o.f32 = (n[0] ? 0.0f : a[0].f32) + a[1].f32;
    else
        o.f64 = (n[0] ? 0.0 : a[0].f64) + a[1].f64;
    return true;
}

ROW_FN(sum_interval_step)
{
    UNUSED_ROW;
    o.iv = n[0] ? a[1].iv : dt::interval_add(a[0].iv, a[1].iv);
    return true;
}

// avg's state: the count, then the sum as numeric text (ints, numeric) or as a double (floats).
template <type_oid T>
ROW_FN(avg_step)
{
    UNUSED_ROW;
    int64_t count = 0;
    std::string sum;
    if (!n[0])
    {
        std::memcpy(&count, a[0].s.p, 8);
        sum.assign(a[0].s.p + 8, a[0].s.n - 8);
    }
    ++count;
    std::string s(8, '\0');
    std::memcpy(s.data(), &count, 8);
    if (T == types::float4 || T == types::float8)
    {
        double acc = 0;
        if (!sum.empty())
            std::memcpy(&acc, sum.data(), 8);
        acc += T == types::float4 ? a[1].f32 : a[1].f64;
        s.append(reinterpret_cast<const char*>(&acc), 8);
    }
    else if (T == types::interval)
    {
        interval_v acc{0, 0, 0};
        if (!sum.empty())
            std::memcpy(&acc, sum.data(), sizeof acc);
        acc = dt::interval_add(acc, a[1].iv);
        s.append(reinterpret_cast<const char*>(&acc), sizeof acc);
    }
    else
    {
        numeric acc;
        if (!sum.empty())
            numeric::parse(sum, acc);
        acc = numeric::add(acc, T == types::numeric ? *a[1].num : numeric::from_int(get_int(T, a[1])));
        s += acc.text();
    }
    o.s = cx.out->own(std::move(s));
    return true;
}

template <type_oid T>
ROW_FN(avg_final)
{
    UNUSED_ROW;
    int64_t count = 0;
    std::memcpy(&count, a[0].s.p, 8);
    const std::string sum(a[0].s.p + 8, a[0].s.n - 8);
    if (T == types::float4 || T == types::float8)
    {
        double acc = 0;
        std::memcpy(&acc, sum.data(), 8);
        o.f64 = acc / static_cast<double>(count);
        return true;
    }
    if (T == types::interval)
    {
        interval_v acc{0, 0, 0};
        std::memcpy(&acc, sum.data(), sizeof acc);
        dt::interval_mul(acc, 1.0 / static_cast<double>(count), o.iv);
        return true;
    }
    numeric acc, q;
    numeric::parse(sum, acc);
    numeric::div(acc, numeric::from_int(count), q);
    o.num = cx.out->own(std::move(q));
    return true;
}

// min and max of any ordered type: the type is the aggregate's, read off the plan; one pair per phys suffices since
// compare() is by type, so the registry binds one per type.
template <type_oid T, bool MAX>
ROW_FN(minmax_step)
{
    UNUSED_ROW;
    if (n[0])
    {
        o = a[1];
        if (type_of(T)->rep == phys::bytes)
            o.s = cx.out->copy(sv(a[1]));
        else if (type_of(T)->rep == phys::numeric)
            o.num = cx.out->own(numeric(*a[1].num));
        return true;
    }
    const int c = cx.coll ? compare(type_ref{T, -1, cx.coll}, a[1], a[0]) : compare(T, a[1], a[0]);
    const bool take = MAX ? c > 0 : c < 0;
    const datum& src = take ? a[1] : a[0];
    o = src;
    if (type_of(T)->rep == phys::bytes)
        o.s = cx.out->copy(sv(src));
    else if (type_of(T)->rep == phys::numeric)
        o.num = cx.out->own(numeric(*src.num));
    return true;
}

template <bool AND>
ROW_FN(bool_agg_step)
{
    UNUSED_ROW;
    o.b = n[0] ? a[1].b : AND ? (a[0].b && a[1].b) : (a[0].b || a[1].b);
    return true;
}

// bit_and, bit_or and bit_xor over int2, int4 and int8: NULL over no rows.
template <char OP, int W>
ROW_FN(bit_agg_step)
{
    UNUSED_ROW;
    const auto get = [](const datum& d) { return W == 2 ? int64_t{d.i16} : W == 4 ? int64_t{d.i32} : d.i64; };
    const int64_t x = get(a[1]);
    const int64_t r = n[0] ? x : OP == '&' ? get(a[0]) & x : OP == '|' ? get(a[0]) | x : get(a[0]) ^ x;
    o = datum{};
    if (W == 2)
        o.i16 = static_cast<int16_t>(r);
    else if (W == 4)
        o.i32 = static_cast<int32_t>(r);
    else
        o.i64 = r;
    return true;
}

ROW_FN(string_agg_step)
{
    UNUSED_ROW;
    // A NULL value is skipped, as string_agg_transfn does; the state stays as it is.
    if (n[1])
    {
        on = n[0];
        if (!n[0])
            o = a[0];
        return true;
    }
    std::string scratch;
    std::string& s = agg_target(cx, a[0], n[0], {}, scratch);
    if (!n[0] && !n[2])
        s.append(sv(a[2]));
    s.append(sv(a[1]));
    o = agg_out(cx, s, scratch);
    return true;
}

// ── the registry ────────────────────────────────────────────────────────────

}   // namespace

namespace fn
{

const func_info* add_fn(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result, row_fn fn,
                        bool strict, volatility vol, bool variadic)
{
    func_info f{};
    f.oid = r.next_oid++;
    f.name = name;
    f.args = std::move(args);
    f.result = result;
    f.strict = strict;
    f.variadic = variadic;
    f.vol = vol;
    f.fn = fn;
    r.funcs.push_back(std::move(f));
    const func_info* p = &r.funcs.back();
    r.by_name[std::string(name)].push_back(p);
    r.by_oid[p->oid] = p;
    return p;
}

void add_agg(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result, type_ref state, row_fn step,
             row_fn final, bool init_null, bool strict)
{
    r.aggs.push_back(agg_info{state, step, final, nullptr, init_null});
    const func_info* f = add_fn(r, name, std::move(args), result, nullptr, strict, volatility::immutable);
    const_cast<func_info*>(f)->agg = &r.aggs.back();
}

void add_window(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result)
{
    const func_info* f = add_fn(r, name, std::move(args), result, nullptr, false, volatility::immutable);
    const_cast<func_info*>(f)->window = true;
}

void add_srf(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result)
{
    const func_info* f = add_fn(r, name, std::move(args), result, nullptr, true, volatility::immutable);
    const_cast<func_info*>(f)->set_returning = true;
}

void add_op(registry& r, std::string_view op, type_oid l, type_oid rt, type_oid result, row_fn fn,
            std::string_view commutator, std::string_view negator)
{
    const func_info* f = add_fn(r, op, l ? std::vector<type_oid>{l, rt} : std::vector<type_oid>{rt}, result, fn);
    r.ops.push_back(operator_info{op, l, rt, result, f->oid, commutator, negator});
}

// Each operator's function also under the name and OID Postgres gives it (int4eq, 65), callable so and in pg_proc,
// made after every function is registered so a function of that name and arguments (jsonb_contains) is not doubled.
void alias_operator_functions(registry& r)
{
    for (const operator_info& op : r.ops)
    {
        const pg_operator_row* pg = pg_operator_of(op.name, op.left, op.right);
        if (!pg || !pg->code || r.by_oid.contains(pg->code))
            continue;
        const func_info* f = r.by_oid.at(op.func);
        const auto& same = r.by_name[std::string(pg->code_name)];
        if (std::ranges::any_of(same, [&](const func_info* g) { return g->args == f->args; }))
            continue;
        func_info alias = *f;
        alias.oid = pg->code;
        alias.name = pg->code_name;
        r.funcs.push_back(std::move(alias));
        const func_info* p = &r.funcs.back();
        r.by_name[std::string(p->name)].push_back(p);
        r.by_oid[p->oid] = p;
    }
}

void add_cast(registry& r, type_oid from, type_oid to, cast_context ctx, row_fn fn)
{
    r.casts.push_back(cast_info{from, to, ctx, fn ? cast_info::method::function : cast_info::method::binary, fn});
}

}   // namespace fn

namespace
{


template <type_oid T>
void comparisons(registry& r)
{
    add_op(r, "=", T, T, types::bool_, compare_fn<T, 0>, "=", "<>");
    add_op(r, "<>", T, T, types::bool_, compare_fn<T, 1>, "<>", "=");
    add_op(r, "<", T, T, types::bool_, compare_fn<T, 2>, ">", ">=");
    add_op(r, "<=", T, T, types::bool_, compare_fn<T, 3>, ">=", ">");
    add_op(r, ">", T, T, types::bool_, compare_fn<T, 4>, "<", "<=");
    add_op(r, ">=", T, T, types::bool_, compare_fn<T, 5>, "<=", "<");
    add_agg(r, "min", {T}, T, type_ref{T, -1}, minmax_step<T, false>, nullptr, true);
    if constexpr (T == types::int2)
        r.aggs.back().fast = agg_fast::min_i16;
    else if constexpr (T == types::int4 || T == types::date)
        r.aggs.back().fast = agg_fast::min_i32;
    else if constexpr (T == types::int8 || T == types::timestamp || T == types::timestamptz)
        r.aggs.back().fast = agg_fast::min_i64;
    add_agg(r, "max", {T}, T, type_ref{T, -1}, minmax_step<T, true>, nullptr, true);
    if constexpr (T == types::int2)
        r.aggs.back().fast = agg_fast::max_i16;
    else if constexpr (T == types::int4 || T == types::date)
        r.aggs.back().fast = agg_fast::max_i32;
    else if constexpr (T == types::int8 || T == types::timestamp || T == types::timestamptz)
        r.aggs.back().fast = agg_fast::max_i64;
}

template <type_oid T>
void int_ops(registry& r)
{
    add_op(r, "+", T, T, T, int_op<T, '+'>, "+");
    add_op(r, "-", T, T, T, int_op<T, '-'>);
    add_op(r, "*", T, T, T, int_op<T, '*'>, "*");
    add_op(r, "/", T, T, T, int_op<T, '/'>);
    add_op(r, "%", T, T, T, int_op<T, '%'>);
    add_op(r, "-", 0, T, T, int_neg<T>);
    add_op(r, "&", T, T, T, int_bit<T, '&'>, "&");
    add_op(r, "|", T, T, T, int_bit<T, '|'>, "|");
    add_op(r, "#", T, T, T, int_bit<T, '#'>, "#");
    add_op(r, "~", 0, T, T, int_bit<T, '~'>);
    add_op(r, "<<", T, types::int4, T, int_bit<T, '<'>);
    add_op(r, ">>", T, types::int4, T, int_bit<T, '>'>);
    add_fn(r, "abs", {T}, T, int_abs<T>);
    add_fn(r, "mod", {T, T}, T, int_op<T, '%'>);
    comparisons<T>(r);
}

template <type_oid T>
void float_ops(registry& r)
{
    add_op(r, "+", T, T, T, float_op<T, '+'>, "+");
    add_op(r, "-", T, T, T, float_op<T, '-'>);
    add_op(r, "*", T, T, T, float_op<T, '*'>, "*");
    add_op(r, "/", T, T, T, float_op<T, '/'>);
    add_op(r, "-", 0, T, T, float_neg<T>);
    comparisons<T>(r);
}

template <type_oid L, type_oid R, type_oid W>
void cross_comparisons(registry& r)
{
    add_op(r, "=", L, R, types::bool_, cross_cmp<L, R, W, 0>, "=", "<>");
    add_op(r, "<>", L, R, types::bool_, cross_cmp<L, R, W, 1>, "<>", "=");
    add_op(r, "<", L, R, types::bool_, cross_cmp<L, R, W, 2>, ">", ">=");
    add_op(r, "<=", L, R, types::bool_, cross_cmp<L, R, W, 3>, ">=", ">");
    add_op(r, ">", L, R, types::bool_, cross_cmp<L, R, W, 4>, "<", "<=");
    add_op(r, ">=", L, R, types::bool_, cross_cmp<L, R, W, 5>, "<=", "<");
}

// Postgres' operators across two integer widths (int24pl ...), or float4 and float8 (float48pl ...).
template <type_oid L, type_oid R>
void cross_ints(registry& r)
{
    constexpr type_oid W = L == types::int8 || R == types::int8 ? types::int8 : types::int4;
    add_op(r, "+", L, R, W, int_op2<L, R, W, '+'>, "+");
    add_op(r, "-", L, R, W, int_op2<L, R, W, '-'>);
    add_op(r, "*", L, R, W, int_op2<L, R, W, '*'>, "*");
    add_op(r, "/", L, R, W, int_op2<L, R, W, '/'>);
    cross_comparisons<L, R, W>(r);
}

template <type_oid L, type_oid R>
void cross_floats(registry& r)
{
    add_op(r, "+", L, R, types::float8, float_op2<L, R, types::float8, '+'>, "+");
    add_op(r, "-", L, R, types::float8, float_op2<L, R, types::float8, '-'>);
    add_op(r, "*", L, R, types::float8, float_op2<L, R, types::float8, '*'>, "*");
    add_op(r, "/", L, R, types::float8, float_op2<L, R, types::float8, '/'>);
    cross_comparisons<L, R, types::float8>(r);
}

namespace
{

struct estimator
{
    uint32_t oid;
    std::string_view name;
    bool join;
};

constexpr estimator estimators[] = {
#include "db_pg_estimators.inc"
};

bool estimator_fn(eval_context&, std::span<const datum>, std::span<const bool>, datum&, bool&, db_error& err)
{
    err = db_error{"0A000", "a selectivity estimator runs only inside Postgres' planner"};
    return false;
}

// Postgres' selectivity estimators under their names and OIDs, which pg_operator's oprrest and oprjoin show; the
// planner here estimates by its own rules, so a call of one is refused.
void register_estimators(registry& r)
{
    using namespace types;
    for (const estimator& e : estimators)
    {
        if (r.by_oid.contains(e.oid))
            continue;
        func_info f{};
        f.oid = e.oid;
        f.name = e.name;
        f.args = e.join ? std::vector<type_oid>{internal, oid, internal, int2, internal}
                        : std::vector<type_oid>{internal, oid, internal, int4};
        f.result = float8;
        f.strict = true;
        f.vol = volatility::stable;
        f.fn = estimator_fn;
        r.funcs.push_back(std::move(f));
        const func_info* p = &r.funcs.back();
        r.by_name[std::string(p->name)].push_back(p);
        r.by_oid[p->oid] = p;
    }
}

}   // namespace

registry& reg()
{
    static registry* r = [] {
        auto* x = new registry;
        registry& g = *x;
        using namespace types;
        int_ops<int2>(g);
        int_ops<int4>(g);
        int_ops<int8>(g);
        float_ops<float4>(g);
        float_ops<float8>(g);
        cross_ints<int2, int4>(g);
        cross_ints<int4, int2>(g);
        cross_ints<int2, int8>(g);
        cross_ints<int8, int2>(g);
        cross_ints<int4, int8>(g);
        cross_ints<int8, int4>(g);
        cross_floats<float4, float8>(g);
        cross_floats<float8, float4>(g);
        cross_comparisons<date, timestamp, timestamp>(g);
        cross_comparisons<timestamp, date, timestamp>(g);
        cross_comparisons<date, timestamptz, timestamptz>(g);
        cross_comparisons<timestamptz, date, timestamptz>(g);
        cross_comparisons<timestamp, timestamptz, timestamptz>(g);
        cross_comparisons<timestamptz, timestamp, timestamptz>(g);
        cross_comparisons<name, text, text>(g);
        cross_comparisons<text, name, text>(g);
        add_op(g, "+", types::numeric, types::numeric, types::numeric, numeric_op<'+'>, "+");
        add_op(g, "-", types::numeric, types::numeric, types::numeric, numeric_op<'-'>);
        add_op(g, "*", types::numeric, types::numeric, types::numeric, numeric_op<'*'>, "*");
        add_op(g, "/", types::numeric, types::numeric, types::numeric, numeric_op<'/'>);
        add_op(g, "%", types::numeric, types::numeric, types::numeric, numeric_op<'%'>);
        add_op(g, "-", 0, types::numeric, types::numeric, numeric_neg);
        comparisons<types::numeric>(g);
        comparisons<types::jsonb>(g);
        add_op(g, "^", float8, float8, float8, float_pow);
        add_op(g, "^", types::numeric, types::numeric, types::numeric, numeric_math<0>);
        add_op(g, "||/", 0, float8, float8, float_cbrt);
        add_fn(g, "power", {types::numeric, types::numeric}, types::numeric, numeric_math<0>);
        add_fn(g, "pow", {types::numeric, types::numeric}, types::numeric, numeric_math<0>);
        add_fn(g, "sqrt", {types::numeric}, types::numeric, numeric_math<1>);
        add_fn(g, "exp", {types::numeric}, types::numeric, numeric_math<2>);
        add_fn(g, "ln", {types::numeric}, types::numeric, numeric_math<3>);
        add_fn(g, "log", {types::numeric}, types::numeric, numeric_math<4>);
        add_fn(g, "log10", {types::numeric}, types::numeric, numeric_math<4>);
        add_fn(g, "log", {types::numeric, types::numeric}, types::numeric, numeric_math<5>);
        add_fn(g, "cbrt", {float8}, float8, float_cbrt);
        add_fn(g, "float8send", {float8}, bytea, float_send<true>);
        add_fn(g, "float4send", {float4}, bytea, float_send<false>);
        add_op(g, "|/", 0, float8, float8, float_sqrt);
        add_op(g, "@", 0, float8, float8, float_abs);
        for (const type_oid t : {bool_, text, bpchar, name, bytea, date, time, timestamp, timestamptz, interval, uuid, oid, char_, tid,
                                  inet, money, macaddr, macaddr8, bit, varbit, timetz, pg_lsn, oid8})
        {
            switch (t)
            {
            case bool_: comparisons<bool_>(g); break;
            case text: comparisons<text>(g); break;
            case bpchar: comparisons<bpchar>(g); break;
            case name: comparisons<name>(g); break;
            case bytea: comparisons<bytea>(g); break;
            case date: comparisons<date>(g); break;
            case time: comparisons<time>(g); break;
            case timestamp: comparisons<timestamp>(g); break;
            case timestamptz: comparisons<timestamptz>(g); break;
            case interval: comparisons<interval>(g); break;
            case uuid: comparisons<uuid>(g); break;
            case oid: comparisons<oid>(g); break;
            case char_: comparisons<char_>(g); break;
            case tid: comparisons<tid>(g); break;
            case inet: comparisons<inet>(g); break;
            case money: comparisons<money>(g); break;
            case macaddr: comparisons<macaddr>(g); break;
            case macaddr8: comparisons<macaddr8>(g); break;
            case bit: comparisons<bit>(g); break;
            case varbit: comparisons<varbit>(g); break;
            case timetz: comparisons<timetz>(g); break;
            case pg_lsn: comparisons<pg_lsn>(g); break;
            case oid8: comparisons<oid8>(g); break;
            default: break;
            }
        }
        // records
        {
            constexpr type_oid rec = types::record;
            add_op(g, "=", rec, rec, bool_, record_cmp_fn<false, 0>, "=", "<>");
            add_op(g, "<>", rec, rec, bool_, record_cmp_fn<false, 1>, "<>", "=");
            add_op(g, "<", rec, rec, bool_, record_cmp_fn<false, 2>, ">", ">=");
            add_op(g, "<=", rec, rec, bool_, record_cmp_fn<false, 3>, ">=", ">");
            add_op(g, ">", rec, rec, bool_, record_cmp_fn<false, 4>, "<", "<=");
            add_op(g, ">=", rec, rec, bool_, record_cmp_fn<false, 5>, "<=", "<");
            add_op(g, "*=", rec, rec, bool_, record_cmp_fn<true, 0>, "*=", "*<>");
            add_op(g, "*<>", rec, rec, bool_, record_cmp_fn<true, 1>, "*<>", "*=");
            add_op(g, "*<", rec, rec, bool_, record_cmp_fn<true, 2>, "*>", "*>=");
            add_op(g, "*<=", rec, rec, bool_, record_cmp_fn<true, 3>, "*>=", "*>");
            add_op(g, "*>", rec, rec, bool_, record_cmp_fn<true, 4>, "*<", "*<=");
            add_op(g, "*>=", rec, rec, bool_, record_cmp_fn<true, 5>, "*<=", "*<");
            add_fn(g, "btrecordcmp", {rec, rec}, int4, btrecordcmp_fn);
            add_fn(g, "record_eq", {rec, rec}, bool_, record_cmp_fn<false, 0>);
            add_fn(g, "record_ne", {rec, rec}, bool_, record_cmp_fn<false, 1>);
            add_fn(g, "record_lt", {rec, rec}, bool_, record_cmp_fn<false, 2>);
            add_fn(g, "record_le", {rec, rec}, bool_, record_cmp_fn<false, 3>);
            add_fn(g, "record_gt", {rec, rec}, bool_, record_cmp_fn<false, 4>);
            add_fn(g, "record_ge", {rec, rec}, bool_, record_cmp_fn<false, 5>);
        }
        // text_pattern_ops' operators, which the C collation makes the byte order the others have.
        for (const auto& [o, cm, ng] : {std::tuple{"~<~", "~>~", "~>=~"}, {"~<=~", "~>=~", "~>~"}, {"~>=~", "~<=~", "~<~"},
                                        {"~>~", "~<~", "~<=~"}})
        {
            const std::string_view op = o;
            add_op(g, op, text, text, bool_,
                   op == "~<~" ? compare_fn<text, 2> : op == "~<=~" ? compare_fn<text, 3> : op == "~>~" ? compare_fn<text, 4> : compare_fn<text, 5>,
                   cm, ng);
            add_op(g, op, bpchar, bpchar, bool_,
                   op == "~<~" ? compare_fn<bpchar, 2> : op == "~<=~" ? compare_fn<bpchar, 3> : op == "~>~" ? compare_fn<bpchar, 4> : compare_fn<bpchar, 5>,
                   cm, ng);
        }
        // text
        add_op(g, "||", text, text, text, text_cat);
        add_op(g, "||", bytea, bytea, bytea, bytea_cat);
        add_op(g, "||", text, anynonarray, text, text_cat);
        add_op(g, "||", anynonarray, text, text, text_cat);
        add_op(g, "~~", text, text, bool_, like_fn<false, false>, {}, "!~~");
        add_op(g, "!~~", text, text, bool_, like_fn<false, true>, {}, "~~");
        add_op(g, "~~*", text, text, bool_, like_fn<true, false>, {}, "!~~*");
        add_op(g, "!~~*", text, text, bool_, like_fn<true, true>, {}, "~~*");
        add_op(g, "~~", bpchar, text, bool_, like_fn<false, false>, {}, "!~~");
        add_op(g, "~~", name, text, bool_, like_fn<false, false>, {}, "!~~");
        for (const char* nm : {"length", "char_length", "character_length"})
            add_fn(g, nm, {text}, int4, length_fn);
        add_fn(g, "length", {bytea}, int4, octet_length_fn);
        add_fn(g, "octet_length", {text}, int4, octet_length_fn);
        add_fn(g, "octet_length", {bytea}, int4, octet_length_fn);
        // A char(n) counts its padding, as Postgres' bpcharoctetlen does, where the cast to text would drop it.
        add_fn(g, "octet_length", {bpchar}, int4, octet_length_fn);
        add_fn(g, "lower", {text}, text, lower_fn);
        add_fn(g, "socketley_my_double", {text}, types::float8, my_double_fn);
        add_fn(g, "upper", {text}, text, upper_fn);
        add_fn(g, "substring", {text, int4, int4}, text, substr_fn);
        add_fn(g, "substring", {text, int4}, text, substr_fn);
        add_fn(g, "substr", {text, int4, int4}, text, substr_fn);
        add_fn(g, "substr", {text, int4}, text, substr_fn);
        add_fn(g, "position", {text, text}, int4, position_fn);
        add_fn(g, "strpos", {text, text}, int4, strpos_fn);
        add_fn(g, "replace", {text, text, text}, text, replace_fn);
        add_fn(g, "btrim", {text}, text, trim_fn<0>);
        add_fn(g, "btrim", {text, text}, text, trim_fn<0>);
        add_fn(g, "ltrim", {text}, text, trim_fn<1>);
        add_fn(g, "ltrim", {text, text}, text, trim_fn<1>);
        add_fn(g, "rtrim", {text}, text, trim_fn<2>);
        add_fn(g, "rtrim", {text, text}, text, trim_fn<2>);
        add_fn(g, "split_part", {text, text, int4}, text, split_part_fn);
        add_fn(g, "left", {text, int4}, text, left_fn);
        add_fn(g, "right", {text, int4}, text, right_fn);
        add_fn(g, "lpad", {text, int4}, text, pad_fn<true>);
        add_fn(g, "lpad", {text, int4, text}, text, pad_fn<true>);
        add_fn(g, "rpad", {text, int4}, text, pad_fn<false>);
        add_fn(g, "rpad", {text, int4, text}, text, pad_fn<false>);
        add_fn(g, "repeat", {text, int4}, text, repeat_fn);
        add_fn(g, "reverse", {text}, text, reverse_fn);
        add_fn(g, "starts_with", {text, text}, bool_, starts_with_fn);
        // numbers
        add_fn(g, "round", {types::numeric}, types::numeric, numeric_round);
        add_fn(g, "round", {types::numeric, int4}, types::numeric, numeric_round);
        add_fn(g, "trunc", {types::numeric}, types::numeric, numeric_trunc);
        add_fn(g, "trunc", {types::numeric, int4}, types::numeric, numeric_trunc);
        add_fn(g, "ceil", {types::numeric}, types::numeric, numeric_ceil);
        add_fn(g, "ceiling", {types::numeric}, types::numeric, numeric_ceil);
        add_fn(g, "floor", {types::numeric}, types::numeric, numeric_floor);
        add_fn(g, "abs", {types::numeric}, types::numeric, numeric_abs);
        add_fn(g, "sign", {types::numeric}, types::numeric, numeric_sign);
        add_fn(g, "mod", {types::numeric, types::numeric}, types::numeric, numeric_op<'%'>);
        add_fn(g, "round", {float8}, float8, float_round);
        add_fn(g, "trunc", {float8}, float8, float_unary<std::trunc>);
        add_fn(g, "ceil", {float8}, float8, float_unary<std::ceil>);
        add_fn(g, "ceiling", {float8}, float8, float_unary<std::ceil>);
        add_fn(g, "floor", {float8}, float8, float_unary<std::floor>);
        add_fn(g, "abs", {float8}, float8, float_abs);
        add_fn(g, "abs", {float4}, float4, float4_abs);
        add_op(g, "@", 0, float4, float4, float4_abs);
        add_op(g, "@", 0, types::numeric, types::numeric, numeric_abs);
        add_op(g, "@", 0, int2, int2, int_abs<int2>);
        add_op(g, "@", 0, int4, int4, int_abs<int4>);
        add_op(g, "@", 0, int8, int8, int_abs<int8>);
        add_op(g, "+", 0, int2, int2, identity<int2>);
        add_op(g, "+", 0, int4, int4, identity<int4>);
        add_op(g, "+", 0, int8, int8, identity<int8>);
        add_op(g, "+", 0, float4, float4, identity<float4>);
        add_op(g, "+", 0, float8, float8, identity<float8>);
        add_op(g, "+", 0, types::numeric, types::numeric, identity<types::numeric>);
        add_fn(g, "sqrt", {float8}, float8, float_sqrt);
        add_fn(g, "power", {float8, float8}, float8, float_pow);
        add_fn(g, "pow", {float8, float8}, float8, float_pow);
        add_fn(g, "exp", {float8}, float8, float_exp);
        add_fn(g, "ln", {float8}, float8, float_ln);
        add_fn(g, "log", {float8}, float8, float_log10);
        add_fn(g, "log10", {float8}, float8, float_log10);
        add_fn(g, "random", {}, float8, random_fn, true, volatility::volatile_);
        add_fn(g, "random", {int4, int4}, int4, random_range_fn<int4>, true, volatility::volatile_);
        add_fn(g, "random", {int8, int8}, int8, random_range_fn<int8>, true, volatility::volatile_);
        add_fn(g, "random", {types::numeric, types::numeric}, types::numeric, random_numeric_fn, true,
               volatility::volatile_);
        add_fn(g, "random", {date, date}, date, random_range_fn<date>, true, volatility::volatile_);
        add_fn(g, "random", {timestamp, timestamp}, timestamp, random_range_fn<timestamp>, true, volatility::volatile_);
        add_fn(g, "random", {timestamptz, timestamptz}, timestamptz, random_range_fn<timestamptz>, true,
               volatility::volatile_);
        add_fn(g, "setseed", {float8}, void_, setseed_fn, true, volatility::volatile_);
        add_fn(g, "random_normal", {}, float8, random_normal_fn, true, volatility::volatile_);
        add_fn(g, "random_normal", {float8}, float8, random_normal_fn, true, volatility::volatile_);
        add_fn(g, "random_normal", {float8, float8}, float8, random_normal_fn, true, volatility::volatile_);
        add_fn(g, "gen_random_uuid", {}, uuid, gen_uuid_fn, true, volatility::volatile_);
        // time
        add_fn(g, "now", {}, timestamptz, now_fn, true, volatility::stable);
        add_fn(g, "transaction_timestamp", {}, timestamptz, now_fn, true, volatility::stable);
        add_fn(g, "statement_timestamp", {}, timestamptz, statement_timestamp_fn, true, volatility::stable);
        add_fn(g, "current_timestamp", {}, timestamptz, now_fn, true, volatility::stable);
        add_op(g, "+", timestamp, interval, timestamp, ts_interval<false, 1>);
        add_op(g, "-", timestamp, interval, timestamp, ts_interval<false, -1>);
        add_op(g, "+", timestamptz, interval, timestamptz, ts_interval<true, 1>);
        add_op(g, "-", timestamptz, interval, timestamptz, ts_interval<true, -1>);
        add_op(g, "-", timestamp, timestamp, interval, ts_minus_ts);
        add_op(g, "-", timestamptz, timestamptz, interval, ts_minus_ts);
        add_op(g, "+", date, int4, date, date_int<1>);
        add_op(g, "-", date, int4, date, date_int<-1>);
        add_op(g, "-", date, date, int4, date_minus_date);
        add_op(g, "+", interval, interval, interval, interval_addsub<1>, "+");
        add_op(g, "-", interval, interval, interval, interval_addsub<-1>);
        add_op(g, "-", 0, interval, interval, interval_negate);
        add_op(g, "*", interval, float8, interval, interval_scale<false>);
        add_op(g, "/", interval, float8, interval, interval_scale<true>);
        add_fn(g, "date_trunc", {text, timestamp}, timestamp, date_trunc_fn<false>);
        add_fn(g, "date_trunc", {text, timestamptz}, timestamptz, date_trunc_fn<true>, true, volatility::stable);
        add_fn(g, "extract", {text, timestamp}, types::numeric, extract_fn<dt::what::timestamp>);
        add_fn(g, "extract", {text, timestamptz}, types::numeric, extract_fn<dt::what::timestamptz>, true, volatility::stable);
        add_fn(g, "extract", {text, date}, types::numeric, extract_fn<dt::what::date>);
        add_fn(g, "extract", {text, time}, types::numeric, extract_fn<dt::what::time>);
        add_fn(g, "extract", {text, interval}, types::numeric, extract_interval_fn);
        add_fn(g, "date_part", {text, timestamp}, float8, date_part_fn<static_cast<int>(dt::what::timestamp)>);
        add_fn(g, "date_part", {text, timestamptz}, float8, date_part_fn<static_cast<int>(dt::what::timestamptz)>, true,
               volatility::stable);
        add_fn(g, "date_part", {text, date}, float8, date_part_fn<static_cast<int>(dt::what::date)>);
        add_fn(g, "date_part", {text, time}, float8, date_part_fn<static_cast<int>(dt::what::time)>);
        add_fn(g, "date_part", {text, interval}, float8, date_part_fn<-1>);
        add_op(g, "+", date, interval, timestamp, date_interval<1, false>);
        add_op(g, "-", date, interval, timestamp, date_interval<-1, false>);
        add_op(g, "+", interval, date, timestamp, date_interval<1, true>);
        add_op(g, "+", date, time, timestamp, date_plus_time<false>);
        add_op(g, "+", time, date, timestamp, date_plus_time<true>);
        add_op(g, "+", time, interval, time, time_interval<1>);
        add_op(g, "-", time, interval, time, time_interval<-1>);
        add_op(g, "-", time, time, interval, time_minus_time);
        add_op(g, "+", interval, timestamp, timestamp, interval_plus_ts<false>);
        add_op(g, "+", interval, timestamptz, timestamptz, interval_plus_ts<true>);
        add_op(g, "*", float8, interval, interval, float_times_interval);
        add_op(g, "+", int4, date, date, int_plus_date);
        add_op(g, "+", interval, time, time, interval_plus_time);
        add_op(g, "~~", bytea, bytea, bool_, bytea_like_fn<false>, {}, "!~~");
        add_op(g, "!~~", bytea, bytea, bool_, bytea_like_fn<true>, {}, "~~");
        add_fn(g, "substring", {text, text}, text, regex_substring_fn);
        add_fn(g, "substring", {text, text, text}, text, similar_substring_fn);
        add_fn(g, "sign", {float8}, float8, float_sign);
        add_fn(g, "like_escape", {text, text}, text, like_escape_fn);
        add_fn(g, "like_escape", {bytea, bytea}, bytea, like_escape_fn);
        add_fn(g, "nextval", {regclass}, int8, sequence_fn<0>, true, volatility::volatile_);
        add_fn(g, "socketley_my_auto", {int8, regclass}, int8, my_auto_fn<false>, false, volatility::volatile_);
        add_fn(g, "socketley_my_auto_raise", {int8, regclass}, int8, my_auto_fn<true>, false, volatility::volatile_);
        add_fn(g, "setval", {regclass, int8}, int8, sequence_fn<1>, true, volatility::volatile_);
        add_fn(g, "setval", {regclass, int8, bool_}, int8, sequence_fn<2>, true, volatility::volatile_);
        add_fn(g, "currval", {regclass}, int8, sequence_fn<3>, true, volatility::volatile_);
        add_fn(g, "lastval", {}, int8, sequence_fn<4>, true, volatility::volatile_);
        add_fn(g, "current_setting", {text}, text, current_setting_fn, true, volatility::stable);
        add_fn(g, "set_config", {text, text, bool_}, text, set_config_fn, false, volatility::volatile_);
        add_fn(g, "pg_notify", {text, text}, void_, pg_notify_fn, false, volatility::volatile_);
        add_srf(g, "pg_listening_channels", {}, text);
        {
            const auto V = volatility::volatile_;
            for (const std::vector<type_oid>& k : {std::vector<type_oid>{int8}, std::vector<type_oid>{int4, int4}})
            {
                add_fn(g, "pg_advisory_lock", k, void_, advisory_lock_fn<true, false, false>, true, V);
                add_fn(g, "pg_advisory_lock_shared", k, void_, advisory_lock_fn<true, true, false>, true, V);
                add_fn(g, "pg_try_advisory_lock", k, bool_, advisory_lock_fn<true, false, true>, true, V);
                add_fn(g, "pg_try_advisory_lock_shared", k, bool_, advisory_lock_fn<true, true, true>, true, V);
                add_fn(g, "pg_advisory_xact_lock", k, void_, advisory_lock_fn<false, false, false>, true, V);
                add_fn(g, "pg_advisory_xact_lock_shared", k, void_, advisory_lock_fn<false, true, false>, true, V);
                add_fn(g, "pg_try_advisory_xact_lock", k, bool_, advisory_lock_fn<false, false, true>, true, V);
                add_fn(g, "pg_try_advisory_xact_lock_shared", k, bool_, advisory_lock_fn<false, true, true>, true, V);
                add_fn(g, "pg_advisory_unlock", k, bool_, advisory_unlock_fn<false>, true, V);
                add_fn(g, "pg_advisory_unlock_shared", k, bool_, advisory_unlock_fn<true>, true, V);
            }
            add_fn(g, "pg_advisory_unlock_all", {}, void_, advisory_unlock_fn<false>, true, V);
        }
        add_fn(g, "current_setting", {text, bool_}, text, current_setting_fn, true, volatility::stable);
        add_fn(g, "similar_to_escape", {text, text}, text, similar_to_escape_fn);
        add_fn(g, "similar_to_escape", {text}, text, similar_to_escape_fn);
        add_op(g, "~", text, text, bool_, regex_match_fn<false, false>, {}, "!~");
        add_op(g, "!~", text, text, bool_, regex_match_fn<false, true>, {}, "~");
        add_op(g, "~*", text, text, bool_, regex_match_fn<true, false>, {}, "!~*");
        add_op(g, "!~*", text, text, bool_, regex_match_fn<true, true>, {}, "~*");
        // citext's own: its = and order, LIKE and a regular expression without regard to case, as the extension
        // makes them; text_ai_ci's also against text, since a MySQL column meets text and keeps its collation.
        comparisons<types::citext>(g);
        comparisons<types::text_ai_ci>(g);
        for (const type_oid c : {types::citext, types::text_ai_ci})
        {
            const bool cit = c == types::citext;
            for (const type_oid r : {c, text})
            {
                add_op(g, "~~", c, r, bool_, cit ? ci_like_fn<types::citext, false> : ci_like_fn<types::text_ai_ci, false>, {}, "!~~");
                add_op(g, "!~~", c, r, bool_, cit ? ci_like_fn<types::citext, true> : ci_like_fn<types::text_ai_ci, true>, {}, "~~");
                add_op(g, "~~*", c, r, bool_, cit ? ci_like_fn<types::citext, false> : ci_like_fn<types::text_ai_ci, false>, {}, "!~~*");
                add_op(g, "!~~*", c, r, bool_, cit ? ci_like_fn<types::citext, true> : ci_like_fn<types::text_ai_ci, true>, {}, "~~*");
                add_op(g, "~", c, r, bool_, regex_match_fn<true, false>, {}, "!~");
                add_op(g, "!~", c, r, bool_, regex_match_fn<true, true>, {}, "~");
                add_op(g, "~*", c, r, bool_, regex_match_fn<true, false>, {}, "!~*");
                add_op(g, "!~*", c, r, bool_, regex_match_fn<true, true>, {}, "~*");
            }
        }
        add_op(g, "=", types::text_ai_ci, text, bool_, compare_fn<types::text_ai_ci, 0>, "=", "<>");
        add_op(g, "<>", types::text_ai_ci, text, bool_, compare_fn<types::text_ai_ci, 1>, "<>", "=");
        add_op(g, "<", types::text_ai_ci, text, bool_, compare_fn<types::text_ai_ci, 2>, ">", ">=");
        add_op(g, "<=", types::text_ai_ci, text, bool_, compare_fn<types::text_ai_ci, 3>, ">=", ">");
        add_op(g, ">", types::text_ai_ci, text, bool_, compare_fn<types::text_ai_ci, 4>, "<", "<=");
        add_op(g, ">=", types::text_ai_ci, text, bool_, compare_fn<types::text_ai_ci, 5>, "<=", "<");
        add_op(g, "=", text, types::text_ai_ci, bool_, compare_fn<types::text_ai_ci, 0>, "=", "<>");
        add_op(g, "<>", text, types::text_ai_ci, bool_, compare_fn<types::text_ai_ci, 1>, "<>", "=");
        add_op(g, "<", text, types::text_ai_ci, bool_, compare_fn<types::text_ai_ci, 2>, ">", ">=");
        add_op(g, "<=", text, types::text_ai_ci, bool_, compare_fn<types::text_ai_ci, 3>, ">=", ">");
        add_op(g, ">", text, types::text_ai_ci, bool_, compare_fn<types::text_ai_ci, 4>, "<", "<=");
        add_op(g, ">=", text, types::text_ai_ci, bool_, compare_fn<types::text_ai_ci, 5>, "<=", "<");
        add_op(g, "~", bpchar, text, bool_, regex_match_fn<false, false>, {}, "!~");
        add_op(g, "~", name, text, bool_, regex_match_fn<false, false>, {}, "!~");
        add_op(g, "~~*", bpchar, text, bool_, like_fn<true, false>, {}, "!~~*");
        add_op(g, "!~~", bpchar, text, bool_, like_fn<false, true>, {}, "~~");
        add_op(g, "!~~*", bpchar, text, bool_, like_fn<true, true>, {}, "~~*");
        add_op(g, "~~*", name, text, bool_, like_fn<true, false>, {}, "!~~*");
        add_op(g, "!~~", name, text, bool_, like_fn<false, true>, {}, "~~");
        add_op(g, "!~~*", name, text, bool_, like_fn<true, true>, {}, "~~*");
        add_fn(g, "timezone", {text, timestamptz}, timestamp, timezone_fn<true>);
        add_fn(g, "timezone", {text, timestamp}, timestamptz, timezone_fn<false>);
        add_fn(g, "date_trunc", {text, interval}, interval, date_trunc_interval_fn);
        add_fn(g, "date_trunc", {text, timestamptz, text}, timestamptz, date_trunc_zone_fn);
        add_fn(g, "interval_hash", {interval}, int4, interval_hash_fn);
        add_fn(g, "timezone", {timestamptz}, timestamp, timezone_local_fn<true>, true, volatility::stable);
        add_fn(g, "timezone", {timestamp}, timestamptz, timezone_local_fn<false>, true, volatility::stable);
        add_fn(g, "date_add", {timestamptz, interval}, timestamptz, date_add_fn<1>, true, volatility::stable);
        add_fn(g, "date_add", {timestamptz, interval, text}, timestamptz, date_add_fn<1>);
        add_fn(g, "date_subtract", {timestamptz, interval}, timestamptz, date_add_fn<-1>, true, volatility::stable);
        add_fn(g, "date_subtract", {timestamptz, interval, text}, timestamptz, date_add_fn<-1>);
        add_fn(g, "age", {timestamp, timestamp}, interval, age_fn<false>);
        add_fn(g, "age", {timestamptz, timestamptz}, interval, age_fn<true>, true, volatility::stable);
        add_fn(g, "age", {timestamp}, interval, age1_fn<false>, true, volatility::stable);
        add_fn(g, "age", {timestamptz}, interval, age1_fn<true>, true, volatility::stable);
        add_fn(g, "justify_interval", {interval}, interval, justify_interval_fn);
        add_fn(g, "justify_days", {interval}, interval, justify_days_fn);
        add_fn(g, "justify_hours", {interval}, interval, justify_hours_fn);
        // aggregates
        add_agg(g, "count", {}, int8, type_ref{int8, -1}, count_step, nullptr, false, false);
        g.aggs.back().fast = agg_fast::count_star;
        add_agg(g, "count", {any}, int8, type_ref{int8, -1}, count_any_step, nullptr, false);
        g.aggs.back().fast = agg_fast::count_any;
        add_agg(g, "sum", {int2}, int8, type_ref{int8, -1}, sum_int_step<int2>, nullptr, true);
        g.aggs.back().fast = agg_fast::sum_i16;
        add_agg(g, "sum", {int4}, int8, type_ref{int8, -1}, sum_int_step<int4>, nullptr, true);
        g.aggs.back().fast = agg_fast::sum_i32;
        add_agg(g, "sum", {int8}, types::numeric, type_ref{types::numeric, -1}, sum_numeric_step<int8>, nullptr, true);
        add_agg(g, "sum", {types::numeric}, types::numeric, type_ref{types::numeric, -1}, sum_numeric_step<types::numeric>, nullptr, true);
        add_agg(g, "sum", {float4}, float4, type_ref{float4, -1}, sum_float_step<float4>, nullptr, true);
        g.aggs.back().fast = agg_fast::sum_f32;
        add_agg(g, "sum", {float8}, float8, type_ref{float8, -1}, sum_float_step<float8>, nullptr, true);
        g.aggs.back().fast = agg_fast::sum_f64;
        add_agg(g, "sum", {interval}, interval, type_ref{interval, -1}, sum_interval_step, nullptr, true);
        add_agg(g, "avg", {int2}, types::numeric, type_ref{bytea, -1}, avg_step<int2>, avg_final<int2>, true);
        add_agg(g, "avg", {int4}, types::numeric, type_ref{bytea, -1}, avg_step<int4>, avg_final<int4>, true);
        add_agg(g, "avg", {int8}, types::numeric, type_ref{bytea, -1}, avg_step<int8>, avg_final<int8>, true);
        add_agg(g, "avg", {types::numeric}, types::numeric, type_ref{bytea, -1}, avg_step<types::numeric>, avg_final<types::numeric>, true);
        add_agg(g, "avg", {float4}, float8, type_ref{bytea, -1}, avg_step<float4>, avg_final<float4>, true);
        add_agg(g, "avg", {float8}, float8, type_ref{bytea, -1}, avg_step<float8>, avg_final<float8>, true);
        add_agg(g, "avg", {interval}, interval, type_ref{bytea, -1}, avg_step<interval>, avg_final<interval>, true);
        add_agg(g, "bool_and", {bool_}, bool_, type_ref{bool_, -1}, bool_agg_step<true>, nullptr, true);
        add_agg(g, "bit_and", {int2}, int2, type_ref{int2, -1}, bit_agg_step<'&', 2>, nullptr, true);
        add_agg(g, "bit_and", {int4}, int4, type_ref{int4, -1}, bit_agg_step<'&', 4>, nullptr, true);
        add_agg(g, "bit_and", {int8}, int8, type_ref{int8, -1}, bit_agg_step<'&', 8>, nullptr, true);
        add_agg(g, "bit_or", {int2}, int2, type_ref{int2, -1}, bit_agg_step<'|', 2>, nullptr, true);
        add_agg(g, "bit_or", {int4}, int4, type_ref{int4, -1}, bit_agg_step<'|', 4>, nullptr, true);
        add_agg(g, "bit_or", {int8}, int8, type_ref{int8, -1}, bit_agg_step<'|', 8>, nullptr, true);
        add_agg(g, "bit_xor", {int2}, int2, type_ref{int2, -1}, bit_agg_step<'^', 2>, nullptr, true);
        add_agg(g, "bit_xor", {int4}, int4, type_ref{int4, -1}, bit_agg_step<'^', 4>, nullptr, true);
        add_agg(g, "bit_xor", {int8}, int8, type_ref{int8, -1}, bit_agg_step<'^', 8>, nullptr, true);
        add_agg(g, "every", {bool_}, bool_, type_ref{bool_, -1}, bool_agg_step<true>, nullptr, true);
        add_agg(g, "bool_or", {bool_}, bool_, type_ref{bool_, -1}, bool_agg_step<false>, nullptr, true);
        add_agg(g, "string_agg", {text, text}, text, type_ref{text, -1}, string_agg_step, nullptr, true, false);
        // window functions: the window node computes them
        for (const char* w : {"row_number", "rank", "dense_rank"})
            add_window(g, w, {}, int8);
        add_window(g, "percent_rank", {}, float8);
        add_window(g, "cume_dist", {}, float8);
        add_window(g, "ntile", {int4}, int4);
        for (const char* w : {"lag", "lead"})
        {
            add_window(g, w, {anyelement}, anyelement);
            add_window(g, w, {anyelement, int4}, anyelement);
            add_window(g, w, {anyelement, int4, anyelement}, anyelement);
        }
        add_window(g, "first_value", {anyelement}, anyelement);
        add_window(g, "last_value", {anyelement}, anyelement);
        add_window(g, "nth_value", {anyelement, int4}, anyelement);
        // set-returning functions: the function scan runs them
        add_srf(g, "generate_series", {int4, int4}, int4);
        add_srf(g, "generate_series", {int4, int4, int4}, int4);
        add_srf(g, "generate_series", {int8, int8}, int8);
        add_srf(g, "generate_series", {int8, int8, int8}, int8);
        add_srf(g, "generate_series", {types::numeric, types::numeric}, types::numeric);
        add_srf(g, "generate_series", {types::numeric, types::numeric, types::numeric}, types::numeric);
        add_srf(g, "generate_series", {timestamp, timestamp, interval}, timestamp);
        add_srf(g, "generate_series", {timestamptz, timestamptz, interval}, timestamptz);
        add_srf(g, "generate_series", {timestamptz, timestamptz, interval, text}, timestamptz);
        add_srf(g, "unnest", {anyarray}, anyelement);

        // casts, as pg_cast lists them for these types
        const auto I = cast_context::implicit, S = cast_context::assignment, E = cast_context::explicit_;
        add_cast(g, int2, int4, I, int_to_int<int2, int4>);
        add_cast(g, int2, int8, I, int_to_int<int2, int8>);
        add_cast(g, int4, int2, S, int_to_int<int4, int2>);
        add_cast(g, int4, int8, I, int_to_int<int4, int8>);
        add_cast(g, int8, int2, S, int_to_int<int8, int2>);
        add_cast(g, int8, int4, S, int_to_int<int8, int4>);
        add_cast(g, int2, float4, I, int_to_float<int2, float4>);
        add_cast(g, int2, float8, I, int_to_float<int2, float8>);
        add_cast(g, int4, float4, I, int_to_float<int4, float4>);
        add_cast(g, int4, float8, I, int_to_float<int4, float8>);
        add_cast(g, int8, float4, I, int_to_float<int8, float4>);
        add_cast(g, int8, float8, I, int_to_float<int8, float8>);
        add_cast(g, float4, int2, S, float_to_int<float4, int2>);
        add_cast(g, float4, int4, S, float_to_int<float4, int4>);
        add_cast(g, float4, int8, S, float_to_int<float4, int8>);
        add_cast(g, float8, int2, S, float_to_int<float8, int2>);
        add_cast(g, float8, int4, S, float_to_int<float8, int4>);
        add_cast(g, float8, int8, S, float_to_int<float8, int8>);
        add_cast(g, float4, float8, I, float4_to_float8);
        add_cast(g, float8, float4, S, float8_to_float4);
        add_cast(g, int2, types::numeric, I, int_to_numeric<int2>);
        add_cast(g, int4, types::numeric, I, int_to_numeric<int4>);
        add_cast(g, int8, types::numeric, I, int_to_numeric<int8>);
        add_cast(g, float4, types::numeric, S, float_to_numeric<float4>);
        add_cast(g, float8, types::numeric, S, float_to_numeric<float8>);
        add_cast(g, types::numeric, int2, S, numeric_to_int<int2>);
        add_cast(g, types::numeric, int4, S, numeric_to_int<int4>);
        add_cast(g, types::numeric, int8, S, numeric_to_int<int8>);
        add_cast(g, types::numeric, float4, I, numeric_to_float<float4>);
        add_cast(g, types::numeric, float8, I, numeric_to_float<float8>);
        add_cast(g, int4, bool_, E, int4_to_bool);
        add_cast(g, bool_, int4, E, bool_to_int4);
        add_cast(g, int2, oid, I, int2_to_oid);
        add_cast(g, int4, oid, I, nullptr);
        add_cast(g, int8, oid, I, int8_to_oid);
        add_cast(g, oid, int4, S, nullptr);
        add_cast(g, oid, int8, S, oid_to_int8);
        add_cast(g, regproc, regprocedure, I, nullptr);
        add_cast(g, regprocedure, regproc, I, nullptr);
        for (const type_oid r : {regclass, regtype, regproc, regprocedure, regnamespace, regrole, regdatabase})
        {
            add_cast(g, oid, r, I, nullptr);
            add_cast(g, r, oid, I, nullptr);
            add_cast(g, int2, r, I, int2_to_oid);
            add_cast(g, int4, r, I, nullptr);
            add_cast(g, int8, r, I, int8_to_oid);
            add_cast(g, r, int8, S, oid_to_int8);
        }
        // the string types among themselves: binary-coercible, or bpchar's blanks taken off
        add_cast(g, text, varchar, I, nullptr);
        add_cast(g, varchar, text, I, nullptr);
        add_cast(g, text, bpchar, I, nullptr);
        add_cast(g, varchar, bpchar, I, nullptr);
        add_cast(g, bpchar, text, I, bpchar_to_text);
        add_cast(g, bpchar, varchar, I, bpchar_to_text);
        add_cast(g, name, text, I, nullptr);
        add_cast(g, text, name, I, nullptr);
        add_cast(g, varchar, name, I, nullptr);
        add_cast(g, name, varchar, S, nullptr);
        add_cast(g, bpchar, name, I, bpchar_to_text);
        // citext and text_ai_ci read as text where text is wanted and are made from it on assignment, as the
        // extension's casts are.
        for (const type_oid c : {types::citext, types::text_ai_ci})
        {
            add_cast(g, c, text, I, nullptr);
            add_cast(g, c, varchar, I, nullptr);
            add_cast(g, c, bpchar, S, nullptr);
            add_cast(g, text, c, S, nullptr);
            add_cast(g, varchar, c, S, nullptr);
            add_cast(g, bpchar, c, S, bpchar_to_text);
        }
        add_cast(g, char_, text, I, nullptr);
        add_cast(g, text, char_, S, nullptr);
        add_cast(g, bool_, text, S, bool_to_text);
        add_cast(g, bool_, varchar, S, bool_to_text);
        add_cast(g, bool_, bpchar, S, bool_to_text);
        // the times
        add_cast(g, date, timestamp, I, date_to_timestamp);
        add_cast(g, date, timestamptz, I, date_to_timestamptz);
        add_cast(g, timestamp, date, S, timestamp_to_date);
        add_cast(g, timestamp, timestamptz, I, timestamp_to_tz);
        add_cast(g, timestamp, time, S, timestamp_to_time);
        add_cast(g, timestamptz, date, S, tz_to_date);
        add_cast(g, timestamptz, timestamp, S, tz_to_timestamp);
        add_cast(g, timestamptz, time, S, tz_to_time);
        add_cast(g, time, interval, I, time_to_interval);
        add_cast(g, interval, time, S, interval_to_time);
        add_cast(g, json, jsonb, E, json_to_jsonb);
        add_cast(g, jsonb, json, E, nullptr);
        register_json(g);
        register_arrays(g);
        register_text(g);
        register_time(g);
        register_catalog(g);
        register_numfmt(g);
        register_math(g);
        register_types(g);
        register_ranges(g);
        register_geo(g);
        vec::register_functions(g);
        register_mysql(g);
        register_estimators(g);
        fn::alias_operator_functions(g);
        return x;
    }();
    return *r;
}

bool is_string(type_oid t)
{
    return t == types::text || t == types::varchar || t == types::bpchar || t == types::name || t == types::char_ ||
           ci_text(t);
}

bool polymorphic(type_oid t)
{
    return t == types::anyelement || t == types::anyarray || t == types::anynonarray || t == types::anyenum ||
           t == types::any || t == types::anycompatible || t == types::anycompatiblearray ||
           t == types::anycompatiblenonarray || t == types::anyrange || t == types::anymultirange;
}

bool compatible_family(type_oid t)
{
    return t == types::anycompatible || t == types::anycompatiblearray || t == types::anycompatiblenonarray;
}

}   // namespace

// ── casts ───────────────────────────────────────────────────────────────────

const cast_info* find_cast(type_oid from, type_oid to)
{
    registry& r = reg();
    for (const cast_info& c : r.casts)
        if (c.from == from && c.to == to)
            return &c;
    // I/O conversion: anything to a string type when asked (assignment), a string type to anything explicitly, as
    // Postgres' automatic I/O casts; unknown literals to anything implicitly.
    static std::mutex m;
    static std::deque<cast_info> io;
    const type_info* tf = type_of(from);
    const type_info* tt = type_of(to);
    if (!tf || !tt || from == to)
        return nullptr;
    cast_context ctx;
    cast_info::method how = cast_info::method::io;
    // A composite type is a record, and its array a record[], as Postgres' IsBinaryCoercible takes them.
    if ((to == types::record && tf->cat == category::composite) ||
        (to == 2287 && tf->cat == category::array && is_row_type(tf->element) && tf->element != types::record))
    {
        ctx = cast_context::implicit;
        how = cast_info::method::binary;
    }
    else if (from == types::unknown)
        ctx = cast_context::implicit;
    else if (is_string(to))
        ctx = cast_context::assignment;
    else if (is_string(from))
        ctx = cast_context::explicit_;
    else if (tf->cat == category::array && tt->cat == category::array)
    {
        // An array becomes another where its element does, in the element cast's context.
        const cast_info* el = find_cast(tf->element, tt->element);
        if (!el && !(tf->element == tt->element))
            return nullptr;
        ctx = el ? el->context : cast_context::implicit;
    }
    else
        return nullptr;
    std::lock_guard<std::mutex> g(m);
    for (const cast_info& c : io)
        if (c.from == from && c.to == to)
            return &c;
    io.push_back(cast_info{from, to, ctx, how, nullptr});
    return &io.back();
}

bool can_coerce(type_oid from, type_oid to, cast_context context)
{
    if (from == to || to == types::any)
        return true;
    if (from == types::unknown)
        return true;
    const cast_info* c = find_cast(from, to);
    return c && static_cast<uint8_t>(c->context) <= static_cast<uint8_t>(context);
}

namespace
{
const char* type_name_of(type_oid t);
}

bool common_type(std::span<const type_oid> inputs, std::string_view context, type_oid& out, db_error& e)
{
    type_oid p = 0;
    for (const type_oid t : inputs)
    {
        if (t == types::unknown)
            continue;
        if (!p)
        {
            p = t;
            continue;
        }
        if (t == p)
            continue;
        const type_info *pi = type_of(p), *ti = type_of(t);
        const category pc = pi ? pi->cat : category::user, tc = ti ? ti->cat : category::user;
        if (pc != tc)
        {
            e = db_error{"42804", std::string(context) + " types " + type_name_of(p) + " and " + type_name_of(t) +
                                      " cannot be matched"};
            return false;
        }
        if (!(pi && pi->preferred) && can_coerce(p, t, cast_context::implicit) && !can_coerce(t, p, cast_context::implicit))
            p = t;
    }
    if (!p)
        p = types::text;
    for (const type_oid t : inputs)
        if (!can_coerce(t, p, cast_context::implicit))
        {
            e = db_error{"42846", std::string(context) + " could not convert type " + type_name_of(t) + " to " + type_name_of(p)};
            return false;
        }
    out = p;
    return true;
}

// ── resolution ──────────────────────────────────────────────────────────────

namespace
{

struct candidate
{
    const func_info* f;
    std::vector<type_oid> decl;   // the declared argument types, a variadic one repeated
    std::vector<type_oid> want;   // the same with polymorphic ones made concrete
    type_oid result;
};

bool preferred(type_oid t)
{
    const type_info* i = type_of(t);
    return i && i->preferred;
}

category category_of(type_oid t)
{
    const type_info* i = type_of(t);
    return i ? i->cat : category::pseudo;
}

// Polymorphic arguments must agree on one element type; false when they do not.
bool concrete(const func_info& f, std::span<const type_oid> args, std::vector<type_oid>& decl,
              std::vector<type_oid>& want, type_oid& result)
{
    type_oid elem = 0;
    type_oid rng = 0;   // the range type anyrange and anymultirange stand for
    want.clear();
    decl.clear();
    for (size_t i = 0; i < args.size(); ++i)
    {
        const type_oid p = f.variadic && i >= f.args.size() - 1 ? f.args.back() : f.args[i];
        want.push_back(p);
        decl.push_back(p);
        if (!polymorphic(p) || p == types::any || compatible_family(p) || args[i] == types::unknown)
            continue;
        type_oid e = args[i];
        if (p == types::anyrange || p == types::anymultirange)
        {
            const range_shape* rs = range_of(args[i]);
            if (!rs || (p == types::anyrange ? rs->oid : rs->multirange) != args[i] || (rng && rng != rs->oid))
                return false;
            rng = rs->oid;
            e = rs->subtype;
        }
        if (p == types::anyarray)
        {
            const type_info* ti = type_of(args[i]);
            if (!ti || ti->cat != category::array)
                return false;
            e = ti->element;
        }
        if (p == types::anynonarray)
        {
            const type_info* ti = type_of(args[i]);
            if (ti && ti->cat == category::array)
                return false;
        }
        if (p == types::anyenum)
        {
            const type_info* ti = type_of(args[i]);
            if (!ti || ti->cat != category::enumeration)
                return false;
        }
        if (elem && elem != e)
            return false;
        elem = e;
    }
    // The anycompatible family: one common type of its arguments (array ones by their element), as select_common_type
    // picks it, which each then is cast to.
    type_oid compat = 0;
    {
        std::vector<type_oid> ins;
        bool any_compat = false;
        for (size_t i = 0; i < args.size(); ++i)
        {
            if (!compatible_family(decl[i]))
                continue;
            any_compat = true;
            if (args[i] == types::unknown)
                continue;
            const type_info* ti = type_of(args[i]);
            const bool is_array = ti && ti->cat == category::array;
            if (decl[i] == types::anycompatiblearray)
            {
                if (!is_array)
                    return false;
                ins.push_back(ti->element);
            }
            else
            {
                if (decl[i] == types::anycompatiblenonarray && is_array)
                    return false;
                ins.push_back(args[i]);
            }
        }
        if (any_compat)
        {
            db_error ignored;
            if (ins.empty())
                compat = types::text;
            else if (!common_type(ins, "", compat, ignored))
                return false;
        }
    }
    for (size_t i = 0; i < want.size(); ++i)
        if (compatible_family(want[i]))
        {
            want[i] = want[i] == types::anycompatiblearray ? (type_of(compat) ? type_of(compat)->array : 0) : compat;
            if (!want[i])
                return false;
        }
    // Unknown literals among the polymorphic arguments become text, as Postgres resolves them when nothing else fixes
    // the type.
    if (!elem)
        elem = types::text;
    const range_shape* rs = rng ? range_of(rng) : nullptr;
    for (size_t i = 0; i < want.size(); ++i)
    {
        if (want[i] == types::anyrange || want[i] == types::anymultirange)
        {
            // Nothing else fixes a range type: an unknown literal alone has none.
            if (!rs)
                return false;
            want[i] = want[i] == types::anyrange ? rs->oid : rs->multirange;
            continue;
        }
        if (want[i] == types::anyelement || want[i] == types::anynonarray || want[i] == types::anyenum)
            want[i] = elem;
        else if (want[i] == types::anyarray)
        {
            // An element with no array type (an array itself) has no anyarray.
            want[i] = type_of(elem) ? type_of(elem)->array : 0;
            if (!want[i])
                return false;
        }
        else if (want[i] == types::any)
            want[i] = args[i] == types::unknown ? types::text : args[i];
    }
    if ((f.result == types::anyrange || f.result == types::anymultirange) && !rs)
        return false;
    result = f.result == types::anyrange        ? rs->oid
           : f.result == types::anymultirange ? rs->multirange
           : f.result == types::anyelement || f.result == types::anynonarray || f.result == types::anyenum ? elem
           : f.result == types::anyarray ? (type_of(elem) ? type_of(elem)->array : 0)
           : f.result == types::anycompatible || f.result == types::anycompatiblenonarray ? compat
           : f.result == types::anycompatiblearray ? (type_of(compat) ? type_of(compat)->array : 0) : f.result;
    return true;
}

const char* type_name_of(type_oid t) { return message_type_name(t); }

std::string signature(std::string_view name, std::span<const type_oid> args, bool op, type_oid left)
{
    std::string s;
    if (op)
    {
        s = "operator does not exist: ";
        if (left)
            s += std::string(type_name_of(left)) + " ";
        s += std::string(name) + " " + type_name_of(args.back());
        return s;
    }
    s = "function " + std::string(name) + "(";
    for (size_t i = 0; i < args.size(); ++i)
        s += (i ? ", " : "") + std::string(type_name_of(args[i]));
    return s + ") does not exist";
}

// Postgres' func_select_candidate over the candidates that take the arguments by implicit casts.
bool choose(std::vector<candidate>& ok, std::span<const type_oid> args, candidate& out)
{
    if (ok.empty())
        return false;
    if (ok.size() == 1)
        return out = ok[0], true;
    const auto keep_most = [&](auto score) {
        int best = -1;
        for (const candidate& c : ok)
            best = std::max(best, score(c));
        std::erase_if(ok, [&](const candidate& c) { return score(c) != best; });
    };
    const auto unknown = [&](size_t i) { return args[i] == types::unknown; };
    // The most exact matches of the known arguments; then the most that are exact or the preferred type of their
    // argument's category.
    keep_most([&](const candidate& c) {
        int n = 0;
        for (size_t i = 0; i < args.size(); ++i)
            n += !unknown(i) && args[i] == c.decl[i];
        return n;
    });
    if (ok.size() == 1)
        return out = ok[0], true;
    keep_most([&](const candidate& c) {
        int n = 0;
        for (size_t i = 0; i < args.size(); ++i)
            n += !unknown(i) && (args[i] == c.decl[i] ||
                                 (preferred(c.decl[i]) && category_of(c.decl[i]) == category_of(args[i])));
        return n;
    });
    if (ok.size() == 1)
        return out = ok[0], true;
    if (std::none_of(args.begin(), args.end(), [](type_oid t) { return t == types::unknown; }))
        return false;
    // Unknown literals: the string category where a candidate takes it there, else the one category all take; the
    // preferred type of it where one does.  A conflict skips this step.
    std::vector<category> slot(args.size(), category::unknown);
    std::vector<bool> slot_pref(args.size(), false);
    bool resolved_unknowns = false;
    for (size_t i = 0; i < args.size(); ++i)
    {
        if (!unknown(i))
            continue;
        resolved_unknowns = true;
        bool first = true, conflict = false;
        for (const candidate& c : ok)
        {
            const category cat = category_of(c.decl[i]);
            const bool pref = preferred(c.decl[i]);
            if (first)
                slot[i] = cat, slot_pref[i] = pref, first = false;
            else if (cat == slot[i])
                slot_pref[i] = slot_pref[i] || pref;
            else if (cat == category::string)
                slot[i] = cat, slot_pref[i] = pref;
            else
                conflict = true;
        }
        if (conflict && slot[i] != category::string)
        {
            resolved_unknowns = false;
            break;
        }
    }
    if (resolved_unknowns)
    {
        std::vector<candidate> k;
        for (const candidate& c : ok)
        {
            bool keep = true;
            for (size_t i = 0; i < args.size() && keep; ++i)
                if (unknown(i))
                    keep = category_of(c.decl[i]) == slot[i] && (!slot_pref[i] || preferred(c.decl[i]));
            if (keep)
                k.push_back(c);
        }
        if (!k.empty())
            ok = std::move(k);
        if (ok.size() == 1)
            return out = ok[0], true;
    }
    // Unknown and known arguments where the known ones share a type: the unknowns are taken to be of it.
    type_oid known = 0;
    for (size_t i = 0; i < args.size(); ++i)
    {
        if (unknown(i))
            continue;
        if (known && known != args[i])
            return false;
        known = args[i];
    }
    if (!known)
        return false;
    const candidate* only = nullptr;
    for (const candidate& c : ok)
    {
        std::vector<type_oid> as(args.size(), known), decl, want;
        type_oid result = 0;
        if (!concrete(*c.f, as, decl, want, result))
            continue;
        bool fits = true;
        for (size_t i = 0; i < args.size() && fits; ++i)
            fits = can_coerce(known, want[i], cast_context::implicit);
        if (!fits)
            continue;
        if (only)
            return false;
        only = &c;
    }
    if (!only)
        return false;
    out = *only;
    std::vector<type_oid> as(args.size(), known);
    concrete(*out.f, as, out.decl, out.want, out.result);
    return true;
}

bool finish(const candidate& c, std::span<const type_oid> args, resolved& out)
{
    out.func = c.f;
    out.casts.clear();
    out.args = c.want;
    for (size_t i = 0; i < args.size(); ++i)
    {
        // text || anynonarray takes the other operand in its text form.
        if (c.decl[i] == types::anynonarray && c.f->name == "||")
            out.args[i] = types::text;
        out.casts.push_back(args[i] == out.args[i] || args[i] == types::unknown ? nullptr : find_cast(args[i], out.args[i]));
    }
    out.result = type_ref{c.result, -1};
    return true;
}

// The candidates that take the arguments by implicit casts (func_match_argtypes).
std::vector<candidate> coercible(const std::vector<candidate>& cs, std::span<const type_oid> args)
{
    std::vector<candidate> ok;
    for (const candidate& c : cs)
    {
        bool fits = true;
        for (size_t i = 0; i < args.size() && fits; ++i)
            fits = can_coerce(args[i], c.want[i], cast_context::implicit);
        if (fits)
            ok.push_back(c);
    }
    return ok;
}

}   // namespace

bool resolve_function(std::string_view name, std::span<const type_oid> args, resolved& out, db_error& e)
{
    registry& r = reg();
    const auto it = r.by_name.find(name);
    std::vector<candidate> cs;
    if (it != r.by_name.end())
        for (const func_info* f : it->second)
        {
            const bool arity = f->variadic ? !args.empty() && args.size() >= f->args.size() : f->args.size() == args.size();
            if (!arity)
                continue;
            candidate c{f, {}, {}, 0};
            if (!concrete(*f, args, c.decl, c.want, c.result))
                continue;
            cs.push_back(std::move(c));
        }
    // An exact match first.
    for (const candidate& c : cs)
        if (std::equal(args.begin(), args.end(), c.decl.begin(), c.decl.end()))
            return finish(c, args, out);
    std::vector<candidate> ok = coercible(cs, args);
    candidate pick;
    if (choose(ok, args, pick))
        return finish(pick, args, out);
    std::string m = signature(name, args, false, 0);
    if (ok.empty())
    {
        e = err("42883", std::move(m));
        return false;
    }
    m.resize(m.size() - std::string_view(" does not exist").size());
    e = err("42725", m + " is not unique");
    return false;
}

namespace
{
// An operator of built-in operand types by its name packed into 8 bytes and the two OIDs.
struct op_key
{
    uint64_t name;
    type_oid left, right;
    bool operator==(const op_key&) const = default;
};
struct op_key_hash
{
    size_t operator()(const op_key& k) const noexcept
    {
        return std::hash<uint64_t>{}(k.name * 0x9E3779B97F4A7C15ull ^ (uint64_t{k.left} << 32 | k.right));
    }
};
}   // namespace

static bool resolve_operator_uncached(std::string_view name, type_oid left, type_oid right, resolved& out,
                                      db_error& e);

bool resolve_operator(std::string_view name, type_oid left, type_oid right, resolved& out, db_error& e)
{
    // Built-in operand types resolve alike in every database from the registry built once, so the answer is kept,
    // as Postgres keeps it in its operator cache; the scan of every operator ran once per operator of each statement.
    if (name.size() > 8 || left >= 8192 || right >= 8192)
        return resolve_operator_uncached(name, left, right, out, e);
    op_key k{0, left, right};
    std::memcpy(&k.name, name.data(), name.size());
    thread_local std::unordered_map<op_key, resolved, op_key_hash> known;
    if (const auto it = known.find(k); it != known.end())
    {
        out = it->second;
        return true;
    }
    if (!resolve_operator_uncached(name, left, right, out, e))
        return false;
    known.emplace(k, out);
    return true;
}

static bool resolve_operator_uncached(std::string_view name, type_oid left, type_oid right, resolved& out,
                                      db_error& e)
{
    registry& r = reg();
    std::vector<type_oid> args;
    if (left)
        args.push_back(left);
    args.push_back(right);
    std::vector<candidate> cs;
    for (const operator_info& op : r.ops)
    {
        if (op.name != name || (op.left == 0) != (left == 0))
            continue;
        const func_info* f = r.by_oid.at(op.func);
        candidate c{f, {}, {}, 0};
        if (!concrete(*f, args, c.decl, c.want, c.result))
            continue;
        cs.push_back(std::move(c));
    }
    // One unknown operand of a binary operator: first as the other's type (Postgres' step 2a).
    if (left && (left == types::unknown) != (right == types::unknown))
    {
        const type_oid known = left == types::unknown ? right : left;
        for (const candidate& c : cs)
            if (c.decl[0] == known && c.decl[1] == known)
                return finish(c, args, out);
        // A polymorphic pair that the known operand makes (known, known): range @> '[2,3)' is range @> range.
        for (const candidate& c : cs)
            if (polymorphic(c.decl[0]) && polymorphic(c.decl[1]) && c.want.size() == 2 && c.want[0] == known &&
                c.want[1] == known)
                return finish(c, args, out);
    }
    for (const candidate& c : cs)
        if (c.decl == args)
            return finish(c, args, out);
    std::vector<candidate> ok = coercible(cs, args);
    candidate pick;
    if (choose(ok, args, pick))
        return finish(pick, args, out);
    e = err("42883", signature(name, args, true, left));
    // Postgres 19's DETAIL and HINT (oper_lookup_failure_details).
    if (!ok.empty())
    {
        e.sqlstate = "42725";
        e.message = "operator is not unique: " + (left ? std::string(type_name_of(left)) + " " : std::string()) +
                    std::string(name) + " " + type_name_of(right);
        e.detail = "Could not choose a best candidate operator.";
        e.hint = "You might need to add explicit type casts.";
    }
    else if (std::none_of(r.ops.begin(), r.ops.end(),
                          [&](const operator_info& op) { return op.name == name && (op.left == 0) == (left == 0); }))
        e.detail = "There is no operator of that name.";
    else
    {
        e.detail = left ? "No operator of that name accepts the given argument types."
                        : "No operator of that name accepts the given argument type.";
        e.hint = left ? "You might need to add explicit type casts." : "You might need to add an explicit type cast.";
    }
    return false;
}

const func_info* function_of(uint32_t oid)
{
    registry& r = reg();
    const auto it = r.by_oid.find(oid);
    return it == r.by_oid.end() ? nullptr : it->second;
}

std::span<const func_info> functions()
{
    // A view of the registry's deque as one span is not possible; the copy is made once.
    static std::vector<func_info> all = [] {
        registry& r = reg();
        return std::vector<func_info>(r.funcs.begin(), r.funcs.end());
    }();
    return all;
}

std::span<const operator_info> operators() { return reg().ops; }

std::span<const cast_info> casts() { return reg().casts; }

namespace
{
constexpr pg_operator_row pg_operator_rows[] = {
#include "db_pg_operators.inc"
};
constexpr pg_cast_row pg_cast_rows[] = {
#include "db_pg_casts.inc"
};
}   // namespace

const pg_operator_row* pg_operator_of(std::string_view name, type_oid left, type_oid right)
{
    const auto key = [](const pg_operator_row& r) { return std::tuple(r.name, r.left, r.right); };
    const auto want = std::tuple(name, left, right);
    const auto it = std::lower_bound(std::begin(pg_operator_rows), std::end(pg_operator_rows), want,
                                     [&](const pg_operator_row& r, const auto& w) { return key(r) < w; });
    return it != std::end(pg_operator_rows) && key(*it) == want ? it : nullptr;
}

const pg_cast_row* pg_cast_of(type_oid source, type_oid target)
{
    const auto want = std::pair(source, target);
    const auto it = std::lower_bound(std::begin(pg_cast_rows), std::end(pg_cast_rows), want,
                                     [](const pg_cast_row& r, const auto& w) { return std::pair(r.source, r.target) < w; });
    return it != std::end(pg_cast_rows) && std::pair(it->source, it->target) == want ? it : nullptr;
}

}   // namespace socketley::sql::db
