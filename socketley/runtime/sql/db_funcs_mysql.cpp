// MySQL's own functions and arithmetic for the MySQL front (plan sqldb_P61 9.x), under socketley_my_* names the
// dialect's translation calls, so a Postgres session never sees them under MySQL's names.
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>

#include <arpa/inet.h>
#include <strings.h>

#include "../../shared/util/unicode.h"
#include "db_funcs_registry.h"
#include "db_json.h"
#include "db_numeric.h"
#include "db_uca900.h"

namespace socketley::sql::db::fn
{

namespace
{

using types::any;
using types::bpchar;
using types::bytea;
using types::citext;
using types::date;
using types::float4;
using types::float8;
using types::int2;
using types::int4;
using types::int8;
using types::interval;
using types::jsonb;
using types::text;
using types::text_ai_ci;
using types::timestamp;
using types::timestamptz;
using types::unknown;
using types::varchar;

// MySQL's division keeps whole words of nine digits: the scale its decimal_div gives a / b of these scales.
int32_t my_div_digits(int32_t s1, int32_t s2)
{
    const auto up = [](int32_t x) { return (x + 8) / 9 * 9; };
    const int32_t f1 = up(s1), f2 = up(s2);
    const int32_t incr = std::max(0, 4 - (f1 - s1) - (f2 - s2));
    return std::min(up(f1 + f2 + incr), 72);
}

db_error by_zero() { return err("22012", "division by zero"); }

// a / b for two DECIMALs: truncated to MySQL's digits, NULL (or with STRICT 22012) for a zero divisor.
template <bool STRICT>
ROW_FN(my_div_num)
{
    UNUSED_ROW;
    const numeric& x = *a[0].num;
    const numeric& y = *a[1].num;
    if (y.zero())
    {
        if (STRICT)
            return e = by_zero(), false;
        return on = true, true;
    }
    numeric q;
    if (!numeric::div_trunc(x, y, my_div_digits(x.scale(), y.scale()), q))
        return e = by_zero(), false;
    o.num = cx.out->own(std::move(q));
    return true;
}

template <bool STRICT>
ROW_FN(my_div_float)
{
    UNUSED_ROW;
    if (a[1].f64 == 0.0)
    {
        if (STRICT)
            return e = by_zero(), false;
        return on = true, true;
    }
    o.f64 = a[0].f64 / a[1].f64;
    return true;
}

// a DIV b: the DECIMAL quotient truncated to a BIGINT.
template <bool STRICT>
ROW_FN(my_div_whole)
{
    UNUSED_ROW;
    const numeric& x = *a[0].num;
    const numeric& y = *a[1].num;
    if (y.zero())
    {
        if (STRICT)
            return e = by_zero(), false;
        return on = true, true;
    }
    numeric q;
    if (!numeric::div_trunc(x, y, 0, q) || !q.to_int64(o.i64))
        return e = err("22003", "BIGINT value is out of range"), false;
    return true;
}

template <bool STRICT>
ROW_FN(my_mod_num)
{
    UNUSED_ROW;
    const numeric& y = *a[1].num;
    if (y.zero())
    {
        if (STRICT)
            return e = by_zero(), false;
        return on = true, true;
    }
    numeric r;
    if (!numeric::mod(*a[0].num, y, r))
        return e = by_zero(), false;
    o.num = cx.out->own(std::move(r));
    return true;
}

template <bool STRICT>
ROW_FN(my_mod_int)
{
    UNUSED_ROW;
    if (a[1].i64 == 0)
    {
        if (STRICT)
            return e = by_zero(), false;
        return on = true, true;
    }
    o.i64 = a[1].i64 == -1 ? 0 : a[0].i64 % a[1].i64;
    return true;
}

template <bool STRICT>
ROW_FN(my_mod_float)
{
    UNUSED_ROW;
    if (a[1].f64 == 0.0)
    {
        if (STRICT)
            return e = by_zero(), false;
        return on = true, true;
    }
    o.f64 = std::fmod(a[0].f64, a[1].f64);
    return true;
}

// The mark the dialect puts on DIV's divisor, which the binder takes off again; never run.
ROW_FN(my_div_mark)
{
    UNUSED_ROW;
    (void)o;
    e = err("42883", "socketley_my_div_int is the dialect's mark for DIV");
    return false;
}

// CAST(x AS SIGNED|UNSIGNED): the 64 bits MySQL makes of a value, read as signed or as unsigned.
uint64_t my_bits_of_text(std::string_view s)
{
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
        ++i;
    bool neg = false;
    if (i < s.size() && (s[i] == '-' || s[i] == '+'))
        neg = s[i++] == '-';
    uint64_t v = 0;
    bool over = false;
    for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; ++i)
        over = over || __builtin_mul_overflow(v, 10u, &v) || __builtin_add_overflow(v, static_cast<uint64_t>(s[i] - '0'), &v);
    // A negative text clamps at BIGINT's least, a positive one at BIGINT UNSIGNED's most.
    if (neg)
        return over || v > (uint64_t{1} << 63) ? uint64_t{1} << 63 : ~v + 1;
    return over ? ~uint64_t{0} : v;
}

uint64_t my_bits_of_double(double d)
{
    const double r = std::nearbyint(d);
    if (std::isnan(r))
        return 0;
    if (r >= 18446744073709551616.0)
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (r >= 9223372036854775808.0)
        return static_cast<uint64_t>(r);
    if (r < -9223372036854775808.0)
        return uint64_t{1} << 63;
    return static_cast<uint64_t>(static_cast<int64_t>(r));
}

template <bool UNSIGNED>
uint64_t my_bits_of_numeric(const numeric& x)
{
    int64_t v = 0;
    if (x.to_int64(v))
        return static_cast<uint64_t>(v);
    if (x.negative())
        return uint64_t{1} << 63;
    if (!UNSIGNED)
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    // Past BIGINT: BIGINT UNSIGNED's range, then its most.
    uint64_t u = 0;
    const std::string t = x.round(0).text();
    for (const char c : t)
        if (c >= '0' && c <= '9' && (__builtin_mul_overflow(u, 10u, &u) || __builtin_add_overflow(u, static_cast<uint64_t>(c - '0'), &u)))
            return ~uint64_t{0};
    return u;
}

int64_t my_ymd(int64_t days)
{
    const dt::ymd d = dt::ymd_of(days);
    return d.y * 10000 + d.m * 100 + d.d;
}

// A timestamp's days and its microseconds into the day.
void my_split(int64_t ts, int64_t& days, int64_t& us)
{
    days = ts / dt::usecs_per_day;
    us = ts % dt::usecs_per_day;
    if (us < 0)
    {
        us += dt::usecs_per_day;
        --days;
    }
}

template <bool UNSIGNED>
bool my_bits_out(eval_context& cx, uint64_t v, datum& o)
{
    if (!UNSIGNED)
    {
        o.i64 = static_cast<int64_t>(v);
        return true;
    }
    numeric n;
    numeric::parse(std::to_string(v), n);
    o.num = cx.out->own(std::move(n));
    return true;
}

// K: 0 text, 1 int8, 2 numeric, 3 float8, 4 date, 5 timestamp.
template <bool UNSIGNED, int K>
ROW_FN(my_integer_fn)
{
    UNUSED_ROW;
    uint64_t v = 0;
    if constexpr (K == 0)
        v = my_bits_of_text(sv(a[0]));
    else if constexpr (K == 1)
        v = static_cast<uint64_t>(a[0].i64);
    else if constexpr (K == 2)
        v = my_bits_of_numeric<UNSIGNED>(*a[0].num);
    else if constexpr (K == 3)
        v = my_bits_of_double(a[0].f64);
    else if constexpr (K == 4)
        v = static_cast<uint64_t>(my_ymd(a[0].i32));
    else
    {
        int64_t days = 0, us = 0;
        my_split(a[0].i64, days, us);
        const int64_t s = us / dt::usecs_per_sec;
        v = static_cast<uint64_t>(my_ymd(days) * 1000000 + s / 3600 * 10000 + s / 60 % 60 * 100 + s % 60);
    }
    return my_bits_out<UNSIGNED>(cx, v, o);
}


// ── strings ─────────────────────────────────────────────────────────────────

type_oid arg_type(const eval_context& cx, size_t i) { return i < cx.types.size() ? cx.types[i] : text; }

// An argument as MySQL's string of it: a text's characters, a bytea's bytes, any other value's text.
std::string my_str(eval_context& cx, size_t i, const datum& d)
{
    const type_oid t = arg_type(cx, i);
    if (t == bytea || t == text || t == varchar || t == unknown || t == bpchar || t == text_ai_ci || t == citext)
        return std::string(sv(d));
    std::string s;
    to_text(type_ref{t, -1}, d, s, &session_zone(cx));
    return s;
}

bool my_is_int(type_oid t) { return t == int2 || t == int4 || t == int8; }

int64_t my_int_of(eval_context& cx, size_t i, const datum& d)
{
    switch (arg_type(cx, i))
    {
    case int2: return d.i16;
    case int4: return d.i32;
    case int8: return d.i64;
    case types::numeric: return static_cast<int64_t>(my_bits_of_numeric<false>(*d.num));
    case float4:
    case float8: return static_cast<int64_t>(my_bits_of_double(d.f64));
    default: return static_cast<int64_t>(my_bits_of_text(my_str(cx, i, d)));
    }
}

// ELT(n, s1, s2 ...): the n-th string, NULL past them.
ROW_FN(my_elt_fn)
{
    UNUSED_ROW;
    if (n[0] || a[0].i64 < 1 || static_cast<size_t>(a[0].i64) >= a.size() || n[static_cast<size_t>(a[0].i64)])
        return on = true, true;
    const size_t k = static_cast<size_t>(a[0].i64);
    o = bytes_out(cx, my_str(cx, k, a[k]));
    return true;
}

// MAKE_SET(bits, s1, s2 ...): the strings whose bits are set, NULLs skipped, joined by commas.
ROW_FN(my_make_set_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    const uint64_t bits = static_cast<uint64_t>(a[0].i64);
    std::string r;
    bool first = true;
    for (size_t k = 1; k < a.size() && k <= 64; ++k)
        if ((bits >> (k - 1)) & 1 && !n[k])
        {
            if (!first)
                r += ',';
            first = false;
            r += my_str(cx, k, a[k]);
        }
    o = bytes_out(cx, std::move(r));
    return true;
}

// EXPORT_SET(bits, on, off [, sep [, count]]).
ROW_FN(my_export_set_fn)
{
    UNUSED_ROW;
    const uint64_t bits = static_cast<uint64_t>(a[0].i64);
    const std::string_view sep = a.size() > 3 ? sv(a[3]) : std::string_view(",");
    int64_t count = a.size() > 4 ? a[4].i64 : 64;
    if (count < 0 || count > 64)
        count = 64;
    std::string r;
    for (int64_t k = 0; k < count; ++k)
    {
        if (k)
            r += sep;
        r += (bits >> k) & 1 ? sv(a[1]) : sv(a[2]);
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

// INSERT(s, pos, len, new): the characters from pos (from 1) on len of them replaced; s itself for a pos outside it.
ROW_FN(my_insert_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    const int64_t len = static_cast<int64_t>(chars(s)), pos = a[1].i64;
    if (pos < 1 || pos > len)
    {
        o = a[0];
        return true;
    }
    const size_t from = offset_of(s, pos - 1);
    const size_t to = a[2].i64 < 0 || a[2].i64 > len ? s.size() : offset_of(s, pos - 1 + a[2].i64);
    std::string r(s.substr(0, from));
    r += sv(a[3]);
    r += s.substr(std::max(from, to));
    o = bytes_out(cx, std::move(r));
    return true;
}

// QUOTE(s): a quoted literal with \, ', NUL and ^Z escaped; the word NULL for NULL.
ROW_FN(my_quote_fn)
{
    UNUSED_ROW;
    if (n[0])
    {
        o = bytes_out(cx, "NULL");
        return true;
    }
    std::string r = "'";
    for (const char c : sv(a[0]))
        switch (c)
        {
        case '\\': r += "\\\\"; break;
        case '\'': r += "\\'"; break;
        case '\0': r += "\\0"; break;
        case '\032': r += "\\Z"; break;
        default: r += c;
        }
    r += '\'';
    o = bytes_out(cx, std::move(r));
    return true;
}

// SOUNDEX(s) as MySQL's: the first letter, then the codes of the rest without repeats, at least four characters.
ROW_FN(my_soundex_fn)
{
    UNUSED_ROW;
    static constexpr char codes[] = "01230120022455012623010202";
    std::string r;
    char last = 0;
    for (const char ch : sv(a[0]))
    {
        const char c = static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch);
        if (c < 'A' || c > 'Z')
            continue;
        const char code = codes[c - 'A'];
        if (r.empty())
        {
            r += c;
            last = code;
            continue;
        }
        // A vowel, H or W writes nothing and leaves the last code standing, as MySQL's SOUNDEX does.
        if (code != '0' && code != last)
        {
            r += code;
            last = code;
        }
    }
    if (!r.empty() && r.size() < 4)
        r.append(4 - r.size(), '0');
    o = bytes_out(cx, std::move(r));
    return true;
}

// ORD(s): the first character's bytes as one number.
ROW_FN(my_ord_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    int64_t v = 0;
    const size_t k = s.empty() ? 0 : std::min(char_len(static_cast<unsigned char>(s[0])), s.size());
    for (size_t i = 0; i < k; ++i)
        v = v * 256 + static_cast<unsigned char>(s[i]);
    o.i64 = v;
    return true;
}

constexpr char hex_digits[] = "0123456789ABCDEF";

// HEX(x): a number's 64 bits in hex, a string's bytes.
ROW_FN(my_hex_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    std::string r;
    if (my_is_int(t) || t == types::numeric || t == float4 || t == float8)
    {
        uint64_t v = static_cast<uint64_t>(my_int_of(cx, 0, a[0]));
        if (t == types::numeric)
            v = my_bits_of_numeric<true>(*a[0].num);
        char buf[24];
        std::snprintf(buf, sizeof buf, "%llX", static_cast<unsigned long long>(v));
        r = buf;
    }
    else
        for (const unsigned char c : my_str(cx, 0, a[0]))
        {
            r += hex_digits[c >> 4];
            r += hex_digits[c & 15];
        }
    o = bytes_out(cx, std::move(r));
    return true;
}

int my_nibble(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
}

// UNHEX(s): the bytes of its hex digits, NULL for any other character.
ROW_FN(my_unhex_fn)
{
    UNUSED_ROW;
    const std::string s = my_str(cx, 0, a[0]);
    std::string r;
    size_t i = 0;
    if (s.size() % 2)
    {
        const int v = my_nibble(s[0]);
        if (v < 0)
            return on = true, true;
        r += static_cast<char>(v);
        i = 1;
    }
    for (; i < s.size(); i += 2)
    {
        const int hi = my_nibble(s[i]), lo = my_nibble(s[i + 1]);
        if (hi < 0 || lo < 0)
            return on = true, true;
        r += static_cast<char>(hi << 4 | lo);
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

// CONV(n, from, to): n's digits in base |from| written in base |to|; a negative base reads or writes signed.
bool my_conv(std::string_view s, int64_t from, int64_t to, std::string& out)
{
    if (std::llabs(from) < 2 || std::llabs(from) > 36 || std::llabs(to) < 2 || std::llabs(to) > 36)
        return false;
    size_t i = 0;
    while (i < s.size() && s[i] == ' ')
        ++i;
    bool neg = false;
    if (i < s.size() && (s[i] == '-' || s[i] == '+'))
        neg = s[i++] == '-';
    const uint64_t base = static_cast<uint64_t>(std::llabs(from));
    uint64_t v = 0;
    bool over = false;
    for (; i < s.size(); ++i)
    {
        const char c = static_cast<char>(s[i] | 0x20);
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : 99;
        if (static_cast<uint64_t>(d) >= base)
            break;
        over = over || __builtin_mul_overflow(v, base, &v) || __builtin_add_overflow(v, static_cast<uint64_t>(d), &v);
    }
    if (over)
        v = from < 0 ? (neg ? uint64_t{1} << 63 : (uint64_t{1} << 63) - 1) : ~uint64_t{0};
    else if (from < 0 && !neg && v > (uint64_t{1} << 63) - 1)
        v = (uint64_t{1} << 63) - 1;
    if (neg)
        v = ~v + 1;
    bool minus = false;
    if (to < 0 && static_cast<int64_t>(v) < 0)
    {
        minus = true;
        v = ~v + 1;
    }
    const uint64_t ob = static_cast<uint64_t>(std::llabs(to));
    char buf[72];
    size_t k = sizeof buf;
    do
    {
        buf[--k] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[v % ob];
        v /= ob;
    } while (v);
    if (minus)
        buf[--k] = '-';
    out.assign(buf + k, sizeof buf - k);
    return true;
}

ROW_FN(my_conv_fn)
{
    UNUSED_ROW;
    std::string r;
    if (!my_conv(my_str(cx, 0, a[0]), a[1].i64, a[2].i64, r))
        return on = true, true;
    o = bytes_out(cx, std::move(r));
    return true;
}

// BIN(n) and OCT(n): CONV(n, 10, 2) and CONV(n, 10, 8).
template <int BASE>
ROW_FN(my_base_fn)
{
    UNUSED_ROW;
    std::string r;
    const type_oid t = arg_type(cx, 0);
    const std::string s = t == types::numeric || t == float4 || t == float8 ? std::to_string(my_int_of(cx, 0, a[0])) : my_str(cx, 0, a[0]);
    my_conv(s, 10, BASE, r);
    o = bytes_out(cx, std::move(r));
    return true;
}

// FORMAT(x, d): rounded to d digits, the whole part grouped by commas.
ROW_FN(my_format_fn)
{
    UNUSED_ROW;
    const int64_t d = std::clamp<int64_t>(a[1].i64, 0, 30);
    const type_oid t = arg_type(cx, 0);
    std::string s;
    if (t == float4 || t == float8)
    {
        char buf[400];
        std::snprintf(buf, sizeof buf, "%.*f", static_cast<int>(d), a[0].f64);
        s = buf;
    }
    else
    {
        numeric x;
        if (t == types::numeric)
            x = *a[0].num;
        else if (my_is_int(t))
            x = numeric::from_int(a[0].i64);
        else if (!numeric::parse(my_str(cx, 0, a[0]), x))
            x = numeric::from_double(std::strtod(my_str(cx, 0, a[0]).c_str(), nullptr));
        s = x.round(static_cast<int32_t>(d)).text();
    }
    const bool neg = !s.empty() && s[0] == '-';
    const size_t dot = s.find('.');
    const std::string whole = s.substr(neg ? 1 : 0, (dot == std::string::npos ? s.size() : dot) - (neg ? 1 : 0));
    std::string r = neg ? "-" : "";
    for (size_t i = 0; i < whole.size(); ++i)
    {
        if (i && (whole.size() - i) % 3 == 0)
            r += ',';
        r += whole[i];
    }
    if (dot != std::string::npos)
        r += s.substr(dot);
    o = bytes_out(cx, std::move(r));
    return true;
}

// LN, LOG, LOG2, LOG10: NULL for an argument the logarithm has no value at.
template <int BASE>   // 0 e, 2, 10, -1 LOG(b, x)
ROW_FN(my_log_fn)
{
    UNUSED_ROW;
    const double x = BASE < 0 ? a[1].f64 : a[0].f64;
    if (!(x > 0))
        return on = true, true;
    if constexpr (BASE < 0)
    {
        if (!(a[0].f64 > 0) || a[0].f64 == 1)
            return on = true, true;
        o.f64 = std::log(x) / std::log(a[0].f64);
    }
    else
        o.f64 = BASE == 0 ? std::log(x) : BASE == 2 ? std::log2(x) : std::log10(x);
    return true;
}

// ROUND(x, d) and TRUNCATE(x, d) of a DOUBLE: x scaled by 10^d, rint (half to even) or toward zero, scaled back; a
// scale past the double's range gives 0 for d < 0 and x itself for d > 0, as MySQL's.
double my_round_double(double v, int64_t d, bool truncate)
{
    const uint64_t ad = d < 0 ? 0 - static_cast<uint64_t>(d) : static_cast<uint64_t>(d);
    const double tmp = ad > 400 ? HUGE_VAL : std::pow(10.0, static_cast<double>(ad));
    const volatile double scaled = v * tmp;
    if (d < 0 && std::isinf(tmp))
        return 0.0;
    if (d >= 0 && std::isinf(scaled))
        return v;
    if (truncate)
        return v >= 0 ? (d < 0 ? std::floor(v / tmp) * tmp : std::floor(scaled) / tmp)
                      : (d < 0 ? std::ceil(v / tmp) * tmp : std::ceil(scaled) / tmp);
    return d < 0 ? std::rint(v / tmp) * tmp : std::rint(scaled) / tmp;
}

// ROUND and TRUNCATE with a second argument: a DOUBLE as above, a DECIMAL half away from zero, an integer to tens.
template <bool TRUNC, int KIND>   // 0 float8, 1 numeric, 2 int8, 3 int4
ROW_FN(my_round_fn)
{
    UNUSED_ROW;
    const int64_t d = a[1].i64;
    if constexpr (KIND == 0)
        o.f64 = my_round_double(a[0].f64, d, TRUNC);
    else if constexpr (KIND == 1)
    {
        const int dd = static_cast<int>(std::clamp<int64_t>(d, -16383, 16383));
        numeric r = TRUNC ? a[0].num->trunc(dd) : a[0].num->round(dd);
        if (r.overflows())
            return e = err("22003", "value overflows numeric format"), false;
        o.num = cx.out->own(std::move(r));
    }
    else
    {
        o.i64 = KIND == 3 ? a[0].i32 : a[0].i64;
        if (d >= 0)
            return true;
        if (d <= -19)
            return o.i64 = 0, true;
        __int128 p = 1;
        for (int64_t i = 0; i < -d; ++i)
            p *= 10;
        const __int128 v = o.i64;
        __int128 q = v / p;
        if (!TRUNC && (v % p) * 2 / p != 0)
            q += v < 0 ? -1 : 1;
        const __int128 r = q * p;
        if (r > INT64_MAX || r < INT64_MIN)
            return e = err("22003", "BIGINT value is out of range"), false;
        o.i64 = static_cast<int64_t>(r);
    }
    return true;
}

// A DOUBLE of fixed decimals as MySQL's text of it: that many digits after the point.
ROW_FN(my_fixed_text_fn)
{
    UNUSED_ROW;
    char buf[400];
    const int k = std::snprintf(buf, sizeof buf, "%.*f", std::clamp(a[1].i32, 0, 30), a[0].f64);
    if (k <= 0 || static_cast<size_t>(k) >= sizeof buf || !std::isfinite(a[0].f64))
        o = bytes_out(cx, mysql_float_text(a[0].f64, false));
    else
        o = bytes_out(cx, std::string(buf, static_cast<size_t>(k)));
    return true;
}

// WEIGHT_STRING: a string's utf8mb4_0900_ai_ci weights, a binary string's bytes, an integer's sort key; NULL for others.
bool my_when(eval_context& cx, size_t i, const datum& d, int64_t& ts);

// A temporal value as MySQL packs it (TIME_to_longlong_datetime_packed and _time_packed): its sort key.
int64_t my_packed_time(eval_context& cx, type_oid t, const datum& d)
{
    int64_t days = 0, us = d.i64;
    int64_t ymd_part = 0;
    if (t != types::time)
    {
        int64_t ts = 0;
        if (!my_when(cx, 0, d, ts))
            return 0;
        my_split(ts, days, us);
        const dt::ymd c = dt::ymd_of(days);
        ymd_part = ((c.y * 13 + c.m) << 5) | c.d;
    }
    const int64_t secs = us / dt::usecs_per_sec;
    const int64_t hms = ((secs / 3600) << 12) | (((secs / 60) % 60) << 6) | (secs % 60);
    return (((ymd_part << 17) | hms) << 24) + us % dt::usecs_per_sec;
}

ROW_FN(my_weight_string_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    const bool when = t == date || t == timestamp || t == timestamptz || t == types::time;
    if (my_is_int(t) || when)
    {
        const int64_t x = when ? my_packed_time(cx, t, a[0]) : my_int_of(cx, 0, a[0]);
        const auto v = static_cast<uint64_t>(x) ^ (uint64_t{1} << 63);
        std::string r(8, '\0');
        for (int i = 0; i < 8; ++i)
            r[static_cast<size_t>(i)] = static_cast<char>(v >> (56 - 8 * i));
        o = bytes_out(cx, r);
        return true;
    }
    if (t == bytea)
    {
        o = bytes_out(cx, std::string(sv(a[0])));
        return true;
    }
    if (!(t == text || t == varchar || t == unknown || t == bpchar || t == text_ai_ci || t == citext))
        return on = true, true;
    std::string_view s = sv(a[0]);
    // AS CHAR(n) weighs the first n characters, AS BINARY(n) gives the bytes cut or filled with zeros to n.
    if (a.size() == 3 && a[2].i32 == 1)
    {
        std::string r(s.substr(0, std::min<size_t>(s.size(), static_cast<size_t>(std::max(a[1].i32, 0)))));
        r.resize(static_cast<size_t>(std::max(a[1].i32, 0)), '\0');
        o = bytes_out(cx, std::move(r));
        return true;
    }
    if (a.size() == 3)
    {
        size_t at = 0;
        for (int32_t k = 0; k < a[1].i32 && at < s.size(); ++k)
            unicode::decode(s, at);
        s = s.substr(0, at);
    }
    std::string r;
    uca900_key(s, r);
    o = bytes_out(cx, r);
    return true;
}

// Two DOUBLEs of fixed decimals d compared as MySQL's compare_real_fixed: 0 within 5e-(d+1), else the sign.
ROW_FN(my_cmp_fixed_fn)
{
    UNUSED_ROW;
    const double x = a[0].f64, y = a[1].f64;
    const double precision = 5.0 / std::pow(10.0, static_cast<double>(a[2].i32 + 1));
    o.i32 = x == y || std::fabs(x - y) < precision ? 0 : x < y ? -1 : 1;
    return true;
}

constexpr char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// TO_BASE64(s): lines of 76 characters, as MySQL writes them.
ROW_FN(my_to_base64_fn)
{
    UNUSED_ROW;
    const std::string s = my_str(cx, 0, a[0]);
    std::string r;
    size_t line = 0;
    for (size_t i = 0; i < s.size(); i += 3)
    {
        if (line == 76)
        {
            r += '\n';
            line = 0;
        }
        const uint32_t v = static_cast<uint32_t>(static_cast<unsigned char>(s[i])) << 16 |
                           (i + 1 < s.size() ? static_cast<uint32_t>(static_cast<unsigned char>(s[i + 1])) << 8 : 0) |
                           (i + 2 < s.size() ? static_cast<unsigned char>(s[i + 2]) : 0);
        r += b64[v >> 18 & 63];
        r += b64[v >> 12 & 63];
        r += i + 1 < s.size() ? b64[v >> 6 & 63] : '=';
        r += i + 2 < s.size() ? b64[v & 63] : '=';
        line += 4;
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

ROW_FN(my_from_base64_fn)
{
    UNUSED_ROW;
    std::string r;
    uint32_t acc = 0;
    int bits = 0, pad = 0;
    for (const char c : sv(a[0]))
    {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
            continue;
        if (c == '=')
        {
            ++pad;
            continue;
        }
        const char* p = pad ? nullptr : std::strchr(b64, c);
        if (!p || !c)
            return on = true, true;
        acc = acc << 6 | static_cast<uint32_t>(p - b64);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            r += static_cast<char>(acc >> bits & 0xff);
        }
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

// INET_ATON(s) as MySQL's: a short form fills the bytes before the last part with zeros (127.1 is 127.0.0.1).
ROW_FN(my_inet_aton_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    uint64_t result = 0, part = 0;
    int dots = 0;
    char c = 0;
    if (s.empty())
        return on = true, true;
    for (const char ch : s)
    {
        c = ch;
        if (c >= '0' && c <= '9')
        {
            part = part * 10 + static_cast<uint64_t>(c - '0');
            if (part > 255)
                return on = true, true;
        }
        else if (c == '.')
        {
            if (dots == 3)
                return on = true, true;
            result = (result << 8) + part;
            ++dots;
            part = 0;
        }
        else
            return on = true, true;
    }
    if (c != '.')
    {
        if (dots == 1)
            result <<= 16;
        else if (dots == 2)
            result <<= 8;
        result = (result << 8) + part;
    }
    o.i64 = static_cast<int64_t>(result);
    return true;
}

ROW_FN(my_inet_ntoa_fn)
{
    UNUSED_ROW;
    const int64_t v = my_int_of(cx, 0, a[0]);
    if (v < 0 || v > 0xffffffffLL)
        return on = true, true;
    char buf[20];
    std::snprintf(buf, sizeof buf, "%lld.%lld.%lld.%lld", static_cast<long long>(v >> 24 & 255),
                  static_cast<long long>(v >> 16 & 255), static_cast<long long>(v >> 8 & 255), static_cast<long long>(v & 255));
    o = bytes_out(cx, buf);
    return true;
}

template <int FAMILY>
ROW_FN(my_is_ip_fn)
{
    UNUSED_ROW;
    const std::string s(sv(a[0]));
    unsigned char buf[16];
    o.i32 = inet_pton(FAMILY, s.c_str(), buf) == 1 ? 1 : 0;
    return true;
}

// UUID_TO_BIN(u [, swap]) and BIN_TO_UUID(b [, swap]): the 16 bytes, the time-low and time-high groups swapped.
bool my_uuid_bytes(std::string_view s, std::string& out)
{
    out.clear();
    std::string h;
    for (const char c : s)
        if (c != '-' && c != '{' && c != '}')
            h += c;
    if (h.size() != 32)
        return false;
    for (size_t i = 0; i < 32; i += 2)
    {
        const int hi = my_nibble(h[i]), lo = my_nibble(h[i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out += static_cast<char>(hi << 4 | lo);
    }
    return true;
}

ROW_FN(my_uuid_to_bin_fn)
{
    UNUSED_ROW;
    std::string b;
    if (!my_uuid_bytes(sv(a[0]), b))
        return e = err("22023", "Incorrect string value for function uuid_to_bin"), false;
    if (a.size() > 1 && !n[1] && a[1].i64)
        b = b.substr(6, 2) + b.substr(4, 2) + b.substr(0, 4) + b.substr(8);
    o = bytes_out(cx, std::move(b));
    return true;
}

ROW_FN(my_bin_to_uuid_fn)
{
    UNUSED_ROW;
    std::string b(sv(a[0]));
    if (b.size() != 16)
        return e = err("22023", "Incorrect string value for function bin_to_uuid"), false;
    if (a.size() > 1 && !n[1] && a[1].i64)
        b = b.substr(4, 4) + b.substr(2, 2) + b.substr(0, 2) + b.substr(8);
    std::string r;
    for (size_t i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            r += '-';
        r += "0123456789abcdef"[static_cast<unsigned char>(b[i]) >> 4];
        r += "0123456789abcdef"[static_cast<unsigned char>(b[i]) & 15];
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

ROW_FN(my_is_uuid_fn)
{
    UNUSED_ROW;
    std::string b;
    const std::string_view s = sv(a[0]);
    const bool form = s.size() == 32 || (s.size() == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-') ||
                      (s.size() == 38 && s.front() == '{' && s.back() == '}');
    o.i32 = form && my_uuid_bytes(s, b) ? 1 : 0;
    return true;
}

ROW_FN(my_bit_count_fn)
{
    UNUSED_ROW;
    const uint64_t v = arg_type(cx, 0) == types::numeric ? my_bits_of_numeric<true>(*a[0].num)
                                                  : static_cast<uint64_t>(my_int_of(cx, 0, a[0]));
    o.i64 = __builtin_popcountll(v);
    return true;
}

ROW_FN(my_charset_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    const bool str = t == text || t == varchar || t == bpchar || t == unknown || t == text_ai_ci || t == citext;
    o = bytes_out(cx, str ? "utf8mb4" : "binary");
    return true;
}

// COLLATION(x): a _ci column's, a constant's the connection's (the second argument), a text column's utf8mb4_bin.
ROW_FN(my_collation_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    const char* c = t == text_ai_ci || t == citext ? "utf8mb4_0900_ai_ci"
                    : t == unknown                ? nullptr
                    : t == text || t == varchar || t == bpchar ? "utf8mb4_bin"
                                                               : "binary";
    o = c ? bytes_out(cx, c) : a[1];
    return true;
}

// SUBSTRING(s, pos [, len]) as MySQL's: a negative pos counts from the end, 0 or a length below 1 gives ''.
ROW_FN(my_substr_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    const int64_t len = static_cast<int64_t>(chars(s));
    int64_t pos = a[1].i64;
    const int64_t count = a.size() > 2 ? a[2].i64 : len;
    if (pos < 0)
        pos += len + 1;
    if (pos < 1 || pos > len || count < 1)
    {
        o = bytes_out(cx, "");
        return true;
    }
    const size_t from = offset_of(s, pos - 1);
    const size_t to = count >= len ? s.size() : offset_of(s, pos - 1 + count);
    o = bytes_out(cx, std::string(s.substr(from, to > from ? to - from : 0)));
    return true;
}

// CHAR(n, ...): each number's bytes, most significant first, NULLs skipped; text, so it must be UTF-8.
ROW_FN(my_char_fn)
{
    UNUSED_ROW;
    std::string r;
    for (size_t i = 0; i < a.size(); ++i)
    {
        if (n[i])
            continue;
        uint32_t v = static_cast<uint32_t>(a[i].i64);
        char buf[4];
        int k = 0;
        do
        {
            buf[k++] = static_cast<char>(v & 0xff);
            v >>= 8;
        } while (v);
        while (k)
            r += buf[--k];
    }
    for (size_t i = 0; i < r.size();)
        if (unicode::decode(r, i) == unicode::invalid)
            return e = err("22021", "invalid byte sequence for encoding \"UTF8\" in CHAR()"), false;
    o = bytes_out(cx, std::move(r));
    return true;
}

// The 64 bits MySQL's bit operators see of a value.
uint64_t my_bits_any(eval_context& cx, size_t i, const datum& d)
{
    switch (arg_type(cx, i))
    {
    case types::bool_: return d.b ? 1 : 0;
    case int2:
    case int4:
    case int8: return static_cast<uint64_t>(my_int_of(cx, i, d));
    case types::numeric: return my_bits_of_numeric<true>(*d.num);
    case float4: return my_bits_of_double(d.f32);
    case float8: return my_bits_of_double(d.f64);
    default: return my_bits_of_text(my_str(cx, i, d));
    }
}

template <char OP>
ROW_FN(my_bitop_fn)
{
    UNUSED_ROW;
    const uint64_t x = my_bits_any(cx, 0, a[0]);
    uint64_t r = 0;
    if constexpr (OP == '~')
        r = ~x;
    else
    {
        const uint64_t y = my_bits_any(cx, 1, a[1]);
        r = OP == '&' ? x & y : OP == '|' ? x | y : OP == '^' ? x ^ y : y >= 64 ? 0 : OP == '<' ? x << y : x >> y;
    }
    return my_bits_out<true>(cx, r, o);
}

// ── dates ───────────────────────────────────────────────────────────────────

// An argument as a DATETIME's microseconds since 2000-01-01: a TIME on today's date, a text read leniently; false
// for a text that is no date.
bool my_when(eval_context& cx, size_t i, const datum& d, int64_t& ts)
{
    const auto local = [&cx](int64_t utc) {
        const int64_t secs = utc >= 0 ? utc / dt::usecs_per_sec : -((-utc + dt::usecs_per_sec - 1) / dt::usecs_per_sec);
        return utc + static_cast<int64_t>(dt::utc_offset(session_zone(cx), secs + 10957LL * 86400)) * dt::usecs_per_sec;
    };
    switch (arg_type(cx, i))
    {
    case timestamp: ts = d.i64; return true;
    case timestamptz: ts = local(d.i64); return true;
    case date: ts = static_cast<int64_t>(d.i32) * dt::usecs_per_day; return true;
    case types::time:
    {
        int64_t days = 0, us = 0;
        my_split(local(cx.mysql ? cx.statement_ts : cx.xact_ts), days, us);
        ts = days * dt::usecs_per_day + d.i64;
        return true;
    }
    default:
    {
        datum t{};
        db_error e;
        const std::string s = my_str(cx, i, d);
        if (from_text({timestamp, -1}, s, *cx.out, t, e, cx.tz))
        {
            ts = t.i64;
            return true;
        }
        if (from_text({types::time, -1}, s, *cx.out, t, e, cx.tz))
        {
            ts = t.i64;
            return true;
        }
        return false;
    }
    }
}

// MySQL's day number (TO_DAYS) of days since 2000-01-01.
constexpr int64_t my_day0 = 730485;

bool my_leap(int64_t y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }

// calc_week of MySQL's sql_time.cc: the week by `behaviour` (1 Monday first, 2 week year, 4 first weekday), its year.
int my_calc_week(int64_t days, unsigned behaviour, int64_t& year)
{
    const dt::ymd t = dt::ymd_of(days);
    const int64_t daynr = days + my_day0;
    int64_t first_daynr = dt::days_of(t.y, 1, 1) + my_day0;
    const bool monday_first = behaviour & 1;
    bool week_year = behaviour & 2;
    const bool first_weekday = behaviour & 4;
    int64_t weekday = (first_daynr + 5 + (monday_first ? 0 : 1)) % 7;
    year = t.y;
    if (t.m == 1 && t.d <= 7 - weekday)
    {
        if (!week_year && ((first_weekday && weekday != 0) || (!first_weekday && weekday >= 4)))
            return 0;
        week_year = true;
        --year;
        const int64_t in_year = my_leap(year) ? 366 : 365;
        first_daynr -= in_year;
        weekday = (weekday + 53 * 7 - in_year) % 7;
    }
    int64_t n;
    if ((first_weekday && weekday != 0) || (!first_weekday && weekday >= 4))
        n = daynr - (first_daynr + (7 - weekday));
    else
        n = daynr - (first_daynr - weekday);
    if (week_year && n >= 52 * 7)
    {
        weekday = (weekday + (my_leap(year) ? 366 : 365)) % 7;
        if ((!first_weekday && weekday < 4) || (first_weekday && weekday == 0))
        {
            ++year;
            return 1;
        }
    }
    return static_cast<int>(n / 7 + 1);
}

// week_mode: a mode's behaviour, its first-weekday bit turned where Sunday starts the week.
unsigned my_week_mode(int64_t mode)
{
    unsigned m = static_cast<unsigned>(mode) & 7;
    if (!(m & 1))
        m ^= 4;
    return m;
}

// EXTRACT's units and the functions of one part (YEAR(), HOUR() ...) over a DATETIME.
int64_t my_part(std::string_view u, int64_t ts, bool& ok)
{
    int64_t days = 0, us = 0;
    my_split(ts, days, us);
    const dt::ymd d = dt::ymd_of(days);
    const int64_t s = us / dt::usecs_per_sec, h = s / 3600, mi = s / 60 % 60, se = s % 60, mu = us % dt::usecs_per_sec;
    const int64_t dow = ((days + 6) % 7 + 7) % 7;   // 0 Sunday: 2000-01-01 was a Saturday
    ok = true;
    if (u == "year") return d.y;
    if (u == "month") return d.m;
    if (u == "day") return d.d;
    if (u == "hour") return h;
    if (u == "minute") return mi;
    if (u == "second") return se;
    if (u == "microsecond") return mu;
    if (u == "quarter") return (d.m + 2) / 3;
    if (u == "dayofyear") return days - dt::days_of(d.y, 1, 1) + 1;
    if (u == "dayofweek") return dow + 1;
    if (u == "weekday") return (dow + 6) % 7;
    int64_t y = 0;
    if (u == "week") return my_calc_week(days, my_week_mode(0), y);
    if (u == "weekofyear") return my_calc_week(days, my_week_mode(3), y);
    if (u == "year_month") return d.y * 100 + d.m;
    if (u == "day_hour") return d.d * 100 + h;
    if (u == "day_minute") return (d.d * 100 + h) * 100 + mi;
    if (u == "day_second") return ((d.d * 100 + h) * 100 + mi) * 100 + se;
    if (u == "day_microsecond") return (((d.d * 100 + h) * 100 + mi) * 100 + se) * 1000000 + mu;
    if (u == "hour_minute") return h * 100 + mi;
    if (u == "hour_second") return (h * 100 + mi) * 100 + se;
    if (u == "hour_microsecond") return ((h * 100 + mi) * 100 + se) * 1000000 + mu;
    if (u == "minute_second") return mi * 100 + se;
    if (u == "minute_microsecond") return (mi * 100 + se) * 1000000 + mu;
    if (u == "second_microsecond") return se * 1000000 + mu;
    ok = false;
    return 0;
}

ROW_FN(my_extract_fn)
{
    UNUSED_ROW;
    int64_t ts = 0;
    if (!my_when(cx, 1, a[1], ts))
        return on = true, true;
    bool ok = false;
    std::string u(sv(a[0]));
    for (char& c : u)
        c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    o.i64 = my_part(u, ts, ok);
    if (!ok)
        return e = err("42601", "unknown unit " + u + " of EXTRACT"), false;
    return true;
}

ROW_FN(my_last_day_fn)
{
    UNUSED_ROW;
    int64_t ts = 0, days = 0, us = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    my_split(ts, days, us);
    const dt::ymd d = dt::ymd_of(days);
    o.i32 = static_cast<int32_t>((d.m == 12 ? dt::days_of(d.y + 1, 1, 1) : dt::days_of(d.y, d.m + 1, 1)) - 1);
    return true;
}

constexpr const char* my_day_names[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
constexpr const char* my_month_names[] = {"January", "February", "March",     "April",   "May",      "June",
                                          "July",    "August",   "September", "October", "November", "December"};

template <bool MONTH>
ROW_FN(my_name_fn)
{
    UNUSED_ROW;
    int64_t ts = 0, days = 0, us = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    my_split(ts, days, us);
    o = bytes_out(cx, MONTH ? my_month_names[dt::ymd_of(days).m - 1] : my_day_names[((days + 6) % 7 + 7) % 7]);
    return true;
}

// WEEK(d [, mode]) and YEARWEEK(d [, mode]).
template <bool YEAR>
ROW_FN(my_week_fn)
{
    UNUSED_ROW;
    int64_t ts = 0, days = 0, us = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    my_split(ts, days, us);
    const int64_t mode = a.size() > 1 && !n[1] ? a[1].i64 : 0;
    int64_t y = 0;
    const int w = my_calc_week(days, my_week_mode(mode) | (YEAR ? 2u : 0u), y);
    o.i32 = static_cast<int32_t>(YEAR ? y * 100 + w : w);
    return true;
}

ROW_FN(my_to_days_fn)
{
    UNUSED_ROW;
    int64_t ts = 0, days = 0, us = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    my_split(ts, days, us);
    o.i64 = days + my_day0;
    return true;
}

// A DATE, TIME or DATETIME as the number its digits spell where MySQL meets it beside a number: 20261205.
ROW_FN(my_number_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    int64_t whole = 0, us = 0;
    if (t == date)
        whole = my_ymd(a[0].i32);
    else
    {
        int64_t ts = 0, days = 0;
        if (t == types::time)
            ts = a[0].i64;
        else if (!my_when(cx, 0, a[0], ts))
            return on = true, true;
        my_split(ts, days, us);
        const int64_t secs = us / dt::usecs_per_sec;
        whole = secs / 3600 * 10000 + secs / 60 % 60 * 100 + secs % 60 + (t == types::time ? 0 : my_ymd(days) * 1000000);
        us %= dt::usecs_per_sec;
    }
    std::string text = std::to_string(whole);
    if (us)
    {
        char frac[8];
        std::snprintf(frac, sizeof frac, ".%06lld", static_cast<long long>(us));
        text += frac;
    }
    numeric x;
    numeric::parse(text, x);
    o.num = cx.out->own(std::move(x));
    return true;
}

ROW_FN(my_from_days_fn)
{
    UNUSED_ROW;
    if (a[0].i64 < 366 || a[0].i64 > 3652424)
        return on = true, true;
    o.i32 = static_cast<int32_t>(a[0].i64 - my_day0);
    return true;
}

ROW_FN(my_makedate_fn)
{
    UNUSED_ROW;
    if (a[1].i64 <= 0 || a[0].i64 < 0 || a[0].i64 > 9999)
        return on = true, true;
    const int64_t y = a[0].i64 < 70 ? a[0].i64 + 2000 : a[0].i64 < 100 ? a[0].i64 + 1900 : a[0].i64;
    const int64_t d = dt::days_of(y, 1, 1) + a[1].i64 - 1;
    if (dt::ymd_of(d).y > 9999)
        return on = true, true;
    o.i32 = static_cast<int32_t>(d);
    return true;
}

// TIME_TO_SEC(t): seconds of a TIME (or a DATETIME's time of day, or an interval).
ROW_FN(my_time_to_sec_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    if (t == interval)
    {
        o.i64 = (a[0].iv.micros + int64_t{a[0].iv.days} * dt::usecs_per_day) / dt::usecs_per_sec;
        return true;
    }
    if (t == text || t == unknown || t == varchar)
    {
        // A TIME's text may pass 24 hours or be negative: [-]h:mm:ss.
        const std::string_view s = sv(a[0]);
        size_t i = 0;
        const bool neg = !s.empty() && s[0] == '-';
        i += neg;
        int64_t f[3] = {0, 0, 0};
        int k = 0;
        bool digits = false;
        for (; i < s.size() && k < 3; ++i)
            if (s[i] >= '0' && s[i] <= '9')
            {
                f[k] = f[k] * 10 + (s[i] - '0');
                digits = true;
            }
            else if (s[i] == ':')
                ++k;
            else
                break;
        if (digits && (k >= 1 || i == s.size()) && s.find('-', 1) == std::string_view::npos)
        {
            const int64_t v = k == 0 ? f[0] / 10000 * 3600 + f[0] / 100 % 100 * 60 + f[0] % 100 : f[0] * 3600 + f[1] * 60 + f[2];
            o.i64 = neg ? -v : v;
            return true;
        }
    }
    int64_t ts = 0, days = 0, us = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    my_split(ts, days, us);
    o.i64 = us / dt::usecs_per_sec;
    return true;
}

// SEC_TO_TIME(n): a TIME, which may pass a day, as an interval of hours, minutes and seconds.
ROW_FN(my_sec_to_time_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    double v = t == float4 || t == float8 ? a[0].f64 : t == types::numeric ? a[0].num->to_double() : static_cast<double>(my_int_of(cx, 0, a[0]));
    v = std::clamp(v, -3020399.0, 3020399.0);
    o.iv = interval_v{static_cast<int64_t>(std::llround(v * 1e6)), 0, 0};
    return true;
}

// TIMEDIFF(a, b): a - b as a TIME (an interval of hours).
ROW_FN(my_timediff_fn)
{
    UNUSED_ROW;
    int64_t x = 0, y = 0;
    if (!my_when(cx, 0, a[0], x) || !my_when(cx, 1, a[1], y))
        return on = true, true;
    const int64_t d = std::clamp<int64_t>(x - y, -3020399000000LL, 3020399000000LL);
    o.iv = interval_v{d, 0, 0};
    return true;
}

// TIME(x): its time of day, as a TIME (an interval of hours).
ROW_FN(my_time_fn)
{
    UNUSED_ROW;
    int64_t ts = 0, days = 0, us = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    my_split(ts, days, us);
    o.iv = interval_v{us, 0, 0};
    return true;
}

// The text of a DATETIME as MySQL writes it, with the fraction where there is one.
std::string my_datetime_text(int64_t ts, bool date_only)
{
    int64_t days = 0, us = 0;
    my_split(ts, days, us);
    const dt::ymd d = dt::ymd_of(days);
    char buf[48];
    const int64_t s = us / dt::usecs_per_sec, f = us % dt::usecs_per_sec;
    if (date_only)
        std::snprintf(buf, sizeof buf, "%04lld-%02d-%02d", static_cast<long long>(d.y), d.m, d.d);
    else if (f)
        std::snprintf(buf, sizeof buf, "%04lld-%02d-%02d %02lld:%02lld:%02lld.%06lld", static_cast<long long>(d.y), d.m, d.d,
                      static_cast<long long>(s / 3600), static_cast<long long>(s / 60 % 60), static_cast<long long>(s % 60),
                      static_cast<long long>(f));
    else
        std::snprintf(buf, sizeof buf, "%04lld-%02d-%02d %02lld:%02lld:%02lld", static_cast<long long>(d.y), d.m, d.d,
                      static_cast<long long>(s / 3600), static_cast<long long>(s / 60 % 60), static_cast<long long>(s % 60));
    return buf;
}

std::string my_time_text(int64_t us)
{
    const bool neg = us < 0;
    const uint64_t u = static_cast<uint64_t>(neg ? -us : us);
    const uint64_t s = u / 1000000, f = u % 1000000;
    char buf[48];
    if (f)
        std::snprintf(buf, sizeof buf, "%s%02llu:%02llu:%02llu.%06llu", neg ? "-" : "", static_cast<unsigned long long>(s / 3600),
                      static_cast<unsigned long long>(s / 60 % 60), static_cast<unsigned long long>(s % 60), static_cast<unsigned long long>(f));
    else
        std::snprintf(buf, sizeof buf, "%s%02llu:%02llu:%02llu", neg ? "-" : "", static_cast<unsigned long long>(s / 3600),
                      static_cast<unsigned long long>(s / 60 % 60), static_cast<unsigned long long>(s % 60));
    return buf;
}

// ADDTIME(x, t) and SUBTIME(x, t): a DATETIME (or a TIME) moved by a TIME, in MySQL's text of the first's kind.
template <bool SUB>
ROW_FN(my_addtime_fn)
{
    UNUSED_ROW;
    int64_t by = 0, ts = 0;
    datum secs{};
    bool null = false;
    db_error ignore;
    eval_context one = cx;
    const type_oid t1 = arg_type(cx, 1);
    one.types = std::span<const type_oid>(&t1, 1);
    if (!my_time_to_sec_fn(one, a.subspan(1, 1), n.subspan(1, 1), secs, null, ignore) || null)
        return on = true, true;
    // The fraction of a TIME's text, which TIME_TO_SEC drops.
    by = secs.i64 * dt::usecs_per_sec;
    if (const std::string s = my_str(cx, 1, a[1]); s.find('.') != std::string::npos)
    {
        const std::string frac = (s.substr(s.find('.') + 1) + "000000").substr(0, 6);
        const int64_t f = std::strtoll(frac.c_str(), nullptr, 10);
        by += s[0] == '-' ? -f : f;
    }
    if (SUB)
        by = -by;
    const type_oid t0 = arg_type(cx, 0);
    const std::string s0 = t0 == text || t0 == unknown || t0 == varchar ? std::string(sv(a[0])) : std::string();
    const bool is_time = t0 == types::time || t0 == interval || (!s0.empty() && s0.find('-') == std::string::npos);
    if (is_time)
    {
        int64_t base = 0;
        if (t0 == interval)
            base = a[0].iv.micros;
        else if (t0 == types::time)
            base = a[0].i64;
        else
        {
            eval_context z = cx;
            z.types = std::span<const type_oid>(&t0, 1);
            datum b{};
            if (!my_time_to_sec_fn(z, a.subspan(0, 1), n.subspan(0, 1), b, null, ignore) || null)
                return on = true, true;
            base = b.i64 * dt::usecs_per_sec;
            if (s0.find('.') != std::string::npos)
                base += (s0[0] == '-' ? -1 : 1) *
                        std::strtoll((s0.substr(s0.find('.') + 1) + "000000").substr(0, 6).c_str(), nullptr, 10);
        }
        o = bytes_out(cx, my_time_text(base + by));
        return true;
    }
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    o = bytes_out(cx, my_datetime_text(ts + by, false));
    return true;
}

// CONVERT_TZ(t, from, to): NULL for a zone it does not know.
ROW_FN(my_convert_tz_fn)
{
    UNUSED_ROW;
    int64_t ts = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    zone zf, zt;
    if (!dt::load_zone(sv(a[1]), zf, false) || !dt::load_zone(sv(a[2]), zt, false))
        return on = true, true;
    const int64_t secs = (ts >= 0 ? ts / dt::usecs_per_sec : -((-ts + dt::usecs_per_sec - 1) / dt::usecs_per_sec)) + 10957LL * 86400;
    const int64_t frac = ts - (secs - 10957LL * 86400) * dt::usecs_per_sec;
    const int64_t utc = dt::local_to_utc(zf, secs);
    const int64_t local = utc + dt::utc_offset(zt, utc);
    o.i64 = (local - 10957LL * 86400) * dt::usecs_per_sec + frac;
    return true;
}

// DATE_FORMAT and TIME_FORMAT: MySQL's % specifiers over the parts of a DATETIME (a TIME's hours may pass 24).
std::string my_format(int64_t ts, std::string_view f, bool time_only, int64_t time_us)
{
    int64_t days = 0, us = 0;
    my_split(ts, days, us);
    const dt::ymd d = dt::ymd_of(days);
    const int64_t s = (time_only ? (time_us < 0 ? -time_us : time_us) : us) / dt::usecs_per_sec;
    const int64_t h = s / 3600, mi = s / 60 % 60, se = s % 60, mu = (time_only ? (time_us < 0 ? -time_us : time_us) : us) % dt::usecs_per_sec;
    const int64_t dow = ((days + 6) % 7 + 7) % 7;
    const int64_t h12 = h % 12 == 0 ? 12 : h % 12;
    std::string r;
    char buf[32];
    const auto num = [&](const char* fmt, long long v) {
        std::snprintf(buf, sizeof buf, fmt, v);
        r += buf;
    };
    for (size_t i = 0; i < f.size(); ++i)
    {
        if (f[i] != '%' || i + 1 == f.size())
        {
            r += f[i];
            continue;
        }
        int64_t y = 0;
        switch (f[++i])
        {
        case 'a': r.append(my_day_names[dow], 3); break;
        case 'b': r.append(my_month_names[d.m - 1], 3); break;
        case 'c': num("%lld", d.m); break;
        case 'D':
            num("%lld", d.d);
            r += d.d % 100 >= 11 && d.d % 100 <= 13 ? "th" : d.d % 10 == 1 ? "st" : d.d % 10 == 2 ? "nd" : d.d % 10 == 3 ? "rd" : "th";
            break;
        case 'd': num("%02lld", d.d); break;
        case 'e': num("%lld", d.d); break;
        case 'f': num("%06lld", mu); break;
        case 'H': num("%02lld", h); break;
        case 'h':
        case 'I': num("%02lld", h12); break;
        case 'i': num("%02lld", mi); break;
        case 'j': num("%03lld", days - dt::days_of(d.y, 1, 1) + 1); break;
        case 'k': num("%lld", h); break;
        case 'l': num("%lld", h12); break;
        case 'M': r += my_month_names[d.m - 1]; break;
        case 'm': num("%02lld", d.m); break;
        case 'p': r += h % 24 < 12 ? "AM" : "PM"; break;
        case 'r':
            num("%02lld:", h12);
            num("%02lld:", mi);
            num("%02lld ", se);
            r += h % 24 < 12 ? "AM" : "PM";
            break;
        case 'S':
        case 's': num("%02lld", se); break;
        case 'T':
            num("%02lld:", h);
            num("%02lld:", mi);
            num("%02lld", se);
            break;
        case 'U': num("%02lld", my_calc_week(days, 4, y)); break;
        case 'u': num("%02lld", my_calc_week(days, 1, y)); break;
        case 'V': num("%02lld", my_calc_week(days, 6, y)); break;
        case 'v': num("%02lld", my_calc_week(days, 3, y)); break;
        case 'X': my_calc_week(days, 6, y); num("%04lld", y); break;
        case 'x': my_calc_week(days, 3, y); num("%04lld", y); break;
        case 'W': r += my_day_names[dow]; break;
        case 'w': num("%lld", dow); break;
        case 'Y': num("%04lld", d.y); break;
        case 'y': num("%02lld", d.y % 100); break;
        default: r += f[i];
        }
    }
    if (time_only && time_us < 0)
        r.insert(0, "-");
    return r;
}

ROW_FN(my_date_format_fn)
{
    UNUSED_ROW;
    int64_t ts = 0;
    if (!my_when(cx, 0, a[0], ts))
        return on = true, true;
    o = bytes_out(cx, my_format(ts, sv(a[1]), false, 0));
    return true;
}

ROW_FN(my_time_format_fn)
{
    UNUSED_ROW;
    const type_oid t = arg_type(cx, 0);
    int64_t us = 0;
    if (t == interval)
        us = a[0].iv.micros + int64_t{a[0].iv.days} * dt::usecs_per_day;
    else if (t == types::time)
        us = a[0].i64;
    else
    {
        datum secs{};
        bool null = false;
        db_error ignore;
        if (!my_time_to_sec_fn(cx, a.subspan(0, 1), n.subspan(0, 1), secs, null, ignore) || null)
            return on = true, true;
        us = secs.i64 * dt::usecs_per_sec;
    }
    o = bytes_out(cx, my_format(0, sv(a[1]), true, us));
    return true;
}

// STR_TO_DATE(s, format): the DATETIME the format reads from s; NULL where it does not fit.
ROW_FN(my_str_to_date_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]), f = sv(a[1]);
    int64_t y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0, mu = 0, doy = 0;
    bool pm = false, h12 = false;
    size_t i = 0;
    const auto number = [&](size_t most, int64_t& out) {
        size_t k = 0;
        out = 0;
        while (i < s.size() && k < most && s[i] >= '0' && s[i] <= '9')
        {
            out = out * 10 + (s[i++] - '0');
            ++k;
        }
        return k > 0;
    };
    const auto name = [&](const char* const* names, size_t count, bool abbr, int64_t& out) {
        for (size_t k = 0; k < count; ++k)
        {
            const size_t len = abbr ? 3 : std::strlen(names[k]);
            if (s.size() - i >= len && strncasecmp(s.data() + i, names[k], len) == 0)
            {
                i += len;
                out = static_cast<int64_t>(k);
                return true;
            }
        }
        return false;
    };
    for (size_t k = 0; k < f.size(); ++k)
    {
        if (f[k] != '%' || k + 1 == f.size())
        {
            // A blank in the format takes any blanks; another character itself.
            if (f[k] == ' ')
            {
                while (i < s.size() && s[i] == ' ')
                    ++i;
                continue;
            }
            if (i >= s.size() || s[i] != f[k])
                return on = true, true;
            ++i;
            continue;
        }
        int64_t ignore = 0;
        bool ok = true;
        switch (f[++k])
        {
        case 'Y': ok = number(4, y); break;
        case 'y': ok = number(2, y); y += y < 70 ? 2000 : 1900; break;
        case 'm':
        case 'c': ok = number(2, mo); break;
        case 'd':
        case 'e': ok = number(2, d); break;
        case 'D':
            ok = number(2, d);
            if (ok && s.size() - i >= 2)
                i += 2;
            break;
        case 'H':
        case 'k': ok = number(2, h); break;
        case 'h':
        case 'I':
        case 'l': ok = number(2, h); h12 = true; break;
        case 'i': ok = number(2, mi); break;
        case 's':
        case 'S': ok = number(2, se); break;
        case 'f':
        {
            const size_t from = i;
            ok = number(6, mu);
            for (size_t z = i - from; z < 6; ++z)
                mu *= 10;
            break;
        }
        case 'j': ok = number(3, doy); break;
        case 'p':
            if (s.size() - i >= 2 && (strncasecmp(s.data() + i, "PM", 2) == 0 || strncasecmp(s.data() + i, "AM", 2) == 0))
            {
                pm = (s[i] | 0x20) == 'p';
                i += 2;
            }
            else
                ok = false;
            break;
        case 'M': ok = name(my_month_names, 12, false, mo); ++mo; break;
        case 'b': ok = name(my_month_names, 12, true, mo); ++mo; break;
        case 'W': ok = name(my_day_names, 7, false, ignore); break;
        case 'a': ok = name(my_day_names, 7, true, ignore); break;
        case 'T':
            ok = number(2, h) && i < s.size() && s[i++] == ':' && number(2, mi) && i < s.size() && s[i++] == ':' && number(2, se);
            break;
        case 'r':
            ok = number(2, h) && i < s.size() && s[i++] == ':' && number(2, mi) && i < s.size() && s[i++] == ':' && number(2, se);
            h12 = true;
            while (ok && i < s.size() && s[i] == ' ')
                ++i;
            if (ok && s.size() - i >= 2)
            {
                pm = (s[i] | 0x20) == 'p';
                i += 2;
            }
            break;
        case '%': ok = i < s.size() && s[i++] == '%'; break;
        default: ok = i < s.size() && s[i++] == f[k];
        }
        if (!ok)
            return on = true, true;
    }
    if (h12)
    {
        if (h < 1 || h > 12)
            return on = true, true;
        h = h % 12 + (pm ? 12 : 0);
    }
    if (doy)
    {
        const int64_t days = dt::days_of(y, 1, 1) + doy - 1;
        const dt::ymd t = dt::ymd_of(days);
        mo = t.m;
        d = t.d;
    }
    // A date of only a time reads as the zero date's, which MySQL shows as a TIME; the translation casts.
    if (!y && !mo && !d)
    {
        y = 2000;
        mo = d = 1;
    }
    if (h > 23 || mi > 59 || se > 59 || !dt::valid_date(y, static_cast<int>(mo), static_cast<int>(d)))
        return on = true, true;
    o.i64 = dt::days_of(y, static_cast<int>(mo), static_cast<int>(d)) * dt::usecs_per_day +
            ((h * 60 + mi) * 60 + se) * dt::usecs_per_sec + mu;
    return true;
}

// PERIOD_ADD(p, n) and PERIOD_DIFF(p1, p2) over YYMM or YYYYMM periods.
int64_t my_period_months(int64_t p)
{
    if (p == 0)
        return 0;
    int64_t y = p / 100;
    if (y < 100)
        y += y < 70 ? 2000 : 1900;
    return y * 12 + p % 100 - 1;
}

ROW_FN(my_period_add_fn)
{
    UNUSED_ROW;
    if (a[0].i64 == 0)
    {
        o.i64 = 0;
        return true;
    }
    const int64_t m = my_period_months(a[0].i64) + a[1].i64;
    o.i64 = m / 12 * 100 + m % 12 + 1;
    return true;
}

ROW_FN(my_period_diff_fn)
{
    UNUSED_ROW;
    o.i64 = my_period_months(a[0].i64) - my_period_months(a[1].i64);
    return true;
}

// The pattern with MySQL's rules for ARE: the case of the last i or c, m for ^ and $ at lines, and a . that takes a
// newline only with n.
ROW_FN(my_regexp_fn)
{
    UNUSED_ROW;
    bool ci = false, multi = false, dot_nl = false;
    for (const char c : sv(a[1]))
        if (c == 'i')
            ci = true;
        else if (c == 'c')
            ci = false;
        else if (c == 'm')
            multi = true;
        else if (c == 'n')
            dot_nl = true;
        else if (c != 'u')
            return e = err("2201B", "Incorrect arguments to regexp"), false;
    const std::string_view p = sv(a[0]);
    std::string r = std::string("(?") + (ci ? "i" : "c") + (multi ? "w" : "") + ")";
    bool in_bracket = false;
    for (size_t i = 0; i < p.size(); ++i)
    {
        const char c = p[i];
        if (c == '\\' && i + 1 < p.size())
        {
            r += c;
            r += p[++i];
            continue;
        }
        if (in_bracket)
        {
            if (c == ']')
                in_bracket = false;
            r += c;
            continue;
        }
        if (c == '[')
        {
            in_bracket = true;
            r += c;
            // A ] first in the bracket (after ^) is one of its characters.
            if (i + 1 < p.size() && p[i + 1] == '^')
                r += p[++i];
            if (i + 1 < p.size() && p[i + 1] == ']')
                r += p[++i];
            continue;
        }
        if (c == '.' && !dot_nl)
            r += "[^\\n]";
        else
            r += c;
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

// ── user locks ──────────────────────────────────────────────────────────────

// GET_LOCK's names compare without case, as MySQL's do.
bool my_lock_name(eval_context& cx, std::string_view s, std::string& out, db_error& e)
{
    if (!cx.host || !cx.host->user_locks())
        return e = err("0A000", "user-level locks need a session"), false;
    if (s.empty() || chars(s) > 64)
        return e = err("42000", "Incorrect user-level lock name '" + std::string(s) + "'."), false;
    out.assign(s);
    for (char& c : out)
        c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    return true;
}

constexpr uint32_t my_lock_form = 3;   // the advisory key space of MySQL's named locks, beside Postgres' two

// GET_LOCK(name, timeout): 1 once held, 0 when the timeout passed first; a negative timeout waits without end.
ROW_FN(my_get_lock_fn)
{
    UNUSED_ROW;
    std::string name;
    if (!my_lock_name(cx, sv(a[0]), name, e))
        return false;
    const double t = a[1].f64;
    const bool wait = !(t == 0);
    const uint64_t ms = t > 0 ? static_cast<uint64_t>(std::ceil(std::min(t, 31536000.0) * 1000)) : 0;
    bool got = false;
    switch (cx.host->advisory_lock(my_lock_form, name, false, true, wait, got, e, cx.ready, ms))
    {
    case session_host::answer::wait: e = err("!wait", ""); return false;
    case session_host::answer::error:
        if (e.sqlstate != "55P03")
            return false;
        e = {};
        got = false;
        break;
    case session_host::answer::ok: break;
    }
    if (got)
        ++(*cx.host->user_locks())[name];
    o.i32 = got ? 1 : 0;
    return true;
}

// Whether another session holds `name`: a try that gets it is given back at once.
bool my_lock_taken(eval_context& cx, const std::string& name, bool& taken, db_error& e)
{
    bool got = false, freed = false;
    if (cx.host->advisory_lock(my_lock_form, name, false, true, false, got, e, nullptr) == session_host::answer::error)
        return false;
    if (got && !cx.host->advisory_unlock(my_lock_form, name, false, false, freed, e))
        return false;
    taken = !got;
    return true;
}

// RELEASE_LOCK(name): 1 released, 0 held by another session, NULL held by none.
ROW_FN(my_release_lock_fn)
{
    UNUSED_ROW;
    std::string name;
    if (!my_lock_name(cx, sv(a[0]), name, e))
        return false;
    auto& held = *cx.host->user_locks();
    if (const auto it = held.find(name); it != held.end())
    {
        bool got = false;
        if (!cx.host->advisory_unlock(my_lock_form, name, false, false, got, e))
            return false;
        if (--it->second == 0)
            held.erase(it);
        o.i32 = 1;
        return true;
    }
    bool taken = false;
    if (!my_lock_taken(cx, name, taken, e))
        return false;
    if (!taken)
        return on = true, true;
    o.i32 = 0;
    return true;
}

ROW_FN(my_is_free_lock_fn)
{
    UNUSED_ROW;
    std::string name;
    if (!my_lock_name(cx, sv(a[0]), name, e))
        return false;
    bool taken = cx.host->user_locks()->count(name) > 0;
    if (!taken && !my_lock_taken(cx, name, taken, e))
        return false;
    o.i32 = taken ? 0 : 1;
    return true;
}

// IS_USED_LOCK(name): the connection id of the session holding it, NULL when none does.
ROW_FN(my_is_used_lock_fn)
{
    UNUSED_ROW;
    std::string name;
    if (!my_lock_name(cx, sv(a[0]), name, e))
        return false;
    uint32_t c = 0;
    if (!cx.host->lock_holder(my_lock_form, name, c))
        return on = true, true;
    o.i64 = c;
    return true;
}

ROW_FN(my_release_all_locks_fn)
{
    UNUSED_ROW;
    if (!cx.host || !cx.host->user_locks())
        return e = err("0A000", "user-level locks need a session"), false;
    auto& held = *cx.host->user_locks();
    int64_t count = 0;
    for (const auto& [name, k] : held)
        for (int i = 0; i < k; ++i)
        {
            bool got = false;
            if (!cx.host->advisory_unlock(my_lock_form, name, false, false, got, e))
                return false;
            ++count;
        }
    held.clear();
    o.i64 = count;
    return true;
}

// ── JSON ────────────────────────────────────────────────────────────────────

ROW_FN(my_json_length_fn)
{
    UNUSED_ROW;
    json::jvalue v;
    if (!jsonb::read(sv(a[0]), v))
        return e = err("22032", "Invalid JSON text"), false;
    o.i32 = v.k == json::jvalue::kind::array ? static_cast<int32_t>(v.items.size())
          : v.k == json::jvalue::kind::object ? static_cast<int32_t>(v.members.size())
                                               : 1;
    return true;
}

ROW_FN(my_json_keys_fn)
{
    UNUSED_ROW;
    json::jvalue v;
    if (!jsonb::read(sv(a[0]), v))
        return e = err("22032", "Invalid JSON text"), false;
    if (v.k != json::jvalue::kind::object)
        return on = true, true;
    json::jvalue r;
    r.k = json::jvalue::kind::array;
    for (const auto& [k, x] : v.members)
    {
        json::jvalue s;
        s.k = json::jvalue::kind::string;
        s.s = k;
        r.items.push_back(std::move(s));
    }
    std::string out;
    jsonb::write(r, out);
    o = bytes_out(cx, std::move(out));
    return true;
}

}   // namespace

void register_mysql(registry& g)
{
    add_fn(g, "socketley_my_div", {types::numeric, types::numeric}, types::numeric, my_div_num<false>);
    add_fn(g, "socketley_my_div_strict", {types::numeric, types::numeric}, types::numeric, my_div_num<true>);
    add_fn(g, "socketley_my_div", {float8, float8}, float8, my_div_float<false>);
    add_fn(g, "socketley_my_div_strict", {float8, float8}, float8, my_div_float<true>);
    add_fn(g, "socketley_my_div_whole", {types::numeric, types::numeric}, int8, my_div_whole<false>);
    add_fn(g, "socketley_my_div_whole_strict", {types::numeric, types::numeric}, int8, my_div_whole<true>);
    add_fn(g, "socketley_my_mod", {types::numeric, types::numeric}, types::numeric, my_mod_num<false>);
    add_fn(g, "socketley_my_mod_strict", {types::numeric, types::numeric}, types::numeric, my_mod_num<true>);
    add_fn(g, "socketley_my_mod", {int8, int8}, int8, my_mod_int<false>);
    add_fn(g, "socketley_my_mod_strict", {int8, int8}, int8, my_mod_int<true>);
    add_fn(g, "socketley_my_mod", {float8, float8}, float8, my_mod_float<false>);
    add_fn(g, "socketley_my_mod_strict", {float8, float8}, float8, my_mod_float<true>);
    add_fn(g, "socketley_my_div_int", {any}, types::numeric, my_div_mark, false);
    add_fn(g, "socketley_my_signed", {text}, int8, my_integer_fn<false, 0>);
    add_fn(g, "socketley_my_signed", {int8}, int8, my_integer_fn<false, 1>);
    add_fn(g, "socketley_my_signed", {types::numeric}, int8, my_integer_fn<false, 2>);
    add_fn(g, "socketley_my_signed", {float8}, int8, my_integer_fn<false, 3>);
    add_fn(g, "socketley_my_signed", {date}, int8, my_integer_fn<false, 4>);
    add_fn(g, "socketley_my_signed", {timestamp}, int8, my_integer_fn<false, 5>);
    add_fn(g, "socketley_my_unsigned", {text}, types::numeric, my_integer_fn<true, 0>);
    add_fn(g, "socketley_my_unsigned", {int8}, types::numeric, my_integer_fn<true, 1>);
    add_fn(g, "socketley_my_unsigned", {types::numeric}, types::numeric, my_integer_fn<true, 2>);
    add_fn(g, "socketley_my_unsigned", {float8}, types::numeric, my_integer_fn<true, 3>);
    add_fn(g, "socketley_my_unsigned", {date}, types::numeric, my_integer_fn<true, 4>);
    add_fn(g, "socketley_my_unsigned", {timestamp}, types::numeric, my_integer_fn<true, 5>);
    constexpr auto S = volatility::stable;
    constexpr auto V = volatility::volatile_;
    constexpr auto I = volatility::immutable;
    add_fn(g, "socketley_my_elt", {int8, any}, text, my_elt_fn, false, I, true);
    add_fn(g, "socketley_my_make_set", {int8, any}, text, my_make_set_fn, false, I, true);
    add_fn(g, "socketley_my_export_set", {int8, text, text}, text, my_export_set_fn);
    add_fn(g, "socketley_my_export_set", {int8, text, text, text}, text, my_export_set_fn);
    add_fn(g, "socketley_my_export_set", {int8, text, text, text, int8}, text, my_export_set_fn);
    add_fn(g, "socketley_my_insert", {text, int8, int8, text}, text, my_insert_fn);
    add_fn(g, "socketley_my_quote", {text}, text, my_quote_fn, false);
    add_fn(g, "socketley_my_soundex", {text}, text, my_soundex_fn);
    add_fn(g, "socketley_my_ord", {text}, int8, my_ord_fn);
    add_fn(g, "socketley_my_hex", {any}, text, my_hex_fn, true, S);
    add_fn(g, "socketley_my_unhex", {any}, bytea, my_unhex_fn, true, S);
    add_fn(g, "socketley_my_conv", {any, int8, int8}, text, my_conv_fn, true, S);
    add_fn(g, "socketley_my_bin", {any}, text, my_base_fn<2>, true, S);
    add_fn(g, "socketley_my_oct", {any}, text, my_base_fn<8>, true, S);
    add_fn(g, "socketley_my_format", {any, int8}, text, my_format_fn, true, S);
    add_fn(g, "socketley_my_format", {any, int8, text}, text, my_format_fn, true, S);
    add_fn(g, "socketley_my_cmp_fixed", {float8, float8, int4}, int4, my_cmp_fixed_fn);
    add_fn(g, "socketley_my_fixed_text", {float8, int4}, text, my_fixed_text_fn);
    add_fn(g, "socketley_my_round", {float8, int8}, float8, my_round_fn<false, 0>);
    add_fn(g, "socketley_my_round", {types::numeric, int8}, types::numeric, my_round_fn<false, 1>);
    add_fn(g, "socketley_my_round", {int4, int8}, int8, my_round_fn<false, 3>);
    add_fn(g, "socketley_my_round", {int8, int8}, int8, my_round_fn<false, 2>);
    add_fn(g, "socketley_my_truncate", {float8, int8}, float8, my_round_fn<true, 0>);
    add_fn(g, "socketley_my_truncate", {types::numeric, int8}, types::numeric, my_round_fn<true, 1>);
    add_fn(g, "socketley_my_truncate", {int4, int8}, int8, my_round_fn<true, 3>);
    add_fn(g, "socketley_my_truncate", {int8, int8}, int8, my_round_fn<true, 2>);
    add_fn(g, "socketley_my_ln", {float8}, float8, my_log_fn<0>);
    add_fn(g, "socketley_my_log2", {float8}, float8, my_log_fn<2>);
    add_fn(g, "socketley_my_log10", {float8}, float8, my_log_fn<10>);
    add_fn(g, "socketley_my_log", {float8, float8}, float8, my_log_fn<-1>);
    add_fn(g, "socketley_my_to_base64", {any}, text, my_to_base64_fn, true, S);
    add_fn(g, "socketley_my_from_base64", {text}, bytea, my_from_base64_fn);
    add_fn(g, "socketley_my_weight_string", {any}, bytea, my_weight_string_fn, true, S);
    add_fn(g, "socketley_my_weight_string", {any, int4, int4}, bytea, my_weight_string_fn, true, S);
    add_fn(g, "socketley_my_inet_aton", {text}, int8, my_inet_aton_fn);
    add_fn(g, "socketley_my_inet_ntoa", {any}, text, my_inet_ntoa_fn, true, S);
    add_fn(g, "socketley_my_is_ipv4", {text}, int4, my_is_ip_fn<AF_INET>);
    add_fn(g, "socketley_my_is_ipv6", {text}, int4, my_is_ip_fn<AF_INET6>);
    add_fn(g, "socketley_my_uuid_to_bin", {text}, bytea, my_uuid_to_bin_fn);
    add_fn(g, "socketley_my_uuid_to_bin", {text, int8}, bytea, my_uuid_to_bin_fn, false);
    add_fn(g, "socketley_my_bin_to_uuid", {bytea}, text, my_bin_to_uuid_fn);
    add_fn(g, "socketley_my_bin_to_uuid", {bytea, int8}, text, my_bin_to_uuid_fn, false);
    add_fn(g, "socketley_my_is_uuid", {text}, int4, my_is_uuid_fn);
    add_fn(g, "socketley_my_bit_count", {any}, int8, my_bit_count_fn, true, S);
    add_fn(g, "socketley_my_charset", {any}, text, my_charset_fn, false, S);
    add_fn(g, "socketley_my_collation", {any, text}, text, my_collation_fn, false, S);
    add_fn(g, "socketley_my_substr", {text, int8}, text, my_substr_fn);
    add_fn(g, "socketley_my_substr", {text, int8, int8}, text, my_substr_fn);
    add_fn(g, "socketley_my_char", {int8}, text, my_char_fn, false, I, true);
    add_fn(g, "socketley_my_bitnot", {any}, types::numeric, my_bitop_fn<'~'>, true, S);
    add_fn(g, "socketley_my_bitand", {any, any}, types::numeric, my_bitop_fn<'&'>, true, S);
    add_fn(g, "socketley_my_bitor", {any, any}, types::numeric, my_bitop_fn<'|'>, true, S);
    add_fn(g, "socketley_my_bitxor", {any, any}, types::numeric, my_bitop_fn<'^'>, true, S);
    add_fn(g, "socketley_my_shl", {any, any}, types::numeric, my_bitop_fn<'<'>, true, S);
    add_fn(g, "socketley_my_shr", {any, any}, types::numeric, my_bitop_fn<'>'>, true, S);
    add_fn(g, "socketley_my_extract", {text, any}, int8, my_extract_fn, true, S);
    add_fn(g, "socketley_my_last_day", {any}, date, my_last_day_fn, true, S);
    add_fn(g, "socketley_my_dayname", {any}, text, my_name_fn<false>, true, S);
    add_fn(g, "socketley_my_monthname", {any}, text, my_name_fn<true>, true, S);
    add_fn(g, "socketley_my_week", {any}, int4, my_week_fn<false>, true, S);
    add_fn(g, "socketley_my_week", {any, int8}, int4, my_week_fn<false>, true, S);
    add_fn(g, "socketley_my_yearweek", {any}, int4, my_week_fn<true>, true, S);
    add_fn(g, "socketley_my_yearweek", {any, int8}, int4, my_week_fn<true>, true, S);
    add_fn(g, "socketley_my_to_days", {any}, int8, my_to_days_fn, true, S);
    for (const type_oid t : {date, types::time, timestamp, timestamptz})
        add_fn(g, "socketley_my_number", {t}, types::numeric, my_number_fn, true, S);
    add_fn(g, "socketley_my_from_days", {int8}, date, my_from_days_fn);
    add_fn(g, "socketley_my_makedate", {int8, int8}, date, my_makedate_fn);
    add_fn(g, "socketley_my_time_to_sec", {any}, int8, my_time_to_sec_fn, true, S);
    add_fn(g, "socketley_my_sec_to_time", {any}, interval, my_sec_to_time_fn, true, S);
    add_fn(g, "socketley_my_timediff", {any, any}, interval, my_timediff_fn, true, S);
    add_fn(g, "socketley_my_time", {any}, interval, my_time_fn, true, S);
    add_fn(g, "socketley_my_addtime", {any, any}, text, my_addtime_fn<false>, true, S);
    add_fn(g, "socketley_my_subtime", {any, any}, text, my_addtime_fn<true>, true, S);
    add_fn(g, "socketley_my_convert_tz", {any, text, text}, timestamp, my_convert_tz_fn, true, S);
    add_fn(g, "socketley_my_date_format", {any, text}, text, my_date_format_fn, true, S);
    add_fn(g, "socketley_my_time_format", {any, text}, text, my_time_format_fn, true, S);
    add_fn(g, "socketley_my_period_add", {int8, int8}, int8, my_period_add_fn);
    add_fn(g, "socketley_my_period_diff", {int8, int8}, int8, my_period_diff_fn);
    add_fn(g, "socketley_my_str_to_date", {text, text}, timestamp, my_str_to_date_fn);
    add_fn(g, "socketley_my_regexp", {text, text}, text, my_regexp_fn);
    add_fn(g, "socketley_my_get_lock", {text, float8}, int4, my_get_lock_fn, true, V);
    add_fn(g, "socketley_my_release_lock", {text}, int4, my_release_lock_fn, true, V);
    add_fn(g, "socketley_my_is_free_lock", {text}, int4, my_is_free_lock_fn, true, V);
    add_fn(g, "socketley_my_is_used_lock", {text}, int8, my_is_used_lock_fn, true, V);
    add_fn(g, "socketley_my_release_all_locks", {}, int8, my_release_all_locks_fn, true, V);
    add_fn(g, "socketley_my_json_length", {jsonb}, int4, my_json_length_fn);
    add_fn(g, "socketley_my_json_keys", {jsonb}, jsonb, my_json_keys_fn);
}

}   // namespace socketley::sql::db::fn
