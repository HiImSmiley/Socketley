// money, macaddr, macaddr8, bit, varbit and timetz past their input and output (db_types.cpp), as Postgres 18's
// cash.c, mac.c, mac8.c, varbit.c and date.c answer them: arithmetic, casts, bit operations and the time zone's part.
#include <charconv>
#include <cmath>
#include <cstring>
#include <limits>

#include "../../shared/sql/pg_hash.h"
#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

// ── money ───────────────────────────────────────────────────────────────────

bool money_range(db_error& e)
{
    e = err("22003", "money out of range");
    return false;
}

bool div_zero(db_error& e)
{
    e = err("22012", "division by zero");
    return false;
}

template <char OP>
ROW_FN(cash_op)
{
    UNUSED_ROW;
    if (OP == '+' ? __builtin_add_overflow(a[0].i64, a[1].i64, &o.i64) : __builtin_sub_overflow(a[0].i64, a[1].i64, &o.i64))
        return money_range(e);
    return true;
}

int64_t int_arg(type_oid t, const datum& d) { return t == types::int2 ? d.i16 : t == types::int4 ? d.i32 : d.i64; }

double float_arg(type_oid t, const datum& d) { return t == types::float4 ? d.f32 : d.f64; }

// money * int and int * money: exact, out of range past int64.
template <type_oid I, bool LEFT>
ROW_FN(cash_mul_int)
{
    UNUSED_ROW;
    const int64_t c = LEFT ? a[0].i64 : a[1].i64, i = int_arg(I, LEFT ? a[1] : a[0]);
    if (__builtin_mul_overflow(c, i, &o.i64))
        return money_range(e);
    return true;
}

// money * float and float * money: rounded to the cent, as cash_mul_flt8 does with rint.
template <type_oid F, bool LEFT>
ROW_FN(cash_mul_flt)
{
    UNUSED_ROW;
    const double r = std::rint(static_cast<double>(LEFT ? a[0].i64 : a[1].i64) * float_arg(F, LEFT ? a[1] : a[0]));
    if (std::isnan(r) || r < -9.2233720368547758e18 || r >= 9.2233720368547758e18)
        return money_range(e);
    o.i64 = static_cast<int64_t>(r);
    return true;
}

// money / int truncates toward zero.
template <type_oid I>
ROW_FN(cash_div_int)
{
    UNUSED_ROW;
    const int64_t i = int_arg(I, a[1]);
    if (i == 0)
        return div_zero(e);
    if (i == -1 && a[0].i64 == std::numeric_limits<int64_t>::min())
        return money_range(e);
    o.i64 = a[0].i64 / i;
    return true;
}

template <type_oid F>
ROW_FN(cash_div_flt)
{
    UNUSED_ROW;
    const double f = float_arg(F, a[1]);
    if (f == 0.0)
        return div_zero(e);
    const double r = std::rint(static_cast<double>(a[0].i64) / f);
    if (std::isnan(r) || r < -9.2233720368547758e18 || r >= 9.2233720368547758e18)
        return money_range(e);
    o.i64 = static_cast<int64_t>(r);
    return true;
}

ROW_FN(cash_div_cash)
{
    UNUSED_ROW;
    if (a[1].i64 == 0)
        return div_zero(e);
    o.f64 = static_cast<double>(a[0].i64) / static_cast<double>(a[1].i64);
    return true;
}

ROW_FN(cash_sum_step)
{
    UNUSED_ROW;
    if (n[0])
        return o.i64 = a[1].i64, true;
    if (__builtin_add_overflow(a[0].i64, a[1].i64, &o.i64))
        return money_range(e);
    return true;
}

template <type_oid I>
ROW_FN(int_to_cash)
{
    UNUSED_ROW;
    if (__builtin_mul_overflow(int_arg(I, a[0]), int64_t{100}, &o.i64))
        return money_range(e);
    return true;
}

// numeric to money: rounded to two places, as numeric_cash does.
ROW_FN(numeric_to_cash)
{
    UNUSED_ROW;
    if (!a[0].num->finite())
    {
        e = err("22003", "cannot convert infinity to money");
        return false;
    }
    numeric r = a[0].num->round(2);
    numeric scaled = numeric::mul(r, numeric::from_int(100));
    int64_t v = 0;
    if (!scaled.to_int64(v))
        return money_range(e);
    o.i64 = v;
    return true;
}

ROW_FN(cash_to_numeric)
{
    UNUSED_ROW;
    numeric r;
    numeric::div(numeric::from_int(a[0].i64), numeric::from_int(100), r);
    o.num = cx.out->own(r.round(2));
    return true;
}

// ── pg_lsn ──────────────────────────────────────────────────────────────────

numeric lsn_numeric(int64_t v)
{
    numeric n;
    numeric::parse(std::to_string(static_cast<uint64_t>(v)), n);
    return n;
}

// numeric_pg_lsn: rounded to an integer, refused past 0 .. 2^64-1, NaN and the infinities by name.
bool numeric_lsn(const numeric& x, int64_t& out, db_error& e)
{
    if (!x.finite())
    {
        e = err("0A000", std::string("cannot convert ") + (x.what() == numeric::kind::nan ? "NaN" : "infinity") + " to pg_lsn");
        return false;
    }
    const numeric r = x.round(0);
    const std::string t = r.text();
    uint64_t v = 0;
    const bool neg = !t.empty() && t[0] == '-';
    const auto [end, ec] = std::from_chars(t.data() + neg, t.data() + t.size(), v);
    if (ec != std::errc() || end != t.data() + t.size() || (neg && v != 0))
    {
        e = err("22003", "pg_lsn out of range");
        return false;
    }
    out = static_cast<int64_t>(v);
    return true;
}

ROW_FN(lsn_from_numeric)
{
    UNUSED_ROW;
    return numeric_lsn(*a[0].num, o.i64, e);
}

// pg_lsn - pg_lsn and pg_wal_lsn_diff: the bytes between them as numeric.
ROW_FN(lsn_diff)
{
    UNUSED_ROW;
    o.num = cx.out->own(numeric::sub(lsn_numeric(a[0].i64), lsn_numeric(a[1].i64)));
    return true;
}

// pg_lsn + numeric, numeric + pg_lsn (LSN_FIRST false) and pg_lsn - numeric.
template <char OP, bool LSN_FIRST>
ROW_FN(lsn_shift)
{
    UNUSED_ROW;
    const numeric& by = *a[LSN_FIRST ? 1 : 0].num;
    const int64_t at = a[LSN_FIRST ? 0 : 1].i64;
    if (by.what() == numeric::kind::nan)
    {
        e = err("0A000", OP == '+' ? "cannot add NaN to pg_lsn" : "cannot subtract NaN from pg_lsn");
        return false;
    }
    const numeric r = OP == '+' ? numeric::add(lsn_numeric(at), by) : numeric::sub(lsn_numeric(at), by);
    return numeric_lsn(r, o.i64, e);
}

template <bool LARGER>
ROW_FN(lsn_pick)
{
    UNUSED_ROW;
    const bool first = LARGER ? static_cast<uint64_t>(a[0].i64) >= static_cast<uint64_t>(a[1].i64)
                              : static_cast<uint64_t>(a[0].i64) <= static_cast<uint64_t>(a[1].i64);
    o.i64 = first ? a[0].i64 : a[1].i64;
    return true;
}

// ── oid8 ────────────────────────────────────────────────────────────────────

// int2, int4 and oid to oid8: an integer widened to int8, whose bits oid8 reads unsigned; an oid as it is.
template <type_oid FROM>
ROW_FN(to_oid8)
{
    UNUSED_ROW;
    o.i64 = FROM == types::int2   ? a[0].i16
            : FROM == types::int4 ? a[0].i32
                                  : static_cast<int64_t>(static_cast<uint32_t>(a[0].i32));
    return true;
}

ROW_FN(oid8_cmp)
{
    UNUSED_ROW;
    const uint64_t x = static_cast<uint64_t>(a[0].i64), y = static_cast<uint64_t>(a[1].i64);
    o.i32 = x < y ? -1 : x > y ? 1 : 0;
    return true;
}

// hashoid8 is hashint8, whose low word is the extended hash's with seed 0.
template <bool EXTENDED>
ROW_FN(oid8_hash)
{
    UNUSED_ROW;
    const uint64_t h = pg::hashint8extended(a[0].i64, EXTENDED ? static_cast<uint64_t>(a[1].i64) : 0);
    if (EXTENDED)
        o.i64 = static_cast<int64_t>(h);
    else
        o.i32 = static_cast<int32_t>(static_cast<uint32_t>(h));
    return true;
}

// ── macaddr and macaddr8 ────────────────────────────────────────────────────

ROW_FN(mac_trunc)
{
    UNUSED_ROW;
    std::string s(sv(a[0]));
    for (size_t i = 3; i < s.size(); ++i)
        s[i] = 0;
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(mac_not)
{
    UNUSED_ROW;
    std::string s(sv(a[0]));
    for (char& c : s)
        c = static_cast<char>(~c);
    o = bytes_out(cx, std::move(s));
    return true;
}

template <char OP>
ROW_FN(mac_bit)
{
    UNUSED_ROW;
    std::string s(sv(a[0]));
    const std::string_view r = sv(a[1]);
    for (size_t i = 0; i < s.size() && i < r.size(); ++i)
        s[i] = static_cast<char>(OP == '&' ? (s[i] & r[i]) : (s[i] | r[i]));
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(mac8_set7bit)
{
    UNUSED_ROW;
    std::string s(sv(a[0]));
    s[0] = static_cast<char>(s[0] | 0x02);
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(mac_to_mac8)
{
    UNUSED_ROW;
    std::string s(sv(a[0]));
    s.insert(3, "\xff\xfe", 2);
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(mac8_to_mac)
{
    UNUSED_ROW;
    const std::string_view v = sv(a[0]);
    if (v.size() != 8 || static_cast<uint8_t>(v[3]) != 0xff || static_cast<uint8_t>(v[4]) != 0xfe)
    {
        e = err("22003", "macaddr8 data out of range to convert to macaddr");
        e.hint = "Only addresses that have FF and FE as values in the 4th and 5th bytes from the left, for example "
                 "xx:xx:xx:ff:fe:xx:xx:xx, are eligible to be converted from macaddr8 to macaddr.";
        return false;
    }
    std::string s(v.substr(0, 3));
    s.append(v.substr(5));
    o = bytes_out(cx, std::move(s));
    return true;
}

// ── bit and varbit ──────────────────────────────────────────────────────────

struct bits
{
    std::string packed;
    uint32_t n{0};
    bool get(uint32_t i) const { return (static_cast<uint8_t>(packed[i / 8]) >> (7 - i % 8)) & 1; }
    void set(uint32_t i, bool v)
    {
        const auto m = static_cast<uint8_t>(0x80 >> (i % 8));
        packed[i / 8] = static_cast<char>(v ? (packed[i / 8] | m) : (packed[i / 8] & ~m));
    }
    void resize(uint32_t k)
    {
        n = k;
        packed.assign((k + 7) / 8, '\0');
    }
};

bits bits_of(const datum& d)
{
    bits b;
    decode_bits(sv(d), b.packed, b.n);
    return b;
}

datum bits_out(eval_context& cx, const bits& b) { return bytes_out(cx, encode_bits(b.packed, b.n)); }

ROW_FN(bit_cat)
{
    UNUSED_ROW;
    const bits x = bits_of(a[0]), y = bits_of(a[1]);
    bits r;
    r.resize(x.n + y.n);
    for (uint32_t i = 0; i < x.n; ++i)
        r.set(i, x.get(i));
    for (uint32_t i = 0; i < y.n; ++i)
        r.set(x.n + i, y.get(i));
    o = bits_out(cx, r);
    return true;
}

template <char OP>
ROW_FN(bit_logic)
{
    UNUSED_ROW;
    bits x = bits_of(a[0]);
    const bits y = bits_of(a[1]);
    if (x.n != y.n)
    {
        e = err("22026", std::string("cannot ") + (OP == '&' ? "AND" : OP == '|' ? "OR" : "XOR") +
                             " bit strings of different sizes");
        return false;
    }
    for (size_t i = 0; i < x.packed.size(); ++i)
        x.packed[i] = static_cast<char>(OP == '&' ? (x.packed[i] & y.packed[i]) : OP == '|' ? (x.packed[i] | y.packed[i])
                                                                                        : (x.packed[i] ^ y.packed[i]));
    o = bits_out(cx, x);
    return true;
}

ROW_FN(bit_not)
{
    UNUSED_ROW;
    bits x = bits_of(a[0]);
    for (uint32_t i = 0; i < x.n; ++i)
        x.set(i, !x.get(i));
    o = bits_out(cx, x);
    return true;
}

// << and >> keep the length, zeros shifted in; a negative count shifts the other way.
template <bool LEFT>
ROW_FN(bit_shift)
{
    UNUSED_ROW;
    const bits x = bits_of(a[0]);
    int64_t k = a[1].i32;
    if (!LEFT)
        k = -k;
    bits r;
    r.resize(x.n);
    for (uint32_t i = 0; i < x.n; ++i)
    {
        const int64_t from = static_cast<int64_t>(i) + k;
        if (from >= 0 && from < static_cast<int64_t>(x.n))
            r.set(i, x.get(static_cast<uint32_t>(from)));
    }
    o = bits_out(cx, r);
    return true;
}

ROW_FN(bit_length_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(bits_of(a[0]).n);
    return true;
}

ROW_FN(bit_octet_length)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>((bits_of(a[0]).n + 7) / 8);
    return true;
}

ROW_FN(bit_count_fn)
{
    UNUSED_ROW;
    const bits x = bits_of(a[0]);
    int64_t c = 0;
    for (const char ch : x.packed)
        c += __builtin_popcount(static_cast<uint8_t>(ch));
    o.i64 = c;
    return true;
}

bool bit_index(const bits& x, int32_t i, db_error& e)
{
    if (i < 0 || static_cast<uint32_t>(i) >= x.n)
    {
        e = err("2202E", "bit index " + std::to_string(i) + " out of valid range (0.." + std::to_string(static_cast<int64_t>(x.n) - 1) + ")");
        return false;
    }
    return true;
}

ROW_FN(get_bit_fn)
{
    UNUSED_ROW;
    const bits x = bits_of(a[0]);
    if (!bit_index(x, a[1].i32, e))
        return false;
    o.i32 = x.get(static_cast<uint32_t>(a[1].i32)) ? 1 : 0;
    return true;
}

ROW_FN(set_bit_fn)
{
    UNUSED_ROW;
    bits x = bits_of(a[0]);
    if (!bit_index(x, a[1].i32, e))
        return false;
    if (a[2].i32 != 0 && a[2].i32 != 1)
    {
        e = err("22023", "new bit must be 0 or 1");
        return false;
    }
    x.set(static_cast<uint32_t>(a[1].i32), a[2].i32 == 1);
    o = bits_out(cx, x);
    return true;
}

// substring(bits from s [for l]), 1-based, as bitsubstr.
template <bool LEN>
ROW_FN(bit_substr)
{
    UNUSED_ROW;
    const bits x = bits_of(a[0]);
    const int64_t s = a[1].i32;
    int64_t end = static_cast<int64_t>(x.n) + 1;
    if (LEN)
    {
        if (a[2].i32 < 0)
        {
            e = err("22011", "negative substring length not allowed");
            return false;
        }
        end = std::min(end, s + a[2].i32);
    }
    const int64_t from = std::max<int64_t>(s, 1);
    bits r;
    r.resize(end > from ? static_cast<uint32_t>(end - from) : 0);
    for (uint32_t i = 0; i < r.n; ++i)
        r.set(i, x.get(static_cast<uint32_t>(from - 1 + i)));
    o = bits_out(cx, r);
    return true;
}

// position(sub in str): 1-based, 0 for none; an empty substring is found at 1.
ROW_FN(bit_position)
{
    UNUSED_ROW;
    const bits str = bits_of(a[0]), sub = bits_of(a[1]);
    o.i32 = 0;
    if (sub.n == 0)
        return o.i32 = 1, true;
    for (uint32_t s = 0; s + sub.n <= str.n; ++s)
    {
        uint32_t k = 0;
        while (k < sub.n && str.get(s + k) == sub.get(k))
            ++k;
        if (k == sub.n)
            return o.i32 = static_cast<int32_t>(s + 1), true;
    }
    return true;
}

// int4 or int8 to bit: all its bits; the cast's typmod then keeps the low n of them (db_exec_eval's cast_value).
template <type_oid I>
ROW_FN(int_to_bit)
{
    UNUSED_ROW;
    const uint32_t width = I == types::int4 ? 32 : 64;
    const uint64_t v = I == types::int4 ? static_cast<uint32_t>(a[0].i32) : static_cast<uint64_t>(a[0].i64);
    bits r;
    r.resize(width);
    for (uint32_t i = 0; i < width; ++i)
        r.set(i, (v >> (width - 1 - i)) & 1);
    o = bits_out(cx, r);
    return true;
}

// bit to int4 or int8: the low bits, 22003 past the width.
template <type_oid I>
ROW_FN(bit_to_int)
{
    UNUSED_ROW;
    const bits x = bits_of(a[0]);
    const uint32_t width = I == types::int4 ? 32 : 64;
    if (x.n > width)
    {
        e = err("22003", I == types::int4 ? "integer out of range" : "bigint out of range");
        return false;
    }
    uint64_t v = 0;
    for (uint32_t i = 0; i < x.n; ++i)
        v = (v << 1) | (x.get(i) ? 1 : 0);
    if (I == types::int4)
        o.i32 = static_cast<int32_t>(static_cast<uint32_t>(v));
    else
        o.i64 = static_cast<int64_t>(v);
    return true;
}

// ── timetz ──────────────────────────────────────────────────────────────────

struct tz_value
{
    int64_t us{0};
    int32_t west{0};
};

tz_value tz_of(const datum& d)
{
    tz_value v;
    decode_timetz(sv(d), v.us, v.west);
    return v;
}

int64_t wrap_day(int64_t us)
{
    us %= dt::usecs_per_day;
    return us < 0 ? us + dt::usecs_per_day : us;
}

ROW_FN(timetz_to_time)
{
    UNUSED_ROW;
    o.i64 = tz_of(a[0]).us;
    return true;
}

// time to timetz: the session's offset today, as time_timetz takes it.
ROW_FN(time_to_timetz)
{
    UNUSED_ROW;
    const int32_t east = dt::utc_offset(session_zone(cx), cx.xact_ts / dt::usecs_per_sec + 10957LL * 86400);
    o = bytes_out(cx, encode_timetz(a[0].i64, -east));
    return true;
}

ROW_FN(timestamptz_to_timetz)
{
    UNUSED_ROW;
    if (a[0].i64 == dt::ts_pos_inf || a[0].i64 == dt::ts_neg_inf)
    {
        on = true;
        return true;
    }
    const int32_t east = dt::utc_offset(session_zone(cx), a[0].i64 / dt::usecs_per_sec + 10957LL * 86400);
    const int64_t local = a[0].i64 + static_cast<int64_t>(east) * dt::usecs_per_sec;
    o = bytes_out(cx, encode_timetz(wrap_day(local), -east));
    return true;
}

// timetz + interval, interval + timetz and timetz - interval: the time part of the interval alone, wrapped.
template <int K>   // 0 timetz + interval, 1 interval + timetz, 2 timetz - interval
ROW_FN(timetz_interval)
{
    UNUSED_ROW;
    if (dt::interval_infinite(a[K == 1 ? 0 : 1].iv))
    {
        e = err("22008", K == 2 ? "cannot subtract infinite interval from time" : "cannot add infinite interval to time");
        return false;
    }
    const tz_value v = tz_of(a[K == 1 ? 1 : 0]);
    const int64_t m = a[K == 1 ? 0 : 1].iv.micros;
    const int64_t d = K == 2 ? -(m % dt::usecs_per_day) : m % dt::usecs_per_day;
    o = bytes_out(cx, encode_timetz(wrap_day(v.us + d), v.west));
    return true;
}

// timezone(interval, x), AT TIME ZONE INTERVAL: a fixed offset east of UTC, refused infinite or with days or months.
bool interval_zone(eval_context& cx, const interval_v& iv, int64_t& east_us, db_error& e)
{
    if (dt::interval_infinite(iv) || iv.days || iv.months)
    {
        std::string s;
        datum d{};
        d.iv = iv;
        to_text({types::interval, -1}, d, s, cx.tz);
        e = err("22023", "interval time zone \"" + s + "\" must " +
                             (dt::interval_infinite(iv) ? "be finite" : "not include months or days"));
        return false;
    }
    east_us = iv.micros;
    return true;
}

template <int W>   // 0 timestamptz to timestamp, 1 timestamp to timestamptz, 2 timetz
ROW_FN(timezone_interval_fn)
{
    UNUSED_ROW;
    int64_t east = 0;
    if (!interval_zone(cx, a[0].iv, east, e))
        return false;
    if (W == 2)
    {
        const tz_value v = tz_of(a[1]);
        const int64_t utc = v.us + static_cast<int64_t>(v.west) * dt::usecs_per_sec;
        o = bytes_out(cx, encode_timetz(wrap_day(utc + east), static_cast<int32_t>(-east / dt::usecs_per_sec)));
        return true;
    }
    const int64_t us = a[1].i64;
    if (us == dt::ts_pos_inf || us == dt::ts_neg_inf)
        return o.i64 = us, true;
    o.i64 = W == 0 ? us + east : us - east;
    return true;
}

// date + timetz: the instant of that local time at that zone.
template <bool DATE_FIRST>
ROW_FN(date_timetz)
{
    UNUSED_ROW;
    const int32_t days = DATE_FIRST ? a[0].i32 : a[1].i32;
    const tz_value v = tz_of(DATE_FIRST ? a[1] : a[0]);
    if (days == dt::date_pos_inf || days == dt::date_neg_inf)
        return o.i64 = days == dt::date_pos_inf ? dt::ts_pos_inf : dt::ts_neg_inf, true;
    if (days >= dt::ts_end_days)
    {
        e = err("22008", "date out of range for timestamp");
        return false;
    }
    o.i64 = static_cast<int64_t>(days) * dt::usecs_per_day + v.us + static_cast<int64_t>(v.west) * dt::usecs_per_sec;
    return true;
}

// CURRENT_TIME(p): the transaction's start as a time of day in the session's zone, with its offset.
ROW_FN(current_time_fn)
{
    UNUSED_ROW;
    const int32_t p = a.empty() ? -1 : a[0].i32;
    const int32_t east = dt::utc_offset(session_zone(cx), cx.xact_ts / dt::usecs_per_sec + 10957LL * 86400);
    const int64_t local = wrap_day(cx.xact_ts + static_cast<int64_t>(east) * dt::usecs_per_sec);
    o = bytes_out(cx, encode_timetz(dt::round_precision(local, std::min(p, 6)) % dt::usecs_per_day, -east));
    return true;
}

}   // namespace

void register_types(registry& g)
{
    using namespace types;
    // money
    add_op(g, "+", money, money, money, cash_op<'+'>, "+");
    add_op(g, "-", money, money, money, cash_op<'-'>);
    add_op(g, "*", money, int2, money, cash_mul_int<int2, true>, "*");
    add_op(g, "*", money, int4, money, cash_mul_int<int4, true>, "*");
    add_op(g, "*", money, int8, money, cash_mul_int<int8, true>, "*");
    add_op(g, "*", int2, money, money, cash_mul_int<int2, false>, "*");
    add_op(g, "*", int4, money, money, cash_mul_int<int4, false>, "*");
    add_op(g, "*", int8, money, money, cash_mul_int<int8, false>, "*");
    add_op(g, "*", money, float4, money, cash_mul_flt<float4, true>, "*");
    add_op(g, "*", money, float8, money, cash_mul_flt<float8, true>, "*");
    add_op(g, "*", float4, money, money, cash_mul_flt<float4, false>, "*");
    add_op(g, "*", float8, money, money, cash_mul_flt<float8, false>, "*");
    add_op(g, "/", money, int2, money, cash_div_int<int2>);
    add_op(g, "/", money, int4, money, cash_div_int<int4>);
    add_op(g, "/", money, int8, money, cash_div_int<int8>);
    add_op(g, "/", money, float4, money, cash_div_flt<float4>);
    add_op(g, "/", money, float8, money, cash_div_flt<float8>);
    add_op(g, "/", money, money, float8, cash_div_cash);
    add_agg(g, "sum", {money}, money, type_ref{money, -1}, cash_sum_step, nullptr, true);
    add_cast(g, int4, money, cast_context::assignment, int_to_cash<int4>);
    add_cast(g, int8, money, cast_context::assignment, int_to_cash<int8>);
    add_cast(g, types::numeric, money, cast_context::assignment, numeric_to_cash);
    add_cast(g, money, types::numeric, cast_context::assignment, cash_to_numeric);
    add_fn(g, "money", {int4}, money, int_to_cash<int4>);
    add_fn(g, "money", {int8}, money, int_to_cash<int8>);
    add_fn(g, "money", {types::numeric}, money, numeric_to_cash);
    add_fn(g, "numeric", {money}, types::numeric, cash_to_numeric);
    // macaddr and macaddr8
    add_fn(g, "trunc", {macaddr}, macaddr, mac_trunc);
    add_fn(g, "trunc", {macaddr8}, macaddr8, mac_trunc);
    add_fn(g, "macaddr8_set7bit", {macaddr8}, macaddr8, mac8_set7bit);
    for (const type_oid t : {macaddr, macaddr8})
    {
        add_op(g, "~", 0, t, t, mac_not);
        add_op(g, "&", t, t, t, mac_bit<'&'>);
        add_op(g, "|", t, t, t, mac_bit<'|'>);
    }
    add_cast(g, macaddr, macaddr8, cast_context::implicit, mac_to_mac8);
    add_cast(g, macaddr8, macaddr, cast_context::implicit, mac8_to_mac);
    add_fn(g, "macaddr8", {macaddr}, macaddr8, mac_to_mac8);
    add_fn(g, "macaddr", {macaddr8}, macaddr, mac8_to_mac);
    // bit and varbit: bit is binary-coercible to varbit and back, so the varbit forms serve both.
    add_cast(g, bit, varbit, cast_context::implicit, nullptr);
    add_cast(g, varbit, bit, cast_context::implicit, nullptr);
    add_cast(g, int4, bit, cast_context::explicit_, int_to_bit<int4>);
    add_cast(g, int8, bit, cast_context::explicit_, int_to_bit<int8>);
    add_cast(g, bit, int4, cast_context::explicit_, bit_to_int<int4>);
    add_cast(g, bit, int8, cast_context::explicit_, bit_to_int<int8>);
    add_op(g, "||", varbit, varbit, varbit, bit_cat);
    add_op(g, "&", bit, bit, bit, bit_logic<'&'>, "&");
    add_op(g, "|", bit, bit, bit, bit_logic<'|'>, "|");
    add_op(g, "#", bit, bit, bit, bit_logic<'#'>, "#");
    add_op(g, "~", 0, bit, bit, bit_not);
    add_op(g, "<<", bit, int4, bit, bit_shift<true>);
    add_op(g, ">>", bit, int4, bit, bit_shift<false>);
    add_fn(g, "length", {bit}, int4, bit_length_fn);
    add_fn(g, "bit_length", {bit}, int4, bit_length_fn);
    add_fn(g, "octet_length", {bit}, int4, bit_octet_length);
    add_fn(g, "bit_count", {bit}, int8, bit_count_fn);
    add_fn(g, "get_bit", {bit, int4}, int4, get_bit_fn);
    add_fn(g, "set_bit", {bit, int4, int4}, bit, set_bit_fn);
    add_fn(g, "substring", {bit, int4, int4}, bit, bit_substr<true>);
    add_fn(g, "substring", {bit, int4}, bit, bit_substr<false>);
    add_fn(g, "substr", {bit, int4, int4}, bit, bit_substr<true>);
    add_fn(g, "position", {bit, bit}, int4, bit_position);
    // timetz
    add_cast(g, timetz, time, cast_context::assignment, timetz_to_time);
    add_cast(g, time, timetz, cast_context::implicit, time_to_timetz);
    add_cast(g, timestamptz, timetz, cast_context::assignment, timestamptz_to_timetz);
    add_op(g, "+", timetz, interval, timetz, timetz_interval<0>, "+");
    add_op(g, "+", interval, timetz, timetz, timetz_interval<1>, "+");
    add_op(g, "-", timetz, interval, timetz, timetz_interval<2>);
    add_op(g, "+", date, timetz, timestamptz, date_timetz<true>, "+");
    add_op(g, "+", timetz, date, timestamptz, date_timetz<false>, "+");
    add_fn(g, "timezone", {interval, timestamptz}, timestamp, timezone_interval_fn<0>);
    add_fn(g, "timezone", {interval, timestamp}, timestamptz, timezone_interval_fn<1>);
    add_fn(g, "timezone", {interval, timetz}, timetz, timezone_interval_fn<2>);
    add_fn(g, "current_time", {}, timetz, current_time_fn, true, volatility::stable);
    add_fn(g, "current_time", {int4}, timetz, current_time_fn, true, volatility::stable);
    // pg_lsn
    add_fn(g, "pg_lsn", {types::numeric}, pg_lsn, lsn_from_numeric);
    add_op(g, "-", pg_lsn, pg_lsn, types::numeric, lsn_diff);
    add_fn(g, "pg_wal_lsn_diff", {pg_lsn, pg_lsn}, types::numeric, lsn_diff);
    add_op(g, "+", pg_lsn, types::numeric, pg_lsn, lsn_shift<'+', true>, "+");
    add_op(g, "+", types::numeric, pg_lsn, pg_lsn, lsn_shift<'+', false>, "+");
    add_op(g, "-", pg_lsn, types::numeric, pg_lsn, lsn_shift<'-', true>);
    add_fn(g, "pg_lsn_larger", {pg_lsn, pg_lsn}, pg_lsn, lsn_pick<true>);
    add_fn(g, "pg_lsn_smaller", {pg_lsn, pg_lsn}, pg_lsn, lsn_pick<false>);
    // oid8: from any integer implicitly, from oid by assignment, to int8 by assignment, all bit for bit past widening.
    add_cast(g, int8, oid8, cast_context::implicit, nullptr);
    add_cast(g, int2, oid8, cast_context::implicit, to_oid8<int2>);
    add_cast(g, int4, oid8, cast_context::implicit, to_oid8<int4>);
    add_cast(g, oid, oid8, cast_context::assignment, to_oid8<oid>);
    add_cast(g, oid8, int8, cast_context::assignment, nullptr);
    add_fn(g, "oid8", {oid}, oid8, to_oid8<oid>);
    add_fn(g, "oid8larger", {oid8, oid8}, oid8, lsn_pick<true>);
    add_fn(g, "oid8smaller", {oid8, oid8}, oid8, lsn_pick<false>);
    add_fn(g, "btoid8cmp", {oid8, oid8}, int4, oid8_cmp);
    add_fn(g, "hashoid8", {oid8}, int4, oid8_hash<false>);
    add_fn(g, "hashoid8extended", {oid8, int8}, int8, oid8_hash<true>);
}

}   // namespace socketley::sql::db::fn
