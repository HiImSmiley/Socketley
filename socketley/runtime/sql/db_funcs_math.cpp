// Mathematics past the core operators (plan sqldb_P61 6.3), as Postgres 18's int.c, int8.c, float.c and numeric.c
// answer them: gcd, lcm, factorial, div, the scale functions, width_bucket, the hyperbolic, gamma, error and degree
// functions, and the variance and standard deviation aggregates.
#include <cerrno>
#include <cmath>
#include <cstring>
#include <ctime>
#include <sys/random.h>
#include <limits>

#include "../../shared/crypto/mac.h"
#include "../../shared/sql/sql_parse.h"
#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

bool out_of_range(db_error& e, const char* msg = "integer out of range")
{
    e = err("22003", msg);
    return false;
}

bool overflow(db_error& e) { return out_of_range(e, "value out of range: overflow"); }
bool underflow(db_error& e) { return out_of_range(e, "value out of range: underflow"); }
bool input_range(db_error& e) { return out_of_range(e, "input is out of range"); }

// int4gcd_internal and int8gcd_internal: Euclid over negative values, so the minimum survives until it cannot.
template <class I>
bool gcd_of(I a1, I a2, I& out, db_error& e)
{
    const char* const msg = sizeof(I) == 4 ? "integer out of range" : "bigint out of range";
    constexpr I lo = std::numeric_limits<I>::min();
    const I n1 = a1 < 0 ? a1 : static_cast<I>(-a1);
    const I n2 = a2 < 0 ? a2 : static_cast<I>(-a2);
    if (n1 > n2)
        std::swap(a1, a2);
    if (a1 == lo)
    {
        if (a2 == 0 || a2 == lo)
            return out_of_range(e, msg);
        if (a2 == -1)
            return out = 1, true;
    }
    while (a2 != 0)
    {
        const I t = a2;
        a2 = static_cast<I>(a1 % a2);
        a1 = t;
    }
    out = a1 < 0 ? static_cast<I>(-a1) : a1;
    return true;
}

template <class I>
I arg_of(const datum& d)
{
    if constexpr (sizeof(I) == 4)
        return d.i32;
    else
        return d.i64;
}

template <class I>
void put(datum& o, I v)
{
    if constexpr (sizeof(I) == 4)
        o.i32 = v;
    else
        o.i64 = v;
}

template <class I>
ROW_FN(gcd_int)
{
    UNUSED_ROW;
    I r = 0;
    if (!gcd_of<I>(arg_of<I>(a[0]), arg_of<I>(a[1]), r, e))
        return false;
    put<I>(o, r);
    return true;
}

template <class I>
ROW_FN(lcm_int)
{
    UNUSED_ROW;
    const char* const msg = sizeof(I) == 4 ? "integer out of range" : "bigint out of range";
    I a1 = arg_of<I>(a[0]);
    const I a2 = arg_of<I>(a[1]);
    if (a1 == 0 || a2 == 0)
        return put<I>(o, 0), true;
    I g = 0;
    if (!gcd_of<I>(a1, a2, g, e))
        return false;
    a1 = static_cast<I>(a1 / g);
    I r = 0;
    if (__builtin_mul_overflow(a1, a2, &r) || r == std::numeric_limits<I>::min())
        return out_of_range(e, msg);
    put<I>(o, r < 0 ? static_cast<I>(-r) : r);
    return true;
}

// gcd_var: Euclid by mod, the result positive at the larger display scale.
numeric gcd_num(const numeric& x, const numeric& y)
{
    const int32_t sc = std::max(x.scale(), y.scale());
    numeric a = x.abs(), b = y.abs();
    if (a.compare(b) < 0)
        std::swap(a, b);
    while (!b.zero())
    {
        numeric m;
        numeric::mod(a, b, m);
        a = std::move(b);
        b = std::move(m);
    }
    return a.abs().round(sc);
}

ROW_FN(gcd_numeric)
{
    UNUSED_ROW;
    const numeric& x = *a[0].num;
    const numeric& y = *a[1].num;
    numeric nan;
    numeric::parse("NaN", nan);
    o.num = cx.out->own(!x.finite() || !y.finite() ? nan : gcd_num(x, y));
    return true;
}

ROW_FN(lcm_numeric)
{
    UNUSED_ROW;
    const numeric& x = *a[0].num;
    const numeric& y = *a[1].num;
    if (!x.finite() || !y.finite())
    {
        numeric nan;
        numeric::parse("NaN", nan);
        o.num = cx.out->own(std::move(nan));
        return true;
    }
    const int32_t sc = std::max(x.scale(), y.scale());
    if (x.zero() || y.zero())
    {
        o.num = cx.out->own(numeric::from_int(0).round(sc));
        return true;
    }
    numeric q;
    numeric::div_trunc(x, gcd_num(x, y), 0, q);
    numeric r = numeric::mul(y, q).round(y.scale()).abs().round(sc);
    if (r.overflows())
    {
        e = err("22003", "value overflows numeric format");
        return false;
    }
    o.num = cx.out->own(std::move(r));
    return true;
}

ROW_FN(numeric_inc_fn)
{
    UNUSED_ROW;
    o.num = cx.out->own(numeric::add(*a[0].num, numeric::from_int(1)));
    return true;
}

ROW_FN(factorial_fn)
{
    UNUSED_ROW;
    int64_t v = a[0].i64;
    if (v < 0)
        return out_of_range(e, "factorial of a negative number is undefined");
    if (v > 32177)
        return out_of_range(e, "value overflows numeric format");
    numeric r = numeric::from_int(v <= 1 ? 1 : v);
    // Each product grows: the deadline is looked at every 64 of them, inside the call.
    const numeric::watch w(cx.deadline_us, cx.now_us);
    for (--v; v > 1; --v)
    {
        if ((v & 63) == 0 && numeric::past_deadline())
        {
            e = err("57014", "canceling statement due to statement timeout");
            return false;
        }
        r = numeric::mul(r, numeric::from_int(v));
    }
    o.num = cx.out->own(std::move(r));
    return true;
}

// numeric_div_trunc: the quotient truncated to an integer, the infinities as their signs say.
ROW_FN(div_numeric)
{
    UNUSED_ROW;
    const numeric& x = *a[0].num;
    const numeric& y = *a[1].num;
    numeric r;
    if (x.what() == numeric::kind::nan || y.what() == numeric::kind::nan || (!x.finite() && !y.finite()))
        numeric::parse("NaN", r);
    else if (!x.finite())
    {
        if (y.zero())
        {
            e = err("22012", "division by zero");
            return false;
        }
        numeric::parse(x.negative() != y.negative() ? "-Infinity" : "Infinity", r);
    }
    else if (!y.finite())
        r = numeric::from_int(0);
    else if (!numeric::div_trunc(x, y, 0, r))
    {
        e = err("22012", "division by zero");
        return false;
    }
    o.num = cx.out->own(std::move(r));
    return true;
}

// The fewest digits after the point that keep the value.
int32_t min_scale_of(const numeric& v)
{
    const std::string t = v.text();
    const size_t dot = t.find('.');
    if (dot == std::string::npos)
        return 0;
    size_t end = t.size();
    while (end > dot + 1 && t[end - 1] == '0')
        --end;
    return static_cast<int32_t>(end - dot - 1);
}

ROW_FN(scale_fn)
{
    UNUSED_ROW;
    if (!a[0].num->finite())
        return on = true, true;
    o.i32 = a[0].num->scale();
    return true;
}

ROW_FN(min_scale_fn)
{
    UNUSED_ROW;
    if (!a[0].num->finite())
        return on = true, true;
    o.i32 = min_scale_of(*a[0].num);
    return true;
}

ROW_FN(trim_scale_fn)
{
    UNUSED_ROW;
    const numeric& v = *a[0].num;
    o.num = cx.out->own(v.finite() ? v.round(min_scale_of(v)) : numeric(v));
    return true;
}

bool bucket_error(db_error& e, const char* msg)
{
    e = err("2201G", msg);
    return false;
}

ROW_FN(width_bucket_float8)
{
    UNUSED_ROW;
    const double op = a[0].f64, b1 = a[1].f64, b2 = a[2].f64;
    const int32_t count = a[3].i32;
    if (count <= 0)
        return bucket_error(e, "count must be greater than zero");
    if (std::isnan(op) || std::isnan(b1) || std::isnan(b2))
        return bucket_error(e, "operand, lower bound, and upper bound cannot be NaN");
    if (std::isinf(b1) || std::isinf(b2))
        return bucket_error(e, "lower and upper bounds must be finite");
    if (b1 == b2)
        return bucket_error(e, "lower bound cannot equal upper bound");
    const bool up = b1 < b2;
    int32_t r = 0;
    if (up ? op < b1 : op > b1)
        r = 0;
    else if (up ? op >= b2 : op <= b2)
    {
        if (__builtin_add_overflow(count, 1, &r))
            return out_of_range(e);
    }
    else
    {
        double f = up ? (op - b1) / (b2 - b1) : (b1 - op) / (b1 - b2);
        if (std::isinf(up ? b2 - b1 : b1 - b2))
            f = up ? (op / 2 - b1 / 2) / (b2 / 2 - b1 / 2) : (b1 / 2 - op / 2) / (b1 / 2 - b2 / 2);
        r = static_cast<int32_t>(count * f);
        if (r >= count)
            r = count - 1;
        ++r;
    }
    o.i32 = r;
    return true;
}

ROW_FN(width_bucket_numeric)
{
    UNUSED_ROW;
    const numeric& op = *a[0].num;
    const numeric& b1 = *a[1].num;
    const numeric& b2 = *a[2].num;
    const int32_t count = a[3].i32;
    if (count <= 0)
        return bucket_error(e, "count must be greater than zero");
    const auto nan = [](const numeric& v) { return v.what() == numeric::kind::nan; };
    if (nan(op) || nan(b1) || nan(b2))
        return bucket_error(e, "operand, lower bound, and upper bound cannot be NaN");
    if (!b1.finite() || !b2.finite())
        return bucket_error(e, "lower and upper bounds must be finite");
    const int c = b1.compare(b2);
    if (c == 0)
        return bucket_error(e, "lower bound cannot equal upper bound");
    int64_t r = 0;
    if (c < 0 ? op.compare(b1) < 0 : op.compare(b1) > 0)
        r = 0;
    else if (c < 0 ? op.compare(b2) >= 0 : op.compare(b2) <= 0)
        r = static_cast<int64_t>(count) + 1;
    else
    {
        // compute_bucket: (operand - bound1) * count / (bound2 - bound1), truncated, plus one.
        numeric q;
        numeric::div_trunc(numeric::mul(numeric::sub(op, b1), numeric::from_int(count)), numeric::sub(b2, b1), 0, q);
        q.to_int64(r);
        ++r;
    }
    if (r > INT32_MAX)
        return out_of_range(e);
    o.i32 = static_cast<int32_t>(r);
    return true;
}

// ── floats ──────────────────────────────────────────────────────────────────

template <int K>   // 0 sinh, 1 cosh, 2 tanh, 3 asinh, 4 acosh, 5 atanh, 6 erf, 7 erfc, 8 lgamma, 9 gamma
ROW_FN(float_fn)
{
    UNUSED_ROW;
    const double x = a[0].f64;
    double r = 0;
    errno = 0;
    switch (K)
    {
    case 0:
        r = std::sinh(x);
        if (errno == ERANGE)
            r = x < 0 ? -HUGE_VAL : HUGE_VAL;
        break;
    case 1:
        r = std::cosh(x);
        if (errno == ERANGE)
            r = HUGE_VAL;
        if (r == 0.0)
            return underflow(e);
        break;
    case 2:
        r = std::tanh(x);
        if (std::isinf(r))
            return overflow(e);
        break;
    case 3: r = std::asinh(x); break;
    case 4:
        if (x < 1.0)
            return input_range(e);
        r = std::acosh(x);
        break;
    case 5:
        if (x < -1.0 || x > 1.0)
            return input_range(e);
        r = x == -1.0 ? -HUGE_VAL : x == 1.0 ? HUGE_VAL : std::atanh(x);
        break;
    case 6:
    case 7:
        r = K == 6 ? std::erf(x) : std::erfc(x);
        if (std::isinf(r))
            return overflow(e);
        break;
    case 8:
        r = std::lgamma(x);
        if (errno == ERANGE || (std::isinf(r) && !std::isinf(x)))
            return overflow(e);
        break;
    case 9:
        if (std::isnan(x))
            r = x;
        else if (std::isinf(x))
        {
            if (x < 0)
                return overflow(e);
            r = x;
        }
        else
        {
            r = std::tgamma(x);
            if (errno != 0 || std::isinf(r) || std::isnan(r))
                return r != 0.0 ? overflow(e) : underflow(e);
            if (r == 0.0)
                return underflow(e);
        }
        break;
    }
    o.f64 = r;
    return true;
}

// The degree functions, exact at the multiples of 30 and 45 degrees as Postgres' sind_q1 and cosd_q1 make them.
constexpr double radians_per_degree = 0.0174532925199432957692;

struct degree_constants
{
    double sin_30, one_minus_cos_60, asin_0_5, acos_0_5, atan_1_0, tan_45, cot_45;
};

double sind_0_to_30(const degree_constants& k, double x)
{
    const volatile double s = std::sin(x * radians_per_degree);
    return (s / k.sin_30) / 2.0;
}

double cosd_0_to_60(const degree_constants& k, double x)
{
    const volatile double c = 1.0 - std::cos(x * radians_per_degree);
    return 1.0 - (c / k.one_minus_cos_60) / 2.0;
}

double sind_q1(const degree_constants& k, double x) { return x <= 30.0 ? sind_0_to_30(k, x) : cosd_0_to_60(k, 90.0 - x); }
double cosd_q1(const degree_constants& k, double x) { return x <= 60.0 ? cosd_0_to_60(k, x) : sind_0_to_30(k, 90.0 - x); }

const degree_constants& degrees()
{
    static const degree_constants k = [] {
        // Through volatile, so the compiler folds none of them differently from the run-time values.
        volatile double thirty = 30.0, sixty = 60.0, half = 0.5, one = 1.0, forty_five = 45.0;
        degree_constants c{};
        c.sin_30 = std::sin(thirty * radians_per_degree);
        c.one_minus_cos_60 = 1.0 - std::cos(sixty * radians_per_degree);
        c.asin_0_5 = std::asin(half);
        c.acos_0_5 = std::acos(half);
        c.atan_1_0 = std::atan(one);
        c.tan_45 = sind_q1(c, forty_five) / cosd_q1(c, forty_five);
        c.cot_45 = cosd_q1(c, forty_five) / sind_q1(c, forty_five);
        return c;
    }();
    return k;
}

double asind_q1(const degree_constants& k, double x)
{
    if (x <= 0.5)
    {
        const volatile double s = std::asin(x);
        return (s / k.asin_0_5) * 30.0;
    }
    const volatile double c = std::acos(x);
    return 90.0 - (c / k.acos_0_5) * 60.0;
}

double acosd_q1(const degree_constants& k, double x)
{
    if (x <= 0.5)
    {
        const volatile double s = std::asin(x);
        return 90.0 - (s / k.asin_0_5) * 30.0;
    }
    const volatile double c = std::acos(x);
    return (c / k.acos_0_5) * 60.0;
}

template <int K>   // 0 sind, 1 cosd, 2 tand, 3 cotd
ROW_FN(degree_fn)
{
    UNUSED_ROW;
    double x = a[0].f64;
    if (std::isnan(x))
        return o.f64 = x, true;
    if (std::isinf(x))
        return input_range(e);
    const degree_constants& k = degrees();
    int sign = 1;
    x = std::fmod(x, 360.0);
    if (x < 0.0)
    {
        x = -x;
        if (K != 1)
            sign = -sign;
    }
    if (x > 180.0)
    {
        x = 360.0 - x;
        if (K != 1)
            sign = -sign;
    }
    if (x > 90.0)
    {
        x = 180.0 - x;
        if (K != 0)
            sign = -sign;
    }
    double r = 0;
    if (K == 0)
        r = sign * sind_q1(k, x);
    else if (K == 1)
        r = sign * cosd_q1(k, x);
    else
    {
        const volatile double t = K == 2 ? sind_q1(k, x) / cosd_q1(k, x) : cosd_q1(k, x) / sind_q1(k, x);
        r = sign * (t / (K == 2 ? k.tan_45 : k.cot_45));
        if (r == 0.0)
            r = 0.0;
    }
    if (K < 2 && std::isinf(r))
        return overflow(e);
    o.f64 = r;
    return true;
}

template <int K>   // 0 asind, 1 acosd, 2 atand
ROW_FN(arc_degree_fn)
{
    UNUSED_ROW;
    const double x = a[0].f64;
    if (std::isnan(x))
        return o.f64 = x, true;
    const degree_constants& k = degrees();
    double r = 0;
    if (K == 2)
    {
        const volatile double t = std::atan(x);
        r = (t / k.atan_1_0) * 45.0;
    }
    else
    {
        if (x < -1.0 || x > 1.0)
            return input_range(e);
        if (K == 0)
            r = x >= 0.0 ? asind_q1(k, x) : -asind_q1(k, -x);
        else
            r = x >= 0.0 ? acosd_q1(k, x) : 90.0 + asind_q1(k, -x);
    }
    if (std::isinf(r))
        return overflow(e);
    o.f64 = r;
    return true;
}

ROW_FN(atan2d_fn)
{
    UNUSED_ROW;
    const double y = a[0].f64, x = a[1].f64;
    if (std::isnan(y) || std::isnan(x))
        return o.f64 = std::nan(""), true;
    const volatile double t = std::atan2(y, x);
    const double r = (t / degrees().atan_1_0) * 45.0;
    if (std::isinf(r))
        return overflow(e);
    o.f64 = r;
    return true;
}

// ── variance and standard deviation ─────────────────────────────────────────

// float8_accum: N, Sx and Sxx by Youngs and Cramer, Sxx NaN once an infinity or NaN came in.
template <type_oid T>
ROW_FN(float_var_step)
{
    UNUSED_ROW;
    double t[3] = {0, 0, 0};
    if (!n[0])
        std::memcpy(t, a[0].s.p, sizeof t);
    const double v = T == types::float4 ? a[1].f32 : a[1].f64;
    const double prev_n = t[0], prev_sx = t[1];
    double N = t[0] + 1.0, Sx = t[1] + v, Sxx = t[2];
    if (prev_n > 0.0)
    {
        const double tmp = v * N - Sx;
        Sxx += tmp * tmp / (N * prev_n);
        if (std::isinf(Sx) || std::isinf(Sxx))
        {
            if (!std::isinf(prev_sx) && !std::isinf(v))
                return overflow(e);
            Sxx = std::nan("");
        }
    }
    else if (std::isnan(v) || std::isinf(v))
        Sxx = std::nan("");
    const double r[3] = {N, Sx, Sxx};
    o.s = cx.out->own(std::string(reinterpret_cast<const char*>(r), sizeof r));
    return true;
}

template <bool SAMPLE, bool ROOT>
ROW_FN(float_var_final)
{
    UNUSED_ROW;
    double t[3];
    std::memcpy(t, a[0].s.p, sizeof t);
    if (SAMPLE ? t[0] <= 1.0 : t[0] == 0.0)
        return on = true, true;
    const double v = t[2] / (SAMPLE ? t[0] - 1.0 : t[0]);
    o.f64 = ROOT ? std::sqrt(v) : v;
    return true;
}

// do_numeric_accum's state: N, the NaN and infinity counts, then sum(x) and sum(x*x) with all their digits.
struct num_var_state
{
    int64_t n{0}, nan{0}, pinf{0}, ninf{0};
    numeric sx, sx2;
};

num_var_state read_state(const datum& d)
{
    num_var_state s;
    std::memcpy(&s.n, d.s.p, 8);
    std::memcpy(&s.nan, d.s.p + 8, 8);
    std::memcpy(&s.pinf, d.s.p + 16, 8);
    std::memcpy(&s.ninf, d.s.p + 24, 8);
    uint32_t l = 0;
    std::memcpy(&l, d.s.p + 32, 4);
    numeric::load(std::string_view(d.s.p + 36, l), s.sx);
    numeric::load(std::string_view(d.s.p + 36 + l, d.s.n - 36 - l), s.sx2);
    return s;
}

template <type_oid T>
ROW_FN(num_var_step)
{
    UNUSED_ROW;
    num_var_state s;
    if (!n[0])
        s = read_state(a[0]);
    const numeric x = T == types::numeric ? *a[1].num
                      : T == types::int2  ? numeric::from_int(a[1].i16)
                      : T == types::int4  ? numeric::from_int(a[1].i32)
                                          : numeric::from_int(a[1].i64);
    switch (x.what())
    {
    case numeric::kind::nan: ++s.nan; break;
    case numeric::kind::pos_inf: ++s.pinf; break;
    case numeric::kind::neg_inf: ++s.ninf; break;
    case numeric::kind::finite:
        ++s.n;
        s.sx = numeric::add(s.sx, x);
        s.sx2 = numeric::add(s.sx2, numeric::mul_exact(x, x));
        break;
    }
    std::string out(36, '\0');
    std::memcpy(out.data(), &s.n, 8);
    std::memcpy(out.data() + 8, &s.nan, 8);
    std::memcpy(out.data() + 16, &s.pinf, 8);
    std::memcpy(out.data() + 24, &s.ninf, 8);
    s.sx.save(out);
    const auto l = static_cast<uint32_t>(out.size() - 36);
    std::memcpy(out.data() + 32, &l, 4);
    s.sx2.save(out);
    o.s = cx.out->own(std::move(out));
    return true;
}

template <bool SAMPLE, bool ROOT>
ROW_FN(num_var_final)
{
    UNUSED_ROW;
    const num_var_state s = read_state(a[0]);
    const int64_t total = s.n + s.nan + s.pinf + s.ninf;
    if (total == 0 || (SAMPLE && total <= 1))
        return on = true, true;
    numeric r;
    if (s.nan || s.pinf || s.ninf)
        numeric::parse("NaN", r);
    else
        r = numeric::variance(numeric::from_int(s.n), s.sx, s.sx2, SAMPLE, ROOT);
    o.num = cx.out->own(std::move(r));
    return true;
}

ROW_FN(pg_input_is_valid_fn)
{
    UNUSED_ROW;
    db_error input_err;
    if (!input_check(sv(a[0]), sv(a[1]), &session_zone(cx), input_err, e, cx.host))
        return false;
    o.b = !input_err;
    return true;
}

// pg_sleep: the statement waits on the session's timer, the loop runs on meanwhile.
ROW_FN(pg_sleep_fn)
{
    UNUSED_ROW;
    o = datum{};
    if (!cx.host || std::isnan(a[0].f64) || a[0].f64 <= 0)
        return true;
    if (cx.host->sleep(a[0].f64, cx.ready) == session_host::answer::wait)
    {
        e = err("!wait", "");
        return false;
    }
    return true;
}

// MySQL's SLEEP(n): pg_sleep's wait, answering 0.
ROW_FN(my_sleep_fn)
{
    if (!pg_sleep_fn(cx, a, n, o, on, e))
        return false;
    o.i32 = 0;
    return true;
}

// num_nulls and num_nonnulls over their arguments (VARIADIC arrays expanded by the caller).
template <bool NULLS>
ROW_FN(num_nulls_fn)
{
    UNUSED_ROW;
    int32_t k = 0;
    for (size_t i = 0; i < a.size(); ++i)
        k += n[i] == NULLS ? 1 : 0;
    o.i32 = k;
    return true;
}

// pg_typeof: the argument's type, NULL or not.
ROW_FN(pg_typeof_fn)
{
    UNUSED_ROW;
    o.i32 = cx.types.empty() ? 0 : static_cast<int32_t>(cx.types[0]);
    return true;
}

// to_bin and to_oct: the two's complement of a negative value, as to_hex writes it.
template <int BASE, bool WIDE>
ROW_FN(to_base_fn)
{
    UNUSED_ROW;
    uint64_t v = WIDE ? static_cast<uint64_t>(a[0].i64) : static_cast<uint32_t>(a[0].i32);
    std::string s;
    do
    {
        s.insert(s.begin(), static_cast<char>('0' + v % BASE));
        v /= BASE;
    } while (v);
    o = bytes_out(cx, std::move(s));
    return true;
}

// bytea to int2/4/8 (big-endian, refused past the width) and back (int2send's bytes), as Postgres 18 casts them.
template <int W>
ROW_FN(bytea_to_int_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]);
    if (b.size() > static_cast<size_t>(W))
        return out_of_range(e, W == 2 ? "smallint out of range" : W == 4 ? "integer out of range" : "bigint out of range");
    uint64_t v = 0;
    for (const char c : b)
        v = (v << 8) | static_cast<unsigned char>(c);
    if (W == 2)
        o.i16 = static_cast<int16_t>(static_cast<uint16_t>(v));
    else if (W == 4)
        o.i32 = static_cast<int32_t>(static_cast<uint32_t>(v));
    else
        o.i64 = static_cast<int64_t>(v);
    return true;
}

template <int W>
ROW_FN(int_to_bytea_fn)
{
    UNUSED_ROW;
    const uint64_t v = W == 2 ? static_cast<uint16_t>(a[0].i16) : W == 4 ? static_cast<uint32_t>(a[0].i32)
                                                                     : static_cast<uint64_t>(a[0].i64);
    std::string s(static_cast<size_t>(W), '\0');
    for (int k = 0; k < W; ++k)
        s[static_cast<size_t>(k)] = static_cast<char>(v >> (8 * (W - 1 - k)));
    o = bytes_out(cx, std::move(s));
    return true;
}

// uuid and bytea, both ways as Postgres 19 casts them: the sixteen bytes in their order.
ROW_FN(bytea_to_uuid_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]);
    if (b.size() != 16)
    {
        e = err("22P03", "invalid input length for type uuid");
        e.detail = "Expected 16 bytes, got " + std::to_string(b.size()) + ".";
        return false;
    }
    std::memcpy(o.uuid, b.data(), 16);
    return true;
}

ROW_FN(uuid_to_bytea_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, std::string(reinterpret_cast<const char*>(a[0].uuid), 16));
    return true;
}

// error_on_null: the argument itself, or 22004 where it is NULL.
ROW_FN(error_on_null_fn)
{
    UNUSED_ROW;
    if (n[0])
    {
        e = err("22004", "null value not allowed");
        return false;
    }
    o = a[0];
    return true;
}

// A tid's block as bigint and its item as integer.
ROW_FN(tid_block_fn)
{
    UNUSED_ROW;
    o.i64 = static_cast<int64_t>(static_cast<uint64_t>(a[0].i64) >> 16);
    return true;
}

ROW_FN(tid_offset_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(a[0].i64 & 0xffff);
    return true;
}

// ── uuid ────────────────────────────────────────────────────────────────────

bool random_bytes(uint8_t* p, size_t n, db_error& e)
{
    while (n)
    {
        const ssize_t r = getrandom(p, n, 0);
        if (r <= 0)
        {
            if (r < 0 && errno == EINTR)
                continue;
            e = err("58000", "could not generate random values");
            return false;
        }
        p += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

ROW_FN(uuidv4_fn)
{
    UNUSED_ROW;
    if (!random_bytes(o.uuid, 16, e))
        return false;
    o.uuid[6] = static_cast<uint8_t>((o.uuid[6] & 0x0f) | 0x40);
    o.uuid[8] = static_cast<uint8_t>((o.uuid[8] & 0x3f) | 0x80);
    return true;
}

// uuid-ossp's: name-based (v3 MD5, v5 SHA-1), time-based (v1, v1mc with a random multicast node), nil, namespaces.
void uuid_version(uint8_t* u, uint8_t version)
{
    u[6] = static_cast<uint8_t>((u[6] & 0x0f) | (version << 4));
    u[8] = static_cast<uint8_t>((u[8] & 0x3f) | 0x80);
}

template <int Version>
ROW_FN(uuid_named_fn)
{
    UNUSED_ROW;
    std::string in(reinterpret_cast<const char*>(a[0].uuid), 16);
    in.append(sv(a[1]));
    const std::string d = crypto::digest(Version == 3 ? EVP_md5() : EVP_sha1(), in);
    std::memcpy(o.uuid, d.data(), 16);
    uuid_version(o.uuid, Version);
    return true;
}

// v1 takes the process's random node, v1mc a new one per call; both carry the multicast bit RFC 4122 4.5 asks of a
// node that is not a MAC address.
template <bool PerCall>
ROW_FN(uuid_time_fn)
{
    UNUSED_ROW;
    static uint8_t node[6];
    static bool have_node = false;
    uint8_t fresh[6];
    uint8_t* nd = PerCall ? fresh : node;
    if (PerCall || !have_node)
    {
        if (!random_bytes(nd, 6, e))
            return false;
        nd[0] |= 0x01;
        have_node = have_node || !PerCall;
    }
    uint8_t seq[2];
    if (!random_bytes(seq, 2, e))
        return false;
    timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    // 100 ns intervals since 1582-10-15, the Gregorian reform.
    const uint64_t t = static_cast<uint64_t>(ts.tv_sec) * 10000000u + static_cast<uint64_t>(ts.tv_nsec) / 100u +
                       0x01B21DD213814000ull;
    const uint32_t low = static_cast<uint32_t>(t);
    const uint16_t mid = static_cast<uint16_t>(t >> 32), high = static_cast<uint16_t>((t >> 48) & 0x0fff);
    o.uuid[0] = static_cast<uint8_t>(low >> 24);
    o.uuid[1] = static_cast<uint8_t>(low >> 16);
    o.uuid[2] = static_cast<uint8_t>(low >> 8);
    o.uuid[3] = static_cast<uint8_t>(low);
    o.uuid[4] = static_cast<uint8_t>(mid >> 8);
    o.uuid[5] = static_cast<uint8_t>(mid);
    o.uuid[6] = static_cast<uint8_t>(high >> 8);
    o.uuid[7] = static_cast<uint8_t>(high);
    o.uuid[8] = seq[0];
    o.uuid[9] = seq[1];
    std::memcpy(o.uuid + 10, nd, 6);
    uuid_version(o.uuid, 1);
    return true;
}

// uuid_nil and the RFC 4122 namespaces: 6ba7b81X-9dad-11d1-80b4-00c04fd430c8.
template <int Ns>
ROW_FN(uuid_const_fn)
{
    UNUSED_ROW;
    static constexpr uint8_t base[16] = {0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
                                         0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8};
    if (Ns < 0)
        std::memset(o.uuid, 0, 16);
    else
    {
        std::memcpy(o.uuid, base, 16);
        o.uuid[3] = static_cast<uint8_t>(0x10 + Ns);
    }
    return true;
}

// get_real_time_ns_ascending: the clock in nanoseconds, each call past the one before by the 12 sub-millisecond bits'
// step, so a session's version 7 ids sort in the order they were made.
int64_t real_time_ns_ascending()
{
    thread_local int64_t previous = 0;
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    int64_t ns = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
    constexpr int64_t step = 1000000 / (1 << 12) + 1;
    if (previous + step >= ns)
        ns = previous + step;
    previous = ns;
    return ns;
}

// generate_uuidv7: 48 bits of Unix milliseconds, 12 of the millisecond's fraction, random bits, version 7.
bool make_uuidv7(uint64_t unix_ms, uint32_t sub_ns, uint8_t* u, db_error& e)
{
    for (int k = 0; k < 6; ++k)
        u[k] = static_cast<uint8_t>(unix_ms >> (40 - 8 * k));
    const uint32_t frac = static_cast<uint32_t>((static_cast<uint64_t>(sub_ns) << 12) / 1000000);
    u[6] = static_cast<uint8_t>(frac >> 8);
    u[7] = static_cast<uint8_t>(frac);
    if (!random_bytes(u + 8, 8, e))
        return false;
    u[6] = static_cast<uint8_t>((u[6] & 0x0f) | 0x70);
    u[8] = static_cast<uint8_t>((u[8] & 0x3f) | 0x80);
    return true;
}

ROW_FN(uuidv7_fn)
{
    UNUSED_ROW;
    const int64_t ns = real_time_ns_ascending();
    if (a.empty())
        return make_uuidv7(static_cast<uint64_t>(ns / 1000000), static_cast<uint32_t>(ns % 1000000), o.uuid, e);
    // uuidv7(shift): the clock moved by an interval, within what 48 bits of milliseconds hold.
    const interval_v shift = a[0].iv;
    if (dt::interval_infinite(shift))
    {
        e = db_error{"22008", "interval out of range for UUID version 7",
                     "UUID version 7 does not support infinite intervals."};
        return false;
    }
    constexpr int64_t unix_offset_us = 946684800LL * 1000000;
    int64_t ts = ns / 1000 - unix_offset_us;
    if (!dt::add_interval(ts, shift, &session_zone(cx), ts) || ts < -unix_offset_us ||
        ts > static_cast<int64_t>(0xffffffffffffULL) * 1000 - unix_offset_us)
    {
        e = db_error{"22008", "timestamp out of range for UUID version 7",
                     "UUID version 7 supports timestamps from 1970-01-01 to approximately year 10889."};
        return false;
    }
    const int64_t us = ts + unix_offset_us;
    return make_uuidv7(static_cast<uint64_t>(us / 1000), static_cast<uint32_t>((us % 1000) * 1000 + ns % 1000), o.uuid, e);
}

ROW_FN(uuid_extract_timestamp_fn)
{
    UNUSED_ROW;
    const uint8_t* u = a[0].uuid;
    if ((u[8] & 0xc0) != 0x80)
        return on = true, true;
    const int version = u[6] >> 4;
    if (version == 1)
    {
        const uint64_t tms = (static_cast<uint64_t>(u[0]) << 24) + (static_cast<uint64_t>(u[1]) << 16) +
                             (static_cast<uint64_t>(u[2]) << 8) + u[3] + (static_cast<uint64_t>(u[4]) << 40) +
                             (static_cast<uint64_t>(u[5]) << 32) + (static_cast<uint64_t>(u[6] & 0xf) << 56) +
                             (static_cast<uint64_t>(u[7]) << 48);
        // 100 ns ticks since 1582-10-15, to microseconds since 2000-01-01.
        o.i64 = static_cast<int64_t>(tms / 10) - (2451545LL - 2299161LL) * 86400LL * 1000000LL;
        return true;
    }
    if (version == 7)
    {
        uint64_t tms = 0;
        for (int k = 0; k < 6; ++k)
            tms = (tms << 8) | u[k];
        o.i64 = static_cast<int64_t>(tms * 1000) - 946684800LL * 1000000;
        return true;
    }
    return on = true, true;
}

ROW_FN(uuid_extract_version_fn)
{
    UNUSED_ROW;
    if ((a[0].uuid[8] & 0xc0) != 0x80)
        return on = true, true;
    o.i16 = static_cast<int16_t>(a[0].uuid[6] >> 4);
    return true;
}

ROW_FN(booleq_fn)
{
    UNUSED_ROW;
    o.b = a[0].b == a[1].b;
    return true;
}

ROW_FN(boolne_fn)
{
    UNUSED_ROW;
    o.b = a[0].b != a[1].b;
    return true;
}

// ── inet and cidr ───────────────────────────────────────────────────────────

__extension__ typedef unsigned __int128 u128;

pg::inet_value inet_of(const datum& d)
{
    pg::inet_value v;
    decode_inet(sv(d), v);
    return v;
}

datum inet_datum(eval_context& cx, const pg::inet_value& v) { return bytes_out(cx, encode_inet(v)); }

// The mask of `bits` over an address of `size` bytes, byte `i`.
uint8_t mask_byte(int bits, int i)
{
    const int from = i * 8;
    return bits >= from + 8 ? 0xff : bits <= from ? 0 : static_cast<uint8_t>(0xff << (8 - (bits - from)));
}

// Whether the first `bits` bits of both addresses are the same.
bool same_prefix(const pg::inet_value& a, const pg::inet_value& b, int bits)
{
    for (int i = 0; i < a.size(); ++i)
        if ((a.addr[i] ^ b.addr[i]) & mask_byte(bits, i))
            return false;
    return true;
}

pg::inet_value masked(pg::inet_value v)
{
    for (int i = 0; i < v.size(); ++i)
        v.addr[i] &= mask_byte(v.bits, i);
    return v;
}

u128 inet_number(const pg::inet_value& v)
{
    u128 n = 0;
    for (int i = 0; i < v.size(); ++i)
        n = (n << 8) | v.addr[i];
    return n;
}

void set_number(pg::inet_value& v, u128 n)
{
    for (int i = v.size() - 1; i >= 0; --i, n >>= 8)
        v.addr[i] = static_cast<uint8_t>(n & 0xff);
}

ROW_FN(inet_host_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, pg::inet_host(inet_of(a[0])));
    return true;
}

ROW_FN(inet_text_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, pg::format_inet(inet_of(a[0]), false, true));
    return true;
}

template <bool CIDR>
ROW_FN(inet_abbrev_fn)
{
    UNUSED_ROW;
    const pg::inet_value v = inet_of(a[0]);
    o = bytes_out(cx, CIDR ? pg::abbrev_cidr(v) : pg::format_inet(v, false));
    return true;
}

ROW_FN(inet_masklen_fn)
{
    UNUSED_ROW;
    o.i32 = inet_of(a[0]).bits;
    return true;
}

ROW_FN(inet_family_fn)
{
    UNUSED_ROW;
    o.i32 = inet_of(a[0]).family;
    return true;
}

ROW_FN(inet_network_fn)
{
    UNUSED_ROW;
    o = inet_datum(cx, masked(inet_of(a[0])));
    return true;
}

// netmask (0), hostmask (1), broadcast (2).
template <int K>
ROW_FN(inet_mask_fn)
{
    UNUSED_ROW;
    pg::inet_value v = inet_of(a[0]);
    for (int i = 0; i < v.size(); ++i)
    {
        const uint8_t m = mask_byte(v.bits, i);
        v.addr[i] = K == 0 ? m : K == 1 ? static_cast<uint8_t>(~m) : static_cast<uint8_t>(v.addr[i] | ~m);
    }
    if (K != 2)
        v.bits = static_cast<uint8_t>(v.max_bits());
    o = inet_datum(cx, v);
    return true;
}

template <bool CIDR>
ROW_FN(inet_set_masklen_fn)
{
    UNUSED_ROW;
    pg::inet_value v = inet_of(a[0]);
    int32_t bits = a[1].i32;
    if (bits == -1)
        bits = v.max_bits();
    if (bits < 0 || bits > v.max_bits())
    {
        e = err("22023", "invalid mask length: " + std::to_string(a[1].i32));
        return false;
    }
    v.bits = static_cast<uint8_t>(bits);
    o = inet_datum(cx, CIDR ? masked(v) : v);
    return true;
}

// << (0), <<= (1), >> (2), >>= (3), && (4).
template <int K>
ROW_FN(inet_contain_fn)
{
    UNUSED_ROW;
    const pg::inet_value x = inet_of(a[0]), y = inet_of(a[1]);
    const pg::inet_value& inner = K >= 2 && K < 4 ? y : x;
    const pg::inet_value& outer = K >= 2 && K < 4 ? x : y;
    if (x.family != y.family)
        o.b = false;
    else if (K == 4)
        o.b = same_prefix(x, y, std::min(x.bits, y.bits));
    else if (K == 0 || K == 2 ? inner.bits > outer.bits : inner.bits >= outer.bits)
        o.b = same_prefix(inner, outer, outer.bits);
    else
        o.b = false;
    return true;
}

ROW_FN(inet_not_fn)
{
    UNUSED_ROW;
    pg::inet_value v = inet_of(a[0]);
    for (int i = 0; i < v.size(); ++i)
        v.addr[i] = static_cast<uint8_t>(~v.addr[i]);
    o = inet_datum(cx, v);
    return true;
}

template <char OP>
ROW_FN(inet_bit_fn)
{
    UNUSED_ROW;
    pg::inet_value x = inet_of(a[0]);
    const pg::inet_value y = inet_of(a[1]);
    if (x.family != y.family)
    {
        e = err("22023", std::string("cannot ") + (OP == '&' ? "AND" : "OR") + " inet values of different sizes");
        return false;
    }
    for (int i = 0; i < x.size(); ++i)
        x.addr[i] = OP == '&' ? x.addr[i] & y.addr[i] : x.addr[i] | y.addr[i];
    x.bits = std::max(x.bits, y.bits);
    o = inet_datum(cx, x);
    return true;
}

// inet + int8 (0), int8 + inet (1), inet - int8 (2).
template <int K>
ROW_FN(inet_add_fn)
{
    UNUSED_ROW;
    pg::inet_value v = inet_of(a[K == 1 ? 1 : 0]);
    const int64_t d = a[K == 1 ? 0 : 1].i64;
    const u128 num = inet_number(v);
    const u128 top = v.family == 4 ? u128(0xffffffffu) : ~u128(0);
    const bool down = K == 2 ? d > 0 : d < 0;
    const u128 step = d < 0 ? u128(-(d + 1)) + 1 : u128(d);
    if (down ? step > num : step > top - num)
    {
        e = err("22003", "result is out of range");
        return false;
    }
    set_number(v, down ? num - step : num + step);
    o = inet_datum(cx, v);
    return true;
}

ROW_FN(inet_sub_fn)
{
    UNUSED_ROW;
    const pg::inet_value x = inet_of(a[0]), y = inet_of(a[1]);
    if (x.family != y.family)
    {
        e = err("22023", "cannot subtract inet values of different sizes");
        return false;
    }
    const u128 p = inet_number(x), q = inet_number(y);
    const u128 m = p >= q ? p - q : q - p;
    if (m > u128(std::numeric_limits<int64_t>::max()) + (p < q ? 1 : 0))
    {
        e = err("22003", "result is out of range");
        return false;
    }
    o.i64 = p >= q ? static_cast<int64_t>(m) : static_cast<int64_t>(-static_cast<int64_t>(m - 1) - 1);
    return true;
}

ROW_FN(inet_same_family_fn)
{
    UNUSED_ROW;
    o.b = inet_of(a[0]).family == inet_of(a[1]).family;
    return true;
}

ROW_FN(inet_merge_fn)
{
    UNUSED_ROW;
    pg::inet_value x = inet_of(a[0]);
    const pg::inet_value y = inet_of(a[1]);
    if (x.family != y.family)
    {
        e = err("22023", "cannot merge addresses from different families");
        return false;
    }
    int bits = std::min(x.bits, y.bits);
    while (bits > 0 && !same_prefix(x, y, bits))
        --bits;
    x.bits = static_cast<uint8_t>(bits);
    o = inet_datum(cx, masked(x));
    return true;
}

ROW_FN(inet_to_cidr_fn)
{
    UNUSED_ROW;
    o = inet_datum(cx, masked(inet_of(a[0])));
    return true;
}

// ── trigonometry ────────────────────────────────────────────────────────────

// Which input a function refuses as Postgres' float.c does: an infinite angle, a sine outside [-1, 1], ...
enum class trig : uint8_t { sin, cos, tan, cot, asin, acos, atan, degrees, radians };

template <trig T>
ROW_FN(trig_fn)
{
    UNUSED_ROW;
    const double x = a[0].f64;
    if (std::isnan(x))
        return o.f64 = x, true;
    const auto range = [&] {
        e = err("22003", "input is out of range");
        return false;
    };
    double r = 0;
    switch (T)
    {
    case trig::sin: if (std::isinf(x)) return range(); r = std::sin(x); break;
    case trig::cos: if (std::isinf(x)) return range(); r = std::cos(x); break;
    case trig::tan: if (std::isinf(x)) return range(); r = std::tan(x); break;
    case trig::cot: if (std::isinf(x)) return range(); r = 1.0 / std::tan(x); break;
    case trig::asin: if (x < -1 || x > 1) return range(); r = std::asin(x); break;
    case trig::acos: if (x < -1 || x > 1) return range(); r = std::acos(x); break;
    case trig::atan: r = std::atan(x); break;
    case trig::degrees: r = x / (M_PI / 180.0); break;
    case trig::radians: r = x * (M_PI / 180.0); break;
    }
    // Only the unit conversions overflow with an error; cot(0) is infinite, as in float.c.
    if (std::isinf(r) && !std::isinf(x) && (T == trig::degrees || T == trig::radians))
    {
        e = err("22003", "value out of range: overflow");
        return false;
    }
    o.f64 = r;
    return true;
}

ROW_FN(atan2_fn)
{
    UNUSED_ROW;
    o.f64 = std::atan2(a[0].f64, a[1].f64);
    return true;
}

ROW_FN(pi_fn)
{
    UNUSED_ROW;
    o.f64 = M_PI;
    return true;
}

}   // namespace

void register_math(registry& g)
{
    using namespace types;
    add_fn(g, "pi", {}, float8, pi_fn);
    add_fn(g, "sin", {float8}, float8, trig_fn<trig::sin>);
    add_fn(g, "cos", {float8}, float8, trig_fn<trig::cos>);
    add_fn(g, "tan", {float8}, float8, trig_fn<trig::tan>);
    add_fn(g, "cot", {float8}, float8, trig_fn<trig::cot>);
    add_fn(g, "asin", {float8}, float8, trig_fn<trig::asin>);
    add_fn(g, "acos", {float8}, float8, trig_fn<trig::acos>);
    add_fn(g, "atan", {float8}, float8, trig_fn<trig::atan>);
    add_fn(g, "atan2", {float8, float8}, float8, atan2_fn);
    add_fn(g, "degrees", {float8}, float8, trig_fn<trig::degrees>);
    add_fn(g, "radians", {float8}, float8, trig_fn<trig::radians>);
    add_fn(g, "host", {inet}, text, inet_host_fn);
    add_fn(g, "text", {inet}, text, inet_text_fn);
    add_fn(g, "abbrev", {inet}, text, inet_abbrev_fn<false>);
    add_fn(g, "abbrev", {cidr}, text, inet_abbrev_fn<true>);
    add_fn(g, "masklen", {inet}, int4, inet_masklen_fn);
    add_fn(g, "family", {inet}, int4, inet_family_fn);
    add_fn(g, "network", {inet}, cidr, inet_network_fn);
    add_fn(g, "netmask", {inet}, inet, inet_mask_fn<0>);
    add_fn(g, "hostmask", {inet}, inet, inet_mask_fn<1>);
    add_fn(g, "broadcast", {inet}, inet, inet_mask_fn<2>);
    add_fn(g, "set_masklen", {inet, int4}, inet, inet_set_masklen_fn<false>);
    add_fn(g, "set_masklen", {cidr, int4}, cidr, inet_set_masklen_fn<true>);
    add_fn(g, "inet_same_family", {inet, inet}, bool_, inet_same_family_fn);
    add_fn(g, "inet_merge", {inet, inet}, cidr, inet_merge_fn);
    add_fn(g, "cidr", {inet}, cidr, inet_to_cidr_fn);
    add_op(g, "<<", inet, inet, bool_, inet_contain_fn<0>, ">>");
    add_op(g, "<<=", inet, inet, bool_, inet_contain_fn<1>, ">>=");
    add_op(g, ">>", inet, inet, bool_, inet_contain_fn<2>, "<<");
    add_op(g, ">>=", inet, inet, bool_, inet_contain_fn<3>, "<<=");
    add_op(g, "&&", inet, inet, bool_, inet_contain_fn<4>, "&&");
    add_op(g, "~", 0, inet, inet, inet_not_fn);
    add_op(g, "&", inet, inet, inet, inet_bit_fn<'&'>);
    add_op(g, "|", inet, inet, inet, inet_bit_fn<'|'>);
    add_op(g, "+", inet, int8, inet, inet_add_fn<0>, "+");
    add_op(g, "+", int8, inet, inet, inet_add_fn<1>, "+");
    add_op(g, "-", inet, int8, inet, inet_add_fn<2>);
    add_op(g, "-", inet, inet, int8, inet_sub_fn);
    // cidr is binary-coercible to inet; inet to cidr masks; to text both write their mask length, as text() does.
    add_cast(g, cidr, inet, cast_context::implicit, nullptr);
    add_cast(g, inet, cidr, cast_context::assignment, inet_to_cidr_fn);
    for (const type_oid t : {text, varchar, bpchar})
    {
        add_cast(g, inet, t, cast_context::assignment, inet_text_fn);
        add_cast(g, cidr, t, cast_context::assignment, inet_text_fn);
    }
    add_fn(g, "gcd", {int4, int4}, int4, gcd_int<int32_t>);
    add_fn(g, "gcd", {int8, int8}, int8, gcd_int<int64_t>);
    add_fn(g, "gcd", {types::numeric, types::numeric}, types::numeric, gcd_numeric);
    add_fn(g, "lcm", {int4, int4}, int4, lcm_int<int32_t>);
    add_fn(g, "lcm", {int8, int8}, int8, lcm_int<int64_t>);
    add_fn(g, "lcm", {types::numeric, types::numeric}, types::numeric, lcm_numeric);
    add_fn(g, "factorial", {int8}, types::numeric, factorial_fn);
    add_fn(g, "numeric_inc", {types::numeric}, types::numeric, numeric_inc_fn);
    add_fn(g, "div", {types::numeric, types::numeric}, types::numeric, div_numeric);
    add_fn(g, "scale", {types::numeric}, int4, scale_fn);
    add_fn(g, "min_scale", {types::numeric}, int4, min_scale_fn);
    add_fn(g, "trim_scale", {types::numeric}, types::numeric, trim_scale_fn);
    add_fn(g, "width_bucket", {float8, float8, float8, int4}, int4, width_bucket_float8);
    add_fn(g, "width_bucket", {types::numeric, types::numeric, types::numeric, int4}, int4, width_bucket_numeric);
    add_fn(g, "sinh", {float8}, float8, float_fn<0>);
    add_fn(g, "cosh", {float8}, float8, float_fn<1>);
    add_fn(g, "tanh", {float8}, float8, float_fn<2>);
    add_fn(g, "asinh", {float8}, float8, float_fn<3>);
    add_fn(g, "acosh", {float8}, float8, float_fn<4>);
    add_fn(g, "atanh", {float8}, float8, float_fn<5>);
    add_fn(g, "erf", {float8}, float8, float_fn<6>);
    add_fn(g, "erfc", {float8}, float8, float_fn<7>);
    add_fn(g, "lgamma", {float8}, float8, float_fn<8>);
    add_fn(g, "gamma", {float8}, float8, float_fn<9>);
    add_fn(g, "sind", {float8}, float8, degree_fn<0>);
    add_fn(g, "cosd", {float8}, float8, degree_fn<1>);
    add_fn(g, "tand", {float8}, float8, degree_fn<2>);
    add_fn(g, "cotd", {float8}, float8, degree_fn<3>);
    add_fn(g, "asind", {float8}, float8, arc_degree_fn<0>);
    add_fn(g, "acosd", {float8}, float8, arc_degree_fn<1>);
    add_fn(g, "atand", {float8}, float8, arc_degree_fn<2>);
    add_fn(g, "atan2d", {float8, float8}, float8, atan2d_fn);
    add_fn(g, "pg_input_is_valid", {text, text}, bool_, pg_input_is_valid_fn, true, volatility::stable);
    add_srf(g, "pg_input_error_info", {text, text}, record);
    const_cast<func_info&>(*g.by_name["pg_input_error_info"].back()).out_columns = {
        {"message", text}, {"detail", text}, {"hint", text}, {"sql_error_code", text}};
    add_fn(g, "pg_sleep", {float8}, void_, pg_sleep_fn, true, volatility::volatile_);
    add_fn(g, "socketley_my_sleep", {float8}, int4, my_sleep_fn, true, volatility::volatile_);
    add_fn(g, "num_nulls", {any}, int4, num_nulls_fn<true>, false, volatility::immutable, true);
    add_fn(g, "pg_typeof", {any}, regtype, pg_typeof_fn, false, volatility::stable);
    add_fn(g, "num_nonnulls", {any}, int4, num_nulls_fn<false>, false, volatility::immutable, true);
    add_fn(g, "to_bin", {int4}, text, to_base_fn<2, false>);
    add_fn(g, "to_bin", {int8}, text, to_base_fn<2, true>);
    add_fn(g, "to_oct", {int4}, text, to_base_fn<8, false>);
    add_fn(g, "to_oct", {int8}, text, to_base_fn<8, true>);
    add_cast(g, bytea, int2, cast_context::explicit_, bytea_to_int_fn<2>);
    add_cast(g, bytea, int4, cast_context::explicit_, bytea_to_int_fn<4>);
    add_cast(g, bytea, int8, cast_context::explicit_, bytea_to_int_fn<8>);
    add_cast(g, int2, bytea, cast_context::explicit_, int_to_bytea_fn<2>);
    add_cast(g, bytea, uuid, cast_context::explicit_, bytea_to_uuid_fn);
    add_cast(g, uuid, bytea, cast_context::explicit_, uuid_to_bytea_fn);
    add_fn(g, "error_on_null", {anyelement}, anyelement, error_on_null_fn, false);
    add_fn(g, "tid_block", {tid}, int8, tid_block_fn);
    add_fn(g, "tid_offset", {tid}, int4, tid_offset_fn);
    add_cast(g, int4, bytea, cast_context::explicit_, int_to_bytea_fn<4>);
    add_cast(g, int8, bytea, cast_context::explicit_, int_to_bytea_fn<8>);
    add_fn(g, "uuidv4", {}, uuid, uuidv4_fn, true, volatility::volatile_);
    add_fn(g, "uuid_generate_v4", {}, uuid, uuidv4_fn, true, volatility::volatile_);
    add_fn(g, "uuid_generate_v1", {}, uuid, uuid_time_fn<false>, true, volatility::volatile_);
    add_fn(g, "uuid_generate_v1mc", {}, uuid, uuid_time_fn<true>, true, volatility::volatile_);
    add_fn(g, "uuid_generate_v3", {uuid, text}, uuid, uuid_named_fn<3>);
    add_fn(g, "uuid_generate_v5", {uuid, text}, uuid, uuid_named_fn<5>);
    add_fn(g, "uuid_nil", {}, uuid, uuid_const_fn<-1>);
    add_fn(g, "uuid_ns_dns", {}, uuid, uuid_const_fn<0>);
    add_fn(g, "uuid_ns_url", {}, uuid, uuid_const_fn<1>);
    add_fn(g, "uuid_ns_oid", {}, uuid, uuid_const_fn<2>);
    add_fn(g, "uuid_ns_x500", {}, uuid, uuid_const_fn<4>);
    add_fn(g, "uuidv7", {}, uuid, uuidv7_fn, true, volatility::volatile_);
    add_fn(g, "uuidv7", {interval}, uuid, uuidv7_fn, true, volatility::volatile_);
    add_fn(g, "uuid_extract_timestamp", {uuid}, timestamptz, uuid_extract_timestamp_fn);
    add_fn(g, "uuid_extract_version", {uuid}, int2, uuid_extract_version_fn);
    add_fn(g, "booleq", {bool_, bool_}, bool_, booleq_fn);
    add_fn(g, "boolne", {bool_, bool_}, bool_, boolne_fn);

    const type_ref state{bytea, -1};
    const auto floats = [&](const char* name, auto step4, auto step8, auto fin) {
        add_agg(g, name, {float4}, float8, state, step4, fin, true);
        add_agg(g, name, {float8}, float8, state, step8, fin, true);
    };
    const auto nums = [&](const char* name, auto fin) {
        add_agg(g, name, {int2}, types::numeric, state, num_var_step<int2>, fin, true);
        add_agg(g, name, {int4}, types::numeric, state, num_var_step<int4>, fin, true);
        add_agg(g, name, {int8}, types::numeric, state, num_var_step<int8>, fin, true);
        add_agg(g, name, {types::numeric}, types::numeric, state, num_var_step<types::numeric>, fin, true);
    };
    for (const char* name : {"var_samp", "variance"})
    {
        floats(name, float_var_step<float4>, float_var_step<float8>, float_var_final<true, false>);
        nums(name, num_var_final<true, false>);
    }
    floats("var_pop", float_var_step<float4>, float_var_step<float8>, float_var_final<false, false>);
    nums("var_pop", num_var_final<false, false>);
    for (const char* name : {"stddev_samp", "stddev"})
    {
        floats(name, float_var_step<float4>, float_var_step<float8>, float_var_final<true, true>);
        nums(name, num_var_final<true, true>);
    }
    floats("stddev_pop", float_var_step<float4>, float_var_step<float8>, float_var_final<false, true>);
    nums("stddev_pop", num_var_final<false, true>);
}

}   // namespace socketley::sql::db::fn

namespace socketley::sql::db
{

bool input_check(std::string_view text, std::string_view type_text, const zone* tz, db_error& input_err, db_error& err,
                 session_host* host)
{
    // The name through the grammar of a cast, so every spelling a column type takes is read the same way.
    std::vector<ast::statement_ptr> st;
    ast::parse_error pe;
    const ast::type_name* tn = nullptr;
    if (ast::parse("SELECT NULL::" + std::string(type_text), st, pe) && st.size() == 1 &&
        st[0]->kind == ast::stmt_kind::select)
    {
        const auto& sel = *static_cast<const ast::select_statement&>(*st[0]).select;
        if (sel.t == ast::select_stmt::type::simple && sel.targets.size() == 1 && sel.from.empty() &&
            sel.targets[0].value->kind == ast::expr_kind::cast)
            tn = &static_cast<const ast::cast_expr&>(*sel.targets[0].value).type;
    }
    if (!tn || tn->setof)
    {
        err = fn::err("42601", "invalid type name \"" + std::string(type_text) + "\"");
        return false;
    }
    const type_info* ti = type_by_name(tn->name.last());
    // A type of the catalog (an enum, a domain, a row type) by the session's search path.
    if (!ti || tn->name.parts.size() > 2 || (tn->name.parts.size() == 2 && tn->name.parts[0] != "pg_catalog"))
        if (std::optional<std::string> found; host && !tn->array_dims && tn->mods.empty())
        {
            const std::optional<std::string> args[1] = {std::string(type_text)};
            db_error ignored;
            if (host->catalog_call("to_regtype", args, found, ignored) && found)
            {
                arena a;
                datum d{};
                input_err = {};
                from_text(type_ref{static_cast<type_oid>(std::strtoul(found->c_str(), nullptr, 10)), -1}, text, a, d,
                          input_err, tz);
                return true;
            }
        }
    if (!ti || tn->name.parts.size() > 2 || (tn->name.parts.size() == 2 && tn->name.parts[0] != "pg_catalog"))
    {
        err = fn::err("42704", "type \"" + tn->name.last() + "\" does not exist");
        return false;
    }
    type_ref t{ti->oid, -1};
    if (!tn->mods.empty() || !tn->interval_fields.empty())
    {
        std::vector<int64_t> mods;
        for (const auto& m : tn->mods)
        {
            if (m->kind != ast::expr_kind::constant ||
                static_cast<const ast::constant&>(*m).t != ast::constant::type::integer)
            {
                err = fn::err("42601", "type modifiers must be simple constants or identifiers");
                return false;
            }
            mods.push_back(std::stoll(static_cast<const ast::constant&>(*m).value));
        }
        t.typmod = typmod_of(t.oid, mods, tn->interval_fields, err);
        if (err)
            return false;
    }
    if (tn->array_dims > 0)
    {
        if (!ti->array)
        {
            err = fn::err("42704", "could not find array type for data type " + std::string(ti->name));
            return false;
        }
        t.oid = ti->array;
    }
    arena a;
    datum d{};
    input_err = {};
    from_text(t, text, a, d, input_err, tz);
    return true;
}

}   // namespace socketley::sql::db
