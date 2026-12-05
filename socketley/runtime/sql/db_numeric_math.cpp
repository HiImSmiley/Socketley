// numeric's power, sqrt, exp, ln and log: computed past the result's scale and rounded to the scale Postgres chooses
// for it (its numeric_power, numeric_sqrt, numeric_exp, numeric_ln and log_var), so the digits shown are its digits.
#include <algorithm>
#include <cmath>

#include "db_numeric.h"

namespace socketley::sql::db
{

namespace
{

constexpr int min_sig_digits = 16;
constexpr int max_display_scale = 1000;
constexpr int max_result_scale = 2000;
constexpr int weight_max = 32767;

int clamp_scale(int r) { return std::min(std::max(r, 0), max_display_scale); }

bool fail(std::string& state, std::string& msg, const char* s, const char* m)
{
    state = s;
    msg = m;
    return false;
}

thread_local const numeric::watch* watching = nullptr;

constexpr const char* timed_out = "canceling statement due to statement timeout";

}   // namespace

numeric::watch::watch(uint64_t deadline_us, const std::function<uint64_t()>* now)
    : m_at(deadline_us), m_now(now && *now ? now : nullptr), m_outer(watching)
{
    watching = this;
}

numeric::watch::~watch() { watching = m_outer; }

bool numeric::past_deadline()
{
    return watching && watching->m_at && watching->m_now && (*watching->m_now)() >= watching->m_at;
}

void numeric::poll()
{
    if (watching && watching->m_at && watching->m_now && (*watching->m_now)() >= watching->m_at)
        throw stopped{};
}

void numeric::nbase_digits(int& weight, std::vector<int>& digits) const
{
    digits.clear();
    weight = 0;
    if (!finite() || m_mag.empty())
        return;
    std::string d = to_digits(m_mag);
    if (static_cast<int64_t>(d.size()) <= m_scale)
        d.insert(0, static_cast<size_t>(m_scale) + 1 - d.size(), '0');
    std::string ip = d.substr(0, d.size() - static_cast<size_t>(m_scale)), fp = d.substr(ip.size());
    ip.insert(0, (4 - ip.size() % 4) % 4, '0');
    fp.append((4 - fp.size() % 4) % 4, '0');
    weight = static_cast<int>(ip.size() / 4) - 1;
    const std::string all = ip + fp;
    for (size_t i = 0; i < all.size(); i += 4)
        digits.push_back(std::stoi(all.substr(i, 4)));
    while (!digits.empty() && digits.front() == 0)
    {
        digits.erase(digits.begin());
        --weight;
    }
    while (!digits.empty() && digits.back() == 0)
        digits.pop_back();
}

size_t numeric::varlena_size() const
{
    int weight = 0;
    std::vector<int> digits;
    nbase_digits(weight, digits);
    // NUMERIC_CAN_BE_SHORT: a 2-byte header for a display scale to 63 and a weight within -64..63.
    const bool short_form = m_scale <= 63 && weight <= 63 && weight >= -64;
    return 4 + (short_form ? 2 : 4) + 2 * digits.size();
}

numeric numeric::sqrt_at(const numeric& x, int32_t scale)
{
    // The integer square root of x 10^(2 (scale + 1)) by Newton's method from above, then the last digit rounded.
    const int32_t shift = 2 * (scale + 1) - x.m_scale;
    limbs n = x.m_mag;
    if (shift >= 0)
        n = scale_up(n, shift);
    else
    {
        bool rest = false;
        n = div_mag(n, scale_up(limbs{1}, -shift), rest);
    }
    trim(n);
    if (n.empty())
        return make(false, {}, scale);
    const auto digits = static_cast<size_t>(std::max<int64_t>(digits_of(n), 1));
    limbs y = scale_up(limbs{1}, static_cast<int32_t>((digits + 1) / 2));
    for (;;)
    {
        poll();
        bool rest = false;
        limbs q = div_mag(n, y, rest);
        limbs next = add_mag(y, q);
        // Halved: times 5, then one digit off.
        next = mul_mag(next, limbs{5});
        next = div_mag(next, limbs{10}, rest);
        trim(next);
        if (cmp_mag(next, y) >= 0)
            break;
        y = std::move(next);
    }
    return make(false, std::move(y), scale + 1).round(scale);
}

bool numeric::exp_at(const numeric& x, int32_t scale, numeric& out)
{
    const double val = x.to_double();
    if (std::fabs(val) >= max_result_scale * 3)
    {
        if (val > 0)
            return false;
        out = make(false, {}, scale);
        return true;
    }
    // x halved until it is small, its series summed, then squared back: the working digits cover the result's
    // integer digits, the error each squaring doubles and a guard.
    int halvings = 0;
    numeric r = x;
    const numeric half = make(false, limbs{5}, 1);
    while (std::fabs(r.to_double()) > 0.01)
    {
        r = mul(r, half);
        ++halvings;
    }
    const int32_t ws = scale + std::max(0, static_cast<int>(val * 0.434294481903252) + 1) + halvings * 3 / 10 + 12;
    r = r.round(ws);
    numeric sum = from_int(1), term = from_int(1);
    for (int64_t i = 1;; ++i)
    {
        poll();
        numeric t;
        div_trunc(mul(term, r), from_int(i), ws, t);
        if (t.zero())
            break;
        term = t;
        sum = add(sum, term);
    }
    for (int i = 0; i < halvings; ++i)
    {
        poll();
        sum = mul(sum, sum).round(ws);
    }
    out = sum.round(scale);
    return true;
}

numeric numeric::ln_at(const numeric& x, int32_t scale)
{
    // ln(m 10^k) = ln(m) + k ln(10); ln(m) by square roots down to near 1, then 2 atanh((m - 1) / (m + 1)).
    const auto near_one = [](const numeric& v) {
        const double d = v.to_double();
        return d >= 0.9 && d <= 1.1;
    };
    const auto reduced = [&](numeric m, int32_t ws) {
        int64_t fact = 1;
        while (!near_one(m))
        {
            m = sqrt_at(m, ws + 4);
            fact *= 2;
        }
        const int32_t s = ws + static_cast<int32_t>(std::log10(static_cast<double>(fact))) + 4;
        numeric z;
        div_trunc(sub(m, from_int(1)), add(m, from_int(1)), s, z);
        const numeric z2 = mul(z, z).round(s);
        numeric sum = z, power = z;
        for (int64_t i = 3;; i += 2)
        {
            poll();
            power = mul(power, z2).round(s);
            numeric t;
            div_trunc(power, from_int(i), s, t);
            if (t.zero())
                break;
            sum = add(sum, t);
        }
        return mul(sum, from_int(2 * fact));
    };
    const int32_t ws = scale + 10;
    if (near_one(x))
        return reduced(x, ws).round(scale);
    const int64_t k = digits_of(x.m_mag) - 1 - x.m_scale;
    numeric m = x;
    if (k >= 0)
        m.m_scale += static_cast<int32_t>(k);
    else
    {
        m.m_mag = scale_up(m.m_mag, static_cast<int32_t>(-k));
        trim(m.m_mag);
    }
    numeric r = reduced(m, ws);
    if (k != 0)
    {
        const int32_t kd = static_cast<int32_t>(std::log10(static_cast<double>(k < 0 ? -k : k))) + 1;
        // ln(10) at a working scale is the same every time: computed once per scale on this thread.
        thread_local std::vector<std::pair<int32_t, numeric>> ln10;
        const int32_t at = ws + kd;
        auto it = std::find_if(ln10.begin(), ln10.end(), [&](const auto& p) { return p.first == at; });
        if (it == ln10.end())
        {
            if (ln10.size() >= 16)
                ln10.erase(ln10.begin());
            ln10.emplace_back(at, reduced(from_int(10), at));
            it = ln10.end() - 1;
        }
        r = add(r, mul(it->second, from_int(k)));
    }
    return r.round(scale);
}

int numeric::estimate_ln_dweight(const numeric& x)
{
    if (!x.finite() || x.negative() || x.zero())
        return 0;
    int w = 0;
    std::vector<int> dg;
    const double v = x.to_double();
    if (v >= 0.9 && v <= 1.1 && x.compare(make(false, limbs{9}, 1)) >= 0 && x.compare(make(false, limbs{11}, 1)) <= 0)
    {
        sub(x, from_int(1)).nbase_digits(w, dg);
        return dg.empty() ? 0 : w * 4 + static_cast<int>(std::log10(dg[0]));
    }
    x.nbase_digits(w, dg);
    int digits = dg[0], dweight = w * 4;
    if (dg.size() > 1)
    {
        digits = digits * 10000 + dg[1];
        dweight -= 4;
    }
    const double l = std::log(static_cast<double>(digits)) + dweight * 2.302585092994046;
    return static_cast<int>(std::log10(std::fabs(l)));
}

bool numeric::power_int(const numeric& b, int64_t e, int32_t e_scale, numeric& out, std::string& state, std::string& msg)
{
    // Postgres' power_var_int: the scale from an estimate of the result's weight, then the squarings each rounded to
    // the digits the result needs.
    int w = 0;
    std::vector<int> dg;
    b.nbase_digits(w, dg);
    double f = 0;
    if (!dg.empty())
    {
        f = dg[0];
        int p = w * 4;
        for (size_t i = 1; i < dg.size() && i * 4 < 16; ++i)
        {
            f = f * 10000 + dg[i];
            p -= 4;
        }
        f = static_cast<double>(e) * (std::log10(f) + p);
    }
    if (f > (weight_max + 1) * 4.0)
        return fail(state, msg, "22003", "value overflows numeric format");
    if (f + 1 < -max_display_scale)
        return out = make(false, {}, max_display_scale), true;
    int32_t rscale = min_sig_digits - static_cast<int>(f);
    rscale = std::max({rscale, b.m_scale, e_scale});
    rscale = clamp_scale(rscale);
    switch (e)
    {
    case 0: out = make(false, limbs{1}, 0).rescale(rscale, false); return true;
    case 1: out = b.round(rscale); return true;
    case -1:
    {
        numeric q;
        if (!div_trunc(from_int(1), b, rscale + 1, q))
            return fail(state, msg, "22012", "division by zero");
        out = q.round(rscale);
        return true;
    }
    case 2: out = mul(b, b).round(rscale); return true;
    default: break;
    }
    if (dg.empty())
    {
        if (e < 0)
            return fail(state, msg, "22012", "division by zero");
        return out = make(false, {}, rscale), true;
    }
    int sig_digits = 1 + rscale + static_cast<int>(f);
    sig_digits += static_cast<int>(std::log(std::fabs(static_cast<double>(e)))) + 8;
    const bool neg = e < 0;
    uint64_t mask = static_cast<uint64_t>(neg ? -e : e);
    numeric prod = b, result = (mask & 1) ? b : from_int(1);
    const auto weight_of = [](const numeric& v) {
        int pw = 0, first = 0;
        v.weight10000(pw, first);
        return v.zero() ? 0 : pw;
    };
    while ((mask >>= 1) > 0)
    {
        poll();
        int32_t local = sig_digits - 2 * weight_of(prod) * 4;
        local = std::max(std::min(local, 2 * prod.m_scale), 0);
        prod = mul(prod, prod).round(local);
        if (mask & 1)
        {
            local = sig_digits - (weight_of(prod) + weight_of(result)) * 4;
            local = std::max(std::min(local, prod.m_scale + result.m_scale), 0);
            result = mul(prod, result).round(local);
        }
        if (weight_of(prod) > weight_max || weight_of(result) > weight_max)
        {
            if (!neg)
                return fail(state, msg, "22003", "value overflows numeric format");
            return out = make(false, {}, rscale), true;
        }
    }
    if (neg)
    {
        numeric q;
        div_trunc(from_int(1), result, rscale + 1, q);
        out = q.round(rscale);
    }
    else
        out = result.round(rscale);
    return true;
}

bool numeric::power(const numeric& b, const numeric& e, numeric& out, std::string& state, std::string& msg)
try
{
    const numeric one = from_int(1);
    const auto odd = [](const numeric& v) {
        return (digit_at(v.trunc(0).m_mag, 0) & 1) != 0;
    };
    const auto integral = [](const numeric& v) {
        if (v.m_kind == kind::nan)
            return false;
        return !v.finite() || v.trunc(0).compare(v) == 0;
    };
    if (!b.finite() || !e.finite())
    {
        if (b.m_kind == kind::nan)
            return out = e.finite() && e.zero() ? one : special(kind::nan), true;
        if (e.m_kind == kind::nan)
            return out = b.finite() && b.compare(one) == 0 ? one : special(kind::nan), true;
        const int s1 = b.sign(), s2 = e.sign();
        if (s1 == 0 && s2 < 0)
            return fail(state, msg, "2201F", "zero raised to a negative power is undefined");
        if (s1 < 0 && !integral(e))
            return fail(state, msg, "2201F", "a negative number raised to a non-integer power yields a complex result");
        if (b.finite() && b.compare(one) == 0)
            return out = one, true;
        if (s2 == 0)
            return out = one, true;
        if (s1 == 0 && s2 > 0)
            return out = from_int(0), true;
        if (!e.finite())
        {
            bool gt_one = false;
            if (!b.finite())
                gt_one = true;
            else
            {
                if (b.compare(from_int(-1)) == 0)
                    return out = one, true;
                gt_one = b.abs().compare(one) > 0;
            }
            return out = gt_one == (s2 > 0) ? special(kind::pos_inf) : from_int(0), true;
        }
        if (b.m_kind == kind::pos_inf)
            return out = s2 > 0 ? special(kind::pos_inf) : from_int(0), true;
        if (s2 < 0)
            return out = from_int(0), true;
        // -Infinity to an odd integer power is -Infinity.
        return out = special(integral(e) && odd(e) ? kind::neg_inf : kind::pos_inf), true;
    }
    if (b.zero() && e.negative())
        return fail(state, msg, "2201F", "zero raised to a negative power is undefined");
    if (integral(e))
    {
        int64_t v = 0;
        if (e.to_int64(v) && v >= INT32_MIN && v <= INT32_MAX)
            return power_int(b, v, e.m_scale, out, state, msg);
    }
    if (b.zero())
        return out = make(false, {}, min_sig_digits), true;
    bool neg = false;
    numeric base = b;
    if (b.negative())
    {
        if (!integral(e))
            return fail(state, msg, "2201F", "a negative number raised to a non-integer power yields a complex result");
        neg = odd(e);
        base = b.abs();
    }
    const int ln_dweight = estimate_ln_dweight(base);
    int32_t local = std::max(8 - ln_dweight, 0);
    double val = mul(ln_at(base, local), e).round(local).to_double();
    if (std::fabs(val) > max_result_scale * 3.01)
    {
        if (val > 0)
            return fail(state, msg, "22003", "value overflows numeric format");
        return out = make(false, {}, max_display_scale), true;
    }
    val *= 0.434294481903252;
    int32_t rscale = min_sig_digits - static_cast<int>(val);
    rscale = clamp_scale(std::max({rscale, base.m_scale, e.m_scale}));
    const int sig_digits = std::max(rscale + static_cast<int>(val), 0);
    local = std::max(sig_digits - ln_dweight + 8, 0);
    const numeric ln_num = mul(ln_at(base, local), e).round(local);
    if (!exp_at(ln_num, rscale, out))
        return fail(state, msg, "22003", "value overflows numeric format");
    if (neg && !out.zero())
        out = out.neg();
    return true;
}
catch (const stopped&)
{
    return fail(state, msg, "57014", timed_out);
}

numeric numeric::variance(const numeric& n, const numeric& sum_x, const numeric& sum_x2, bool sample, bool root)
{
    // Both products carry at most sum_x's scale twice, the scale numeric_stddev_internal multiplies at: exact.
    const numeric num = sub(mul_exact(n, sum_x2), mul_exact(sum_x, sum_x));
    if (num.compare(from_int(0)) <= 0)
        return from_int(0);
    const numeric den = sample ? mul(n, sub(n, from_int(1))) : mul(n, n);
    numeric q;
    div(num, den, q);
    return root ? sqrt_at(q, q.m_scale) : q;
}

bool numeric::sqrt(const numeric& x, numeric& out, std::string& state, std::string& msg)
try
{
    if (!x.finite())
    {
        if (x.m_kind == kind::neg_inf)
            return fail(state, msg, "2201F", "cannot take square root of a negative number");
        return out = x, true;
    }
    if (x.negative())
        return fail(state, msg, "2201F", "cannot take square root of a negative number");
    int w = 0;
    std::vector<int> dg;
    x.nbase_digits(w, dg);
    const int sweight = w * 4 / 2 + 1;
    const int32_t rscale = clamp_scale(std::max(min_sig_digits - sweight, x.m_scale));
    out = sqrt_at(x, rscale);
    return true;
}
catch (const stopped&)
{
    return fail(state, msg, "57014", timed_out);
}

bool numeric::exp(const numeric& x, numeric& out, std::string& state, std::string& msg)
try
{
    if (!x.finite())
        return out = x.m_kind == kind::neg_inf ? from_int(0) : x, true;
    double val = x.to_double() * 0.434294481903252;
    val = std::min(std::max(val, -static_cast<double>(max_result_scale)), static_cast<double>(max_result_scale));
    const int32_t rscale = clamp_scale(std::max(min_sig_digits - static_cast<int>(val), x.m_scale));
    if (!exp_at(x, rscale, out))
        return fail(state, msg, "22003", "value overflows numeric format");
    return true;
}
catch (const stopped&)
{
    return fail(state, msg, "57014", timed_out);
}

bool numeric::ln(const numeric& x, numeric& out, std::string& state, std::string& msg)
try
{
    if (!x.finite())
    {
        if (x.m_kind == kind::neg_inf)
            return fail(state, msg, "2201E", "cannot take logarithm of a negative number");
        return out = x, true;
    }
    if (x.zero())
        return fail(state, msg, "2201E", "cannot take logarithm of zero");
    if (x.negative())
        return fail(state, msg, "2201E", "cannot take logarithm of a negative number");
    const int32_t rscale = clamp_scale(std::max(min_sig_digits - estimate_ln_dweight(x), x.m_scale));
    out = ln_at(x, rscale);
    return true;
}
catch (const stopped&)
{
    return fail(state, msg, "57014", timed_out);
}

bool numeric::log(const numeric& base, const numeric& x, numeric& out, std::string& state, std::string& msg)
try
{
    if (!base.finite() || !x.finite())
    {
        if (base.m_kind == kind::nan || x.m_kind == kind::nan)
            return out = special(kind::nan), true;
        if (base.sign() < 0 || x.sign() < 0)
            return fail(state, msg, "2201E", "cannot take logarithm of a negative number");
        if (base.sign() == 0 || x.sign() == 0)
            return fail(state, msg, "2201E", "cannot take logarithm of zero");
        if (base.m_kind == kind::pos_inf)
            return out = x.m_kind == kind::pos_inf ? special(kind::nan) : from_int(0), true;
        return out = special(kind::pos_inf), true;
    }
    if (base.zero() || x.zero())
        return fail(state, msg, "2201E", "cannot take logarithm of zero");
    if (base.negative() || x.negative())
        return fail(state, msg, "2201E", "cannot take logarithm of a negative number");
    const int bd = estimate_ln_dweight(base), nd = estimate_ln_dweight(x), rd = nd - bd;
    const int32_t rscale = clamp_scale(std::max({min_sig_digits - rd, base.m_scale, x.m_scale}));
    const int32_t bs = std::max(rscale + rd - bd + 8, 0), ns = std::max(rscale + rd - nd + 8, 0);
    const numeric lb = ln_at(base, bs), lx = ln_at(x, ns);
    numeric q;
    if (!div_trunc(lx, lb, rscale + 1, q))
        return fail(state, msg, "22012", "division by zero");
    out = q.round(rscale);
    return true;
}
catch (const stopped&)
{
    return fail(state, msg, "57014", timed_out);
}

}   // namespace socketley::sql::db
