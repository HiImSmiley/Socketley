#pragma once
// numeric as Postgres keeps it (plan sqldb_P61 8.8): an exact decimal with its display scale, NaN and the two
// infinities, and Postgres' rules for the scale of each result, its rounding (half away from zero), its text form
// and its typmod checks, so a sum of money comes out to the digit Postgres gives.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/util/small_vector.h"

namespace socketley::sql::db
{

class numeric
{
public:
    enum class kind : uint8_t { finite, nan, pos_inf, neg_inf };

    numeric() = default;

    // numeric_in: digits with a point, an exponent, underscores between digits, NaN and the infinities, blanks
    // around; false for any other text (22P02) or one past the limits (22003, `overflow` set).
    static bool parse(std::string_view text, numeric& out, bool* overflow = nullptr);
    // numeric_out: exactly the display scale's digits after the point.
    std::string text() const;
    void append_text(std::string& out) const;

    static numeric from_int(int64_t v);
    // A finite value of at most 18 digits as its digits without the point (scale() places it); false for any other.
    bool unscaled(int64_t& out) const;
    // v / 10^scale, as unscaled() gave it.
    static numeric from_unscaled(int64_t v, int32_t scale);
    // float8_numeric and float4_numeric: the double's text with 15 (or 6) significant digits.
    static numeric from_double(double v, int digits = 15);
    // Rounded half away from zero; false past int64 (or for NaN and the infinities).
    bool to_int64(int64_t& out) const;
    double to_double() const;

    kind what() const { return m_kind; }
    bool finite() const { return m_kind == kind::finite; }
    bool negative() const;
    bool zero() const;
    int32_t scale() const { return m_scale; }

    // -1, 0, 1 in Postgres' order: -Infinity < numbers < Infinity < NaN, and NaN equals NaN.
    int compare(const numeric& o) const;
    bool operator==(const numeric& o) const { return compare(o) == 0; }

    // The arithmetic, with Postgres' result scales; div and mod answer false for a zero divisor (22012).
    static numeric add(const numeric& a, const numeric& b);
    static numeric sub(const numeric& a, const numeric& b);
    static numeric mul(const numeric& a, const numeric& b);
    // a * b with every digit, past the bound on the scale, as an aggregate's sum of squares keeps it.
    static numeric mul_exact(const numeric& a, const numeric& b);
    // The value as bytes with no bound on its digits, for an aggregate's state.
    void save(std::string& out) const;
    static bool load(std::string_view in, numeric& out);
    static bool div(const numeric& a, const numeric& b, numeric& out);
    static bool mod(const numeric& a, const numeric& b, numeric& out);
    // a / b truncated to `scale` digits (div_var with round false).
    static bool div_trunc(const numeric& a, const numeric& b, int32_t scale, numeric& out);

    numeric neg() const;
    numeric abs() const;
    // round(n, s) and trunc(n, s); a negative scale rounds left of the point.
    numeric round(int32_t scale) const;
    numeric trunc(int32_t scale) const;
    // More digits before the point than Postgres' numeric holds (a round up can make one).
    bool overflows() const;
    numeric ceil() const;
    numeric floor() const;
    int sign() const;

    // power, sqrt, exp, ln and log(base, x) with Postgres' result scales; false with the SQLSTATE and message in
    // `state` and `msg` for what Postgres refuses (2201E, 2201F, 22003, 22012).
    static bool power(const numeric& b, const numeric& e, numeric& out, std::string& state, std::string& msg);
    static bool sqrt(const numeric& x, numeric& out, std::string& state, std::string& msg);
    static bool exp(const numeric& x, numeric& out, std::string& state, std::string& msg);
    static bool ln(const numeric& x, numeric& out, std::string& state, std::string& msg);
    static bool log(const numeric& base, const numeric& x, numeric& out, std::string& state, std::string& msg);

    // A statement's deadline over the math above on this thread, polled in its loops: past it they fail with 57014.
    class watch
    {
    public:
        watch(uint64_t deadline_us, const std::function<uint64_t()>* now);
        ~watch();
        watch(const watch&) = delete;
        watch& operator=(const watch&) = delete;

    private:
        friend class numeric;
        uint64_t m_at;
        const std::function<uint64_t()>* m_now;
        const watch* m_outer;
    };

    // numeric_stddev_internal over N, sum(x) and sum(x*x): the variance (or with `root` its square root), the
    // sample's when `sample`, zero where rounding leaves the numerator at or below it.
    static numeric variance(const numeric& n, const numeric& sum_x, const numeric& sum_x2, bool sample, bool root);

    // numeric(p, s): rounded to s, then refused past p digits (22003 with Postgres' detail in `why`).
    bool apply_typmod(int precision, int scale, std::string& why);

    // The same value written with no trailing zeros, for hashing and grouping (12.5 and 12.50 are one value).
    numeric canonical() const;
    // The bytes Postgres' numeric datum takes with its 4-byte header, as a jsonb document lays one out.
    size_t varlena_size() const;

private:
    using limbs = socketley::small_vector<uint32_t, 6>;   // base 1e9, least significant first; 54 digits inline
    static limbs from_digits(std::string_view d);
    static std::string to_digits(const limbs& m);
    static int cmp_mag(const limbs& a, const limbs& b);
    static limbs add_mag(const limbs& a, const limbs& b);
    static limbs sub_mag(const limbs& a, const limbs& b);   // a >= b
    static limbs mul_mag(const limbs& a, const limbs& b);
    static limbs scale_up(const limbs& a, int32_t digits);   // times 10^digits
    static void trim(limbs& a);
    // Decimal digits of a magnitude, the digit at position p (0 the units), and floor(a / 10^k).
    static int64_t digits_of(const limbs& a);
    static int digit_at(const limbs& a, int64_t p);
    static limbs drop_digits(const limbs& a, int64_t k);
    // The digits most significant first into `p`, which has room for digits_of; their count.
    static size_t write_digits(const limbs& a, char* p);
    // The quotient of a / b, truncated, with whether a remainder was left.
    static limbs div_mag(const limbs& a, const limbs& b, bool& rest);
    static numeric make(bool neg, limbs mag, int32_t scale);
    static numeric special(kind k);
    // The decimal exponent of the leading digit and the leading base-10000 digit, as Postgres' select_div_scale sees
    // its operands.
    void weight10000(int& weight, int& first) const;
    // The value's base-10000 digits as Postgres keeps them (no leading or trailing zero digits) and its weight.
    void nbase_digits(int& weight, std::vector<int>& digits) const;
    // A finite value's sqrt, exp and ln, correctly rounded to `scale` digits.
    static numeric sqrt_at(const numeric& x, int32_t scale);
    static bool exp_at(const numeric& x, int32_t scale, numeric& out);
    static numeric ln_at(const numeric& x, int32_t scale);
    static int estimate_ln_dweight(const numeric& x);
public:
    // Whether the innermost watch's deadline is past, for math outside this class that loops (factorial).
    static bool past_deadline();

private:
    // Throws `stopped` once the innermost watch's deadline is past; the public math above answers it with 57014.
    struct stopped {};
    static void poll();
    static bool power_int(const numeric& b, int64_t e, int32_t e_scale, numeric& out, std::string& state, std::string& msg);
    // Rescales a finite value to `scale` digits, rounding half away from zero or truncating.
    numeric rescale(int32_t scale, bool round) const;

    kind m_kind{kind::finite};
    bool m_neg{false};
    limbs m_mag;          // the digits as an integer: the value is m_mag / 10^m_scale
    int32_t m_scale{0};   // the display scale, never negative
};

}   // namespace socketley::sql::db
