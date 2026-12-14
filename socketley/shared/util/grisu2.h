#pragma once
// The digits of a double as Grisu2 (Loitsch, "Printing Floating-Point Numbers Quickly and Accurately", PLDI 2010)
// finds them, with the digit adjustment Redis's double replies make: the result reads back as the same double and is
// nearly always the shortest such, but a tie between two shortest spellings goes the way Grisu's rounding takes it
// (89.233062744140625 is "89.23306274414063", where std::to_chars says "...62"), so a server answering as Redis
// spells its doubles with this.
#include <bit>
#include <cstdint>
#include <cstring>

namespace socketley::grisu2
{

struct diy_fp
{
    uint64_t f;
    int e;
};

inline constexpr diy_fp cached_powers[] = {
#include "grisu2_powers.inc"
};
inline constexpr int first_power = -348, power_step = 8;

// The rounded high 64 bits of a 64x64 product.
inline diy_fp mul(const diy_fp& a, const diy_fp& b)
{
    constexpr uint64_t lo = 0xffffffffull;
    const uint64_t ah = a.f >> 32, al = a.f & lo, bh = b.f >> 32, bl = b.f & lo;
    const uint64_t ahbl = ah * bl, albh = al * bh, albl = al * bl, ahbh = ah * bh;
    uint64_t mid = (ahbl & lo) + (albh & lo) + (albl >> 32);
    mid += uint64_t{1} << 31;
    return {ahbh + (ahbl >> 32) + (albh >> 32) + (mid >> 32), a.e + b.e + 64};
}

// Moves the last digit down while that brings the spelling nearer the value and keeps it inside the boundaries.
inline void nudge(char* digits, int n, uint64_t delta, uint64_t rest, uint64_t ten_kappa, uint64_t dist)
{
    while (rest < dist && delta - rest >= ten_kappa &&
           (rest + ten_kappa < dist || dist - rest > rest + ten_kappa - dist))
    {
        --digits[n - 1];
        rest += ten_kappa;
    }
}

// The decimal digits of finite, nonzero |v| into `digits` (at most 18), their count returned and `k` set so that
// |v| is about digits * 10^k.
inline int digits_of(double v, char* digits, int& k)
{
    constexpr uint64_t frac_mask = 0x000fffffffffffffull, hidden = 0x0010000000000000ull;
    const uint64_t bits = std::bit_cast<uint64_t>(v);
    const int bexp = static_cast<int>((bits >> 52) & 0x7ff);
    diy_fp w{bits & frac_mask, 0};
    if (bexp)
    {
        w.f += hidden;
        w.e = bexp - 1075;
    }
    else
        w.e = -1074;

    // The boundaries halfway to the neighbouring doubles, the upper normalized and the lower on its exponent.
    diy_fp upper{(w.f << 1) + 1, w.e - 1};
    while (!(upper.f & (hidden << 1)))
    {
        upper.f <<= 1;
        --upper.e;
    }
    upper.f <<= 10;
    upper.e -= 10;
    const int lshift = w.f == hidden ? 2 : 1;
    diy_fp lower{(w.f << lshift) - 1, w.e - lshift};
    lower.f <<= lower.e - upper.e;
    lower.e = upper.e;

    while (!(w.f & hidden))
    {
        w.f <<= 1;
        --w.e;
    }
    w.f <<= 11;
    w.e -= 11;

    // A cached power bringing the product's exponent into -60..-32.
    int idx = (static_cast<int>(-(upper.e + 87) * 0.30102999566398114) - first_power) / power_step;
    for (;;)
    {
        const int at = upper.e + cached_powers[idx].e + 64;
        if (at < -60) ++idx;
        else if (at > -32) --idx;
        else break;
    }
    const diy_fp c = cached_powers[idx];
    k = -(first_power + idx * power_step);
    w = mul(w, c);
    upper = mul(upper, c);
    lower = mul(lower, c);
    ++lower.f;
    --upper.f;

    const uint64_t dist = upper.f - w.f;
    uint64_t delta = upper.f - lower.f;
    const int shift = -upper.e;
    const uint64_t one = uint64_t{1} << shift;
    uint64_t p1 = upper.f >> shift, p2 = upper.f & (one - 1);
    int n = 0;
    uint64_t div = 1000000000;
    for (int kappa = 10; kappa > 0; div /= 10)
    {
        const uint64_t d = p1 / div;
        if (d || n) digits[n++] = static_cast<char>('0' + d);
        p1 -= d * div;
        --kappa;
        const uint64_t rest = (p1 << shift) + p2;
        if (rest <= delta)
        {
            k += kappa;
            nudge(digits, n, delta, rest, div << shift, dist);
            return n;
        }
    }
    uint64_t unit = 10;
    for (int kappa = 0;;)
    {
        p2 *= 10;
        delta *= 10;
        --kappa;
        const uint64_t d = p2 >> shift;
        if (d || n) digits[n++] = static_cast<char>('0' + d);
        p2 &= one - 1;
        if (p2 < delta)
        {
            k += kappa;
            nudge(digits, n, delta, p2, one, dist * unit);
            return n;
        }
        unit *= 10;
    }
}

}   // namespace socketley::grisu2
