#include "vectors.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>

namespace socketley::search
{

float dot(std::span<const float> a, std::span<const float> b)
{
    const size_t n = std::min(a.size(), b.size());
    float s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    size_t i = 0;
    for (; i + 4 <= n; i += 4)
    {
        s0 += a[i] * b[i];
        s1 += a[i + 1] * b[i + 1];
        s2 += a[i + 2] * b[i + 2];
        s3 += a[i + 3] * b[i + 3];
    }
    for (; i < n; ++i)
        s0 += a[i] * b[i];
    return (s0 + s1) + (s2 + s3);
}

float l2_squared(std::span<const float> a, std::span<const float> b)
{
    const size_t n = std::min(a.size(), b.size());
    float s = 0;
    for (size_t i = 0; i < n; ++i)
    {
        const float d = a[i] - b[i];
        s += d * d;
    }
    return s;
}

void normalize(std::span<float> v)
{
    float s = 0;
    for (const float x : v)
        s += x * x;
    if (s <= 0)
        return;
    const float inv = 1.0f / std::sqrt(s);
    for (float& x : v)
        x *= inv;
}

float similarity(vec_metric m, std::span<const float> a, std::span<const float> b)
{
    return m == vec_metric::l2 ? -l2_squared(a, b) : dot(a, b);
}

uint16_t to_f16(float f)
{
    const uint32_t x = std::bit_cast<uint32_t>(f);
    const uint32_t sign = (x >> 16) & 0x8000;
    int32_t exp = static_cast<int32_t>((x >> 23) & 0xff) - 127 + 15;
    uint32_t mant = x & 0x7fffff;
    if (exp <= 0)
    {
        if (exp < -10)
            return static_cast<uint16_t>(sign);
        mant |= 0x800000;
        const uint32_t shift = static_cast<uint32_t>(14 - exp);
        uint32_t h = mant >> shift;
        if ((mant >> (shift - 1)) & 1)
            ++h;   // rounded
        return static_cast<uint16_t>(sign | h);
    }
    if (exp >= 31)
        return static_cast<uint16_t>(sign | 0x7c00 | (((x >> 23) & 0xff) == 0xff && mant ? 0x200 : 0));
    uint32_t h = sign | (static_cast<uint32_t>(exp) << 10) | (mant >> 13);
    if (mant & 0x1000)
        ++h;   // rounded half up; a carry into the exponent is the right next value
    return static_cast<uint16_t>(h);
}

float from_f16(uint16_t h)
{
    const uint32_t sign = static_cast<uint32_t>(h & 0x8000) << 16;
    uint32_t exp = (h >> 10) & 0x1f;
    uint32_t mant = h & 0x3ff;
    if (exp == 0)
    {
        if (mant == 0)
            return std::bit_cast<float>(sign);
        while (!(mant & 0x400))
        {
            mant <<= 1;
            --exp;
        }
        ++exp;
        mant &= 0x3ff;
    }
    else if (exp == 31)
        return std::bit_cast<float>(sign | 0x7f800000 | (mant << 13));
    return std::bit_cast<float>(sign | ((exp + 127 - 15) << 23) | (mant << 13));
}

void int8_codes::calibrate(std::span<const float> all, size_t d)
{
    dim = d;
    lo.assign(d, 0);
    step.assign(d, 0);
    codes.clear();
    if (!d || all.size() < d)
        return;
    std::vector<float> hi(d);
    for (size_t k = 0; k < d; ++k)
        lo[k] = hi[k] = all[k];
    for (size_t i = d; i + d <= all.size(); i += d)
        for (size_t k = 0; k < d; ++k)
        {
            lo[k] = std::min(lo[k], all[i + k]);
            hi[k] = std::max(hi[k], all[i + k]);
        }
    for (size_t k = 0; k < d; ++k)
        step[k] = hi[k] > lo[k] ? (hi[k] - lo[k]) / 254.0f : 1.0f;
}

void int8_codes::add(std::span<const float> v)
{
    for (size_t k = 0; k < dim; ++k)
    {
        const float x = k < v.size() ? v[k] : 0.0f;
        const float c = std::round((x - lo[k]) / step[k]) - 127.0f;
        codes.push_back(static_cast<int8_t>(std::clamp(c, -127.0f, 127.0f)));
    }
}

float int8_codes::decode(size_t vec, size_t d) const
{
    return lo[d] + (static_cast<float>(codes[vec * dim + d]) + 127.0f) * step[d];
}

float int8_codes::dot_with(std::span<const float> q, size_t vec) const
{
    float s = 0;
    const int8_t* c = codes.data() + vec * dim;
    for (size_t k = 0; k < dim && k < q.size(); ++k)
        s += q[k] * (lo[k] + (static_cast<float>(c[k]) + 127.0f) * step[k]);
    return s;
}

int8_codes::prepared int8_codes::prepare(std::span<const float> q) const
{
    prepared p;
    p.scaled.assign(dim, 0.0f);
    for (size_t k = 0; k < dim && k < q.size(); ++k)
    {
        p.scaled[k] = q[k] * step[k];
        p.base += q[k] * (lo[k] + 127.0f * step[k]);
    }
    return p;
}

float int8_codes::dot_with(const prepared& p, size_t vec) const
{
    const int8_t* c = codes.data() + vec * dim;
    float s = 0;
    for (size_t k = 0; k < dim; ++k)
        s += p.scaled[k] * static_cast<float>(c[k]);
    return p.base + s;
}

std::vector<uint64_t> binary_code(std::span<const float> v)
{
    std::vector<uint64_t> out((v.size() + 63) / 64, 0);
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i] > 0)
            out[i / 64] |= uint64_t{1} << (i % 64);
    return out;
}

uint32_t hamming(std::span<const uint64_t> a, std::span<const uint64_t> b)
{
    uint32_t n = 0;
    for (size_t i = 0; i < std::min(a.size(), b.size()); ++i)
        n += static_cast<uint32_t>(std::popcount(a[i] ^ b[i]));
    return n;
}

}   // namespace socketley::search
