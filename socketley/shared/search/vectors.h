#pragma once
// Vectors as an index keeps them: f32 as given, f16 to halve them, int8 calibrated per dimension over a segment's
// vectors (each dimension's least and greatest mapped onto -127..127), and binary (one bit a dimension, its sign) for
// a first pass; the distances between them.  Scalar code: SIMD only where a profile shows these at 5 % or more.
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace socketley::search
{

enum class vec_metric : uint8_t
{
    cosine,   // vectors normalized when kept, then their dot product
    dot,
    l2,
};

// What a graph walks over in memory: the f32 vectors, their int8 codes or their sign bits (the f32 then read from the
// file through the block cache, for the nearest the walk found).
enum class vec_quant : uint8_t
{
    none,
    int8,
    binary,
};

float dot(std::span<const float> a, std::span<const float> b);
float l2_squared(std::span<const float> a, std::span<const float> b);
void normalize(std::span<float> v);
// A similarity: larger is nearer, whatever the metric (l2 as its negative).
float similarity(vec_metric m, std::span<const float> a, std::span<const float> b);

// f16 to and from f32, inline so a file that only converts (a wire format) links nothing.
inline uint16_t to_f16(float f)
{
    // IEEE's conversion: nearest, a tie to the even one, an overflow infinite, a NaN kept quiet.
    const uint32_t x = std::bit_cast<uint32_t>(f);
    const uint32_t sign = (x >> 16) & 0x8000;
    const uint32_t fexp = (x >> 23) & 0xff;
    uint32_t mant = x & 0x7fffff;
    if (fexp == 0xff)
        return static_cast<uint16_t>(sign | 0x7c00 | (mant ? 0x200 | (mant >> 13) : 0));
    const int32_t exp = static_cast<int32_t>(fexp) - 127 + 15;
    if (exp >= 31)
        return static_cast<uint16_t>(sign | 0x7c00);
    if (exp <= 0)
    {
        if (exp < -10)
            return static_cast<uint16_t>(sign);
        mant |= 0x800000;
        const uint32_t shift = static_cast<uint32_t>(14 - exp);
        uint32_t h = mant >> shift;
        const uint32_t rem = mant & ((1u << shift) - 1), half = 1u << (shift - 1);
        if (rem > half || (rem == half && (h & 1)))
            ++h;
        return static_cast<uint16_t>(sign | h);
    }
    uint32_t h = (static_cast<uint32_t>(exp) << 10) | (mant >> 13);
    const uint32_t rem = mant & 0x1fff;
    // A carry into the exponent is the next value, past the largest the infinity.
    if (rem > 0x1000 || (rem == 0x1000 && (h & 1)))
        ++h;
    return static_cast<uint16_t>(sign | h);
}

inline float from_f16(uint16_t h)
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


// int8 codes of vectors of `dim` dimensions, calibrated on the vectors given.
struct int8_codes
{
    size_t dim{0};
    std::vector<float> lo, step;   // per dimension: value = lo + (code + 127) * step
    std::vector<int8_t> codes;      // per vector, dim codes
    void calibrate(std::span<const float> all, size_t dim);
    void add(std::span<const float> v);
    float decode(size_t vec, size_t d) const;
    // The dot product of a query (f32) with stored vector `vec`, from its codes.
    float dot_with(std::span<const float> q, size_t vec) const;
    // A query made ready once for many dot products: q·x = base + sum(scaled[k] * code[k]).
    struct prepared
    {
        std::vector<float> scaled;
        float base{0};
    };
    prepared prepare(std::span<const float> q) const;
    float dot_with(const prepared& p, size_t vec) const;
};

// Sign bits, a word per 64 dimensions; their Hamming distance a first estimate.
std::vector<uint64_t> binary_code(std::span<const float> v);
uint32_t hamming(std::span<const uint64_t> a, std::span<const uint64_t> b);

}   // namespace socketley::search
