#pragma once
// Vectors as an index keeps them: f32 as given, f16 to halve them, int8 calibrated per dimension over a segment's
// vectors (each dimension's least and greatest mapped onto -127..127), and binary (one bit a dimension, its sign) for
// a first pass; the distances between them.  Scalar code: SIMD only where a profile shows these at 5 % or more.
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

uint16_t to_f16(float f);
float from_f16(uint16_t h);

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
