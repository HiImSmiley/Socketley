#pragma once
// pgvector's types (plan sqldb_P61 P3 `vector` with HNSW), as CREATE EXTENSION vector 0.8.7 makes them: vector (f32),
// halfvec (f16) and sparsevec, their text and binary forms, order, distances, arithmetic, casts and aggregates.
// In a datum a vector is its floats as they are in memory, a halfvec its halves, a sparsevec its dimension, its count
// of non-zero elements, their 0-based indices ascending and then their values.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "db_types.h"
#include "../../shared/search/vectors.h"

namespace socketley::sql::db::fn
{
struct registry;
}

namespace socketley::sql::db::vec
{

inline constexpr int max_dim = 16000;                 // vector and halfvec
inline constexpr int sparse_max_dim = 1000000000;
inline constexpr int sparse_max_nnz = 16000;

inline bool is_vector_type(type_oid t) { return t == types::vector || t == types::halfvec || t == types::sparsevec; }

// One element of a vector's or halfvec's bytes, which a datum holds unaligned.
inline float f32_at(const char* p, size_t i)
{
    float f;
    std::memcpy(&f, p + i * 4, 4);
    return f;
}
inline float half_to_float(uint16_t h) { return search::from_f16(h); }
// IEEE round-to-nearest-even, as pgvector's Float4ToHalf; an overflow is infinite.
inline uint16_t float_to_half(float f) { return search::to_f16(f); }
inline float f16_at(const char* p, size_t i)
{
    uint16_t h;
    std::memcpy(&h, p + i * 2, 2);
    return half_to_float(h);
}

// A sparsevec's parts, read in place.
struct sparse_view
{
    uint32_t dim{0}, nnz{0};
    const char* idx{nullptr};   // nnz u32
    const char* val{nullptr};   // nnz f32
    uint32_t index(size_t i) const
    {
        uint32_t x;
        std::memcpy(&x, idx + i * 4, 4);
        return x;
    }
    float value(size_t i) const { return f32_at(val, i); }
};
bool sparse_read(std::string_view b, sparse_view& out);
std::string sparse_make(uint32_t dim, const uint32_t* idx, const float* val, uint32_t nnz);

// The dimensions of a value of type `t`.
uint32_t dims(type_oid t, std::string_view b);

// Input functions: a value of `t` from its text, held to `typmod` (its dimensions, -1 for any), as pgvector's
// vector_in, halfvec_in and sparsevec_in refuse it (22P02, 22000, 22003, 54000).
bool from_text(type_oid t, std::string_view text, int32_t typmod, std::string& out, db_error& e);
void to_text(type_oid t, std::string_view b, std::string& out);
// typmod_in: the dimensions a modifier names.
int32_t typmod_of(type_oid t, int64_t mod, db_error& e);
// A value held to its column's dimensions: 22000 "expected n dimensions, not m".
bool hold(type_oid t, std::string_view b, int32_t typmod, db_error& e);
// The binary forms of vector_send, halfvec_send and sparsevec_send, and their recv's checks.
void to_binary(type_oid t, std::string_view b, std::string& out);
bool from_binary(type_oid t, std::string_view bin, int32_t typmod, std::string& out, db_error& e);

// vector_cmp, halfvec_cmp and sparsevec_cmp: element by element, then the dimensions.
int compare(type_oid t, std::string_view a, std::string_view b);
// Bytes whose order is compare's (for a sparsevec, wherever its dimensions agree) and that are equal for equal values.
void key_bytes(type_oid t, std::string_view b, std::string& out);
uint64_t hash(type_oid t, std::string_view b);

// Distances as the index orders by them, from f32 elements: the operator's own value.
enum class metric : uint8_t { l2, ip, cosine, l1, hamming, jaccard };
// A value's elements as f32, for a dense index's graph; false for a sparsevec.
bool dense_floats(type_oid t, std::string_view b, float* out, size_t n);
// The distance operator <->, <#>, <=>, <+>, <~>, <%> of `t` with `a` and `b`: what ORDER BY sorts by.
double distance(metric m, type_oid t, std::string_view a, std::string_view b);

// The kernels, over f32 already in memory: 8 lanes, then their sum, then the tail.
float l2_squared(const float* a, const float* b, size_t n);
float dot(const float* a, const float* b, size_t n);
float l1(const float* a, const float* b, size_t n);

void register_functions(fn::registry& g);

// What db_vector.cpp and the SQL functions of db_funcs_vector.cpp share.
namespace detail
{
const char* name_of(type_oid t);
db_error err(std::string state, std::string msg);
db_error overflow();
db_error underflow();
db_error bad_dims(type_oid t, uint32_t a, uint32_t b);
db_error expected(int32_t typmod, uint32_t dim);
bool check_dim(type_oid t, int64_t dim, db_error& e);
bool check_element(type_oid t, float v, db_error& e);
inline size_t width(type_oid t) { return t == types::halfvec ? 2 : 4; }
// A dense value's element as f32.
inline float elem(type_oid t, const char* p, size_t i) { return t == types::halfvec ? f16_at(p, i) : f32_at(p, i); }
inline void put_half(char* p, size_t i, uint16_t h) { std::memcpy(p + i * 2, &h, 2); }
inline void put_f32(char* p, size_t i, float f) { std::memcpy(p + i * 4, &f, 4); }
// A dense value's elements as f32 in `buf`, or in place where a vector's bytes are aligned.
const float* floats(type_oid t, std::string_view b, std::vector<float>& buf);
float sparse_l2sq(const sparse_view& a, const sparse_view& b);
float sparse_dot(const sparse_view& a, const sparse_view& b);
uint32_t popcount_bytes(const unsigned char* p, size_t n);
}   // namespace detail

}   // namespace socketley::sql::db::vec
