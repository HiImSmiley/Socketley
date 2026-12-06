#include "db_vector.h"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <charconv>
#include <climits>
#include <cmath>
#include <cstdlib>
#include <vector>

#include "db_funcs_registry.h"
#include "db_keys.h"
#include "db_txn.h"
#include "../../shared/search/vectors.h"

#if defined(__x86_64__)
#include <immintrin.h>
#endif

namespace socketley::sql::db::vec
{

namespace detail
{

db_error err(std::string state, std::string msg) { return db_error{std::move(state), std::move(msg)}; }

const char* name_of(type_oid t) { return t == types::vector ? "vector" : t == types::halfvec ? "halfvec" : "sparsevec"; }

db_error overflow() { return err("22003", "value out of range: overflow"); }
db_error underflow() { return err("22003", "value out of range: underflow"); }

// scanner_isspace: what pgvector's inputs skip.
bool space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }

db_error bad_dims(type_oid t, uint32_t a, uint32_t b)
{
    return err("22000", std::string("different ") + name_of(t) + " dimensions " + std::to_string(a) + " and " +
                            std::to_string(b));
}

db_error expected(int32_t typmod, uint32_t dim)
{
    return err("22000", "expected " + std::to_string(typmod) + " dimensions, not " + std::to_string(dim));
}

// CheckDim of each type: at least one dimension, at most its maximum.
bool check_dim(type_oid t, int64_t dim, db_error& e)
{
    if (dim < 1)
        return e = err("22000", std::string(name_of(t)) + " must have at least 1 dimension"), false;
    const int64_t most = t == types::sparsevec ? sparse_max_dim : max_dim;
    if (dim > most)
        return e = err("54000", std::string(name_of(t)) + " cannot have more than " + std::to_string(most) + " dimensions"),
               false;
    return true;
}

bool check_element(type_oid t, float v, db_error& e)
{
    if (std::isnan(v))
        return e = err("22000", std::string("NaN not allowed in ") + name_of(t)), false;
    if (std::isinf(v))
        return e = err("22000", std::string("infinite value not allowed in ") + name_of(t)), false;
    return true;
}

// float_to_shortest_decimal_bufn: the shortest digits that read back to the float, whatever extra_float_digits says.
void put_float(std::string& out, float v) { out += float4_text(v, 1); }



// from_chars for a decimal, and strtof as float4in calls it for the rest (hex, a leading '+', a value out of range).
float read_float(const char* p, const char* stop, char** end, bool& range)
{
    float v = 0;
    if (const auto r = std::from_chars(p, stop, v); r.ec == std::errc() && (r.ptr == stop || (*r.ptr != 'x' && *r.ptr != 'X')))
    {
        *end = const_cast<char*>(r.ptr);
        range = false;
        return v;
    }
    errno = 0;
    v = std::strtof(p, end);
    range = errno == ERANGE;
    return v;
}

bool dense_in(type_oid t, std::string_view text, int32_t typmod, std::string& out, db_error& e)
{
    const std::string lit(text);   // strtof wants a terminated string
    const auto syntax = [&](const char* detail = nullptr) {
        e = err("22P02", std::string("invalid input syntax for type ") + name_of(t) + ": \"" + lit + "\"");
        if (detail)
            e.detail = detail;
        return false;
    };
    const char* pt = lit.c_str();
    while (space(*pt))
        ++pt;
    if (*pt != '[')
        return syntax("Vector contents must start with \"[\".");
    ++pt;
    while (space(*pt))
        ++pt;
    if (*pt == ']')
        return e = err("22000", std::string(name_of(t)) + " must have at least 1 dimension"), false;
    std::vector<float> x;
    for (;;)
    {
        if (x.size() == static_cast<size_t>(max_dim))
            return e = err("54000", std::string(name_of(t)) + " cannot have more than " + std::to_string(max_dim) +
                                        " dimensions"),
                   false;
        while (space(*pt))
            ++pt;
        if (!*pt)
            return syntax();
        char* end = nullptr;
        bool range = false;
        const float v = read_float(pt, lit.data() + lit.size(), &end, range);
        if (end == pt)
            return syntax();
        const bool half_inf = t == types::halfvec && std::isinf(half_to_float(float_to_half(v))) && !std::isinf(v);
        if ((range && std::isinf(v)) || half_inf)
            return e = err("22003", "\"" + std::string(pt, static_cast<size_t>(end - pt)) + "\" is out of range for type " +
                                        name_of(t)),
                   false;
        const float kept = t == types::halfvec ? half_to_float(float_to_half(v)) : v;
        if (!check_element(t, kept, e))
            return false;
        x.push_back(v);
        pt = end;
        while (space(*pt))
            ++pt;
        if (*pt == ',')
            ++pt;
        else if (*pt == ']')
        {
            ++pt;
            break;
        }
        else
            return syntax();
    }
    while (space(*pt))
        ++pt;
    if (*pt)
        return syntax("Junk after closing right brace.");
    if (typmod >= 0 && static_cast<uint32_t>(typmod) != x.size())
        return e = expected(typmod, static_cast<uint32_t>(x.size())), false;
    out.resize(x.size() * width(t));
    for (size_t i = 0; i < x.size(); ++i)
        if (t == types::halfvec)
            put_half(out.data(), i, float_to_half(x[i]));
        else
            put_f32(out.data(), i, x[i]);
    return true;
}

bool sparse_in(std::string_view text, int32_t typmod, std::string& out, db_error& e)
{
    const std::string lit(text);
    const auto syntax = [&](const char* detail = nullptr) {
        e = err("22P02", "invalid input syntax for type sparsevec: \"" + lit + "\"");
        if (detail)
            e.detail = detail;
        return false;
    };
    size_t most = 1;
    for (const char c : lit)
        most += c == ',';
    if (most > static_cast<size_t>(sparse_max_nnz))
        return e = err("54000", "sparsevec cannot have more than " + std::to_string(sparse_max_nnz) + " non-zero elements"),
               false;
    std::vector<std::pair<int64_t, float>> el;
    const char* pt = lit.c_str();
    while (space(*pt))
        ++pt;
    if (*pt != '{')
        return syntax("Vector contents must start with \"{\".");
    ++pt;
    while (space(*pt))
        ++pt;
    if (*pt == '}')
        ++pt;
    else
        for (;;)
        {
            while (space(*pt))
                ++pt;
            if (!*pt)
                return syntax();
            char* end = nullptr;
            long index = std::strtol(pt, &end, 10);
            if (end == pt)
                return syntax();
            index = std::clamp<long>(index, INT_MIN + 1L, INT_MAX);
            pt = end;
            while (space(*pt))
                ++pt;
            if (*pt != ':')
                return syntax();
            ++pt;
            while (space(*pt))
                ++pt;
            bool range = false;
            const float v = read_float(pt, lit.data() + lit.size(), &end, range);
            if (end == pt)
                return syntax();
            if (range && (v == 0 || std::isinf(v)))
                return e = err("22003", "\"" + std::string(pt, static_cast<size_t>(end - pt)) +
                                            "\" is out of range for type sparsevec"),
                       false;
            if (!check_element(types::sparsevec, v, e))
                return false;
            if (v != 0)
                el.emplace_back(index - 1, v);
            pt = end;
            while (space(*pt))
                ++pt;
            if (*pt == ',')
                ++pt;
            else if (*pt == '}')
            {
                ++pt;
                break;
            }
            else
                return syntax();
        }
    while (space(*pt))
        ++pt;
    if (*pt != '/')
        return syntax("Unexpected end of input.");
    ++pt;
    while (space(*pt))
        ++pt;
    char* end = nullptr;
    long dim = std::strtol(pt, &end, 10);
    if (end == pt)
        return syntax();
    dim = std::clamp<long>(dim, INT_MIN, INT_MAX);
    pt = end;
    while (space(*pt))
        ++pt;
    if (*pt)
        return syntax("Junk after closing.");
    if (!check_dim(types::sparsevec, dim, e))
        return false;
    if (typmod >= 0 && typmod != dim)
        return e = expected(typmod, static_cast<uint32_t>(dim)), false;
    std::stable_sort(el.begin(), el.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<uint32_t> idx(el.size());
    std::vector<float> val(el.size());
    for (size_t i = 0; i < el.size(); ++i)
    {
        if (el[i].first < 0 || el[i].first >= dim)
            return e = err("22000", "sparsevec index out of bounds"), false;
        if (i && el[i].first == el[i - 1].first)
            return e = err("22000", "sparsevec indices must not contain duplicates"), false;
        idx[i] = static_cast<uint32_t>(el[i].first);
        val[i] = el[i].second;
    }
    out = sparse_make(static_cast<uint32_t>(dim), idx.data(), val.data(), static_cast<uint32_t>(el.size()));
    return true;
}

// ── the kernels ─────────────────────────────────────────────────────────────

float l2_scalar(const float* a, const float* b, size_t n)
{
    float s[8] = {};
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
        for (size_t k = 0; k < 8; ++k)
        {
            const float d = a[i + k] - b[i + k];
            s[k] += d * d;
        }
    float r = ((s[0] + s[1]) + (s[2] + s[3])) + ((s[4] + s[5]) + (s[6] + s[7]));
    for (; i < n; ++i)
    {
        const float d = a[i] - b[i];
        r += d * d;
    }
    return r;
}

float dot_scalar(const float* a, const float* b, size_t n)
{
    float s[8] = {};
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
        for (size_t k = 0; k < 8; ++k)
            s[k] += a[i + k] * b[i + k];
    float r = ((s[0] + s[1]) + (s[2] + s[3])) + ((s[4] + s[5]) + (s[6] + s[7]));
    for (; i < n; ++i)
        r += a[i] * b[i];
    return r;
}

float l1_scalar(const float* a, const float* b, size_t n)
{
    float s[8] = {};
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
        for (size_t k = 0; k < 8; ++k)
            s[k] += std::fabs(a[i + k] - b[i + k]);
    float r = ((s[0] + s[1]) + (s[2] + s[3])) + ((s[4] + s[5]) + (s[6] + s[7]));
    for (; i < n; ++i)
        r += std::fabs(a[i] - b[i]);
    return r;
}

#if defined(__x86_64__)
// The same eight lanes in one register, fused: the order of the sums is the scalar kernels'.
__attribute__((target("avx2,fma"))) float hsum8(__m256 v)
{
    alignas(32) float s[8];
    _mm256_store_ps(s, v);
    return ((s[0] + s[1]) + (s[2] + s[3])) + ((s[4] + s[5]) + (s[6] + s[7]));
}

__attribute__((target("avx2,fma"))) float l2_avx2(const float* a, const float* b, size_t n)
{
    __m256 acc = _mm256_setzero_ps(), acc2 = _mm256_setzero_ps();
    size_t i = 0;
    for (; i + 16 <= n; i += 16)
    {
        const __m256 d = _mm256_sub_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i));
        const __m256 d2 = _mm256_sub_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8));
        acc = _mm256_fmadd_ps(d, d, acc);
        acc2 = _mm256_fmadd_ps(d2, d2, acc2);
    }
    for (; i + 8 <= n; i += 8)
    {
        const __m256 d = _mm256_sub_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i));
        acc = _mm256_fmadd_ps(d, d, acc);
    }
    float r = hsum8(_mm256_add_ps(acc, acc2));
    for (; i < n; ++i)
    {
        const float d = a[i] - b[i];
        r += d * d;
    }
    return r;
}

__attribute__((target("avx2,fma"))) float dot_avx2(const float* a, const float* b, size_t n)
{
    __m256 acc = _mm256_setzero_ps(), acc2 = _mm256_setzero_ps();
    size_t i = 0;
    for (; i + 16 <= n; i += 16)
    {
        acc = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc);
        acc2 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8), acc2);
    }
    for (; i + 8 <= n; i += 8)
        acc = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc);
    float r = hsum8(_mm256_add_ps(acc, acc2));
    for (; i < n; ++i)
        r += a[i] * b[i];
    return r;
}

__attribute__((target("avx2,fma"))) float l1_avx2(const float* a, const float* b, size_t n)
{
    const __m256 mask = _mm256_castsi256_ps(_mm256_set1_epi32(0x7fffffff));
    __m256 acc = _mm256_setzero_ps();
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
        acc = _mm256_add_ps(acc, _mm256_and_ps(mask, _mm256_sub_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i))));
    float r = hsum8(acc);
    for (; i < n; ++i)
        r += std::fabs(a[i] - b[i]);
    return r;
}

const bool has_avx2 = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma");
#endif

// A dense value's elements as f32 in `buf` (or in place where a vector's bytes are aligned).
const float* floats(type_oid t, std::string_view b, std::vector<float>& buf)
{
    const size_t n = b.size() / width(t);
    if (t == types::vector && reinterpret_cast<uintptr_t>(b.data()) % alignof(float) == 0)
        return reinterpret_cast<const float*>(b.data());
    buf.resize(n);
    if (t == types::vector)
        std::memcpy(buf.data(), b.data(), b.size());
    else
        for (size_t i = 0; i < n; ++i)
            buf[i] = f16_at(b.data(), i);
    return buf.data();
}

// ── sparse distances, merging the two index lists ───────────────────────────

float sparse_l2sq(const sparse_view& a, const sparse_view& b)
{
    float d = 0;
    size_t i = 0, j = 0;
    while (i < a.nnz || j < b.nnz)
    {
        const uint32_t ai = i < a.nnz ? a.index(i) : UINT32_MAX, bi = j < b.nnz ? b.index(j) : UINT32_MAX;
        float x;
        if (ai == bi)
            x = a.value(i++) - b.value(j++);
        else if (ai < bi)
            x = a.value(i++);
        else
            x = b.value(j++);
        d += x * x;
    }
    return d;
}

float sparse_dot(const sparse_view& a, const sparse_view& b)
{
    float d = 0;
    size_t i = 0, j = 0;
    while (i < a.nnz && j < b.nnz)
    {
        const uint32_t ai = a.index(i), bi = b.index(j);
        if (ai == bi)
            d += a.value(i++) * b.value(j++);
        else if (ai < bi)
            ++i;
        else
            ++j;
    }
    return d;
}

float sparse_l1(const sparse_view& a, const sparse_view& b)
{
    float d = 0;
    size_t i = 0, j = 0;
    while (i < a.nnz || j < b.nnz)
    {
        const uint32_t ai = i < a.nnz ? a.index(i) : UINT32_MAX, bi = j < b.nnz ? b.index(j) : UINT32_MAX;
        if (ai == bi)
            d += std::fabs(a.value(i++) - b.value(j++));
        else if (ai < bi)
            d += std::fabs(a.value(i++));
        else
            d += std::fabs(b.value(j++));
    }
    return d;
}

double cosine_from(double similarity)
{
    if (similarity > 1)
        similarity = 1.0;
    else if (similarity < -1)
        similarity = -1.0;
    return 1.0 - similarity;
}

// The squared norms and dot product of two dense values in one pass, as VectorCosineSimilarity.
double cosine_dense(const float* a, const float* b, size_t n)
{
    const float sim = dot(a, b, n), na = dot(a, a, n), nb = dot(b, b, n);
    return static_cast<double>(sim) / std::sqrt(static_cast<double>(na) * static_cast<double>(nb));
}

uint32_t popcount_bytes(const unsigned char* p, size_t n)
{
    uint32_t c = 0;
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
    {
        uint64_t w;
        std::memcpy(&w, p + i, 8);
        c += static_cast<uint32_t>(std::popcount(w));
    }
    for (; i < n; ++i)
        c += static_cast<uint32_t>(std::popcount(static_cast<unsigned>(p[i])));
    return c;
}

}   // namespace detail

using namespace detail;

// ── conversions ─────────────────────────────────────────────────────────────

bool sparse_read(std::string_view b, sparse_view& out)
{
    if (b.size() < 8)
        return false;
    std::memcpy(&out.dim, b.data(), 4);
    std::memcpy(&out.nnz, b.data() + 4, 4);
    if (b.size() != 8 + static_cast<size_t>(out.nnz) * 8)
        return false;
    out.idx = b.data() + 8;
    out.val = b.data() + 8 + static_cast<size_t>(out.nnz) * 4;
    return true;
}

std::string sparse_make(uint32_t dim, const uint32_t* idx, const float* val, uint32_t nnz)
{
    std::string s(8 + static_cast<size_t>(nnz) * 8, '\0');
    std::memcpy(s.data(), &dim, 4);
    std::memcpy(s.data() + 4, &nnz, 4);
    if (nnz)
    {
        std::memcpy(s.data() + 8, idx, static_cast<size_t>(nnz) * 4);
        std::memcpy(s.data() + 8 + static_cast<size_t>(nnz) * 4, val, static_cast<size_t>(nnz) * 4);
    }
    return s;
}

uint32_t dims(type_oid t, std::string_view b)
{
    if (t == types::sparsevec)
    {
        sparse_view v;
        return sparse_read(b, v) ? v.dim : 0;
    }
    return static_cast<uint32_t>(b.size() / width(t));
}

bool from_text(type_oid t, std::string_view text, int32_t typmod, std::string& out, db_error& e)
{
    return t == types::sparsevec ? sparse_in(text, typmod, out, e) : dense_in(t, text, typmod, out, e);
}

void to_text(type_oid t, std::string_view b, std::string& out)
{
    if (t == types::sparsevec)
    {
        sparse_view v;
        if (!sparse_read(b, v))
            return;
        out += '{';
        for (uint32_t i = 0; i < v.nnz; ++i)
        {
            if (i)
                out += ',';
            out += std::to_string(static_cast<uint64_t>(v.index(i)) + 1);
            out += ':';
            put_float(out, v.value(i));
        }
        out += "}/";
        out += std::to_string(v.dim);
        return;
    }
    const size_t n = b.size() / width(t);
    out.reserve(out.size() + n * 8 + 2);
    out += '[';
    for (size_t i = 0; i < n; ++i)
    {
        if (i)
            out += ',';
        put_float(out, elem(t, b.data(), i));
    }
    out += ']';
}

int32_t typmod_of(type_oid t, int64_t mod, db_error& e)
{
    if (mod < 1)
        return e = err("22023", std::string("dimensions for type ") + name_of(t) + " must be at least 1"), INT32_MIN;
    const int64_t most = t == types::sparsevec ? sparse_max_dim : max_dim;
    if (mod > most)
        return e = err("22023", std::string("dimensions for type ") + name_of(t) + " cannot exceed " + std::to_string(most)),
               INT32_MIN;
    return static_cast<int32_t>(mod);
}

bool hold(type_oid t, std::string_view b, int32_t typmod, db_error& e)
{
    if (typmod < 0)
        return true;
    const uint32_t d = dims(t, b);
    if (d != static_cast<uint32_t>(typmod))
        return e = expected(typmod, d), false;
    return true;
}

void to_binary(type_oid t, std::string_view b, std::string& out)
{
    const auto be32 = [&](uint32_t v) {
        for (int s = 24; s >= 0; s -= 8)
            out += static_cast<char>((v >> s) & 0xff);
    };
    const auto be16 = [&](uint16_t v) {
        out += static_cast<char>(v >> 8);
        out += static_cast<char>(v & 0xff);
    };
    if (t == types::sparsevec)
    {
        sparse_view v;
        if (!sparse_read(b, v))
            return;
        be32(v.dim);
        be32(v.nnz);
        be32(0);
        for (uint32_t i = 0; i < v.nnz; ++i)
            be32(v.index(i));
        for (uint32_t i = 0; i < v.nnz; ++i)
            be32(std::bit_cast<uint32_t>(v.value(i)));
        return;
    }
    const size_t n = b.size() / width(t);
    be16(static_cast<uint16_t>(n));
    be16(0);
    for (size_t i = 0; i < n; ++i)
        if (t == types::halfvec)
        {
            uint16_t h;
            std::memcpy(&h, b.data() + i * 2, 2);
            be16(h);
        }
        else
            be32(std::bit_cast<uint32_t>(f32_at(b.data(), i)));
}

bool from_binary(type_oid t, std::string_view bin, int32_t typmod, std::string& out, db_error& e)
{
    const auto short_msg = [&] { return e = err("08P01", "insufficient data left in message"), false; };
    size_t at = 0;
    const auto u32 = [&](uint32_t& v) {
        if (bin.size() - at < 4)
            return false;
        v = 0;
        for (int k = 0; k < 4; ++k)
            v = v << 8 | static_cast<uint8_t>(bin[at++]);
        return true;
    };
    const auto u16 = [&](uint16_t& v) {
        if (bin.size() - at < 2)
            return false;
        v = static_cast<uint16_t>(static_cast<uint8_t>(bin[at]) << 8 | static_cast<uint8_t>(bin[at + 1]));
        at += 2;
        return true;
    };
    if (t == types::sparsevec)
    {
        uint32_t dim = 0, nnz = 0, unused = 0;
        if (!u32(dim) || !u32(nnz) || !u32(unused))
            return short_msg();
        const auto sdim = static_cast<int32_t>(dim), snnz = static_cast<int32_t>(nnz);
        if (!check_dim(t, sdim, e))
            return false;
        if (typmod >= 0 && typmod != sdim)
            return e = expected(typmod, dim), false;
        if (snnz < 0)
            return e = err("22000", "sparsevec cannot have negative number of elements"), false;
        if (snnz > sparse_max_nnz)
            return e = err("54000", "sparsevec cannot have more than " + std::to_string(sparse_max_nnz) + " non-zero elements"),
                   false;
        if (snnz > sdim)
            return e = err("54000", "sparsevec cannot have more elements than dimensions"), false;
        if (unused != 0)
            return e = err("22000", "expected unused to be 0, not " + std::to_string(static_cast<int32_t>(unused))), false;
        std::vector<uint32_t> idx(nnz);
        std::vector<float> val(nnz);
        for (uint32_t i = 0; i < nnz; ++i)
        {
            if (!u32(idx[i]))
                return short_msg();
            const auto x = static_cast<int32_t>(idx[i]);
            if (x < 0 || x >= sdim)
                return e = err("22000", "sparsevec index out of bounds"), false;
            if (i && idx[i] < idx[i - 1])
                return e = err("22000", "sparsevec indices must be in ascending order"), false;
            if (i && idx[i] == idx[i - 1])
                return e = err("22000", "sparsevec indices must not contain duplicates"), false;
        }
        for (uint32_t i = 0; i < nnz; ++i)
        {
            uint32_t bits = 0;
            if (!u32(bits))
                return short_msg();
            val[i] = std::bit_cast<float>(bits);
            if (!check_element(t, val[i], e))
                return false;
            if (val[i] == 0)
                return e = err("22000", "binary representation of sparsevec cannot contain zero values"), false;
        }
        out = sparse_make(dim, idx.data(), val.data(), nnz);
        return true;
    }
    uint16_t dim16 = 0, unused = 0;
    if (!u16(dim16) || !u16(unused))
        return short_msg();
    const auto dim = static_cast<int16_t>(dim16);
    if (!check_dim(t, dim, e))
        return false;
    if (typmod >= 0 && typmod != dim)
        return e = expected(typmod, static_cast<uint32_t>(dim)), false;
    if (unused != 0)
        return e = err("22000", "expected unused to be 0, not " + std::to_string(static_cast<int16_t>(unused))), false;
    out.resize(static_cast<size_t>(dim) * width(t));
    for (int i = 0; i < dim; ++i)
        if (t == types::halfvec)
        {
            uint16_t h = 0;
            if (!u16(h))
                return short_msg();
            if (!check_element(t, half_to_float(h), e))
                return false;
            put_half(out.data(), static_cast<size_t>(i), h);
        }
        else
        {
            uint32_t bits = 0;
            if (!u32(bits))
                return short_msg();
            const float f = std::bit_cast<float>(bits);
            if (!check_element(t, f, e))
                return false;
            put_f32(out.data(), static_cast<size_t>(i), f);
        }
    return true;
}

int compare(type_oid t, std::string_view a, std::string_view b)
{
    if (t == types::sparsevec)
    {
        sparse_view x, y;
        if (!sparse_read(a, x) || !sparse_read(b, y))
            return a < b ? -1 : a > b ? 1 : 0;
        const uint32_t nnz = std::min(x.nnz, y.nnz);
        for (uint32_t i = 0; i < nnz; ++i)
        {
            const uint32_t xi = x.index(i), yi = y.index(i);
            const float xv = x.value(i), yv = y.value(i);
            if (xi < yi)
                return xv < 0 ? -1 : 1;
            if (xi > yi)
                return yv < 0 ? 1 : -1;
            if (xv < yv)
                return -1;
            if (xv > yv)
                return 1;
        }
        if (x.nnz < y.nnz && y.index(nnz) < x.dim)
            return y.value(nnz) < 0 ? 1 : -1;
        if (x.nnz > y.nnz && x.index(nnz) < y.dim)
            return x.value(nnz) < 0 ? -1 : 1;
        return x.dim < y.dim ? -1 : x.dim > y.dim ? 1 : 0;
    }
    const size_t na = a.size() / width(t), nb = b.size() / width(t), n = std::min(na, nb);
    for (size_t i = 0; i < n; ++i)
    {
        const float x = elem(t, a.data(), i), y = elem(t, b.data(), i);
        if (x < y)
            return -1;
        if (x > y)
            return 1;
    }
    return na < nb ? -1 : na > nb ? 1 : 0;
}

namespace
{

// A float as four bytes in its order: -0 as 0, the negatives' bits inverted, the positives' sign bit set.
void order_bytes(float f, std::string& out)
{
    uint32_t u = std::bit_cast<uint32_t>(f == 0 ? 0.0f : f);
    u = (u & 0x80000000u) ? ~u : (u | 0x80000000u);
    for (int s = 24; s >= 0; s -= 8)
        out += static_cast<char>((u >> s) & 0xff);
}

}   // namespace

void key_bytes(type_oid t, std::string_view b, std::string& out)
{
    if (t == types::sparsevec)
    {
        // Each non-zero element as its place among the dense order: a negative one sorts below the zero an absent
        // element is (the earlier, the lower), a positive one above it (the earlier, the higher); then the dimensions.
        sparse_view v;
        if (!sparse_read(b, v))
            return out.append(b), void();
        for (uint32_t i = 0; i < v.nnz; ++i)
        {
            const float x = v.value(i);
            const uint32_t at = x < 0 ? v.index(i) : ~v.index(i);
            out += x < 0 ? '\x01' : '\x03';
            for (int s = 24; s >= 0; s -= 8)
                out += static_cast<char>((at >> s) & 0xff);
            order_bytes(x, out);
        }
        out += '\x02';
        for (int s = 24; s >= 0; s -= 8)
            out += static_cast<char>((v.dim >> s) & 0xff);
        return;
    }
    const size_t n = b.size() / width(t);
    out.reserve(out.size() + n * 4);
    for (size_t i = 0; i < n; ++i)
        order_bytes(elem(t, b.data(), i), out);
}

uint64_t hash(type_oid t, std::string_view b)
{
    thread_local std::string k;
    k.clear();
    key_bytes(t, b, k);
    uint64_t h = 0xcbf29ce484222325ull;
    for (const char c : k)
        h = (h ^ static_cast<uint8_t>(c)) * 0x100000001b3ull;
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    return h ^ (h >> 33);
}

float l2_squared(const float* a, const float* b, size_t n)
{
#if defined(__x86_64__)
    if (has_avx2)
        return l2_avx2(a, b, n);
#endif
    return l2_scalar(a, b, n);
}

float dot(const float* a, const float* b, size_t n)
{
#if defined(__x86_64__)
    if (has_avx2)
        return dot_avx2(a, b, n);
#endif
    return dot_scalar(a, b, n);
}

float l1(const float* a, const float* b, size_t n)
{
#if defined(__x86_64__)
    if (has_avx2)
        return l1_avx2(a, b, n);
#endif
    return l1_scalar(a, b, n);
}

bool dense_floats(type_oid t, std::string_view b, float* out, size_t n)
{
    if (t == types::sparsevec || b.size() / width(t) != n)
        return false;
    if (t == types::vector)
        std::memcpy(out, b.data(), n * 4);
    else
        for (size_t i = 0; i < n; ++i)
            out[i] = f16_at(b.data(), i);
    return true;
}

double distance(metric m, type_oid t, std::string_view a, std::string_view b)
{
    if (t == types::sparsevec)
    {
        sparse_view x, y;
        if (!sparse_read(a, x) || !sparse_read(b, y))
            return NAN;
        switch (m)
        {
        case metric::l2: return std::sqrt(static_cast<double>(sparse_l2sq(x, y)));
        case metric::ip: return -static_cast<double>(sparse_dot(x, y));
        case metric::l1: return sparse_l1(x, y);
        case metric::cosine:
        {
            float na = 0, nb = 0;
            for (uint32_t i = 0; i < x.nnz; ++i)
                na += x.value(i) * x.value(i);
            for (uint32_t i = 0; i < y.nnz; ++i)
                nb += y.value(i) * y.value(i);
            return cosine_from(sparse_dot(x, y) / std::sqrt(static_cast<double>(na) * static_cast<double>(nb)));
        }
        default: return NAN;
        }
    }
    thread_local std::vector<float> ba, bb;
    const float* x = floats(t, a, ba);
    const float* y = floats(t, b, bb);
    const size_t n = a.size() / width(t);
    switch (m)
    {
    case metric::l2: return std::sqrt(static_cast<double>(l2_squared(x, y, n)));
    case metric::ip: return -static_cast<double>(dot(x, y, n));
    case metric::l1: return l1(x, y, n);
    case metric::cosine: return cosine_from(cosine_dense(x, y, n));
    default: return NAN;
    }
}

}   // namespace socketley::sql::db::vec
