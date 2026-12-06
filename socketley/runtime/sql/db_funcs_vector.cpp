#include "db_vector.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdlib>
#include <vector>

#include "db_funcs_registry.h"
#include "db_txn.h"

namespace socketley::sql::db::vec
{

using namespace detail;

// ── the SQL functions ───────────────────────────────────────────────────────

namespace
{

using fn::A;
using fn::N;
using types::bool_;
using types::float4;
using types::float8;
using types::halfvec;
using types::int4;
using types::sparsevec;
using types::vector;

std::string_view bv(const datum& d) { return d.s.view(); }

// A dense result of `n` elements of `t` in the call's arena, to fill.
char* dense_out(eval_context& cx, datum& o, type_oid t, size_t n)
{
    char* p = cx.out->reserve(n * width(t));
    o.s = bytes_view{p, static_cast<uint32_t>(n * width(t))};
    return p;
}

void bytes_to(eval_context& cx, datum& o, const std::string& s) { o.s = cx.out->copy(s); }

template <type_oid T>
bool same_dims(std::string_view a, std::string_view b, db_error& e)
{
    const uint32_t x = dims(T, a), y = dims(T, b);
    if (x != y)
        return e = bad_dims(T, x, y), false;
    return true;
}

template <type_oid T, metric M>
ROW_FN(dist_fn)
{
    UNUSED_ROW;
    if (!same_dims<T>(bv(a[0]), bv(a[1]), e))
        return false;
    o.f64 = distance(M, T, bv(a[0]), bv(a[1]));
    return true;
}

template <type_oid T>
ROW_FN(inner_product_fn)
{
    UNUSED_ROW;
    if (!same_dims<T>(bv(a[0]), bv(a[1]), e))
        return false;
    o.f64 = -distance(metric::ip, T, bv(a[0]), bv(a[1]));
    return true;
}

template <type_oid T>
ROW_FN(l2_squared_fn)
{
    UNUSED_ROW;
    if (!same_dims<T>(bv(a[0]), bv(a[1]), e))
        return false;
    if (T == sparsevec)
    {
        sparse_view x, y;
        sparse_read(bv(a[0]), x);
        sparse_read(bv(a[1]), y);
        o.f64 = sparse_l2sq(x, y);
        return true;
    }
    thread_local std::vector<float> ba, bb;
    const float* x = floats(T, bv(a[0]), ba);
    const float* y = floats(T, bv(a[1]), bb);
    o.f64 = l2_squared(x, y, bv(a[0]).size() / width(T));
    return true;
}

template <type_oid T>
ROW_FN(spherical_fn)
{
    UNUSED_ROW;
    if (!same_dims<T>(bv(a[0]), bv(a[1]), e))
        return false;
    double d = -distance(metric::ip, T, bv(a[0]), bv(a[1]));
    d = std::clamp(d, -1.0, 1.0);
    o.f64 = std::acos(d) / M_PI;
    return true;
}

template <type_oid T>
ROW_FN(dims_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(dims(T, bv(a[0])));
    return true;
}

template <type_oid T>
ROW_FN(norm_fn)
{
    UNUSED_ROW;
    double s = 0;
    if (T == sparsevec)
    {
        sparse_view v;
        sparse_read(bv(a[0]), v);
        for (uint32_t i = 0; i < v.nnz; ++i)
            s += static_cast<double>(v.value(i)) * static_cast<double>(v.value(i));
    }
    else
        for (size_t i = 0, n = bv(a[0]).size() / width(T); i < n; ++i)
        {
            const double x = elem(T, a[0].s.p, i);
            s += x * x;
        }
    o.f64 = std::sqrt(s);
    return true;
}

template <type_oid T>
ROW_FN(normalize_fn)
{
    UNUSED_ROW;
    if (T == sparsevec)
    {
        sparse_view v;
        sparse_read(bv(a[0]), v);
        double norm = 0;
        for (uint32_t i = 0; i < v.nnz; ++i)
            norm += static_cast<double>(v.value(i)) * static_cast<double>(v.value(i));
        norm = std::sqrt(norm);
        std::vector<uint32_t> idx;
        std::vector<float> val;
        for (uint32_t i = 0; i < v.nnz; ++i)
        {
            const float r = norm > 0 ? static_cast<float>(v.value(i) / norm) : v.value(i);
            if (std::isinf(r))
                return e = overflow(), false;
            if (r == 0)
                continue;
            idx.push_back(v.index(i));
            val.push_back(r);
        }
        bytes_to(cx, o, sparse_make(v.dim, idx.data(), val.data(), static_cast<uint32_t>(idx.size())));
        return true;
    }
    const size_t len = bv(a[0]).size() / width(T);
    double norm = 0;
    for (size_t i = 0; i < len; ++i)
        norm += static_cast<double>(elem(T, a[0].s.p, i)) * static_cast<double>(elem(T, a[0].s.p, i));
    norm = std::sqrt(norm);
    char* p = dense_out(cx, o, T, len);
    for (size_t i = 0; i < len; ++i)
    {
        const float r = norm > 0 ? static_cast<float>(elem(T, a[0].s.p, i) / norm) : 0.0f;
        if (T == halfvec)
        {
            const uint16_t h = float_to_half(r);
            if (std::isinf(half_to_float(h)))
                return e = overflow(), false;
            put_half(p, i, h);
        }
        else
        {
            if (std::isinf(r))
                return e = overflow(), false;
            put_f32(p, i, r);
        }
    }
    return true;
}

// binary_quantize: a bit per element, set where it is above zero.
template <type_oid T>
ROW_FN(quantize_fn)
{
    UNUSED_ROW;
    const size_t len = bv(a[0]).size() / width(T);
    std::string packed((len + 7) / 8, '\0');
    for (size_t i = 0; i < len; ++i)
        if (elem(T, a[0].s.p, i) > 0)
            packed[i / 8] = static_cast<char>(static_cast<uint8_t>(packed[i / 8]) | (0x80u >> (i % 8)));
    bytes_to(cx, o, encode_bits(packed, static_cast<uint32_t>(len)));
    return true;
}

template <type_oid T>
ROW_FN(subvector_fn)
{
    UNUSED_ROW;
    const auto dim = static_cast<int32_t>(bv(a[0]).size() / width(T));
    int32_t start = a[1].i32;
    const int32_t count = a[2].i32;
    const auto none = [&] { return e = err("22000", std::string(name_of(T)) + " must have at least 1 dimension"), false; };
    if (count < 1)
        return none();
    const int32_t end = start > dim - count ? dim + 1 : start + count;
    if (start < 1)
        start = 1;
    else if (start > dim)
        return none();
    const int32_t len = end - start;
    if (!check_dim(T, len, e))
        return false;
    char* p = dense_out(cx, o, T, static_cast<size_t>(len));
    std::memcpy(p, a[0].s.p + static_cast<size_t>(start - 1) * width(T), static_cast<size_t>(len) * width(T));
    return true;
}

// +, - and *, element by element, refused where an element overflows (or a product underflows).
template <type_oid T, char OP>
ROW_FN(arith_fn)
{
    UNUSED_ROW;
    if (!same_dims<T>(bv(a[0]), bv(a[1]), e))
        return false;
    const size_t len = bv(a[0]).size() / width(T);
    char* p = dense_out(cx, o, T, len);
    for (size_t i = 0; i < len; ++i)
    {
        const float x = elem(T, a[0].s.p, i), y = elem(T, a[1].s.p, i);
        const float r = OP == '+' ? x + y : OP == '-' ? x - y : x * y;
        const float kept = T == halfvec ? half_to_float(float_to_half(r)) : r;
        if (std::isinf(kept))
            return e = overflow(), false;
        if (OP == '*' && kept == 0 && !(x == 0 || y == 0))
            return e = underflow(), false;
        if (T == halfvec)
            put_half(p, i, float_to_half(r));
        else
            put_f32(p, i, r);
    }
    return true;
}

template <type_oid T>
ROW_FN(concat_fn)
{
    UNUSED_ROW;
    const size_t len = (bv(a[0]).size() + bv(a[1]).size()) / width(T);
    if (!check_dim(T, static_cast<int64_t>(len), e))
        return false;
    char* p = dense_out(cx, o, T, len);
    std::memcpy(p, a[0].s.p, a[0].s.n);
    std::memcpy(p + a[0].s.n, a[1].s.p, a[1].s.n);
    return true;
}

template <type_oid T, int K>
ROW_FN(cmp_fn)
{
    UNUSED_ROW;
    const int c = compare(T, bv(a[0]), bv(a[1]));
    o.b = K == 0 ? c == 0 : K == 1 ? c != 0 : K == 2 ? c < 0 : K == 3 ? c <= 0 : K == 4 ? c > 0 : c >= 0;
    return true;
}

template <type_oid T>
ROW_FN(cmp_int_fn)
{
    UNUSED_ROW;
    o.i32 = compare(T, bv(a[0]), bv(a[1]));
    return true;
}

// avg's state: the count as a double, then each element's sum as a double (pgvector's float8[] state).
template <type_oid T>
ROW_FN(avg_step)
{
    UNUSED_ROW;
    const size_t len = bv(a[1]).size() / width(T);
    std::string scratch;
    std::string& s = fn::agg_target(cx, a[0], n[0], {}, scratch);
    if (s.empty())
    {
        s.resize((len + 1) * 8);
        double one = 1;
        std::memcpy(s.data(), &one, 8);
        for (size_t i = 0; i < len; ++i)
        {
            const double x = elem(T, a[1].s.p, i);
            std::memcpy(s.data() + (i + 1) * 8, &x, 8);
        }
        o = fn::agg_out(cx, s, scratch);
        return true;
    }
    const size_t have = s.size() / 8 - 1;
    if (have != len)
        return e = expected(static_cast<int32_t>(have), static_cast<uint32_t>(len)), false;
    double count;
    std::memcpy(&count, s.data(), 8);
    count += 1;
    std::memcpy(s.data(), &count, 8);
    for (size_t i = 0; i < len; ++i)
    {
        double x;
        std::memcpy(&x, s.data() + (i + 1) * 8, 8);
        x += elem(T, a[1].s.p, i);
        if (std::isinf(x))
            return e = overflow(), false;
        std::memcpy(s.data() + (i + 1) * 8, &x, 8);
    }
    o = fn::agg_out(cx, s, scratch);
    return true;
}

template <type_oid T>
ROW_FN(avg_final)
{
    UNUSED_ROW;
    const std::string_view s = bv(a[0]);
    double count;
    std::memcpy(&count, s.data(), 8);
    if (count == 0)
        return on = true, true;
    const size_t len = s.size() / 8 - 1;
    if (!check_dim(T, static_cast<int64_t>(len), e))
        return false;
    char* p = dense_out(cx, o, T, len);
    for (size_t i = 0; i < len; ++i)
    {
        double x;
        std::memcpy(&x, s.data() + (i + 1) * 8, 8);
        const float f = static_cast<float>(x / count);
        if (T == halfvec)
        {
            const uint16_t h = float_to_half(f);
            if (std::isinf(half_to_float(h)) && !std::isinf(f))
            {
                e = err("22003", "\"" + float4_text(f, 1) + "\" is out of range for type halfvec");
                return false;
            }
            if (!check_element(T, half_to_float(h), e))
                return false;
            put_half(p, i, h);
        }
        else
        {
            if (!check_element(T, f, e))
                return false;
            put_f32(p, i, f);
        }
    }
    return true;
}

// sum: the first value as it is, then vector_add.
template <type_oid T>
ROW_FN(sum_step)
{
    if (n[0])
    {
        o = a[1];
        o.s = cx.out->copy(bv(a[1]));
        return true;
    }
    return arith_fn<T, '+'>(cx, a, n, o, on, e);
}

// The casts between them and to and from arrays.

bool dense_from_floats(eval_context& cx, datum& o, type_oid t, const std::vector<float>& x, db_error& e)
{
    char* p = dense_out(cx, o, t, x.size());
    for (size_t i = 0; i < x.size(); ++i)
        if (t == halfvec)
        {
            const uint16_t h = float_to_half(x[i]);
            if (std::isinf(half_to_float(h)) && !std::isinf(x[i]))
                return e = err("22003", "\"" + float4_text(x[i], 1) + "\" is out of range for type halfvec"), false;
            put_half(p, i, h);
        }
        else
            put_f32(p, i, x[i]);
    return true;
}

template <type_oid T>
ROW_FN(from_array)
{
    UNUSED_ROW;
    array_value v;
    if (!array_read(a[0].s, *cx.out, v))
        return e = err("22000", "array must be 1-D"), false;
    if (v.dims.size() > 1)
        return e = err("22000", "array must be 1-D"), false;
    if (std::any_of(v.nulls.begin(), v.nulls.end(), [](bool b) { return b; }))
        return e = err("22004", "array must not contain nulls"), false;
    if (!check_dim(T, static_cast<int64_t>(v.items.size()), e))
        return false;
    std::vector<float> x(v.items.size());
    for (size_t i = 0; i < x.size(); ++i)
        switch (v.elem)
        {
        case int4: x[i] = static_cast<float>(v.items[i].i32); break;
        case float8: x[i] = static_cast<float>(v.items[i].f64); break;
        case float4: x[i] = v.items[i].f32; break;
        case types::numeric:
        {
            // numeric_float4: the numeric's text read by strtof.
            const std::string s = v.items[i].num->text();
            x[i] = std::strtof(s.c_str(), nullptr);
            break;
        }
        default: return e = err("22000", "unsupported array type"), false;
        }
    if (T == sparsevec)
    {
        std::vector<uint32_t> idx;
        std::vector<float> val;
        for (size_t i = 0; i < x.size(); ++i)
            if (x[i] != 0)
            {
                idx.push_back(static_cast<uint32_t>(i));
                val.push_back(x[i]);
            }
        if (idx.size() > static_cast<size_t>(sparse_max_nnz))
            return e = err("54000", "sparsevec cannot have more than " + std::to_string(sparse_max_nnz) + " non-zero elements"),
                   false;
        for (const float f : val)
            if (!check_element(T, f, e))
                return false;
        bytes_to(cx, o, sparse_make(static_cast<uint32_t>(x.size()), idx.data(), val.data(), static_cast<uint32_t>(idx.size())));
        return true;
    }
    if (!dense_from_floats(cx, o, T, x, e))
        return false;
    for (size_t i = 0; i < x.size(); ++i)
        if (!check_element(T, T == halfvec ? f16_at(o.s.p, i) : x[i], e))
            return false;
    return true;
}

template <type_oid T>
ROW_FN(to_float4_array)
{
    UNUSED_ROW;
    array_value v;
    v.elem = float4;
    const size_t len = bv(a[0]).size() / width(T);
    v.dims = {static_cast<int32_t>(len)};
    v.lbounds = {1};
    v.items.resize(len);
    v.nulls.assign(len, false);
    for (size_t i = 0; i < len; ++i)
        v.items[i].f32 = elem(T, a[0].s.p, i);
    o.s = array_write(v, *cx.out);
    return true;
}

// vector <-> halfvec, dense <-> sparsevec.
template <type_oid FROM, type_oid TO>
ROW_FN(convert_fn)
{
    UNUSED_ROW;
    if (FROM == sparsevec)
    {
        sparse_view v;
        sparse_read(bv(a[0]), v);
        if (!check_dim(TO, v.dim, e))
            return false;
        std::vector<float> x(v.dim, 0.0f);
        for (uint32_t i = 0; i < v.nnz; ++i)
            x[v.index(i)] = v.value(i);
        return dense_from_floats(cx, o, TO, x, e);
    }
    const size_t len = bv(a[0]).size() / width(FROM);
    if (TO == sparsevec)
    {
        std::vector<uint32_t> idx;
        std::vector<float> val;
        for (size_t i = 0; i < len; ++i)
            if (const float x = elem(FROM, a[0].s.p, i); x != 0)
            {
                idx.push_back(static_cast<uint32_t>(i));
                val.push_back(x);
            }
        if (idx.size() > static_cast<size_t>(sparse_max_nnz))
            return e = err("54000", "sparsevec cannot have more than " + std::to_string(sparse_max_nnz) + " non-zero elements"),
                   false;
        bytes_to(cx, o, sparse_make(static_cast<uint32_t>(len), idx.data(), val.data(), static_cast<uint32_t>(idx.size())));
        return true;
    }
    std::vector<float> x(len);
    for (size_t i = 0; i < len; ++i)
        x[i] = elem(FROM, a[0].s.p, i);
    return dense_from_floats(cx, o, TO, x, e);
}

// The same type with a typmod: the value as it is, held to it by the cast's target.
ROW_FN(same_fn)
{
    UNUSED_ROW;
    o = a[0];
    return true;
}

ROW_FN(hamming_fn)
{
    UNUSED_ROW;
    std::string x, y;
    uint32_t bx = 0, by = 0;
    decode_bits(bv(a[0]), x, bx);
    decode_bits(bv(a[1]), y, by);
    if (bx != by)
        return e = err("22000", "different bit lengths " + std::to_string(bx) + " and " + std::to_string(by)), false;
    uint32_t c = 0;
    for (size_t i = 0; i < x.size(); ++i)
        c += static_cast<uint32_t>(std::popcount(static_cast<unsigned>(static_cast<uint8_t>(x[i] ^ y[i]))));
    o.f64 = c;
    return true;
}

ROW_FN(jaccard_fn)
{
    UNUSED_ROW;
    std::string x, y;
    uint32_t bx = 0, by = 0;
    decode_bits(bv(a[0]), x, bx);
    decode_bits(bv(a[1]), y, by);
    if (bx != by)
        return e = err("22000", "different bit lengths " + std::to_string(bx) + " and " + std::to_string(by)), false;
    std::string both(x.size(), '\0');
    for (size_t i = 0; i < x.size(); ++i)
        both[i] = static_cast<char>(x[i] & y[i]);
    const auto* ux = reinterpret_cast<const unsigned char*>(x.data());
    const auto* uy = reinterpret_cast<const unsigned char*>(y.data());
    const auto* ub = reinterpret_cast<const unsigned char*>(both.data());
    const uint64_t ab = popcount_bytes(ub, both.size()), aa = popcount_bytes(ux, x.size()), bb = popcount_bytes(uy, y.size());
    o.f64 = ab == 0 ? 1.0 : 1 - (static_cast<double>(ab) / static_cast<double>(aa + bb - ab));
    return true;
}

// A name of each type's family, as pgvector calls its functions: vector_add, halfvec_add, sparsevec_lt ...
template <type_oid T>
constexpr const char* nm(const char* v, const char* h, const char* s)
{
    return T == vector ? v : T == halfvec ? h : s;
}

template <type_oid T>
void dense_family(fn::registry& g)
{
    fn::add_fn(g, "l2_distance", {T, T}, float8, dist_fn<T, metric::l2>);
    fn::add_fn(g, "inner_product", {T, T}, float8, inner_product_fn<T>);
    fn::add_fn(g, "cosine_distance", {T, T}, float8, dist_fn<T, metric::cosine>);
    fn::add_fn(g, "l1_distance", {T, T}, float8, dist_fn<T, metric::l1>);
    fn::add_fn(g, "vector_dims", {T}, int4, dims_fn<T>);
    fn::add_fn(g, T == vector ? "vector_norm" : "l2_norm", {T}, float8, norm_fn<T>);
    fn::add_fn(g, "l2_normalize", {T}, T, normalize_fn<T>);
    fn::add_fn(g, "binary_quantize", {T}, types::bit, quantize_fn<T>);
    fn::add_fn(g, "subvector", {T, int4, int4}, T, subvector_fn<T>);
    fn::add_fn(g, nm<T>("vector_add", "halfvec_add", ""), {T, T}, T, arith_fn<T, '+'>);
    fn::add_fn(g, nm<T>("vector_sub", "halfvec_sub", ""), {T, T}, T, arith_fn<T, '-'>);
    fn::add_fn(g, nm<T>("vector_mul", "halfvec_mul", ""), {T, T}, T, arith_fn<T, '*'>);
    fn::add_fn(g, nm<T>("vector_concat", "halfvec_concat", ""), {T, T}, T, concat_fn<T>);
    fn::add_fn(g, nm<T>("vector_spherical_distance", "halfvec_spherical_distance", ""), {T, T}, float8, spherical_fn<T>);
    fn::add_op(g, "+", T, T, T, arith_fn<T, '+'>, "+");
    fn::add_op(g, "-", T, T, T, arith_fn<T, '-'>);
    fn::add_op(g, "*", T, T, T, arith_fn<T, '*'>, "*");
    fn::add_op(g, "||", T, T, T, concat_fn<T>);
    fn::add_agg(g, "avg", {T}, T, type_ref{types::bytea, -1}, avg_step<T>, avg_final<T>, true);
    fn::add_agg(g, "sum", {T}, T, type_ref{T, -1}, sum_step<T>, nullptr, true);
}

template <type_oid T>
void common_family(fn::registry& g)
{
    fn::add_fn(g, "l2_distance", {T, T}, float8, dist_fn<T, metric::l2>);
    fn::add_fn(g, "inner_product", {T, T}, float8, inner_product_fn<T>);
    fn::add_fn(g, "cosine_distance", {T, T}, float8, dist_fn<T, metric::cosine>);
    fn::add_fn(g, "l1_distance", {T, T}, float8, dist_fn<T, metric::l1>);
    fn::add_op(g, "<->", T, T, float8, dist_fn<T, metric::l2>, "<->");
    fn::add_op(g, "<#>", T, T, float8, dist_fn<T, metric::ip>, "<#>");
    fn::add_op(g, "<=>", T, T, float8, dist_fn<T, metric::cosine>, "<=>");
    fn::add_op(g, "<+>", T, T, float8, dist_fn<T, metric::l1>, "<+>");
    fn::add_op(g, "=", T, T, bool_, cmp_fn<T, 0>, "=", "<>");
    fn::add_op(g, "<>", T, T, bool_, cmp_fn<T, 1>, "<>", "=");
    fn::add_op(g, "<", T, T, bool_, cmp_fn<T, 2>, ">", ">=");
    fn::add_op(g, "<=", T, T, bool_, cmp_fn<T, 3>, ">=", ">");
    fn::add_op(g, ">", T, T, bool_, cmp_fn<T, 4>, "<", "<=");
    fn::add_op(g, ">=", T, T, bool_, cmp_fn<T, 5>, "<=", "<");
    fn::add_fn(g, nm<T>("vector_eq", "halfvec_eq", "sparsevec_eq"), {T, T}, bool_, cmp_fn<T, 0>);
    fn::add_fn(g, nm<T>("vector_ne", "halfvec_ne", "sparsevec_ne"), {T, T}, bool_, cmp_fn<T, 1>);
    fn::add_fn(g, nm<T>("vector_lt", "halfvec_lt", "sparsevec_lt"), {T, T}, bool_, cmp_fn<T, 2>);
    fn::add_fn(g, nm<T>("vector_le", "halfvec_le", "sparsevec_le"), {T, T}, bool_, cmp_fn<T, 3>);
    fn::add_fn(g, nm<T>("vector_gt", "halfvec_gt", "sparsevec_gt"), {T, T}, bool_, cmp_fn<T, 4>);
    fn::add_fn(g, nm<T>("vector_ge", "halfvec_ge", "sparsevec_ge"), {T, T}, bool_, cmp_fn<T, 5>);
    fn::add_fn(g, nm<T>("vector_cmp", "halfvec_cmp", "sparsevec_cmp"), {T, T}, int4, cmp_int_fn<T>);
    fn::add_fn(g, nm<T>("vector_l2_squared_distance", "halfvec_l2_squared_distance", "sparsevec_l2_squared_distance"),
               {T, T}, float8, l2_squared_fn<T>);
    fn::add_fn(g, nm<T>("vector_negative_inner_product", "halfvec_negative_inner_product",
                        "sparsevec_negative_inner_product"),
               {T, T}, float8, dist_fn<T, metric::ip>);
    fn::add_cast(g, T, T, cast_context::implicit, same_fn);
    for (const type_oid arr : {types::int4_array, types::float4_array, types::float8_array, types::numeric_array})
        fn::add_cast(g, arr, T, cast_context::assignment, from_array<T>);
}

}   // namespace

void register_functions(fn::registry& g)
{
    common_family<vector>(g);
    common_family<halfvec>(g);
    common_family<sparsevec>(g);
    dense_family<vector>(g);
    dense_family<halfvec>(g);
    fn::add_fn(g, "l2_norm", {sparsevec}, float8, norm_fn<sparsevec>);
    fn::add_fn(g, "l2_normalize", {sparsevec}, sparsevec, normalize_fn<sparsevec>);
    // The casts, at pgvector's contexts.
    fn::add_cast(g, vector, types::float4_array, cast_context::implicit, to_float4_array<vector>);
    fn::add_cast(g, halfvec, types::float4_array, cast_context::assignment, to_float4_array<halfvec>);
    fn::add_cast(g, halfvec, vector, cast_context::assignment, convert_fn<halfvec, vector>);
    fn::add_cast(g, vector, halfvec, cast_context::implicit, convert_fn<vector, halfvec>);
    fn::add_cast(g, sparsevec, vector, cast_context::assignment, convert_fn<sparsevec, vector>);
    fn::add_cast(g, vector, sparsevec, cast_context::implicit, convert_fn<vector, sparsevec>);
    fn::add_cast(g, sparsevec, halfvec, cast_context::assignment, convert_fn<sparsevec, halfvec>);
    fn::add_cast(g, halfvec, sparsevec, cast_context::implicit, convert_fn<halfvec, sparsevec>);
    // bit's distances.
    fn::add_fn(g, "hamming_distance", {types::bit, types::bit}, float8, hamming_fn);
    fn::add_fn(g, "jaccard_distance", {types::bit, types::bit}, float8, jaccard_fn);
    fn::add_op(g, "<~>", types::bit, types::bit, float8, hamming_fn, "<~>");
    fn::add_op(g, "<%>", types::bit, types::bit, float8, jaccard_fn, "<%>");
}

}   // namespace socketley::sql::db::vec
