#include "jtree.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>

namespace socketley::json
{

// ─── the value ─────────────────────────────────────────────────────────────

jnode::jnode(const jnode& o) : m_t(o.m_t)
{
    switch (m_t)
    {
        case jtype::string: m_u.s = new std::string(*o.m_u.s); break;
        case jtype::array: m_u.a = new jarray(*o.m_u.a); break;
        case jtype::object: m_u.o = new jobject(*o.m_u.o); break;
        default: m_u = o.m_u; break;
    }
}

jnode& jnode::operator=(const jnode& o)
{
    if (this != &o)
    {
        jnode t(o);
        *this = std::move(t);
    }
    return *this;
}

void jnode::release() noexcept
{
    switch (m_t)
    {
        case jtype::string: delete m_u.s; break;
        case jtype::array: delete m_u.a; break;
        case jtype::object: delete m_u.o; break;
        default: break;
    }
    m_t = jtype::null;
    m_u.i = 0;
}

jnode jnode::boolean(bool v)
{
    jnode n;
    n.m_t = jtype::boolean;
    n.m_u.b = v;
    return n;
}

jnode jnode::integer(int64_t v)
{
    jnode n;
    n.m_t = jtype::integer;
    n.m_u.i = v;
    return n;
}

jnode jnode::uinteger(uint64_t v)
{
    if (v <= static_cast<uint64_t>(INT64_MAX)) return integer(static_cast<int64_t>(v));
    jnode n;
    n.m_t = jtype::uinteger;
    n.m_u.u = v;
    return n;
}

jnode jnode::real(double v)
{
    jnode n;
    n.m_t = jtype::real;
    n.m_u.d = v;
    return n;
}

jnode jnode::string(std::string_view v)
{
    jnode n;
    n.m_t = jtype::string;
    n.m_u.s = new std::string(v);
    return n;
}

jnode jnode::string(std::string&& v)
{
    jnode n;
    n.m_t = jtype::string;
    n.m_u.s = new std::string(std::move(v));
    return n;
}

jnode jnode::array()
{
    jnode n;
    n.m_t = jtype::array;
    n.m_u.a = new jarray();
    return n;
}

jnode jnode::object()
{
    jnode n;
    n.m_t = jtype::object;
    n.m_u.o = new jobject();
    return n;
}

std::string_view jnode::type_name() const
{
    switch (m_t)
    {
        case jtype::null: return "null";
        case jtype::boolean: return "boolean";
        case jtype::integer: return "integer";
        case jtype::uinteger: return "integer";
        case jtype::real: return "number";
        case jtype::string: return "string";
        case jtype::array: return "array";
        case jtype::object: return "object";
    }
    return "null";
}

// ─── the object ────────────────────────────────────────────────────────────

namespace
{
inline size_t hash_key(std::string_view k)
{
    return std::hash<std::string_view>{}(k);
}
}   // namespace

size_t jobject::find(std::string_view k) const
{
    if (m_ix.empty())
    {
        for (size_t i = 0; i < m_m.size(); ++i)
            if (m_m[i].first == k) return i;
        return npos;
    }
    const size_t mask = m_ix.size() - 1;
    for (size_t s = hash_key(k) & mask;; s = (s + 1) & mask)
    {
        const uint32_t e = m_ix[s];
        if (e == 0) return npos;
        if (m_m[e - 1].first == k) return e - 1;
    }
}

size_t jobject::slot_of(size_t member) const
{
    const size_t mask = m_ix.size() - 1;
    for (size_t s = hash_key(m_m[member].first) & mask;; s = (s + 1) & mask)
        if (m_ix[s] == member + 1) return s;
}

void jobject::index_add(size_t member)
{
    const size_t mask = m_ix.size() - 1;
    size_t s = hash_key(m_m[member].first) & mask;
    while (m_ix[s] != 0) s = (s + 1) & mask;
    m_ix[s] = static_cast<uint32_t>(member + 1);
}

// The slot emptied and the run after it shifted back, so every probe still reaches its entry.
void jobject::index_drop_slot(size_t slot)
{
    const size_t mask = m_ix.size() - 1;
    size_t hole = slot;
    m_ix[hole] = 0;
    for (size_t j = (hole + 1) & mask; m_ix[j] != 0; j = (j + 1) & mask)
    {
        const size_t home = hash_key(m_m[m_ix[j] - 1].first) & mask;
        // The entry at j may move to the hole unless its home lies cyclically in (hole, j].
        const bool stays = hole <= j ? (home > hole && home <= j) : (home > hole || home <= j);
        if (stays) continue;
        m_ix[hole] = m_ix[j];
        m_ix[j] = 0;
        hole = j;
    }
}

void jobject::rebuild()
{
    size_t cap = 16;
    while (cap < m_m.size() * 2) cap <<= 1;
    m_ix.assign(cap, 0);
    for (size_t i = 0; i < m_m.size(); ++i) index_add(i);
}

jnode& jobject::append(std::string k, jnode v)
{
    m_m.emplace_back(std::move(k), std::move(v));
    if (!m_ix.empty())
    {
        if (m_m.size() * 2 > m_ix.size()) rebuild();
        else index_add(m_m.size() - 1);
    }
    else if (m_m.size() >= index_from)
        rebuild();
    return m_m.back().second;
}

jnode& jobject::put(std::string_view k, jnode v)
{
    const size_t i = find(k);
    if (i != npos)
    {
        m_m[i].second = std::move(v);
        return m_m[i].second;
    }
    return append(std::string(k), std::move(v));
}

void jobject::erase_at(size_t i)
{
    const size_t last = m_m.size() - 1;
    if (!m_ix.empty())
    {
        index_drop_slot(slot_of(i));
        if (i != last) m_ix[slot_of(last)] = static_cast<uint32_t>(i + 1);
    }
    if (i != last) m_m[i] = std::move(m_m[last]);
    m_m.pop_back();
    if (!m_ix.empty() && m_m.size() < index_from / 2) m_ix.clear();
}

// ─── UTF-8 ─────────────────────────────────────────────────────────────────

bool valid_utf8(std::string_view s)
{
    const auto* p = reinterpret_cast<const unsigned char*>(s.data());
    const size_t n = s.size();
    size_t i = 0;
    while (i < n)
    {
        const unsigned char c = p[i];
        if (c < 0x80)
        {
            ++i;
            continue;
        }
        size_t len = 0;
        uint32_t cp = 0;
        if (c >= 0xC2 && c <= 0xDF) len = 1, cp = c & 0x1Fu;
        else if (c >= 0xE0 && c <= 0xEF) len = 2, cp = c & 0x0Fu;
        else if (c >= 0xF0 && c <= 0xF4) len = 3, cp = c & 0x07u;
        else return false;
        if (n - i - 1 < len) return false;
        for (size_t k = 1; k <= len; ++k)
        {
            if ((p[i + k] & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (p[i + k] & 0x3Fu);
        }
        if ((len == 2 && cp < 0x800) || (len == 3 && cp < 0x10000) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += len + 1;
    }
    return true;
}

// ─── narrowing ─────────────────────────────────────────────────────────────

std::string_view jfloat_name(jfloat fp)
{
    switch (fp)
    {
        case jfloat::bf16: return "BF16";
        case jfloat::f16: return "F16";
        case jfloat::f32: return "F32";
        case jfloat::f64: return "F64";
        default: return "";
    }
}

namespace
{
// `v` rounded to nearest (ties to even) in a binary format of `mant` fraction bits and exponents emin..emax, an
// infinity past its largest value.
double round_to(double v, int mant, int emin, int emax)
{
    if (v == 0 || !std::isfinite(v)) return v;
    int e = 0;
    std::frexp(v, &e);   // |v| = m * 2^e, m in [0.5, 1)
    const int unb = std::max(e - 1, emin);
    const double q = std::ldexp(1.0, unb - mant);
    const double r = std::nearbyint(v / q) * q;
    const double top = std::ldexp(2.0 - std::ldexp(1.0, -mant), emax);
    if (std::fabs(r) > top) return v > 0 ? HUGE_VAL : -HUGE_VAL;
    return r;
}
}   // namespace

bool narrow(double v, jfloat fp, double& out)
{
    switch (fp)
    {
        case jfloat::bf16: out = round_to(v, 7, -126, 127); break;
        case jfloat::f16: out = round_to(v, 10, -14, 15); break;
        case jfloat::f32: out = static_cast<double>(static_cast<float>(v)); break;
        default: out = v; return true;
    }
    return std::isfinite(out) || !std::isfinite(v);
}

// ─── the reader ────────────────────────────────────────────────────────────

namespace
{

constexpr double pow10_table[] = {
    1e0,   1e1,   1e2,   1e3,   1e4,   1e5,   1e6,   1e7,   1e8,   1e9,   1e10,  1e11,  1e12,  1e13,  1e14,  1e15,
    1e16,  1e17,  1e18,  1e19,  1e20,  1e21,  1e22,  1e23,  1e24,  1e25,  1e26,  1e27,  1e28,  1e29,  1e30,  1e31,
    1e32,  1e33,  1e34,  1e35,  1e36,  1e37,  1e38,  1e39,  1e40,  1e41,  1e42,  1e43,  1e44,  1e45,  1e46,  1e47,
    1e48,  1e49,  1e50,  1e51,  1e52,  1e53,  1e54,  1e55,  1e56,  1e57,  1e58,  1e59,  1e60,  1e61,  1e62,  1e63,
    1e64,  1e65,  1e66,  1e67,  1e68,  1e69,  1e70,  1e71,  1e72,  1e73,  1e74,  1e75,  1e76,  1e77,  1e78,  1e79,
    1e80,  1e81,  1e82,  1e83,  1e84,  1e85,  1e86,  1e87,  1e88,  1e89,  1e90,  1e91,  1e92,  1e93,  1e94,  1e95,
    1e96,  1e97,  1e98,  1e99,  1e100, 1e101, 1e102, 1e103, 1e104, 1e105, 1e106, 1e107, 1e108, 1e109, 1e110, 1e111,
    1e112, 1e113, 1e114, 1e115, 1e116, 1e117, 1e118, 1e119, 1e120, 1e121, 1e122, 1e123, 1e124, 1e125, 1e126, 1e127,
    1e128, 1e129, 1e130, 1e131, 1e132, 1e133, 1e134, 1e135, 1e136, 1e137, 1e138, 1e139, 1e140, 1e141, 1e142, 1e143,
    1e144, 1e145, 1e146, 1e147, 1e148, 1e149, 1e150, 1e151, 1e152, 1e153, 1e154, 1e155, 1e156, 1e157, 1e158, 1e159,
    1e160, 1e161, 1e162, 1e163, 1e164, 1e165, 1e166, 1e167, 1e168, 1e169, 1e170, 1e171, 1e172, 1e173, 1e174, 1e175,
    1e176, 1e177, 1e178, 1e179, 1e180, 1e181, 1e182, 1e183, 1e184, 1e185, 1e186, 1e187, 1e188, 1e189, 1e190, 1e191,
    1e192, 1e193, 1e194, 1e195, 1e196, 1e197, 1e198, 1e199, 1e200, 1e201, 1e202, 1e203, 1e204, 1e205, 1e206, 1e207,
    1e208, 1e209, 1e210, 1e211, 1e212, 1e213, 1e214, 1e215, 1e216, 1e217, 1e218, 1e219, 1e220, 1e221, 1e222, 1e223,
    1e224, 1e225, 1e226, 1e227, 1e228, 1e229, 1e230, 1e231, 1e232, 1e233, 1e234, 1e235, 1e236, 1e237, 1e238, 1e239,
    1e240, 1e241, 1e242, 1e243, 1e244, 1e245, 1e246, 1e247, 1e248, 1e249, 1e250, 1e251, 1e252, 1e253, 1e254, 1e255,
    1e256, 1e257, 1e258, 1e259, 1e260, 1e261, 1e262, 1e263, 1e264, 1e265, 1e266, 1e267, 1e268, 1e269, 1e270, 1e271,
    1e272, 1e273, 1e274, 1e275, 1e276, 1e277, 1e278, 1e279, 1e280, 1e281, 1e282, 1e283, 1e284, 1e285, 1e286, 1e287,
    1e288, 1e289, 1e290, 1e291, 1e292, 1e293, 1e294, 1e295, 1e296, 1e297, 1e298, 1e299, 1e300, 1e301, 1e302, 1e303,
    1e304, 1e305, 1e306, 1e307, 1e308};

// serde_json's error kinds, worded as it words them.
enum class perr : uint8_t
{
    eof_list, eof_object, eof_string, eof_value, colon, list_comma, object_comma, ident, value, invalid_escape,
    invalid_number, out_of_range, control, key_string, lone_surrogate, trailing_comma, trailing_chars, hex_end,
    recursion
};

std::string_view perr_text(perr e)
{
    switch (e)
    {
        case perr::eof_list: return "EOF while parsing a list";
        case perr::eof_object: return "EOF while parsing an object";
        case perr::eof_string: return "EOF while parsing a string";
        case perr::eof_value: return "EOF while parsing a value";
        case perr::colon: return "expected `:`";
        case perr::list_comma: return "expected `,` or `]`";
        case perr::object_comma: return "expected `,` or `}`";
        case perr::ident: return "expected ident";
        case perr::value: return "expected value";
        case perr::invalid_escape: return "invalid escape";
        case perr::invalid_number: return "invalid number";
        case perr::out_of_range: return "number out of range";
        case perr::control: return "control character (\\u0000-\\u001F) found while parsing a string";
        case perr::key_string: return "key must be a string";
        case perr::lone_surrogate: return "lone leading surrogate in hex escape";
        case perr::trailing_comma: return "trailing comma";
        case perr::trailing_chars: return "trailing characters";
        case perr::hex_end: return "unexpected end of hex escape";
        case perr::recursion: return "recursion limit exceeded";
    }
    return "";
}

struct reader
{
    std::string_view in;
    size_t i{0};
    int depth_left{128};
    jfloat fpha{jfloat::none};
    std::string* err{nullptr};
    bool failed{false};

    // The error placed at byte `at`: its line, and the bytes since the line began as its column.
    bool fail_at(std::string_view what, size_t at)
    {
        if (failed) return false;
        failed = true;
        at = std::min(at, in.size());
        size_t line = 1, start = 0;
        for (size_t k = 0; k < at; ++k)
            if (in[k] == '\n')
            {
                ++line;
                start = k + 1;
            }
        *err = std::string(what) + " at line " + std::to_string(line) + " column " + std::to_string(at - start);
        return false;
    }
    bool fail(perr e) { return fail_at(perr_text(e), i); }
    bool fail_peek(perr e) { return fail_at(perr_text(e), std::min(in.size(), i + 1)); }

    // The next byte past whitespace, 0 at the end (as serde_json's peek_or_null).
    bool ws_peek(unsigned char& c)
    {
        while (i < in.size() && (in[i] == ' ' || in[i] == '\n' || in[i] == '\t' || in[i] == '\r')) ++i;
        if (i >= in.size()) return false;
        c = static_cast<unsigned char>(in[i]);
        return true;
    }
    unsigned char peek_or_null() const { return i < in.size() ? static_cast<unsigned char>(in[i]) : 0; }

    bool ident(std::string_view rest)
    {
        for (char ch : rest)
        {
            if (i >= in.size()) return fail(perr::eof_value);
            if (in[i++] != ch) return fail(perr::ident);
        }
        return true;
    }

    static bool overflow_u64(uint64_t a, uint64_t d)
    {
        return a >= UINT64_MAX / 10 && (a > UINT64_MAX / 10 || d > UINT64_MAX % 10);
    }

    bool from_parts(bool positive, uint64_t significand, int64_t exponent, double& out)
    {
        double f = static_cast<double>(significand);
        for (;;)
        {
            const uint64_t ax = static_cast<uint64_t>(exponent < 0 ? -exponent : exponent);
            if (ax <= 308)
            {
                const double pow = pow10_table[ax];
                if (exponent >= 0)
                {
                    f *= pow;
                    if (std::isinf(f)) return fail(perr::out_of_range);
                }
                else
                    f /= pow;
                break;
            }
            if (f == 0.0) break;
            if (exponent >= 0) return fail(perr::out_of_range);
            f /= 1e308;
            exponent += 308;
        }
        out = positive ? f : -f;
        return true;
    }

    bool exponent(bool positive, uint64_t significand, int64_t starting, double& out)
    {
        ++i;
        bool pos_exp = true;
        if (peek_or_null() == '+') ++i;
        else if (peek_or_null() == '-')
        {
            ++i;
            pos_exp = false;
        }
        if (i >= in.size()) return fail(perr::eof_value);
        const char c = in[i++];
        if (c < '0' || c > '9') return fail(perr::invalid_number);
        int32_t exp = c - '0';
        while (peek_or_null() >= '0' && peek_or_null() <= '9')
        {
            const int32_t digit = in[i] - '0';
            ++i;
            if (exp >= INT32_MAX / 10 && (exp > INT32_MAX / 10 || digit > INT32_MAX % 10))
            {
                if (significand != 0 && pos_exp) return fail(perr::out_of_range);
                while (peek_or_null() >= '0' && peek_or_null() <= '9') ++i;
                out = positive ? 0.0 : -0.0;
                return true;
            }
            exp = exp * 10 + digit;
        }
        int64_t fin = pos_exp ? starting + exp : starting - exp;
        fin = std::clamp<int64_t>(fin, INT32_MIN, INT32_MAX);
        return from_parts(positive, significand, fin, out);
    }

    bool decimal(bool positive, uint64_t significand, int64_t before, double& out)
    {
        ++i;
        int64_t after = 0;
        while (peek_or_null() >= '0' && peek_or_null() <= '9')
        {
            const uint64_t digit = static_cast<uint64_t>(in[i] - '0');
            if (overflow_u64(significand, digit))
            {
                while (peek_or_null() >= '0' && peek_or_null() <= '9') ++i;
                if (peek_or_null() == 'e' || peek_or_null() == 'E')
                    return exponent(positive, significand, before + after, out);
                return from_parts(positive, significand, before + after, out);
            }
            ++i;
            significand = significand * 10 + digit;
            --after;
        }
        if (after == 0)
            return i < in.size() ? fail_peek(perr::invalid_number) : fail_peek(perr::eof_value);
        if (peek_or_null() == 'e' || peek_or_null() == 'E') return exponent(positive, significand, before + after, out);
        return from_parts(positive, significand, before + after, out);
    }

    bool number(bool positive, jnode& out)
    {
        if (i >= in.size()) return fail(perr::eof_value);
        const char c = in[i++];
        uint64_t sig = 0;
        if (c == '0')
        {
            if (peek_or_null() >= '0' && peek_or_null() <= '9') return fail_peek(perr::invalid_number);
        }
        else if (c >= '1' && c <= '9')
        {
            sig = static_cast<uint64_t>(c - '0');
            while (peek_or_null() >= '0' && peek_or_null() <= '9')
            {
                const uint64_t digit = static_cast<uint64_t>(in[i] - '0');
                if (overflow_u64(sig, digit))
                {
                    // Too long for 64 bits: a float, its further digits only scaling it.
                    int64_t exp = 0;
                    while (peek_or_null() >= '0' && peek_or_null() <= '9')
                    {
                        ++i;
                        ++exp;
                    }
                    double d = 0;
                    bool ok = false;
                    if (peek_or_null() == '.') ok = decimal(positive, sig, exp, d);
                    else if (peek_or_null() == 'e' || peek_or_null() == 'E') ok = exponent(positive, sig, exp, d);
                    else ok = from_parts(positive, sig, exp, d);
                    if (!ok) return false;
                    out = jnode::real(d);
                    return true;
                }
                ++i;
                sig = sig * 10 + digit;
            }
        }
        else
            return fail(perr::invalid_number);
        if (peek_or_null() == '.' || peek_or_null() == 'e' || peek_or_null() == 'E')
        {
            double d = 0;
            if (!(peek_or_null() == '.' ? decimal(positive, sig, 0, d) : exponent(positive, sig, 0, d))) return false;
            out = jnode::real(d);
            return true;
        }
        if (positive)
        {
            out = jnode::uinteger(sig);
            return true;
        }
        const int64_t neg = static_cast<int64_t>(0 - sig);
        // A negative zero, or one past int64's range, is a float.
        if (neg >= 0 || sig > static_cast<uint64_t>(INT64_MAX) + 1)
            out = jnode::real(-static_cast<double>(sig));
        else
            out = jnode::integer(neg);
        return true;
    }

    static void utf8(std::string& s, uint32_t cp)
    {
        if (cp < 0x80) s += static_cast<char>(cp);
        else if (cp < 0x800)
        {
            s += static_cast<char>(0xC0 | (cp >> 6));
            s += static_cast<char>(0x80 | (cp & 0x3F));
        }
        else if (cp < 0x10000)
        {
            s += static_cast<char>(0xE0 | (cp >> 12));
            s += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            s += static_cast<char>(0x80 | (cp & 0x3F));
        }
        else
        {
            s += static_cast<char>(0xF0 | (cp >> 18));
            s += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            s += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            s += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    bool hex4(uint32_t& v)
    {
        if (in.size() - i < 4)
        {
            i = in.size();
            return fail(perr::eof_string);
        }
        v = 0;
        bool ok = true;
        for (int k = 0; k < 4; ++k)
        {
            const char h = in[i + static_cast<size_t>(k)];
            v <<= 4;
            if (h >= '0' && h <= '9') v |= static_cast<uint32_t>(h - '0');
            else if (h >= 'a' && h <= 'f') v |= static_cast<uint32_t>(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') v |= static_cast<uint32_t>(h - 'A' + 10);
            else ok = false;
        }
        i += 4;
        return ok || fail(perr::invalid_escape);
    }

    bool escape(std::string& s)
    {
        if (i >= in.size()) return fail(perr::eof_string);
        switch (in[i++])
        {
            case '"': s += '"'; return true;
            case '\\': s += '\\'; return true;
            case '/': s += '/'; return true;
            case 'b': s += '\b'; return true;
            case 'f': s += '\f'; return true;
            case 'n': s += '\n'; return true;
            case 'r': s += '\r'; return true;
            case 't': s += '\t'; return true;
            case 'u': break;
            default: return fail(perr::invalid_escape);
        }
        uint32_t n = 0;
        if (!hex4(n)) return false;
        if (n >= 0xDC00 && n <= 0xDFFF) return fail(perr::lone_surrogate);
        if (n < 0xD800 || n > 0xDBFF)
        {
            utf8(s, n);
            return true;
        }
        if (i >= in.size()) return fail(perr::eof_string);
        if (in[i] != '\\')
        {
            ++i;
            return fail(perr::hex_end);
        }
        ++i;
        if (i >= in.size()) return fail(perr::eof_string);
        if (in[i] != 'u')
        {
            ++i;
            return fail(perr::hex_end);
        }
        ++i;
        uint32_t n2 = 0;
        if (!hex4(n2)) return false;
        if (n2 < 0xDC00 || n2 > 0xDFFF) return fail(perr::lone_surrogate);
        utf8(s, (((n - 0xD800) << 10) | (n2 - 0xDC00)) + 0x10000);
        return true;
    }

    bool string(std::string& s)
    {
        // The opening quote is behind us.
        for (;;)
        {
            size_t run = i;
            while (run < in.size())
            {
                const auto c = static_cast<unsigned char>(in[run]);
                if (c == '"' || c == '\\' || c < 0x20) break;
                ++run;
            }
            s.append(in.data() + i, run - i);
            i = run;
            if (i >= in.size()) return fail(perr::eof_string);
            const char c = in[i++];
            if (c == '"') return true;
            if (c == '\\')
            {
                if (!escape(s)) return false;
                continue;
            }
            return fail(perr::control);
        }
    }

    bool value(jnode& out)
    {
        unsigned char c = 0;
        if (!ws_peek(c)) return fail(perr::eof_value);
        switch (c)
        {
            case 'n':
                ++i;
                if (!ident("ull")) return false;
                out = jnode();
                return true;
            case 't':
                ++i;
                if (!ident("rue")) return false;
                out = jnode::boolean(true);
                return true;
            case 'f':
                ++i;
                if (!ident("alse")) return false;
                out = jnode::boolean(false);
                return true;
            case '-':
                ++i;
                return number(false, out);
            case '"':
            {
                ++i;
                std::string s;
                if (!string(s)) return false;
                out = jnode::string(std::move(s));
                return true;
            }
            case '[':
                if (--depth_left == 0) return fail_peek(perr::recursion);
                ++i;
                if (!array(out)) return false;
                ++depth_left;
                return true;
            case '{':
                if (--depth_left == 0) return fail_peek(perr::recursion);
                ++i;
                if (!object(out)) return false;
                ++depth_left;
                return true;
            default:
                if (c >= '0' && c <= '9') return number(true, out);
                return fail_peek(perr::value);
        }
    }

    bool array(jnode& out)
    {
        out = jnode::array();
        auto& items = out.a().items;
        bool first = true;
        bool numbers = true;
        for (;;)
        {
            unsigned char c = 0;
            if (!ws_peek(c)) return fail_peek(perr::eof_list);
            if (c == ']')
            {
                ++i;
                break;
            }
            if (!first)
            {
                if (c != ',') return fail_peek(perr::list_comma);
                ++i;
                if (!ws_peek(c)) return fail_peek(perr::eof_value);
                if (c == ']') return fail_peek(perr::trailing_comma);
            }
            first = false;
            items.emplace_back();
            if (!value(items.back())) return false;
            if (fpha != jfloat::none)
            {
                jnode& v = items.back();
                if (v.is_number())
                {
                    double d = 0;
                    if (!narrow(v.num(), fpha, d))
                        return fail_at("value out of range for " + std::string(jfloat_name(fpha)),
                                       std::min(in.size(), i + 1));
                    v = jnode::real(d);
                }
                else
                    numbers = false;
            }
        }
        if (fpha != jfloat::none && numbers && !items.empty()) out.a().fp = fpha;
        return true;
    }

    bool object(jnode& out)
    {
        out = jnode::object();
        auto& obj = out.o();
        bool first = true;
        for (;;)
        {
            unsigned char c = 0;
            if (!ws_peek(c)) return fail_peek(perr::eof_object);
            if (c == '}')
            {
                ++i;
                return true;
            }
            if (!first)
            {
                if (c != ',') return fail_peek(perr::object_comma);
                ++i;
                if (!ws_peek(c)) return fail_peek(perr::eof_value);
            }
            first = false;
            if (c == '}') return fail_peek(perr::trailing_comma);
            if (c != '"') return fail_peek(perr::key_string);
            ++i;
            std::string key;
            if (!string(key)) return false;
            if (!ws_peek(c)) return fail_peek(perr::eof_object);
            if (c != ':') return fail_peek(perr::colon);
            ++i;
            jnode v;
            if (!value(v)) return false;
            obj.put(key, std::move(v));
        }
    }
};

}   // namespace

bool parse(std::string_view in, jnode& out, std::string& err, jfloat fpha)
{
    reader r;
    r.in = in;
    r.err = &err;
    r.fpha = fpha;
    jnode v;
    if (!r.value(v)) return false;
    unsigned char c = 0;
    if (r.ws_peek(c)) return r.fail_peek(perr::trailing_chars);
    out = std::move(v);
    return true;
}

// ─── the writer ────────────────────────────────────────────────────────────

namespace
{

// Digits and exponent of `v`'s shortest round-trip form: v = digits x 10^k.
void shortest(double v, std::string& digits, int& k)
{
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    std::string_view sci(buf, static_cast<size_t>(r.ptr - buf));
    if (!sci.empty() && sci[0] == '-') sci.remove_prefix(1);
    const size_t e_at = sci.find('e');
    digits.clear();
    for (size_t j = 0; j < e_at; ++j)
        if (sci[j] != '.') digits.push_back(sci[j]);
    int e = 0;
    std::from_chars(sci.data() + e_at + (sci[e_at + 1] == '+' ? 2 : 1), sci.data() + sci.size(), e);
    while (digits.size() > 1 && digits.back() == '0') digits.pop_back();
    k = e - static_cast<int>(digits.size() - 1);
}

void shortest(float v, std::string& digits, int& k)
{
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    std::string_view sci(buf, static_cast<size_t>(r.ptr - buf));
    if (!sci.empty() && sci[0] == '-') sci.remove_prefix(1);
    const size_t e_at = sci.find('e');
    digits.clear();
    for (size_t j = 0; j < e_at; ++j)
        if (sci[j] != '.') digits.push_back(sci[j]);
    int e = 0;
    std::from_chars(sci.data() + e_at + (sci[e_at + 1] == '+' ? 2 : 1), sci.data() + sci.size(), e);
    while (digits.size() > 1 && digits.back() == '0') digits.pop_back();
    k = e - static_cast<int>(digits.size() - 1);
}

// The fewest digits that read back as `v` in a half precision.
void shortest_in(double v, jfloat fp, std::string& digits, int& k)
{
    char buf[64];
    for (int p = 1; p <= 17; ++p)
    {
        std::snprintf(buf, sizeof buf, "%.*e", p - 1, std::fabs(v));
        double back = std::strtod(buf, nullptr);
        double r = 0;
        narrow(back, fp, r);
        if (r == std::fabs(v) || p == 17)
        {
            std::string_view sci(buf);
            const size_t e_at = sci.find('e');
            digits.clear();
            for (size_t j = 0; j < e_at; ++j)
                if (sci[j] != '.') digits.push_back(sci[j]);
            const int e = std::atoi(buf + e_at + 1);
            while (digits.size() > 1 && digits.back() == '0') digits.pop_back();
            k = e - static_cast<int>(digits.size() - 1);
            return;
        }
    }
}

// ryu's layout of digits x 10^k: plain up to `wide` integer digits, "0.000ddd" down to `small`, else d.ddde±x.
void layout(std::string& out, bool neg, const std::string& d, int k, int wide, int small)
{
    if (neg) out.push_back('-');
    const int len = static_cast<int>(d.size());
    const int kk = len + k;
    if (k >= 0 && kk <= wide)
    {
        out.append(d);
        out.append(static_cast<size_t>(k), '0');
        out.append(".0");
    }
    else if (kk > 0 && kk <= wide)
    {
        out.append(d, 0, static_cast<size_t>(kk));
        out.push_back('.');
        out.append(d, static_cast<size_t>(kk), std::string::npos);
    }
    else if (kk > small && kk <= 0)
    {
        out.append("0.");
        out.append(static_cast<size_t>(-kk), '0');
        out.append(d);
    }
    else
    {
        out.push_back(d[0]);
        if (len > 1)
        {
            out.push_back('.');
            out.append(d, 1, std::string::npos);
        }
        out.push_back('e');
        out.append(std::to_string(kk - 1));
    }
}

void write_elem(std::string& out, double v, jfloat fp)
{
    if (!std::isfinite(v))
    {
        out.append("null");
        return;
    }
    if (v == 0)
    {
        out.append(std::signbit(v) ? "-0.0" : "0.0");
        return;
    }
    std::string d;
    int k = 0;
    if (fp == jfloat::f32)
    {
        shortest(static_cast<float>(v), d, k);
        layout(out, v < 0, d, k, 13, -6);
        return;
    }
    if ((fp == jfloat::bf16 || fp == jfloat::f16) && v != std::floor(v))
    {
        shortest_in(v, fp, d, k);
        layout(out, v < 0, d, k, 16, -5);
        return;
    }
    write_f64(out, v);
}

void write_int(std::string& out, int64_t v)
{
    char buf[24];
    const auto r = std::to_chars(buf, buf + sizeof buf, v);
    out.append(buf, static_cast<size_t>(r.ptr - buf));
}

void write_uint(std::string& out, uint64_t v)
{
    char buf[24];
    const auto r = std::to_chars(buf, buf + sizeof buf, v);
    out.append(buf, static_cast<size_t>(r.ptr - buf));
}

void scalar(std::string& out, const jnode& v)
{
    switch (v.type())
    {
        case jtype::null: out.append("null"); break;
        case jtype::boolean: out.append(v.b() ? "true" : "false"); break;
        case jtype::integer: write_int(out, v.i()); break;
        case jtype::uinteger: write_uint(out, v.u()); break;
        case jtype::real: write_f64(out, v.d()); break;
        case jtype::string: quote(out, v.s()); break;
        default: break;
    }
}

void compact(std::string& out, const jnode& v)
{
    if (v.is_array())
    {
        const jarray& a = v.a();
        out.push_back('[');
        for (size_t j = 0; j < a.items.size(); ++j)
        {
            if (j) out.push_back(',');
            if (a.fp != jfloat::none && a.items[j].type() == jtype::real) write_elem(out, a.items[j].d(), a.fp);
            else compact(out, a.items[j]);
        }
        out.push_back(']');
    }
    else if (v.is_object())
    {
        out.push_back('{');
        bool first = true;
        for (const auto& [k, m] : v.o())
        {
            if (!first) out.push_back(',');
            first = false;
            quote(out, k);
            out.push_back(':');
            compact(out, m);
        }
        out.push_back('}');
    }
    else
        scalar(out, v);
}

void indent_to(std::string& out, const write_style& st, int level)
{
    for (int j = 0; j < level; ++j) out.append(st.indent);
}

void pretty(std::string& out, const jnode& v, const write_style& st, int level)
{
    if (v.is_array())
    {
        const jarray& a = v.a();
        out.push_back('[');
        for (size_t j = 0; j < a.items.size(); ++j)
        {
            if (j) out.push_back(',');
            out.append(st.newline);
            indent_to(out, st, level + 1);
            if (a.fp != jfloat::none && a.items[j].type() == jtype::real) write_elem(out, a.items[j].d(), a.fp);
            else pretty(out, a.items[j], st, level + 1);
        }
        if (!a.items.empty())
        {
            out.append(st.newline);
            indent_to(out, st, level);
        }
        out.push_back(']');
    }
    else if (v.is_object())
    {
        out.push_back('{');
        bool first = true;
        for (const auto& [k, m] : v.o())
        {
            if (!first) out.push_back(',');
            first = false;
            out.append(st.newline);
            indent_to(out, st, level + 1);
            quote(out, k);
            out.push_back(':');
            out.append(st.space);
            pretty(out, m, st, level + 1);
        }
        if (!v.o().empty())
        {
            out.append(st.newline);
            indent_to(out, st, level);
        }
        out.push_back('}');
    }
    else
        scalar(out, v);
}

}   // namespace

void write_f64(std::string& out, double v)
{
    if (!std::isfinite(v))
    {
        out.append("null");
        return;
    }
    if (v == 0)
    {
        out.append(std::signbit(v) ? "-0.0" : "0.0");
        return;
    }
    std::string d;
    int k = 0;
    shortest(v, d, k);
    layout(out, v < 0, d, k, 16, -5);
}

void quote(std::string& out, std::string_view s)
{
    static constexpr char hex[] = "0123456789abcdef";
    out.push_back('"');
    size_t from = 0;
    for (size_t j = 0; j < s.size(); ++j)
    {
        const auto c = static_cast<unsigned char>(s[j]);
        if (c >= 0x20 && c != '"' && c != '\\') continue;
        out.append(s.data() + from, j - from);
        from = j + 1;
        switch (c)
        {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                out.append("\\u00");
                out.push_back(hex[c >> 4]);
                out.push_back(hex[c & 15]);
        }
    }
    out.append(s.data() + from, s.size() - from);
    out.push_back('"');
}

void write(std::string& out, const jnode& v)
{
    compact(out, v);
}

void write_at(std::string& out, const jnode& v, const write_style& st, int level)
{
    if (st.plain()) compact(out, v);
    else pretty(out, v, st, level);
}

void write(std::string& out, const jnode& v, const write_style& st)
{
    if (st.plain()) compact(out, v);
    else pretty(out, v, st, 0);
}

// ─── values ────────────────────────────────────────────────────────────────

bool equal(const jnode& a, const jnode& b)
{
    if (a.type() != b.type()) return false;
    switch (a.type())
    {
        case jtype::null: return true;
        case jtype::boolean: return a.b() == b.b();
        case jtype::integer: return a.i() == b.i();
        case jtype::uinteger: return a.u() == b.u();
        case jtype::real: return a.d() == b.d();
        case jtype::string: return a.s() == b.s();
        case jtype::array:
        {
            const auto& x = a.a().items;
            const auto& y = b.a().items;
            if (x.size() != y.size()) return false;
            for (size_t j = 0; j < x.size(); ++j)
                if (!equal(x[j], y[j])) return false;
            return true;
        }
        case jtype::object:
        {
            if (a.o().size() != b.o().size()) return false;
            for (const auto& [k, m] : a.o())
            {
                const jnode* o = b.o().get(k);
                if (!o || !equal(m, *o)) return false;
            }
            return true;
        }
    }
    return false;
}

size_t heap_bytes(const jnode& v)
{
    switch (v.type())
    {
        case jtype::string: return sizeof(std::string) + v.s().size();
        case jtype::array:
        {
            size_t n = sizeof(jarray) + v.a().items.size() * sizeof(jnode);
            for (const auto& x : v.a().items)
                if (x.is_string() || x.is_container()) n += heap_bytes(x);
            return n;
        }
        case jtype::object:
        {
            size_t n = sizeof(jobject) + v.o().size() * sizeof(jobject::member);
            for (const auto& [k, m] : v.o())
            {
                n += k.size() > 15 ? k.size() + 1 : 0;
                if (m.is_string() || m.is_container()) n += heap_bytes(m);
            }
            return n;
        }
        default: return 0;
    }
}

// ─── binary form ───────────────────────────────────────────────────────────

namespace
{
void put_varint(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out.push_back(static_cast<char>((v & 0x7F) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

bool get_varint(std::string_view& in, uint64_t& v)
{
    v = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (in.empty()) return false;
        const auto c = static_cast<unsigned char>(in[0]);
        in.remove_prefix(1);
        v |= static_cast<uint64_t>(c & 0x7F) << shift;
        if (!(c & 0x80)) return true;
    }
    return false;
}

void put_bytes(std::string& out, std::string_view s)
{
    put_varint(out, s.size());
    out.append(s);
}

bool get_bytes(std::string_view& in, std::string& s)
{
    uint64_t n = 0;
    if (!get_varint(in, n) || n > in.size()) return false;
    s.assign(in.data(), n);
    in.remove_prefix(n);
    return true;
}
}   // namespace

void encode(std::string& out, const jnode& v)
{
    switch (v.type())
    {
        case jtype::null: out.push_back('n'); break;
        case jtype::boolean: out.push_back(v.b() ? 't' : 'f'); break;
        case jtype::integer:
            out.push_back('i');
            put_varint(out, (static_cast<uint64_t>(v.i()) << 1) ^ static_cast<uint64_t>(v.i() >> 63));
            break;
        case jtype::uinteger:
            out.push_back('u');
            put_varint(out, v.u());
            break;
        case jtype::real:
        {
            out.push_back('d');
            const double d = v.d();
            char b[8];
            std::memcpy(b, &d, 8);
            out.append(b, 8);
            break;
        }
        case jtype::string:
            out.push_back('s');
            put_bytes(out, v.s());
            break;
        case jtype::array:
            out.push_back('a');
            out.push_back(static_cast<char>(v.a().fp));
            put_varint(out, v.a().items.size());
            for (const auto& x : v.a().items) encode(out, x);
            break;
        case jtype::object:
            out.push_back('o');
            put_varint(out, v.o().size());
            for (const auto& [k, m] : v.o())
            {
                put_bytes(out, k);
                encode(out, m);
            }
            break;
    }
}

bool decode(std::string_view& in, jnode& out, int depth)
{
    if (in.empty() || depth > 200) return false;
    const char t = in[0];
    in.remove_prefix(1);
    switch (t)
    {
        case 'n': out = jnode(); return true;
        case 't': out = jnode::boolean(true); return true;
        case 'f': out = jnode::boolean(false); return true;
        case 'i':
        {
            uint64_t z = 0;
            if (!get_varint(in, z)) return false;
            out = jnode::integer(static_cast<int64_t>((z >> 1) ^ (0 - (z & 1))));
            return true;
        }
        case 'u':
        {
            uint64_t z = 0;
            if (!get_varint(in, z)) return false;
            out = jnode::uinteger(z);
            return true;
        }
        case 'd':
        {
            if (in.size() < 8) return false;
            double d = 0;
            std::memcpy(&d, in.data(), 8);
            in.remove_prefix(8);
            out = jnode::real(d);
            return true;
        }
        case 's':
        {
            std::string s;
            if (!get_bytes(in, s)) return false;
            out = jnode::string(std::move(s));
            return true;
        }
        case 'a':
        {
            if (in.empty()) return false;
            const auto fp = static_cast<uint8_t>(in[0]);
            in.remove_prefix(1);
            uint64_t n = 0;
            if (fp > 4 || !get_varint(in, n) || n > in.size()) return false;
            out = jnode::array();
            out.a().fp = static_cast<jfloat>(fp);
            out.a().items.resize(n);
            for (auto& x : out.a().items)
                if (!decode(in, x, depth + 1)) return false;
            return true;
        }
        case 'o':
        {
            uint64_t n = 0;
            if (!get_varint(in, n) || n > in.size()) return false;
            out = jnode::object();
            out.o().reserve(n);
            for (uint64_t j = 0; j < n; ++j)
            {
                std::string k;
                jnode m;
                if (!get_bytes(in, k) || !decode(in, m, depth + 1)) return false;
                out.o().put(k, std::move(m));
            }
            return true;
        }
        default: return false;
    }
}

}   // namespace socketley::json
