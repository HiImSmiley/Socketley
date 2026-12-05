#include "db_numeric.h"

#include <algorithm>
#include <cstring>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace socketley::sql::db
{

namespace
{

constexpr uint32_t base = 1000000000u;
constexpr int base_digits = 9;
// Postgres' bounds: digits after the point a value keeps, and those division gives at least and at most.
constexpr int32_t max_dscale = 16383;
constexpr int32_t max_weight_digits = 131072;
constexpr int32_t min_sig_digits = 16;
constexpr int32_t max_display_scale = 1000;

constexpr uint32_t pow10[10] = {1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000, 1000000000};

int limb_digits(uint32_t v)
{
    int n = 1;
    while (n < 9 && v >= pow10[n])
        ++n;
    return n;
}

bool lower_is(std::string_view s, std::string_view w)
{
    if (s.size() != w.size())
        return false;
    for (size_t i = 0; i < s.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(s[i])) != w[i])
            return false;
    return true;
}

}   // namespace

// ── magnitudes ──────────────────────────────────────────────────────────────

void numeric::trim(limbs& a)
{
    while (!a.empty() && a.back() == 0)
        a.pop_back();
}

int64_t numeric::digits_of(const limbs& a)
{
    size_t n = a.size();
    while (n && a[n - 1] == 0)
        --n;
    return n == 0 ? 0 : static_cast<int64_t>(n - 1) * base_digits + limb_digits(a[n - 1]);
}

int numeric::digit_at(const limbs& a, int64_t p)
{
    if (p < 0 || static_cast<uint64_t>(p / base_digits) >= a.size())
        return 0;
    return static_cast<int>(a[static_cast<size_t>(p / base_digits)] / pow10[p % base_digits] % 10);
}

numeric::limbs numeric::drop_digits(const limbs& a, int64_t k)
{
    if (k <= 0)
        return a;
    const auto whole = static_cast<uint64_t>(k / base_digits);
    if (whole >= a.size())
        return {};
    limbs out(a.begin() + whole, a.end());
    if (const uint32_t d = pow10[k % base_digits]; d > 1)
    {
        uint64_t r = 0;
        for (size_t i = out.size(); i-- > 0;)
        {
            const uint64_t cur = r * base + out[i];
            out[i] = static_cast<uint32_t>(cur / d);
            r = cur % d;
        }
    }
    trim(out);
    return out;
}

size_t numeric::write_digits(const limbs& a, char* p)
{
    size_t n = a.size();
    while (n && a[n - 1] == 0)
        --n;
    if (n == 0)
    {
        *p = '0';
        return 1;
    }
    char* w = p;
    uint32_t top = a[n - 1];
    const int td = limb_digits(top);
    for (int i = td; i-- > 0;)
    {
        w[i] = static_cast<char>('0' + top % 10);
        top /= 10;
    }
    w += td;
    for (size_t i = n - 1; i-- > 0;)
    {
        uint32_t v = a[i];
        for (int k = base_digits; k-- > 0;)
        {
            w[k] = static_cast<char>('0' + v % 10);
            v /= 10;
        }
        w += base_digits;
    }
    return static_cast<size_t>(w - p);
}

numeric::limbs numeric::from_digits(std::string_view d)
{
    limbs out;
    for (size_t end = d.size(); end > 0;)
    {
        const size_t begin = end >= base_digits ? end - base_digits : 0;
        uint32_t v = 0;
        for (size_t i = begin; i < end; ++i)
            v = v * 10 + static_cast<uint32_t>(d[i] - '0');
        out.push_back(v);
        end = begin;
    }
    trim(out);
    return out;
}

std::string numeric::to_digits(const limbs& m)
{
    std::string out(static_cast<size_t>(std::max<int64_t>(digits_of(m), 1)), '0');
    out.resize(write_digits(m, out.data()));
    return out;
}

int numeric::cmp_mag(const limbs& a, const limbs& b)
{
    if (a.size() != b.size())
        return a.size() < b.size() ? -1 : 1;
    for (size_t i = a.size(); i-- > 0;)
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    return 0;
}

numeric::limbs numeric::add_mag(const limbs& a, const limbs& b)
{
    limbs out(std::max(a.size(), b.size()) + 1, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < out.size(); ++i)
    {
        const uint64_t v = carry + (i < a.size() ? a[i] : 0) + (i < b.size() ? b[i] : 0);
        out[i] = static_cast<uint32_t>(v % base);
        carry = v / base;
    }
    trim(out);
    return out;
}

numeric::limbs numeric::sub_mag(const limbs& a, const limbs& b)
{
    limbs out(a.size(), 0);
    int64_t borrow = 0;
    for (size_t i = 0; i < a.size(); ++i)
    {
        int64_t v = static_cast<int64_t>(a[i]) - borrow - (i < b.size() ? b[i] : 0);
        borrow = v < 0;
        if (v < 0)
            v += base;
        out[i] = static_cast<uint32_t>(v);
    }
    trim(out);
    return out;
}

numeric::limbs numeric::mul_mag(const limbs& a, const limbs& b)
{
    if (a.empty() || b.empty())
        return {};
    socketley::small_vector<uint64_t, 14> acc(a.size() + b.size() + 1, 0);
    for (size_t i = 0; i < a.size(); ++i)
    {
        uint64_t carry = 0;
        for (size_t j = 0; j < b.size(); ++j)
        {
            const uint64_t v = acc[i + j] + static_cast<uint64_t>(a[i]) * b[j] + carry;
            acc[i + j] = v % base;
            carry = v / base;
        }
        size_t k = i + b.size();
        while (carry)
        {
            const uint64_t v = acc[k] + carry;
            acc[k++] = v % base;
            carry = v / base;
        }
    }
    limbs out(acc.begin(), acc.end());
    trim(out);
    return out;
}

numeric::limbs numeric::scale_up(const limbs& a, int32_t digits)
{
    if (a.empty() || digits <= 0)
        return a;
    limbs out(static_cast<size_t>(digits / base_digits), 0);
    out.insert(out.end(), a.begin(), a.end());
    uint32_t m = 1;
    for (int i = 0; i < digits % base_digits; ++i)
        m *= 10;
    if (m > 1)
    {
        uint64_t carry = 0;
        for (uint32_t& x : out)
        {
            const uint64_t v = static_cast<uint64_t>(x) * m + carry;
            x = static_cast<uint32_t>(v % base);
            carry = v / base;
        }
        if (carry)
            out.push_back(static_cast<uint32_t>(carry));
    }
    return out;
}

numeric::limbs numeric::div_mag(const limbs& a, const limbs& b, bool& rest)
{
    // Knuth's algorithm D in base 1e9: the divisor scaled so its top limb is at least half the base, then one
    // quotient limb per step, estimated from the top two limbs and corrected at most twice.
    size_t n = b.size(), m = a.size();
    while (n && b[n - 1] == 0)
        --n;
    while (m && a[m - 1] == 0)
        --m;
    if (m < n || n == 0)
    {
        rest = m > 0;
        return {};
    }
    if (n == 1)
    {
        const uint64_t d = b[0];
        limbs q(m, 0);
        uint64_t r = 0;
        for (size_t i = m; i-- > 0;)
        {
            const uint64_t cur = r * base + a[i];
            q[i] = static_cast<uint32_t>(cur / d);
            r = cur % d;
        }
        rest = r != 0;
        trim(q);
        return q;
    }
    const uint64_t f = base / (uint64_t{b[n - 1]} + 1);
    limbs u(m + 1, 0), v(n, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < m; ++i)
    {
        const uint64_t x = a[i] * f + carry;
        u[i] = static_cast<uint32_t>(x % base);
        carry = x / base;
    }
    u[m] = static_cast<uint32_t>(carry);
    carry = 0;
    for (size_t i = 0; i < n; ++i)
    {
        const uint64_t x = b[i] * f + carry;
        v[i] = static_cast<uint32_t>(x % base);
        carry = x / base;
    }
    limbs q(m - n + 1, 0);
    const uint64_t vt = v[n - 1], vs = v[n - 2];
    for (size_t j = m - n + 1; j-- > 0;)
    {
        const uint64_t num = uint64_t{u[j + n]} * base + u[j + n - 1];
        uint64_t qhat = num / vt, rhat = num % vt;
        while (qhat >= base || qhat * vs > rhat * base + u[j + n - 2])
        {
            --qhat;
            rhat += vt;
            if (rhat >= base)
                break;
        }
        int64_t borrow = 0;
        carry = 0;
        for (size_t i = 0; i < n; ++i)
        {
            const uint64_t p = qhat * v[i] + carry;
            carry = p / base;
            int64_t s = int64_t{u[i + j]} - static_cast<int64_t>(p % base) - borrow;
            borrow = s < 0;
            if (s < 0)
                s += base;
            u[i + j] = static_cast<uint32_t>(s);
        }
        int64_t s = int64_t{u[j + n]} - static_cast<int64_t>(carry) - borrow;
        borrow = s < 0;
        if (s < 0)
            s += base;
        u[j + n] = static_cast<uint32_t>(s);
        if (borrow)
        {
            --qhat;
            uint64_t c = 0;
            for (size_t i = 0; i < n; ++i)
            {
                const uint64_t t = uint64_t{u[i + j]} + v[i] + c;
                u[i + j] = static_cast<uint32_t>(t % base);
                c = t / base;
            }
            u[j + n] = static_cast<uint32_t>((u[j + n] + c) % base);
        }
        q[j] = static_cast<uint32_t>(qhat);
    }
    rest = false;
    for (size_t i = 0; i < n; ++i)
        rest = rest || u[i] != 0;
    trim(q);
    return q;
}

numeric numeric::make(bool neg, limbs mag, int32_t scale)
{
    numeric n;
    trim(mag);
    n.m_mag = std::move(mag);
    n.m_neg = neg && !n.m_mag.empty();
    n.m_scale = scale;
    return n;
}

void numeric::save(std::string& out) const
{
    const auto put = [&](uint32_t v) { out.append(reinterpret_cast<const char*>(&v), 4); };
    out += static_cast<char>(m_kind);
    out += static_cast<char>(m_neg);
    put(static_cast<uint32_t>(m_scale));
    put(static_cast<uint32_t>(m_mag.size()));
    for (const uint32_t l : m_mag)
        put(l);
}

bool numeric::load(std::string_view in, numeric& out)
{
    if (in.size() < 10)
        return false;
    uint32_t scale = 0, n = 0;
    std::memcpy(&scale, in.data() + 2, 4);
    std::memcpy(&n, in.data() + 6, 4);
    if (in.size() != 10 + size_t{n} * 4)
        return false;
    limbs mag(n);
    if (n)
        std::memcpy(mag.data(), in.data() + 10, size_t{n} * 4);
    out = make(in[1] != 0, std::move(mag), static_cast<int32_t>(scale));
    out.m_kind = static_cast<kind>(in[0]);
    return true;
}

numeric numeric::special(kind k)
{
    numeric n;
    n.m_kind = k;
    return n;
}

// ── text ────────────────────────────────────────────────────────────────────

bool numeric::parse(std::string_view s, numeric& out, bool* overflow)
{
    if (overflow)
        *overflow = false;
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    if (lower_is(s, "nan"))
        return out = special(kind::nan), true;
    bool neg = false;
    std::string_view body = s;
    if (!body.empty() && (body[0] == '+' || body[0] == '-'))
    {
        neg = body[0] == '-';
        body.remove_prefix(1);
    }
    if (lower_is(body, "infinity") || lower_is(body, "inf"))
        return out = special(neg ? kind::neg_inf : kind::pos_inf), true;
    // 0x, 0o and 0b integers, as Postgres 16 reads them.
    if (body.size() > 2 && body[0] == '0' && (std::tolower(static_cast<unsigned char>(body[1])) == 'x' ||
                                              std::tolower(static_cast<unsigned char>(body[1])) == 'o' ||
                                              std::tolower(static_cast<unsigned char>(body[1])) == 'b'))
    {
        const int radix = std::tolower(static_cast<unsigned char>(body[1])) == 'x' ? 16
                        : std::tolower(static_cast<unsigned char>(body[1])) == 'o' ? 8 : 2;
        limbs mag;
        bool any = false;
        for (size_t k = 2; k < body.size(); ++k)
        {
            const char c = body[k];
            // An underscore between digits or right after the prefix, a digit after it.
            if (c == '_' && k + 1 < body.size() && body[k + 1] != '_')
                continue;
            const int d = std::isdigit(static_cast<unsigned char>(c)) ? c - '0'
                        : (std::tolower(static_cast<unsigned char>(c)) >= 'a' && std::tolower(static_cast<unsigned char>(c)) <= 'f')
                            ? std::tolower(static_cast<unsigned char>(c)) - 'a' + 10 : -1;
            if (d < 0 || d >= radix)
                return false;
            // mag = mag * radix + d
            uint64_t carry = static_cast<uint64_t>(d);
            for (uint32_t& x : mag)
            {
                const uint64_t v = static_cast<uint64_t>(x) * static_cast<uint64_t>(radix) + carry;
                x = static_cast<uint32_t>(v % base);
                carry = v / base;
            }
            while (carry)
            {
                mag.push_back(static_cast<uint32_t>(carry % base));
                carry /= base;
            }
            any = true;
        }
        if (!any)
            return false;
        out = make(neg, std::move(mag), 0);
        return true;
    }
    // The digits are counted first and put into limbs after, from their position counted from the last one.
    int64_t ndigits = 0, first_nonzero = -1;
    int32_t frac = 0;
    size_t i = 0;
    bool any = false, point = false;
    while (i < body.size())
    {
        const char c = body[i];
        if (std::isdigit(static_cast<unsigned char>(c)))
        {
            if (c != '0' && first_nonzero < 0)
                first_nonzero = ndigits;
            ++ndigits;
            any = true;
            if (point)
                ++frac;
            ++i;
        }
        else if (c == '_' && i > 0 && std::isdigit(static_cast<unsigned char>(body[i - 1])) && i + 1 < body.size() &&
                 std::isdigit(static_cast<unsigned char>(body[i + 1])))
            ++i;
        else if (c == '.' && !point)
        {
            point = true;
            ++i;
        }
        else
            break;
    }
    if (!any)
        return false;
    int64_t exp = 0;
    if (i < body.size() && (body[i] == 'e' || body[i] == 'E'))
    {
        ++i;
        bool eneg = false;
        if (i < body.size() && (body[i] == '+' || body[i] == '-'))
            eneg = body[i++] == '-';
        bool edigit = false;
        while (i < body.size() && (std::isdigit(static_cast<unsigned char>(body[i])) ||
                                   (body[i] == '_' && edigit && i + 1 < body.size() &&
                                    std::isdigit(static_cast<unsigned char>(body[i + 1])))))
        {
            if (body[i] != '_')
            {
                exp = exp * 10 + (body[i] - '0');
                edigit = true;
                if (exp > 1000000000)
                {
                    if (overflow)
                        *overflow = true;
                    return false;
                }
            }
            ++i;
        }
        if (!edigit)
            return false;
        if (eneg)
            exp = -exp;
    }
    if (i != body.size())
        return false;
    int64_t scale = static_cast<int64_t>(frac) - exp;
    // Digits before the point past Postgres' bound overflow, as do too many after it.
    const int64_t lead = ndigits - scale;
    if (first_nonzero >= 0 && (lead - first_nonzero > max_weight_digits || scale > max_dscale))
    {
        if (overflow)
            *overflow = true;
        return false;
    }
    limbs mag(static_cast<size_t>((ndigits + base_digits - 1) / base_digits), 0);
    for (int64_t k = 0, pos = ndigits - 1; pos >= 0; ++k)
        if (const char c = body[static_cast<size_t>(k)]; c >= '0' && c <= '9')
        {
            if (c != '0')
                mag[static_cast<size_t>(pos / base_digits)] += static_cast<uint32_t>(c - '0') * pow10[pos % base_digits];
            --pos;
        }
    trim(mag);
    if (scale < 0)
    {
        mag = scale_up(mag, static_cast<int32_t>(-scale));
        scale = 0;
    }
    out = make(neg, std::move(mag), static_cast<int32_t>(scale));
    return true;
}

std::string numeric::text() const
{
    std::string out;
    append_text(out);
    return out;
}

void numeric::append_text(std::string& out) const
{
    switch (m_kind)
    {
    case kind::nan: out += "NaN"; return;
    case kind::pos_inf: out += "Infinity"; return;
    case kind::neg_inf: out += "-Infinity"; return;
    case kind::finite: break;
    }
    const auto nd = static_cast<size_t>(std::max<int64_t>(digits_of(m_mag), 1));
    const auto sc = static_cast<size_t>(m_scale);
    // sign, "0." and the zeros between the point and the first digit, then the digits with the point among them.
    const size_t lead_zeros = nd <= sc ? sc - nd : 0;
    const size_t at = out.size();
    out.resize(at + (m_neg ? 1 : 0) + (nd <= sc ? 2 + lead_zeros : 0) + nd + (nd > sc && sc > 0 ? 1 : 0));
    char* w = out.data() + at;
    if (m_neg)
        *w++ = '-';
    if (nd <= sc)
    {
        *w++ = '0';
        if (sc > 0)
            *w++ = '.';
        else
            out.pop_back();
        std::memset(w, '0', lead_zeros);
        write_digits(m_mag, w + lead_zeros);
        return;
    }
    write_digits(m_mag, w);
    if (sc > 0)
    {
        std::memmove(w + nd - sc + 1, w + nd - sc, sc);
        w[nd - sc] = '.';
    }
}

bool numeric::unscaled(int64_t& out) const
{
    if (m_kind != kind::finite || m_mag.size() > 2)
        return false;
    const uint64_t u = m_mag.empty() ? 0 : m_mag[0] + (m_mag.size() == 2 ? uint64_t{m_mag[1]} * base : 0);
    out = m_neg ? -static_cast<int64_t>(u) : static_cast<int64_t>(u);
    return true;
}

numeric numeric::from_unscaled(int64_t v, int32_t scale)
{
    numeric n = from_int(v);
    n.m_scale = scale;
    return n;
}

numeric numeric::from_int(int64_t v)
{
    const bool neg = v < 0;
    uint64_t u = neg ? static_cast<uint64_t>(-(v + 1)) + 1 : static_cast<uint64_t>(v);
    limbs mag;
    while (u)
    {
        mag.push_back(static_cast<uint32_t>(u % base));
        u /= base;
    }
    return make(neg, std::move(mag), 0);
}

numeric numeric::from_double(double v, int digits)
{
    if (std::isnan(v))
        return special(kind::nan);
    if (std::isinf(v))
        return special(v > 0 ? kind::pos_inf : kind::neg_inf);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*g", digits, v);
    numeric n;
    parse(buf, n);
    return n;
}

bool numeric::to_int64(int64_t& out) const
{
    if (!finite())
        return false;
    const numeric r = rescale(0, true);
    if (r.m_mag.size() > 3)
        return false;
    unsigned __int128 v = 0;
    for (size_t i = r.m_mag.size(); i-- > 0;)
        v = v * base + r.m_mag[i];
    const unsigned __int128 limit = static_cast<unsigned __int128>(std::numeric_limits<int64_t>::max()) + (r.m_neg ? 1 : 0);
    if (v > limit)
        return false;
    out = r.m_neg ? static_cast<int64_t>(-static_cast<__int128>(v)) : static_cast<int64_t>(v);
    return true;
}

double numeric::to_double() const
{
    switch (m_kind)
    {
    case kind::nan: return std::numeric_limits<double>::quiet_NaN();
    case kind::pos_inf: return std::numeric_limits<double>::infinity();
    case kind::neg_inf: return -std::numeric_limits<double>::infinity();
    case kind::finite: break;
    }
    return std::strtod(text().c_str(), nullptr);
}

bool numeric::negative() const { return m_kind == kind::neg_inf || (m_kind == kind::finite && m_neg); }

bool numeric::zero() const { return m_kind == kind::finite && m_mag.empty(); }

int numeric::sign() const
{
    if (m_kind == kind::nan)
        return 0;
    if (m_kind != kind::finite)
        return m_kind == kind::pos_inf ? 1 : -1;
    return m_mag.empty() ? 0 : m_neg ? -1 : 1;
}

int numeric::compare(const numeric& o) const
{
    const auto rank = [](kind k) { return k == kind::neg_inf ? 0 : k == kind::finite ? 1 : k == kind::pos_inf ? 2 : 3; };
    if (m_kind != o.m_kind || m_kind != kind::finite)
        return rank(m_kind) < rank(o.m_kind) ? -1 : rank(m_kind) > rank(o.m_kind) ? 1 : 0;
    if (m_neg != o.m_neg)
        return m_neg ? -1 : 1;
    int c = 0;
    if (m_scale == o.m_scale)
        c = cmp_mag(m_mag, o.m_mag);
    else if (m_scale < o.m_scale)
        c = cmp_mag(scale_up(m_mag, o.m_scale - m_scale), o.m_mag);
    else
        c = cmp_mag(m_mag, scale_up(o.m_mag, m_scale - o.m_scale));
    return m_neg ? -c : c;
}

// ── arithmetic ──────────────────────────────────────────────────────────────

numeric numeric::neg() const
{
    if (m_kind == kind::pos_inf)
        return special(kind::neg_inf);
    if (m_kind == kind::neg_inf)
        return special(kind::pos_inf);
    numeric n = *this;
    n.m_neg = !n.m_neg && !n.m_mag.empty();
    return n;
}

numeric numeric::abs() const
{
    if (m_kind == kind::neg_inf)
        return special(kind::pos_inf);
    numeric n = *this;
    n.m_neg = false;
    return n;
}

numeric numeric::add(const numeric& a, const numeric& b)
{
    if (a.m_kind == kind::nan || b.m_kind == kind::nan)
        return special(kind::nan);
    if (a.m_kind != kind::finite)
        return b.m_kind != kind::finite && b.m_kind != a.m_kind ? special(kind::nan) : special(a.m_kind);
    if (b.m_kind != kind::finite)
        return special(b.m_kind);
    const int32_t s = std::max(a.m_scale, b.m_scale);
    const limbs x = scale_up(a.m_mag, s - a.m_scale), y = scale_up(b.m_mag, s - b.m_scale);
    if (a.m_neg == b.m_neg)
        return make(a.m_neg, add_mag(x, y), s);
    const int c = cmp_mag(x, y);
    if (c >= 0)
        return make(a.m_neg, sub_mag(x, y), s);
    return make(b.m_neg, sub_mag(y, x), s);
}

numeric numeric::sub(const numeric& a, const numeric& b) { return add(a, b.neg()); }

numeric numeric::mul(const numeric& a, const numeric& b)
{
    if (a.m_kind == kind::nan || b.m_kind == kind::nan)
        return special(kind::nan);
    if (a.m_kind != kind::finite || b.m_kind != kind::finite)
    {
        if (a.zero() || b.zero())
            return special(kind::nan);
        return special(a.negative() != b.negative() ? kind::neg_inf : kind::pos_inf);
    }
    numeric r = make(a.m_neg != b.m_neg, mul_mag(a.m_mag, b.m_mag), a.m_scale + b.m_scale);
    if (r.m_scale > max_dscale)
        r = r.rescale(max_dscale, true);
    return r;
}

numeric numeric::mul_exact(const numeric& a, const numeric& b)
{
    if (a.m_kind != kind::finite || b.m_kind != kind::finite)
        return mul(a, b);
    return make(a.m_neg != b.m_neg, mul_mag(a.m_mag, b.m_mag), a.m_scale + b.m_scale);
}

void numeric::weight10000(int& weight, int& first) const
{
    weight = 0;
    first = 0;
    if (m_mag.empty())
        return;
    const auto nd = static_cast<int>(digits_of(m_mag));
    const int e = nd - 1 - m_scale;   // the decimal exponent of the leading digit
    weight = e >= 0 ? e / 4 : -((-e + 3) / 4);
    const int span = e - weight * 4;                          // digits of the leading group, less one
    first = 0;
    for (int i = 0; i <= span; ++i)
        first = first * 10 + (i < nd ? digit_at(m_mag, nd - 1 - i) : 0);
}

bool numeric::div_trunc(const numeric& a, const numeric& b, int32_t scale, numeric& out)
{
    // a / b = A 10^sb / (B 10^sa); its first `scale` digits after the point are A 10^(sb+scale) / (B 10^sa).
    if (b.m_mag.empty())
        return false;
    const int32_t k = b.m_scale + scale - a.m_scale;
    const limbs num = k >= 0 ? scale_up(a.m_mag, k) : a.m_mag;
    const limbs den = k >= 0 ? b.m_mag : scale_up(b.m_mag, -k);
    bool rest = false;
    out = make(a.m_neg != b.m_neg, div_mag(num, den, rest), scale);
    return true;
}

bool numeric::div(const numeric& a, const numeric& b, numeric& out)
{
    if (a.m_kind == kind::nan || b.m_kind == kind::nan)
        return out = special(kind::nan), true;
    if (b.zero())
        return false;
    if (a.m_kind != kind::finite)
    {
        if (b.m_kind != kind::finite)
            return out = special(kind::nan), true;
        return out = special(a.negative() != b.negative() ? kind::neg_inf : kind::pos_inf), true;
    }
    if (b.m_kind != kind::finite)
        return out = numeric(), true;
    // Postgres' select_div_scale: about sixteen significant digits, and no fewer after the point than either operand.
    int w1 = 0, f1 = 0, w2 = 0, f2 = 0;
    a.weight10000(w1, f1);
    b.weight10000(w2, f2);
    int qweight = w1 - w2;
    if (f1 <= f2)
        --qweight;
    int32_t rscale = min_sig_digits - qweight * 4;
    rscale = std::max({rscale, a.m_scale, b.m_scale, 0});
    rscale = std::min(rscale, max_display_scale);
    numeric t;
    div_trunc(a, b, rscale + 1, t);
    out = t.rescale(rscale, true);
    return true;
}

bool numeric::mod(const numeric& a, const numeric& b, numeric& out)
{
    if (a.m_kind == kind::nan || b.m_kind == kind::nan)
        return out = special(kind::nan), true;
    if (b.zero())
        return false;
    if (a.m_kind != kind::finite)
        return out = special(kind::nan), true;
    if (b.m_kind != kind::finite)
        return out = a, true;
    numeric q;
    div_trunc(a, b, 0, q);
    out = sub(a, mul(q, b));
    out.m_scale = std::max(a.m_scale, b.m_scale);
    out = make(out.m_neg, scale_up(out.m_mag, 0), out.m_scale);
    return true;
}

numeric numeric::rescale(int32_t scale, bool round) const
{
    if (!finite())
        return *this;
    const int32_t keep = std::max(scale, 0);
    if (scale >= m_scale)
        return make(m_neg, scale_up(m_mag, scale - m_scale), scale);
    // Drop m_scale - scale digits, rounding on the first of them.
    const int64_t drop = static_cast<int64_t>(m_scale) - scale;
    limbs mag = drop_digits(m_mag, drop);
    if (round && digit_at(m_mag, drop - 1) >= 5)
        mag = add_mag(mag, limbs{1});
    // A negative scale rounds left of the point: the dropped integer digits come back as zeros.
    if (scale < 0)
        mag = scale_up(mag, -scale);
    return make(m_neg, std::move(mag), keep);
}

// The scale held to NUMERIC_MAX_RESULT_SCALE either way, as Postgres' numeric_round and numeric_trunc hold it.
// numeric_round's bounds: one digit past the largest weight, and the largest display scale.
numeric numeric::round(int32_t scale) const { return rescale(std::clamp(scale, -max_weight_digits - 1, max_dscale), true); }

bool numeric::overflows() const
{
    if (!finite() || zero() || static_cast<int64_t>(m_mag.size()) * 9 - m_scale <= max_weight_digits)
        return false;
    return digits_of(m_mag) - m_scale > max_weight_digits;
}

numeric numeric::trunc(int32_t scale) const { return rescale(std::clamp(scale, -max_weight_digits - 1, max_dscale), false); }

numeric numeric::ceil() const
{
    if (!finite())
        return *this;
    numeric t = trunc(0);
    if (compare(t) > 0)
        t = add(t, from_int(1));
    return t;
}

numeric numeric::floor() const
{
    if (!finite())
        return *this;
    numeric t = trunc(0);
    if (compare(t) < 0)
        t = sub(t, from_int(1));
    return t;
}

bool numeric::apply_typmod(int precision, int scale, std::string& why)
{
    if (m_kind == kind::nan)
        return true;
    if (m_kind != kind::finite)
    {
        why = "A field with precision " + std::to_string(precision) + ", scale " + std::to_string(scale) +
              " cannot hold an infinite value.";
        return false;
    }
    numeric r = rescale(scale, true);
    const int maxdigits = precision - scale;
    if (!r.m_mag.empty())
    {
        const int ddigits = static_cast<int>(digits_of(r.m_mag)) - std::max(scale, 0);
        if (ddigits > maxdigits)
        {
            why = "A field with precision " + std::to_string(precision) + ", scale " + std::to_string(scale) +
                  " must round to an absolute value less than " +
                  (maxdigits == 0 ? std::string("1") : "10^" + std::to_string(maxdigits)) +
                  ".";
            return false;
        }
    }
    *this = r;
    return true;
}

numeric numeric::canonical() const
{
    if (!finite())
        return *this;
    const int64_t nd = digits_of(m_mag);
    int32_t s = m_scale;
    int64_t zeros = 0;
    while (s > 0 && nd - zeros > 1 && digit_at(m_mag, zeros) == 0)
    {
        ++zeros;
        --s;
    }
    if (nd == 0)
        s = 0;
    return make(m_neg, drop_digits(m_mag, zeros), s);
}

}   // namespace socketley::sql::db
