#include "rq_text.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>

#include "rq_query.h"

namespace socketley::search::rq
{

bool is_separator(unsigned char c)
{
    static const bool* t = [] {
        static bool m[256] = {};
        for (const char c : std::string_view(" \t\n\r\v\f,.<>{}[]\"':;!@#$%^&*()-+=~/|?`"))
            m[static_cast<unsigned char>(c)] = true;
        return m;
    }();
    return t[c];
}

namespace
{

// The CJK ideographs, their extensions and compatibility forms.
bool han(uint32_t cp)
{
    return (cp >= 0x3400 && cp <= 0x4DBF) || (cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0xF900 && cp <= 0xFAFF) ||
           (cp >= 0x20000 && cp <= 0x2EBEF) || (cp >= 0x30000 && cp <= 0x323AF);
}

// The code point at `i` and its length in bytes; a byte that starts none reads as itself.
uint32_t utf8_at(std::string_view s, size_t i, size_t& len)
{
    const auto b = [&](size_t k) { return static_cast<unsigned char>(s[k]); };
    const unsigned char c = b(i);
    len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 1;
    if (i + len > s.size())
        len = 1;
    if (len == 1)
        return c;
    uint32_t cp = c & (0x7F >> len);
    for (size_t k = 1; k < len; ++k)
    {
        if ((b(i + k) & 0xC0) != 0x80)
        {
            len = 1;
            return c;
        }
        cp = cp << 6 | (b(i + k) & 0x3F);
    }
    return cp;
}

}   // namespace

std::vector<std::string> han_pieces(std::string_view word)
{
    std::vector<std::string> out;
    std::string run;
    for (size_t i = 0, len = 0; i < word.size(); i += len)
    {
        const uint32_t cp = utf8_at(word, i, len);
        if (!han(cp))
        {
            run.append(word.substr(i, len));
            continue;
        }
        if (!run.empty())
            out.push_back(std::move(run));
        run.clear();
        out.emplace_back(word.substr(i, len));
    }
    if (!run.empty())
        out.push_back(std::move(run));
    return out;
}

void split_han(std::vector<token>& toks)
{
    std::vector<token> out;
    bool any = false;
    for (const token& t : toks)
    {
        std::vector<std::string> parts = t.number ? std::vector<std::string>{} : han_pieces(t.term);
        if (parts.size() <= 1)
        {
            out.push_back(t);
            continue;
        }
        any = true;
        for (std::string& p : parts)
        {
            token x = t;
            x.term = std::move(p);
            out.push_back(std::move(x));
        }
    }
    if (any)
        toks = std::move(out);
}

void tokenize(std::string_view text, std::vector<token>& out)
{
    size_t i = 0;
    const size_t n = text.size();
    std::string raw;
    while (i < n)
    {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c != '\\' && is_separator(c))
        {
            ++i;
            continue;
        }
        const size_t start = i;
        raw.clear();
        while (i < n)
        {
            const unsigned char x = static_cast<unsigned char>(text[i]);
            if (x == '\\')
            {
                if (i + 1 < n)
                {
                    raw += text[i + 1];
                    i += 2;
                }
                else
                    ++i;
                continue;
            }
            if (is_separator(x))
                break;
            raw += static_cast<char>(x);
            ++i;
        }
        if (raw.empty())
            continue;
        token t;
        t.term = fold(raw);
        t.start = static_cast<uint32_t>(start);
        t.len = static_cast<uint32_t>(i - start);
        out.push_back(std::move(t));
    }
}

void split_tags(std::string_view v, char sep, std::vector<std::string>& out)
{
    size_t at = 0;
    while (at <= v.size())
    {
        size_t e = v.find(sep, at);
        if (e == std::string_view::npos)
            e = v.size();
        std::string_view t = v.substr(at, e - at);
        while (!t.empty() && std::isspace(static_cast<unsigned char>(t.front())))
            t.remove_prefix(1);
        while (!t.empty() && std::isspace(static_cast<unsigned char>(t.back())))
            t.remove_suffix(1);
        out.emplace_back(t);
        if (e >= v.size())
            break;
        at = e + 1;
    }
    if (out.size() == 1 && out[0].empty() && v.empty())
        out.clear();
}

bool parse_lonlat(std::string_view s, double& lon, double& lat)
{
    size_t cut = s.find(',');
    if (cut == std::string_view::npos)
        cut = s.find(' ');
    if (cut == std::string_view::npos)
        return false;
    const std::string a(s.substr(0, cut)), b(s.substr(cut + 1));
    char* e1 = nullptr;
    char* e2 = nullptr;
    lon = std::strtod(a.c_str(), &e1);
    lat = std::strtod(b.c_str(), &e2);
    if (a.empty() || b.empty() || *e1 || *e2)
        return false;
    return lon >= -180 && lon <= 180 && lat >= -85.05112878 && lat <= 85.05112878;
}

double geo_distance(double lon1, double lat1, double lon2, double lat2)
{
    constexpr double r = 6372797.560856;
    constexpr double d2r = M_PI / 180.0;
    const double lat1r = lat1 * d2r, lat2r = lat2 * d2r;
    const double u = std::sin((lat2r - lat1r) / 2);
    const double v = std::sin((lon2 * d2r - lon1 * d2r) / 2);
    return 2.0 * r * std::asin(std::sqrt(u * u + std::cos(lat1r) * std::cos(lat2r) * v * v));
}

namespace
{

float half_to_float(uint16_t h)
{
    const uint32_t sign = (h >> 15) & 1, exp = (h >> 10) & 0x1f, mant = h & 0x3ff;
    float v;
    if (exp == 0)
        v = std::ldexp(static_cast<float>(mant), -24);
    else if (exp == 31)
        v = mant ? NAN : INFINITY;
    else
        v = std::ldexp(static_cast<float>(mant | 0x400), static_cast<int>(exp) - 25);
    return sign ? -v : v;
}

}   // namespace

void decode_vector(std::string_view blob, const vec_def& v, std::vector<float>& out)
{
    out.clear();
    const uint32_t eb = v.elem_bytes();
    const size_t n = eb ? blob.size() / eb : 0;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i)
    {
        const char* p = blob.data() + i * eb;
        if (v.type == "FLOAT64")
        {
            double d;
            std::memcpy(&d, p, 8);
            out.push_back(static_cast<float>(d));
        }
        else if (v.type == "FLOAT16")
        {
            uint16_t h;
            std::memcpy(&h, p, 2);
            out.push_back(half_to_float(h));
        }
        else if (v.type == "BFLOAT16")
        {
            uint16_t h;
            std::memcpy(&h, p, 2);
            const uint32_t u = static_cast<uint32_t>(h) << 16;
            float f;
            std::memcpy(&f, &u, 4);
            out.push_back(f);
        }
        else if (v.type == "INT8")
            out.push_back(static_cast<float>(static_cast<int8_t>(*p)));
        else if (v.type == "UINT8")
            out.push_back(static_cast<float>(static_cast<uint8_t>(*p)));
        else
        {
            float f;
            std::memcpy(&f, p, 4);
            out.push_back(f);
        }
    }
}

double vector_distance(const vec_def& v, const std::vector<float>& a, const std::vector<float>& b)
{
    const size_t n = std::min(a.size(), b.size());
    if (v.metric == "L2")
    {
        float s = 0;
        for (size_t i = 0; i < n; ++i)
        {
            const float d = a[i] - b[i];
            s += d * d;
        }
        return s;
    }
    if (v.metric == "IP")
    {
        float s = 0;
        for (size_t i = 0; i < n; ++i)
            s += a[i] * b[i];
        return 1.0f - s;
    }
    // COSINE: both normalized, then as IP; the squares are summed unrounded, as a fused multiply-add does.
    double sa = 0, sb = 0;
    for (size_t i = 0; i < n; ++i)
    {
        sa += static_cast<double>(a[i]) * a[i];
        sb += static_cast<double>(b[i]) * b[i];
    }
    const float na = std::sqrt(static_cast<float>(sa));
    const float nb = std::sqrt(static_cast<float>(sb));
    float s = 0;
    for (size_t i = 0; i < n; ++i)
        s += (na ? a[i] / na : 0.0f) * (nb ? b[i] / nb : 0.0f);
    return 1.0f - s;
}

int edit_distance(std::string_view a, std::string_view b)
{
    std::vector<int> prev(b.size() + 1), cur(b.size() + 1);
    for (size_t j = 0; j <= b.size(); ++j)
        prev[j] = static_cast<int>(j);
    for (size_t i = 1; i <= a.size(); ++i)
    {
        cur[0] = static_cast<int>(i);
        for (size_t j = 1; j <= b.size(); ++j)
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1)});
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

bool edit_distance_within(std::string_view a, std::string_view b, int d)
{
    const int diff = static_cast<int>(a.size()) - static_cast<int>(b.size());
    if (diff > d || -diff > d)
        return false;
    return edit_distance(a, b) <= d;
}

bool fuzzy_match(std::string_view query, std::string_view term, int d)
{
    const int diff = static_cast<int>(term.size()) - static_cast<int>(query.size());
    if (term.empty() || diff > d + 1 || -diff > d)
        return false;
    std::vector<int> prev(query.size() + 1), cur(query.size() + 1);
    for (size_t i = 0; i <= query.size(); ++i)
        prev[i] = static_cast<int>(i);
    for (size_t j = 1; j <= term.size(); ++j)
    {
        cur[0] = static_cast<int>(j);
        for (size_t i = 1; i <= query.size(); ++i)
            cur[i] = std::min({prev[i] + 1, cur[i - 1] + 1, prev[i - 1] + (query[i - 1] == term[j - 1] ? 0 : 1)});
        if (j == term.size())
            return cur.back() <= d || (prev.back() <= d && *std::min_element(cur.begin(), cur.end()) <= d);
        if (*std::min_element(cur.begin(), cur.end()) > d)
            return false;
        std::swap(prev, cur);
    }
    return false;
}

// ─── shapes ───────────────────────────────────────────────────────────────

namespace
{

struct pt
{
    double x, y;
};

struct shape
{
    bool point{false};
    std::vector<pt> ring;   // a polygon's outer ring, or the one point
};

bool read_wkt(std::string_view w, shape& s)
{
    std::string t;
    for (const char c : w)
        t += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    size_t i = 0;
    while (i < t.size() && t[i] == ' ')
        ++i;
    std::string_view v(t);
    v.remove_prefix(i);
    const auto nums = [&](std::string_view body, std::vector<pt>& out) {
        std::string b(body);
        for (char& c : b)
            if (c == ',' || c == '(' || c == ')')
                c = c == ',' ? ';' : ' ';
        size_t at = 0;
        while (at < b.size())
        {
            size_t e = b.find(';', at);
            if (e == std::string::npos)
                e = b.size();
            const std::string one = b.substr(at, e - at);
            char* p = nullptr;
            const double x = std::strtod(one.c_str(), &p);
            char* q = nullptr;
            const double y = std::strtod(p, &q);
            if (p == one.c_str() || q == p)
                return false;
            while (*q == ' ')
                ++q;
            if (*q)
                return false;
            out.push_back({x, y});
            at = e + 1;
        }
        return !out.empty();
    };
    if (v.starts_with("POINT"))
    {
        s.point = true;
        const size_t o = v.find('('), c = v.rfind(')');
        if (o == std::string_view::npos || c == std::string_view::npos || c < o)
            return false;
        return nums(v.substr(o + 1, c - o - 1), s.ring) && s.ring.size() == 1;
    }
    if (v.starts_with("POLYGON"))
    {
        const size_t o = v.find("(("), c = v.find(')');
        if (o == std::string_view::npos || c == std::string_view::npos || c < o)
            return false;
        if (!nums(v.substr(o + 2, c - o - 2), s.ring) || s.ring.size() < 4)
            return false;
        return s.ring.front().x == s.ring.back().x && s.ring.front().y == s.ring.back().y;
    }
    return false;
}

// Inside or on the boundary.
bool in_ring(const std::vector<pt>& r, pt p, bool& on_edge)
{
    on_edge = false;
    bool in = false;
    for (size_t i = 0, j = r.size() - 1; i < r.size(); j = i++)
    {
        const pt a = r[i], b = r[j];
        const double cross = (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x);
        if (std::fabs(cross) < 1e-12 && p.x >= std::min(a.x, b.x) && p.x <= std::max(a.x, b.x) &&
            p.y >= std::min(a.y, b.y) && p.y <= std::max(a.y, b.y))
            on_edge = true;
        if ((a.y > p.y) != (b.y > p.y) && p.x < (b.x - a.x) * (p.y - a.y) / (b.y - a.y) + a.x)
            in = !in;
    }
    return in || on_edge;
}

bool segs_cross(pt a, pt b, pt c, pt d)
{
    const auto orient = [](pt p, pt q, pt r) {
        const double v = (q.y - p.y) * (r.x - q.x) - (q.x - p.x) * (r.y - q.y);
        return std::fabs(v) < 1e-12 ? 0 : (v > 0 ? 1 : 2);
    };
    const auto on = [](pt p, pt q, pt r) {
        return q.x <= std::max(p.x, r.x) && q.x >= std::min(p.x, r.x) && q.y <= std::max(p.y, r.y) &&
               q.y >= std::min(p.y, r.y);
    };
    const int o1 = orient(a, b, c), o2 = orient(a, b, d), o3 = orient(c, d, a), o4 = orient(c, d, b);
    if (o1 != o2 && o3 != o4)
        return true;
    return (o1 == 0 && on(a, c, b)) || (o2 == 0 && on(a, d, b)) || (o3 == 0 && on(c, a, d)) || (o4 == 0 && on(c, b, d));
}

bool intersects(const shape& a, const shape& b)
{
    bool e = false;
    if (a.point && b.point)
        return a.ring[0].x == b.ring[0].x && a.ring[0].y == b.ring[0].y;
    if (a.point)
        return in_ring(b.ring, a.ring[0], e);
    if (b.point)
        return in_ring(a.ring, b.ring[0], e);
    for (size_t i = 0; i + 1 < a.ring.size(); ++i)
        for (size_t j = 0; j + 1 < b.ring.size(); ++j)
            if (segs_cross(a.ring[i], a.ring[i + 1], b.ring[j], b.ring[j + 1]))
                return true;
    return in_ring(b.ring, a.ring[0], e) || in_ring(a.ring, b.ring[0], e);
}

// Whether `inner` lies within `outer`.
bool within(const shape& inner, const shape& outer)
{
    bool e = false;
    if (outer.point)
        return inner.point && inner.ring[0].x == outer.ring[0].x && inner.ring[0].y == outer.ring[0].y;
    for (const pt& p : inner.ring)
        if (!in_ring(outer.ring, p, e))
            return false;
    if (inner.point)
        return !e;
    return true;
}

}   // namespace

bool shape_valid(std::string_view wkt)
{
    shape s;
    return read_wkt(wkt, s);
}

bool shape_relates(std::string_view doc_wkt, std::string_view query_wkt, int op, bool)
{
    shape d, q;
    if (!read_wkt(doc_wkt, d) || !read_wkt(query_wkt, q))
        return false;
    switch (op)
    {
        case 1: return within(q, d);
        case 2: return within(d, q);
        case 3: return !intersects(d, q);
        default: return intersects(d, q);
    }
}

}   // namespace socketley::search::rq
