#pragma once
// A JSON string, written: the quote, the backslash and every byte below 0x20 escaped -- \n, \r and \t by name, the
// rest as \u00xx -- and every other byte as it is, so whatever is handed in comes out a valid string of the same bytes.
#include <cstddef>
#include <string>
#include <string_view>

#if defined(__SSE2__)
#include <emmintrin.h>
#endif

namespace socketley::json
{

#if defined(__SSE2__)
// The scan sixteen bytes a test, out of line and entered only with sixteen or more: inlined where a short literal is
// escaped, GCC 16 read its loads as past that literal (-Warray-bounds), though the loop's bound keeps them inside.
[[gnu::noipa]] inline size_t first_to_escape_wide(const char* p, size_t n)
{
    size_t i = 0;
    const __m128i quote = _mm_set1_epi8('"');
    const __m128i bslash = _mm_set1_epi8('\\');
    const __m128i ctl = _mm_set1_epi8(0x1f);
    for (; i + 16 <= n; i += 16)
    {
        const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
        // Unsigned x <= 0x1f is max(x, 0x1f) == 0x1f.
        const __m128i hit = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(x, quote), _mm_cmpeq_epi8(x, bslash)),
                                         _mm_cmpeq_epi8(_mm_max_epu8(x, ctl), ctl));
        if (const unsigned m = static_cast<unsigned>(_mm_movemask_epi8(hit)))
            return i + static_cast<size_t>(__builtin_ctz(m));
    }
    for (; i < n; ++i)
    {
        const auto u = static_cast<unsigned char>(p[i]);
        if (u < 0x20 || u == '"' || u == '\\')
            return i;
    }
    return n;
}
#endif

// Where in [p, p + n) the first byte JSON needs escaped is -- a quote, a backslash or one below 0x20 -- or n.
inline size_t first_to_escape(const char* p, size_t n)
{
#if defined(__SSE2__)
    if (n >= 16)
        return first_to_escape_wide(p, n);
#endif
    for (size_t i = 0; i < n; ++i)
    {
        const auto u = static_cast<unsigned char>(p[i]);
        if (u < 0x20 || u == '"' || u == '\\')
            return i;
    }
    return n;
}

// The string's body, without its quotes, appended to `out`.
inline void escape_into(std::string& out, std::string_view s)
{
    static constexpr char hex[] = "0123456789abcdef";
    size_t from = 0;
    for (;;)
    {
        const size_t i = from + first_to_escape(s.data() + from, s.size() - from);
        // The run before it as it is, then the byte escaped.
        out.append(s.data() + from, i - from);
        if (i == s.size())
            return;
        from = i + 1;
        const auto u = static_cast<unsigned char>(s[i]);
        if (u == '"' || u == '\\')
        {
            out += '\\';
            out += static_cast<char>(u);
        }
        else if (u == '\n')
            out += "\\n";
        else if (u == '\t')
            out += "\\t";
        else if (u == '\r')
            out += "\\r";
        else
        {
            const char esc[] = {'\\', 'u', '0', '0', hex[u >> 4], hex[u & 15]};
            out.append(esc, sizeof esc);
        }
    }
}

inline std::string escape(std::string_view s)
{
    std::string out;
    out.reserve(s.size() + 2);
    escape_into(out, s);
    return out;
}

// The string between its quotes, appended to `out`.
inline void quote_into(std::string& out, std::string_view s)
{
    out.reserve(out.size() + s.size() + 2);
    out += '"';
    escape_into(out, s);
    out += '"';
}

inline std::string quote(std::string_view s)
{
    std::string out;
    quote_into(out, s);
    return out;
}

// The length of the well-formed UTF-8 sequence at `p` (shortest form, no surrogate, at most U+10FFFF), 0 for none.
inline size_t utf8_sequence(std::string_view s, size_t p)
{
    const auto b = [&](size_t i) { return static_cast<unsigned char>(s[i]); };
    const unsigned char c = b(p);
    const size_t left = s.size() - p;
    const auto cont = [&](size_t i) { return (b(i) & 0xC0) == 0x80; };
    if (c >= 0xC2 && c <= 0xDF)
        return left >= 2 && cont(p + 1) ? 2 : 0;
    if (c >= 0xE0 && c <= 0xEF)
    {
        if (left < 3 || !cont(p + 1) || !cont(p + 2))
            return 0;
        if ((c == 0xE0 && b(p + 1) < 0xA0) || (c == 0xED && b(p + 1) >= 0xA0))
            return 0;
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4)
    {
        if (left < 4 || !cont(p + 1) || !cont(p + 2) || !cont(p + 3))
            return 0;
        if ((c == 0xF0 && b(p + 1) < 0x90) || (c == 0xF4 && b(p + 1) >= 0x90))
            return 0;
        return 4;
    }
    return 0;
}

// The text a reader takes back from quote_bytes_into(s): well-formed UTF-8 as it is, any other byte as its code point.
inline std::string bytes_as_read(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();)
    {
        const auto u = static_cast<unsigned char>(s[i]);
        const size_t n = u >= 0x80 ? utf8_sequence(s, i) : 1;
        if (n)
        {
            out.append(s.data() + i, n);
            i += n;
            continue;
        }
        out += static_cast<char>(0xc0 | (u >> 6));
        out += static_cast<char>(0x80 | (u & 0x3f));
        ++i;
    }
    return out;
}

// Any bytes as a valid JSON string between quotes: well-formed UTF-8 as it is, each byte of anything else as the code
// point of its value (Latin-1's reading), so a strict reader always takes the line back.
inline void quote_bytes_into(std::string& out, std::string_view s)
{
    static constexpr char hex[] = "0123456789abcdef";
    out += '"';
    size_t from = 0, i = 0;
    while (i < s.size())
    {
        const auto u = static_cast<unsigned char>(s[i]);
        if (u >= 0x20 && u < 0x80 && u != '"' && u != '\\')
        {
            ++i;
            continue;
        }
        if (u >= 0x80)
        {
            if (const size_t n = utf8_sequence(s, i))
            {
                i += n;
                continue;
            }
            out.append(s.data() + from, i - from);
            const char esc[] = {'\\', 'u', '0', '0', hex[u >> 4], hex[u & 15]};
            out.append(esc, sizeof esc);
            from = ++i;
            continue;
        }
        out.append(s.data() + from, i - from);
        escape_into(out, s.substr(i, 1));
        from = ++i;
    }
    out.append(s.data() + from, s.size() - from);
    out += '"';
}

}   // namespace socketley::json
