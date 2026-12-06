#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#if defined(__SSE2__) && !defined(__SANITIZE_ADDRESS__)
#include <emmintrin.h>
#define SOCKETLEY_SUBSTR_SSE2 1
#endif

namespace socketley
{

// A needle searched for in many short haystacks: 16 places at once by its first and last byte, the rest compared only
// where both match, so a haystack of a few dozen bytes costs a handful of instructions and no call.
class substr_finder
{
public:
    explicit substr_finder(std::string_view needle) : m_needle(needle)
    {
#ifdef SOCKETLEY_SUBSTR_SSE2
        if (!m_needle.empty())
        {
            m_first = _mm_set1_epi8(m_needle.front());
            m_last = _mm_set1_epi8(m_needle.back());
        }
#endif
    }

    bool in(std::string_view hay) const
    {
        const size_t m = m_needle.size(), h = hay.size();
        if (m == 0)
            return true;
        if (h < m)
            return false;
#ifdef SOCKETLEY_SUBSTR_SSE2
        const size_t starts = h - m + 1;
        const char* p = hay.data();
        size_t i = 0;
        for (; i + 16 <= starts; i += 16)
            if (hit(p + i, 0xffff))
                return true;
        if (i == starts)
            return false;
        // The last places: a load of 16 bytes that stays inside the 4 KiB page of the haystack's last byte cannot
        // fault, so the bytes past the haystack are read and masked off.
        const uintptr_t end = reinterpret_cast<uintptr_t>(p + h - 1);
        const uintptr_t last_load = reinterpret_cast<uintptr_t>(p + i + m - 1) + 15;
        if ((last_load >> 12) == (end >> 12))
            return hit(p + i, (1u << (starts - i)) - 1);
        return hay.substr(i).find(m_needle) != std::string_view::npos;
#else
        return hay.find(m_needle) != std::string_view::npos;
#endif
    }

    std::string_view needle() const { return m_needle; }

private:
#ifdef SOCKETLEY_SUBSTR_SSE2
    bool hit(const char* at, uint32_t valid) const
    {
        const __m128i f = _mm_cmpeq_epi8(m_first, _mm_loadu_si128(reinterpret_cast<const __m128i*>(at)));
        const __m128i l =
            _mm_cmpeq_epi8(m_last, _mm_loadu_si128(reinterpret_cast<const __m128i*>(at + m_needle.size() - 1)));
        uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(_mm_and_si128(f, l))) & valid;
        const size_t mid = m_needle.size() < 3 ? 0 : m_needle.size() - 2;
        while (mask)
        {
            const unsigned b = static_cast<unsigned>(__builtin_ctz(mask));
            if (!mid || std::memcmp(at + b + 1, m_needle.data() + 1, mid) == 0)
                return true;
            mask &= mask - 1;
        }
        return false;
    }

    __m128i m_first{}, m_last{};
#endif
    std::string m_needle;
};

}
