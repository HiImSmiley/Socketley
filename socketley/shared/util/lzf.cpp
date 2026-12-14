#include "lzf.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace socketley::lzf
{

size_t decompress(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_cap)
{
    const uint8_t* ip = in;
    const uint8_t* const ie = in + in_len;
    size_t o = 0;
    while (ip < ie)
    {
        const unsigned ctrl = *ip++;
        if (ctrl < 32)
        {
            const size_t run = ctrl + 1;
            if (static_cast<size_t>(ie - ip) < run || out_cap - o < run) return 0;
            std::memcpy(out + o, ip, run);
            ip += run;
            o += run;
            continue;
        }
        size_t len = ctrl >> 5;
        if (len == 7)
        {
            if (ip >= ie) return 0;
            len += *ip++;
        }
        if (ip >= ie) return 0;
        const size_t back = ((static_cast<size_t>(ctrl & 0x1f) << 8) | *ip++) + 1;
        len += 2;
        if (back > o || out_cap - o < len) return 0;
        // Byte by byte, because a reference may overlap the bytes it is producing.
        for (size_t i = 0; i < len; ++i, ++o) out[o] = out[o - back];
    }
    return o;
}

size_t compress(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_cap)
{
    constexpr size_t max_back = 8192, max_len = 264, max_run = 32;
    constexpr unsigned bits = 14;
    std::vector<uint32_t> last(size_t{1} << bits, UINT32_MAX);
    size_t o = 0, lit_start = 0, i = 0;
    const auto hash = [&](size_t p) {
        const uint32_t v = static_cast<uint32_t>(in[p]) << 16 | static_cast<uint32_t>(in[p + 1]) << 8 | in[p + 2];
        return (v * 2654435761u) >> (32 - bits);
    };
    // The literals since `lit_start`, in runs of at most 32.
    const auto flush = [&](size_t upto) {
        while (lit_start < upto)
        {
            const size_t run = std::min(max_run, upto - lit_start);
            if (out_cap - o < run + 1) return false;
            out[o++] = static_cast<uint8_t>(run - 1);
            std::memcpy(out + o, in + lit_start, run);
            o += run;
            lit_start += run;
        }
        return true;
    };
    while (i + 2 < in_len)
    {
        const uint32_t h = hash(i);
        const uint32_t cand = last[h];
        last[h] = static_cast<uint32_t>(i);
        if (cand == UINT32_MAX || i - cand > max_back || std::memcmp(in + cand, in + i, 3) != 0)
        {
            ++i;
            continue;
        }
        size_t len = 3;
        const size_t room = std::min(max_len, in_len - i);
        while (len < room && in[cand + len] == in[i + len]) ++len;
        if (!flush(i)) return 0;
        const size_t back = i - cand - 1, l = len - 2;
        if (out_cap - o < (l >= 7 ? 3 : 2)) return 0;
        if (l < 7)
            out[o++] = static_cast<uint8_t>(l << 5 | back >> 8);
        else
        {
            out[o++] = static_cast<uint8_t>(7 << 5 | back >> 8);
            out[o++] = static_cast<uint8_t>(l - 7);
        }
        out[o++] = static_cast<uint8_t>(back & 0xff);
        // The positions the match covered are remembered too, so a later repeat finds the nearest copy.
        for (size_t k = i + 1; k < i + len && k + 2 < in_len; ++k) last[hash(k)] = static_cast<uint32_t>(k);
        i += len;
        lit_start = i;
    }
    if (!flush(in_len)) return 0;
    return o;
}

}   // namespace socketley::lzf
