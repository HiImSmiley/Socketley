#include "unicode_segment.h"

#include <algorithm>
#include <iterator>

#include "../util/unicode.h"

namespace socketley::search::segment
{

namespace
{

#include "segment_tables.inc"

uint8_t lookup(const prop_range* first, const prop_range* last, uint32_t cp)
{
    const auto it = std::upper_bound(first, last, cp, [](uint32_t c, const prop_range& r) { return c < r.first; });
    if (it == first)
        return 0;
    const prop_range& r = *(it - 1);
    return cp <= r.last ? r.value : 0;
}

using wb = word_break;

bool ignorable(wb p)
{
    return p == wb::extend || p == wb::format || p == wb::zwj;
}

bool ahletter(wb p)
{
    return p == wb::aletter || p == wb::hebrew_letter;
}

bool midnumletq(wb p)
{
    return p == wb::midnumlet || p == wb::single_quote;
}

bool line_end(wb p)
{
    return p == wb::cr || p == wb::lf || p == wb::newline;
}

}   // namespace

word_break word_break_of(uint32_t cp)
{
    if (cp < 0x80)
    {
        if ((cp | 32) >= 'a' && (cp | 32) <= 'z')
            return wb::aletter;
        if (cp >= '0' && cp <= '9')
            return wb::numeric;
    }
    return static_cast<wb>(lookup(std::begin(word_break_ranges), std::end(word_break_ranges), cp));
}

bool extended_pictographic(uint32_t cp)
{
    return cp >= 0xA9 && lookup(std::begin(pictographic_ranges), std::end(pictographic_ranges), cp) != 0;
}

uint8_t script_of(uint32_t cp)
{
    return lookup(std::begin(script_ranges), std::end(script_ranges), cp);
}

const char* script_name(uint8_t script)
{
    return script < std::size(script_names) ? script_names[script] : "Unknown";
}

bool wide(uint32_t cp)
{
    return cp >= 0x1100 && lookup(std::begin(wide_ranges), std::end(wide_ranges), cp) != 0;
}

const char* version()
{
    return segment_unicode;
}

void word_boundaries(std::string_view text, std::vector<size_t>& out)
{
    out.clear();
    out.push_back(0);
    if (text.empty())
        return;
    // Each code point's start and property; an invalid byte one code point of U+FFFD.
    std::vector<size_t> at;
    std::vector<wb> prop;
    std::vector<bool> pict;
    at.reserve(text.size() + 1);
    prop.reserve(text.size());
    for (size_t i = 0; i < text.size();)
    {
        at.push_back(i);
        const size_t before = i;
        uint32_t cp = unicode::decode(text, i);
        if (cp == unicode::invalid)
        {
            cp = 0xFFFD;
            i = before + 1;
        }
        prop.push_back(word_break_of(cp));
        pict.push_back(extended_pictographic(cp));
    }
    const size_t n = prop.size();
    at.push_back(text.size());
    // The code point that stands for the run ending at `j` once WB4 folds Extend, Format and ZWJ into what precedes
    // them -- never into the start of the text nor into a line end.
    const auto left_of = [&](size_t j) {
        while (j > 0 && ignorable(prop[j]) && !line_end(prop[j - 1]))
            --j;
        return j;
    };
    const auto right_of = [&](size_t j) {
        while (j < n && ignorable(prop[j]))
            ++j;
        return j;
    };
    for (size_t i = 1; i < n; ++i)
    {
        const wb a = prop[i - 1], b = prop[i];
        bool cut = true;
        if (a == wb::cr && b == wb::lf)
            cut = false;                                               // WB3
        else if (line_end(a) || line_end(b))
            cut = true;                                                // WB3a, WB3b
        else if (a == wb::zwj && pict[i])
            cut = false;                                               // WB3c
        else if (a == wb::wsegspace && b == wb::wsegspace)
            cut = false;                                               // WB3d
        else if (ignorable(b))
            cut = false;                                               // WB4
        else
        {
            const size_t l = left_of(i - 1);
            const wb left = prop[l];
            const size_t r2 = right_of(i + 1);
            const wb right2 = r2 < n ? prop[r2] : wb::other;
            const bool has_r2 = r2 < n;
            const size_t l2i = l > 0 ? left_of(l - 1) : SIZE_MAX;
            const wb left2 = l2i != SIZE_MAX ? prop[l2i] : wb::other;
            const bool has_l2 = l2i != SIZE_MAX;
            if (ahletter(left) && ahletter(b))
                cut = false;                                           // WB5
            else if (ahletter(left) && (b == wb::midletter || midnumletq(b)) && has_r2 && ahletter(right2))
                cut = false;                                           // WB6
            else if (has_l2 && ahletter(left2) && (left == wb::midletter || midnumletq(left)) && ahletter(b))
                cut = false;                                           // WB7
            else if (left == wb::hebrew_letter && b == wb::single_quote)
                cut = false;                                           // WB7a
            else if (left == wb::hebrew_letter && b == wb::double_quote && has_r2 && right2 == wb::hebrew_letter)
                cut = false;                                           // WB7b
            else if (has_l2 && left2 == wb::hebrew_letter && left == wb::double_quote && b == wb::hebrew_letter)
                cut = false;                                           // WB7c
            else if (left == wb::numeric && b == wb::numeric)
                cut = false;                                           // WB8
            else if (ahletter(left) && b == wb::numeric)
                cut = false;                                           // WB9
            else if (left == wb::numeric && ahletter(b))
                cut = false;                                           // WB10
            else if (has_l2 && left2 == wb::numeric && (left == wb::midnum || midnumletq(left)) && b == wb::numeric)
                cut = false;                                           // WB11
            else if (left == wb::numeric && (b == wb::midnum || midnumletq(b)) && has_r2 && right2 == wb::numeric)
                cut = false;                                           // WB12
            else if (left == wb::katakana && b == wb::katakana)
                cut = false;                                           // WB13
            else if ((ahletter(left) || left == wb::numeric || left == wb::katakana || left == wb::extendnumlet) &&
                     b == wb::extendnumlet)
                cut = false;                                           // WB13a
            else if (left == wb::extendnumlet && (ahletter(b) || b == wb::numeric || b == wb::katakana))
                cut = false;                                           // WB13b
            else if (left == wb::regional_indicator && b == wb::regional_indicator)
            {
                // WB15, WB16: regional indicators pair from the left, ignorables between them passed over.
                size_t count = 0;
                for (size_t j = l + 1; j-- > 0;)
                {
                    if (ignorable(prop[j]))
                        continue;
                    if (prop[j] != wb::regional_indicator)
                        break;
                    ++count;
                }
                cut = count % 2 == 0;
            }
        }
        if (cut)
            out.push_back(at[i]);
    }
    out.push_back(text.size());
}

}   // namespace socketley::search::segment
