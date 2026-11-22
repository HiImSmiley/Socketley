#pragma once
// Text cut where Unicode cuts it: the word boundaries of UAX #29, each code point's word break property, script and
// East Asian width, from the tables scripts/gen_unicode.py --segment makes.  The tokenizer reads words off these
// boundaries; nothing here decides what a word means for a search.
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace socketley::search::segment
{

// The Word_Break property values, in the generator's order.
enum class word_break : uint8_t
{
    other,
    cr,
    lf,
    newline,
    extend,
    zwj,
    regional_indicator,
    format,
    katakana,
    hebrew_letter,
    aletter,
    single_quote,
    double_quote,
    midnumlet,
    midletter,
    midnum,
    numeric,
    extendnumlet,
    wsegspace,
};

word_break word_break_of(uint32_t cp);
bool extended_pictographic(uint32_t cp);
// The script of `cp`, an index into script_name(); 0 is Unknown.
uint8_t script_of(uint32_t cp);
const char* script_name(uint8_t script);
// Whether `cp` is East Asian Wide or Fullwidth.
bool wide(uint32_t cp);
// The Unicode version the tables are of.
const char* version();

// The word boundaries of UTF-8 text as UAX #29 places them: the byte offset of each, 0 and the text's size among
// them, ascending.  An invalid byte is a code point of its own (U+FFFD's properties).
void word_boundaries(std::string_view text, std::vector<size_t>& out);

}   // namespace socketley::search::segment
