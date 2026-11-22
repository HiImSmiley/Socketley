#pragma once
// The language a text is written in, for the filters that depend on one (stemmers, stop words, elision): the script
// names it where only one language here is written in it (Hangul, kana, Han, Hebrew, Greek, Arabic, Devanagari,
// Thai); among the Latin and Cyrillic ones its word trigrams are ranked against each language's profile (Cavnar and
// Trenkle's out-of-place distance) and the nearest taken.
#include <string>
#include <string_view>

namespace socketley::search
{

// An ISO 639-3 code, or empty where the text is too short or in a script no language here is known by.
std::string detect_language(std::string_view text);

}   // namespace socketley::search
