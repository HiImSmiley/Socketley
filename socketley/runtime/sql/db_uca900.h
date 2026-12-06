#pragma once
// MySQL's utf8mb4_0900_ai_ci (plan sqldb_P61 P2 MySQL): the primary weights of UCA 9.0.0's DUCET, implicit weights for
// the code points it does not list, Hangul syllables through their jamo, and its contractions; accents and case
// weigh nothing at this level, and trailing spaces count (NO PAD).
#include <string>
#include <string_view>

namespace socketley::sql::db
{

// The weights of `s` appended to `out`, two bytes each, big-endian: WEIGHT_STRING's bytes, equal for equal strings.
void uca900_key(std::string_view s, std::string& out);
// -1, 0, 1 as the weights of `a` and `b` compare.
int uca900_compare(std::string_view a, std::string_view b);
// A string above every one whose weights begin with those of `prefix` and below the next weight's; false where none is
// cheap to find (a last character of several weights or one that joins what is before it).
bool uca900_upper(std::string_view prefix, std::string& out);

}   // namespace socketley::sql::db
