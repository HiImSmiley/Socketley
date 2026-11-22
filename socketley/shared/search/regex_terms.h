#pragma once
// Patterns over what an index holds: a wildcard read as a regular expression, the literal every match starts with
// (which narrows a sorted term list or an fst to a range), the trigrams every match must hold (which a trigram index
// narrows the candidates by before the pattern runs), and the terms of a dictionary a pattern matches, within a budget
// so a costly pattern stops rather than walk every term.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../util/regex.h"

namespace socketley::search
{

// `*` any run, `?` one character, `\` the next one as itself; the rest literal.
std::string wildcard_to_regex(std::string_view wildcard);
// The literal every match of an anchored pattern begins with; empty where it may begin with anything.
std::string literal_prefix(const regex& r);
// The trigrams (ASCII letters in lower case where the pattern folds) every text the pattern matches holds; empty
// where nothing is known, any text may match.
std::vector<std::string> required_trigrams(const regex& r);
// The indexes of the terms of `terms` (ascending) the pattern matches whole, at most `limit`; false where `budget`
// (bytes of terms read times the program's size) ran out first, `out` holding what was found by then.
bool matching_terms(const regex& r, const std::vector<std::string>& terms, size_t limit, uint64_t budget,
                    std::vector<size_t>& out);

}   // namespace socketley::search
