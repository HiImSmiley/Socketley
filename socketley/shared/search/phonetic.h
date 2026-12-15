#pragma once
// Double Metaphone, the phonetic code a PHONETIC dm:* field of the Redis Query Engine indexes beside each word.

#include <string>
#include <string_view>

namespace socketley::search::rq
{

// The primary Double Metaphone code of a word (at most four letters, empty when none of its letters sounds); only
// ASCII letters are read, so another byte is passed over as silent.
std::string metaphone_primary(std::string_view word);

}   // namespace socketley::search::rq
