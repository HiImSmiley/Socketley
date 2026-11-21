#pragma once
// What marks a request channel payload as a call of socketley.search on a search runtime, a JSON object after it:
// {"method":..,"path":..[,"body":"<the request body as text>"][,"wait":true]}, answered {"status":..,"body":..} as
// the Meilisearch API answers the same request.
#include <string_view>

namespace socketley::search
{

inline constexpr std::string_view call_marker = "\x02skl-search\n";

}   // namespace socketley::search
