#pragma once
// Typesense's filter_by read into Meilisearch's filter language, which the search library parses.
#include <string>
#include <string_view>

namespace socketley::search
{

// `in` as a Meilisearch filter appended to `out`, whole -- its parentheses balanced, its names plain, its values
// quoted -- so it may be joined to another with AND; false with Typesense's message in `why` where it is not one.
bool ts_filter(std::string_view in, std::string& out, std::string& why);

}   // namespace socketley::search
