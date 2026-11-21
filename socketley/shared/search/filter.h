#pragma once
// Meilisearch's filter language read into a tree: comparisons, ranges, IN, EXISTS, IS NULL/EMPTY, CONTAINS,
// STARTS WITH, the geo rules, and NOT before AND before OR. An error says what was wrong and where, as Meilisearch
// words it, the span counted in characters from 1.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

struct filter_node
{
    enum class kind : uint8_t
    {
        all_of, any_of, negate,
        equal, not_equal, greater, greater_eq, less, less_eq, range, in,
        exists, is_null, is_empty, contains, starts_with,
        geo_radius, geo_box, geo_polygon,
    };
    kind k{kind::all_of};
    std::vector<filter_node> kids;
    std::string field;
    uint32_t field_from{0}, field_to{0};   // its span in the filter, characters from 1
    std::vector<std::string> values;       // the compared value(s), unquoted; a range's two bounds
    std::vector<double> geo;                // radius: lat, lng, metres; box: lat, lng, lat, lng; polygon: lat, lng...
};

struct filter_error
{
    std::string message;   // what Meilisearch says, its span and the filter included
};

// One filter expression; false with `err` set where it is not one.
bool parse_filter(std::string_view text, filter_node& out, filter_error& err);

// Every field a filter names, with its span, to check against the filterable attributes.
void filter_fields(const filter_node& f, std::vector<const filter_node*>& out);

}   // namespace socketley::search
