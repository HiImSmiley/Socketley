#pragma once
// Aggregations as Elasticsearch answers them, over the documents a query matched in one view or several partitions:
// terms, filter, filters, range, date_range, histogram, date_histogram, min, max, avg, sum, value_count, stats,
// cardinality, missing, global and top_hits, nested in each other.  They read the facet values the segments keep;
// the answer is the JSON of the `aggregations` object.  `cardinality` is exact (the distinct values are counted from
// the facets, which costs no more than an estimate would).
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "bitmap.h"
#include "dates.h"
#include "filter.h"
#include "index.h"

namespace socketley::search
{

struct agg_request
{
    enum class kind : uint8_t
    {
        terms, filter, filters, range, date_range, histogram, date_histogram,
        min, max, avg, sum, value_count, stats, cardinality, missing, global, top_hits,
    };
    std::string name;
    kind k{kind::terms};
    std::string field;

    // terms: the `size` most frequent (or by key), those under min_doc_count left out; `missing` the value documents
    // without the field are counted under; include/exclude as lists of values.
    size_t size{10};
    bool order_by_key{false};
    bool order_desc{true};
    uint64_t min_doc_count{1};
    std::optional<std::string> missing;
    std::vector<std::string> include, exclude;

    // filter and filters (each named; anonymous ones keep their order and answer an array)
    filter_node filter;
    std::vector<std::pair<std::string, filter_node>> named;
    bool keyed{false};
    bool anonymous{false};

    // range and date_range: bounds as numbers (dates in milliseconds), `from` taken, `to` not
    struct bound
    {
        std::optional<std::string> key;
        std::optional<double> from, to;
    };
    std::vector<bound> ranges;

    // histogram and date_histogram
    double interval{0}, offset{0};
    std::optional<double> ext_min, ext_max;
    date_unit calendar{date_unit::none};
    int64_t fixed_ms{0};
    int tz_minutes{0};

    // top_hits: what the owner renders for the bucket's documents
    size_t top_size{3}, top_from{0};
    std::string top_spec;

    std::vector<agg_request> subs;
};

// One partition's view and the documents of it the query matched.
struct agg_part
{
    const view* v;
    bitmap docs;
};

// The hits of a top_hits bucket as JSON (`{"total":...,"max_score":...,"hits":[...]}`), the owner's to render.
using top_hits_fn = std::function<std::string(const std::vector<agg_part>& parts, const agg_request& r)>;

// `"name":{...}` for each request, comma-separated, as the inside of ES's `aggregations` object; `too_many` is set to
// the buckets made where the request passed 65,536 of them (ES's search.max_buckets), its answer then unusable.
std::string run_aggs(const std::vector<agg_part>& parts, const std::vector<agg_part>& all_docs,
                     const std::vector<agg_request>& reqs, const top_hits_fn& top_hits, size_t* too_many = nullptr);

// A double as Java writes one (12.0, 1.5, 1.0E21), which ES's answers show.
std::string java_double(double d);

}   // namespace socketley::search
