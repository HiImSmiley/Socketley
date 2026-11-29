#pragma once
// The Elasticsearch subset (plan 7.2): its Query DSL, aggregations and sort read into the library's forms against
// one view, and the names and ids an ES client uses mapped onto the runtime's indexes.
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/json/json_doc.h"
#include "../../shared/search/aggs.h"
#include "../../shared/search/index.h"
#include "../../shared/search/query.h"

namespace socketley::search
{

class stemmer;

// ES's error: its type and reason, and the status it answers with.
struct es_error
{
    int status{400};
    std::string type{"parsing_exception"};
    std::string reason;
    std::string json() const;
};

// What an index's Elasticsearch analysis comes to on the index's own switches, which cut every field alike: its stop
// words, its synonyms, its stemmer (a stemming role, stem.h), compounds split, German's umlauts written out read as
// the umlauts, and each word's grams indexed beside it.
struct es_cutting
{
    std::vector<std::string> stop_words;
    std::map<std::string, std::vector<std::string>> synonyms;
    std::string stem;
    bool decompound{false}, german_normalization{false};
    std::vector<std::string> decompound_words;
    // The dictionary_decompounder's bounds as it names them; empty where it gives none.
    std::map<std::string, std::string> decompound_bounds;
    uint32_t edge_min{0}, edge_max{0}, gram_min{0}, gram_max{0};
    bool operator==(const es_cutting&) const = default;
};

// What a query is read against: the partition's view, the index's mapping (field -> ES type), the time `now` means.
struct es_context
{
    const view* v{nullptr};
    std::map<std::string, std::string> types;
    int64_t now_ms{0};
    // How deep es_query is in the query it reads.
    mutable int depth{0};
    // The index's stemmer, made the first time a query word is stemmed.
    mutable std::shared_ptr<stemmer> stems;
};

// One action of an ES _bulk body: its verb, its index (the URL's where it names none), its id, its metadata, and its
// source line (none for a delete).
struct es_bulk_line
{
    std::string op, index, id;
    json::jvalue meta;
    std::string_view source;
};
// The action and source lines of a _bulk body in order, all read before any is applied, as ES reads them; false with
// ES's error where an action line is malformed or names no action ES has.
bool es_bulk_lines(std::string_view body, const std::string& default_index, std::vector<es_bulk_line>& out, es_error& err);

// A document's `_id` as the index keeps it: as given where it is a key Meilisearch takes and does not begin with
// `__`, else `__` and its bytes in hex, so every ES id has one key and back.
std::string es_key(std::string_view id);
std::string es_id(std::string_view key);
// Whether `name` is an index name ES takes that is none of Meilisearch's paths (plan 7.5); `why` says what is wrong.
bool es_index_name(std::string_view name, std::string& why);

// The field a query names as the index holds it: `x.keyword` is `x` where no `x.keyword` was written.
std::string es_field(const es_context& c, std::string_view name);

bool es_query(const json::jvalue& q, const es_context& c, query_node& out, es_error& err);
bool es_aggs(const json::jvalue& aggs, const es_context& c, std::vector<agg_request>& out, es_error& err, int depth = 0);

// A sort key: a field (or `_score`, `_doc`), its order, where documents without it go, and how a multi-valued
// field is read.
struct es_sort
{
    std::string field;
    bool desc{false};
    bool missing_first{false};
    std::string mode;
    // _geo_distance: the point the documents' geo_point is measured from, and metres to the unit asked for.
    bool geo{false};
    double lat{0}, lng{0}, unit_m{1};
};
bool es_sorts(const json::jvalue& s, std::vector<es_sort>& out, es_error& err);

// Lucene's query syntax (query_string; `simple` for simple_query_string) read into a query.
bool es_query_string(std::string_view text, const std::vector<std::pair<std::string, double>>& fields,
                     bool default_and, bool simple, const es_context& c, query_node& out, es_error& err);

}   // namespace socketley::search
