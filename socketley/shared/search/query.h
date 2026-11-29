#pragma once
// A scored query over a view, the form Elasticsearch's Query DSL (and later Typesense's and LogQL's) is read into:
// words searched in fields and scored by BM25 per field as Lucene scores them, phrases within a slop, filters (the
// Meilisearch filter tree) scoring a constant, and bool, dis_max, constant_score, boosting, function_score and knn
// over them.  A node's answer is the documents it matches and each one's score.
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "bitmap.h"
#include "filter.h"
#include "index.h"

namespace socketley::search
{

struct query_node
{
    enum class kind : uint8_t
    {
        all,             // every document, scored `boost`
        none,
        filter,          // the documents `filter` matches, scored `boost`
        words,           // `terms` searched in `fields`
        phrase,          // `terms` in order within `slop` in one of `fields`
        boolean,
        dis_max,         // `should`: the best one's score and `tie` times the others'
        constant,        // `filters[0]`'s documents, scored `boost`
        boosting,        // `must[0]`, scores of those also in `must_not[0]` times `negative_boost`
        function_score,  // `must[0]` (all where empty) rescored by `functions`
        knn,             // the `k` nearest to `vector` by `embedder`, among `filters` where given
    };
    kind k{kind::all};
    double boost{1.0};

    filter_node filter;

    // A query word: the index words that stand for it (itself, its typos, the words it begins), with the weight each
    // is scored at.
    struct term
    {
        std::vector<std::pair<std::string, double>> words;
    };
    // Fields searched, each with its boost; a term's score is the best field's, or their sum where `sum_fields`.
    std::vector<std::pair<std::string, double>> fields;
    bool sum_fields{false};
    std::vector<term> terms;
    // How many of the terms a document must hold (all for `and`, one by default for `or`).
    size_t need{1};
    uint32_t slop{0};

    std::vector<query_node> must, should, filters, must_not;
    size_t should_need{0};   // 0: one where nothing else matches, none otherwise
    double tie{0};
    double negative_boost{0};

    struct function
    {
        enum class kind : uint8_t { weight, field_value_factor, gauss, exp, linear, random };
        kind k{kind::weight};
        std::optional<filter_node> filter;
        double weight{1.0};
        std::string field;
        // field_value_factor
        double factor{1.0}, missing{1.0};
        bool has_missing{false};
        std::string modifier{"none"};
        // decay: origin, scale, offset, decay
        double origin{0}, scale{1}, offset{0}, decay{0.5};
        // A decay over the distance (metres) of a document's geo point from lat/lng, origin 0, where geo is set.
        bool geo{false};
        double lat{0}, lng{0};
        uint64_t seed{0};
    };
    std::vector<function> functions;
    std::string score_mode{"multiply"}, boost_mode{"multiply"};
    double max_boost{3.4e38};

    std::string embedder;
    std::vector<float> vector;
    size_t knn_k{10}, num_candidates{100};
};

struct scored_docs
{
    bitmap docs;
    std::unordered_map<ordinal, double> score;
    // How many documents matched where `docs` holds only the best of them (a search asked for its top alone); 0 when
    // `docs` holds them all.
    uint64_t matched{0};
};

// The view's statistics BM25 reads, per field the documents holding it and their words, and the index's documents,
// summed over partitions so each scores as the index would.
struct field_stats
{
    uint64_t docs{0};
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> fields;   // name -> (documents, words)
    void add(const field_stats& o);
};
field_stats collect_field_stats(const view& v, const std::vector<std::string>& fields);
// The fields a query searches words in, for collect_field_stats().
void query_fields(const query_node& q, std::vector<std::string>& out);

// The documents of `v` (live ones) `q` matches, scored; with `scores` false the words nodes find their documents and
// score none (a count, a page of no hits), which the boolean nodes over them then take as constants.
scored_docs run_query(const view& v, const query_node& q, const field_stats& stats, bool scores = true);
// The same with the same scores where the caller wants only the `top` best-scored, a query of words in one field by
// block-max WAND over each segment (`docs` at most `top`, `matched` how many there are), any other whole.
scored_docs run_query_top(const view& v, const query_node& q, const field_stats& stats, size_t top);

// A word's index words within `fuzziness` edits (a transposition one) whose first `prefix_length` code points are the
// word's, at most `max` of them, the nearest first, each weighted by how near it is.
std::vector<std::pair<std::string, double>> fuzzy_words(const view& v, std::string_view word, uint32_t fuzziness,
                                                        uint32_t prefix_length, size_t max);
// The index words that begin with `start`, at most `max` (the first in byte order).
std::vector<std::pair<std::string, double>> prefix_words(const view& v, std::string_view start, size_t max);

}   // namespace socketley::search
