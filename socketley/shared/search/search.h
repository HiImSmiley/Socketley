#pragma once
// A search of one view, ranked as Meilisearch ranks: the query's words and their derivations (prefix, typos, split
// words, two- and three-word joins, synonyms), the documents a filter and the matching strategy leave, then the
// ranking rules one after the other as a bucket sort, ties in ordinal order. The hits come back as JSON objects
// with what a Meilisearch hit carries: the displayed fields asked for, _formatted, _matchesPosition, the scores.
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "filter.h"
#include "index.h"

namespace socketley::search
{

// `first` drops the leftmost words first, as Typesense's drop_tokens_mode left_to_right does.
enum class matching : uint8_t { last, all, frequency, first };

struct search_request
{
    std::optional<std::string> q;
    size_t offset{0}, limit{20};
    std::optional<size_t> page, hits_per_page;
    // Filters ANDed: each one a parsed tree.
    std::vector<filter_node> filters;
    std::vector<std::string> facets;
    // Facets counted as if the filters on their own fields were not there, in the same pass (InstantSearch's
    // refinement lists): the words matched once over what the other filters leave.
    std::vector<std::string> disjunctive;
    // False where the caller counts the facets itself (a merge over partitions), the candidates still made.
    bool count_facets{true};
    std::vector<std::string> retrieve{"*"};
    std::vector<std::string> highlight, crop;
    size_t crop_length{10};
    std::string crop_marker{"\xe2\x80\xa6"};
    std::string pre_tag{"<em>"}, post_tag{"</em>"};
    bool matches_position{false}, show_score{false}, show_details{false};
    std::optional<double> score_threshold;
    std::vector<std::string> sort;
    std::optional<std::string> distinct;
    std::vector<std::string> search_on;   // attributesToSearchOn
    bool search_on_given{false};           // ... named, so an empty list searches no attribute (as Meilisearch's)
    matching strategy{matching::last};
    // Typos for this search over the index's typoTolerance: at most `max_typos` a word (-1: the index's), one from
    // `one_typo` code points and two from `two_typos` (0: the index's), as a Typesense query sets them.
    int max_typos{-1};
    size_t one_typo{0}, two_typos{0};
    // Typesense's stages, where `staged`: every word and no typos first; typos up to max_typos only while fewer than
    // `typo_threshold` are found; words dropped as `strategy` drops them only while fewer than `drop_threshold`.
    bool staged{false};
    uint64_t typo_threshold{0}, drop_threshold{0};
    bool contains_enabled{false};
    // Documents only these may see, for rights; null: all.
    const bitmap* allowed{nullptr};
    // Per partition, the documents the search may find, in that partition's ordinals (the universe a dynamic search
    // rule narrows); empty for all.  It takes the place of `allowed`.
    std::vector<bitmap> universe_parts;
    // Every candidate's hit is wanted (a merge across indexes and partitions computes its own page).
    bool exhaustive_totals{false};
    // When ranking stops (steady clock, ns; 0 for never): what is not ranked by then follows in the order it has, as
    // Meilisearch does past searchCutoffMs.
    int64_t deadline_ns{0};
    // Rights (8.4): the documents whose `_acl` holds one of these tokens, and with `acl_open` those with no `_acl`; null
    // for no prefilter.
    const std::vector<std::string>* acl_tokens{nullptr};
    bool acl_open{true};
    // A check of each candidate the tokens cannot decide (a policy's conditions): false leaves it out.  The hits are
    // checked in ranking order; the total and the facets come from at most `recheck_limit` candidates checked, the
    // total then a lower bound.
    std::function<bool(ordinal)> recheck;
    size_t recheck_limit{10000};
    // Semantic search: the query's vector in the embedder's space; with words too, the two lists mixed by
    // `semantic_ratio` (1: the vectors alone, 0: the words alone), as Meilisearch's hybrid search does.
    std::vector<float> vector;
    std::string embedder;
    double semantic_ratio{0.5};
};

struct hit
{
    ordinal o{0};
    std::string json;                 // the hit object
    double score{1.0};                // _rankingScore
    std::string details;              // _rankingScoreDetails as JSON
    // For merging across indexes: per ranking rule, its kind and rank, or a sort value.
    struct part
    {
        enum class kind : uint8_t { rank, sort_number, sort_string, sort_missing, geo };
        kind k{kind::rank};
        uint64_t rank{0}, max_rank{1};
        double number{0};
        std::string text;
        bool ascending{true};
    };
    std::vector<part> parts;
};

struct search_result
{
    std::vector<hit> hits;
    uint64_t total{0};
    // facet -> value -> count, in Meilisearch's order; stats as min/max of numbers.
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> distribution;
    std::vector<std::pair<std::string, std::pair<double, double>>> stats;
    bool has_facets{false};
    // The deadline came before the ranking was done.
    bool cut{false};
    // The total counts only the candidates checked, which were not all of them.
    bool lower_bound{false};
    // Of the hits, those the vectors found (a hybrid or semantic search).
    std::optional<size_t> semantic_hits;
    // A vector was asked for but the query had none in time: the hits are by words alone.
    bool words_only{false};
    bitmap candidates;
    // Each disjunctive facet's candidates: the words' matches the filters on other fields leave.
    std::vector<std::pair<std::string, bitmap>> facet_candidates;
    // The runtime's: an inline dynamic search rule's condition outcomes as JSON, for the search's metadata.
    std::string rule_outcomes;
};

struct search_error
{
    std::string code;      // Meilisearch's error code
    std::string message;
};

// One search. False with `err` for a request the index cannot answer (an attribute not sortable, ...).
// The words of one segment within `max` edits (a transposition one edit) of the query's code points `a`, or of a
// start of them where `prefix`, in byte order, as (word, distance); a first code point other than the query's spends
// a typo, as Meilisearch counts.  The typo derivations walk it; exposed for its test against a naive distance.
void typo_walk_segment(const segment& seg, const std::vector<uint32_t>& a, uint32_t max, bool prefix,
                       std::vector<std::pair<const std::string*, uint32_t>>& out);
// One word's distance to the query's code points `a` as typo_walk_segment() finds it -- the least over its starts
// where `prefix`, a first code point other than the query's spending a typo -- or max + 1 where it is out of reach.
// A query one code point longer is never nearer a word than the shorter one (dropping the last query code point
// from an alignment costs nothing more), so a keystroke's words within `max` are among the last keystroke's, and are
// found by this over them rather than by a walk of every word.
uint32_t typo_distance(const std::vector<uint32_t>& a, std::string_view w, uint32_t max, bool prefix);

bool run_search(const view& v, const search_request& r, search_result& out, search_error& err,
                const std::string& index_uid);
// A search of an index kept in partitions, a view each: each searched for the first offset+limit hits, which are
// merged as a merge across indexes orders them; totals summed and facets counted over every partition's candidates.
// The candidates are each partition's ordinal o as o * partitions + its place, one bitmap for them all.
bool run_search(const std::vector<std::shared_ptr<const view>>& parts, const search_request& r, search_result& out,
                search_error& err, const std::string& index_uid);

// What a hit is compared by in a merge, as Meilisearch's weighted_score_values makes it: each run of relevancy ranks
// as one weighted score, each sort value as itself.
struct merge_value
{
    bool weighted{true};
    double score{0};
    hit::part sort;
};
std::vector<merge_value> merge_values(const hit& h, double weight);
// Positive where the first goes before the second, 0 for a tie; the scores are the hits' weighted global scores.
// The documents of `v` an asker holding `tokens` may see: those whose `_acl` holds one, and with `open` those with none.
bitmap acl_visible(const view& v, const std::vector<std::string>& tokens, bool open = true);
// Whether acl_visible() would hold document `o`, asked of that document alone.
bool acl_admits(const view& v, const std::vector<std::string>& tokens, ordinal o);
// Two hits of partitions of one index by their rules in order, a sort among them included; 1 where `a` goes first.
int compare_parts(const hit& a, const hit& b);
int compare_merge_values(const std::vector<merge_value>& av, double ascore, const std::vector<merge_value>& bv,
                         double bscore);

// The values of a facet whose normalized form starts with `query` (with typos by its length), counted in `docs`.
std::vector<std::pair<std::string, uint64_t>> facet_values_matching(const view& v, const std::string& facet,
                                                                    const std::string& query, const bitmap& docs,
                                                                    size_t limit);
// A facet whose values are paths ("Shoes > Running > Trail") counted at every level: each path prefix and the
// documents of `docs` holding a value under it, ordered by the prefix; over partitions as below.
std::vector<std::pair<std::string, uint64_t>> facet_hierarchy(const std::vector<std::shared_ptr<const view>>& parts,
                                                              const std::string& facet, const bitmap& docs,
                                                              std::string_view separator = " > ");
// The same over an index's partitions, `docs` naming partition k's ordinal o as o * partitions + k.
std::vector<std::pair<std::string, uint64_t>> facet_values_matching(const std::vector<std::shared_ptr<const view>>& parts,
                                                                    const std::string& facet, const std::string& query,
                                                                    const bitmap& docs, size_t limit);

// The documents' JSON with only `fields` (or all, for "*") that are displayed, in document order.
std::string retrieved(const view& v, std::string_view doc, const std::vector<std::string>& fields);

}   // namespace socketley::search
