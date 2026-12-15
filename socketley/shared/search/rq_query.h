#pragma once
// The Redis Query Engine's query language (FT.SEARCH, FT.AGGREGATE, FT.EXPLAIN), dialects 1 to 4: words, phrases,
// prefixes, suffixes, infixes, wildcards and fuzzy words, field modifiers, negation, optional terms, unions,
// numeric ranges and comparisons, tag sets, geo radii, geo shapes, vector ranges and KNN, ismissing() and empty
// values, parameters and attributes -- read into a tree whose shape and printing are FT.EXPLAIN's.
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "rq_schema.h"

namespace socketley::search
{
class stemmer;
}

namespace socketley::search::rq
{

// A set of TEXT fields by their bits; `all` none named.
struct fmask
{
    uint64_t lo{~uint64_t{0}}, hi{~uint64_t{0}};
    bool all() const { return lo == ~uint64_t{0} && hi == ~uint64_t{0}; }
    bool has(int bit) const { return bit < 64 ? (lo >> bit) & 1 : (hi >> (bit - 64)) & 1; }
    void set(int bit)
    {
        if (bit < 64)
            lo |= uint64_t{1} << bit;
        else
            hi |= uint64_t{1} << (bit - 64);
    }
    static fmask none() { return fmask{0, 0}; }
    fmask operator&(const fmask& o) const { return fmask{lo & o.lo, hi & o.hi}; }
    bool empty() const { return !lo && !hi; }
    bool operator==(const fmask& o) const { return lo == o.lo && hi == o.hi; }
};

struct tag_item
{
    enum class kind : uint8_t { exact, prefix, suffix, infix, wildcard };
    kind k{kind::exact};
    std::string text;    // what it matches (escapes taken off)
    std::string shown;   // as FT.EXPLAIN prints it
};

struct qnode
{
    enum class kind : uint8_t
    {
        empty,      // <empty>: nothing matches
        wildcard,   // *
        term,
        phrase,     // EXACT
        inter,
        uni,
        neg,
        opt,
        prefix,
        suffix,
        infix,
        pattern,    // w'...'
        fuzzy,
        numeric,
        tag,
        geo,
        geoshape,
        vrange,     // @v:[VECTOR_RANGE r $B]
        knn,        // filter=>[KNN k @v $B]: kids[0] the filter
        missing,    // ismissing(@f)
        isempty,    // @f:"" or @t:{""}
    };
    kind k{kind::empty};
    std::vector<qnode> kids;
    std::string text;            // a term, a pattern
    bool expanded{false};        // a stem or synonym the expander added
    bool number{false};          // a term the lexer read as a number
    int fuzz{0};
    fmask mask;                  // the TEXT fields it is restricted to
    // Attributes.
    double weight{1.0};
    int slop{-1};
    bool inorder{false};
    int phonetic{-1};            // -1 as the field says, 0 off, 1 on
    // NUMERIC, TAG, GEO, GEOSHAPE, VECTOR, ismissing: the field by index in the schema.
    int field{-1};
    double lo{0}, hi{0};
    bool lo_incl{true}, hi_incl{true};
    std::vector<tag_item> tags;
    double lon{0}, lat{0}, radius{0};
    std::string unit;
    int shape_op{0};             // 1 CONTAINS, 2 WITHIN, 3 DISJOINT, 4 INTERSECTS
    std::string shape;           // WKT
    std::string blob;            // the vector, raw bytes
    std::string blob_name;       // the parameter it came from
    double vradius{0};
    size_t knn_k{0};
    std::string yield;           // the distance's name
    double epsilon{-1};
    int64_t ef_runtime{-1};
    bool knn_shard_ratio{false};
};

struct parse_options
{
    int dialect{2};
    bool verbatim{false};        // no stemming expansion
    bool nostopwords{false};     // stop words kept
    const std::map<std::string, std::string>* params{nullptr};
    // Synonym groups a term belongs to, by the term (lower case); null when the index has none.
    const std::map<std::string, std::vector<std::string>>* synonyms{nullptr};
    const socketley::search::stemmer* stem{nullptr};   // the language's stemmer, null for none
    bool chinese{false};                               // LANGUAGE chinese: a word is also its Han characters
};

// The query read into `out`; false with `err` Redis's whole error ("SEARCH_SYNTAX Syntax error at offset ...").
bool parse_query(std::string_view q, const schema& s, const parse_options& o, qnode& out, std::string& err);

// FT.EXPLAIN's text of a tree.
std::string explain(const qnode& n, const schema& s);

// The lower case of a word as the engine folds terms (Unicode's full lower case).
std::string fold(std::string_view s);

// A double as the query printer and the scorers' texts spell one with %f / %.2f.
std::string fixed(double d, int places);

}   // namespace socketley::search::rq
