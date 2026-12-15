#pragma once
// The Redis Query Engine's text and value helpers: its default tokenizer (separators, backslash escapes, Unicode
// lower case), tags split at their separator, "lon,lat" points, vectors of every element type with their distances,
// distances on the sphere as Redis's geo commands measure them, bounded edit distance, and WKT shapes with the
// four relations a GEOSHAPE query asks for.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "rq_schema.h"

namespace socketley::search::rq
{

struct token
{
    std::string term;   // folded
    uint32_t start{0}, len{0};   // where it was written, in bytes
    bool number{false};
};

// The words of `text` as the default tokenizer cuts them, in order.
void tokenize(std::string_view text, std::vector<token>& out);
// A word cut for LANGUAGE chinese with no dictionary to hand: each Han character alone, the runs between kept whole
// (one piece where the word has no Han character).
std::vector<std::string> han_pieces(std::string_view word);
// Every token of `toks` cut so.
void split_han(std::vector<token>& toks);
bool is_separator(unsigned char c);

// A TAG value cut at `sep`, each piece's surrounding spaces taken off.
void split_tags(std::string_view v, char sep, std::vector<std::string>& out);

// "lon,lat" (or "lon lat"), each within Redis's geo bounds.
bool parse_lonlat(std::string_view s, double& lon, double& lat);
// Meters between two points, as GEODIST measures them.
double geo_distance(double lon1, double lat1, double lon2, double lat2);

// A blob of `v`'s element type as floats.
void decode_vector(std::string_view blob, const vec_def& v, std::vector<float>& out);
// The distance a VECTOR field's metric gives: L2 squared, IP and COSINE as 1 - similarity.
double vector_distance(const vec_def& v, const std::vector<float>& a, const std::vector<float>& b);

// Whether `a` and `b` are within `d` edits (Levenshtein, by bytes).
bool edit_distance_within(std::string_view a, std::string_view b, int d);
int edit_distance(std::string_view a, std::string_view b);
// Whether a term matches a fuzzy query of distance `d` the way Redis's trie walk decides it: within `d` edits, or within `d` without its last byte while that byte still leaves the walk alive.
bool fuzzy_match(std::string_view query, std::string_view term, int d);

// Whether a document's shape relates to the query's: 1 CONTAINS, 2 WITHIN, 3 DISJOINT, 4 INTERSECTS.
bool shape_relates(std::string_view doc_wkt, std::string_view query_wkt, int op, bool flat);
// Whether `wkt` reads as a POINT or POLYGON.
bool shape_valid(std::string_view wkt);

}   // namespace socketley::search::rq
