#pragma once
// BM25 over postings, as Lucene and Elasticsearch score: the best k documents by block-max WAND, which skips a
// document unless the bounds of the terms it holds can reach the k-th score so far, and a block of them where the
// block's largest frequency cannot.  The statistics (documents, mean length) are an index's whole, summed over its
// partitions before a search, so a partition scores as the index would (DFS).
#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

#include "postings.h"

namespace socketley::search
{

struct bm25_params
{
    double k1{1.2};
    double b{0.75};
};

struct bm25_stats
{
    uint64_t docs{0};
    double avg_len{1};
    // Another partition's added: documents summed, mean length weighted by them.
    void add(const bm25_stats& o);
};

struct bm25_term
{
    postings_cursor* cursor{nullptr};
    uint64_t df{0};       // documents holding it, over the whole index
    double weight{1.0};   // a boost
};

// The term's weight: idf = ln(1 + (N - df + 0.5) / (df + 0.5)).
double bm25_idf(uint64_t docs, uint64_t df);
// A field's length as Lucene keeps it, in one byte (SmallFloat.intToByte4): exact to 23, then four significant bits.
uint8_t norm_byte(uint32_t len);
// The length a norm byte stands for (SmallFloat.byte4ToInt), what a document's length is scored as.
uint32_t norm_length(uint8_t b);
// A document's length scored as Lucene scores it: `len` through its byte.
inline uint32_t scored_length(uint32_t len) { return norm_length(norm_byte(len)); }
double bm25_score(double idf, uint32_t tf, uint32_t len, const bm25_stats& s, const bm25_params& p);

// The best `k` documents and their scores, best first; `doc_len` gives a document's length in words.
std::vector<std::pair<uint32_t, double>> bm25_top(std::vector<bm25_term>& terms,
                                                   const std::function<uint32_t(uint32_t)>& doc_len,
                                                   const bm25_stats& s, size_t k, const bm25_params& p = {});

}   // namespace socketley::search
