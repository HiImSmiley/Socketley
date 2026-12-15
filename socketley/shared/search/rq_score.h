#pragma once
// The Redis Query Engine's scorers over a hit's record tree -- BM25STD (Redis 8's default) with its NORM and TANH
// forms, BM25, TFIDF, TFIDF.DOCNORM, DISMAX, DOCSCORE, HAMMING -- with the explanations EXPLAINSCORE prints, and the
// partial results of several shards made one (their statistics added, their trees and terms put together).
#include <string>
#include <string_view>
#include <vector>

#include "rq_index.h"

namespace socketley::search::rq
{

enum class scorer : uint8_t { bm25std, bm25std_norm, bm25std_tanh, bm25, tfidf, tfidf_docnorm, dismax, docscore, hamming };

bool scorer_named(std::string_view name, scorer& out);

// Each hit's score into `scores`, and with `explain` its explanation into `why`.
void score_all(const partial& p, scorer k, double tanh_factor, std::string_view payload, bool explain,
               std::vector<double>& scores, std::vector<value>& why);

// The partials of several shards as one: statistics summed, terms by text with their frequencies summed.
void merge_partials(std::vector<partial>& parts, partial& out);

// Only the hits at `keep`, in that order, with only the records they reach; the statistics stay as they were.
void keep_hits(partial& p, const std::vector<size_t>& keep);

// A partial written to bytes and read back (a shard's part of a gathered search).
void put_partial(std::string& out, const partial& p);
bool get_partial(std::string_view& in, partial& p);
void put_value(std::string& out, const value& v);
bool get_value(std::string_view& in, value& v);

// The term as a reply shows it (a tag's value without its field).
std::string term_shown(const std::string& t);

}   // namespace socketley::search::rq
