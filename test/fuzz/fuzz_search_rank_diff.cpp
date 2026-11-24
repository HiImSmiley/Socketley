// Fuzz target, differential: a search's hits are the same whether it shows its ranking scores and their details or
// not (socketley/shared/search/search.h).  Asking for the details must only describe the ranking, never change it:
// the bucket sort, the rules skipped for a bucket of one document, the typo and proximity ranks are the same either
// way.
//
// Each input makes a small index from its bytes: a few hundred documents of short words of a small vocabulary, so
// the derivations meet one another (prefixes, typos, the splits and joins of "sun flower" and "newyork"), written in
// two or three batches -- so in two or three segments -- the later ones replacing a document and deleting another.
// Then queries of one to three words, each run with showRankingScore and showRankingScoreDetails off and on.
//
// Properties: the hits' ids, in order, are the same both ways; so are the totals.  A difference prints the query
// and the corpus as JSON before the check fails, for the lead to replay.
//
// WHAT THIS TARGET DOES NOT COVER: filters, sorts, hybrid search; the API's parsing of a request (fuzz_search_query
// covers the query line, fuzz_search_filter the filters).

#include "fuzz_common.h"
#include "shared/search/index.h"
#include "shared/search/search.h"

#include <cstdio>
#include <string>
#include <vector>

namespace
{

using namespace socketley::search;

constexpr const char* vocabulary[] = {
    "sun",   "flower", "sunflower", "sunflowers", "new",   "york",  "newyork", "yorks", "the",  "quick", "qick",
    "brown", "brwn",   "fox",       "fax",        "foxes", "dog",   "dogs",    "god",   "a",    "an",    "and",
    "light", "lite",   "house",     "lighthouse", "blue",  "bleu",  "sky",     "skies", "red",  "read",
};
constexpr size_t vocabulary_size = sizeof vocabulary / sizeof vocabulary[0];

// The input's bytes in order, then a generator seeded by them, so a short input still makes a whole corpus.
struct bytes
{
    const uint8_t* d;
    size_t n, at{0};
    uint64_t state{0x9E3779B97F4A7C15ull};

    uint8_t next()
    {
        if (at < n)
        {
            state = state * 6364136223846793005ull + d[at] + 1;
            return d[at++];
        }
        state = state * 6364136223846793005ull + 1442695040888963407ull;
        return static_cast<uint8_t>(state >> 56);
    }
    size_t below(size_t m) { return m ? next() % m : 0; }
};

std::string words(bytes& b, size_t most)
{
    std::string s;
    const size_t k = b.below(most + 1);
    for (size_t i = 0; i < k; ++i)
    {
        if (i)
            s += ' ';
        s += vocabulary[b.below(vocabulary_size)];
    }
    return s;
}

std::string doc_json(size_t id, const std::string& title, const std::string& body)
{
    return "{\"id\":" + std::to_string(id) + ",\"title\":\"" + title + "\",\"body\":\"" + body + "\"}";
}

// A query word: one of the vocabulary, or one cut short (a prefix) or with a letter changed (a typo).
std::string query_word(bytes& b)
{
    std::string w = vocabulary[b.below(vocabulary_size)];
    switch (b.below(4))
    {
        case 0:
            if (w.size() > 2)
                w.pop_back();
            break;
        case 1:
            if (!w.empty())
                w[b.below(w.size())] = static_cast<char>('a' + b.below(26));
            break;
        default:
            break;
    }
    return w;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    bytes b{fuzz::never_null(data), size};
    const size_t batches = 2 + b.below(2);
    const size_t docs = 100 + b.below(200);
    std::vector<std::string> corpus;
    std::string why;
    auto ix = index::create({}, std::string("id"), why);
    FUZZ_CHECK(ix != nullptr, "an index in memory is made");
    size_t made = 0;
    for (size_t batch = 0; batch < batches; ++batch)
    {
        std::vector<write_op> ops;
        const size_t upto = batch + 1 == batches ? docs : docs * (batch + 1) / batches;
        for (; made < upto; ++made)
        {
            write_op op;
            const std::string json = doc_json(made, words(b, 3), words(b, 6));
            corpus.push_back(json);
            socketley::json::json_reader(json, socketley::json::json_policy{8, true, false, false}).document(op.doc);
            ops.push_back(std::move(op));
        }
        // After the first batch: one earlier document written again with other words, another deleted.
        if (batch > 0 && made > 1)
        {
            write_op again;
            const size_t id = b.below(made);
            const std::string json = doc_json(id, words(b, 3), words(b, 6));
            corpus.push_back(json);
            socketley::json::json_reader(json, socketley::json::json_policy{8, true, false, false}).document(again.doc);
            ops.push_back(std::move(again));
            write_op gone;
            gone.k = write_op::kind::remove;
            gone.key = std::to_string(b.below(made));
            corpus.push_back("{\"delete\":" + gone.key + "}");
            ops.push_back(std::move(gone));
        }
        staged_batch st = ix->stage(ops, std::nullopt);
        built_batch bt = ix->build(st);
        ix->publish(st, bt);
    }
    const auto v = ix->current();
    const size_t queries = 1 + b.below(4);
    for (size_t qi = 0; qi < queries; ++qi)
    {
        std::string q;
        const size_t n = 1 + b.below(3);
        for (size_t i = 0; i < n; ++i)
            q += (i ? " " : "") + query_word(b);
        search_request plain;
        plain.q = q;
        plain.limit = 20;
        plain.strategy = b.below(3) == 0 ? matching::all : matching::last;
        search_request shown = plain;
        shown.show_score = true;
        shown.show_details = true;
        search_result a, c;
        search_error ea, ec;
        FUZZ_CHECK(run_search(*v, plain, a, ea, "f"), "a query of words is never refused");
        FUZZ_CHECK(run_search(*v, shown, c, ec, "f"), "a query of words is never refused, with its details");
        bool same = a.hits.size() == c.hits.size() && a.total == c.total;
        for (size_t i = 0; same && i < a.hits.size(); ++i)
            same = a.hits[i].o == c.hits[i].o;
        if (!same)
        {
            std::fprintf(stderr, "rank_diff: the hits differ with showRankingScoreDetails\nquery: %s\nwithout:", q.c_str());
            for (const auto& h : a.hits)
                std::fprintf(stderr, " %u", static_cast<unsigned>(h.o));
            std::fprintf(stderr, " (total %llu)\nwith:   ", static_cast<unsigned long long>(a.total));
            for (const auto& h : c.hits)
                std::fprintf(stderr, " %u", static_cast<unsigned>(h.o));
            std::fprintf(stderr, " (total %llu)\ncorpus (in batches of %zu):\n", static_cast<unsigned long long>(c.total),
                         batches);
            for (const auto& d : corpus)
                std::fprintf(stderr, "%s\n", d.c_str());
        }
        FUZZ_CHECK(same, "the hits are the same with and without the ranking details");
    }
    return 0;
}
