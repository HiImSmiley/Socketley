// Fuzz target: a search of a small index with the input as its query line (socketley/shared/search/search.h):
// the query parser (phrases, negatives, the ten-word limit, prefixes), the derivations (typos over every word of the
// index, splits, joins), the bucket sort, highlighting and cropping. The first byte picks options.
//
// Properties: every hit is a live document, given once; no more hits than the limit; the total is at least the hits;
// every hit is valid JSON with the document's id; a hit's score lies in [0, 1].
//
// WHAT THIS TARGET DOES NOT COVER: filters (fuzz_search_filter) and the API's parsing of a request.

#include "fuzz_common.h"
#include "shared/search/index.h"
#include "shared/search/search.h"
#include "shared/util/utf8.h"

#include <set>

namespace
{

std::unique_ptr<socketley::search::index> make_index()
{
    using namespace socketley::search;
    std::string why;
    auto ix = index::create({}, std::string("id"), why);
    auto s = std::make_shared<index_settings>();
    s->synonyms["nyc"] = {"new york", "big apple"};
    s->sortable = {"y"};
    s->filterable = {{"g"}};
    ix->adopt_settings(s);
    const char* docs[] = {
        R"({"id":1,"title":"The Quick Brown Fox","body":"jumps over the lazy dog. Again, and again!","y":2015})",
        R"({"id":2,"title":"sunflower seeds","body":"sun flower; new york city","g":["a","b"]})",
        R"({"id":3,"title":"Ελληνικά και Straße","body":"東京都 カタカナ 안녕하세요","y":"1999"})",
        R"({"id":4,"title":"computer compuetr computers","body":["hello world","nothing","world hello"]})",
        R"({"id":5,"title":"","body":{"a":{"b":"deep words here"}},"y":-1})"};
    std::vector<write_op> ops;
    for (const char* d : docs)
    {
        write_op op;
        socketley::json::json_reader(d, socketley::json::json_policy{64, true, false, false}).document(op.doc);
        ops.push_back(std::move(op));
    }
    staged_batch st = ix->stage(ops, std::nullopt);
    built_batch b = ix->build(st);
    ix->publish(st, b);
    return ix;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using namespace socketley::search;
    fuzz::set_current(data, size);
    static const auto ix = make_index();
    const uint8_t mode = fuzz::byte_at(data, size, 0);
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)) + (size ? 1 : 0), size ? size - 1 : 0);
    search_request r;
    r.q = std::string(in.substr(0, 2048));
    r.limit = mode & 7;
    r.offset = (mode >> 3) & 3;
    r.strategy = (mode & 32) ? matching::all : (mode & 64) ? matching::frequency : matching::last;
    r.highlight = {"*"};
    r.crop = {"body:3"};
    r.matches_position = true;
    r.show_score = true;
    r.show_details = mode & 128;
    if (mode & 128)
        r.sort = {"y:desc"};
    search_result res;
    search_error err;
    const view& v = *ix->current();
    FUZZ_CHECK(run_search(v, r, res, err, "f"), "a query line is never refused");
    FUZZ_CHECK(res.hits.size() <= r.limit, "no more hits than the limit");
    FUZZ_CHECK(res.total >= res.hits.size(), "the total holds the hits");
    std::set<ordinal> seen;
    for (const auto& h : res.hits)
    {
        FUZZ_CHECK(v.live.contains(h.o), "a hit is a live document");
        FUZZ_CHECK(seen.insert(h.o).second, "a document is one hit at most");
        FUZZ_CHECK(h.score >= 0 && h.score <= 1, "a score lies in [0, 1]");
        socketley::json::jvalue j;
        FUZZ_CHECK(socketley::json::json_reader(h.json, socketley::json::json_policy{64, true, false, true}).document(j),
                   "a hit is valid JSON");
        FUZZ_CHECK(value_at(j, "id") != nullptr, "a hit carries its id");
    }
    return 0;
}
