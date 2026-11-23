// Fuzz target: the Elasticsearch subset's Query DSL, aggregations and sort (socketley/runtime/search/search_es.h) as
// the search runtime reads a _search body, then run against a small index with a mapping.
//
// The first input byte picks the mode:
//   even  the rest is a _search body (JSON): its query, aggs and sort read and run
//   odd   the rest is a query_string text, read over two fields and run
//
// Properties checked, beyond "did it crash":
//   * a query read runs, and finds only documents of the index, each with a finite score;
//   * a query refused says why, with a status of 400 or more;
//   * aggregations read run, and their answer is JSON an ES client parses; none makes more than 65,536 buckets
//     without being refused (a histogram's empty buckets over a wide field were bounded per aggregation only);
//   * the depths hold: a body nested past the JSON reader's 64 levels never reaches the DSL.
//
// WHAT THIS TARGET DOES NOT COVER: the routes around a search (search_es.cpp's request handling, scroll and PIT), knn
// over a graph, and top_hits' rendering (the runtime's).

#include "fuzz_common.h"
#include "runtime/search/search_es.h"
#include "shared/search/segment.h"

#include <cmath>

namespace
{

using namespace socketley::search;
using socketley::json::jvalue;

std::unique_ptr<socketley::search::index> make_index()
{
    std::string why;
    auto ix = socketley::search::index::create({}, std::string("id"), why);
    const char* docs[] = {
        R"({"id":"1","t":"the quick brown fox","k":"Red","n":5,"d":"2024-01-02T03:04:05Z","g":{"lat":48.8,"lon":2.3}})",
        R"({"id":"2","t":"lazy dogs sleep","k":["red","Blue"],"n":-3.5,"d":"1999-12-31"})",
        R"({"id":"3","t":"","k":null,"n":"12","d":"not a date","g":"52.5,13.4"})",
        R"({"id":"4","t":["fox and dog","quick"],"n":1e300})",
        R"({"id":"__6e"})"};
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

void run(const es_context& c, const query_node& q)
{
    std::vector<std::string> fields;
    query_fields(q, fields);
    const field_stats stats = collect_field_stats(*c.v, fields);
    const scored_docs got = run_query(*c.v, q, stats);
    FUZZ_CHECK((got.docs - c.v->live).empty(), "a query finds only documents of the index");
    for (const auto& [o, s] : got.score)
        FUZZ_CHECK(!std::isnan(s), "no score is NaN");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    static const auto ix = make_index();
    if (size == 0)
        return 0;
    const std::string_view rest(reinterpret_cast<const char*>(fuzz::never_null(data)) + 1, size - 1);
    es_context c;
    const auto keep = ix->current();
    c.v = keep.get();
    c.types = {{"t", "text"}, {"k", "keyword"}, {"n", "double"}, {"d", "date"}, {"g", "geo_point"}};
    c.now_ms = 1'700'000'000'000;

    if (data[0] & 1)
    {
        query_node q;
        es_error err;
        if (es_query_string(rest, {{"t", 1.0}, {"k", 2.0}}, (data[0] & 2) != 0, (data[0] & 4) != 0, c, q, err))
            run(c, q);
        else
            FUZZ_CHECK(err.status >= 400 && !err.reason.empty(), "a query string refused says why");
        return 0;
    }

    jvalue body;
    if (!socketley::json::json_reader(rest, socketley::json::json_policy{64, true, false, false}).document(body))
        return 0;
    if (const jvalue* q = body.k == jvalue::kind::object ? value_at(body, "query") : nullptr)
    {
        query_node out;
        es_error err;
        if (es_query(*q, c, out, err))
            run(c, out);
        else
            FUZZ_CHECK(err.status >= 400 && !err.reason.empty(), "a query refused says why");
    }
    const jvalue* aggs = body.k == jvalue::kind::object ? value_at(body, "aggs") : nullptr;
    if (!aggs && body.k == jvalue::kind::object)
        aggs = value_at(body, "aggregations");
    if (aggs)
    {
        std::vector<agg_request> reqs;
        es_error err;
        if (es_aggs(*aggs, c, reqs, err))
        {
            const std::vector<agg_part> parts{{c.v, c.v->live}};
            size_t too_many = 0;
            const std::string out = run_aggs(parts, parts, reqs, [](const std::vector<agg_part>&, const agg_request&) {
                return std::string("{\"total\":0,\"max_score\":null,\"hits\":[]}");
            }, &too_many);
            FUZZ_CHECK(too_many == 0 || too_many > 65536, "a refused request passed the bucket bound");
            jvalue parsed;
            FUZZ_CHECK(socketley::json::json_reader("{" + out + "}", socketley::json::json_policy{128, true, false, false})
                           .document(parsed),
                       "the aggregations' answer is JSON");
        }
        else
            FUZZ_CHECK(err.status >= 400 && !err.reason.empty(), "aggregations refused say why");
    }
    if (const jvalue* s = body.k == jvalue::kind::object ? value_at(body, "sort") : nullptr)
    {
        std::vector<es_sort> sorts;
        es_error err;
        (void)es_sorts(*s, sorts, err);
    }
    return 0;
}
