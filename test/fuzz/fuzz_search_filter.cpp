// Fuzz target: Meilisearch's filter language as the search library reads it (socketley/shared/search/filter.h),
// then evaluated against a small index whose fields the filter may name.
//
// Properties: a filter is read or refused with a message that names a span inside it; a read filter's every node
// names a field or is a combinator; evaluating it gives only documents of the index; NOT of a filter is the rest of
// the index exactly (no document both or neither).
//
// WHAT THIS TARGET DOES NOT COVER: the check of names against filterableAttributes (the runtime's) and geo
// arithmetic beyond its bounds.

#include "fuzz_common.h"
#include "shared/search/filter.h"
#include "shared/search/index.h"

namespace
{

std::unique_ptr<socketley::search::index> make_index()
{
    using namespace socketley::search;
    std::string why;
    auto ix = index::create({}, std::string("id"), why);
    const char* docs[] = {R"({"id":1,"g":["Drama","Action"],"y":2015,"t":"","_geo":{"lat":48.8,"lng":2.3}})",
                          R"({"id":2,"g":"Comedy","y":"1999","t":null,"n":{"a":1}})",
                          R"({"id":3,"y":-4.5,"t":[],"b":true})",
                          R"({"id":4,"g":"drama","t":"x y","_geo":{"lat":"-33.9","lng":"151.2"}})"};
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
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)), size);
    filter_node f;
    filter_error e;
    if (!parse_filter(in, f, e))
    {
        FUZZ_CHECK(!e.message.empty(), "a refused filter says why");
        const size_t nl = e.message.rfind('\n');
        FUZZ_CHECK(nl != std::string::npos, "the message names a span");
        return 0;
    }
    std::vector<const filter_node*> leaves;
    filter_fields(f, leaves);
    for (const filter_node* l : leaves)
        FUZZ_CHECK(!l->field.empty(), "every condition names a field");
    const view& v = *ix->current();
    const bitmap got = v.filtered(f);
    FUZZ_CHECK((got - v.live).empty(), "a filter finds only documents of the index");
    filter_node n;
    n.k = filter_node::kind::negate;
    n.kids.push_back(f);
    const bitmap rest = v.filtered(n);
    FUZZ_CHECK(!got.intersects(rest), "no document is both in a filter and in its negation");
    FUZZ_CHECK((got | rest) == v.live, "every document is in a filter or in its negation");
    return 0;
}
