// Fuzz target: Typesense's filter_by as the search runtime reads it (socketley/runtime/search/ts_filter.h), into
// Meilisearch's filter language and then through the library's filter parser against a small index.
//
// The input is two filter_by texts split at the first newline: a query's and a scoped key's.
//
// Properties checked, beyond "did it crash":
//   * a scoped key's filter holds: where both read, the documents of the two joined are among the key's own, whatever
//     the query's filter says (a parenthesis it closes, a name that speaks the filter language);
//   * what ts_filter appends is whole: its parentheses balance.
//
// WHAT THIS TARGET DOES NOT COVER: the HMAC of a scoped key (search_typesense.cpp) and the rest of a search's
// parameters.

#include "fuzz_common.h"
#include "runtime/search/ts_filter.h"
#include "shared/search/filter.h"
#include "shared/search/index.h"

namespace
{

using namespace socketley::search;

std::unique_ptr<socketley::search::index> make_index()
{
    std::string why;
    auto ix = socketley::search::index::create({}, std::string("id"), why);
    const char* docs[] = {R"({"id":1,"author":"Tolkien","year":1937,"tags":["a","b"]})",
                          R"({"id":2,"author":"Tolkien","year":1977})",
                          R"({"id":3,"author":"Herbert","year":1965,"tags":"b"})",
                          R"({"id":4,"author":"X","year":"notanumber"})",
                          R"({"id":5,"author":"Herbert","year":1976,"tags":[]})"};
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

bool balanced(std::string_view s)
{
    int depth = 0;
    bool quoted = false;
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (quoted)
        {
            if (s[i] == '\\')
                ++i;
            else if (s[i] == '"')
                quoted = false;
            continue;
        }
        if (s[i] == '"')
            quoted = true;
        else if (s[i] == '(')
            ++depth;
        else if (s[i] == ')' && --depth < 0)
            return false;
    }
    return depth == 0 && !quoted;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    static const auto ix = make_index();
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)), size);
    const size_t nl = in.find('\n');
    const std::string_view query = in.substr(0, nl);
    const std::string_view scoped = nl == std::string_view::npos ? std::string_view("author:Tolkien") : in.substr(nl + 1);

    std::string q, k, why;
    const bool q_ok = ts_filter(query, q, why);
    if (q_ok)
        FUZZ_CHECK(balanced(q), "what ts_filter gives keeps its parentheses balanced");
    why.clear();
    const bool k_ok = ts_filter(scoped, k, why);
    if (k_ok)
        FUZZ_CHECK(balanced(k), "what ts_filter gives keeps its parentheses balanced");
    if (!q_ok || !k_ok || k.empty())
        return 0;

    const view& v = *ix->current();
    filter_node fk;
    filter_error e;
    if (!parse_filter(k, fk, e))
        return 0;
    const bitmap allowed = v.filtered(fk);
    // Joined as the runtime joins them: each in its parentheses, AND between.
    const std::string joined = q.empty() ? "(" + k + ")" : "(" + q + ") AND (" + k + ")";
    filter_node fj;
    if (!parse_filter(joined, fj, e))
        return 0;
    FUZZ_CHECK((v.filtered(fj) - allowed).empty(), "a query's filter never widens what a scoped key's allows");
    return 0;
}
