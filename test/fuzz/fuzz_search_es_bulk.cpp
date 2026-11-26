// Fuzz target: an Elasticsearch _bulk body as the search runtime reads its lines (runtime/search/search_es.h
// es_bulk_lines): each action line one JSON object of one member, then its source line unless the action is a delete.
// The first byte picks whether the URL names an index.
//
// Properties: a refused body says why with ES's 400; every line read is one of ES's four actions, its index the URL's
// where its metadata names none, a delete without a source, every source a line of the body; no more actions than the
// body has lines that are not blank.
//
// WHAT THIS TARGET DOES NOT COVER: what the lines do to an index (version checks, the runs written as tasks), which
// test_search_es_api drives; the sources' documents (the JSON reader, fuzzed through the other targets).

#include "fuzz_common.h"
#include "runtime/search/search_es.h"

#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using namespace socketley::search;
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const std::string default_index = (data[0] & 1) ? "logs" : "";
    const std::string_view body(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::vector<es_bulk_line> lines;
    es_error err;
    if (!es_bulk_lines(body, default_index, lines, err))
    {
        FUZZ_CHECK(err.status == 400 && !err.reason.empty(), "a body refused says why, as ES's 400");
        return 0;
    }
    size_t filled = 0;
    for (size_t at = 0; at <= body.size();)
    {
        const size_t nl = body.find('\n', at);
        const std::string_view line = body.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
        filled += line.find_first_not_of(" \t\r") != std::string_view::npos;
        if (nl == std::string_view::npos)
            break;
        at = nl + 1;
    }
    FUZZ_CHECK(lines.size() <= filled, "no more actions than lines that are not blank");
    for (const es_bulk_line& l : lines)
    {
        FUZZ_CHECK(l.op == "index" || l.op == "create" || l.op == "update" || l.op == "delete", "one of ES's four actions");
        if (l.op == "delete")
            FUZZ_CHECK(l.source.empty(), "a delete takes no source line");
        else if (!l.source.empty())
            FUZZ_CHECK(l.source.data() >= body.data() && l.source.data() + l.source.size() <= body.data() + body.size() &&
                           l.source.find('\n') == std::string_view::npos,
                       "a source is a line of the body");
        if (l.meta.k == socketley::json::jvalue::kind::object)
        {
            bool names = false;
            for (const auto& [k, v] : l.meta.members)
                names = names || k == "_index";
            if (!names)
                FUZZ_CHECK(l.index == default_index, "the URL's index where the metadata names none");
        }
    }
    return 0;
}
