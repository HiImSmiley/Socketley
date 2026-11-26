// Fuzz target: a Meilisearch documents payload read as the runtime reads one (runtime/search/search_json.h
// read_documents): JSON (an object or a list of them), NDJSON (objects apart by lines or by nothing, meilisearch-rust's
// `{...}{...}`) and CSV with a typed header, `,` or `;` apart.  The first byte picks the format.
//
// Properties: a refused payload says why (a code and a 4xx); every document read is an object; each object NDJSON
// gives, written out and read again as a JSON payload of its own, is that one object.
//
// WHAT THIS TARGET DOES NOT COVER: what the index makes of the documents (fuzz_search_segment), ES _bulk.

#include "fuzz_common.h"
#include "runtime/search/search_json.h"
#include "shared/json/json_doc.h"

#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using namespace socketley::search;
    using socketley::json::jvalue;
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const uint8_t mode = data[0];
    const std::string_view body(reinterpret_cast<const char*>(data) + 1, size - 1);
    static constexpr const char* kinds[] = {"json", "ndjson", "csv", "csv"};
    const std::string_view kind = kinds[mode & 3];
    const char delim = (mode & 3) == 3 ? ';' : ',';
    std::vector<jvalue> out;
    api_error err;
    if (!read_documents(kind, delim, body, out, err))
    {
        FUZZ_CHECK(!err.code.empty() && err.status >= 400 && err.status < 500, "a payload refused says why");
        return 0;
    }
    for (const jvalue& d : out)
        FUZZ_CHECK(d.k == jvalue::kind::object, "every document is an object");
    if (kind == "ndjson")
        // Each object, written and read again as a payload of its own, is itself: no line read past its end.
        for (const jvalue& d : out)
        {
            const std::string one = socketley::json::written(d);
            std::vector<jvalue> again;
            api_error e2;
            FUZZ_CHECK(read_documents("json", ',', one, again, e2), "an NDJSON object is a JSON payload of its own");
            FUZZ_CHECK(again.size() == 1 && socketley::json::written(again[0]) == one, "and reads back as itself");
        }
    return 0;
}
