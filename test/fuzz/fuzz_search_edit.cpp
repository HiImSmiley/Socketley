// Fuzz target: the function POST /indexes/<uid>/documents/edit runs over each document
// (socketley/runtime/search/search_edit.h) -- the part of Rhai it reads, from any bytes a client sends.
//
// The input is a function, then optionally a NUL and a document's JSON (a default one otherwise).
//
// Properties checked, beyond "did it crash" (and a stack overflow is a crash: nesting is bounded):
//   * a run is a function of its input: the same function over the same document ends the same way and leaves the
//     same document, twice;
//   * a document left by a run that did not fail is a map, or the run says it was deleted;
//   * a run whose function is a no-op on `doc` (`kept`) leaves the document exactly as it was.
//
// WHAT THIS TARGET DOES NOT COVER: the task around it (search_tasks.cpp: the filter, the write of what it made) and
// the route's checks of the request (search_api.cpp).

#include "fuzz_common.h"
#include "runtime/search/search_edit.h"
#include "shared/json/json_doc.h"
#include "shared/search/segment.h"

#include <string>
#include <string_view>

namespace
{

using socketley::json::jvalue;
using socketley::search::doc_function;

std::string text_of(const jvalue& v)
{
    std::string out;
    socketley::search::write_json(out, v);
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)), size);
    const size_t nul = in.find('\0');
    const std::string_view fn = in.substr(0, nul);
    std::string_view doc_text = R"({"id":7,"title":"Le Petit Prince","n":2.5,"tags":["a","b"],"m":{"k":"v"},"s":"héllo"})";
    if (nul != std::string_view::npos)
        doc_text = in.substr(nul + 1);
    jvalue doc;
    if (!socketley::json::json_reader(doc_text, socketley::json::json_policy{32, true, false, true}).document(doc))
        return 0;
    const jvalue context = doc;
    doc_function f;
    std::string why;
    if (!f.compile(fn, why))
    {
        FUZZ_CHECK(!why.empty(), "a function refused says why");
        return 0;
    }
    const std::string before = text_of(doc);
    jvalue a = doc, b = doc;
    std::string wa, wb;
    const auto ra = f.run(a, context, wa);
    const auto rb = f.run(b, context, wb);
    FUZZ_CHECK(ra == rb && wa == wb, "a run ends the same way twice");
    if (ra == doc_function::outcome::failed)
    {
        FUZZ_CHECK(!wa.empty(), "a run that failed says why");
        return 0;
    }
    FUZZ_CHECK(text_of(a) == text_of(b), "a run leaves the same document twice");
    if (ra == doc_function::outcome::deleted)
        FUZZ_CHECK(a.k == jvalue::kind::null, "a deleted document is ()");
    else
        FUZZ_CHECK(a.k == jvalue::kind::object, "a document left is a map");
    if (ra == doc_function::outcome::kept)
        FUZZ_CHECK(text_of(a) == before, "a document kept is as it was");
    return 0;
}
