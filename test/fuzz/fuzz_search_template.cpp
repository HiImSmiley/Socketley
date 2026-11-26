// Fuzz target: a document template as an embedder's documentTemplate or POST /render-template takes one
// (shared/search/embedder.h doc_template): Liquid's subset -- `{{ expr | filter }}`, `{% for %}`, `{% if %}`/`elsif`/
// `else`, `{% unless %}`, `{% comment %}` -- read from any bytes, then rendered over a document.
//
// The input is the template, then optionally a NUL and a document's JSON (a default one otherwise).
//
// Properties, beyond "did it crash" (a stack overflow is a crash: the tags nest at most max_nesting deep):
//   * a template refused says why;
//   * a render is a function of its input: the same template over the same document renders the same text twice;
//   * a render cut to N bytes is at most N bytes and begins the whole render, cut at a character's boundary.
//
// WHAT THIS TARGET DOES NOT COVER: fragments (parse_fragment, the multimodal JSON whose strings are templates), the
// route around a render (search_render.cpp) and the embedders that send what a template renders.

#include "fuzz_common.h"
#include "shared/json/json_doc.h"
#include "shared/search/embedder.h"

#include <string>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using socketley::json::jvalue;
    using socketley::search::doc_template;
    fuzz::set_current(data, size);
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)), size);
    const size_t nul = in.find('\0');
    const std::string_view text = in.substr(0, nul);
    std::string_view doc_text = R"({"id":7,"title":"Le Petit Prince","n":2.5,"tags":["a","b"],"m":{"k":"v"},"s":"héllo"})";
    if (nul != std::string_view::npos)
        doc_text = in.substr(nul + 1);
    jvalue doc;
    if (!socketley::json::json_reader(doc_text, socketley::json::json_policy{socketley::json::document_depth, true, false, true})
             .document(doc))
        return 0;
    std::string why;
    const auto t = doc_template::parse(text, why);
    if (!t)
    {
        FUZZ_CHECK(!why.empty(), "a template refused says why");
        return 0;
    }
    const std::vector<std::string> searchable{"*"};
    const std::string whole = t->render(doc, searchable, 0);
    FUZZ_CHECK(t->render(doc, searchable, 0) == whole, "a render is the same twice");
    const size_t cut = 1 + size % 64;
    const std::string part = t->render(doc, searchable, cut);
    FUZZ_CHECK(part.size() <= cut, "a render cut to N bytes is at most N bytes");
    FUZZ_CHECK(whole.compare(0, part.size(), part) == 0, "a cut render begins the whole one");
    FUZZ_CHECK(part.size() == whole.size() || part.empty() || (static_cast<unsigned char>(whole[part.size()]) & 0xC0) != 0x80,
               "cut at a character's boundary");
    return 0;
}
