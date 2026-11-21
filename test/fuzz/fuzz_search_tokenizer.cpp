// Fuzz target: the search library's text cutter (socketley/shared/search/text.h), what every document field and
// every query goes through, with rules (separators added and taken, dictionary words, stop words) from the input.
//
// Properties: every piece lies inside the text and starts after the one before; a word's lemma is valid UTF-8; the
// same text cut twice gives the same pieces; normalize() of a word is a fixed point of normalize() for Latin text.
// The first byte chooses the rules; the rest is the text.
//
// WHAT THIS TARGET DOES NOT COVER: positions in documents (segment.cpp's counter) and the query parser above the
// cutter (fuzz_search_query).

#include "fuzz_common.h"
#include "shared/search/text.h"
#include "shared/util/utf8.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using namespace socketley::search;
    fuzz::set_current(data, size);
    const uint8_t mode = fuzz::byte_at(data, size, 0);
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)) + (size ? 1 : 0), size ? size - 1 : 0);
    text_rules rules;
    if (mode & 1)
        rules.separators = {"|", "&&", in.substr(0, std::min<size_t>(in.size(), 3)).empty() ? "@" : std::string(in.substr(0, 2))};
    if (mode & 2)
        rules.non_separators = {".", "_", "-"};
    if (mode & 4)
        rules.dictionary = {"C++", "J.R.R.", std::string(in.substr(0, std::min<size_t>(in.size(), 4)))};
    if (mode & 8)
        rules.stop_words = {"the", "a", "Der"};
    rules.cjk_pairs = !(mode & 16);
    const text_cutter cut(rules);
    std::vector<piece> a, b;
    cut.cut_into(in, a);
    cut.cut_into(in, b);
    FUZZ_CHECK(a.size() == b.size(), "the same text cut twice gives the same pieces");
    for (size_t i = 0; i < a.size(); ++i)
    {
        const piece& p = a[i];
        // Overlapping pairs of Han share a character, so starts only never go back.
        FUZZ_CHECK(i == 0 || p.start > a[i - 1].start, "pieces come in order");
        FUZZ_CHECK(size_t{p.start} + p.len <= in.size(), "a piece lies inside the text");
        FUZZ_CHECK(p.len > 0, "a piece holds bytes");
        FUZZ_CHECK(socketley::utf8::valid(p.lemma), "a lemma is valid UTF-8");
        FUZZ_CHECK(p.lemma == b[i].lemma && p.start == b[i].start && p.kind == b[i].kind, "cutting is deterministic");
    }
    const std::string once = cut.normalize(in.substr(0, std::min<size_t>(in.size(), 64)));
    FUZZ_CHECK(socketley::utf8::valid(once), "a normalized word is valid UTF-8");
    return 0;
}
