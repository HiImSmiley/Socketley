// Fuzz target: the FILTER expressions of VSIM (socketley/shared/search/vset_filter.h) and the JSON attributes they
// read.
//
// Reachable by any client of a cache: VSIM's FILTER argument is compiled as given, and VADD SETATTR / VSETATTR store
// attributes as given, which every filtered search then reads.
//
// The input is an expression, a NUL and the attributes it is run against (fixed ones when there is no NUL).
//
// What must hold, beside no report from the sanitizers:
//
//   * A refused expression names a position inside the text it was read as.
//   * A compiled expression answers the same for the same attributes, however many others it read in between.
//   * One that compiles still compiles wrapped in parentheses, and answers as it did; joined to itself by "and" it
//     answers as it did alone (unless it ends in a bare '.', a field the reference reads only at the very end).

#include "fuzz_common.h"
#include "shared/search/vset_filter.h"

#include <array>
#include <string>
#include <string_view>

namespace ss = socketley::search;

namespace
{

constexpr std::array<std::string_view, 5> fixed = {
    R"({"a": 1, "b": "x", "c": [1, "y", [2]], "d": true, "e": null, "f": {"g": 1}, "s": "q\"t"})",
    R"({"a": -2.5e3, "b": "", "c": [], "d": false, "n": 7})",
    R"({"a": "1", "a": 2})",
    R"([1, 2])",
    R"({"a": 1)",
};

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size > (16u << 10)) return 0;
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    const size_t nul = in.find('\0');
    const std::string_view text = in.substr(0, nul);
    const std::string_view json = nul == std::string_view::npos ? fixed[size % fixed.size()] : in.substr(nul + 1);

    size_t at = 0;
    const auto f = ss::vset_filter::compile(text, at);
    if (!f)
    {
        FUZZ_CHECK(at <= text.size(), "a refusal quoting from past the end of the expression");
        return 0;
    }
    const bool first = f->test(json);
    for (const std::string_view other : fixed) (void)f->test(other);
    FUZZ_CHECK(f->test(json) == first, "the same attributes answered differently a second time");

    // A '.' ending the text is a field of no name, as the reference reads its string's terminator, and one nowhere else.
    if (text.back() == '.') return 0;
    const std::string wrapped = "( " + std::string(text) + " )";
    const auto w = ss::vset_filter::compile(wrapped, at);
    FUZZ_CHECK(w != nullptr, "an expression that compiles refused once in parentheses");
    if (w) FUZZ_CHECK(w->test(json) == first, "parentheses changed the answer");

    const std::string twice = wrapped + " and " + wrapped;
    const auto t = ss::vset_filter::compile(twice, at);
    FUZZ_CHECK(t != nullptr, "an expression that compiles refused joined to itself");
    if (t) FUZZ_CHECK(t->test(json) == first, "an expression and itself answered unlike the expression");
    return 0;
}
