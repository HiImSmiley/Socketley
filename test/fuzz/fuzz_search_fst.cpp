// Fuzz target: the search library's finite state transducer (socketley/shared/search/fst.h), the term dictionary a
// segment keeps and a reader walks in place.
//
// The first input byte picks the mode:
//   even  the rest is handed to fst_reader::open as bytes a segment file held, then looked up, ranged and searched
//   odd   the rest is a list of keys (one a line), built into a transducer and read back, whole and truncated
//
// Properties checked, beyond "did it crash":
//   * a walk over damaged bytes ends, and reads nothing past them (the sanitizers see that);
//   * a built transducer maps every key to its value and nothing else: get() of each key, of a key one byte longer
//     and of one cut short; range() gives exactly the keys in order; a prefix search exactly the keys with it;
//   * a truncated transducer is refused or read without a read past its end.
//
// WHAT THIS TARGET DOES NOT COVER: the automata the typo walk builds (levenshtein's, tested in test_search_engine
// against a naive distance), and the segment around the dictionary (fuzz_search_segment).

#include "fuzz_common.h"
#include "shared/search/fst.h"

#include <algorithm>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace
{

using socketley::search::fst_builder;
using socketley::search::fst_prefix;
using socketley::search::fst_reader;

constexpr size_t most_keys = 4096;

// Every key a reader gives, up to a bound, the order checked.
std::vector<std::pair<std::string, uint64_t>> all_of(const fst_reader& r, size_t bound)
{
    std::vector<std::pair<std::string, uint64_t>> out;
    r.range("", "", [&](std::string_view k, uint64_t v) {
        out.emplace_back(std::string(k), v);
        return out.size() < bound;
    });
    return out;
}

void damaged(std::string_view bytes)
{
    fst_reader r;
    if (!r.open(bytes))
        return;
    const auto keys = all_of(r, 1u << 16);
    for (size_t i = 0; i < keys.size() && i < 64; ++i)
    {
        (void)r.get(keys[i].first);
        size_t n = 0;
        r.search(fst_prefix(keys[i].first.substr(0, 1)), [&](std::string_view, uint64_t) { return ++n < 1024; });
    }
    (void)r.get(bytes.substr(0, std::min<size_t>(bytes.size(), 8)));
    size_t n = 0;
    r.range(bytes.substr(0, 2), bytes.substr(0, 4), [&](std::string_view, uint64_t) { return ++n < 1024; });
}

void built(std::string_view text)
{
    std::set<std::string> keys;
    size_t at = 0;
    while (at <= text.size() && keys.size() < most_keys)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        keys.emplace(text.substr(at, nl - at));
        at = nl + 1;
    }
    fst_builder b;
    uint64_t value = 0;
    std::vector<std::pair<std::string, uint64_t>> want;
    for (const std::string& k : keys)
    {
        value += 1 + k.size() * 7;
        FUZZ_CHECK(b.add(k, value), "keys in ascending order are taken");
        want.emplace_back(k, value);
    }
    const std::string bytes = b.finish();
    fst_reader r;
    FUZZ_CHECK(r.open(bytes), "a built transducer opens");
    FUZZ_CHECK(r.size() == want.size(), "it holds as many keys as were added");
    for (const auto& [k, v] : want)
    {
        const auto got = r.get(k);
        FUZZ_CHECK(got && *got == v, "every key gives its value");
        const std::string longer = k + '\x7f';
        if (!keys.count(longer))
            FUZZ_CHECK(!r.get(longer), "a key one byte longer is not there");
        if (!k.empty() && !keys.count(k.substr(0, k.size() - 1)))
            FUZZ_CHECK(!r.get(k.substr(0, k.size() - 1)), "a key cut short is not there");
    }
    FUZZ_CHECK(all_of(r, want.size() + 1) == want, "a range over everything gives the keys in order");
    if (!want.empty())
    {
        const std::string p = want[want.size() / 2].first.substr(0, 2);
        std::vector<std::string> got, expect;
        r.search(fst_prefix(p), [&](std::string_view k, uint64_t) {
            got.emplace_back(k);
            return got.size() <= want.size();
        });
        for (const auto& kv : want)
            if (kv.first.compare(0, p.size(), p) == 0)
                expect.push_back(kv.first);
        FUZZ_CHECK(got == expect, "a prefix search gives exactly the keys with that prefix");
    }
    // An empty end means none, so the last key is not empty: two keys at least.
    if (want.size() >= 2)
    {
        std::vector<std::string> ranged;
        r.range(want.front().first, want.back().first, [&](std::string_view k, uint64_t) {
            ranged.emplace_back(k);
            return ranged.size() <= want.size();
        });
        FUZZ_CHECK(ranged.size() + 1 == want.size(), "a range [first, last) leaves out only the last");
    }
    // Truncated, the bytes are refused or read without a read past their end.
    for (size_t cut : {bytes.size() / 2, bytes.size() > 0 ? bytes.size() - 1 : 0})
        damaged(std::string_view(bytes).substr(0, cut));
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const std::string_view rest(reinterpret_cast<const char*>(fuzz::never_null(data)) + 1, size - 1);
    if ((data[0] & 1) == 0)
        damaged(rest);
    else
        built(rest);
    return 0;
}
