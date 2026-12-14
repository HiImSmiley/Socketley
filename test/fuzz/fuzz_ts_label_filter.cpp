// Fuzz target: the label filters of the cache's time series (socketley/shared/util/ts_filter.h), which TS.MGET,
// TS.MRANGE, TS.MREVRANGE, TS.QUERYINDEX and TS.QUERYLABELS select series by.
//
// Reachable by any client of a cache: every argument after FILTER is one of these expressions.
//
// The input is NUL-separated: the expressions first, then after an empty one the label pairs of a series, name and
// value by turns.
//
// What must hold, beside no report from the sanitizers:
//
//   * A query either parses or is refused as failed or as having no positive matcher, and a parsed one has one.
//   * Every equality carries the value it was given (an empty one for a label that must be absent).
//   * Matching a series never depends on the order its labels are given in.
//   * A positive equality that passes names a value the series has; a "label must be absent" one passes only a series
//     without that label.

#include "fuzz_common.h"
#include "shared/util/ts_filter.h"

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace tsf = socketley::tsf;

namespace
{

using labels_t = std::vector<std::pair<std::string, std::string>>;

bool run(const std::vector<tsf::matcher>& q, const labels_t& ls)
{
    return tsf::passes(q, [&](std::string_view name, auto&& f) {
        for (const auto& [k, v] : ls)
            if (k == name) f(v);
    });
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size > (16u << 10))
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    std::vector<std::string_view> parts;
    size_t at = 0;
    while (at <= in.size())
    {
        const size_t nul = in.find('\0', at);
        parts.push_back(in.substr(at, nul == std::string_view::npos ? in.size() - at : nul - at));
        if (nul == std::string_view::npos) break;
        at = nul + 1;
    }
    std::vector<std::string_view> exprs;
    size_t i = 0;
    for (; i < parts.size() && !parts[i].empty(); ++i) exprs.push_back(parts[i]);
    labels_t ls;
    for (++i; i + 1 < parts.size(); i += 2)
        if (tsf::valid_label(parts[i], parts[i + 1])) ls.emplace_back(std::string(parts[i]), std::string(parts[i + 1]));

    std::vector<tsf::matcher> q;
    const auto e = tsf::parse(exprs.begin(), exprs.end(), q);
    if (e != tsf::parse_error::none)
    {
        FUZZ_CHECK(e == tsf::parse_error::failed || e == tsf::parse_error::no_matcher, "an unknown refusal");
        return 0;
    }
    FUZZ_CHECK(!q.empty(), "a query of no matchers");
    FUZZ_CHECK(std::any_of(q.begin(), q.end(), [](const tsf::matcher& m) { return m.positive(); }),
               "a query with no positive matcher");
    for (const auto& m : q)
        FUZZ_CHECK(m.list || !m.values.empty(), "an equality without its value");

    const bool pass = run(q, ls);
    labels_t rev(ls.rbegin(), ls.rend());
    FUZZ_CHECK(run(q, rev) == pass, "matching that depends on the labels' order");
    if (pass)
        for (const auto& m : q)
        {
            if (m.dead) FUZZ_CHECK(false, "a dead matcher that passed");
            if (!m.list && !m.negate && !m.values[0].empty())
                FUZZ_CHECK(std::any_of(ls.begin(), ls.end(), [&](const auto& p) { return p.first == m.label && p.second == m.values[0]; }),
                           "an equality passed by a series without its value");
            if (!m.list && !m.negate && m.values[0].empty())
                FUZZ_CHECK(std::none_of(ls.begin(), ls.end(), [&](const auto& p) { return p.first == m.label; }),
                           "an absence passed by a series with the label");
        }
    return 0;
}
