#pragma once
// Where a copy goes and when a balance stops, decided once for everything a cluster spreads over its nodes: the
// daemon's runtime replicas (cluster_state) and a stream's partition replicas (stream_nodes_run).

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <optional>

namespace socketley::cluster
{

// The candidate with the least load among those that may take a copy, the first of them on a tie, so the lowest id of
// a range in id order; nullptr when none may. `load` gives a candidate's load, or nothing for one that may not.
template <class Range, class Load>
auto least_loaded(const Range& candidates, Load&& load) -> decltype(&*std::begin(candidates))
{
    decltype(&*std::begin(candidates)) best = nullptr;
    decltype(load(*std::begin(candidates))) least;
    for (const auto& c : candidates)
    {
        auto l = load(c);
        if (!l || (best && !(*l < *least)))
            continue;
        best  = &c;
        least = std::move(l);
    }
    return best;
}

// A balance leaves the nodes alone once the fullest and the emptiest are within a tenth of the mean, or within `slack`
// where a tenth of little is nothing.
constexpr bool balanced(uint64_t fullest, uint64_t emptiest, uint64_t mean, uint64_t slack = 0)
{
    return fullest - emptiest <= std::max(slack, mean / 10);
}

// A move from the fullest node closes the gap without passing it: the node it leaves is less full than it was, and the
// node it reaches is then no fuller than that, so no later balance moves it back.
constexpr bool closes_gap(uint64_t fullest_before, uint64_t fullest_after, uint64_t other_after)
{
    return fullest_after < fullest_before && other_after <= fullest_after;
}

}   // namespace socketley::cluster
