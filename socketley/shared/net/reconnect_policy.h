#pragma once
// How long to wait before trying a target again after failures in a row: the first pause, doubled each time, up to
// the caller's cap, plus up to the caller's jitter at random, and back to the first once one succeeds. Each caller
// keeps its own steps and bound.
#include <algorithm>
#include <cstdint>

#include "../util/random_id.h"

namespace socketley
{

struct reconnect_policy
{
    int64_t first_ms{200};
    int64_t cap_ms{5000};
    // Up to this much more at random, so many clients that lost one target together do not come back together.
    int64_t jitter_ms{0};
    uint32_t failures{0};

    // The pause after the n-th failure in a row, the first pause for the first.
    int64_t pause_after(uint32_t n) const
    {
        int64_t pause = std::min(cap_ms, first_ms << std::min<uint32_t>(n > 0 ? n - 1 : 0, 16));
        if (jitter_ms > 0)
            pause += static_cast<int64_t>(random_u64() % static_cast<uint64_t>(jitter_ms));
        return pause;
    }
    // The pause after one more failure.
    int64_t next() { return pause_after(++failures); }
    void reset() { failures = 0; }
};

}   // namespace socketley
