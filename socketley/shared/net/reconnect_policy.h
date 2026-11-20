#pragma once
// How long to wait before trying a target again after failures in a row: the first pause, doubled each time, up to
// the caller's cap, and back to the first once one succeeds. Each caller keeps its own steps and bound.
#include <algorithm>
#include <cstdint>

namespace socketley
{

struct reconnect_policy
{
    int64_t first_ms{200};
    int64_t cap_ms{5000};
    uint32_t failures{0};

    // The pause after one more failure.
    int64_t next()
    {
        const int64_t pause = std::min(cap_ms, first_ms << std::min<uint32_t>(failures, 16));
        ++failures;
        return pause;
    }
    void reset() { failures = 0; }
};

}   // namespace socketley
