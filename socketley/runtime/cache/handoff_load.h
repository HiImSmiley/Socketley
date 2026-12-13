#pragma once
// Whether a shard's load (per mille of a core) warrants giving connections away or refusing them, judged against its
// siblings: a client that saturates first keeps an owner below any fixed mark on one machine and not on another.
#include <cstdint>

namespace cache_handoff
{
// What a sibling's load reads when it cannot be judged: no move goes to it and no mean counts it.
inline constexpr uint32_t unknown = 0xffff;
// A shard is hot from this load on, when it is also hot_halves/2 times the mean of the siblings it can judge.
inline constexpr uint32_t hot_from  = 700;
inline constexpr uint32_t hot_halves = 3;
// A hot shard sheds only to a sibling at least this much less busy.
inline constexpr uint32_t shed_gap = 300;
// A move into a shard is refused from this load on, when it is also take_quarters/4 times the mover's: below the bar
// it sheds at, so what it shed does not come straight back.
inline constexpr uint32_t take_from = 600;
inline constexpr uint32_t take_quarters = 5;

constexpr bool hot(uint32_t self, const uint32_t* sib, uint32_t n)
{
    if (self < hot_from)
        return false;
    uint64_t sum = 0;
    uint32_t judged = 0;
    for (uint32_t i = 0; i < n; ++i)
        if (sib[i] != unknown)
        {
            sum += sib[i];
            ++judged;
        }
    return judged != 0 && 2ull * self * judged >= hot_halves * sum;
}

constexpr bool shed_to(uint32_t self, uint32_t sib) { return sib != unknown && sib + shed_gap <= self; }

// A move into `there` from a shard at `here`: refused when there is nearly hot against here, or cannot be judged.
constexpr bool refuse_move(uint32_t there, uint32_t here)
{
    return there == unknown || (there >= take_from && 4ull * there >= take_quarters * static_cast<uint64_t>(here));
}
}   // namespace cache_handoff
