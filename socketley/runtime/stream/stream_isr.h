#pragma once
// The decisions of replication as pure functions, no clock, no sockets and no log, so a simulation drives them with
// its own time and faults (8.5; as the controller's Raft core is tested): which replicas are in sync, where the high
// watermark stands, and who leads a partition when its leader's node is gone.
//
// Faults a simulation turns on to see that its checks catch them, compiled only into a test build
// (SOCKETLEY_ISR_FAULTS), as SOCKETLEY_RAFT_FAULTS has them for the controller.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <vector>

namespace socketley::stream::isr
{

#ifdef SOCKETLEY_ISR_FAULTS
enum fault : uint32_t
{
    fault_hw_past_isr        = 1u << 0,   // the watermark passes a member's end
    fault_never_shrink       = 1u << 1,   // a lagging member stays in sync
    fault_elect_outside_isr  = 1u << 2,   // a leader chosen from outside the in-sync set without leave
    fault_expand_behind_hw   = 1u << 3,   // a member taken back before it reached the watermark
};
inline uint32_t faults = 0;
#define SOCKETLEY_ISR_FAULT(f) ((::socketley::stream::isr::faults & (f)) != 0)
#else
#define SOCKETLEY_ISR_FAULT(f) false
#endif

struct follower
{
    int64_t end{-1};          // its log's end as its last fetch said; -1 not heard
    int64_t caught_ms{-1};    // when its end last reached the leader's; -1 never
};

// The high watermark: the least end among the in-sync replicas, the leader's own `leader_end` among them, never
// below `hw` (it does not go back).
inline int64_t watermark(int64_t hw, int64_t leader_end, int32_t leader, const std::vector<int32_t>& in_sync,
                         const std::map<int32_t, follower>& followers)
{
    int64_t w = leader_end;
    for (const int32_t r : in_sync)
    {
        if (r == leader)
            continue;
        const auto it = followers.find(r);
        const int64_t end = it == followers.end() || it->second.end < 0 ? std::max<int64_t>(hw, 0) : it->second.end;
        if (!SOCKETLEY_ISR_FAULT(fault_hw_past_isr))
            w = std::min(w, end);
    }
    return std::max(hw, w);
}

// The in-sync set the leader should have now: a member not caught up for `lag_ms` leaves, a replica whose end has
// reached the watermark joins; the leader is always in it.
inline std::vector<int32_t> next_in_sync(int64_t now_ms, int64_t lag_ms, int64_t hw, int32_t leader,
                                         const std::vector<int32_t>& replicas, const std::vector<int32_t>& in_sync,
                                         const std::map<int32_t, follower>& followers)
{
    std::vector<int32_t> next;
    for (const int32_t r : replicas)
    {
        if (r == leader)
        {
            next.push_back(r);
            continue;
        }
        const bool in = std::find(in_sync.begin(), in_sync.end(), r) != in_sync.end();
        const auto it = followers.find(r);
        const follower f = it == followers.end() ? follower{} : it->second;
        if (in)
        {
            const bool lagging = f.caught_ms >= 0 && now_ms - f.caught_ms > lag_ms;
            if (!lagging || SOCKETLEY_ISR_FAULT(fault_never_shrink))
                next.push_back(r);
        }
        // Taken back once its end reached the watermark -- and it caught up within the lag bound: an end is only what
        // its last fetch said, and a follower gone while caught up (an idle partition's end the watermark) was taken
        // back the moment it left, holding the next acks=all write for another lag on a replica that fetched nothing.
        else if ((f.end >= 0 && hw >= 0 && f.end >= hw && f.caught_ms >= 0 && now_ms - f.caught_ms <= lag_ms) ||
                 (f.end >= 0 && SOCKETLEY_ISR_FAULT(fault_expand_behind_hw)))
            next.push_back(r);
    }
    return next;
}

// Who leads when the leader's node is gone: the first in-sync member on a node that lives; none → the first live
// replica when an unclean election is allowed, else -1 (the partition waits for an in-sync member to come back).
inline int32_t elect(const std::vector<int32_t>& replicas, const std::vector<int32_t>& in_sync,
                     const std::function<bool(int32_t)>& alive, bool unclean)
{
    for (const int32_t r : in_sync)
        if (alive(r))
            return r;
    if (unclean || SOCKETLEY_ISR_FAULT(fault_elect_outside_isr))
        for (const int32_t r : replicas)
            if (alive(r))
                return r;
    return -1;
}

}   // namespace socketley::stream::isr
