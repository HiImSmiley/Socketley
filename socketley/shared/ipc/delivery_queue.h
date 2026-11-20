#pragma once
// The requests one target is owed, in order: a bounded queue that drops its oldest past a limit, a window of them in
// flight held by whoever sent them, put back in their place when they must go again, and a pause after failures.
// What it holds is plain bytes, so a runtime saves it in its snapshot as it is.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>

#include "../loop/backlog_gate.h"
#include "../net/reconnect_policy.h"

namespace socketley
{

// A request waiting for its target, numbered so one sent again goes back to where it stood.
struct queued_request
{
    uint64_t    seq{0};
    std::string bytes;
};

struct delivery_queue
{
    std::deque<queued_request> queue;
    uint64_t next_seq{0};
    size_t   inflight{0};
    int64_t  retry_at_ms{0};
    uint64_t delivered{0};
    uint64_t failed{0};
    uint64_t dropped{0};
    backlog_gate gate;
    reconnect_policy pause{200, 5000};

    // A new request at the end, the oldest dropped past `limit`; `full` is said once when dropping begins.
    void push(std::string bytes, size_t limit, const char* full, const char* lost)
    {
        if (!gate.admit(queue.size(), 1, limit, full, lost))
        {
            queue.pop_front();
            ++dropped;
        }
        queue.push_back({++next_seq, std::move(bytes)});
    }
    // A request that was sent and must go again, before every later one.
    void put_back(queued_request q)
    {
        auto at = queue.begin();
        while (at != queue.end() && at->seq < q.seq)
            ++at;
        queue.insert(at, std::move(q));
    }
    // The next try put off by the policy's next pause.
    void back_off(int64_t now) { retry_at_ms = now + pause.next(); }
    // A delivery went through, so the next failure pauses for the first step again.
    void took() { pause.reset(); }
    bool ready(int64_t now, size_t window) const { return !queue.empty() && now >= retry_at_ms && inflight < window; }
};

}   // namespace socketley
