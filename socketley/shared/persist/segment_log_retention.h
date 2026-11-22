#pragma once
// Which of a log's oldest segments retention lets go: by time (every record older than retention.ms), by size (the
// log over retention.bytes without it), or below the log's start (DeleteRecords); never the one the durable end lies
// in, nor the last, so what a reader may be handed is never let go under it. Pure, so a test reads it as a table.
#include <cstddef>
#include <cstdint>
#include <vector>

namespace socketley::seglog
{

struct retention_facts
{
    int64_t base{0};
    uint64_t size{0};
    int64_t max_ts{-1};
};

// How many segments from the front may go.
inline size_t segments_to_let_go(const std::vector<retention_facts>& segs, int64_t start, int64_t durable_seg,
                                 int64_t now_ms, int64_t retention_ms, int64_t retention_bytes)
{
    uint64_t total = 0;
    for (const auto& s : segs)
        total += s.size;
    size_t n = 0;
    while (n + 1 < segs.size())
    {
        const retention_facts& s = segs[n];
        if (s.base >= durable_seg)
            break;
        const int64_t next_base = segs[n + 1].base;
        const bool old = retention_ms >= 0 && s.max_ts >= 0 && s.max_ts < now_ms - retention_ms;
        const bool big = retention_bytes >= 0 && total - s.size >= static_cast<uint64_t>(retention_bytes);
        const bool below = next_base <= start;
        if (!old && !big && !below)
            break;
        total -= s.size;
        ++n;
    }
    return n;
}

}   // namespace socketley::seglog
