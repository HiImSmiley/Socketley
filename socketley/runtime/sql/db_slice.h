#pragma once
// The loop's share a statement runs before it parks, and the same share for a loop over rows written by hand.
#include <cstdint>
#include <time.h>

namespace socketley::sql::db
{

constexpr uint64_t turn_budget_us = 2000;

// Begun where a hand-written loop resumes; spent() past the budget, so the loop goes on at a later turn and raft's
// heartbeats, the other sessions and the ring are served between.
class turn_slice
{
public:
    // Looked at the clock every 256th row: a row takes well under a microsecond.
    bool spent()
    {
        if ((++m_n & 255) != 0)
            return false;
        return now_us() - m_began >= turn_budget_us;
    }

    // Looked at the clock now, for steps of many rows each.
    bool over() const { return now_us() - m_began >= turn_budget_us; }

private:
    // No <chrono> here: db_exec.h's includers would see std::quoted by ADL beside their own quoted().
    static uint64_t now_us()
    {
        timespec t{};
        clock_gettime(CLOCK_MONOTONIC, &t);
        return static_cast<uint64_t>(t.tv_sec) * 1000000u + static_cast<uint64_t>(t.tv_nsec) / 1000u;
    }
    uint64_t m_began{now_us()};
    uint32_t m_n{0};
};

}   // namespace socketley::sql::db
