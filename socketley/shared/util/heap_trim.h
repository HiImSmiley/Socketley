#pragma once
// The heap a burst freed handed back to the kernel, at most once a minute and only where enough of it lies idle, as
// glibc keeps freed memory below the top of its arenas for the process that freed it.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstddef>
#include <malloc.h>
#include <system_error>
#include <thread>

namespace heap_trim
{

inline constexpr size_t idle_floor = 4u << 20;

// A block up to `bytes` kept in the heap, one past it mapped and unmapped, and free room past it at an arena's top handed
// back at the free: glibc would raise both bounds to the largest block freed, and malloc_trim does not shrink the top of
// another thread's arena, so a worker kept 8 MB its thread had freed (a metrics runtime, 2026-12-16).
inline void pin(size_t bytes)
{
#if defined(__GLIBC__)
    const int b = static_cast<int>(std::min<size_t>(bytes, INT_MAX));
    mallopt(M_MMAP_THRESHOLD, b);
    mallopt(M_TRIM_THRESHOLD, b);
#else
    (void)bytes;
#endif
}

inline void tick(std::chrono::steady_clock::time_point now)
{
    static std::chrono::steady_clock::time_point next{};
    static std::atomic<bool> busy{false};
    if (now < next)
        return;
    next = now + std::chrono::seconds(60);
#if defined(__GLIBC__)
    // Both calls walk every free chunk, tens of milliseconds after a burst of small frees, so a thread of its own
    // walks them while the loop answers from its thread cache.
    if (busy.exchange(true, std::memory_order_acq_rel))
        return;
    try
    {
        std::thread([] {
            if (mallinfo2().fordblks >= idle_floor)
                malloc_trim(0);
            busy.store(false, std::memory_order_release);
        }).detach();
    }
    catch (const std::system_error&)
    {
        busy.store(false, std::memory_order_release);
    }
#endif
}

}   // namespace heap_trim
