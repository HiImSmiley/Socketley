#pragma once
// Slots the shards of one runtime take turns on through the region they share (runtime_instance::shared_region_size),
// so work bounded per runtime -- idp's scrypt tables -- runs on whichever shard has it while another shard's core idles.
// A slot names its holder, so a shard that died holding one gives it back when it comes up again.
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace shard_slots
{

inline constexpr uint32_t max_slots = 32;

struct region
{
    std::atomic<uint32_t> released;   // bumped at every give-back, the word a waiter sleeps on
    std::atomic<uint32_t> waiting;    // threads asleep on it, so a give-back nobody waits for makes no call
    std::atomic<uint32_t> holder[max_slots];   // 0 free, else the holding shard's index + 1
};
static_assert(std::atomic<uint32_t>::is_always_lock_free);

inline region* adopt(void* base, size_t len)
{
    return base && len >= sizeof(region) ? static_cast<region*>(base) : nullptr;
}

// The futex is shared, not private: the word is one mapping in several processes.
inline void futex_wait(std::atomic<uint32_t>& w, uint32_t seen)
{
    // A second at most, so a give-back whose process died before its wake leaves nobody asleep for good.
    const timespec second{1, 0};
    ::syscall(SYS_futex, reinterpret_cast<uint32_t*>(&w), FUTEX_WAIT, seen, &second, nullptr, 0);
}

inline void futex_wake(std::atomic<uint32_t>& w, int n)
{
    ::syscall(SYS_futex, reinterpret_cast<uint32_t*>(&w), FUTEX_WAKE, n, nullptr, nullptr, 0);
}

// One of the first `n` slots for `shard` if one is free now, else -1.
inline int try_acquire(region& r, uint32_t n, uint32_t shard)
{
    n = n < 1 ? 1 : (n > max_slots ? max_slots : n);
    for (uint32_t i = 0; i < n; ++i)
    {
        uint32_t free = 0;
        if (r.holder[i].load(std::memory_order_relaxed) == 0 &&
            r.holder[i].compare_exchange_strong(free, shard + 1, std::memory_order_acquire))
            return static_cast<int>(i);
    }
    return -1;
}

// One of the first `n` slots for `shard`, waiting until one is free; its number, which release() takes.
inline uint32_t acquire(region& r, uint32_t n, uint32_t shard)
{
    for (;;)
    {
        const uint32_t seen = r.released.load(std::memory_order_acquire);
        if (const int i = try_acquire(r, n, shard); i >= 0)
            return static_cast<uint32_t>(i);
        r.waiting.fetch_add(1, std::memory_order_seq_cst);
        futex_wait(r.released, seen);
        r.waiting.fetch_sub(1, std::memory_order_relaxed);
    }
}

// Every waiter woken, as some wait for a slot and others for an answer a batch just gave (shard_batch.h).
inline void release(region& r, uint32_t slot)
{
    r.holder[slot].store(0, std::memory_order_release);
    r.released.fetch_add(1, std::memory_order_seq_cst);
    if (r.waiting.load(std::memory_order_seq_cst))
        futex_wake(r.released, INT_MAX);
}

// Every slot `shard` holds given back, for a shard that starts again after one of its processes died holding some.
inline void reclaim(region& r, uint32_t shard)
{
    bool any = false;
    for (uint32_t i = 0; i < max_slots; ++i)
    {
        uint32_t mine = shard + 1;
        any |= r.holder[i].compare_exchange_strong(mine, 0, std::memory_order_release);
    }
    if (any)
    {
        r.released.fetch_add(1, std::memory_order_seq_cst);
        futex_wake(r.released, INT_MAX);
    }
}

// Holds a slot for the life of a scope.
class held
{
public:
    held(region* r, uint32_t n, uint32_t shard) : m_r(r), m_slot(r ? acquire(*r, n, shard) : 0) {}
    ~held()
    {
        if (m_r)
            release(*m_r, m_slot);
    }
    held(const held&) = delete;
    held& operator=(const held&) = delete;

private:
    region* m_r;
    uint32_t m_slot;
};

}   // namespace shard_slots
