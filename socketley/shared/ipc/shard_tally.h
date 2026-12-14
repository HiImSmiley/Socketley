#pragma once
// Counts the shards of one runtime keep under a key in the region they share (runtime_instance::shared_region_size),
// each shard in a row of its own, so one reads what the others count where it stands instead of being told: idp's
// attempts in flight at an address or an account, of which every sign-in told each other shard twice, waking its loop.
// Keys that share a slot share its count, which only ever counts too many.
#include <atomic>
#include <cstdint>
#include <string_view>

namespace shard_tally
{

inline constexpr uint32_t slot_count = 4096;
inline constexpr uint32_t max_shards = 32;

struct region
{
    std::atomic<uint16_t> n[max_shards][slot_count];
};
static_assert(std::atomic<uint16_t>::is_always_lock_free);

inline uint32_t slot_of(std::string_view key)
{
    uint64_t h = 14695981039346656037ull;
    for (const unsigned char c : key)
        h = (h ^ c) * 1099511628211ull;
    return static_cast<uint32_t>(h % slot_count);
}

inline void add(region& r, uint32_t shard, uint32_t slot)
{
    if (shard < max_shards)
        r.n[shard][slot].fetch_add(1, std::memory_order_relaxed);
}

inline void sub(region& r, uint32_t shard, uint32_t slot)
{
    if (shard >= max_shards)
        return;
    std::atomic<uint16_t>& c = r.n[shard][slot];
    uint16_t v = c.load(std::memory_order_relaxed);
    while (v && !c.compare_exchange_weak(v, static_cast<uint16_t>(v - 1), std::memory_order_relaxed)) {}
}

// What the first `shards` shards but `shard` count under `slot`.
inline uint32_t others(const region& r, uint32_t shard, uint32_t shards, uint32_t slot)
{
    uint32_t sum = 0;
    for (uint32_t i = 0; i < shards && i < max_shards; ++i)
        if (i != shard)
            sum += r.n[i][slot].load(std::memory_order_relaxed);
    return sum;
}

// For a shard that starts again after its process died: what it counted is gone with the attempts it counted.
inline void reclaim(region& r, uint32_t shard)
{
    if (shard < max_shards)
        for (auto& c : r.n[shard])
            c.store(0, std::memory_order_relaxed);
}

}   // namespace shard_tally
