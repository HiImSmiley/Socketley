#pragma once
// Which shards of one runtime hold a key -- mail: a user's IMAP index -- in the region they share
// (runtime_instance::shared_region_size), so a shard that alone holds it writes and reads its files without the lock,
// the stat and the fstat each change took for the shards that might write beside it.
//
// A slot's word holds an epoch above the holders' bits. A shard takes the key by setting its bit, which moves the
// epoch, and then waits out a write the lone holder began before it saw the bit. A holder goes lone only where its bit
// is the only one and the epoch is the one it last read the key's files whole under, so lines a shard wrote and let go
// of since are read first. Keys that share a slot share its bits, which only sends one of them the long way.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string_view>
#include <thread>

namespace shard_holders
{

inline constexpr uint32_t slot_count = 4096;
inline constexpr uint32_t max_shards = 32;
inline constexpr uint64_t no_epoch = UINT64_MAX;

struct slot
{
    std::atomic<uint64_t> word;      // epoch << 32 | the holding shards' bits
    std::atomic<uint32_t> writing;   // the lone holder writing now, its index + 1
    uint32_t pad;
};

struct region
{
    slot slots[slot_count];
};
static_assert(std::atomic<uint64_t>::is_always_lock_free);

inline uint32_t slot_of(std::string_view key)
{
    uint64_t h = 14695981039346656037ull;
    for (const unsigned char c : key)
        h = (h ^ c) * 1099511628211ull;
    return static_cast<uint32_t>((h ^ (h >> 32)) % slot_count);
}

inline uint32_t bit_of(uint32_t shard) { return uint32_t{1} << shard; }

// `shard` holds slot `i` from now, once a lone write begun before is done.
inline void hold(region& r, uint32_t i, uint32_t shard)
{
    slot& s = r.slots[i];
    uint64_t w = s.word.load(std::memory_order_relaxed);
    while (!s.word.compare_exchange_weak(w, (((w >> 32) + 1) << 32) | (w & 0xffffffffu) | bit_of(shard),
                                         std::memory_order_seq_cst))
    {
    }
    // A write is microseconds; one that stays longer is of a holder stopped or dead, whose restart clears the flag
    // (reclaim), and half a minute on, taken as gone.
    const auto from = std::chrono::steady_clock::now();
    for (uint32_t spins = 0; s.writing.load(std::memory_order_seq_cst) != 0; ++spins)
    {
        if (spins < 1000)
            continue;
        if (std::chrono::steady_clock::now() - from > std::chrono::seconds(30))
            break;
        std::this_thread::sleep_for(std::chrono::microseconds(spins < 2000 ? 1 : 1000));
    }
}

inline void let_go(region& r, uint32_t i, uint32_t shard)
{
    r.slots[i].word.fetch_and(~uint64_t{bit_of(shard)}, std::memory_order_seq_cst);
}

// The epoch where `shard` is the only holder of slot `i` now, else no_epoch.
inline uint64_t sole_epoch(const region& r, uint32_t i, uint32_t shard)
{
    const uint64_t w = r.slots[i].word.load(std::memory_order_seq_cst);
    return static_cast<uint32_t>(w) == bit_of(shard) ? w >> 32 : no_epoch;
}

// A lone write begun where `shard` has been the only holder since `epoch`; end_lone() after it, else nothing to end.
inline bool begin_lone(region& r, uint32_t i, uint32_t shard, uint64_t epoch)
{
    if (epoch == no_epoch)
        return false;
    slot& s = r.slots[i];
    s.writing.store(shard + 1, std::memory_order_seq_cst);
    if (sole_epoch(r, i, shard) == epoch)
        return true;
    s.writing.store(0, std::memory_order_release);
    return false;
}

inline void end_lone(region& r, uint32_t i)
{
    r.slots[i].writing.store(0, std::memory_order_release);
}

// For a shard that starts again after its process died: its bits cleared, a lone write it was in ended.
inline void reclaim(region& r, uint32_t shard)
{
    for (slot& s : r.slots)
    {
        if (static_cast<uint32_t>(s.word.load(std::memory_order_relaxed)) & bit_of(shard))
            s.word.fetch_and(~uint64_t{bit_of(shard)}, std::memory_order_seq_cst);
        uint32_t mine = shard + 1;
        if (s.writing.load(std::memory_order_relaxed) == mine)
            if (!s.writing.compare_exchange_strong(mine, 0, std::memory_order_release)) {}
    }
}

}   // namespace shard_holders
