#pragma once
// Questions the shards of one runtime post to the region they share, so the shard that gets a slot (shard_slots.h)
// answers those of every shard in one batch: idp's password checks, which scrypt makes four at once in the time of one
// or two, where each shard batching only its own made most of them alone.
//
// A cell's word holds its generation above its state, so an answer for a cell given back and taken again is refused.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

#include "shard_slots.h"

namespace shard_batch
{

inline constexpr uint32_t cell_count = 64;
inline constexpr size_t   key_bytes = 256, value_bytes = 256;

enum : uint32_t
{
    st_free    = 0,
    st_filling = 1,
    st_posted  = 2,
    st_taken   = 3,
    st_no      = 4,
    st_yes     = 5,
};

struct cell
{
    std::atomic<uint32_t> word;
    std::atomic<uint32_t> owner;   // the posting shard's index + 1
    std::atomic<uint32_t> taker;   // the answering shard's index + 1
    std::atomic<uint64_t> seq;     // the order of posting, oldest answered first
    uint16_t key_len;
    uint16_t value_len;
    char     key[key_bytes];
    char     value[value_bytes];
};

struct region
{
    std::atomic<uint64_t> next_seq;
    cell                  cells[cell_count];
};
static_assert(std::atomic<uint64_t>::is_always_lock_free);

// A cell and the generation it was posted in.
struct ref
{
    uint32_t i{cell_count};
    uint32_t gen{0};
    explicit operator bool() const { return i < cell_count; }
};

inline uint32_t state_of(uint32_t word) { return word & 7u; }
inline uint32_t gen_of(uint32_t word) { return word >> 3; }
inline uint32_t word_of(uint32_t gen, uint32_t st) { return (gen << 3) | st; }

// The question (key, value) in a free cell, or none where every cell is in use or it does not fit.
inline ref post(region& r, uint32_t shard, std::string_view key, std::string_view value)
{
    if (key.size() > key_bytes || value.size() > value_bytes)
        return {};
    for (uint32_t i = 0; i < cell_count; ++i)
    {
        cell& c = r.cells[i];
        uint32_t w = c.word.load(std::memory_order_relaxed);
        if (state_of(w) != st_free ||
            !c.word.compare_exchange_strong(w, word_of(gen_of(w), st_filling), std::memory_order_acquire))
            continue;
        c.owner.store(shard + 1, std::memory_order_relaxed);
        c.taker.store(0, std::memory_order_relaxed);
        c.key_len = static_cast<uint16_t>(key.size());
        c.value_len = static_cast<uint16_t>(value.size());
        std::memcpy(c.key, key.data(), key.size());
        std::memcpy(c.value, value.data(), value.size());
        c.seq.store(r.next_seq.fetch_add(1, std::memory_order_relaxed), std::memory_order_relaxed);
        c.word.store(word_of(gen_of(w), st_posted), std::memory_order_release);
        return {i, gen_of(w)};
    }
    return {};
}

// The cell's state while it is still the question `q` asked, st_free once it is not.
inline uint32_t state(const region& r, ref q)
{
    const uint32_t w = r.cells[q.i].word.load(std::memory_order_acquire);
    return gen_of(w) == q.gen ? state_of(w) : st_free;
}

// Up to `most` posted questions taken by `shard` into `out`: `own` first where it still waits, then the oldest.
inline size_t take(region& r, uint32_t shard, ref own, ref* out, size_t most)
{
    size_t n = 0;
    const auto grab = [&](uint32_t i) {
        cell& c = r.cells[i];
        uint32_t w = c.word.load(std::memory_order_acquire);
        if (state_of(w) != st_posted ||
            !c.word.compare_exchange_strong(w, word_of(gen_of(w), st_taken), std::memory_order_acquire))
            return false;
        c.taker.store(shard + 1, std::memory_order_relaxed);
        out[n++] = {i, gen_of(w)};
        return true;
    };
    if (own && n < most && state(r, own) == st_posted)
        if (!grab(own.i)) {}
    while (n < most)
    {
        uint32_t oldest = cell_count;
        uint64_t at = UINT64_MAX;
        for (uint32_t i = 0; i < cell_count; ++i)
            if (const uint32_t w = r.cells[i].word.load(std::memory_order_relaxed); state_of(w) == st_posted)
                if (const uint64_t s = r.cells[i].seq.load(std::memory_order_relaxed); s < at)
                {
                    at = s;
                    oldest = i;
                }
        if (oldest == cell_count)
            break;
        if (!grab(oldest)) {}
    }
    return n;
}

inline std::string_view key_of(const region& r, ref q)
{
    const cell& c = r.cells[q.i];
    return {c.key, std::min<size_t>(c.key_len, key_bytes)};
}

inline std::string_view value_of(const region& r, ref q)
{
    const cell& c = r.cells[q.i];
    return {c.value, std::min<size_t>(c.value_len, value_bytes)};
}

// The answer to a question taken, refused where its cell was given back meanwhile.
inline bool answer(region& r, ref q, bool yes)
{
    uint32_t w = word_of(q.gen, st_taken);
    const uint32_t to = word_of(q.gen, yes ? st_yes : st_no);
    return r.cells[q.i].word.compare_exchange_strong(w, to, std::memory_order_release);
}

// The cell of an answered question given back, its value wiped, under the next generation.
inline void give_back(region& r, ref q)
{
    cell& c = r.cells[q.i];
    std::memset(c.value, 0, value_bytes);
    c.word.store(word_of(q.gen + 1, st_free), std::memory_order_release);
}

// For a shard that starts again after its process died: its questions given back, those it had taken posted again.
inline void reclaim(region& r, uint32_t shard)
{
    for (cell& c : r.cells)
    {
        uint32_t w = c.word.load(std::memory_order_acquire);
        if (state_of(w) == st_free)
            continue;
        if (c.owner.load(std::memory_order_relaxed) == shard + 1)
        {
            std::memset(c.value, 0, value_bytes);
            c.word.store(word_of(gen_of(w) + 1, st_free), std::memory_order_release);
        }
        else if (state_of(w) == st_taken && c.taker.load(std::memory_order_relaxed) == shard + 1)
        {
            if (!c.word.compare_exchange_strong(w, word_of(gen_of(w), st_posted), std::memory_order_release)) {}
        }
    }
}

// The answer to `own`, its cell given back, made by the shard that took it or here once one of the first `n` slots is
// free, in a batch with whatever else waits, which `judge(region, questions, count, answers)` answers.
template <class Judge>
bool await(region& r, shard_slots::region& s, ref own, uint32_t n, uint32_t shard, size_t most, Judge&& judge)
{
    ref batch[16];
    bool yes[16];
    most = most < 1 ? 1 : (most > 16 ? 16 : most);
    std::chrono::steady_clock::time_point taken_at{};
    for (;;)
    {
        // Read before the state, so a give-back after it wakes the wait below at once.
        const uint32_t seen = s.released.load(std::memory_order_acquire);
        const uint32_t st = state(r, own);
        if (st == st_yes || st == st_no || st == st_free)
        {
            if (st != st_free)
                give_back(r, own);
            return st == st_yes;
        }
        // Taken five seconds ago and still not answered, its taker died: it is asked again, and either answer is right.
        if (st == st_taken)
        {
            const auto now = std::chrono::steady_clock::now();
            if (taken_at == std::chrono::steady_clock::time_point{})
                taken_at = now;
            else if (now - taken_at > std::chrono::seconds(5))
            {
                uint32_t w = word_of(own.gen, st_taken);
                const uint32_t to = word_of(own.gen, st_posted);
                if (r.cells[own.i].word.compare_exchange_strong(w, to, std::memory_order_acq_rel))
                    taken_at = {};
                continue;
            }
        }
        if (st == st_posted)
            if (const int slot = shard_slots::try_acquire(s, n, shard); slot >= 0)
            {
                if (const size_t k = take(r, shard, own, batch, most))
                {
                    judge(r, batch, k, yes);
                    for (size_t i = 0; i < k; ++i)
                        if (!answer(r, batch[i], yes[i])) {}
                }
                shard_slots::release(s, static_cast<uint32_t>(slot));
                continue;
            }
        s.waiting.fetch_add(1, std::memory_order_seq_cst);
        shard_slots::futex_wait(s.released, seen);
        s.waiting.fetch_sub(1, std::memory_order_relaxed);
    }
}

}   // namespace shard_batch
