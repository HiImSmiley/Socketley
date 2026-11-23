#pragma once
// The most frequent items of a stream in fixed memory: Space-Saving (Metwally, Agrawal, El Abbadi 2005). `k` counters;
// an item not counted takes the smallest counter over, inheriting its count as the error it may be overstated by.
// Every item more frequent than n/k is in the table, and each count is at most `error` above the true one.
//
// A min-heap over the counters, so an update is O(log k) and finding the one to take over is O(1). The counters are
// found by an open-addressed index of their keyed hashes, each hash kept beside its counter: an add hashes its item
// once, and a takeover never hashes the item it replaces. A resolver adds every question it answers, two tables of
// it, and a std::unordered_map's three hashings and two divisions a takeover were a share of a cached answer's cost.
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "nh_hash.h"

namespace socketley
{

class top_k
{
public:
    struct entry
    {
        std::string item;
        uint64_t    count{0};
        uint64_t    error{0};   // how much of `count` may belong to items it took over from
    };

    explicit top_k(size_t k) : m_k(k ? k : 1)
    {
        size_t cap = 4;
        while (cap < 2 * m_k)
            cap <<= 1;
        m_index.assign(cap, empty);
        m_mask = cap - 1;
        m_heap.reserve(m_k);
        m_hash.reserve(m_k);
        m_slot.reserve(m_k);
    }
    top_k(const top_k&) = default;
    top_k& operator=(const top_k&) = default;
    top_k(top_k&&) noexcept = default;
    top_k& operator=(top_k&&) noexcept = default;

    // One more of `item`, or `n` more.
    void add(std::string_view item, uint64_t n = 1)
    {
        m_total += n;
        const uint64_t h = nh_hash(item);
        size_t at = h & m_mask;
        for (; m_index[at] != empty; at = (at + 1) & m_mask)
        {
            const uint32_t i = m_index[at];
            if (m_hash[i] == h && m_heap[i].item == item)
            {
                m_heap[i].count += n;
                down(i);
                return;
            }
        }
        if (m_heap.size() < m_k)
        {
            push({std::string(item), n, 0}, h);
            return;
        }
        // The least counted gives its counter up; what it had stays as the newcomer's error. Its string is reused, so a
        // newcomer allocates nothing once the names are no longer than those before them.
        unlink(m_slot[0]);
        entry& least = m_heap.front();
        least.error = least.count;
        least.count += n;
        least.item.assign(item);
        m_hash[0] = h;
        link(0, h);
        down(0);
    }

    // The counters, most counted first; `limit` 0 for all.
    std::vector<entry> top(size_t limit = 0) const
    {
        std::vector<entry> out(m_heap.begin(), m_heap.end());
        std::sort(out.begin(), out.end(), [](const entry& a, const entry& b) {
            return a.count != b.count ? a.count > b.count : a.item < b.item;
        });
        if (limit && out.size() > limit)
            out.resize(limit);
        return out;
    }

    // Another table's counters added to these, as one shard's are summed with another's when read; a merged count's
    // error is the sum of both errors plus, for an item one side lacks, that side's smallest count.
    void merge(const top_k& other)
    {
        struct both
        {
            const entry* mine{nullptr};
            const entry* theirs{nullptr};
        };
        std::unordered_map<std::string_view, both> all;
        for (const entry& e : m_heap)
            all[e.item].mine = &e;
        for (const entry& e : other.m_heap)
            all[e.item].theirs = &e;
        // What a table that never counted an item can say of it: no more than its smallest counter, when full.
        const uint64_t mine_floor = floor(), their_floor = other.floor();
        std::vector<entry> v;
        v.reserve(all.size());
        for (const auto& [item, b] : all)
        {
            entry e{std::string(item), 0, 0};
            e.count = (b.mine ? b.mine->count : mine_floor) + (b.theirs ? b.theirs->count : their_floor);
            e.error = (b.mine ? b.mine->error : mine_floor) + (b.theirs ? b.theirs->error : their_floor);
            v.push_back(std::move(e));
        }
        std::sort(v.begin(), v.end(), [](const entry& a, const entry& b) {
            return a.count != b.count ? a.count > b.count : a.item < b.item;
        });
        if (v.size() > m_k)
            v.resize(m_k);
        const uint64_t total = m_total + other.m_total;
        clear();
        m_total = total;
        for (entry& e : v)
        {
            const uint64_t h = nh_hash(e.item);
            push(std::move(e), h);
        }
    }

    uint64_t total() const { return m_total; }
    size_t   size() const { return m_heap.size(); }
    size_t   capacity() const { return m_k; }

    void clear()
    {
        m_heap.clear();
        m_hash.clear();
        m_slot.clear();
        std::fill(m_index.begin(), m_index.end(), empty);
        m_total = 0;
    }

private:
    static constexpr uint32_t empty = UINT32_MAX;

    uint64_t floor() const { return m_heap.size() < m_k || m_heap.empty() ? 0 : m_heap.front().count; }

    void push(entry e, uint64_t h)
    {
        m_heap.push_back(std::move(e));
        m_hash.push_back(h);
        m_slot.push_back(0);
        const uint32_t i = static_cast<uint32_t>(m_heap.size() - 1);
        link(i, h);
        up(i);
    }
    // Counter i entered in the index under hash h, at the first free place from its own.
    void link(uint32_t i, uint64_t h)
    {
        size_t at = h & m_mask;
        while (m_index[at] != empty)
            at = (at + 1) & m_mask;
        m_index[at] = i;
        m_slot[i] = static_cast<uint32_t>(at);
    }
    // The index's place `at` emptied, and the run behind it closed up so every counter is still found from its own
    // place (linear probing's deletion: an entry moves into the hole when the hole lies between its home and it).
    void unlink(uint32_t at)
    {
        size_t hole = at;
        m_index[hole] = empty;
        for (size_t j = (hole + 1) & m_mask; m_index[j] != empty; j = (j + 1) & m_mask)
        {
            const uint32_t i = m_index[j];
            const size_t home = m_hash[i] & m_mask;
            // Whether home lies cyclically in (hole, j]: then this entry stays where it is.
            const bool stays = hole <= j ? (hole < home && home <= j) : (hole < home || home <= j);
            if (stays)
                continue;
            m_index[hole] = i;
            m_slot[i] = static_cast<uint32_t>(hole);
            m_index[j] = empty;
            hole = j;
        }
    }
    // A move in the heap tells the index through the place each counter keeps, without hashing its name again.
    void swap_at(size_t a, size_t b)
    {
        std::swap(m_heap[a], m_heap[b]);
        std::swap(m_hash[a], m_hash[b]);
        std::swap(m_slot[a], m_slot[b]);
        m_index[m_slot[a]] = static_cast<uint32_t>(a);
        m_index[m_slot[b]] = static_cast<uint32_t>(b);
    }
    void up(size_t i)
    {
        while (i > 0 && m_heap[(i - 1) / 2].count > m_heap[i].count)
        {
            swap_at(i, (i - 1) / 2);
            i = (i - 1) / 2;
        }
    }
    void down(size_t i)
    {
        for (;;)
        {
            size_t least = i;
            const size_t l = 2 * i + 1, r = l + 1;
            if (l < m_heap.size() && m_heap[l].count < m_heap[least].count)
                least = l;
            if (r < m_heap.size() && m_heap[r].count < m_heap[least].count)
                least = r;
            if (least == i)
                return;
            swap_at(i, least);
            i = least;
        }
    }

    size_t m_k;
    uint64_t m_total{0};
    std::vector<entry> m_heap;
    // Beside each counter: its item's hash and its place in m_index.
    std::vector<uint64_t> m_hash;
    std::vector<uint32_t> m_slot;
    // Open addressing over at least twice k places: a counter's number in m_heap, or empty.
    std::vector<uint32_t> m_index;
    size_t m_mask{0};
};

}   // namespace socketley
