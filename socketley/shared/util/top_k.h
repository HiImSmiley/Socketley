#pragma once
// The most frequent items of a stream in fixed memory: Space-Saving (Metwally, Agrawal, El Abbadi 2005). `k` counters;
// an item not counted takes the smallest counter over, inheriting its count as the error it may be overstated by.
// Every item more frequent than n/k is in the table, and each count is at most `error` above the true one.
//
// A min-heap over the counters, so an update is O(log k) and finding the one to take over is O(1).
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "transparent_string.h"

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

    explicit top_k(size_t k) : m_k(k ? k : 1) { m_heap.reserve(m_k); }

    // One more of `item`, or `n` more.
    void add(std::string_view item, uint64_t n = 1)
    {
        m_total += n;
        if (const auto it = m_at.find(item); it != m_at.end())
        {
            m_heap[it->second].count += n;
            down(it->second);
            return;
        }
        if (m_heap.size() < m_k)
        {
            m_heap.push_back({std::string(item), n, 0});
            m_at.emplace(m_heap.back().item, m_heap.size() - 1);
            up(m_heap.size() - 1);
            return;
        }
        // The least counted gives its counter up; what it had stays as the newcomer's error.
        entry& least = m_heap.front();
        m_at.erase(least.item);
        least.error = least.count;
        least.count += n;
        least.item.assign(item);
        m_at.emplace(least.item, 0);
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
        m_total += other.m_total;
        m_heap.clear();
        m_at.clear();
        for (entry& e : v)
        {
            m_heap.push_back(std::move(e));
            m_at.emplace(m_heap.back().item, m_heap.size() - 1);
            up(m_heap.size() - 1);
        }
    }

    uint64_t total() const { return m_total; }
    size_t   size() const { return m_heap.size(); }
    size_t   capacity() const { return m_k; }

    void clear()
    {
        m_heap.clear();
        m_at.clear();
        m_total = 0;
    }

private:
    uint64_t floor() const { return m_heap.size() < m_k || m_heap.empty() ? 0 : m_heap.front().count; }

    void swap_at(size_t a, size_t b)
    {
        std::swap(m_heap[a], m_heap[b]);
        m_at.find(m_heap[a].item)->second = a;
        m_at.find(m_heap[b].item)->second = b;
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
    std::unordered_map<std::string, size_t, string_hash, string_equal> m_at;
};

}   // namespace socketley
