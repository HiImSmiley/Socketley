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
    // A copy indexes its own entries: the slots point into the table they were made for.
    top_k(const top_k& o) : m_k(o.m_k), m_total(o.m_total)
    {
        m_heap.reserve(m_k);
        for (const entry& e : o.m_heap)
            push(e);
    }
    top_k& operator=(const top_k& o)
    {
        if (this != &o)
        {
            top_k t(o);
            *this = std::move(t);
        }
        return *this;
    }
    top_k(top_k&&) noexcept = default;
    top_k& operator=(top_k&&) noexcept = default;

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
            push({std::string(item), n, 0});
            return;
        }
        // The least counted gives its counter up; what it had stays as the newcomer's error. Its node in the index is
        // renamed rather than freed and made again, so a newcomer allocates nothing.
        entry& least = m_heap.front();
        auto node = m_at.extract(least.item);
        least.error = least.count;
        least.count += n;
        least.item.assign(item);
        node.key().assign(item);
        node.mapped() = 0;
        m_slot[0] = &m_at.insert(std::move(node)).position->second;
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
        m_slot.clear();
        m_at.clear();
        for (entry& e : v)
            push(std::move(e));
    }

    uint64_t total() const { return m_total; }
    size_t   size() const { return m_heap.size(); }
    size_t   capacity() const { return m_k; }

    void clear()
    {
        m_heap.clear();
        m_slot.clear();
        m_at.clear();
        m_total = 0;
    }

private:
    uint64_t floor() const { return m_heap.size() < m_k || m_heap.empty() ? 0 : m_heap.front().count; }

    void push(entry e)
    {
        m_heap.push_back(std::move(e));
        m_slot.push_back(&m_at.emplace(m_heap.back().item, m_heap.size() - 1).first->second);
        up(m_heap.size() - 1);
    }
    // A move in the heap tells the index through the slot each entry keeps, without hashing its name again.
    void swap_at(size_t a, size_t b)
    {
        std::swap(m_heap[a], m_heap[b]);
        std::swap(m_slot[a], m_slot[b]);
        *m_slot[a] = a;
        *m_slot[b] = b;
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
    // Where each heap entry's place is written in m_at, beside it; a node's value stays put when the table grows.
    std::vector<size_t*> m_slot;
    std::unordered_map<std::string, size_t, string_hash, string_equal> m_at;
};

}   // namespace socketley
