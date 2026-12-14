#pragma once
// Two frequency sketches as Redis 8 keeps them: a count-min sketch (Cormode and Muthukrishnan) of fixed-width counters
// in depth rows, each row placed by MurmurHash2 seeded with its row, and HeavyKeeper's top-k (Gong et al.): buckets
// of fingerprint and count that decay under collisions, and a min-heap of the k heaviest items.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "bloom.h"
#include "murmur.h"

namespace socketley::prob
{

class count_min
{
public:
    uint64_t width{0};
    uint64_t depth{0};
    uint8_t cell{4};
    uint64_t count{0};
    byte_block cells;

    static uint64_t cell_max(uint8_t cell);
    // The counters for `width` by `depth` cells of `cell` bytes, false when they cannot be had.
    bool init(uint64_t width, uint64_t depth, uint8_t cell);
    uint64_t bytes() const { return width * depth * cell; }
    uint64_t get(uint64_t at) const;
    void put(uint64_t at, uint64_t v);
    uint64_t slot(std::string_view item, uint64_t row) const
    {
        return row * width + murmur2(item.data(), item.size(), static_cast<uint32_t>(row)) % width;
    }
    enum class step
    {
        ok,
        overflow,
        underflow
    };
    // Adds `by` to the item's counter in every row, none when one would leave its range; `est` its least after.
    step incrby(std::string_view item, int64_t by, uint64_t& est);
    uint64_t query(std::string_view item) const;

    void encode(std::string& out) const;
    bool decode(std::string_view in);
};

class top_k
{
public:
    struct bucket
    {
        uint32_t fp;
        uint32_t count;
    };
    // A heap slot: all zero is an empty one, so a heap of millions costs nothing until it fills.
    struct entry
    {
        uint32_t count;
        uint32_t fp;
        char* item;   // malloc'd, null while the slot is empty
        uint32_t len;
        std::string_view name() const { return {item, len}; }
    };
    uint32_t k{0};
    uint32_t width{0};
    uint32_t depth{0};
    double decay{0.9};
    uint64_t rng{0x9e3779b97f4a7c15ULL};

    top_k() = default;
    top_k(const top_k& o) { *this = o; }
    top_k& operator=(const top_k& o);
    ~top_k() { clear_items(); }

    // The sketch's buckets and heap, false when they cannot be had.
    bool init(uint32_t k, uint32_t width, uint32_t depth, double decay);
    static uint32_t fingerprint(std::string_view item) { return murmur2(item.data(), item.size(), 1919); }
    // Adds `incr` of the item, true and `expelled` set when an item left the heap for it.
    bool add(std::string_view item, uint32_t incr, std::string& expelled);
    // The heap's entry for the item, null when it holds none.
    const entry* find(std::string_view item, uint32_t fp) const;
    uint32_t estimate(std::string_view item) const;
    uint32_t count(std::string_view item) const;
    // The named entries of nonzero count, heaviest first, ties in the heap's order.
    std::vector<const entry*> list() const;
    size_t heap_bytes() const { return uint64_t{width} * depth * sizeof(bucket) + uint64_t{k} * sizeof(entry) + names; }

    void encode(std::string& out) const;
    bool decode(std::string_view in);

private:
    byte_block buckets_;
    byte_block heap_;
    size_t names{0};

    bucket* buckets() const { return reinterpret_cast<bucket*>(buckets_.get()); }
    entry* heap() const { return reinterpret_cast<entry*>(heap_.get()); }
    void name(entry& e, std::string_view item);
    void clear_items();
    double chance();
    void sift_down(size_t start);
};

}   // namespace socketley::prob
