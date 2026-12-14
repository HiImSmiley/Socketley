#pragma once
// A cuckoo filter (Fan et al.) of one-byte fingerprints in buckets of a few slots, grown by a chain of larger filters
// when an item finds no room after its kicks, placed, kicked and compacted the way Redis 8's CF.* places its own, so
// the same items land in the same slots.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "bloom.h"
#include "murmur.h"

namespace socketley::prob
{

struct cuckoo_hash
{
    uint64_t h;
    uint8_t fp;
};

inline cuckoo_hash cuckoo_hash_of(std::string_view item)
{
    const uint64_t h = murmur64a(item.data(), item.size(), 0);
    return {h, static_cast<uint8_t>(h % 255 + 1)};
}

class cuckoo_filter
{
public:
    struct table
    {
        uint64_t buckets{0};
        byte_block slots;
    };
    std::vector<table> filters;
    uint64_t buckets0{0};
    uint64_t items{0};
    uint64_t deletes{0};
    uint16_t bucket_size{2};
    uint16_t max_iterations{20};
    uint16_t expansion{1};

    // The most filters one filter set grows to, the top of cf-max-expansions.
    static constexpr uint32_t filter_limit = 65536;

    static uint64_t next_pow2(uint64_t v);
    // The first filter for `capacity` items, false when its slots cannot be had.
    bool init(uint64_t capacity, uint16_t bucket_size, uint16_t max_iterations, uint16_t expansion);
    // The slots of the filter a growth would add, 0 when growth is refused.
    uint64_t growth_bytes() const;
    enum class added
    {
        yes,
        full,
        max_expansions,
        no_memory
    };
    added insert(const cuckoo_hash& h, uint32_t max_filters);
    bool contains(const cuckoo_hash& h) const;
    uint64_t count(const cuckoo_hash& h) const;
    // Removes one copy, true when there was one; the filters are compacted when enough were removed.
    bool remove(const cuckoo_hash& h);
    void compact();
    uint64_t total_bytes() const;
    uint64_t info_size() const { return 40 + 16 * filters.size() + total_bytes(); }

    void dump_header(std::string& out) const;
    // A filter made from SCANDUMP's header, false when it is none or its tables would pass `limit` bytes.
    bool load_header(std::string_view in, uint64_t limit = uint64_t{1} << 40);
    // SCANDUMP's chunk at `cursor`: the whole filter holding byte cursor - 1, empty past the end.
    std::string_view chunk_at(int64_t cursor) const;
    bool load_chunk(int64_t cursor, std::string_view data);

    void encode(std::string& out) const;
    bool decode(std::string_view in);
    std::unique_ptr<cuckoo_filter> copy() const;

private:
    uint64_t alt(uint64_t ix, uint8_t fp, uint64_t nb) const { return (ix ^ (uint64_t{fp} * 0x5bd1e995u)) % nb; }
    bool put(table& t, uint64_t bucket, uint8_t fp);
    bool add_table();
    bool tables_valid() const;
};

}   // namespace socketley::prob
