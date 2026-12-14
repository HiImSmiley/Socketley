#pragma once
// A scalable Bloom filter (Almeida et al.): a chain of filters, each a bit array with k probes placed by double hashing
// two MurmurHash64A values, a new and larger one with a tighter error added when the last is full, sized and probed
// the way Redis 8's BF.* sizes and probes its own, so the same items set the same bits.
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "murmur.h"

namespace socketley::prob
{

struct free_deleter
{
    void operator()(void* p) const { std::free(p); }
};
using byte_block = std::unique_ptr<uint8_t, free_deleter>;

// A zeroed block of `n` bytes the kernel hands out lazily, null when it cannot.
inline byte_block zeroed_block(uint64_t n)
{
    if (n == 0) n = 1;
    if (n > (uint64_t{1} << 46)) return nullptr;
    return byte_block(static_cast<uint8_t*>(std::calloc(static_cast<size_t>(n), 1)));
}

struct bloom_hash
{
    uint64_t a, b;
};

inline bloom_hash bloom_hash_of(std::string_view item)
{
    const uint64_t a = murmur64a(item.data(), item.size(), 0xc6a4a7935bd1e995ULL);
    return {a, murmur64a(item.data(), item.size(), a)};
}

struct bloom_layer
{
    uint64_t capacity{0};
    uint64_t items{0};
    uint64_t bits{0};
    uint64_t bytes{0};
    double ratio{0};
    double bpe{0};
    uint32_t hashes{0};
    byte_block data;

    bool test(const bloom_hash& h) const;
    // Sets the item's bits, true when one of them was clear.
    bool set(const bloom_hash& h);
};

class scaling_bloom
{
public:
    enum : uint32_t
    {
        opt_noround = 1,
        opt_entries = 4,
        opt_nonscaling = 8
    };
    std::vector<bloom_layer> layers;
    uint64_t items{0};
    uint32_t options{opt_noround | opt_entries};
    uint32_t growth{2};

    bool nonscaling() const { return options & opt_nonscaling; }
    // The first layer for `capacity` items at `error`, false when its bits cannot be had.
    bool init(uint64_t capacity, double error, uint32_t expansion, bool nonscaling);
    // A layer's shape for `capacity` items at `ratio`, its bits not yet allocated.
    static bloom_layer shape(uint64_t capacity, double ratio);
    // The bytes the next layer will take when the last is full, 0 when none is due.
    uint64_t growth_due() const;
    bool contains(const bloom_hash& h) const;
    enum class added
    {
        yes,
        present,
        full,
        no_memory
    };
    added add(const bloom_hash& h);
    uint64_t capacity() const;
    uint64_t total_bytes() const;
    // BF.INFO's Size: the bytes Redis's own structures would take.
    uint64_t info_size() const { return 32 + total_bytes() + 64 * layers.size(); }

    // The header of SCANDUMP's first chunk, Redis's own layout, and a filter made from one (false when it is no
    // header, its bits would pass `limit` bytes, or they cannot be had).
    void dump_header(std::string& out) const;
    bool load_header(std::string_view in, uint64_t limit = uint64_t{1} << 40);
    // The chunk at SCANDUMP's cursor (bytes from offset cursor - 1 to its layer's end, at most 16 MiB), empty past
    // the end; and a chunk written back where LOADCHUNK's cursor puts it, a nonzero error code when it cannot.
    std::string_view chunk_at(int64_t cursor) const;
    enum class load_error
    {
        none,
        bad_data,
        no_link,
        too_big
    };
    load_error load_chunk(int64_t cursor, std::string_view data);

    void encode(std::string& out) const;
    bool decode(std::string_view in);
    std::unique_ptr<scaling_bloom> copy() const;
};

}   // namespace socketley::prob
