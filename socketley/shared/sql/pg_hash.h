#pragma once
// Postgres' hash partitioning, computed outside the server: the extended hash functions of the key types (lookup3,
// src/common/hashfn.c) and how a row's key columns combine into the remainder that names its partition, so a key
// can be routed to the shard a hash-partitioned table keeps it on (plan 6.8).
#include <cstdint>
#include <span>
#include <string_view>

namespace socketley::sql::pg
{

// HASH_PARTITION_SEED, the seed every key column's extended hash is called with.
inline constexpr uint64_t hash_partition_seed = 0x7A5B22367996DCFDULL;

uint64_t hash_uint32_extended(uint32_t k, uint64_t seed);
uint64_t hash_bytes_extended(std::string_view bytes, uint64_t seed);

// The extended hash support functions of the btree-hashable types a shard key is made of.
inline uint64_t hashint4extended(int32_t v, uint64_t seed) { return hash_uint32_extended(static_cast<uint32_t>(v), seed); }
inline uint64_t hashint2extended(int16_t v, uint64_t seed) { return hashint4extended(v, seed); }
uint64_t hashint8extended(int64_t v, uint64_t seed);
// text and varchar under a deterministic collation hash their bytes, a uuid its 16 bytes.
inline uint64_t hashtextextended(std::string_view v, uint64_t seed) { return hash_bytes_extended(v, seed); }
// bpchar hashes its bytes without the trailing blanks its padding added.
inline uint64_t hashbpcharextended(std::string_view v, uint64_t seed)
{
    while (!v.empty() && v.back() == ' ')
        v.remove_suffix(1);
    return hash_bytes_extended(v, seed);
}

// hash_combine64: how the key columns' hashes fold into one, the first starting from 0.
inline uint64_t hash_combine64(uint64_t a, uint64_t b)
{
    a ^= b + 0x49a0f4dd15e5a8e3ULL + (a << 54) + (a >> 7);
    return a;
}

// The partition a row with these column hashes belongs to under MODULUS m: the remainder its partition was made with.
inline uint64_t partition_remainder(std::span<const uint64_t> column_hashes, uint64_t modulus)
{
    uint64_t row = 0;
    for (const uint64_t h : column_hashes)
        row = hash_combine64(row, h);
    return modulus ? row % modulus : 0;
}

}   // namespace socketley::sql::pg
