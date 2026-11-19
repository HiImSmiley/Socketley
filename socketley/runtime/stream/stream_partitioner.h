#pragma once
// The partition of a keyed record as the Java client's default partitioner picks it (murmur2 of the key, sign bit
// cleared), so a record written by the CLI, a bridge or a script lands where a Java producer would put the same key.
// librdkafka's default is consistent_random (CRC32), which a client that mixes the two must set to murmur2_random.
#include <cstdint>
#include <string_view>

namespace socketley::stream
{

inline int32_t murmur2(std::string_view data)
{
    const uint32_t m = 0x5bd1e995u;
    const auto length = static_cast<uint32_t>(data.size());
    uint32_t h = 0x9747b28cu ^ length;
    const auto* p = reinterpret_cast<const unsigned char*>(data.data());
    const uint32_t blocks = length / 4;
    for (uint32_t i = 0; i < blocks; ++i)
    {
        uint32_t k = static_cast<uint32_t>(p[i * 4]) | static_cast<uint32_t>(p[i * 4 + 1]) << 8 |
                     static_cast<uint32_t>(p[i * 4 + 2]) << 16 | static_cast<uint32_t>(p[i * 4 + 3]) << 24;
        k *= m;
        k ^= k >> 24;
        k *= m;
        h *= m;
        h ^= k;
    }
    const uint32_t tail = length & ~3u;
    switch (length % 4)
    {
        case 3: h ^= static_cast<uint32_t>(p[tail + 2]) << 16; [[fallthrough]];
        case 2: h ^= static_cast<uint32_t>(p[tail + 1]) << 8; [[fallthrough]];
        case 1:
            h ^= static_cast<uint32_t>(p[tail]);
            h *= m;
            break;
        default:
            break;
    }
    h ^= h >> 13;
    h *= m;
    h ^= h >> 15;
    return static_cast<int32_t>(h);
}

inline uint32_t partition_for_key(std::string_view key, uint32_t partitions)
{
    return partitions ? (static_cast<uint32_t>(murmur2(key)) & 0x7fffffffu) % partitions : 0;
}

}   // namespace socketley::stream
