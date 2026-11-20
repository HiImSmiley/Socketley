#pragma once
// The LZ4 block format is shared/util/lz4's; these are its names in storage.
#include <cstddef>
#include <cstdint>

#include "../../shared/util/lz4.h"

namespace socketley::storage
{

constexpr size_t lz4_bound(size_t n) { return socketley::lz4::bound(n); }
inline size_t lz4_compress(const uint8_t* in, size_t n, uint8_t* out) { return socketley::lz4::compress(in, n, out); }
inline long lz4_decompress(const uint8_t* in, size_t n, uint8_t* out, size_t cap)
{
    return socketley::lz4::decompress(in, n, out, cap);
}

}   // namespace socketley::storage
