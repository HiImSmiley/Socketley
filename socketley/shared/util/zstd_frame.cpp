#include "shared/util/zstd_frame.h"

#include <algorithm>
#include <cstdint>

namespace socketley
{

void zstd_raw_frame(std::string& out, std::string_view bytes)
{
    // The largest block a frame may hold, whatever its window.
    constexpr size_t k_block = 128 * 1024;
    out.reserve(out.size() + 13 + bytes.size() + 3 * (bytes.size() / k_block + 1));
    out.append("\x28\xb5\x2f\xfd", 4);
    // A single segment with the content's size in eight bytes, no dictionary and no checksum.
    out.push_back(static_cast<char>(0xe0));
    for (int i = 0; i < 8; ++i)
        out.push_back(static_cast<char>((static_cast<uint64_t>(bytes.size()) >> (8 * i)) & 0xff));
    do
    {
        const size_t n = std::min(bytes.size(), k_block);
        const bool last = n == bytes.size();
        // Last-block bit, block type raw (0), then the size, in three bytes little-endian.
        const uint32_t head = (last ? 1u : 0u) | (static_cast<uint32_t>(n) << 3);
        out.push_back(static_cast<char>(head & 0xff));
        out.push_back(static_cast<char>((head >> 8) & 0xff));
        out.push_back(static_cast<char>((head >> 16) & 0xff));
        out.append(bytes.substr(0, n));
        bytes.remove_prefix(n);
    } while (!bytes.empty());
}

} // namespace socketley
