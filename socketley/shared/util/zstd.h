#pragma once
// Zstandard opened, as RFC 8878 describes it: frames of raw, RLE and compressed blocks, literals by Huffman, sequences
// by FSE with the repeat offsets, and the frame's XXH64 content checksum. Only opened, never written, and without
// dictionaries, which no Kafka client uses: a zstd batch's records read, the CLI, a script and the compaction.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::zstd
{

// Every frame of `in` appended to `out`, skippable frames passed over: false for a frame that is malformed, names a
// dictionary, disagrees with its content size or checksum, or opens to more than `limit` bytes in all.
bool decompress(std::string_view in, std::string& out, size_t limit);

}   // namespace socketley::zstd
