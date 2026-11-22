#pragma once
// The LZ4 block format, compressed and opened: a sequence of a token, literals, a two-byte offset and a match,
// as https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md describes it, so any LZ4 decoder reads what this
// writes.  Fast rather than small: one greedy pass over a table of four-byte hashes.  Beside the block, the LZ4 frame
// (lz4_Frame_format.md) opened, which is what Kafka's lz4 batches hold since KIP-57.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::lz4
{

// The most a block of `n` bytes can take compressed.
constexpr size_t bound(size_t n)
{
    return n + n / 255 + 16;
}

// Compresses `n` bytes of `in` into `out`, which holds bound(n); the bytes written.
size_t compress(const uint8_t* in, size_t n, uint8_t* out);

// Opens the `n` bytes of block `in` into `out`, which holds `cap`; the bytes written, or -1 for a block that is not
// one or would not fit. A match may reach `history` bytes back before `out`, which the caller wrote: a linked block's.
long decompress(const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t history = 0);

inline constexpr uint32_t frame_magic = 0x184D2204u;

// One frame at the start of `in` appended to `out`, its header, block and content checksums checked: false for a
// frame that is malformed, needs a dictionary, or opens to more than `limit` bytes; `rest` is what follows it.
bool decompress_frame(std::string_view in, std::string& out, size_t limit, std::string_view& rest);
// Every frame of `in`, skippable ones passed over, at most `limit` bytes in all.
bool decompress_frames(std::string_view in, std::string& out, size_t limit);
// `in` as one frame appended to `out`, as Kafka's lz4 batches hold it: independent blocks of at most 64 KiB, each
// stored as it is where compressing would not make it smaller, no content checksum.
void compress_frame(std::string_view in, std::string& out);

}   // namespace socketley::lz4
