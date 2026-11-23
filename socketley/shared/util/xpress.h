#pragma once
// The compression formats of [MS-XCA] that SMB 3.1.1 carries (MS-SMB2 2.2.3.1.3): plain LZ77, LZ77+Huffman and LZNT1
// opened, every length and distance bounded by the output the caller expects, and plain LZ77, LZ77+Huffman and
// Pattern_V1 made.  SMBGhost (CVE-2020-0796) was a decoder trusting a header's size; here the caller names the size
// and a stream that opens to any other is refused.
#include <cstddef>
#include <cstdint>

namespace socketley::xpress
{

// The algorithm IDs of MS-SMB2 2.2.3.1.3.
enum class algorithm : uint16_t
{
    none         = 0,
    lznt1        = 1,
    lz77         = 2,
    lz77_huffman = 3,
    pattern_v1   = 4,
};

// Opens the `n` bytes at `in` into exactly `size` bytes at `out`: false for input that is not the format, a match
// reaching before `out`, or a stream that opens to any other length.  Pattern_V1 takes its eight-byte payload.
bool decompress(algorithm a, const uint8_t* in, size_t n, uint8_t* out, size_t size);

// The most plain LZ77 makes of `n` bytes: a flag word for every 32 literals, and one more.
constexpr size_t lz77_bound(size_t n)
{
    return n + n / 8 + 8;
}

// Plain LZ77 of the `n` bytes at `in` into `out`, which holds lz77_bound(n); the bytes written.
size_t lz77_compress(const uint8_t* in, size_t n, uint8_t* out);

// LZ77+Huffman of the `n` bytes at `in` into the `cap` bytes at `out`: the bytes written, or 0 when they do not fit.
size_t huffman_compress(const uint8_t* in, size_t n, uint8_t* out, size_t cap);

// How many of the `n` bytes at `p` repeat its first; the length a Pattern_V1 payload stands for.
size_t leading_run(const uint8_t* p, size_t n);
// How many of the `n` bytes at `p` repeat its last.
size_t trailing_run(const uint8_t* p, size_t n);

// The eight bytes of a Pattern_V1 payload: `byte` repeated `count` times.
void pattern_payload(uint8_t byte, uint32_t count, uint8_t out[8]);

}   // namespace socketley::xpress
