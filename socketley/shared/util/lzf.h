#pragma once
// LZF, the compression Redis's RDB strings use, written from the format's description: a control byte below 32
// starts a run of that many plus one literal bytes, any other is a back-reference of length (top three bits, 7 meaning
// one more length byte follows) plus two, at a distance given by its low five bits and the next byte, plus one.

#include <cstddef>
#include <cstdint>

namespace socketley::lzf
{

// The bytes `in` decodes to, written into `out`; the count written, or 0 when the input is malformed or would not fit.
size_t decompress(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_cap);

// `in` compressed into `out`; the count written, or 0 when the result would not fit in `out_cap` bytes.
size_t compress(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_cap);

}   // namespace socketley::lzf
