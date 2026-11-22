#pragma once
// Snappy as https://github.com/google/snappy/blob/main/format_description.txt has it: a varint of the length, then
// literals and copies with 1-, 2- and 4-byte offsets; what this writes any Snappy reader opens.  Beside the block, the
// framing snappy-java writes (Kafka's Java producer): a 16-byte header, then blocks each behind its big-endian length.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::snappy
{

// The most `n` bytes can take compressed.
constexpr size_t bound(size_t n)
{
    return 32 + n + n / 6;
}

// The length a compressed block says it opens to, false for a preamble that is not a varint of at most 32 bits.
bool length(const uint8_t* in, size_t n, size_t& length);

// Compresses `n` bytes of `in`, fewer than 4 GiB, into `out`, which holds bound(n); the bytes written.
size_t compress(const uint8_t* in, size_t n, uint8_t* out);

// Opens block `in` into `out`, which holds `cap`; the bytes written, or -1 for a block that is malformed, does not
// open to exactly the length it says, or would not fit.
long decompress(const uint8_t* in, size_t n, uint8_t* out, size_t cap);

void compress(std::string_view in, std::string& out);
// False for a block that is malformed or says it opens to more than `limit` bytes, `out` then unspecified.
bool decompress(std::string_view in, std::string& out, size_t limit);

// The 8 bytes snappy-java's framing begins with.
inline constexpr std::string_view java_magic{"\x82SNAPPY\0", 8};

// What a Kafka client sent as snappy: snappy-java's framing when it begins with its magic, else one block (librdkafka
// writes either). Appends to `out`; false for either form malformed, or opening to more than `limit` bytes in all.
bool decompress_java(std::string_view in, std::string& out, size_t limit);
// `in` in snappy-java's framing appended to `out`, as Kafka's Java producer writes it: its 16-byte header, then
// blocks of at most 32 KiB, each compressed and behind its big-endian length.
void compress_java(std::string_view in, std::string& out);

}   // namespace socketley::snappy
