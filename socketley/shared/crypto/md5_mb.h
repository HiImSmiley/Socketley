#pragma once
// MD5 over several independent messages at once (RFC 1321), for a caller that has many to hash and none of them in a
// hurry: the 8 MiB parts of a file whose ETag is the S3 multipart one, md5(md5(part 1) .. md5(part N))-N. One MD5 is a
// chain of dependent steps that keeps one core's integer units waiting on each other; eight run side by side in
// AVX2's eight 32-bit lanes for little more than the time of one, where the CPU has AVX2 (checked at run time).
// Without it the same calls run one message after another, so a caller never asks which.
#include <array>
#include <cstddef>
#include <cstdint>

namespace socketley::crypto
{

struct md5_state
{
    uint32_t a{0x67452301}, b{0xefcdab89}, c{0x98badcfe}, d{0x10325476};
    // Bytes fed so far, for the length the padding carries.
    uint64_t bytes{0};
};

inline constexpr size_t md5_block = 64;
inline constexpr size_t md5_lanes = 8;

// Whether md5_blocks_mb runs the messages side by side here, rather than one after another.
bool md5_mb_simd();

// `nblocks` whole 64-byte blocks of each of `lanes` messages (at most md5_lanes): st[i] is advanced over data[i].
void md5_blocks_mb(md5_state* st, const uint8_t* const* data, size_t lanes, size_t nblocks);

// One message's blocks, the same steps on one lane.
void md5_blocks(md5_state& st, const uint8_t* data, size_t nblocks);

// The digest of a message whose first st.bytes bytes are in `st`, `tail` (fewer than 64 bytes) its last.
std::array<uint8_t, 16> md5_finish(md5_state st, const uint8_t* tail, size_t tail_len);

}   // namespace socketley::crypto
