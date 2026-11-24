#pragma once
// A socketley storage's delta upload over S3 (share_P76 P4, "sync mit Delta"), which any other S3 ignores:
//
//   HEAD /bucket/key?x-socketley-delta  answered with `x-socketley-delta: 1` where the storage can give the object's
//                                       blocks (a plain object: not encrypted, compressed or moved to a tier), 0 where
//                                       it cannot; any other S3 answers the HEAD of the object without it.
//   GET  /bucket/key?x-socketley-delta  the object's signature (below) with `x-socketley-delta: 1` and the object's
//                                       ETag; a Range header is not read, so a client asks `bytes=0-0` and an S3
//                                       that ignores the query sends one byte of the object. `=2` asks for strong
//                                       sums by XXH64 (a version 2 signature); without it they are MD5, as before.
//   PUT  /bucket/key?x-socketley-delta  a body of tokens (below) with x-socketley-delta-base (the ETag the signature
//                                       was of: 412 where the object is no longer it), x-socketley-delta-size (the
//                                       new object's size) and x-socketley-delta-md5 (its MD5, hex) or
//                                       x-socketley-delta-xxh64 (its XXH64 seeded with 0, 16 hex digits); the storage
//                                       rebuilds the object from the literals and the old object's blocks and
//                                       commits it as one PUT does, or nothing where it differs (400 BadDigest).
//
// The sums and the layout are block_delta's (rsync's); this is only their framing, all integers little-endian:
//   signature: "SKDS" u32 version 1, u64 size, u32 block, u32 remainder, u32 seed, u32 strong (bytes of each strong
//              sum kept, block_delta::strong_length), u64 count, then count times u32 weak and `strong` bytes;
//              version 2 has u32 kind (block_delta::sum_kind) after strong, which is then at most strong_max(kind).
//   tokens:    "SKDT", then records -- 'L' u32 n and n literal bytes; 'B' u64 first and u32 run, the old object's
//              blocks first .. first + run - 1 -- ended by 'E'.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "block_delta.h"

namespace socketley::s3::delta
{

inline constexpr std::string_view query = "x-socketley-delta";
inline constexpr std::string_view able_header = "x-socketley-delta";
inline constexpr std::string_view base_header = "x-socketley-delta-base";
inline constexpr std::string_view size_header = "x-socketley-delta-size";
inline constexpr std::string_view md5_header = "x-socketley-delta-md5";
inline constexpr std::string_view xxh64_header = "x-socketley-delta-xxh64";
// The query's value that asks for a version 2 signature, its sums by XXH64.
inline constexpr std::string_view xxh64_version = "2";
// The most a PUT of tokens may carry: a delta with more literal bytes than this is sent as the whole file.
inline constexpr uint64_t max_body = 64ull << 20;

struct signature
{
    uint64_t size{0};
    block_delta::layout layout;
    uint32_t seed{0};
    uint32_t strong{16};
    block_delta::sum_kind kind{block_delta::sum_kind::md5};
    std::vector<block_delta::block_sum> sums;
};
std::string encode_signature(const signature& s);
bool decode_signature(std::string_view in, signature& out);
// The head of a signature, its sums appended after it one by one as a signer gives them.
std::string signature_head(uint64_t size, const block_delta::layout& l, uint32_t seed, uint32_t strong,
                           block_delta::sum_kind kind = block_delta::sum_kind::md5);
void append_sum(std::string& out, const block_delta::block_sum& s, uint32_t strong);

// Tokens written as a matcher says them; runs of consecutive blocks are one record.
class token_writer
{
public:
    token_writer();
    void literal(std::string_view bytes);
    void block(uint64_t k);
    // The tokens, ended.
    std::string finish();
    uint64_t literal_bytes() const { return m_literal; }
    size_t size() const { return m_out.size(); }

private:
    void flush_run();
    std::string m_out;
    uint64_t m_run_first{0};
    uint32_t m_run{0};
    uint64_t m_literal{0};
};

// One record read: a literal's bytes (pointing into the input) or a run of blocks.
struct token
{
    bool literal{false};
    std::string_view bytes;
    uint64_t first{0};
    uint32_t run{0};
};
// The records of a body, checked whole: false for a body that is none, ends early, or names a block past `count`.
bool decode_tokens(std::string_view in, uint64_t count, std::vector<token>& out);

}   // namespace socketley::s3::delta
