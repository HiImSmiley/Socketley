#pragma once
// A delta of a file against an older copy, as rsync makes one and with no protocol of its own (share_P76 P4,
// "Block-Delta geteilt"): the old copy cut into blocks, each with a rolling (weak) and a strong checksum; the new file
// searched a byte at a time for blocks whose sums it has, as it is read, so what goes is the literal bytes between the
// blocks found and the blocks' numbers; and the new file rebuilt from those and the old copy's blocks.
//
// The sums are rsync's (checksum.c): the weak one over signed bytes, (s1 & 0xffff) + (s2 << 16); the strong one MD5
// of a little-endian seed (where there is one) and the block. rsync_server speaks them on rsync's wire; the storage's
// ?x-socketley-delta and the sync runtime speak them in their own framing.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace socketley::block_delta
{

uint32_t weak_sum(const char* p, size_t n);
// The strong sum's kind: rsync's MD5 (16 bytes; rsync_server's wire), or XXH64 of the block seeded with the seed
// (8 bytes, little-endian), a tenth of MD5's cost -- the storage's ?x-socketley-delta=2 and the sync runtime. Either
// way a false match is caught by the whole file's check, after which the file goes whole.
enum class sum_kind : uint8_t
{
    md5 = 0,
    xxh64 = 1,
};
std::string strong_sum(const char* p, size_t n, uint32_t seed, sum_kind kind = sum_kind::md5);
// The most bytes a strong sum of `kind` has.
inline size_t strong_max(sum_kind kind) { return kind == sum_kind::xxh64 ? 8 : 16; }

// How a copy of `size` bytes is cut: rsync's block length -- 700 bytes up to 490,000, else about the square root, a
// multiple of 8, at most 128 KiB -- the number of blocks and the length of the last where it is short (0 for none).
struct layout
{
    uint32_t block{0};
    uint64_t count{0};
    uint32_t remainder{0};
    // Where block `k` lies and how long it is.
    uint64_t offset(uint64_t k) const { return k * block; }
    uint32_t length(uint64_t k) const { return k + 1 == count && remainder ? remainder : block; }
};
layout layout_for(uint64_t size);
// How many bytes of each strong sum a signature of `size` bytes in blocks of `block` needs, as rsync chooses it
// (generator.c sum_sizes_sqroot): 10 bits beyond what makes a false match of any block likely, less the weak sum's 32,
// at least 2 and at most 16. A false match is caught by the whole file's MD5, after which the file goes whole.
size_t strong_length(uint64_t size, uint32_t block);

struct block_sum
{
    uint32_t weak{0};
    std::string strong;
};

// The sums of a copy's blocks, from its bytes as they come.
class signer
{
public:
    signer(layout l, uint32_t seed, sum_kind kind = sum_kind::md5) : m_layout(l), m_seed(seed), m_kind(kind) {}
    void add(std::string_view bytes, const std::function<void(const block_sum&)>& each);
    // The short last block, where there is one.
    void finish(const std::function<void(const block_sum&)>& each);

private:
    layout m_layout;
    uint32_t m_seed;
    sum_kind m_kind;
    std::string m_block;
};

// The search of a new file for an old copy's blocks, fed the file a piece at a time: each literal run (in pieces of
// at most `literal_max`) and each block found are said in order; what is held is a piece and a block.
class matcher
{
public:
    // `strong_len`: how much of each strong sum the other side keeps (rsync's sum2 length, strong_max at most).
    matcher(std::vector<block_sum> sums, uint32_t block, uint32_t remainder, uint32_t seed, size_t strong_len,
            size_t literal_max, std::function<void(std::string_view)> literal, std::function<void(uint32_t)> found,
            sum_kind kind = sum_kind::md5);
    void feed(std::string_view bytes);
    void finish();
    uint64_t matched_bytes() const { return m_matched; }
    uint64_t literal_bytes() const { return m_literal; }

private:
    int64_t find(size_t at, size_t len, uint32_t weak) const;
    void say_literal(size_t to);
    void search(bool final);

    std::vector<block_sum> m_sums;
    std::unordered_multimap<uint32_t, size_t> m_by;
    size_t m_block, m_last_len, m_strong_len, m_literal_max;
    uint32_t m_seed;
    sum_kind m_kind;
    std::function<void(std::string_view)> m_on_literal;
    std::function<void(uint32_t)> m_on_found;
    std::string m_buf;
    size_t m_lit{0}, m_i{0};
    uint32_t m_s1{0}, m_s2{0};
    bool m_rolled{false};
    uint64_t m_matched{0}, m_literal{0};
};

}   // namespace socketley::block_delta
