#pragma once
// SMB 3.1.1 compression (MS-SMB2 2.2.42, 3.1.4.4): a COMPRESSION_TRANSFORM_HEADER, unchained or chained, opened to the
// message it carries, and a READ's answer made one where it pays. A message is signed before it is compressed and
// compressed before it is sealed, so it is opened after it is unsealed and its signature checked after that.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::storage::smb
{

inline constexpr uint32_t compression_chained = 1;
inline constexpr size_t   compress_header_size = 16;

// Whether a frame begins with the compression transform's ProtocolId (0xFC 'S' 'M' 'B').
bool is_compressed(std::string_view frame);

// The message a compressed frame carries, opened into `out`: false when a payload's algorithm is not one of
// `allowed` (those the connection negotiated), its sizes do not add up, or it opens to more than `limit` bytes.
bool open_compressed(std::string_view frame, const std::vector<uint16_t>& allowed, bool chained, size_t limit,
                     std::string& out);

// What a connection answers in: the algorithm of the stream (0 for none) and whether it chains, so Pattern_V1 takes the
// runs at either end.
struct compress_choice
{
    uint16_t algorithm{0};
    bool     chained{false};
};

// The algorithm a connection compresses with of those it negotiated: plain LZ77 where the client has it, the fastest;
// with `dense` (a client over the Internet, where the line is slower than the CPU) LZ77+Huffman first, the densest.
compress_choice choose_compression(const std::vector<uint16_t>& negotiated, bool chained, bool dense = false);

// The message at `start` of `m`, its first `plain` bytes left as they are (the header and a READ's own fields),
// compressed into a new `m` with `room` bytes before it; false, `m` untouched, when a sample of it or the whole does
// not shrink by an eighth.
bool compress_message(std::string& m, size_t& start, size_t room, compress_choice c, size_t plain);

}   // namespace socketley::storage::smb
