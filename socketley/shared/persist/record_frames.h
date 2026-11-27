#pragma once
// Records framed as `u32 length | u32 crc | payload`, little-endian, the CRC over the payload alone: the mutation
// journal's, a db segment's, sync's index and metrics' logs. A frame that does not fit what was read, whose length is
// outside what its file allows, or whose CRC does not hold, is where a crash cut the file: what precedes it counts and
// nothing after it does.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "../util/byte_codec.h"
#include "../util/crc.h"

namespace socketley::persist
{

// Which CRC a file's frames carry: CRC-32 (the journal, db, sync) or CRC-32C (metrics).
enum class frame_crc : uint8_t { crc32, crc32c };

inline constexpr size_t frame_head = 8;

inline uint32_t frame_sum(frame_crc k, std::string_view payload)
{
    return k == frame_crc::crc32 ? crc::crc32(payload) : crc::crc32c(payload);
}

// The length and CRC of the frame whose header is at `p`.
inline void frame_header(const char* p, uint32_t& len, uint32_t& crc)
{
    len = socketley::bytes::load32(p);
    crc = socketley::bytes::load32(p + 4);
}

inline void append_frame(std::string& out, frame_crc k, std::string_view payload)
{
    char head[frame_head];
    socketley::bytes::store32(head, static_cast<uint32_t>(payload.size()));
    socketley::bytes::store32(head + 4, frame_sum(k, payload));
    out.append(head, frame_head);
    out.append(payload);
}

// The lengths a file's frames may have; one outside them is no frame.
struct frame_limits
{
    uint32_t min_len{0};
    uint32_t max_len{UINT32_MAX};
};

// Every whole frame of `data` from `off`, each given to `fn(payload, payload_offset)`, which returns false to stop
// there; the offset after the last frame taken, which is where a torn file is cut.
template <class F>
size_t walk_frames(std::string_view data, size_t off, frame_crc k, frame_limits lim, F&& fn)
{
    size_t at = off;
    while (data.size() >= at && data.size() - at >= frame_head)
    {
        uint32_t len = 0, crc = 0;
        frame_header(data.data() + at, len, crc);
        if (len < lim.min_len || len > lim.max_len || data.size() - at - frame_head < len)
            break;
        const std::string_view payload(data.data() + at + frame_head, len);
        if (frame_sum(k, payload) != crc)
            break;
        if (!fn(payload, at + frame_head))
            break;
        at += frame_head + len;
    }
    return at;
}

// Where the first whole frame begins after one at `at` that does not read, npos for none: with one, what lies between
// is damage or a hole in the middle of a file, where the tail a crash tore has nothing whole after it. Where the bad
// frame's own header still fits, the next one is looked for where it says; else every place up to 64 MiB on is tried,
// a frame there counted only when it holds bytes, two headers that fit follow it (or the file's end) and its sum
// holds, with no more than 256 MiB summed in all.
inline size_t whole_frame_after(std::string_view data, size_t at, frame_crc k, frame_limits lim = {})
{
    const auto fits = [&](size_t off, uint32_t& len) {
        if (data.size() < off || data.size() - off < frame_head)
            return false;
        uint32_t crc = 0;
        frame_header(data.data() + off, len, crc);
        return len >= lim.min_len && len <= lim.max_len && data.size() - off - frame_head >= len;
    };
    const auto whole = [&](size_t off) {
        uint32_t len = 0, crc = 0;
        if (!fits(off, len) || len == 0)
            return false;
        frame_header(data.data() + off, len, crc);
        return frame_sum(k, data.substr(off + frame_head, len)) == crc;
    };
    uint32_t len = 0;
    if (fits(at, len) && whole(at + frame_head + len))
        return at + frame_head + len;
    uint64_t budget = uint64_t{256} << 20;
    const size_t end = std::min(data.size(), at + (size_t{64} << 20));
    for (size_t off = at + 1; off + frame_head <= end; ++off)
    {
        if (!fits(off, len) || len == 0)
            continue;
        size_t next = off + frame_head + len;
        bool chain = true;
        for (int i = 0; i < 2 && chain && next != data.size(); ++i)
        {
            uint32_t l = 0;
            chain = fits(next, l);
            next += frame_head + l;
        }
        if (!chain)
            continue;
        if (len > budget)
            return std::string_view::npos;
        budget -= len;
        if (whole(off))
            return off;
    }
    return std::string_view::npos;
}

// Whether `data` between `from` and `to` holds a whole block of the file that is nothing but zeros: an extent whose
// size reached the disk and whose blocks did not, as a power cut leaves that kept a later write and lost an earlier
// one. A record lies across a block's edge, so what is beside the zeros is the record's cut ends and need not be zeros.
inline bool zero_block_between(std::string_view data, size_t from, size_t to, size_t block = 4096)
{
    for (size_t at = (from + block - 1) / block * block; at + block <= to && at + block <= data.size(); at += block)
        if (data.find_first_not_of('\0', at) >= at + block)
            return true;
    return false;
}

}   // namespace socketley::persist
