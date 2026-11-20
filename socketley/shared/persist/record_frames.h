#pragma once
// Records framed as `u32 length | u32 crc | payload`, little-endian, the CRC over the payload alone: the mutation
// journal's, a db segment's, sync's index and metrics' logs. A frame that does not fit what was read, whose length is
// outside what its file allows, or whose CRC does not hold, is where a crash cut the file: what precedes it counts and
// nothing after it does.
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

}   // namespace socketley::persist
