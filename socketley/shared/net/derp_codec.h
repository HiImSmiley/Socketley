#pragma once
// Tailscale's DERP relay protocol, version 2, as bytes: a frame is a type, a 32-bit big-endian length and that many
// bytes.  The server opens with its key behind eight bytes of magic, the client answers with its own key and a box
// only that server opens, and from there each sends frames: a packet for a key, a packet from a key, pings, a peer
// that is not here.  Pure, no socket.
#include <cstdint>
#include <string>
#include <string_view>

#include "../crypto/noise_primitives.h"

namespace socketley::derp
{

// "DERP" and the key emoji, which begins the server's first frame.
inline constexpr std::string_view magic = "DERP\xf0\x9f\x94\x91";
inline constexpr uint8_t protocol_version = 2;
inline constexpr size_t header_len = 5;
// The largest packet a frame carries, and the largest frame taken at all (a client's info is the longest).
inline constexpr size_t max_packet = 64u << 10;
inline constexpr size_t max_frame = 256u << 10;

enum class frame : uint8_t
{
    server_key = 0x01,
    client_info = 0x02,
    server_info = 0x03,
    send_packet = 0x04,
    recv_packet = 0x05,
    keep_alive = 0x06,
    note_preferred = 0x07,
    peer_gone = 0x08,
    peer_present = 0x09,
    forward_packet = 0x0a,
    watch_conns = 0x10,
    close_peer = 0x11,
    ping = 0x12,
    pong = 0x13,
    health = 0x14,
    restarting = 0x15,
};

// Why a peer is gone, as frame peer_gone says it.
inline constexpr uint8_t gone_disconnected = 0x00;
inline constexpr uint8_t gone_not_here = 0x01;

// A frame of `a` and then `b`, appended to `out`.
inline void write_frame(std::string& out, frame t, std::string_view a, std::string_view b = {})
{
    const uint32_t n = static_cast<uint32_t>(a.size() + b.size());
    out += static_cast<char>(t);
    for (int s = 24; s >= 0; s -= 8)
        out += static_cast<char>((n >> s) & 0xff);
    out.append(a);
    out.append(b);
}

inline std::string_view key_view(const noise::key& k)
{
    return {reinterpret_cast<const char*>(k.data()), k.size()};
}

// The frames of a byte stream as they become whole.
class frame_reader
{
public:
    // Bytes of the stream; false once a frame is longer than max_frame, after which nothing more is taken.
    bool feed(std::string_view bytes)
    {
        if (m_bad)
            return false;
        if (m_at > 0 && m_at == m_in.size())
        {
            m_in.clear();
            m_at = 0;
        }
        else if (m_at > max_frame)
        {
            m_in.erase(0, m_at);
            m_at = 0;
        }
        m_in.append(bytes);
        return true;
    }
    // The next whole frame, a view good until the next feed; false when none is whole yet, or the stream is bad.
    bool next(frame& t, std::string_view& payload)
    {
        if (m_bad || m_in.size() - m_at < header_len)
            return false;
        uint32_t n = 0;
        for (size_t i = 1; i < header_len; ++i)
            n = (n << 8) | static_cast<uint8_t>(m_in[m_at + i]);
        if (n > max_frame)
        {
            m_bad = true;
            return false;
        }
        if (m_in.size() - m_at - header_len < n)
            return false;
        t = static_cast<frame>(static_cast<uint8_t>(m_in[m_at]));
        payload = std::string_view(m_in).substr(m_at + header_len, n);
        m_at += header_len + n;
        return true;
    }
    bool bad() const { return m_bad; }

private:
    std::string m_in;
    size_t m_at{0};
    bool m_bad{false};
};

}   // namespace socketley::derp
