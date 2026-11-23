#pragma once
// SSH's data types (RFC 4251 5) as the transport, the user authentication, the channels and SFTP write and read
// them: byte, boolean, uint32, uint64, string, mpint and name-list. The reader refuses to read past its end and stays
// failed once it has failed, so a run of reads is checked once, at its end.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../util/byte_codec.h"

namespace socketley::ssh
{

// Message numbers (RFC 4250 4.1) of the layers a server speaks.
enum msg : uint8_t
{
    msg_disconnect = 1, msg_ignore = 2, msg_unimplemented = 3, msg_debug = 4, msg_service_request = 5,
    msg_service_accept = 6, msg_ext_info = 7, msg_kexinit = 20, msg_newkeys = 21, msg_kex_ecdh_init = 30,
    msg_kex_ecdh_reply = 31, msg_userauth_request = 50, msg_userauth_failure = 51, msg_userauth_success = 52,
    msg_userauth_banner = 53, msg_userauth_pk_ok = 60, msg_userauth_info_request = 60,
    msg_userauth_info_response = 61, msg_global_request = 80, msg_request_success = 81, msg_request_failure = 82,
    msg_channel_open = 90, msg_channel_open_confirmation = 91, msg_channel_open_failure = 92,
    msg_channel_window_adjust = 93, msg_channel_data = 94, msg_channel_extended_data = 95, msg_channel_eof = 96,
    msg_channel_close = 97, msg_channel_request = 98, msg_channel_success = 99, msg_channel_failure = 100
};

// Disconnect reasons (RFC 4250 4.2.2).
inline constexpr uint32_t disconnect_protocol_error = 2, disconnect_key_exchange_failed = 3,
                          disconnect_mac_error = 5, disconnect_compression_error = 6,
                          disconnect_service_not_available = 7,
                          disconnect_by_application = 11, disconnect_too_many_connections = 12,
                          disconnect_auth_cancelled = 13, disconnect_no_more_auth_methods = 14;

class wire_writer
{
public:
    void byte(uint8_t v) { m_out.push_back(static_cast<char>(v)); }
    void boolean(bool v) { byte(v ? 1 : 0); }
    void u32(uint32_t v) { bytes::append_be32(m_out, v); }
    void u64(uint64_t v) { bytes::append_be64(m_out, v); }
    void string(std::string_view s)
    {
        u32(static_cast<uint32_t>(s.size()));
        m_out.append(s);
    }
    // An unsigned big-endian number as an mpint: no leading zeros, and one zero before a high bit.
    void mpint(std::string_view be)
    {
        while (!be.empty() && be.front() == '\0')
            be.remove_prefix(1);
        const bool pad = !be.empty() && (static_cast<uint8_t>(be.front()) & 0x80);
        u32(static_cast<uint32_t>(be.size() + (pad ? 1 : 0)));
        if (pad)
            m_out.push_back('\0');
        m_out.append(be);
    }
    void raw(std::string_view s) { m_out.append(s); }
    std::string& out() { return m_out; }
    // Swapped out rather than moved: GCC 15's LTO reads the move of a short-string writer as an overread.
    std::string take()
    {
        std::string out;
        out.swap(m_out);
        return out;
    }
    size_t size() const { return m_out.size(); }

private:
    std::string m_out;
};

class wire_reader
{
public:
    explicit wire_reader(std::string_view in) : m_in(in) {}

    uint8_t byte()
    {
        if (!m_ok || m_in.empty())
            return fail(), 0;
        const uint8_t v = static_cast<uint8_t>(m_in.front());
        m_in.remove_prefix(1);
        return v;
    }
    bool boolean() { return byte() != 0; }
    uint32_t u32()
    {
        if (!m_ok || m_in.size() < 4)
            return fail(), 0;
        const uint32_t v = bytes::load_be32(m_in.data());
        m_in.remove_prefix(4);
        return v;
    }
    uint64_t u64()
    {
        if (!m_ok || m_in.size() < 8)
            return fail(), 0;
        const uint64_t v = bytes::load_be64(m_in.data());
        m_in.remove_prefix(8);
        return v;
    }
    // At most `max` bytes, else the reader fails.
    std::string_view string(size_t max = SIZE_MAX)
    {
        const uint32_t n = u32();
        if (!m_ok || n > m_in.size() || n > max)
            return fail(), std::string_view{};
        const std::string_view s = m_in.substr(0, n);
        m_in.remove_prefix(n);
        return s;
    }
    // A name-list split at its commas.
    std::vector<std::string_view> names(size_t max = 4096)
    {
        std::vector<std::string_view> out;
        std::string_view s = string(max);
        while (m_ok && !s.empty())
        {
            const size_t comma = s.find(',');
            out.push_back(s.substr(0, comma));
            if (comma == std::string_view::npos)
                break;
            s.remove_prefix(comma + 1);
        }
        return out;
    }

    bool ok() const { return m_ok; }
    void fail() { m_ok = false; }
    std::string_view rest() const { return m_in; }
    bool done() const { return m_ok && m_in.empty(); }

private:
    std::string_view m_in;
    bool m_ok{true};
};

}   // namespace socketley::ssh
