#pragma once
// rsync's wire (protocol 31, as rsync 3.x speaks it to `rsync --server`): little-endian ints, the variable-length
// ints of protocol 30 (a first byte whose leading ones count the bytes after it), vstrings, the multiplexed frames
// of a tag and a length, and file indexes written as differences from the last one. Read strictly: a reader that
// runs out says so and leaves its input where it was.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::storage::rsync
{

// The tags of multiplexed frames (rsync's MSG_*), each sent as MPLEX_BASE (7) above it.
inline constexpr uint8_t msg_data = 0, msg_error_xfer = 1, msg_info = 2, msg_error = 3, msg_warning = 4,
                         msg_log = 6, msg_io_error = 22, msg_noop = 42, msg_error_exit = 86, msg_success = 100,
                         msg_deleted = 101, msg_no_send = 102;
inline constexpr uint32_t mplex_base = 7;
// A file index that is none: the end of a phase.
inline constexpr int32_t ndx_done = -1;

class writer
{
public:
    void u8(uint8_t v) { m_out += static_cast<char>(v); }
    void i32(int32_t v);
    void varint(int32_t v);
    void varlong(int64_t v, int min_bytes);
    void vstring(std::string_view s);
    void raw(std::string_view s) { m_out.append(s); }
    // write_ndx: a file index as its difference from the last positive (or negative) one written.
    void ndx(int32_t v);
    std::string& out() { return m_out; }
    std::string take() { return std::move(m_out); }

private:
    std::string m_out;
    int32_t m_prev_pos{-1}, m_prev_neg{1};
};

class reader
{
public:
    explicit reader(std::string_view in) : m_in(in) {}
    bool u8(uint8_t& v);
    bool i32(int32_t& v);
    bool varint(int32_t& v);
    bool varlong(int64_t& v, int min_bytes);
    bool vstring(std::string& s, size_t max);
    bool raw(size_t n, std::string_view& v);
    // read_ndx, with its own last indexes (which a reader of one direction keeps across calls: see ndx_state).
    struct ndx_state
    {
        int32_t prev_pos{-1}, prev_neg{1};
    };
    bool ndx(ndx_state& st, int32_t& v);
    // How much was taken so far.
    size_t used() const { return m_at; }
    std::string_view rest() const { return m_in.substr(m_at); }

private:
    std::string_view m_in;
    size_t m_at{0};
};

// A multiplexed frame's header: ((mplex_base + tag) << 24) | len, little-endian.
std::string mux_header(uint8_t tag, uint32_t len);
// The frame at the front of `in`: false while it is not whole; `bad` for a header that is none.
bool take_mux(std::string_view in, uint8_t& tag, std::string_view& payload, size_t& used, bool& bad);

}   // namespace socketley::storage::rsync
