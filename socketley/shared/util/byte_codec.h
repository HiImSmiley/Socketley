#pragma once
// Little-endian byte writer and bounds-checked reader shared by every binary format a daemon persists or sends to a peer,
// the big-endian loads and stores of the network protocols it speaks, and the varints those formats share.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::bytes
{

// Spelled out by shift, so the host's own order never decides a file's bytes.
inline void store16(void* at, uint16_t v)
{
    auto* p = static_cast<unsigned char*>(at);
    p[0] = static_cast<unsigned char>(v);
    p[1] = static_cast<unsigned char>(v >> 8);
}

inline uint16_t load16(const void* at)
{
    const auto* p = static_cast<const unsigned char*>(at);
    return static_cast<uint16_t>(p[0] | p[1] << 8);
}

inline void append16(std::string& out, uint16_t v)
{
    char b[2];
    store16(b, v);
    out.append(b, 2);
}

// Three bytes, low first: MySQL's packet length and its binlog's medium integers.
inline void store24(void* at, uint32_t v)
{
    auto* p = static_cast<unsigned char*>(at);
    p[0] = static_cast<unsigned char>(v);
    p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16);
}

inline uint32_t load24(const void* at)
{
    const auto* p = static_cast<const unsigned char*>(at);
    return static_cast<uint32_t>(p[0] | p[1] << 8 | p[2] << 16);
}

inline void append24(std::string& out, uint32_t v)
{
    char b[3];
    store24(b, v);
    out.append(b, 3);
}

inline void store32(void* at, uint32_t v)
{
    auto* p = static_cast<unsigned char*>(at);
    for (int i = 0; i < 4; ++i)
        p[i] = static_cast<unsigned char>(v >> (8 * i));
}

inline void store64(void* at, uint64_t v)
{
    auto* p = static_cast<unsigned char*>(at);
    for (int i = 0; i < 8; ++i)
        p[i] = static_cast<unsigned char>(v >> (8 * i));
}

inline uint32_t load32(const void* at)
{
    const auto* p = static_cast<const unsigned char*>(at);
    uint32_t    v = 0;
    for (int i = 0; i < 4; ++i)
        v |= static_cast<uint32_t>(p[i]) << (8 * i);
    return v;
}

inline uint64_t load64(const void* at)
{
    const auto* p = static_cast<const unsigned char*>(at);
    uint64_t    v = 0;
    for (int i = 0; i < 8; ++i)
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

inline void append32(std::string& out, uint32_t v)
{
    char b[4];
    store32(b, v);
    out.append(b, 4);
}

inline void append64(std::string& out, uint64_t v)
{
    char b[8];
    store64(b, v);
    out.append(b, 8);
}

// Big-endian, the order of DNS, STUN, TLS, QUIC and most wire protocols: `n` bytes, most significant first.
inline uint64_t load_be(const void* at, int n)
{
    const auto* p = static_cast<const unsigned char*>(at);
    uint64_t    v = 0;
    for (int i = 0; i < n; ++i)
        v = v << 8 | p[i];
    return v;
}

inline void store_be(void* at, uint64_t v, int n)
{
    auto* p = static_cast<unsigned char*>(at);
    for (int i = n - 1; i >= 0; --i, v >>= 8)
        p[i] = static_cast<unsigned char>(v);
}

inline uint16_t load_be16(const void* at) { return static_cast<uint16_t>(load_be(at, 2)); }
inline uint32_t load_be24(const void* at) { return static_cast<uint32_t>(load_be(at, 3)); }
inline uint32_t load_be32(const void* at) { return static_cast<uint32_t>(load_be(at, 4)); }
inline uint64_t load_be64(const void* at) { return load_be(at, 8); }
inline void store_be16(void* at, uint16_t v) { store_be(at, v, 2); }
inline void store_be24(void* at, uint32_t v) { store_be(at, v, 3); }
inline void store_be32(void* at, uint32_t v) { store_be(at, v, 4); }
inline void store_be64(void* at, uint64_t v) { store_be(at, v, 8); }

inline void append_be(std::string& out, uint64_t v, int n)
{
    char b[8];
    store_be(b, v, n);
    out.append(b, static_cast<size_t>(n));
}

inline void append_be16(std::string& out, uint16_t v) { append_be(out, v, 2); }
inline void append_be24(std::string& out, uint32_t v) { append_be(out, v, 3); }
inline void append_be32(std::string& out, uint32_t v) { append_be(out, v, 4); }
inline void append_be64(std::string& out, uint64_t v) { append_be(out, v, 8); }

// The same loads from `in` at `at`, false and `v` untouched when the field runs past the end.
template <class T>
bool load_be(std::string_view in, size_t at, int n, T& v)
{
    if (at > in.size() || in.size() - at < static_cast<size_t>(n))
        return false;
    v = static_cast<T>(load_be(in.data() + at, n));
    return true;
}

inline bool load_be16(std::string_view in, size_t at, uint16_t& v) { return load_be(in, at, 2, v); }
inline bool load_be24(std::string_view in, size_t at, uint32_t& v) { return load_be(in, at, 3, v); }
inline bool load_be32(std::string_view in, size_t at, uint32_t& v) { return load_be(in, at, 4, v); }
inline bool load_be64(std::string_view in, size_t at, uint64_t& v) { return load_be(in, at, 8, v); }

// Unsigned LEB128, the varint of protobuf, Kafka and the metrics blocks: seven bits a byte, low first.
inline size_t uvarint_size(uint64_t v)
{
    size_t n = 1;
    while (v >= 0x80)
    {
        v >>= 7;
        ++n;
    }
    return n;
}

inline char* store_uvarint(char* at, uint64_t v)
{
    while (v >= 0x80)
    {
        *at++ = static_cast<char>(static_cast<uint8_t>(v) | 0x80);
        v >>= 7;
    }
    *at++ = static_cast<char>(v);
    return at;
}

// A byte at a time: most varints are one or two bytes, which push_back writes inline where append through a buffer
// is a call (MQTT's PUBLISH of 16 bytes written 30 % slower that way, measured).
inline void append_uvarint(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out.push_back(static_cast<char>(static_cast<uint8_t>(v) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

// A varint this process wrote into its own memory, read without a bound: the bytes are the writer's, never a peer's.
inline uint64_t take_uvarint(const char*& p)
{
    uint64_t v = 0;
    for (unsigned shift = 0;; shift += 7)
    {
        const uint8_t b = static_cast<uint8_t>(*p++);
        v |= static_cast<uint64_t>(b & 0x7f) << shift;
        if (!(b & 0x80))
            return v;
    }
}

// A signed value as zigzag maps it, so small negatives stay short.
inline uint64_t zigzag(int64_t v) { return (static_cast<uint64_t>(v) << 1) ^ static_cast<uint64_t>(v >> 63); }
inline int64_t unzigzag(uint64_t v) { return static_cast<int64_t>(v >> 1) ^ -static_cast<int64_t>(v & 1); }

// A varint at `pos`, at most `width` bytes (10 for 64 bits, 5 for 32), whose last byte carries no bit past the value's
// own: false when the bytes run out first or the value overflows.
inline bool load_uvarint(const void* in, size_t size, size_t& pos, uint64_t& v, unsigned width = 10)
{
    const auto* p = static_cast<const unsigned char*>(in);
    const unsigned bits = width >= 10 ? 64 : width * 7 > 32 ? 32 : width * 7;
    v = 0;
    for (unsigned i = 0; i < width; ++i)
    {
        if (pos >= size)
            return false;
        const uint8_t b = p[pos++];
        const unsigned shift = 7 * i;
        if (shift + 7 > bits && (b & 0x7f) >> (bits - shift) != 0)
            return false;
        v |= static_cast<uint64_t>(b & 0x7f) << shift;
        if (!(b & 0x80))
            return true;
    }
    return false;
}

class writer
{
public:
    writer() = default;
    // A frame that opens with a text marker the receiver dispatches on.
    explicit writer(std::string_view marker) : m_out(marker) {}

    void u8(uint8_t v) { m_out += static_cast<char>(v); }

    void u32(uint32_t v) { append32(m_out, v); }

    void u64(uint64_t v) { append64(m_out, v); }

    void flag(bool v) { u8(v ? 1 : 0); }

    void uvarint(uint64_t v) { append_uvarint(m_out, v); }

    void bytes(std::string_view s)
    {
        u32(static_cast<uint32_t>(s.size()));
        m_out.append(s);
    }

    void ids(const std::vector<uint64_t>& v)
    {
        u32(static_cast<uint32_t>(v.size()));
        for (uint64_t id : v)
            u64(id);
    }

    void reserve(size_t n) { m_out.reserve(n); }

    std::string take() { return std::move(m_out); }

private:
    std::string m_out;
};

class reader
{
public:
    explicit reader(std::string_view in) : m_in(in) {}

    // Past the marker a frame opens with, false when it opens with another.
    bool marker(std::string_view m)
    {
        if (!m_in.substr(m_off).starts_with(m))
            return false;
        m_off += m.size();
        return true;
    }

    bool u8(uint8_t& v)
    {
        if (left() < 1)
            return false;
        v = static_cast<uint8_t>(m_in[m_off++]);
        return true;
    }

    bool u32(uint32_t& v)
    {
        if (left() < 4)
            return false;
        v = load32(m_in.data() + m_off);
        m_off += 4;
        return true;
    }

    bool u64(uint64_t& v)
    {
        if (left() < 8)
            return false;
        v = load64(m_in.data() + m_off);
        m_off += 8;
        return true;
    }

    bool uvarint(uint64_t& v, unsigned width = 10) { return load_uvarint(m_in.data(), m_in.size(), m_off, v, width); }

    bool flag(bool& v)
    {
        uint8_t b = 0;
        if (!u8(b) || b > 1)
            return false;
        v = b != 0;
        return true;
    }

    bool bytes(std::string& s, size_t cap)
    {
        std::string_view v;
        if (!view(v, cap))
            return false;
        s.assign(v);
        return true;
    }

    // The same field without a copy, valid as long as the buffer the reader was given.
    bool view(std::string_view& s, size_t cap)
    {
        uint32_t n = 0;
        if (!u32(n) || n > cap || n > left())
            return false;
        s = m_in.substr(m_off, n);
        m_off += n;
        return true;
    }

    // The count is checked against what is left before anything is reserved, so a forged length allocates nothing.
    bool ids(std::vector<uint64_t>& v)
    {
        uint32_t n = 0;
        if (!u32(n) || static_cast<uint64_t>(n) * 8 > left())
            return false;
        v.resize(n);
        for (uint64_t& id : v)
            if (!u64(id))
                return false;
        return true;
    }

    size_t left() const { return m_in.size() - m_off; }
    // What is not read yet.
    std::string_view rest() const { return m_in.substr(m_off); }

private:
    std::string_view m_in;
    size_t m_off = 0;
};

}   // namespace socketley::bytes
