#pragma once
// The pieces of Redis's RDB format a snapshot is written with, from its documentation: the header, length and
// string encodings, the opcodes and the CRC-64 trailer, for a replica that loads what a primary sends.

#include "crc.h"
#include "lzf.h"

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::rdb
{

// Value types a Redis of any version since 2.8 loads, in their plain (not packed) encodings.
enum type : unsigned char
{
    type_string = 0,
    type_list = 1,
    type_set = 2,
    type_hash = 4,
    type_zset_2 = 5,
};

enum opcode : unsigned char
{
    op_aux = 250,
    op_resizedb = 251,
    op_expiretime_ms = 252,
    op_selectdb = 254,
    op_eof = 255,
};

// A length as 6, 14, 32 or 64 bits, the 14-bit and wider forms big-endian.
inline void put_len(std::string& o, uint64_t n)
{
    if (n < 64)
        o.push_back(static_cast<char>(n));
    else if (n < 16384)
    {
        o.push_back(static_cast<char>(0x40 | (n >> 8)));
        o.push_back(static_cast<char>(n & 0xff));
    }
    else
    {
        const bool wide = n > 0xffffffffULL;
        o.push_back(static_cast<char>(wide ? 0x81 : 0x80));
        for (int i = wide ? 7 : 3; i >= 0; --i)
            o.push_back(static_cast<char>(n >> (8 * i) & 0xff));
    }
}

inline void put_string(std::string& o, std::string_view s)
{
    put_len(o, s.size());
    o.append(s);
}

inline void put_le64(std::string& o, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        o.push_back(static_cast<char>(v >> (8 * i) & 0xff));
}

// A sorted set's score as ZSET_2 stores it: the double's eight bytes, little-endian.
inline void put_double(std::string& o, double d)
{
    uint64_t bits;
    std::memcpy(&bits, &d, 8);
    put_le64(o, bits);
}

// "REDIS" and the format version as four digits.
inline void header(std::string& o, int version)
{
    char v[16];
    const int n = std::snprintf(v, sizeof v, "REDIS%04d", version);
    o.append(v, static_cast<size_t>(n));
}

inline void aux(std::string& o, std::string_view key, std::string_view value)
{
    o.push_back(static_cast<char>(op_aux));
    put_string(o, key);
    put_string(o, value);
}

inline void select_db(std::string& o, uint64_t db)
{
    o.push_back(static_cast<char>(op_selectdb));
    put_len(o, db);
}

inline void resize_db(std::string& o, uint64_t keys, uint64_t expires)
{
    o.push_back(static_cast<char>(op_resizedb));
    put_len(o, keys);
    put_len(o, expires);
}

// The next key's deadline in unix milliseconds.
inline void expire_ms(std::string& o, int64_t at)
{
    o.push_back(static_cast<char>(op_expiretime_ms));
    put_le64(o, static_cast<uint64_t>(at));
}

// A key and its type byte, the value to follow.
inline void key(std::string& o, type t, std::string_view k)
{
    o.push_back(static_cast<char>(t));
    put_string(o, k);
}

// A string as Redis writes one inside a value: up to 11 characters that read back as the same 32-bit integer in
// 1, 2 or 4 bytes, over 20 characters LZF-compressed when that saves at least 4 bytes, otherwise as they are.
inline void put_encoded(std::string& o, std::string_view s, bool compress)
{
    int64_t v = 0;
    const bool digits = !s.empty() && s.size() <= 11 &&
                        std::from_chars(s.data(), s.data() + s.size(), v).ptr == s.data() + s.size();
    if (digits && v >= INT32_MIN && v <= INT32_MAX)
    {
        char back[24];
        const auto r = std::to_chars(back, back + sizeof back, v);
        if (std::string_view(back, static_cast<size_t>(r.ptr - back)) == s)
        {
            const int w = v >= INT8_MIN && v <= INT8_MAX ? 1 : v >= INT16_MIN && v <= INT16_MAX ? 2 : 4;
            o.push_back(static_cast<char>(0xc0 | (w == 1 ? 0 : w == 2 ? 1 : 2)));
            for (int i = 0; i < w; ++i) o.push_back(static_cast<char>(static_cast<uint64_t>(v) >> (8 * i) & 0xff));
            return;
        }
    }
    if (compress && s.size() > 20)
    {
        std::string packed(s.size() - 4, '\0');
        const size_t n = lzf::compress(reinterpret_cast<const uint8_t*>(s.data()), s.size(),
                                       reinterpret_cast<uint8_t*>(packed.data()), packed.size());
        if (n > 0)
        {
            o.push_back(static_cast<char>(0xc3));
            put_len(o, n);
            put_len(o, s.size());
            o.append(packed.data(), n);
            return;
        }
    }
    put_string(o, s);
}

// A deadline or a time in unix milliseconds, eight bytes little-endian.
inline void put_ms(std::string& o, int64_t ms) { put_le64(o, static_cast<uint64_t>(ms)); }

// A listpack built entry by entry, as its documentation lays one out: a 6-byte header, each entry in the smallest
// encoding that holds it followed by its length written backwards, and an end byte.
class listpack
{
public:
    listpack() : m_b(6, '\0') {}

    void add(std::string_view s)
    {
        int64_t v = 0;
        if (int_like(s, v)) return add_int(v);
        const size_t start = m_b.size();
        if (s.size() < 64) m_b.push_back(static_cast<char>(0x80 | s.size()));
        else if (s.size() < 4096)
        {
            m_b.push_back(static_cast<char>(0xe0 | s.size() >> 8));
            m_b.push_back(static_cast<char>(s.size() & 0xff));
        }
        else
        {
            m_b.push_back(static_cast<char>(0xf0));
            for (int i = 0; i < 4; ++i) m_b.push_back(static_cast<char>(s.size() >> (8 * i) & 0xff));
        }
        m_b.append(s);
        back(m_b.size() - start);
    }

    void add_int(int64_t v)
    {
        const size_t start = m_b.size();
        const auto bytes = [&](uint8_t tag, int w) {
            m_b.push_back(static_cast<char>(tag));
            for (int i = 0; i < w; ++i) m_b.push_back(static_cast<char>(static_cast<uint64_t>(v) >> (8 * i) & 0xff));
        };
        if (v >= 0 && v <= 127) m_b.push_back(static_cast<char>(v));
        else if (v >= -4096 && v <= 4095)
        {
            const uint64_t u = static_cast<uint64_t>(v) & 0x1fff;
            m_b.push_back(static_cast<char>(0xc0 | u >> 8));
            m_b.push_back(static_cast<char>(u & 0xff));
        }
        else if (v >= INT16_MIN && v <= INT16_MAX) bytes(0xf1, 2);
        else if (v >= -8388608 && v <= 8388607) bytes(0xf2, 3);
        else if (v >= INT32_MIN && v <= INT32_MAX) bytes(0xf3, 4);
        else bytes(0xf4, 8);
        back(m_b.size() - start);
    }

    size_t count() const { return m_n; }
    // The bytes the listpack would take finished now.
    size_t bytes() const { return m_b.size() + 1; }

    // The finished blob; the builder is spent.
    std::string finish()
    {
        m_b.push_back(static_cast<char>(0xff));
        for (int i = 0; i < 4; ++i) m_b[i] = static_cast<char>(m_b.size() >> (8 * i) & 0xff);
        const size_t n = m_n < 65535 ? m_n : 65535;
        m_b[4] = static_cast<char>(n & 0xff);
        m_b[5] = static_cast<char>(n >> 8);
        return std::move(m_b);
    }

    // A string Redis keeps as an integer: digits with no leading zero or '+', not "-0", within int64.
    static bool int_like(std::string_view s, int64_t& v)
    {
        if (s.empty() || s.size() > 20) return false;
        const size_t i = s[0] == '-' ? 1 : 0;
        if (i == s.size() || (s[i] == '0' && (s.size() > i + 1 || i == 1))) return false;
        for (size_t k = i; k < s.size(); ++k)
            if (s[k] < '0' || s[k] > '9') return false;
        return std::from_chars(s.data(), s.data() + s.size(), v).ec == std::errc{};
    }

private:
    void back(uint64_t l)
    {
        const int w = l <= 127 ? 1 : l < 16383 ? 2 : l < 2097151 ? 3 : l < 268435455 ? 4 : 5;
        for (int i = 0; i < w; ++i)
        {
            const uint64_t part = l >> (7 * (w - 1 - i)) & 127;
            m_b.push_back(static_cast<char>(i == 0 ? part : part | 128));
        }
        ++m_n;
    }

    std::string m_b;
    size_t m_n = 0;
};

// Sorted integers in the narrowest of 2, 4 or 8 bytes that holds them all, behind that width and their count.
inline std::string intset(const std::vector<int64_t>& sorted)
{
    int w = 2;
    for (int64_t v : sorted)
        if (v < INT32_MIN || v > INT32_MAX) w = 8;
        else if ((v < INT16_MIN || v > INT16_MAX) && w < 4) w = 4;
    std::string o;
    const auto le = [&](uint64_t v, int n) {
        for (int i = 0; i < n; ++i) o.push_back(static_cast<char>(v >> (8 * i) & 0xff));
    };
    le(static_cast<uint64_t>(w), 4);
    le(sorted.size(), 4);
    for (int64_t v : sorted) le(static_cast<uint64_t>(v), w);
    return o;
}

// A DUMP payload's footer: the RDB version, then the CRC-64 of everything before it, or zeros when checksums are off.
inline void seal_payload(std::string& o, uint16_t version, bool checksum)
{
    o.push_back(static_cast<char>(version & 0xff));
    o.push_back(static_cast<char>(version >> 8));
    put_le64(o, checksum ? crc::crc64jones(o.data(), o.size()) : 0);
}

// The end, and the CRC of everything from the header on, the end marker included.
inline void eof(std::string& o)
{
    o.push_back(static_cast<char>(op_eof));
    put_le64(o, crc::crc64jones(o.data(), o.size()));
}

}   // namespace socketley::rdb
