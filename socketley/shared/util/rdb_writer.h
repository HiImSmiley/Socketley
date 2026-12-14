#pragma once
// The pieces of Redis's RDB format a snapshot is written with, from its documentation: the header, length and
// string encodings, the opcodes and the CRC-64 trailer, for a replica that loads what a primary sends.

#include "crc.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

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

// The end, and the CRC of everything from the header on, the end marker included.
inline void eof(std::string& o)
{
    o.push_back(static_cast<char>(op_eof));
    put_le64(o, crc::crc64jones(o.data(), o.size()));
}

}   // namespace socketley::rdb
