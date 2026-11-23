#pragma once
// XDR (RFC 4506) as ONC RPC and NFS speak it, over byte_codec's big-endian helpers: every item a multiple of four
// bytes, opaque and string data padded with zeros. The reader is strict -- lengths bounded by the caller, nothing read
// past the end -- and stays failed once it fails, so a run of reads is checked once at its end.
#include <cstdint>
#include <string>
#include <string_view>

#include "byte_codec.h"

namespace socketley::xdr
{

class writer
{
public:
    void u32(uint32_t v) { bytes::append_be32(m_out, v); }
    void i32(int32_t v) { u32(static_cast<uint32_t>(v)); }
    void u64(uint64_t v) { bytes::append_be64(m_out, v); }
    void boolean(bool v) { u32(v ? 1 : 0); }
    // Variable-length opaque or string: its length, its bytes, zeros to the next four.
    void opaque(std::string_view v)
    {
        u32(static_cast<uint32_t>(v.size()));
        fixed(v);
    }
    // Fixed-length opaque: its bytes, zeros to the next four.
    void fixed(std::string_view v)
    {
        m_out.append(v);
        m_out.append((4 - v.size() % 4) % 4, '\0');
    }
    // Where a u32 written now lands, for one filled in later (a count known only after its items).
    size_t mark()
    {
        const size_t at = m_out.size();
        u32(0);
        return at;
    }
    void patch(size_t at, uint32_t v) { bytes::store_be32(m_out.data() + at, v); }
    void raw(std::string_view v) { m_out.append(v); }

    std::string& out() { return m_out; }
    // Swapped out rather than moved: GCC 13's LTO reads the move of a short-string writer as an overflow.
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

class reader
{
public:
    explicit reader(std::string_view in) : m_in(in) {}

    uint32_t u32()
    {
        uint32_t v = 0;
        if (!m_ok || m_in.size() < 4)
            return fail(), 0u;
        v = bytes::load_be32(m_in.data());
        m_in.remove_prefix(4);
        return v;
    }
    int32_t i32() { return static_cast<int32_t>(u32()); }
    uint64_t u64()
    {
        if (!m_ok || m_in.size() < 8)
            return fail(), 0ull;
        const uint64_t v = bytes::load_be64(m_in.data());
        m_in.remove_prefix(8);
        return v;
    }
    bool boolean()
    {
        const uint32_t v = u32();
        if (v > 1)
            fail();
        return v == 1;
    }
    // At most `max` bytes, else the reader fails.
    std::string_view opaque(size_t max)
    {
        const uint32_t n = u32();
        if (!m_ok || n > max)
            return fail(), std::string_view{};
        return fixed(n);
    }
    std::string_view fixed(size_t n)
    {
        const size_t padded = n + (4 - n % 4) % 4;
        if (!m_ok || m_in.size() < padded || padded < n)
            return fail(), std::string_view{};
        const std::string_view v = m_in.substr(0, n);
        m_in.remove_prefix(padded);
        return v;
    }
    // A count of items that each take at least `item_min` bytes: refused when the rest could not hold them, so a
    // claimed count never sizes anything.
    uint32_t count(size_t max, size_t item_min = 4)
    {
        const uint32_t n = u32();
        if (!m_ok || n > max || (item_min && n > m_in.size() / item_min))
            return fail(), 0u;
        return n;
    }

    bool ok() const { return m_ok; }
    void fail() { m_ok = false; }
    std::string_view rest() const { return m_in; }
    bool done() const { return m_ok && m_in.empty(); }

private:
    std::string_view m_in;
    bool m_ok{true};
};

}   // namespace socketley::xdr
