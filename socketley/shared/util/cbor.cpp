#include "cbor.h"

namespace socketley::cbor
{

bool reader::next(head& h, std::string_view* str)
{
    if (m_pos >= m_in.size())
        return false;
    const auto first = static_cast<uint8_t>(m_in[m_pos]);
    h.m = static_cast<major>(first >> 5);
    const uint8_t ai = first & 0x1f;
    size_t p = m_pos + 1;
    if (ai < 24)
        h.arg = ai;
    else if (ai <= 27)
    {
        // 24..27: the argument in the next 1, 2, 4 or 8 bytes, big-endian.
        const size_t n = size_t(1) << (ai - 24);
        if (m_in.size() - p < n)
            return false;
        uint64_t v = 0;
        for (size_t i = 0; i < n; ++i)
            v = v << 8 | static_cast<uint8_t>(m_in[p + i]);
        h.arg = v;
        p += n;
    }
    else
        return false;   // 28..30 reserved, 31 an indefinite length or a break
    const size_t rest = m_in.size() - p;
    switch (h.m)
    {
        case major::bytes:
        case major::text:
            if (h.arg > rest)
                return false;
            if (str)
                *str = m_in.substr(p, static_cast<size_t>(h.arg));
            p += static_cast<size_t>(h.arg);
            break;
        case major::array:
            if (h.arg > rest)
                return false;
            break;
        case major::map:
            if (h.arg > rest / 2)
                return false;
            break;
        case major::tag:
            return false;
        case major::simple:
            // A one-byte simple value below 32 is not well-formed (RFC 8949 3.3); a float's bytes are its argument.
            if (ai == 24 && h.arg < 32)
                return false;
            break;
        default:
            break;
    }
    m_pos = p;
    return true;
}

bool reader::skip(int depth)
{
    if (depth <= 0)
        return false;
    head h;
    if (!next(h))
        return false;
    if (h.m == major::array || h.m == major::map)
    {
        const uint64_t items = h.m == major::map ? h.arg * 2 : h.arg;
        for (uint64_t i = 0; i < items; ++i)
            if (!skip(depth - 1))
                return false;
    }
    return true;
}

bool reader::integer(int64_t& v)
{
    const size_t at = m_pos;
    head h;
    if (!next(h) || (h.m != major::uint && h.m != major::nint) || h.arg > static_cast<uint64_t>(INT64_MAX))
    {
        m_pos = at;
        return false;
    }
    v = h.m == major::uint ? static_cast<int64_t>(h.arg) : -1 - static_cast<int64_t>(h.arg);
    return true;
}

bool reader::bytes(std::string_view& v)
{
    const size_t at = m_pos;
    head h;
    if (!next(h, &v) || h.m != major::bytes)
    {
        m_pos = at;
        return false;
    }
    return true;
}

bool reader::text(std::string_view& v)
{
    const size_t at = m_pos;
    head h;
    if (!next(h, &v) || h.m != major::text)
    {
        m_pos = at;
        return false;
    }
    return true;
}

bool reader::map(uint64_t& pairs)
{
    const size_t at = m_pos;
    head h;
    if (!next(h) || h.m != major::map)
    {
        m_pos = at;
        return false;
    }
    pairs = h.arg;
    return true;
}

}   // namespace socketley::cbor
