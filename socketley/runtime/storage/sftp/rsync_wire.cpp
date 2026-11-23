#include "rsync_wire.h"

namespace socketley::storage::rsync
{

namespace
{

// How many bytes follow a varint's first byte: its leading ones.
int extra_of(uint8_t ch)
{
    int n = 0;
    while (n < 6 && (ch & (0x80 >> n)))
        ++n;
    return n;
}

}   // namespace

void writer::i32(int32_t v)
{
    const auto u = static_cast<uint32_t>(v);
    for (int i = 0; i < 4; ++i)
        m_out += static_cast<char>((u >> (8 * i)) & 0xff);
}

void writer::varint(int32_t v)
{
    varlong(static_cast<uint32_t>(v), 1);
}

void writer::varlong(int64_t v, int min_bytes)
{
    // b[1..8] the value little-endian; as many as it needs past `min_bytes`, the first byte's leading ones saying
    // how many follow it (rsync's write_varlong; write_varint is the same with one byte at least, over 32 bits).
    uint8_t b[10] = {};
    const auto u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i)
        b[1 + i] = static_cast<uint8_t>(u >> (8 * i));
    int cnt = 8;
    while (cnt > min_bytes && b[cnt] == 0)
        --cnt;
    const auto bit = static_cast<uint8_t>(1u << (7 - cnt + min_bytes));
    if (b[cnt] >= bit)
    {
        ++cnt;
        b[0] = static_cast<uint8_t>(~(bit - 1));
    }
    else if (cnt > min_bytes)
        b[0] = static_cast<uint8_t>(b[cnt] | ~(bit * 2 - 1));
    else
        b[0] = b[cnt];
    m_out.append(reinterpret_cast<const char*>(b), static_cast<size_t>(cnt));
}

void writer::vstring(std::string_view s)
{
    if (s.size() > 0x7f)
        m_out += static_cast<char>((s.size() >> 8) | 0x80);
    m_out += static_cast<char>(s.size() & 0xff);
    m_out.append(s);
}

void writer::ndx(int32_t v)
{
    int32_t diff;
    std::string b;
    if (v >= 0)
    {
        diff = v - m_prev_pos;
        m_prev_pos = v;
    }
    else if (v == ndx_done)
    {
        m_out += '\0';
        return;
    }
    else
    {
        b += '\xFF';
        v = -v;
        diff = v - m_prev_neg;
        m_prev_neg = v;
    }
    if (diff > 0 && diff < 0xFE)
        b += static_cast<char>(diff);
    else if (diff < 0 || diff > 0x7FFF)
    {
        b += '\xFE';
        b += static_cast<char>((static_cast<uint32_t>(v) >> 24) | 0x80);
        b += static_cast<char>(v & 0xff);
        b += static_cast<char>((v >> 8) & 0xff);
        b += static_cast<char>((v >> 16) & 0xff);
    }
    else
    {
        b += '\xFE';
        b += static_cast<char>((diff >> 8) & 0xff);
        b += static_cast<char>(diff & 0xff);
    }
    m_out += b;
}

bool reader::u8(uint8_t& v)
{
    if (m_at >= m_in.size())
        return false;
    v = static_cast<uint8_t>(m_in[m_at++]);
    return true;
}

bool reader::i32(int32_t& v)
{
    if (m_in.size() - m_at < 4)
        return false;
    uint32_t u = 0;
    for (int i = 0; i < 4; ++i)
        u |= static_cast<uint32_t>(static_cast<uint8_t>(m_in[m_at + static_cast<size_t>(i)])) << (8 * i);
    m_at += 4;
    v = static_cast<int32_t>(u);
    return true;
}

bool reader::varint(int32_t& v)
{
    int64_t w = 0;
    if (!varlong(w, 1))
        return false;
    v = static_cast<int32_t>(w);
    return true;
}

bool reader::varlong(int64_t& v, int min_bytes)
{
    // rsync's read_varlong: `min_bytes` bytes, the first of which says how many more follow and holds the top bits.
    if (m_in.size() - m_at < static_cast<size_t>(min_bytes))
        return false;
    uint8_t u[9] = {};
    const auto first = static_cast<uint8_t>(m_in[m_at]);
    for (int i = 1; i < min_bytes; ++i)
        u[i - 1] = static_cast<uint8_t>(m_in[m_at + static_cast<size_t>(i)]);
    const int extra = extra_of(first);
    if (min_bytes - 1 + extra > 8 || m_in.size() - m_at - static_cast<size_t>(min_bytes) < static_cast<size_t>(extra))
        return false;
    for (int i = 0; i < extra; ++i)
        u[min_bytes - 1 + i] = static_cast<uint8_t>(m_in[m_at + static_cast<size_t>(min_bytes + i)]);
    const auto bit = static_cast<uint8_t>(1u << (8 - extra));
    u[min_bytes - 1 + extra] = extra ? static_cast<uint8_t>(first & (bit - 1)) : first;
    uint64_t w = 0;
    for (int i = 0; i < 8; ++i)
        w |= static_cast<uint64_t>(u[i]) << (8 * i);
    m_at += static_cast<size_t>(min_bytes + extra);
    v = static_cast<int64_t>(w);
    return true;
}

bool reader::vstring(std::string& s, size_t max)
{
    uint8_t a = 0, b = 0;
    const size_t start = m_at;
    if (!u8(a))
        return false;
    size_t len = a;
    if (a & 0x80)
    {
        if (!u8(b))
        {
            m_at = start;
            return false;
        }
        len = (static_cast<size_t>(a & 0x7f) << 8) | b;
    }
    std::string_view v;
    if (len > max || !raw(len, v))
    {
        m_at = start;
        return false;
    }
    s.assign(v);
    return true;
}

bool reader::raw(size_t n, std::string_view& v)
{
    if (m_in.size() - m_at < n)
        return false;
    v = m_in.substr(m_at, n);
    m_at += n;
    return true;
}

bool reader::ndx(ndx_state& st, int32_t& v)
{
    const size_t start = m_at;
    uint8_t b0 = 0;
    if (!u8(b0))
        return false;
    int32_t* prev = &st.prev_pos;
    if (b0 == 0)
    {
        v = ndx_done;
        return true;
    }
    if (b0 == 0xFF)
    {
        if (!u8(b0))
        {
            m_at = start;
            return false;
        }
        prev = &st.prev_neg;
    }
    int32_t num;
    if (b0 == 0xFE)
    {
        uint8_t x = 0, y = 0;
        if (!u8(x) || !u8(y))
        {
            m_at = start;
            return false;
        }
        if (x & 0x80)
        {
            uint8_t p = 0, q = 0;
            if (!u8(p) || !u8(q))
            {
                m_at = start;
                return false;
            }
            num = static_cast<int32_t>(static_cast<uint32_t>(y) | static_cast<uint32_t>(p) << 8 |
                                       static_cast<uint32_t>(q) << 16 | static_cast<uint32_t>(x & 0x7f) << 24);
        }
        else
            num = (static_cast<int32_t>(x) << 8) + y + *prev;
    }
    else
        num = b0 + *prev;
    *prev = num;
    v = prev == &st.prev_neg ? -num : num;
    return true;
}

std::string mux_header(uint8_t tag, uint32_t len)
{
    const uint32_t h = ((mplex_base + tag) << 24) | (len & 0xffffff);
    std::string o;
    for (int i = 0; i < 4; ++i)
        o += static_cast<char>((h >> (8 * i)) & 0xff);
    return o;
}

bool take_mux(std::string_view in, uint8_t& tag, std::string_view& payload, size_t& used, bool& bad)
{
    bad = false;
    if (in.size() < 4)
        return false;
    uint32_t h = 0;
    for (int i = 0; i < 4; ++i)
        h |= static_cast<uint32_t>(static_cast<uint8_t>(in[static_cast<size_t>(i)])) << (8 * i);
    const uint32_t code = h >> 24;
    if (code < mplex_base)
    {
        bad = true;
        return false;
    }
    tag = static_cast<uint8_t>(code - mplex_base);
    const uint32_t len = h & 0xffffff;
    if (in.size() - 4 < len)
        return false;
    payload = in.substr(4, len);
    used = 4 + len;
    return true;
}

}   // namespace socketley::storage::rsync
