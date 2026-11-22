#include "postings.h"

#include <algorithm>
#include <bit>

namespace socketley::search
{

namespace
{

constexpr size_t header = 12;
constexpr size_t skip_entry = 16;

void put32(std::string& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out += static_cast<char>(v >> (8 * i));
}

uint32_t get32(std::string_view b, size_t at)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i)
        v |= static_cast<uint32_t>(static_cast<uint8_t>(b[at + static_cast<size_t>(i)])) << (8 * i);
    return v;
}

void put_varint(std::string& out, uint32_t v)
{
    while (v >= 0x80)
    {
        out += static_cast<char>(v | 0x80);
        v >>= 7;
    }
    out += static_cast<char>(v);
}

bool get_varint(std::string_view b, size_t& at, uint32_t& v)
{
    v = 0;
    for (int shift = 0; shift < 35; shift += 7)
    {
        if (at >= b.size())
            return false;
        const auto c = static_cast<uint8_t>(b[at++]);
        v |= static_cast<uint32_t>(c & 0x7f) << shift;
        if (!(c & 0x80))
            return true;
    }
    return false;
}

uint8_t width(const uint32_t* v, size_t n)
{
    uint32_t all = 0;
    for (size_t i = 0; i < n; ++i)
        all |= v[i];
    return static_cast<uint8_t>(all ? 32 - std::countl_zero(all) : 0);
}

// `n` values of `bits` each, least significant bit first.
void pack(std::string& out, const uint32_t* v, size_t n, uint8_t bits)
{
    uint64_t acc = 0;
    int have = 0;
    for (size_t i = 0; i < n; ++i)
    {
        acc |= static_cast<uint64_t>(v[i]) << have;
        have += bits;
        while (have >= 8)
        {
            out += static_cast<char>(acc);
            acc >>= 8;
            have -= 8;
        }
    }
    if (have > 0)
        out += static_cast<char>(acc);
}

bool unpack(std::string_view b, size_t& at, uint32_t* v, size_t n, uint8_t bits)
{
    const size_t bytes = (n * bits + 7) / 8;
    if (bits > 32 || at + bytes > b.size())
        return false;
    uint64_t acc = 0;
    int have = 0;
    size_t p = at;
    const uint64_t mask = bits == 32 ? 0xffffffffULL : ((1ULL << bits) - 1);
    for (size_t i = 0; i < n; ++i)
    {
        while (have < bits)
        {
            acc |= static_cast<uint64_t>(static_cast<uint8_t>(b[p++])) << have;
            have += 8;
        }
        v[i] = static_cast<uint32_t>(acc & mask);
        acc >>= bits;
        have -= bits;
    }
    at += bytes;
    return true;
}

}   // namespace

void postings_writer::add(uint32_t doc, const std::vector<uint32_t>& positions)
{
    m_docs.push_back(doc);
    m_freqs.push_back(static_cast<uint32_t>(std::max<size_t>(positions.size(), 1)));
    uint32_t prev = 0;
    for (const uint32_t p : positions)
    {
        put_varint(m_positions, p - prev);
        prev = p;
    }
    if (positions.empty())
        put_varint(m_positions, 0);
    ++m_count;
    if (m_docs.size() == block)
        flush();
}

void postings_writer::flush()
{
    if (m_docs.empty())
        return;
    const size_t n = m_docs.size();
    uint32_t gaps[block], fm1[block];
    uint32_t base = m_any ? m_last : 0;
    uint32_t max_freq = 0;
    for (size_t i = 0; i < n; ++i)
    {
        gaps[i] = m_docs[i] - base;
        base = m_docs[i];
        fm1[i] = m_freqs[i] - 1;
        max_freq = std::max(max_freq, m_freqs[i]);
    }
    put32(m_skips, m_docs.back());
    put32(m_skips, static_cast<uint32_t>(m_blocks.size()));
    put32(m_skips, m_pos_mark);
    put32(m_skips, max_freq);
    m_pos_mark = static_cast<uint32_t>(m_positions.size());
    const uint8_t bd = width(gaps, n), bf = width(fm1, n);
    m_blocks += static_cast<char>(n);
    m_blocks += static_cast<char>(bd);
    m_blocks += static_cast<char>(bf);
    pack(m_blocks, gaps, n, bd);
    pack(m_blocks, fm1, n, bf);
    m_last = m_docs.back();
    m_any = true;
    ++m_block_count;
    m_docs.clear();
    m_freqs.clear();
}

std::string postings_writer::finish()
{
    flush();
    std::string out;
    out.reserve(header + m_skips.size() + m_blocks.size() + m_positions.size());
    put32(out, m_count);
    put32(out, m_block_count);
    put32(out, static_cast<uint32_t>(m_blocks.size()));
    out += m_skips;
    out += m_blocks;
    out += m_positions;
    return out;
}

bool postings_cursor::open(std::string_view bytes)
{
    m_b = {};
    m_doc = end;
    if (bytes.size() < header)
        return false;
    m_count = get32(bytes, 0);
    m_blocks = get32(bytes, 4);
    const uint64_t data_len = get32(bytes, 8);
    m_skip_at = header;
    m_data_at = m_skip_at + static_cast<size_t>(m_blocks) * skip_entry;
    m_pos_at = m_data_at + data_len;
    if (m_blocks > (m_count + 127) / 128 || m_pos_at > bytes.size())
        return false;
    m_b = bytes;
    m_block = UINT32_MAX;
    if (m_count && load(0))
        m_doc = m_docs[0];
    return true;
}

bool postings_cursor::load(uint32_t b)
{
    if (b >= m_blocks)
        return false;
    const size_t s = m_skip_at + static_cast<size_t>(b) * skip_entry;
    size_t at = m_data_at + get32(m_b, s + 4);
    if (at + 3 > m_pos_at)
        return false;
    const uint32_t n = static_cast<uint8_t>(m_b[at]);
    const auto bd = static_cast<uint8_t>(m_b[at + 1]), bf = static_cast<uint8_t>(m_b[at + 2]);
    at += 3;
    std::string_view data = m_b.substr(0, m_pos_at);
    if (n == 0 || n > 128 || !unpack(data, at, m_docs, n, bd) || !unpack(data, at, m_freqs, n, bf))
        return false;
    uint32_t base = b ? get32(m_b, s - skip_entry) : 0;
    for (uint32_t i = 0; i < n; ++i)
    {
        base += m_docs[i];
        m_docs[i] = base;
        m_freqs[i] += 1;
    }
    m_block = b;
    m_block_n = n;
    m_in_block = 0;
    m_block_pos = m_pos_at + get32(m_b, s + 8);
    return true;
}

uint32_t postings_cursor::next()
{
    if (m_doc == end)
        return end;
    if (++m_in_block < m_block_n)
        return m_doc = m_docs[m_in_block];
    return m_doc = load(m_block + 1) ? m_docs[0] : end;
}

uint32_t postings_cursor::advance(uint32_t target)
{
    if (m_doc == end || m_doc >= target)
        return m_doc;
    // Past this block's last document: the first block whose last is at or after it, by the skip table.
    if (target > m_docs[m_block_n - 1])
    {
        uint32_t lo = m_block + 1, hi = m_blocks;
        while (lo < hi)
        {
            const uint32_t mid = lo + (hi - lo) / 2;
            if (get32(m_b, m_skip_at + static_cast<size_t>(mid) * skip_entry) < target)
                lo = mid + 1;
            else
                hi = mid;
        }
        if (!load(lo))
            return m_doc = end;
    }
    const uint32_t* at = std::lower_bound(m_docs + m_in_block, m_docs + m_block_n, target);
    m_in_block = static_cast<uint32_t>(at - m_docs);
    return m_doc = m_in_block < m_block_n ? m_docs[m_in_block] : end;
}

uint32_t postings_cursor::freq() const
{
    return m_doc == end ? 0 : m_freqs[m_in_block];
}

uint32_t postings_cursor::block_max() const
{
    return m_doc == end ? 0 : get32(m_b, m_skip_at + static_cast<size_t>(m_block) * skip_entry + 12);
}

uint32_t postings_cursor::max_freq() const
{
    uint32_t m = 0;
    for (uint32_t b = 0; b < m_blocks; ++b)
        m = std::max(m, get32(m_b, m_skip_at + static_cast<size_t>(b) * skip_entry + 12));
    return m;
}

std::vector<uint32_t> postings_cursor::positions() const
{
    std::vector<uint32_t> out;
    if (m_doc == end)
        return out;
    size_t at = m_block_pos;
    uint32_t v = 0;
    for (uint32_t i = 0; i < m_in_block; ++i)
        for (uint32_t k = 0; k < m_freqs[i]; ++k)
            if (!get_varint(m_b, at, v))
                return out;
    uint32_t p = 0;
    for (uint32_t k = 0; k < m_freqs[m_in_block]; ++k)
    {
        if (!get_varint(m_b, at, v))
            break;
        p += v;
        out.push_back(p);
    }
    return out;
}

std::vector<uint32_t> intersect(postings_cursor& a, postings_cursor& b)
{
    std::vector<uint32_t> out;
    uint32_t x = a.doc(), y = b.doc();
    while (x != postings_cursor::end && y != postings_cursor::end)
    {
        if (x == y)
        {
            out.push_back(x);
            x = a.next();
            y = b.next();
        }
        else if (x < y)
            x = a.advance(y);
        else
            y = b.advance(x);
    }
    return out;
}

}   // namespace socketley::search
