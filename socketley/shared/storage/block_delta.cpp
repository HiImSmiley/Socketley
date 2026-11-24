#include "block_delta.h"

#include <algorithm>

#include <openssl/evp.h>

#include "../util/xxhash.h"

namespace socketley::block_delta
{

namespace
{

uint32_t signed_byte(const std::string& f, size_t at)
{
    return static_cast<uint32_t>(static_cast<int32_t>(static_cast<signed char>(f[at])));
}

}   // namespace

uint32_t weak_sum(const char* p, size_t n)
{
    uint32_t s1 = 0, s2 = 0;
    for (size_t i = 0; i < n; ++i)
    {
        s1 += static_cast<uint32_t>(static_cast<int32_t>(static_cast<signed char>(p[i])));
        s2 += s1;
    }
    return (s1 & 0xffff) + (s2 << 16);
}

std::string strong_sum(const char* p, size_t n, uint32_t seed, sum_kind kind)
{
    if (kind == sum_kind::xxh64)
    {
        const uint64_t h = xxhash::xxh64(p, n, seed);
        std::string out(8, '\0');
        for (int i = 0; i < 8; ++i)
            out[static_cast<size_t>(i)] = static_cast<char>(h >> (8 * i));
        return out;
    }
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_md5(), nullptr);
    if (seed)
    {
        const unsigned char s[4] = {static_cast<unsigned char>(seed), static_cast<unsigned char>(seed >> 8),
                                    static_cast<unsigned char>(seed >> 16), static_cast<unsigned char>(seed >> 24)};
        EVP_DigestUpdate(c, s, 4);
    }
    EVP_DigestUpdate(c, p, n);
    EVP_DigestFinal_ex(c, out, &len);
    EVP_MD_CTX_free(c);
    return std::string(reinterpret_cast<char*>(out), len);
}

layout layout_for(uint64_t size)
{
    uint64_t bl = 700;
    if (size > 700ull * 700ull)
    {
        // Past 2^32 r * r would wrap and the loop never end, on a size a client's signature names (the block is at
        // most 128 KiB well before).
        uint64_t r = 1;
        while (r < (uint64_t{1} << 32) && r * r < size)
            r <<= 1;
        while ((r >> 1) * (r >> 1) >= size)
            r >>= 1;
        bl = std::min<uint64_t>((r + 7) & ~uint64_t{7}, 1u << 17);
    }
    layout l;
    l.block = static_cast<uint32_t>(bl);
    l.count = (size + bl - 1) / bl;
    l.remainder = static_cast<uint32_t>(size % bl);
    return l;
}

size_t strong_length(uint64_t size, uint32_t block)
{
    int bits = 10;
    for (uint64_t l = size; l >>= 1;)
        bits += 2;
    for (uint32_t c = block; (c >>= 1) && bits;)
        --bits;
    const int bytes = (bits + 1 - 32 + 7) / 8;
    return static_cast<size_t>(std::clamp(bytes, 2, 16));
}

void signer::add(std::string_view bytes, const std::function<void(const block_sum&)>& each)
{
    const size_t bl = m_layout.block;
    while (!bytes.empty())
    {
        const size_t take = std::min(bytes.size(), bl - m_block.size());
        m_block.append(bytes.substr(0, take));
        bytes.remove_prefix(take);
        if (m_block.size() == bl)
        {
            each({weak_sum(m_block.data(), bl), strong_sum(m_block.data(), bl, m_seed, m_kind)});
            m_block.clear();
        }
    }
}

void signer::finish(const std::function<void(const block_sum&)>& each)
{
    if (!m_block.empty())
        each({weak_sum(m_block.data(), m_block.size()), strong_sum(m_block.data(), m_block.size(), m_seed, m_kind)});
    m_block.clear();
}

matcher::matcher(std::vector<block_sum> sums, uint32_t block, uint32_t remainder, uint32_t seed, size_t strong_len,
                 size_t literal_max, std::function<void(std::string_view)> literal, std::function<void(uint32_t)> found,
                 sum_kind kind)
    : m_sums(std::move(sums)), m_block(block), m_last_len(remainder ? remainder : block),
      m_strong_len(std::min(strong_len, strong_max(kind))), m_literal_max(std::max<size_t>(literal_max, 1)), m_seed(seed),
      m_kind(kind), m_on_literal(std::move(literal)), m_on_found(std::move(found))
{
    if (m_block == 0)
        m_sums.clear();
    m_by.reserve(m_sums.size());
    for (size_t k = 0; k < m_sums.size(); ++k)
        m_by.emplace(m_sums[k].weak, k);
}

int64_t matcher::find(size_t at, size_t len, uint32_t weak) const
{
    const auto range = m_by.equal_range(weak);
    for (auto it = range.first; it != range.second; ++it)
    {
        const size_t k = it->second;
        if ((k + 1 == m_sums.size() ? m_last_len : m_block) != len)
            continue;
        const std::string& strong = m_sums[k].strong;
        const size_t n = std::min(strong.size(), m_strong_len);
        if (strong_sum(m_buf.data() + at, len, m_seed, m_kind).compare(0, n, strong, 0, n) == 0)
            return static_cast<int64_t>(k);
    }
    return -1;
}

void matcher::say_literal(size_t to)
{
    while (m_lit < to)
    {
        const size_t n = std::min(to - m_lit, m_literal_max);
        m_on_literal(std::string_view(m_buf).substr(m_lit, n));
        m_literal += n;
        m_lit += n;
    }
}

void matcher::feed(std::string_view bytes)
{
    if (m_sums.empty())
    {
        // Nothing to match against: the bytes are the literal.
        while (!bytes.empty())
        {
            const size_t n = std::min(bytes.size(), m_literal_max);
            m_on_literal(bytes.substr(0, n));
            m_literal += n;
            bytes.remove_prefix(n);
        }
        return;
    }
    // What was said or matched let go of, so the buffer holds about a piece and a block.
    m_buf.erase(0, m_lit);
    m_i -= m_lit;
    m_lit = 0;
    m_buf.append(bytes);
    search(false);
}

void matcher::finish()
{
    if (!m_sums.empty())
        search(true);
    m_buf.clear();
    m_lit = m_i = 0;
}

// A block found is said as its number with the literal before it; the bytes the search rolled past go as a literal
// once literal_max of them gather; at the end the old copy's short last block, and the rest.
void matcher::search(bool final)
{
    const std::string& f = m_buf;
    const size_t bl = m_block;
    while (m_i + bl <= f.size())
    {
        if (!m_rolled)
        {
            m_s1 = m_s2 = 0;
            for (size_t j = 0; j < bl; ++j)
            {
                m_s1 += signed_byte(f, m_i + j);
                m_s2 += m_s1;
            }
            m_rolled = true;
        }
        if (const int64_t k = find(m_i, bl, (m_s1 & 0xffff) + (m_s2 << 16)); k >= 0)
        {
            say_literal(m_i);
            m_on_found(static_cast<uint32_t>(k));
            m_matched += bl;
            m_i += bl;
            m_lit = m_i;
            m_rolled = false;
            continue;
        }
        if (m_i + bl == f.size())
            break;
        const uint32_t out = signed_byte(f, m_i), in = signed_byte(f, m_i + bl);
        m_s1 = m_s1 - out + in;
        m_s2 = m_s2 - static_cast<uint32_t>(bl) * out + m_s1;
        ++m_i;
        if (m_i - m_lit >= m_literal_max)
            say_literal(m_i);
    }
    if (!final)
        return;
    if (m_last_len != bl && f.size() - m_lit >= m_last_len)
    {
        const size_t at = f.size() - m_last_len;
        if (const int64_t k = find(at, m_last_len, weak_sum(f.data() + at, m_last_len)); k >= 0)
        {
            say_literal(at);
            m_on_found(static_cast<uint32_t>(k));
            m_matched += m_last_len;
            m_lit = f.size();
        }
    }
    say_literal(f.size());
}

}   // namespace socketley::block_delta
