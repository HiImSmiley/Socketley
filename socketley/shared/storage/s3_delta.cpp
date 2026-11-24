#include "s3_delta.h"

#include <cstring>

namespace socketley::s3::delta
{

namespace
{

void put_u32(std::string& o, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        o += static_cast<char>(v >> (8 * i));
}

void put_u64(std::string& o, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        o += static_cast<char>(v >> (8 * i));
}

struct reader
{
    std::string_view in;
    size_t at{0};
    bool u32(uint32_t& v)
    {
        if (in.size() - at < 4)
            return false;
        v = 0;
        for (int i = 0; i < 4; ++i)
            v |= uint32_t{static_cast<uint8_t>(in[at + i])} << (8 * i);
        at += 4;
        return true;
    }
    bool u64(uint64_t& v)
    {
        if (in.size() - at < 8)
            return false;
        v = 0;
        for (int i = 0; i < 8; ++i)
            v |= uint64_t{static_cast<uint8_t>(in[at + i])} << (8 * i);
        at += 8;
        return true;
    }
    bool raw(size_t n, std::string_view& v)
    {
        if (in.size() - at < n)
            return false;
        v = in.substr(at, n);
        at += n;
        return true;
    }
};

constexpr std::string_view sig_magic = "SKDS", tok_magic = "SKDT";

}   // namespace

std::string signature_head(uint64_t size, const block_delta::layout& l, uint32_t seed, uint32_t strong,
                           block_delta::sum_kind kind)
{
    std::string o(sig_magic);
    put_u32(o, kind == block_delta::sum_kind::md5 ? 1 : 2);
    put_u64(o, size);
    put_u32(o, l.block);
    put_u32(o, l.remainder);
    put_u32(o, seed);
    put_u32(o, strong);
    if (kind != block_delta::sum_kind::md5)
        put_u32(o, static_cast<uint32_t>(kind));
    put_u64(o, l.count);
    return o;
}

void append_sum(std::string& out, const block_delta::block_sum& s, uint32_t strong)
{
    put_u32(out, s.weak);
    std::string bytes = s.strong;
    bytes.resize(strong, '\0');
    out += bytes;
}

std::string encode_signature(const signature& s)
{
    std::string o = signature_head(s.size, s.layout, s.seed, s.strong, s.kind);
    for (const auto& b : s.sums)
        append_sum(o, b, s.strong);
    return o;
}

bool decode_signature(std::string_view in, signature& out)
{
    reader r{in};
    std::string_view magic;
    uint32_t version = 0;
    uint32_t kind = 0;
    if (!r.raw(4, magic) || magic != sig_magic || !r.u32(version) || (version != 1 && version != 2) ||
        !r.u64(out.size) || !r.u32(out.layout.block) || !r.u32(out.layout.remainder) || !r.u32(out.seed) ||
        !r.u32(out.strong) || (version == 2 && (!r.u32(kind) || kind == 0 || kind > 1)))
        return false;
    out.kind = static_cast<block_delta::sum_kind>(kind);
    if (out.strong < 2 || out.strong > block_delta::strong_max(out.kind) || !r.u64(out.layout.count))
        return false;
    // The layout must be the one its size has, so a block's place can be trusted.
    const block_delta::layout want = block_delta::layout_for(out.size);
    if (want.block != out.layout.block || want.count != out.layout.count || want.remainder != out.layout.remainder)
        return false;
    if ((in.size() - r.at) != out.layout.count * (4 + out.strong))
        return false;
    out.sums.clear();
    out.sums.reserve(out.layout.count);
    for (uint64_t k = 0; k < out.layout.count; ++k)
    {
        block_delta::block_sum b;
        std::string_view strong;
        r.u32(b.weak);
        r.raw(out.strong, strong);
        b.strong = std::string(strong);
        out.sums.push_back(std::move(b));
    }
    return true;
}

token_writer::token_writer() : m_out(tok_magic) {}

void token_writer::flush_run()
{
    if (m_run == 0)
        return;
    m_out += 'B';
    put_u64(m_out, m_run_first);
    put_u32(m_out, m_run);
    m_run = 0;
}

void token_writer::literal(std::string_view bytes)
{
    if (bytes.empty())
        return;
    flush_run();
    m_out += 'L';
    put_u32(m_out, static_cast<uint32_t>(bytes.size()));
    m_out.append(bytes);
    m_literal += bytes.size();
}

void token_writer::block(uint64_t k)
{
    if (m_run && k == m_run_first + m_run && m_run < UINT32_MAX)
    {
        ++m_run;
        return;
    }
    flush_run();
    m_run_first = k;
    m_run = 1;
}

std::string token_writer::finish()
{
    flush_run();
    m_out += 'E';
    return std::move(m_out);
}

bool decode_tokens(std::string_view in, uint64_t count, std::vector<token>& out)
{
    out.clear();
    reader r{in};
    std::string_view magic;
    if (!r.raw(4, magic) || magic != tok_magic)
        return false;
    while (true)
    {
        std::string_view kind;
        if (!r.raw(1, kind))
            return false;
        if (kind[0] == 'E')
            return r.at == in.size();
        token t;
        if (kind[0] == 'L')
        {
            uint32_t n = 0;
            if (!r.u32(n) || n == 0 || !r.raw(n, t.bytes))
                return false;
            t.literal = true;
        }
        else if (kind[0] == 'B')
        {
            if (!r.u64(t.first) || !r.u32(t.run) || t.run == 0 || t.first >= count || t.run > count - t.first)
                return false;
        }
        else
            return false;
        out.push_back(t);
    }
}

}   // namespace socketley::s3::delta
