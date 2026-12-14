// The scalable Bloom filter of bloom.h: its layers' sizing, probing and growth, and its two serial forms.
#include "bloom.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "wire.h"

namespace socketley::prob
{

namespace
{

constexpr double ln2 = 0.693147180559945;
constexpr double ln2_squared = 0.480453013918201;
constexpr uint64_t chunk_max = 16u * 1024 * 1024;
constexpr size_t header_fixed = 8 + 4 + 4 + 4;
constexpr size_t header_layer = 8 + 8 + 8 + 8 + 8 + 4 + 8 + 1;

}   // namespace

bool bloom_layer::test(const bloom_hash& h) const
{
    const uint8_t* d = data.get();
    for (uint32_t i = 0; i < hashes; ++i)
    {
        const uint64_t at = (h.a + i * h.b) % bits;
        if (!(d[at >> 3] & (1u << (at & 7)))) return false;
    }
    return true;
}

bool bloom_layer::set(const bloom_hash& h)
{
    uint8_t* d = data.get();
    bool fresh = false;
    for (uint32_t i = 0; i < hashes; ++i)
    {
        const uint64_t at = (h.a + i * h.b) % bits;
        const uint8_t bit = static_cast<uint8_t>(1u << (at & 7));
        if (!(d[at >> 3] & bit))
        {
            d[at >> 3] |= bit;
            fresh = true;
        }
    }
    return fresh;
}

bloom_layer scaling_bloom::shape(uint64_t capacity, double ratio)
{
    bloom_layer l;
    l.capacity = capacity;
    l.ratio = ratio;
    l.bpe = -(std::log(ratio) / ln2_squared);
    l.hashes = static_cast<uint32_t>(std::ceil(ln2 * l.bpe));
    const double want = static_cast<double>(capacity) * l.bpe;
    uint64_t bits = want >= 1.8e19 ? UINT64_MAX - 63 : static_cast<uint64_t>(want);
    if (bits % 64) bits += 64 - bits % 64;
    if (bits == 0) bits = 64;
    l.bits = bits;
    l.bytes = bits / 8;
    return l;
}

bool scaling_bloom::init(uint64_t capacity, double error, uint32_t expansion, bool nonscale)
{
    error = std::min(error, 0.25);
    if (expansion == 0) nonscale = true;
    options = opt_noround | opt_entries | (nonscale ? uint32_t{opt_nonscaling} : 0u);
    growth = expansion;
    items = 0;
    layers.clear();
    bloom_layer l = shape(capacity, nonscale ? error : error * 0.5);
    l.data = zeroed_block(l.bytes);
    if (!l.data) return false;
    layers.push_back(std::move(l));
    return true;
}

uint64_t scaling_bloom::growth_due() const
{
    const bloom_layer& last = layers.back();
    if (last.items < last.capacity || nonscaling()) return 0;
    const uint64_t g = std::max<uint64_t>(growth, 1);
    const uint64_t cap = last.capacity > UINT64_MAX / g ? UINT64_MAX : last.capacity * growth;
    return shape(cap, last.ratio * 0.5).bytes;
}

bool scaling_bloom::contains(const bloom_hash& h) const
{
    for (size_t i = layers.size(); i-- > 0;)
        if (layers[i].test(h)) return true;
    return false;
}

scaling_bloom::added scaling_bloom::add(const bloom_hash& h)
{
    if (contains(h)) return added::present;
    bloom_layer* last = &layers.back();
    if (last->items >= last->capacity)
    {
        if (nonscaling()) return added::full;
        const uint64_t g = std::max<uint64_t>(growth, 1);
        const uint64_t cap = last->capacity > UINT64_MAX / g ? UINT64_MAX : last->capacity * growth;
        bloom_layer l = shape(cap, last->ratio * 0.5);
        l.data = zeroed_block(l.bytes);
        if (!l.data) return added::no_memory;
        layers.push_back(std::move(l));
        last = &layers.back();
    }
    last->set(h);
    ++last->items;
    ++items;
    return added::yes;
}

uint64_t scaling_bloom::capacity() const
{
    uint64_t c = 0;
    for (const bloom_layer& l : layers) c += l.capacity;
    return c;
}

uint64_t scaling_bloom::total_bytes() const
{
    uint64_t b = 0;
    for (const bloom_layer& l : layers) b += l.bytes;
    return b;
}

void scaling_bloom::dump_header(std::string& out) const
{
    out.reserve(out.size() + header_fixed + header_layer * layers.size());
    put_u64(out, items);
    put_u32(out, static_cast<uint32_t>(layers.size()));
    put_u32(out, options);
    put_u32(out, growth);
    for (const bloom_layer& l : layers)
    {
        put_u64(out, l.bytes);
        put_u64(out, l.bits);
        put_u64(out, l.items);
        put_f64(out, l.ratio);
        put_f64(out, l.bpe);
        put_u32(out, l.hashes);
        put_u64(out, l.capacity);
        put_u8(out, 0);
    }
}

bool scaling_bloom::load_header(std::string_view in, uint64_t limit)
{
    if (in.size() < header_fixed + header_layer || (in.size() - header_fixed) % header_layer) return false;
    wire_in r{in};
    const uint64_t n_items = r.u64();
    const uint32_t n = r.u32();
    const uint32_t opts = r.u32();
    const uint32_t grow = r.u32();
    if (n == 0 || n != (in.size() - header_fixed) / header_layer) return false;
    std::vector<bloom_layer> ls;
    ls.reserve(n);
    uint64_t total = 0;
    for (uint32_t i = 0; i < n; ++i)
    {
        bloom_layer l;
        l.bytes = r.u64();
        l.bits = r.u64();
        l.items = r.u64();
        l.ratio = r.f64();
        l.bpe = r.f64();
        l.hashes = r.u32();
        l.capacity = r.u64();
        // The byte after each layer is always 0 as written here, so anything else is not one of these headers.
        if (r.u8() != 0) return false;
        if (l.bits == 0 || l.bytes == 0 || l.bytes > limit || l.bits > l.bytes * 8 || l.hashes == 0 ||
            l.hashes > 4096)
            return false;
        total += l.bytes;
        if (total > limit) return false;
        ls.push_back(std::move(l));
    }
    if (!r.done()) return false;
    for (bloom_layer& l : ls)
    {
        l.data = zeroed_block(l.bytes);
        if (!l.data) return false;
    }
    layers = std::move(ls);
    items = n_items;
    options = opts;
    growth = grow;
    return true;
}

std::string_view scaling_bloom::chunk_at(int64_t cursor) const
{
    if (cursor < 1) return {};
    uint64_t offset = static_cast<uint64_t>(cursor - 1);
    for (const bloom_layer& l : layers)
    {
        if (offset < l.bytes)
        {
            const uint64_t len = std::min(l.bytes - offset, chunk_max);
            return {reinterpret_cast<const char*>(l.data.get()) + offset, static_cast<size_t>(len)};
        }
        offset -= l.bytes;
    }
    return {};
}

scaling_bloom::load_error scaling_bloom::load_chunk(int64_t cursor, std::string_view data)
{
    const __int128 at = static_cast<__int128>(cursor) - 1 - static_cast<__int128>(data.size());
    if (at < 0) return load_error::bad_data;
    uint64_t offset = static_cast<uint64_t>(at);
    for (bloom_layer& l : layers)
    {
        if (offset < l.bytes)
        {
            if (data.size() > l.bytes - offset) return load_error::too_big;
            if (!data.empty()) std::memcpy(l.data.get() + offset, data.data(), data.size());
            return load_error::none;
        }
        offset -= l.bytes;
    }
    return load_error::no_link;
}

void scaling_bloom::encode(std::string& out) const
{
    put_u64(out, items);
    put_u32(out, options);
    put_u32(out, growth);
    put_u32(out, static_cast<uint32_t>(layers.size()));
    for (const bloom_layer& l : layers)
    {
        put_u64(out, l.capacity);
        put_u64(out, l.items);
        put_u64(out, l.bits);
        put_u64(out, l.bytes);
        put_f64(out, l.ratio);
        put_f64(out, l.bpe);
        put_u32(out, l.hashes);
        out.append(reinterpret_cast<const char*>(l.data.get()), static_cast<size_t>(l.bytes));
    }
}

bool scaling_bloom::decode(std::string_view in)
{
    wire_in r{in};
    items = r.u64();
    options = r.u32();
    growth = r.u32();
    const uint32_t n = r.u32();
    if (!r.ok || n == 0) return false;
    layers.clear();
    for (uint32_t i = 0; i < n; ++i)
    {
        bloom_layer l;
        l.capacity = r.u64();
        l.items = r.u64();
        l.bits = r.u64();
        l.bytes = r.u64();
        l.ratio = r.f64();
        l.bpe = r.f64();
        l.hashes = r.u32();
        if (!r.ok || l.bytes > r.left() || l.bits == 0 || l.bits > l.bytes * 8 || l.hashes > 4096) return false;
        l.data = zeroed_block(l.bytes);
        if (!l.data || !r.raw(l.data.get(), l.bytes)) return false;
        layers.push_back(std::move(l));
    }
    return r.done();
}

std::unique_ptr<scaling_bloom> scaling_bloom::copy() const
{
    auto c = std::make_unique<scaling_bloom>();
    c->items = items;
    c->options = options;
    c->growth = growth;
    c->layers.reserve(layers.size());
    for (const bloom_layer& l : layers)
    {
        bloom_layer n;
        n.capacity = l.capacity;
        n.items = l.items;
        n.bits = l.bits;
        n.bytes = l.bytes;
        n.ratio = l.ratio;
        n.bpe = l.bpe;
        n.hashes = l.hashes;
        n.data = zeroed_block(l.bytes);
        if (n.data) std::memcpy(n.data.get(), l.data.get(), static_cast<size_t>(l.bytes));
        c->layers.push_back(std::move(n));
    }
    return c;
}

}   // namespace socketley::prob
