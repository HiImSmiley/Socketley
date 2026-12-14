// The count-min sketch and the top-k of sketch.h, and their serial forms.
#include "sketch.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "wire.h"

namespace socketley::prob
{

// ─── count-min ─────────────────────────────────────────────────────────────

uint64_t count_min::cell_max(uint8_t cell)
{
    switch (cell)
    {
    case 1: return 0xff;
    case 2: return 0xffff;
    case 4: return 0xffffffffULL;
    default: return static_cast<uint64_t>(INT64_MAX);
    }
}

bool count_min::init(uint64_t w, uint64_t d, uint8_t c)
{
    width = w;
    depth = d;
    cell = c;
    count = 0;
    cells = zeroed_block(bytes());
    return cells != nullptr;
}

uint64_t count_min::get(uint64_t at) const
{
    const uint8_t* p = cells.get() + at * cell;
    switch (cell)
    {
    case 1: return p[0];
    case 2: { uint16_t v; std::memcpy(&v, p, 2); return v; }
    case 4: { uint32_t v; std::memcpy(&v, p, 4); return v; }
    default: { uint64_t v; std::memcpy(&v, p, 8); return v; }
    }
}

void count_min::put(uint64_t at, uint64_t v)
{
    uint8_t* p = cells.get() + at * cell;
    switch (cell)
    {
    case 1: p[0] = static_cast<uint8_t>(v); break;
    case 2: { const auto x = static_cast<uint16_t>(v); std::memcpy(p, &x, 2); break; }
    case 4: { const auto x = static_cast<uint32_t>(v); std::memcpy(p, &x, 4); break; }
    default: std::memcpy(p, &v, 8); break;
    }
}

count_min::step count_min::incrby(std::string_view item, int64_t by, uint64_t& est)
{
    constexpr uint64_t cached = 32;
    uint64_t at[cached];
    const uint64_t top = cell_max(cell);
    for (uint64_t r = 0; r < depth; ++r)
    {
        const uint64_t s = slot(item, r);
        if (r < cached) at[r] = s;
        const uint64_t v = get(s);
        if (by >= 0 ? v > top || static_cast<uint64_t>(by) > top - v : static_cast<uint64_t>(-(by + 1)) + 1 > v)
            return by >= 0 ? step::overflow : step::underflow;
    }
    est = UINT64_MAX;
    for (uint64_t r = 0; r < depth; ++r)
    {
        const uint64_t s = r < cached ? at[r] : slot(item, r);
        const uint64_t v = get(s) + static_cast<uint64_t>(by);
        put(s, v);
        est = std::min(est, v);
    }
    if (depth == 0) est = 0;
    count += static_cast<uint64_t>(by);
    return step::ok;
}

uint64_t count_min::query(std::string_view item) const
{
    uint64_t est = UINT64_MAX;
    for (uint64_t r = 0; r < depth; ++r) est = std::min(est, get(slot(item, r)));
    return depth ? est : 0;
}

void count_min::encode(std::string& out) const
{
    put_u64(out, width);
    put_u64(out, depth);
    put_u8(out, cell);
    put_u64(out, count);
    out.append(reinterpret_cast<const char*>(cells.get()), static_cast<size_t>(bytes()));
}

bool count_min::decode(std::string_view in)
{
    wire_in r{in};
    width = r.u64();
    depth = r.u64();
    cell = r.u8();
    count = r.u64();
    if (!r.ok || width == 0 || depth == 0 || (cell != 1 && cell != 2 && cell != 4 && cell != 8) ||
        width > r.left() || depth > r.left() || bytes() != r.left())
        return false;
    cells = zeroed_block(bytes());
    return cells && r.raw(cells.get(), bytes()) && r.done();
}

// ─── top-k ─────────────────────────────────────────────────────────────────

top_k& top_k::operator=(const top_k& o)
{
    if (this == &o) return *this;
    clear_items();
    k = o.k;
    width = o.width;
    depth = o.depth;
    decay = o.decay;
    rng = o.rng;
    buckets_.reset();
    heap_.reset();
    if (!o.buckets_) return *this;
    const uint64_t nb = uint64_t{width} * depth * sizeof(bucket), nh = uint64_t{k} * sizeof(entry);
    buckets_ = zeroed_block(nb);
    heap_ = zeroed_block(nh);
    if (!buckets_ || !heap_) return *this;
    std::memcpy(buckets_.get(), o.buckets_.get(), static_cast<size_t>(nb));
    for (uint32_t i = 0; i < k; ++i)
    {
        const entry& from = o.heap()[i];
        entry& to = heap()[i];
        to.count = from.count;
        to.fp = from.fp;
        if (from.item) name(to, from.name());
    }
    return *this;
}

void top_k::clear_items()
{
    if (heap_)
        for (uint32_t i = 0; i < k; ++i)
        {
            std::free(heap()[i].item);
            heap()[i].item = nullptr;
        }
    names = 0;
}

void top_k::name(entry& e, std::string_view item)
{
    if (e.item) names -= e.len + 1;
    std::free(e.item);
    e.item = static_cast<char*>(std::malloc(item.size() + 1));
    if (!item.empty()) std::memcpy(e.item, item.data(), item.size());
    e.len = static_cast<uint32_t>(item.size());
    names += item.size() + 1;
}

bool top_k::init(uint32_t k_, uint32_t w, uint32_t d, double dec)
{
    clear_items();
    k = k_;
    width = w;
    depth = d;
    decay = dec;
    buckets_ = zeroed_block(uint64_t{w} * d * sizeof(bucket));
    heap_ = zeroed_block(uint64_t{k_} * sizeof(entry));
    return buckets_ && heap_;
}

// A draw in [0, 1) from the sketch's own splitmix64 stream, so a follower replaying the same adds decays the same.
double top_k::chance()
{
    uint64_t z = (rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z ^= z >> 31;
    return static_cast<double>(z >> 11) * 0x1.0p-53;
}

void top_k::sift_down(size_t start)
{
    entry* h = heap();
    const size_t n = k;
    if (n < 2 || (n - 2) / 2 < start) return;
    size_t child = 2 * start + 1;
    if (child + 1 < n && h[child].count > h[child + 1].count) ++child;
    if (h[child].count > h[start].count) return;
    const entry top = h[start];
    for (;;)
    {
        h[start] = h[child];
        start = child;
        if ((n - 2) / 2 < child) break;
        child = 2 * child + 1;
        if (child + 1 < n && h[child].count > h[child + 1].count) ++child;
        if (!(h[child].count < top.count)) break;
    }
    h[start] = top;
}

const top_k::entry* top_k::find(std::string_view item, uint32_t fp) const
{
    const entry* h = heap();
    for (uint32_t i = 0; i < k; ++i)
        if (h[i].item && h[i].fp == fp && h[i].name() == item) return &h[i];
    return nullptr;
}

bool top_k::add(std::string_view item, uint32_t incr, std::string& expelled)
{
    const uint32_t fp = fingerprint(item);
    entry* h = heap();
    const uint32_t heap_min = k ? h[0].count : 0;
    uint32_t most = 0;
    bucket* bs = buckets();
    for (uint32_t r = 0; r < depth; ++r)
    {
        bucket& b = bs[uint64_t{r} * width + murmur2(item.data(), item.size(), r) % width];
        if (b.count == 0)
        {
            b.fp = fp;
            b.count = incr;
            most = std::max(most, b.count);
        }
        else if (b.fp == fp)
        {
            b.count += incr;
            most = std::max(most, b.count);
        }
        else
        {
            for (uint32_t left = incr; left > 0; --left)
            {
                if (decay < 1 && !(chance() < std::pow(decay, static_cast<double>(b.count)))) continue;
                if (--b.count == 0)
                {
                    b.fp = fp;
                    b.count = left;
                    most = std::max(most, left);
                    break;
                }
            }
        }
    }
    if (k == 0 || most < heap_min) return false;
    if (const entry* e = find(item, fp))
    {
        const size_t at = static_cast<size_t>(e - h);
        h[at].count = most;
        sift_down(at);
        return false;
    }
    entry& e = h[0];
    const bool out = e.item != nullptr;
    if (out) expelled.assign(e.item, e.len);
    name(e, item);
    e.fp = fp;
    e.count = most;
    sift_down(0);
    return out;
}

uint32_t top_k::estimate(std::string_view item) const
{
    const uint32_t fp = fingerprint(item);
    const bucket* bs = buckets();
    uint32_t most = 0;
    for (uint32_t r = 0; r < depth; ++r)
    {
        const bucket& b = bs[uint64_t{r} * width + murmur2(item.data(), item.size(), r) % width];
        if (b.fp == fp) most = std::max(most, b.count);
    }
    return most;
}

uint32_t top_k::count(std::string_view item) const
{
    const uint32_t most = estimate(item);
    if (k && most < heap()[0].count && find(item, fingerprint(item))) return 0;
    return most;
}

std::vector<const top_k::entry*> top_k::list() const
{
    std::vector<const entry*> v;
    const entry* h = heap();
    for (uint32_t i = 0; i < k; ++i)
        if (h[i].item && h[i].count > 0) v.push_back(&h[i]);
    std::stable_sort(v.begin(), v.end(), [](const entry* a, const entry* b) { return a->count > b->count; });
    return v;
}

void top_k::encode(std::string& out) const
{
    put_u32(out, k);
    put_u32(out, width);
    put_u32(out, depth);
    put_f64(out, decay);
    put_u64(out, rng);
    const bucket* bs = buckets();
    const uint64_t nb = uint64_t{width} * depth;
    for (uint64_t i = 0; i < nb; ++i)
    {
        put_u32(out, bs[i].fp);
        put_u32(out, bs[i].count);
    }
    // The heap's slots, the empty ones run together as a count of them.
    const entry* h = heap();
    for (uint32_t i = 0; i < k;)
    {
        if (!h[i].item && h[i].count == 0 && h[i].fp == 0)
        {
            uint32_t j = i;
            while (j < k && !h[j].item && h[j].count == 0 && h[j].fp == 0) ++j;
            put_u8(out, 0);
            put_u32(out, j - i);
            i = j;
            continue;
        }
        put_u8(out, h[i].item ? 2 : 1);
        put_u32(out, h[i].count);
        put_u32(out, h[i].fp);
        if (h[i].item)
        {
            put_u32(out, h[i].len);
            out.append(h[i].item, h[i].len);
        }
        ++i;
    }
}

bool top_k::decode(std::string_view in)
{
    wire_in r{in};
    const uint32_t k_ = r.u32();
    const uint32_t w = r.u32();
    const uint32_t d = r.u32();
    const double dec = r.f64();
    rng = r.u64();
    if (!r.ok || w == 0 || d == 0 || k_ == 0 || k_ > (uint32_t{1} << 24) || uint64_t{w} * d > r.left() / 8 ||
        !(dec > 0 && dec <= 1) || !init(k_, w, d, dec))
        return false;
    bucket* bs = buckets();
    const uint64_t nb = uint64_t{w} * d;
    for (uint64_t i = 0; i < nb; ++i)
    {
        bs[i].fp = r.u32();
        bs[i].count = r.u32();
    }
    entry* h = heap();
    // Only the form encode writes is taken: no run after a run, and no unnamed slot that is empty.
    bool after_run = false;
    for (uint32_t i = 0; i < k && r.ok;)
    {
        const uint8_t tag = r.u8();
        if (tag > 2) return false;
        if (tag == 0)
        {
            const uint32_t run = r.u32();
            if (after_run || run == 0 || run > k - i) return false;
            i += run;
            after_run = true;
            continue;
        }
        after_run = false;
        h[i].count = r.u32();
        h[i].fp = r.u32();
        if (tag == 1 && h[i].count == 0 && h[i].fp == 0) return false;
        if (tag == 2)
        {
            const uint32_t n = r.u32();
            if (!r.need(n)) return false;
            name(h[i], in.substr(r.at, n));
            r.at += n;
        }
        ++i;
    }
    return r.done();
}

}   // namespace socketley::prob
