// The cuckoo filter of cuckoo.h: placement, kicks with their undoing, growth, deletion and compaction, its two serial
// forms.
#include "cuckoo.h"

#include <cstring>

#include "wire.h"

namespace socketley::prob
{

namespace
{

constexpr size_t header_size = 8 + 8 + 8 + 8 + 2 + 2 + 2;
constexpr uint64_t table_limit = uint64_t{1} << 40;

}   // namespace

uint64_t cuckoo_filter::next_pow2(uint64_t v)
{
    uint64_t p = 1;
    while (p < v && p < (uint64_t{1} << 63)) p <<= 1;
    return p;
}

bool cuckoo_filter::init(uint64_t capacity, uint16_t bs, uint16_t maxit, uint16_t exp)
{
    bucket_size = bs;
    max_iterations = maxit;
    expansion = static_cast<uint16_t>(exp == 0 ? 0 : next_pow2(exp));
    buckets0 = next_pow2(capacity / bs);
    items = deletes = 0;
    filters.clear();
    table t;
    t.buckets = buckets0;
    t.slots = zeroed_block(buckets0 * bs);
    if (!t.slots) return false;
    filters.push_back(std::move(t));
    return true;
}

uint64_t cuckoo_filter::growth_bytes() const
{
    if (expansion == 0) return 0;
    const uint64_t nb = filters.back().buckets;
    if (nb > table_limit / expansion / bucket_size) return 0;
    return nb * expansion * bucket_size;
}

bool cuckoo_filter::add_table()
{
    const uint64_t bytes = growth_bytes();
    if (bytes == 0) return false;
    table t;
    t.buckets = filters.back().buckets * expansion;
    t.slots = zeroed_block(bytes);
    if (!t.slots) return false;
    filters.push_back(std::move(t));
    return true;
}

bool cuckoo_filter::put(table& t, uint64_t bucket, uint8_t fp)
{
    uint8_t* b = t.slots.get() + bucket * bucket_size;
    for (uint16_t s = 0; s < bucket_size; ++s)
        if (b[s] == 0)
        {
            b[s] = fp;
            return true;
        }
    return false;
}

cuckoo_filter::added cuckoo_filter::insert(const cuckoo_hash& h, uint32_t max_filters)
{
    for (size_t k = filters.size(); k-- > 0;)
    {
        table& t = filters[k];
        const uint64_t i1 = h.h % t.buckets;
        if (put(t, i1, h.fp) || put(t, alt(i1, h.fp, t.buckets), h.fp))
        {
            ++items;
            return added::yes;
        }
    }
    table& t = filters.back();
    const uint64_t nb = t.buckets;
    uint8_t* d = t.slots.get();
    uint64_t ix = h.h % nb;
    uint8_t cur = h.fp;
    for (uint32_t k = 0; k < max_iterations; ++k)
    {
        const uint64_t p = ix * bucket_size + k % bucket_size;
        const uint8_t out = d[p];
        d[p] = cur;
        cur = out;
        ix = alt(ix, cur, nb);
        if (put(t, ix, cur))
        {
            ++items;
            return added::yes;
        }
    }
    // The kicks are walked back, each bucket found again from the next by the fingerprint that left it.
    for (uint32_t k = max_iterations; k-- > 0;)
    {
        const uint64_t b = alt(ix, cur, nb);
        const uint64_t p = b * bucket_size + k % bucket_size;
        const uint8_t was = d[p];
        d[p] = cur;
        cur = was;
        ix = b;
    }
    if (expansion == 0) return added::full;
    if (filters.size() >= max_filters) return added::max_expansions;
    if (!add_table()) return added::no_memory;
    table& n = filters.back();
    const uint64_t i1 = h.h % n.buckets;
    if (!put(n, i1, h.fp)) put(n, alt(i1, h.fp, n.buckets), h.fp);
    ++items;
    return added::yes;
}

bool cuckoo_filter::contains(const cuckoo_hash& h) const
{
    for (size_t k = filters.size(); k-- > 0;)
    {
        const table& t = filters[k];
        const uint64_t i1 = h.h % t.buckets;
        const uint64_t i2 = alt(i1, h.fp, t.buckets);
        const uint8_t* b1 = t.slots.get() + i1 * bucket_size;
        const uint8_t* b2 = t.slots.get() + i2 * bucket_size;
        for (uint16_t s = 0; s < bucket_size; ++s)
            if (b1[s] == h.fp || b2[s] == h.fp) return true;
    }
    return false;
}

uint64_t cuckoo_filter::count(const cuckoo_hash& h) const
{
    uint64_t n = 0;
    for (const table& t : filters)
    {
        const uint64_t i1 = h.h % t.buckets;
        const uint64_t i2 = alt(i1, h.fp, t.buckets);
        const uint8_t* b1 = t.slots.get() + i1 * bucket_size;
        const uint8_t* b2 = t.slots.get() + i2 * bucket_size;
        for (uint16_t s = 0; s < bucket_size; ++s) n += (b1[s] == h.fp) + (b2[s] == h.fp);
    }
    return n;
}

bool cuckoo_filter::remove(const cuckoo_hash& h)
{
    for (size_t k = filters.size(); k-- > 0;)
    {
        table& t = filters[k];
        const uint64_t i1 = h.h % t.buckets;
        const uint64_t i2 = alt(i1, h.fp, t.buckets);
        for (const uint64_t bucket : {i1, i2})
        {
            uint8_t* b = t.slots.get() + bucket * bucket_size;
            for (uint16_t s = 0; s < bucket_size; ++s)
                if (b[s] == h.fp)
                {
                    b[s] = 0;
                    --items;
                    ++deletes;
                    if (filters.size() > 1 && static_cast<double>(deletes) > static_cast<double>(items) * 0.1)
                        compact();
                    return true;
                }
        }
    }
    return false;
}

void cuckoo_filter::compact()
{
    for (size_t i = filters.size(); i-- > 1;)
    {
        table& src = filters[i];
        bool empty = true;
        for (uint64_t j = 0; j < src.buckets; ++j)
        {
            uint8_t* b = src.slots.get() + j * bucket_size;
            for (uint16_t s = 0; s < bucket_size; ++s)
            {
                const uint8_t fp = b[s];
                if (fp == 0) continue;
                bool moved = false;
                for (size_t k = 0; k < i && !moved; ++k)
                {
                    table& dst = filters[k];
                    const uint64_t b1 = j % dst.buckets;
                    moved = put(dst, b1, fp) || put(dst, alt(b1, fp, dst.buckets), fp);
                }
                if (moved) b[s] = 0;
                else empty = false;
            }
        }
        if (empty && i == filters.size() - 1) filters.pop_back();
    }
    deletes = 0;
}

uint64_t cuckoo_filter::total_bytes() const
{
    uint64_t n = 0;
    for (const table& t : filters) n += t.buckets * bucket_size;
    return n;
}

void cuckoo_filter::dump_header(std::string& out) const
{
    put_u64(out, items);
    put_u64(out, buckets0);
    put_u64(out, deletes);
    put_u64(out, filters.size());
    put_u16(out, bucket_size);
    put_u16(out, max_iterations);
    put_u16(out, expansion);
}

bool cuckoo_filter::tables_valid() const
{
    if (bucket_size == 0 || max_iterations == 0 || buckets0 == 0 || (buckets0 & (buckets0 - 1))) return false;
    if (expansion & (expansion - 1)) return false;
    return true;
}

bool cuckoo_filter::load_header(std::string_view in, uint64_t limit)
{
    if (in.size() != header_size) return false;
    wire_in r{in};
    cuckoo_filter f;
    f.items = r.u64();
    f.buckets0 = r.u64();
    f.deletes = r.u64();
    const uint64_t n = r.u64();
    f.bucket_size = r.u16();
    f.max_iterations = r.u16();
    f.expansion = r.u16();
    if (!r.done() || !f.tables_valid() || n == 0 || n > filter_limit || (n > 1 && f.expansion == 0)) return false;
    uint64_t nb = f.buckets0, total = 0;
    for (uint64_t i = 0; i < n; ++i)
    {
        if (nb > table_limit / f.bucket_size) return false;
        total += nb * f.bucket_size;
        if (total > table_limit || total > limit) return false;
        table t;
        t.buckets = nb;
        f.filters.push_back(std::move(t));
        if (i + 1 < n)
        {
            if (nb > table_limit / f.expansion) return false;
            nb *= f.expansion;
        }
    }
    for (table& t : f.filters)
    {
        t.slots = zeroed_block(t.buckets * f.bucket_size);
        if (!t.slots) return false;
    }
    *this = std::move(f);
    return true;
}

std::string_view cuckoo_filter::chunk_at(int64_t cursor) const
{
    if (cursor < 1) return {};
    uint64_t offset = static_cast<uint64_t>(cursor - 1);
    for (const table& t : filters)
    {
        const uint64_t size = t.buckets * bucket_size;
        if (offset < size) return {reinterpret_cast<const char*>(t.slots.get()), static_cast<size_t>(size)};
        offset -= size;
    }
    return {};
}

bool cuckoo_filter::load_chunk(int64_t cursor, std::string_view data)
{
    const __int128 at = static_cast<__int128>(cursor) - 1 - static_cast<__int128>(data.size());
    if (at < 0) return false;
    uint64_t offset = static_cast<uint64_t>(at);
    for (table& t : filters)
    {
        const uint64_t size = t.buckets * bucket_size;
        if (offset < size)
        {
            if (data.size() > size - offset) return false;
            if (!data.empty()) std::memcpy(t.slots.get() + offset, data.data(), data.size());
            return true;
        }
        offset -= size;
    }
    return false;
}

void cuckoo_filter::encode(std::string& out) const
{
    dump_header(out);
    for (const table& t : filters)
        out.append(reinterpret_cast<const char*>(t.slots.get()), static_cast<size_t>(t.buckets * bucket_size));
}

bool cuckoo_filter::decode(std::string_view in)
{
    if (in.size() < header_size || !load_header(in.substr(0, header_size), in.size() - header_size)) return false;
    wire_in r{in};
    r.at = header_size;
    for (table& t : filters)
        if (!r.raw(t.slots.get(), t.buckets * bucket_size)) return false;
    return r.done();
}

std::unique_ptr<cuckoo_filter> cuckoo_filter::copy() const
{
    auto c = std::make_unique<cuckoo_filter>();
    c->buckets0 = buckets0;
    c->items = items;
    c->deletes = deletes;
    c->bucket_size = bucket_size;
    c->max_iterations = max_iterations;
    c->expansion = expansion;
    for (const table& t : filters)
    {
        table n;
        n.buckets = t.buckets;
        n.slots = zeroed_block(t.buckets * bucket_size);
        if (n.slots) std::memcpy(n.slots.get(), t.slots.get(), static_cast<size_t>(t.buckets * bucket_size));
        c->filters.push_back(std::move(n));
    }
    return c;
}

}   // namespace socketley::prob
