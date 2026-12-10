#include "bitmap.h"

#include <algorithm>
#include <cstring>

namespace socketley::search
{

namespace
{

constexpr uint32_t cookie_plain = 12346;
constexpr uint32_t cookie_runs = 12347;

void put16(std::string& out, uint16_t v)
{
    out += static_cast<char>(v & 0xff);
    out += static_cast<char>(v >> 8);
}

void put32(std::string& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out += static_cast<char>((v >> (8 * i)) & 0xff);
}

uint16_t get16(const unsigned char* p)
{
    return static_cast<uint16_t>(p[0] | p[1] << 8);
}

uint32_t get32(const unsigned char* p)
{
    return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}

}   // namespace

void bitmap::to_bits(container& c)
{
    if (!c.bits.empty())
        return;
    c.bits.assign(1024, 0);
    for (const uint16_t lo : c.arr)
        c.bits[lo >> 6] |= uint64_t{1} << (lo & 63);
    c.arr.clear();
    c.arr.shrink_to_fit();
}

void bitmap::to_array(container& c)
{
    if (c.bits.empty())
        return;
    c.arr.clear();
    c.arr.reserve(c.card);
    for (size_t w = 0; w < 1024; ++w)
        for (uint64_t word = c.bits[w]; word; word &= word - 1)
            c.arr.push_back(static_cast<uint16_t>(w * 64 + static_cast<unsigned>(__builtin_ctzll(word))));
    c.bits.clear();
    c.bits.shrink_to_fit();
}

// The container's count made right and its form the one its count calls for.
void bitmap::settle(container& c)
{
    if (!c.bits.empty())
    {
        uint32_t n = 0;
        for (const uint64_t w : c.bits)
            n += static_cast<uint32_t>(__builtin_popcountll(w));
        c.card = n;
        if (n <= array_max)
            to_array(c);
    }
    else
    {
        c.card = static_cast<uint32_t>(c.arr.size());
        if (c.card > array_max)
            to_bits(c);
    }
}

bitmap::container* bitmap::find(uint16_t key)
{
    const auto it = std::lower_bound(m_c.begin(), m_c.end(), key, [](const container& c, uint16_t k) { return c.key < k; });
    return it != m_c.end() && it->key == key ? &*it : nullptr;
}

const bitmap::container* bitmap::find(uint16_t key) const
{
    const auto it = std::lower_bound(m_c.begin(), m_c.end(), key, [](const container& c, uint16_t k) { return c.key < k; });
    return it != m_c.end() && it->key == key ? &*it : nullptr;
}

bitmap bitmap::from_sorted(const uint32_t* v, size_t n)
{
    bitmap b;
    size_t i = 0;
    while (i < n)
    {
        container c;
        c.key = static_cast<uint16_t>(v[i] >> 16);
        const uint32_t hi = uint32_t{c.key} << 16;
        size_t j = i;
        while (j < n && (v[j] & 0xffff0000u) == hi)
        {
            const auto lo = static_cast<uint16_t>(v[j]);
            if (c.arr.empty() || c.arr.back() != lo)
                c.arr.push_back(lo);
            ++j;
        }
        settle(c);
        b.m_c.push_back(std::move(c));
        i = j;
    }
    return b;
}

bitmap bitmap::range(uint32_t lo, uint32_t hi)
{
    bitmap b;
    if (lo >= hi)
        return b;
    for (uint64_t at = lo; at < hi;)
    {
        container c;
        c.key = static_cast<uint16_t>(at >> 16);
        const uint64_t end = std::min<uint64_t>(hi, (uint64_t{c.key} + 1) << 16);
        if (end - at > array_max)
        {
            c.bits.assign(1024, 0);
            for (uint64_t x = at; x < end; ++x)
                c.bits[(x & 0xffff) >> 6] |= uint64_t{1} << (x & 63);
        }
        else
            for (uint64_t x = at; x < end; ++x)
                c.arr.push_back(static_cast<uint16_t>(x));
        settle(c);
        b.m_c.push_back(std::move(c));
        at = end;
    }
    return b;
}

void bitmap::add(uint32_t x)
{
    const auto key = static_cast<uint16_t>(x >> 16);
    const auto lo = static_cast<uint16_t>(x);
    auto it = std::lower_bound(m_c.begin(), m_c.end(), key, [](const container& c, uint16_t k) { return c.key < k; });
    if (it == m_c.end() || it->key != key)
    {
        container c;
        c.key = key;
        c.arr.push_back(lo);
        c.card = 1;
        m_c.insert(it, std::move(c));
        return;
    }
    container& c = *it;
    if (!c.bits.empty())
    {
        uint64_t& w = c.bits[lo >> 6];
        const uint64_t bit = uint64_t{1} << (lo & 63);
        if (!(w & bit))
        {
            w |= bit;
            ++c.card;
        }
        return;
    }
    const auto at = std::lower_bound(c.arr.begin(), c.arr.end(), lo);
    if (at != c.arr.end() && *at == lo)
        return;
    c.arr.insert(at, lo);
    ++c.card;
    if (c.card > array_max)
        to_bits(c);
}

void bitmap::remove(uint32_t x)
{
    const auto key = static_cast<uint16_t>(x >> 16);
    const auto lo = static_cast<uint16_t>(x);
    auto it = std::lower_bound(m_c.begin(), m_c.end(), key, [](const container& c, uint16_t k) { return c.key < k; });
    if (it == m_c.end() || it->key != key)
        return;
    container& c = *it;
    if (!c.bits.empty())
    {
        uint64_t& w = c.bits[lo >> 6];
        const uint64_t bit = uint64_t{1} << (lo & 63);
        if (!(w & bit))
            return;
        w &= ~bit;
        if (--c.card <= array_max)
            to_array(c);
    }
    else
    {
        const auto at = std::lower_bound(c.arr.begin(), c.arr.end(), lo);
        if (at == c.arr.end() || *at != lo)
            return;
        c.arr.erase(at);
        --c.card;
    }
    if (c.card == 0)
        m_c.erase(it);
}

bool bitmap::contains(uint32_t x) const
{
    const container* c = find(static_cast<uint16_t>(x >> 16));
    if (!c)
        return false;
    const auto lo = static_cast<uint16_t>(x);
    if (!c->bits.empty())
        return (c->bits[lo >> 6] >> (lo & 63)) & 1;
    return std::binary_search(c->arr.begin(), c->arr.end(), lo);
}

uint64_t bitmap::size() const
{
    uint64_t n = 0;
    for (const container& c : m_c)
        n += c.card;
    return n;
}

uint32_t bitmap::min() const
{
    if (m_c.empty())
        return 0;
    const container& c = m_c.front();
    const uint32_t hi = uint32_t{c.key} << 16;
    if (c.bits.empty())
        return hi | c.arr.front();
    for (size_t w = 0; w < 1024; ++w)
        if (c.bits[w])
            return hi | static_cast<uint32_t>(w * 64 + static_cast<unsigned>(__builtin_ctzll(c.bits[w])));
    return hi;
}

uint32_t bitmap::max() const
{
    if (m_c.empty())
        return 0;
    const container& c = m_c.back();
    const uint32_t hi = uint32_t{c.key} << 16;
    if (c.bits.empty())
        return hi | c.arr.back();
    for (size_t w = 1024; w-- > 0;)
        if (c.bits[w])
            return hi | static_cast<uint32_t>(w * 64 + 63 - static_cast<unsigned>(__builtin_clzll(c.bits[w])));
    return hi;
}

// How many values two containers share, of which one at least is an array: counted, the meet never made.
uint64_t bitmap::and_count(const container& a, const container& b)
{
    if (!a.bits.empty() || !b.bits.empty())
    {
        const container& arr = a.bits.empty() ? a : b;
        const uint64_t* bits = (a.bits.empty() ? b : a).bits.data();
        uint64_t n = 0;
        for (const uint16_t lo : arr.arr)
            n += (bits[lo >> 6] >> (lo & 63)) & 1;
        return n;
    }
    const auto& s = a.arr.size() <= b.arr.size() ? a.arr : b.arr;
    const auto& l = a.arr.size() <= b.arr.size() ? b.arr : a.arr;
    uint64_t n = 0;
    if (s.size() * 32 < l.size())
    {
        auto from = l.begin();
        for (const uint16_t x : s)
        {
            from = std::lower_bound(from, l.end(), x);
            if (from == l.end())
                break;
            n += *from == x;
        }
        return n;
    }
    // A merge without a branch on which side is smaller: each step moves the side that is behind, or both.
    const uint16_t* p = s.data();
    const uint16_t* pe = p + s.size();
    const uint16_t* q = l.data();
    const uint16_t* qe = q + l.size();
    while (p < pe && q < qe)
    {
        const uint16_t x = *p, y = *q;
        n += x == y;
        p += x <= y;
        q += y <= x;
    }
    return n;
}

bitmap::container bitmap::and_of(const container& a, const container& b)
{
    container r;
    r.key = a.key;
    if (!a.bits.empty() && !b.bits.empty())
    {
        r.bits.resize(1024);
        for (size_t w = 0; w < 1024; ++w)
            r.bits[w] = a.bits[w] & b.bits[w];
    }
    else if (!a.bits.empty() || !b.bits.empty())
    {
        const container& arr = a.bits.empty() ? a : b;
        const container& bits = a.bits.empty() ? b : a;
        for (const uint16_t lo : arr.arr)
            if ((bits.bits[lo >> 6] >> (lo & 63)) & 1)
                r.arr.push_back(lo);
    }
    else
    {
        // Galloping where one side is far smaller, a merge otherwise.
        const auto& s = a.arr.size() <= b.arr.size() ? a.arr : b.arr;
        const auto& l = a.arr.size() <= b.arr.size() ? b.arr : a.arr;
        if (s.size() * 32 < l.size())
        {
            auto from = l.begin();
            for (const uint16_t x : s)
            {
                from = std::lower_bound(from, l.end(), x);
                if (from == l.end())
                    break;
                if (*from == x)
                    r.arr.push_back(x);
            }
        }
        else
            std::set_intersection(s.begin(), s.end(), l.begin(), l.end(), std::back_inserter(r.arr));
    }
    settle(r);
    return r;
}

bitmap::container bitmap::or_of(const container& a, const container& b)
{
    container r;
    r.key = a.key;
    if (!a.bits.empty() || !b.bits.empty() || a.card + b.card > array_max)
    {
        r.bits.assign(1024, 0);
        for (const container* c : {&a, &b})
        {
            if (!c->bits.empty())
                for (size_t w = 0; w < 1024; ++w)
                    r.bits[w] |= c->bits[w];
            else
                for (const uint16_t lo : c->arr)
                    r.bits[lo >> 6] |= uint64_t{1} << (lo & 63);
        }
    }
    else
        std::set_union(a.arr.begin(), a.arr.end(), b.arr.begin(), b.arr.end(), std::back_inserter(r.arr));
    settle(r);
    return r;
}

bitmap::container bitmap::andnot_of(const container& a, const container& b)
{
    container r;
    r.key = a.key;
    if (!a.bits.empty())
    {
        r.bits = a.bits;
        if (!b.bits.empty())
            for (size_t w = 0; w < 1024; ++w)
                r.bits[w] &= ~b.bits[w];
        else
            for (const uint16_t lo : b.arr)
                r.bits[lo >> 6] &= ~(uint64_t{1} << (lo & 63));
    }
    else if (!b.bits.empty())
    {
        for (const uint16_t lo : a.arr)
            if (!((b.bits[lo >> 6] >> (lo & 63)) & 1))
                r.arr.push_back(lo);
    }
    else
        std::set_difference(a.arr.begin(), a.arr.end(), b.arr.begin(), b.arr.end(), std::back_inserter(r.arr));
    settle(r);
    return r;
}

bitmap bitmap::operator&(const bitmap& o) const
{
    bitmap r;
    size_t i = 0, j = 0;
    while (i < m_c.size() && j < o.m_c.size())
    {
        if (m_c[i].key < o.m_c[j].key)
            ++i;
        else if (m_c[i].key > o.m_c[j].key)
            ++j;
        else
        {
            container c = and_of(m_c[i++], o.m_c[j++]);
            if (c.card)
                r.m_c.push_back(std::move(c));
        }
    }
    return r;
}

bitmap bitmap::operator|(const bitmap& o) const
{
    bitmap r;
    size_t i = 0, j = 0;
    while (i < m_c.size() || j < o.m_c.size())
    {
        if (j == o.m_c.size() || (i < m_c.size() && m_c[i].key < o.m_c[j].key))
            r.m_c.push_back(m_c[i++]);
        else if (i == m_c.size() || o.m_c[j].key < m_c[i].key)
            r.m_c.push_back(o.m_c[j++]);
        else
            r.m_c.push_back(or_of(m_c[i++], o.m_c[j++]));
    }
    return r;
}

void bitmap::or_into(container& a, const container& b)
{
    if (a.bits.empty() && b.bits.empty() && a.card + b.card <= array_max)
    {
        std::vector<uint16_t> r;
        r.reserve(a.arr.size() + b.arr.size());
        std::set_union(a.arr.begin(), a.arr.end(), b.arr.begin(), b.arr.end(), std::back_inserter(r));
        a.arr.swap(r);
        a.card = static_cast<uint32_t>(a.arr.size());
        return;
    }
    to_bits(a);
    if (!b.bits.empty())
        for (size_t w = 0; w < 1024; ++w)
            a.bits[w] |= b.bits[w];
    else
        for (const uint16_t lo : b.arr)
            a.bits[lo >> 6] |= uint64_t{1} << (lo & 63);
    settle(a);
}

void bitmap::andnot_into(container& a, const container& b)
{
    if (!a.bits.empty())
    {
        if (!b.bits.empty())
            for (size_t w = 0; w < 1024; ++w)
                a.bits[w] &= ~b.bits[w];
        else
            for (const uint16_t lo : b.arr)
                a.bits[lo >> 6] &= ~(uint64_t{1} << (lo & 63));
    }
    else if (!b.bits.empty())
        std::erase_if(a.arr, [&b](uint16_t lo) { return (b.bits[lo >> 6] >> (lo & 63)) & 1; });
    else
    {
        // Both sorted: one pass over each, the kept low halves written over the front of a.
        size_t keep = 0, j = 0;
        for (size_t i = 0; i < a.arr.size(); ++i)
        {
            while (j < b.arr.size() && b.arr[j] < a.arr[i])
                ++j;
            if (j < b.arr.size() && b.arr[j] == a.arr[i])
                continue;
            a.arr[keep++] = a.arr[i];
        }
        a.arr.resize(keep);
    }
    settle(a);
}

bitmap& bitmap::operator|=(const bitmap& o)
{
    if (o.m_c.empty())
        return *this;
    if (m_c.empty())
        return *this = o;
    // Where every key of o is one of ours, each container is joined where it is; else they are merged in order, ours
    // moved and o's copied.
    size_t new_keys = 0;
    for (size_t i = 0, j = 0; j < o.m_c.size();)
    {
        if (i < m_c.size() && m_c[i].key < o.m_c[j].key)
            ++i;
        else if (i < m_c.size() && m_c[i].key == o.m_c[j].key)
            ++i, ++j;
        else
            ++new_keys, ++j;
    }
    if (new_keys == 0)
    {
        for (size_t i = 0, j = 0; j < o.m_c.size(); ++i)
            if (m_c[i].key == o.m_c[j].key)
                or_into(m_c[i], o.m_c[j++]);
        return *this;
    }
    std::vector<container> r;
    r.reserve(m_c.size() + new_keys);
    size_t i = 0, j = 0;
    while (i < m_c.size() || j < o.m_c.size())
    {
        if (j == o.m_c.size() || (i < m_c.size() && m_c[i].key < o.m_c[j].key))
            r.push_back(std::move(m_c[i++]));
        else if (i == m_c.size() || o.m_c[j].key < m_c[i].key)
            r.push_back(o.m_c[j++]);
        else
        {
            or_into(m_c[i], o.m_c[j++]);
            r.push_back(std::move(m_c[i++]));
        }
    }
    m_c = std::move(r);
    return *this;
}

bitmap& bitmap::operator-=(const bitmap& o)
{
    if (m_c.empty() || o.m_c.empty())
        return *this;
    size_t j = 0;
    for (container& c : m_c)
    {
        while (j < o.m_c.size() && o.m_c[j].key < c.key)
            ++j;
        if (j < o.m_c.size() && o.m_c[j].key == c.key)
            andnot_into(c, o.m_c[j]);
    }
    std::erase_if(m_c, [](const container& c) { return c.card == 0; });
    return *this;
}

bitmap bitmap::from_words(const std::vector<uint64_t>& words)
{
    bitmap out;
    for (size_t at = 0; at < words.size(); at += 1024)
    {
        const size_t n = std::min<size_t>(1024, words.size() - at);
        uint32_t card = 0;
        for (size_t w = 0; w < n; ++w)
            card += static_cast<uint32_t>(__builtin_popcountll(words[at + w]));
        if (card == 0)
            continue;
        container c;
        c.key = static_cast<uint16_t>(at / 1024);
        c.card = card;
        if (card > array_max)
        {
            c.bits.assign(1024, 0);
            std::copy(words.begin() + static_cast<std::ptrdiff_t>(at), words.begin() + static_cast<std::ptrdiff_t>(at + n),
                      c.bits.begin());
        }
        else
        {
            c.arr.reserve(card);
            for (size_t w = 0; w < n; ++w)
                for (uint64_t word = words[at + w]; word; word &= word - 1)
                    c.arr.push_back(static_cast<uint16_t>(w * 64 + static_cast<unsigned>(__builtin_ctzll(word))));
        }
        out.m_c.push_back(std::move(c));
    }
    return out;
}

bitmap bitmap::operator-(const bitmap& o) const
{
    bitmap r;
    size_t j = 0;
    for (const container& c : m_c)
    {
        while (j < o.m_c.size() && o.m_c[j].key < c.key)
            ++j;
        if (j < o.m_c.size() && o.m_c[j].key == c.key)
        {
            container d = andnot_of(c, o.m_c[j]);
            if (d.card)
                r.m_c.push_back(std::move(d));
        }
        else
            r.m_c.push_back(c);
    }
    return r;
}

bool bitmap::operator==(const bitmap& o) const
{
    if (m_c.size() != o.m_c.size())
        return false;
    for (size_t i = 0; i < m_c.size(); ++i)
    {
        const container& a = m_c[i];
        const container& b = o.m_c[i];
        if (a.key != b.key || a.card != b.card || a.arr != b.arr || a.bits != b.bits)
            return false;
    }
    return true;
}

uint64_t bitmap::and_count_words(const uint64_t* a, const uint64_t* b, size_t n)
{
    // Four sums, so each popcount waits on none of the others.
    uint64_t n0 = 0, n1 = 0, n2 = 0, n3 = 0;
    size_t w = 0;
    for (; w + 4 <= n; w += 4)
    {
        n0 += static_cast<uint64_t>(__builtin_popcountll(a[w] & b[w]));
        n1 += static_cast<uint64_t>(__builtin_popcountll(a[w + 1] & b[w + 1]));
        n2 += static_cast<uint64_t>(__builtin_popcountll(a[w + 2] & b[w + 2]));
        n3 += static_cast<uint64_t>(__builtin_popcountll(a[w + 3] & b[w + 3]));
    }
    for (; w < n; ++w)
        n0 += static_cast<uint64_t>(__builtin_popcountll(a[w] & b[w]));
    return n0 + n1 + n2 + n3;
}

void bitmap::to_words(uint64_t* words, size_t n) const
{
    std::memset(words, 0, n * sizeof(uint64_t));
    for (const container& c : m_c)
    {
        const size_t base = size_t{c.key} * 1024;
        if (base >= n)
            break;
        const size_t m = std::min<size_t>(1024, n - base);
        if (!c.bits.empty())
        {
            std::memcpy(words + base, c.bits.data(), m * sizeof(uint64_t));
            continue;
        }
        const auto end = m == 1024 ? c.arr.end() : std::lower_bound(c.arr.begin(), c.arr.end(), static_cast<uint32_t>(m * 64));
        for (auto it = c.arr.begin(); it != end; ++it)
            words[base + (*it >> 6)] |= uint64_t{1} << (*it & 63);
    }
}

uint64_t bitmap::count_in(const uint64_t* words, size_t n) const
{
    uint64_t k = 0;
    for (const container& c : m_c)
    {
        const size_t base = size_t{c.key} * 1024;
        if (base >= n)
            break;
        const size_t m = std::min<size_t>(1024, n - base);
        if (!c.bits.empty())
        {
            k += and_count_words(c.bits.data(), words + base, m);
            continue;
        }
        const uint64_t* w = words + base;
        const auto end = m == 1024 ? c.arr.end() : std::lower_bound(c.arr.begin(), c.arr.end(), static_cast<uint32_t>(m * 64));
        for (auto it = c.arr.begin(); it != end; ++it)
            k += (w[*it >> 6] >> (*it & 63)) & 1;
    }
    return k;
}

uint64_t bitmap::and_size(const bitmap& o) const
{
    uint64_t n = 0;
    size_t i = 0, j = 0;
    while (i < m_c.size() && j < o.m_c.size())
    {
        if (m_c[i].key < o.m_c[j].key)
            ++i;
        else if (m_c[i].key > o.m_c[j].key)
            ++j;
        else
        {
            const container& a = m_c[i++];
            const container& b = o.m_c[j++];
            if (!a.bits.empty() && !b.bits.empty())
                for (size_t w = 0; w < 1024; ++w)
                    n += static_cast<uint64_t>(__builtin_popcountll(a.bits[w] & b.bits[w]));
            else
                n += and_count(a, b);
        }
    }
    return n;
}

bool bitmap::intersects(const bitmap& o) const
{
    size_t i = 0, j = 0;
    while (i < m_c.size() && j < o.m_c.size())
    {
        if (m_c[i].key < o.m_c[j].key)
            ++i;
        else if (m_c[i].key > o.m_c[j].key)
            ++j;
        else if (and_of(m_c[i++], o.m_c[j++]).card)
            return true;
    }
    return false;
}

std::vector<uint32_t> bitmap::to_vector() const
{
    std::vector<uint32_t> out;
    out.reserve(size());
    each([&](uint32_t x) {
        out.push_back(x);
        return true;
    });
    return out;
}

void bitmap::write(std::string& out) const
{
    put32(out, cookie_plain);
    put32(out, static_cast<uint32_t>(m_c.size()));
    for (const container& c : m_c)
    {
        put16(out, c.key);
        put16(out, static_cast<uint16_t>(c.card - 1));
    }
    // Offsets are counted from the start of this bitmap's bytes.
    uint32_t at = 8 + static_cast<uint32_t>(m_c.size()) * 8;
    for (const container& c : m_c)
    {
        put32(out, at);
        at += c.bits.empty() ? c.card * 2 : 8192;
    }
    for (const container& c : m_c)
    {
        if (!c.bits.empty())
            for (const uint64_t w : c.bits)
            {
                put32(out, static_cast<uint32_t>(w));
                put32(out, static_cast<uint32_t>(w >> 32));
            }
        else
            for (const uint16_t lo : c.arr)
                put16(out, lo);
    }
}

bool bitmap::read(std::string_view in, bitmap& out, size_t* used)
{
    out.m_c.clear();
    const auto* p = reinterpret_cast<const unsigned char*>(in.data());
    const size_t n = in.size();
    if (n < 4)
        return false;
    const uint32_t cookie = get32(p);
    size_t at = 4;
    uint32_t count = 0;
    std::vector<uint8_t> is_run;
    bool offsets = true;
    if (cookie == cookie_plain)
    {
        if (n < 8)
            return false;
        count = get32(p + 4);
        at = 8;
    }
    else if ((cookie & 0xffff) == cookie_runs)
    {
        count = (cookie >> 16) + 1;
        const size_t run_bytes = (count + 7) / 8;
        if (n < at + run_bytes)
            return false;
        is_run.assign(p + at, p + at + run_bytes);
        at += run_bytes;
        offsets = count >= 4;
    }
    else
        return false;
    if (count > 65536 || n - at < size_t{count} * 4)
        return false;
    std::vector<std::pair<uint16_t, uint32_t>> head(count);
    for (uint32_t i = 0; i < count; ++i)
    {
        head[i] = {get16(p + at), uint32_t{get16(p + at + 2)} + 1};
        at += 4;
        if (i > 0 && head[i].first <= head[i - 1].first)
            return false;
    }
    if (offsets)
    {
        if (n - at < size_t{count} * 4)
            return false;
        at += size_t{count} * 4;
    }
    out.m_c.reserve(count);
    for (uint32_t i = 0; i < count; ++i)
    {
        container c;
        c.key = head[i].first;
        const uint32_t card = head[i].second;
        const bool run = !is_run.empty() && (is_run[i / 8] >> (i % 8)) & 1;
        if (run)
        {
            if (n - at < 2)
                return false;
            const uint16_t runs = get16(p + at);
            at += 2;
            if (n - at < size_t{runs} * 4)
                return false;
            c.bits.assign(1024, 0);
            uint32_t last_end = 0;
            for (uint16_t r = 0; r < runs; ++r)
            {
                const uint32_t start = get16(p + at);
                const uint32_t end = start + get16(p + at + 2) + 1;
                at += 4;
                if (end > 65536 || (r > 0 && start < last_end))
                    return false;
                last_end = end;
                for (uint32_t x = start; x < end; ++x)
                    c.bits[x >> 6] |= uint64_t{1} << (x & 63);
            }
        }
        else if (card > array_max)
        {
            if (n - at < 8192)
                return false;
            c.bits.resize(1024);
            for (size_t w = 0; w < 1024; ++w, at += 8)
                c.bits[w] = uint64_t{get32(p + at)} | uint64_t{get32(p + at + 4)} << 32;
        }
        else
        {
            if (n - at < size_t{card} * 2)
                return false;
            c.arr.resize(card);
            for (uint32_t k = 0; k < card; ++k, at += 2)
            {
                c.arr[k] = get16(p + at);
                if (k > 0 && c.arr[k] <= c.arr[k - 1])
                {
                    out.m_c.clear();
                    return false;
                }
            }
        }
        settle(c);
        if (c.card != card && !run)
        {
            out.m_c.clear();
            return false;
        }
        if (c.card)
            out.m_c.push_back(std::move(c));
    }
    if (used)
        *used = at;
    return true;
}

size_t bitmap::memory() const
{
    size_t n = sizeof(*this) + m_c.capacity() * sizeof(container);
    for (const container& c : m_c)
        n += c.arr.capacity() * 2 + c.bits.capacity() * 8;
    return n;
}

}   // namespace socketley::search
