#include "paged_array.h"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>

#include "block_cache.h"
#include "../util/byte_codec.h"
#include "../util/crc.h"

namespace socketley::search
{

namespace
{

void put_var(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out += static_cast<char>(v | 0x80);
        v >>= 7;
    }
    out += static_cast<char>(v);
}

bool get_var(std::string_view in, size_t& at, uint64_t& v)
{
    v = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (at >= in.size())
            return false;
        const auto b = static_cast<uint8_t>(in[at++]);
        v |= uint64_t{b & 0x7fu} << shift;
        if (!(b & 0x80))
            return true;
    }
    return false;
}

// A page's values from its bytes; false where they are not `n` values.
bool decode(std::string_view in, size_t n, std::vector<uint32_t>& out)
{
    out.resize(n);
    size_t at = 0;
    int64_t prev = 0;
    for (size_t i = 0; i < n; ++i)
    {
        uint64_t z = 0;
        if (!get_var(in, at, z))
            return false;
        const int64_t d = static_cast<int64_t>(z >> 1) ^ -static_cast<int64_t>(z & 1);
        prev += d;
        if (prev < 0 || prev > UINT32_MAX)
            return false;
        out[i] = static_cast<uint32_t>(prev);
    }
    return at == in.size();
}

}   // namespace

seg_file::~seg_file()
{
    if (fd >= 0)
        ::close(fd);
    cache_drop_file(id);
}

std::shared_ptr<const seg_file> seg_file::open(const std::string& path, std::string& why)
{
    auto f = std::make_shared<seg_file>();
    f->fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (f->fd < 0)
    {
        why = path + " cannot be opened: " + std::strerror(errno);
        return nullptr;
    }
    f->id = cache_file_id();
    f->path = path;
    return f;
}

u32_spill::~u32_spill()
{
    if (m_fd >= 0)
        ::close(m_fd);
    if (!m_path.empty())
        ::unlink(m_path.c_str());
}

bool u32_spill::open(const std::string& path, std::string& why)
{
    m_fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (m_fd < 0)
    {
        why = path + " cannot be made: " + std::strerror(errno);
        return false;
    }
    m_path = path;
    m_page.reserve(u32_array::page_values);
    return true;
}

void u32_spill::flush_page()
{
    if (m_page.empty())
        return;
    const size_t from = m_buf.size();
    int64_t prev = 0;
    for (const uint32_t v : m_page)
    {
        const int64_t d = static_cast<int64_t>(v) - prev;
        put_var(m_buf, static_cast<uint64_t>((d << 1) ^ (d >> 63)));
        prev = v;
    }
    bytes::append64(m_index, m_bytes);
    bytes::append32(m_index, crc::crc32c(std::string_view(m_buf).substr(from)));
    m_bytes += m_buf.size() - from;
    m_page.clear();
    if (m_buf.size() >= (1u << 20))
        m_failed = m_failed || !write_buffer();
}

bool u32_spill::write_buffer()
{
    for (size_t at = 0; at < m_buf.size();)
    {
        const ssize_t n = ::write(m_fd, m_buf.data() + at, m_buf.size() - at);
        if (n <= 0)
        {
            if (n < 0 && errno == EINTR)
                continue;
            return false;
        }
        at += static_cast<size_t>(n);
    }
    m_buf.clear();
    return true;
}

bool u32_spill::finish(std::string& why)
{
    flush_page();
    m_failed = m_failed || !write_buffer();
    bytes::append64(m_index, m_bytes);
    if (m_failed)
        why = m_path + " could not be written: " + std::strerror(errno);
    return !m_failed;
}

bool u32_spill::read_chunk(uint64_t at, size_t n, std::string& out) const
{
    out.resize(n);
    for (size_t got = 0; got < n;)
    {
        const ssize_t r = ::pread(m_fd, out.data() + got, n - got, static_cast<off_t>(at + got));
        if (r <= 0)
        {
            if (r < 0 && errno == EINTR)
                continue;
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

void u32_array::write_pages(const std::vector<uint32_t>& values, std::string& out, std::string& index)
{
    const size_t base = out.size();
    for (size_t p = 0; p * page_values < values.size(); ++p)
    {
        const size_t from = out.size();
        int64_t prev = 0;
        for (size_t i = p * page_values; i < values.size() && i < (p + 1) * page_values; ++i)
        {
            const int64_t d = static_cast<int64_t>(values[i]) - prev;
            put_var(out, static_cast<uint64_t>((d << 1) ^ (d >> 63)));
            prev = values[i];
        }
        bytes::append64(index, from - base);
        bytes::append32(index, crc::crc32c(std::string_view(out).substr(from)));
    }
    bytes::append64(index, out.size() - base);
}

namespace
{

bool read_index(std::string_view index, size_t count, std::vector<uint64_t>& at, std::vector<uint32_t>& crc)
{
    const size_t pages = (count + u32_array::page_values - 1) / u32_array::page_values;
    if (index.size() != pages * 12 + 8)
        return false;
    at.resize(pages + 1);
    crc.resize(pages);
    for (size_t p = 0; p < pages; ++p)
    {
        at[p] = bytes::load64(index.data() + p * 12);
        crc[p] = bytes::load32(index.data() + p * 12 + 8);
    }
    at[pages] = bytes::load64(index.data() + pages * 12);
    for (size_t p = 0; p < pages; ++p)
        if (at[p] > at[p + 1])
            return false;
    return true;
}

}   // namespace

bool u32_array::page_from(std::shared_ptr<const seg_file> file, uint32_t part, uint64_t base, size_t count,
                          std::string_view index)
{
    if (!read_index(index, count, m_at, m_crc))
        return false;
    m_file = std::move(file);
    m_part = part;
    m_base = base;
    m_count = count;
    m_first = std::shared_ptr<std::atomic<uint64_t>[]>(new std::atomic<uint64_t>[m_at.size()]());
    std::vector<uint32_t>().swap(mem);
    return true;
}

bool u32_array::load(std::string_view bytes, size_t count, std::string_view index)
{
    std::vector<uint64_t> at;
    std::vector<uint32_t> crc;
    if (!read_index(index, count, at, crc) || at.back() > bytes.size())
        return false;
    mem.clear();
    mem.reserve(count);
    std::vector<uint32_t> page;
    for (size_t p = 0; p + 1 < at.size(); ++p)
    {
        const std::string_view b = bytes.substr(at[p], at[p + 1] - at[p]);
        const size_t n = std::min(page_values, count - p * page_values);
        if (crc::crc32c(b) != crc[p] || !decode(b, n, page))
            return false;
        mem.insert(mem.end(), page.begin(), page.end());
    }
    return true;
}

namespace
{

// A page read from its file, checked and decoded, and kept in the cache under `key`.
std::shared_ptr<const std::vector<uint32_t>> read_page(const seg_file& f, const std::string& key, uint64_t at,
                                                       uint64_t len, uint32_t crc, size_t n)
{
    std::string bytes;
    if (!read_at(f.fd, at, len, bytes) || crc::crc32c(bytes) != crc)
        return nullptr;
    auto values = std::make_shared<std::vector<uint32_t>>();
    if (!decode(bytes, n, *values))
        return nullptr;
    const size_t weight = values->size() * 4 + 64;
    return std::static_pointer_cast<const std::vector<uint32_t>>(cache_put(key, std::move(values), weight));
}

}   // namespace

namespace
{

// The pages this thread used last, by (file, part, page), in front of the shared cache, at most 128 (2 MiB) beside
// the bound of --cache, never stale as a segment file's pages never change.
struct near_page
{
    uint64_t file{0};
    uint32_t part{0};
    uint32_t page{UINT32_MAX};
    std::shared_ptr<const std::vector<uint32_t>> values;
};
thread_local std::array<near_page, 128> t_near;

near_page& near_slot(uint64_t file, uint32_t part, size_t p)
{
    const uint64_t h = (file * 0x9E3779B97F4A7C15ull) ^ (uint64_t{part} * 0xC2B2AE3D27D4EB4Full) ^ (p * 0x165667B19E3779F9ull);
    return t_near[h >> 57];
}

}   // namespace

std::shared_ptr<const std::vector<uint32_t>> u32_array::page(size_t p) const
{
    near_page& near = near_slot(m_file->id, m_part, p);
    if (near.values && near.file == m_file->id && near.part == m_part && near.page == p)
        return near.values;
    const std::string key = cache_key(m_file->id, m_part, static_cast<uint32_t>(p));
    if (auto held = cache_get(key))
    {
        near = {m_file->id, m_part, static_cast<uint32_t>(p), std::static_pointer_cast<const std::vector<uint32_t>>(held)};
        if (m_first && !near.values->empty())
            m_first[p].store((uint64_t{1} << 32) | near.values->front(), std::memory_order_relaxed);
        return near.values;
    }
    if (p + 1 >= m_at.size())
        return nullptr;
    const uint64_t at = m_base + m_at[p], len = m_at[p + 1] - m_at[p];
    const uint32_t crc = m_crc[p];
    const size_t n = std::min(page_values, m_count - p * page_values);
    // A pass that only finds out what it needs: the read left to the pool.
    if (cache_defer(key, [f = m_file, key, at, len, crc, n] { (void)read_page(*f, key, at, len, crc, n); }))
        return nullptr;
    auto read = read_page(*m_file, key, at, len, crc, n);
    if (read)
    {
        near = {m_file->id, m_part, static_cast<uint32_t>(p), read};
        if (m_first && !read->empty())
            m_first[p].store((uint64_t{1} << 32) | read->front(), std::memory_order_relaxed);
    }
    return read;
}

// The page lent by this thread's near slot until another page takes it, with no count of its owners taken, for a
// caller done with it before it reads another page.
const std::vector<uint32_t>* u32_array::page_lent(size_t p) const
{
    near_page& near = near_slot(m_file->id, m_part, p);
    if (near.values && near.file == m_file->id && near.part == m_part && near.page == p)
        return near.values.get();
    const auto held = page(p);
    if (!held)
        return nullptr;
    // page() put it in the slot; one it could not (none) is held by the caller's copy alone, so it is not lent.
    return near.values == held ? near.values.get() : nullptr;
}

u32_view u32_array::range(size_t a, size_t b) const
{
    if (!m_file)
        return b <= mem.size() && a <= b ? u32_view(mem.data() + a, b - a, nullptr) : u32_view();
    if (a >= b || b > m_count)
        return {};
    const size_t pa = a / page_values, pb = (b - 1) / page_values;
    if (pa == pb)
    {
        auto pg = page(pa);
        if (!pg)
            return {};
        const uint32_t* p = pg->data() + (a - pa * page_values);
        return u32_view(p, b - a, std::move(pg));
    }
    std::vector<uint32_t> out;
    out.reserve(b - a);
    for (size_t p = pa; p <= pb; ++p)
    {
        auto pg = page(p);
        if (!pg)
            return {};
        const size_t from = p == pa ? a - pa * page_values : 0;
        const size_t to = p == pb ? b - pb * page_values : pg->size();
        out.insert(out.end(), pg->begin() + static_cast<std::ptrdiff_t>(from), pg->begin() + static_cast<std::ptrdiff_t>(to));
    }
    return u32_view(std::move(out));
}

size_t u32_array::lower_bound(size_t a, size_t b, uint32_t v) const
{
    if (!m_file)
    {
        if (a >= b || b > mem.size())
            return b;
        return static_cast<size_t>(std::lower_bound(mem.begin() + static_cast<std::ptrdiff_t>(a),
                                                    mem.begin() + static_cast<std::ptrdiff_t>(b), v) - mem.begin());
    }
    if (a >= b || b > m_count)
        return b;
    // The last page whose first value (from m_first where seen, else fetched) is below `v` holds the answer, or ends
    // where it begins.
    size_t lo = a / page_values, hi = (b - 1) / page_values;
    while (lo < hi)
    {
        const size_t mid = lo + (hi - lo + 1) / 2;
        const uint64_t f = first_of(mid);
        if (!(f >> 32))
            return b;
        if (static_cast<uint32_t>(f) < v)
            lo = mid;
        else
            hi = mid - 1;
    }
    const auto* pg = page_lent(lo);
    if (!pg)
        return b;
    const size_t base = lo * page_values;
    const size_t from = std::max(a, base) - base, to = std::min(b, base + pg->size()) - base;
    const auto it = std::lower_bound(pg->begin() + static_cast<std::ptrdiff_t>(from),
                                     pg->begin() + static_cast<std::ptrdiff_t>(to), v);
    return base + static_cast<size_t>(it - pg->begin());
}

uint64_t u32_array::first_of(size_t p) const
{
    if (m_first)
        if (const uint64_t f = m_first[p].load(std::memory_order_relaxed); f >> 32)
            return f;
    const auto* pg = page_lent(p);
    if (!pg || pg->empty())
        return 0;
    return (uint64_t{1} << 32) | (*pg)[0];
}

uint32_t u32_array::at(size_t i) const
{
    if (!m_file)
        return mem[i];
    const auto* pg = i < m_count ? page_lent(i / page_values) : nullptr;
    return pg ? (*pg)[i % page_values] : 0;
}

std::vector<uint32_t> u32_array::all() const
{
    if (!m_file)
        return mem;
    const u32_view v = range(0, m_count);
    return std::vector<uint32_t>(v.begin(), v.end());
}

}   // namespace socketley::search
