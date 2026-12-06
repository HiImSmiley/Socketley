#include "db_pages.h"

#include <cstring>

#include "../../shared/util/crc.h"
#include "../../shared/util/lz4.h"

namespace socketley::sql::db
{

namespace
{

// A leaf cell: key length, inline row length, flags, the 6-byte commit_ts, the key, the row's first bytes, and with
// the overflow flag its whole length and first overflow page.  An inner cell: key length, child, key.
constexpr size_t leaf_head = 2 + 2 + 1 + 6;
constexpr size_t inner_head = 2 + 4;
constexpr uint8_t flag_overflow = 1;
constexpr uint8_t flag_packed = 2;
static_assert(leaf_head == leaf_cell_head && (flag_overflow | flag_packed) == leaf_not_plain);
// The longest row a packed cell opens to: a stored row is bounded by its varint lengths far below this.
constexpr uint32_t packed_max = uint32_t(1) << 30;
constexpr uint64_t ts_mask = (uint64_t(1) << 48) - 1;

template <class T>
T load(const char* p)
{
    T v;
    std::memcpy(&v, p, sizeof v);
    return v;
}

}   // namespace

bool pack_row(std::string_view row, std::string& out)
{
    if (row.size() > packed_max)
        return false;
    std::string b(4 + lz4::bound(row.size()), '\0');
    const auto n = static_cast<uint32_t>(row.size());
    std::memcpy(b.data(), &n, 4);
    const size_t z = lz4::compress(reinterpret_cast<const uint8_t*>(row.data()), row.size(),
                                   reinterpret_cast<uint8_t*>(b.data() + 4));
    if (4 + z > row.size() - row.size() / 8)
        return false;
    b.resize(4 + z);
    out = std::move(b);
    return true;
}

bool unpack_row(std::string_view stored, std::string& out)
{
    uint32_t n = 0;
    if (stored.size() < 4 || (std::memcpy(&n, stored.data(), 4), n > packed_max))
        return false;
    out.resize(n);
    const long got = lz4::decompress(reinterpret_cast<const uint8_t*>(stored.data() + 4), stored.size() - 4,
                                     reinterpret_cast<uint8_t*>(out.data()), n);
    return got == static_cast<long>(n);
}

// ── reading ─────────────────────────────────────────────────────────────────

uint16_t page_view::u16(size_t at) const { return load<uint16_t>(m_p + at); }
uint32_t page_view::u32(size_t at) const { return load<uint32_t>(m_p + at); }
uint64_t page_view::u64(size_t at) const { return load<uint64_t>(m_p + at); }

std::string_view page_view::key(uint16_t i) const
{
    const char* c = m_p + slot(i);
    const uint16_t klen = load<uint16_t>(c);
    return kind() == page_kind::leaf ? std::string_view(c + leaf_head, klen) : std::string_view(c + inner_head, klen);
}

leaf_row page_view::row(uint16_t i) const
{
    const char* c = m_p + slot(i);
    const uint16_t klen = load<uint16_t>(c);
    const uint16_t ilen = load<uint16_t>(c + 2);
    const uint8_t flags = static_cast<uint8_t>(c[4]);
    leaf_row r;
    std::memcpy(&r.commit_ts, c + 5, 6);   // six bytes, little-endian, into the low ones of a zeroed word
    r.inline_bytes = std::string_view(c + leaf_head + klen, ilen);
    r.total = ilen;
    r.packed = (flags & flag_packed) != 0;
    if (flags & flag_overflow)
    {
        r.total = load<uint32_t>(c + leaf_head + klen + ilen);
        r.overflow = load<uint32_t>(c + leaf_head + klen + ilen + 4);
    }
    return r;
}

bool page_view::plain_cell(uint16_t i, std::string_view& key, std::string_view& row) const
{
    const char* c = m_p + slot(i);
    if (static_cast<uint8_t>(c[4]) & (flag_overflow | flag_packed))
        return false;
    const uint16_t klen = load<uint16_t>(c);
    key = std::string_view(c + leaf_head, klen);
    row = std::string_view(c + leaf_head + klen, load<uint16_t>(c + 2));
    return true;
}

page_no page_view::child(uint16_t i) const
{
    return load<uint32_t>(m_p + slot(i) + 2);
}

uint16_t page_view::lower_bound(std::string_view k, bool& exact) const
{
    uint16_t lo = 0, hi = cells();
    while (lo < hi)
    {
        const uint16_t mid = static_cast<uint16_t>((lo + hi) / 2);
        if (key(mid).compare(k) < 0)
            lo = static_cast<uint16_t>(mid + 1);
        else
            hi = mid;
    }
    exact = lo < cells() && key(lo) == k;
    return lo;
}

page_no page_view::child_for(std::string_view k) const
{
    bool exact = false;
    const uint16_t at = lower_bound(k, exact);
    if (exact)
        return child(at);
    return at == 0 ? link() : child(static_cast<uint16_t>(at - 1));
}

size_t page_view::free_bytes() const
{
    const size_t slots_end = page_head + 2 * size_t(cells());
    return cell_start() - slots_end + fragmented();
}

bool page_view::check(std::string& why) const
{
    if (crc::crc32c(m_p + 4, page_size - 4) != u32(0))
        return why = "CRC32C mismatch", false;
    const page_kind k = kind();
    if (k == page_kind::overflow)
    {
        if (cells() != 0 || used() > overflow_capacity)
            return why = "overflow page with cells or more data than it holds", false;
        return true;
    }
    if (k == page_kind::meta)
        return true;
    if (k != page_kind::leaf && k != page_kind::inner)
        return why = "unknown page kind " + std::to_string(int(k)), false;
    if ((k == page_kind::leaf) != (level() == 0))
        return why = "a leaf above level 0 or an inner page at it", false;
    const size_t n = cells();
    const size_t slots_end = page_head + 2 * n;
    if (slots_end > cell_start() || cell_start() > page_size)
        return why = "slot array and cells overlap", false;
    size_t sum = 0;
    std::string_view prev;
    for (uint16_t i = 0; i < n; ++i)
    {
        const size_t off = slot(i);
        const size_t head = k == page_kind::leaf ? leaf_head : inner_head;
        if (off < cell_start() || off + head > page_size)
            return why = "cell " + std::to_string(i) + " outside the cell area", false;
        const size_t klen = load<uint16_t>(m_p + off);
        if (klen > max_key)
            return why = "cell " + std::to_string(i) + " key too long", false;
        size_t size = head + klen;
        if (k == page_kind::leaf)
        {
            const size_t ilen = load<uint16_t>(m_p + off + 2);
            const uint8_t flags = static_cast<uint8_t>(m_p[off + 4]);
            if (ilen > inline_max || (flags & ~(flag_overflow | flag_packed)))
                return why = "cell " + std::to_string(i) + " bad row length or flags", false;
            size += ilen + ((flags & flag_overflow) ? 8 : 0);
            if (off + size > page_size)
                return why = "cell " + std::to_string(i) + " runs past the page", false;
            if ((flags & flag_overflow) && load<uint32_t>(m_p + off + head + klen + ilen) <= ilen)
                return why = "cell " + std::to_string(i) + " overflow shorter than its inline part", false;
        }
        else if (off + size > page_size)
            return why = "cell " + std::to_string(i) + " runs past the page", false;
        sum += size;
        const std::string_view key_i(m_p + off + head, klen);
        if (i > 0 && prev.compare(key_i) >= 0)
            return why = "keys out of order at cell " + std::to_string(i), false;
        prev = key_i;
    }
    if (sum + fragmented() != page_size - cell_start())
        return why = "cell bytes and free bytes do not add up", false;
    return true;
}

// ── building ────────────────────────────────────────────────────────────────

void page_builder::put16(size_t at, uint16_t v) { std::memcpy(m_p + at, &v, 2); }
void page_builder::put32(size_t at, uint32_t v) { std::memcpy(m_p + at, &v, 4); }
void page_builder::put64(size_t at, uint64_t v) { std::memcpy(m_p + at, &v, 8); }

void page_builder::init(page_kind kind, page_no number, uint8_t level)
{
    std::memset(m_p, 0, page_size);
    m_p[4] = static_cast<char>(kind);
    m_p[5] = static_cast<char>(level);
    put32(8, number);
    put16(24, static_cast<uint16_t>(page_size));
}

void page_builder::copy(const page_view& from, page_no number)
{
    if (from.bytes() != m_p)
        std::memcpy(m_p, from.bytes(), page_size);
    put32(8, number);
    compact();
}

void page_builder::clone(const page_view& from, page_no number)
{
    std::memcpy(m_p, from.bytes(), page_size);
    put32(8, number);
}

void page_builder::set_child(int pos, page_no child)
{
    if (pos < 0)
        return set_link(child);
    std::memcpy(m_p + load<uint16_t>(m_p + page_head + 2 * size_t(pos)) + 2, &child, 4);
}

void page_builder::set_number(page_no p)
{
    put32(8, p);
}

void page_builder::set_link(page_no p)
{
    put32(12, p);
}

size_t page_builder::leaf_cell_size(size_t key_len, size_t inline_len, bool overflow)
{
    return leaf_head + key_len + inline_len + (overflow ? 8 : 0);
}

size_t page_builder::inner_cell_size(size_t key_len)
{
    return inner_head + key_len;
}

uint16_t page_builder::take_space(size_t n)
{
    const page_view v = view();
    const size_t slots_end = page_head + 2 * (size_t(v.cells()) + 1);
    if (v.cell_start() < slots_end + n)
        compact();
    const uint16_t at = static_cast<uint16_t>(view().cell_start() - n);
    put16(24, at);
    return at;
}

void page_builder::insert_slot(uint16_t pos, uint16_t off)
{
    const uint16_t n = view().cells();
    char* slots = m_p + page_head;
    std::memmove(slots + 2 * (size_t(pos) + 1), slots + 2 * size_t(pos), 2 * (size_t(n) - pos));
    std::memcpy(slots + 2 * size_t(pos), &off, 2);
    put16(6, static_cast<uint16_t>(n + 1));
}

bool page_builder::insert_leaf(uint16_t pos, std::string_view key, const leaf_row& row)
{
    const bool overflow = row.overflow != 0;
    const size_t size = leaf_cell_size(key.size(), row.inline_bytes.size(), overflow);
    if (key.size() > max_key || row.inline_bytes.size() > inline_max || view().free_bytes() < size + 2)
        return false;
    const uint16_t off = take_space(size);
    char* c = m_p + off;
    const auto klen = static_cast<uint16_t>(key.size());
    const auto ilen = static_cast<uint16_t>(row.inline_bytes.size());
    std::memcpy(c, &klen, 2);
    std::memcpy(c + 2, &ilen, 2);
    c[4] = static_cast<char>((overflow ? flag_overflow : 0) | (row.packed ? flag_packed : 0));
    const uint64_t ts = row.commit_ts & ts_mask;
    std::memcpy(c + 5, &ts, 6);
    std::memcpy(c + leaf_head, key.data(), key.size());
    std::memcpy(c + leaf_head + key.size(), row.inline_bytes.data(), row.inline_bytes.size());
    if (overflow)
    {
        std::memcpy(c + leaf_head + key.size() + ilen, &row.total, 4);
        std::memcpy(c + leaf_head + key.size() + ilen + 4, &row.overflow, 4);
    }
    insert_slot(pos, off);
    return true;
}

bool page_builder::insert_inner(uint16_t pos, std::string_view key, page_no child)
{
    const size_t size = inner_cell_size(key.size());
    if (key.size() > max_key || view().free_bytes() < size + 2)
        return false;
    const uint16_t off = take_space(size);
    char* c = m_p + off;
    const auto klen = static_cast<uint16_t>(key.size());
    std::memcpy(c, &klen, 2);
    std::memcpy(c + 2, &child, 4);
    std::memcpy(c + inner_head, key.data(), key.size());
    insert_slot(pos, off);
    return true;
}

namespace
{

size_t cell_size(const page_view& v, uint16_t i)
{
    const char* c = v.bytes() + load<uint16_t>(v.bytes() + page_head + 2 * size_t(i));
    const size_t klen = load<uint16_t>(c);
    if (v.kind() == page_kind::inner)
        return inner_head + klen;
    const size_t ilen = load<uint16_t>(c + 2);
    return leaf_head + klen + ilen + ((static_cast<uint8_t>(c[4]) & flag_overflow) ? 8 : 0);
}

}   // namespace

void page_builder::remove(uint16_t pos)
{
    const page_view v = view();
    const uint16_t n = v.cells();
    put16(26, static_cast<uint16_t>(v.fragmented() + cell_size(v, pos)));
    char* slots = m_p + page_head;
    std::memmove(slots + 2 * size_t(pos), slots + 2 * (size_t(pos) + 1), 2 * (size_t(n) - pos - 1));
    put16(6, static_cast<uint16_t>(n - 1));
}

void page_builder::set_overflow(std::string_view data)
{
    const size_t n = data.size() < overflow_capacity ? data.size() : overflow_capacity;
    std::memcpy(m_p + page_head, data.data(), n);
    put16(28, static_cast<uint16_t>(n));
}

void page_builder::compact()
{
    const page_view v = view();
    if (v.fragmented() == 0)
        return;
    char tmp[page_size];
    size_t end = page_size;
    const uint16_t n = v.cells();
    for (uint16_t i = 0; i < n; ++i)
    {
        const size_t size = cell_size(v, i);
        const uint16_t off = load<uint16_t>(m_p + page_head + 2 * size_t(i));
        end -= size;
        std::memcpy(tmp + end, m_p + off, size);
        const auto noff = static_cast<uint16_t>(end);
        std::memcpy(m_p + page_head + 2 * size_t(i), &noff, 2);
    }
    std::memcpy(m_p + end, tmp + end, page_size - end);
    put16(24, static_cast<uint16_t>(end));
    put16(26, 0);
}

void page_builder::seal(uint64_t lsn)
{
    put64(16, lsn);
    const uint32_t crc = crc::crc32c(m_p + 4, page_size - 4);
    put32(0, crc);
}

}   // namespace socketley::sql::db
