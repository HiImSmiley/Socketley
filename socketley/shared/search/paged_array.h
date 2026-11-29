#pragma once
// An array of u32 a segment keeps in memory while it is built and on disk once written (plan 8.3.4): pages of 4096
// values, each its values' differences zigzagged as varints, so ascending runs take a byte or two a value; a page's
// place and CRC32C stay in memory, the page itself is read through the block cache when a reader asks for a range of
// it.  A range within one page is read in place, a wider one copied; either way the view keeps what it points at.
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace socketley::search
{

// A segment file open for reading its pages, closed (and its pages let go from the cache) with its last holder.
struct seg_file
{
    int fd{-1};
    uint64_t id{0};
    std::string path;
    ~seg_file();
    static std::shared_ptr<const seg_file> open(const std::string& path, std::string& why);
};

class u32_view
{
public:
    u32_view() = default;
    u32_view(const uint32_t* p, size_t n, std::shared_ptr<const void> hold) : m_p(p), m_n(n), m_hold(std::move(hold)) {}
    explicit u32_view(std::vector<uint32_t> own) : m_own(std::move(own)), m_p(m_own.data()), m_n(m_own.size()) {}
    u32_view(u32_view&& o) noexcept = default;
    u32_view& operator=(u32_view&& o) noexcept = default;
    u32_view(const u32_view&) = delete;
    u32_view& operator=(const u32_view&) = delete;
    const uint32_t* begin() const { return m_p; }
    const uint32_t* end() const { return m_p + m_n; }
    const uint32_t* data() const { return m_p; }
    size_t size() const { return m_n; }
    bool empty() const { return m_n == 0; }
    uint32_t operator[](size_t i) const { return m_p[i]; }
    uint32_t front() const { return m_p[0]; }
    uint32_t back() const { return m_p[m_n - 1]; }

private:
    // Declared first: a moved vector keeps its buffer, so m_p stays good when the view moves.
    std::vector<uint32_t> m_own;
    const uint32_t* m_p{nullptr};
    size_t m_n{0};
    std::shared_ptr<const void> m_hold;
};

class u32_array
{
public:
    static constexpr size_t page_values = 4096;

    // The values while in memory: what the builder fills, and what a reader reads where the array is not paged.
    std::vector<uint32_t> mem;

    size_t size() const { return m_file ? m_count : mem.size(); }
    bool empty() const { return size() == 0; }
    bool paged() const { return m_file != nullptr; }
    // Values [a, b); an empty view where a page cannot be read or does not match its CRC.
    u32_view range(size_t a, size_t b) const;
    uint32_t at(size_t i) const;
    // fn(value) for the values [a, b) in order, a page at a time, none copied; stops at a page that cannot be read.
    template <typename F>
    void each(size_t a, size_t b, F&& fn) const
    {
        if (!m_file)
        {
            for (size_t i = a; i < b && i < mem.size(); ++i)
                fn(mem[i]);
            return;
        }
        if (a >= b || b > m_count)
            return;
        for (size_t p = a / page_values; p <= (b - 1) / page_values; ++p)
        {
            const auto pg = page(p);
            if (!pg)
                return;
            const size_t base = p * page_values;
            for (size_t i = std::max(a, base) - base, end = std::min(b, base + pg->size()) - base; i < end; ++i)
                fn((*pg)[i]);
        }
    }
    // The first i in [a, b) whose value is not below `v`, the values ascending there, `b` where none is; reads the
    // pages a binary search over them needs and copies none (a range wider than a page would be copied whole).
    size_t lower_bound(size_t a, size_t b, uint32_t v) const;
    // Every value, read whole (for a merge or a rewrite).
    std::vector<uint32_t> all() const;
    // Into memory again, its file let go.
    void unpage()
    {
        if (!m_file)
            return;
        mem = all();
        m_file.reset();
        m_at.clear();
        m_crc.clear();
        m_first.reset();
    }

    // The pages of `values` appended to `out`, and their places (from `out`'s start) and CRCs to `index`.
    static void write_pages(const std::vector<uint32_t>& values, std::string& out, std::string& index);
    // Read from `file` from now on: its pages at `base` plus the places in `index` (as write_pages wrote them).
    bool page_from(std::shared_ptr<const seg_file> file, uint32_t part, uint64_t base, size_t count,
                   std::string_view index);
    // Read whole into memory from its pages in `bytes` (a file read whole); false where they are damaged.
    bool load(std::string_view bytes, size_t count, std::string_view index);
    size_t memory() const { return mem.capacity() * 4 + m_at.capacity() * 8 + m_crc.capacity() * 4; }

private:
    std::shared_ptr<const std::vector<uint32_t>> page(size_t p) const;
    const std::vector<uint32_t>* page_lent(size_t p) const;   // see paged_array.cpp
    std::shared_ptr<const seg_file> m_file;
    uint32_t m_part{0};
    uint64_t m_base{0};
    size_t m_count{0};
    std::vector<uint64_t> m_at;   // per page its first byte from m_base, and one past the last page at the end
    std::vector<uint32_t> m_crc;
    // Per page its first value with bit 32 set once a reader has seen it (0 before), shared by copies, so a binary
    // search over the pages fetches only the one it ends in.
    std::shared_ptr<std::atomic<uint64_t>[]> m_first;
    uint64_t first_of(size_t p) const;
};

// An array a merge too large to hold writes as it builds it: its values a page at a time into a file of its own,
// each page encoded as u32_array::write_pages encodes it, so the page being filled, a write buffer and the pages'
// index are all that stays in memory; the file is gone with the object.
class u32_spill
{
public:
    u32_spill() = default;
    u32_spill(const u32_spill&) = delete;
    u32_spill& operator=(const u32_spill&) = delete;
    ~u32_spill();

    // False with `why` where the file cannot be made.
    bool open(const std::string& path, std::string& why);
    void push(uint32_t v)
    {
        m_page.push_back(v);
        ++m_count;
        if (m_page.size() == u32_array::page_values)
            flush_page();
    }
    void push(const uint32_t* p, size_t n)
    {
        for (size_t i = 0; i < n; ++i)
            push(p[i]);
    }
    size_t size() const { return m_count; }
    // The last page written and the index closed; false with `why` where a write failed.
    bool finish(std::string& why);
    // The encoded pages, `bytes()` of them, handed to `out` a chunk at a time; false where a read or `out` failed.
    template <typename F>
    bool copy_pages(F&& out) const
    {
        std::string chunk;
        for (uint64_t at = 0; at < m_bytes;)
        {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(m_bytes - at, 1 << 20));
            if (!read_chunk(at, n, chunk) || !out(std::string_view(chunk)))
                return false;
            at += n;
        }
        return true;
    }
    uint64_t bytes() const { return m_bytes; }
    // The pages' places and CRCs as write_pages writes them, whole once finish() returned.
    const std::string& index() const { return m_index; }

private:
    void flush_page();
    bool write_buffer();
    bool read_chunk(uint64_t at, size_t n, std::string& out) const;
    int m_fd{-1};
    std::string m_path;
    std::vector<uint32_t> m_page;
    std::string m_buf;
    uint64_t m_bytes{0};
    size_t m_count{0};
    std::string m_index;
    bool m_failed{false};
};

}   // namespace socketley::search
