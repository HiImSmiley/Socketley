#pragma once
// The pages of a database's file (plan sqldb_P61 8.3, 8.3a): 8 KiB, a 32-byte head with CRC32C, then a slot array
// growing up and cells growing down.  A leaf's cell is a key, the commit_ts of the row's commit and the row (its first
// bytes and an overflow chain past `inline_max`); an inner page's cell a key and the child holding keys from it, its
// leftmost child in the head.  Pages are published once and never changed after (8.3a): a change builds a new page
// from an old one, so the builder works on a frame of its own and seal() fixes the CRC before the page is published.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace socketley::sql::db
{

inline constexpr size_t page_size = 8192;
inline constexpr size_t page_head = 32;
// The longest key a tree takes, and the bytes of a row kept in its leaf; the rest goes to overflow pages.
inline constexpr size_t max_key = 1024;
inline constexpr size_t inline_max = 2048;
using page_no = uint32_t;

enum class page_kind : uint8_t { free = 0, leaf = 1, inner = 2, overflow = 3, meta = 4 };

// A leaf cell's row: the bytes in the leaf, and where the rest is when there is more.
struct leaf_row
{
    std::string_view inline_bytes;
    uint64_t commit_ts{0};
    uint32_t total{0};          // the row's whole length
    page_no overflow{0};        // the first overflow page, 0 when the row is all inline
    bool packed{false};         // the bytes are pack_row's, not the row's
};

// A row past inline_max as a leaf keeps it when LZ4 makes it an eighth shorter: its length (4 bytes, little-endian)
// and the LZ4 block; false, `out` untouched, to keep the row as it is.
bool pack_row(std::string_view row, std::string& out);
// A packed row opened into `out`; false for bytes that are not one.
bool unpack_row(std::string_view stored, std::string& out);

// A read-only look at one page's bytes; the accessors trust check() to have passed.
class page_view
{
public:
    explicit page_view(const char* p) : m_p(p) {}
    const char* bytes() const { return m_p; }

    page_kind kind() const { return static_cast<page_kind>(static_cast<uint8_t>(m_p[4])); }
    uint8_t level() const { return static_cast<uint8_t>(m_p[5]); }
    uint16_t cells() const { return u16(6); }
    page_no number() const { return u32(8); }
    page_no link() const { return u32(12); }   // an inner page's leftmost child, an overflow page's next
    uint64_t lsn() const { return u64(16); }
    uint16_t cell_start() const { return u16(24); }
    uint16_t fragmented() const { return u16(26); }
    uint16_t used() const { return u16(28); }  // an overflow page's data bytes
    std::string_view overflow_data() const { return {m_p + page_head, used()}; }

    std::string_view key(uint16_t i) const;
    leaf_row row(uint16_t i) const;            // leaves
    // A leaf's cell whose row is all inline and not packed, its key and row; false for any other.
    bool plain_cell(uint16_t i, std::string_view& key, std::string_view& row) const;
    page_no child(uint16_t i) const;           // inner pages
    // The first cell whose key is >= `k` (cells() when none); `exact` says whether it is equal.
    uint16_t lower_bound(std::string_view k, bool& exact) const;
    // An inner page's child for `k`: the leftmost below the first key, else the last cell whose key is <= `k`.
    page_no child_for(std::string_view k) const;
    // Bytes free for a new cell and its slot, counting what compaction would win back.
    size_t free_bytes() const;

    // The CRC over everything after it matches, and every slot, cell and length is inside the page; false with
    // `why`.  A page that fails is never read further (fuzz_sqldb_page_ops holds it to that).
    bool check(std::string& why) const;

private:
    uint16_t u16(size_t at) const;
    uint32_t u32(size_t at) const;
    uint64_t u64(size_t at) const;
    uint16_t slot(uint16_t i) const { return u16(page_head + 2 * size_t(i)); }
    const char* m_p;
};

// A leaf cell's head (key length, row length, flags, commit_ts) and the flags of a row not all inline and unpacked.
inline constexpr size_t leaf_cell_head = 2 + 2 + 1 + 6;
inline constexpr uint8_t leaf_not_plain = 1 | 2;

// Leaf cell `i` of a checked page read in place, for a scan's inner loop: false when its row is not all inline and
// unpacked (plain_cell's test).
[[gnu::always_inline]] inline bool leaf_cell_plain(const char* page, uint16_t i, const char*& key, uint16_t& klen,
                                                   const char*& row, uint16_t& rlen)
{
    uint16_t s;
    std::memcpy(&s, page + page_head + 2 * size_t(i), 2);
    const char* c = page + s;
    if (static_cast<uint8_t>(c[4]) & leaf_not_plain)
        return false;
    std::memcpy(&klen, c, 2);
    std::memcpy(&rlen, c + 2, 2);
    key = c + leaf_cell_head;
    row = key + klen;
    return true;
}

// Builds a page in a frame the builder owns until seal().
class page_builder
{
public:
    explicit page_builder(char* frame) : m_p(frame) {}
    page_view view() const { return page_view(m_p); }

    void init(page_kind kind, page_no number, uint8_t level = 0);
    // A copy of `from` at number `number`, compacted, to change.
    void copy(const page_view& from, page_no number);
    // A copy of `from` at number `number` byte for byte, its free space as fragmented as it was, to change in place.
    void clone(const page_view& from, page_no number);
    // An inner page's child at `pos`, -1 the leftmost.
    void set_child(int pos, page_no child);
    void set_link(page_no p);
    // The page's number in its header, for a page built outside its frame.
    void set_number(page_no p);

    // The bytes a cell takes: a leaf's with `inline_len` bytes of row (plus the overflow pointer when `overflow`),
    // an inner page's.
    static size_t leaf_cell_size(size_t key_len, size_t inline_len, bool overflow);
    static size_t inner_cell_size(size_t key_len);
    // Insert at slot `pos`; false when the page has no room even compacted (the caller splits).
    bool insert_leaf(uint16_t pos, std::string_view key, const leaf_row& row);
    bool insert_inner(uint16_t pos, std::string_view key, page_no child);
    void remove(uint16_t pos);
    // The overflow page's bytes (at most page_size - page_head).
    void set_overflow(std::string_view data);

    // Packs the cells to the page's end, so the free bytes are one run.
    void compact();
    // The page's LSN and CRC; after this the page may be published and is never changed again.
    void seal(uint64_t lsn);

private:
    void put16(size_t at, uint16_t v);
    void put32(size_t at, uint32_t v);
    void put64(size_t at, uint64_t v);
    uint16_t take_space(size_t n);
    void insert_slot(uint16_t pos, uint16_t off);
    char* m_p;
};

inline constexpr size_t overflow_capacity = page_size - page_head;

}   // namespace socketley::sql::db
