#pragma once
// A segment's sparse indexes in Kafka's file formats: `.index`, entries of the batch offset less the segment's base and
// the batch's position, 4 bytes each, big-endian; `.timeindex`, entries of a timestamp (8 bytes) and the offset less
// base (4). The active segment keeps its entries in memory (at most index_bytes_max, past which it rolls, as Kafka's
// segment.index.bytes does); a sealed one keeps only the first entry of each 4 KiB page of its files and reads the
// page a lookup needs through its shard's index_pages, a cache of at most 16 MiB.
#include <cstdint>
#include <list>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace socketley::seglog
{

using index_entry = std::pair<uint32_t, uint32_t>;   // offset less base, position
using time_entry = std::pair<int64_t, uint32_t>;     // timestamp, offset less base

inline constexpr size_t index_entry_bytes = 8;
inline constexpr size_t time_entry_bytes = 12;
inline constexpr size_t index_page_bytes = 4096;
// Whole entries a page of each file holds: 512 of `.index`, 341 of `.timeindex` (4,092 bytes).
inline constexpr size_t index_page_entries = index_page_bytes / index_entry_bytes;
inline constexpr size_t time_page_entries = index_page_bytes / time_entry_bytes;

std::string encode_index(const std::vector<index_entry>& v);
std::string encode_tindex(const std::vector<time_entry>& v);

// The pages of sealed segments' index files, least recently used let go first past `budget` bytes. One a shard,
// so nothing is shared between threads. A page is keyed by the segment's file key (a number given when its index
// went to file, never used again, so a file written anew never answers from an old one's page) and its number.
class index_pages
{
public:
    explicit index_pages(size_t budget = 16u << 20) : m_budget(budget) {}

    // Page `n` of `path`, of which `bytes` are whole entries; nullptr when the file cannot be read.
    const std::string* page(uint64_t key, bool time, const std::string& path, uint64_t n);
    uint64_t hits() const { return m_hits; }
    uint64_t misses() const { return m_misses; }
    size_t bytes() const { return m_bytes; }

    static uint64_t next_key();

private:
    struct slot
    {
        uint64_t id;
        std::string data;
    };
    size_t m_budget;
    size_t m_bytes{0};
    uint64_t m_hits{0}, m_misses{0};
    std::list<slot> m_lru;   // most recent first
    std::unordered_map<uint64_t, std::list<slot>::iterator> m_by_id;
};

// A segment's index, in memory or on file.
struct segment_index
{
    std::vector<index_entry> index;
    std::vector<time_entry> tindex;
    // On file: the entries were dropped, and these say what the files hold.
    bool on_file{false};
    uint64_t key{0};
    uint32_t index_n{0}, tindex_n{0};
    std::vector<index_entry> index_firsts;   // the first entry of each page of .index
    std::vector<time_entry> tindex_firsts;   // and of .timeindex
    time_entry tindex_last{-1, 0};

    size_t memory_bytes() const { return index.size() * index_entry_bytes + tindex.size() * time_entry_bytes; }
    bool has_time() const { return on_file ? tindex_n > 0 : !tindex.empty(); }
    time_entry last_time() const { return on_file ? tindex_last : (tindex.empty() ? time_entry{-1, 0} : tindex.back()); }

    // The entries dropped for the files at `index_path` and `tindex_path`, which hold them.
    void to_file();
    // The position of the last entry whose offset less base is at most `rel`, 0 when none.
    uint64_t position_for(uint32_t rel, index_pages& pages, const std::string& index_path) const;
    // The offset less base of the last time entry before `ts`, false when none.
    bool before_time(int64_t ts, index_pages& pages, const std::string& tindex_path, uint32_t& rel) const;
};

}   // namespace socketley::seglog
