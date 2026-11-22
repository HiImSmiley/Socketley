#pragma once
// The text of a segment's documents in a file beside it, `seg-N.d`: the documents one after another in blocks of about
// 16 KiB, each LZ4-compressed with its CRC-32C, and in the segment a table of where each block and each document is.
// They are read through one cache of opened blocks per process, bounded in bytes, so an index on disk holds in memory
// its tables and the blocks in use rather than every document it has.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

// A document's text, and the block it stands in, held as long as this is.
struct doc_text
{
    std::shared_ptr<const std::string> hold;
    std::string_view text;
    operator std::string_view() const { return text; }
};

// Where a segment's documents stand in their file.
struct doc_table
{
    std::vector<uint64_t> block_at;    // per block, its offset in the file; one more at the end, the file's size
    std::vector<uint32_t> block_raw;   // per block, its bytes opened
    std::vector<uint32_t> block_crc;   // per block, the CRC-32C of its bytes as written
    std::vector<uint32_t> doc_block;   // per document of the segment, in its order: its block,
    std::vector<uint32_t> doc_start;   // where it starts in the block opened,
    std::vector<uint32_t> doc_len;     // and its length
    bool empty() const { return block_at.empty(); }
    size_t memory() const;
};

// Documents made into blocks as they come, each block given to `put` as it is done.
class doc_writer
{
public:
    explicit doc_writer(std::function<bool(std::string_view)> put) : m_put(std::move(put)) {}
    // False where `put` failed.
    bool add(std::string_view doc);
    // The last block written; false where `put` failed.
    bool finish();
    doc_table take() { return std::move(m_table); }

private:
    bool flush();
    std::function<bool(std::string_view)> m_put;
    std::string m_raw, m_packed;
    uint64_t m_at{0};
    doc_table m_table;
    bool m_ok{true};
};

// A segment's document file, open for reading.
class doc_file
{
public:
    // Null with `why` where the file cannot be opened or is not as long as the table says.
    static std::shared_ptr<const doc_file> open(const std::string& path, doc_table table, std::string& why);
    ~doc_file();
    doc_file(const doc_file&) = delete;
    doc_file& operator=(const doc_file&) = delete;

    // The text of document `i`; empty where its block cannot be read or does not match its CRC.
    doc_text get(uint32_t i) const;
    size_t size() const { return m_table.doc_block.size(); }
    size_t memory() const { return sizeof(*this) + m_table.memory(); }

private:
    doc_file() = default;
    std::shared_ptr<const std::string> block(uint32_t b) const;
    int m_fd{-1};
    uint64_t m_id{0};
    doc_table m_table;
};

// The bound of the cache of opened blocks every document file reads through, in bytes, and what it holds now.
void set_doc_cache_bytes(size_t bytes);
size_t doc_cache_held();
// Since the process started: blocks found in the cache and read from their file, and the bytes those reads took.
struct doc_cache_figures
{
    uint64_t hits{0}, misses{0}, read_bytes{0};
};
doc_cache_figures doc_cache_counts();

}   // namespace socketley::search
