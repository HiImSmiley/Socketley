#pragma once
// A term's postings as an inverted index keeps them on disk: the documents holding it in blocks of 128, each block's
// document gaps and frequencies bit-packed at the width its largest needs, each document's word positions as gaps,
// and a skip table naming every block's last document, where its bytes start and its largest frequency (block-max,
// which a top-k search skips a block by).  Read in place: a cursor decodes one block at a time and jumps by the table.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

class postings_writer
{
public:
    static constexpr size_t block = 128;
    // Documents in ascending order, each with its positions ascending (as many as its frequency).
    void add(uint32_t doc, const std::vector<uint32_t>& positions);
    std::string finish();

private:
    void flush();
    std::vector<uint32_t> m_docs, m_freqs;
    std::string m_blocks, m_positions, m_skips;
    uint32_t m_count{0}, m_last{0}, m_block_count{0}, m_pos_mark{0};
    bool m_any{false};
};

// What a top-k search (bm25_top) walks: a term's documents ascending, each one's frequency, and bounds of it per block
// and over the whole list.
class bm25_cursor
{
public:
    static constexpr uint32_t end = UINT32_MAX;
    virtual ~bm25_cursor() = default;
    virtual uint32_t doc() const = 0;
    virtual uint32_t next() = 0;
    virtual uint32_t advance(uint32_t target) = 0;
    virtual uint32_t freq() const = 0;
    virtual uint32_t block_max() const = 0;
    virtual uint32_t max_freq() const = 0;
};

class postings_cursor : public bm25_cursor
{
public:
    static constexpr uint32_t end = UINT32_MAX;
    // Over `bytes`, which must outlive it; false where they are not a postings list.
    bool open(std::string_view bytes);
    uint32_t size() const { return m_count; }
    // The current document, `end` past the last; next() and advance() return the one they reach.
    uint32_t doc() const override { return m_doc; }
    uint32_t next() override;
    // The first document at or after `target`, the skip table jumping whole blocks.
    uint32_t advance(uint32_t target) override;
    uint32_t freq() const override;
    // The current document's positions.
    std::vector<uint32_t> positions() const;
    // The largest frequency of the block the current document is in, and of the whole list.
    uint32_t block_max() const override;
    uint32_t max_freq() const override;

private:
    bool load(uint32_t b);
    std::string_view m_b;
    uint32_t m_count{0}, m_blocks{0};
    size_t m_skip_at{0}, m_data_at{0}, m_pos_at{0};
    uint32_t m_block{UINT32_MAX};
    uint32_t m_in_block{0}, m_block_n{0};
    uint32_t m_docs[128]{}, m_freqs[128]{};
    uint32_t m_doc{end};
    size_t m_block_pos{0};   // where the block's positions start in the positions section
};

// The documents both lists hold, by leapfrogging with advance().
std::vector<uint32_t> intersect(postings_cursor& a, postings_cursor& b);

}   // namespace socketley::search
