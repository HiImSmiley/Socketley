#pragma once
// A segment: an immutable piece of an index, made from one batch of documents or from merging segments. It holds the
// documents as written, their words with the field and position of every occurrence, and their field values for
// filters, facets and sorting. A document is known by its ordinal, the number Meilisearch would give it: the lowest
// free one when it is first written, kept when it is replaced. Within a segment documents stand in ordinal order.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "bitmap.h"
#include "text.h"
#include "../json/json_doc.h"

namespace socketley::search
{

using ordinal = uint32_t;
using json::jvalue;

// The field names of an index, each given a number the first time a document has it.
class field_map
{
public:
    uint16_t id(std::string_view name);
    int find(std::string_view name) const;
    const std::string& name(uint16_t id) const { return m_names[id]; }
    size_t size() const { return m_names.size(); }
    const std::vector<std::string>& names() const { return m_names; }

private:
    std::vector<std::string> m_names;
    std::unordered_map<std::string, uint16_t> m_ids;
};

// A document's primary key as Meilisearch compares them: an integer and its string form are one key.
std::string key_text(const jvalue& v);
// Whether a primary key value is one Meilisearch takes: an integer, or 1 to 511 bytes of [A-Za-z0-9_-].
bool key_valid(const jvalue& v);
// The value of a dotted path (`a.b`) in `doc`, or null.
const jvalue* value_at(const jvalue& doc, std::string_view path);
// A number as Meilisearch's JSON writes it (serde_json's Display): an integer as written, else the shortest f64.
std::string number_text(std::string_view json_number);
// A document as compact JSON.
void write_json(std::string& out, const jvalue& v);
// A facet string normalized as Meilisearch compares filter and facet values: trimmed, decomposed, lower case.
std::string facet_norm(std::string_view s);

// One position of a word: its field in the top 16 bits, its position in the field below.
inline uint32_t make_pos(uint16_t fid, uint32_t pos) { return uint32_t{fid} << 16 | pos; }
inline uint16_t pos_fid(uint32_t p) { return static_cast<uint16_t>(p >> 16); }
inline uint32_t pos_at(uint32_t p) { return p & 0xffff; }

struct segment
{
    // Documents, ascending by ordinal; a local number is an index into these.
    std::vector<ordinal> ordinals;
    std::vector<std::string> keys;    // primary key text
    std::vector<std::string> docs;    // compact JSON
    // Ordinals this segment deletes in the segments before it (documents deleted, not replaced).
    std::vector<ordinal> tombstones;
    // Words in byte order, each with the documents holding it and the positions in each.
    std::vector<std::string> words;
    std::vector<uint32_t> word_post;   // per word: first entry in post_doc; one more at the end
    std::vector<ordinal> post_doc;     // per entry: the document's ordinal
    std::vector<uint32_t> post_pos;    // per entry: first position in positions; one more at the end
    std::vector<uint32_t> positions;   // make_pos(), ascending per entry
    // Per document, its fields with how many words each has (for exactness), as (fid, count) pairs.
    std::vector<uint32_t> doc_fields;  // per local doc: first pair; one more at the end
    std::vector<uint32_t> field_words; // fid << 16 | min(count, 0xffff)
    // Field values: per field, strings by normalized value and numbers by value, each with its documents.
    struct facet
    {
        std::vector<std::string> strings;     // normalized, ascending
        std::vector<std::string> originals;   // as written by the lowest ordinal holding it
        std::vector<bitmap> string_docs;
        std::vector<double> numbers;          // ascending, distinct
        std::vector<bitmap> number_docs;
        bitmap exists, nulls, empties;
    };
    std::unordered_map<uint16_t, facet> facets;
    // Documents with a _geo point.
    std::vector<ordinal> geo_doc;
    std::vector<double> geo_lat, geo_lng;
    // Each field a document has, flattened (`a.b`), for fieldDistribution.
    std::unordered_map<uint16_t, uint32_t> field_docs;

    // Primary key -> local number, made by index_keys() once the segment is whole; not written to disk.
    std::unordered_map<std::string, uint32_t> key_local;
    // Per word, the code points it shares with the word before it (at most 255), and per 64 words the least of
    // those: what a walk of the words needs to skip every word under a start in a few byte reads.  Made with key_local.
    std::vector<uint8_t> word_lcp, lcp_block_min;
    // For each start of 1 to 4 bytes that 100 words or more begin with (the word equal to it aside), as Meilisearch
    // keeps a prefix database: its documents, ascending, and per document the least position in each field any of
    // those words stands at, as make_pos().  Made with key_local; a short prefix's documents and its attribute and
    // word-position ranks read it instead of every position of every word under it.
    struct prefix_summary
    {
        std::vector<ordinal> docs;
        std::vector<uint32_t> off;      // per document its first in `least`, and one past the last at the end
        std::vector<uint32_t> least;
    };
    std::unordered_map<std::string, prefix_summary> prefixes;
    void index_keys();

    size_t size() const { return ordinals.size(); }
    // The local number of an ordinal, or -1.
    int64_t local(ordinal o) const;
    // The range of entries of word `w` in post_doc.
    size_t first_word_at_or_after(std::string_view w) const;
    size_t memory() const;
    bitmap all() const { return bitmap::from_sorted(ordinals); }

    // On-disk form, and back; false for bytes that are not a whole segment.
    void write(std::string& out) const;
    static bool read(std::string_view in, segment& out);
};

// The documents of one batch, each with its ordinal, made into a segment. `fields` is the index's map, added to.
struct staged_doc
{
    ordinal o{0};
    std::string key;
    jvalue doc;
};
std::shared_ptr<segment> build_segment(std::vector<staged_doc>& docs, std::vector<ordinal> tombstones,
                                       field_map& fields, const text_cutter& cutter);
// Several segments made into one, in order, the documents in `drop` and those each later one deletes left out.
std::shared_ptr<segment> merge_segments(const std::vector<std::shared_ptr<const segment>>& parts,
                                        const std::vector<bitmap>& deleted, bool keep_tombstones);

}   // namespace socketley::search
