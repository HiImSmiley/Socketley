#pragma once
// A segment: an immutable piece of an index, made from one batch of documents or from merging segments. It holds the
// documents as written, their words with the field and position of every occurrence, and their field values for
// filters, facets and sorting. A document is known by its ordinal, the number Meilisearch would give it: the lowest
// free one when it is first written, kept when it is replaced. Within a segment documents stand in ordinal order.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "bitmap.h"
#include "doc_store.h"
#include "hnsw.h"
#include "paged_array.h"
#include "text.h"
#include "../json/json_doc.h"

namespace socketley
{
class parallel_batch;
}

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
// A facet value is kept to its first facet_bytes (cut at a character's start), as Elasticsearch's dynamic keyword
// ignores a longer one and Meilisearch's filter finds none such: a text kept whole as every document's facet value made
// the merge of a large index hold its texts twice over (W1b, 13.8 GB).
constexpr size_t facet_bytes = 256;
std::string_view facet_cut(std::string_view s, size_t bytes);
std::string facet_norm(std::string_view s);

// One position of a word: its field in the top 16 bits, its position in the field below.
inline uint32_t make_pos(uint16_t fid, uint32_t pos) { return uint32_t{fid} << 16 | pos; }
inline uint16_t pos_fid(uint32_t p) { return static_cast<uint16_t>(p >> 16); }
inline uint32_t pos_at(uint32_t p) { return p & 0xffff; }

// A trigram of bytes with ASCII letters of either case alike, as a substring search folds them, in 24 bits.
inline uint32_t gram_key(unsigned char a, unsigned char b, unsigned char c)
{
    const auto low = [](unsigned char x) -> uint32_t { return x >= 'A' && x <= 'Z' ? x + 32u : x; };
    return low(a) << 16 | low(b) << 8 | low(c);
}
// The distinct trigrams of `s`, ascending, appended to `out`.
void grams_of(std::string_view s, std::vector<uint32_t>& out);
// A byte a run (a longest stretch of them) is made of: an ASCII letter or digit, or any byte from 0x80.
inline bool run_byte(unsigned char c)
{
    return c >= 0x80 || (c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z');
}

class doc_template;
// An embedder as segments see it, its name and dimensions (0: as its first vector has them), one that computes vectors
// tagging each with embed_tag() of its fingerprint and the document's text, so a document rendering otherwise gets
// anew.
struct embedder_role
{
    std::string name;
    uint32_t dims{0};
    std::string fingerprint;
    std::shared_ptr<const doc_template> tmpl;
    size_t max_bytes{0};
    std::vector<std::string> searchable;
    // A document field the vectors stand in (an Elasticsearch dense_vector), `_vectors.<name>` where empty; such a
    // field is no words nor facets.
    std::string field;
    // What the graph walks over in memory, and f16 instead of f32 in the file.
    vec_quant quant{vec_quant::int8};
    bool half{false};
    bool operator==(const embedder_role& o) const
    {
        return name == o.name && dims == o.dims && fingerprint == o.fingerprint && searchable == o.searchable &&
               field == o.field && quant == o.quant && half == o.half;
    }
};

// What an index's owner has its fields used for -- cut into words, kept as facet values, given trigram postings for
// substring searches, run postings for exact ones -- an unset list every field for words and facets and none else.
struct field_roles
{
    std::optional<std::vector<std::string>> words, facets;
    std::vector<std::string> grams, runs;
    // A language: each word is also indexed by its stem, as "\x01" + the stem, at the word's position.
    std::string stem;
    // Compounds also indexed by their parts, at the compound's position; the parts limited to a dictionary file's
    // words where one is named.
    bool decompound{false};
    std::string decompound_dict;
    // An Elasticsearch decompounder's word list: the only parts, each one even where the index holds it nowhere alone.
    std::vector<std::string> decompound_words;
    // Its bounds (min_subword_size, max_subword_size, min_word_size, only_longest_match).
    uint32_t decompound_min_sub{2}, decompound_max_sub{15}, decompound_min_word{5};
    bool decompound_longest{false};
    // Each word's leading grams (edge) or all its grams of these code point lengths indexed beside it, at its
    // position (an Elasticsearch edge_ngram or ngram filter); none where the bound is 0.
    uint32_t edge_min{0}, edge_max{0}, gram_min{0}, gram_max{0};
    // The embedders whose vectors documents carry in `_vectors`.
    std::vector<embedder_role> embedders;
    // Fields (attribute patterns, `*` for all) whose ISO 8601 strings are also numbers, their milliseconds since
    // 1970: an Elasticsearch index's date fields, for ranges, sorting and histograms.
    std::vector<std::string> dates;
    // The field a document's point is in (an Elasticsearch geo_point: {lat, lon}, [lon, lat], "lat,lon" or
    // "POINT (lon lat)"); `_geo` with lat and lng where empty.
    std::string geo_field;
    // Off: a word keeps one position per document and field, the first, which says where it is and not how often.
    bool positions{true};
    // A document whose stored form would pass this many bytes (0 for no bound) indexed whole but stored as
    // {"_cut":true}, so an owner that sets it replaces its documents whole and keeps its text rules.
    size_t doc_limit{0};
    // The fields a document is stored with (top-level names, `*` for all, unset every one) and `unstored` those left
    // out, indexed all the same but not shown, kept by a merging update or cut again (a change of their text rules
    // refused).
    std::optional<std::vector<std::string>> stored;
    std::vector<std::string> unstored;
    // x-socketley-live: fields whose values a source changes often (online/offline), each kept as a bitmap per value
    // that a change flips a bit of, beside the documents and without a new view (live_state in index.h).
    std::vector<std::string> live;
    bool stores_all() const { return (!stored || std::find(stored->begin(), stored->end(), "*") != stored->end()) && unstored.empty(); }
};

struct segment
{
    // Per embedder, its documents' vectors in a graph, ids the documents' ordinals; kept in `seg-N.v` beside it.
    std::vector<std::pair<std::string, std::shared_ptr<const hnsw>>> vectors;
    const hnsw* vectors_of(std::string_view embedder) const
    {
        for (const auto& [name, g] : vectors)
            if (name == embedder)
                return g.get();
        return nullptr;
    }
    void write_vectors(std::string& out) const;
    // `file`, where given, is the file `in` was read from whole: a graph that walks over codes then reads its f32
    // vectors from there.
    static bool read_vectors(std::string_view in, segment& out, std::shared_ptr<const seg_file> file = {});
    // The graphs of `path` (the segment's `.v` file), paged from it; true with none where there is no such file.
    bool open_vectors(const std::string& path, std::string& why);
    std::vector<ordinal> ordinals;
    std::vector<std::string> keys;    // primary key text
    std::vector<std::string> docs;    // compact JSON, where the segment holds them in memory
    // Where they stand in their file instead, once written beside the segment, and that file open (null until the index
    // that read the segment opens it); `docs` is empty then.
    doc_table doc_index;
    std::shared_ptr<const doc_file> stored;
    // The text of local document `l`, from memory or from its file.
    doc_text doc(size_t l) const
    {
        if (stored)
            return stored->get(static_cast<uint32_t>(l));
        return l < docs.size() ? doc_text{nullptr, docs[l]} : doc_text{};
    }
    // Ordinals this segment deletes in the segments before it (documents deleted, not replaced).
    std::vector<ordinal> tombstones;
    // Words in byte order, each with the documents holding it and the positions in each.
    std::vector<std::string> words;
    std::vector<uint32_t> word_post;   // per word: first entry in post_doc; one more at the end
    // The postings and the field lengths: in memory while built, read in pages through the block cache once the
    // segment is on disk (8.3.4); a reader takes them through posting_of() and fields_of().
    u32_array post_doc;                // per entry: the document's ordinal
    u32_array post_pos;                // per entry: first position in positions; one more at the end
    u32_array positions;               // make_pos(), ascending per entry
    // Per document, its fields with how many words each has (for exactness), as (fid, count) pairs.
    u32_array doc_fields;              // per local doc: first pair; one more at the end
    u32_array field_words;             // fid << 16 | min(count, 0xffff)
    // A word's entries, each entry's bounds in `pos` (one more than there are entries, from bounds.front()) and the
    // positions themselves.
    struct posting
    {
        u32_view docs, bounds, pos;
        uint32_t base() const { return bounds.empty() ? 0 : bounds.front(); }
        // Entry k's positions.
        const uint32_t* pos_begin(size_t k) const { return pos.data() + (bounds[k] - base()); }
        const uint32_t* pos_end(size_t k) const { return pos.data() + (bounds[k + 1] - base()); }
    };
    posting posting_of(size_t word) const;
    // What a top-k search (block-max WAND) reads ahead of the postings, none in a segment written before them: per
    // word the most positions an entry of each block of 128 has, and its documents per field as (fid, documents) pairs.
    static constexpr size_t stat_block = 128;
    u32_array post_bmax;     // per word, a value per block
    u32_array word_fdf;      // fid, documents, fid, documents, ...
    u32_array word_fdf_at;   // per word its first value in word_fdf; one more at the end
    std::vector<uint32_t> bmax_at;   // resident: per word its first block in post_bmax; one more at the end
    bool has_term_stats() const { return !bmax_at.empty() && word_fdf_at.size() == words.size() + 1; }
    // The three made from the postings in memory, as a segment is built or merged.
    void make_term_stats();
    // bmax_at from word_post; false (and every one let go) where the stats do not fit the words.
    bool index_term_stats();
    // Local document `l`'s (fid << 16 | count) pairs.
    u32_view fields_of(size_t l) const;
    // The file the paged parts are read from; null for a segment held in memory.
    std::shared_ptr<const seg_file> file;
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
    struct geo_set
    {
        std::vector<ordinal> geo_doc;
        std::vector<double> geo_lat, geo_lng;
    };
    geo_set geo;
    // Each field a document has, flattened (`a.b`), for fieldDistribution.
    std::unordered_map<uint16_t, uint32_t> field_docs;
    // Trigram postings of the fields given grams: the trigrams ascending, per trigram its first entry in gram_docs
    // (one more at the end), and the documents holding it, ascending per trigram.
    struct gram_set
    {
        std::vector<uint32_t> gram_keys, gram_off, gram_docs;
        // The documents of trigram `g`, as a range of gram_docs; empty where none holds it.
        std::pair<const ordinal*, const ordinal*> gram_range(uint32_t g) const;
    };
    gram_set gs;
    // Run postings of the fields given runs, where has_runs, which answer a substring of run bytes without the text:
    // every run, folded, after its field id in two bytes (big-endian), ascending, with its documents (run_off into
    // run_docs), and per trigram the runs holding it.
    struct run_set
    {
        std::vector<std::string> runs;
        std::vector<uint32_t> run_off, run_docs;
        std::vector<uint32_t> run_gram_keys, run_gram_off, run_gram_runs;
        // The trigrams of the runs, made from them; not written to disk.
        void index_runs();
    };
    bool has_runs{false};
    run_set rs;
    // Documents a field of which had words past the last position a field holds, so its words are not all here; known
    // where has_runs.
    std::vector<ordinal> cut;
    // A part of a segment on disk (its facets, a field each, geo points, trigram and run postings) read whole when
    // first needed and kept in the block cache, a reader holding the ref while it reads.
    template <class T>
    struct part_ref
    {
        const T* p{nullptr};
        std::shared_ptr<const void> hold;
        const T& operator*() const { return *p; }
        const T* operator->() const { return p; }
        explicit operator bool() const { return p != nullptr; }
    };
    struct lazy_part
    {
        uint64_t at{0}, len{0};
        uint32_t crc{0};
        uint32_t kind{0};
    };
    std::unordered_map<std::string, lazy_part> lazy;
    std::vector<uint16_t> lazy_facets;
    part_ref<gram_set> grams() const;
    part_ref<run_set> run_postings() const;
    part_ref<geo_set> geo_points() const;
    part_ref<facet> facet_of(uint16_t fid) const;
    std::vector<uint16_t> facet_fids() const;

    // Primary key -> local number, made by index_keys() once the segment is whole; not written to disk.
    std::unordered_map<std::string, uint32_t> key_local;
    // Per word the code points it shares with the word before (at most 255), and per 64 words the least of those, made
    // with key_local, so a walk of the words skips every word under a start in a few byte reads.
    std::vector<uint8_t> word_lcp, lcp_block_min;
    // For each start of 1 to 4 bytes that 100 words or more begin with, as Meilisearch keeps a prefix database, its
    // documents and per document the least position in each field of any of them (make_pos()), read for a short prefix.
    struct prefix_summary
    {
        std::vector<ordinal> docs;
        std::vector<uint32_t> off;      // per document its first in `least`, and one past the last at the end
        std::vector<uint32_t> least;
    };
    // Made the first time a search asks for a start and kept for the next, so a segment no search reads by prefix (an
    // owner's index with prefix search off) holds none; null for a start that has fewer than 100 words under it.
    const prefix_summary* prefix_of(std::string_view start) const;
    // Every start of one letter with 100 words or more under it made now, as a segment is flushed or merged.
    void warm_prefixes() const;
    struct prefix_cache
    {
        std::mutex mu;
        std::unordered_map<std::string, std::unique_ptr<prefix_summary>> made;
        // What a search makes of a start and keeps with the segment (the ranks of its documents by field and place,
        // search.cpp), by a key of its own.
        std::unordered_map<std::string, std::shared_ptr<const void>> derived;
        // The derived entries in the order they were kept, and their bytes: the oldest let go past a bound.
        std::deque<std::pair<std::string, size_t>> derived_order;
        size_t derived_bytes{0};
        size_t bytes{0};
        // Every segment's derived bytes together, the bound being over all of them; given back as a segment goes.
        static inline std::atomic<size_t> all_derived{0};
        ~prefix_cache() { all_derived.fetch_sub(derived_bytes, std::memory_order_relaxed); }
    };
    std::shared_ptr<prefix_cache> prefixes{std::make_shared<prefix_cache>()};
    std::unique_ptr<prefix_summary> make_prefix_summary(std::string_view start) const;
    void index_keys();

    size_t size() const { return ordinals.size(); }
    // The local number of an ordinal, or -1.
    int64_t local(ordinal o) const;
    // The range of entries of word `w` in post_doc.
    size_t first_word_at_or_after(std::string_view w) const;
    size_t memory() const;
    bitmap all() const { return bitmap::from_sorted(ordinals); }

    // Where a merge too large to hold wrote the postings as it built them (post_doc, post_pos and positions empty
    // then): write() copies their pages from there and page_out() lets them go.
    struct spilled
    {
        u32_spill post_doc, post_pos, positions;
    };
    std::shared_ptr<spilled> spill;
    // On-disk form (v3: parts 4 KiB apart, a TOC with a CRC32C each, the file's CRC32C last), and back whole into
    // memory; false for bytes that are not a whole segment.
    void write(std::string& out) const;
    // The same bytes handed to `out` part by part, never all held at once; false where `out` or a spilled read failed.
    bool write_to(const std::function<bool(std::string_view)>& out) const;
    static bool read(std::string_view in, segment& out);
    // A segment file opened: a v3 one with its postings and field lengths paged, an older one read whole.
    static std::shared_ptr<segment> open_file(const std::string& path, std::string& why);
    // Its postings and field lengths read from the file it was just written to from now on, their memory let go.
    bool page_out(const std::string& path, std::string& why);
    // A copy with every paged part in memory, for a merge; without `postings` the postings stay paged, read a page at
    // a time by a merge too large to hold.
    std::shared_ptr<const segment> materialized(bool postings = true) const;
    // The body of v1/v2, the `meta` part of v3 (the paged arrays in it only with `arrays`, the facets, geo points,
    // trigram and run postings only with `groups`), and back; `counts` are the
    // paged arrays' lengths where they stand in parts of their own.
    void write_body(std::string& out, bool outside, bool arrays, bool groups = true) const;
    static bool parse_body(std::string_view body, bool outside, segment& out, const size_t* counts);
    // The paged arrays' bounds one against another.
    bool check_arrays() const;
    // Whether a segment file's or its vectors file's bytes hold the checksum they were written with.
    static bool check_file(std::string_view in);
};

// The documents of one batch, each with its ordinal, made into a segment, `fields` the index's map, added to.
struct staged_doc
{
    ordinal o{0};
    std::string key;
    jvalue doc;
};
// `vocabulary` gives how many documents of the index already hold a word, for decompounding; with `lanes` the documents
// are cut on its threads a run each, the segment the same as one made on the caller alone.
std::shared_ptr<segment> build_segment(std::vector<staged_doc>& docs, std::vector<ordinal> tombstones,
                                       field_map& fields, const text_cutter& cutter,
                                       const field_roles* roles = nullptr,
                                       const std::function<uint64_t(std::string_view)>& vocabulary = {},
                                       std::string_view primary_key = {}, socketley::parallel_batch* lanes = nullptr);
// Several segments made into one, in order, the documents in `drop` and those each later one deletes left out; their
// text written to `sink` where given, else held in the segment.  With `spill` (a path to put files beside, every
// part on disk) the parts' postings are read a page at a time and the merged ones written to spill files as they are
// made, segment::spill, so the merge holds no segment's postings whole; null where a spill file cannot be written.
std::shared_ptr<segment> merge_segments(const std::vector<std::shared_ptr<const segment>>& parts,
                                        const std::vector<bitmap>& deleted, bool keep_tombstones,
                                        doc_writer* sink = nullptr, const std::string& spill = {});

}   // namespace socketley::search
