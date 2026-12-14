#pragma once
// An index: settings, the field names its documents use, and the segments that hold them, each batch of writes one
// more segment, the smallest merged as they pile up. A search reads a view, the index as it was at one moment, which
// nothing changes after; a write makes the next one. Writing a batch has three steps so the work that blocks can run
// off the loop: stage() decides what changes (on the loop), build() makes the segment and writes it and the manifest
// to disk (anywhere), publish() makes it what new views see (on the loop, after build).
#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "bitmap.h"
#include "filter.h"
#include "segment.h"
#include "text.h"

namespace socketley::search
{

// What a filterable attribute pattern allows (Meilisearch's granular form; a plain name allows all of it).
struct filterable_rule
{
    std::string pattern;
    bool facet_search{true};
    bool equality{true};
    bool comparison{false};
};

struct index_settings
{
    std::vector<std::string> searchable{"*"};
    std::vector<std::string> displayed{"*"};
    std::vector<filterable_rule> filterable;
    std::vector<std::string> sortable;
    std::vector<std::string> ranking_rules{"words", "typo", "proximity", "attributeRank", "sort", "wordPosition",
                                           "exactness"};
    std::vector<std::string> stop_words;
    std::vector<std::string> separator_tokens, non_separator_tokens, dictionary;
    std::map<std::string, std::vector<std::string>> synonyms;
    std::optional<std::string> distinct;
    bool proximity_by_attribute{false};
    bool typo_enabled{true};
    uint32_t one_typo{5}, two_typos{9};
    std::vector<std::string> typo_off_words, typo_off_attributes;
    bool typo_off_numbers{false};
    uint32_t max_values_per_facet{100};
    std::map<std::string, std::string> sort_facet_values_by{{"*", "alpha"}};
    uint32_t max_total_hits{1000};
    bool facet_search{true};
    bool prefix_search{true};
    std::optional<uint32_t> search_cutoff_ms;
    // Han and kana cut into pairs.
    bool cjk_pairs{true};
    // The dictionary file Han, kana, Hangul and Thai are cut by instead (x-socketley-segmentation); none where empty.
    std::string segmentation;
    // x-socketley-german-normalization: words cut with German's umlauts written out read as the umlauts.
    bool german_normalization{false};
    // localizedAttributes: each rule's attribute patterns and the locales its fields are written in.
    std::vector<std::pair<std::vector<std::string>, std::vector<std::string>>> localized;
    // What the owner has each field used for; not a Meilisearch setting, so never written with them.
    field_roles roles;

    text_rules text() const;
    // Whether the text cutting rules of two settings differ, so the documents must be cut again.
    bool cuts_differently(const index_settings& o) const;
};

// Whether a Meilisearch attribute pattern (`*`, `a*`, `*b`, `a.b`) matches the field `name`, a parent of it included.
bool pattern_matches(std::string_view pattern, std::string_view name);

struct live_slot;

// The index at one moment.
struct view
{
    std::vector<std::shared_ptr<const segment>> segs;
    std::vector<std::shared_ptr<const bitmap>> deleted;   // per segment, the ordinals later segments replaced or deleted
    std::shared_ptr<const field_map> fields;
    std::shared_ptr<const index_settings> settings;
    std::shared_ptr<const text_cutter> cutter;
    bitmap live;                  // every document's ordinal
    std::optional<std::string> primary_key;
    // The settings as their owner wrote them, kept in the manifest as they are.
    std::string settings_text;
    uint64_t generation{0};
    // The index's one slot of live values (x-socketley-live), the same for every view of it: a live change replaces
    // what the slot holds and makes no new view, so what hangs off a view stays.
    std::shared_ptr<live_slot> live_values;

    size_t size() const { return live.size(); }
    // Where a live ordinal is: its segment and its local number; false where it is not in the view.
    bool locate(ordinal o, size_t& seg, size_t& local) const;
    // The document of a live ordinal as compact JSON; empty where there is none.
    doc_text doc(ordinal o) const;
    // A live document's vector of `embedder` (as kept: normalized for cosine); empty where it has none.
    std::vector<float> vector_of(ordinal o, std::string_view embedder) const;
    std::optional<ordinal> find_key(std::string_view key) const;
    // The documents per field name, for Meilisearch's fieldDistribution.
    std::map<std::string, uint64_t> field_distribution() const;
    // The documents whose gram fields hold every trigram of `needle`, ASCII letters of either case alike, so may hold
    // it as a substring (every document where it has fewer than three bytes).
    bitmap with_grams(std::string_view needle) const;
    // The documents where one of the fields `names` holds `needle`, both folded as text::casefold folds, exactly those
    // where the folded needle is run bytes (run_byte()), a segment without run postings adding its documents to
    // `unsure`.
    bitmap with_runs(std::string_view needle, const std::vector<std::string>& names, bitmap& unsure) const;
    // A superset, to check on the text, of the documents where the fields `names` hold `needle`, by each stretch of its
    // run bytes as a whole run, a run's end, start or inside as separators bound it (every document where it has none,
    // a segment without run postings in `unsure`).
    bitmap with_run_parts(std::string_view needle, const std::vector<std::string>& names, bitmap& unsure) const;
    // The documents a filter matches; the fields it names are not checked here.
    bitmap filtered(const filter_node& f, bool contains_enabled = true) const;
    // A field's documents by normalized string value, for facets and sorting; numbers separately.
    struct field_values
    {
        std::vector<std::string> strings;      // normalized, ascending
        std::vector<std::string> originals;
        std::vector<bitmap> string_docs;
        std::vector<double> numbers;
        std::vector<bitmap> number_docs;
        bitmap exists, nulls, empties;
    };
    field_values values_of(std::string_view field, bool with_children = true) const;
    // values_of() made once a field and kept while the (unchanging) view lives, for every search's filters, facets,
    // sorts and distinct, an answer to a pass that defers its reads not kept.
    std::shared_ptr<const field_values> values_ref(std::string_view field, bool with_children = true) const;
    size_t memory() const;

    // A field's values per document, kept like values_ref() and the other way round, ids[off[o] .. off[o + 1]) document
    // o's (number i as i, string i as numbers.size() + i), which a facet over few candidates is counted from.
    struct value_column
    {
        std::vector<uint32_t> off, ids;
    };
    std::shared_ptr<const value_column> column_ref(std::string_view field) const;
    // A field's values held by more than one document in 64 as rows of bits over the documents (value id k's at
    // bits[at[k] * words], no_row for the rest), kept like column_ref(); none for a live field. A facet over many
    // candidates is counted from them: a popcount a row, the other values' few documents looked up in the candidates.
    struct value_rows
    {
        static constexpr uint32_t no_row = 0xffffffffu;
        size_t words{0};
        uint32_t dense{0};
        uint64_t sparse_docs{0};
        std::vector<uint32_t> at;
        std::vector<uint64_t> bits;
    };
    std::shared_ptr<const value_rows> rows_ref(std::string_view field) const;

    // What values_ref() made; a copy of the view, which is then changed into the next one, starts with none.
    struct values_memo
    {
        values_memo() = default;
        values_memo(const values_memo&) {}
        values_memo& operator=(const values_memo&)
        {
            std::lock_guard lock(mu);
            made.clear();
            columns.clear();
            rows.clear();
            return *this;
        }
        std::mutex mu;
        std::map<std::pair<std::string, bool>, std::shared_ptr<const field_values>> made;
        std::map<std::string, std::shared_ptr<const value_column>> columns;
        std::map<std::string, std::shared_ptr<const value_rows>> rows;
    };
    mutable values_memo values_kept;

    // The words within so many typos of a query word (or of a start of them) as the typo walk over every segment found
    // them, (word, distance) in byte order, kept for at most 4,096 query words and none in a copy of the view.
    struct typo_memo
    {
        typo_memo() = default;
        typo_memo(const typo_memo&) {}
        typo_memo& operator=(const typo_memo&)
        {
            std::lock_guard lock(mu);
            made.clear();
            return *this;
        }
        std::mutex mu;
        std::unordered_map<std::string, std::shared_ptr<const std::vector<std::pair<const std::string*, uint32_t>>>> made;
    };
    mutable typo_memo typos_kept;

    // A query word's best split into two words side by side as derive() chose it for these fields (none where none
    // stands) and the documents that hold them so, kept for at most 4,096 words and none in a copy of the view.
    struct split_memo
    {
        split_memo() = default;
        split_memo(const split_memo&) {}
        split_memo& operator=(const split_memo&)
        {
            std::lock_guard lock(mu);
            made.clear();
            return *this;
        }
        std::mutex mu;
        struct split
        {
            std::vector<std::string> words;
            std::shared_ptr<const bitmap> docs;   // the documents holding them side by side; null for none
        };
        std::unordered_map<std::string, split> made;
    };
    mutable split_memo splits_kept;

    // A word's documents as a search reads them (the fields it searches, typos' reach), made once and kept, at most
    // 64 MiB of bitmaps and none in a copy of the view.
    struct docs_memo
    {
        docs_memo() = default;
        docs_memo(const docs_memo&) {}
        docs_memo& operator=(const docs_memo&)
        {
            std::lock_guard lock(mu);
            made.clear();
            bytes = 0;
            return *this;
        }
        std::mutex mu;
        std::unordered_map<std::string, std::shared_ptr<const bitmap>> made;
        size_t bytes{0};
    };
    mutable docs_memo docs_kept;
    // What a search joins from every segment's kept groups (a start's ranks, a word's places and starts, a pair's
    // proximity), kept with the view for the next search, at most 256 MiB and none in a copy of the view.
    struct joined_memo
    {
        joined_memo() = default;
        joined_memo(const joined_memo&) {}
        joined_memo& operator=(const joined_memo&)
        {
            std::lock_guard lock(mu);
            made.clear();
            order.clear();
            bytes = 0;
            return *this;
        }
        std::mutex mu;
        std::unordered_map<std::string, std::shared_ptr<const void>> made;
        // The entries in the order they were kept, and their bytes: past the bound the oldest are let go.
        std::deque<std::pair<std::string, size_t>> order;
        size_t bytes{0};
    };
    mutable joined_memo joined_kept;
};

// The live fields' values at one moment: per field, its values as values_ref() gives them, the one place a live
// field's values are read from.
struct live_state
{
    std::map<std::string, std::shared_ptr<const view::field_values>, std::less<>> fields;
    // Each field's values per document, as column_ref() gives them, made when a facet first asks; a copy starts with
    // none.
    struct column_memo
    {
        column_memo() = default;
        column_memo(const column_memo&) {}
        column_memo& operator=(const column_memo&)
        {
            std::lock_guard lock(mu);
            made.clear();
            return *this;
        }
        std::mutex mu;
        std::map<std::string, std::shared_ptr<const view::value_column>, std::less<>> made;
    };
    mutable column_memo columns;
};

struct live_slot
{
    std::shared_ptr<const live_state> load() const
    {
        std::lock_guard lock(mu);
        return now;
    }
    void store(std::shared_ptr<const live_state> next)
    {
        std::lock_guard lock(mu);
        now = std::move(next);
    }
    mutable std::mutex mu;
    std::shared_ptr<const live_state> now;
};

// A search's live values: its view's slot read once as it begins, and read from there by values_ref() and
// column_ref() on this thread for as long as it runs, whatever changes meanwhile.
class live_scope
{
public:
    explicit live_scope(const view& v);
    ~live_scope();
    live_scope(const live_scope&) = delete;
    live_scope& operator=(const live_scope&) = delete;

private:
    const live_slot* m_prev_slot;
    std::shared_ptr<const live_state> m_prev;
};

// A live field's new value for one document by its key, none taking it away, an empty key giving every document the
// value (as a source's snapshot begins: everyone offline, then each one online).
struct live_change
{
    std::string key, field;
    std::optional<std::string> value;
};

// One change to an index.
struct write_op
{
    enum class kind : uint8_t { replace, update, remove, remove_filter, clear };
    kind k{kind::replace};
    jvalue doc;               // replace, update
    bool only_existing{false};  // replace, update: a document not already there is passed over
    std::string key;          // remove
    filter_node filter;       // remove_filter
    std::string filter_text;  // remove_filter: the filter as it came, for a journal record
};

struct staged_batch
{
    std::vector<staged_doc> docs;
    std::vector<ordinal> tombstones;
    std::vector<std::string> deleted_keys;
    field_map fields;
    std::shared_ptr<const index_settings> settings;
    std::string settings_text;
    std::optional<std::string> primary_key;
    uint64_t indexed{0}, deleted{0};
    bool rebuild{false};      // a whole new set of segments (a clear, or settings that cut text differently)
    std::string error_code, error;   // the batch fails as a whole when set
    // The view and segment numbers it was staged against, which build() reads instead of the index's, as a merge on a
    // lane of its own may change those meanwhile.
    std::shared_ptr<const view> at;
    std::vector<uint64_t> seg_ids;
};

struct built_batch
{
    std::shared_ptr<const segment> seg;
    std::vector<size_t> merged;        // the segments of the view the new one replaces, when it is a merge
    std::vector<std::shared_ptr<const segment>> sources;   // the same segments, which a later view is searched for
    uint64_t seg_id{0};
    std::string manifest;
    // The batch's further segments, built beside the first from the documents after its own.
    std::vector<std::pair<std::shared_ptr<const segment>, uint64_t>> more;
    // Built in memory alone, its documents inline: no file until a flush writes it with the others.
    bool ram{false};
    bool ok{true};
    std::string error;
};

// The primary key a batch takes where its index has none and the write names none: the one field of its first document
// whose name ends in `id`; false with Meilisearch's code and message where there is no such field or more than one.
bool infer_primary_key(const std::vector<write_op>& ops, std::string& out, std::string& code, std::string& why);
// The partition of `partitions` a document of key `key` (as key_text() writes it) lives in.
uint32_t partition_of(std::string_view key, uint32_t partitions);

class index
{
public:
    struct options
    {
        std::string dir;          // empty: kept in memory only
        bool sync{true};          // fdatasync segment files and the manifest
        size_t max_segments{10};
        // Follows another process's writes with refresh() and writes nothing itself.
        bool reader{false};
    };

    // Reads the manifest and every segment, blocking (so off the loop); null with `why` where the index is damaged.
    static std::unique_ptr<index> open(const options& opts, std::string& why);
    // A new empty index there.
    static std::unique_ptr<index> create(const options& opts, std::optional<std::string> primary_key,
                                         std::string& why);

    std::shared_ptr<const view> current() const { return m_view; }
    // Live fields' values (x-socketley-live) set by the documents' keys, one new state in the slot every view shares,
    // the view left as it is; answers how many changes found their document and field.
    size_t set_live(const std::vector<live_change>& changes);
    // The live values as the changes that set them on an index of the same documents (each field emptied, then each
    // document's value), none from a reader, which keeps no keys.
    std::vector<live_change> live_snapshot() const;
    std::shared_ptr<const live_state> live() const { return m_live->load(); }
    // A reader's view brought up to the manifest on disk where it changed; false with `why` where it could not be
    // read (a segment merged away between the manifest and its read), the view then as it was.
    bool refresh(std::string& why);
    const options& opts() const { return m_opts; }

    // The changes of `ops` against the current view, under `settings` where given (else the current ones).
    staged_batch stage(std::vector<write_op>& ops, std::optional<std::string> primary_key_hint,
                       std::shared_ptr<const index_settings> settings = nullptr,
                       std::optional<std::string> settings_text = std::nullopt) const;
    // Settings and the text they are kept as, made current without writing (at open, before the first search).
    void adopt_settings(std::shared_ptr<const index_settings> settings);
    // The segment, its file and the manifest after it, blocking where the index is on disk, or with `ram` the segment
    // in memory until flush(), its batch durable in the owner's journal meanwhile; its documents cut on the threads of
    // `lanes` where given, which one build at a time may use.
    built_batch build(staged_batch& staged, bool ram = false, socketley::parallel_batch* lanes = nullptr) const;
    // Every RAM segment written, blocking as build() is, as one segment file and the manifest after it, which names
    // `journal_from`, the first journal generation a start must replay; nothing where there is no RAM segment.
    std::optional<built_batch> flush(uint64_t journal_from) const;
    void publish_flush(built_batch& built);
    // The RAM segments' documents and bytes, which the owner flushes past its bounds.
    size_t ram_docs() const;
    size_t ram_bytes() const;
    // The first journal generation the manifest says a start replays.
    uint64_t journal_from() const { return m_journal_from; }

    // What the index holds now.
    struct figures
    {
        uint64_t documents{0};
        size_t segments{0}, ram_segments{0};
        size_t memory{0};
        uint64_t generation{0};
    };
    figures stats() const;
    // The index as it is now copied into `dir` (made if missing): each segment file linked, else copied, and the
    // manifest naming them -- the RAM segments are the owner's journal's, so a snapshot after a flush holds them.
    bool snapshot(const std::string& dir, std::string& why) const;
    // Makes a built batch what new views see.
    void publish(staged_batch& staged, built_batch& built);
    // A merge of the smallest neighbouring segments when there are too many, or nothing, blocking like build(): with
    // `write_manifest` false the manifest left to the owner (a merge on a lane of its own), with `whole` every disk
    // segment merged into one wherever that drops a deleted document's bytes or a segment.
    std::optional<built_batch> plan_merge(bool write_manifest = true, bool whole = false) const;
    // What a merge reads of the index, taken where the index changes (the loop), so plan_merge_of() can run on a lane
    // of its own while batches go on: it holds nothing of the index that the index's end would take away.
    struct merge_base
    {
        std::shared_ptr<const view> v;
        std::vector<uint64_t> ids, ram;
        options opts;
        std::shared_ptr<std::atomic<uint64_t>> next_seg;
    };
    merge_base merge_base_now() const { return {m_view, m_seg_ids, m_ram_ids, m_opts, m_next_seg}; }
    // plan_merge() of `base`, no manifest made or written: its owner writes the current one once it is published.
    static std::optional<built_batch> plan_merge_of(const merge_base& base, bool whole = false);
    // The manifest of the view as it is, and that text written as the manifest (blocking).
    std::string current_manifest() const;
    bool store_manifest(const std::string& text, std::string& why) const;
    // The merge put in place of its sources where they still stand side by side; false where the view moved on (a
    // flush or a rebuild took them), the merge's files then taken away.
    bool publish_merge(built_batch& built);
    // Deletes the files of segments no view holds any more.
    void collect();

    // What the next manifest would hold, as JSON.
    std::string manifest_text(const std::vector<uint64_t>& seg_ids, const field_map& fields,
                              std::string_view settings_text, const std::optional<std::string>& pk,
                              uint64_t journal_from = UINT64_MAX) const;

private:
    index(options o) : m_opts(std::move(o)) {}
    // The document file `seg-<id>.d` opened for a segment written or read, its documents let go from memory.
    bool attach_docs(segment& seg, uint64_t id, std::string& why) const;
    // The manifest and the segments it names read, those held already kept.
    bool load(std::string& why);
    // Whether the manifest's file differs from the one last read, noted as read.
    bool manifest_changed();
    void republish(std::vector<std::shared_ptr<const segment>> segs, std::vector<uint64_t> ids,
                   std::shared_ptr<const field_map> fields, std::shared_ptr<const index_settings> settings,
                   std::string settings_text, std::optional<std::string> pk);
    bool write_file(const std::string& name, std::string_view data, std::string& why) const;

    options m_opts;
    std::shared_ptr<const view> m_view;
    std::vector<uint64_t> m_seg_ids;
    // Taken by each segment built, merged or flushed on the lane, never twice, whatever the loop publishes meanwhile.
    std::shared_ptr<std::atomic<uint64_t>> m_next_seg{std::make_shared<std::atomic<uint64_t>>(1)};
    std::unordered_map<std::string, ordinal> m_keys;   // primary key -> ordinal of the live document
    std::shared_ptr<live_slot> m_live{std::make_shared<live_slot>()};
    // The live fields brought along by a published batch: a live field is its source's, so a document written again
    // keeps its value whatever its text says, a new one takes its text's, a deleted one loses its own.
    void carry_live(const staged_batch& staged, const segment& sg);
    // Fields the settings make live and the slot does not hold yet, filled in from `v`'s documents; a reader, which
    // publishes no batches, brings the values from the view it read before to `v` as carry_live() does.
    void seed_live(const view& v);
    std::vector<uint64_t> m_retired;                    // segment files to delete once unused
    std::vector<std::weak_ptr<const segment>> m_retired_segs;
    // The manifest as last seen, by what it says (manifest_changed).
    std::string m_manifest_seen;
    // Which of m_seg_ids are RAM segments, by id, and the journal generation the manifest names.
    std::vector<uint64_t> m_ram_ids;
    uint64_t m_journal_from{0};
    mutable uint64_t m_pending_journal{0};
    // The manifest's ids: m_seg_ids without the RAM ones.
    std::vector<uint64_t> disk_ids(const std::vector<uint64_t>& ids) const;
};

}   // namespace socketley::search
